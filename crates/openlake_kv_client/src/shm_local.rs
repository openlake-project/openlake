use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::ptr::copy_nonoverlapping;
use std::slice;
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::Duration;

use openlake_io::kv::{KvRequest, KvResponse};
use openlake_io::{rpc, shm};

use crate::transport::{auth_header, Protocol, Scatter, Waiter};

const HDR: usize = 54;
const TIMEOUT: Duration = Duration::from_secs(10);
const CUDA_DEFAULT: i32 = 4;

#[derive(Clone, Copy)]
struct CudaFailure {
    operation: &'static str,
    code: i32,
}

impl std::fmt::Display for CudaFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed with CUDA error {}", self.operation, self.code)
    }
}

struct Cuda {
    memcpy_async: unsafe extern "C" fn(*mut c_void, *const c_void, usize, i32, *mut c_void) -> i32,
    host_register: unsafe extern "C" fn(*mut c_void, usize, u32) -> i32,
    host_unregister: unsafe extern "C" fn(*mut c_void) -> i32,
    stream_create: unsafe extern "C" fn(*mut *mut c_void) -> i32,
    stream_sync: unsafe extern "C" fn(*mut c_void) -> i32,
    stream_destroy: unsafe extern "C" fn(*mut c_void) -> i32,
}

#[allow(clippy::missing_transmute_annotations)]
fn cuda() -> Option<&'static Cuda> {
    static C: OnceLock<Option<Cuda>> = OnceLock::new();
    C.get_or_init(|| unsafe {
        let mut h = std::ptr::null_mut();
        for name in [c"libcudart.so", c"libcudart.so.12", c"libcudart.so.11"] {
            h = libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL);
            if !h.is_null() {
                break;
            }
        }
        if h.is_null() {
            return None;
        }
        let syms = [
            c"cudaMemcpyAsync".as_ptr(),
            c"cudaHostRegister".as_ptr(),
            c"cudaHostUnregister".as_ptr(),
            c"cudaStreamCreate".as_ptr(),
            c"cudaStreamSynchronize".as_ptr(),
            c"cudaStreamDestroy".as_ptr(),
        ]
        .map(|n| libc::dlsym(h, n));
        if syms.iter().any(|&p| p.is_null()) {
            return None;
        }
        Some(Cuda {
            memcpy_async: std::mem::transmute(syms[0]),
            host_register: std::mem::transmute(syms[1]),
            host_unregister: std::mem::transmute(syms[2]),
            stream_create: std::mem::transmute(syms[3]),
            stream_sync: std::mem::transmute(syms[4]),
            stream_destroy: std::mem::transmute(syms[5]),
        })
    })
    .as_ref()
}

#[inline]
unsafe fn xfer(n: &Node, dst: *mut u8, src: *const u8, len: usize) -> Result<(), CudaFailure> {
    match n.cuda {
        Some(c) if !n.stream.is_null() => {
            let code = (c.memcpy_async)(
                dst as *mut c_void,
                src as *const c_void,
                len,
                CUDA_DEFAULT,
                n.stream,
            );
            if code != 0 {
                return Err(CudaFailure {
                    operation: "cudaMemcpyAsync",
                    code,
                });
            }
        }
        _ => copy_nonoverlapping(src, dst, len),
    }
    Ok(())
}

fn sync(n: &Node) -> Result<(), CudaFailure> {
    if let (Some(c), false) = (n.cuda, n.stream.is_null()) {
        let code = unsafe { (c.stream_sync)(n.stream) };
        if code != 0 {
            return Err(CudaFailure {
                operation: "cudaStreamSynchronize",
                code,
            });
        }
    }
    Ok(())
}

struct Node {
    base: *mut u8,
    slot_bytes: usize,
    span: usize,
    addr: String,
    stream: *mut c_void,
    cuda: Option<&'static Cuda>,
}
unsafe impl Send for Node {}

/// A KV key is the fixed 54-byte slot header; the server stores exactly that
/// many bytes, so anything shorter cannot be compared and anything longer can
/// never match a committed key. Checked before any unsafe pointer work.
fn check_key(key: &[u8], index: usize) -> Result<(), String> {
    if key.len() != HDR {
        return Err(format!(
            "key {index} is {} bytes, expected the {HDR}-byte KV key",
            key.len()
        ));
    }
    Ok(())
}

/// Byte offset of `slot` in the mapping. A slot index comes from the server;
/// trusting it is what an out-of-bounds read or write would be made of.
fn slot_offset(n: &Node, slot: u32) -> Result<usize, String> {
    if n.slot_bytes == 0 {
        return Err(format!("slot {slot} requested from an empty slab"));
    }
    let offset = (slot as usize)
        .checked_mul(n.slot_bytes)
        .ok_or_else(|| format!("slot {slot} offset overflows"))?;
    let end = offset
        .checked_add(n.slot_bytes)
        .ok_or_else(|| format!("slot {slot} end overflows"))?;
    if end > n.span {
        return Err(format!(
            "slot {slot} is outside the mapped slab of {} bytes",
            n.span
        ));
    }
    Ok(offset)
}

/// Validate everything that is about to be handed to a copy: key sizes, that
/// every key has its own scatter list, and that header plus payload fit in one
/// slot. Nothing here may touch untrusted lengths.
fn check_transfer(n: &Node, keys: &[Vec<u8>], scatters: &[Scatter]) -> Result<(), String> {
    if n.slot_bytes == 0 {
        return Err("node has no slab mapping".to_owned());
    }
    if keys.len() != scatters.len() {
        return Err(format!(
            "{} keys but {} scatter lists",
            keys.len(),
            scatters.len()
        ));
    }
    for (index, key) in keys.iter().enumerate() {
        check_key(key, index)?;
        let mut total = HDR;
        for &(_, len) in &scatters[index] {
            let len = usize::try_from(len)
                .map_err(|_| format!("scatter length for key {index} does not fit in memory"))?;
            total = total
                .checked_add(len)
                .ok_or_else(|| format!("scatter lengths for key {index} overflow"))?;
        }
        if total > n.slot_bytes {
            return Err(format!(
                "key {index} needs {total} bytes but a slot holds {}",
                n.slot_bytes
            ));
        }
    }
    Ok(())
}

pub struct ShmLocalProtocol {
    nodes: Mutex<HashMap<u16, Node>>,
}

impl ShmLocalProtocol {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            nodes: Mutex::new(HashMap::new()),
        })
    }
}

fn ready(r: Result<Vec<i32>, String>) -> Waiter {
    let (tx, rx) = mpsc::channel();
    let _ = tx.send(r);
    rx
}

fn call(addr: &str, req: &KvRequest) -> Result<KvResponse, String> {
    let body = rpc::encode(req).map_err(|e| e.to_string())?;
    match rpc::decode::<KvResponse>(&post(addr, &body)?).map_err(|e| e.to_string())? {
        KvResponse::Err(why) => Err(why),
        r => Ok(r),
    }
}

fn post(addr: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let mut sock = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    sock.set_read_timeout(Some(TIMEOUT)).ok();
    sock.set_write_timeout(Some(TIMEOUT)).ok();
    let head = format!(
        "POST /v1/kv HTTP/1.1\r\nhost: {addr}\r\n\
         content-type: application/octet-stream\r\n\
         content-length: {}\r\nconnection: close\r\n{}\r\n",
        body.len(),
        auth_header()?
    );
    sock.write_all(head.as_bytes())
        .and_then(|()| sock.write_all(body))
        .map_err(|e| format!("send to {addr}: {e}"))?;
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw)
        .map_err(|e| format!("recv from {addr}: {e}"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("{addr}: response has no header terminator"))?;
    let status = raw[..split]
        .split(|&b| b == b'\r')
        .next()
        .and_then(|l| std::str::from_utf8(l).ok())
        .unwrap_or_default();
    if !status.contains(" 200 ") {
        return Err(format!("{addr}: http status {status:?}"));
    }
    Ok(raw[split + 4..].to_vec())
}

fn put_node(
    n: &Node,
    keys: &[Vec<u8>],
    scatters: &[Scatter],
    mut request: impl FnMut(&str, &KvRequest) -> Result<KvResponse, String>,
) -> Result<Vec<i32>, String> {
    check_transfer(n, keys, scatters)?;
    let slots = match request(
        &n.addr,
        &KvRequest::Reserve {
            count: keys.len() as u32,
        },
    )? {
        KvResponse::Reserved { slots } => slots,
        other => return Err(format!("reserve: {other:?}")),
    };
    let offsets = match slots
        .iter()
        .map(|&slot| slot_offset(n, slot))
        .collect::<Result<Vec<_>, String>>()
    {
        Ok(offsets) => offsets,
        Err(error) => {
            let _ = request(&n.addr, &KvRequest::Release { slots });
            return Err(error);
        }
    };
    let transfer = if slots.len() < keys.len() {
        Err(format!(
            "store full: reserved {} of {}",
            slots.len(),
            keys.len()
        ))
    } else {
        let mut copy_error = None;
        'copy: for (i, key) in keys.iter().enumerate() {
            let dst = unsafe { n.base.add(offsets[i]) };
            unsafe { copy_nonoverlapping(key.as_ptr(), dst, HDR) };
            let mut off = HDR;
            for &(addr, len) in &scatters[i] {
                if let Err(error) =
                    unsafe { xfer(n, dst.add(off), addr as *const u8, len as usize) }
                {
                    copy_error = Some(error);
                    break 'copy;
                }
                off += len as usize;
            }
        }
        // Drain copies already queued before returning buffers or releasing slots.
        let sync_result = sync(n);
        match (copy_error, sync_result) {
            (Some(copy), Err(sync)) => Err(format!("{copy}; {sync}")),
            (Some(copy), _) => Err(copy.to_string()),
            (None, Err(sync)) => Err(sync.to_string()),
            (None, Ok(())) => Ok(()),
        }
    };
    if let Err(error) = transfer {
        let release = request(&n.addr, &KvRequest::Release { slots });
        return match release {
            Ok(KvResponse::Ok) => Err(error),
            other => Err(format!("{error}; release failed: {other:?}")),
        };
    }
    let entries = slots
        .iter()
        .zip(keys)
        .map(|(&s, k)| (s, k.clone()))
        .collect();
    match request(&n.addr, &KvRequest::Commit { entries })? {
        KvResponse::Ok => Ok(vec![0; keys.len()]),
        other => Err(format!("commit: {other:?}")),
    }
}

fn get_node(
    n: &Node,
    keys: &[Vec<u8>],
    scatters: &[Scatter],
    mut request: impl FnMut(&str, &KvRequest) -> Result<KvResponse, String>,
) -> Result<Vec<i32>, String> {
    check_transfer(n, keys, scatters)?;
    let slots = match request(
        &n.addr,
        &KvRequest::Read {
            keys: keys.to_vec(),
        },
    )? {
        KvResponse::Looked { slots } => slots,
        other => return Err(format!("lookup: {other:?}")),
    };
    if slots.len() != keys.len() {
        return Err(format!(
            "lookup returned {} slots for {} keys",
            slots.len(),
            keys.len()
        ));
    }
    // Resolve every slot before queueing any copy: returning an error inside
    // the copy loop would leave earlier asynchronous copies in flight into
    // caller-owned buffers that the caller is free to reuse once we return.
    let offsets = slots
        .iter()
        .map(|slot| slot.map(|slot| slot_offset(n, slot)).transpose())
        .collect::<Result<Vec<Option<usize>>, String>>()?;
    let mut out = vec![0i32; keys.len()];
    let mut copy_error = None;
    'copy: for (i, offset) in offsets.iter().enumerate() {
        let Some(offset) = offset else {
            out[i] = -1;
            continue;
        };
        let src = unsafe { n.base.add(*offset) };
        if unsafe { slice::from_raw_parts(src, HDR) } != &keys[i][..HDR] {
            out[i] = -1;
            continue;
        }
        let mut off = HDR;
        for &(addr, len) in &scatters[i] {
            if let Err(error) = unsafe { xfer(n, addr as *mut u8, src.add(off), len as usize) } {
                copy_error = Some(error);
                break 'copy;
            }
            off += len as usize;
        }
    }
    let sync_result = sync(n);
    match (copy_error, sync_result) {
        (Some(copy), Err(sync)) => Err(format!("{copy}; {sync}")),
        (Some(copy), _) => Err(copy.to_string()),
        (None, Err(sync)) => Err(sync.to_string()),
        (None, Ok(())) => Ok(out),
    }
}

impl Protocol for ShmLocalProtocol {
    fn attach(&self, addr: &str, node_id: u16, slot_bytes: u32) -> Result<usize, String> {
        let requested = slot_bytes;
        let (name, slot_bytes, slot_count) = match call(addr, &KvRequest::Attach { slot_bytes })? {
            KvResponse::Attached {
                shm_name,
                slot_bytes,
                slot_count,
            } => (shm_name, slot_bytes as usize, slot_count as usize),
            other => return Err(format!("attach: {other:?}")),
        };
        if requested != 0 && slot_bytes != requested as usize {
            return Err(format!(
                "attach: requested {requested}-byte slots, server answered {slot_bytes}"
            ));
        }
        if slot_bytes != 0 && slot_bytes < HDR {
            return Err(format!(
                "attach: slot size {slot_bytes} is smaller than the {HDR}-byte key header"
            ));
        }
        if slot_bytes == 0 {
            self.nodes.lock().unwrap().insert(
                node_id,
                Node {
                    base: std::ptr::null_mut(),
                    slot_bytes: 0,
                    span: 0,
                    addr: addr.to_string(),
                    stream: std::ptr::null_mut(),
                    cuda: None,
                },
            );
            return Ok(slot_count);
        }
        let span = slot_bytes
            .checked_mul(slot_count)
            .ok_or_else(|| format!("attach: {slot_bytes} x {slot_count} slots overflow"))?;
        let base = shm::open_map(&name, span).map_err(|e| format!("map {name}: {e}"))?;
        let cuda = cuda();
        let stream = match cuda {
            Some(c) => unsafe {
                (c.host_register)(base as *mut c_void, span, 0);
                let mut s = std::ptr::null_mut();
                (c.stream_create)(&mut s);
                s
            },
            None => std::ptr::null_mut(),
        };
        self.nodes.lock().unwrap().insert(
            node_id,
            Node {
                base,
                slot_bytes,
                span,
                addr: addr.to_string(),
                stream,
                cuda,
            },
        );
        Ok(slot_count)
    }

    fn register_memory(&self, _addr: u64, _len: u64) -> Result<(), String> {
        Ok(())
    }

    fn put(&self, node: u16, keys: &[Vec<u8>], scatters: &[Scatter]) -> Result<Waiter, String> {
        let g = self.nodes.lock().unwrap();
        let n = g
            .get(&node)
            .ok_or_else(|| format!("node {node} not attached"))?;
        put_node(n, keys, scatters, call).map(|out| ready(Ok(out)))
    }

    fn get(&self, node: u16, keys: &[Vec<u8>], scatters: &[Scatter]) -> Result<Waiter, String> {
        let g = self.nodes.lock().unwrap();
        let n = g
            .get(&node)
            .ok_or_else(|| format!("node {node} not attached"))?;
        get_node(n, keys, scatters, call).map(|out| ready(Ok(out)))
    }

    fn exists(&self, node: u16, keys: &[Vec<u8>]) -> Result<Waiter, String> {
        let g = self.nodes.lock().unwrap();
        let n = g
            .get(&node)
            .ok_or_else(|| format!("node {node} not attached"))?;
        match call(
            &n.addr,
            &KvRequest::Lookup {
                keys: keys.to_vec(),
            },
        )? {
            KvResponse::Looked { slots } => Ok(ready(Ok(slots
                .iter()
                .map(|s| s.is_some() as i32)
                .collect()))),
            other => Err(format!("lookup: {other:?}")),
        }
    }

    fn reset(&self, node: u16) -> Result<(), String> {
        let g = self.nodes.lock().unwrap();
        let n = g
            .get(&node)
            .ok_or_else(|| format!("node {node} not attached"))?;
        match call(&n.addr, &KvRequest::Reset)? {
            KvResponse::Ok => Ok(()),
            other => Err(format!("reset: {other:?}")),
        }
    }

    fn close(&mut self) {
        for (_, n) in self.nodes.get_mut().unwrap().drain() {
            if let (Some(c), false) = (n.cuda, n.stream.is_null()) {
                unsafe {
                    (c.stream_destroy)(n.stream);
                    (c.host_unregister)(n.base as *mut c_void);
                }
            }
            if !n.base.is_null() {
                shm::unmap(n.base, n.span);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static COPY_ERROR: Cell<i32> = const { Cell::new(0) };
        static SYNC_ERROR: Cell<i32> = const { Cell::new(0) };
        static COPY_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    #[test]
    fn requests_carry_the_configured_secret() {
        std::env::set_var("OPENLAKE_RPC_SECRET", "cluster-secret-0123");
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let client = std::thread::spawn(move || post(&addr, b""));
        let (mut sock, _) = server.accept().unwrap();
        let mut head = vec![0; 4096];
        let n = sock.read(&mut head).unwrap();
        sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        drop(sock);
        client.join().unwrap().unwrap();
        let head = String::from_utf8_lossy(&head[..n]);
        assert!(head.contains("\r\nauthorization: Bearer cluster-secret-0123\r\n"));
    }

    unsafe extern "C" fn mock_copy(
        dst: *mut c_void,
        src: *const c_void,
        len: usize,
        _: i32,
        _: *mut c_void,
    ) -> i32 {
        COPY_CALLS.with(|calls| calls.set(calls.get() + 1));
        let code = COPY_ERROR.with(Cell::get);
        if code == 0 {
            copy_nonoverlapping(src.cast::<u8>(), dst.cast::<u8>(), len);
        }
        code
    }

    unsafe extern "C" fn mock_sync(_: *mut c_void) -> i32 {
        SYNC_ERROR.with(Cell::get)
    }

    unsafe extern "C" fn mock_register(_: *mut c_void, _: usize, _: u32) -> i32 {
        0
    }

    unsafe extern "C" fn mock_unregister(_: *mut c_void) -> i32 {
        0
    }

    unsafe extern "C" fn mock_create(_: *mut *mut c_void) -> i32 {
        0
    }

    unsafe extern "C" fn mock_destroy(_: *mut c_void) -> i32 {
        0
    }

    static MOCK_CUDA: Cuda = Cuda {
        memcpy_async: mock_copy,
        host_register: mock_register,
        host_unregister: mock_unregister,
        stream_create: mock_create,
        stream_sync: mock_sync,
        stream_destroy: mock_destroy,
    };

    fn node(storage: &mut [u8]) -> Node {
        Node {
            base: storage.as_mut_ptr(),
            slot_bytes: storage.len(),
            span: storage.len(),
            addr: "test".into(),
            stream: std::ptr::dangling_mut::<c_void>(),
            cuda: Some(&MOCK_CUDA),
        }
    }

    fn key() -> Vec<u8> {
        vec![7; HDR]
    }

    /// Build a mock request handler that answers Reserve/Read and records every
    /// request, so a test can prove that validation happens *before* the
    /// unsafe copy rather than after it.
    #[test]
    fn a_short_key_is_rejected_before_any_reserve() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let short = vec![7u8; HDR - 1];
        let payload = [1u8; 4];
        let scatters = vec![vec![(payload.as_ptr() as u64, payload.len() as u64)]];
        let mut requests = 0usize;
        let error = put_node(&n, &[short], &scatters, |_, _| {
            requests += 1;
            Ok(KvResponse::Ok)
        })
        .unwrap_err();
        assert!(error.contains("expected the 54-byte KV key"), "{error}");
        assert_eq!(requests, 0, "no request may be sent for an invalid key");
    }

    #[test]
    fn a_long_key_is_rejected_and_does_not_reach_the_slot() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let long = vec![7u8; HDR + 1];
        let payload = [1u8; 4];
        let scatters = vec![vec![(payload.as_ptr() as u64, payload.len() as u64)]];
        let error = put_node(&n, &[long], &scatters, |_, _| Ok(KvResponse::Ok)).unwrap_err();
        assert!(error.contains("expected the 54-byte KV key"), "{error}");
        assert!(
            storage[..HDR].iter().all(|b| *b == 0),
            "slot must be untouched"
        );
    }

    #[test]
    fn a_short_key_is_rejected_on_read() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let error = get_node(&n, &[vec![7u8; HDR - 1]], &[vec![]], |_, _| {
            Ok(KvResponse::Looked {
                slots: vec![Some(0)],
            })
        })
        .unwrap_err();
        assert!(error.contains("expected the 54-byte KV key"), "{error}");
    }

    #[test]
    fn a_payload_that_overflows_its_slot_is_rejected() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let payload = [0u8; 4];
        // header + 4 bytes = HDR + 4 == the whole slot; add one more byte.
        let scatters = vec![vec![
            (payload.as_ptr() as u64, 4),
            (payload.as_ptr() as u64, 1),
        ]];
        let error = put_node(&n, &[key()], &scatters, |_, _| Ok(KvResponse::Ok)).unwrap_err();
        assert!(error.contains("a slot holds"), "{error}");
    }

    #[test]
    fn a_key_without_its_own_scatter_list_is_rejected() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let error =
            put_node(&n, &[key(), key()], &[vec![]], |_, _| Ok(KvResponse::Ok)).unwrap_err();
        assert!(error.contains("2 keys but 1 scatter lists"), "{error}");
    }

    #[test]
    fn a_reserved_slot_outside_the_mapping_is_released_and_rejected() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let payload = [1u8; 4];
        let scatters = vec![vec![(payload.as_ptr() as u64, payload.len() as u64)]];
        let mut released = Vec::new();
        let error = put_node(&n, &[key()], &scatters, |_, req| {
            Ok(match req {
                KvRequest::Reserve { .. } => KvResponse::Reserved { slots: vec![99] },
                KvRequest::Release { slots } => {
                    released.push(slots.clone());
                    KvResponse::Ok
                }
                other => panic!("unexpected request: {other:?}"),
            })
        })
        .unwrap_err();
        assert!(error.contains("outside the mapped slab"), "{error}");
        assert_eq!(
            released,
            vec![vec![99]],
            "the bad reservation must be returned"
        );
    }

    #[test]
    fn a_looked_up_slot_outside_the_mapping_is_rejected() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let error = get_node(&n, &[key()], &[vec![]], |_, _| {
            Ok(KvResponse::Looked {
                slots: vec![Some(99)],
            })
        })
        .unwrap_err();
        assert!(error.contains("outside the mapped slab"), "{error}");
    }

    #[test]
    fn a_lookup_with_the_wrong_number_of_slots_is_rejected() {
        let mut storage = vec![0u8; HDR + 4];
        let n = node(&mut storage);
        let error = get_node(&n, &[key()], &[vec![]], |_, _| {
            Ok(KvResponse::Looked {
                slots: vec![Some(0), Some(0)],
            })
        })
        .unwrap_err();
        assert!(error.contains("2 slots for 1 keys"), "{error}");
    }

    /// A batch with one good slot and one bad one must not queue a copy for
    /// the good slot first: the error returns to the caller, which may reuse
    /// its buffers while an asynchronous copy is still in flight.
    #[test]
    fn a_bad_slot_in_a_batch_is_rejected_before_any_copy_is_queued() {
        let slot = HDR + 4;
        let mut storage = vec![0u8; 2 * slot];
        storage[..HDR].copy_from_slice(&key());
        let n = Node {
            base: storage.as_mut_ptr(),
            slot_bytes: slot,
            span: storage.len(),
            addr: "test".into(),
            stream: std::ptr::dangling_mut::<c_void>(),
            cuda: Some(&MOCK_CUDA),
        };
        COPY_CALLS.with(|calls| calls.set(0));
        let error = get_node(&n, &[key(), key()], &[vec![], vec![]], |_, _| {
            Ok(KvResponse::Looked {
                slots: vec![Some(0), Some(99)],
            })
        })
        .unwrap_err();
        assert!(error.contains("outside the mapped slab"), "{error}");
        assert_eq!(
            COPY_CALLS.with(Cell::get),
            0,
            "no copy may be queued before every slot is validated"
        );
    }

    #[test]
    fn a_node_without_a_slab_rejects_slot_access() {
        let n = Node {
            base: std::ptr::null_mut(),
            slot_bytes: 0,
            span: 0,
            addr: "test".into(),
            stream: std::ptr::null_mut(),
            cuda: None,
        };
        let error = get_node(&n, &[key()], &[vec![]], |_, _| {
            Ok(KvResponse::Looked {
                slots: vec![Some(0)],
            })
        })
        .unwrap_err();
        assert!(error.contains("no slab mapping"), "{error}");
    }

    #[test]
    fn slot_offsets_do_not_overflow() {
        let n = Node {
            base: std::ptr::null_mut(),
            slot_bytes: 4096,
            span: 4096,
            addr: "test".into(),
            stream: std::ptr::null_mut(),
            cuda: None,
        };
        let error = slot_offset(&n, u32::MAX).unwrap_err();
        assert!(error.contains("outside the mapped slab"), "{error}");
        assert_eq!(slot_offset(&n, 0).unwrap(), 0);
    }

    #[test]
    fn failed_put_copy_or_sync_releases_without_commit() {
        for (copy_code, sync_code, expected) in
            [(11, 0, "cudaMemcpyAsync"), (0, 22, "cudaStreamSynchronize")]
        {
            COPY_ERROR.with(|code| code.set(copy_code));
            SYNC_ERROR.with(|code| code.set(sync_code));
            let mut storage = vec![0; HDR + 4];
            let n = node(&mut storage);
            let payload = [1u8, 2, 3, 4];
            let scatters = vec![vec![(payload.as_ptr() as u64, payload.len() as u64)]];
            let mut requests = Vec::new();
            let error = put_node(&n, &[key()], &scatters, |_, req| {
                requests.push(format!("{req:?}"));
                Ok(match req {
                    KvRequest::Reserve { .. } => KvResponse::Reserved { slots: vec![0] },
                    KvRequest::Release { .. } => KvResponse::Ok,
                    _ => panic!("unexpected request: {req:?}"),
                })
            })
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(error.contains(&format!("CUDA error {}", copy_code.max(sync_code))));
            assert_eq!(requests.len(), 2);
            assert!(requests[0].starts_with("Reserve"));
            assert!(requests[1].starts_with("Release"));
        }
        COPY_ERROR.with(|code| code.set(0));
        SYNC_ERROR.with(|code| code.set(0));
    }

    #[test]
    fn failed_get_copy_or_sync_returns_error() {
        for (copy_code, sync_code, expected) in
            [(11, 0, "cudaMemcpyAsync"), (0, 22, "cudaStreamSynchronize")]
        {
            COPY_ERROR.with(|code| code.set(copy_code));
            SYNC_ERROR.with(|code| code.set(sync_code));
            let mut storage = [0u8; HDR + 4];
            storage[..HDR].copy_from_slice(&key());
            storage[HDR..].copy_from_slice(&[1, 2, 3, 4]);
            let n = node(&mut storage);
            let mut output = [0u8; 4];
            let scatters = vec![vec![(output.as_mut_ptr() as u64, output.len() as u64)]];
            let error = get_node(&n, &[key()], &scatters, |_, req| {
                assert!(matches!(req, KvRequest::Read { .. }));
                Ok(KvResponse::Looked {
                    slots: vec![Some(0)],
                })
            })
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(error.contains(&format!("CUDA error {}", copy_code.max(sync_code))));
        }
        COPY_ERROR.with(|code| code.set(0));
        SYNC_ERROR.with(|code| code.set(0));
    }

    #[test]
    fn successful_local_transfer_commits_and_reads_payload() {
        let mut storage = vec![0; HDR + 4];
        let n = node(&mut storage);
        let payload = [1u8, 2, 3, 4];
        let scatters = vec![vec![(payload.as_ptr() as u64, payload.len() as u64)]];
        let mut committed = false;
        let result = put_node(&n, &[key()], &scatters, |_, req| {
            Ok(match req {
                KvRequest::Reserve { .. } => KvResponse::Reserved { slots: vec![0] },
                KvRequest::Commit { .. } => {
                    committed = true;
                    KvResponse::Ok
                }
                _ => panic!("unexpected request: {req:?}"),
            })
        });
        assert_eq!(result.unwrap(), vec![0]);
        assert!(committed);
        let mut output = [0u8; 4];
        let scatters = vec![vec![(output.as_mut_ptr() as u64, output.len() as u64)]];
        let result = get_node(&n, &[key()], &scatters, |_, _| {
            Ok(KvResponse::Looked {
                slots: vec![Some(0)],
            })
        });
        assert_eq!(result.unwrap(), vec![0]);
        assert_eq!(output, payload);
    }
}
