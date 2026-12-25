//! Wire envelope for inter-node RPC.
//!
//! The transport is HTTP/2 over rustls (cyper-axum on the server,
//! cyper on the client). Two envelope shapes share that transport:
//!
//!   * **Unary** (`POST /v1/rpc`): the bincode-encoded `Request` is
//!     the full request body; the bincode-encoded `Response` is the
//!     full response body. h2 DATA frames replace the length-prefix
//!     framing this module used to carry — there is no per-call
//!     framing left for this code to define.
//!   * **Streaming** (`PUT /v1/rpc/stream-write`,
//!     `POST /v1/rpc/stream-read`): the bincode-encoded `Request`
//!     rides in a single `x-openlake-rpc` request header (URL-safe
//!     base64); the body carries raw object bytes in or out. The
//!     terminal `Response` lands in the response body for writes;
//!     for reads the response body IS the bytes and the closing
//!     `Response` is implicit (success = body completed cleanly,
//!     failure = non-2xx with a bincode `Response::Err` body).
//!
//! The `Request` enum mirrors `StorageBackend` 1:1 so the server side
//! dispatches with one `match` and no separate routing table — see
//! `openlake_server::rpc_server::dispatch`.

use http::HeaderValue;
use serde::{Deserialize, Serialize};

use crate::error::{IoError, IoResult};
use crate::types::{DiskInfo, FileInfo, FormatJson, RenameDataResp, VolInfo};

/// Wire-level disk index. Identifies which physical disk on the
/// receiving node a disk-targeted request applies to. The node
/// itself is implied by the destination URL, so only the index
/// travels in the envelope.
pub type DiskIdx = u16;

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    // ---- Disk-targeted variants (carry `disk_idx`). ----
    //
    // The receiver looks up `disk_idx` against its local
    // `Vec<Rc<dyn StorageBackend>>` and dispatches the operation to
    // that backend. Out-of-range `disk_idx` is rejected at the
    // dispatch layer with `Response::Err`.
    DiskInfo {
        disk_idx: DiskIdx,
    },

    MakeVol {
        disk_idx: DiskIdx,
        volume: String,
    },
    StatVol {
        disk_idx: DiskIdx,
        volume: String,
    },
    ListVols {
        disk_idx: DiskIdx,
    },
    DeleteVol {
        disk_idx: DiskIdx,
        volume: String,
        force_delete: bool,
    },

    ListDir {
        disk_idx: DiskIdx,
        volume: String,
        dir_path: String,
        count: u32,
    },

    WalkDir {
        disk_idx: DiskIdx,
        volume: String,
        base_dir: String,
        recursive: bool,
        prefix_filter: String,
        start_after: Option<String>,
        max_keys: Option<u32>,
    },

    /// Streaming write envelope. Travels in the
    /// `x-openlake-rpc` header of `PUT /v1/rpc/stream-write`; the
    /// HTTP body carries exactly `size` raw bytes.
    CreateFileStream {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        size: u64,
    },

    /// Streaming read envelope. Travels in the body of
    /// `POST /v1/rpc/stream-read`; on 2xx the response body carries
    /// exactly `length` raw bytes (sanity-checked against the
    /// `x-openlake-length` response header).
    ReadFileStream {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        offset: u64,
        length: u64,
    },

    RenameFile {
        disk_idx: DiskIdx,
        src_volume: String,
        src_path: String,
        dst_volume: String,
        dst_path: String,
    },
    CheckFile {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
    },
    Delete {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        recursive: bool,
    },

    DeleteBatch {
        disk_idx: DiskIdx,
        volume: String,
        paths: Vec<String>,
        recursive: bool,
    },

    WriteMetadata {
        disk_idx: DiskIdx,
        orig_volume: String,
        volume: String,
        path: String,
        fi: FileInfo,
    },
    UpdateMetadata {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        fi: FileInfo,
        no_persistence: bool,
    },
    ReadVersion {
        disk_idx: DiskIdx,
        orig_volume: String,
        volume: String,
        path: String,
        version_id: Option<String>,
        read_data: bool,
    },
    DeleteVersion {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        fi: FileInfo,
        force_del_marker: bool,
        undo_write: bool,
    },
    RenameData {
        disk_idx: DiskIdx,
        src_volume: String,
        src_path: String,
        fi: FileInfo,
        dst_volume: String,
        dst_path: String,
    },
    VerifyFile {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        fi: FileInfo,
    },

    ReadFormat {
        disk_idx: DiskIdx,
    },
    WriteFormat {
        disk_idx: DiskIdx,
        fmt: FormatJson,
    },

    /// Atomic write of an arbitrary small blob (multipart sidecars).
    WriteFile {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
        bytes: Vec<u8>,
    },
    /// Whole-file read; `Response::FileBytes(None)` if absent.
    ReadFile {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
    },
    /// Recursive mkdir; idempotent.
    MakeDirAll {
        disk_idx: DiskIdx,
        volume: String,
        path: String,
    },

    // ---- Node-scoped variants (no `disk_idx`). ----
    //
    // Distributed lock plane: there is one `LockServer` per process,
    // not one per disk, so locks are addressed at node granularity.
    LockAcquire {
        resource: String,
        uid: String,
        ttl_ms: u32,
    },
    LockRelease {
        resource: String,
        uid: String,
    },
    /// Periodic lease refresh. Reply: `LockRefreshed` or `LockNotFound`.
    LockRefresh {
        resource: String,
        uid: String,
    },

    /// Cluster-wide RDMA peer-endpoint exchange. Polled by peers
    /// during startup; reply carries every local runtime's
    /// `(runtime_id, dct_num, gid, dc_key)`. Until every runtime on
    /// this node has published, `complete = false` and peers retry.
    GetRdmaEndpoints,

    RdmaAttach {
        client_node_id: u16,
        epoch: u64,
        endpoints: Vec<LocalRdmaEndpoint>,
        slot_bytes: u32,
    },

    UcxAttach {
        protocol_version: u16,
        client_node_id: u16,
        epoch: u64,
        worker_address: Vec<u8>,
        slot_bytes: u32,
        dry_run: bool,
    },
}

pub const CLIENT_NODE_ID_BASE: u16 = 2_048;

pub const CLIENT_NODE_ID_MAX: u16 = 0xFFF;

#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    Ok,
    Vol(VolInfo),
    Vols(Vec<VolInfo>),
    Strings(Vec<String>),
    File(FileInfo),
    Walked(Vec<(String, FileInfo)>),
    DeleteBatchResult(Vec<Option<WireError>>),
    Disk(DiskInfo),
    Renamed(RenameDataResp),
    /// Reply for `Request::ReadFormat`. `None` when the disk has not
    /// been formatted yet; `Some` carries the parsed `format.json`.
    FormatOpt(Option<FormatJson>),
    /// Reply for `Request::ReadFile`. `None` if the file does not exist.
    FileBytes(Option<Vec<u8>>),
    LockGranted,
    LockDenied,
    LockRefreshed,
    LockNotFound,
    RdmaEndpoints(RdmaEndpointsReply),
    RdmaAttached(RdmaEndpointsReply),
    RdmaAttachDenied(String),
    Err(WireError),
    UcxAttached(UcxEndpointReply),
    UcxAttachDenied(String),
}

pub const UCX_PROTOCOL_VERSION: u16 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcxTransport {
    pub transport: String,
    pub device: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcxEndpointReply {
    pub protocol_version: u16,
    pub is_connected: bool,
    pub worker_address: Vec<u8>,
    pub slab_base: u64,
    pub packed_rkey: Vec<u8>,
    pub slot_bytes: u32,
    pub slot_count: u32,
    pub capabilities: Vec<UcxTransport>,
}

impl UcxEndpointReply {
    pub fn disconnected() -> Self {
        Self {
            protocol_version: UCX_PROTOCOL_VERSION,
            is_connected: false,
            worker_address: Vec::new(),
            slab_base: 0,
            packed_rkey: Vec::new(),
            slot_bytes: 0,
            slot_count: 0,
            capabilities: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabMeta {
    pub slab_base: u64,
    pub rkey: u32,
    pub slot_bytes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRdmaEndpoint {
    pub runtime_id: u16,
    pub dct_num: u32,
    pub gid: [u8; 16],
    pub dc_key: u64,
    pub lid: u16,
    #[serde(default)]
    pub kv_slab: Option<SlabMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RdmaEndpointsReply {
    pub complete: bool,
    pub endpoints: Vec<LocalRdmaEndpoint>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum WireError {
    VolumeNotFound(String),
    VolumeExists(String),
    VolumeNotEmpty(String),
    FileNotFound { volume: String, path: String },
    FileAlreadyExists { volume: String, path: String },
    Other(String),
}

impl From<IoError> for WireError {
    fn from(e: IoError) -> Self {
        match e {
            IoError::VolumeNotFound(v) => WireError::VolumeNotFound(v),
            IoError::VolumeExists(v) => WireError::VolumeExists(v),
            IoError::VolumeNotEmpty(v) => WireError::VolumeNotEmpty(v),
            IoError::FileNotFound { volume, path } => WireError::FileNotFound { volume, path },
            IoError::FileAlreadyExists { volume, path } => {
                WireError::FileAlreadyExists { volume, path }
            }
            other => WireError::Other(other.to_string()),
        }
    }
}

impl From<WireError> for IoError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::VolumeNotFound(v) => IoError::VolumeNotFound(v),
            WireError::VolumeExists(v) => IoError::VolumeExists(v),
            WireError::VolumeNotEmpty(v) => IoError::VolumeNotEmpty(v),
            WireError::FileNotFound { volume, path } => IoError::FileNotFound { volume, path },
            WireError::FileAlreadyExists { volume, path } => {
                IoError::FileAlreadyExists { volume, path }
            }
            WireError::Other(s) => IoError::Decode(s),
        }
    }
}

const MIN_SECRET_LEN: usize = 16;

/// Secret shared by every node and KV client of a cluster, held as the
/// `authorization` header value that carries it. The value is marked
/// sensitive, so `Debug` does not print it.
#[derive(Clone, Debug)]
pub struct RpcSecret(HeaderValue);

impl RpcSecret {
    pub fn new(secret: &str) -> IoResult<Self> {
        let secret = secret.trim_end();
        if secret.len() < MIN_SECRET_LEN || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(IoError::InvalidArgument(format!(
                "the RPC secret must be at least {MIN_SECRET_LEN} printable ASCII characters without spaces"
            )));
        }
        let mut value = HeaderValue::try_from(format!("Bearer {secret}"))
            .map_err(|e| IoError::Encode(e.to_string()))?;
        value.set_sensitive(true);
        Ok(Self(value))
    }

    /// Reads `OPENLAKE_RPC_SECRET`, or the file named by
    /// `OPENLAKE_RPC_SECRET_FILE`. `None` if neither is set.
    pub fn from_env() -> IoResult<Option<Self>> {
        if let Some(secret) = std::env::var_os("OPENLAKE_RPC_SECRET") {
            return Self::new(&secret.to_string_lossy()).map(Some);
        }
        let Some(path) = std::env::var_os("OPENLAKE_RPC_SECRET_FILE") else {
            return Ok(None);
        };
        let secret = std::fs::read_to_string(&path).map_err(|e| {
            IoError::InvalidArgument(format!("OPENLAKE_RPC_SECRET_FILE {path:?}: {e}"))
        })?;
        Self::new(&secret).map(Some)
    }

    pub fn header(&self) -> &HeaderValue {
        &self.0
    }
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, IoError> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|e| IoError::Encode(e.to_string()))
}

pub fn decode<T: for<'a> Deserialize<'a>>(body: &[u8]) -> Result<T, IoError> {
    let (v, _) = bincode::serde::decode_from_slice::<T, _>(body, bincode::config::standard())
        .map_err(|e| IoError::Decode(e.to_string()))?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_secret_is_validated_and_never_printed() {
        for bad in [
            "",
            "too-short",
            "sixteen or more chars",
            "0123456789abcd\u{e9}",
        ] {
            assert!(RpcSecret::new(bad).is_err(), "{bad:?}");
        }
        let secret = RpcSecret::new("0123456789abcdef\n").unwrap();
        assert_eq!(secret.header(), "Bearer 0123456789abcdef");
        assert!(!format!("{secret:?}").contains("0123456789abcdef"));
    }

    #[test]
    fn ucx_dry_attach_wire_round_trip() {
        let request = Request::UcxAttach {
            protocol_version: UCX_PROTOCOL_VERSION,
            client_node_id: CLIENT_NODE_ID_BASE,
            epoch: 7,
            worker_address: vec![1, 2, 3],
            slot_bytes: 0,
            dry_run: true,
        };
        let Request::UcxAttach { dry_run, .. } = decode(&encode(&request).unwrap()).unwrap() else {
            unreachable!()
        };
        assert!(dry_run);

        let reply = Response::UcxAttached(UcxEndpointReply {
            protocol_version: UCX_PROTOCOL_VERSION,
            is_connected: true,
            worker_address: Vec::new(),
            slab_base: 0,
            packed_rkey: Vec::new(),
            slot_bytes: 0,
            slot_count: 0,
            capabilities: vec![UcxTransport {
                transport: "rc_mlx5".into(),
                device: "mlx5_0:1".into(),
            }],
        });
        let Response::UcxAttached(reply) = decode(&encode(&reply).unwrap()).unwrap() else {
            unreachable!()
        };
        assert!(reply.is_connected);
        assert_eq!(reply.capabilities[0].transport, "rc_mlx5");
    }
}
