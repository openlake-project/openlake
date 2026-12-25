use std::sync::{mpsc, OnceLock};

use openlake_io::rpc::RpcSecret;

pub type Scatter = Vec<(u64, u64)>;
pub type Waiter = mpsc::Receiver<Result<Vec<i32>, String>>;

/// Header line that authenticates this client to the RPC port. Empty when
/// no secret is configured.
pub fn auth_header() -> Result<&'static str, String> {
    static HEADER: OnceLock<Result<String, String>> = OnceLock::new();
    HEADER
        .get_or_init(|| {
            let secret = RpcSecret::from_env().map_err(|e| e.to_string())?;
            secret.map_or(Ok(String::new()), |s| {
                let value = s.header().to_str().map_err(|e| e.to_string())?;
                Ok(format!("authorization: {value}\r\n"))
            })
        })
        .as_deref()
        .map_err(Clone::clone)
}

pub trait Protocol: Send + Sync {
    fn attach(&self, addr: &str, node_id: u16, slot_bytes: u32) -> Result<usize, String>;
    fn register_memory(&self, addr: u64, len: u64) -> Result<(), String>;
    fn exists(&self, node: u16, keys: &[Vec<u8>]) -> Result<Waiter, String>;
    fn put(&self, node: u16, keys: &[Vec<u8>], scatters: &[Scatter]) -> Result<Waiter, String>;
    fn get(&self, node: u16, keys: &[Vec<u8>], scatters: &[Scatter]) -> Result<Waiter, String>;
    fn reset(&self, node: u16) -> Result<(), String>;
    fn close(&mut self);
}
