use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use compio::time::{sleep, timeout};
use openlake_io::rpc::RpcSecret;
use openlake_io::{PeerClient, RemoteBackend, StorageBackend};

const SECRET: &str = "cluster-secret-0123";

struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_node(dir: &Path, id: usize, rpc: &[SocketAddr], s3: SocketAddr) -> Node {
    let data = dir.join(format!("d{id}"));
    std::fs::create_dir(&data).unwrap();
    let mut toml = format!(
        "self_id = {id}\ndata_dirs = [{:?}]\ns3_addr = \"{s3}\"\nrpc_addr = \"{}\"\n\
         set_drive_count = 2\ndefault_parity_count = 1\nregion = \"us-east-1\"\n\
         [[credentials]]\naccess_key = \"ak\"\nsecret_key = \"sk\"\n",
        data, rpc[id]
    );
    for (id, addr) in rpc.iter().enumerate() {
        toml += &format!("[[nodes]]\nid = {id}\nrpc_addr = \"{addr}\"\ndisk_count = 1\n");
    }
    let config = dir.join(format!("{id}.toml"));
    std::fs::write(&config, toml).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_openlaked"));
    command.arg("--config").arg(config).stdout(Stdio::null());
    Node(command.env("OPENLAKE_RPC_SECRET", SECRET).spawn().unwrap())
}

#[compio::test]
async fn a_cluster_with_a_secret_only_serves_its_peers() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("outside"), b"").unwrap();
    // A node also binds rpc_addr + 1, so leave the neighbours unused.
    let ports = [(); 6].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let [a, _, b, _, s3_a, s3_b] = ports.map(|l| l.local_addr().unwrap());
    let _nodes = [(0, s3_a), (1, s3_b)].map(|(id, s3)| start_node(dir.path(), id, &[a, b], s3));

    // S3 answers only once each node has read the other's format.json.
    let deadline = Instant::now() + Duration::from_secs(60);
    for s3 in [s3_a, s3_b] {
        let get = || cyper::Client::new().get(format!("http://{s3}/")).unwrap();
        let wait = Duration::from_secs(2);
        while !matches!(timeout(wait, get().send()).await, Ok(Ok(_))) {
            assert!(Instant::now() < deadline, "{s3} is not serving");
            sleep(Duration::from_millis(100)).await;
        }
    }

    let client = cyper::Client::builder().http2_prior_knowledge().build();
    let [wrong, right] = ["Bearer cluster-secret-0124", "Bearer cluster-secret-0123"];
    for (method, route) in [
        ("POST", "/v1/rpc"),
        ("POST", "/v1/kv"),
        ("PUT", "/v1/rpc/stream-write"),
        ("POST", "/v1/rpc/stream-read"),
    ] {
        // With the secret, the empty body fails to decode instead.
        for (given, status) in [("", 401), (wrong, 401), (right, 400)] {
            let url = format!("http://{a}{route}");
            let request = client.request(method.parse().unwrap(), url).unwrap();
            let response = request.header("authorization", given).unwrap().send().await;
            assert_eq!(response.unwrap().status(), status, "{route} {given:?}");
        }
    }

    let secret = RpcSecret::new(SECRET).unwrap();
    let peer = RemoteBackend::new(Rc::new(PeerClient::new(a, None, Some(secret))), 0);
    peer.make_vol("vol").await.unwrap();
    for (volume, path) in [
        ("vol", "../../outside"),
        (dir.path().to_str().unwrap(), "outside"),
    ] {
        assert!(peer.read_file(volume, path).await.is_err());
        assert!(peer.write_file(volume, path, vec![0]).await.is_err());
        assert!(peer.delete(volume, path, false).await.is_err());
    }
    assert!(dir.path().join("outside").exists());
}
