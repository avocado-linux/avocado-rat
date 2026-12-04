use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info};

mod config;
mod network;
mod tunnel;
mod wireguard;

use config::RatConfig;
use tunnel::TunnelManager;
use wireguard::DefaultWireGuard;

#[derive(Parser)]
#[command(
    name = "avocado-rat",
    about = "Avocado Connect Remote Access Tunnel Manager"
)]
struct Cli {
    /// Path to config file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the tunnel manager daemon
    Run,
    /// Open a new WireGuard tunnel
    Open {
        /// Tunnel ID
        #[arg(long)]
        id: String,
        /// Path to JSON file with interface and peer params
        #[arg(long)]
        params: PathBuf,
        /// TTL in seconds (0 = no expiry)
        #[arg(long, default_value = "3600")]
        ttl: u64,
    },
    /// Close an active tunnel
    Close {
        /// Tunnel ID
        #[arg(long)]
        id: String,
    },
    /// Extend a tunnel's TTL
    Extend {
        /// Tunnel ID
        #[arg(long)]
        id: String,
        /// Additional seconds to add
        #[arg(long)]
        secs: u64,
    },
    /// List all active tunnels
    List,
    /// Get status of a specific tunnel
    Status {
        /// Tunnel ID
        #[arg(long)]
        id: String,
    },
}

/// Optional request fields this rat understands, reported by `capabilities`.
/// Rats older than this command answer `unknown command`. Every released rat
/// (0.1.0 on) already accepts `peer.preshared_key`.
const FEATURES: &[&str] = &["preshared_key"];

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let config_path = match &cli.config {
        Some(p) => p.clone(),
        None => RatConfig::default_path()?,
    };

    let config = RatConfig::load(&config_path)?;

    match cli.command {
        Commands::Run => run_daemon(config).await,
        Commands::Open { id, params, ttl } => {
            let params_data = std::fs::read_to_string(&params)
                .with_context(|| format!("Failed to read params file: {}", params.display()))?;
            let params_json: serde_json::Value = serde_json::from_str(&params_data)?;
            let request = json!({
                "command": "open",
                "id": id,
                "interface": params_json["interface"],
                "peer": params_json["peer"],
                "ttl_secs": ttl,
            });
            send_command(&config.socket_path, &request).await
        }
        Commands::Close { id } => {
            let request = json!({ "command": "close", "id": id });
            send_command(&config.socket_path, &request).await
        }
        Commands::Extend { id, secs } => {
            let request = json!({ "command": "extend", "id": id, "secs": secs });
            send_command(&config.socket_path, &request).await
        }
        Commands::List => {
            let request = json!({ "command": "list" });
            send_command(&config.socket_path, &request).await
        }
        Commands::Status { id } => {
            let request = json!({ "command": "status", "id": id });
            send_command(&config.socket_path, &request).await
        }
    }
}

async fn run_daemon(config: RatConfig) -> Result<()> {
    info!(socket = %config.socket_path, data_dir = %config.data_dir, "starting avocado-rat");

    // Ensure data and conf directories exist
    let conf_dir = config.conf_dir();
    std::fs::create_dir_all(&conf_dir)
        .with_context(|| format!("Failed to create conf dir: {}", conf_dir.display()))?;
    // Tunnel configs hold private keys: owner-only.
    std::fs::set_permissions(&conf_dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to restrict conf dir: {}", conf_dir.display()))?;

    let wg = DefaultWireGuard::new(conf_dir.clone());
    let mut manager = TunnelManager::new(Box::new(wg), config.timers.clone(), conf_dir);

    // Clean up orphaned tunnels from a previous run
    manager.cleanup_orphans().await;

    // Remove stale socket file
    let socket_path = &config.socket_path;
    if std::path::Path::new(socket_path).exists() {
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("Failed to bind Unix socket: {socket_path}"))?;

    info!("listening on {socket_path}");

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let result = handle_client(stream, &mut manager).await;
                if let Err(e) = result {
                    error!("client handler error: {e:#}");
                }
            }
            Err(e) => {
                error!("accept error: {e}");
            }
        }
    }
}

async fn handle_client(stream: UnixStream, manager: &mut TunnelManager) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        let request: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let resp = json!({"ok": false, "error": format!("invalid JSON: {e}")});
                let mut out = serde_json::to_string(&resp)?;
                out.push('\n');
                writer.write_all(out.as_bytes()).await?;
                continue;
            }
        };

        let response = dispatch_command(manager, &request).await;
        let mut out = serde_json::to_string(&response)?;
        out.push('\n');
        writer.write_all(out.as_bytes()).await?;
    }

    Ok(())
}

async fn dispatch_command(
    manager: &mut TunnelManager,
    request: &serde_json::Value,
) -> serde_json::Value {
    let command = request["command"].as_str().unwrap_or("");

    match command {
        "open" => {
            let id = match request["id"].as_str() {
                Some(id) => id.to_string(),
                None => return json!({"ok": false, "error": "missing 'id'"}),
            };
            let interface: wireguard::Interface =
                match serde_json::from_value(request["interface"].clone()) {
                    Ok(v) => v,
                    Err(e) => {
                        return json!({"ok": false, "error": format!("invalid interface: {e}")});
                    }
                };
            let peer: wireguard::Peer = match serde_json::from_value(request["peer"].clone()) {
                Ok(v) => v,
                Err(e) => return json!({"ok": false, "error": format!("invalid peer: {e}")}),
            };
            // The id is written into a "# ID = ..." config line: no line breaks.
            if id.is_empty() || id.contains(['\n', '\r']) {
                return json!({"ok": false, "error": "invalid 'id': empty or contains a newline"});
            }
            if let Err(e) = interface.validate() {
                return json!({"ok": false, "error": format!("invalid interface: {e}")});
            }
            if let Err(e) = peer.validate() {
                return json!({"ok": false, "error": format!("invalid peer: {e}")});
            }
            let ttl_secs = request["ttl_secs"].as_u64().unwrap_or(0);

            match manager.open_tunnel(id, interface, peer, ttl_secs).await {
                Ok(info) => json!({"ok": true, "data": info}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            }
        }
        "close" => {
            let id = match request["id"].as_str() {
                Some(id) => id,
                None => return json!({"ok": false, "error": "missing 'id'"}),
            };
            match manager.close_tunnel(id).await {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            }
        }
        "extend" => {
            let id = match request["id"].as_str() {
                Some(id) => id,
                None => return json!({"ok": false, "error": "missing 'id'"}),
            };
            let secs = match request["secs"].as_u64() {
                Some(s) => s,
                None => return json!({"ok": false, "error": "missing 'secs'"}),
            };
            match manager.extend_tunnel(id, secs).await {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            }
        }
        "list" => {
            let tunnels = manager.list_tunnels().await;
            json!({"ok": true, "data": tunnels})
        }
        "status" => {
            let id = match request["id"].as_str() {
                Some(id) => id,
                None => return json!({"ok": false, "error": "missing 'id'"}),
            };
            match manager.get_status(id).await {
                Some(info) => json!({"ok": true, "data": info}),
                None => json!({"ok": false, "error": "tunnel not found"}),
            }
        }
        "capabilities" => json!({
            "ok": true,
            "data": {
                "version": env!("CARGO_PKG_VERSION"),
                "features": FEATURES,
            }
        }),
        "find_port" => {
            let lo = request["lo"].as_u64().unwrap_or(49_152) as u16;
            let hi = request["hi"].as_u64().unwrap_or(65_535) as u16;
            match network::find_available_port(lo, hi) {
                Some(port) => json!({"ok": true, "data": {"port": port}}),
                None => json!({"ok": false, "error": "no available UDP port in range"}),
            }
        }
        _ => json!({"ok": false, "error": format!("unknown command: {command}")}),
    }
}

async fn send_command(socket_path: &str, request: &serde_json::Value) -> Result<()> {
    let stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("Failed to connect to {socket_path}. Is avocado-rat running?"))?;

    let (reader, mut writer) = stream.into_split();

    let mut payload = serde_json::to_string(request)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.shutdown().await?;

    let mut lines = BufReader::new(reader).lines();
    if let Some(line) = lines.next_line().await? {
        let response: serde_json::Value = serde_json::from_str(&line)?;
        if response["ok"].as_bool() == Some(true) {
            if let Some(data) = response.get("data") {
                println!("{}", serde_json::to_string_pretty(data)?);
            } else {
                println!("OK");
            }
        } else {
            let err = response["error"].as_str().unwrap_or("unknown error");
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use wireguard::{Interface, PacketStats, Peer, WireGuard};

    const PSK: &str = "jP8GoV6pR6m2tIM5VwBvEZ2Cj8EGr3Tpz4kH6Q9NJ1g=";

    /// Records the peer each configure() call received.
    #[derive(Clone, Default)]
    struct MockWg(Arc<Mutex<Vec<Peer>>>);

    impl WireGuard for MockWg {
        fn configure(&self, _: &str, _: &Interface, peer: &Peer) -> Result<()> {
            self.0.lock().unwrap().push(peer.clone());
            Ok(())
        }
        fn bring_up(&self, _: &str, _: &Interface) -> Result<()> {
            Ok(())
        }
        fn teardown(&self, _: &str, _: &Interface) -> Result<()> {
            Ok(())
        }
        fn interface_exists(&self, _: &str) -> bool {
            true
        }
        fn packet_stats(&self, _: &str) -> Result<PacketStats> {
            Ok(PacketStats::default())
        }
        fn latest_handshake(&self, _: &str) -> Result<u64> {
            Ok(0)
        }
        fn generate_key_pair(&self) -> Result<(String, String)> {
            unimplemented!()
        }
    }

    fn open_request(id: &str, psk: Option<&str>) -> serde_json::Value {
        let mut peer = json!({
            "allowed_ips": ["10.0.0.0/24"],
            "endpoint": "1.2.3.4",
            "endpoint_port": 51820,
            "public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
        });
        if let Some(psk) = psk {
            peer["preshared_key"] = psk.into();
        }
        json!({
            "command": "open",
            "id": id,
            "interface": {
                "id": format!("avo-{id}"),
                "address": "10.0.0.2/24",
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            },
            "peer": peer,
            "ttl_secs": 60,
        })
    }

    async fn configured_peers(wg: &MockWg, n: usize) -> Vec<Peer> {
        for _ in 0..100 {
            if wg.0.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        wg.0.lock().unwrap().clone()
    }

    fn manager(wg: &MockWg) -> TunnelManager {
        TunnelManager::new(
            Box::new(wg.clone()),
            config::TimerConfig::default(),
            std::env::temp_dir(),
        )
    }

    #[tokio::test]
    async fn open_rejects_newline_in_tunnel_id() {
        let wg = MockWg::default();
        let mut m = manager(&wg);
        for id in ["", "t1\n[Interface]\nPreUp = id", "t1\r"] {
            let mut req = open_request(id, None);
            req["interface"]["id"] = "avo0".into(); // only the tunnel id is bad
            let resp = dispatch_command(&mut m, &req).await;
            assert_eq!(resp["ok"], false, "{id:?}");
            assert!(resp["error"].as_str().unwrap().contains("'id'"), "{resp}");
        }
        assert!(wg.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn capabilities_lists_psk() {
        let wg = MockWg::default();
        let mut m = manager(&wg);
        let resp = dispatch_command(&mut m, &json!({"command": "capabilities"})).await;
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["data"]["version"], env!("CARGO_PKG_VERSION"));
        assert!(
            resp["data"]["features"]
                .as_array()
                .unwrap()
                .contains(&json!("preshared_key"))
        );
    }

    #[tokio::test]
    async fn open_without_psk_still_works() {
        let wg = MockWg::default();
        let mut m = manager(&wg);
        let resp = dispatch_command(&mut m, &open_request("a", None)).await;
        assert_eq!(resp["ok"], true, "{resp}");
        let peers = configured_peers(&wg, 1).await;
        assert!(peers[0].preshared_key.is_none());
        m.close_tunnel("a").await.unwrap();
    }

    #[tokio::test]
    async fn open_passes_psk_to_config() {
        let wg = MockWg::default();
        let mut m = manager(&wg);
        let resp = dispatch_command(&mut m, &open_request("b", Some(PSK))).await;
        assert_eq!(resp["ok"], true, "{resp}");
        let peers = configured_peers(&wg, 1).await;
        assert_eq!(peers[0].preshared_key.as_deref(), Some(PSK));
        m.close_tunnel("b").await.unwrap();
    }

    #[tokio::test]
    async fn open_rejects_bad_psk_without_echoing_it() {
        let wg = MockWg::default();
        let mut m = manager(&wg);
        let bad = "secret\nPostUp = touch /tmp/x";
        let resp = dispatch_command(&mut m, &open_request("c", Some(bad))).await;
        assert_eq!(resp["ok"], false);
        assert!(!resp.to_string().contains("secret"));
        assert!(m.list_tunnels().await.is_empty());
        assert!(wg.0.lock().unwrap().is_empty());
    }
}
