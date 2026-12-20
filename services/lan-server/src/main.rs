#![forbid(unsafe_code)]
//! GamingZone Manager LAN Server Windows Service & Console Entrypoint (`lan-server`).

use std::net::SocketAddr;
use std::path::PathBuf;

use gz_database::{Database, SqliteZoneRepository, ZoneRepository};
use gz_logging::{init_logging, LogConfig};
use gz_networking::{sign_discovery_response, DiscoveryRequest, DISCOVERY_PORT};
use gz_pki::build_server_tls_config;
use lan_server::{build_router, run_scheduler, AppState, ServerConfig, ServerKeyMaterial};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/server/server.toml"));

    let config: ServerConfig = if config_path.exists() {
        let raw = std::fs::read_to_string(&config_path)?;
        toml::from_str(&raw)?
    } else {
        ServerConfig::default()
    };

    let mut log_cfg = LogConfig::new("lan-server", &config.log_dir);
    log_cfg.log_to_stderr = true;
    let _log_guard = init_logging(&log_cfg)?;

    let db_path = config.data_dir.join("gamingzone.db");
    let db = Database::open(&db_path).await?;
    let repo = SqliteZoneRepository::new(db);
    let settings = repo.get_zone_settings().await?;

    let keys_path = config.data_dir.join("server_keys.json");
    let keys =
        ServerKeyMaterial::load_or_create(&keys_path, &settings.zone_name, config.bind_lan_ip)?;
    let tls_cfg = build_server_tls_config(&keys.ca_bundle.ca_cert_pem, &keys.tls_bundle)?;
    let tls_acceptor = TlsAcceptor::from(tls_cfg);

    let state = AppState::new(
        config.clone(),
        repo,
        keys.command_signing_key()?,
        keys.admin_token_key()?,
        keys.ca_bundle.clone(),
    )
    .await?;

    tokio::spawn(run_scheduler(state.clone()));

    if config.enable_udp_discovery {
        let disc_state = state.clone();
        tokio::spawn(async move {
            run_udp_discovery(disc_state).await;
        });
    }

    let router = build_router(state.clone());

    // Bind only to the owner-selected LAN interface (and 127.0.0.1 for local owner-app).
    let lan_addr = SocketAddr::new(config.bind_lan_ip, config.port);
    let lan_listener = TcpListener::bind(lan_addr).await?;
    tracing::info!(%lan_addr, "lan-server listening (HTTPS/WSS)");

    if !config.bind_lan_ip.is_loopback() {
        let local_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            config.port,
        );
        if let Ok(local_listener) = TcpListener::bind(local_addr).await {
            let local_router = router.clone();
            let local_tls = tls_acceptor.clone();
            tokio::spawn(serve_tls(local_listener, local_tls, local_router));
        }
    }

    serve_tls(lan_listener, tls_acceptor, router).await;
    Ok(())
}

async fn serve_tls(listener: TcpListener, acceptor: TlsAcceptor, router: axum::Router) {
    use hyper::body::Incoming;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use tower::Service;

    loop {
        let Ok((stream, peer_addr)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(stream).await else {
                return;
            };
            let io = TokioIo::new(tls_stream);
            let hyper_svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(peer_addr));
                let mut r = router.clone();
                async move { r.call(req).await }
            });
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, hyper_svc)
                .await;
        });
    }
}

async fn run_udp_discovery(state: std::sync::Arc<AppState>) {
    let bind_addr = SocketAddr::new(state.config.bind_lan_ip, DISCOVERY_PORT);
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        tracing::warn!(%bind_addr, "failed to bind UDP discovery socket");
        return;
    };
    let mut buf = [0u8; 512];
    loop {
        let Ok((len, src)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let Ok(req) = serde_json::from_slice::<DiscoveryRequest>(&buf[..len]) else {
            continue;
        };
        if req.magic != "GZ_DISCOVER_V1" {
            continue;
        }
        let zone_name = state
            .repo
            .get_zone_settings()
            .await
            .map(|s| s.zone_name)
            .unwrap_or_else(|_| "GamingZone".to_owned());
        if let Ok(resp) = sign_discovery_response(
            &zone_name,
            state.config.port,
            req.nonce,
            &state.command_signing_key,
        ) {
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = sock.send_to(&bytes, src).await;
            }
        }
    }
}
