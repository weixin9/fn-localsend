//! `localsend-fnos`: LocalSend daemon & Unified Gateway Web UI for fnOS (飞牛 NAS).
//!
//! Architecture:
//! 1. Protocol Plane: `localsend` core v2 HTTPS/mTLS server + IPv4/IPv6 UDP multicast
//!    discovery (default TCP/UDP port 53317).
//! 2. Management Plane: fnOS Unified Gateway Unix Domain Socket (`${TRIM_APPDEST}/app.sock`)
//!    + optional standalone TCP management port (`--admin-bind` or `admin_port`).

mod service;
mod storage;
mod web;

use anyhow::Context;
use axum::Router;
use clap::Parser;
use service::{RuntimeMeta, ServiceCommand, ServiceHandle, start_service};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(name = "localsend-fnos", version, about = "LocalSend daemon for fnOS")]
struct Args {
    /// Unix Domain Socket path for fnOS Unified Gateway (e.g. `${TRIM_APPDEST}/app.sock`).
    #[arg(long, env = "LOCALSEND_FNOS_SOCKET")]
    socket: Option<PathBuf>,

    /// Optional standalone HTTP bind address for Web UI management (e.g. `127.0.0.1:18080`).
    #[arg(long, env = "LOCALSEND_FNOS_ADMIN_BIND")]
    admin_bind: Option<SocketAddr>,

    /// fnOS Unified Gateway URL prefix.
    #[arg(long, env = "LOCALSEND_FNOS_GATEWAY_PREFIX", default_value = "/app/localsend")]
    gateway_prefix: String,

    /// Configuration directory (`config.json`). Defaults to `TRIM_PKGETC` or `./fnos-data/etc`.
    #[arg(long, env = "LOCALSEND_FNOS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Persistent runtime data directory (`identity.pem`, `paired-v2.json`, `history.json`).
    /// Defaults to `TRIM_PKGVAR` or `./fnos-data/var`.
    #[arg(long, env = "LOCALSEND_FNOS_DATA_DIR")]
    data_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(false)
        .init();

    let args = Args::parse();

    let config_dir = args
        .config_dir
        .or_else(|| non_empty_path_env("TRIM_PKGETC"))
        .unwrap_or_else(|| PathBuf::from("./fnos-data/etc"));

    let data_dir = args
        .data_dir
        .or_else(|| non_empty_path_env("TRIM_PKGVAR"))
        .unwrap_or_else(|| PathBuf::from("./fnos-data/var"));

    let socket_path = args.socket.or_else(|| {
        non_empty_path_env("TRIM_APPDEST").map(|dest| dest.join("app.sock"))
    });

    let gateway_prefix = web::normalize_gateway_prefix(&args.gateway_prefix);

    tracing::info!(
        "fnOS env: TRIM_DATA_SHARE_PATHS={:?}, TRIM_DATA_ACCESSIBLE_PATHS={:?}",
        std::env::var("TRIM_DATA_SHARE_PATHS").ok(),
        std::env::var("TRIM_DATA_ACCESSIBLE_PATHS").ok()
    );

    let service = start_service(RuntimeMeta {
        config_dir,
        data_dir,
        gateway_prefix: gateway_prefix.clone(),
        socket_path: socket_path.clone(),
    })
    .await?;

    let router = web::build_router(service.clone(), &gateway_prefix);
    let shutdown_token = CancellationToken::new();

    // 1. Bind fnOS Unified Gateway Unix Domain Socket when configured (Linux / Unix)
    #[cfg(unix)]
    let unix_task = if let Some(ref sock_path) = socket_path {
        Some(spawn_unix_gateway_server(
            sock_path.clone(),
            router.clone(),
            shutdown_token.clone(),
        )?)
    } else {
        None
    };

    #[cfg(not(unix))]
    if socket_path.is_some() {
        tracing::warn!("Unix Domain Socket is only supported on Unix/Linux hosts; ignoring --socket");
    }

    // 2. Bind optional standalone TCP management port (or fallback local dev port if no Unix socket)
    let fallback_tcp = if cfg!(unix) && socket_path.is_some() {
        args.admin_bind
    } else {
        Some(
            args.admin_bind
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 18080))),
        )
    };

    let fixed_tcp_task = if let Some(addr) = fallback_tcp {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("Failed to bind management HTTP port {addr}"))?;
        tracing::info!("Management Web UI listening on http://{addr}{gateway_prefix}");
        let app = router.clone();
        let token = shutdown_token.clone();
        Some(tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(token.cancelled_owned())
                .await;
        }))
    } else {
        None
    };

    // 3. Dynamic optional admin_port supervisor (from Web UI settings `config.admin_port`)
    let dynamic_tcp_task = if fallback_tcp.is_none() {
        Some(tokio::spawn(supervise_optional_admin_port(
            service.clone(),
            router,
            shutdown_token.clone(),
        )))
    } else {
        None
    };

    wait_for_shutdown_signal().await;
    tracing::info!("Shutting down localsend-fnos...");
    shutdown_token.cancel();

    let (tx, rx) = oneshot::channel();
    let _ = service.send_cmd(ServiceCommand::Shutdown { reply: tx }).await;
    let _ = rx.await;

    #[cfg(unix)]
    {
        if let Some(task) = unix_task {
            let _ = task.await;
        }
        if let Some(ref sock_path) = socket_path {
            let _ = std::fs::remove_file(sock_path);
        }
    }
    if let Some(task) = fixed_tcp_task {
        let _ = task.await;
    }
    if let Some(task) = dynamic_tcp_task {
        let _ = task.await;
    }

    Ok(())
}

fn non_empty_path_env(key: &str) -> Option<PathBuf> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(unix)]
fn spawn_unix_gateway_server(
    sock_path: PathBuf,
    router: Router,
    shutdown: CancellationToken,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Could not create socket parent dir {}", parent.display()))?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }

    let listener = tokio::net::UnixListener::bind(&sock_path)
        .with_context(|| format!("Failed to bind Unix socket {}", sock_path.display()))?;

    // Grant rw permissions so the fnOS Unified Gateway reverse proxy can connect
    // when this daemon runs under `run-as = package`.
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666))
        .with_context(|| format!("Failed to set permissions on {}", sock_path.display()))?;

    tracing::info!(
        "fnOS Unified Gateway socket listening at {}",
        sock_path.display()
    );

    Ok(tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await
        {
            tracing::error!("Unix socket server error: {err}");
        }
    }))
}

async fn supervise_optional_admin_port(
    service: ServiceHandle,
    router: Router,
    shutdown: CancellationToken,
) {
    let mut current_port: Option<u16> = None;
    let mut port_cancel: Option<CancellationToken> = None;
    let mut rx = service.subscribe();

    loop {
        let desired = service.snapshot().self_info.admin_port;
        if desired != current_port {
            if let Some(old_cancel) = port_cancel.take() {
                old_cancel.cancel();
            }
            current_port = desired;
            if let Some(port) = desired {
                let addr = SocketAddr::from(([0, 0, 0, 0], port));
                match TcpListener::bind(addr).await {
                    Ok(listener) => {
                        tracing::info!("Optional standalone Web UI listening on http://{addr}");
                        let child_token = shutdown.child_token();
                        let serve_token = child_token.clone();
                        let app = router.clone();
                        port_cancel = Some(child_token);
                        tokio::spawn(async move {
                            let _ = axum::serve(listener, app)
                                .with_graceful_shutdown(serve_token.cancelled_owned())
                                .await;
                        });
                    }
                    Err(err) => {
                        tracing::error!("Failed to bind optional admin port {port}: {err}");
                    }
                }
            }
        }

        tokio::select! {
            _ = shutdown.cancelled() => {
                if let Some(old_cancel) = port_cancel.take() {
                    old_cancel.cancel();
                }
                break;
            }
            res = rx.recv() => {
                if matches!(res, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                    break;
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
