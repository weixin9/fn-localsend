//! Axum Web UI & REST/WebSocket management server.
//!
//! Designed for fnOS Unified Gateway (`gatewaySocket = "app.sock"`,
//! `gatewayPrefix = "/app/localsend"`) while also supporting root `/`
//! routing when accessed via an optional standalone management TCP port.

use crate::service::{
    ApiSnapshot, DeviceDto, PendingAction, ServiceCommand, ServiceHandle, UpdateConfigRequest,
};
use crate::storage::{discover_authorized_paths, discover_share_paths};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tokio::sync::oneshot;

const INDEX_HTML: &str = include_str!("../web/index.html");
const MAX_DIR_ENTRIES: usize = 500;

#[derive(Clone)]
pub struct WebAppState {
    pub service: ServiceHandle,
}

#[derive(Clone, Debug, Serialize)]
pub struct GatewayUserDto {
    pub via_gateway: bool,
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub is_admin: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StateResponse {
    #[serde(flatten)]
    pub snapshot: ApiSnapshot,
    pub gateway_user: GatewayUserDto,
}

#[derive(Serialize)]
struct ApiErrorBody {
    error: String,
}

#[derive(Serialize)]
struct OkBody {
    ok: bool,
}

pub fn normalize_gateway_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

pub fn build_router(service: ServiceHandle, gateway_prefix: &str) -> Router {
    let state = WebAppState { service };
    let core_routes = app_routes();
    let prefix = normalize_gateway_prefix(gateway_prefix);

    let mut router = Router::new().merge(core_routes.clone());
    if prefix != "/" {
        router = router.nest(&prefix, core_routes);
    }
    router.with_state(state)
}

fn app_routes() -> Router<WebAppState> {
    Router::new()
        .route("/", get(index_page))
        .route("/index.html", get(index_page))
        .route("/api/health", get(health_handler))
        .route("/api/state", get(state_handler))
        .route("/api/ws", get(ws_handler))
        .route("/api/discover", post(discover_handler))
        .route("/api/probe", post(probe_handler))
        .route("/api/config", post(update_config_handler))
        .route("/api/pending/answer", post(answer_pending_handler))
        .route("/api/receive/cancel", post(cancel_receive_handler))
        .route("/api/send/files", post(send_files_handler))
        .route("/api/send/text", post(send_text_handler))
        .route("/api/send/cancel", post(cancel_send_handler))
        .route("/api/paired/{fingerprint}", delete(unpair_handler))
        .route("/api/history/clear", post(clear_history_handler))
        .route("/api/fs/roots", get(fs_roots_handler))
        .route("/api/fs/list", get(fs_list_handler))
}

async fn index_page() -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-cache")],
        Html(INDEX_HTML),
    )
}

async fn health_handler() -> Json<OkBody> {
    Json(OkBody { ok: true })
}

fn extract_gateway_user(headers: &HeaderMap) -> GatewayUserDto {
    let header_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };

    let user_id = header_str("x-trim-userid");
    let username = header_str("x-trim-username");
    let is_admin = header_str("x-trim-isadmin")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let via_gateway = user_id.is_some() || username.is_some();

    GatewayUserDto {
        via_gateway,
        user_id,
        username,
        is_admin,
    }
}

async fn state_handler(
    State(state): State<WebAppState>,
    headers: HeaderMap,
) -> Json<StateResponse> {
    Json(StateResponse {
        snapshot: state.service.snapshot(),
        gateway_user: extract_gateway_user(&headers),
    })
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<WebAppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let gw_user = extract_gateway_user(&headers);
    ws.on_upgrade(move |socket| handle_ws(socket, state.service, gw_user))
}

async fn handle_ws(mut socket: WebSocket, service: ServiceHandle, gw_user: GatewayUserDto) {
    let initial = StateResponse {
        snapshot: service.snapshot(),
        gateway_user: gw_user.clone(),
    };
    if let Ok(json) = serde_json::to_string(&initial)
        && socket.send(Message::Text(json.into())).await.is_err()
    {
        return;
    }

    let mut rx = service.subscribe();
    loop {
        tokio::select! {
            pushed = rx.recv() => {
                let snap = match pushed {
                    Ok(snap) => snap,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => service.snapshot(),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                let payload = StateResponse {
                    snapshot: snap,
                    gateway_user: gw_user.clone(),
                };
                if let Ok(json) = serde_json::to_string(&payload)
                    && socket.send(Message::Text(json.into())).await.is_err()
                {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiErrorBody { error: msg.into() })).into_response()
}

fn json_ok() -> Response {
    Json(OkBody { ok: true }).into_response()
}

async fn discover_handler(State(state): State<WebAppState>) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::TriggerDiscover { reply: tx })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

#[derive(Deserialize)]
struct ProbeBody {
    host: String,
    #[serde(default)]
    port: Option<u16>,
}

async fn probe_handler(
    State(state): State<WebAppState>,
    Json(body): Json<ProbeBody>,
) -> Response {
    let (tx, rx) = oneshot::channel();
    let port = body.port.unwrap_or(53317);
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::ProbeDevice {
            host: body.host,
            port,
            reply: tx,
        })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(device)) => Json::<DeviceDto>(device).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

async fn update_config_handler(
    State(state): State<WebAppState>,
    Json(req): Json<UpdateConfigRequest>,
) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::UpdateConfig { req, reply: tx })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

#[derive(Deserialize)]
struct AnswerPendingBody {
    session_id: String,
    action: PendingAction,
}

async fn answer_pending_handler(
    State(state): State<WebAppState>,
    Json(body): Json<AnswerPendingBody>,
) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::AnswerPending {
            session_id: body.session_id,
            action: body.action,
            reply: tx,
        })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

async fn cancel_receive_handler(State(state): State<WebAppState>) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::CancelReceive { reply: tx })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

#[derive(Deserialize)]
struct SendFilesBody {
    fingerprint: String,
    paths: Vec<String>,
    #[serde(default)]
    pin: Option<String>,
}

async fn send_files_handler(
    State(state): State<WebAppState>,
    Json(body): Json<SendFilesBody>,
) -> Response {
    let mut validated_paths = Vec::with_capacity(body.paths.len());
    for raw in &body.paths {
        let pb = PathBuf::from(raw);
        if is_forbidden_system_path(&pb) {
            return json_err(StatusCode::FORBIDDEN, format!("禁止访问系统敏感路径: {raw}"));
        }
        validated_paths.push(pb);
    }

    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::SendFiles {
            fingerprint: body.fingerprint,
            paths: validated_paths,
            pin: body.pin,
            reply: tx,
        })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

#[derive(Deserialize)]
struct SendTextBody {
    fingerprint: String,
    text: String,
    #[serde(default)]
    pin: Option<String>,
}

async fn send_text_handler(
    State(state): State<WebAppState>,
    Json(body): Json<SendTextBody>,
) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::SendText {
            fingerprint: body.fingerprint,
            text: body.text,
            pin: body.pin,
            reply: tx,
        })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

async fn cancel_send_handler(State(state): State<WebAppState>) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::CancelSend { reply: tx })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(())) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

async fn unpair_handler(
    State(state): State<WebAppState>,
    AxumPath(fingerprint): AxumPath<String>,
) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::UnpairDevice {
            fingerprint,
            reply: tx,
        })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    match rx.await {
        Ok(Ok(_)) => json_ok(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "服务未响应"),
    }
}

async fn clear_history_handler(State(state): State<WebAppState>) -> Response {
    let (tx, rx) = oneshot::channel();
    if let Err(e) = state
        .service
        .send_cmd(ServiceCommand::ClearHistory { reply: tx })
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let _ = rx.await;
    json_ok()
}

#[derive(Clone, Debug, Serialize)]
struct FsRootDto {
    label: String,
    path: String,
    kind: &'static str,
}

fn folder_basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn push_unique_root(
    roots: &mut Vec<FsRootDto>,
    seen_canon: &mut Vec<PathBuf>,
    label: String,
    path: PathBuf,
    kind: &'static str,
) {
    if !path.is_dir() {
        return;
    }
    let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if seen_canon.contains(&canon) {
        return;
    }
    seen_canon.push(canon);
    roots.push(FsRootDto {
        label,
        path: path.to_string_lossy().into_owned(),
        kind,
    });
}

async fn fs_roots_handler(State(state): State<WebAppState>) -> Json<Vec<FsRootDto>> {
    let snap = state.service.snapshot();
    let mut roots = Vec::new();
    let mut seen_canon = Vec::new();

    // 1. Default receive destination
    push_unique_root(
        &mut roots,
        &mut seen_canon,
        "接收目录".to_string(),
        PathBuf::from(&snap.self_info.destination),
        "dest",
    );

    // 2. App-declared data-share paths (`TRIM_DATA_SHARE_PATHS` & `/var/apps/localsend/share/*`)
    for share in discover_share_paths() {
        let name = folder_basename(&share);
        push_unique_root(
            &mut roots,
            &mut seen_canon,
            format!("共享: {name}"),
            share,
            "share",
        );
    }

    // 3. User-authorized directories granted in fnOS App Center (`TRIM_DATA_ACCESSIBLE_PATHS`)
    for auth_dir in discover_authorized_paths() {
        let name = folder_basename(&auth_dir);
        push_unique_root(
            &mut roots,
            &mut seen_canon,
            format!("授权: {name}"),
            auth_dir,
            "authorized",
        );
    }

    // 4. Readable fnOS storage volumes (/vol1 .. /vol16) when accessible to this app user
    for vol_idx in 1..=16 {
        let vol = PathBuf::from(format!("/vol{vol_idx}"));
        if vol.is_dir() && std::fs::read_dir(&vol).is_ok() {
            push_unique_root(
                &mut roots,
                &mut seen_canon,
                format!("存储空间 {vol_idx}"),
                vol,
                "volume",
            );
        }
    }

    for extra in ["/mnt", "/media"] {
        let p = PathBuf::from(extra);
        if p.is_dir() && std::fs::read_dir(&p).is_ok() {
            push_unique_root(&mut roots, &mut seen_canon, extra.to_string(), p, "mount");
        }
    }

    if roots.is_empty()
        && let Ok(cwd) = std::env::current_dir()
    {
        push_unique_root(&mut roots, &mut seen_canon, "当前目录".to_string(), cwd, "mount");
    }

    Json(roots)
}

#[derive(Deserialize)]
struct FsListQuery {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    show_hidden: bool,
    #[serde(default)]
    remember: Option<bool>,
}

#[derive(Serialize)]
struct FsEntryDto {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
    modified: Option<u64>,
}

#[derive(Serialize)]
struct FsListResponse {
    current: String,
    parent: Option<String>,
    entries: Vec<FsEntryDto>,
    truncated: bool,
}

async fn fs_list_handler(
    State(state): State<WebAppState>,
    Query(query): Query<FsListQuery>,
) -> Response {
    let snap = state.service.snapshot();
    let target = query
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if let Some(last) = snap.self_info.last_browse_dir.as_deref() {
                let pb = PathBuf::from(last);
                if pb.is_dir() && !is_forbidden_system_path(&pb) && std::fs::read_dir(&pb).is_ok() {
                    return pb;
                }
            }
            PathBuf::from(snap.self_info.destination)
        });

    if is_forbidden_system_path(&target) {
        return json_err(StatusCode::FORBIDDEN, "禁止浏览系统敏感目录");
    }

    let read_dir = match std::fs::read_dir(&target) {
        Ok(rd) => rd,
        Err(err) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "无法读取目录 {} ({err})。若这是飞牛 NAS 其他共享目录，请先在应用中心「LocalSend -> 设置」中为本应用授予该文件夹访问权限",
                    target.display()
                ),
            );
        }
    };

    let current_str = target.to_string_lossy().into_owned();
    if query.remember.unwrap_or(true)
        && snap.self_info.last_browse_dir.as_deref() != Some(current_str.as_str())
    {
        let _ = state
            .service
            .send_cmd(ServiceCommand::SetLastBrowseDir {
                path: current_str.clone(),
            })
            .await;
    }

    let mut entries = Vec::new();
    for item in read_dir.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        if !query.show_hidden && name.starts_with('.') {
            continue;
        }
        let item_path = item.path();
        if is_forbidden_system_path(&item_path) {
            continue;
        }
        let Ok(meta) = item.metadata() else {
            continue;
        };
        if !(meta.is_dir() || meta.is_file()) {
            continue;
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        entries.push(FsEntryDto {
            name,
            path: item_path.to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            size: if meta.is_file() { meta.len() } else { 0 },
            modified,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let truncated = entries.len() > MAX_DIR_ENTRIES;
    if truncated {
        entries.truncate(MAX_DIR_ENTRIES);
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && *p != target && !is_forbidden_system_path(p))
        .map(|p| p.to_string_lossy().into_owned());

    Json(FsListResponse {
        current: current_str,
        parent,
        entries,
        truncated,
    })
    .into_response()
}

fn is_forbidden_system_path(path: &Path) -> bool {
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/proc",
        "/sys",
        "/dev",
        "/etc",
        "/boot",
        "/root",
        "/run",
        "/var/run",
        "/usr",
        "/sbin",
        "/bin",
        "/lib",
        "/lib64",
    ];
    let normalized = path.to_string_lossy().replace('\\', "/");
    FORBIDDEN_PREFIXES.iter().any(|prefix| {
        normalized == *prefix || normalized.starts_with(&format!("{prefix}/"))
    })
}

#[cfg(test)]
mod tests {
    use super::{is_forbidden_system_path, normalize_gateway_prefix};
    use std::path::Path;

    #[test]
    fn normalizes_gateway_prefixes() {
        assert_eq!(normalize_gateway_prefix("/app/localsend/"), "/app/localsend");
        assert_eq!(normalize_gateway_prefix("app/localsend"), "/app/localsend");
        assert_eq!(normalize_gateway_prefix("/"), "/");
        assert_eq!(normalize_gateway_prefix(""), "/");
    }

    #[test]
    fn guards_sensitive_unix_paths() {
        assert!(is_forbidden_system_path(Path::new("/etc/passwd")));
        assert!(is_forbidden_system_path(Path::new("/proc/self/environ")));
        assert!(!is_forbidden_system_path(Path::new(
            "/var/apps/localsend/share/LocalSend"
        )));
        assert!(!is_forbidden_system_path(Path::new("/vol1/1000/Downloads")));
    }

    #[tokio::test]
    async fn serves_both_root_and_fnos_unified_gateway_prefix() {
        use crate::service::{RuntimeMeta, ServiceCommand, start_service};
        use crate::storage::{AppConfig, AutoAcceptMode};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        let base = std::env::temp_dir().join(format!("localsend-fnos-web-{}", uuid::Uuid::new_v4()));
        let cfg_dir = base.join("etc");
        let data_dir = base.join("var");
        let dest_dir = base.join("share");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&dest_dir).unwrap();

        // Pick an ephemeral free port so parallel tests never conflict with 53317
        let probe_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let init_cfg = AppConfig {
            alias: "测试飞牛NAS".to_string(),
            port: probe_port,
            destination: dest_dir,
            auto_accept: AutoAcceptMode::All,
            pin: None,
            save_messages_as_file: false,
            admin_port: None,
            last_browse_dir: None,
        };
        init_cfg.save(&cfg_dir).unwrap();

        let svc = start_service(RuntimeMeta {
            config_dir: cfg_dir,
            data_dir,
            gateway_prefix: "/app/localsend".to_string(),
            socket_path: None,
        })
        .await
        .unwrap();

        let router = super::build_router(svc.clone(), "/app/localsend");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = localsend::reqwest::Client::new();

        // 1. Unified Gateway prefixed index & API with X-Trim-* headers
        let html_res = client
            .get(format!("http://{addr}/app/localsend"))
            .send()
            .await
            .unwrap();
        assert_eq!(html_res.status(), 200);
        assert!(html_res.text().await.unwrap().contains("LocalSend"));

        let state_res = client
            .get(format!("http://{addr}/app/localsend/api/state"))
            .header("X-Trim-Username", "fnadmin")
            .header("X-Trim-Userid", "1000")
            .send()
            .await
            .unwrap();
        assert_eq!(state_res.status(), 200);
        let body: serde_json::Value = state_res.json().await.unwrap();
        assert_eq!(body["self_info"]["alias"], "测试飞牛NAS");
        assert_eq!(body["gateway_user"]["via_gateway"], true);
        assert_eq!(body["gateway_user"]["username"], "fnadmin");

        // 2. Root fallback routes (when prefix is stripped or standalone port used)
        let root_health = client
            .get(format!("http://{addr}/api/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(root_health.status(), 200);

        // 3. Listing a directory persists `last_browse_dir` server-side
        let sub_dir = base.join("share").join("remembered");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let encoded_path: String = sub_dir
            .to_string_lossy()
            .bytes()
            .flat_map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    vec![b as char]
                } else {
                    format!("%{b:02X}").chars().collect()
                }
            })
            .collect();
        let list_res = client
            .get(format!(
                "http://{addr}/app/localsend/api/fs/list?path={encoded_path}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(list_res.status(), 200);

        // Subsequent call without `path` restores `last_browse_dir`
        let restored_res = client
            .get(format!("http://{addr}/app/localsend/api/fs/list"))
            .send()
            .await
            .unwrap();
        assert_eq!(restored_res.status(), 200);
        let restored_body: serde_json::Value = restored_res.json().await.unwrap();
        assert_eq!(
            restored_body["current"].as_str(),
            Some(sub_dir.to_string_lossy().as_ref())
        );

        let (tx, rx) = oneshot::channel();
        svc.send_cmd(ServiceCommand::Shutdown { reply: tx })
            .await
            .unwrap();
        let _ = rx.await;
        server_task.abort();
        let _ = std::fs::remove_dir_all(base);
    }
}
