//! Core service actor coordinating `localsend` protocol v2 server, multicast/HTTP
//! discovery, incoming/outgoing transfers, and live state snapshots for the Web UI.

use crate::storage::{
    AppConfig, AutoAcceptMode, HistoryRecord, HistoryStore, Identity, PairedChannel, PairedDevices,
    TransferDirection, TransferStatus, create_safe_unique_file, discover_authorized_paths,
    discover_share_paths, unix_timestamp_secs,
};
use bytes::Bytes;
use futures_util::StreamExt;
use localsend::discovery::{
    DEFAULT_DISCOVERY_TIMEOUT, DeviceChannel, DeviceIdentity, DiscoveredDevice, DiscoveryConfig,
    DiscoveryEvent, DiscoveryHandle, HttpChannel, Outbound, StatefulDevice,
};
use localsend::http::client::ClientError;
use localsend::http::client::v2::LsHttpClientV2;
use localsend::http::dto_v2::{PrepareUploadRequestDtoV2, RegisterDtoV2};
use localsend::http::server::common::save::FileUploadTarget;
use localsend::http::server::v2::{PrepareUploadDecisionV2, ServerEventV2, SessionEndReasonV2};
use localsend::http::server::web::WebConfig;
use localsend::http::server::{ServerConfigV2, ServerHandle, start_with_port};
use localsend::model::discovery::ProtocolType;
use localsend::model::transfer::{FileContent, FileDto};
use localsend::multicast::{DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_GROUP_V6, DEFAULT_PORT};
use localsend::reqwest;
use localsend::util::error::ErrorChain;
use localsend::util::interface::{InterfaceFilter, local_interface_addresses};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;
use walkdir::WalkDir;

const MAX_MESSAGE_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingAction {
    Accept,
    AcceptAndPair,
    Decline,
}

#[derive(Clone, Debug, Serialize)]
pub struct SelfInfoDto {
    pub version: &'static str,
    pub alias: String,
    pub fingerprint: String,
    pub short_fingerprint: String,
    pub port: u16,
    pub destination: String,
    pub auto_accept: AutoAcceptMode,
    pub has_pin: bool,
    pub pin: String,
    pub save_messages_as_file: bool,
    pub admin_port: Option<u16>,
    pub server_running: bool,
    pub server_error: Option<String>,
    pub multicast_error: Option<String>,
    pub scanning: bool,
    pub gateway_prefix: String,
    pub socket_path: Option<String>,
    pub share_paths: Vec<String>,
    pub authorized_paths: Vec<String>,
    pub last_browse_dir: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceDto {
    pub fingerprint: String,
    pub short_fingerprint: String,
    pub alias: String,
    pub device_model: Option<String>,
    pub device_type: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub paired: bool,
    pub online: bool,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingFileDto {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingReceiveDto {
    pub session_id: String,
    pub alias: String,
    pub host: String,
    pub fingerprint: String,
    pub verified: bool,
    pub total_bytes: u64,
    pub file_count: usize,
    pub files: Vec<PendingFileDto>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActiveTransferDto {
    pub session_id: Option<String>,
    pub alias: String,
    pub host: String,
    pub total_bytes: u64,
    pub done_bytes: u64,
    pub speed_bps: u64,
    pub total_files: usize,
    pub done_files: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiSnapshot {
    pub self_info: SelfInfoDto,
    /// Only currently online devices (stale/offline peers are pruned on rescan or failed dial).
    pub devices: Vec<DeviceDto>,
    /// All trusted paired devices (both online and offline) for management in Settings.
    pub paired_devices: Vec<DeviceDto>,
    pub pending_receive: Option<PendingReceiveDto>,
    pub active_receive: Option<ActiveTransferDto>,
    pub active_send: Option<ActiveTransferDto>,
    pub history: Vec<HistoryRecord>,
    pub last_notice: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateConfigRequest {
    pub alias: String,
    pub port: u16,
    pub destination: String,
    pub auto_accept: AutoAcceptMode,
    pub pin: Option<String>,
    #[serde(default)]
    pub save_messages_as_file: bool,
    #[serde(default)]
    pub admin_port: Option<u16>,
}

pub enum ServiceCommand {
    TriggerDiscover {
        reply: oneshot::Sender<Result<(), String>>,
    },
    ProbeDevice {
        host: String,
        port: u16,
        reply: oneshot::Sender<Result<DeviceDto, String>>,
    },
    UpdateConfig {
        req: UpdateConfigRequest,
        reply: oneshot::Sender<Result<(), String>>,
    },
    AnswerPending {
        session_id: String,
        action: PendingAction,
        reply: oneshot::Sender<Result<(), String>>,
    },
    CancelReceive {
        reply: oneshot::Sender<Result<(), String>>,
    },
    SendFiles {
        fingerprint: String,
        paths: Vec<PathBuf>,
        pin: Option<String>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    SendText {
        fingerprint: String,
        text: String,
        pin: Option<String>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    CancelSend {
        reply: oneshot::Sender<Result<(), String>>,
    },
    UnpairDevice {
        fingerprint: String,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    ClearHistory {
        reply: oneshot::Sender<()>,
    },
    SetLastBrowseDir {
        path: String,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct ServiceHandle {
    cmd_tx: mpsc::Sender<ServiceCommand>,
    snapshot_rx: watch::Receiver<ApiSnapshot>,
    events_tx: broadcast::Sender<ApiSnapshot>,
}

impl ServiceHandle {
    pub fn snapshot(&self) -> ApiSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ApiSnapshot> {
        self.events_tx.subscribe()
    }

    pub async fn send_cmd(&self, cmd: ServiceCommand) -> Result<(), String> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| "Service has stopped".to_string())
    }
}

enum InternalEvent {
    Server(ServerEventV2),
    Discovery(DiscoveryEvent),
    ScanPeerAlive {
        device: StatefulDevice,
    },
    DiscoveryFinished,
    ReceiveFileDone {
        session_id: String,
        file_id: String,
        saved_path: Option<PathBuf>,
        result: Result<(), String>,
    },
    SendDialed {
        fingerprint: String,
        channel: DeviceChannel,
        result: Result<(), String>,
    },
    SendSessionStarted {
        session_id: String,
        accepted_bytes: u64,
        accepted_files: usize,
    },
    SendFileDone,
    SendFinished {
        success: bool,
        cancelled: bool,
        detail: Option<String>,
    },
}

#[derive(Clone)]
struct SenderTarget {
    host: String,
    port: u16,
    protocol: ProtocolType,
    fingerprint: String,
}

struct PendingReceiveState {
    session_id: String,
    alias: String,
    sender: SenderTarget,
    verified: bool,
    files: HashMap<String, FileDto>,
    decision_tx: oneshot::Sender<PrepareUploadDecisionV2>,
}

struct ReceiveSessionState {
    session_id: String,
    alias: String,
    sender: SenderTarget,
    destination: PathBuf,
    files: HashMap<String, FileDto>,
    total_bytes: u64,
    finished_files: usize,
    failed_files: usize,
    finalized_bytes: u64,
    in_progress: HashMap<String, Arc<AtomicU64>>,
    speed: SpeedMeter,
    ended: Option<SessionEndReasonV2>,
}

impl ReceiveSessionState {
    fn new(
        session_id: String,
        alias: String,
        sender: SenderTarget,
        destination: PathBuf,
        files: HashMap<String, FileDto>,
    ) -> Self {
        let total_bytes = files.values().map(|f| f.size).sum();
        Self {
            session_id,
            alias,
            sender,
            destination,
            files,
            total_bytes,
            finished_files: 0,
            failed_files: 0,
            finalized_bytes: 0,
            in_progress: HashMap::new(),
            speed: SpeedMeter::new(),
            ended: None,
        }
    }

    fn done_bytes(&self) -> u64 {
        self.finalized_bytes
            + self
                .in_progress
                .values()
                .map(|p| p.load(Ordering::Relaxed))
                .sum::<u64>()
    }
}

#[derive(Clone)]
struct SendCancel {
    token: CancellationToken,
    by_peer: Arc<AtomicBool>,
}

impl SendCancel {
    fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            by_peer: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct SendSessionState {
    session_id: Option<String>,
    alias: String,
    host: String,
    file_names: Vec<String>,
    total_files: usize,
    done_files: usize,
    total_bytes: u64,
    sent_bytes: Arc<AtomicU64>,
    is_message: bool,
    message_text: Option<String>,
    cancel: SendCancel,
    speed: SpeedMeter,
}

struct SpeedMeter {
    last_bytes: u64,
    last_time: Instant,
    ema: f64,
}

impl SpeedMeter {
    fn new() -> Self {
        Self {
            last_bytes: 0,
            last_time: Instant::now(),
            ema: 0.0,
        }
    }

    fn sample(&mut self, bytes_now: u64) -> u64 {
        let now = Instant::now();
        let dt = now.duration_since(self.last_time).as_secs_f64();
        if dt >= 0.15 {
            let inst = bytes_now.saturating_sub(self.last_bytes) as f64 / dt;
            self.ema = if self.ema == 0.0 {
                inst
            } else {
                self.ema * 0.65 + inst * 0.35
            };
            self.last_bytes = bytes_now;
            self.last_time = now;
        }
        self.ema.max(0.0) as u64
    }

    fn current(&self) -> u64 {
        self.ema.max(0.0) as u64
    }
}

struct RunningNetwork {
    server: Option<Arc<ServerHandle>>,
    server_stop_tx: Option<oneshot::Sender<()>>,
    server_error: Option<String>,
    discovery: Arc<DiscoveryHandle>,
    discovery_stop_tx: Option<oneshot::Sender<()>>,
}

impl RunningNetwork {
    async fn stop(&mut self) {
        if let Some(tx) = self.server_stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.discovery_stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), server.wait_stopped()).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.discovery.wait_stopped()).await;
    }
}

pub struct RuntimeMeta {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub gateway_prefix: String,
    pub socket_path: Option<PathBuf>,
}

struct LivePeer {
    dto: DeviceDto,
    last_seen: Instant,
}

pub async fn start_service(meta: RuntimeMeta) -> anyhow::Result<ServiceHandle> {
    let config = AppConfig::load_or_init(&meta.config_dir, &meta.data_dir)?;
    let identity = Arc::new(Identity::load_or_generate(
        &meta.data_dir,
        config.alias.clone(),
        config.port,
    )?);
    let paired = PairedDevices::load(&meta.data_dir)?;
    let history = HistoryStore::load(&meta.data_dir);

    let (cmd_tx, cmd_rx) = mpsc::channel::<ServiceCommand>(64);
    let (internal_tx, internal_rx) = mpsc::channel::<InternalEvent>(128);

    let network = spawn_network(&identity, config.pin.clone(), &internal_tx).await;

    let mut actor = ServiceActor {
        meta,
        config,
        identity,
        paired,
        history,
        network,
        online_devices: BTreeMap::new(),
        scanning: false,
        scan_started_at: None,
        pending: None,
        receive: None,
        send: None,
        uploads: TaskTracker::new(),
        last_notice: None,
        internal_tx,
        snapshot_tx: None,
        events_tx: None,
    };

    let initial_snapshot = actor.build_snapshot();
    let (snapshot_tx, snapshot_rx) = watch::channel(initial_snapshot);
    let (events_tx, _) = broadcast::channel(64);
    actor.snapshot_tx = Some(snapshot_tx);
    actor.events_tx = Some(events_tx.clone());

    actor.trigger_staged_discovery();

    tokio::spawn(actor.run(cmd_rx, internal_rx));

    Ok(ServiceHandle {
        cmd_tx,
        snapshot_rx,
        events_tx,
    })
}

async fn spawn_network(
    identity: &Arc<Identity>,
    pin: Option<String>,
    internal_tx: &mpsc::Sender<InternalEvent>,
) -> RunningNetwork {
    let (server_tx, mut server_rx) = mpsc::channel::<ServerEventV2>(32);
    let (server_stop_tx, server_stop_rx) = oneshot::channel::<()>();

    let tx_srv = internal_tx.clone();
    tokio::spawn(async move {
        while let Some(ev) = server_rx.recv().await {
            if tx_srv.send(InternalEvent::Server(ev)).await.is_err() {
                break;
            }
        }
    });

    let (server, server_stop_opt, server_error) = match start_with_port(
        identity.port,
        Some(identity.tls_config()),
        identity.client_info(),
        None,
        Some(ServerConfigV2 {
            pin,
            verify_checksums: true,
            event_tx: server_tx,
        }),
        WebConfig::default(),
        server_stop_rx,
    )
    .await
    {
        Ok(handle) => {
            tracing::info!("LocalSend v2 HTTPS server listening on port {}", identity.port);
            (Some(Arc::new(handle)), Some(server_stop_tx), None)
        }
        Err(err) => {
            let msg = format!("协议端口 {} 启动失败: {err:#}", identity.port);
            tracing::error!("{msg}");
            (None, None, Some(msg))
        }
    };

    let (discovery_tx, mut discovery_rx) = mpsc::channel::<DiscoveryEvent>(64);
    let (discovery_stop_tx, discovery_stop_rx) = oneshot::channel::<()>();

    let tx_disc = internal_tx.clone();
    tokio::spawn(async move {
        while let Some(ev) = discovery_rx.recv().await {
            if tx_disc.send(InternalEvent::Discovery(ev)).await.is_err() {
                break;
            }
        }
    });

    let discovery = Arc::new(
        localsend::discovery::start(
            DiscoveryConfig {
                group: DEFAULT_MULTICAST_GROUP,
                group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
                port: DEFAULT_PORT,
                interface_filter: InterfaceFilter::default(),
                device: identity.multicast_device(),
                identity: DeviceIdentity {
                    cert_pem: identity.cert_pem.clone(),
                    private_key_pem: identity.key_pem.clone(),
                },
                timeout: DEFAULT_DISCOVERY_TIMEOUT,
                event_tx: Some(discovery_tx),
            },
            discovery_stop_rx,
        )
        .await,
    );

    if server.is_none() {
        discovery.set_answer_announcements(false);
    }
    if let Some(err) = discovery.multicast_error() {
        tracing::warn!("Multicast unavailable: {err:#}");
    }

    RunningNetwork {
        server,
        server_stop_tx: server_stop_opt,
        server_error,
        discovery,
        discovery_stop_tx: Some(discovery_stop_tx),
    }
}

struct ServiceActor {
    meta: RuntimeMeta,
    config: AppConfig,
    identity: Arc<Identity>,
    paired: PairedDevices,
    history: HistoryStore,
    network: RunningNetwork,
    online_devices: BTreeMap<String, LivePeer>,
    scanning: bool,
    scan_started_at: Option<Instant>,
    pending: Option<PendingReceiveState>,
    receive: Option<ReceiveSessionState>,
    send: Option<SendSessionState>,
    uploads: TaskTracker,
    last_notice: Option<String>,
    internal_tx: mpsc::Sender<InternalEvent>,
    snapshot_tx: Option<watch::Sender<ApiSnapshot>>,
    events_tx: Option<broadcast::Sender<ApiSnapshot>>,
}

impl ServiceActor {
    async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<ServiceCommand>,
        mut internal_rx: mpsc::Receiver<InternalEvent>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_millis(300));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                Some(cmd) = cmd_rx.recv() => {
                    if self.handle_command(cmd).await {
                        break;
                    }
                    self.publish_snapshot();
                }
                Some(ev) = internal_rx.recv() => {
                    self.handle_internal_event(ev);
                    self.publish_snapshot();
                }
                _ = tick.tick() => {
                    let mut active = false;
                    if let Some(rx) = &mut self.receive {
                        let done = rx.done_bytes();
                        rx.speed.sample(done);
                        active = true;
                    }
                    if let Some(tx) = &mut self.send {
                        let done = tx.sent_bytes.load(Ordering::Relaxed);
                        tx.speed.sample(done);
                        active = true;
                    }
                    if active {
                        self.publish_snapshot();
                    }
                }
            }
        }
    }

    async fn handle_command(&mut self, cmd: ServiceCommand) -> bool {
        match cmd {
            ServiceCommand::TriggerDiscover { reply } => {
                self.trigger_staged_discovery();
                let _ = reply.send(Ok(()));
            }
            ServiceCommand::ProbeDevice { host, port, reply } => {
                let host = host.trim().to_string();
                if host.is_empty() {
                    let _ = reply.send(Err("请输入有效的 IP 地址或主机名".to_string()));
                    return false;
                }
                let port = if port == 0 { DEFAULT_PORT } else { port };
                let discovery = self.network.discovery.clone();
                let paired_flag = |fp: &str, paired: &PairedDevices| paired.contains(fp);
                let res = match discovery.discover(&host, port, ProtocolType::Https).await {
                    Ok(Some(dev)) => Ok(dev),
                    Ok(None) => Err("目标地址是当前飞牛 NAS 自身".to_string()),
                    Err(_) => match discovery.discover(&host, port, ProtocolType::Http).await {
                        Ok(Some(dev)) => Ok(dev),
                        Ok(None) => Err("目标地址是当前飞牛 NAS 自身".to_string()),
                        Err(err) => Err(format!("无法连接到 {host}:{port}: {err}")),
                    },
                };
                let dto_res = res.map(|stored| {
                    let is_paired = paired_flag(&stored.device.fingerprint, &self.paired);
                    if is_paired {
                        let _ = self.paired.update(
                            &stored.device.fingerprint,
                            &stored.device.alias,
                            PairedChannel::channels_of(&stored),
                        );
                    }
                    let dto = stateful_to_dto(&stored, is_paired);
                    self.mark_peer_online(dto.clone());
                    dto
                });
                let _ = reply.send(dto_res);
            }
            ServiceCommand::UpdateConfig { req, reply } => {
                let result = self.apply_config_update(req).await;
                let _ = reply.send(result);
            }
            ServiceCommand::AnswerPending {
                session_id,
                action,
                reply,
            } => {
                let result = self.answer_pending(&session_id, action);
                let _ = reply.send(result);
            }
            ServiceCommand::CancelReceive { reply } => {
                let result = self.cancel_active_receive();
                let _ = reply.send(result);
            }
            ServiceCommand::SendFiles {
                fingerprint,
                paths,
                pin,
                reply,
            } => {
                let result = self.start_send_files(&fingerprint, paths, pin).await;
                let _ = reply.send(result);
            }
            ServiceCommand::SendText {
                fingerprint,
                text,
                pin,
                reply,
            } => {
                let result = self.start_send_text(&fingerprint, text, pin).await;
                let _ = reply.send(result);
            }
            ServiceCommand::CancelSend { reply } => {
                let result = self.cancel_active_send();
                let _ = reply.send(result);
            }
            ServiceCommand::UnpairDevice { fingerprint, reply } => {
                let res = self
                    .paired
                    .remove(&fingerprint)
                    .map_err(|e| format!("移除配对设备失败: {e:#}"));
                let _ = reply.send(res);
            }
            ServiceCommand::ClearHistory { reply } => {
                self.history.clear();
                let _ = reply.send(());
            }
            ServiceCommand::SetLastBrowseDir { path } => {
                let trimmed = path.trim();
                if !trimmed.is_empty() && self.config.last_browse_dir.as_deref() != Some(trimmed) {
                    self.config.last_browse_dir = Some(trimmed.to_string());
                    if let Err(err) = self.config.save(&self.meta.config_dir) {
                        tracing::warn!("Could not persist last_browse_dir: {err:#}");
                    }
                }
            }
            ServiceCommand::Shutdown { reply } => {
                self.network.stop().await;
                let _ = reply.send(());
                return true;
            }
        }
        false
    }

    async fn apply_config_update(&mut self, req: UpdateConfigRequest) -> Result<(), String> {
        let dest_trimmed = req.destination.trim();
        if dest_trimmed.is_empty() {
            return Err("接收目录不能为空".to_string());
        }
        let dest_path = PathBuf::from(dest_trimmed);
        std::fs::create_dir_all(&dest_path)
            .map_err(|err| format!("无法创建或访问目录 {}: {err}", dest_path.display()))?;

        // Verify write access right away so the user gets immediate feedback on fnOS ACL issues.
        let probe_file = dest_path.join(format!(".localsend_write_test_{}", Uuid::new_v4()));
        match std::fs::File::create(&probe_file) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe_file);
            }
            Err(err) => {
                return Err(format!(
                    "应用无权写入目录 {} ({err})，请在飞牛应用中心「应用设置」中授权该文件夹权限，或使用应用自带共享目录",
                    dest_path.display()
                ));
            }
        }

        let mut new_cfg = AppConfig {
            alias: req.alias,
            port: req.port,
            destination: dest_path,
            auto_accept: req.auto_accept,
            pin: req.pin,
            save_messages_as_file: req.save_messages_as_file,
            admin_port: req.admin_port,
            last_browse_dir: self.config.last_browse_dir.clone(),
        };
        new_cfg.normalize();

        let need_network_restart = new_cfg.alias != self.config.alias
            || new_cfg.port != self.config.port
            || new_cfg.pin != self.config.pin
            || self.network.server.is_none();

        new_cfg
            .save(&self.meta.config_dir)
            .map_err(|err| format!("保存配置失败: {err:#}"))?;
        self.config = new_cfg;

        if need_network_restart {
            if self.receive.is_some() || self.send.is_some() {
                self.last_notice =
                    Some("配置已保存，因别名/端口/PIN 变更已重启协议服务".to_string());
            }
            self.pending = None;
            self.receive = None;
            self.network.stop().await;

            let updated_identity = Identity {
                alias: self.config.alias.clone(),
                port: self.config.port,
                cert_pem: self.identity.cert_pem.clone(),
                key_pem: self.identity.key_pem.clone(),
                fingerprint: self.identity.fingerprint.clone(),
            };
            self.identity = Arc::new(updated_identity);
            self.network =
                spawn_network(&self.identity, self.config.pin.clone(), &self.internal_tx).await;
            self.trigger_staged_discovery();
        } else {
            self.last_notice = Some("设置已保存并立即生效".to_string());
        }

        Ok(())
    }

    fn mark_peer_online(&mut self, mut dto: DeviceDto) {
        if dto.fingerprint == self.identity.fingerprint {
            return;
        }
        dto.online = true;
        dto.paired = self.paired.contains(&dto.fingerprint);
        self.online_devices.insert(
            dto.fingerprint.clone(),
            LivePeer {
                dto,
                last_seen: Instant::now(),
            },
        );
    }

    fn mark_inbound_dto_online(&mut self, host: String, info: &RegisterDtoV2, verified: bool) {
        if info.fingerprint == self.identity.fingerprint {
            return;
        }
        let device_type = match &info.device_type {
            Some(localsend::model::discovery::DeviceType::Mobile) => "mobile",
            Some(localsend::model::discovery::DeviceType::Desktop) => "desktop",
            Some(localsend::model::discovery::DeviceType::Web) => "web",
            Some(localsend::model::discovery::DeviceType::Headless) => "headless",
            Some(localsend::model::discovery::DeviceType::Server) => "server",
            None => "desktop",
        }
        .to_string();

        self.mark_peer_online(DeviceDto {
            fingerprint: info.fingerprint.clone(),
            short_fingerprint: short_fp(&info.fingerprint),
            alias: sanitize_single_line(&info.alias),
            device_model: info.device_model.as_deref().map(sanitize_single_line),
            device_type,
            host,
            port: info.port,
            protocol: info.protocol.as_str().to_string(),
            paired: self.paired.contains(&info.fingerprint),
            online: true,
            verified,
        });
    }

    fn collect_probe_channels(&self) -> Vec<HttpChannel> {
        let mut channels = Vec::new();
        let mut push_unique = |ch: HttpChannel| {
            if !channels.contains(&ch) {
                channels.push(ch);
            }
        };

        for peer in self.online_devices.values() {
            let proto = if peer.dto.protocol.eq_ignore_ascii_case("http") {
                ProtocolType::Http
            } else {
                ProtocolType::Https
            };
            push_unique(HttpChannel {
                host: peer.dto.host.clone(),
                port: peer.dto.port,
                protocol: proto,
            });
        }
        for ch in self.paired.known_http_channels() {
            push_unique(ch);
        }
        for stored in self.network.discovery.devices() {
            for ch in stored.get_ranked_channels() {
                if let Some(http) = ch.http() {
                    push_unique(http.clone());
                }
            }
        }
        channels
    }

    fn prune_stale_devices(&mut self, started: Instant) {
        let mut protected = HashSet::new();
        if let Some(rx) = &self.receive {
            protected.insert(rx.sender.fingerprint.clone());
        }
        if let Some(pending) = &self.pending {
            protected.insert(pending.sender.fingerprint.clone());
        }
        self.online_devices
            .retain(|fp, peer| peer.last_seen >= started || protected.contains(fp));
    }

    fn trigger_staged_discovery(&mut self) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.scan_started_at = Some(Instant::now());

        let discovery = self.network.discovery.clone();
        let probe_channels = self.collect_probe_channels();
        let port = self.identity.port;
        let tx = self.internal_tx.clone();
        let interface_ips =
            local_interface_addresses(&InterfaceFilter::default()).unwrap_or_default();

        tokio::spawn(async move {
            // 1. Simultaneously announce via multicast and actively re-probe all known/online peers.
            let announce_fut = discovery.announce();
            let probe_fut = async {
                if let Ok(found) = discovery.discover_known_http_channels(probe_channels).await {
                    for dev in found {
                        let _ = tx.send(InternalEvent::ScanPeerAlive { device: dev }).await;
                    }
                }
            };
            tokio::join!(announce_fut, probe_fut);

            // 2. Give multicast peers a short window to respond to our HTTP server.
            tokio::time::sleep(Duration::from_millis(800)).await;

            // 3. Always run a subnet scan on manual/staged refresh so newly opened devices
            //    are discovered even on Wi-Fi networks that filter multicast traffic.
            let mut scan_tasks = Vec::new();
            for ip in interface_ips {
                let d = discovery.clone();
                scan_tasks.push(async move { d.scan_subnet(ip, port, ProtocolType::Https).await });
            }
            for found in futures_util::future::join_all(scan_tasks)
                .await
                .into_iter()
                .flatten()
            {
                for dev in found {
                    let _ = tx.send(InternalEvent::ScanPeerAlive { device: dev }).await;
                }
            }

            let _ = tx.send(InternalEvent::DiscoveryFinished).await;
        });
    }

    fn handle_internal_event(&mut self, ev: InternalEvent) {
        match ev {
            InternalEvent::DiscoveryFinished => {
                self.scanning = false;
                if let Some(started) = self.scan_started_at.take() {
                    let before = self.online_devices.len();
                    self.prune_stale_devices(started);
                    let removed = before.saturating_sub(self.online_devices.len());
                    let now_count = self.online_devices.len();
                    if removed > 0 {
                        self.last_notice = Some(format!(
                            "扫描完成：当前 {now_count} 台设备在线，已移除 {removed} 台离线设备"
                        ));
                    } else {
                        self.last_notice = Some(format!("扫描完成：当前 {now_count} 台设备在线"));
                    }
                }
            }
            InternalEvent::ScanPeerAlive { device } => {
                let fp = device.device.fingerprint.clone();
                let is_paired = self.paired.contains(&fp);
                if is_paired {
                    let _ = self.paired.update(
                        &fp,
                        &sanitize_single_line(&device.device.alias),
                        PairedChannel::channels_of(&device),
                    );
                }
                let dto = stateful_to_dto(&device, is_paired);
                self.mark_peer_online(dto);
            }
            InternalEvent::Discovery(disc_ev) => match disc_ev {
                DiscoveryEvent::Discovered { device } | DiscoveryEvent::Updated { device } => {
                    let fp = device.fingerprint.clone();
                    if let Some(stored) = self.network.discovery.device_by_fingerprint(&fp) {
                        let is_paired = self.paired.contains(&fp);
                        if is_paired {
                            let _ = self.paired.update(
                                &fp,
                                &sanitize_single_line(&stored.device.alias),
                                PairedChannel::channels_of(&stored),
                            );
                        }
                        let best_failed = stored
                            .get_best_channel()
                            .and_then(|ch| stored.channels.get(ch))
                            .is_some_and(|st| {
                                matches!(st.outbound, Outbound::Failed(_)) && st.inbound.is_none()
                            });
                        if best_failed {
                            self.online_devices.remove(&fp);
                        } else {
                            let dto = stateful_to_dto(&stored, is_paired);
                            self.mark_peer_online(dto);
                        }
                    }
                }
                DiscoveryEvent::Unreachable { device, error } => {
                    tracing::debug!("Unreachable peer {}: {error}", device.alias);
                    self.online_devices.remove(&device.fingerprint);
                }
                DiscoveryEvent::MulticastFailed => {
                    self.last_notice = Some("组播监听异常中断，仍可通过子网扫描与直连收发".to_string());
                }
            },
            InternalEvent::Server(srv_ev) => self.handle_server_event(srv_ev),
            InternalEvent::ReceiveFileDone {
                session_id,
                file_id,
                saved_path,
                result,
            } => self.handle_receive_file_done(session_id, file_id, saved_path, result),
            InternalEvent::SendDialed {
                fingerprint,
                channel,
                result,
            } => {
                if result.is_err() {
                    self.online_devices.remove(&fingerprint);
                }
                self.network
                    .discovery
                    .report_outbound(&fingerprint, channel, result);
                if self.paired.contains(&fingerprint)
                    && let Some(stored) = self.network.discovery.device_by_fingerprint(&fingerprint)
                {
                    let _ = self.paired.update(
                        &fingerprint,
                        &sanitize_single_line(&stored.device.alias),
                        PairedChannel::channels_of(&stored),
                    );
                }
            }
            InternalEvent::SendSessionStarted {
                session_id,
                accepted_bytes,
                accepted_files,
            } => {
                if let Some(send) = &mut self.send {
                    send.session_id = Some(session_id);
                    send.total_bytes = accepted_bytes;
                    send.total_files = accepted_files;
                }
            }
            InternalEvent::SendFileDone => {
                if let Some(send) = &mut self.send {
                    send.done_files += 1;
                }
            }
            InternalEvent::SendFinished {
                success,
                cancelled,
                detail,
            } => {
                if let Some(send) = self.send.take() {
                    let bytes = send.sent_bytes.load(Ordering::Relaxed);
                    let status = if send.is_message && success {
                        TransferStatus::Message
                    } else if success {
                        TransferStatus::Completed
                    } else if cancelled {
                        TransferStatus::Cancelled
                    } else {
                        TransferStatus::Failed
                    };
                    self.last_notice = Some(match (&status, &detail) {
                        (TransferStatus::Completed, _) => {
                            format!("已成功向 {} 发送 {} 个文件", send.alias, send.done_files)
                        }
                        (TransferStatus::Message, _) => {
                            format!("已向 {} 发送文本消息", send.alias)
                        }
                        (_, Some(msg)) => format!("发送至 {} 未完成: {msg}", send.alias),
                        _ => format!("发送至 {} 已取消或失败", send.alias),
                    });
                    self.history.push(HistoryRecord {
                        id: Uuid::new_v4().to_string(),
                        timestamp: unix_timestamp_secs(),
                        direction: TransferDirection::Send,
                        status,
                        peer_alias: send.alias,
                        peer_host: send.host,
                        file_count: send.file_names.len(),
                        file_names: send.file_names,
                        total_bytes: if success { send.total_bytes } else { bytes },
                        message: send.message_text,
                        save_dir: None,
                        detail,
                    });
                }
            }
        }
    }

    fn handle_server_event(&mut self, event: ServerEventV2) {
        match event {
            ServerEventV2::Register { ip, info } => {
                self.mark_inbound_dto_online(ip.to_string(), &info, true);
                self.observe_peer_inbound(ip.to_string(), info);
            }
            ServerEventV2::PrepareUpload {
                session_id,
                ip,
                info,
                sender_fingerprint,
                files,
                decision_tx,
            } => {
                if decision_tx.is_closed() {
                    return;
                }
                let verified = sender_fingerprint.is_some();
                if verified {
                    self.mark_inbound_dto_online(ip.to_string(), &info, true);
                    self.observe_peer_inbound(ip.to_string(), info.clone());
                }

                let alias = sanitize_single_line(&info.alias);
                let host_str = ip.to_string();

                if let Some(message_text) = extract_short_message(&files) {
                    let _ = decision_tx.send(PrepareUploadDecisionV2::Accept(HashSet::new()));
                    let mut saved_dir = None;
                    if self.config.save_messages_as_file
                        && let Ok(path) = create_safe_unique_file(
                            &self.config.destination,
                            &format!("message-{}.txt", unix_timestamp_secs()),
                        )
                    {
                        let _ = std::fs::write(&path, message_text.as_bytes());
                        saved_dir = Some(self.config.destination.to_string_lossy().into_owned());
                    }

                    self.last_notice = Some(format!("收到来自 {alias} 的文本消息"));
                    self.history.push(HistoryRecord {
                        id: Uuid::new_v4().to_string(),
                        timestamp: unix_timestamp_secs(),
                        direction: TransferDirection::Receive,
                        status: TransferStatus::Message,
                        peer_alias: alias,
                        peer_host: host_str,
                        file_count: 1,
                        file_names: vec!["文本消息".to_string()],
                        total_bytes: message_text.len() as u64,
                        message: Some(message_text.to_string()),
                        save_dir: saved_dir,
                        detail: None,
                    });
                    return;
                }

                let sender = SenderTarget {
                    host: host_str,
                    port: info.port,
                    protocol: info.protocol,
                    fingerprint: sender_fingerprint.unwrap_or_else(|| info.fingerprint.clone()),
                };

                let should_auto_accept = match self.config.auto_accept {
                    AutoAcceptMode::All => true,
                    AutoAcceptMode::PairedOnly => {
                        verified && self.paired.contains(&sender.fingerprint)
                    }
                    AutoAcceptMode::Off => false,
                };

                if should_auto_accept {
                    let ids: HashSet<String> = files.keys().cloned().collect();
                    if decision_tx
                        .send(PrepareUploadDecisionV2::Accept(ids))
                        .is_ok()
                    {
                        self.last_notice =
                            Some(format!("正在接收来自 {alias} 的 {} 个文件…", files.len()));
                        self.receive = Some(ReceiveSessionState::new(
                            session_id,
                            alias,
                            sender,
                            self.config.destination.clone(),
                            files,
                        ));
                    }
                } else {
                    self.last_notice =
                        Some(format!("{alias} 请求发送 {} 个文件，等待确认", files.len()));
                    self.pending = Some(PendingReceiveState {
                        session_id,
                        alias,
                        sender,
                        verified,
                        files,
                        decision_tx,
                    });
                }
            }
            ServerEventV2::FileUpload {
                session_id,
                file_id,
                file,
                target_tx,
            } => {
                let Some(session) = self
                    .receive
                    .as_mut()
                    .filter(|s| s.session_id == session_id)
                else {
                    return;
                };

                let path = match create_safe_unique_file(&session.destination, &file.file_name) {
                    Ok(p) => p,
                    Err(err) => {
                        let msg = format!(
                            "无法在 {} 创建文件: {err}",
                            session.destination.display()
                        );
                        self.handle_receive_file_done(session_id, file_id, None, Err(msg));
                        return;
                    }
                };

                let progress = Arc::new(AtomicU64::new(0));
                session
                    .in_progress
                    .insert(file_id.clone(), progress.clone());

                let tx = self.internal_tx.clone();
                self.uploads.spawn(async move {
                    let saved = path.clone();
                    let result = receive_file_into(path, progress, target_tx).await;
                    let _ = tx
                        .send(InternalEvent::ReceiveFileDone {
                            session_id,
                            file_id,
                            saved_path: Some(saved),
                            result,
                        })
                        .await;
                });
            }
            ServerEventV2::SessionEnd {
                session_id,
                reason,
            } => {
                if let Some(session) = self
                    .receive
                    .as_mut()
                    .filter(|s| s.session_id == session_id)
                {
                    session.ended = Some(reason);
                    self.finish_receive_if_done();
                }
            }
            ServerEventV2::PrepareUploadAborted { session_id } => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.session_id == session_id)
                {
                    let aborted = self.pending.take().unwrap();
                    self.last_notice = Some(format!("{} 已取消发送请求", aborted.alias));
                }
            }
            ServerEventV2::CancelReceived { ip, session_id } => {
                if let Some(send) = &self.send
                    && send.session_id.as_deref() == Some(session_id.as_str())
                    && send.host == ip.to_string()
                {
                    send.cancel.by_peer.store(true, Ordering::Relaxed);
                    send.cancel.token.cancel();
                }
            }
            ServerEventV2::ListenerFailed { error } => {
                self.network.server_error = Some(format!("协议监听异常停止: {error}"));
                self.last_notice = self.network.server_error.clone();
            }
        }
    }

    fn handle_receive_file_done(
        &mut self,
        session_id: String,
        file_id: String,
        _saved_path: Option<PathBuf>,
        result: Result<(), String>,
    ) {
        let Some(session) = self
            .receive
            .as_mut()
            .filter(|s| s.session_id == session_id)
        else {
            return;
        };
        session.in_progress.remove(&file_id);
        match result {
            Ok(()) => {
                session.finished_files += 1;
                session.finalized_bytes += session
                    .files
                    .get(&file_id)
                    .map(|f| f.size)
                    .unwrap_or(0);
            }
            Err(err) => {
                session.failed_files += 1;
                tracing::warn!("File receive failed in session {session_id}: {err}");
            }
        }
        self.finish_receive_if_done();
    }

    fn finish_receive_if_done(&mut self) {
        let ready = self
            .receive
            .as_ref()
            .is_some_and(|s| s.ended.is_some() && s.in_progress.is_empty());
        if !ready {
            return;
        }
        let session = self.receive.take().unwrap();
        let file_names: Vec<String> = session
            .files
            .values()
            .map(|f| sanitize_single_line(&f.file_name))
            .collect();
        let reason = session.ended.unwrap();
        let (status, detail) = match reason {
            SessionEndReasonV2::Finished if session.failed_files == 0 => {
                self.last_notice = Some(format!(
                    "已接收来自 {} 的 {} 个文件，保存至 {}",
                    session.alias,
                    session.finished_files,
                    session.destination.display()
                ));
                (TransferStatus::Completed, None)
            }
            SessionEndReasonV2::Finished => {
                let msg = format!(
                    "成功 {} 个，失败 {} 个",
                    session.finished_files, session.failed_files
                );
                self.last_notice = Some(format!("接收来自 {} 部分完成 ({msg})", session.alias));
                (TransferStatus::Partial, Some(msg))
            }
            SessionEndReasonV2::Cancelled => {
                self.last_notice = Some(format!("{} 取消了传输", session.alias));
                (
                    TransferStatus::Cancelled,
                    Some(format!(
                        "已完成 {}/{} 个文件",
                        session.finished_files,
                        session.files.len()
                    )),
                )
            }
        };

        self.history.push(HistoryRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: unix_timestamp_secs(),
            direction: TransferDirection::Receive,
            status,
            peer_alias: session.alias,
            peer_host: session.sender.host,
            file_count: file_names.len(),
            file_names,
            total_bytes: session.finalized_bytes,
            message: None,
            save_dir: Some(session.destination.to_string_lossy().into_owned()),
            detail,
        });
    }

    fn answer_pending(&mut self, session_id: &str, action: PendingAction) -> Result<(), String> {
        let Some(pending) = self.pending.take() else {
            return Err("当前没有待处理的接收请求".to_string());
        };
        if pending.session_id != session_id {
            self.pending = Some(pending);
            return Err("接收请求已过期或已变更".to_string());
        }

        match action {
            PendingAction::Decline => {
                let _ = pending.decision_tx.send(PrepareUploadDecisionV2::Decline);
                let file_names: Vec<String> = pending
                    .files
                    .values()
                    .map(|f| sanitize_single_line(&f.file_name))
                    .collect();
                self.last_notice = Some(format!("已拒绝来自 {} 的发送请求", pending.alias));
                self.history.push(HistoryRecord {
                    id: Uuid::new_v4().to_string(),
                    timestamp: unix_timestamp_secs(),
                    direction: TransferDirection::Receive,
                    status: TransferStatus::Declined,
                    peer_alias: pending.alias,
                    peer_host: pending.sender.host,
                    file_count: file_names.len(),
                    file_names,
                    total_bytes: pending.files.values().map(|f| f.size).sum(),
                    message: None,
                    save_dir: None,
                    detail: None,
                });
                Ok(())
            }
            PendingAction::Accept | PendingAction::AcceptAndPair => {
                if action == PendingAction::AcceptAndPair && pending.verified {
                    let channels = self
                        .network
                        .discovery
                        .device_by_fingerprint(&pending.sender.fingerprint)
                        .map(|d| PairedChannel::channels_of(&d))
                        .unwrap_or_else(|| {
                            vec![PairedChannel {
                                host: pending.sender.host.clone(),
                                port: pending.sender.port,
                                protocol: pending.sender.protocol,
                            }]
                        });
                    let _ = self.paired.insert(
                        pending.sender.fingerprint.clone(),
                        pending.alias.clone(),
                        channels,
                    );
                }

                let ids: HashSet<String> = pending.files.keys().cloned().collect();
                if pending
                    .decision_tx
                    .send(PrepareUploadDecisionV2::Accept(ids))
                    .is_err()
                {
                    return Err("发送方连接已断开".to_string());
                }

                self.receive = Some(ReceiveSessionState::new(
                    pending.session_id,
                    pending.alias,
                    pending.sender,
                    self.config.destination.clone(),
                    pending.files,
                ));
                Ok(())
            }
        }
    }

    fn cancel_active_receive(&mut self) -> Result<(), String> {
        let Some(session) = self.receive.take() else {
            return Err("当前没有正在进行的接收任务".to_string());
        };

        if let Some(server) = self.network.server.clone() {
            let identity = self.identity.clone();
            let sender = session.sender.clone();
            let session_id = session.session_id.clone();
            tokio::spawn(async move {
                server.cancel_v2_session(&session_id).await;
                let expected_fp = match sender.protocol {
                    ProtocolType::Https => Some(sender.fingerprint.clone()),
                    ProtocolType::Http => None,
                };
                if let Ok(client) = LsHttpClientV2::try_new(
                    &identity.key_pem,
                    &identity.cert_pem,
                    expected_fp,
                    Some(Duration::from_secs(5)),
                ) {
                    let _ = client
                        .cancel(sender.protocol, &sender.host, sender.port, &session_id)
                        .await;
                }
            });
        }

        let file_names: Vec<String> = session
            .files
            .values()
            .map(|f| sanitize_single_line(&f.file_name))
            .collect();
        self.last_notice = Some(format!("已取消来自 {} 的接收任务", session.alias));
        self.history.push(HistoryRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: unix_timestamp_secs(),
            direction: TransferDirection::Receive,
            status: TransferStatus::Cancelled,
            peer_alias: session.alias,
            peer_host: session.sender.host,
            file_count: file_names.len(),
            file_names,
            total_bytes: session.finalized_bytes,
            message: None,
            save_dir: Some(session.destination.to_string_lossy().into_owned()),
            detail: Some("接收方主动取消".to_string()),
        });
        Ok(())
    }

    async fn resolve_target_device(&self, fingerprint: &str) -> Result<StatefulDevice, String> {
        if let Some(dev) = self.network.discovery.device_by_fingerprint(fingerprint) {
            return Ok(dev);
        }
        // If paired but not yet confirmed in this run, probe its saved channels!
        let channels: Vec<HttpChannel> = self
            .paired
            .iter()
            .find(|(fp, _)| fp.as_str() == fingerprint)
            .map(|(_, d)| d.channels.iter().map(PairedChannel::http_channel).collect())
            .unwrap_or_default();

        if !channels.is_empty() {
            let _ = self
                .network
                .discovery
                .discover_known_http_channels(channels)
                .await;
            if let Some(dev) = self.network.discovery.device_by_fingerprint(fingerprint) {
                return Ok(dev);
            }
        }
        Err("目标设备当前不在线，请先在目标设备打开 LocalSend 并点击刷新扫描".to_string())
    }

    async fn start_send_files(
        &mut self,
        fingerprint: &str,
        paths: Vec<PathBuf>,
        pin: Option<String>,
    ) -> Result<(), String> {
        if self.send.is_some() {
            return Err("已有正在进行的发送任务，请等待完成或先取消".to_string());
        }
        if paths.is_empty() {
            return Err("请至少选择一个文件或文件夹".to_string());
        }

        let device = self.resolve_target_device(fingerprint).await?;
        let host = dialable_host(&device)?;

        let (files, sources, total_bytes) = collect_outgoing_files(&paths)?;
        if files.is_empty() {
            return Err("所选目录中没有可发送的普通文件".to_string());
        }

        let file_names: Vec<String> = files.values().map(|f| f.file_name.clone()).collect();
        let total_files = files.len();
        let alias = sanitize_single_line(&device.device.alias);
        let sent_bytes = Arc::new(AtomicU64::new(0));
        let cancel = SendCancel::new();

        self.send = Some(SendSessionState {
            session_id: None,
            alias: alias.clone(),
            host,
            file_names,
            total_files,
            done_files: 0,
            total_bytes,
            sent_bytes: sent_bytes.clone(),
            is_message: false,
            message_text: None,
            cancel: cancel.clone(),
            speed: SpeedMeter::new(),
        });

        let identity = self.identity.clone();
        let tx = self.internal_tx.clone();
        let clean_pin = pin.map(|p| p.trim().to_string()).filter(|p| !p.is_empty());
        tokio::spawn(async move {
            run_outgoing_transfer(identity, device, files, sources, clean_pin, sent_bytes, cancel, tx)
                .await;
        });

        Ok(())
    }

    async fn start_send_text(
        &mut self,
        fingerprint: &str,
        text: String,
        pin: Option<String>,
    ) -> Result<(), String> {
        if self.send.is_some() {
            return Err("已有正在进行的发送任务，请等待完成或先取消".to_string());
        }
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("发送的文本内容不能为空".to_string());
        }

        let device = self.resolve_target_device(fingerprint).await?;
        let host = dialable_host(&device)?;

        let bytes = Bytes::from(text.clone().into_bytes());
        let id = Uuid::new_v4().to_string();
        let size = bytes.len() as u64;
        let is_short = bytes.len() <= MAX_MESSAGE_BYTES;
        let preview = is_short.then(|| text.clone());

        let file = FileDto {
            id: id.clone(),
            file_name: format!("message-{}.txt", unix_timestamp_secs()),
            size,
            file_type: "text/plain".to_string(),
            sha256: None,
            preview,
            metadata: None,
        };

        let files = HashMap::from([(id.clone(), file)]);
        let sources = HashMap::from([(id, OutgoingSource::Bytes(bytes))]);
        let alias = sanitize_single_line(&device.device.alias);
        let sent_bytes = Arc::new(AtomicU64::new(0));
        let cancel = SendCancel::new();

        self.send = Some(SendSessionState {
            session_id: None,
            alias,
            host,
            file_names: vec!["文本消息".to_string()],
            total_files: 1,
            done_files: 0,
            total_bytes: size,
            sent_bytes: sent_bytes.clone(),
            is_message: is_short,
            message_text: Some(text),
            cancel: cancel.clone(),
            speed: SpeedMeter::new(),
        });

        let identity = self.identity.clone();
        let tx = self.internal_tx.clone();
        let clean_pin = pin.map(|p| p.trim().to_string()).filter(|p| !p.is_empty());
        tokio::spawn(async move {
            run_outgoing_transfer(identity, device, files, sources, clean_pin, sent_bytes, cancel, tx)
                .await;
        });

        Ok(())
    }

    fn cancel_active_send(&mut self) -> Result<(), String> {
        let Some(send) = &self.send else {
            return Err("当前没有正在进行的发送任务".to_string());
        };
        send.cancel.token.cancel();
        Ok(())
    }

    fn observe_peer_inbound(&self, host: String, info: RegisterDtoV2) {
        if info.fingerprint == self.identity.fingerprint {
            return;
        }
        let dev = DiscoveredDevice {
            alias: info.alias,
            version: info.version,
            device_model: info.device_model,
            device_type: info.device_type,
            fingerprint: info.fingerprint,
            channel: DeviceChannel::Http(HttpChannel {
                host,
                port: info.port,
                protocol: info.protocol,
            }),
            download: info.download,
        };
        let discovery = self.network.discovery.clone();
        tokio::spawn(async move {
            discovery.observe_inbound(dev).await;
        });
    }

    fn publish_snapshot(&self) {
        let snap = self.build_snapshot();
        if let Some(tx) = &self.snapshot_tx {
            let _ = tx.send(snap.clone());
        }
        if let Some(tx) = &self.events_tx {
            let _ = tx.send(snap);
        }
    }

    fn build_snapshot(&self) -> ApiSnapshot {
        // Send-target list: ONLY currently online peers (stale/offline devices are pruned).
        let mut devices: Vec<DeviceDto> = self
            .online_devices
            .values()
            .map(|peer| {
                let mut dto = peer.dto.clone();
                dto.online = true;
                dto.paired = self.paired.contains(&dto.fingerprint);
                dto
            })
            .collect();
        devices.sort_by(|a, b| {
            b.paired
                .cmp(&a.paired)
                .then_with(|| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()))
        });

        // Trusted paired devices list for Settings (includes offline ones so users can unpair).
        let mut paired_devices: Vec<DeviceDto> = self
            .paired
            .iter()
            .map(|(fp, paired_dev)| {
                if let Some(live) = self.online_devices.get(fp) {
                    let mut dto = live.dto.clone();
                    dto.paired = true;
                    dto.online = true;
                    dto
                } else {
                    let (host, port, protocol) = paired_dev
                        .channels
                        .first()
                        .map(|c| (c.host.clone(), c.port, c.protocol.as_str().to_string()))
                        .unwrap_or_else(|| {
                            ("离线".to_string(), DEFAULT_PORT, "https".to_string())
                        });
                    DeviceDto {
                        fingerprint: fp.clone(),
                        short_fingerprint: short_fp(fp),
                        alias: paired_dev.alias.clone(),
                        device_model: None,
                        device_type: "desktop".to_string(),
                        host,
                        port,
                        protocol,
                        paired: true,
                        online: false,
                        verified: true,
                    }
                }
            })
            .collect();
        paired_devices.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()))
        });

        let pending_receive = self.pending.as_ref().map(|p| {
            let mut files: Vec<PendingFileDto> = p
                .files
                .values()
                .map(|f| PendingFileDto {
                    id: f.id.clone(),
                    file_name: sanitize_single_line(&f.file_name),
                    size: f.size,
                    file_type: f.file_type.clone(),
                })
                .collect();
            files.sort_by_key(|a| std::cmp::Reverse(a.size));
            let total_bytes = files.iter().map(|f| f.size).sum();
            let file_count = files.len();
            PendingReceiveDto {
                session_id: p.session_id.clone(),
                alias: p.alias.clone(),
                host: p.sender.host.clone(),
                fingerprint: p.sender.fingerprint.clone(),
                verified: p.verified,
                total_bytes,
                file_count,
                files,
            }
        });

        let active_receive = self.receive.as_ref().map(|r| ActiveTransferDto {
            session_id: Some(r.session_id.clone()),
            alias: r.alias.clone(),
            host: r.sender.host.clone(),
            total_bytes: r.total_bytes,
            done_bytes: r.done_bytes(),
            speed_bps: r.speed.current(),
            total_files: r.files.len(),
            done_files: r.finished_files,
        });

        let active_send = self.send.as_ref().map(|s| ActiveTransferDto {
            session_id: s.session_id.clone(),
            alias: s.alias.clone(),
            host: s.host.clone(),
            total_bytes: s.total_bytes,
            done_bytes: s.sent_bytes.load(Ordering::Relaxed),
            speed_bps: s.speed.current(),
            total_files: s.total_files,
            done_files: s.done_files,
        });

        let share_paths = discover_share_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        let authorized_paths = discover_authorized_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        let self_info = SelfInfoDto {
            version: env!("CARGO_PKG_VERSION"),
            alias: self.config.alias.clone(),
            fingerprint: self.identity.fingerprint.clone(),
            short_fingerprint: short_fp(&self.identity.fingerprint),
            port: self.config.port,
            destination: self.config.destination.to_string_lossy().into_owned(),
            auto_accept: self.config.auto_accept,
            has_pin: self.config.pin.is_some(),
            pin: self.config.pin.clone().unwrap_or_default(),
            save_messages_as_file: self.config.save_messages_as_file,
            admin_port: self.config.admin_port,
            server_running: self.network.server.is_some() && self.network.server_error.is_none(),
            server_error: self.network.server_error.clone(),
            multicast_error: self
                .network
                .discovery
                .multicast_error()
                .map(|e| format!("{e:#}")),
            scanning: self.scanning,
            gateway_prefix: self.meta.gateway_prefix.clone(),
            socket_path: self
                .meta
                .socket_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            share_paths,
            authorized_paths,
            last_browse_dir: self.config.last_browse_dir.clone(),
        };

        ApiSnapshot {
            self_info,
            devices,
            paired_devices,
            pending_receive,
            active_receive,
            active_send,
            history: self.history.entries().to_vec(),
            last_notice: self.last_notice.clone(),
        }
    }
}

fn short_fp(fp: &str) -> String {
    let clean: String = fp.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() >= 8 {
        format!("#{}", &clean[clean.len() - 4..])
    } else {
        fp.to_string()
    }
}

fn sanitize_single_line(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn extract_short_message(files: &HashMap<String, FileDto>) -> Option<&str> {
    if files.len() != 1 {
        return None;
    }
    let file = files.values().next()?;
    if file.file_type != "text" && !file.file_type.starts_with("text/") {
        return None;
    }
    if file.size > MAX_MESSAGE_BYTES as u64 {
        return None;
    }
    file.preview
        .as_deref()
        .filter(|p| !p.is_empty() && p.len() <= MAX_MESSAGE_BYTES)
}

fn stateful_to_dto(stored: &StatefulDevice, paired: bool) -> DeviceDto {
    let (host, port, protocol) = stored
        .get_best_channel()
        .and_then(|c| c.http().cloned())
        .map(|http| (http.host, http.port, http.protocol.as_str().to_string()))
        .unwrap_or_else(|| ("未知地址".to_string(), DEFAULT_PORT, "https".to_string()));

    let device_type = match &stored.device.device_type {
        Some(localsend::model::discovery::DeviceType::Mobile) => "mobile",
        Some(localsend::model::discovery::DeviceType::Desktop) => "desktop",
        Some(localsend::model::discovery::DeviceType::Web) => "web",
        Some(localsend::model::discovery::DeviceType::Headless) => "headless",
        Some(localsend::model::discovery::DeviceType::Server) => "server",
        None => "desktop",
    }
    .to_string();

    DeviceDto {
        fingerprint: stored.device.fingerprint.clone(),
        short_fingerprint: short_fp(&stored.device.fingerprint),
        alias: sanitize_single_line(&stored.device.alias),
        device_model: stored
            .device
            .device_model
            .as_deref()
            .map(sanitize_single_line),
        device_type,
        host,
        port,
        protocol,
        paired,
        online: true,
        verified: stored.verified,
    }
}

fn dialable_host(device: &StatefulDevice) -> Result<String, String> {
    device
        .get_best_channel()
        .and_then(|c| c.http())
        .map(|http| http.host.clone())
        .ok_or_else(|| "目标设备没有可用的 HTTP 连接地址".to_string())
}

async fn receive_file_into(
    path: PathBuf,
    progress: Arc<AtomicU64>,
    target_tx: oneshot::Sender<FileUploadTarget>,
) -> Result<(), String> {
    let (progress_tx, mut progress_rx) = mpsc::channel::<u64>(16);
    let (result_tx, result_rx) = oneshot::channel::<Result<(), String>>();
    let _ = target_tx.send(FileUploadTarget::Path {
        path: path.clone(),
        result_tx,
        progress_tx: Some(progress_tx),
    });

    let (result, ()) = tokio::join!(result_rx, async {
        while let Some(written) = progress_rx.recv().await {
            progress.store(written, Ordering::Relaxed);
        }
    });

    let result = result.unwrap_or_else(|_| Err("Upload aborted".to_string()));
    if result.is_err() {
        let _ = tokio::fs::remove_file(&path).await;
    }
    result
}

enum OutgoingSource {
    Path(PathBuf),
    Bytes(Bytes),
}

type OutgoingBatch = (
    HashMap<String, FileDto>,
    HashMap<String, OutgoingSource>,
    u64,
);

fn collect_outgoing_files(selected: &[PathBuf]) -> Result<OutgoingBatch, String> {
    let mut files = HashMap::new();
    let mut sources = HashMap::new();
    let mut total_bytes = 0u64;

    for root in selected {
        let meta = root
            .metadata()
            .map_err(|e| format!("无法读取 {}: {e}", root.display()))?;

        if meta.is_file() {
            let file_name = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unnamed".to_string());
            insert_outgoing_file(root, file_name, meta.len(), &mut files, &mut sources);
            total_bytes = total_bytes.saturating_add(meta.len());
        } else if meta.is_dir() {
            let root_name = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .or_else(|| {
                    root.canonicalize()
                        .ok()?
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                })
                .ok_or_else(|| format!("目录名无效: {}", root.display()))?;

            for entry in WalkDir::new(root).min_depth(1).sort_by_file_name() {
                let entry = entry.map_err(|e| format!("遍历目录出错: {e}"))?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let entry_meta = entry
                    .metadata()
                    .map_err(|e| format!("读取文件元数据失败: {e}"))?;
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?;
                let v2_name = std::iter::once(root_name.clone())
                    .chain(rel.components().filter_map(|c| match c {
                        Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
                        _ => None,
                    }))
                    .collect::<Vec<_>>()
                    .join("/");
                insert_outgoing_file(
                    entry.path(),
                    v2_name,
                    entry_meta.len(),
                    &mut files,
                    &mut sources,
                );
                total_bytes = total_bytes.saturating_add(entry_meta.len());
            }
        }
    }

    Ok((files, sources, total_bytes))
}

fn insert_outgoing_file(
    path: &Path,
    v2_name: String,
    size: u64,
    files: &mut HashMap<String, FileDto>,
    sources: &mut HashMap<String, OutgoingSource>,
) {
    let id = Uuid::new_v4().to_string();
    let mime = mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("application/octet-stream")
        .to_string();
    files.insert(
        id.clone(),
        FileDto {
            id: id.clone(),
            file_name: v2_name,
            size,
            file_type: mime,
            sha256: None,
            preview: None,
            metadata: None,
        },
    );
    sources.insert(id, OutgoingSource::Path(path.to_path_buf()));
}

#[allow(clippy::too_many_arguments)]
async fn run_outgoing_transfer(
    identity: Arc<Identity>,
    device: StatefulDevice,
    files: HashMap<String, FileDto>,
    mut sources: HashMap<String, OutgoingSource>,
    pin: Option<String>,
    progress: Arc<AtomicU64>,
    cancel: SendCancel,
    tx: mpsc::Sender<InternalEvent>,
) {
    let outcome = run_outgoing_inner(
        identity,
        device,
        files,
        &mut sources,
        pin.as_deref(),
        progress,
        &cancel,
        &tx,
    )
    .await;

    let (success, cancelled, detail) = match outcome {
        Ok(()) => (true, false, None),
        Err(TransferFail::Cancelled(msg)) => (false, true, Some(msg)),
        Err(TransferFail::Error(msg)) => (false, false, Some(msg)),
    };

    let _ = tx
        .send(InternalEvent::SendFinished {
            success,
            cancelled,
            detail,
        })
        .await;
}

enum TransferFail {
    Cancelled(String),
    Error(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_outgoing_inner(
    identity: Arc<Identity>,
    device: StatefulDevice,
    files: HashMap<String, FileDto>,
    sources: &mut HashMap<String, OutgoingSource>,
    pin: Option<&str>,
    progress: Arc<AtomicU64>,
    cancel: &SendCancel,
    tx: &mpsc::Sender<InternalEvent>,
) -> Result<(), TransferFail> {
    let Some((channel, http)) = device
        .get_best_channel()
        .and_then(|ch| Some((ch.clone(), ch.http()?.clone())))
    else {
        return Err(TransferFail::Error("目标设备无可用连接通道".to_string()));
    };

    let expected_fp = match http.protocol {
        ProtocolType::Https => Some(device.device.fingerprint.clone()),
        ProtocolType::Http => None,
    };

    let client = LsHttpClientV2::try_new(&identity.key_pem, &identity.cert_pem, expected_fp, None)
        .map_err(|e| TransferFail::Error(format!("创建 TLS 客户端失败: {e}")))?;

    let is_message = files.len() == 1 && files.values().all(|f| f.preview.is_some());
    let payload = PrepareUploadRequestDtoV2 {
        info: identity.register_dto(),
        files: files.clone(),
    };

    let prepared = client
        .prepare_upload(
            http.protocol,
            &http.host,
            http.port,
            None,
            payload,
            pin,
            cancel.token.clone(),
        )
        .await;

    if let Some(ch_res) = channel_outcome(&prepared) {
        let _ = tx
            .send(InternalEvent::SendDialed {
                fingerprint: device.device.fingerprint.clone(),
                channel,
                result: ch_res,
            })
            .await;
    }

    let prepared = match prepared {
        Ok(res) => res,
        Err(ClientError::Cancelled) => {
            return Err(TransferFail::Cancelled("已取消发送".to_string()));
        }
        Err(ClientError::StatusCode(err)) => {
            let msg = match err.status {
                401 => "目标设备需要输入正确的 PIN 码".to_string(),
                403 => "对方拒绝了接收请求".to_string(),
                409 => "对方正在处理其他传输会话".to_string(),
                429 => "PIN 尝试次数过多，请稍后再试".to_string(),
                code => format!("请求被拒绝 (HTTP {code})"),
            };
            return Err(TransferFail::Error(msg));
        }
        Err(err) => {
            return Err(TransferFail::Error(format!("无法连接对方设备: {err}")));
        }
    };

    let Some(response) = prepared.response else {
        if is_message {
            return Ok(());
        }
        return Err(TransferFail::Error("对方未接受任何文件".to_string()));
    };

    if prepared.status_code != 200
        || response.session_id.is_empty()
        || response.files.is_empty()
        || response
            .files
            .iter()
            .any(|(id, token)| !files.contains_key(id) || token.is_empty())
    {
        return Err(TransferFail::Error("对方返回了无效的会话响应".to_string()));
    }

    let accepted_bytes: u64 = response
        .files
        .keys()
        .filter_map(|id| files.get(id))
        .map(|f| f.size)
        .sum();
    let _ = tx
        .send(InternalEvent::SendSessionStarted {
            session_id: response.session_id.clone(),
            accepted_bytes,
            accepted_files: response.files.len(),
        })
        .await;

    let mut file_ids: Vec<&String> = response.files.keys().collect();
    file_ids.sort_by_key(|id| &files[*id].file_name);

    let mut sent_bytes = 0u64;
    for file_id in file_ids {
        let token = &response.files[file_id];
        let file = &files[file_id];
        let content = match sources.remove(file_id.as_str()) {
            Some(OutgoingSource::Path(p)) => FileContent::Path(p),
            Some(OutgoingSource::Bytes(b)) => {
                let (btx, brx) = mpsc::channel(1);
                let _ = btx.try_send(b);
                FileContent::Stream(brx)
            }
            None => continue,
        };

        let body = {
            let progress = progress.clone();
            let base = sent_bytes;
            let mut cur = 0u64;
            let stream = content.into_stream().map(move |chunk| {
                let chunk = chunk?;
                cur += chunk.len() as u64;
                progress.store(base + cur, Ordering::Relaxed);
                Ok::<Bytes, anyhow::Error>(chunk)
            });
            reqwest::Body::wrap_stream(stream)
        };

        match client
            .upload(
                http.protocol,
                &http.host,
                http.port,
                None,
                &response.session_id,
                file_id,
                token,
                body,
                cancel.token.clone(),
            )
            .await
        {
            Ok(()) => {
                sent_bytes += file.size;
                progress.store(sent_bytes, Ordering::Relaxed);
                let _ = tx.send(InternalEvent::SendFileDone).await;
            }
            Err(ClientError::Cancelled) => {
                if !cancel.by_peer.load(Ordering::Relaxed) {
                    let _ = client
                        .cancel(http.protocol, &http.host, http.port, &response.session_id)
                        .await;
                    return Err(TransferFail::Cancelled("已主动取消发送".to_string()));
                }
                return Err(TransferFail::Cancelled("接收方取消了传输".to_string()));
            }
            Err(err) => {
                let _ = client
                    .cancel(http.protocol, &http.host, http.port, &response.session_id)
                    .await;
                return Err(TransferFail::Error(format!(
                    "上传 {} 失败: {err}",
                    file.file_name
                )));
            }
        }
    }

    Ok(())
}

fn channel_outcome<T>(result: &Result<T, ClientError>) -> Option<Result<(), String>> {
    match result {
        Err(err) if err.is_unreachable() => Some(Err(ErrorChain(err).to_string())),
        Ok(_) | Err(ClientError::StatusCode(_) | ClientError::Reqwest(_)) => Some(Ok(())),
        Err(
            ClientError::Cancelled
            | ClientError::Json(_)
            | ClientError::Io(_)
            | ClientError::Other(_),
        ) => None,
    }
}
