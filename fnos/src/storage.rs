//! Persistent storage for the fnOS LocalSend daemon:
//! - `config.json` (in `TRIM_PKGETC` / config dir)
//! - `identity.pem` (in `TRIM_PKGVAR` / data dir)
//! - `paired-v2.json` (in `TRIM_PKGVAR` / data dir)
//! - `history.json` (in `TRIM_PKGVAR` / data dir)

use anyhow::Context;
use localsend::crypto::cert::fingerprint_from_cert_der;
use localsend::discovery::{HttpChannel, StatefulDevice};
use localsend::http::dto_v2::RegisterDtoV2;
use localsend::http::server::TlsConfig;
use localsend::http::state::ClientInfo;
use localsend::model::discovery::{DeviceType, PROTOCOL_VERSION_V2, ProtocolType};
use localsend::multicast::{DEFAULT_PORT, MulticastDevice};
use localsend::util::filename;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PAIRED_DEVICES_VERSION: u32 = 1;
const MAX_HISTORY_ENTRIES: usize = 100;
const MAX_RELATIVE_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoAcceptMode {
    /// Automatically accept all incoming file transfers (default for headless NAS).
    #[default]
    All,
    /// Automatically accept only verified paired devices; queue others for Web UI approval.
    PairedOnly,
    /// Always wait for manual approval in the Web UI.
    Off,
}

impl AutoAcceptMode {
    pub fn from_env_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "true" | "1" | "yes" | "on" => Some(Self::All),
            "paired" | "paired_only" | "pairedonly" => Some(Self::PairedOnly),
            "off" | "false" | "0" | "no" | "manual" => Some(Self::Off),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AppConfig {
    /// Device display name visible to LAN peers.
    pub alias: String,
    /// LocalSend v2 protocol TCP/UDP port (default 53317).
    pub port: u16,
    /// Directory where received files are saved.
    pub destination: PathBuf,
    /// Automatic receive behavior.
    pub auto_accept: AutoAcceptMode,
    /// Optional PIN required from senders.
    pub pin: Option<String>,
    /// Whether short text messages should also be saved as `.txt` files in `destination`.
    #[serde(default)]
    pub save_messages_as_file: bool,
    /// Optional standalone TCP management port (in addition to fnOS Unified Gateway Unix socket).
    /// `None` disables the standalone TCP management port.
    #[serde(default)]
    pub admin_port: Option<u16>,
    /// Last directory browsed in the Send tab file picker (remembered across reloads/devices).
    #[serde(default)]
    pub last_browse_dir: Option<String>,
}

impl AppConfig {
    pub fn load_or_init(config_dir: &Path, data_dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(config_dir)
            .with_context(|| format!("Could not create config dir {}", config_dir.display()))?;
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("Could not create data dir {}", data_dir.display()))?;

        let path = config_dir.join("config.json");
        let mut cfg = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<AppConfig>(&text)
                .with_context(|| format!("Invalid config file {}", path.display()))?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let default_cfg = Self::default_from_env(data_dir);
                default_cfg.save(config_dir)?;
                default_cfg
            }
            Err(err) => return Err(err).context(format!("Could not read {}", path.display())),
        };

        cfg.normalize();
        if let Err(err) = std::fs::create_dir_all(&cfg.destination) {
            tracing::warn!(
                "Configured destination {} is not writable ({err}); falling back to default",
                cfg.destination.display()
            );
            let fallback = default_destination_dir(data_dir);
            let _ = std::fs::create_dir_all(&fallback);
            cfg.destination = fallback;
        }
        Ok(cfg)
    }

    pub fn default_from_env(data_dir: &Path) -> Self {
        let alias = non_empty_env("LOCALSEND_ALIAS")
            .or_else(|| non_empty_env("wizard_alias"))
            .unwrap_or_else(default_alias);

        let port = non_empty_env("LOCALSEND_PORT")
            .or_else(|| non_empty_env("wizard_port"))
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|p| *p > 0)
            .unwrap_or(DEFAULT_PORT);

        let destination = non_empty_env("LOCALSEND_DESTINATION")
            .or_else(|| non_empty_env("wizard_destination"))
            .map(PathBuf::from)
            .unwrap_or_else(|| default_destination_dir(data_dir));

        let auto_accept = non_empty_env("LOCALSEND_AUTO_ACCEPT")
            .or_else(|| non_empty_env("wizard_auto_accept"))
            .and_then(|v| AutoAcceptMode::from_env_str(&v))
            .unwrap_or(AutoAcceptMode::All);

        let pin = non_empty_env("LOCALSEND_PIN").or_else(|| non_empty_env("wizard_pin"));

        let admin_port = non_empty_env("LOCALSEND_ADMIN_PORT")
            .or_else(|| non_empty_env("wizard_admin_port"))
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|p| *p > 0);

        let mut cfg = Self {
            alias,
            port,
            destination,
            auto_accept,
            pin,
            save_messages_as_file: false,
            admin_port,
            last_browse_dir: None,
        };
        cfg.normalize();
        cfg
    }

    pub fn normalize(&mut self) {
        let trimmed_alias = self.alias.trim();
        if trimmed_alias.is_empty() {
            self.alias = default_alias();
        } else {
            self.alias = trimmed_alias.chars().take(64).collect();
        }
        if self.port == 0 {
            self.port = DEFAULT_PORT;
        }
        self.pin = self
            .pin
            .take()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        if self.admin_port == Some(0) || self.admin_port == Some(self.port) {
            self.admin_port = None;
        }
        self.last_browse_dir = self
            .last_browse_dir
            .take()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
    }

    pub fn save(&self, config_dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(config_dir)?;
        let path = config_dir.join("config.json");
        atomic_write_json(&path, self)
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn default_alias() -> String {
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        "飞牛 NAS".to_string()
    } else {
        format!("飞牛 NAS ({trimmed})")
    }
}

fn parse_colon_paths(raw: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for part in raw
        .split([':', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = if part.len() > 1 {
            part.trim_end_matches('/')
        } else {
            part
        };
        let pb = PathBuf::from(normalized);
        if !paths.contains(&pb) {
            paths.push(pb);
        }
    }
    paths
}

pub fn discover_share_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut seen_canon = Vec::new();

    let mut push_unique = |pb: PathBuf| {
        if !pb.is_dir() {
            return;
        }
        let canon = std::fs::canonicalize(&pb).unwrap_or_else(|_| pb.clone());
        if !seen_canon.contains(&canon) {
            seen_canon.push(canon);
            paths.push(pb);
        }
    };

    if let Some(raw) = non_empty_env("TRIM_DATA_SHARE_PATHS") {
        for pb in parse_colon_paths(&raw) {
            push_unique(pb);
        }
    }

    let var_share_root = PathBuf::from("/var/apps/localsend/share");
    let var_share = var_share_root.join("LocalSend");
    push_unique(var_share);

    if let Ok(rd) = std::fs::read_dir(&var_share_root) {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for entry in entries {
            push_unique(entry);
        }
    }

    paths
}

fn is_ignored_volume_entry(name: &str) -> bool {
    name.starts_with('.')
        || name == "lost+found"
        || name == "@recycle"
        || name == "@snapshot"
        || name == "@thumb"
        || name == "@tmp"
        || name == "@docker"
        || name == "@appcenter"
        || name == "@appconf"
        || name == "@appdata"
        || name == "@appmeta"
        || name == "@appshare"
        || name == "@apptemp"
}

fn scan_authorized_subdirs_in_volumes(
    volumes: &[PathBuf],
    push_unique: &mut impl FnMut(PathBuf),
) {
    for vol in volumes {
        let Ok(vol_rd) = std::fs::read_dir(vol) else {
            continue;
        };
        let mut level1: Vec<(String, PathBuf)> = vol_rd
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        level1.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in level1 {
            if is_ignored_volume_entry(&name) || !path.is_dir() {
                continue;
            }
            // fnOS user folders live under `/vol<N>/<uid>/<folder>` (e.g. `/vol1/1000/下载`),
            // and team folders live under `/vol<N>/@team/<folder>`.
            let is_user_or_team_root =
                name == "@team" || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()));

            if is_user_or_team_root {
                if let Ok(sub_rd) = std::fs::read_dir(&path) {
                    let mut children: Vec<(String, PathBuf)> = sub_rd
                        .flatten()
                        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                        .collect();
                    children.sort_by_key(|a| a.0.to_lowercase());
                    for (sub_name, sub_path) in children {
                        if sub_name.starts_with('.') || sub_name.starts_with('@') {
                            continue;
                        }
                        if sub_path.is_dir() && std::fs::read_dir(&sub_path).is_ok() {
                            push_unique(sub_path);
                        }
                    }
                }
            } else if !name.starts_with('@') && std::fs::read_dir(&path).is_ok() {
                push_unique(path);
            }
        }
    }
}

/// Discovers directories authorized by the user in fnOS App Center:
/// 1. Explicitly listed in `TRIM_DATA_ACCESSIBLE_PATHS` (colon-separated).
/// 2. Live ACL-readable user/team subdirectories under `/vol1`..`/vol16`
///    (e.g. `/vol1/1000/下载`, `/vol1/1000/资源`, `/vol1/@team/...`),
///    so newly authorized folders are detected even when the env var is absent
///    or not yet injected into the running process.
pub fn discover_authorized_paths() -> Vec<PathBuf> {
    let volumes: Vec<PathBuf> = (1..=16).map(|i| PathBuf::from(format!("/vol{i}"))).collect();
    discover_authorized_paths_with(non_empty_env("TRIM_DATA_ACCESSIBLE_PATHS").as_deref(), &volumes)
}

fn discover_authorized_paths_with(env_raw: Option<&str>, volumes: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut seen_canon = Vec::new();

    let mut push_unique = |pb: PathBuf| {
        if !pb.is_dir() || std::fs::read_dir(&pb).is_err() {
            return;
        }
        let canon = std::fs::canonicalize(&pb).unwrap_or_else(|_| pb.clone());
        if !seen_canon.contains(&canon) {
            seen_canon.push(canon);
            paths.push(pb);
        }
    };

    if let Some(raw) = env_raw {
        for pb in parse_colon_paths(raw) {
            push_unique(pb);
        }
    }

    scan_authorized_subdirs_in_volumes(volumes, &mut push_unique);

    paths
}

pub fn default_destination_dir(data_dir: &Path) -> PathBuf {
    if let Some(first_share) = discover_share_paths().into_iter().next() {
        return first_share;
    }
    data_dir.join("received")
}

/// Persistent TLS certificate and device fingerprint.
#[derive(Clone)]
pub struct Identity {
    pub alias: String,
    pub port: u16,
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
}

impl Identity {
    pub fn load_or_generate(data_dir: &Path, alias: String, port: u16) -> anyhow::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let path = data_dir.join("identity.pem");
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::from_pem(&text, alias, port)
                .with_context(|| format!("Invalid identity file {}", path.display())),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let identity = Self::generate(alias, port)?;
                identity
                    .save(&path)
                    .with_context(|| format!("Could not save {}", path.display()))?;
                Ok(identity)
            }
            Err(err) => Err(err).context(format!("Could not read {}", path.display())),
        }
    }

    fn from_pem(text: &str, alias: String, port: u16) -> anyhow::Result<Self> {
        let blocks = pem::parse_many(text)?;
        let cert = blocks
            .iter()
            .find(|block| block.tag() == "CERTIFICATE")
            .context("missing CERTIFICATE block")?;
        let key = blocks
            .iter()
            .find(|block| block.tag().ends_with("PRIVATE KEY"))
            .context("missing PRIVATE KEY block")?;
        let key_pem = pem::encode(key);
        rcgen::KeyPair::from_pem(&key_pem).context("unusable private key")?;
        Ok(Self {
            alias,
            port,
            fingerprint: fingerprint_from_cert_der(cert.contents()),
            cert_pem: pem::encode(cert),
            key_pem,
        })
    }

    fn generate(alias: String, port: u16) -> anyhow::Result<Self> {
        let cert = localsend::crypto::cert::generate_self_signed()?;
        Ok(Self {
            alias,
            port,
            fingerprint: cert.fingerprint,
            cert_pem: cert.certificate_pem,
            key_pem: cert.private_key_pem,
        })
    }

    fn save(&self, path: &Path) -> anyhow::Result<()> {
        let contents = format!("{}{}", self.cert_pem, self.key_pem);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(contents.as_bytes())?;
        }
        #[cfg(not(unix))]
        std::fs::write(path, contents)?;
        Ok(())
    }

    pub fn tls_config(&self) -> TlsConfig {
        TlsConfig {
            cert: self.cert_pem.clone(),
            private_key: self.key_pem.clone(),
        }
    }

    pub fn client_info(&self) -> ClientInfo {
        ClientInfo {
            alias: self.alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some("fnOS".to_string()),
            device_type: Some(DeviceType::Server),
            token: self.fingerprint.clone(),
        }
    }

    pub fn register_dto(&self) -> RegisterDtoV2 {
        RegisterDtoV2 {
            alias: self.alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some("fnOS".to_string()),
            device_type: Some(DeviceType::Server),
            fingerprint: self.fingerprint.clone(),
            port: self.port,
            protocol: ProtocolType::Https,
            download: false,
        }
    }

    pub fn multicast_device(&self) -> MulticastDevice {
        MulticastDevice {
            alias: self.alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some("fnOS".to_string()),
            device_type: Some(DeviceType::Server),
            fingerprint: self.fingerprint.clone(),
            port: self.port,
            protocol: ProtocolType::Https,
            download: false,
        }
    }
}

/// Paired devices store (`paired-v2.json`), compatible with `localsend-cli`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairedDevice {
    pub alias: String,
    pub channels: Vec<PairedChannel>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PairedChannel {
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolType,
}

impl PairedChannel {
    pub fn channels_of(stored: &StatefulDevice) -> Vec<PairedChannel> {
        stored
            .get_ranked_channels()
            .into_iter()
            .filter_map(|channel| channel.http())
            .map(|ch| PairedChannel {
                host: ch.host.clone(),
                port: ch.port,
                protocol: ch.protocol,
            })
            .collect()
    }

    pub fn http_channel(&self) -> HttpChannel {
        HttpChannel {
            host: self.host.clone(),
            port: self.port,
            protocol: self.protocol,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PairedDevicesFile {
    version: u32,
    devices: BTreeMap<String, PairedDevice>,
}

pub struct PairedDevices {
    path: PathBuf,
    file: PairedDevicesFile,
}

impl PairedDevices {
    pub fn load(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join("paired-v2.json");
        let devices = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let parsed: PairedDevicesFile = serde_json::from_str(&text)
                    .with_context(|| format!("Invalid paired file {}", path.display()))?;
                if parsed.version != PAIRED_DEVICES_VERSION {
                    anyhow::bail!(
                        "Unsupported paired-v2.json version {} (expected {})",
                        parsed.version,
                        PAIRED_DEVICES_VERSION
                    );
                }
                parsed.devices
            }
            Err(err) if err.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => return Err(err).context(format!("Could not read {}", path.display())),
        };
        Ok(Self {
            path,
            file: PairedDevicesFile {
                version: PAIRED_DEVICES_VERSION,
                devices,
            },
        })
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.file.devices.contains_key(fingerprint)
    }

    pub fn insert(
        &mut self,
        fingerprint: String,
        alias: String,
        channels: Vec<PairedChannel>,
    ) -> anyhow::Result<()> {
        self.file
            .devices
            .insert(fingerprint, PairedDevice { alias, channels });
        atomic_write_json(&self.path, &self.file)
    }

    pub fn update(
        &mut self,
        fingerprint: &str,
        alias: &str,
        channels: Vec<PairedChannel>,
    ) -> anyhow::Result<()> {
        let Some(device) = self.file.devices.get_mut(fingerprint) else {
            return Ok(());
        };
        if device.alias == alias && device.channels == channels {
            return Ok(());
        }
        device.alias = alias.to_string();
        if !channels.is_empty() {
            device.channels = channels;
        }
        atomic_write_json(&self.path, &self.file)
    }

    pub fn remove(&mut self, fingerprint: &str) -> anyhow::Result<bool> {
        let existed = self.file.devices.remove(fingerprint).is_some();
        if existed {
            atomic_write_json(&self.path, &self.file)?;
        }
        Ok(existed)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &PairedDevice)> {
        self.file.devices.iter()
    }

    pub fn known_http_channels(&self) -> Vec<HttpChannel> {
        self.file
            .devices
            .values()
            .flat_map(|d| d.channels.iter().map(PairedChannel::http_channel))
            .collect()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Receive,
    Send,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Completed,
    Partial,
    Cancelled,
    Declined,
    Failed,
    Message,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HistoryRecord {
    pub id: String,
    pub timestamp: u64,
    pub direction: TransferDirection,
    pub status: TransferStatus,
    pub peer_alias: String,
    pub peer_host: String,
    pub file_count: usize,
    pub file_names: Vec<String>,
    pub total_bytes: u64,
    pub message: Option<String>,
    pub save_dir: Option<String>,
    pub detail: Option<String>,
}

pub struct HistoryStore {
    path: PathBuf,
    entries: Vec<HistoryRecord>,
}

impl HistoryStore {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("history.json");
        let entries = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Vec<HistoryRecord>>(&text).ok())
            .unwrap_or_default();
        Self { path, entries }
    }

    pub fn push(&mut self, record: HistoryRecord) {
        self.entries.insert(0, record);
        if self.entries.len() > MAX_HISTORY_ENTRIES {
            self.entries.truncate(MAX_HISTORY_ENTRIES);
        }
        let _ = atomic_write_json(&self.path, &self.entries);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        let _ = atomic_write_json(&self.path, &self.entries);
    }

    pub fn entries(&self) -> &[HistoryRecord] {
        &self.entries
    }
}

pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> anyhow::Result<()> {
    let temp = path.with_extension("tmp");
    let json = serde_json::to_string_pretty(value)?;
    std::fs::write(&temp, json)
        .with_context(|| format!("Could not write temporary file {}", temp.display()))?;
    std::fs::rename(&temp, path)
        .with_context(|| format!("Could not replace {}", path.display()))?;
    Ok(())
}

/// Safely creates and reserves a unique target file under `base_dir` for an
/// untrusted peer-supplied `raw_file_name`.
///
/// - If `raw_file_name` starts with `/` or `\` or contains any `..` segment,
///   any directory components are discarded so path traversal is impossible.
/// - Otherwise, relative directory segments (up to `MAX_RELATIVE_DEPTH`) are
///   individually sanitized with `filename::Rules::Universal` (SMB/Windows/macOS/Linux safe)
///   so folder transfers reconstruct their subfolder tree cleanly.
/// - Collisions are resolved atomically via `File::create_new` (`name (1).ext`).
pub fn create_safe_unique_file(base_dir: &Path, raw_file_name: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(base_dir)?;

    let has_traversal_or_root = raw_file_name.starts_with('/')
        || raw_file_name.starts_with('\\')
        || raw_file_name
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg == ".");

    let (target_dir, leaf_name) = if has_traversal_or_root {
        (
            base_dir.to_path_buf(),
            filename::sanitize_path(raw_file_name, filename::Rules::Universal),
        )
    } else {
        let segments: Vec<String> = raw_file_name
            .split(['/', '\\'])
            .filter(|seg| !seg.is_empty())
            .map(|seg| filename::sanitize(seg, filename::Rules::Universal))
            .collect();

        match segments.as_slice() {
            [] => (
                base_dir.to_path_buf(),
                filename::sanitize("", filename::Rules::Universal),
            ),
            [single] => (base_dir.to_path_buf(), single.clone()),
            many if many.len() <= MAX_RELATIVE_DEPTH => {
                let mut sub_dir = base_dir.to_path_buf();
                for dir_seg in &many[..many.len() - 1] {
                    sub_dir.push(dir_seg);
                }
                std::fs::create_dir_all(&sub_dir)?;
                (sub_dir, many[many.len() - 1].clone())
            }
            many => (base_dir.to_path_buf(), many[many.len() - 1].clone()),
        }
    };

    let (stem, extension) = match leaf_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (leaf_name.as_str(), String::new()),
    };

    let mut candidate = target_dir.join(&leaf_name);
    let mut index = 0u32;
    loop {
        match std::fs::File::create_new(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                index += 1;
                candidate = target_dir.join(format!("{stem} ({index}){extension}"));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AutoAcceptMode, create_safe_unique_file};
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "localsend-fnos-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn blocks_path_traversal_and_preserves_safe_subfolders() {
        let dir = temp_dir("paths");

        let escaped = create_safe_unique_file(&dir, "../../etc/passwd").unwrap();
        assert_eq!(escaped, dir.join("passwd"));

        let absolute = create_safe_unique_file(&dir, "/etc/shadow").unwrap();
        assert_eq!(absolute, dir.join("shadow"));

        let nested = create_safe_unique_file(&dir, "Photos/2026/IMG_001.jpg").unwrap();
        assert_eq!(nested, dir.join("Photos").join("2026").join("IMG_001.jpg"));

        let dup = create_safe_unique_file(&dir, "Photos/2026/IMG_001.jpg").unwrap();
        assert_eq!(
            dup,
            dir.join("Photos").join("2026").join("IMG_001 (1).jpg")
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn parses_auto_accept_env_strings() {
        assert_eq!(AutoAcceptMode::from_env_str("all"), Some(AutoAcceptMode::All));
        assert_eq!(AutoAcceptMode::from_env_str("true"), Some(AutoAcceptMode::All));
        assert_eq!(
            AutoAcceptMode::from_env_str("paired_only"),
            Some(AutoAcceptMode::PairedOnly)
        );
        assert_eq!(AutoAcceptMode::from_env_str("off"), Some(AutoAcceptMode::Off));
    }

    #[test]
    fn parses_colon_separated_paths_and_dedups() {
        let parsed = super::parse_colon_paths(" /vol1/a/ : /vol2/照片 : /vol1/a :: ");
        assert_eq!(
            parsed,
            vec![PathBuf::from("/vol1/a"), PathBuf::from("/vol2/照片")]
        );
    }

    #[test]
    fn discovers_fnos_user_and_team_authorized_subdirs() {
        let vol = temp_dir("vol1");
        let dl = vol.join("1000").join("下载");
        let res = vol.join("1000").join("资源");
        let team = vol.join("@team").join("家庭共享");
        let sys_app = vol.join("@appcenter").join("localsend");
        let hidden = vol.join("1000").join(".cache");

        for d in [&dl, &res, &team, &sys_app, &hidden] {
            std::fs::create_dir_all(d).unwrap();
        }

        let found = super::discover_authorized_paths_with(None, std::slice::from_ref(&vol));
        assert!(found.contains(&dl), "should find 下载");
        assert!(found.contains(&res), "should find 资源");
        assert!(found.contains(&team), "should find team folder");
        assert!(!found.contains(&sys_app), "should ignore @appcenter");
        assert!(!found.contains(&hidden), "should ignore hidden dir");

        let _ = std::fs::remove_dir_all(vol);
    }
}
