//! Device grants stored as hashes, with atomic writes shared by CLI and server.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use fs2::FileExt;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::ServerConfig;

/// A durable write could not take the store lock before the deadline.
///
/// This is a service condition, not a credential problem: the caller's grant
/// is still valid and the same request succeeds once the lock is released.
/// Callers must report it as retryable rather than as an authorization
/// failure, otherwise a valid pairing is discarded over a transient write.
#[derive(Debug)]
pub(crate) struct StoreBusy;

impl std::fmt::Display for StoreBusy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("authorization store is busy")
    }
}

impl std::error::Error for StoreBusy {}

/// Whether a failed lock attempt means "held by someone else".
///
/// `try_lock_exclusive` reports contention as `WouldBlock` on Unix, but on
/// Windows it surfaces `ERROR_LOCK_VIOLATION` (33), which std classifies as
/// `Uncategorized`. Matching only on the kind silently turned contention into
/// an immediate failure there. A lock attempt never returns `EDOM`, so the raw
/// code is unambiguous on Unix as well.
fn contention(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::WouldBlock || error.raw_os_error() == Some(33)
}

#[derive(Debug, Clone)]
pub struct AuthorizationStore {
    path: PathBuf,
}

/// 未指定租户时的默认归属。本地模式与历史数据都落在这个槽位。
pub const DEFAULT_TENANT: &str = "t_default";

#[derive(Default, Serialize, Deserialize)]
struct State {
    version: u32,
    public_url: String,
    pairing_ttl: u64,
    device_ttl: u64,
    renew_after: u64,
    pairings: BTreeMap<String, i64>,
    /// CLI 用途的配对凭证（键为链接 secret 的哈希）。
    ///
    /// 与 `pairings` 分开存放而不是把后者改成结构体，是为了保持既有磁盘格式不变：
    /// 旧快照里的 `pairings` 仍是 `{hash: 过期时间}`，新字段靠 `serde(default)` 兜底。
    /// 同一 secret 在两表中各占一行，各自只能被消费一次。
    #[serde(default)]
    cli_pairings: BTreeMap<String, PendingCli>,
    devices: BTreeMap<String, Device>,
    /// 远程 CLI 客户端凭证。与设备共用同一份快照，保证归属关系原子落盘。
    #[serde(default)]
    clients: BTreeMap<String, CliClient>,
}

/// 待 CLI 消费的配对凭证。
#[derive(Clone, Serialize, Deserialize)]
struct PendingCli {
    tenant: String,
    expires_at: i64,
    /// 同一链接的浏览器侧已激活时记录其 `browser_id`，供后到的 CLI 直接绑定。
    /// 这是「浏览器先到」分支的唯一依据；「CLI 先到」由 `CliClient::pending_pair_hash` 补绑。
    #[serde(default)]
    browser_id: Option<String>,
}

/// 远程 CLI 客户端凭证。`token_hash` 为凭证哈希，原文不落盘。
#[derive(Clone, Serialize, Deserialize)]
struct CliClient {
    tenant: String,
    token_hash: String,
    label: String,
    expires_at: i64,
    created_at: i64,
    /// 已绑定的浏览器；`None` 表示浏览器尚未连上。
    #[serde(default)]
    browser_id: Option<String>,
    /// 待补绑的配对链接哈希，补绑成功后清空。
    #[serde(default)]
    pending_pair_hash: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Device {
    browser_id: String,
    token_hash: String,
    previous_hash: Option<String>,
    label: String,
    expires_at: i64,
    renew_after: i64,
    /// 租户归属。旧快照无此字段，按 [`DEFAULT_TENANT`] 解释。
    #[serde(default)]
    tenant: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceSummary {
    pub device_id: String,
    pub browser_id: String,
    pub label: String,
    pub expires_at: String,
}

/// `bsk client list` 的展示项。不包含凭证或凭证哈希。
#[derive(Debug, Serialize)]
pub struct ClientSummary {
    pub client_id: String,
    pub tenant: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_id: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthorizationResponse {
    /// 按 `action` 区分主体：`pair` 返回 `device_id`，`pair-cli` 返回 `client_id`。
    ///
    /// 字段名沿用 `device_id` 是为了不改动扩展端已有的反序列化形状；语义漂移由
    /// `role` 缺省（阶段一不返回）承担，调用方按自己发起的 `action` 解释。
    pub device_id: String,
    /// 仅 `pair-cli` 且浏览器已激活时返回。扩展端忽略该字段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_id: Option<String>,
    /// 归属租户。`pair` 与 `pair-cli` 都会返回，供 CLI 展示。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub expires_at: String,
    pub renew_after: String,
    pub service_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRequest {
    pub action: String,
    pub next_token: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct AuthorizedDevice {
    pub device_id: String,
    pub browser_id: String,
    pub tenant: String,
}

/// 通过 `/cli` 入口认证后的客户端身份。
#[derive(Debug, Clone)]
pub struct AuthorizedClient {
    pub client_id: String,
    pub tenant: String,
    /// 尚未绑定浏览器时为 `None`。
    pub browser_id: Option<String>,
}

/// Lightweight filesystem metadata snapshot used to detect edits/atomic
/// replacements of `remote-authorization.json` without reading or parsing the
/// file on every tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreFileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    created: Option<std::time::SystemTime>,
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn date(timestamp: i64) -> String {
    OffsetDateTime::from_unix_timestamp(timestamp)
        .expect("bounded device expiry")
        .format(&Rfc3339)
        .expect("RFC3339 timestamp")
}
fn hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}
pub fn valid_token(token: &str) -> bool {
    (32..=256).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// 去掉控制字符并截断到 100 个字符，与设备标签的既有处理保持一致。
fn sanitize_label(label: &str) -> String {
    label
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect()
}

/// 租户名的显示清洗：去控制字符，截断到 32 个字符。空串由调用方回退到默认值。
fn sanitize_tenant(tenant: &str) -> String {
    tenant
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect()
}

/// 在设备集合内分配一个新的 8 位十六进制 `browser_id`。
fn allocate_browser_id(state: &State) -> String {
    loop {
        let candidate = format!("{:08x}", rand::random::<u32>());
        if !state
            .devices
            .values()
            .any(|device| device.browser_id == candidate)
        {
            return candidate;
        }
    }
}

impl AuthorizationStore {
    pub fn at_home(home: &Path) -> Self {
        Self {
            path: home.join("remote-authorization.json"),
        }
    }

    pub fn is_configured(&self) -> Result<bool> {
        Ok(!self.read_state()?.public_url.is_empty())
    }

    fn transaction<T>(&self, write: bool, work: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        // Writers publish complete snapshots using atomic replacement. Readers
        // can safely open either snapshot without contending with durable writes.
        if !write {
            return work(&mut self.read_state()?);
        }
        let parent = self
            .path
            .parent()
            .context("authorization directory missing")?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.path.with_extension("lock"))
            .context("open authorization write lock")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            lock.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        // All callers, including blocking tasks cancelled by a disconnected
        // client, must eventually release their thread rather than wait forever.
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match FileExt::try_lock_exclusive(&lock) {
                Ok(()) => break,
                Err(error) if contention(&error) => {
                    if Instant::now() >= deadline {
                        return Err(anyhow::Error::new(StoreBusy));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error).context("acquire authorization write lock"),
            }
        }
        let mut state = self.read_state()?;
        let result = work(&mut state)?;
        state.version = 1;
        let mut file = tempfile::NamedTempFile::new_in(parent)
            .context("create temporary authorization snapshot")?;
        serde_json::to_writer(file.as_file_mut(), &state)?;
        file.as_file_mut()
            .flush()
            .context("flush authorization snapshot")?;
        file.as_file()
            .sync_all()
            .context("sync authorization snapshot")?;
        // Windows refuses to replace a file that a lock-free reader has open.
        // Readers hold the snapshot only for one read, so retry briefly.
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match file.persist(&self.path) {
                Ok(_) => break,
                Err(err)
                    if cfg!(windows)
                        && err.error.kind() == std::io::ErrorKind::PermissionDenied
                        && Instant::now() < deadline =>
                {
                    file = err.file;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err.error).context("replace authorization snapshot"),
            }
        }
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(result)
    }

    fn read_state(&self) -> Result<State> {
        let state: State = match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("invalid authorization store")?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(err) => return Err(err).context("read authorization snapshot"),
        };
        ensure!(
            state.version <= 1,
            "unsupported authorization store version"
        );
        Ok(state)
    }

    pub fn configure(&self, config: &ServerConfig) -> Result<()> {
        config.validate()?;
        self.transaction(true, |state| {
            ensure!(
                state.public_url.is_empty()
                    || state.public_url == config.public_url
                    || (state.devices.is_empty()
                        && state.pairings.is_empty()
                        && state.cli_pairings.is_empty()
                        && state.clients.is_empty()),
                "revoke existing grants before changing --public-url"
            );
            state.public_url = config.public_url.clone();
            state.pairing_ttl = config.pairing_ttl.as_secs();
            state.device_ttl = config.device_ttl.as_secs();
            state.renew_after = config.renew_after.as_secs();
            Ok(())
        })
    }

    pub fn pair(&self) -> Result<String> {
        self.pair_with_tenant(None)
    }

    /// 生成一条配对链接。
    ///
    /// 同一 secret 会同时写入 `pairings` 与 `cli_pairings`，供浏览器与 CLI 各消费一次；
    /// 两者互不影响，顺序任意。`tenant` 为 `None` 时归入 [`DEFAULT_TENANT`]。
    pub fn pair_with_tenant(&self, tenant: Option<&str>) -> Result<String> {
        let tenant = tenant
            .map(sanitize_tenant)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_TENANT.to_string());
        self.transaction(true, |state| {
            ensure!(
                !state.public_url.is_empty(),
                "start `bsk daemon start --mode server` before generating a pairing link"
            );
            let timestamp = now();
            state.pairings.retain(|_, expiry| *expiry > timestamp);
            state
                .cli_pairings
                .retain(|_, pending| pending.expires_at > timestamp);
            ensure!(
                state.pairings.len() < 100 && state.cli_pairings.len() < 100,
                "too many outstanding pairing links"
            );
            let credential = token();
            let expires_at = timestamp + state.pairing_ttl as i64;
            let credential_hash = hash(&credential);
            state.pairings.insert(credential_hash.clone(), expires_at);
            state.cli_pairings.insert(
                credential_hash,
                PendingCli {
                    tenant,
                    expires_at,
                    browser_id: None,
                },
            );
            Ok(format!("{}#{credential}", state.public_url))
        })
    }

    pub fn devices(&self) -> Result<Vec<DeviceSummary>> {
        self.transaction(false, |state| {
            Ok(state
                .devices
                .iter()
                .map(|(id, device)| DeviceSummary {
                    device_id: id.clone(),
                    browser_id: device.browser_id.clone(),
                    label: device.label.clone(),
                    expires_at: date(device.expires_at),
                })
                .collect())
        })
    }

    pub fn revoke(&self, device_id: &str) -> Result<bool> {
        self.transaction(true, |state| Ok(state.devices.remove(device_id).is_some()))
    }

    pub fn revoke_all(&self) -> Result<()> {
        self.transaction(true, |state| {
            state.devices.clear();
            state.pairings.clear();
            // 两张配对表与客户端凭据必须一起清空：否则「撤销全部」之后旧链接仍能换出新凭证。
            state.cli_pairings.clear();
            state.clients.clear();
            Ok(())
        })
    }

    pub fn exchange(
        &self,
        credential: &str,
        request: AuthorizationRequest,
    ) -> Result<AuthorizationResponse> {
        ensure!(
            valid_token(credential)
                && request.next_token.len() == 43
                && valid_token(&request.next_token),
            "invalid authorization"
        );
        let credential_hash = hash(credential);
        let next_hash = hash(&request.next_token);
        ensure!(
            credential_hash != next_hash,
            "replacement credential must be new"
        );
        self.transaction(true, |state| {
            let timestamp = now();
            let response = match request.action.as_str() {
                "pair" => {
                    ensure!(
                        state
                            .pairings
                            .get(&credential_hash)
                            .is_some_and(|expiry| *expiry > timestamp),
                        "invalid authorization"
                    );
                    ensure!(
                        state.devices.len() < 1000,
                        "device limit reached; revoke unused grants"
                    );
                    let device_id = uuid::Uuid::new_v4().simple().to_string();
                    let browser_id = allocate_browser_id(state);
                    // 租户记录在同一条链接的 CLI 面上；CLI 面缺失时退回默认租户。
                    let tenant = state
                        .cli_pairings
                        .get(&credential_hash)
                        .map(|pending| pending.tenant.clone())
                        .unwrap_or_else(|| DEFAULT_TENANT.to_string());
                    state.devices.insert(
                        device_id.clone(),
                        Device {
                            browser_id: browser_id.clone(),
                            token_hash: next_hash,
                            previous_hash: None,
                            label: sanitize_label(&request.label),
                            expires_at: timestamp + state.device_ttl as i64,
                            renew_after: timestamp + state.renew_after as i64,
                            tenant: Some(tenant.clone()),
                        },
                    );
                    // 只消费浏览器那一行；CLI 面仍在 `cli_pairings` 中等待它自己的消费。
                    state.pairings.remove(&credential_hash);
                    // 浏览器先到：把 browser_id 记在同链接的 CLI 待办上，供后到的 CLI 直接绑定。
                    if let Some(pending) = state.cli_pairings.get_mut(&credential_hash) {
                        pending.browser_id = Some(browser_id.clone());
                    }
                    // CLI 先到：为等待中的客户端补绑。
                    for client in state.clients.values_mut() {
                        if client.pending_pair_hash.as_deref() == Some(credential_hash.as_str()) {
                            client.browser_id = Some(browser_id.clone());
                            client.pending_pair_hash = None;
                        }
                    }
                    let device = &state.devices[&device_id];
                    AuthorizationResponse {
                        device_id,
                        browser_id: Some(browser_id),
                        tenant: Some(tenant),
                        expires_at: date(device.expires_at),
                        renew_after: date(device.renew_after),
                        service_name: "BrowserSkill".into(),
                    }
                }
                "pair-cli" => {
                    let pending = state
                        .cli_pairings
                        .get(&credential_hash)
                        .filter(|pending| pending.expires_at > timestamp)
                        .cloned()
                        .context("invalid authorization")?;
                    ensure!(
                        state.clients.len() < 1000,
                        "client limit reached; revoke unused grants"
                    );
                    let client_id = uuid::Uuid::new_v4().simple().to_string();
                    // 阶段一不提供客户端续期，因此 `renew_after` 与到期时间相同：到期需重新配对。
                    let expires_at = timestamp + state.device_ttl as i64;
                    let needs_binding = pending.browser_id.is_none();
                    state.clients.insert(
                        client_id.clone(),
                        CliClient {
                            tenant: pending.tenant,
                            token_hash: next_hash,
                            label: sanitize_label(&request.label),
                            expires_at,
                            created_at: timestamp,
                            browser_id: pending.browser_id,
                            pending_pair_hash: needs_binding.then(|| credential_hash.clone()),
                        },
                    );
                    state.cli_pairings.remove(&credential_hash);
                    let client = &state.clients[&client_id];
                    AuthorizationResponse {
                        device_id: client_id,
                        browser_id: client.browser_id.clone(),
                        tenant: Some(client.tenant.clone()),
                        expires_at: date(client.expires_at),
                        renew_after: date(client.expires_at),
                        service_name: "BrowserSkill".into(),
                    }
                }
                "renew" => {
                    let (device_id, device) = state
                        .devices
                        .iter_mut()
                        .find(|(_, device)| {
                            device.expires_at > timestamp
                                && (device.token_hash == credential_hash
                                    || (device.previous_hash.as_ref() == Some(&credential_hash)
                                        && device.token_hash == next_hash))
                        })
                        .context("invalid authorization")?;
                    // A repeated old/new pair returns the original rotation response.
                    if device.token_hash == credential_hash {
                        device.previous_hash = Some(credential_hash);
                        device.token_hash = next_hash;
                        device.expires_at = timestamp + state.device_ttl as i64;
                        device.renew_after = timestamp + state.renew_after as i64;
                    }
                    AuthorizationResponse {
                        device_id: device_id.clone(),
                        browser_id: Some(device.browser_id.clone()),
                        tenant: device.tenant.clone(),
                        expires_at: date(device.expires_at),
                        renew_after: date(device.renew_after),
                        service_name: "BrowserSkill".into(),
                    }
                }
                _ => bail!("invalid authorization action"),
            };
            Ok(response)
        })
    }

    pub fn authenticate(&self, credential: &str) -> Result<AuthorizedDevice> {
        ensure!(valid_token(credential), "invalid authorization");
        let credential_hash = hash(credential);
        self.transaction(false, |state| {
            let (id, device) = state
                .devices
                .iter()
                .find(|(_, device)| {
                    device.token_hash == credential_hash && device.expires_at > now()
                })
                .context("invalid authorization")?;
            Ok(AuthorizedDevice {
                device_id: id.clone(),
                browser_id: device.browser_id.clone(),
                tenant: device
                    .tenant
                    .clone()
                    .unwrap_or_else(|| DEFAULT_TENANT.to_string()),
            })
        })
    }

    /// 校验一条 CLI 客户端凭证。用于 `/cli` 入口的 L0 认证。
    pub fn authenticate_client(&self, credential: &str) -> Result<AuthorizedClient> {
        ensure!(valid_token(credential), "invalid authorization");
        let credential_hash = hash(credential);
        self.transaction(false, |state| {
            let (id, client) = state
                .clients
                .iter()
                .find(|(_, client)| {
                    client.token_hash == credential_hash && client.expires_at > now()
                })
                .context("invalid authorization")?;
            Ok(AuthorizedClient {
                client_id: id.clone(),
                tenant: client.tenant.clone(),
                browser_id: client.browser_id.clone(),
            })
        })
    }

    /// 列出已登记的 CLI 客户端，供 `bsk client list` 使用。不返回凭证。
    pub fn clients(&self) -> Result<Vec<ClientSummary>> {
        self.transaction(false, |state| {
            Ok(state
                .clients
                .iter()
                .map(|(id, client)| ClientSummary {
                    client_id: id.clone(),
                    tenant: client.tenant.clone(),
                    label: client.label.clone(),
                    browser_id: client.browser_id.clone(),
                    expires_at: date(client.expires_at),
                })
                .collect())
        })
    }

    /// 撤销单个 CLI 客户端。返回是否确实删除了记录。
    pub fn revoke_client(&self, client_id: &str) -> Result<bool> {
        self.transaction(true, |state| Ok(state.clients.remove(client_id).is_some()))
    }

    pub fn is_authorized(&self, device_id: &str) -> bool {
        self.transaction(false, |state| {
            Ok(state
                .devices
                .get(device_id)
                .is_some_and(|device| device.expires_at > now()))
        })
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "could not check persisted browser authorization");
            false
        })
    }

    pub(crate) fn file_stamp(&self) -> std::io::Result<StoreFileStamp> {
        let meta = fs::metadata(&self.path)?;
        Ok(StoreFileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: {
                use std::os::unix::fs::MetadataExt;
                meta.dev()
            },
            #[cfg(unix)]
            ino: {
                use std::os::unix::fs::MetadataExt;
                meta.ino()
            },
            #[cfg(not(unix))]
            created: meta.created().ok(),
        })
    }

    pub(crate) fn device_expiries(&self) -> Result<std::collections::HashMap<String, i64>> {
        self.transaction(false, |state| {
            Ok(state
                .devices
                .iter()
                .map(|(id, device)| (id.clone(), device.expires_at))
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn setup() -> (tempfile::TempDir, AuthorizationStore) {
        let home = tempfile::tempdir().unwrap();
        let store = AuthorizationStore::at_home(home.path());
        store
            .configure(&ServerConfig {
                listen: "127.0.0.1".parse().unwrap(),
                public_url: "wss://browser.example/extension".into(),
                tls_cert: None,
                tls_key: None,
                pairing_ttl: Duration::from_secs(300),
                device_ttl: Duration::from_secs(90 * 86400),
                renew_after: Duration::from_secs(30 * 86400),
                max_connections: 64,
                authorize_rate_limit: 60,
            })
            .unwrap();
        (home, store)
    }
    fn request(action: &str, next: &str) -> AuthorizationRequest {
        AuthorizationRequest {
            action: action.into(),
            next_token: next.into(),
            label: "Browser\nlabel".into(),
        }
    }
    fn pairing(store: &AuthorizationStore) -> String {
        store.pair().unwrap().rsplit_once('#').unwrap().1.to_owned()
    }

    #[test]
    fn pairing_is_one_use_durable_private_and_stores_only_hashes() {
        let (home, store) = setup();
        let link = pairing(&store);
        let credential = token();
        assert!(store.authenticate(&link).is_err());
        let grant = store.exchange(&link, request("pair", &credential)).unwrap();
        assert!(store.exchange(&link, request("pair", &token())).is_err());
        let restarted = AuthorizationStore::at_home(home.path());
        let device = restarted.authenticate(&credential).unwrap();
        assert_eq!(device.device_id, grant.device_id);
        assert_eq!(device.browser_id.len(), 8);
        assert_eq!(restarted.devices().unwrap()[0].label, "Browserlabel");
        let contents = fs::read_to_string(&store.path).unwrap();
        assert!(!contents.contains(&link));
        assert!(!contents.contains(&credential));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        restarted.revoke(&grant.device_id).unwrap();
        assert!(store.authenticate(&credential).is_err());
        assert!(!store.is_authorized(&grant.device_id));
    }

    #[cfg(windows)]
    #[test]
    fn writes_wait_for_a_reader_holding_the_snapshot() {
        let (_home, store) = setup();
        // A lock-free read keeps the snapshot open, which blocks its replacement on Windows.
        let reader = fs::File::open(&store.path).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(reader);
        });
        store.pair().unwrap();
        release.join().unwrap();
    }

    #[test]
    fn only_one_concurrent_pairing_exchange_succeeds() {
        let (_home, store) = setup();
        let link = pairing(&store);
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                let link = link.clone();
                std::thread::spawn(move || store.exchange(&link, request("pair", &token())).is_ok())
            })
            .collect();
        assert_eq!(
            workers
                .into_iter()
                .filter_map(|worker| worker.join().ok())
                .filter(|ok| *ok)
                .count(),
            1
        );
        assert_eq!(store.devices().unwrap().len(), 1);
    }

    #[test]
    fn rotation_retry_survives_restart_without_restoring_old_credentials() {
        let (home, store) = setup();
        let old = token();
        let next = token();
        let grant = store
            .exchange(&pairing(&store), request("pair", &old))
            .unwrap();
        let browser = store.authenticate(&old).unwrap().browser_id;
        let first = store.exchange(&old, request("renew", &next)).unwrap();
        let restarted = AuthorizationStore::at_home(home.path());
        let retry = restarted.exchange(&old, request("renew", &next)).unwrap();
        assert_eq!(
            serde_json::to_value(first).unwrap(),
            serde_json::to_value(retry).unwrap()
        );
        assert_eq!(restarted.authenticate(&next).unwrap().browser_id, browser);
        assert!(restarted.authenticate(&old).is_err());
        assert!(
            restarted
                .exchange(&old, request("renew", &token()))
                .is_err()
        );
        restarted.revoke(&grant.device_id).unwrap();
        assert!(store.exchange(&old, request("renew", &next)).is_err());
        assert!(store.exchange(&next, request("renew", &token())).is_err());
    }

    #[test]
    fn expired_and_revoked_pairings_and_grants_fail_closed() {
        let (_home, store) = setup();
        let expired_link = pairing(&store);
        store
            .transaction(true, |state| {
                state.pairings.insert(hash(&expired_link), now() - 1);
                Ok(())
            })
            .unwrap();
        assert!(
            store
                .exchange(&expired_link, request("pair", &token()))
                .is_err()
        );
        let credential = token();
        let grant = store
            .exchange(&pairing(&store), request("pair", &credential))
            .unwrap();
        store
            .transaction(true, |state| {
                state.devices.get_mut(&grant.device_id).unwrap().expires_at = now() - 1;
                Ok(())
            })
            .unwrap();
        assert!(!store.is_authorized(&grant.device_id));
        assert!(store.authenticate(&credential).is_err());
        assert!(
            store
                .exchange(&credential, request("renew", &token()))
                .is_err()
        );
        let link = pairing(&store);
        store.revoke_all().unwrap();
        assert!(store.exchange(&link, request("pair", &token())).is_err());
        fs::write(&store.path, b"not json").unwrap();
        assert!(!store.is_authorized(&grant.device_id));
        assert!(store.authenticate(&credential).is_err());
    }

    #[test]
    fn lock_contention_is_recognised_on_every_platform() {
        assert!(contention(&std::io::Error::from(
            std::io::ErrorKind::WouldBlock
        )));
        // Windows surfaces a held lock as ERROR_LOCK_VIOLATION, which std keeps
        // as `Uncategorized`; this assertion is what keeps the mapping honest on
        // the Linux job, where the Windows branch would otherwise never run.
        assert!(contention(&std::io::Error::from_raw_os_error(33)));
        assert!(!contention(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert!(!contention(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
    }

    #[test]
    fn a_held_lock_is_reported_as_busy_rather_than_as_a_bad_credential() {
        let (_home, store) = setup();
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(store.path.with_extension("lock"))
            .unwrap();
        lock.lock_exclusive().unwrap();
        let started = Instant::now();
        let error = store.pair().unwrap_err();
        assert!(
            error.chain().any(|cause| cause.is::<StoreBusy>()),
            "a held lock must surface as StoreBusy, got: {error:#}"
        );
        // Contention is retried up to the deadline instead of failing at once.
        assert!(started.elapsed() >= Duration::from_millis(400));
        drop(lock);
        assert!(store.pair().is_ok());
    }

    #[test]
    fn a_pairing_link_serves_browser_and_cli_once_each() {
        let (_home, store) = setup();
        let link = pairing(&store);
        let browser_token = token();
        let client_token = token();

        let device = store
            .exchange(&link, request("pair", &browser_token))
            .unwrap();
        let client = store
            .exchange(&link, request("pair-cli", &client_token))
            .unwrap();
        // 同一链接的两种消费绑定到同一个浏览器。
        assert_eq!(client.browser_id, device.browser_id);
        assert_eq!(client.device_id.len(), 32);

        // 每种角色只消费一次。
        assert!(store.exchange(&link, request("pair", &token())).is_err());
        assert!(
            store
                .exchange(&link, request("pair-cli", &token()))
                .is_err()
        );

        // 两条凭证各自有效。
        let authorized_device = store.authenticate(&browser_token).unwrap();
        assert_eq!(authorized_device.device_id, device.device_id);
        let authorized_client = store.authenticate_client(&client_token).unwrap();
        assert_eq!(authorized_client.client_id, client.device_id);
        assert_eq!(authorized_client.browser_id, device.browser_id);
        assert_eq!(authorized_client.tenant, DEFAULT_TENANT);
    }

    #[test]
    fn a_cli_that_arrives_first_is_bound_when_the_browser_pairs() {
        let (_home, store) = setup();
        let link = pairing(&store);
        let client_token = token();

        let client = store
            .exchange(&link, request("pair-cli", &client_token))
            .unwrap();
        assert!(client.browser_id.is_none(), "浏览器尚未激活时不应有归属");
        assert!(
            store
                .authenticate_client(&client_token)
                .unwrap()
                .browser_id
                .is_none()
        );

        let device = store.exchange(&link, request("pair", &token())).unwrap();
        let bound = store.authenticate_client(&client_token).unwrap();
        assert_eq!(bound.browser_id, device.browser_id);
        assert_eq!(store.clients().unwrap()[0].browser_id, device.browser_id);
    }

    #[test]
    fn a_tenant_scoped_link_carries_the_tenant_to_both_roles() {
        let (_home, store) = setup();
        let link = store
            .pair_with_tenant(Some("acme"))
            .unwrap()
            .rsplit_once('#')
            .unwrap()
            .1
            .to_owned();
        let browser_token = token();
        let client_token = token();

        store
            .exchange(&link, request("pair", &browser_token))
            .unwrap();
        store
            .exchange(&link, request("pair-cli", &client_token))
            .unwrap();

        assert_eq!(store.authenticate(&browser_token).unwrap().tenant, "acme");
        assert_eq!(
            store.authenticate_client(&client_token).unwrap().tenant,
            "acme"
        );
        assert_eq!(store.clients().unwrap()[0].tenant, "acme");
    }

    #[test]
    fn a_snapshot_written_before_client_grants_still_loads() {
        let home = tempfile::tempdir().unwrap();
        let store = AuthorizationStore::at_home(home.path());
        // 0.6.0 及更早版本写出的形状：没有 cli_pairings 与 clients，也没有 device.tenant。
        fs::write(
            &store.path,
            r#"{"version":1,"public_url":"wss://browser.example/extension",
                "pairing_ttl":300,"device_ttl":7776000,"renew_after":2592000,
                "pairings":{},"devices":{}}"#,
        )
        .unwrap();

        assert!(store.is_configured().unwrap());
        let link = store.pair().unwrap().rsplit_once('#').unwrap().1.to_owned();
        let response = store
            .exchange(&link, request("pair-cli", &token()))
            .unwrap();
        assert_eq!(response.browser_id, None);
    }

    #[test]
    fn revoke_all_clears_clients_and_both_pairing_tables() {
        let (_home, store) = setup();
        let unused = pairing(&store);
        let used = pairing(&store);
        let client_token = token();
        store.exchange(&used, request("pair", &token())).unwrap();
        store
            .exchange(&used, request("pair-cli", &client_token))
            .unwrap();

        store.revoke_all().unwrap();

        assert!(store.clients().unwrap().is_empty());
        assert!(store.authenticate_client(&client_token).is_err());
        // 未消费的链接与已消费链接都不应再换出新凭证。
        assert!(
            store
                .exchange(&unused, request("pair-cli", &token()))
                .is_err()
        );
        assert!(store.exchange(&unused, request("pair", &token())).is_err());
        assert!(store.exchange(&used, request("pair", &token())).is_err());
    }

    #[test]
    fn an_expired_link_rejects_both_roles() {
        let (_home, store) = setup();
        let link = pairing(&store);
        store
            .transaction(true, |state| {
                state.pairings.insert(hash(&link), now() - 1);
                if let Some(pending) = state.cli_pairings.get_mut(&hash(&link)) {
                    pending.expires_at = now() - 1;
                }
                Ok(())
            })
            .unwrap();

        assert!(store.exchange(&link, request("pair", &token())).is_err());
        assert!(
            store
                .exchange(&link, request("pair-cli", &token()))
                .is_err()
        );
    }

    #[test]
    fn revoking_a_client_does_not_touch_its_browser() {
        let (_home, store) = setup();
        let link = pairing(&store);
        let browser_token = token();
        let client_token = token();
        let device = store
            .exchange(&link, request("pair", &browser_token))
            .unwrap();
        let client = store
            .exchange(&link, request("pair-cli", &client_token))
            .unwrap();

        assert!(store.revoke_client(&client.device_id).unwrap());
        assert!(!store.revoke_client(&client.device_id).unwrap());
        assert!(store.authenticate_client(&client_token).is_err());
        assert!(store.authenticate(&browser_token).is_ok());
        assert!(store.is_authorized(&device.device_id));
    }
}
