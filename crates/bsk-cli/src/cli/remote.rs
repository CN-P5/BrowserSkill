//! `bsk remote` — 远程网关端点配置。
//!
//! 阶段一只覆盖凭证获取与本地持久化：用户把 daemon 生成的配对链接交给
//! `bsk remote login`，由 CLI 以 `pair-cli` 角色消费同一条链接，换取一份
//! 绑定到该链接对应浏览器的客户端凭证。
//!
//! 远程传输（`/cli` WebSocket 端点与 WS 客户端）尚未接入，因此本模块不改变
//! 任何业务命令的端点选择行为；业务命令仍然只会连接本地 daemon。

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Args, Subcommand};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::cli::error::CliError;
use crate::cli::status::Output;
use crate::daemon::paths;

/// 鉴权请求的超时。配对链接 5 分钟过期，但单次请求不应等待那么久。
const AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Subcommand)]
pub enum RemoteCmd {
    /// 用配对链接换取 CLI 凭证并保存到本地。
    Login(LoginArgs),
    /// 显示已保存的远程端点（不打印凭证）。
    Status,
    /// 删除本地保存的远程端点。
    Logout,
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// 配对链接，形如 `wss://HOST/PATH#SECRET`。
    #[arg(value_name = "LINK")]
    pub link: Option<String>,
    /// 从标准输入读取链接，避免密钥进入 shell 历史。
    #[arg(long)]
    pub stdin: bool,
    /// 客户端标签；默认取主机名。
    #[arg(long)]
    pub label: Option<String>,
}

/// 本地保存的远程端点。`token` 是长期凭证，文件必须以 0600 权限写入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteEndpoint {
    /// WebSocket 端点（不含 `#fragment`）。
    pub url: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// 绑定的浏览器；浏览器尚未连上时缺省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_id: Option<String>,
    pub expires_at: String,
}

/// 拆分后的配对链接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingLink {
    /// 去掉 fragment 后的 WebSocket 端点。
    pub endpoint: String,
    /// `#` 之后的单次密钥，只发给 `/authorize`，不进入 WebSocket 握手。
    pub secret: String,
    /// 由端点推导出的鉴权地址（`https://HOST/PATH/authorize`）。
    pub authorize_url: String,
}

/// 解析配对链接。
///
/// 规则与扩展端 `remote-endpoint.ts` 保持一致：fragment 是 32–256 个 base64url
/// 字符的纯密钥，且在发出任何网络请求前必须被剥离。
pub fn parse_link(raw: &str) -> Result<PairingLink> {
    let url = reqwest::Url::parse(raw.trim()).context("配对链接格式不正确")?;
    let secure = match url.scheme() {
        "wss" => true,
        // 明文只允许回环开发，与服务端「非回环浏览器连接必须用 WSS」的规则一致。
        "ws" => {
            let host = url.host_str().unwrap_or_default();
            if !matches!(host, "localhost" | "127.0.0.1" | "::1") {
                bail!("明文 ws:// 仅允许回环地址；远程链接必须使用 wss://");
            }
            false
        }
        other => bail!("配对链接必须使用 wss://，收到 {other}://"),
    };
    let secret = url.fragment().unwrap_or_default();
    if !(32..=256).contains(&secret.len())
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("配对链接缺少 32–256 位的 base64url 密钥（`#` 之后的部分）");
    }

    let mut endpoint = url.clone();
    endpoint.set_fragment(None);
    let mut authorize = endpoint.clone();
    authorize
        .set_scheme(if secure { "https" } else { "http" })
        .ok()
        .context("无法从配对链接推导鉴权地址")?;
    let path = endpoint.path().trim_end_matches('/');
    authorize.set_path(&format!("{path}/authorize"));

    Ok(PairingLink {
        endpoint: endpoint.to_string(),
        secret: secret.to_owned(),
        authorize_url: authorize.to_string(),
    })
}

/// 服务端 `/authorize` 的响应。只取本地需要的字段，其余（如 `device_id`）由
/// serde 忽略——凭证本身已由服务端签发给本次请求的 `token`。
#[derive(Debug, Deserialize)]
struct AuthorizeResponse {
    #[serde(default)]
    browser_id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    expires_at: String,
}

/// 生成 32 字节的 base64url 凭证（43 个字符），与服务端的长度校验一致。
fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn default_label() -> String {
    ["COMPUTERNAME", "HOSTNAME"]
        .iter()
        .find_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or_else(|| "bsk-cli".to_string())
}

/// 以 `pair-cli` 角色消费配对链接，换取客户端凭证。
pub fn exchange(link: &PairingLink, label: &str) -> Result<RemoteEndpoint> {
    let next_token = new_token();
    let payload = serde_json::to_vec(&serde_json::json!({
        "action": "pair-cli",
        "next_token": next_token,
        "label": label,
    }))
    .context("序列化鉴权请求")?;
    let client = reqwest::blocking::Client::builder()
        .timeout(AUTHORIZE_TIMEOUT)
        .build()
        .context("创建 HTTP 客户端")?;
    // 未启用 reqwest 的 `json` feature，因此手工设置 Content-Type 并自行解析响应。
    let response = client
        .post(&link.authorize_url)
        .bearer_auth(&link.secret)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload)
        .send()
        .with_context(|| format!("请求 {} 失败", link.authorize_url))?;
    let status = response.status();
    if !status.is_success() {
        // 服务端对过期、已消费或格式错误的链接统一返回非 2xx，正文不含细节。
        bail!("配对失败（HTTP {status}）：链接可能已过期、已被使用，或服务端不可达");
    }
    let text = response.text().context("读取鉴权响应")?;
    let granted: AuthorizeResponse = serde_json::from_str(&text).context("解析鉴权响应失败")?;
    Ok(RemoteEndpoint {
        url: link.endpoint.clone(),
        token: next_token,
        tenant: granted.tenant,
        browser_id: granted.browser_id,
        expires_at: granted.expires_at,
    })
}

fn endpoint_path() -> Result<PathBuf> {
    Ok(paths::bsk_home()?.join("remote.json"))
}

/// 原子写入端点文件，并在 Unix 上收紧到 0600。
fn save(endpoint: &RemoteEndpoint) -> Result<PathBuf> {
    save_to(&endpoint_path()?, endpoint)
}

fn save_to(path: &Path, endpoint: &RemoteEndpoint) -> Result<PathBuf> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("创建 {}", parent.display()))?;
    }
    let temporary = path.with_extension("json.tmp");
    let payload = serde_json::to_vec_pretty(endpoint).context("序列化远程端点")?;
    {
        #[allow(unused_mut)]
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("写入 {}", temporary.display()))?;
        file.write_all(&payload).context("写入远程端点")?;
        file.sync_all().context("同步远程端点")?;
    }
    fs::rename(&temporary, path).with_context(|| format!("替换 {}", path.display()))?;
    Ok(path.to_path_buf())
}

fn load_from(path: &Path) -> Result<Option<RemoteEndpoint>> {
    match fs::read(path) {
        Ok(bytes) => {
            let endpoint = serde_json::from_slice(&bytes)
                .with_context(|| format!("解析 {}", path.display()))?;
            Ok(Some(endpoint))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("读取 {}", path.display())),
    }
}

pub fn dispatch(cmd: RemoteCmd, output: Output) -> Result<(), CliError> {
    match cmd {
        RemoteCmd::Login(args) => login(args, output).map_err(CliError::Local),
        RemoteCmd::Status => status(output).map_err(CliError::Local),
        RemoteCmd::Logout => logout(output).map_err(CliError::Local),
    }
}

fn login(args: LoginArgs, output: Output) -> Result<()> {
    let raw = match (args.link, args.stdin) {
        (Some(link), false) => link,
        (None, true) => {
            let mut buffer = String::new();
            std::io::stdin()
                .read_to_string(&mut buffer)
                .context("读取标准输入")?;
            buffer
        }
        (Some(_), true) => bail!("--stdin 与直接传入链接不能同时使用"),
        (None, false) => {
            bail!("需要配对链接：`bsk remote login <LINK>` 或 `bsk remote login --stdin`")
        }
    };
    let link = parse_link(&raw)?;
    let label = args.label.unwrap_or_else(default_label);
    let endpoint = exchange(&link, &label)?;
    let path = save(&endpoint)?;

    match output {
        Output::Json => {
            // 不输出 token：JSON 结果常被上层脚本记录。
            let shown = serde_json::json!({
                "url": endpoint.url,
                "tenant": endpoint.tenant,
                "browser_id": endpoint.browser_id,
                "expires_at": endpoint.expires_at,
                "stored_at": path.display().to_string(),
            });
            println!("{}", serde_json::to_string_pretty(&shown)?);
        }
        Output::Human => {
            println!("已保存远程端点：{}", endpoint.url);
            if let Some(tenant) = &endpoint.tenant {
                println!("  租户：{tenant}");
            }
            match &endpoint.browser_id {
                Some(browser) => println!("  浏览器：{browser}"),
                None => println!("  浏览器：尚未连上（在扩展里粘贴同一条链接即可绑定）"),
            }
            println!("  有效期至：{}", endpoint.expires_at);
            println!("  凭证保存在：{}", path.display());
        }
    }
    Ok(())
}

fn status(output: Output) -> Result<()> {
    let path = endpoint_path()?;
    let Some(endpoint) = load_from(&path)? else {
        match output {
            Output::Json => println!("{}", serde_json::json!({"configured": false})),
            Output::Human => println!("尚未配置远程端点。用 `bsk remote login <LINK>` 添加。"),
        }
        return Ok(());
    };
    match output {
        Output::Json => {
            let shown = serde_json::json!({
                "configured": true,
                "url": endpoint.url,
                "tenant": endpoint.tenant,
                "browser_id": endpoint.browser_id,
                "expires_at": endpoint.expires_at,
                "stored_at": path.display().to_string(),
            });
            println!("{}", serde_json::to_string_pretty(&shown)?);
        }
        Output::Human => {
            println!("端点：{}", endpoint.url);
            if let Some(tenant) = &endpoint.tenant {
                println!("租户：{tenant}");
            }
            match &endpoint.browser_id {
                Some(browser) => println!("浏览器：{browser}"),
                None => println!("浏览器：尚未绑定"),
            }
            println!("有效期至：{}", endpoint.expires_at);
            println!("凭证文件：{}", path.display());
        }
    }
    Ok(())
}

fn logout(output: Output) -> Result<()> {
    let path = endpoint_path()?;
    let removed = match fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).with_context(|| format!("删除 {}", path.display())),
    };
    match output {
        Output::Json => println!("{}", serde_json::json!({"removed": removed})),
        Output::Human if removed => println!("已删除远程端点：{}", path.display()),
        Output::Human => println!("没有已保存的远程端点。"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCD";

    #[test]
    fn parse_link_strips_the_fragment_and_derives_the_authorize_url() {
        let link = parse_link(&format!("wss://browser.example/extension#{SECRET}")).unwrap();
        assert_eq!(link.endpoint, "wss://browser.example/extension");
        assert_eq!(link.secret, SECRET);
        assert_eq!(
            link.authorize_url,
            "https://browser.example/extension/authorize"
        );
    }

    #[test]
    fn parse_link_keeps_a_non_root_port_and_path() {
        let link = parse_link(&format!("wss://browser.example:52800/gw#{SECRET}")).unwrap();
        assert_eq!(
            link.authorize_url,
            "https://browser.example:52800/gw/authorize"
        );
    }

    #[test]
    fn parse_link_rejects_non_websocket_schemes() {
        // https 链接常被误粘，直接拒绝比静默猜测更安全。
        assert!(parse_link(&format!("https://browser.example/extension#{SECRET}")).is_err());
        assert!(parse_link(&format!("http://browser.example/extension#{SECRET}")).is_err());
    }

    #[test]
    fn plaintext_is_only_accepted_for_loopback() {
        let link = parse_link(&format!("ws://127.0.0.1:52800/extension#{SECRET}")).unwrap();
        assert_eq!(
            link.authorize_url,
            "http://127.0.0.1:52800/extension/authorize"
        );
        assert!(parse_link(&format!("ws://browser.example/extension#{SECRET}")).is_err());
    }

    #[test]
    fn parse_link_rejects_missing_or_malformed_secrets() {
        assert!(parse_link("wss://browser.example/extension").is_err());
        assert!(parse_link("wss://browser.example/extension#tooshort").is_err());
        // `+` 与 `/` 属于标准 base64，不是 base64url，扩展端同样会拒绝。
        assert!(
            parse_link(&format!(
                "wss://browser.example/extension#{}",
                "+".repeat(32)
            ))
            .is_err()
        );
    }

    #[test]
    fn the_endpoint_file_round_trips_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("remote.json");
        let endpoint = RemoteEndpoint {
            url: "wss://browser.example/extension".into(),
            token: "t".repeat(43),
            tenant: Some("acme".into()),
            browser_id: Some("b91a2c30".into()),
            expires_at: "2027-03-07T00:00:00Z".into(),
        };
        save_to(&path, &endpoint).unwrap();
        assert_eq!(load_from(&path).unwrap().unwrap(), endpoint);
        // 临时文件不应残留。
        assert!(!path.with_extension("json.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_missing_endpoint_file_reads_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            load_from(&dir.path().join("remote.json"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn login_rejects_conflicting_or_missing_inputs_without_touching_the_network() {
        let error = login(
            LoginArgs {
                link: None,
                stdin: false,
                label: None,
            },
            Output::Human,
        )
        .unwrap_err();
        assert!(error.to_string().contains("需要配对链接"));

        let error = login(
            LoginArgs {
                link: Some(format!("wss://browser.example/extension#{SECRET}")),
                stdin: true,
                label: None,
            },
            Output::Human,
        )
        .unwrap_err();
        assert!(error.to_string().contains("不能同时使用"));
    }
}
