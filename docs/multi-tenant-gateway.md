# 多租户浏览器网关（阶段一）

> 状态：设计提案，未实现。
> 范围：让一个 daemon 同时服务多个互不信任的 CLI 客户端，并为每台已配对浏览器绑定唯一归属。
> 非目标：M/N 授权矩阵、标签页级租户隔离、配额与计费。

## 1. 背景

`bsk daemon --mode server` 已经支持「Agent 在服务器、浏览器在用户机器」：扩展主动出站连 WSS，
daemon 侧做设备配对、凭证轮换、撤销与限流。但 CLI 与 daemon 之间仍然只有本机 IPC
（UDS / 命名管道），因此当前模型隐含一个前提：**daemon 的所有调用方属于同一 OS 用户、同一信任域**。

一旦允许远程 CLI 接入（见 [remote-extension-connection.md](remote-extension-connection.md)），
这个前提不成立，必须显式引入租户边界。

## 2. 威胁模型

在这套系统里，「浏览器」不是一份算力，而是一份身份：一个已配对浏览器等于一个用户配置档，
携带其全部 cookie、登录态与内网授权。因此「A 能否操作浏览器 X」等价于「A 能否变成 X 的主人」。

不校验归属时，以下能力构成直接的横向移动路径：

| 能力 | 跨租户后果 |
| --- | --- |
| `session.start --browser X` | 以他人 profile 的登录态开 Agent Window 并导航任意站点 |
| `tool.tab_borrow` | 借走他人窗口的标签页，`tool.read` 读取内容 |
| `browser.list` | 泄露所有已连接设备的存在、label、版本 |
| `tool.evaluate` | 在受控标签页执行任意脚本 |
| `tool.record` | 静默录制他人操作画面 |
| `tool.network` / `tool.console` | 读取他人页面的请求体与响应 |

注意 `tab_borrow` 的确认者是**浏览器前的人**，不是授权系统。在多租户场景中这是一个可被诱导的
确认框，不能作为访问控制。

## 3. 归属模型

阶段一采用 **1:1 独占**：一台浏览器只属于一个租户；一个租户可以拥有多台浏览器。

```
tenant --1:N--> browser --1:1--> device_id
```

不采用 M/N 授权矩阵的原因：当前 `tab_list` 的 `scope=all` 包含「本会话的 Agent Window + 用户窗口」，
而**用户窗口是浏览器级的、不分租户**。两个租户共享同一浏览器时，A 仍可列出并借用 B 正在使用的
标签页。要支持 M/N，必须先重写标签页归属模型；在那之前，授权矩阵只会把「完全接管」降级为
「部分可见」，不构成隔离。

## 4. 身份模型

```rust
enum PrincipalKind { Local, RemoteCli, Browser }

struct Principal {
    kind: PrincipalKind,
    tenant: TenantId,          // 本地与历史数据为 "t_default"
    client: Option<ClientId>,  // 仅 RemoteCli
    device: Option<DeviceId>,  // 仅 Browser
}
```

| 连接类型 | 认证来源 | 派生结果 |
| --- | --- | --- |
| 本地 IPC（UDS / 命名管道） | 文件系统权限 | `Local, t_default` |
| 远程 CLI（`/cli`） | 客户端凭证 | `RemoteCli, tenant, client_id` |
| 浏览器（`/extension`） | 设备凭证 | `Browser, tenant, device_id` |

`tenant` 只能来自认证结果，**任何情况下不从 `params` 或 `meta` 读取**。

## 5. 数据模型

### 5.1 浏览器归属

复用现有设备记录（`crates/bsk-cli/src/daemon/remote/authorization.rs`），新增一个可缺省字段：

```rust
struct Device {
    browser_id: String,        // 扩展握手的稳定身份，归属锚点
    token_hash: String,
    previous_hash: Option<String>,
    label: String,
    expires_at: i64,
    renew_after: i64,
    tenant: Option<String>,    // 新增；None 视为 t_default，保证旧数据可读
}
```

归属绑定 `browser_id` 而非 `instance_id`：后者是连接级的（见 `BrowserStatusEntry::connected_at_ms`
注释），浏览器重连后即变化，绑定它会丢失归属。

### 5.2 配对状态：两张表，而不是改现有类型

一条配对链接需要被两个角色各消费一次。把 `pairings` 的 value 从 `i64` 改成结构体需要处理磁盘格式
迁移（旧文件是 `{"<hash>": 1699999999}`），且旧版本 daemon 读到新文件会以
`unsupported authorization store version` 失败。更省事的做法是**加一张并列表**：

```rust
struct State {
    version: u32,
    public_url: String,
    pairing_ttl: u64,
    device_ttl: u64,
    renew_after: u64,
    pairings: BTreeMap<String, i64>,        // 浏览器用途，原样不动
    #[serde(default)]
    cli_pairings: BTreeMap<String, i64>,    // 新增：CLI 用途
    devices: BTreeMap<String, Device>,
    #[serde(default)]
    clients: BTreeMap<String, CliClient>,   // 新增
}
```

`State` 没有 `deny_unknown_fields`，因此旧 daemon 读到新字段只会忽略，不会报错。

`pair()` 中同一个 secret 写入两张表：

```rust
let credential = token();
let h = hash(&credential);
let expiry = now() + state.pairing_ttl as i64;
state.pairings.insert(h.clone(), expiry);
state.cli_pairings.insert(h, expiry);
```

两张表的清理必须成对：`retain(|_, e| *e > now())` 与 `len() < 100` 的上限检查都要各做一次，
否则会出现「一张表已满、另一张无限增长」。

### 5.3 CLI 客户端

与设备共用同一个存储文件：归属关系天然要原子地与设备快照一起落盘，拆成两个文件会引入跨文件
一致性问题。写入沿用现有的私有权限与原子替换策略。

```rust
struct CliClient {
    client_id: String,          // 32 位小写 hex
    tenant: String,
    token_hash: String,         // 只存哈希，原文不落盘
    label: String,
    expires_at: i64,
    created_at: i64,
    browser_id: Option<String>, // 配对完成后补绑；None 表示尚未绑定
    pending_pair_hash: Option<String>, // 补绑时用于匹配
}
```

## 6. 配对即绑定

### 6.1 链接格式不变

```
wss://browser.example.com/extension#<PAIRING_SECRET>
```

fragment 仍然是 32–256 个 base64url 字符的纯 secret。不改成 `#pair=…&cli=…` 的原因：
`apps/extension/src/transport/remote-endpoint.ts` 目前是 `url.hash.slice(1)` 整串当 token，
格式变更会让旧扩展把整个 kv 串当 secret 发出去并被拒。保持格式不变，扩展零改动。

`/authorize` 的 `action` 增加第三种取值，各自消费各自的表：

| `action` | 消费表 | 创建 | 重复消费 |
| --- | --- | --- | --- |
| `pair` | `pairings` | `Device` | 拒绝 |
| `pair-cli` | `cli_pairings` | `CliClient` | 拒绝 |
| `renew` | —（凭证本身） | 轮换 `Device` | 幂等重试 |

`server.rs` 的 `/authorize` 是纯透传（`store.exchange(&credential, parameters)`），新 `action`
取值不需要改 HTTP 层——`AuthorizationRequest` 的 `deny_unknown_fields` 约束字段名，不约束 `action` 的值。

### 6.2 绑定顺序无关

不在生成链接时预分配 `browser_id`。预分配会迫使 `pairings` 的 value 变成 `(expiry, browser_id)`，
回到需要改类型的路径；改为**后绑定**：

- `pair` 分支：按现有逻辑生成 `browser_id` 并创建 `Device`，随后扫描 `clients` 中
  `pending_pair_hash == hash(secret)` 的条目，补写 `browser_id` 并清空 `pending_pair_hash`。
- `pair-cli` 分支：创建 `CliClient`，`browser_id = None`，`pending_pair_hash = Some(hash)`。

未决条目数量受 `pairing_ttl`（默认 5 分钟）与 100 条上限约束，扫描成本可忽略。

### 6.3 三条时序分支

| 顺序 | 结果 |
| --- | --- |
| 浏览器先到 | `Device` 就绪；CLI 到达时 `pair-cli` 直接从 `devices` 反查同 `browser_id` 的条目绑定 |
| CLI 先到 | `CliClient` 就绪但 `browser_id = None`；浏览器到达时由 `pair` 补绑 |
| 只到一方 | 另一方在 TTL 内补上；过期后整个链接作废，需重新生成 |

第二种情况要求 `browser.list` 在 `browser_id = None` 时返回空列表且**不报错**——这是正常状态，
不是错误。CLI 应等待而非失败，可复用 `system.status` 已有的 `wait_for_browser_ms`。

### 6.4 响应体

`AuthorizationResponse` 增加一个可缺省字段，供 CLI 获取绑定结果；扩展端按 TS 类型反序列化，
多余字段被忽略：

```rust
pub struct AuthorizationResponse {
    pub device_id: String,   // pair → device_id；pair-cli → client_id
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_id: Option<String>,
    pub expires_at: String,
    pub renew_after: String,
    pub service_name: String,
}
```

`device_id` 在两种 action 下装的是不同主体的 id，语义有漂移。这是为兼容现有扩展响应形状而做的
妥协；若后续引入 `role` 字段可消除，但阶段一不做。

### 6.5 安全权衡

该方案把「配对 secret 严格单次使用」放宽为「每个角色各一次」。必须记录在案：

- TTL 仍为 5 分钟，且两次消费都写入审计；
- 角色分离，`pair` 不能创建 `CliClient`，`pair-cli` 不能创建 `Device`；
- secret 泄漏时两个用途都可被消耗，但这与「泄漏即可配对一台浏览器」的既有风险同级，不新增面。

替代方案是把链接改为双段（`#pair=…&cli=…`）以分离两种凭证的生命周期，安全性更干净，但需要
扩展端做双格式兼容解析（先按 `^[A-Za-z0-9_-]{32,256}$` 匹配纯 secret，不匹配再按 kv 解析），
阶段一不采用。

## 7. 校验点

四层，越权统一返回 `not_found`。

| 层 | 位置 | 职责 | 越权返回 |
| --- | --- | --- | --- |
| L0 | `daemon/remote/server.rs` | CLI 凭证 → `Principal`；浏览器凭证 → 查 `tenant` | `403 denied` |
| L1 | `daemon/ipc.rs::dispatch_envelope_rpc` | 注入 `Principal`，覆盖自报 `caller_scope` | — |
| L2 | `daemon/ipc_sessions.rs` | `browser.list` / `session.start` / `session.start_tracked` / `session.list` / `session.stop_all` / `session.run_log` 做过滤与归属断言 | `not_found` |
| L3 | `daemon/queue.rs::forward_one` | 二次断言 `session.browser_id` 的 owner | `not_found` |

### 7.1 为什么 L2 必须过滤而不是隐藏

`browser.list` 必须只返回本租户条目，且 `session_count` 也要按租户过滤——否则计数泄露其他租户
的活动量。存在性本身即信息。

### 7.2 为什么 L3 不能省

`session.start` 之后所有 `tool.*` 按 `session_id → browser_id` 路由，看似「已经授权过」。但 scope
串号、daemon 重启后的会话恢复都可能让该路由指向错误浏览器。`forward_one` 中的一次归属比对成本
是哈希查表，值得作为纵深防御。

### 7.3 越权返回语义

`not_found` 而非 `denied`：后者等于告诉调用方「该资源存在，只是你没权限」，可直接用于枚举。

## 8. scope 派生

现有 `daemon/scopes.rs` 的 `resolve_caller_scope_from_env` 完全由客户端自报
（`--scope` / `BSK_SESSION` / `BSK_SCOPE` / 宿主 agent 环境变量）。本地同 UID 下可接受；公网下
任何客户端都能声称自己是 `agent:codex:<victim>`，直接命中他人的 `ImplicitScopeRegistry` 条目。

阶段一强制前缀化：

```rust
let scope = format!("t:{}/{}", principal.tenant, requested.unwrap_or("default"));
```

即便是 `Local` 主体也走同一路径（此时前缀恒为 `t_default/`），保证只有一处派生逻辑。

副作用（正向）：`caller_scope` 不再需要走带外 `meta`。阶段一可以不新增 `Frame` 字段，
因此 `pnpm protocol:generate` / `protocol:check` 结果不变。

## 9. 撤销

```
revoke tenant T:
  1. 标记 tenant 为 revoked，拒绝新连接
  2. stop 该 tenant 的全部 session（返回借用标签页、关闭 Agent Window）
  3. 关闭该 tenant 的浏览器 socket
  4. 关闭该 tenant 的 CLI 连接
  5. 删除映射，保留 tombstone 供审计
```

顺序必须为 **2 → 3 → 4**。若先关连接，CLI 会在 session 清理期间收到大量无法解释的 `not_found`，
表现为偶发故障而非撤销。

现有 `bsk daemon revoke DEVICE_ID` 只覆盖第 3 步。`revoke_all()` 目前只清 `devices` 与 `pairings`，
必须同时清 `clients` 与 `cli_pairings`，否则「撤销全部」之后旧链接仍能换出新凭证。

## 10. 审计

`daemon/audit.rs` 的 `begin` 事件需要补齐归属字段：

```json
{"event":"begin","session":"ab12","browser":"<browser_id>",
 "tenant":"t_a","client":"c_7f3a","method":"tool.click"}
```

缺少 `tenant` 与 `client` 的审计无法回答「是谁执行的」。两次配对消费也应各记一条事件
（`pair` / `pair-cli`），含 `grant_hash` 前缀与来源 IP，用于排查链接泄漏。

## 11. 改动清单

| 文件 | 改动 | 风险 |
| --- | --- | --- |
| `daemon/remote/authorization.rs` | `State` 加 `cli_pairings` / `clients`；`pair()` 双写；`exchange()` 加 `pair-cli` 分支与补绑；`devices()` / `revoke()` / `revoke_all()` / `configure()` 带上 clients | 低，格式只增不减 |
| `daemon/remote/server.rs` | `/authorize` 零改动；新增 `/cli` 升级分支 | 中，需独立单测 |
| `daemon/ws.rs` | 按 role 分流入站帧：浏览器 → 响应，CLI → 请求 | 中高，核心 |
| `daemon/ipc.rs` | 分派入口注入 `Principal` | 中 |
| `daemon/scopes.rs` | scope 前缀化 | 低 |
| `daemon/ipc_sessions.rs` | 六个方法加过滤 | 低 |
| `daemon/queue.rs` | `forward_one` 加归属断言 | 低 |
| `daemon/audit.rs` | 事件补字段 | 低 |
| `cli/remote.rs`（新增） | `bsk remote login` / `logout` / `status`：链接解析、`/authorize` 调用、`~/.bsk/remote.json`（0600） | 中 |
| `cli/*` | `--remote` / `BSK_DAEMON_URL`、WS 客户端与响应路由、`session start` 缺省 browser | 中 |

`ws.rs` 是唯一需要重新设计的地方：`handle_connection` 当前假定对端是浏览器（注册进
`BrowserRegistry`、分配 attachment、把入站帧当 `tool.*` 的响应）。应抽出 role 概念并保留现有
浏览器分支不动，只新增 CLI 分支。

CLI 侧另需三项：`id → oneshot` 的响应路由、至少两个 in-flight（业务调用与 `operation.cancel`）、
客户端掉线时取消其会话作业的钩子。

`authorization.rs` 的改动可以独立先行：老扩展仍发 `pair`，走的仍是原表，行为不变，可单独合并与回滚。

## 12. 兼容性

- 本地模式（`config.server.is_none()`）行为不变：`Principal` 恒为 `Local, t_default`。
- 旧 `local-pairings.json` 无 `cli_pairings` / `clients` 字段可直接读取（`serde(default)`）。
- 扩展端零改动：链接格式、`#fragment` 位置、`pair` 请求与响应形状均不变。
- 协议方法定义不改；不新增 `Frame` 字段。

## 13. 验收用例

| # | 场景 | 期望 |
| --- | --- | --- |
| 1 | A 调用 `session.start --browser <B 的浏览器>` | `not_found`，且不创建 Agent Window |
| 2 | A 调用 `browser.list` | 不含 B 条目；`session_count` 不含 B |
| 3 | A 伪造 `_caller_scope: agent:codex:B` | 实际 scope 为 `t_a/...`；B 会话不受影响 |
| 4 | A 以 B 的 `session_id` 调用 `tool.click` | `not_found` |
| 5 | 撤销 A | B 的连接、会话、浏览器全部不受影响 |
| 6 | 同一链接两次 `pair` | 第二次 `invalid authorization` |
| 7 | 同一链接两次 `pair-cli` | 第二次 `invalid authorization` |
| 8 | 同一链接一次 `pair` + 一次 `pair-cli` | 均成功，且 `CliClient.browser_id == Device.browser_id` |
| 9 | `pair-cli` 先到，`pair` 后到 | 补绑成功；补绑前 `browser.list` 为空且不报错 |
| 10 | 链接过期后任一消费 | `invalid authorization` |
| 11 | `revoke_all()` 后使用旧链接 | 两张表均已清空，消费失败 |
| 12 | 本地模式全量回归 | 与改动前行为一致 |
| 13 | 浏览器重连（`instance_id` 变化） | 归属仍然有效 |

## 14. 标准使用流程

### 14.1 运维：初始化网关

```sh
bsk daemon start --mode server \
  --listen 0.0.0.0 --port 52800 \
  --public-url wss://browser.example.com/extension \
  --tls-cert /etc/bsk/fullchain.pem \
  --tls-key /etc/bsk/privkey.pem
```

`--public-url` 描述浏览器入口。阶段一新增可选的 `--cli-public-url`；缺省时 `/cli` 与 `/extension`
同源同端口。

### 14.2 运维：一条链接，两个角色

```sh
bsk daemon pair --tenant acme
# → wss://browser.example.com/extension#<PAIRING_SECRET>
#   5 分钟内有效；可被 pair 与 pair-cli 各消费一次
```

这条链接同时交给两个人：

- **浏览器使用者**：粘进扩展弹窗的「Remote connection」，保存后扩展用设备凭证替换 secret。
- **CLI 使用者**：`bsk remote login "<链接>"`。

两者顺序任意。

如果某个租户需要长期凭证而不绑定具体浏览器（例如先建号、浏览器后到），仍可使用
`bsk client add --tenant acme --label alice-laptop` 单独签发，这条路径不消费配对链接。

### 14.3 CLI 用户：登录

```sh
bsk remote login "wss://browser.example.com/extension#<PAIRING_SECRET>"
# 或从 stdin 读，避免 secret 进入 shell 历史
pbpaste | bsk remote login --stdin
```

内部流程：

```
解析 host / path / fragment
  → POST https://HOST/extension/authorize
      Authorization: Bearer <PAIRING_SECRET>
      { "action": "pair-cli", "next_token": "<32B 随机>", "label": "<hostname>" }
  → 200 { device_id, browser_id?, expires_at, renew_after }
  → 写入 ~/.bsk/remote.json（0600）
```

保存的内容：

```json
{
  "url": "wss://browser.example.com/extension",
  "token": "<client 凭证>",
  "tenant": "acme",
  "browser_id": "b_91a2...",
  "default_browser_id": "b_91a2...",
  "expires_at": "2027-03-07T00:00:00Z",
  "renew_after": "2026-06-05T00:00:00Z"
}
```

设置远程端点后不再执行 `ensure_daemon`：远程端点不存在「本地 daemon 未启动」这种情况。

### 14.4 CLI 用户：日常操作

```sh
bsk browsers                # 已按租户过滤
bsk session start           # --browser 可省略：链接已绑定唯一 browser_id
bsk open "https://example.com" --session ab12
bsk click @e3 --session ab12 --expect text="Sign in"
bsk sync --session ab12
bsk session stop ab12
```

`default_browser_id` 作为 `DaemonSessionStartParams::browser_instance_id` 的缺省值；显式传
`--browser` 仍可覆盖（同一租户下多台浏览器时使用）。

若 CLI 先登录、浏览器尚未连上，`bsk browsers` 返回空列表。等待：

```sh
bsk status --wait-for-browser 60s
```

### 14.5 运维：撤销

```sh
bsk client list --tenant acme
bsk client revoke c_7f3a91b2    # 单个客户端
bsk tenant revoke acme           # 整个租户
bsk daemon revoke d_3c81...      # 单台浏览器（保留租户）
```

生效时间为下一次持久化检查（1 秒轮询周期）；已执行的页面动作不可回滚。

## 15. 后续阶段

M/N 授权矩阵的前置条件是标签页归属隔离：

1. 用户窗口按租户打标
2. `tab_list` 过滤
3. `tab_borrow` 校验
4. 不同租户的 Agent Window 互不可见

完成之后再引入授权矩阵，否则得到的网关「看似安全、实际可横向移动」。
