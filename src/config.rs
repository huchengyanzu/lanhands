//! daemon 配置（TOML）与硬性安全断言。
//!
//! 契约依据：CONTRACT.md §1（双端口）——管理面 8766 强制绑定回环地址，
//! 非回环地址启动即失败退出；§2 铁律 4（三平台兼容、配置走 TOML）；
//! §6（Origin/Host 白名单）、§12（数据库路径）、§13（管理面令牌）。
//!
//! M2 变化：TOML 解析从 M1 的内置极简解析器换成 `toml` crate + serde 派生
//! （配置节增多：`[data_plane]` / `[admin_plane]` / `[security]` / `[storage]` /
//! `[admin]`），并用 `deny_unknown_fields` 防拼写漂移。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// 管理面唯一合法绑定地址（IPv4 回环）。
pub const ADMIN_LOOPBACK_V4: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// 管理面唯一合法绑定地址（IPv6 回环）。
pub const ADMIN_LOOPBACK_V6: Ipv6Addr = Ipv6Addr::LOCALHOST;

/// 契约默认数据面端口（§1）。
pub const DEFAULT_DATA_PORT: u16 = 8765;

/// 契约默认管理面端口（§1）。
pub const DEFAULT_ADMIN_PORT: u16 = 8766;

/// daemon 配置。缺省时使用契约默认值。
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    /// 设备名（展示用）。
    pub device_name: String,
    /// 数据面：绑定的 IP（LAN IP 或 0.0.0.0）与 MCP 端口。
    pub data_plane: DataPlaneConfig,
    /// 管理面：强制回环（见 `assert_admin_bind_is_loopback`）。
    pub admin_plane: AdminPlaneConfig,
    /// 安全策略（Origin/Host 白名单，契约 §6）。
    pub security: SecurityConfig,
    /// 存储路径（device.sqlite，契约 §12）。
    pub storage: StorageConfig,
    /// 管理面静态令牌（M2 过渡方案，契约 §13 / M4 替换为 Argon2id）。
    pub admin: AdminConfig,
}

/// 数据面配置。
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DataPlaneConfig {
    /// 数据面绑定 IP。默认 0.0.0.0（绑全部网卡，LAN 可达）。
    pub bind: IpAddr,
    /// MCP 端口，契约默认 8765。
    pub port: u16,
}

/// 管理面配置。
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminPlaneConfig {
    /// 管理面绑定 IP。**必须是回环地址**，否则启动即失败。
    pub bind: IpAddr,
    /// 管理面端口，契约默认 8766。
    pub port: u16,
}

/// 安全策略（契约 §6 鉴权链的 Origin/Host 白名单部分）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// 允许的 Origin 白名单。
    ///
    /// **空列表（默认）= 拒绝任何携带 `Origin` 头的请求**：curl / MCP SDK
    /// 客户端不带 Origin，正常流量不受影响；浏览器发起的请求必须显式配白名单
    /// 才放行（DNS rebinding 防护，契约 §6）。
    pub allowed_origins: Vec<String>,
    /// 允许的 Host 白名单。
    ///
    /// 空列表（默认）= 不限制 Host（与 rmcp `host_is_allowed` 的空列表语义一致，
    /// rmcp transport/streamable_http_server/tower.rs:1103-1106）。
    pub allowed_hosts: Vec<String>,
    /// M3：是否放行红级（破坏性）命令（契约 §9 第 1 道闸）。
    ///
    /// 默认 false → 红级命令 403 `destructive_blocked`；显式 true 才放行。
    pub allow_destructive: bool,
    /// M3：显式放开的解释器名单（契约 §9 第 2 道闸）。
    ///
    /// 默认空 = `sh/bash/zsh/python/python3/powershell/pwsh/node` 全部拦截
    /// （403 `interpreter_denied`）；列在这里的解释器放行（执行时打 warn）。
    pub allowed_interpreters: Vec<String>,
    /// 授权全部工作区时，本机额外允许的可执行文件绝对路径。
    pub allowed_commands: Vec<String>,
}

/// 存储路径（契约 §12）。
///
/// 默认值用 [`Default`] 派生（`PathBuf::new()` = 空路径，`String::new()` = 空名），
/// 因此 [`StorageConfig::default`] 被手写覆盖为契约默认（`./data` + `device.sqlite`）。
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// 被控端数据库目录。默认 `./data`（相对工作目录）。
    pub data_dir: PathBuf,
    /// 被控端数据库文件名。默认 `device.sqlite`。
    pub device_db: String,
}

/// 管理面配置（契约 §13）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    /// 管理面静态令牌（**M2 过渡方案，M4 已废弃**）。
    ///
    /// M4 起管理面鉴权改为 Argon2id 口令 + Bearer 会话（契约 §13）：
    /// `POST /admin/login` 口令换令牌、30min 滑动、5 败锁 15min、改密全失效。
    /// 本字段不再参与任何鉴权判定，仅为旧配置文件兼容保留（设置与否均不影响
    /// 管理面行为；登记 CONTRACT.md §0 变更日志）。
    pub token: String,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            device_name: "lanhands-node".to_string(),
            data_plane: DataPlaneConfig::default(),
            admin_plane: AdminPlaneConfig::default(),
            security: SecurityConfig::default(),
            storage: StorageConfig::default(),
            admin: AdminConfig::default(),
        }
    }
}

impl Default for DataPlaneConfig {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: DEFAULT_DATA_PORT,
        }
    }
}

impl Default for AdminPlaneConfig {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(ADMIN_LOOPBACK_V4),
            port: DEFAULT_ADMIN_PORT,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
            device_db: "device.sqlite".to_string(),
        }
    }
}

impl DaemonConfig {
    /// 从 TOML 文本加载配置（`toml` crate 完整解析；未知字段报错）。
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        toml::from_str(raw).map_err(|e| ConfigError::new(format!("TOML 解析失败: {e}")))
    }

    /// 从文件加载配置；文件不存在时返回默认配置。
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(raw) => Self::from_toml_str(&raw),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(ConfigError::new(format!(
                "读取配置 {} 失败: {err}",
                path.display()
            ))),
        }
    }

    /// 数据面监听地址（SocketAddr）。
    #[must_use]
    pub fn data_bind_addr(&self) -> SocketAddr {
        (self.data_plane.bind, self.data_plane.port).into()
    }

    /// 管理面监听地址（SocketAddr）。
    #[must_use]
    pub fn admin_bind_addr(&self) -> SocketAddr {
        (self.admin_plane.bind, self.admin_plane.port).into()
    }

    /// 被控端数据库文件完整路径（契约 §12.2）。
    #[must_use]
    pub fn device_db_path(&self) -> PathBuf {
        self.storage.data_dir.join(&self.storage.device_db)
    }

    /// 管理面写端点是否启用（token 非空）。
    #[must_use]
    pub fn admin_enabled(&self) -> bool {
        !self.admin.token.is_empty()
    }

    /// 校验管理面 Bearer 令牌（定长时间比较，防时序侧信道）。
    #[must_use]
    pub fn check_admin_token(&self, token: &str) -> bool {
        self.admin_enabled() && constant_time_eq(token, &self.admin.token)
    }
}

/// 定长时间字符串比较（标准库无常量时间比较，手写）。
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 配置解析错误。
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// 硬断言：管理面绑定地址必须是回环地址。
///
/// 契约依据：CONTRACT.md §1 —— 8766 管理面强制 127.0.0.1（或 ::1），
/// 非回环地址启动即失败退出（调用方应以非零退出码终止进程）。
pub fn assert_admin_bind_is_loopback(bind: IpAddr) -> Result<(), AdminBindError> {
    match bind {
        IpAddr::V4(v4) if v4.is_loopback() => Ok(()),
        IpAddr::V6(v6) if v6.is_loopback() => Ok(()),
        other => Err(AdminBindError::NonLoopback(other)),
    }
}

/// 管理面绑定校验错误。
#[derive(Debug, thiserror::Error)]
pub enum AdminBindError {
    /// 绑定地址不是回环地址。
    #[error(
        "管理面必须绑定回环地址（127.0.0.1 / ::1），实际配置为 {0}；按契约（CONTRACT.md §1）拒绝启动"
    )]
    NonLoopback(IpAddr),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_contract_ports() {
        let cfg = DaemonConfig::default();
        assert_eq!(cfg.data_plane.port, DEFAULT_DATA_PORT);
        assert_eq!(cfg.admin_plane.port, DEFAULT_ADMIN_PORT);
        assert_eq!(cfg.admin_plane.bind, IpAddr::V4(ADMIN_LOOPBACK_V4));
        // M2 默认：Origin 白名单为空（拒绝带 Origin 的请求），admin token 为空（写端点关闭）
        assert!(cfg.security.allowed_origins.is_empty());
        assert!(cfg.security.allowed_hosts.is_empty());
        assert!(!cfg.admin_enabled());
    }

    #[test]
    fn loopback_assertion_accepts_v4_and_v6() {
        assert!(assert_admin_bind_is_loopback(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok());
        assert!(assert_admin_bind_is_loopback(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_ok());
    }

    #[test]
    fn loopback_assertion_rejects_non_loopback() {
        // 契约核心安全断言：管理面绑非回环必须报错
        let err =
            assert_admin_bind_is_loopback(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))).unwrap_err();
        assert!(matches!(err, AdminBindError::NonLoopback(_)));
        assert!(assert_admin_bind_is_loopback(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).is_err());
    }

    #[test]
    fn parse_full_toml_config() {
        let raw = r#"
device_name = "test-node"

[data_plane]
bind = "127.0.0.1"
port = 9765

[admin_plane]
bind = "127.0.0.1"
port = 9766

[security]
allowed_origins = ["http://localhost:5173"]
allowed_hosts = ["127.0.0.1:9765"]

[storage]
data_dir = "/tmp/lanlink-test"
device_db = "dev.sqlite"

[admin]
token = "s3cret"
"#;
        let cfg = DaemonConfig::from_toml_str(raw).expect("应能解析");
        assert_eq!(cfg.device_name, "test-node");
        assert_eq!(cfg.data_plane.port, 9765);
        assert_eq!(cfg.admin_bind_addr().port(), 9766);
        assert_eq!(cfg.security.allowed_origins, vec!["http://localhost:5173"]);
        assert_eq!(
            cfg.device_db_path(),
            PathBuf::from("/tmp/lanlink-test/dev.sqlite")
        );
        assert!(cfg.admin_enabled());
        assert!(cfg.check_admin_token("s3cret"));
        assert!(!cfg.check_admin_token("wrong"));
        assert!(!cfg.check_admin_token(""));
    }

    #[test]
    fn partial_toml_falls_back_to_defaults() {
        let raw = r#"
[data_plane]
port = 9765
"#;
        let cfg = DaemonConfig::from_toml_str(raw).expect("部分配置应可解析");
        assert_eq!(cfg.data_plane.port, 9765);
        assert_eq!(cfg.admin_plane.port, DEFAULT_ADMIN_PORT);
        assert_eq!(cfg.data_plane.bind, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn unknown_field_is_rejected() {
        // 防配置拼写漂移（deny_unknown_fields）
        let raw = r#"
[data_plane]
prot = 9765
"#;
        let err = DaemonConfig::from_toml_str(raw).unwrap_err();
        assert!(format!("{err}").contains("TOML"), "{err}");
    }

    #[test]
    fn load_missing_file_falls_back_to_default() {
        let cfg = DaemonConfig::load_or_default(Path::new("/nonexistent/config.toml"))
            .expect("缺文件应回退默认配置");
        assert_eq!(cfg.data_plane.port, DEFAULT_DATA_PORT);
    }

    #[test]
    fn constant_time_compare_respects_length_and_content() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(constant_time_eq("", ""));
    }
}
