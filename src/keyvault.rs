//! 控制端密钥账本（`keys.sqlite`，契约 §12.1 + 任务书 C4 节）。
//!
//! 表结构：
//! - `key_pairs(key_id PK, public_key_b64 UNIQUE, private_key_enc BLOB, created_at)`
//!   ——私钥 **AES-256-GCM 加密**后入库（绝不落明文）；
//! - `credentials(jti PK, key_id, host_alias, scopes_json, ws_json, ws_all,
//!   ttl_seconds, created_at, expires_at, signed_token, status)`
//!   ——签发即计时的令牌账本；
//! - `hosts(alias PK, ip, port, peer_pubkey_b64, fingerprint)`——目标主机登记。
//!
//! KEK（密钥加密密钥）存储双轨（契约 §3：keyring 3）：
//! 1. **优先** OS keyring（macOS Keychain / Windows Credential Manager /
//!    Linux secret-service）：随机 32 字节 KEK 保存在服务 lanlink 的 kek 条目；
//! 2. Unix 首次建库时系统存储不可用，可使用独立随机密钥文件（0600）。
//!    已存在的账本禁止在钥匙串锁定时改用另一把密钥。
//!
//! 加密形态：`private_key_enc = nonce(12B) ‖ ciphertext(32B) ‖ tag(16B)`
//! （AES-256-GCM；nonce 随机，KEK 固定）。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};

/// KEK 长度（AES-256）。
pub const KEK_LEN: usize = 32;
/// GCM nonce 长度。
pub const NONCE_LEN: usize = 12;
/// keyring 服务名。
pub const KEYRING_SERVICE: &str = "lanlink";
/// keyring 用户名（KEK 条目）。
pub const KEYRING_USER: &str = "kek";
/// 降级 KEK 文件（相对 home；0600）。
pub const FALLBACK_KEK_FILE: &str = ".lanlink/kek";
/// KEK 来源（审计与测试用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KekSource {
    /// OS keyring（首选）。
    Keyring,
    /// 0600 随机密钥文件。
    FallbackFile,
}

/// 账本错误。
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// 数据库操作失败。
    #[error("账本数据库错误: {0}")]
    Db(#[from] sqlx::Error),
    /// IO 失败。
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    /// KEK 不可用（keyring 与降级路径均失败）。
    #[error("KEK 不可用: {0}")]
    Kek(String),
    /// 解密失败（KEK 不匹配或密文损坏）。
    #[error("私钥解密失败（KEK 不匹配或数据损坏）")]
    Decrypt,
    /// 记录不存在。
    #[error("记录不存在: {0}")]
    NotFound(String),
    /// 唯一约束冲突（重复 init 等）。
    #[error("记录已存在: {0}")]
    Conflict(String),
}

/// KEK 句柄（Clone 共享）。
#[derive(Clone)]
pub struct Kek {
    bytes: Arc<[u8; KEK_LEN]>,
    source: KekSource,
}

impl Kek {
    /// KEK 字节（只读）。
    #[must_use]
    pub fn bytes(&self) -> &[u8; KEK_LEN] {
        &self.bytes
    }

    /// KEK 来源。
    #[must_use]
    pub fn source(&self) -> KekSource {
        self.source.clone()
    }
}

/// 为本地账本创建私有目录。仅修改程序自己的专用目录。
fn ledger_dir() -> Result<PathBuf, LedgerError> {
    let path = dirs_home()
        .ok_or_else(|| LedgerError::Kek("没有用户目录".into()))?
        .join(".lanlink");
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&path)?;
    if !path.symlink_metadata()?.is_dir() {
        return Err(LedgerError::Kek("账本目录必须为真实目录".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(path)
}

fn private_file(path: &Path, exclusive: bool) -> Result<std::fs::File, LedgerError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .create_new(exclusive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
        return Err(LedgerError::Kek("账本文件类型无效".into()));
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(LedgerError::Kek("账本文件不能是链接".into()));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn read_file_key(path: &Path) -> Result<Kek, LedgerError> {
    use std::io::Read;
    let mut bytes = [0; KEK_LEN];
    let mut file = private_file(path, false)?;
    if file.metadata()?.len() != KEK_LEN as u64 {
        return Err(LedgerError::Kek("本地密钥长度有误，拒绝覆盖".into()));
    }
    file.read_exact(&mut bytes)?;
    Ok(kek_from_bytes(bytes, KekSource::FallbackFile))
}

fn fresh_key() -> Result<[u8; KEK_LEN], LedgerError> {
    let mut out = [0; KEK_LEN];
    getrandom::fill(&mut out).map_err(|e| LedgerError::Kek(e.to_string()))?;
    Ok(out)
}

/// 初始化由跨进程文件锁串行化。持久后端丢失或访问失败时，不重置已有账本。
pub fn load_or_create_kek() -> Result<Kek, LedgerError> {
    let dir = ledger_dir()?;
    let lock = private_file(&dir.join("key-init.lock"), false)?;
    lock.lock()?;
    let path = dir.join("kek.v2");
    let system_marker = dir.join("keyring.v2");
    let file_marker = dir.join("file.v2");
    let system = system_marker.try_exists()?;
    if path.try_exists()? {
        if system {
            return Err(LedgerError::Kek("发现多种密钥来源，请核对备份".into()));
        }
        let key = read_file_key(&path)?;
        private_file(&file_marker, false)?;
        return Ok(key);
    }
    if file_marker.try_exists()? {
        return Err(LedgerError::Kek(
            "缺少原密钥文件 kek.v2，请从备份恢复".into(),
        ));
    }
    let legacy = fallback_kek_path()?.try_exists()?;
    let existing = dir.join("keys.sqlite").try_exists()?;
    let first = !system && (!existing || legacy);
    let use_file = cfg!(unix)
        && std::env::var_os("LANLINK_KEY_STORE").as_deref() == Some(std::ffi::OsStr::new("file"));
    if !use_file && let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
        let stored = match entry.get_password() {
            Ok(key) => Some(key),
            Err(keyring::Error::NoEntry) if first => {
                let key = encode_hex(&fresh_key()?);
                if entry.set_password(&key).is_ok() {
                    private_file(&system_marker, false)?;
                    let verify = entry
                        .get_password()
                        .map_err(|_| LedgerError::Kek("无法读回刚保存的系统密钥".into()))?;
                    if key != verify {
                        return Err(LedgerError::Kek("系统密钥回读不一致".into()));
                    }
                    Some(verify)
                } else {
                    None
                }
            }
            Err(_) => None,
        };
        if let Some(value) = stored {
            let key =
                decode_hex32(&value).ok_or_else(|| LedgerError::Kek("钥匙串内容无效".into()))?;
            private_file(&system_marker, false)?;
            return Ok(kek_from_bytes(key, KekSource::Keyring));
        }
    }
    if !first || !cfg!(unix) {
        return Err(LedgerError::Kek(
            "无法访问原密钥，请解锁系统存储或恢复备份".into(),
        ));
    }
    let key = fresh_key()?;
    write_protected_file(&path, &key)?;
    private_file(&file_marker, false)?;
    tracing::warn!("账本使用本机私有文件保存随机密钥，请妥善保管");
    Ok(kek_from_bytes(key, KekSource::FallbackFile))
}

/// 用指定 KEK 创建（测试注入用；跳过 keyring/文件探测）。
#[must_use]
pub fn kek_from_bytes(bytes: [u8; KEK_LEN], source: KekSource) -> Kek {
    Kek {
        bytes: Arc::new(bytes),
        source,
    }
}

/// 降级 KEK 文件路径（`~/.lanlink/kek`；home 不可得时报错）。
fn fallback_kek_path() -> Result<PathBuf, LedgerError> {
    let home = dirs_home().ok_or_else(|| LedgerError::Kek("无法确定 home 目录".into()))?;
    Ok(home.join(FALLBACK_KEK_FILE))
}

/// home 目录（三平台：USERPROFILE / HOME）。
fn dirs_home() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// 临时文件先以私有权限写完并同步，再以不覆盖目标的方式发布。
fn write_protected_file(path: &Path, bytes: &[u8; KEK_LEN]) -> Result<(), LedgerError> {
    use std::io::Write;
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut file = private_file(&temp, true)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::hard_link(&temp, path)
    })();
    let _ = std::fs::remove_file(&temp);
    Ok(result?)
}

/// hex 解码 32 字节（失败返回 None）。
fn decode_hex32(hex: &str) -> Option<[u8; KEK_LEN]> {
    if hex.len() != KEK_LEN * 2 || !hex.is_ascii() {
        return None;
    }
    let mut arr = [0u8; KEK_LEN];
    for (i, byte) in arr.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(arr)
}

/// hex 编码。
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(*b & 0x0f) as usize] as char);
    }
    out
}

/// AES-256-GCM 加密（KEK 固定；nonce 随机）。
///
/// 输出形态：`nonce(12B) ‖ ciphertext ‖ tag(16B)`。
pub fn encrypt_private_key(kek: &Kek, plaintext: &[u8]) -> Result<Vec<u8>, LedgerError> {
    let cipher = Aes256Gcm::new_from_slice(kek.bytes())
        .map_err(|e| LedgerError::Kek(format!("AES cipher 初始化失败: {e}")))?;
    let nonce_bytes = crate::rng::random_bytes(NONCE_LEN);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| LedgerError::Kek("AES-GCM 加密失败".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// AES-256-GCM 解密（输入为 [`encrypt_private_key`] 输出）。
pub fn decrypt_private_key(kek: &Kek, blob: &[u8]) -> Result<Vec<u8>, LedgerError> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(LedgerError::Decrypt);
    }
    let cipher = Aes256Gcm::new_from_slice(kek.bytes())
        .map_err(|e| LedgerError::Kek(format!("AES cipher 初始化失败: {e}")))?;
    let (nonce, rest) = blob.split_at(NONCE_LEN);
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), rest)
        .map_err(|_| LedgerError::Decrypt)?;
    Ok(plaintext)
}

/// 密钥账本（keys.sqlite）。
#[derive(Clone)]
pub struct KeyLedger {
    pool: SqlitePool,
    kek: Kek,
}

/// 一条密钥记录。
#[derive(Debug, Clone)]
pub struct KeyPairRow {
    /// key_id（kid）。
    pub key_id: String,
    /// 公钥 b64。
    pub public_key_b64: String,
    /// 私钥密文（nonce‖ct‖tag）。
    pub private_key_enc: Vec<u8>,
    /// 创建时间（Unix 秒）。
    pub created_at: i64,
}

/// 一条凭证记录。
#[derive(Debug, Clone)]
pub struct CredentialRow {
    /// jti（全局唯一）。
    pub jti: String,
    /// 归属 key_id。
    pub key_id: String,
    /// 目标主机别名。
    pub host_alias: String,
    /// 授权 scope（JSON）。
    pub scopes_json: String,
    /// 工作区（JSON）。
    pub ws_json: String,
    /// 是否全部工作区。
    pub ws_all: bool,
    /// 有效期秒。
    pub ttl_seconds: i64,
    /// 签发时间。
    pub created_at: i64,
    /// 过期时间。
    pub expires_at: i64,
    /// 是否已得到目标设备的单条吊销确认。
    pub pushed_to_target: bool,
    /// 状态：active / revoked / expired。
    pub status: String,
}

/// 一条主机记录。
#[derive(Debug, Clone)]
pub struct HostRow {
    /// 别名（PK）。
    pub alias: String,
    /// IP。
    pub ip: String,
    /// 端口。
    pub port: u16,
    /// 对端公钥 b64（可空）。
    pub peer_pubkey_b64: Option<String>,
    /// 指纹（可空）。
    pub fingerprint: Option<String>,
}

impl KeyLedger {
    /// 打开（或创建）账本数据库并执行幂等建表。
    ///
    /// 连接方式与 [`crate::db::DeviceDb::open`] 对齐：`SqliteConnectOptions`
    /// 直给文件路径 + `create_if_missing(true)` + 父目录 `create_dir_all`，
    /// **不走 `sqlite://` URL 拼接**——sqlx 0.8.6 实测对绝对路径 URL
    /// （`sqlite:///abs/path`）的解析会丢路径层级，code 14 unable to
    /// open database file（探针复现，见 2026-12-29 修复记录）。
    pub async fn open(path: impl AsRef<Path>, kek: Kek) -> Result<Self, LedgerError> {
        Self::open_with_previous(path.as_ref(), kek, None).await
    }

    /// 系统凭证服务可能阻塞，避免在 Tokio 执行线程上调用它。
    pub async fn open_default() -> Result<Self, LedgerError> {
        let (dir, current, legacy) = tokio::task::spawn_blocking(|| -> Result<_, LedgerError> {
            let current = load_or_create_kek()?;
            let dir = ledger_dir()?;
            let path = fallback_kek_path()?;
            let legacy = if path.try_exists()? { Some(path) } else { None };
            Ok((dir, current, legacy))
        })
        .await
        .map_err(|e| LedgerError::Kek(e.to_string()))??;
        Self::open_with_previous(&dir.join("keys.sqlite"), current, legacy.as_deref()).await
    }

    async fn open_with_previous(
        path: &Path,
        kek: Kek,
        legacy: Option<&Path>,
    ) -> Result<Self, LedgerError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        private_file(path, false)?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .pragma("secure_delete", "ON")
            .create_if_missing(false);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        Self::ensure_schema(&pool).await?;
        Self::protect_legacy(&pool, &kek, legacy).await?;
        Ok(Self { pool, kek })
    }

    /// 老账本按事务重包私钥并保护原有凭证。验证失败则回滚整次迁移。
    async fn protect_legacy(
        pool: &SqlitePool,
        kek: &Kek,
        legacy: Option<&Path>,
    ) -> Result<(), LedgerError> {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let check: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT v FROM ledger_meta WHERE k='key_check_v2'")
                .fetch_optional(&mut *tx)
                .await?;
        const MARKER: &[u8] = b"lanlink:ledger:v2";
        if let Some(check) = check {
            if decrypt_private_key(kek, &check)? != MARKER {
                return Err(LedgerError::Decrypt);
            }
            tx.commit().await?;
            return Ok(());
        }
        let keys = sqlx::query("SELECT key_id, private_key_enc FROM key_pairs")
            .fetch_all(&mut *tx)
            .await?;
        for row in keys {
            let blob: Vec<u8> = row.try_get("private_key_enc")?;
            if decrypt_private_key(kek, &blob).is_err() {
                let old = read_file_key(legacy.ok_or(LedgerError::Decrypt)?)?;
                let plain = decrypt_private_key(&old, &blob)?;
                sqlx::query("UPDATE key_pairs SET private_key_enc=? WHERE key_id=?")
                    .bind(encrypt_private_key(kek, &plain)?)
                    .bind(row.try_get::<String, _>("key_id")?)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let rows = sqlx::query("SELECT jti,signed_token FROM credentials")
            .fetch_all(&mut *tx)
            .await?;
        for row in rows {
            let token: String = row.try_get("signed_token")?;
            sqlx::query("UPDATE credentials SET signed_token=? WHERE jti=?")
                .bind(seal_token(kek, &token)?)
                .bind(row.try_get::<String, _>("jti")?)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO ledger_meta(k,v) VALUES('key_check_v2',?)")
            .bind(encrypt_private_key(kek, MARKER)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 内存库（测试用）。
    pub async fn open_in_memory(kek: Kek) -> Result<Self, LedgerError> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        // 复用 open 的建表逻辑：直接调用私有建表（同进程同 DDL）
        Self::ensure_schema(&pool).await?;
        Ok(Self { pool, kek })
    }

    /// 建表（open 与 open_in_memory 共用）。
    async fn ensure_schema(pool: &SqlitePool) -> Result<(), LedgerError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS key_pairs (
                key_id          TEXT PRIMARY KEY,
                public_key_b64  TEXT NOT NULL UNIQUE,
                private_key_enc BLOB NOT NULL,
                created_at      INTEGER NOT NULL
            )",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS credentials (
                jti          TEXT PRIMARY KEY,
                key_id       TEXT NOT NULL,
                host_alias   TEXT NOT NULL,
                scopes_json  TEXT NOT NULL,
                ws_json      TEXT NOT NULL,
                ws_all       INTEGER NOT NULL DEFAULT 0,
                ttl_seconds  INTEGER NOT NULL,
                created_at   INTEGER NOT NULL,
                expires_at   INTEGER NOT NULL,
                signed_token TEXT NOT NULL,
                status       TEXT NOT NULL DEFAULT 'active'
                             CHECK (status IN ('active', 'revoked', 'expired'))
            )",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS hosts (
                alias           TEXT PRIMARY KEY,
                ip              TEXT NOT NULL,
                port            INTEGER NOT NULL,
                peer_pubkey_b64 TEXT,
                fingerprint     TEXT
            )",
        )
        .execute(pool)
        .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS ledger_meta(k TEXT PRIMARY KEY,v BLOB NOT NULL)")
            .execute(pool)
            .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS revocations(
            jti TEXT PRIMARY KEY, key_id TEXT NOT NULL, pushed_to_target INTEGER NOT NULL DEFAULT 0)")
            .execute(pool).await?;
        Ok(())
    }

    /// 标记本地状态与待推送记录必须一起提交。已有记录允许重发。
    pub async fn queue_revocation(&self, jti: &str) -> Result<String, LedgerError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let kid: String = sqlx::query_scalar("SELECT key_id FROM credentials WHERE jti=?1")
            .bind(jti)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| LedgerError::NotFound(jti.into()))?;
        sqlx::query("UPDATE credentials SET status='revoked' WHERE jti=?1")
            .bind(jti)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO revocations(jti,key_id,pushed_to_target) VALUES(?1,?2,0)
            ON CONFLICT(jti) DO NOTHING",
        )
        .bind(jti)
        .bind(&kid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(kid)
    }

    pub async fn acknowledge_revocation(&self, jti: &str, kid: &str) -> Result<(), LedgerError> {
        let res =
            sqlx::query("UPDATE revocations SET pushed_to_target=1 WHERE jti=?1 AND key_id=?2")
                .bind(jti)
                .bind(kid)
                .execute(&self.pool)
                .await?;
        if res.rows_affected() != 1 {
            return Err(LedgerError::NotFound(jti.to_owned()));
        }
        Ok(())
    }

    /// KEK 句柄（测试断言用）。
    #[must_use]
    pub fn kek(&self) -> &Kek {
        &self.kek
    }

    /// 插入密钥对（私钥 AES-GCM 加密入库；重复 key_id → Conflict）。
    pub async fn insert_key_pair(
        &self,
        key_id: &str,
        public_key_b64: &str,
        private_key_plain: &[u8],
        created_at: i64,
    ) -> Result<(), LedgerError> {
        let enc = encrypt_private_key(&self.kek, private_key_plain)?;
        let res = sqlx::query(
            "INSERT INTO key_pairs(key_id, public_key_b64, private_key_enc, created_at)
             VALUES(?1, ?2, ?3, ?4)",
        )
        .bind(key_id)
        .bind(public_key_b64)
        .bind(&enc)
        .bind(created_at)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
                Err(LedgerError::Conflict(key_id.to_string()))
            }
            Err(e) => Err(LedgerError::Db(e)),
        }
    }

    /// 读取密钥对（解密私钥返回；不存在 → NotFound）。
    pub async fn get_key_pair(&self, key_id: &str) -> Result<KeyPairRow, LedgerError> {
        let row = sqlx::query(
            "SELECT key_id, public_key_b64, private_key_enc, created_at
             FROM key_pairs WHERE key_id = ?1",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LedgerError::NotFound(key_id.to_string()))?;
        Ok(KeyPairRow {
            key_id: row.try_get("key_id").unwrap_or_default(),
            public_key_b64: row.try_get("public_key_b64").unwrap_or_default(),
            private_key_enc: row.try_get("private_key_enc").unwrap_or_default(),
            created_at: row.try_get("created_at").unwrap_or(0),
        })
    }

    /// 解密指定密钥对的私钥（明文 32 字节 seed）。
    pub async fn decrypt_private_key(&self, key_id: &str) -> Result<Vec<u8>, LedgerError> {
        let row = self.get_key_pair(key_id).await?;
        decrypt_private_key(&self.kek, &row.private_key_enc)
    }

    /// 列出全部密钥对（不含私钥）。
    pub async fn list_key_pairs(&self) -> Result<Vec<KeyPairRow>, LedgerError> {
        let rows = sqlx::query(
            "SELECT key_id, public_key_b64, private_key_enc, created_at
             FROM key_pairs ORDER BY created_at DESC, key_id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| KeyPairRow {
                key_id: row.try_get("key_id").unwrap_or_default(),
                public_key_b64: row.try_get("public_key_b64").unwrap_or_default(),
                private_key_enc: row.try_get("private_key_enc").unwrap_or_default(),
                created_at: row.try_get("created_at").unwrap_or(0),
            })
            .collect())
    }

    /// 插入凭证记录（签发即计时）。
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_credential(
        &self,
        jti: &str,
        key_id: &str,
        host_alias: &str,
        scopes: &[String],
        ws: &[String],
        ws_all: bool,
        ttl_seconds: i64,
        created_at: i64,
        expires_at: i64,
        signed_token: &str,
    ) -> Result<(), LedgerError> {
        let scopes_json = serde_json::to_string(scopes).unwrap_or_else(|_| "[]".into());
        let ws_json = serde_json::to_string(ws).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "INSERT INTO credentials(jti, key_id, host_alias, scopes_json, ws_json,
                 ws_all, ttl_seconds, created_at, expires_at, signed_token, status)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active')",
        )
        .bind(jti)
        .bind(key_id)
        .bind(host_alias)
        .bind(&scopes_json)
        .bind(&ws_json)
        .bind(i64::from(ws_all))
        .bind(ttl_seconds)
        .bind(created_at)
        .bind(expires_at)
        .bind(seal_token(&self.kek, signed_token)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 列出凭证（可选按 key_id 过滤；按 created_at 倒序）。
    pub async fn list_credentials(
        &self,
        key_id: Option<&str>,
    ) -> Result<Vec<CredentialRow>, LedgerError> {
        let rows = match key_id {
            Some(k) => {
                sqlx::query(
                    "SELECT jti, key_id, host_alias, scopes_json, ws_json, ws_all,
                        ttl_seconds, created_at, expires_at, status,
                        COALESCE((SELECT pushed_to_target FROM revocations WHERE revocations.jti=credentials.jti),0) AS pushed
                 FROM credentials WHERE key_id = ?1
                 ORDER BY created_at DESC, jti",
                )
                .bind(k)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT jti, key_id, host_alias, scopes_json, ws_json, ws_all,
                        ttl_seconds, created_at, expires_at, status,
                        COALESCE((SELECT pushed_to_target FROM revocations WHERE revocations.jti=credentials.jti),0) AS pushed
                 FROM credentials ORDER BY created_at DESC, jti",
                )
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows.iter().map(credential_row_from).collect())
    }

    /// 标记凭证吊销（本地标记；幂等）。
    pub async fn revoke_credential(&self, jti: &str) -> Result<bool, LedgerError> {
        let res = sqlx::query(
            "UPDATE credentials SET status = 'revoked' WHERE jti = ?1 AND status = 'active'",
        )
        .bind(jti)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// 全部 active 凭证标记过期（紧急全量吊销的本地侧；返回条数）。
    pub async fn expire_all_credentials(&self) -> Result<usize, LedgerError> {
        let res = sqlx::query("UPDATE credentials SET status = 'expired' WHERE status = 'active'")
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() as usize)
    }

    ///  Upsert 主机登记。
    pub async fn upsert_host(
        &self,
        alias: &str,
        ip: &str,
        port: u16,
        peer_pubkey_b64: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<(), LedgerError> {
        sqlx::query(
            "INSERT INTO hosts(alias, ip, port, peer_pubkey_b64, fingerprint)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(alias) DO UPDATE SET
                 ip = excluded.ip,
                 port = excluded.port,
                 peer_pubkey_b64 = excluded.peer_pubkey_b64,
                 fingerprint = excluded.fingerprint",
        )
        .bind(alias)
        .bind(ip)
        .bind(port as i64)
        .bind(peer_pubkey_b64)
        .bind(fingerprint)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 列出主机。
    pub async fn list_hosts(&self) -> Result<Vec<HostRow>, LedgerError> {
        let rows = sqlx::query(
            "SELECT alias, ip, port, peer_pubkey_b64, fingerprint FROM hosts ORDER BY alias",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| HostRow {
                alias: row.try_get("alias").unwrap_or_default(),
                ip: row.try_get("ip").unwrap_or_default(),
                port: row.try_get::<i64, _>("port").unwrap_or(0) as u16,
                peer_pubkey_b64: row.try_get("peer_pubkey_b64").ok().flatten(),
                fingerprint: row.try_get("fingerprint").ok().flatten(),
            })
            .collect())
    }
}

fn seal_token(kek: &Kek, value: &str) -> Result<String, LedgerError> {
    Ok(format!(
        "enc1:{}",
        URL_SAFE_NO_PAD.encode(encrypt_private_key(kek, value.as_bytes())?)
    ))
}

/// 凭证行解码（SQL 行 → 结构）。
fn credential_row_from(row: &sqlx::sqlite::SqliteRow) -> CredentialRow {
    CredentialRow {
        jti: row.try_get("jti").unwrap_or_default(),
        key_id: row.try_get("key_id").unwrap_or_default(),
        host_alias: row.try_get("host_alias").unwrap_or_default(),
        scopes_json: row.try_get("scopes_json").unwrap_or_default(),
        ws_json: row.try_get("ws_json").unwrap_or_default(),
        ws_all: row.try_get::<i64, _>("ws_all").unwrap_or(0) != 0,
        ttl_seconds: row.try_get("ttl_seconds").unwrap_or(0),
        created_at: row.try_get("created_at").unwrap_or(0),
        expires_at: row.try_get("expires_at").unwrap_or(0),
        pushed_to_target: row.try_get("pushed").unwrap_or(false),
        status: row.try_get("status").unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let kek = kek_from_bytes([7u8; KEK_LEN], KekSource::FallbackFile);
        let plaintext = b"secret-ed25519-seed-32-bytes!!!!";
        let blob = encrypt_private_key(&kek, plaintext).unwrap();
        // 密文 ≠ 明文（非明文落库断言的基础）
        assert_ne!(&blob[..], &plaintext[..]);
        // nonce 随机：两次加密同一明文，密文不同
        let blob2 = encrypt_private_key(&kek, plaintext).unwrap();
        assert_ne!(blob, blob2, "nonce 应随机");
        let decrypted = decrypt_private_key(&kek, &blob).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_kek_fails_decrypt() {
        let kek1 = kek_from_bytes([1u8; KEK_LEN], KekSource::FallbackFile);
        let kek2 = kek_from_bytes([2u8; KEK_LEN], KekSource::FallbackFile);
        let blob = encrypt_private_key(&kek1, b"data").unwrap();
        assert!(matches!(
            decrypt_private_key(&kek2, &blob),
            Err(LedgerError::Decrypt)
        ));
    }

    #[tokio::test]
    async fn ledger_key_pair_encrypted_at_rest() {
        let kek = kek_from_bytes([9u8; KEK_LEN], KekSource::FallbackFile);
        let ledger = KeyLedger::open_in_memory(kek).await.unwrap();
        let plain = crate::rng::random_bytes(32);
        ledger
            .insert_key_pair("kid-1", "pub-b64", &plain, 1_800_000_000)
            .await
            .unwrap();
        // 库内密文 ≠ 明文
        let row = ledger.get_key_pair("kid-1").await.unwrap();
        assert_ne!(row.private_key_enc, plain.to_vec());
        // 解密还原
        let decrypted = ledger.decrypt_private_key("kid-1").await.unwrap();
        assert_eq!(decrypted, plain.to_vec());
        // 重复插入 → Conflict
        let err = ledger
            .insert_key_pair("kid-1", "pub-b64-2", &plain, 1_800_000_001)
            .await
            .unwrap_err();
        assert!(matches!(err, LedgerError::Conflict(_)));
    }

    #[tokio::test]
    async fn ledger_credentials_and_hosts() {
        let kek = kek_from_bytes([3u8; KEK_LEN], KekSource::FallbackFile);
        let ledger = KeyLedger::open_in_memory(kek).await.unwrap();
        let scopes = vec!["sysinfo".to_string()];
        ledger
            .insert_credential(
                "jti-1",
                "kid-1",
                "host-a",
                &scopes,
                &[],
                false,
                3600,
                1_800_000_000,
                1_800_003_600,
                "token-str",
            )
            .await
            .unwrap();
        let creds = ledger.list_credentials(None).await.unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].jti, "jti-1");
        assert_eq!(creds[0].status, "active");
        assert!(ledger.revoke_credential("jti-1").await.unwrap());
        assert!(!ledger.revoke_credential("jti-1").await.unwrap(), "幂等");
        let creds = ledger.list_credentials(Some("kid-1")).await.unwrap();
        assert_eq!(creds[0].status, "revoked");

        ledger
            .upsert_host("host-a", "127.0.0.1", 8765, None, None)
            .await
            .unwrap();
        ledger
            .upsert_host("host-a", "127.0.0.2", 8766, Some("pk"), Some("fp"))
            .await
            .unwrap();
        let hosts = ledger.list_hosts().await.unwrap();
        assert_eq!(hosts.len(), 1, "upsert 应去重");
        assert_eq!(hosts[0].port, 8766);
    }

    /// 回归（2026-12-29）：`KeyLedger::open` 曾用 `format!("sqlite://{path}")`
    /// 拼 URL，sqlx 0.8.6 对绝对路径解析失败（code 14 unable to open
    /// database file）。改为 `SqliteConnectOptions::filename` 后，
    /// 绝对路径/相对路径/父目录不存在三种情形都必须能开库+建表。
    #[tokio::test]
    async fn ledger_opens_absolute_and_relative_paths() {
        let dir = std::env::temp_dir().join(format!(
            "lanhands-keyvault-regress-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let kek = kek_from_bytes([5u8; KEK_LEN], KekSource::FallbackFile);

        // 1. 绝对路径 + 父目录不存在（open 内部 create_dir_all 兜底）
        let abs = dir.join("nested").join("keys.sqlite");
        let ledger = KeyLedger::open(&abs, kek.clone())
            .await
            .expect("绝对路径应可开库");
        assert!(
            Path::new(abs.to_str().expect("路径应为 UTF-8")).exists(),
            "库文件应已创建: {}",
            abs.display()
        );
        // 建表就位（插入一行即证明）
        let plain = crate::rng::random_bytes(32);
        ledger
            .insert_key_pair("kid-abs", "pub-abs", &plain, 1_800_000_000)
            .await
            .expect("建表后应可插入");
        assert_eq!(
            ledger.decrypt_private_key("kid-abs").await.unwrap(),
            plain.to_vec()
        );
        drop(ledger);

        // 2. 相对路径（cwd 相对；测试内 chdir 不可行 → 用当前目录下的临时名）
        let rel_name = format!("lanhands-keyvault-rel-{}.sqlite", std::process::id());
        let rel = std::path::Path::new(&rel_name);
        let ledger2 = KeyLedger::open(rel, kek).await.expect("相对路径应可开库");
        ledger2
            .insert_key_pair("kid-rel", "pub-rel", b"rel-secret", 1_800_000_001)
            .await
            .expect("相对路径库应可写");
        drop(ledger2);
        let _ = std::fs::remove_file(rel);

        // 3. 重复 open 同一路径（幂等建表 + 数据保留）
        let ledger3 = KeyLedger::open(
            &abs,
            kek_from_bytes([5u8; KEK_LEN], KekSource::FallbackFile),
        )
        .await
        .expect("重复 open 应幂等");
        assert_eq!(
            ledger3.decrypt_private_key("kid-abs").await.unwrap(),
            plain.to_vec(),
            "重开后数据应保留"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallback_kek_path_under_home() {
        // 仅验证路径拼接逻辑（home 存在时）
        if let Some(home) = dirs_home() {
            let p = fallback_kek_path().unwrap();
            assert!(p.starts_with(home));
            assert!(p.ends_with("kek"));
        }
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    #[tokio::test]
    async fn ledger_upgrade_rolls_back_and_rewraps_existing_secrets() {
        let dir = std::env::temp_dir().join(format!("ledger-upgrade-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.sqlite");
        let old = kek_from_bytes([2; 32], KekSource::FallbackFile);
        let new = kek_from_bytes([5; 32], KekSource::Keyring);
        let db = KeyLedger::open(&path, old.clone()).await.unwrap();
        for id in ["one", "two"] {
            db.insert_key_pair(id, id, b"test-private", 1)
                .await
                .unwrap();
        }
        db.insert_credential(
            "a",
            "one",
            "example",
            &["sysinfo".into()],
            &[],
            false,
            36,
            0,
            36,
            "token",
        )
        .await
        .unwrap();
        sqlx::query("DELETE FROM ledger_meta")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE credentials SET signed_token='old-plaintext-token'")
            .execute(&db.pool)
            .await
            .unwrap();
        db.pool.close().await;
        assert!(KeyLedger::open(&path, new.clone()).await.is_err());
        let old_file = dir.join("kek");
        write_protected_file(&old_file, old.bytes()).unwrap();
        let upgraded = KeyLedger::open_with_previous(&path, new.clone(), Some(&old_file))
            .await
            .unwrap();
        let token: String = sqlx::query_scalar("SELECT signed_token FROM credentials")
            .fetch_one(&upgraded.pool)
            .await
            .unwrap();
        assert!(token.starts_with("enc1:"));
        assert_eq!(
            decrypt_private_key(&new, &URL_SAFE_NO_PAD.decode(&token[5..]).unwrap()).unwrap(),
            b"old-plaintext-token"
        );
        assert_eq!(
            upgraded.decrypt_private_key("two").await.unwrap(),
            b"test-private"
        );
        upgraded.pool.close().await;
        assert!(KeyLedger::open(&path, old).await.is_err());
        let reopened = KeyLedger::open(&path, new).await.unwrap();
        assert_eq!(
            reopened.decrypt_private_key("one").await.unwrap(),
            b"test-private"
        );
        reopened.pool.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
