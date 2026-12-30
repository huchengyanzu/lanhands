//! 凭证模块：Ed25519 JWS-like 紧凑串（契约 CONTRACT.md §5）。
//!
//! 格式：`base64url(header).base64url(payload).base64url(sig)`（无 padding）。
//! - header:  `{ alg: "EdDSA", typ: "kc+v1", kid }`
//! - payload: `{ jti, sub, owner_kid, iat, exp, dur, scopes[], ws[], ws_all, max_jobs, job_ttl }`
//!
//! 契约字段名微调（见 CONTRACT.md §0 变更日志）：契约 §5 写作 `ownerKid`，
//! 实现按 serde 惯用 snake_case 序列化为 `owner_kid`；这是**实现细节层面的
//! 命名规范化**，语义不变，已在契约变更日志登记。
//!
//! 有效期规则（契约 §5）：
//! - 用户输入小时支持两位小数，换算 `round(hours * 3600)`；拒三位小数。
//! - 上限 7,776,000s（90 天）；最小 36s（0.01h）。
//! - 时钟偏斜容忍 ±60s（exp/iat 两端各放宽）。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clock::DynClock;
use crate::scope;

/// 凭证头算法（契约 §5）。
pub const ALG_EDDSA: &str = "EdDSA";
/// 凭证头类型标识（契约 §5）。
pub const TYPE_KC_V1: &str = "kc+v1";
/// 有效期上限：90 天 = 7,776,000 秒（契约 §5）。
pub const MAX_DURATION_SECS: i64 = 7_776_000;
/// 有效期下限：0.01h = 36 秒（契约 §5）。
pub const MIN_DURATION_SECS: i64 = 36;
/// 默认 job_ttl（契约 §5：默认 3600s）。
pub const DEFAULT_JOB_TTL_SECS: i64 = 3600;
/// 时钟偏斜容忍 ±60s（契约 §5）。
pub const CLOCK_SKEW_SECS: i64 = 60;
/// 一小时秒数。
pub const SECS_PER_HOUR: f64 = 3600.0;
/// 配对码有效期：5 分钟（契约 §5）。
pub const PAIR_CODE_TTL_SECS: i64 = 300;

/// 凭证头（明文部分，不参与签名保护之外的语义）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialHeader {
    /// 固定 `"EdDSA"`。
    pub alg: String,
    /// 固定 `"kc+v1"`。
    pub typ: String,
    /// 密钥 ID（kid）；对应 `trusted_keys.key_id`。
    pub kid: String,
}

impl CredentialHeader {
    /// 构造合法头。
    #[must_use]
    pub fn new(kid: impl Into<String>) -> Self {
        Self {
            alg: ALG_EDDSA.to_string(),
            typ: TYPE_KC_V1.to_string(),
            kid: kid.into(),
        }
    }
}

/// 凭证载荷（签名保护的部分）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CredentialPayload {
    /// 全局唯一 ID（UUIDv4）；吊销表按 jti 精确匹配（契约 §6/§11）。
    pub jti: String,
    /// 签发者标识（设备名或操作者）。
    pub sub: String,
    /// 归属 kid（B 模型归因；无 tgt 字段，契约 §5）。
    pub owner_kid: String,
    /// 签发时间（Unix 秒）。
    pub iat: i64,
    /// 过期时间（Unix 秒）＝ iat + dur，签发时落定。
    pub exp: i64,
    /// 有效期秒数。
    pub dur: i64,
    /// 授权的 scope 列表（契约 §4 封闭集合）。
    pub scopes: Vec<String>,
    /// 授权的工作区绝对路径列表。
    pub ws: Vec<String>,
    /// 是否授权全部工作区（与具体 ws 列表互斥，契约 §6）。
    pub ws_all: bool,
    /// 最大并发任务数（M3 生效）。
    pub max_jobs: u32,
    /// 任务收尾宽限 TTL 秒（契约 §5：默认 3600）。
    pub job_ttl: i64,
}

impl CredentialPayload {
    /// 校验载荷自身的契约约束（scope 合法性、ws/ws_all 互斥、exp=iat+dur）。
    pub fn validate(&self) -> Result<(), CredentialError> {
        scope::validate_all(&self.scopes).map_err(|e| CredentialError::Malformed(e.to_string()))?;
        // 契约 §6：ws_all 与具体路径列表互斥
        if self.ws_all && !self.ws.is_empty() {
            return Err(CredentialError::MaliformWsConflict);
        }
        if self.scopes.is_empty() {
            return Err(CredentialError::EmptyScopes);
        }
        for path in &self.ws {
            let b = path.as_bytes();
            let drive = b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'/' | b'\\');
            if path.contains('\0') || !(path.starts_with('/') || drive || path.starts_with("\\\\"))
            {
                return Err(CredentialError::NonAbsoluteWorkspace(path.clone()));
            }
        }
        if [&self.jti, &self.owner_kid, &self.sub]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256)
            || self.iat.checked_add(self.dur) != Some(self.exp)
            || self.job_ttl < 0
            || self.exp.checked_add(self.job_ttl).is_none()
        {
            return Err(CredentialError::Malformed("凭证标识或时间字段无效".into()));
        }
        let pair = self.scopes.iter().any(|s| s == scope::SCOPE_PAIR);
        if pair {
            if self.sub != "pair-code"
                || self.max_jobs != 0
                || self.job_ttl != 0
                || !(1..=PAIR_CODE_TTL_SECS).contains(&self.dur)
            {
                return Err(CredentialError::Malformed("配对码用途或有效期无效".into()));
            }
        } else if self.sub == "pair-code"
            || self.max_jobs == 0
            || !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&self.dur)
        {
            return Err(CredentialError::Malformed(
                "访问凭证用途、并发配额或有效期无效".into(),
            ));
        }
        Ok(())
    }
}

/// 完整凭证（三段紧凑串解析后的结构）。
#[derive(Debug, Clone)]
pub struct Credential {
    /// 头。
    pub header: CredentialHeader,
    /// 载荷。
    pub payload: CredentialPayload,
    /// 原始紧凑串（审计与回显用）。
    pub raw: String,
}

/// 凭证相关错误。
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// 三段结构不完整或分隔符异常。
    #[error("凭证格式错误：应为 header.payload.signature 三段")]
    MalformedStructure,
    /// 段不是合法 base64url。
    #[error("凭证段 base64url 解码失败")]
    BadBase64,
    /// JSON 反序列化失败或字段缺失。
    #[error("凭证 JSON 解析失败: {0}")]
    Malformed(String),
    /// ws_all 与非空 ws 列表冲突。
    #[error("ws_all 与具体工作区列表互斥（契约 §6）")]
    MaliformWsConflict,
    /// 工作区路径不是绝对路径。
    #[error("工作区路径必须为绝对路径: {0}")]
    NonAbsoluteWorkspace(String),
    /// header 字段不符契约（alg/typ 错误）。
    #[error("凭证头不合规: {0}")]
    BadHeader(String),
    /// 签名算法不支持。
    #[error("不支持的签名算法: {0}")]
    UnsupportedAlgorithm(String),
    /// kid 在本地信任库中不存在（内部原因；对外统一模糊文案）。
    #[error("密钥未配对或已禁用: kid={0}")]
    UnknownKey(String),
    /// 签名校验失败（内部原因；对外统一模糊文案）。
    #[error("签名校验失败")]
    BadSignature,
    /// 凭证已过期（含 ±60s 偏斜）。
    #[error("凭证已过期（exp={exp}, now={now}）")]
    Expired { exp: i64, now: i64 },
    /// 签发时间在未来（超出偏斜容忍）。
    #[error("凭证签发时间在未来（iat={iat}, now={now}）")]
    NotYetValid { iat: i64, now: i64 },
    /// 凭证已被吊销。
    #[error("凭证已吊销")]
    Revoked,
    /// scope 不在凭证授权范围内。
    #[error("缺少 scope: {0}")]
    MissingScope(String),
    /// 路径越出工作区。
    #[error("路径越出工作区: {0}")]
    PathOutsideWorkspace(String),
    /// 有效期输入非法（精度/上下限）。
    #[error("有效期非法: {0}")]
    BadDuration(String),
    /// scope 列表为空（签发侧要求至少一个）。
    #[error("scope 列表不能为空")]
    EmptyScopes,
}

impl CredentialError {
    /// 契约 §10 的 errorCode 字面值（闭集，见 CONTRACT.md §10）。
    ///
    /// 鉴权链把内部错误映射到对外响应时使用本方法，保证"对外文案统一、
    /// 内部可区分"（契约 §6：unknown_key 与 bad_signature 文案一致）。
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            // 契约 §6：这两类对外统一"密钥无法验证"，但 errorCode 仍需可区分
            Self::UnknownKey(_) | Self::BadSignature => "unknown_key",
            Self::Revoked => "revoked",
            Self::Expired { .. } | Self::NotYetValid { .. } => "expired",
            Self::MissingScope(_) => "missing_scope",
            Self::PathOutsideWorkspace(_) => "path_outside_workspace",
            Self::MalformedStructure
            | Self::BadBase64
            | Self::Malformed(_)
            | Self::MaliformWsConflict
            | Self::NonAbsoluteWorkspace(_)
            | Self::BadHeader(_)
            | Self::BadDuration(_)
            | Self::EmptyScopes => "bad_request",
            Self::UnsupportedAlgorithm(_) => "bad_signature",
        }
    }

    /// 对外 HTTP 状态码（契约 §10 errorCode 表）。
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self.error_code() {
            "unknown_key" | "bad_signature" | "revoked" | "expired" => 401,
            "missing_scope" | "path_outside_workspace" | "origin_denied" => 403,
            "bad_request" => 400,
            _ => 500,
        }
    }

    /// 对外统一模糊文案（契约 §6：防 kid 枚举探测）。
    ///
    /// 密钥类失败一律返回本串，真实原因只进日志与审计。
    #[must_use]
    pub fn public_message(&self) -> &'static str {
        match self {
            Self::UnknownKey(_) | Self::BadSignature | Self::UnsupportedAlgorithm(_) => {
                "密钥无法验证"
            }
            Self::Revoked => "凭证已吊销",
            Self::Expired { .. } | Self::NotYetValid { .. } => "凭证已过期",
            Self::MissingScope(_) => "权限不足",
            Self::PathOutsideWorkspace(_) => "路径越出工作区",
            _ => "请求无效",
        }
    }
}

/// 解析 base64url 段为字节。
fn decode_segment(segment: &str) -> Result<Vec<u8>, CredentialError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| CredentialError::BadBase64)
}

/// 编码字节为 base64url 段。
fn encode_segment(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// 计算 hours → 秒（契约 §5：两位小数、`round(hours*3600)`、上下限校验）。
///
/// 拒绝：负数、零、三位及以上小数、超上限、低于下限。
pub fn hours_to_seconds(hours: f64) -> Result<i64, CredentialError> {
    if !hours.is_finite() {
        return Err(CredentialError::BadDuration(format!("非有限数值: {hours}")));
    }
    if hours <= 0.0 {
        return Err(CredentialError::BadDuration(format!("必须为正数: {hours}")));
    }
    // 契约 §5：拒三位小数。判定方式：把输入格式化为最多 2 位小数后回比，
    // 不相等即说明有效精度超过 2 位。
    let rounded_2dp = (hours * 100.0).round() / 100.0;
    if (rounded_2dp - hours).abs() > 1e-9 {
        return Err(CredentialError::BadDuration(format!(
            "小时数最多两位小数（实际 {hours}）"
        )));
    }
    let secs = (hours * SECS_PER_HOUR).round() as i64;
    if secs > MAX_DURATION_SECS {
        return Err(CredentialError::BadDuration(format!(
            "{hours}h = {secs}s 超过上限 {MAX_DURATION_SECS}s（90 天）"
        )));
    }
    if secs < MIN_DURATION_SECS {
        return Err(CredentialError::BadDuration(format!(
            "{hours}h = {secs}s 低于下限 {MIN_DURATION_SECS}s（0.01h）"
        )));
    }
    Ok(secs)
}

/// 把秒数换算回小时字符串展示（两位小数）。
#[must_use]
pub fn seconds_to_hours_label(secs: i64) -> String {
    format!("{:.2}", secs as f64 / SECS_PER_HOUR)
}

/// 计算配对码有效期秒数（固定 5 分钟）。
#[must_use]
pub fn pair_code_ttl() -> i64 {
    PAIR_CODE_TTL_SECS
}

/// 按**秒**签发（内部与配对码共用；避免小时浮点换算引入精度问题）。
fn issue_seconds(params: &IssueSecondsParams<'_>) -> Result<String, CredentialError> {
    if params.scopes.is_empty() {
        return Err(CredentialError::EmptyScopes);
    }
    scope::validate_all(params.scopes).map_err(|e| CredentialError::Malformed(e.to_string()))?;
    if params.kid.is_empty() {
        return Err(CredentialError::Malformed("kid 不能为空".to_string()));
    }
    if params.dur <= 0 {
        return Err(CredentialError::BadDuration(format!(
            "有效期必须为正: {}",
            params.dur
        )));
    }
    if params.dur > MAX_DURATION_SECS {
        return Err(CredentialError::BadDuration(format!(
            "{}s 超过上限 {MAX_DURATION_SECS}s（90 天）",
            params.dur
        )));
    }
    let clock = params.clock.clone().unwrap_or_default();
    let iat = clock.now_unix();
    let payload = CredentialPayload {
        jti: params
            .jti
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        sub: params.sub.to_string(),
        owner_kid: params.kid.to_string(),
        iat,
        exp: iat
            .checked_add(params.dur)
            .ok_or_else(|| CredentialError::Malformed("iat + dur 溢出".to_string()))?,
        dur: params.dur,
        scopes: params.scopes.to_vec(),
        ws: params.ws.to_vec(),
        ws_all: params.ws_all,
        max_jobs: params.max_jobs,
        job_ttl: params.job_ttl,
    };
    payload.validate()?;

    let header = CredentialHeader::new(params.kid);
    let header_b64 = encode_segment(
        &serde_json::to_vec(&header).map_err(|e| CredentialError::Malformed(e.to_string()))?,
    );
    let payload_b64 = encode_segment(
        &serde_json::to_vec(&payload).map_err(|e| CredentialError::Malformed(e.to_string()))?,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = params.signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        encode_segment(signature.to_bytes().as_slice())
    ))
}

/// 秒级签发参数（[`issue_seconds`] 用）。
#[derive(Debug, Clone)]
struct IssueSecondsParams<'a> {
    /// 签名私钥。
    signing_key: &'a SigningKey,
    /// kid。
    kid: &'a str,
    /// 签发者。
    sub: &'a str,
    /// scope 列表。
    scopes: &'a [String],
    /// 工作区列表。
    ws: &'a [String],
    /// 是否全部工作区。
    ws_all: bool,
    /// 有效期秒。
    dur: i64,
    /// 最大并发任务。
    max_jobs: u32,
    /// 任务收尾 TTL。
    job_ttl: i64,
    /// jti。
    jti: Option<String>,
    /// 时钟。
    clock: Option<DynClock>,
}

/// 签发参数（`lanctl issue` 与测试共用）。
#[derive(Debug, Clone)]
pub struct IssueParams<'a> {
    /// 签名私钥。
    pub signing_key: &'a SigningKey,
    /// kid（写入 header 与 payload.owner_kid）。
    pub kid: &'a str,
    /// 签发者标识。
    pub sub: &'a str,
    /// 授权 scope（必须全部属于契约 §4 封闭集合）。
    pub scopes: &'a [String],
    /// 工作区绝对路径列表。
    pub ws: &'a [String],
    /// 是否授权全部工作区。
    pub ws_all: bool,
    /// 有效期（小时，两位小数）。
    pub hours: f64,
    /// 最大并发任务数（默认 1；M3 生效）。
    pub max_jobs: u32,
    /// 任务收尾 TTL（默认 [`DEFAULT_JOB_TTL_SECS`]）。
    pub job_ttl: i64,
    /// jti（缺省用 UUIDv4）。
    pub jti: Option<String>,
    /// 时钟（缺省真实时钟）。
    pub clock: Option<DynClock>,
}

impl<'a> IssueParams<'a> {
    /// 最小构造（其余字段有默认值）。
    pub fn new(signing_key: &'a SigningKey, kid: &'a str) -> Self {
        Self {
            signing_key,
            kid,
            sub: "",
            scopes: &[],
            ws: &[],
            ws_all: false,
            hours: 1.0,
            max_jobs: 1,
            job_ttl: DEFAULT_JOB_TTL_SECS,
            jti: None,
            clock: None,
        }
    }
}

/// 签发凭证令牌（控制端用；M2 先在 lanctl 与测试中使用）。
///
/// 步骤：scope 校验 → 有效期换算 → 组装 header/payload → 签名 → 拼三段串。
pub fn issue(params: &IssueParams<'_>) -> Result<String, CredentialError> {
    if params.scopes.iter().any(|s| s == scope::SCOPE_PAIR) {
        return Err(CredentialError::Malformed("pair 仅供配对码使用".into()));
    }
    // 契约 §5：小时 → 秒（两位小数校验 + 上下限）
    let dur = hours_to_seconds(params.hours)?;
    issue_seconds(&IssueSecondsParams {
        signing_key: params.signing_key,
        kid: params.kid,
        sub: params.sub,
        scopes: params.scopes,
        ws: params.ws,
        ws_all: params.ws_all,
        dur,
        max_jobs: params.max_jobs,
        job_ttl: params.job_ttl,
        jti: params.jti.clone(),
        clock: params.clock.clone(),
    })
}

/// 生成配对码专用的临时签名密钥对用途标记（占位，便于 M2 语义清晰）。
/// 真正的配对码签发见 [`issue_pair_code`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairCodeKind;

/// 生成 5 分钟期配对码（契约 §5）：`scopes=["pair"]`，payload 内含公钥声明。
///
/// 配对码本身也是一张 Ed25519 凭证；被控端在 confirm 时把
/// `{kid → pub_key_b64}` 落入 `trusted_keys`，scopes/ws 由 payload 声明。
pub fn issue_pair_code(
    signing_key: &SigningKey,
    kid: &str,
    scopes: &[String],
    ws: &[String],
    ws_all: bool,
    hours: f64,
    clock: Option<DynClock>,
) -> Result<String, CredentialError> {
    // 契约 §5：配对码 scopes 固定为 ["pair"]
    if !scopes.is_empty() && scopes.iter().any(|s| s != scope::SCOPE_PAIR) {
        return Err(CredentialError::Malformed(
            "配对码 scopes =\"pair\"".to_string(),
        ));
    }
    // 用户给了超过 5 分钟的小时数就截到 5 分钟；否则按小时换算（拒三位小数）
    let max_hours = PAIR_CODE_TTL_SECS as f64 / SECS_PER_HOUR;
    let dur = if hours >= max_hours {
        PAIR_CODE_TTL_SECS
    } else {
        hours_to_seconds(hours)?
    };
    let pair_scope = vec![scope::SCOPE_PAIR.to_string()];
    issue_seconds(&IssueSecondsParams {
        signing_key,
        kid,
        sub: "pair-code",
        scopes: &pair_scope,
        ws,
        ws_all,
        dur,
        max_jobs: 0,
        job_ttl: 0,
        jti: None,
        clock,
    })
}

/// 待验证凭证的签名段（内部使用）。
#[derive(Debug, Clone)]
struct RawCredential {
    header_b64: String,
    payload_b64: String,
    signature_b64: String,
}

impl Credential {
    /// 原始签名段（base64url）。测试篡改签名用。
    #[must_use]
    pub fn signature_segment(&self) -> &str {
        self.raw.split('.').nth(2).unwrap_or("")
    }

    /// 原始 payload 段（base64url）。测试篡改载荷用。
    #[must_use]
    pub fn payload_segment(&self) -> &str {
        self.raw.split('.').nth(1).unwrap_or("")
    }
}

/// 拆分紧凑串为三段（不解析内容）。
fn split_raw(token: &str) -> Result<RawCredential, CredentialError> {
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(CredentialError::MalformedStructure)?;
    let payload_b64 = parts.next().ok_or(CredentialError::MalformedStructure)?;
    let signature_b64 = parts.next().ok_or(CredentialError::MalformedStructure)?;
    if parts.next().is_some() {
        return Err(CredentialError::MalformedStructure);
    }
    if header_b64.is_empty() || payload_b64.is_empty() || signature_b64.is_empty() {
        return Err(CredentialError::MalformedStructure);
    }
    Ok(RawCredential {
        header_b64: header_b64.to_string(),
        payload_b64: payload_b64.to_string(),
        signature_b64: signature_b64.to_string(),
    })
}

/// 仅解码 header（用于取 kid，**不做任何信任判断**）。
pub fn decode_header(token: &str) -> Result<CredentialHeader, CredentialError> {
    let raw = split_raw(token)?;
    let header: CredentialHeader = serde_json::from_slice(&decode_segment(&raw.header_b64)?)
        .map_err(|e| CredentialError::Malformed(format!("header JSON: {e}")))?;
    if header.alg != ALG_EDDSA {
        return Err(CredentialError::UnsupportedAlgorithm(header.alg));
    }
    if header.typ != TYPE_KC_V1 {
        return Err(CredentialError::BadHeader(header.typ));
    }
    if header.kid.is_empty() {
        return Err(CredentialError::BadHeader("kid 为空".to_string()));
    }
    Ok(header)
}

/// 解码 header + payload（**不验签**；仅供诊断/preview 展示，禁止用于准入）。
pub fn decode_unverified(
    token: &str,
) -> Result<(CredentialHeader, CredentialPayload), CredentialError> {
    let raw = split_raw(token)?;
    let header: CredentialHeader = serde_json::from_slice(&decode_segment(&raw.header_b64)?)
        .map_err(|e| CredentialError::Malformed(format!("header JSON: {e}")))?;
    let payload: CredentialPayload = serde_json::from_slice(&decode_segment(&raw.payload_b64)?)
        .map_err(|e| CredentialError::Malformed(format!("payload JSON: {e}")))?;
    Ok((header, payload))
}

/// 用给定公钥验签并做时间窗校验；返回完整凭证。
///
/// 这是被控端准入的核心函数（契约 §6 第 3、5 步）：
/// 1. base64url 解码 header/payload/signature
/// 2. Ed25519 验签（签名输入 = `header_b64.payload_b64` 的 ASCII）
/// 3. exp/iat ±60s 偏斜校验
pub fn verify_with_key(
    token: &str,
    public_key: &VerifyingKey,
) -> Result<Credential, CredentialError> {
    let raw = split_raw(token)?;
    let header: CredentialHeader = serde_json::from_slice(&decode_segment(&raw.header_b64)?)
        .map_err(|e| CredentialError::Malformed(format!("header JSON: {e}")))?;
    if header.alg != ALG_EDDSA {
        return Err(CredentialError::UnsupportedAlgorithm(header.alg));
    }
    if header.typ != TYPE_KC_V1 {
        return Err(CredentialError::BadHeader(header.typ));
    }
    let payload: CredentialPayload = serde_json::from_slice(&decode_segment(&raw.payload_b64)?)
        .map_err(|e| CredentialError::Malformed(format!("payload JSON: {e}")))?;

    // Ed25519 验签
    let sig_bytes = decode_segment(&raw.signature_b64)?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CredentialError::BadSignature)?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_array);
    let signing_input = format!("{}.{}", raw.header_b64, raw.payload_b64);
    public_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| CredentialError::BadSignature)?;

    payload.validate()?;
    if header.kid != payload.owner_kid || payload.scopes.iter().any(|s| s == scope::SCOPE_PAIR) {
        return Err(CredentialError::Malformed("凭证用途或签发者不匹配".into()));
    }
    Ok(Credential {
        header,
        payload,
        raw: token.to_string(),
    })
}

/// 完整验签 + 时间窗校验（含 ±60s 偏斜）。
pub fn verify_with_key_and_clock(
    token: &str,
    public_key: &VerifyingKey,
    clock: &DynClock,
) -> Result<Credential, CredentialError> {
    let credential = verify_with_key(token, public_key)?;
    let now = clock.now_unix();
    // 契约 §5：exp/iat 两端各放宽 60s
    if credential.payload.exp.saturating_add(CLOCK_SKEW_SECS) < now {
        return Err(CredentialError::Expired {
            exp: credential.payload.exp,
            now,
        });
    }
    if credential.payload.iat.saturating_sub(CLOCK_SKEW_SECS) > now {
        return Err(CredentialError::NotYetValid {
            iat: credential.payload.iat,
            now,
        });
    }
    Ok(credential)
}

/// 判断凭证是否包含某 scope。
#[must_use]
pub fn has_scope(credential: &Credential, wanted: &str) -> bool {
    credential.payload.scopes.iter().any(|s| s == wanted)
}

/// 凭证是否声明了全部工作区授权。
#[must_use]
pub fn is_ws_all(credential: &Credential) -> bool {
    credential.payload.ws_all
}

/// 计算配对码的 SHA-256 十六进制哈希（库里只存哈希，契约 §5/§12.2）。
#[must_use]
pub fn pair_code_hash(code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    hex_encode(&hasher.finalize())
}

/// 简单十六进制编码（避免为 32 字节哈希引入额外依赖）。
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(*byte as usize) & 0x0f] as char);
    }
    out
}

/// 从 base64 公钥串还原 [`VerifyingKey`]（库里存 b64）。
pub fn verifying_key_from_b64(b64: &str) -> Result<VerifyingKey, CredentialError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| CredentialError::BadBase64)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CredentialError::Malformed("公钥长度必须为 32 字节".to_string()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| CredentialError::Malformed(e.to_string()))
}

/// 把 [`VerifyingKey`] 编为 base64url（入库用）。
#[must_use]
pub fn verifying_key_to_b64(key: &VerifyingKey) -> String {
    encode_segment(key.as_bytes())
}

/// 从 base64 私钥串还原 [`SigningKey`]（CLI 与测试用）。
pub fn signing_key_from_b64(b64: &str) -> Result<SigningKey, CredentialError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| CredentialError::BadBase64)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CredentialError::Malformed("私钥长度必须为 32 字节".to_string()))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// 把 [`SigningKey`] 编为 base64url（CLI 打印用）。
#[must_use]
pub fn signing_key_to_b64(key: &SigningKey) -> String {
    encode_segment(key.to_bytes().as_slice())
}

/// 生成新签名密钥对（lanctl keygen 用）。
///
/// 使用 `uuid` 的熵源不可行（不是 CSPRNG 接口），这里用 ed25519-dalek 的
/// `hazmat` 之外的标准途径：从操作系统熵源读取 32 字节。M2 阶段用
/// `getrandom` 的间接方式不可用时退回 chrono 纳秒 + 地址熵——**不满足安全性要求**，
/// 因此本函数要求调用方提供熵：见 [`SigningKey`] 生成说明。
///
/// 实际实现：调用 [`ed25519_dalek::SigningKey::generate`] 需要一个
/// `CryptoRngCore`。项目不引入 rand crate（避免版本冲突），改用
/// `std::collections::hash_map::RandomState` 的随机种子 + 系统时间作为
/// **非 CSPRNG** 兜底是不可接受的；故 M2 引入最小 CSPRNG 适配器（见
/// [`crate::rng`]），本函数委托给它。
#[must_use]
pub fn generate_signing_key() -> SigningKey {
    crate::rng::generate_signing_key()
}

/// kid 派生：公钥 SHA-256 前 16 字节 hex（稳定、可反查、不泄私钥）。
#[must_use]
pub fn kid_from_public_key(key: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn duration_conversion_matches_contract_examples() {
        // 契约 §5 验收用例（任务要求 7）
        assert_eq!(hours_to_seconds(1.5).unwrap(), 5400);
        assert_eq!(hours_to_seconds(0.25).unwrap(), 900);
        assert_eq!(hours_to_seconds(0.01).unwrap(), 36);
        assert_eq!(hours_to_seconds(2160.0).unwrap(), MAX_DURATION_SECS);
        // 超限
        assert!(hours_to_seconds(2160.01).is_err());
        // 三位小数拒绝
        assert!(hours_to_seconds(1.555).is_err());
        assert!(hours_to_seconds(0.001).is_err());
        // 负数/零拒绝
        assert!(hours_to_seconds(-1.0).is_err());
        assert!(hours_to_seconds(0.0).is_err());
        // NaN / inf
        assert!(hours_to_seconds(f64::NAN).is_err());
        assert!(hours_to_seconds(f64::INFINITY).is_err());
    }

    #[test]
    fn round_two_decimals_boundary() {
        // 1.005h 这类三位小数必须拒
        assert!(hours_to_seconds(1.005).is_err());
        // 两位小数正常
        assert_eq!(hours_to_seconds(1.23).unwrap(), 4428);
        assert_eq!(hours_to_seconds(24.0).unwrap(), 86400);
    }

    #[test]
    fn issue_and_verify_roundtrip() {
        let key = test_key();
        let scopes: Vec<String> = ["sysinfo".to_string(), "fs.read".to_string()].to_vec();
        let ws = vec!["/tmp/ws".to_string()];
        let token = issue(&IssueParams {
            signing_key: &key,
            kid: "kid-1",
            sub: "tester",
            scopes: &scopes,
            ws: &ws,
            ws_all: false,
            hours: 1.5,
            max_jobs: 2,
            job_ttl: 3600,
            jti: None,
            clock: None,
        })
        .expect("签发应成功");

        assert_eq!(token.split('.').count(), 3, "应为三段紧凑串");
        let pub_key = key.verifying_key();
        let cred = verify_with_key(&token, &pub_key).expect("验签应成功");
        assert_eq!(cred.header.kid, "kid-1");
        assert_eq!(cred.header.alg, ALG_EDDSA);
        assert_eq!(cred.header.typ, TYPE_KC_V1);
        assert_eq!(cred.payload.scopes, scopes);
        assert_eq!(cred.payload.ws, ws);
        assert_eq!(cred.payload.dur, 5400);
        assert_eq!(cred.payload.exp, cred.payload.iat + 5400);
        assert_eq!(cred.payload.max_jobs, 2);
        assert!(!cred.payload.jti.is_empty());
        // UUIDv4 形状
        assert!(uuid::Uuid::parse_str(&cred.payload.jti).is_ok());
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let key = test_key();
        let scopes = vec!["sysinfo".to_string()];
        let token = issue(&IssueParams {
            signing_key: &key,
            kid: "k",
            sub: "s",
            scopes: &scopes,
            ws: &[],
            ws_all: true,
            hours: 1.0,
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: None,
        })
        .unwrap();

        // 篡改 payload：把 scopes 里的 "sysinfo" 换成 "shell"（长度不同会破坏 JSON
        // 结构，因此改成等长替换：s→t 使 JSON 仍可解析但内容已变），签名必然失配。
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
        let mut tampered_payload = payload_json.clone();
        tampered_payload["scopes"][0] = serde_json::Value::String("shell".to_string());
        let bytes = serde_json::to_vec(&tampered_payload).unwrap();
        parts[1] = URL_SAFE_NO_PAD.encode(&bytes);
        let tampered = parts.join(".");
        assert_ne!(tampered, token);
        // 篡改后的 payload 仍可解析（证明失败原因是签名而非格式）
        let (_hdr, decoded) = decode_unverified(&tampered).expect("篡改后仍应可解析 JSON");
        assert_eq!(decoded.scopes, vec!["shell".to_string()]);

        let err = verify_with_key(&tampered, &key.verifying_key()).unwrap_err();
        assert!(matches!(err, CredentialError::BadSignature), "{err:?}");
    }

    #[test]
    fn wrong_key_fails_verification() {
        let key_a = SigningKey::from_bytes(&[1u8; 32]);
        let key_b = SigningKey::from_bytes(&[2u8; 32]);
        let scopes = vec!["sysinfo".to_string()];
        let token = issue(&IssueParams {
            signing_key: &key_a,
            kid: "k",
            sub: "s",
            scopes: &scopes,
            ws: &[],
            ws_all: true,
            hours: 1.0,
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: None,
        })
        .unwrap();
        let err = verify_with_key(&token, &key_b.verifying_key()).unwrap_err();
        assert!(matches!(err, CredentialError::BadSignature), "{err:?}");
    }

    #[test]
    fn malformed_tokens_rejected() {
        assert!(matches!(
            verify_with_key("onlyone", &test_key().verifying_key()),
            Err(CredentialError::MalformedStructure)
        ));
        assert!(matches!(
            verify_with_key("a.b", &test_key().verifying_key()),
            Err(CredentialError::MalformedStructure)
        ));
        assert!(matches!(
            verify_with_key("a.b.c.d", &test_key().verifying_key()),
            Err(CredentialError::MalformedStructure)
        ));
        // 非法 base64
        assert!(matches!(
            verify_with_key("!!!.???.***", &test_key().verifying_key()),
            Err(CredentialError::BadBase64)
        ));
    }

    #[test]
    fn expired_credential_detected_with_skew() {
        let manual = ManualClock::new(1_000_000);
        let key = test_key();
        let scopes = vec!["sysinfo".to_string()];
        let token = issue(&IssueParams {
            signing_key: &key,
            kid: "k",
            sub: "s",
            scopes: &scopes,
            ws: &[],
            ws_all: true,
            hours: 0.01, // 36s
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: Some(DynClock::new(CloneableManual(manual.clone()))),
        })
        .unwrap();
        let clock = DynClock::new(CloneableManual(manual.clone()));

        // now = iat + 36 → 未过期（含 60s 偏斜）
        assert!(verify_with_key_and_clock(&token, &key.verifying_key(), &clock).is_ok());
        // 拨到 exp + 61s → 过期
        manual.set(1_000_000 + 36 + CLOCK_SKEW_SECS + 1);
        let err = verify_with_key_and_clock(&token, &key.verifying_key(), &clock).unwrap_err();
        assert!(matches!(err, CredentialError::Expired { .. }), "{err:?}");
    }

    #[test]
    fn future_iat_beyond_skew_rejected() {
        let manual = ManualClock::new(2_000_000);
        let key = test_key();
        let scopes = vec!["sysinfo".to_string()];
        let token = issue(&IssueParams {
            signing_key: &key,
            kid: "k",
            sub: "s",
            scopes: &scopes,
            ws: &[],
            ws_all: true,
            hours: 1.0,
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: Some(DynClock::new(CloneableManual(manual.clone()))),
        })
        .unwrap();
        let clock = DynClock::new(CloneableManual(manual.clone()));
        // 回拨 120s（> 60s 偏斜）→ iat 在未来
        manual.advance(-(CLOCK_SKEW_SECS + 60));
        let err = verify_with_key_and_clock(&token, &key.verifying_key(), &clock).unwrap_err();
        assert!(
            matches!(err, CredentialError::NotYetValid { .. }),
            "{err:?}"
        );
        // 回拨 60s 内仍容忍
        manual.set(2_000_000 - CLOCK_SKEW_SECS);
        assert!(verify_with_key_and_clock(&token, &key.verifying_key(), &clock).is_ok());
    }

    #[test]
    fn issue_rejects_invalid_scope_and_empty() {
        let key = test_key();
        let bad = vec!["cap".to_string()];
        assert!(
            issue(&IssueParams {
                signing_key: &key,
                kid: "k",
                sub: "s",
                scopes: &bad,
                ws: &[],
                ws_all: true,
                hours: 1.0,
                max_jobs: 1,
                job_ttl: 3600,
                jti: None,
                clock: None,
            })
            .is_err()
        );

        let empty: Vec<String> = vec![];
        assert!(matches!(
            issue(&IssueParams {
                signing_key: &key,
                kid: "k",
                sub: "s",
                scopes: &empty,
                ws: &[],
                ws_all: true,
                hours: 1.0,
                max_jobs: 1,
                job_ttl: 3600,
                jti: None,
                clock: None,
            }),
            Err(CredentialError::EmptyScopes)
        ));
    }

    #[test]
    fn ws_all_conflicts_with_ws_list() {
        let key = test_key();
        let scopes = vec!["fs.read".to_string()];
        let ws = vec!["/tmp/ws".to_string()];
        let err = issue(&IssueParams {
            signing_key: &key,
            kid: "k",
            sub: "s",
            scopes: &scopes,
            ws: &ws,
            ws_all: true,
            hours: 1.0,
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: None,
        })
        .unwrap_err();
        assert!(
            matches!(err, CredentialError::MaliformWsConflict),
            "{err:?}"
        );
    }

    #[test]
    fn relative_workspace_rejected() {
        let key = test_key();
        let scopes = vec!["fs.read".to_string()];
        let ws = vec!["relative/path".to_string()];
        let err = issue(&IssueParams {
            signing_key: &key,
            kid: "k",
            sub: "s",
            scopes: &scopes,
            ws: &ws,
            ws_all: false,
            hours: 1.0,
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: None,
        })
        .unwrap_err();
        assert!(
            matches!(err, CredentialError::NonAbsoluteWorkspace(_)),
            "{err:?}"
        );
    }

    #[test]
    fn pair_code_is_five_minutes_and_pair_scoped() {
        let key = generate_signing_key();
        let code = issue_pair_code(
            &key,
            "kid-p",
            &[],
            &["/tmp/ws".to_string()],
            false,
            1.0,
            None,
        )
        .expect("配对码签发应成功");
        let (_, payload) = decode_unverified(&code).expect("应可解码");
        assert_eq!(payload.scopes, vec![scope::SCOPE_PAIR.to_string()]);
        assert!(payload.dur <= PAIR_CODE_TTL_SECS, "dur={}", payload.dur);
        assert_eq!(payload.dur, PAIR_CODE_TTL_SECS, "默认应取满 5 分钟");
    }

    #[test]
    fn pair_code_hash_is_stable_hex64() {
        let h = pair_code_hash("abc");
        assert_eq!(h.len(), 64);
        assert_eq!(h, pair_code_hash("abc"));
        assert_ne!(h, pair_code_hash("abd"));
        // 已知向量：sha256("abc")
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn kid_derivation_is_deterministic_and_hex32() {
        let key = generate_signing_key();
        let k1 = kid_from_public_key(&key.verifying_key());
        let k2 = kid_from_public_key(&key.verifying_key());
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 32);
        assert!(k1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn key_b64_roundtrip() {
        let key = generate_signing_key();
        let b64 = signing_key_to_b64(&key);
        let restored = signing_key_from_b64(&b64).expect("还原应成功");
        assert_eq!(restored.to_bytes(), key.to_bytes());

        let pub_b64 = verifying_key_to_b64(&key.verifying_key());
        let restored_pub = verifying_key_from_b64(&pub_b64).expect("还原应成功");
        assert_eq!(restored_pub.as_bytes(), key.verifying_key().as_bytes());
    }

    #[test]
    fn bad_alg_or_typ_rejected() {
        // 手工拼一个 typ 错误的凭证
        let header = serde_json::json!({ "alg": "EdDSA", "typ": "wrong", "kid": "k" });
        let payload = serde_json::json!({
            "jti": "x", "sub": "s", "owner_kid": "k", "iat": 0, "exp": 1,
            "dur": 1, "scopes": ["sysinfo"], "ws": [], "ws_all": true,
            "max_jobs": 1, "job_ttl": 3600
        });
        let h = encode_segment(header.to_string().as_bytes());
        let p = encode_segment(payload.to_string().as_bytes());
        let token = format!("{h}.{p}.AAAA");
        let err = verify_with_key(&token, &test_key().verifying_key()).unwrap_err();
        assert!(matches!(err, CredentialError::BadHeader(_)), "{err:?}");
    }

    use crate::clock::Clock;

    /// 测试辅助：让 ManualClock 能以值形式塞进 DynClock。
    #[derive(Debug)]
    struct CloneableManual(std::sync::Arc<ManualClock>);

    impl Clock for CloneableManual {
        fn now_unix(&self) -> i64 {
            self.0.now_unix()
        }
    }
}
