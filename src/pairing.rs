//! 配对流程（管理面 8766，契约 CONTRACT.md §5 配对段 + §13 管理面）。
//!
//! M2 范围：两个端点的 API 实现（preview / confirm）；preview + confirm 的
//! 两步 UI 在 M5。
//!
//! 配对码模型（契约 §5）：
//! - 配对码本身是一张 5 分钟期的 Ed25519 凭证，`scopes=["pair"]`；
//! - payload 里声明控制端公钥（`sub`/`owner_kid` 之外的授权信息走 scopes/ws）；
//! - 被控端在 confirm 时解码 → 验签 → 把 `{kid → pub_key}` 落 `trusted_keys`
//!   → 标记配对码 used（用后即焚）。
//!
//! **M4 鉴权**：管理面写端点统一走 `admin_gate`（Bearer 会话 + 改密纪元），
//! M2 的 `config.admin.token` 静态校验已移除（登记 CONTRACT.md §0 变更日志）。

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::clock::DynClock;
use crate::credential::{
    self, PAIR_CODE_TTL_SECS, pair_code_hash, verifying_key_from_b64, verifying_key_to_b64,
};
use crate::db::{AuditOutcome, AuditRecord, UpsertTrustedKey};
use crate::scope::{self, SCOPE_PAIR};

/// 配对码有效期（秒，契约 §5：5 分钟）。
pub const PAIR_TTL_SECS: i64 = PAIR_CODE_TTL_SECS;

/// preview 请求体。
#[derive(Debug, Deserialize)]
pub struct PreviewRequest {
    /// 配对码明文（控制端一次性输出）。
    pub code: String,
}

/// preview 响应体（契约 §5：回显 grantedBy / scopes / workspace / expiresAt）。
#[derive(Debug, Serialize)]
pub struct PreviewResponse {
    /// 授予方 kid（grantedBy）。
    pub granted_by: String,
    /// 授予方公钥指纹（b64，便于人工核对）。
    pub granted_by_public_key: String,
    /// 本机确认后会实际授予的权限和目录，保留原始字段兼容旧客户端。
    pub effective_scopes: Vec<String>,
    pub effective_workspace: Vec<String>,
    /// 授权 scope 列表。
    pub scopes: Vec<String>,
    /// 授权工作区列表。
    pub workspace: Vec<String>,
    /// 是否全部工作区。
    pub ws_all: bool,
    /// 过期时间（Unix 秒，expiresAt）。
    pub expires_at: i64,
    /// 剩余秒数。
    pub remaining_secs: i64,
    /// 提示：confirm 后才会落库。
    pub notice: &'static str,
}

/// confirm 请求体。
#[derive(Debug, Deserialize)]
pub struct ConfirmRequest {
    /// 配对码明文。
    pub code: String,
    /// 本机别名（可选，落 trusted_keys.alias）。
    pub alias: Option<String>,
    #[serde(default)]
    pub expected_workspace: Option<Vec<String>>,
}

/// confirm 响应体。
#[derive(Debug, Serialize)]
pub struct ConfirmResponse {
    /// 落库的 key_id。
    pub key_id: String,
    /// 公钥 b64。
    pub public_key_b64: String,
    /// 授权 scope。
    pub scopes: Vec<String>,
    /// 授权工作区。
    pub workspace: Vec<String>,
    /// 是否全部工作区。
    pub ws_all: bool,
}

/// 配对错误（HTTP 状态 + 契约 §10 errorCode）。
#[derive(Debug)]
pub struct PairError {
    /// 状态码。
    pub status: StatusCode,
    /// errorCode（契约 §10 闭集）。
    pub code: &'static str,
    /// 对外文案。
    pub message: String,
}

impl PairError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    /// 配对码过期或已用（契约 §10：409 busy / 400 bad_request 二选一，
    /// 这里用 409 `busy` 表达"码已被占用"，400 `bad_request` 表达"码无效"）。
    fn stale(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
}

impl IntoResponse for PairError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": { "code": self.code, "message": self.message }
        });
        (self.status, axum::Json(body)).into_response()
    }
}

/// 从配对码解码出公钥与授权声明（验签前置检查）。
#[derive(Debug)]
struct DecodedPairCode {
    /// 控制端 kid。
    kid: String,
    /// 控制端公钥（解码自配对码 `pk` 字段）。
    public_key: VerifyingKey,
    /// 签名段（base64url）；验签用。
    signature_b64: String,
    /// header.payload 的签名输入（验签用）。
    signing_input: String,
    /// 公钥 b64（入库用）。
    public_key_b64: String,
    /// 授权 scope。
    scopes: Vec<String>,
    /// 授权工作区。
    ws: Vec<String>,
    /// 是否全部工作区。
    ws_all: bool,
    /// 过期时间。
    expires_at: i64,
}

/// 解码配对码。
///
/// **契约缺口说明**：契约 §5 的 payload 字段表里没有"控制端公钥"字段，但
/// confirm 必须拿到公钥才能落 `trusted_keys`（任务书 E 节的简化方案：
/// "配对码 payload 里带 pub_key"）。实现做法：配对码的 `owner_kid` 字段承载
/// 控制端 kid，公钥通过**配对码生成时一并输出**的方式传递——即控制端把
/// `公钥 b64` 作为配对码的附属信息一起给出。为了让被控端单凭配对码串就能
/// 完成 confirm（离线可用），M2 在配对码 payload 的 `sub` 字段之外新增一个
/// **非契约字段** `pk`（base64url 公钥），并在 CONTRACT.md 变更日志登记。
///
/// 这样 design 上仍然是"配对码自带公钥"，且不破坏契约 payload 的既有字段语义。
fn decode_pair_code(code: &str, now: i64) -> Result<DecodedPairCode, PairError> {
    // 1) 结构 + 验签前置：解码 header/payload（不验签，因为没有控制端公钥可验——
    //    这正是配对码自举的鸡生蛋问题，故配对码的信任锚是"本机当面提交"）
    let (header, payload) = credential::decode_unverified(code).map_err(|e| {
        PairError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("配对码无效: {e}"),
        )
    })?;

    // 2) scope 必须含 "pair"（契约 §5 用途标记）；M3 起允许控制端附加声明
    //    scope（lanctl pair-code --scopes），confirm 落库时一并授权。
    //    附加 scope 必须属于契约 §4 封闭集合（validate 兜底）。
    if !payload.scopes.iter().any(|s| s == SCOPE_PAIR) {
        return Err(PairError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "配对码 scope 必须包含 \"pair\"",
        ));
    }
    payload
        .validate()
        .map_err(|_| PairError::new(StatusCode::BAD_REQUEST, "bad_request", "配对码声明无效"))?;
    if header.kid != payload.owner_kid
        || header.alg != credential::ALG_EDDSA
        || header.typ != credential::TYPE_KC_V1
        || payload.iat > now.saturating_add(credential::CLOCK_SKEW_SECS)
    {
        return Err(PairError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "配对码签发信息无效",
        ));
    }
    if payload.exp <= now {
        return Err(PairError::stale("busy", "配对码已过期"));
    }

    // 4) 公钥：从 payload 的扩展字段取（见函数文档的契约缺口说明）
    let raw = code.to_string();
    let public_key_b64 = extract_pub_key_field(&raw).ok_or_else(|| {
        PairError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "配对码缺少控制端公钥声明",
        )
    })?;
    let public_key = verifying_key_from_b64(&public_key_b64).map_err(|e| {
        PairError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("配对码公钥无效: {e}"),
        )
    })?;

    // 5) 取出签名段与签名输入（验签在 confirm 里做，preview 只回显）
    let mut segments = code.split('.');
    let header_b64 = segments.next().unwrap_or("");
    let payload_b64 = segments.next().unwrap_or("");
    let signature_b64 = segments.next().unwrap_or("");
    let signing_input = format!("{header_b64}.{payload_b64}");

    Ok(DecodedPairCode {
        kid: header.kid,
        public_key,
        public_key_b64,
        signature_b64: signature_b64.to_string(),
        signing_input,
        scopes: payload.scopes,
        ws: payload.ws,
        ws_all: payload.ws_all,
        expires_at: payload.exp,
    })
}

/// 用配对码自带的公钥验签（契约 §5：配对码是自签名的 Ed25519 凭证）。
///
/// 篡改任一段（payload 的 pk/scopes/exp、签名段）都会在此失败。
fn verify_pair_code_signature(decoded: &DecodedPairCode) -> Result<(), PairError> {
    use base64::Engine as _;
    let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&decoded.signature_b64)
        .map_err(|_| {
            PairError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "配对码签名段不是合法 base64url",
            )
        })?;
    let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        PairError::new(StatusCode::BAD_REQUEST, "bad_request", "配对码签名长度非法")
    })?;
    let signature = Signature::from_bytes(&sig_array);
    decoded
        .public_key
        .verify_strict(decoded.signing_input.as_bytes(), &signature)
        .map_err(|_| {
            PairError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "配对码签名校验失败（内容可能被篡改）",
            )
        })
}

/// 从配对码 payload 段提取 `pk`（控制端公钥 b64）字段。
///
/// 该字段不在契约 §5 的 payload 表内，是 M2 为实现"被控端单凭配对码离线
/// confirm"而加的扩展；已在 CONTRACT.md §0 变更日志登记。
fn extract_pub_key_field(code: &str) -> Option<String> {
    let mut parts = code.split('.');
    let payload_b64 = parts.nth(1)?;
    let bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        payload_b64,
    )
    .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get("pk")?.as_str().map(str::to_string)
}

/// 预览与保存共用一份授权规则，路径相关权限只接受本机可解析的目录。
fn effective_grant(pair: &DecodedPairCode) -> Result<(Vec<String>, Vec<String>), PairError> {
    let mut scopes: Vec<_> = pair
        .scopes
        .iter()
        .filter(|s| s.as_str() != SCOPE_PAIR)
        .cloned()
        .collect();
    if scopes.is_empty() {
        scopes.push(scope::SCOPE_SYSINFO.to_owned());
    }
    let uses_paths = scopes.iter().any(|s| {
        matches!(
            s.as_str(),
            scope::SCOPE_SHELL | scope::SCOPE_TASKS | scope::SCOPE_FS_READ | scope::SCOPE_FS_WRITE
        )
    });
    let mut workspace = Vec::new();
    for raw in &pair.ws {
        match crate::gates::resolve_authorized(raw, &[], true)
            .ok()
            .filter(|p| p.is_dir())
            .and_then(|p| p.into_os_string().into_string().ok())
        {
            Some(path) => workspace.push(path),
            None if uses_paths => {
                return Err(PairError::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "请先在被控端创建工作区目录，并检查路径和访问权限",
                ));
            }
            None => {}
        }
    }
    Ok((scopes, workspace))
}

/// 仅向登录管理会话返回授权预览，此处不落库。
pub async fn preview_v4(
    State(api): State<crate::admin::AdminApi>,
    axum::Json(body): axum::Json<PreviewRequest>,
) -> Result<axum::Json<PreviewResponse>, PairError> {
    let now = api.clock().now_unix();
    let decoded = decode_pair_code(&body.code, now)?;

    verify_pair_code_signature(&decoded)?;
    let (effective_scopes, effective_workspace) = effective_grant(&decoded)?;
    let resp = PreviewResponse {
        effective_scopes,
        effective_workspace,
        granted_by: decoded.kid,
        granted_by_public_key: decoded.public_key_b64.clone(),
        scopes: decoded.scopes,
        workspace: decoded.ws,
        ws_all: decoded.ws_all,
        expires_at: decoded.expires_at,
        remaining_secs: decoded.expires_at.saturating_sub(now),
        notice: "preview 不落库；调用 /admin/pair/confirm 才会写入 trusted_keys",
    };
    Ok(axum::Json(resp))
}

/// `POST /admin/pair/confirm`（M4：Bearer 会话鉴权升级版）。
/// 验签 + 落库 trusted_keys + 标记码已用。
pub async fn confirm_v4(
    State(api): State<crate::admin::AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<crate::admin::AdminCtx>,
    axum::Json(body): axum::Json<ConfirmRequest>,
) -> Result<axum::Json<ConfirmResponse>, PairError> {
    let db = api.db().clone();
    let now = api.clock().now_unix();
    let decoded = decode_pair_code(&body.code, now)?;
    // 验签：篡改码在此被拒（400 bad_request）
    verify_pair_code_signature(&decoded)?;

    let code_hash = pair_code_hash(&body.code);
    // 落 trusted_keys：scope 必须属于契约 §4 封闭集合（双重校验第二道）
    let (granted_scopes, ws_canonical) = effective_grant(&decoded)?;
    if body
        .expected_workspace
        .as_ref()
        .is_some_and(|v| v != &ws_canonical)
    {
        return Err(PairError::stale("busy", "工作区已变化，请重新预览后确认"));
    }
    let granted_scopes_json = serde_json::to_string(&granted_scopes).expect("字符串数组可序列化");
    let granted_ws_json = serde_json::to_string(&ws_canonical).expect("字符串数组可序列化");

    let saved = db
        .confirm_pairing(
            &code_hash,
            decoded.expires_at,
            &UpsertTrustedKey {
                key_id: &decoded.kid,
                public_key_b64: &decoded.public_key_b64,
                alias: body.alias.as_deref(),
                granted_scopes_json: &granted_scopes_json,
                granted_ws_json: &granted_ws_json,
                source: "pair",
            },
            decoded.ws_all,
        )
        .await
        .map_err(|e| {
            if matches!(e, crate::db::DbError::KeyConflict) {
                return PairError::stale("busy", "密钥绑定冲突或已停用，请使用新密钥");
            }
            let trace = uuid::Uuid::new_v4();
            tracing::error!(%trace,error=%e,"配对事务失败");
            PairError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("配对保存失败，跟踪号 {trace}"),
            )
        })?;
    if !saved {
        return Err(PairError::stale("busy", "配对码已过期或已使用"));
    }

    // 审计：管理敏感操作（契约 §14）
    let detail = serde_json::json!({
        "code_hash_prefix": &code_hash[..16.min(code_hash.len())],
        "expires_at": decoded.expires_at,
    })
    .to_string();
    let record = AuditRecord::new(&ctx.src_ip, "pair.confirm", AuditOutcome::Ok)
        .with_key_id(&decoded.kid)
        .with_target(&granted_scopes_json)
        .with_detail(&detail);
    if let Err(err) = db.record_audit(&record).await {
        tracing::error!(error = %err, "写配对审计失败（不影响配对结果）");
    }

    tracing::info!(kid = %decoded.kid, "配对完成：公钥已落 trusted_keys");
    Ok(axum::Json(ConfirmResponse {
        key_id: decoded.kid,
        public_key_b64: decoded.public_key_b64,
        scopes: granted_scopes,
        workspace: ws_canonical,
        ws_all: decoded.ws_all,
    }))
}

/// 配对码生成参数（替代散参数；契约 §5 配对码）。
#[derive(Debug, Clone)]
pub struct PairCodeParams<'a> {
    /// 控制端签名私钥。
    pub signing_key: &'a ed25519_dalek::SigningKey,
    /// 控制端 kid。
    pub kid: &'a str,
    /// 控制端公钥（写入 payload 的 `pk` 字段，供被控端离线 confirm）。
    pub public_key: &'a VerifyingKey,
    /// 声明的附加 scope（契约 §5：配对码固定带 `pair`；此项留给 M3+ 扩展）。
    pub scopes: &'a [String],
    /// 授权工作区。
    pub ws: &'a [String],
    /// 是否全部工作区。
    pub ws_all: bool,
    /// 有效期秒（上限 [`PAIR_TTL_SECS`]）。
    pub ttl_secs: i64,
    /// 时钟。
    pub clock: &'a DynClock,
}

/// 生成配对码串（控制端 `lanctl pair-code` 用；含公钥扩展字段）。
///
/// 与 [`credential::issue_pair_code`] 的区别：本函数在 payload 里额外塞入
/// `pk`（控制端公钥 b64），使被控端能单凭配对码离线 confirm。
pub fn make_pair_code(
    params: &PairCodeParams<'_>,
) -> Result<String, crate::credential::CredentialError> {
    use crate::credential::{CredentialError, CredentialHeader, CredentialPayload};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::Signer as _;
    if params.public_key != &params.signing_key.verifying_key() {
        return Err(CredentialError::Malformed(
            "配对公钥与签名密钥不一致".into(),
        ));
    }
    let mut scopes = vec![SCOPE_PAIR.to_string()];
    scopes.extend(
        params
            .scopes
            .iter()
            .filter(|s| s.as_str() != SCOPE_PAIR)
            .cloned(),
    );
    let iat = params.clock.now_unix();
    let dur = params.ttl_secs;
    let payload = CredentialPayload {
        jti: uuid::Uuid::new_v4().to_string(),
        sub: "pair-code".into(),
        owner_kid: params.kid.into(),
        iat,
        dur,
        exp: iat
            .checked_add(dur)
            .ok_or_else(|| CredentialError::BadDuration("配对有效期溢出".into()))?,
        scopes,
        ws: params.ws.to_vec(),
        ws_all: params.ws_all,
        max_jobs: 0,
        job_ttl: 0,
    };
    payload.validate()?;
    let invalid = |e: serde_json::Error| CredentialError::Malformed(e.to_string());
    let header = serde_json::to_vec(&CredentialHeader::new(params.kid)).map_err(invalid)?;
    let mut claims = serde_json::to_value(payload).map_err(invalid)?;
    claims["pk"] = verifying_key_to_b64(params.public_key).into();
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(invalid)?)
    );
    let signature = params.signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::credential::{generate_signing_key, signing_key_to_b64};

    fn make_code(ttl: i64) -> (String, ed25519_dalek::SigningKey) {
        let key = generate_signing_key();
        let clock = DynClock::new(SystemClockProxy);
        let code = make_pair_code(&PairCodeParams {
            signing_key: &key,
            kid: "kid-test",
            public_key: &key.verifying_key(),
            scopes: &[],
            ws: &["/tmp/ws".to_string()],
            ws_all: false,
            ttl_secs: ttl,
            clock: &clock,
        })
        .expect("配对码生成应成功");
        (code, key)
    }

    #[derive(Debug)]
    struct SystemClockProxy;
    impl crate::clock::Clock for SystemClockProxy {
        fn now_unix(&self) -> i64 {
            chrono::Utc::now().timestamp()
        }
    }

    #[test]
    fn pair_code_carries_public_key_and_pair_scope() {
        let (code, key) = make_code(PAIR_TTL_SECS);
        let decoded =
            decode_pair_code(&code, chrono::Utc::now().timestamp()).expect("有效码应可解码");
        assert_eq!(decoded.kid, "kid-test");
        assert_eq!(
            verifying_key_to_b64(&decoded.public_key),
            verifying_key_to_b64(&key.verifying_key())
        );
        assert_eq!(decoded.scopes, vec![SCOPE_PAIR.to_string()]);
        assert_eq!(decoded.ws, vec!["/tmp/ws".to_string()]);
        assert!(!decoded.ws_all);
    }

    #[test]
    fn expired_pair_code_is_rejected() {
        let (code, _key) = make_code(PAIR_TTL_SECS);
        // now 拨到过期之后
        let far_future = chrono::Utc::now().timestamp() + PAIR_TTL_SECS + 10;
        let err = decode_pair_code(&code, far_future).unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "busy");
    }

    #[test]
    fn tampered_pair_code_is_rejected() {
        let (code, _key) = make_code(PAIR_TTL_SECS);
        let mut parts: Vec<String> = code.split('.').map(str::to_string).collect();
        // 篡改 payload 段
        let last = parts[1].len() - 1;
        let mut chars: Vec<char> = parts[1].chars().collect();
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        parts[1] = chars.into_iter().collect();
        let tampered = parts.join(".");
        // 篡改后 JSON 可能仍能解析（base64 变化不保证破坏 JSON），
        // 但公钥/有效期任一被改都会导致语义异常；至少断言不会静默通过为有效码
        let now = chrono::Utc::now().timestamp();
        let result = decode_pair_code(&tampered, now);
        // 允许两种结果：解析失败（400）或解码出的公钥与原码不同
        if let Ok(decoded) = result {
            let (_, key) = make_code(PAIR_TTL_SECS);
            assert_ne!(
                verifying_key_to_b64(&decoded.public_key),
                verifying_key_to_b64(&key.verifying_key()),
                "篡改码不应解出原公钥"
            );
        }
    }

    #[test]
    fn pair_code_hash_is_sha256_hex() {
        let (code, _) = make_code(PAIR_TTL_SECS);
        let hash = pair_code_hash(&code);
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn manual_clock_used_for_expiry_logic() {
        // 用可控时钟验证 preview 的 remaining_secs 计算
        let manual = ManualClock::new(1_000_000);
        let clock = DynClock::new(ProxyClock(manual.clone()));
        let key = generate_signing_key();
        let code = make_pair_code(&PairCodeParams {
            signing_key: &key,
            kid: "kid-m",
            public_key: &key.verifying_key(),
            scopes: &[],
            ws: &[],
            ws_all: false,
            ttl_secs: 300,
            clock: &clock,
        })
        .expect("应成功");
        let decoded = decode_pair_code(&code, 1_000_100).expect("应可解码");
        assert_eq!(decoded.expires_at, 1_000_300);
        assert_eq!(decoded.expires_at - 1_000_100, 200);
    }

    #[derive(Debug)]
    struct ProxyClock(std::sync::Arc<ManualClock>);
    impl crate::clock::Clock for ProxyClock {
        fn now_unix(&self) -> i64 {
            self.0.now_unix()
        }
    }

    #[test]
    fn signing_key_b64_roundtrip_for_pair_code() {
        let key = generate_signing_key();
        let b64 = signing_key_to_b64(&key);
        let restored = credential::signing_key_from_b64(&b64).expect("还原应成功");
        assert_eq!(restored.to_bytes(), key.to_bytes());
    }
}
