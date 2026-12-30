//! 管理面统一守卫（契约 §13；任务书 A 节）。
//!
//! 语义：
//! 1. `POST /admin/login` 豁免（登录本身就是取 token）；
//! 2. 其余 `/admin/*` 要求 `Authorization: Bearer <token>`（30min 滑动）；
//! 3. 写端点（非 GET/HEAD）额外要求 `X-LanCtl-Client` 头存在；
//! 4. Origin 校验：无 Origin 的本地 curl/CLI 放行；带 Origin 必须为
//!    已配置的回环管理地址和端口；
//! 5. **不返回任何 CORS 头**（由浏览器预检策略控制，契约 §13）——本模块
//!    的所有错误响应都不带 `access-control-*` 头。
//!
//! 实现方式：axum 中间件函数 [`admin_gate`]（`from_fn` 挂载），从
//! `State<AdminApi>` 取依赖，校验通过后把 [`AdminCtx`] 插入请求扩展，
//! 供 handler 以 `Extension<AdminCtx>` 提取。

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::{AdminApi, AdminCtx, TokenError};

fn admin_origin(addr: std::net::SocketAddr) -> String {
    // HTTP 的默认端口会从浏览器 Origin 中省略；IPv6 地址仍需保留方括号。
    let address = addr.to_string();
    format!("http://{}", address.strip_suffix(":80").unwrap_or(&address))
}

fn check_origin(api: &AdminApi, headers: &HeaderMap) -> Result<(), TokenError> {
    let expected = admin_origin(api.config.admin_bind_addr());
    let mut values = headers.get_all("origin").iter();
    if values
        .next()
        .is_some_and(|h| h.as_bytes() != expected.as_bytes())
        || values.next().is_some()
    {
        return Err(TokenError {
            status: StatusCode::FORBIDDEN,
            code: "origin_denied",
            message: "来源不被允许",
            retry_after: None,
        });
    }
    Ok(())
}

/// axum 中间件：管理面全端点守卫。
///
/// 用法（server.rs）：
/// ```ignore
/// Router::new()
///     .route(...)
///     .layer(axum::middleware::from_fn(admin_gate))
///     .with_state(api)
/// ```
pub async fn admin_gate(State(api): State<AdminApi>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    // 1. 豁免路径：登录（登录本身就是取 token）+ `/health`（M2 兼容只读
    //    健康检查，测试与探活依赖；不触达管理数据，无 CSRF 面）
    if path == "/admin/login"
        && let Err(err) = check_origin(&api, req.headers())
    {
        return err.into_response();
    }
    if path == "/admin/login" || path == "/health" {
        return next.run(req).await;
    }
    // 守卫在 await 前把请求信息移出为所有权值（Send 安全，见 guard_request 注释）
    let method = req.method().clone();
    let headers = req.headers().clone();
    let Some(peer) = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    else {
        tracing::error!("管理面请求缺少连接信息");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let src_ip = peer.0.ip().to_canonical().to_string();
    match guard_request(&api, &method, &headers, &src_ip, &path).await {
        Ok(ctx) => {
            req.extensions_mut().insert(ctx);
            next.run(req).await
        }
        Err(err) => err.into_response(),
    }
}

/// 守卫：校验 Bearer + X-LanCtl-Client + Origin；通过返回 [`AdminCtx`]。
///
/// **Send 安全**：参数拥有 `Request`（而非 `&Request`），且在校验 await 前
/// 把 headers/method/extensions 全部移出（克隆为所有权值）。axum Body 非 Sync，
/// 若 `&Request` 跨 await 点活跃，Future 会因 `HttpBody: Sync` 缺失而非 Send，
/// 违反 `from_fn` 中间件的 `Fut: Send` 约束（E0277）。数据面 `auth_gate` 用
/// `mem::take(headers_mut())` 同理。
pub async fn guard_request(
    api: &AdminApi,
    method: &axum::http::Method,
    headers: &HeaderMap,
    src_ip: &str,
    _path: &str,
) -> Result<AdminCtx, TokenError> {
    // 2. Bearer 提取
    let token = bearer_token(headers).ok_or(TokenError {
        status: StatusCode::UNAUTHORIZED,
        code: "unknown_key",
        message: "缺少管理会话令牌",
        retry_after: None,
    })?;
    // 会话校验（30min 滑动 + 改密纪元）
    let _epoch = api.tokens.validate(token).await?;
    check_origin(api, headers)?;

    // 3. 写端点要求 X-LanCtl-Client 头（GET/HEAD 豁免）
    let is_write = !method.is_safe();
    if is_write && !headers.contains_key("x-lanctl-client") {
        return Err(TokenError {
            status: StatusCode::UNAUTHORIZED,
            code: "unknown_key",
            message: "缺少 X-LanCtl-Client 头",
            retry_after: None,
        });
    }

    api.tokens.touch(token).await;
    Ok(AdminCtx {
        token: token.to_string(),
        src_ip: src_ip.to_string(),
    })
}

/// 提取 `Authorization: Bearer <token>`（缺失/非 Bearer/空令牌 → None）。
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    header_str(headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// 读 header 字符串值（非 UTF-8 视为缺失）。
fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::admin_origin;

    #[test]
    fn admin_origin_matches_browser_default_and_custom_ports() {
        for (address, expected) in [
            ("127.0.0.1:80", "http://127.0.0.1"),
            ("[::1]:80", "http://[::1]"),
            ("127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("[::1]:9880", "http://[::1]:9880"),
        ] {
            assert_eq!(admin_origin(address.parse().unwrap()), expected);
        }
    }
}
