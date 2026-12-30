//! M5：被控端本机管理页静态资源（编译期内嵌，单二进制交付）。
//!
//! 设计（任务书 A 节）：
//! - `web/` 目录：index.html + app.js + views/*.js + styles.css
//!   （原生 ES Module，无 React/Vue/构建链）；
//! - 用 `include_str!` 内嵌（文件少、无 rust-embed 依赖），编译期保证
//!   资源存在；新增文件必须同步更新 [`WEB_ASSETS`] 清单（运行时清单测试兜底）；
//! - 路由：`GET /` → index.html；`GET /static/*` → 按扩展名给 content-type；
//! - **页面壳公开，数据端点才鉴权**：静态路由挂在 `admin_gate` 之外
//!   （server.rs 的 `.route_layer` 只罩 `/admin/*` 与 `/health`）；
//! - CSP（任务书 A 节字面值）：
//!   `default-src 'self'; script-src 'self'; style-src 'self';
//!   connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'`。

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

/// 管理页内容安全策略（任务书 A 节字面值）。
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

// ---- 内嵌资源（include_str!；路径相对本文件 = src/../web/） ----
const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STRINGS_JS: &str = include_str!("../web/strings.js");
const API_JS: &str = include_str!("../web/api.js");
const DOM_JS: &str = include_str!("../web/dom.js");
const STYLES_CSS: &str = include_str!("../web/styles.css");
const VIEW_LOGIN: &str = include_str!("../web/views/login.js");
const VIEW_OVERVIEW: &str = include_str!("../web/views/overview.js");
const VIEW_AUDIT: &str = include_str!("../web/views/audit.js");
const VIEW_KEYS: &str = include_str!("../web/views/keys.js");
const VIEW_TASKS: &str = include_str!("../web/views/tasks.js");
const VIEW_PAIR: &str = include_str!("../web/views/pair.js");
const VIEW_PASSWORD: &str = include_str!("../web/views/password.js");

/// 内嵌资源清单：路径（不含 `/static/` 前缀）→ 内容。
/// 运行时清单测试以此为准，保证 index.html 引用与内嵌一致。
#[must_use]
pub fn web_assets() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/app.js", APP_JS),
        ("/strings.js", STRINGS_JS),
        ("/api.js", API_JS),
        ("/dom.js", DOM_JS),
        ("/styles.css", STYLES_CSS),
        ("/views/login.js", VIEW_LOGIN),
        ("/views/overview.js", VIEW_OVERVIEW),
        ("/views/audit.js", VIEW_AUDIT),
        ("/views/keys.js", VIEW_KEYS),
        ("/views/tasks.js", VIEW_TASKS),
        ("/views/pair.js", VIEW_PAIR),
        ("/views/password.js", VIEW_PASSWORD),
    ]
}

/// index.html 内容。
#[must_use]
pub fn index_html() -> &'static str {
    INDEX_HTML
}

/// 按路径查内嵌静态资源（`/static/` 前缀已被路由剥掉）。
///
/// 注意：`/static/{*path}` 通配符捕获的 `path` **不带前导斜杠**
/// （`/static/app.js` → `app.js`），而清单键带前导斜杠（`/app.js`），
/// 查表前必须补 `/` 归一（否则永远 404——M5 实测踩坑）。
fn asset(path: &str) -> Option<&'static str> {
    let normalized = format!("/{path}");
    web_assets()
        .into_iter()
        .find(|(p, _)| *p == normalized)
        .map(|(_, c)| c)
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// `GET /`：管理页壳（公开，无鉴权——数据端点才鉴权，任务书 E 测试 4）。
#[must_use]
pub async fn index() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, CSP),
        ],
        INDEX_HTML,
    )
        .into_response()
}

/// `GET /static/{path}`：内嵌静态资源（公开壳资源）。
///
/// 路径穿越防护：`..` / 绝对路径 / 反斜杠一律 404（axum `{*path}` 通配
/// 可能收到 `%2e%2e` 解码后的 `..`，必须显式拒绝）。
pub async fn static_asset(Path(path): Path<String>) -> Response {
    if path.is_empty() || path.contains("..") || path.contains('\\') || path.starts_with('/') {
        return StatusCode::NOT_FOUND.into_response();
    }
    match asset(&path) {
        Some(content) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type(&path)),
                (header::CONTENT_SECURITY_POLICY, CSP),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            content,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 内嵌资源完整性：清单中每项非空，且 index.html 引用的相对资源
    /// （styles.css / app.js）都在清单内。编译期 include_str! 已保证
    /// 文件存在；此处测试引用闭合性。
    #[test]
    fn embedded_assets_manifest_is_complete() {
        let assets = web_assets();
        assert!(!assets.is_empty());
        for (path, content) in &assets {
            assert!(path.starts_with('/'), "清单路径必须以 / 开头: {path}");
            assert!(!content.is_empty(), "内嵌资源不得为空: {path}");
        }
        // index.html 引用的两个顶层资源必须在清单内
        assert!(
            INDEX_HTML.contains("/static/styles.css"),
            "index.html 应引用 styles.css"
        );
        assert!(
            INDEX_HTML.contains("/static/app.js"),
            "index.html 应引用 app.js"
        );
        // asset() 入参 = 通配符捕获值（**无前导斜杠**，如 "styles.css"）
        assert!(asset("styles.css").is_some());
        assert!(asset("app.js").is_some());
        // app.js 引用的模块也应在清单内（ES Module 闭合）
        for module in [
            "views/login.js",
            "views/overview.js",
            "views/audit.js",
            "views/keys.js",
            "views/tasks.js",
            "views/pair.js",
            "views/password.js",
            "api.js",
            "strings.js",
            "dom.js",
        ] {
            assert!(asset(module).is_some(), "app.js 引用的模块缺失: {module}");
        }
    }

    #[test]
    fn content_type_mapping() {
        assert!(content_type("app.js").starts_with("text/javascript"));
        assert!(content_type("styles.css").starts_with("text/css"));
        assert_eq!(content_type("x.unknown"), "application/octet-stream");
    }

    #[tokio::test]
    async fn path_traversal_rejected() {
        // 直接调用 handler 验证穿越拒绝（路由层同样生效）
        let resp = static_asset(Path("../secret.txt".to_string())).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = static_asset(Path("views/../../etc/passwd".to_string())).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = static_asset(Path("".to_string())).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
