//! M5 管理页静态资源集成测试（任务书 E 节测试 1-4）。
//!
//! 覆盖：
//! 1. `GET /` 返回 200 + CSP 头存在；
//! 2. `GET /static/app.js` 200 且 content-type 为 javascript；
//! 3. 内嵌资源完整性：index.html 引用的全部 js/css 都在内嵌清单内
//!    （编译期 include_str! 天然保证文件存在；运行时清单测试见 src/web.rs）；
//! 4. 无 token 访问 `/` 与 `/static/*` 不需鉴权（页面壳公开，数据端点才鉴权）；
//!    同时验证数据端点（/admin/status）无 token 仍 401（对照）。

use std::sync::Arc;

use lanhands::clock::DynClock;
use lanhands::config::DaemonConfig;
use lanhands::db::DeviceDb;
use lanhands::server::{DaemonState, build_admin_router_v4, build_data_plane};
use lanhands::web::{CSP, index_html, web_assets};
use tokio_util::sync::CancellationToken;

/// 管理面路由器夹具（无口令预置也可——本测试只打静态壳与 401 对照）。
async fn harness() -> (String, CancellationToken) {
    // 本测试不操控时间（只打静态壳与 401 对照），直接用系统时钟
    let dyn_clock = DynClock::system();
    let db = Arc::new(
        DeviceDb::open_in_memory(dyn_clock.clone())
            .await
            .expect("内存库应可打开"),
    );
    let mut config = DaemonConfig::default();
    config.data_plane.bind = "127.0.0.1".parse().unwrap();
    config.data_plane.port = 0;
    config.admin_plane.bind = "127.0.0.1".parse().unwrap();
    config.admin_plane.port = 0;
    let ct = CancellationToken::new();
    let plane = build_data_plane(&config, db.clone(), dyn_clock.clone(), ct.clone());
    let admin_router = build_admin_router_v4(
        Arc::new(DaemonState::new("m5-test", db, dyn_clock)),
        config,
        plane.runtime.clone(),
        ct.clone(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ct_admin = ct.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            admin_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { ct_admin.cancelled_owned().await })
        .await
        .unwrap();
    });
    (format!("http://{addr}"), ct)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
}

/// 测试 1：GET / 返回 200 + CSP 头存在。
#[tokio::test(flavor = "multi_thread")]
async fn index_returns_200_with_csp() {
    let (url, ct) = harness().await;
    let resp = client().get(format!("{url}/")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK, "GET / 应 200");
    let csp = resp
        .headers()
        .get("content-security-policy")
        .expect("应带 CSP 头");
    assert_eq!(csp.to_str().unwrap(), CSP, "CSP 值应与常量一致");
    assert!(csp.to_str().unwrap().contains("frame-ancestors 'none'"));
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("<title>LanHands"),
        "应返回管理页 HTML: {}",
        &body[..body.len().min(80)]
    );
    ct.cancel();
}

/// 测试 2：GET /static/app.js 200 且 content-type javascript；全部清单资源可取。
#[tokio::test(flavor = "multi_thread")]
async fn static_assets_served_with_js_content_type() {
    let (url, ct) = harness().await;
    // app.js：javascript content-type
    let resp = client()
        .get(format!("{url}/static/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let ctype = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        ctype.starts_with("text/javascript"),
        "app.js content-type 应为 javascript: {ctype}"
    );
    assert!(
        resp.headers().get("content-security-policy").is_some(),
        "静态资源也应带 CSP"
    );
    // 全部清单资源逐一可取且 content-type 正确
    for (path, content) in web_assets() {
        let resp = client()
            .get(format!("{url}/static{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "资源应可访问: {path}"
        );
        let ctype = resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let body = resp.text().await.unwrap();
        assert_eq!(body, content, "内嵌内容与磁盘一致: {path}");
        if path.ends_with(".js") {
            assert!(
                ctype.starts_with("text/javascript"),
                "{path} content-type: {ctype}"
            );
        } else if path.ends_with(".css") {
            assert!(
                ctype.starts_with("text/css"),
                "{path} content-type: {ctype}"
            );
        }
    }
    ct.cancel();
}

/// 测试 3：内嵌资源完整性（运行时清单）：index.html 引用闭合。
#[tokio::test]
async fn embedded_manifest_covers_index_references() {
    let html = index_html();
    // index.html 只应引用 /static/ 下的资源
    for token in ["/static/styles.css", "/static/app.js"] {
        assert!(html.contains(token), "index.html 应引用 {token}");
    }
    let assets = web_assets();
    let paths: Vec<&str> = assets.iter().map(|(p, _)| *p).collect();
    assert!(paths.contains(&"/styles.css"));
    assert!(paths.contains(&"/app.js"));
    // app.js 的 ES Module 依赖闭合（views/*）
    for view in [
        "login", "overview", "audit", "keys", "tasks", "pair", "password",
    ] {
        let expected = format!("/views/{view}.js");
        assert!(paths.contains(&expected.as_str()), "缺视图模块: {view}");
    }
    // 编译期 include_str! 已保证非空；这里断言清单非空 + 每项非空
    assert!(!assets.is_empty());
    for (p, c) in &assets {
        assert!(!c.is_empty(), "{p} 内容为空");
    }
}

/// 测试 4：无 token 访问页面壳与静态资源**不需要鉴权**（公开壳）；
/// 对照：数据端点 /admin/status 无 token 仍 401（鉴权边界未被静态路由破坏）。
#[tokio::test(flavor = "multi_thread")]
async fn static_shell_public_but_admin_api_still_gated() {
    let (url, ct) = harness().await;
    let c = client();
    // 页面壳公开
    let resp = c.get(format!("{url}/")).send().await.unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "GET / 无 token 也应 200（公开壳）"
    );
    // 静态资源公开
    let resp = c.get(format!("{url}/static/app.js")).send().await.unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "静态资源无 token 也应 200"
    );
    let resp = c
        .get(format!("{url}/static/styles.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    // /health 仍豁免（M2 兼容）
    let resp = c.get(format!("{url}/health")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    // 对照：数据端点无 token 401（守卫未放过静态路由之外的路径）
    let resp = c.get(format!("{url}/admin/status")).send().await.unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "/admin/status 无 token 应 401"
    );
    let resp = c.get(format!("{url}/admin/keys")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    // 路径穿越拒绝
    let resp = c
        .get(format!("{url}/static/../src/lib.rs"))
        .send()
        .await
        .unwrap();
    // reqwest 可能对 ../ 做规范化；无论哪种形态都不得 200 返回源码
    assert_ne!(
        resp.status(),
        reqwest::StatusCode::OK,
        "路径穿越不得返回内容"
    );
    ct.cancel();
}
