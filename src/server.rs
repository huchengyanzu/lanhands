//! 双端口服务装配：8765 数据面（MCP Streamable HTTP + 鉴权闸）+ 8766 管理面。
//!
//! rmcp API 查证来源（rmcp 3.16.0 源码）：
//! - `StreamableHttpService::new(factory, session_manager, config)`：
//!   src/transport/streamable_http_server/tower.rs:1635
//! - `StreamableHttpServerConfig`：同文件 :220；`with_legacy_session_mode(false)`
//!   关闭会话（无状态模式，契约 §1）；`with_allowed_hosts` :358；
//!   `with_allowed_origins` :370；`enforce_origin_validation` :381
//! - `StreamableHttpService` 的 `Service` impl：`type Error = Infallible`、
//!   `type Response = BoxResponse = Response<BoxBody<Bytes, Infallible>>`
//!   （tower.rs:1535-1556；server_side_http.rs:24）
//! - 无状态路径注入 `http::request::Parts`：tower.rs:1760 / :2531
//! - axum 挂载：`Router::nest_service` 要求
//!   `T: Service<Request, Error = Infallible> + Clone + Send + Sync + 'static`
//!   且 `T::Response: IntoResponse`（axum src/routing/mod.rs:235-248）
//! - `Response<BoxBody<Bytes, Infallible>>: IntoResponse`（axum-core
//!   src/response/into_response.rs:151-159，约束 `B::Error: Into<BoxError>`）
//! - `middleware::from_fn_with_state` 产出的 `FromFnLayer` 满足
//!   `Layer<Route>`（axum src/middleware/from_fn.rs:197-211），且其
//!   `Service::Response = axum::response::Response`、`Error = Infallible`
//!   （同文件 impl_service! 宏），因此可以挂在 `nest_service` 之上。
//!
//! M2 变化：数据面挂上鉴权闸（契约 §6）；`/health` 真读数据库（契约 §13 禁硬编码）；
//! 管理面新增配对端点 `POST /admin/pair/preview` 与 `POST /admin/pair/confirm`。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
};
use tokio_util::sync::CancellationToken;

use crate::admin::handlers;
use crate::admin::{AdminApi, AdminTokens, admin_gate};
use crate::auth::{AuthMiddleware, AuthMiddlewareState, auth_gate};
use crate::clock::DynClock;
use crate::config::DaemonConfig;
use crate::db::DeviceDb;
use crate::executor::{ExecutorConfig, TaskRuntime};
use crate::mcp::LanHandsServer;

/// daemon 启动信息（健康检查用）。
#[derive(Clone)]
pub struct DaemonState {
    /// 启动时刻。
    pub started_at: Instant,
    /// 设备名。
    pub device_name: String,
    /// 版本号。
    pub version: String,
    /// 数据库句柄（`db_ok` 真读，契约 §13）。
    pub db: Arc<DeviceDb>,
    /// 时钟。
    pub clock: DynClock,
}

impl DaemonState {
    /// 构造状态（M2：必须带数据库）。
    pub fn new(device_name: impl Into<String>, db: Arc<DeviceDb>, clock: DynClock) -> Self {
        Self {
            started_at: Instant::now(),
            device_name: device_name.into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            db,
            clock,
        }
    }

    /// 健康检查载荷（契约 §13：真读配置与数据库，禁硬编码）。
    pub async fn health_payload(&self) -> serde_json::Value {
        serde_json::json!({
            "version": self.version,
            "uptime_s": self.started_at.elapsed().as_secs(),
            "db_ok": self.db.ping().await,
            "schema_version": self.db.schema_version().await.unwrap_or(0),
            "device_name": self.device_name,
            "trusted_keys": self.db.list_keys().await.map(|k| k.len()).unwrap_or(0),
        })
    }
}

/// 数据面装配结果（含鉴权中间件句柄，测试与冒烟需要断言锁定表）。
#[derive(Clone)]
pub struct DataPlane {
    /// axum Router（已挂鉴权闸）。
    pub router: Router,
    /// 鉴权中间件（IP 锁定表等）。
    pub auth: AuthMiddleware,
    /// 任务执行运行时（M3：lanctld 重启扫描/重拾与停机钩子用）。
    pub runtime: TaskRuntime,
}

/// 构造数据面：rmcp StreamableHttpService（无状态）+ 鉴权闸挂 `/mcp`。
///
/// `cancellation_token` 用于优雅停机（SIGTERM 时 cancel，服务排空退出）。
pub fn build_data_plane(
    config: &DaemonConfig,
    db: Arc<DeviceDb>,
    clock: DynClock,
    cancellation_token: CancellationToken,
) -> DataPlane {
    // 无状态模式：legacy_session_mode=false → 2026-07-28 全部走无状态路径
    // （无 Session-Id，契约 §1）。会话管理器用 NeverSessionManager：任何携带
    // Mcp-Session-Id 的请求都会被拒绝。
    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_max_request_body_bytes(crate::fsops::MCP_BODY_LIMIT)
        .with_cancellation_token(cancellation_token)
        // Host 校验（契约 §6）：配置了白名单就交给 rmcp 校验；未配置时清空列表
        // = 放行全部 Host（rmcp tower.rs:1103-1106 的空列表语义），Host 断言
        // 由本进程的鉴权中间件统一负责，避免两层语义打架。
        .with_allowed_hosts(config.security.allowed_hosts.clone())
        // Origin 校验：rmcp 的 `enforce_origin_validation()` 恰好实现契约语义
        // ——空白名单时**拒绝任何携带 Origin 的请求**，无 Origin 请求放行
        // （tower.rs:1399-1404 + :1414-1417）。带 Origin 的浏览器请求必须命中
        // 配置白名单才放行（DNS rebinding 防护）。
        .with_allowed_origins(config.security.allowed_origins.clone())
        .enforce_origin_validation();

    let device_name = config.device_name.clone();
    // M3：任务执行运行时（daemon 级单例；factory 每请求克隆共享内部状态）
    let runtime = TaskRuntime::new(
        db.clone(),
        clock.clone(),
        ExecutorConfig {
            allow_destructive: config.security.allow_destructive,
            allowed_interpreters: config.security.allowed_interpreters.clone(),
        },
    )
    .with_allowed_commands(config.security.allowed_commands.clone());
    // factory 闭包与 AuthMiddleware 各自持有克隆（避免 move 冲突）
    let factory_db = db.clone();
    let factory_runtime = runtime.clone();
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(LanHandsServer::new(
                device_name.clone(),
                factory_db.clone(),
                factory_runtime.clone(),
            ))
        },
        Arc::new(NeverSessionManager::default()),
        http_config,
    );

    let auth = AuthMiddleware::new(
        db,
        clock,
        config.security.allowed_origins.clone(),
        config.security.allowed_hosts.clone(),
    );
    let middleware_state = AuthMiddlewareState {
        auth: auth.clone(),
        require_auth: true,
    };

    let router = Router::new().nest_service("/mcp", mcp_service).layer(
        axum::middleware::from_fn_with_state(middleware_state, auth_gate),
    );

    DataPlane {
        router,
        auth,
        runtime: runtime.clone(),
    }
}

/// M4 管理面路由构造（契约 §13 全量端点；替换 M2 静态 token 版）。
///
/// 路由清单：
/// - `GET /health`（保留，只读，M2 兼容：无鉴权）；
/// - `POST /admin/login`（豁免守卫）；
/// - `POST /admin/password/change`、`GET /admin/password-policy`；
/// - `GET /admin/status`、`GET /admin/keys`、`DELETE /admin/keys/{kid}`、
///   `POST /admin/keys/revoke-all`；
/// - `GET /admin/tasks`、`GET /admin/tasks/{id}/output`、
///   `POST /admin/tasks/{id}/cancel`；
/// - `GET /admin/audit`、`GET /admin/audit/export`；
/// - `GET /admin/snapshot`；
/// - `POST /admin/pair/preview` / `POST /admin/pair/confirm`（Bearer
///   会话鉴权升级版，见 [`crate::pairing`] 的 `preview_v4`/`confirm_v4`）。
///
/// 守卫：[`admin_gate`] 通过 `middleware::from_fn_with_state` 挂载。
///
/// axum 0.8 类型要点（axum-0.8.9 源码 + 最小复现查证）：
/// - handler 用 `State<AdminApi>` 提取器时，编译器会把 `Router::new()` 的
///   泛型 S 推断为 `AdminApi`（`get(handler)` 产出 `MethodRouter<AdminApi>`）；
///   而 `Router<S>::layer`（routing/mod.rs:303-310）要求 `L::Service:
///   Service<Request>`，`from_fn` 的 `Service` impl（middleware/from_fn.rs
///   `impl_service!`）又要求内层服务 `Error = Infallible`——`Router<AdminApi>`
///   的 MethodRouter 在 S≠() 时不满足该约束 → E0277；
/// - **正确姿势**：返回类型标注 `Router<()>` 反向约束 S=()，每条路由的
///   MethodRouter 先 `.with_state(api.clone())` 定型为 `MethodRouter<()>`
///   （method_routing.rs:773），中间件状态仍走 `from_fn_with_state` 注入
///   （中间件自有状态，与 Router 状态无关）。
/// - `/admin/login` 豁免（守卫内部路径判断）；其余全过闸。
///
/// **中间件 Future 必须 Send**（`impl_service!` 的 `Fut: Send` 约束）：
/// `admin_gate` 内部若在 await 点持有 `&Request`（axum Body 非 Sync），
/// Future 会非 Send → 同样的 E0277（本次修复的根因，见 gate.rs 注释）。
pub fn build_admin_router_v4(
    daemon: Arc<DaemonState>,
    config: DaemonConfig,
    runtime: TaskRuntime,
    shutdown: CancellationToken,
) -> Router {
    let tokens = AdminTokens::new(daemon.db.clone(), daemon.clock.clone());
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let gc = tokens.clone();
        let stop = shutdown.clone();
        handle.spawn(async move{
            loop{
                tokio::select!{
                    _=stop.cancelled()=>break,
                    _=tokio::time::sleep(std::time::Duration::from_secs(300))=>gc.purge_stale_sessions().await,
                }
            }
        });
    }
    let api = AdminApi::new(daemon, config, tokens, runtime, shutdown);
    // M5：管理页静态资源（公开壳，无鉴权——数据端点才鉴权，任务书 E 测试 4）。
    // 挂法：静态路由**不带 api 状态**，末尾 `.merge` 进带守卫的 Router——
    // axum 的 `Router::layer` 会在 merge 时整体作用于合并结果，无法豁免；
    // 因此守卫改为 `route_layer`（只罩已注册的 /admin/* 与 /health 路由），
    // 静态路由注册在它之后即天然免守卫。查证：axum-0.8.9
    // src/routing/method_routing.rs:997 `route_layer`（对 MethodRouter 已注册
    // 方法生效）+ src/routing/service.rs `Router::layer`（对整个路由树生效）。
    let guarded = Router::<()>::new()
        .route("/health", get(health).with_state(api.clone()))
        .route(
            "/admin/login",
            post(handlers::login).with_state(api.clone()),
        )
        .route(
            "/admin/password/change",
            post(handlers::change_password).with_state(api.clone()),
        )
        .route("/admin/password-policy", get(handlers::password_policy))
        .route(
            "/admin/status",
            get(handlers::status).with_state(api.clone()),
        )
        .route(
            "/admin/keys",
            get(handlers::list_keys).with_state(api.clone()),
        )
        .route(
            "/admin/keys/{kid}",
            delete(handlers::revoke_key).with_state(api.clone()),
        )
        .route(
            "/admin/credentials/revoke",
            post(handlers::revoke_credential).with_state(api.clone()),
        )
        .route(
            "/admin/keys/revoke-all",
            post(handlers::revoke_all).with_state(api.clone()),
        )
        .route(
            "/admin/tasks",
            get(handlers::list_tasks).with_state(api.clone()),
        )
        .route(
            "/admin/tasks/{id}/output",
            get(handlers::task_output).with_state(api.clone()),
        )
        .route(
            "/admin/tasks/{id}/cancel",
            post(handlers::cancel_task).with_state(api.clone()),
        )
        .route(
            "/admin/audit",
            get(handlers::audit_list).with_state(api.clone()),
        )
        .route(
            "/admin/audit/export",
            get(handlers::audit_export).with_state(api.clone()),
        )
        .route(
            "/admin/snapshot",
            get(handlers::snapshot).with_state(api.clone()),
        )
        .route(
            "/admin/pair/preview",
            post(crate::pairing::preview_v4).with_state(api.clone()),
        )
        .route(
            "/admin/pair/confirm",
            post(crate::pairing::confirm_v4).with_state(api.clone()),
        )
        // route_layer 只罩上方已注册的 /admin/* 与 /health；
        // 下方 merge 的静态壳路由天然免守卫（公开壳设计）。
        .route_layer(axum::middleware::from_fn_with_state(
            api.clone(),
            admin_gate,
        ));
    // 挂载顺序（实测结论，勿改）：
    // 1) 必须先 merge guarded、后注册静态路由——`Router::merge` 会把 other
    //    的 matchit 节点合入 self（path_router.rs `merge`），若静态路由先注册，
    //    guarded 自带的 fallback 节点（"/" 与 "/{*fallback}"）会在合并时
    //    干扰静态分支的匹配（实测 /static/* 全 404，仅 "/" 幸存）；
    // 2) guarded 内部用 `route_layer` 而非 `layer`：`layer` 作用于整棵路由树
    //    （mod.rs `Router::layer`），会把 merge 进来的静态壳也纳入守卫，
    //    破坏「页面壳公开、数据端点鉴权」设计（任务书 E 测试 4）。
    Router::<()>::new()
        .merge(guarded)
        .route("/", get(crate::web::index))
        .route("/static/{*path}", get(crate::web::static_asset))
}

#[allow(dead_code)]
fn _placeholder() {}

/// `GET /health`：真读数据库与配置（契约 §13；M2 兼容端点，只读豁免）。
async fn health(State(api): State<AdminApi>) -> (StatusCode, axum::Json<serde_json::Value>) {
    let payload = api.daemon.health_payload().await;
    (StatusCode::OK, axum::Json(payload))
}

/// 启动校验：管理面绑定地址必须是回环（契约 §1 硬断言）。
/// 非法时返回 Err，调用方应立即退出（非零退出码）。
pub fn validate_config(config: &DaemonConfig) -> Result<(), crate::config::AdminBindError> {
    crate::config::assert_admin_bind_is_loopback(config.admin_plane.bind)
}

/// 绑定数据面 listener（测试与 daemon 共用）。
pub async fn bind_data_listener(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_payload_reads_db_truthfully() {
        let db = Arc::new(
            DeviceDb::open_in_memory(DynClock::system())
                .await
                .expect("内存库应可打开"),
        );
        let state = DaemonState::new("test-node", db.clone(), DynClock::system());
        let v = state.health_payload().await;
        // 契约 §13：真读，不是硬编码 false
        assert_eq!(v["db_ok"], true, "数据库应可 ping: {v}");
        assert_eq!(v["schema_version"], crate::db::SCHEMA_VERSION);
        assert_eq!(v["trusted_keys"], 0);
        assert!(v["version"].is_string());
        assert!(v["uptime_s"].is_number());
    }

    #[test]
    fn validate_config_rejects_non_loopback_admin() {
        let mut cfg = DaemonConfig::default();
        cfg.admin_plane.bind = "192.168.1.10".parse().unwrap();
        assert!(validate_config(&cfg).is_err());
        cfg.admin_plane.bind = "127.0.0.1".parse().unwrap();
        assert!(validate_config(&cfg).is_ok());
    }

    #[tokio::test]
    async fn data_plane_router_builds_with_auth_gate() {
        let db = Arc::new(
            DeviceDb::open_in_memory(DynClock::system())
                .await
                .expect("内存库应可打开"),
        );
        let plane = build_data_plane(
            &DaemonConfig::default(),
            db,
            DynClock::system(),
            CancellationToken::new(),
        );
        // Router 能构建即说明类型约束满足（nest_service + layer 组合）
        let _ = plane.router;
        assert!(plane.auth.lockout_snapshot().is_empty());
    }
}
