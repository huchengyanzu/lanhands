//! 只使用临时 HOME，禁止测试访问真实 OS 凭证服务。
#![cfg(unix)]
use axum::{Json, Router, http::StatusCode, routing::post};
use serde_json::{Value, json};
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};

struct Home(PathBuf);
impl Home {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("lanhands-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_lanctl"))
            .env("HOME", &self.0)
            .env("LANLINK_KEY_STORE", "file")
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> Value {
        let res = self.run(args);
        assert!(
            res.status.success(),
            "{}",
            String::from_utf8_lossy(&res.stderr)
        );
        serde_json::from_slice(&res.stdout).unwrap()
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selects_requested_key_and_retries_only_one_jti() {
    let home = Home::new();
    let first = home.ok(&["init"]);
    let kid = first["kid"].as_str().unwrap();
    let public =
        lanhands::credential::verifying_key_from_b64(first["public_key"].as_str().unwrap())
            .unwrap();
    let second = home.ok(&["keygen"]);
    assert_ne!(second["kid"], kid);
    for id in [kid, second["kid"].as_str().unwrap()] {
        let grant = home.ok(&["pair-code", "--kid", id, "--scopes", "sysinfo"]);
        let claims =
            lanhands::credential::decode_unverified(grant["code"].as_str().unwrap()).unwrap();
        assert_eq!(claims.0.kid, id);
        let issue = home.ok(&[
            "issue", "--kid", id, "--host", "demo", "--scopes", "sysinfo",
        ]);
        let pk = if id == kid {
            public
        } else {
            lanhands::credential::verifying_key_from_b64(second["public_key"].as_str().unwrap())
                .unwrap()
        };
        assert!(
            lanhands::credential::verify_with_key(issue["token"].as_str().unwrap(), &pk).is_ok()
        );
    }
    assert!(
        !home
            .run(&["pair-code", "--kid", "missing"])
            .status
            .success()
    );
    let token = home.ok(&[
        "issue", "--kid", kid, "--host", "demo", "--scopes", "sysinfo",
    ]);
    let jti = token["jti"].as_str().unwrap();
    let ledger = home.0.join(".lanlink/keys.sqlite");
    for file in [&ledger, &home.0.join(".lanlink/kek.v2")] {
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let raw = std::fs::read(&ledger).unwrap();
    let bearer = token["token"].as_str().unwrap().as_bytes();
    assert!(!raw.windows(bearer.len()).any(|part| part == bearer));
    let (send, mut recv) = tokio::sync::mpsc::channel(5);
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let app = Router::new().route(
        "/admin/credentials/revoke",
        post(move |Json(body): Json<Value>| {
            let send = send.clone();
            let fail = fail.clone();
            async move {
                send.send(body.clone()).await.unwrap();
                if fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})));
                }
                (
                    StatusCode::OK,
                    Json(json!({"keyId":body["keyId"],"jti":body["jti"],"alreadyRevoked":false})),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let cmd = [
        "revoke",
        "--jti",
        jti,
        "--target-host",
        "127.0.0.1",
        "--target-port",
        &port,
        "--target-admin-token",
        "dummy",
    ];
    assert!(!home.run(&cmd).status.success());
    assert_eq!(recv.try_recv().unwrap(), json!({"keyId":kid,"jti":jti}));
    let state = |jti: &str| {
        let list = home.ok(&["list"]);
        let items = list
            .as_array()
            .or_else(|| list["credentials"].as_array())
            .unwrap();
        items.iter().find(|r| r["jti"] == jti).unwrap().clone()
    };
    assert_eq!(state(jti)["pushedToTarget"], false);
    assert_eq!(home.ok(&cmd)["pushed"], true);
    assert_eq!(recv.try_recv().unwrap(), json!({"keyId":kid,"jti":jti}));
    assert_eq!(state(jti)["pushedToTarget"], true);
    server.abort();
}

#[test]
fn missing_file_key_is_not_replaced_on_legacy_ledger() {
    let home = Home::new();
    home.ok(&["init"]);
    let dir = home.0.join(".lanlink");
    let key = std::fs::read(dir.join("kek.v2")).unwrap();
    std::fs::write(dir.join("kek"), [0_u8; 32]).unwrap();
    std::fs::remove_file(dir.join("kek.v2")).unwrap();
    let result = home.run(&["list"]);
    assert!(!result.status.success());
    assert!(!dir.join("kek.v2").exists());
    std::fs::write(dir.join("kek.v2"), key).unwrap();
    home.ok(&["list"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_status_exits_nonzero_for_json_rpc_and_tool_failures() {
    let h = Home::new();
    let app=Router::new().route("/mcp",post(|Json(request):Json<Value>|async move{
        let task=&request["params"]["arguments"]["task_id"];
        if task=="rpc"{
            return Json(json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad_request"}}));
        }
        let val=if task=="missing"{json!({"errorCode":"not_found"})}else{json!({"taskId":task,"status":"completed"})};
        Json(json!({"jsonrpc":"2.0","id":1,"result":{"isError":task=="missing","content":[{"type":"text","text":val.to_string()}]}}))
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    for (id, code) in [("rpc", 2), ("missing", 4), ("ok", 0)] {
        let result = h.run(&["task-status", id, "--token", "test", "--port", &port]);
        assert_eq!(result.status.code(), Some(code), "{result:?}");
        if code == 0 {
            assert_eq!(
                serde_json::from_slice::<Value>(&result.stdout).unwrap()["status"],
                "completed"
            );
        } else {
            assert!(result.stdout.is_empty());
        }
    }
    server.abort();
}
