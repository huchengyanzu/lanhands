//! LanHands：局域网对称 P2P MCP 控制系统。
//!
//! 契约单一事实源：仓库根 `CONTRACT.md`。
//! - M1 = 协议骨架（rmcp 3.16 + axum 双端口 + sysinfo 工具）
//! - M2 = 密钥与鉴权闭环（Ed25519 凭证、device.sqlite、鉴权链、配对流程）
//! - M3 = 执行内核 + 任务生命周期（三道闸、tokio::process、tasks/task_output、
//!   rmcp 原生 Tasks 扩展、重启恢复、并发闸门、SSE 进度）

pub mod admin;
pub mod audit;
pub mod auth;
pub mod clock;
pub mod config;
pub mod credential;
pub mod db;
pub mod executor;
pub mod fsops;
pub mod gates;
pub mod hostname;
pub mod keyvault;
pub mod mcp;
pub mod pairing;
pub mod progress;
pub mod rng;
pub mod scope;
pub mod server;
/// M6：开机自启配置生成（launchd plist / systemd unit / schtasks XML）。
pub mod service;
pub mod uptime;
pub mod web;
