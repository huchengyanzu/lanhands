//! scope（权限）封闭集合——**单一出处**（契约 CONTRACT.md §4）。
//!
//! 签发侧与入库侧共享本模块常量，禁止在其他模块散落字符串字面量。

use serde::{Deserialize, Serialize};

/// 全部合法 scope（契约 §4 的封闭集合，共 7 项）。
pub const SCOPES: [&str; 7] = [
    SCOPE_SHELL,
    SCOPE_FS_READ,
    SCOPE_FS_WRITE,
    SCOPE_SYSINFO,
    SCOPE_TASKS,
    SCOPE_AUDIT_READ,
    SCOPE_PAIR,
];

/// shell 执行权限。
pub const SCOPE_SHELL: &str = "shell";
/// 文件读取权限（fs_read / fs_list）。
pub const SCOPE_FS_READ: &str = "fs.read";
/// 文件写入权限（fs_write）。
pub const SCOPE_FS_WRITE: &str = "fs.write";
/// 系统信息查询权限（sysinfo）。
pub const SCOPE_SYSINFO: &str = "sysinfo";
/// 任务生命周期权限（tasks/*）。
pub const SCOPE_TASKS: &str = "tasks";
/// 审计查询权限（audit_query）。
pub const SCOPE_AUDIT_READ: &str = "audit.read";
/// 配对权限（配对码专用；普通数据面凭证不携带）。
pub const SCOPE_PAIR: &str = "pair";

/// 系统动作伪 scope（契约 §14：系统动作审计 scope=`"system"`）。
/// 注意：**不是**凭证可签发的 scope，仅用于审计记录的 scope 标注。
pub const SCOPE_SYSTEM: &str = "system";

/// scope 校验错误（不属于封闭集合）。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("非法 scope '{0}'；合法集合为 {1:?}")]
pub struct InvalidScope(pub String, pub &'static [&'static str]);

/// 判断 scope 是否属于封闭集合（契约 §4：任何 scope 值必须属于且仅属于 7 项之一）。
#[must_use]
pub fn is_valid(scope: &str) -> bool {
    SCOPES.contains(&scope)
}

/// 校验单个 scope 合法性；非法时返回 [`InvalidScope`]（携带封闭集合便于报错）。
pub fn validate(scope: &str) -> Result<(), InvalidScope> {
    if is_valid(scope) {
        Ok(())
    } else {
        Err(InvalidScope(scope.to_string(), &SCOPES))
    }
}

/// 批量校验 scope 列表（签发侧双重校验的第一道）。
pub fn validate_all(scopes: &[String]) -> Result<(), InvalidScope> {
    for scope in scopes {
        validate(scope)?;
    }
    Ok(())
}

/// MCP 工具名 → 所需 scope 的映射（契约 §7 工具清单）。
///
/// 单一出处：鉴权链 scope 断言（§6）与 M3 执行器共用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolScope(pub &'static str);

/// 按工具名解析所需 scope。
///
/// - `sysinfo` → `sysinfo`
/// - `fs_read` / `fs_list` → `fs.read`
/// - `fs_write` → `fs.write`
/// - `shell_exec` → `shell`
/// - `tasks/*` → `tasks`
/// - `audit_query` → `audit.read`
///
/// 返回 None 表示没有注册授权规则，分派时必须拒绝。
#[must_use]
pub fn scope_for_tool(tool: &str) -> Option<&'static str> {
    match tool {
        "sysinfo" => Some(SCOPE_SYSINFO),
        "fs_read" | "fs_list" => Some(SCOPE_FS_READ),
        "fs_write" => Some(SCOPE_FS_WRITE),
        "shell_exec" => Some(SCOPE_SHELL),
        "audit_query" => Some(SCOPE_AUDIT_READ),
        "tasks_submit" | "tasks_get" | "tasks_list" | "tasks_cancel" => Some(SCOPE_TASKS),
        _ => None,
    }
}

/// 需要 workspace 路径断言的工具（契约 §6 路径断言 / §9 第 3 道闸）。
///
/// 这些工具带 path 类参数，必须在 realpath 归一化后做工作区前缀匹配。
#[must_use]
pub fn is_path_scoped_tool(tool: &str) -> bool {
    matches!(
        tool,
        "fs_read" | "fs_write" | "fs_list" | "shell_exec" | "tasks_submit"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_set_is_closed_seven_items() {
        assert_eq!(SCOPES.len(), 7);
        // 契约 §4 逐字比对
        let mut sorted = SCOPES.to_vec();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            vec![
                "audit.read",
                "fs.read",
                "fs.write",
                "pair",
                "shell",
                "sysinfo",
                "tasks"
            ]
        );
    }

    #[test]
    fn validate_accepts_only_closed_set() {
        assert!(validate("shell").is_ok());
        assert!(validate("fs.read").is_ok());
        assert!(validate("pair").is_ok());
        assert_eq!(
            validate("cap").unwrap_err().0,
            "cap",
            "旧字段名 cap 必须被拒（契约统一用 scopes）"
        );
        assert!(validate("SYSTEM").is_err());
        assert!(validate("").is_err());
        assert!(validate("system").is_err(), "system 不是凭证 scope");
    }

    #[test]
    fn validate_all_rejects_first_invalid() {
        let scopes: Vec<String> = ["sysinfo".to_string(), "bogus".to_string()].to_vec();
        assert!(validate_all(&scopes).is_err());
        let ok: Vec<String> = ["shell".to_string(), "tasks".to_string()].to_vec();
        assert!(validate_all(&ok).is_ok());
    }

    #[test]
    fn tool_scope_mapping_follows_contract() {
        assert_eq!(scope_for_tool("sysinfo"), Some("sysinfo"));
        assert_eq!(scope_for_tool("fs_read"), Some("fs.read"));
        assert_eq!(scope_for_tool("fs_list"), Some("fs.read"));
        assert_eq!(scope_for_tool("fs_write"), Some("fs.write"));
        assert_eq!(scope_for_tool("shell_exec"), Some("shell"));
        for name in ["tasks_submit", "tasks_get", "tasks_list", "tasks_cancel"] {
            assert_eq!(scope_for_tool(name), Some("tasks"));
        }
        assert_eq!(scope_for_tool("tasks/submit"), None);
        assert_eq!(scope_for_tool("audit_query"), Some("audit.read"));
        assert_eq!(scope_for_tool("unknown_tool"), None);
    }

    #[test]
    fn path_scoped_tools_are_fs_family() {
        assert!(is_path_scoped_tool("fs_read"));
        assert!(is_path_scoped_tool("shell_exec"));
        assert!(!is_path_scoped_tool("sysinfo"));
        assert!(is_path_scoped_tool("tasks_submit"));
    }
}
