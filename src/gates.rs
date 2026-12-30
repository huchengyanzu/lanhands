//! 执行器安全三道闸（契约 CONTRACT.md §9/§10）。
//!
//! 契约 §9 的三道闸在**执行器层**实现（第二道防线）：鉴权层（auth.rs §6）已对
//! `path` 类参数做过一次 canonicalize+前缀+敏感黑名单断言；本模块不重复同一逻辑，
//! 而是覆盖**鉴权层够不着的参数路径**（shell_exec 的 cwd、argv 内嵌路径等）。
//!
//! 三道闸：
//! 1. **命令分级**（[`classify_command`]）：基于 argv 数组（Vec<String>，
//!    **禁 shell=True / 字符串命令拼接**）。绿（只读）直通、黄（写入）放行、
//!    红（删除/不可逆）默认拒绝 403 `destructive_blocked`，
//!    需 `config.security.allow_destructive = true` 放行。
//! 2. **解释器白名单**（[`check_interpreter`]）：`sh/bash/zsh/python/python3/
//!    powershell/pwsh/node` 默认拒绝 403 `interpreter_denied`；
//!    `config.security.allowed_interpreters` 可放开（放开时打 tracing warn）。
//! 3. **路径逃逸第二道**（[`assert_path_in_workspace`]）：执行器内对 cwd/参数
//!    路径再做 canonicalize + ws 前缀校验（拒 null 字节）。

use std::path::Path;

use crate::auth::is_sensitive_path;

/// 命令分级结果（契约 §9 第 1 道：绿/黄/红三级）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    /// 绿：只读命令（ls/cat/pwd/echo 等），直通。
    Green,
    /// 黄：写入类命令（mkdir/cp/mv/tee 等），放行（契约：告知即可）。
    Yellow,
    /// 红：删除、系统目录写、不可逆操作（rm/dd/mkfs/shutdown 等），
    /// 默认拒绝 403 `destructive_blocked`。
    Red,
}

/// 默认解释器黑名单（契约 §9 第 2 道；basename 小写比对）。
pub const DEFAULT_INTERPRETER_BLOCKLIST: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "python",
    "python3",
    "powershell",
    "pwsh",
    "node",
];

/// 红级命令 basename 集合（不可逆/删除类；契约 §9 第 1 道）。
const RED_COMMANDS: &[&str] = &[
    "rm",
    "rmdir",
    "unlink",
    "dd",
    "mkfs",
    "mkfs.ext4",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "diskutil",
    "format",
    "fdisk",
    "parted",
    "shred",
];

/// 绿级命令 basename 集合（只读；契约 §9 示例：ls/cat/pwd/echo）。
const GREEN_COMMANDS: &[&str] = &[
    "ls",
    "cat",
    "pwd",
    "echo",
    "head",
    "tail",
    "wc",
    "stat",
    "file",
    "du",
    "df",
    "find",
    "grep",
    "rg",
    "less",
    "more",
    "whoami",
    "hostname",
    "uname",
    "date",
    "printenv",
    "which",
    "type",
    "id",
    "ps",
    "top",
    "uptime",
    "free",
    "pgrep",
    "pidof",
    "dirname",
    "basename",
    "realpath",
    "readlink",
    "diff",
    "cmp",
    "md5",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sort",
    "uniq",
    "cut",
    "paste",
    "tr",
    "awk",
    "sed",
    "tty",
    "true",
    "false",
    "sleep",
    "test",
    "sysinfo",
];
// 注：`env` 不在绿级——它可以执行任意命令（`env rm ...`），分级应保守。

/// 黄级命令 basename 集合（写入类；其余非绿非红命令也按黄级处理，
/// fail-safe：未知命令不放行红级语义，需要显式配置才可升级为绿/红之外的行为）。
const YELLOW_COMMANDS: &[&str] = &[
    "mkdir", "touch", "cp", "mv", "tee", "ln", "tar", "zip", "unzip", "gzip", "gunzip", "chmod",
    "chown", "truncate", "install", "rsync", "wget", "curl",
];

/// 取 argv[0] 的 basename（POSIX 与 Windows 分隔符都处理；三平台兼容铁律 4）。
#[must_use]
pub fn command_basename(argv0: &str) -> String {
    let normalized = argv0.replace('\\', "/");
    let name = normalized
        .rsplit('/')
        .next()
        .unwrap_or(argv0)
        .to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// 有限工作区仅提供参数不具备任意文件访问能力的系统工具。
/// 通用进程拥有服务账户权限，只有显式授予全部工作区才可使用。
fn restricted_args(name: &str, args: &[String]) -> bool {
    match name {
        "echo" => true,
        "pwd" | "whoami" | "id" | "hostname" | "uptime" | "true" | "false" => args.is_empty(),
        "uname" => args.is_empty() || args == ["-a"],
        "sleep" => {
            args.len() == 1
                && args[0]
                    .parse::<f64>()
                    .is_ok_and(|v| v.is_finite() && v >= 0.0)
        }
        _ => false,
    }
}

/// 固定到系统程序或本机已配置的绝对路径，禁止按调用方 cwd 或 PATH 选程序。
pub(crate) fn command_path(argv: &[String], all: bool, extra: &[String]) -> Option<String> {
    let program = Path::new(argv.first()?);
    let name = command_basename(program.to_str()?);
    if argv.iter().any(|s| s.contains('\0')) || name.is_empty() {
        return None;
    }
    if !all && !restricted_args(&name, &argv[1..]) {
        return None;
    }
    let explicit = program.components().count() != 1 || program.is_absolute();
    if explicit && !program.is_absolute() {
        return None;
    }
    let requested = if explicit {
        Some(program.canonicalize().ok()?)
    } else {
        None
    };
    let known = GREEN_COMMANDS.contains(&name.as_str())
        || YELLOW_COMMANDS.contains(&name.as_str())
        || RED_COMMANDS.contains(&name.as_str())
        || DEFAULT_INTERPRETER_BLOCKLIST.contains(&name.as_str());
    let mut candidates = Vec::new();
    if known {
        #[cfg(unix)]
        for prefix in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            candidates.push(Path::new(prefix).join(&name));
        }
        #[cfg(windows)]
        if let Some(system) = std::env::var_os("SystemRoot") {
            candidates.push(
                Path::new(&system)
                    .join("System32")
                    .join(format!("{name}.exe")),
            );
        }
    }
    if all {
        candidates.extend(
            extra
                .iter()
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_absolute() && command_basename(&p.to_string_lossy()) == name),
        );
    }
    candidates
        .into_iter()
        .filter_map(|p| p.canonicalize().ok())
        .find(|p| {
            p.is_file()
                && requested.as_ref().is_none_or(|want| want == p)
                && !matches!(
                    p.extension()
                        .and_then(|x| x.to_str())
                        .map(str::to_ascii_lowercase)
                        .as_deref(),
                    Some("cmd" | "bat")
                )
        })
        .and_then(|p| p.into_os_string().into_string().ok())
}

/// 命令分级器（契约 §9 第 1 道闸）。
///
/// 判定顺序：红 → 绿 → 黄；都不在已知集合内的命令按**黄**处理
/// （保守：未知命令不放行红级语义，也不默认红级误伤业务命令；
/// 真正的不可逆操作必须显式列入 [`RED_COMMANDS`] 才会被拦）。
#[must_use]
pub fn classify_command(argv: &[String]) -> Grade {
    let Some(argv0) = argv.first() else {
        // 空 argv：无法执行，按红级拒绝（由调用方给出 403/400）
        return Grade::Red;
    };
    let base = command_basename(argv0).to_lowercase();
    if RED_COMMANDS.contains(&base.as_str()) {
        return Grade::Red;
    }
    if GREEN_COMMANDS.contains(&base.as_str()) {
        return Grade::Green;
    }
    if YELLOW_COMMANDS.contains(&base.as_str()) {
        return Grade::Yellow;
    }
    Grade::Yellow
}

/// 解释器闸（契约 §9 第 2 道闸）。
///
/// 返回 `true` 表示命中解释器黑名单。`allowed_interpreters`（配置）里的
/// 条目视为已显式放开，不算拦截（调用方此时应打 tracing warn）。
#[must_use]
pub fn hits_interpreter_blocklist(argv: &[String]) -> bool {
    let Some(argv0) = argv.first() else {
        return false;
    };
    let base = command_basename(argv0).to_lowercase();
    DEFAULT_INTERPRETER_BLOCKLIST.contains(&base.as_str())
}

/// 检查解释器闸；返回对外错误码（契约 §10：`interpreter_denied`）。
///
/// `allowed_interpreters` 非空时命中项放行（warn 由调用方打）。
#[must_use]
pub fn interpreter_verdict(
    argv: &[String],
    allowed_interpreters: &[String],
) -> Option<&'static str> {
    if !hits_interpreter_blocklist(argv) {
        return None;
    }
    let base = command_basename(argv.first().map(String::as_str).unwrap_or(""));
    if allowed_interpreters
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&base))
    {
        // 显式放开：不再拦截（调用方打 warn）
        return None;
    }
    Some("interpreter_denied")
}

/// 路径逃逸第二道闸（契约 §9 第 3 道）：canonicalize + ws 前缀匹配。
///
/// 与鉴权层的差异：鉴权层断言的是**工具参数里的 path**；这里断言的是
/// **执行器视角的路径**（shell_exec 的 cwd、argv 内路径），防御鉴权层
/// 覆盖不到的参数形态。拒绝规则：
/// - null 字节（契约 §9 第 3 道：拒 null 字节）；
/// - 敏感路径黑名单（`is_sensitive_path`，与鉴权层同一出处）；
/// - canonicalize 失败（文件不存在或软链环路）→ 拒绝（fail-closed）；
/// - `ws_all=true`：只拒敏感路径；否则必须落在某个工作区内。
///
/// 返回 `Err(errorCode)`。
pub fn assert_path_in_workspace(
    raw: &str,
    ws: &[String],
    ws_all: bool,
) -> Result<(), &'static str> {
    let canonical: Vec<String> = ws
        .iter()
        .filter_map(|w| {
            Path::new(w)
                .canonicalize()
                .ok()
                .and_then(|p| p.into_os_string().into_string().ok())
        })
        .collect();
    resolve_authorized(raw, &canonical, ws_all).map(|_| ())
}

/// 授权根来自本次鉴权的规范化快照，不再按已改变的符号链接解析授权根。
pub(crate) fn resolve_authorized(
    raw: &str,
    roots: &[String],
    all: bool,
) -> Result<std::path::PathBuf, &'static str> {
    const DENY: &str = "path_outside_workspace";
    let path = Path::new(raw);
    if !path.is_absolute() || raw.contains('\0') || is_sensitive_path(raw) {
        return Err(DENY);
    }
    #[cfg(windows)]
    if raw.starts_with(r"\\.\")
        || raw
            .split(['\\', '/'])
            .any(|s| s.contains(':') && !s.ends_with(':'))
    {
        return Err(DENY);
    }
    let resolved = match path.canonicalize() {
        Ok(p) => p,
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && path
                    .symlink_metadata()
                    .is_err_and(|v| v.kind() == std::io::ErrorKind::NotFound) =>
        {
            let parent = path
                .parent()
                .ok_or(DENY)?
                .canonicalize()
                .map_err(|_| DENY)?;
            if !parent.is_dir() {
                return Err(DENY);
            }
            parent.join(path.file_name().ok_or(DENY)?)
        }
        Err(_) => return Err(DENY),
    };
    if is_sensitive_path(resolved.to_str().ok_or(DENY)?)
        || !(all || roots.iter().any(|r| resolved.starts_with(Path::new(r))))
    {
        return Err(DENY);
    }
    Ok(resolved)
}

/// 简单 shell 词法拆分（**只拆词，绝不经 shell 解释**）。
///
/// `shell_exec` 的 `cmd: String` 用本函数拆成 argv：
/// - 支持单/双引号（引号内整体为一个 argv 元素，**不展开 `$`、不解析
///   `;` `|` `&&` 等元字符**）；
/// - 反斜杠转义；
/// - 拆出的元字符（`;` `|` `&` `>` `<` 等）只是**普通字面字符**留在 argv 里，
///   因为执行走 `Command::new(argv[0]).args(...)`（无 shell），元字符不会被解释。
///   测试 6 的 `` `ls; rm -rf /` 作为单参数 `` 场景由此保证。
#[must_use]
pub fn split_command_words(cmd: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                // 单引号内原样，直到下一个单引号（无反斜杠转义）
                for nc in chars.by_ref() {
                    if nc == '\'' {
                        break;
                    }
                    current.push(nc);
                }
            }
            '"' => {
                in_word = true;
                // 双引号内支持 \" 与 \\ 转义（while let 形态：内层还要再借 chars）
                #[allow(clippy::while_let_on_iterator)]
                while let Some(nc) = chars.next() {
                    match nc {
                        '"' => break,
                        '\\' => {
                            if let Some(esc) = chars.next() {
                                current.push(esc);
                            }
                        }
                        other => current.push(other),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(esc) = chars.next() {
                    current.push(esc);
                }
            }
            other => {
                in_word = true;
                current.push(other);
            }
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_green_yellow_red() {
        let green = |argv: &[&str]| -> Grade {
            classify_command(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(green(&["ls", "-la"]), Grade::Green);
        assert_eq!(green(&["cat", "/tmp/x"]), Grade::Green);
        assert_eq!(green(&["echo", "hi"]), Grade::Green);
        assert_eq!(green(&["pwd"]), Grade::Green);
        assert_eq!(green(&["mkdir", "-p", "d"]), Grade::Yellow);
        assert_eq!(green(&["unknown-tool", "x"]), Grade::Yellow);
        assert_eq!(green(&["rm", "-rf", "/tmp/x"]), Grade::Red);
        assert_eq!(green(&["dd", "if=/dev/zero"]), Grade::Red);
        assert_eq!(green(&["mkfs.ext4", "/dev/sdb"]), Grade::Red);
        assert_eq!(green(&["shutdown", "now"]), Grade::Red);
        // 绝对路径同样识别（/bin/rm → rm）
        assert_eq!(green(&["/bin/rm", "-rf"]), Grade::Red);
        assert_eq!(green(&["/usr/bin/env"]), Grade::Yellow);
        // 空 argv → 红（拒绝执行）
        assert_eq!(green(&[]), Grade::Red);
    }

    #[test]
    fn interpreter_blocklist_hits_default_set() {
        let argv = |s: &str| -> Vec<String> { vec![s.to_string()] };
        for name in DEFAULT_INTERPRETER_BLOCKLIST {
            assert!(
                hits_interpreter_blocklist(&argv(name)),
                "{name} 应命中黑名单"
            );
            assert!(hits_interpreter_blocklist(&argv(&format!("/bin/{name}"))));
        }
        assert!(!hits_interpreter_blocklist(&argv("ls")));
        assert!(!hits_interpreter_blocklist(&argv("echo")));
        // 放开列表里的解释器不再拦截
        assert_eq!(
            interpreter_verdict(&argv("bash"), &["bash".to_string()]),
            None
        );
        assert_eq!(
            interpreter_verdict(&argv("bash"), &[]),
            Some("interpreter_denied")
        );
    }

    #[test]
    fn workspace_path_assertion_rejects_escape_and_null() {
        let dir = std::env::temp_dir().join(format!("lanhands-gates-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ws = dir.to_string_lossy().to_string();
        let inner = dir.join("f.txt");
        std::fs::write(&inner, "x").unwrap();

        // 工作区内放行
        assert!(
            assert_path_in_workspace(&inner.to_string_lossy(), std::slice::from_ref(&ws), false)
                .is_ok()
        );
        // 工作区外拒绝
        assert!(
            assert_path_in_workspace(
                std::env::temp_dir()
                    .join("definitely-outside")
                    .to_string_lossy()
                    .as_ref(),
                std::slice::from_ref(&ws),
                false
            )
            .is_err()
        );
        // `..` 穿越拒绝
        assert!(
            assert_path_in_workspace(
                &format!("{ws}/../outside"),
                std::slice::from_ref(&ws),
                false
            )
            .is_err()
        );
        // 工作区内**尚不存在的路径**放行（fs_write 创建新文件语义；
        // M3 与鉴权层对齐：父目录在工作区内即可）
        assert!(
            assert_path_in_workspace(
                &dir.join("no-such-file").to_string_lossy(),
                std::slice::from_ref(&ws),
                false
            )
            .is_ok()
        );
        // 工作区外不存在的路径仍拒绝（父目录越界 → fail-closed）
        assert!(
            assert_path_in_workspace(
                "/definitely/not/here/file.txt",
                std::slice::from_ref(&ws),
                false
            )
            .is_err()
        );
        // null 字节拒绝
        assert!(assert_path_in_workspace("a\0b", std::slice::from_ref(&ws), false).is_err());
        // 软链逃逸拒绝
        #[cfg(unix)]
        {
            let link = dir.join("link-out");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
            assert!(assert_path_in_workspace(&link.to_string_lossy(), &[ws], false).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ws_all_still_blocks_sensitive_paths() {
        // ws_all=true 只豁免工作区前缀，敏感黑名单仍然生效
        assert!(assert_path_in_workspace("/etc/shadow", &[], true).is_err());
    }

    #[test]
    fn word_splitting_never_interprets_metacharacters() {
        // 元字符只是普通字面字符：`` `ls; rm -rf /` `` 拆成三个词，
        // `;` 不是命令分隔符（无 shell 执行，见 split_command_words 文档）。
        let words = split_command_words("ls; rm -rf /");
        assert_eq!(words, vec!["ls;", "rm", "-rf", "/"]);
        // 引号保词
        assert_eq!(
            split_command_words("echo 'hello world' \"a b\""),
            vec!["echo", "hello world", "a b"]
        );
        // 反斜杠转义
        assert_eq!(split_command_words(r"a\ b c"), vec!["a b", "c"]);
        // 管道/重定向符号不解释，成为普通字面
        let words = split_command_words("cat a | wc -l > out");
        assert!(words.contains(&"|".to_string()));
        assert!(words.contains(&">".to_string()));
        // 空串 → 空 argv
        assert!(split_command_words("   ").is_empty());
    }
}
