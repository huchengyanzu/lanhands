//! fs 工具执行逻辑（契约 §7：fs_read / fs_write / fs_list；任务书 C 节）。
//!
//! 限额（契约 §9 第 3 道闸 / §7 工具清单）：
//! - `fs_read` ≤8MiB：超出截断并标 `truncated`；含 null 字节 → base64 返回；
//!   返回 `content` / `encoding` / `size` / `sha256` / `truncated`。
//! - `fs_write` ≤32MiB：超出拒绝 403 `size_exceeded`；
//!   `content` 或 `content_b64` 二选一；`mode: overwrite|append`；
//!   返回 `bytes_written` + `sha256`。
//! - `fs_list`：返回 `entries[]`（name / is_dir / size），深度 `depth`
//!   （默认 1），可选 glob 风格 `pattern` 过滤（`*` 通配，简单实现）。
//!
//! 路径断言：鉴权层（auth.rs）已对工具参数 path 做过 canonicalize+前缀+敏感
//! 黑名单；本模块只负责执行逻辑，并在写入前对**目标路径的父目录**再做一次
//! 存在性/可写性检查（防御 TOCTOU 的最小子集）。

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use std::path::Path;

use sha2::{Digest, Sha256};

/// fs_read 截断上限（8MiB，契约 §7/§9）。
pub const FS_READ_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// fs_write 拒绝上限（32MiB，契约 §7/§9）。
pub const FS_WRITE_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// 按最大文件的 Base64 长度另留 1 MiB 给 JSON 信封和元数据。
pub const MCP_BODY_LIMIT: usize = (FS_WRITE_MAX_BYTES as usize).div_ceil(3) * 4 + 1024 * 1024;
/// fs_list 默认深度。
pub const FS_LIST_DEFAULT_DEPTH: u32 = 1;
/// fs_list 最大深度（防递归爆炸）。
pub const FS_LIST_MAX_DEPTH: u32 = 8;

/// fs_read 返回结构。
#[derive(Debug, Clone, serde::Serialize)]
pub struct FsReadResult {
    /// 文件内容（文本原样；二进制为 base64）。
    pub content: String,
    /// 编码：`utf8` 或 `base64`（含 null 字节的二进制检测）。
    pub encoding: &'static str,
    /// 返回的字节数（截断后）。
    pub size: u64,
    /// 文件完整大小（截断前，Best effort；stat 失败为 0）。
    pub full_size: u64,
    /// 是否被截断（>8MiB）。
    pub truncated: bool,
    /// 读取内容的 SHA-256（hex）。
    pub sha256: String,
    /// 读取偏移（入参回显）。
    pub offset: u64,
}

/// 从卷根按目录组件逐一打开，期间不跟随被替换成的链接。
pub(crate) fn directory(path: &Path) -> Result<Dir, FsError> {
    let root = path.ancestors().last().ok_or(FsError::Outside)?;
    if !root.is_absolute() {
        return Err(FsError::Outside);
    }
    let mut dir = Dir::open_ambient_dir(root, cap_std::ambient_authority())
        .map_err(|e| FsError::Io(root.display().to_string(), e))?;
    for part in path
        .strip_prefix(root)
        .map_err(|_| FsError::Outside)?
        .components()
    {
        let std::path::Component::Normal(name) = part else {
            return Err(FsError::Outside);
        };
        dir = dir
            .open_dir_nofollow(name)
            .map_err(|e| FsError::Io(path.display().to_string(), e))?;
    }
    Ok(dir)
}

fn regular_file(
    raw: &str,
    roots: &[String],
    all: bool,
    mode: Option<WriteMode>,
) -> Result<std::fs::File, FsError> {
    let path = crate::gates::resolve_authorized(raw, roots, all).map_err(|_| FsError::Outside)?;
    let dir = directory(path.parent().ok_or(FsError::Outside)?)?;
    let name = path.file_name().ok_or(FsError::Outside)?;
    let io = |e| FsError::Io(raw.to_string(), e);
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .mode(0o600);
    }
    match dir.symlink_metadata(name) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Err(FsError::NotFile(raw.to_string())),
        Err(e) if mode.is_some() && e.kind() == std::io::ErrorKind::NotFound => {
            options.create_new(true);
        }
        Err(e) => return Err(io(e)),
    }
    match mode {
        Some(WriteMode::Overwrite) => options.write(true),
        Some(WriteMode::Append) => options.append(true),
        None => options.read(true),
    };
    // 不在打开时截断，先核实最终文件类型，再对该句柄操作。
    let file = dir.open_with(name, &options).map_err(io)?.into_std();
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(FsError::NotFile(raw.to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(FsError::Outside);
        }
    }
    if matches!(mode, Some(WriteMode::Overwrite)) {
        file.set_len(0).map_err(io)?;
    }
    Ok(file)
}

/// 读文件（fs_read）。
///
/// `max_bytes` 缺省 8MiB；`offset` 缺省 0。超限截断并置 `truncated=true`。
pub fn fs_read(
    path: &str,
    max_bytes: Option<u64>,
    offset: Option<u64>,
) -> Result<FsReadResult, FsError> {
    read_scoped(path, max_bytes, offset, &[], true)
}

pub(crate) fn read_scoped(
    path: &str,
    max_bytes: Option<u64>,
    offset: Option<u64>,
    roots: &[String],
    all: bool,
) -> Result<FsReadResult, FsError> {
    let max_bytes = max_bytes
        .unwrap_or(FS_READ_MAX_BYTES)
        .min(FS_READ_MAX_BYTES);
    let offset = offset.unwrap_or(0);
    let mut file = regular_file(path, roots, all, None)?;
    let meta = file
        .metadata()
        .map_err(|e| FsError::Io(path.to_string(), e))?;
    if !meta.is_file() {
        return Err(FsError::NotFile(path.to_string()));
    }
    let full_size = meta.len();
    use std::io::{Read, Seek, SeekFrom};
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| FsError::Io(path.to_string(), e))?;
    }
    let mut buf = vec![0u8; max_bytes.min(full_size.saturating_sub(offset)) as usize];
    let mut read_total = 0usize;
    loop {
        let n = file
            .read(&mut buf[read_total..])
            .map_err(|e| FsError::Io(path.to_string(), e))?;
        read_total += n;
        if n == 0 || read_total == buf.len() {
            break;
        }
    }
    buf.truncate(read_total);
    let truncated = offset.saturating_add(read_total as u64) < full_size;

    // 二进制检测：含 null 字节 → base64（契约任务书 C 节）
    let (content, encoding) = if buf.contains(&0) {
        use base64::Engine as _;
        (
            base64::engine::general_purpose::STANDARD.encode(&buf),
            "base64",
        )
    } else {
        // 尽量按 UTF-8 返回；非法 UTF-8 也归 base64（防御乱码）
        match String::from_utf8(buf.clone()) {
            Ok(s) => (s, "utf8"),
            Err(_) => {
                use base64::Engine as _;
                (
                    base64::engine::general_purpose::STANDARD.encode(&buf),
                    "base64",
                )
            }
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(&buf);
    Ok(FsReadResult {
        content,
        encoding,
        size: read_total as u64,
        full_size,
        truncated,
        sha256: format!("{:x}", hasher.finalize()),
        offset,
    })
}

/// fs_write 入参。
#[derive(Debug, Clone)]
pub struct FsWriteParams<'a> {
    /// 目标路径。
    pub path: &'a str,
    /// 文本内容（与 content_b64 二选一）。
    pub content: Option<&'a str>,
    /// base64 内容（二进制写入）。
    pub content_b64: Option<&'a str>,
    /// 写入模式：overwrite（缺省）/ append。
    pub mode: WriteMode,
}

/// 写入模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    /// 覆盖写（缺省）。
    Overwrite,
    /// 追加写。
    Append,
}

/// fs_write 返回结构。
#[derive(Debug, Clone, serde::Serialize)]
pub struct FsWriteResult {
    /// 写入字节数。
    pub bytes_written: u64,
    /// 写入内容的 SHA-256（hex）。
    pub sha256: String,
    /// 写入模式回显。
    pub mode: &'static str,
}

/// 写文件（fs_write）。超 32MiB 拒绝（契约 §7：403 size_exceeded）。
pub fn fs_write(params: &FsWriteParams<'_>) -> Result<FsWriteResult, FsError> {
    write_scoped(params, &[], true)
}

pub(crate) fn write_scoped(
    params: &FsWriteParams<'_>,
    roots: &[String],
    all: bool,
) -> Result<FsWriteResult, FsError> {
    let bytes: Vec<u8> = match (params.content, params.content_b64) {
        (Some(text), _) => text.as_bytes().to_vec(),
        (None, Some(b64)) => {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| FsError::BadBase64)?
        }
        (None, None) => return Err(FsError::MissingContent),
    };
    if bytes.len() as u64 > FS_WRITE_MAX_BYTES {
        return Err(FsError::SizeExceeded);
    }
    use std::io::Write;
    let mut file = regular_file(params.path, roots, all, Some(params.mode))?;
    file.write_all(&bytes)
        .map_err(|e| FsError::Io(params.path.to_string(), e))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(FsWriteResult {
        bytes_written: bytes.len() as u64,
        sha256: format!("{:x}", hasher.finalize()),
        mode: match params.mode {
            WriteMode::Overwrite => "overwrite",
            WriteMode::Append => "append",
        },
    })
}

/// fs_list 返回的条目。
#[derive(Debug, Clone, serde::Serialize)]
pub struct FsListEntry {
    /// 名称（相对 path 的路径片段；根层为文件名）。
    pub name: String,
    /// 是否目录。
    pub is_dir: bool,
    /// 字节大小（目录为 0 或平台约定值）。
    pub size: u64,
}

/// 列目录（fs_list）。
///
/// `depth`：递归深度（默认 1，上限 [`FS_LIST_MAX_DEPTH`]）；
/// `pattern`：简单 glob（`*` 通配，大小写不敏感；None = 不过滤）。
pub fn fs_list(
    path: &str,
    depth: Option<u32>,
    pattern: Option<&str>,
) -> Result<Vec<FsListEntry>, FsError> {
    list_scoped(path, depth, pattern, &[], true)
}

pub(crate) fn list_scoped(
    path: &str,
    depth: Option<u32>,
    pattern: Option<&str>,
    roots: &[String],
    all: bool,
) -> Result<Vec<FsListEntry>, FsError> {
    let depth = depth
        .unwrap_or(FS_LIST_DEFAULT_DEPTH)
        .min(FS_LIST_MAX_DEPTH);
    let root = crate::gates::resolve_authorized(path, roots, all).map_err(|_| FsError::Outside)?;
    let dir = directory(&root)?;
    let mut entries = Vec::new();
    collect_entries(&root, &dir, Path::new(""), depth, pattern, &mut entries)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

fn collect_entries(
    root: &Path,
    dir: &Dir,
    prefix: &Path,
    depth: u32,
    pattern: Option<&str>,
    out: &mut Vec<FsListEntry>,
) -> Result<(), FsError> {
    let io = |e| FsError::Io(prefix.display().to_string(), e);
    for entry in dir.entries().map_err(io)? {
        let entry = entry.map_err(io)?;
        let name = entry.file_name();
        let relative = prefix.join(&name);
        if crate::auth::is_sensitive_path(&root.join(&relative).to_string_lossy()) {
            continue;
        }
        let meta = dir.symlink_metadata(&name).map_err(io)?;
        if !meta.is_file() && !meta.is_dir() {
            continue;
        }
        if pattern.is_none_or(|pat| glob_match(pat, &name.to_string_lossy())) {
            out.push(FsListEntry {
                name: relative.to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size: if meta.is_dir() { 0 } else { meta.len() },
            });
        }
        if meta.is_dir() && depth > 1 {
            let subdir = dir.open_dir_nofollow(&name).map_err(io)?;
            collect_entries(root, &subdir, &relative, depth - 1, pattern, out)?;
        }
    }
    Ok(())
}

fn glob_match(pattern: &str, name: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let name = name.to_lowercase();
    if !pattern.contains('*') {
        return pattern == name;
    }
    // 分段匹配：pattern 按 * 切段，name 顺序包含各段
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            // 首段必须前缀匹配
            if !name.starts_with(part) {
                return false;
            }
            pos = part.len();
            continue;
        }
        if i == parts.len() - 1 && part.is_empty() {
            break;
        }
        match name[pos..].find(part) {
            Some(idx) => pos += idx + part.len(),
            None => return false,
        }
    }
    true
}

/// fs 工具错误（对外映射契约 §10 errorCode）。
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("路径不在授权工作区内或目标不是允许的普通文件")]
    Outside,
    /// IO 错误。
    #[error("IO 错误（{0}）: {1}")]
    Io(String, std::io::Error),
    /// 目标不是文件。
    #[error("不是文件: {0}")]
    NotFile(String),
    /// 目标不是目录。
    #[error("不是目录: {0}")]
    NotDir(String),
    /// 缺少内容参数。
    #[error("缺少 content / content_b64 参数")]
    MissingContent,
    /// base64 解码失败。
    #[error("content_b64 不是合法 base64")]
    BadBase64,
    /// 超出 32MiB 上限（契约 §7：403 size_exceeded）。
    #[error("写入内容超过 32MiB 上限")]
    SizeExceeded,
    /// 父目录不存在。
    #[error("父目录不存在: {0}")]
    ParentMissing(String),
}

impl FsError {
    /// 契约 §10 errorCode 映射。
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Outside => "path_outside_workspace",
            Self::SizeExceeded => "size_exceeded",
            Self::Io(..) | Self::NotFile(_) | Self::NotDir(_) | Self::ParentMissing(_) => {
                "not_found"
            }
            Self::MissingContent | Self::BadBase64 => "bad_request",
        }
    }

    /// HTTP 状态。
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self.error_code() {
            "path_outside_workspace" | "size_exceeded" => 403,
            "not_found" => 404,
            _ => 400,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("lanhands-fs-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fs_read_truncates_at_max_and_reports_sha() {
        let dir = tmpdir("read");
        let file = dir.join("big.bin");
        // 1KiB 内容，max_bytes=256 → 截断
        std::fs::write(&file, vec![b'A'; 1024]).unwrap();
        let res = fs_read(&file.to_string_lossy(), Some(256), None).unwrap();
        assert!(res.truncated);
        assert_eq!(res.size, 256);
        assert_eq!(res.full_size, 1024);
        assert_eq!(res.encoding, "utf8"); // 'A' 是合法 UTF-8
        assert_eq!(res.sha256.len(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_read_binary_detects_null_and_base64() {
        let dir = tmpdir("bin");
        let file = dir.join("blob.bin");
        let mut data = b"head".to_vec();
        data.push(0);
        data.extend_from_slice(b"tail");
        std::fs::write(&file, &data).unwrap();
        let res = fs_read(&file.to_string_lossy(), None, None).unwrap();
        assert_eq!(res.encoding, "base64");
        // base64 解码回来应与原数据一致
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&res.content)
            .unwrap();
        assert_eq!(decoded, data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_write_overwrite_append_and_size_cap() {
        let dir = tmpdir("write");
        let file = dir.join("out.txt");
        let r1 = fs_write(&FsWriteParams {
            path: &file.to_string_lossy(),
            content: Some("hello"),
            content_b64: None,
            mode: WriteMode::Overwrite,
        })
        .unwrap();
        assert_eq!(r1.bytes_written, 5);
        let r2 = fs_write(&FsWriteParams {
            path: &file.to_string_lossy(),
            content: Some(" world"),
            content_b64: None,
            mode: WriteMode::Append,
        })
        .unwrap();
        assert_eq!(r2.bytes_written, 6);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello world");
        // 32MiB+1 拒绝
        let big = vec![b'x'; (FS_WRITE_MAX_BYTES + 1) as usize];
        let boundary = fs_write(&FsWriteParams {
            path: &file.to_string_lossy(),
            content: Some(std::str::from_utf8(&big[..FS_WRITE_MAX_BYTES as usize]).unwrap()),
            content_b64: None,
            mode: WriteMode::Overwrite,
        })
        .unwrap();
        assert_eq!(boundary.bytes_written, FS_WRITE_MAX_BYTES);
        let err = fs_write(&FsWriteParams {
            path: &file.to_string_lossy(),
            content: None,
            content_b64: Some(&base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &big,
            )),
            mode: WriteMode::Overwrite,
        })
        .unwrap_err();
        assert_eq!(err.error_code(), "size_exceeded");
        assert_eq!(file.metadata().unwrap().len(), FS_WRITE_MAX_BYTES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_list_depth_and_pattern() {
        let dir = tmpdir("list");
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        std::fs::write(dir.join("b.log"), "bb").unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("c.txt"), "ccc").unwrap();

        // depth=1：只列根层
        let entries = fs_list(&dir.to_string_lossy(), Some(1), None).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"a.txt"));
        assert!(names.contains(&"sub"));
        assert!(!names.iter().any(|n| n.contains('c')));

        // depth=2：含 sub/c.txt
        let entries = fs_list(&dir.to_string_lossy(), Some(2), None).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.name == "sub/c.txt" || e.name.ends_with("c.txt"))
        );

        // pattern 过滤
        let entries = fs_list(&dir.to_string_lossy(), Some(1), Some("*.txt")).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "a.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_match_semantics() {
        assert!(glob_match("*.txt", "a.txt"));
        assert!(glob_match("a*", "abc"));
        assert!(!glob_match("*.txt", "a.log"));
        assert!(glob_match("*.T*", "a.TXT")); // 大小写不敏感
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exac", "exact"));
    }
}

#[cfg(test)]
mod scoped_tests {
    use super::*;
    #[test]
    fn explicit_limit_is_capped_and_root_does_not_follow_replacement() {
        let base = std::env::temp_dir().join(format!(
            "fs-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let root = base.join("authorized");
        let other = base.join("other");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir(&other).unwrap();
        let allowed = vec![root.canonicalize().unwrap().to_str().unwrap().to_string()];
        let path = root.join("file.txt");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(FS_READ_MAX_BYTES + 1).unwrap();
        drop(file);
        let read = read_scoped(
            path.to_str().unwrap(),
            Some(u64::MAX),
            None,
            &allowed,
            false,
        )
        .unwrap();
        assert_eq!(read.size, FS_READ_MAX_BYTES);
        assert!(read.truncated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.join("dangling");
            let missing = other.join("missing");
            symlink(&missing, &link).unwrap();
            let params = FsWriteParams {
                path: link.to_str().unwrap(),
                content: Some("hello"),
                content_b64: None,
                mode: WriteMode::Overwrite,
            };
            assert!(write_scoped(&params, &allowed, false).is_err());
            assert!(!missing.exists());
            let socket = root.join("socket");
            let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            assert!(read_scoped(socket.to_str().unwrap(), None, None, &allowed, false).is_err());
            std::fs::rename(&root, base.join("original")).unwrap();
            symlink(&other, &root).unwrap();
            assert!(write_scoped(&params, &allowed, false).is_err());
            assert!(!other.join("dangling").exists());
        }
        std::fs::remove_dir_all(base).unwrap();
    }
}
