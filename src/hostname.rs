//! 主机名采集：优先 `HOSTNAME`/` COMPUTERNAME` 环境变量，缺失时走 syscall。
//!
//! - Linux/macOS：`gethostname(2)`（libc，系统自带，无新增依赖）
//! - Windows：`GetComputerNameExW`（kernel32）

/// 返回本机主机名；全部手段失败时返回 `"unknown"`（尽力而为）。
pub fn hostname() -> Result<String, String> {
    // 优先环境变量（三平台通用），缺失时走 syscall
    let env_name = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|name| !name.is_empty());
    if let Some(name) = env_name {
        return Ok(name);
    }
    #[cfg(target_os = "windows")]
    {
        windows_hostname()
    }
    #[cfg(not(target_os = "windows"))]
    {
        posix_hostname()
    }
}

#[cfg(not(target_os = "windows"))]
fn posix_hostname() -> Result<String, String> {
    // 256 字节足够（POSIX gethostname 惯例上限）
    let mut buf = [0u8; 256];
    // SAFETY: buf 为合法可变缓冲区，长度 256；gethostname 最多写 len-1 + NUL。
    let rc = unsafe { libc_gethostname(buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return Err("gethostname 调用失败".to_string());
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]).to_string();
    if name.is_empty() {
        return Err("主机名为空".to_string());
    }
    Ok(name)
}

#[cfg(not(target_os = "windows"))]
unsafe extern "C" {
    #[link_name = "gethostname"]
    fn libc_gethostname(name: *mut u8, len: usize) -> i32;
}

#[cfg(target_os = "windows")]
fn windows_hostname() -> Result<String, String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetComputerNameExW(name_format: u32, buffer: *mut u16, n_size: *mut u32) -> i32;
    }
    const COMPUTER_NAME_FORMAT_DNS: u32 = 5;
    let mut buf = [0u16; 256];
    let mut len = 256u32;
    // SAFETY: 合法缓冲区；GetComputerNameExW 写入不超过 len 个 UTF-16 码元。
    let ok = unsafe { GetComputerNameExW(COMPUTER_NAME_FORMAT_DNS, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return Err("GetComputerNameExW 调用失败".to_string());
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(len as usize);
    let name = String::from_utf16_lossy(&buf[..end]);
    if name.is_empty() {
        return Err("主机名为空".to_string());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    #[test]
    fn hostname_is_nonempty() {
        let name = super::hostname().expect("主机名应可采集");
        assert!(!name.is_empty());
    }
}
