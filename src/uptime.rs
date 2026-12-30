//! 开机时长（uptime）采集，三平台兼容，不引重依赖。
//!
//! - Linux：读 /proc/uptime
//! - macOS/Darwin：`sysctlbyname("kern.boottime")`（libc FFI，macOS 自带 libSystem）
//! - Windows：`GetTickCount64()`（kernel32，毫秒级 tick → 秒）
//!
//! 契约铁律 4：三平台兼容，不写死单一路径。

/// 返回开机至今的秒数（向下取整）。采集失败时返回 0（尽力而为，不阻断工具）。
#[cfg(target_os = "linux")]
pub fn uptime_seconds() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|secs| secs as u64)
        .unwrap_or(0)
}

/// 开机时长（秒）。
#[cfg(target_os = "macos")]
pub fn uptime_seconds() -> u64 {
    // 用 sysctl kern.boottime（struct timeval { tv_sec, tv_usec }）
    #[repr(C)]
    #[derive(Default)]
    struct TimeVal {
        tv_sec: i64,
        tv_usec: i64,
    }

    unsafe extern "C" {
        fn sysctlbyname(
            name: *const std::ffi::c_char,
            old: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            new: *mut std::ffi::c_void,
            newlen: usize,
        ) -> i32;
    }

    let mut boot = TimeVal::default();
    let mut len = std::mem::size_of::<TimeVal>();
    let name = b"kern.boottime\0";
    // SAFETY: sysctlbyname 是 C ABI；oldlenp 传入正确长度；缓冲区为合法栈内存。
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr() as *const std::ffi::c_char,
            &mut boot as *mut TimeVal as *mut std::ffi::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || boot.tv_sec == 0 {
        return 0;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    now.saturating_sub(boot.tv_sec).max(0) as u64
}

/// 开机时长（秒）。
#[cfg(target_os = "windows")]
pub fn uptime_seconds() -> u64 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetTickCount64() -> u64;
    }
    // GetTickCount64 返回系统启动以来的毫秒数
    // SAFETY: 此 Windows 系统函数无参数，不访问调用方内存。
    unsafe { GetTickCount64() / 1000 }
}

/// 其他平台：返回 0（M1 只承诺 macOS/Linux/Windows）。
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn uptime_seconds() -> u64 {
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn uptime_is_plausible() {
        let u = super::uptime_seconds();
        // 合理范围：0 秒 ~ 10 年；采集失败返回 0 也通过（尽力而为语义）
        assert!(u < 10 * 365 * 24 * 3600, "uptime 异常: {u}");
    }
}
