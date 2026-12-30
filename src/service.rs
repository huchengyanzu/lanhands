//! M6：开机自启配置生成（`lanctl install-service` / `uninstall-service`）。
//!
//! 部署方案依据：DELIVERY_PLAN.md §7.2 ——
//! - macOS：用户级 LaunchAgent（`~/Library/LaunchAgents/cn.lanlink.daemon.plist`，
//!   RunAtLoad + KeepAlive{SuccessfulExit=false} + ThrottleInterval 3，
//!   日志指向配置目录 logs/；装载走 `launchctl bootstrap gui/$UID`）；
//! - Linux：用户级 systemd 单元（`~/.config/systemd/user/lanctld.service`，
//!   ExecStart 绝对路径 + Restart=always + RestartSec=5 + MemoryMax=512M；
//!   提示 `systemctl --user enable --now lanctld` + `loginctl enable-linger`）；
//! - Windows：任务计划程序（schtasks + 内嵌 XML，ONLOGON + RestartOnFailure，
//!   以当前用户身份运行）。
//!
//! 设计：
//! - **内容生成是纯函数**（返回 String），可全平台单测（含跨平台内容断言）；
//! - **执行层按 cfg 分平台**：macOS 实测可跑（bootstrap/bootout/kickstart 用
//!   `std::process::Command`）；Linux/Windows 的注册命令在本模块里只生成并打印，
//!   由用户复制执行（避免在非本人机器上误操作系统级注册）。
//! - 文件写入用 0600/目录 0700（家目录敏感配置）。

use std::path::{Path, PathBuf};

/// LaunchAgent / systemd / schtasks 统一使用的服务标签。
pub const SERVICE_LABEL: &str = "cn.lanlink.daemon";

/// 默认配置目录（与 `lanctld` 的 `config.toml`、`data/`、`logs/` 同级约定）。
#[must_use]
pub fn default_home() -> PathBuf {
    dirs_home().join(".lanlink")
}

/// 家目录（HOME → USERPROFILE；跨平台）。
fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 默认 plist 路径：`~/Library/LaunchAgents/cn.lanlink.daemon.plist`。
#[must_use]
pub fn launch_agent_plist_path() -> PathBuf {
    dirs_home()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{SERVICE_LABEL}.plist"))
}

/// 默认 systemd user 单元路径：`~/.config/systemd/user/lanctld.service`。
#[must_use]
pub fn systemd_unit_path() -> PathBuf {
    dirs_home()
        .join(".config")
        .join("systemd")
        .join("user")
        .join("lanctld.service")
}

/// 生成 macOS LaunchAgent plist（XML；ThrottleInterval 3 + KeepAlive）。
///
/// - `executable`：lanctld 可执行文件绝对路径（调用方用 `current_exe` 解析）；
/// - `home`：配置目录（`~/.lanlink`），用于 WorkingDirectory 与 logs/ 日志路径。
#[must_use]
pub fn render_launch_agent_plist(executable: &str, home: &Path) -> String {
    let log_dir = home.join("logs");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{exe}</string>
	</array>
	<key>WorkingDirectory</key>
	<string>{home}</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>3</integer>
	<key>StandardOutPath</key>
	<string>{logdir}/lanctld.out.log</string>
	<key>StandardErrorPath</key>
	<string>{logdir}/lanctld.err.log</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>LANCTLD_CONFIG</key>
		<string>{config}</string>
		<key>RUST_LOG</key>
		<string>info,lanhands=info</string>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#,
        label = SERVICE_LABEL,
        exe = xml_escape(executable),
        home = xml_escape(&home.display().to_string()),
        logdir = xml_escape(&log_dir.display().to_string()),
        config = xml_escape(&home.join("config.toml").display().to_string()),
    )
}

/// 生成 systemd user 单元内容（`~/.config/systemd/user/lanctld.service`）。
#[must_use]
pub fn render_systemd_unit(executable: &str, home: &Path) -> String {
    format!(
        r#"[Unit]
Description=LanHands daemon (MCP control node)
Documentation=https://github.com/huchengyanzu/lanhands
After=network-online.target

[Service]
Type=simple
ExecStart={exe}
WorkingDirectory={home}
Restart=always
RestartSec=5
MemoryMax=512M
Environment=LANCTLD_CONFIG={config}
Environment=RUST_LOG=info,lanhands=info
# 日志交给 journald（journalctl --user -u lanctld 查看）

[Install]
WantedBy=default.target
"#,
        exe = executable,
        home = home.display(),
        config = home.join("config.toml").display(),
    )
}

/// 生成 Windows 任务计划 XML（schtasks /Create /XML 用；ONLOGON 触发 + 失败重启）。
///
/// 注意：XML 内 `%USERPROFILE%` 之类的环境变量由 schtasks 展开，故这里用
/// 占位符 `%LANLINK_EXE%` / `%LANLINK_HOME%`，由 [`render_windows_schtasks_commands`]
/// 在调用前替换为真实绝对路径。
#[must_use]
pub fn render_windows_task_xml(executable: &str, home: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="https://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>LanHands daemon (MCP control node), installed by lanctl install-service</Description>
    <URI>\{label}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>%USERDOMAIN%\%USERNAME%</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments></Arguments>
      <WorkingDirectory>{home}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        label = SERVICE_LABEL.replace('.', "-"),
        exe = xml_escape(executable),
        home = xml_escape(&home.display().to_string()),
    )
}

/// XML 文本转义（plist/任务 XML 内容安全）。
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// 生成 Windows 侧完整命令序列（打印给用户复制执行；本模块不代跑）。
///
/// 返回 `(xml 内容, 命令清单)`：
/// - xml 已把占位符替换为可执行文件/配置目录绝对路径；
/// - 命令：`schtasks /Create /TN ... /XML <tmp文件> /F` + 立即启动的
///   `schtasks /Run`；卸载：`schtasks /Delete /TN ... /F`。
#[must_use]
pub fn render_windows_schtasks_commands(executable: &str, home: &Path) -> (String, Vec<String>) {
    let xml = render_windows_task_xml(executable, home);
    let task_name = format!(r"\{label}", label = SERVICE_LABEL.replace('.', "-"));
    let cmds = vec![
        format!("rem ① 把下面的 XML 存为 {SERVICE_LABEL}.xml（UTF-16 编码）"),
        xml.clone(),
        "rem ② 注册任务计划（ONLOGON + 失败重启）".to_string(),
        format!("schtasks /Create /TN \"{task_name}\" /XML \"{SERVICE_LABEL}.xml\" /F"),
        "rem ③ 立即启动一次".to_string(),
        format!("schtasks /Run /TN \"{task_name}\""),
        format!("rem 卸载: schtasks /Delete /TN \"{task_name}\" /F"),
    ];
    (xml, cmds)
}

/// 写入服务配置文件（目录 0700 / 文件 0600；覆盖旧文件）。
///
/// 返回写入的绝对路径。仅创建父目录，不触碰其他文件。
pub fn write_service_file(path: &Path, content: &str) -> std::io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        create_dir_privately(parent)?;
    }
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path.to_path_buf())
}

/// 创建目录并尽量收紧权限（0700；Windows 上无权限位概念，忽略错误）。
fn create_dir_privately(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// 删除服务配置文件（文件不存在视为已卸载，返回 Ok）。
pub fn remove_service_file(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// macOS：`launchctl bootstrap gui/$UID <plist>`（装载并启动）。
///
/// 返回 (成功?, 命令, 输出/错误)。
#[cfg(target_os = "macos")]
pub fn launchctl_bootstrap(plist: &Path) -> (bool, String, String) {
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}");
    let cmd = format!("launchctl bootstrap {target} {}", plist.display());
    match std::process::Command::new("launchctl")
        .args(["bootstrap", &target])
        .arg(plist)
        .output()
    {
        Ok(out) => (
            out.status.success(),
            cmd,
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Err(e) => (false, cmd, e.to_string()),
    }
}

/// macOS：`launchctl bootout gui/$UID/cn.lanlink.daemon`（卸载）。
#[cfg(target_os = "macos")]
pub fn launchctl_bootout() -> (bool, String, String) {
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{SERVICE_LABEL}");
    let cmd = format!("launchctl bootout {target}");
    match std::process::Command::new("launchctl")
        .args(["bootout", &target])
        .output()
    {
        Ok(out) => (
            out.status.success(),
            cmd,
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Err(e) => (false, cmd, e.to_string()),
    }
}

/// macOS：`launchctl kickstart -k gui/$UID/label`（重启服务，install 后可选）。
#[cfg(target_os = "macos")]
pub fn launchctl_kickstart() -> (bool, String, String) {
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{SERVICE_LABEL}");
    let cmd = format!("launchctl kickstart -k {target}");
    match std::process::Command::new("launchctl")
        .args(["kickstart", "-k"])
        .arg(&target)
        .output()
    {
        Ok(out) => (
            out.status.success(),
            cmd,
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Err(e) => (false, cmd, e.to_string()),
    }
}

/// 其他平台：launchctl 不适用（调用方不会走到这里）。
#[cfg(not(target_os = "macos"))]
pub fn launchctl_bootstrap(_plist: &Path) -> (bool, String, String) {
    (
        false,
        "launchctl bootstrap（仅 macOS）".into(),
        "not macOS".into(),
    )
}

#[cfg(not(target_os = "macos"))]
pub fn launchctl_bootout() -> (bool, String, String) {
    (
        false,
        "launchctl bootout（仅 macOS）".into(),
        "not macOS".into(),
    )
}

#[cfg(not(target_os = "macos"))]
pub fn launchctl_kickstart() -> (bool, String, String) {
    (
        false,
        "launchctl kickstart（仅 macOS）".into(),
        "not macOS".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_contains_required_keys() {
        let home = Path::new("/Users/tester/.lanlink");
        let plist = render_launch_agent_plist("/opt/lanhands/lanctld", home);
        // 关键键值（DELIVERY_PLAN §7.2 + 任务书 B 节）
        assert!(
            plist.contains(&format!("<string>{SERVICE_LABEL}</string>")),
            "Label"
        );
        assert!(plist.contains("<key>RunAtLoad</key>"), "RunAtLoad");
        assert!(plist.contains("<key>KeepAlive</key>"), "KeepAlive");
        assert!(
            plist.contains("<key>SuccessfulExit</key>") && plist.contains("<false/>"),
            "KeepAlive.SuccessfulExit=false"
        );
        assert!(
            plist.contains("<key>ThrottleInterval</key>") && plist.contains("<integer>3</integer>"),
            "ThrottleInterval 3"
        );
        assert!(
            plist.contains("/Users/tester/.lanlink/logs/lanctld.out.log"),
            "StandardOutPath 指向配置目录 logs/: {plist}"
        );
        assert!(
            plist.contains("/opt/lanhands/lanctld"),
            "ProgramArguments 可执行路径"
        );
        assert!(
            plist.contains("<key>LANCTLD_CONFIG</key>"),
            "环境变量 LANCTLD_CONFIG"
        );
        assert!(plist.starts_with("<?xml"), "XML 声明");
        assert!(plist.contains("</plist>"), "plist 闭合");
    }

    #[test]
    fn plist_escapes_special_chars() {
        let plist = render_launch_agent_plist("/tmp/a&b<c/lanctld", Path::new("/h"));
        assert!(plist.contains("a&amp;b&lt;c"), "特殊字符转义: {plist}");
    }

    #[test]
    fn systemd_unit_contains_required_keys() {
        let home = Path::new("/home/tester/.lanlink");
        let unit = render_systemd_unit("/opt/lanhands/lanctld", home);
        assert!(unit.contains("[Unit]"), "Unit 段");
        assert!(
            unit.contains("ExecStart=/opt/lanhands/lanctld"),
            "ExecStart 绝对路径"
        );
        assert!(
            unit.contains("WorkingDirectory=/home/tester/.lanlink"),
            "WorkingDirectory"
        );
        assert!(unit.contains("Restart=always"), "Restart=always");
        assert!(unit.contains("RestartSec=5"), "RestartSec=5");
        assert!(unit.contains("MemoryMax=512M"), "MemoryMax=512M");
        assert!(unit.contains("WantedBy=default.target"), "WantedBy");
        assert!(
            unit.contains("Environment=LANCTLD_CONFIG="),
            "LANCTLD_CONFIG"
        );
    }

    #[test]
    fn windows_task_xml_has_logon_trigger_and_restart() {
        let xml = render_windows_task_xml(
            r"C:\lanhands\lanctld.exe",
            Path::new(r"C:\Users\t\.lanlink"),
        );
        assert!(xml.contains("<LogonTrigger>"), "ONLOGON 触发");
        assert!(xml.contains("<RestartOnFailure>"), "RestartOnFailure");
        assert!(xml.contains(r"C:\lanhands\lanctld.exe"), "Exec Command");
        assert!(xml.contains(r"C:\Users\t\.lanlink"), "WorkingDirectory");
        assert!(
            xml.contains(&format!(r"\{}", SERVICE_LABEL.replace('.', "-"))),
            "任务 URI"
        );
        assert!(
            xml.contains("<RunLevel>LeastPrivilege</RunLevel>"),
            "最小权限"
        );
    }

    #[test]
    fn windows_schtasks_commands_contain_create_and_delete() {
        let (_xml, cmds) =
            render_windows_schtasks_commands(r"C:\lanhands\lanctld.exe", Path::new(r"C:\Users\t"));
        let joined = cmds.join("\n");
        assert!(joined.contains("schtasks /Create"), "创建命令");
        assert!(joined.contains("schtasks /Run"), "立即启动");
        assert!(joined.contains("schtasks /Delete"), "卸载命令");
        // 任务名 = \cn-lanlink-daemon（点号换连字符）
        assert!(joined.contains(r"\cn-lanlink-daemon"), "任务名");
    }

    #[test]
    fn paths_follow_platform_conventions() {
        // 默认路径约定（不依赖真实 HOME，只验证函数形状）
        let p = launch_agent_plist_path();
        assert!(
            p.ends_with(format!("{SERVICE_LABEL}.plist").as_str()),
            "{p:?}"
        );
        let u = systemd_unit_path();
        assert!(u.ends_with("lanctld.service"), "{u:?}");
    }

    #[test]
    fn write_and_remove_service_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("lanhands-svc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub").join("lanctld.service");
        let written = write_service_file(&path, "[Unit]\nDescription=test\n").expect("写入");
        assert_eq!(written, path);
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "文件权限应为 0600");
        }
        assert!(remove_service_file(&path).expect("删除"));
        assert!(!path.exists());
        // 再删一次：NotFound → Ok(false)（幂等卸载）
        assert!(!remove_service_file(&path).expect("幂等删除"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
