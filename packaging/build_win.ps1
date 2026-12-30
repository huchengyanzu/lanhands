# =============================================================================
# LanHands Windows 构建脚本（M6 交付；供 CI windows-latest 或 Windows 实机用）
#
# 用法（PowerShell 5.1+ / pwsh 7+）：
#   powershell -ExecutionPolicy Bypass -File packaging\build_win.ps1
#   或:  pwsh -File packaging/build_win.ps1 [-Target x86_64-pc-windows-msvc] [-OutDir dist]
#
# 流程（任务书 M6-A.2）：
#   cargo build --release --locked --target x86_64-pc-windows-msvc
#   → 拷贝 lanctld.exe + lanctl.exe 到 outdir，命名 lan{ctld,ctl}-<ver>-<target>.exe
#   → 生成 SHA256SUMS（PowerShell Get-FileHash，SHA256）
#
# 注意：
# - 动态 CRT（VCRuntime140）：Win10/11 自带，暂不 crt-static（DELIVERY_PLAN §7.1，
#   V2 再议）；
# - 本脚本在 macOS 上无法实测，语法按 PowerShell 规范编写，CI 里真跑验证。
# =============================================================================
[CmdletBinding()]
param(
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"

# ---- 定位项目根（脚本上级目录） ----
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location $ProjectRoot

# ---- 版本号（Cargo.toml） ----
$CargoToml = Get-Content -Raw -Path (Join-Path $ProjectRoot "Cargo.toml")
if ($CargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
    $Version = $Matches[1]
} else {
    throw "无法从 Cargo.toml 解析 version"
}
Write-Host "==> LanHands v$Version 构建（target=$Target）"

# ---- cargo 检查 ----
$cargo = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargo) {
    throw @"
error: 未找到 cargo。请安装 Rust（MSVC 工具链）：
  winget install Rustlang.Rustup.MSVC
  rustup target add $Target
"@
}

# ---- 依赖铁律检查（check_deps 的 PowerShell 等价实现） ----
$LockPath = Join-Path $ProjectRoot "Cargo.lock"
if (-not (Test-Path $LockPath)) { throw "error: 缺少 Cargo.lock" }
$Lock = Get-Content -Raw -Path $LockPath

# 铁律 1：rmcp 锁定 3.16.x
if ($Lock -match '(?s)name = "rmcp"\s*\r?\nversion = "([^"]+)"') {
    $rmcpVer = $Matches[1]
    if ($rmcpVer -notmatch '^3\.16\.') {
        throw "error: rmcp 版本 $rmcpVer 偏离契约锁定（必须 3.16.x，CONTRACT.md §2）"
    }
    Write-Host "    ok: rmcp 锁定 $rmcpVer"
} else {
    throw "error: Cargo.lock 中找不到 rmcp"
}

# 铁律 2：禁 openssl 原生绑定（openssl-probe 纯 Rust 放行）
if ($Lock -match '(?m)^name = "openssl(-sys)?"\s*$') {
    throw "error: 依赖树出现 openssl 原生绑定（CONTRACT.md §2 铁律 2：rustls only）"
}
if ($Lock -match '(?m)^name = "native-tls"\s*$') {
    throw "error: 依赖树出现 native-tls（必须 rustls）"
}
Write-Host "    ok: 无 openssl/native-tls（rustls only）"

# ---- 构建 ----
Write-Host "==> cargo build --release --locked --target $Target"
cargo build --release --locked --target $Target --bin lanctld --bin lanctl
if ($LASTEXITCODE -ne 0) { throw "cargo build 失败（exit $LASTEXITCODE）" }

# ---- 拷贝 + 命名 ----
$RelDir = Join-Path $ProjectRoot "target\$Target\release"
$DestDir = if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir
} else {
    Join-Path $ProjectRoot $OutDir
}
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null

$Bins = @("lanctld", "lanctl")
foreach ($bin in $Bins) {
    $src = Join-Path $RelDir "$bin.exe"
    if (-not (Test-Path $src)) { throw "error: 构建产物缺失: $src" }
    $dst = Join-Path $DestDir "$bin-$Version-$Target.exe"
    Copy-Item -Force -Path $src -Destination $dst
    Write-Host "    产物: $dst"
}

# ---- SHA256SUMS（Get-FileHash） ----
$SumFile = Join-Path $DestDir "SHA256SUMS"
$Lines = @()
Get-ChildItem -Path $DestDir -File | Where-Object { $_.Name -like "lan*-$Version-$Target.exe" } |
    Sort-Object Name | ForEach-Object {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLower()
        $Lines += ("{0}  {1}" -f $hash, $_.Name)
    }
Set-Content -Path $SumFile -Value $Lines -Encoding ascii
Write-Host "==> SHA256SUMS 已生成: $SumFile"
$Lines | ForEach-Object { Write-Host "    $_" }

# ---- 体积报告 ----
Write-Host "==> 产物体积:"
Get-ChildItem -Path $DestDir -File | Where-Object { $_.Name -like "lan*" } | ForEach-Object {
    $mb = [math]::Round($_.Length / 1MB, 2)
    Write-Host ("    {0} MB  {1}" -f $mb, $_.Name)
}

Write-Host "==> Windows 构建完成: $DestDir"