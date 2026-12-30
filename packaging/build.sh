#!/usr/bin/env bash
# =============================================================================
# LanHands 构建脚本（macOS / Linux 通用；M6 交付）
#
# 用法：
#   packaging/build.sh --target <triple> --outdir <dir> [--universal] [--skip-linux]
#
# 示例：
#   packaging/build.sh --target aarch64-apple-darwin --outdir dist   # macOS arm64
#   packaging/build.sh --target x86_64-apple-darwin --outdir dist    # macOS x86_64
#   packaging/build.sh --target x86_64-apple-darwin --outdir dist --universal
#       ↑ 先确保已安装两架构 target（rustup target add x86_64-apple-darwin
#         aarch64-apple-darwin），再 lipo -create 合并 universal
#   packaging/build.sh --target x86_64-unknown-linux-musl --outdir dist
#       ↑ 需 zig（cargo-zigbuild）或 musl-gcc；本机没有时给出安装提示
#
# 流程（任务书 M6-A）：
#   cargo build --release --locked --target <triple>
#   → 拷贝 lanctld + lanctl 到 outdir，命名 lan{ctld,ctl}-<ver>-<target>[.exe]
#   → 生成 SHA256SUMS（shasum -a 256 / sha256sum）
#   → --universal：两架构产物 lipo -create 合并（仅 macOS）
#
# 铁律（CONTRACT.md §2）：rmcp 锁 3.16、--locked 保 Cargo.lock 可复现；
# 依赖树禁 openssl（见 packaging/check_deps.sh，由 CI 调用）。
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

VERSION="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')"

TARGET=""
OUTDIR=""
UNIVERSAL=0
SKIP_LINUX=0

usage() {
    sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)     TARGET="$2"; shift 2 ;;
        --outdir)     OUTDIR="$2"; shift 2 ;;
        --universal)  UNIVERSAL=1; shift ;;
        --skip-linux) SKIP_LINUX=1; shift ;;
        -h|--help)    usage ;;
        *) echo "未知参数: $1" >&2; usage ;;
    esac
done

if [[ -z "${TARGET}" || -z "${OUTDIR}" ]]; then
    echo "error: 必须提供 --target 与 --outdir" >&2
    usage
fi

mkdir -p "${OUTDIR}"

# ---------- 工具链检查 ----------
if ! command -v cargo >/dev/null 2>&1; then
    echo "error: 未找到 cargo。请安装 Rust 工具链：" >&2
    echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
    exit 1
fi

# ---------- 铁律自检：依赖树禁 openssl（rustls only） ----------
if [[ -f "${PROJECT_ROOT}/packaging/check_deps.sh" ]]; then
    bash "${PROJECT_ROOT}/packaging/check_deps.sh" || {
        echo "error: 依赖检查未通过（CONTRACT.md §2 铁律 2：禁 openssl）" >&2
        exit 1
    }
fi

# ---------- Linux musl 工具链检测（任务书 A.1） ----------
need_musl_linker() { [[ "${TARGET}" == *-musl* ]]; }

ensure_linux_toolchain() {
    # 非 musl 的 linux target 直接走默认 linker
    if ! need_musl_linker; then return 0; fi
    if [[ "${SKIP_LINUX}" == "1" ]]; then
        echo "warn: --skip-linux 已指定，跳过 musl 工具链检测（本机 macOS 上 Linux 产物靠 CI）" >&2
        return 0
    fi
    if command -v zig >/dev/null 2>&1 && cargo zigbuild --version >/dev/null 2>&1; then
        USE_ZIGBUILD=1
        return 0
    fi
    if command -v musl-gcc >/dev/null 2>&1; then
        echo "info: 检测到 musl-gcc，使用 musl-tools 路线" >&2
        return 0
    fi
    cat >&2 <<'EOF'
error: 构建 musl 目标需要以下任一工具链，本机均未找到：
  方案 A（推荐，无需 root）：cargo-zigbuild + zig
      cargo install cargo-zigbuild
      brew install zig        # macOS / Linux 通用
      rustup target add x86_64-unknown-linux-musl
      然后重跑本脚本（会自动用 zigbuild）
  方案 B：musl 交叉工具链
      Ubuntu/Debian: sudo apt-get install musl-tools
      然后重跑本脚本
  若本机是 macOS（无 Linux 环境），请加 --skip-linux，Linux 产物交给 CI
  （.github/workflows/release.yml 的 ubuntu-latest + musl-tools 路线）。
EOF
    exit 1
}

USE_ZIGBUILD=0
ensure_linux_toolchain

# ---------- target 安装检查 ----------
if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "${TARGET}"; then
        echo "info: 安装 target ${TARGET} ..."
        rustup target add "${TARGET}"
    fi
else
    # 无 rustup（独立工具链）时只能赌已装；编译失败再报错
    echo "warn: 未找到 rustup，假定 ${TARGET} 的 std 已安装" >&2
fi

# ---------- 构建 ----------
build_one() {
    local tgt="$1"
    echo "==> cargo build --release --locked --target ${tgt}"
    if [[ "${USE_ZIGBUILD}" == "1" ]]; then
        cargo zigbuild --release --locked --target "${tgt}" \
            --bin lanctld --bin lanctl
    else
        cargo build --release --locked --target "${tgt}" \
            --bin lanctld --bin lanctl
    fi
    local rel_dir="${CARGO_TARGET_DIR:-target}/${tgt}/release"
    local suffix=""
    [[ "${tgt}" == *windows* ]] && suffix=".exe"
    for bin in lanctld lanctl; do
        local src="${rel_dir}/${bin}${suffix}"
        if [[ ! -f "${src}" ]]; then
            echo "error: 构建产物缺失: ${src}" >&2
            exit 1
        fi
        local dst="${OUTDIR}/${bin}-${VERSION}-${tgt}${suffix}"
        cp -f "${src}" "${dst}"
        chmod +x "${dst}" 2>/dev/null || true
        echo "    产物: ${dst}"
    done
}

build_one "${TARGET}"

# ---------- macOS universal（lipo 合并，任务书 A.1/D） ----------
maybe_universal() {
    if [[ "${UNIVERSAL}" != "1" ]]; then return 0; fi
    if [[ "${TARGET}" != *-apple-darwin ]]; then
        echo "error: --universal 仅支持 apple-darwin target" >&2
        exit 1
    fi
    if ! command -v lipo >/dev/null 2>&1; then
        echo "error: 未找到 lipo（需 macOS + Xcode CLT: xcode-select --install）" >&2
        exit 1
    fi
    local arch_a="aarch64-apple-darwin"
    local arch_x="x86_64-apple-darwin"
    # 另一架构若未构建则现在构建（递归调用会重复检查依赖，故直接内联）
    local other=""
    if [[ "${TARGET}" == "${arch_a}" ]]; then other="${arch_x}"; else other="${arch_a}"; fi
    # 目标缓存可能已存在，但输出目录仍为空，始终走同一构建和复制步骤。
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "$other"
    fi
    build_one "$other"
    for bin in lanctld lanctl; do
        local a="${OUTDIR}/${bin}-${VERSION}-${arch_a}"
        local x="${OUTDIR}/${bin}-${VERSION}-${arch_x}"
        local uni="${OUTDIR}/${bin}-${VERSION}-universal-apple-darwin"
        [[ -f "${a}" ]] || { echo "error: 缺 ${a}" >&2; exit 1; }
        [[ -f "${x}" ]] || { echo "error: 缺 ${x}" >&2; exit 1; }
        lipo -create "${a}" "${x}" -output "${uni}"
        chmod +x "${uni}"
        echo "    universal: ${uni}"
        lipo -archs "${uni}"
    done
}
maybe_universal

# ---------- SHA256SUMS ----------
sha_cmd() {
    if command -v shasum >/dev/null 2>&1; then
        (cd "${OUTDIR}" && shasum -a 256 "$@")
    else
        (cd "${OUTDIR}" && sha256sum "$@")
    fi
}

{
    # 只汇总本目录产物（排除嵌套目录里的其它版本）
    find "${OUTDIR}" -maxdepth 1 -type f \( -name "lanctld-*" -o -name "lanctl-*" \) \
        | sed "s|^${OUTDIR}/||" | sort | while read -r f; do
        sha_cmd "${f}"
    done
} > "${OUTDIR}/SHA256SUMS"

echo "==> SHA256SUMS 已生成: ${OUTDIR}/SHA256SUMS"
cat "${OUTDIR}/SHA256SUMS"

# ---------- 体积报告（任务书 D） ----------
echo "==> 产物体积:"
for f in "${OUTDIR}"/lan*; do
    [[ -f "${f}" ]] && ls -lh "${f}" | awk '{print "    " $5 "  " $9}'
done

echo "==> 构建完成: ${OUTDIR}"