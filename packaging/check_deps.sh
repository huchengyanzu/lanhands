#!/usr/bin/env bash
# =============================================================================
# 依赖铁律检查（CONTRACT.md §2 铁律 1/2）：
#   1) rmcp 必须锁定 3.16.x（Cargo.lock 内精确版本）
#   2) 依赖树禁 openssl 原生绑定：openssl-sys / openssl crate 出现即失败
#      （rustls only；注意 openssl-probe 是纯 Rust 辅助 crate、不是 openssl
#       绑定，属 rustls 的正常传递依赖，白名单放行）
#
# 轻量方案说明（任务书 C.1 授权）：不用 cargo-deny（需在 CI 额外安装、
# 维护 deny.toml），改为 grep Cargo.lock 精确匹配包名行。Cargo.lock 是
# --locked 构建的唯一事实源，检查它即覆盖完整依赖树。
#
# 用法：packaging/check_deps.sh  （退出码 0 = 通过）
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOCK="${PROJECT_ROOT}/Cargo.lock"

if [[ ! -f "${LOCK}" ]]; then
    echo "error: 缺少 Cargo.lock（--locked 构建要求锁文件入库）" >&2
    exit 1
fi

FAIL=0

# ---- 检查 1：rmcp 锁定 3.16.x ----
RMCP_LINE="$(grep -A1 '^name = "rmcp"$' "${LOCK}" | grep '^version' | head -1 || true)"
if [[ -z "${RMCP_LINE}" ]]; then
    echo "error: Cargo.lock 中找不到 rmcp（依赖被移除？）" >&2
    exit 1
fi
RMCP_VER="$(echo "${RMCP_LINE}" | sed 's/.*"\(.*\)".*/\1/')"
case "${RMCP_VER}" in
    3.16.*) echo "ok: rmcp 锁定 ${RMCP_VER}（契约 §2 铁律 1）" ;;
    *)
        echo "error: rmcp 版本 ${RMCP_VER} 偏离契约锁定（必须 3.16.x）" >&2
        FAIL=1
        ;;
esac

# ---- 检查 2：禁 openssl 原生绑定 ----
# openssl-sys / openssl 是原生绑定；openssl-probe 纯 Rust（rustls 传递依赖）放行。
# 匹配包名行：name = "openssl-sys" / name = "openssl"（排除 openssl-probe）
OPENSSL_HITS="$(grep -E '^name = "openssl(-sys)?"$' "${LOCK}" || true)"
if [[ -n "${OPENSSL_HITS}" ]]; then
    echo "error: 依赖树出现 openssl 原生绑定（CONTRACT.md §2 铁律 2：rustls only）:" >&2
    echo "${OPENSSL_HITS}" >&2
    FAIL=1
else
    echo "ok: 无 openssl-sys/openssl（rustls only，铁律 2 通过）"
fi

# ---- 检查 3：reqwest 不得引入 native-tls ----
NATIVE_TLS_HITS="$(grep -E '^name = "native-tls"$|^name = "openssl$' "${LOCK}" || true)"
if [[ -n "${NATIVE_TLS_HITS}" ]]; then
    echo "error: 依赖树出现 native-tls/openssl（必须 rustls）:" >&2
    echo "${NATIVE_TLS_HITS}" >&2
    FAIL=1
fi

if [[ "${FAIL}" != "0" ]]; then
    exit 1
fi
echo "check_deps: 全部通过"