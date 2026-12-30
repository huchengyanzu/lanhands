#!/usr/bin/env bash
# =============================================================================
# LanHands 三平台产物汇总（M6 交付；任务书 A.3）
#
# 用法：
#   packaging/make_dist.sh                 # 从 packaging/artifacts/<target>/ 汇总
#   packaging/make_dist.sh --src-dir DIR  # 指定源目录（CI 汇总 job 用）
#   packaging/make_dist.sh --version V    # 覆盖版本号（默认读 Cargo.toml）
#
# 输出结构：
#   dist/<ver>/
#     lanhands-<ver>-x86_64-pc-windows-msvc.zip
#     lanhands-<ver>-universal-apple-darwin.tar.gz
#     lanhands-<ver>-x86_64-apple-darwin.tar.gz
#     lanhands-<ver>-aarch64-apple-darwin.tar.gz
#     lanhands-<ver>-x86_64-unknown-linux-musl.tar.gz
#     VERSION
#     SHA256SUMS          ← 汇总所有归档与 VERSION 的校验和
# 每份压缩包包含 lanctl、lanctld（Windows 为 .exe）与 MIT 许可证。
#
# 说明：CI 的汇总 job 会先把四个 runner 的 artifact 下载到 src 目录
# （文件名规范：lan{ctld,ctl}-<ver>-<target>[.exe]，universal 为
#  lan{ctld,ctl}-<ver>-universal-apple-darwin），本脚本按命名约定识别打包。
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

SRC_DIR="${PROJECT_ROOT}/packaging/artifacts"
DIST_ROOT="${PROJECT_ROOT}/dist"
VERSION="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --src-dir) SRC_DIR="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --dist-root) DIST_ROOT="$2"; shift 2 ;;
        -h|--help) sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "未知参数: $1" >&2; exit 2 ;;
    esac
done

# Python 仅用于发布打包，用户运行二进制无需 Python。
exec python3 "${SCRIPT_DIR}/make_dist.py" "${SRC_DIR}" "${DIST_ROOT}" "${VERSION}"
