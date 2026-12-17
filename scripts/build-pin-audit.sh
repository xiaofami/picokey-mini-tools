#!/usr/bin/env bash
# 构建离线 PIN 审计演示工具 picokey-pin-audit。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/out/picokey-pin-audit}"
CC="${CC:-cc}"

if ! command -v "$CC" >/dev/null 2>&1; then
    echo "错误: 未找到 C 编译器 ($CC)，无法构建 picokey-pin-audit。" >&2
    echo "  可安装 gcc/clang 后重试，或设置 CC 指定编译器。" >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT")"
if ! "$CC" -O3 -std=c11 -pthread -Wall -Wextra \
    "$ROOT/tools/picokey-pin-audit.c" -o "$OUT"; then
    echo "错误: picokey-pin-audit 编译失败。" >&2
    exit 1
fi

chmod 0755 "$OUT"
echo "已构建: $OUT"
