#!/usr/bin/env bash
# 把 UF2 固件写入处于 BOOTSEL 模式的 RP2040 设备。
# 用法: ./scripts/flash-firmware.sh <firmware.uf2> [挂载点]
set -euo pipefail

if [ "${1:-}" = "" ]; then
    echo "用法: $0 <firmware.uf2> [RPI-RP2 挂载点]" >&2
    exit 1
fi

UF2="$1"
MNT="${2:-}"

if [ ! -f "$UF2" ]; then
    echo "找不到固件文件: $UF2" >&2
    exit 1
fi

if [ -z "$MNT" ]; then
    for cand in \
        "/media/${SUDO_USER:-$USER}/RPI-RP2" \
        "/run/media/${SUDO_USER:-$USER}/RPI-RP2" \
        /media/*/RPI-RP2 \
        /run/media/*/RPI-RP2; do
        if [ -d "$cand" ]; then
            MNT="$cand"
            break
        fi
    done
fi

if [ -z "$MNT" ] || [ ! -d "$MNT" ]; then
    echo "未找到 RPI-RP2 挂载点。" >&2
    echo "请拔下设备，按住 BOOTSEL 键再插上 USB，等出现 RPI-RP2 后重试。" >&2
    exit 1
fi

echo "写入 $UF2 -> $MNT/"
cp "$UF2" "$MNT/"
sync
echo "复制完成，等待设备自动重启..."
for _ in $(seq 1 40); do
    if ! mountpoint -q "$MNT" 2>/dev/null; then
        echo "设备已卸载并重启。"
        exit 0
    fi
    sleep 0.25
done
echo "已写入（挂载点仍存在，请稍等或手动重新插拔）。"
