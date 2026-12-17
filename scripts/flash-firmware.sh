#!/usr/bin/env bash
# 把 UF2 固件写入处于 BOOTSEL 模式的 RP2040 设备。
# 用法: ./scripts/flash-firmware.sh <firmware.uf2> [RPI-RP2 挂载点]
# 未指定挂载点时自动探测 RPI-RP2（可用 PICOKEY_RPI_RP2_MOUNT 覆盖候选路径）；
# 设备尚未进入 BOOTSEL 时会提示手动进入并循环等待（PICOKEY_BOOTSEL_POLL_INTERVAL 控制轮询间隔，默认 0.5 秒）。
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

print_bootsel_hint() {
    echo "未检测到处于 BOOTSEL 模式的 RP 设备。" >&2
    echo "请手动进入 BOOTSEL 模式：" >&2
    echo "  1. 拔下设备" >&2
    echo "  2. 按住 BOOTSEL/BOOT 键" >&2
    echo "  3. 插上 USB" >&2
    echo "  4. 出现 RPI-RP2 后松开按键" >&2
    echo "等待进入 BOOTSEL 模式（按 Ctrl-C 取消）..." >&2
}

find_mount() {
    if [ -n "${PICOKEY_RPI_RP2_MOUNT:-}" ]; then
        if [ -d "$PICOKEY_RPI_RP2_MOUNT" ]; then
            printf '%s\n' "$PICOKEY_RPI_RP2_MOUNT"
            return 0
        fi
        return 1
    fi
    for cand in \
        "/media/${SUDO_USER:-$USER}/RPI-RP2" \
        "/run/media/${SUDO_USER:-$USER}/RPI-RP2" \
        /media/*/RPI-RP2 \
        /run/media/*/RPI-RP2; do
        if [ -d "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

if [ -n "$MNT" ]; then
    if [ ! -d "$MNT" ]; then
        print_bootsel_hint
        while [ ! -d "$MNT" ]; do
            sleep "${PICOKEY_BOOTSEL_POLL_INTERVAL:-0.5}"
        done
        echo "已检测到 BOOTSEL 设备，继续执行..." >&2
    fi
else
    if ! MNT="$(find_mount)"; then
        print_bootsel_hint
        while ! MNT="$(find_mount)"; do
            sleep "${PICOKEY_BOOTSEL_POLL_INTERVAL:-0.5}"
        done
        echo "已检测到 BOOTSEL 设备，继续执行..." >&2
    fi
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
