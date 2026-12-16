#!/usr/bin/env bash
# 从源码编译 Pico FIDO 固件（默认 v8.2 / pico RP2040）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

FIDO_TAG="${FIDO_TAG:-v8.2}"
PICO_BOARD="${PICO_BOARD:-pico}"
PICO_SDK_TAG="${PICO_SDK_TAG:-2.3.1}"
FIDO_URL="${FIDO_URL:-https://github.com/polhenarejos/pico-fido.git}"
PICO_SDK_URL="${PICO_SDK_URL:-https://github.com/raspberrypi/pico-sdk.git}"
WORK_DIR="${WORK_DIR:-$ROOT/.build}"
OUT_DIR="${OUT_DIR:-$ROOT/out}"
SRC_DIR="${FIDO_SRC_DIR:-$WORK_DIR/pico-fido}"
SDK_DIR="${PICO_SDK_PATH:-$WORK_DIR/pico-sdk}"
BUILD_DIR="${BUILD_DIR:-$WORK_DIR/build-$PICO_BOARD}"

missing=()
for c in git cmake make arm-none-eabi-gcc; do
    if ! command -v "$c" >/dev/null 2>&1; then
        missing+=("$c")
    fi
done
if [ "${#missing[@]}" -gt 0 ]; then
    echo "缺少构建工具: ${missing[*]}" >&2
    echo "Ubuntu / Kylin 可安装:" >&2
    echo "  sudo apt-get install -y build-essential cmake git pkg-config gcc-arm-none-eabi libnewlib-arm-none-eabi libstdc++-arm-none-eabi-newlib" >&2
    exit 1
fi

mkdir -p "$WORK_DIR" "$OUT_DIR"

if [ ! -f "$SDK_DIR/pico_sdk_init.cmake" ]; then
    echo "== 克隆 Pico SDK $PICO_SDK_TAG =="
    git clone --depth 1 --branch "$PICO_SDK_TAG" "$PICO_SDK_URL" "$SDK_DIR"
    git -C "$SDK_DIR" submodule update --init --recursive --depth 1
fi

if [ ! -d "$SRC_DIR/.git" ]; then
    echo "== 克隆 Pico FIDO $FIDO_TAG =="
    git clone --branch "$FIDO_TAG" "$FIDO_URL" "$SRC_DIR"
fi
git -C "$SRC_DIR" submodule update --init --recursive

CMAKE_ARGS=(-DPICO_BOARD="$PICO_BOARD")
[ -n "${VIDPID:-}" ] && CMAKE_ARGS+=(-DVIDPID="$VIDPID")
[ -n "${USB_VID:-}" ] && CMAKE_ARGS+=(-DUSB_VID="$USB_VID")
[ -n "${USB_PID:-}" ] && CMAKE_ARGS+=(-DUSB_PID="$USB_PID")
[ -n "${SECURE_BOOT_PKEY:-}" ] && CMAKE_ARGS+=(-DSECURE_BOOT_PKEY="$SECURE_BOOT_PKEY")
if [ "${FORCE_BUTTON_WAIT:-0}" = "1" ]; then
    CMAKE_ARGS+=(-DFORCE_BUTTON_WAIT=ON)
fi
if [ "${ENABLE_EDDSA:-0}" = "1" ]; then
    CMAKE_ARGS+=(-DENABLE_EDDSA=ON)
fi

echo "== 配置 CMake (board=$PICO_BOARD) =="
PICO_SDK_PATH="$SDK_DIR" cmake -S "$SRC_DIR" -B "$BUILD_DIR" "${CMAKE_ARGS[@]}"

echo "== 编译 =="
cmake --build "$BUILD_DIR" -j"$(nproc)"

UF2="$BUILD_DIR/pico_fido.uf2"
if [ ! -f "$UF2" ]; then
    echo "未找到 $UF2，请检查构建日志。" >&2
    exit 1
fi

OUT="$OUT_DIR/pico_fido_${PICO_BOARD}-${FIDO_TAG#v}.uf2"
cp "$UF2" "$OUT"
echo
echo "固件构建完成: $OUT"
ls -lh "$OUT"
sha256sum "$OUT"
