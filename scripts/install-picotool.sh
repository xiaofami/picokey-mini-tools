#!/usr/bin/env bash
# 安装 Raspberry Pi picotool（优先用预编译包，glibc 不兼容时从源码编译）。
set -euo pipefail

PICOTOOL_VERSION="${PICOTOOL_VERSION:-2.3.1}"
PICO_SDK_TAG="${PICO_SDK_TAG:-2.3.1}"
GH_MIRROR="${GH_MIRROR:-https://gh-proxy.com/}"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/picokey/picotool"
BIN_DIR="$HOME/.local/bin"

mkdir -p "$CACHE_DIR" "$BIN_DIR"

arch="$(uname -m)"
if [ "$arch" = "x86_64" ]; then
    spkg_arch="x86_64"
    expected_sha="878a1a1e7d8336b8be60300c7218f366d9790c0d3a211b181d6d172e80b1248e"
elif [ "$arch" = "aarch64" ]; then
    spkg_arch="aarch64"
    expected_sha="8cce5579c92e77c0439f34d4f49d37b1dc7d1e7c455233398f2e7b49599f67aa"
else
    spkg_arch=""
fi

url="${GH_MIRROR}https://github.com/raspberrypi/pico-sdk-tools/releases/download/v${PICOTOOL_VERSION}-0/picotool-${PICOTOOL_VERSION}-${spkg_arch}-lin.tar.gz"

prebuilt_ok=0
if [ -n "$spkg_arch" ]; then
    tarball="$CACHE_DIR/picotool-${PICOTOOL_VERSION}-${spkg_arch}.tar.gz"
    if [ ! -f "$tarball" ]; then
        echo "== 下载 picotool 预编译包 =="
        curl -L --retry 3 --connect-timeout 15 -o "$tarball" "$url" || true
    fi
    if [ -f "$tarball" ] && echo "${expected_sha}  ${tarball}" | sha256sum -c - >/dev/null 2>&1; then
        rm -rf "$CACHE_DIR/extract"
        mkdir -p "$CACHE_DIR/extract"
        tar -xzf "$tarball" -C "$CACHE_DIR/extract"
        bin="$(find "$CACHE_DIR/extract" -type f -name picotool | head -1)"
        if [ -n "$bin" ] && "$bin" version >/dev/null 2>&1; then
            install -m 0755 "$bin" "$BIN_DIR/picotool"
            prebuilt_ok=1
            echo "已安装预编译 picotool 到 $BIN_DIR/picotool"
        elif [ -n "$bin" ]; then
            echo "预编译 picotool 与当前系统 glibc 不兼容，改为从源码编译..."
        fi
    fi
fi

if [ "$prebuilt_ok" -ne 1 ]; then
    for c in cmake g++ git pkg-config; do
        if ! command -v "$c" >/dev/null 2>&1; then
            echo "缺少构建工具: $c" >&2
            exit 1
        fi
    done
    if ! pkg-config --exists libusb-1.0; then
        echo "缺少 libusb-1.0 开发包，请先安装: sudo apt-get install -y libusb-1.0-0-dev" >&2
        exit 1
    fi
    SDK_DIR="$CACHE_DIR/pico-sdk"
    SRC_DIR="$CACHE_DIR/picotool-src"
    BUILD_DIR="$CACHE_DIR/build"
    fetch_tar() {
        repo="$1"; tag="$2"; out="$3"
        rm -rf "$out" && mkdir -p "$out"
        if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
            gh api "repos/${repo}/tarball/${tag}" > "${out}.tar.gz"
        else
            curl -L --retry 3 --connect-timeout 15 -o "${out}.tar.gz" \
                "${GH_MIRROR}https://github.com/${repo}/archive/refs/tags/${tag}.tar.gz"
        fi
        tar -xzf "${out}.tar.gz" -C "$out" --strip-components=1
    }
    if [ ! -f "$SDK_DIR/pico_sdk_version.cmake" ]; then
        echo "== 下载 Pico SDK $PICO_SDK_TAG 源码 =="
        fetch_tar raspberrypi/pico-sdk "$PICO_SDK_TAG" "$SDK_DIR"
    fi
    if [ ! -f "$SRC_DIR/CMakeLists.txt" ]; then
        echo "== 下载 picotool $PICOTOOL_VERSION 源码 =="
        fetch_tar raspberrypi/picotool "$PICOTOOL_VERSION" "$SRC_DIR"
    fi
    echo "== 编译 picotool =="
    cmake -S "$SRC_DIR" -B "$BUILD_DIR" -DPICO_SDK_PATH="$SDK_DIR" -DCMAKE_INSTALL_PREFIX="$HOME/.local"
    cmake --build "$BUILD_DIR" -j"$(nproc)"
    cmake --install "$BUILD_DIR"
    hash -r
    echo "已从源码安装 picotool 到 $BIN_DIR/picotool"
fi
"$BIN_DIR/picotool" version | head -2
