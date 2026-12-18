#!/usr/bin/env bash
# 构建并安装 PicoKey 原生 Rust 桌面 GUI（单二进制 picokey-gui）。
# 不安装 Python / uv；目标机运行 GUI 也不需要 Python 运行时。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! command -v cargo >/dev/null 2>&1; then
    echo "错误: 未找到 cargo。请先安装 Rust 工具链（https://rustup.rs/），并确保 ~/.cargo/bin 在 PATH 中。" >&2
    exit 1
fi

cat <<'EOF'
== 系统依赖与权限提示 ==

Linux（Debian / Ubuntu / 银河麒麟）：
  sudo apt-get install -y libpcsclite-dev pcscd libudev-dev libhidapi-dev
  # 上述头文件只在启用真实硬件后端（device-hid / device-pcsc）时需要；
  # 默认构建不启用，仍可正常编译和运行演示后端。

PC/SC（OATH、EF_PHY rescue、CCID）：
  sudo apt-get install -y libccid pcscd
  sudo ./scripts/setup-ccid.sh        # 把 2e8a:10fe 加入 libccid
  sudo systemctl restart pcscd        # 或确认 pcscd 正在运行

hidraw（CTAP2 HID）权限（示例，按需调整）：
  echo 'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="2e8a", ATTRS{idProduct}=="10fe", TAG+="uaccess"' \
    | sudo tee /etc/udev/rules.d/60-picokey.rules
  sudo udevadm control --reload-rules && sudo udevadm trigger
  # 或者把当前用户加入 plugdev 组后重新登录。

BOOTSEL（RPI-RP2）：
  无需额外驱动，出现 RPI-RP2 盘后即可备份/刷机；备份、恢复与刷固件还需
  安装 picotool（见 ./scripts/install-picotool.sh）。

macOS / Windows：
  不需要上述 apt 包；BOOTSEL 操作同样需要单独安装 picotool。
EOF

echo "== 构建并安装 picokey-gui（cargo install，release）=="
# 单二进制安装到 cargo 的 bin 目录（默认 ~/.cargo/bin，可用 CARGO_INSTALL_ROOT 覆盖）。
cargo install --path crates/app-gui --locked --force

BIN_DIR="${CARGO_INSTALL_ROOT:-$HOME/.cargo}/bin"
cat <<EOF

安装完成：$BIN_DIR/picokey-gui
请确认 $BIN_DIR 在 PATH 中，然后运行：

  picokey-gui            # 启动桌面 GUI（需要桌面环境）
  picokey-gui --help     # 查看帮助（无桌面环境也可用）
  picokey-gui --version

提示：当前 GUI 启动时使用内存演示后端，不连接真实设备；真实硬件后端位于 core
crate，由 device-hid / device-pcsc feature 控制（默认关闭）。详见 docs/GUI.md 与
docs/BUILD-NATIVE.md。
EOF
