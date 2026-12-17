#!/usr/bin/env bash
# 安装 picokey 命令行工具（uv tool，含 picokey-tui / picokey-flash-extract / picokey-credential-import）和 picokey-phy 等脚本。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ "${PICOKEY_SKIP_APT:-0}" != "1" ] && command -v apt-get >/dev/null 2>&1; then
    echo "== 安装系统依赖（python3-pyscard / pcscd / libccid / fido2-tools）=="
    sudo apt-get update -qq
    sudo apt-get install -y python3-pyscard pcscd libccid fido2-tools
fi

if ! command -v uv >/dev/null 2>&1; then
    echo "错误: 未找到 uv。请先安装 uv（https://docs.astral.sh/uv/），例如:" >&2
    echo "  curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
    exit 1
fi

echo "== 安装 picokey / picokey-tui / picokey-flash-extract / picokey-credential-import 命令到 uv tool =="
# picokey-tui / picokey-flash-extract / picokey-credential-import 是 pyproject.toml 中的 console script，随 uv tool install 自动安装，无需复制脚本到 ~/.local/bin。
UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv tool install --python 3.12 --force "$ROOT"

echo "== 安装 picokey-phy / picokey-oath / flash 备份脚本 =="
install -d "$HOME/.local/bin"
install -m 0755 "$ROOT/scripts/picokey-phy" "$HOME/.local/bin/picokey-phy"
install -m 0755 "$ROOT/scripts/picokey-oath" "$HOME/.local/bin/picokey-oath"
install -m 0755 "$ROOT/scripts/picokey-flash-backup" "$HOME/.local/bin/picokey-flash-backup"
install -m 0755 "$ROOT/scripts/picokey-flash-restore" "$HOME/.local/bin/picokey-flash-restore"
# 安装 flash-firmware.sh 到 ~/.local/bin，使 picokey-tui 从任意目录都能定位刷固件向导脚本。
install -m 0755 "$ROOT/scripts/flash-firmware.sh" "$HOME/.local/bin/flash-firmware.sh"

echo "== 构建并安装 picokey-pin-audit（离线 PIN 审计演示工具）=="
if command -v "${CC:-cc}" >/dev/null 2>&1; then
    if "$ROOT/scripts/build-pin-audit.sh" "$ROOT/out/picokey-pin-audit"; then
        install -m 0755 "$ROOT/out/picokey-pin-audit" "$HOME/.local/bin/picokey-pin-audit"
    else
        echo "警告: picokey-pin-audit 构建失败，跳过安装；可稍后运行 ./scripts/build-pin-audit.sh" >&2
    fi
else
    echo "警告: 未找到 C 编译器 (${CC:-cc})，跳过 picokey-pin-audit 构建与安装。" >&2
fi

if [ "${PICOKEY_SKIP_PICOTOOL:-0}" != "1" ]; then
    if ! command -v picotool >/dev/null 2>&1 || ! picotool version >/dev/null 2>&1; then
        echo "== 安装 picotool =="
        "$ROOT/scripts/install-picotool.sh" || echo "警告: picotool 安装失败，可稍后运行 ./scripts/install-picotool.sh"
    fi
fi

cat <<'EOF'

安装完成！
请确认 ~/.local/bin 在 PATH 中，然后执行：

  sudo ./scripts/setup-ccid.sh
  picokey-tui
  picokey-tui --help
  picokey info
  picokey-phy read
  picokey-phy preset zero
  picokey-oath list
  picokey-flash-backup
  # 运行 picokey-flash-backup 后按提示手动进入 BOOTSEL
  # （拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开），程序自动检测并继续

离线解析 Flash 备份（只读，无需设备连接）：

  picokey-flash-extract --help
  picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --structure-only

跨 RP2040 设备迁移凭据（随 uv tool 自动安装，无需额外复制脚本）：

  picokey-credential-import --help

离线审计 PIN 强度（仅限自有备份的本地离线安全审计/警示，不连接设备、不写入备份、不访问网络）：

  picokey-pin-audit --help
  picokey-pin-audit picokey-flash-YYYYmmdd-HHMMSS.bin
  # 输出的 PIN 属敏感信息，请勿留存日志或公开分享

提示：picokey-tui 需要更新后的 picokey-oath（支持 --access-code-stdin/--secret-stdin/--uri-stdin/--new-code-stdin）。
升级后请重新运行本脚本更新脚本文件，并可用以下命令确认：

  picokey-oath --help
  command -v flash-firmware.sh
EOF
