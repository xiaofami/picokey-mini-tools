#!/usr/bin/env bash
# 安装 picokey 命令行工具（uv tool）和 picokey-phy 脚本。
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

echo "== 安装 picokey 命令到 uv tool =="
UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv tool install --python 3.12 --force "$ROOT"

echo "== 安装 picokey-phy / picokey-oath 脚本 =="
install -d "$HOME/.local/bin"
install -m 0755 "$ROOT/scripts/picokey-phy" "$HOME/.local/bin/picokey-phy"
install -m 0755 "$ROOT/scripts/picokey-oath" "$HOME/.local/bin/picokey-oath"

cat <<'EOF'

安装完成！
请确认 ~/.local/bin 在 PATH 中，然后执行：

  sudo ./scripts/setup-ccid.sh
  picokey info
  picokey-phy read
  picokey-phy preset zero
  picokey-oath list
EOF
