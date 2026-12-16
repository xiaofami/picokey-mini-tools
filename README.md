# picokey-mini-tools

面向 **Pico FIDO 8.x / PicoKey Mini (RP2040)** 的小工具集：

- **`picokey`**：基于最新 `python-fido2 2.3.0` 的 passkey/CTAP2.3 命令行管理工具（PIN、resident passkey、Authenticator Config 等）
- **`picokey-phy`**：通过 CCID rescue applet 读写设备 `EF_PHY`，配置 LED 引脚/驱动、WS2812、按键确认超时
- **`scripts/setup-ccid.sh`**：把 `2e8a:10fe` 加入系统 `libccid`，让 PC/SC 识别 Pico Key 的 CCID 接口
- **`scripts/build-firmware.sh`**：从源码编译 Pico FIDO（默认 v8.2 / RP2040 `pico`）
- **`scripts/flash-firmware.sh`**：将 UF2 写入处于 BOOTSEL 模式的 RP2040 设备

## 快速开始

环境要求：Linux（银河麒麟 / Ubuntu 等），`uv`，以及系统 `pcscd` / `libccid` / `python3-pyscard`。

```bash
git clone https://github.com/xiaofami/picokey-mini-tools.git
cd picokey-mini-tools

# 安装 picokey（uv tool）与 picokey-phy 脚本
./scripts/install.sh

# 让 PC/SC 识别 Pico Key 的 CCID / rescue 接口
sudo ./scripts/setup-ccid.sh

# 查看设备与 passkey 能力
picokey info
picokey config show

# 读取 EF_PHY，并应用 Mini 板 LED/按键配置
picokey-phy read
picokey-phy preset mini
```

> `install.sh` 默认会使用清华 PyPI 镜像（可通过 `UV_DEFAULT_INDEX` 覆盖），需要 `uv` 与 Python 3.11+；当前机器的 `uv` 已带 Python 3.12。

## `picokey` 常用命令

```bash
picokey info                       # 固件版本、FIDO 版本、扩展、选项、PIN 状态
picokey pin retries                # 查看 PIN/UV 剩余重试次数
picokey pin set                    # 首次设置 PIN
picokey pin change                 # 修改 PIN

picokey creds list                 # 列出 resident passkey（需要 PIN）
picokey creds list --rp example.com --json
picokey creds delete example.com <cred_id_hex>  # 删除指定 passkey

picokey config show                # 查看 alwaysUv / minPINLength / 复杂度策略等
picokey config always-uv           # 切换 alwaysUv
picokey config min-pin-length 6    # 修改最小 PIN 长度

picokey reset                      # 清空所有 passkey/PIN（危险，需要确认）
```

PIN 输入使用隐藏回显，不会进入 shell 历史。

## `picokey-phy` 常用命令

```bash
picokey-phy read

# Mini 板预设：WS2812 / GPIO16 / GRB / 亮度 15 / 按键确认 30 秒
picokey-phy preset mini

# 自定义
picokey-phy set --led-driver ws2812 --led-gpio 16 --led-order GRB \
                --brightness 15 --button-timeout 30
```

说明：

- 写入后设备会自动重启使配置生效（可加 `--no-reboot`）。
- 如果设备已经启用了按键确认，写入 `EF_PHY` 时需要在设备上按一下 BOOTSEL / BOOT 键。
- 详细 TLV 字段、LED 状态模式见 [docs/LED.md](docs/LED.md)。

### Mini 板 LED 状态

| 灯效 | 含义 |
|---|---|
| 红闪（500/500ms） | 未挂载 / 启动 |
| 绿闪（500/500ms） | 已挂载、空闲 |
| 绿快闪（50/50ms） | 正在处理 |
| 黄闪（1000/100ms） | 等待按键确认 |
| 蓝闪（1000/2000ms） | 会话挂起 / 主机释放 |

## 编译与刷写固件

```bash
# 编译（默认 Pico FIDO v8.2，RP2040 pico 板）
./scripts/build-firmware.sh

# 设备按住 BOOTSEL 插入后刷写
./scripts/flash-firmware.sh out/pico_fido_pico-8.2.uf2
```

详见 [docs/BUILD.md](docs/BUILD.md)。需要彻底清空旧数据时，可先刷 `universal_flash_nuke.uf2` 再刷 Pico FIDO。

## 安全说明

- RP2040 缺少 RP2350 / ESP32-S3 的安全启动与 OTP 密钥保护，不适合防物理拆解的高安全场景。
- 刷机/清空会删除设备上的 passkey、PIN 和 OTP/OATH 数据，请先确认可重新注册或已备份。
- 本项目与 Pol Henarejos 的 Pico FIDO 上游项目无隶属关系；固件本身遵循其原始许可证（AGPL-3.0）。

## 参考

- Pico FIDO: <https://github.com/polhenarejos/pico-fido>
- PicoKeys 文档: <https://docs.picokeys.com>
- python-fido2: <https://github.com/Yubico/python-fido2>

## License

AGPL-3.0-or-later
