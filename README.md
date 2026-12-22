# picokey-mini-tools

面向 **Pico FIDO 8.x / Waveshare RP2040-Zero 等 RP2040 板** 的小工具集：

- **`picokey`**：基于最新 `python-fido2 2.3.0` 的 passkey/CTAP2.3 命令行管理工具（PIN、resident passkey、Authenticator Config 等）
- **`picokey-tui`**：中文终端 `curses` 全功能管理界面，覆盖设备概览、PIN/配置/重置、Passkey、OATH/TOTP/HOTP、EF_PHY/LED、备份/恢复/刷固件与离线工具/安全审计（仅当前 Linux 桌面终端；详见 [docs/TUI.md](docs/TUI.md)）
- **`picokey-gui`**：原生 Rust 桌面 GUI（eframe/egui，单二进制，目标机不依赖 Python/uv 运行时），提供仪表盘、设备信息、安全与配置、Passkey、OATH/TOTP/HOTP、EF_PHY/LED、备份/恢复/刷固件与离线工具/安全审计、操作日志、帮助等十个页面；默认构建（`hardware`）接线真实 FIDO HID / PC/SC 后端，详见 [docs/GUI.md](docs/GUI.md) 与 [docs/BUILD-NATIVE.md](docs/BUILD-NATIVE.md)
- **`picokey-phy`**：通过 CCID rescue applet 读写设备 `EF_PHY`，配置 LED 引脚/驱动、WS2812、按键确认超时
- **`picokey-oath`**：YKOATH / TOTP / HOTP 管理工具（添加、列出、生成验证码、删除、重命名、重置、access code）
- **`picokey-flash-extract`**：离线只读解析 RP2040 整片 Flash 备份 `.bin`，验证 PIN 后导出 Pico FIDO 8.2 的 resident passkey 与 OATH/TOTP/HOTP（支持 `--json`、`--output`、`--structure-only`）
- **`picokey-credential-import`**：跨 RP2040 设备迁移凭据：离线把旧设备备份/导出 JSON 中的 resident passkey 与 OATH/TOTP/HOTP 写入新设备自己的整片备份副本，生成 `patched.bin`/`patched.uf2` 后再恢复到同一块新设备
- **`picokey-pin-audit`**：离线只读 PIN 审计/演示工具：在自己的 RP2040 整片备份 `.bin` 上本地演示/审计 7 位纯数字 PIN 强度（**仅限自有/已授权备份**，不连接设备、不写回、不访问网络；输出的 PIN 属敏感信息，详见 [docs/PIN-AUDIT.md](docs/PIN-AUDIT.md)）
- **`scripts/setup-ccid.sh`**：把 `2e8a:10fe` 加入系统 `libccid`，让 PC/SC 识别 Pico Key 的 CCID 接口
- **`scripts/build-firmware.sh`**：从源码编译 Pico FIDO（默认 v8.2 / RP2040 `pico`）
- **`scripts/flash-firmware.sh`**：运行后按提示手动进入 BOOTSEL，自动检测到 `RPI-RP2` 后写入 UF2 固件
- **`picokey-flash-backup` / `picokey-flash-restore`**：运行后按提示手动进入 BOOTSEL，自动检测并继续，利用 PICOBOOT 导出/恢复整片 Flash（升级前备份凭据）；设备已在 BOOTSEL 时直接执行
- **`scripts/install-picotool.sh`**：安装 picotool（预编译或源码编译）
- **`.github/workflows/build-firmware.yml`**：GitHub Actions 自动跟随上游最新稳定 tag 编译固件并发布到 GitHub Releases
- **`.github/workflows/tests.yml`**：GitHub Actions 离线单元测试工作流（`push` / `pull_request` / `workflow_dispatch`，Python 3.11/3.12 + `uv` + `cryptography>=41`，不依赖真实备份或设备）
- **`.github/workflows/rust-ci.yml`**：Rust CI（Linux 上安装 PCSC/hidapi/libudev 后跑 `fmt` / `clippy` / `test --workspace` / release 构建；macOS/Windows 跑 `cargo check`）

## 快速开始

环境要求：Linux（银河麒麟 / Ubuntu 等），`uv`，以及系统 `pcscd` / `libccid` / `python3-pyscard`。

```bash
git clone https://github.com/xiaofami/picokey-mini-tools.git
cd picokey-mini-tools

# 安装 picokey（uv tool，同时自动安装 picokey-tui、picokey-flash-extract、picokey-credential-import）
# 与 picokey-phy / picokey-oath / 备份 / flash-firmware.sh 等脚本
./scripts/install.sh

# 让 PC/SC 识别 Pico Key 的 CCID / rescue 接口
sudo ./scripts/setup-ccid.sh

# 启动中文终端管理界面（需要交互式 TTY）
picokey-tui
picokey-tui --help

# 查看设备与 passkey 能力
picokey info
picokey config show

# 读取 EF_PHY，并应用 RP2040-Zero 板 LED/按键配置
picokey-phy read
picokey-phy preset zero

# 查看 TOTP/OATH 账户
picokey-oath list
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

# RP2040-Zero 预设：WS2812 / GPIO16 / GRB / 亮度 15 / 按键确认 30 秒
picokey-phy preset zero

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

## `picokey-oath` TOTP/OATH 管理

```bash
# 列出账户
picokey-oath list
picokey-oath info

# 添加 TOTP（Base32 secret，6 位 SHA1 默认）
picokey-oath add GitHub:alice JBSWY3DPEHPK3PXP

# 支持 otpauth:// URI
picokey-oath add --uri 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub'

# 添加 HOTP 并设置初始计数器
picokey-oath add MyVPN <BASE32_SECRET> --type hotp --counter 0

# 生成验证码（不指定账户则生成全部；HOTP 会自增计数器）
picokey-oath code GitHub:alice
picokey-oath code

# 删除 / 重命名 / 清空
picokey-oath delete GitHub:alice
picokey-oath rename GitHub:alice GitHub:bob
picokey-oath reset

# OATH access code 保护
picokey-oath set-code
picokey-oath clear-code
```

支持算法：`SHA1` / `SHA256` / `SHA512`，位数：6 / 8 位，支持 `--touch` 要求按键确认。
如果设备启用了 OATH access code，其他命令会自动提示输入（也可用环境变量 `PICOKEY_OATH_CODE` 提供）。
TOTP 默认周期为 30 秒，可用 `picokey-oath code --period N` 指定其他周期。

## 原生 Rust GUI（`picokey-gui`）

`picokey-gui` 是纯 Rust 桌面管理界面（eframe/egui），编译为单个可执行文件，目标机不需要 Python / uv 运行时：

```bash
# 系统依赖：Linux 上默认（hardware feature）构建需要；纯软件版可跳过
sudo apt-get install -y libpcsclite-dev pcscd libudev-dev libhidapi-dev

# 构建并安装到 ~/.cargo/bin（不安装 Python/uv）
./scripts/install-native.sh

picokey-gui          # 启动桌面 GUI（默认尝试连接真实设备）
picokey-gui --demo   # 强制演示模式（只用内存 fake）
picokey-gui --help   # 查看帮助（无桌面环境也可用）
```

- 六个导航分组、十个页面：仪表盘、设备信息、安全与配置、Passkey、OATH / TOTP / HOTP、EF_PHY / LED、备份 / 恢复 / 刷固件、离线工具 / 安全审计、操作日志、帮助 / 关于。
- PIN / secret / access code 只存在于内存中的隐藏输入；操作日志仅保存在内存环形缓存，写入前脱敏，不落盘。
- 默认构建启用 `hardware`：启动时接线真实 FIDO HID / PC/SC 后端，某项不可用时逐项回退并在仪表盘显示中文原因；`--no-default-features` 构建纯软件版，`--demo` 强制演示模式。
- 使用手册见 [docs/GUI.md](docs/GUI.md)，构建/镜像/离线 vendoring/常见错误见 [docs/BUILD-NATIVE.md](docs/BUILD-NATIVE.md)。

它与 `picokey-tui` 和现有 CLI 工具并存，不替代它们，也不调用 Python。

## 编译与刷写固件

```bash
# 编译（默认 Pico FIDO v8.2，RP2040 pico 板）
./scripts/build-firmware.sh

# 运行后按提示手动进入 BOOTSEL，自动检测后刷写
./scripts/flash-firmware.sh out/pico_fido_pico-8.2.uf2
```

详见 [docs/BUILD.md](docs/BUILD.md)。需要彻底清空旧数据时，可先刷 `universal_flash_nuke.uf2` 再刷 Pico FIDO。

### GitHub Actions 自动编译与发布

仓库包含 `.github/workflows/build-firmware.yml`：

- `fido_tag` 默认 `auto`：自动从上游 `polhenarejos/pico-fido` 解析最新稳定 tag（`vX.Y` 格式）
- 每周一自动检查并编译一次；上游出新稳定版本时，自动创建 GitHub Release：`firmware-vX.Y`，并把 UF2 上传到该 Release 的 Assets
- 如果对应 Release 已存在则跳过发布，只更新 Actions artifact（`pico-fido-firmware-<board>-<tag>`）
- 也支持在 Actions 页面手动触发，指定 `fido_tag`、`pico_board`（`pico` / `pico2`）、`pico_sdk_tag`、`vidpid`、`force_button_wait`
- 推送 `firmware-*` 标签时立即编译并发布到对应 tag 的 Release

### GitHub Actions 离线测试

仓库还包含 `.github/workflows/tests.yml`：

- 在 `push`、`pull_request` 以及 Actions 页面手动触发（`workflow_dispatch`）
- 使用 `ubuntu-latest` 矩阵运行 Python 3.11 与 3.12，通过 `uv run --no-project` 临时环境安装 `cryptography>=41` 并启用 `uv` 缓存
- 运行 `python -m unittest discover -s tests -v` 执行全部离线单元测试；测试不设置 `PICOKEY_FLASH_TEST_BIN`，因此真实备份相关用例自动跳过，不依赖真实备份、PIN 或设备
- 若本机存在 C 编译器（`cc`/`gcc`），测试会临时编译 `tools/picokey-pin-audit.c` 并运行纯合成 fixture 用例；找不到编译器或编译失败时相关用例自动跳过（skip）。7 位合成基准仅在设置 `PICOKEY_PIN_AUDIT_BENCH=1` 时执行，默认跳过

### GitHub Actions Rust CI

仓库还包含 `.github/workflows/rust-ci.yml`：

- 在 `push`、`pull_request` 与 Actions 页面手动触发（`workflow_dispatch`）时运行
- Linux（`ubuntu-latest`）先安装系统库 `libpcsclite-dev pcscd libudev-dev libhidapi-dev`，再执行 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 与 `cargo build --release -p app-gui`
- macOS 与 Windows 执行 `cargo check --workspace`
- 使用 crates.io 的 sparse 协议（`CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse`），不依赖本机 `.cargo/config.toml`，也不访问真实设备或真实备份

## 升级前备份：整片 Flash 导出/恢复

RP2040 无硬件读保护，可在 BOOTSEL 模式下用 `picotool` 直接导出整片 Flash，包含 PIN、resident passkey、OATH/OTP 和配置：

```bash
# 安装 picotool（预编译或源码编译）
./scripts/install-picotool.sh

# 备份：运行后按提示手动进入 BOOTSEL，程序自动检测并继续
# （拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开）
picokey-flash-backup
```

设备已在 BOOTSEL 模式时无需再次插拔，直接执行 `picokey-flash-backup` 即可。会生成 `.uf2`（可恢复镜像）、`.bin`（原始 Flash）和 `.sha256`。

恢复（整片写回，包含旧固件与凭据）：

```bash
# 先校验文件并确认 RESTORE，再按提示手动进入 BOOTSEL，自动检测后写入
picokey-flash-restore picokey-flash-YYYYmmdd-HHMMSS.uf2
```

设备已在 BOOTSEL 模式时直接写入；未进入时会先提示 `RESTORE` 确认，再提示手动进入并自动等待检测。

离线查看备份结构 / 提取凭据（`--structure-only` 不需要 PIN 且不输出 secret）：

```bash
# 只读查看 Flash、容器与 OATH 结构概要
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --structure-only

# 交互输入 PIN 后提取 resident passkey 与 OATH/TOTP/HOTP（输出含私钥/TOTP secret）
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin -o backup-credentials.txt
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --json
```

`--output` 会强制文件权限为 `0600`，不向 stdout 重复输出，并拒绝写入符号链接（不跟随、不覆盖链接目标）；`--pin-env VAR` 可从显式指定的环境变量读取 PIN（不自动读取默认变量）。备份与提取输出均为敏感数据，请勿公开分享。

> ⚠️ **离线备份 PIN 强度警示**：RP2040 没有 OTP/硬件密钥保护，PIN 仅用 SHA-256/HMAC/HKDF 校验（非慢 KDF），7 位纯数字 PIN 仅约 `23.25 bit` 熵；拿到 `.bin`/`.uf2` 或导出 JSON 即可离线无速率限制爆破，且旧备份不会因设备改 PIN 自动失效。同仓库 `picokey-pin-audit` 仅用于**自有/已授权备份**的本地离线审计与警示，详见 [docs/PIN-AUDIT.md](docs/PIN-AUDIT.md)。

### 跨设备迁移凭据（旧设备损坏后）

整片恢复只对**同一块板子**有效；如果需要把旧 RP2040 上的 resident passkey 与 OATH/TOTP/HOTP 迁移到另一块刷了相同 Pico FIDO 8.2.0 固件的新设备，请先给新设备设置 PIN 并做整片备份，再用 `picokey-credential-import` 修改**新设备自己的备份副本**，最后用 `picokey-flash-restore` 恢复回同一块新设备：

```bash
# 源为旧备份或先前导出的 JSON；目标为新设备自己的整片备份
picokey-credential-import --from-backup old.bin --target-backup target.bin \
  -o patched.bin --uf2 patched.uf2
picokey-flash-restore patched.uf2
```

不要直接把旧设备的 `.uf2` 刷到新板。完整前置条件、限制与恢复步骤见 [docs/CREDENTIAL-IMPORT.md](docs/CREDENTIAL-IMPORT.md)。

详见 [docs/BACKUP.md](docs/BACKUP.md)、[docs/FLASH-EXTRACT.md](docs/FLASH-EXTRACT.md) 与 [docs/CREDENTIAL-IMPORT.md](docs/CREDENTIAL-IMPORT.md)。

## 硬件参考

- RP2040-Zero 引脚/尺寸/产品图：[docs/RP2040-ZERO.md](docs/RP2040-ZERO.md)
- LED 与 EF_PHY 配置说明：[docs/LED.md](docs/LED.md)
- 整片 Flash 备份/恢复：[docs/BACKUP.md](docs/BACKUP.md)
- 离线解析 Flash 备份并提取凭据：[docs/FLASH-EXTRACT.md](docs/FLASH-EXTRACT.md)
- 跨设备迁移凭据（passkey / OATH）：[docs/CREDENTIAL-IMPORT.md](docs/CREDENTIAL-IMPORT.md)
- 离线 PIN 审计与备份 PIN 强度警示：[docs/PIN-AUDIT.md](docs/PIN-AUDIT.md)
- 终端管理界面（TUI，菜单/快捷键/安全说明/依赖排查）：[docs/TUI.md](docs/TUI.md)
- 原生桌面 GUI（`picokey-gui`，工作区/快捷键/权限/安全说明）：[docs/GUI.md](docs/GUI.md)
- 原生 GUI 构建与安装（Rust 工具链、国内源、离线 vendoring、系统库、feature 开关）：[docs/BUILD-NATIVE.md](docs/BUILD-NATIVE.md)

## 安全说明

- RP2040 缺少 RP2350 / ESP32-S3 的安全启动与 OTP 密钥保护，不适合防物理拆解的高安全场景。
- **离线备份的 PIN 保护不足**：RP2040 的 PIN 校验不是慢 KDF，7 位纯数字 PIN 约 `23.25 bit` 熵；整片备份 `.bin`/`.uf2` 或导出 JSON 一旦泄露，即可离线无速率限制地验证/爆破 PIN（且旧备份不会因设备改 PIN 自动失效）。请使用足够长且随机的非纯数字 PIN，并加密保管备份；`picokey-pin-audit` 仅限自有/已授权备份的本地离线审计与演示，详见 [docs/PIN-AUDIT.md](docs/PIN-AUDIT.md)。
- 刷机/清空会删除设备上的 passkey、PIN 和 OTP/OATH 数据，请先确认可重新注册或已备份。
- **`picokey-tui` 敏感输入与日志**：PIN、OATH access code/secret/URI/新 code 只在界面内隐藏输入或通过 stdin 管道传给子进程，离线提取/迁移/审计等会挂起 TUI 并由子脚本在终端中通过 `getpass` 隐藏输入 PIN/access code，不放入 argv/环境变量；交互式命令挂起 curses 把终端交给子脚本并在结束后恢复；日志仅保存在内存（最多 200 条），不写日志文件、不落盘，不记录 PIN、access code、secret、keydev、验证码或 PIN 审计输出。离线提取/迁移/审计仅限自有或已获授权的备份，详见 [docs/TUI.md](docs/TUI.md)。
- 本项目与 Pol Henarejos 的 Pico FIDO 上游项目无隶属关系；固件本身遵循其原始许可证（AGPL-3.0）。

## 参考

- Pico FIDO: <https://github.com/polhenarejos/pico-fido>
- PicoKeys 文档: <https://docs.picokeys.com>
- python-fido2: <https://github.com/Yubico/python-fido2>

## License

AGPL-3.0-or-later
