# picokey-gui 原生桌面管理工具

`picokey-gui` 是 PicoKey 的**原生 Rust 桌面管理界面**：基于 `eframe` / `egui`，编译为单个可执行文件，不依赖 Python、uv 或任何 Python 运行时。界面按九个工作区组织，对应原先分散在 `picokey-tui`、`picokey`、`picokey-oath`、`picokey-phy` 与备份脚本里的能力，并以中文优先的方式呈现。

> **设备后端**：默认构建（`hardware` feature）会在启动时尝试连接真实 FIDO HID 与 PC/SC 设备。每个后端独立尝试，未检测到的后端会回退到内存演示数据，并在仪表盘显示中文原因（例如“未检测到 FIDO 设备”“未发现 PC/SC 读卡器”），不会因为某一项缺失而崩溃。使用 `--demo` 可强制全部使用内存演示后端；`--no-default-features` 构建则是纯软件版。详见 [BUILD-NATIVE.md](BUILD-NATIVE.md)。

## 启动

先按 [BUILD-NATIVE.md](BUILD-NATIVE.md) 构建并安装（`scripts/install-native.sh` 或 `cargo install --path crates/app-gui`），然后：

```bash
picokey-gui              # 启动桌面 GUI（默认尝试连接真实设备）
picokey-gui --demo       # 强制演示模式：只用内存 fake，不访问真实设备
picokey-gui --help       # 查看帮助，不启动 GUI
picokey-gui --version    # 查看版本
```

- `--help` / `--version` 不要求显示器，可在无桌面环境（如 SSH）中使用。
- 默认启动会尝试连接真实 FIDO HID / PC/SC 设备；某个后端不可用时只回退该项，并在仪表盘给出中文原因。
- `--demo` 强制全部使用内存演示后端（不读设备、不写真实备份）。
- 正常启动需要可用的桌面会话（Linux X11/Wayland、macOS 或 Windows）。
- 窗口默认 1200×760，最小 960×640；窄窗口会自动收窄侧栏。

## 界面布局

- **左侧侧栏**：9 个工作区的导航，点击即可切换；下方显示全局快捷键与当前主题。
- **中间内容区**：当前工作区的表单、表格、进度条与结果。
- **底部状态栏**：最近一次操作的状态文字。
- **通知区**：仪表盘底部显示最近通知；所有通知同时进入内存日志。
- **主题**：默认深色，可按 `t` 或点击左下角按钮切换为浅色。
- **中文优先**：启动时按候选列表选择系统中文字体，找不到时回退到 egui 默认字体。

## 九个工作区

### 仪表盘

显示五类探测结果，每类独立隔离（一项失败只显示中文原因，不影响其他项）：

| 项目 | 内容 |
|---|---|
| FIDO 设备 | 设备是否存在、PIN 状态、剩余重试次数等摘要 |
| PC/SC | 读卡器 / `pcscd` 是否可用 |
| 脚本与工具 | 外部工具与离线能力的可用性 |
| PIN 审计后端 | 离线 PIN 审计后端与哈希后端 |
| OATH 摘要 | OATH 应用版本、access code 保护、账户数 |

按 `r` 或点击“刷新（r）”重新生成探测结果。探测源通过 `ProbeSource` 注入，测试可注入固定结果；默认入口与 `--demo` 都使用基于后端接线结果的探测源（不发送 APDU/HID 命令），因此每项显示“正常 + 详情”或“不可用 + 中文原因”，而不是崩溃。

下方还有一张**设备后端**表，显示启动时各真实后端的接线结果：

| 后端 | 真实后端 | 回退时 |
|---|---|---|
| CTAP/HID | FIDO HID 设备（`HidTransport`） | 内存 `FakeDevice` + 中文原因 |
| OATH/PCSC | OATH applet（`PcscCard`） | 内存 `FakeCard` + 中文原因 |
| EF_PHY/PCSC | rescue CCID applet（`RescueCcidBackend`） | 内存 `FakePhyBackend` + 中文原因 |
| picotool | 本机 `picotool` 进程（运行期检测） | 演示模式下为演示实现；硬件构建始终启用本机进程后端 |

侧栏会显示“硬件后端：N / M 项已连接”，或在 `--demo` 时显示“演示后端：不连接真实设备”。

### PIN / 配置 / 重置

- 刷新设备信息：产品名、版本、PIN 状态、剩余重试次数、最大 PIN 长度等。
- 首次**设置 PIN**：两次隐藏输入新 PIN（4–63 位），不一致会拒绝。
- **修改 PIN**：当前 PIN + 新 PIN + 确认新 PIN。
- **设备配置**：最小 PIN 长度（4–63）、下次强制修改 PIN、启用复杂度策略；支持写入配置与切换 `alwaysUv`。
- **重置设备**：危险操作，需输入 `RESET` 强确认，并在设备上触摸确认；会清空 passkey、PIN 与配置。

PIN 只存在于内存中的隐藏输入，操作完成后立即清零。

### Passkey

- 输入 PIN（隐藏），可选 RP 过滤后点击“加载”读取 resident passkey。
- 表格显示 RP、用户名、凭据 ID 前缀、credProtect 等元数据；**不显示私钥或密钥材料**。
- “删除…”会发起 `DELETE` 强确认，并要求再次输入 PIN；删除不可撤销。

### OATH / TOTP / HOTP

- “连接 / 刷新”选择 OATH applet 并加载账户；设备启用 access code 时需先输入 access code 解锁（隐藏输入，验证成功后立即清除）。
- 账户表格显示账户名、TOTP/HOTP 类型与算法；点击选中账户。
- “生成验证码”对选中账户生成验证码：
  - **TOTP**：显示倒计时进度条，跨时间步自动刷新（周期可设 1–3600 秒）。
  - **HOTP**：**只手动生成**，每次生成推进设备上的计数器；界面提供“推进 HOTP 计数器”按钮。
- “新增账户”：名称、secret（Base32 或十六进制，隐藏输入）、TOTP/HOTP、算法（SHA1/SHA256/SHA512）、位数（6/8）、HOTP 初始计数器，或直接粘贴 `otpauth://` URI。
- “重命名”：旧名 → 新名。
- “删除…”：`DELETE` 强确认。
- **access code 管理**：设置新 access code（隐藏输入，可选算法）或清除；“清空 OATH 数据…”需输入 `RESET` 强确认。

验证码只显示在屏幕上，不写入日志。

### EF_PHY / LED

- “读取 EF_PHY”：解析并显示当前 TLV 字段（字段名、十六进制值、说明）。
- “修改字段”：可编辑 LED 亮度、LED GPIO、按键超时，支持 `dry-run`（仅预览）与写入后重启。
- “应用修改”执行读-改-写并回读校验；“应用 RP2040-Zero 预设”写入 WS2812 / GPIO 16 / 亮度等预设。
- “重启设备”与“进入 BOOTSEL…”：后者需输入 `BOOTSEL` 强确认。
- 写入时如设备启用按键确认，需要在设备上按 BOOTSEL/BOOT 键。

### 备份 / 恢复 / 刷固件

三种模式：**导出备份**、**恢复备份**、**刷写固件**。

1. 选择模式并填写路径（备份输出路径 / 备份镜像 `.bin` / 固件 `.uf2`）。
2. 界面显示 BOOTSEL 步骤：**拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开**；向导会自动等待设备出现。
3. 发起动作后必须输入对应的强确认文本：`BACKUP` / `RESTORE` / `FLASH`。
4. 长操作在后台线程执行，界面显示进度与阶段（等待 BOOTSEL / 执行中 / 完成 / 失败），不阻塞 UI。
5. 导出成功会显示镜像大小与 `.bin` / `.uf2` / `.sha256` 的路径及 SHA-256 摘要。

> 演示后端（`--demo` 或 `--no-default-features` 构建）下这些会写真实文件的操作被禁用，界面会明确提示；默认硬件构建下可使用真实 `picotool`。

### 离线工具 / 安全审计

完全离线、只操作你指定的备份文件：

- **结构查看**：输入备份 `.bin` 路径（可选 UID 覆盖，十六进制），无需 PIN；显示设备 UID、`serial_hash`、EF_PIN、EF_KEY_DEV、Flash 记录、容器数量与链表错误。
- **PIN 校验与提取**：输入 PIN（隐藏）后提取凭据**元数据**；界面只显示 resident / OATH 的元数据行，**secret、私钥与 hmac-secret 不会进入界面或日志**。
- **跨设备迁移**：源 JSON（`picokey-flash-extract/1`）+ 目标设备备份 + 目标 PIN（+ 可选 OATH access code）+ 输出目录，生成 `patched` 备份文件；仅用于恢复到制作目标备份的**同一块新设备**。
- **PIN 审计**：仅限自有或已获授权的备份。可设起点、终点与线程数（1–256），需 `AUDIT` 强确认；后台运行并显示进度，找到的候选 PIN 默认掩码显示，可手动切换显示/隐藏。

离线操作不需要连接设备，也不需要 Python。

### 操作日志

- 固定容量的**内存环形缓存**（日志 500 条、通知 100 条），退出即丢失，不写任何日志文件。
- PIN、secret、keydev、验证码、access code、审计结果等在写入前统一脱敏。
- 页面按级别统计并滚动显示，支持跟随最新条目。

### 帮助 / 关于

显示版本、全局快捷键、九个工作区说明与安全须知（不回显任何 secret）。

## 快捷键

| 场景 | 按键 | 作用 |
|---|---|---|
| 全局 | `r` | 刷新仪表盘探测 |
| 全局 | `t` | 切换深色 / 浅色主题 |
| 全局 | `q` | 退出（弹出确认对话框） |
| 侧栏 | 鼠标点击 | 切换工作区 |
| 强确认弹窗 | 输入指定文本后点击“确认执行” | 执行危险操作 |
| 任意密码框 | “显示 / 隐藏”按钮 | 切换明文显示 |

> 输入框获得键盘焦点时，全局快捷键不会触发，避免误操作。

## 权限与系统配置

GUI 本身以当前用户运行，不要求 root。启用真实后端时需要：

- **hidraw（CTAP2 HID）**：对 `2e8a:10fe` 的 hidraw 节点有读写权限。示例 udev 规则（按需调整）：

  ```bash
  echo 'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="2e8a", ATTRS{idProduct}=="10fe", TAG+="uaccess"' \
    | sudo tee /etc/udev/rules.d/60-picokey.rules
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```

  也可以把用户加入 `plugdev` 组后重新登录。
- **PC/SC（OATH、EF_PHY rescue）**：安装 `pcscd` / `libccid`，运行 `sudo ./scripts/setup-ccid.sh` 把 `2e8a:10fe` 加入 libccid，并确认 `pcscd` 正在运行。
- **BOOTSEL**：设备以 `RPI-RP2` 大容量存储盘出现，通常无需额外驱动；备份/恢复/刷机需要系统已安装 `picotool`。
- macOS / Windows 使用系统自带的 IOKit / WinUSB / WinSCard，不需要上述 apt 包。

## 安全模型

- **PIN / secret / access code 只在内存**：由 `SecretInput` 持有（`zeroize`，Drop 或覆盖时清零），默认密码框显示，可临时切换明文；`Debug` 输出永远为“已隐藏”。
- **不落盘、不进日志**：敏感输入不会写入配置文件、日志、通知或命令行参数。
- **强确认**：重置、删除、BOOTSEL、备份、恢复、刷机、审计分别要求输入 `RESET` / `DELETE` / `BOOTSEL` / `BACKUP` / `RESTORE` / `FLASH` / `AUDIT`。
- **安全输出**：备份、提取与迁移的输出文件由 core 层强制 `0600`，并拒绝符号链接。
- **日志仅内存**：环形缓存，写前脱敏，退出即丢失。
- **验证码与审计结果是敏感信息**：不要截图、上传或粘贴到聊天工具。
- **备份 PIN 强度**：RP2040 的 PIN 校验不是慢 KDF，整片备份一旦泄露可离线高速验证；请使用足够长且随机的非纯数字 PIN，并加密保管备份，详见 [PIN-AUDIT.md](PIN-AUDIT.md)。
- **硬件限制**：RP2040 缺少安全启动与 OTP 密钥保护，不适合防物理拆解的高安全场景。

## BOOTSEL 流程

备份、恢复、刷固件、进入 BOOTSEL 都使用同一套手动流程：

1. 拔下设备。
2. 按住 BOOTSEL / BOOT 键。
3. 插上 USB。
4. 出现 `RPI-RP2` 盘后松开按键。
5. GUI 自动检测设备并继续；若设备已在 BOOTSEL 模式，则直接继续。

- 备份包含 PIN、passkey、OATH 等敏感数据，请妥善保管。
- 恢复会整片覆盖固件、PIN、passkey 与 OATH 数据，请先确认已备份。
- 刷固件会替换固件并可能清空/影响设备数据，强烈建议先做整片备份。

## 与 TUI / Python 工具的关系

- **并存而非替代**：`picokey-tui`（终端界面）与各 CLI 脚本继续可用，详见 [TUI.md](TUI.md)。
- **不调用 Python**：GUI 的设备协议、离线解析、提取、迁移与审计均由 Rust core crate 实现；唯一的可选外部二进制是 `picotool`（BOOTSEL 备份/恢复/刷机）。
- **数据格式一致**：读写现有 `.bin` / `.uf2` / `.sha256` 备份与 `picokey-flash-extract/1` JSON schema，保持与 Python 工具兼容的语义。
- **迁移建议**：默认构建已接线真实设备后端，可直接在 GUI 中操作；如果某个后端不可用，仪表盘会给出原因，也可以继续使用 TUI/CLI。离线解析与审计不依赖设备，可直接用 GUI 的离线工作区。

## 故障排查

| 现象 | 处理 |
|---|---|
| 启动报错或无窗口 | 确认在桌面会话中运行；无显示器时改用 `--help` / `--version` |
| 中文显示为方块 | 安装中文字体（如 Noto Sans CJK）后重启应用 |
| 未检测到 FIDO 设备 | 检查 USB 线、设备是否插好、hidraw udev 权限 |
| PC/SC 不可用 | 确认 `pcscd` 正在运行、已安装 `libccid`，并执行过 `scripts/setup-ccid.sh` |
| BOOTSEL 等待超时 | 重新按 BOOTSEL 流程插拔；确认出现 `RPI-RP2` 盘 |
| 备份/恢复失败 | 确认已安装 `picotool` 且在 `PATH` 中，磁盘有足够空间 |
| 界面渲染异常 | 更新显卡驱动；可尝试切换 X11/Wayland 会话 |
| `cargo` 构建失败 | 参见 [BUILD-NATIVE.md](BUILD-NATIVE.md) 的常见错误 |
