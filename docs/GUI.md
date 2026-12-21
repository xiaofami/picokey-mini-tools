# picokey-gui 原生桌面管理工具

`picokey-gui` 是 PicoKey 的**原生 Rust 桌面管理界面**：基于 `eframe` / `egui`，编译为单个可执行文件，不依赖 Python、uv 或任何 Python 运行时。界面按**十个页面、六个导航分组**组织，覆盖原先分散在 `picokey-tui`、`picokey`、`picokey-oath`、`picokey-phy`、`picokey-flash-*` 与备份脚本里的能力，并以中文优先的方式呈现。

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

## 界面布局与设计系统

- **左侧侧栏**：按分组排列的十个页面导航（见下表），整行可点，选中项有背景高亮与左侧强调条；下方显示全局快捷键提示与当前主题。
- **顶部栏**：面包屑（`分组 › 页面名`）+ 右侧全局动作（刷新当前页、切换主题）。
- **中间内容区**：当前页面内容，统一放在垂直滚动区中（长页面不会溢出）。
- **底部状态栏**：左侧最近一次操作的状态文字；右侧是后端连接徽章（`N / M`）与程序版本。
- **通知区**：仪表盘底部显示最近通知；所有通知同时进入内存日志。
- **中文优先**：启动时按候选列表选择系统中文字体，找不到时回退到 egui 默认字体。

**设计系统**（`theme.rs` / `widgets.rs`）：深色与浅色两套语义令牌（窗口/面板/侧栏背景、卡片背景与描边、正文/次要文字、品牌强调色、成功/警告/危险/信息色），统一间距（4/8/12/16/24）、圆角与字号层级。常用组件包括：

| 组件 | 用途 |
|---|---|
| 卡片（card） | 圆角 + 描边 + 内边距，承载分区内容 |
| 徽章（badge） | 中性 / 信息 / 成功 / 警告 / 危险五种语义色 |
| 指标卡（metric card） | 小标题 + 大数值 + 提示，用于仪表盘概览 |
| 键值表（kv grid） | 两列字段展示，键为次要色 |
| 可复制值 | 值 + 复制按钮（仅 VID:PID 与 AAGUID） |
| 危险区（danger card） | 红色描边的不可撤销操作区 |
| 空状态 / 工具条 / 页头 | 统一的空列表占位、操作区与标题 |

主题默认深色，按 `t` 或点击顶栏按钮切换为浅色；两套主题都使用同一组语义令牌，页面自身的颜色一律取自当前主题。

## 导航分组

| 分组 | 页面 |
|---|---|
| 概览 | 仪表盘 |
| 设备 | 设备信息、安全与配置 |
| 凭据 | Passkey、OATH / TOTP / HOTP |
| 硬件与备份 | EF_PHY / LED、备份 / 恢复 / 刷固件 |
| 工具 | 离线工具 / 安全审计、操作日志 |
| 帮助 | 帮助 / 关于 |

## 十个页面

### 仪表盘

概览指标卡（设备连接、PIN 状态、OATH 账户、resident 凭据）、快捷入口按钮（设备信息 / 安全与配置 / Passkey / OATH / 备份）、五类探测结果与设备后端接线表。

探测结果每类独立隔离（一项失败只显示中文原因，不影响其他项）：

| 项目 | 内容 |
|---|---|
| FIDO 设备 | 设备是否存在、PIN 状态、剩余重试次数等摘要 |
| PC/SC | 读卡器 / `pcscd` 是否可用 |
| 脚本与工具 | 外部工具与离线能力的可用性 |
| PIN 审计后端 | 离线 PIN 审计后端与哈希后端 |
| OATH 摘要 | OATH 应用版本、卡名、access code 保护、读卡器 |

按 `r` 或点击“刷新（r）”重新生成探测结果。探测源通过 `ProbeSource` 注入，测试可注入固定结果；默认入口与 `--demo` 都使用基于后端接线结果的探测源（不发送 APDU/HID 命令），因此每项显示“正常 + 详情”或“不可用 + 中文原因”，而不是崩溃。

**设备后端**表显示启动时各真实后端的接线结果：

| 后端 | 真实后端 | 回退时 |
|---|---|---|
| CTAP/HID | FIDO HID 设备（`HidTransport`） | 内存 `FakeDevice` + 中文原因 |
| OATH/PCSC | OATH applet（`PcscCard`） | 内存 `FakeCard` + 中文原因 |
| EF_PHY/PCSC | rescue CCID applet（`RescueCcidBackend`） | 内存 `FakePhyBackend` + 中文原因 |
| picotool | 本机 `picotool` 进程（运行期检测） | 演示模式下为演示实现；硬件构建始终启用本机进程后端 |

底部状态栏显示“后端：N / M 项已连接”，或在 `--demo` 时由各后端的中文原因体现演示模式。

### 设备信息

只读展示 `picokey info` 的全部可读字段，**不显示 PIN、PIN token、私钥、OATH secret 或任何密钥材料**。

- 工具条：刷新、复制 VID:PID、复制 AAGUID、状态徽章（未加载 / 已就绪 / 读取失败）。
- 六组可折叠分区（默认展开，折叠状态保存在内存中）：

| 分区 | 字段 |
|---|---|
| 设备 | 产品名、路径、VID:PID、传输方式（transports） |
| 固件与协议 | 固件版本、支持版本、扩展、attestation 格式、认证、UV modality、pinUvAuthProtocols |
| PIN 与策略 | PIN 已设置、剩余重试（含 power-cycle 锁定状态）、最小/最大 PIN 长度、forcePINChange、复杂度策略、复杂度策略 URL |
| 能力与限制 | maxMsgSize、maxCredsInList、maxCredIdLength、large blob 最大值、maxCredBlobLength、剩余 resident 槽位、authenticator config 子命令（带中文名称）、vendor prototype config 子命令 |
| 选项 | 全部 `options`（按名称排序） |
| 算法 | 每个算法的 `alg`、名称与 key type |

缺失字段统一显示“未提供”。进入页面首帧自动读取一次，之后用“刷新”重新读取。

### 安全与配置

一页内的三个子页签：

- **PIN 管理**：状态卡（PIN 已设置/未设置、剩余重试、power-cycle 锁定警告、最小/最大长度、是否强制修改、复杂度策略）+ 首次**设置 PIN**（两次隐藏输入，长度校验）+ **修改 PIN**（当前 PIN + 新 PIN + 确认）。PIN 只存在于内存中的隐藏输入，操作完成后清零。
- **策略配置**：`picokey config show` 的全量只读表（14 个策略选项按 CLI 顺序 + `minPINLength`、`maxPINLength`、`forcePINChange`、`pinComplexityPolicy`、`pinComplexityPolicyURL`、`authenticatorConfigCommands`），下方是“可修改项（需要 PIN）”：最小 PIN 长度、下次强制修改 PIN、启用复杂度策略、写入配置，以及 `alwaysUv` 的开启/关闭切换。
- **危险操作**：独立红色危险区。**重置设备**会清空全部 passkey、PIN 与配置，不可撤销；需输入 `RESET` 强确认并在设备上触摸。

### Passkey

- 输入 PIN（隐藏），可选 RP 过滤后点击“加载”读取 resident passkey。
- **树形视图（默认）**：`RP（rp_id / 名称）→ 各凭据`，每个 RP 节点可折叠；也可切换为紧凑**表格视图**。两种视图都显示 RP、用户名、凭据 ID 前缀、credProtect、large-blob key 是否存在、third-party payment 等元数据，**不显示私钥或密钥材料**。
- **库存摘要**：加载时先读取 `credentialMetadata`，显示“已存 X / 还可存 Y”；读取失败不影响枚举，只显示“库存未知”。
- **枚举错误**：某个 RP 读取失败时在该 RP 分组上显示警告徽章，不会静默丢弃。
- **导出**：把当前列表导出为 JSON 或 CSV 到指定路径（只含非敏感元数据白名单；文件已存在时先确认覆盖；输出文件强制 `0600` 并拒绝符号链接）。
- “删除…”会发起 `DELETE` 强确认，并要求再次输入 PIN；删除不可撤销。

### OATH / TOTP / HOTP

- 顶部 **OATH 摘要卡**：版本、设备名、读卡器、access code 保护状态、算法、账户数。
- “连接 / 刷新”选择 OATH applet 并加载账户；设备启用 access code 时需先输入 access code 解锁（隐藏输入，验证成功后立即清除）。
- 账户表格显示账户名、TOTP/HOTP 类型、算法与**验证码列**；点击选中账户。
- “生成验证码”对选中账户生成验证码：
  - **TOTP**：显示倒计时进度条，跨时间步自动刷新（周期可设 1–3600 秒）。
  - **HOTP**：**只手动生成**，每次生成推进设备上的计数器；界面提供“推进 HOTP 计数器”按钮。
- “生成全部”：为全部账户批量生成验证码。**只计算 TOTP**；HOTP 不会自动推进（避免误耗一次性计数器），只提示逐个手动生成。
- “新增账户”：名称、secret（Base32 或十六进制，隐藏输入）、TOTP/HOTP、算法（SHA1/SHA256/SHA512）、位数（6/8）、HOTP 初始计数器、**需要触摸（touch）** 复选框，或直接粘贴 `otpauth://` URI。
- “重命名”：旧名 → 新名。
- “删除…”：`DELETE` 强确认。
- **access code 管理**：设置新 access code（隐藏输入，可选算法）或清除；“清空 OATH 数据…”需输入 `RESET` 强确认。

验证码只显示在屏幕上，不写入状态文字或日志。

### EF_PHY / LED

- “读取 EF_PHY”：解析并显示当前全部 TLV 字段（字段名、十六进制值、说明）。
- “修改字段”：可编辑 **LED 驱动（led_driver）**、**色彩顺序（led_order）**、LED 亮度、LED GPIO、按键超时；下拉框中的“不修改”表示保持设备原值（色彩顺序只有在设置 LED 驱动时才生效）。
- 支持 `dry-run`（仅预览）与写入后重启；写入流程为读-改-写并回读校验。
- “应用 RP2040-Zero 预设”写入 WS2812 / GPIO 16 / 亮度等预设。
- “重启设备”与“进入 BOOTSEL…”：后者需输入 `BOOTSEL` 强确认。
- 写入时如设备启用按键确认，需要在设备上按 BOOTSEL/BOOT 键。

### 备份 / 恢复 / 刷固件

三种模式：**导出备份**、**恢复备份**、**刷写固件**。

1. 选择模式并填写路径（备份输出路径 / 备份镜像 `.bin` / 固件 `.uf2`）。
2. 界面显示四步**步骤条**（确认 → 等待 BOOTSEL → 执行 → 完成）与 BOOTSEL 提示：**拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开**；向导会自动等待设备出现。
3. 发起动作后必须输入对应的强确认文本：`BACKUP` / `RESTORE` / `FLASH`。
4. 长操作在后台线程执行，界面显示进度与阶段（等待 BOOTSEL / 执行中 / 完成 / 失败），不阻塞 UI。
5. 导出成功会显示镜像大小与 `.bin` / `.uf2` / `.sha256` 的路径及 SHA-256 摘要。

备份完成后设备通常仍停在 BOOTSEL，页面提供 **“重启设备（退出 BOOTSEL）”** 按钮：只在真实后端、备份完成且不忙时可用；演示后端下禁用。恢复/刷机使用 `picotool load -x`，会自动重启。

> 演示后端（`--demo` 或 `--no-default-features` 构建）下这些会写真实文件的操作被禁用，界面会明确提示；默认硬件构建下可使用真实 `picotool`。

### 离线工具 / 安全审计

完全离线、只操作你指定的备份文件，四个功能块以卡片/折叠分组呈现：

- **结构查看**：输入备份 `.bin` 路径（可选 UID 覆盖，十六进制），无需 PIN；显示设备 UID、`serial_hash`、EF_PIN、EF_KEY_DEV、Flash 记录、容器数量与链表错误。
- **PIN 校验与提取**：输入 PIN（隐藏）后提取凭据**元数据**；界面只显示 resident / OATH 的元数据行，**secret、私钥与 hmac-secret 不会进入界面或日志**。
- **跨设备迁移**：源 JSON（`picokey-flash-extract/1`）+ 目标设备备份 + 目标 PIN（+ 可选 OATH access code）+ 输出目录，生成 `patched` 备份文件；仅用于恢复到制作目标备份的**同一块新设备**。
- **PIN 审计**：仅限自有或已获授权的备份。可设起点、终点与线程数（1–256），需 `AUDIT` 强确认；后台运行并显示进度，找到的候选 PIN 默认掩码显示，可手动切换显示/隐藏。

离线操作不需要连接设备，也不需要 Python。提取结果的完整 JSON 文档导出（含私钥/secret）是刻意的非目标，详见下文。

### 操作日志

- 固定容量的**内存环形缓存**（日志 500 条、通知 100 条），退出即丢失，不写任何日志文件。
- PIN、secret、keydev、验证码、access code、审计结果等在写入前统一脱敏。
- **过滤**：级别下拉（全部 / 信息 / 成功 / 警告 / 错误）+ 关键词输入，可一键清除；标题显示“显示 N / 总数”与各等级计数；列表可跟随最新条目。
- 过滤状态只保存在 egui 的临时内存中，不落盘。

### 帮助 / 关于

显示版本、构建类型、平台、界面技术栈、全局快捷键、十个页面说明与安全须知（不回显任何 secret），全部以分组卡片呈现。

## 快捷键

| 场景 | 按键 | 作用 |
|---|---|---|
| 全局 | `r` | 刷新当前页：仪表盘重新探测；设备信息重新读取设备；其它页面提示使用页内刷新按钮 |
| 全局 | `t` | 切换深色 / 浅色主题 |
| 全局 | `q` | 退出（弹出确认对话框） |
| 侧栏 | 鼠标点击 | 切换页面 |
| 强确认弹窗 | 输入指定文本后点击“确认执行” | 执行危险操作 |
| 任意密码框 | “显示 / 隐藏”按钮 | 切换明文显示 |

> 输入框获得键盘焦点时，全局快捷键不会触发，避免误操作。

## 与 CLI 能力对照

| CLI | GUI 页面 | 覆盖情况 |
|---|---|---|
| `picokey info` | 设备信息 | 全部可读字段（版本/扩展/PIN 策略/能力/options/算法/config 子命令） |
| `picokey pin retries` | 设备信息、PIN 管理 | PIN 剩余重试 + power-cycle 状态；**UV 重试次数不可读**（见下） |
| `picokey pin set` / `pin change` | PIN 管理 | 支持，长度按 min–max 校验 |
| `picokey creds list [--json]` | Passkey | 列表/树形/库存；JSON 导出只含非敏感元数据白名单 |
| `picokey creds delete` | Passkey | `DELETE` 强确认 + PIN |
| `picokey config show` | 策略配置 | 14 个选项 + 长度/force/复杂度/URL/config 子命令全量只读 |
| `picokey config always-uv` / `min-pin-length` | 策略配置 | 支持（写入需要 PIN） |
| `picokey reset` | 危险操作 | `RESET` 强确认 + 设备触摸 |
| `picokey-oath info/list/add/code/delete/rename/reset/set-code/clear-code` | OATH | 全部覆盖；`touch` 可在新增时设置；“生成全部”只算 TOTP（见下） |
| `picokey-phy read/set/preset/reboot` | EF_PHY / LED | 支持，可编辑 led_driver / led_order |
| 备份脚本（`picokey-flash-backup/restore`、`flash-firmware.sh`） | 备份 / 恢复 / 刷固件 | 通过 `picotool` 的备份/恢复/刷机向导 |
| 离线工具（`picokey-flash-extract`、`picokey-credential-import`、`picokey-pin-audit`） | 离线工具 / 安全审计 | 结构/提取/迁移/审计；完整 JSON 导出为非目标（见下） |

### 已知差异与非目标

- **UV 剩余重试次数**：`picokey pin retries` 会尝试读取 `getUVRetries`，但 `core-ctap` 的 `Device::pin_retries` 只返回 PIN 重试次数与 power-cycle 状态，没有 UV 重试的 API。GUI 因此只显示“PIN 重试次数”，不显示 UV 重试。
- **HOTP 批量生成**：CLI 的 `picokey-oath code`（不带账户名）会为全部账户生成并**推进** HOTP 计数器；GUI 的“生成全部”刻意只计算 TOTP，HOTP 必须选中账户手动生成，避免误耗一次性计数器。
- **离线完整 JSON 导出**：CLI 的 `-o` 可导出含私钥/secret 的完整提取文档；GUI 离线视图刻意只保留元数据，完整文档导出需要单独的强确认与安全导出设计，留待后续。GUI 的 Passkey JSON/CSV 导出也仅限非敏感元数据白名单。
- **真实设备交互**：无法在 CI 中验证，只做内存 fake 测试与手工冒烟（见下）。

## 测试与 CI / 无设备限制

全部自动化测试都不需要真实设备或显示器：

- `cargo test -p app-gui`：单元测试 + 集成测试（工作区状态机、主题、安全），以及 `tests/ui_smoke.rs` 的 **headless UI 烟测**：用 `egui::Context` 的纯 CPU 渲染，在 `WorkspaceDeps::demo()`（内存 fake）上把各页面渲染一帧并断言不 panic；每次渲染后清空 `textures_delta`（epaint 的 Drop 断言要求）。仪表盘页面的完整渲染在 `app.rs` 内部 headless 测试中覆盖，集成烟测渲染其主体组件。
- `cargo test --workspace`：全部 crate 的回归。
- `cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`：静态检查。
- 无系统库的机器（或 CI 的 macOS/Windows runner）用 `--no-default-features` 构建纯软件版。

**手工冒烟**（有设备 + 显示器时）：插入真机后对照 `picokey info` 检查设备信息页、对照 `config show` 检查策略配置、修改 PIN、加载 Passkey、生成 OATH 验证码、读取 EF_PHY、切换主题、缩放窗口。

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
- **强确认**：重置、删除、BOOTSEL、备份、恢复、刷机、审计、Passkey 导出覆盖分别要求输入 `RESET` / `DELETE` / `BOOTSEL` / `BACKUP` / `RESTORE` / `FLASH` / `AUDIT` / `EXPORT`。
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
- 备份完成后可用页面上的“重启设备（退出 BOOTSEL）”按钮让设备回到正常运行模式。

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
| 备份后设备不再响应 | 点击备份页的“重启设备（退出 BOOTSEL）” |
| 界面渲染异常 | 更新显卡驱动；可尝试切换 X11/Wayland 会话 |
| `cargo` 构建失败 | 参见 [BUILD-NATIVE.md](BUILD-NATIVE.md) 的常见错误 |
