# picokey-gui 原生桌面管理工具

`picokey-gui` 是 PicoKey 的**原生 Rust 桌面管理界面**：基于 `eframe` / `egui`（glow/OpenGL 渲染），编译为单个可执行文件，不依赖 Python、uv 或任何 Python 运行时。界面按**六组导航、十个页面**组织，覆盖原先分散在 `picokey-tui`、`picokey`、`picokey-oath`、`picokey-phy`、`picokey-flash-*` 与备份脚本里的能力，并以中文优先的方式呈现。

> **设备后端**：默认构建（`hardware` feature）会在启动时尝试连接真实 FIDO HID 与 PC/SC 设备。每个后端独立尝试，未检测到的后端会回退到内存演示数据，并在仪表盘显示中文原因（例如“未检测到 FIDO 设备”“未发现 PC/SC 读卡器”），不会因为某一项缺失而崩溃。使用 `--demo` 可强制全部使用内存演示后端；`--no-default-features` 构建则是纯软件版。详见 [BUILD-NATIVE.md](BUILD-NATIVE.md)。

## 启动

先按 [BUILD-NATIVE.md](BUILD-NATIVE.md) 构建并安装（`scripts/install-native.sh` 或 `cargo install --path crates/app-gui`），然后：

```bash
picokey-gui                    # 启动桌面 GUI（默认尝试连接真实设备）
picokey-gui --demo             # 强制演示模式：只用内存 fake，不访问真实设备
picokey-gui --help             # 查看帮助，不启动 GUI
picokey-gui --version          # 查看版本
```

- `--help` / `--version` 不要求显示器，可在无桌面环境（如 SSH）中使用。
- 默认启动会尝试连接真实 FIDO HID / PC/SC 设备；某个后端不可用时只回退该项，并在仪表盘给出中文原因。
- `--demo` 强制全部使用内存演示后端（不读设备、不写真实备份）。
- `--no-default-features` 构建不编译真实设备后端，启动时等价于演示模式。
- 正常启动需要可用的桌面会话（Linux X11/Wayland、macOS 或 Windows）。
- 窗口默认 1200×760，最小 960×640；窗口宽度小于 1100 时进入紧凑模式（侧栏收窄、隐藏部分说明文字）。

## 界面布局与设计系统

### 窗口框架

- **左侧侧栏**（宽 240；紧凑模式 180）：品牌头（图标 + “PicoKey GUI / 原生 Rust 管理工具”）、环境徽章（硬件后端计数或“演示后端”）、六组导航，底部固定显示后端徽章、`r 刷新 · t 主题 · q 退出` 提示、主题按钮与“敏感值不写入日志”。
- **顶部栏**（高 44）：面包屑（当前页图标 + `分组名 › 页面名`；紧凑模式隐藏分组名）与右侧两个图标按钮（刷新当前页 `r`、切换主题 `t`）。
- **中间内容区**：当前页面，统一放在垂直滚动区中；页面左右内边距 24（紧凑 16），底部额外留白。
- **底部状态栏**（高 26，三段）：左侧最近一次操作的状态文字；中间上下文提示（窄窗口隐藏）；右侧后端徽章（`后端 N / M`）+ 版本 `v0.1.0` + 主题名。
- **Toast（右下角浮层）**：显示最新通知，4 秒后自动消失，hover 暂停，可手动关闭；所有通知同时进入内存日志。

### 主题与颜色语义

默认**深色**主题，按 `t`、点击顶栏太阳/月亮按钮或侧栏主题按钮切换为**浅色**。两套主题共用同一组语义令牌（`theme::DesignTokens`），页面自身不写死颜色。

| Token | 用途 | 深色 | 浅色 |
|---|---|---|---|
| `surface-0` | 窗口底 / 内容区底 | `#0B0D12` | `#F2F4F7` |
| `surface-1` | 侧栏、顶栏、状态栏、表头、工具条 | `#11141B` | `#FAFBFC` |
| `surface-2` | 卡片、表格行底、模态内面板 | `#171B24` | `#FFFFFF` |
| `surface-3` | 输入框、下拉菜单、悬浮层、分段控件槽 | `#1E2430` | `#FFFFFF` |
| `border-subtle` | 卡片/输入框/分隔线 | `#232A38` | `#E4E7EC` |
| `border-strong` | hover 边框、分段控件、复选框 | `#333D4F` | `#C9D0DB` |
| `focus-ring` | 焦点环（2px 外环） | `#6BA6FF` | `#1D5FD6` |
| `text-primary` | 正文、标题、表格主文本 | `#E7EAF0` | `#14181F` |
| `text-secondary` | 说明、表头、未选中导航 | `#9BA6B8` | `#5A6474` |
| `text-tertiary` | 占位符、弱提示、分组小标题 | `#828DA1` | `#656F7F` |
| `text-disabled` | 禁用控件文字（只用于禁用态） | `#4C5566` | `#B3BAC6` |
| `accent` | 链接、选中图标、焦点、强调文字 | `#6BA6FF` | `#1D5FD6` |
| `accent-solid` / `on-accent` | 主按钮填充 / 文字 | `#2F6FED` / 白 | `#2563EB` / 白 |
| `accent-soft` | 选中/悬停底色 | `#1A2740` | `#E8F0FE` |

语义色共五组（neutral / success / warning / danger / info），每组含前景、底色与边框三值，用于徽章、状态行、危险卡与提示；另有实心危险按钮专用的 `danger-solid`（含 hover / 按下）。hover 覆盖层为 accent 8%，选中 14%，按下 20%。完整色值与对比度核算见 `docs/plans/gui-design-spec.md` 第 1 节。

**可读性约束**：正文与说明文字对任一 surface 的对比度 ≥ 4.5:1；图标、强调色与焦点环 ≥ 3:1。`theme.rs` 的单元测试用 WCAG 相对亮度公式断言这些下限。

### 字体层级

中文字体按候选链加载（Noto Sans CJK / 思源黑体 / 文泉驿 / PingFang / 微软雅黑等，覆盖 Linux、macOS、Windows），找不到时静默回退到 egui 内置字体，不 panic、不方块化已有拉丁文本。等宽字体用于验证码、凭据 ID、路径与十六进制。

| 名称 | 字号 | 用途 |
|---|---|---|
| page-title | 22 | 页面大标题 |
| app-title / section-title | 15 | 侧栏品牌、卡片/分区标题 |
| body / nav-item | 13 | 正文、表格单元格、按钮、导航项 |
| label | 12.5 | 表单标签、键值表的键 |
| caption | 11.5 | 说明、提示、页脚 |
| group-label | 10.5 | 侧栏分组标题 |
| mono | 12 | 路径、ID、十六进制 |
| mono-lg | 30 | 当前 TOTP/HOTP 验证码 |
| metric-value | 24 | 指标卡大数值 |

egui 0.38 的 `RichText::strong()` 只改变颜色、不改变字重，因此在只有单一字体 face 时，层级由字号与颜色表达，不伪造粗体。

### 间距、圆角与阴影

- **间距**：4 基准，常用 4 / 8 / 12 / 16 / 20 / 24 / 32。卡片之间 12，区块之间 24，卡片内标题与正文 8。
- **圆角**：输入框、按钮、下拉、分段控件、导航项、页签 6；卡片、指标卡、表格外框、Toast、下拉菜单 10；模态框 12；复选框 4；进度条 3；滚动条 5；徽章为胶囊形。
- **阴影**：卡片极浅，下拉/弹层与模态框逐级加深；深色与浅色各有一套，不出现发灰的大阴影。

### 图标

界面使用 **38 个自绘线性矢量图标**（`icons.rs`），纯 Rust 绘制、无图标字体或外部图片：统一在 24×24 逻辑网格上设计，端点为圆头，线宽按目标尺寸分档（14→1.0、16→1.25、20→1.5、24→1.75，更大尺寸按比例），保证 14/16/20/24 下视觉重量一致。

- 导航与顶栏 16；按钮内与表格行内 14；页面标题与指标卡 20；空状态 32。
- 图标集合：仪表盘、设备、安全、Passkey、OATH、LED、备份、离线工具、日志、帮助、刷新、太阳/月亮、复制、完成、警告、危险、展开/收起/前往/返回、USB、锁、固定、导出、搜索、删除、新建、设置、信息、显示/隐藏、过滤、排序、上传、下载、成功、错误。
- 窗口图标同样是纯 Rust 生成的 64×64 圆形渐变底 + 钥匙孔图案，不引入图片资源。

### 组件库

`widgets.rs` 提供统一的 v2 组件，页面只组合、不重复造轮子：

| 组件 | 用途 |
|---|---|
| 主 / 次 / 幽灵 / 危险 / 柔和危险按钮 | 各类动作；禁用态必须给出原因 |
| 图标按钮 | 顶栏、卡片标题右侧、表格内动作（带 tooltip） |
| 输入框 / 多行输入 / secret 输入框 | 表单；secret 默认掩码，带眼睛按钮，只存在于内存 |
| 下拉、复选框、页签、分段控件 | 过滤、模式切换、视图切换 |
| 导航项 | 侧栏 34 高，选中态左侧 2px 强调条 |
| 卡片 / 指标卡 / 危险卡 | 内容分组；危险卡为红色语义底 + 边框 |
| 徽章 / 圆点徽章 / 徽章描边 | 五种语义色调，高 20 |
| 表格 / 键值表 / 可复制值 | 探测结果、账户、字段列表 |
| 折叠头 / 工具条 / 页头 / 空状态 | 页面骨架 |
| 进度条 / Toast / 状态栏 | 长任务、通知与全局状态 |
| 模态框（普通 / 强确认） | 退出确认与不可逆操作 |

### 交互状态

| 状态 | 表现 |
|---|---|
| hover | 底色 accent 8%（或边框加亮），可点元素显示手形指针 |
| focus | 2px 焦点环，键盘 Tab 可达，暗/亮背景均 ≥3:1 |
| pressed | 底色 accent 14%，内容轻微下沉 |
| disabled | 文字降为 `text-disabled`，无 hover，并以旁注或 tooltip 说明原因 |
| loading | spinner + “进行中…”，按钮禁用但保持宽度 |
| empty | 空状态（图标 + 标题 + 说明），不渲染空表头 |
| error | 危险色徽章/文字；表单错误显示危险色边框与说明 |
| selected | accent-soft 底 + 左强调条 / 首列强调文字 |

**强确认模态**用于不可逆或敏感操作：标题为操作名，正文给出警告、对象、触摸提示，要求精确输入 `RESET` / `DELETE` / `BOOTSEL` / `BACKUP` / `RESTORE` / `FLASH` / `AUDIT` / `EXPORT` 之一后点击“确认执行”；取消或关闭窗口不会执行任何动作。普通确认（退出）为 420 宽模态，Esc 等价取消。

## 导航结构

六个分组、十个页面（顺序稳定，与侧栏和路由一致）：

| # | 分组 | 页面 | 图标 |
|---|---|---|---|
| 1 | 概览 | 仪表盘 | 仪表盘 |
| 2 | 设备 | 设备信息 | 芯片 |
| 3 | 设备 | 安全与配置 | 盾牌 |
| 4 | 凭据 | Passkey | 钥匙 |
| 5 | 凭据 | OATH / TOTP / HOTP | 时钟 |
| 6 | 硬件与备份 | EF_PHY / LED | 灯泡 |
| 7 | 硬件与备份 | 备份 / 恢复 / 刷固件 | 下载托盘 |
| 8 | 工具 | 离线工具 / 安全审计 | 扳手 |
| 9 | 工具 | 操作日志 | 列表 |
| 10 | 帮助 | 帮助 / 关于 | 问号 |

- 顶栏面包屑：当前页图标 + 分组名（11.5 次要色）+ `›` + 页面名（13 加粗）；紧凑模式只保留页面名。
- 右侧动作：刷新当前页（`r`）与切换主题（`t`），均为 28×28 图标按钮并带 tooltip。
- 状态栏三段如上；后端徽章的圆点颜色表示全部连接（成功）、部分连接（警告）或全部回退（中性）。

## 十个页面

### 仪表盘

- 页头：标题 + 描述，右侧刷新图标按钮。
- **指标卡网格**：设备连接、PIN 状态、OATH 账户、resident 凭据；可用宽 ≥880 时四列一行，否则 2×2；未加载的数据显示 `—` 占位，不以 0 误报。
- **快捷操作**：设备信息 / 安全与配置 / Passkey / OATH / 备份五个次按钮（图标 + 文字），hover 显示页面说明。
- **后端探测表**：FIDO 设备、PC/SC、脚本与工具、PIN 审计后端、OATH 摘要；每类独立隔离，一项失败只显示中文原因，不影响其他项。
- **设备后端表**：CTAP/HID、OATH/PCSC、EF_PHY/PCSC、picotool 的启动接线结果（真实 / 回退 + 原因）。
- **最近操作**：最近 6 条通知（最新在上），空时显示空状态。
- 按 `r` 或点击按钮重新探测。探测源只读取启动时记录的接线结果与已缓存的 OATH 元数据，**不发送 APDU/HID 命令**，不会在真机上阻塞或触发触摸/PIN。

### 设备信息

只读展示 `picokey info` 的全部可读字段，**不显示 PIN、PIN token、私钥、OATH secret 或任何密钥材料**。

- 页头（本页自带）+ **关键摘要卡**：10 个摘要芯片（固件版本、AAGUID、PIN 已设置、剩余重试、PIN 长度、max_msg_size、max_creds_in_list、large blob、剩余 resident 槽位、config 子命令）；AAGUID 截断为前 8 字符，hover 显示全文。
- **工具条**：刷新、复制 VID:PID、复制 AAGUID（无值时为禁用态）、状态徽章（未加载 / 已就绪 / 读取失败）与“已复制 …”提示。
- 状态行（成功为次要色，失败为警告色）。
- **六组可折叠分区卡片**（默认展开，折叠状态保存在内存中）：每组带图标、`收起/展开` 幽灵按钮与 `N 项` 徽章；内容宽 ≥1000 时两列排布，否则单列：

| 分区 | 字段 |
|---|---|
| 设备 | 产品名、路径、VID:PID、传输方式（transports） |
| 固件与协议 | 固件版本、支持版本、扩展、attestation 格式、认证、UV modality、pinUvAuthProtocols |
| PIN 与策略 | PIN 已设置、剩余重试（含 power-cycle 锁定状态）、最小/最大 PIN 长度、forcePINChange、复杂度策略、复杂度策略 URL |
| 能力与限制 | maxMsgSize、maxCredsInList、maxCredIdLength、large blob 最大值、maxCredBlobLength、剩余 resident 槽位、authenticator config 子命令（带中文名称）、vendor prototype config 子命令 |
| 选项 | 全部 `options`（按名称排序，两列） |
| 算法 | 每个算法的 `alg`、名称与 key type |

缺失字段统一显示“未提供”。进入页面首帧自动读取一次，之后用“刷新”重新读取。

### 安全与配置

工具条：`刷新设备信息` + 右侧提示“PIN 只存在于内存，不会写入日志或配置。”；下方是三个下划线页签（带图标）：

- **PIN 管理**（内容宽 ≥640 时两栏，否则单栏）：
  - 左栏（62%，360–560）：**PIN 状态卡**（状态徽章、剩余重试、power-cycle 锁定警告、完整键值表）+ **PIN 操作卡**（未设置时“设置 PIN”：两次隐藏输入；已设置时“修改 PIN”：当前 PIN + 新 PIN + 确认；带长度范围提示与主按钮）。
  - 右栏（38%，≥200）：**策略摘要卡**（alwaysUv / clientPin / pinUvAuthToken / authnrCfg / setMinPINLength / credMgmt 徽章 + resident 剩余）与**提示卡**（PIN 内存语义、触摸、锁定后需断电重启）。
- **策略配置**：**只读配置（getInfo）卡**（与 `picokey config show` 对齐的 14 个策略项 + PIN 长度/forcePINChange/复杂度策略/URL/config 子命令）+ **可修改项（需要 PIN）卡**：PIN 隐藏输入、最小 PIN 长度、下次强制修改 PIN、启用复杂度策略、`写入配置` 主按钮与 `开启/关闭 alwaysUv` 次按钮。
- **危险操作**：独立红色危险卡（最大宽 640）。“重置设备…”会清空全部 passkey、PIN 与配置，不可撤销；需输入 `RESET` 强确认并在设备上触摸。

底部状态行显示操作结果；强确认模态见上文。

### Passkey

- **PIN 行**：锁图标 + `PIN` + 隐藏输入 + 显示/隐藏。
- **过滤行**：搜索图标 + `RP 过滤` + 输入（留空 = 全部）+ `加载`。
- **视图行**：树形 / 表格切换；树形且非空时提供 `全部展开` / `全部折叠`。
- **库存徽章**：加载时读取 `credentialMetadata`，显示“已存 X / 还可存 Y”，满时显示警告徽章；读取失败只显示“库存未知”，不影响枚举。
- **树形视图（默认）**：`RP（rp_id / 名称）· N 个凭据` 折叠头，每个 RP 可折叠；读取失败的 RP 显示警告徽章与中文原因；凭据行缩进显示用户名、凭据 ID 前缀与 credProtect / largeBlobKey / 第三方支付元数据，可选中并“删除…”。
- **表格视图**：7 列（RP / 用户 / 凭据 ID / credProtect / largeBlobKey / 第三方支付 / 操作），带斑马纹与选中态；仅枚举失败、没有凭据的 RP 也会以警告行出现。
- **详情卡**：可收起/展开，显示 RP ID、RP 名称、rpIdHash、用户名、显示名、用户 ID、credProtect、largeBlobKey、第三方支付；`复制凭据 ID` + “已复制”徽章，完整凭据 ID 以等宽文本换行显示。
- **导出卡**：文件路径 + `导出 JSON` / `导出 CSV`；只含非敏感元数据白名单（不含 PIN、私钥或 secret）；路径已存在时先 `EXPORT` 强确认覆盖，符号链接路径直接拒绝，输出文件强制 `0600`。
- **删除**：`DELETE` 强确认并要求 PIN；删除不可撤销。
- 两种视图都**不显示私钥或密钥材料**。

### OATH / TOTP / HOTP

- **OATH 摘要卡**：版本、设备名、读卡器、access code 保护状态、算法、账户数。
- **连接行**：`连接 / 刷新` 选择 OATH applet 并加载账户；设备启用 access code 时需先输入 access code 解锁（隐藏输入，验证成功后立即清除），旁边是 `验证` 按钮。
- **账户列表**：`生成全部` 批量生成验证码。**批量只计算 TOTP**；HOTP 不会自动推进（避免误耗一次性计数器），必须选中账户手动生成。
- **账户表格**：账户 / 类型 / 算法 / 验证码 / 操作，整行可选中；选中后可 `删除选中账户…`（`DELETE` 强确认）。
- **当前验证码卡**：账户名（TOTP/HOTP）+ 30 号等宽验证码；TOTP 显示倒计时进度条与“Ns 后刷新”，跨时间步自动刷新；HOTP 显示计数器与 `推进 HOTP 计数器`。
- **生成行**：对选中账户 `生成验证码`，可设置周期（1–3600 秒）。
- **新增账户**：名称、secret（Base32 或十六进制，隐藏输入）、TOTP/HOTP、算法（SHA1/SHA256/SHA512）、位数（6/8）、HOTP 初始计数器、`需要触摸（touch）` 复选框，或粘贴 `otpauth://` URI。
- **重命名**：旧名 → 新名。
- **access code 管理**：设置新 access code（隐藏输入，可选算法）或清除。
- **危险卡**：`清空 OATH 数据…` 需 `RESET` 强确认。

验证码只显示在屏幕上，**不写入状态文字或日志**。

### EF_PHY / LED

- **工具条**：`读取 EF_PHY` + 说明。
- **EF_PHY 字段卡**：解析后的全部 TLV 字段表格（字段名、十六进制值、说明）。
- **修改字段卡**：
  - 数值：LED 亮度、LED GPIO、按键超时（0–255，空字段不写入）。
  - 下拉：LED 驱动、色彩顺序；“不修改”表示保持设备原值（色彩顺序只在设置 LED 驱动时生效）。
  - 动作：`仅预览（dry-run）`、`写入后重启`、`应用修改`、`应用 RP2040-Zero 预设`。
- **设备控制卡**：`重启设备`、`进入 BOOTSEL…`（后者需 `BOOTSEL` 强确认）。
- 写入流程为读-改-写并回读校验；设备启用按键确认时需在设备上按 BOOTSEL/BOOT 键。

### 备份 / 恢复 / 刷固件

- **模式行**：分段控件切换 **导出备份 / 恢复备份 / 刷写固件**，右侧显示当前阶段文字。
- **步骤条**：确认 → 等待 BOOTSEL → 执行 → 完成；完成/进行中/未开始/失败各有不同状态点。
- **演示警告**：演示后端下显示警告徽章，并禁用会写真实文件的操作。
- **BOOTSEL 提示卡**：**拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开**；向导自动等待设备出现。
- **路径行**：按模式填写输出路径（`.uf2` 或目录内文件名）/ 备份镜像（`.bin`）/ 固件（`.uf2`）。
- **动作行**：`开始…`（路径与确认就绪且不忙时可用）、`刷新进度`、忙时 spinner。
- **进度卡**与**消息列表**（滚动区，最多约 160 高）：长操作在后台线程执行，显示等待 BOOTSEL / 执行中 / 完成 / 失败，不阻塞 UI。
- **结果卡**：`已完成` 徽章 + 镜像大小、`.bin` / `.uf2` / `.sha256` 路径与 SHA-256 摘要。
- **重启行**：备份完成后设备通常仍停在 BOOTSEL，可 `重启设备（退出 BOOTSEL）`；只在真实后端、备份完成且不忙时可用，演示后端下禁用并说明原因。
- 发起动作前必须输入对应强确认文本：`BACKUP` / `RESTORE` / `FLASH`。恢复会整片覆盖，刷机替换固件，二者都会自动重启。

### 离线工具 / 安全审计

完全离线、只操作你指定的备份文件，四张卡片共享同一组输入：

- **共享工具条**：备份文件路径（320 宽）+ 可选 UID 覆盖（16 位十六进制，140 宽）。
- **结构查看**：`读取结构`（只读，无需 PIN），显示设备 UID、`serial_hash`、EF_PIN、EF_KEY_DEV、Flash 记录/大小、resident 容器、OATH 容器与链表错误；未读取时为空状态，错误以警告行显示。
- **PIN 校验与提取**：输入 PIN（隐藏）后 `提取凭据元数据`，界面只显示 resident / OATH 的**元数据行与计数徽章**；secret、私钥与 hmac-secret 不会进入界面或日志。
- **跨设备迁移（离线）**：源提取 JSON（`picokey-flash-extract/1`）+ 目标设备备份 + 目标 PIN（+ 可选 OATH access code）+ 输出目录，`生成 patched 备份`。卡内含红色子卡说明“敏感输出：不会写回设备”；仅用于恢复到制作目标备份的**同一块新设备**。
- **PIN 审计**：仅限自有或已获授权的备份。可设起点、终点与线程数（1–256），`开始审计…` 需 `AUDIT` 强确认；后台运行并显示进度，找到的候选 PIN 默认掩码显示，可手动切换显示/隐藏。PIN 不写入日志。

离线操作不需要连接设备，也不需要 Python。提取结果的完整 JSON 文档导出（含私钥/secret）是刻意的非目标，详见下文。

### 操作日志

- 固定容量的**内存环形缓存**（日志 500 条、通知 100 条），退出即丢失，不写任何日志文件。
- PIN、secret、keydev、验证码、access code、审计结果等在写入前统一脱敏（命中敏感标记的值替换为“[已脱敏]”）。
- **过滤行**：级别下拉（全部 / 信息 / 成功 / 警告 / 错误）+ 关键词 + `清除过滤`（无过滤时禁用）。
- **级别计数徽章**：各等级条目数；分隔线后显示“显示 N / 总数”与“已过滤”徽章。
- **日志列表**：跟随最新条目（stick to bottom），空或过滤无结果时显示对应的空状态。
- 过滤状态只保存在 egui 的临时内存中，不落盘。

### 帮助 / 关于

- **关于卡**：产品名 + 版本、构建类型（debug/release）、平台、界面技术栈（egui + eframe / glow）。
- **全局快捷键卡**与**工作区卡**：两列说明（左列名称加粗，右列次要色），带斑马纹。
- **安全说明卡**：PIN/secret 内存语义、日志仅内存、危险操作确认、导出 `0600`、验证码敏感等（不回显任何 secret）。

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

## 构建与运行

系统依赖、镜像、离线 vendoring、feature 开关与常见错误的完整说明见 [BUILD-NATIVE.md](BUILD-NATIVE.md)，这里只列最小步骤：

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# Linux：默认（hardware）构建需要这些系统库
sudo apt-get install -y libpcsclite-dev pcscd libudev-dev libhidapi-dev

# 构建 / 安装
cargo build --release -p app-gui          # 含真实后端
./scripts/install-native.sh              # 构建 release 并安装到 ~/.cargo/bin

# 纯软件版（无系统库、无设备；等价于演示模式）
cargo build --release -p app-gui --no-default-features

# 运行
./target/release/picokey-gui --demo
```

- `hardware` 是默认 feature：CTAP 需要 hidraw，OATH/EF_PHY 需要 PC/SC。某个后端不可用时逐项回退，并在仪表盘说明原因。
- `--demo` 强制演示后端，适合无设备的开发与截图；`--no-default-features` 构建不含真实后端，始终以演示模式运行。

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

## 测试与 CI / 无设备限制

全部自动化测试都不需要真实设备或显示器：

- `cargo test -p app-gui`：单元测试（设计令牌与对比度、图标、组件、导航不变量、各工作区状态机）与集成测试（`tests/theme.rs`、`tests/security.rs`、`tests/workspaces.rs`、`tests/ui_smoke.rs`）。
- `tests/ui_smoke.rs` 是 **headless UI 烟测**：用 `egui::Context` 的纯 CPU 渲染，在 `WorkspaceDeps::demo()`（内存 fake）上把 10 个页面各渲染一帧、断言有绘制输出且不 panic，并在浅色主题下渲染关键页面；每次渲染后清空 `textures_delta`（epaint 的 Drop 断言要求）。仪表盘页面的完整渲染另由 `app.rs` 内部 headless 测试覆盖。
- `cargo test -p app-gui --no-default-features`：纯软件版的同一测试套件（真机相关用例按 feature 条件编译）。
- `cargo test --workspace`：全部 crate 的回归。
- `cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`：静态检查。
- `cargo build --release -p app-gui`：发布构建；无系统库的机器（或 CI 的 macOS/Windows runner）改用 `--no-default-features`。
- 无显示器环境下的启动冒烟可用 `timeout 8 ./target/release/picokey-gui`（期望被 timeout 终止，退出码 124 表示应用已持续运行），结束后清理残留进程。

**手工冒烟**（有设备 + 显示器时）：插入真机后对照 `picokey info` 检查设备信息页、对照 `config show` 检查策略配置、修改 PIN、加载 Passkey、生成 OATH 验证码、读取 EF_PHY、切换深浅主题、在 1200×760 与 960×640 下检查各页滚动与截断。

## 故障排查

| 现象 | 处理 |
|---|---|
| 启动报错或无窗口 | 确认在桌面会话中运行；无显示器时改用 `--help` / `--version` |
| 中文显示为方块 | 安装中文字体（如 Noto Sans CJK）后重启应用 |
| 界面颜色/主题不正确 | 按 `t` 切回默认深色主题；更新显卡驱动，或切换 X11/Wayland 会话 |
| 未检测到 FIDO 设备 | 检查 USB 线、设备是否插好、hidraw udev 权限 |
| PC/SC 不可用 | 确认 `pcscd` 正在运行、已安装 `libccid`，并执行过 `scripts/setup-ccid.sh` |
| BOOTSEL 等待超时 | 重新按 BOOTSEL 流程插拔；确认出现 `RPI-RP2` 盘 |
| 备份/恢复失败 | 确认已安装 `picotool` 且在 `PATH` 中，磁盘有足够空间 |
| 备份后设备不再响应 | 点击备份页的“重启设备（退出 BOOTSEL）” |
| 界面渲染异常/卡顿 | 更新显卡驱动；可尝试切换 X11/Wayland 会话 |
| `cargo` 构建失败 | 参见 [BUILD-NATIVE.md](BUILD-NATIVE.md) 的常见错误 |
