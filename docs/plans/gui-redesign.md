# PicoKey GUI 重设计：对齐 CLI 能力 + 商业软件级界面

## 目标

1. **功能补齐（最高优先级）**：把 `picokey` / `picokey-oath` / `picokey-phy` / 备份脚本 / 离线工具已有、而 GUI 缺失的能力补进 `picokey-gui`，重点是完整的设备信息视图（`picokey info` 的 20+ 字段）与完整的策略配置视图（`picokey config show`）。
2. **界面美观化**：建立统一设计系统（配色令牌、卡片、徽章、指标卡、导航项、表格样式），参照商业桌面软件（GitHub Desktop / 1Password / Windows 设置）的视觉层次，而不是 `Grid + separator` 堆砌。
3. **菜单与动线合理**：左侧导航按“概览 / 设备 / 凭据 / 硬件与备份 / 工具”分组；PIN、配置、危险重置拆成同一页内的清晰子页签；顶部面包屑 + 底部状态栏；长页面统一可滚动。

## 非目标

- 不改 `core-*` 任何 crate 的协议/API，不改 Python 工具与脚本（仅作为功能基线参考）。
- 不引入新的重依赖（不使用 `egui_extras`、`egui_plot`、图标字体等未缓存 crate）；视觉效果全部用 egui 0.38 自带能力实现。
- 不重写已有真实后端接线（HID / PC-SC / picotool），不改变设备协议语义。
- 不在 GUI 中展示 PIN、PIN token、私钥、OATH secret、验证码之外的任何密钥材料；不新增持久化配置。
- 不做与需求无关的重构、不升级 egui/eframe 版本。
- 不新增离线提取结果 / OATH 账户的 JSON 落盘导出（CLI 的 `-o` 能力）：GUI 的离线视图刻意只保留元数据，完整文档含私钥/secret，需要单独的强确认与安全导出设计，留待后续；本计划保持现有结构查看/提取/迁移/审计能力。
- 真实设备交互无法在 CI 验证：只做内存 fake 后端测试 + 手工冒烟清单。

## 现状与约束

### 环境与命令（已在本机验证）

- `export PATH="$HOME/.cargo/bin:$PATH"`；`cargo 1.100.0` / `rustc 1.100.0`，`.cargo/config.toml` 已配置 rsproxy sparse 源。
- 构建/测试：`cargo test -p app-gui`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`、`cargo build --release -p app-gui`。
- 无系统库环境（macOS/Windows CI）用 `--no-default-features`；本机已装 PCSC/hidapi/udev 开发库，默认 `hardware` feature 可编译。
- **测试基线**（本机 HEAD `a69aefe`）：`cargo test -p app-gui` → 114 个测试全部通过（67 lib 单测 + 6 theme + 6 security + 35 workspaces 集成）。
- **egui 0.38.1 源码已在本机 registry**（`~/.cargo/registry/src/*/egui-0.38.1`），`egui_extras` **未缓存** → 表格继续用 `egui::Grid`。
- **headless 渲染已做 spike 验证可行**：`egui::Context::default().run_ui(RawInput::default(), |ui| …)` 在无显示器环境可跑；必须对返回的 `FullOutput` 执行 `output.textures_delta.clear()`（epaint 的 Drop 断言要求处理纹理增量）。egui 无内置断言失败，可做“渲染不 panic”的烟测。
- egui 0.38 可用能力已确认：`Frame`（`fill/stroke/corner_radius/shadow/inner_margin/outer_margin`）、`Shadow { offset, blur, spread, color }`、`CornerRadius`、`Visuals` 全套字段、`CollapsingHeader`、`Modal`、`Grid::with_row_color`、`ScrollArea`、`Sides`。
- 窗口：1200×760（最小 960×640），glow 渲染后端（本机 Vulkan 驱动会崩，不能换 wgpu）。

### CLI/TUI 能力基线（GUI 必须覆盖）

| 工具 | 命令 | 输出/语义 |
|---|---|---|
| `picokey` | `info` | 设备名/path、VID:PID、固件版本、AAGUID、支持版本、扩展、PIN 已设置、PIN 剩余重试（+power_cycle）、PIN 最小/最大长度、max_msg_size、max_creds_in_list、max_cred_id_length、large blob 最大值、force_pin_change、PIN 复杂度策略、全部 options、算法列表（alg+名称+type）、Authenticator Config 子命令 |
| | `pin retries` | PIN 剩余重试、power_cycle_state、（CLI 还会尝试 UV 重试） |
| | `pin set` / `pin change` | 首次设置 / 修改 PIN（长度校验 min–max） |
| | `creds list [--rp] [--json]` | 库存元数据（已存 / 还可存）、RP 数、每 RP 凭据、user/credential 元数据、JSON |
| | `creds delete <rp> <cred_id> [-y]` | 删除指定 resident passkey |
| | `config show` | 14 个策略 options + min/max PIN 长度 + force + complexity + URL + config 子命令 |
| | `config always-uv` / `config min-pin-length <n> [--force-change] [--complexity]` | 写配置（需 PIN） |
| | `reset` | 清空全部数据（强确认 + 触摸） |
| `picokey-oath` | `info` | OATH 版本、设备名、access code 保护、账户数 |
| | `list [--json]` | 账户名 / TOTP/HOTP / 算法 |
| | `add … [--touch]` | 新增账户（含 otpauth URI、hex、HOTP 计数器、touch） |
| | `code [name] [--period] [--at]` | 生成单个或**全部**账户验证码 |
| | `delete` / `rename` / `reset` | 删除 / 重命名 / 清空 |
| | `set-code` / `clear-code` | access code 管理 |
| `picokey-phy` | `read` | 解析 EF_PHY 全部 TLV 字段 |
| | `set [--led-driver] [--led-gpio] [--led-order] [--brightness] [--button-timeout] [--no-reboot] [--dry-run]` | 读-改-写 |
| | `preset zero` / `bootsel` | 板型预设 / 重启进 BOOTSEL |
| 备份脚本 | `picokey-flash-backup [--stay-bootsel] [out.uf2]`、`picokey-flash-restore [-y] backup.uf2`、`flash-firmware.sh <uf2>` | BOOTSEL 等待、备份/恢复/刷机 |
| 离线工具 | `picokey-flash-extract`、`picokey-credential-import`、`picokey-pin-audit` | 结构查看 / 提取 / 迁移 / PIN 审计 |

### GUI 现状盘点（`crates/app-gui`，含测试共 8109 行）

| 工作区 | 已实现 | 缺失/不足 |
|---|---|---|
| 仪表盘 | 5 项探测表、后端接线表、最近通知 | 无指标卡/概览布局/快捷入口；设备摘要不含任何 getInfo 字段 |
| PIN / 配置 / 重置 | 刷新、set/change PIN、minPinLength/force/complexity 编辑、alwaysUv 切换、reset 强确认 | `info_rows()` 只有 7 行（固件、AAGUID、PIN 已设置、alwaysUv、最小 PIN、剩余槽位、PIN 重试）；无完整 `config show`；PIN/配置/危险操作混在一页 |
| Passkey | 树形/表格、RP 过滤、详情、复制 cred id、JSON/CSV 导出、删除 | 无库存元数据（`credential_metadata` 从未调用）；无列表统计 |
| OATH | 连接/解锁、列表、增删改、单个验证码、TOTP 自动刷新、HOTP 手动、access code 管理、清空 | 添加不支持 `touch`；不能生成全部账户验证码；无 OATH 信息摘要卡（版本/卡名/保护状态集中展示） |
| EF_PHY / LED | 读取、亮度/GPIO/按键超时编辑、dry-run、写入重启、preset zero、重启、BOOTSEL | 不能编辑 `led_driver` / `led_order`；字段展示朴素 |
| 备份 / 恢复 / 刷机 | 三种模式向导、BOOTSEL 等待、后台任务、进度、结果路径 | 备份完成后无“重启设备”入口（脚本默认会自动重启）；无步骤条 |
| 离线工具 / 审计 | 结构、提取、迁移、审计全覆盖 | 分区不明显；提取结果不能导出 JSON 文件（CLI 有 `--output`，已列为非目标） |
| 操作日志 | 环形缓存展示 | `filtered_items` 纯函数已存在但 UI 没有过滤输入（级别/关键词） |
| 帮助 / 关于 | 快捷键、工作区说明、安全须知 | 无分组视觉 |

**设备信息字段级差异**（`picokey info` vs `CtapWorkspace::info_rows`）：

| CLI 字段 | core API | GUI 现状 |
|---|---|---|
| 设备名 / path | `Device::descriptor()` → `DeviceDescriptor.product/path` | ❌ 未显示 |
| VID:PID | `DeviceDescriptor::vid_pid()` | ❌ |
| 固件版本 | `AuthenticatorInfo::firmware_string()` | ✅ |
| AAGUID | `AuthenticatorInfo::aaguid_hex()` | ✅ |
| 支持版本 / 扩展 | `versions` / `extensions` | ⚠️ 版本拼在固件行；扩展 ❌ |
| PIN 已设置 | `pin_set()` | ✅ |
| PIN 剩余重试 + power cycle | `PinRetries` | ✅ |
| PIN 最小 / 最大长度 | `min_pin_length()` / `max_pin_length()` | 最小 ✅；最大 ❌ |
| max_msg_size | `max_msg_size` | ❌ |
| max_creds_in_list / max_cred_id_length | `max_credential_count_in_list` / `max_credential_id_length` | ❌ |
| large blob 最大值 | `max_serialized_large_blob_array` | ❌ |
| force_pin_change / 复杂度策略 | `force_pin_change` / `pin_complexity_policy` | ❌ |
| 全部 options | `options: BTreeMap<String, bool>` | ❌ |
| 算法列表 | `algorithms: Vec<CoseAlgorithm>`（`alg` + `name()` + `key_type`） | ❌ |
| Config 子命令 | `authenticator_config_commands: Vec<u32>` | ❌ |
| 额外可得字段 | `transports`、`attestation_formats`、`certifications`、`uv_modality`、`pin_uv_auth_protocols`、`max_cred_blob_length`、`vendor_prototype_config_commands`、`remaining_discoverable_credentials`、`pin_complexity_policy_url` | 仅剩余槽位 ✅ |

**已知无法对齐项**：`picokey pin retries` 的 **UV 剩余重试次数**——`core-ctap` 的 `Device::pin_retries` 只返回 `PinRetries { retries, power_cycle_state }`，没有 `getUVRetries(0x07)` 的 API。本计划不改 core，因此 GUI 显示“PIN 重试次数”，并在帮助/差异说明中注明 UV 重试不可读。

### GUI 技术底座

- `eframe 0.38`（glow）+ `egui 0.38`；`app.rs` 是布局与路由，`theme.rs` 主题，`widgets.rs` 通用组件，`workspaces/*` 每页状态机 + UI。
- `theme.rs` 目前只设 `Visuals::dark/light` 的少量字段 + 间距，无设计令牌。
- `widgets.rs` 目前有 `probe_table`、`status_badge`、`key_value_table`、`progress_bar`、`confirm_dialog`、`status_bar`、`notifications_panel`、`form_field`。
- 已按 `apply_cjk_font` 加载系统中文字体；无图标字体（egui 默认字体含少量符号）。
- 应用状态全部在内存；没有持久化配置。

## 方案

### 1. 信息架构（导航与动线）

左侧导航改为分组（`NavGroup` 纯数据常量）：

| 分组 | 页面（导航项） |
|---|---|
| 概览 | 仪表盘 |
| 设备 | 设备信息、安全与配置 |
| 凭据 | Passkey、OATH / TOTP |
| 硬件与备份 | EF_PHY / LED、备份 / 恢复 / 固件 |
| 工具 | 离线工具 / 审计、操作日志 |
| 帮助 | 帮助 / 关于 |

- `Workspace` 新增 `DeviceInfo`（共 10 项：仪表盘、设备信息、安全与配置、Passkey、OATH、EF_PHY、备份、离线工具、日志、帮助），顺序稳定，`index/from_index` 兼容。
- “安全与配置”一页内改为三个子页签：**PIN 管理**、**策略配置**、**危险操作**；重置只在“危险操作”页签出现（导航项只有一项，页内页签负责细分）。
- 顶部：面包屑（`分组 › 页面名`）+ 右侧全局动作（刷新、主题）。
- 底部状态栏：左侧最近状态，右侧后端连接数（`N / M`）与版本。
- 内容区统一包 `ScrollArea::vertical()`（当前长页面会溢出，是必须修的 UX 问题）。

### 2. 设计系统

**颜色令牌**（`theme::DesignTokens`，深浅两套）：

| 语义 | 深色 | 浅色 |
|---|---|---|
| window/panel/sidebar 背景 | `#0E1116` / `#131820` / `#0F141B` | `#F3F5F8` / `#FFFFFF` / `#F8FAFC` |
| 卡片背景 / 描边 | `#1A2029` / `#2A3442` | `#FFFFFF` / `#DCE3EC` |
| 正文 / 次要文字 | `#E8EDF4` / `#8B98A9` | `#16202B` / `#5B6B7F` |
| 品牌强调色 | `#4C9AFF` | `#0B66D0` |
| 成功 / 警告 / 危险 / 信息 | `#3FB950` / `#D29922` / `#F85149` / `#58A6FF` | `#1A7F37` / `#9A6700` / `#CF222E` / `#0969DA` |

**尺度**：间距 4/8/12/16/24；圆角 卡片 8、按钮 6、徽章胶囊；字号层级 标题 20 / 分区 16 / 正文 13.5 / 说明 12 / 等宽 12.5。

**组件库**（`widgets.rs`，全部基于 `Frame`）：
- `page_header`：页面大标题 + 说明。
- `card(ui, id, 图标, 标题, body)`：圆角卡片 + 描边 + 内边距。
- `section_header`：分区标题 + 次要说明。
- `badge(ui, 文本, BadgeTone)`：状态胶囊（中性/信息/成功/警告/危险）。
- `metric_card`：指标卡（小标题 + 大数值 + 提示 + 色调）。
- `nav_item(ui, 图标, 文本, selected) -> Response`：整行可点，选中态背景 + 左侧强调条。
- `kv_grid(ui, id, rows)`：两列键值表（键为次要色小字）。
- `copyable_value(ui, 文本)`：显示值 + 复制按钮。
- `danger_card`：红色描边危险区。
- `empty_state(ui, 图标, 文案)`。
- `toolbar(ui, body)`：一行操作区。

保留现有组件与函数签名（`status_badge`、`probe_table`、`confirm_dialog`、`progress_bar`、`status_bar`、`notifications_panel`、`form_field`），内部改用令牌。

### 3. 设备信息页（`workspaces/device_info.rs`，新文件）

- 状态：`DeviceInfoState { descriptor, info, retries, status, copied, collapsed }`。
- `load(&mut self, device)`：`descriptor()` + `info()` + `pin_retries().ok()`；进入页面首帧自动加载，按钮可刷新。
- 纯数据：`build_sections(...) -> Vec<InfoSection>`，`InfoSection { id, title, icon, rows: Vec<InfoRow { key, value, copyable }> }`，分组：
  1. **设备**：产品名、路径、VID:PID（可复制）、transports。
  2. **固件与协议**：固件版本、支持版本、扩展、attestation 格式、认证、uv modality、pinUvAuthProtocols。
  3. **PIN 与策略**：PIN 已设置、剩余重试（含 power_cycle 数值）、最小/最大 PIN 长度、force_pin_change、复杂度策略、复杂度策略 URL。
  4. **能力与限制**：max_msg_size、max_creds_in_list、max_cred_id_length、large blob 最大值、max_cred_blob_length、剩余 resident 槽位、authenticator config 子命令（带名称）、vendor prototype config 子命令。
  5. **选项**：全部 `options`（BTreeMap 顺序）。
  6. **算法**：`alg（名称）, type=…`。
- UI：工具条（刷新、复制 VID:PID、复制 AAGUID、状态徽章）+ 每组 `CollapsingHeader`（默认展开）+ `kv_grid`；缺失值统一显示“未提供”。
- 不显示任何 PIN/token/secret；复制内容只有 VID:PID 与 AAGUID。
- 测试（文件内 `#[cfg(test)]`）：用 `FakeDevice` 断言分组齐全、关键字段（固件、AAGUID、max_msg_size、max_pin_length、算法数、options 数、config 子命令）、复制文本、空字段占位、无 PIN 泄漏。

### 4. PIN 与安全 / 设备配置 / 危险操作（`workspaces/ctap.rs`）

- 新增 `SecurityTab { Pin, Config, Danger }` 字段 `tab`；入口函数保持 `ui_pin_config(state, device, ui)`（`app.rs` 不需要改路由），内部渲染页签栏并分发。
- **PIN 管理**：状态卡（已设置/未设置、剩余重试、power cycle 锁定警告、最小/最大长度、是否强制改 PIN、复杂度策略）→ 设置 / 修改 PIN 表单（沿用 `SecretInput`）。
- **策略配置**：
  - `config_rows(&AuthenticatorInfo) -> Vec<(String, String)>`：`CONFIG_OPTION_KEYS`（alwaysUv、makeCredUvNotRqd、credMgmt、perCredMgmtRO、clientPin、pinUvAuthToken、largeBlobs、authnrCfg、setMinPINLength、rk、up、uv、plat、credentialMgmtPreview）按 CLI 顺序 + `minPINLength`、`maxPINLength`、`forcePINChange`、`pinComplexityPolicy`、`pinComplexityPolicyURL`、`authenticatorConfigCommands`。
  - `config_command_name(u32)`：0x01 企业认证、0x02 切换 alwaysUv、0x03 设置最小 PIN 长度、0x04 读取最小 PIN 长度。
  - 只读表格（可复制）与“可修改项”卡：alwaysUv 切换、minPinLength/force/complexity 写入（需要 PIN）。
- **危险操作**：独立 `danger_card`，说明“清空 passkey/PIN/配置、不可撤销、需要触摸”，按钮走现有 `ConfirmGate`。
- **Passkey 库存与枚举错误**：`load_resident` 中先 `credential_metadata(pin)`（失败不阻断枚举）再枚举；保存 `metadata: Option<CredentialMetadata>`，列表顶部显示“已存 X / 还可存 Y”。枚举时 `ResidentRp.error` 不能丢弃：按 RP 记录错误并在树形分组/表格中显示警告徽章（对齐 CLI 的“读取该 RP 的凭据失败”提示）。
- 测试（文件内）：`config_rows` 全量字段与顺序、config 子命令名称、PIN 页状态行、metadata 在加载后填充、敏感值不出现在 `status`。

### 5. OATH 补齐（`workspaces/oath.rs`）

- 表单新增 `touch: bool`，传给 `OathCredentialSpec::from_secret_text(..., self.touch)`。
- 新增 `all_codes: BTreeMap<String, CodeView>` 与 `generate_all(card, unix_time)`：TOTP 全部计算；HOTP 不自动推进（只提示需逐个生成）。`tick` 在时间步变化时刷新 `all_codes` 中的 TOTP（HOTP 永不自动推进）。取舍：CLI 的 `code` 无参数会为全部账户生成并推进 HOTP 计数器；GUI 的批量操作不推进 HOTP，避免误耗一次性计数器，HOTP 仍可在选中账户上手动生成/推进。
- 顶部 OATH 摘要卡：版本、设备名、access code 保护、算法、读卡器、账户数（来自 `OathCard::info()` 与列表）。
- 账户表新增“验证码”列（仅屏幕显示，不写日志）。
- 测试：`FakeCard` 上 touch 保存、`generate_all` 不推进 HOTP、摘要行字段、验证码不进 `status`。

### 6. EF_PHY 补齐（`workspaces/phy.rs`）

- 新增 `led_driver: Option<LedDriver>`、`led_order: Option<ColorOrder>`，读取时从 `PhyDescription::led_config()` 填充，`updates()` 写入 `PhyUpdates`；UI 用下拉（“不修改”+ 各枚举值）。
- 字段说明表改为卡片式，保留 dry-run / 写入后重启。
- 测试：`FakePhyBackend` 写入 driver/order 后读回一致；空字段仍为“不修改”。

### 7. 其余工作区视觉与细节（`backup.rs`、`offline.rs`、`log.rs`、`help.rs`）

- **backup**：步骤条（确认 → 等待 BOOTSEL → 执行 → 完成），结果信息卡；备份完成后提供“重启设备”按钮（真实后端且非忙时调用 `PicotoolRunner::reboot()`，演示模式禁用；失败显示中文原因）。
- **offline**：四个功能块用卡片/折叠分组；审计与迁移的危险提示统一用 `danger_card`。
- **log**：补级别下拉 + 关键词输入，复用已有 `filtered_items`，显示“N / 总数”。
- **help**：分组卡片 + 版本/构建信息。
- 测试：现有 `cargo test -p app-gui` 全量不回归；`log` 过滤纯函数已有测试，补充 UI 过滤状态纯函数（如需要）。

### 8. 仪表盘概览（`dashboard.rs` + `app.rs`）

- `dashboard.rs` 新增纯数据 `MetricCard { title, value, hint, tone }` 与 `overview_cards(inputs) -> Vec<MetricCard>`（设备连接、PIN 状态、OATH 账户数、resident 凭据数），输入为 `DashboardSnapshot` + 从 `CtapWorkspace`/`OathWorkspace` 取的只读摘要。
- `app.rs` 的 `render_dashboard`：顶部指标卡行 → 快捷操作按钮（设备信息、安全与配置、Passkey、OATH、备份）→ 后端状态表 → 最近操作。
- 测试：`overview_cards` 在“无设备 / 全部正常 / PIN 锁定”三种输入下的值与色调；导航分组纯函数（每组非空、并集等于 `Workspace::ALL`、无重复）。

## 任务卡

### T1 设计令牌与全局主题
- 依赖：无
- 文件：`crates/app-gui/src/theme.rs`
- 内容：新增 `DesignTokens` 与 `tokens(ThemeMode)`（上表字段）、间距/字号常量；`apply_theme` 用令牌设置 `Visuals`（panel/window/selection/widgets/`extreme_bg_color`/`faint_bg_color`/`window_shadow`/`corner_radius`）与 `Style`（间距、按钮 padding、`text_styles`）；保留 `ThemeMode`、`LayoutBreakpoints`、`is_compact_layout`、`sidebar_width`、`preferred_font_candidates`、`pick_first_existing_font`、`apply_cjk_font` 及全部现有测试。
- 验收：`cargo test -p app-gui --lib theme::`，预期全部通过且新增令牌测试通过；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：不改 `app.rs`/`widgets.rs`/`tests/theme.rs`；不引入新 crate；不改变断点语义（现有测试断言 240/180 宽度）。

### T2 通用组件库
- 依赖：T1
- 文件：`crates/app-gui/src/widgets.rs`
- 内容：实现 `page_header`、`card`、`section_header`、`badge`（`BadgeTone` 映射令牌色）、`metric_card`、`nav_item`、`kv_grid`、`copyable_value`、`danger_card`、`empty_state`、`toolbar`；现有函数签名保持不变并改用令牌；为可测的纯函数（色调映射、卡片 Frame 构造、键值行过滤）写单测。
- 验收：`cargo test -p app-gui --lib widgets::` 全部通过；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：不新增依赖；不改 `theme.rs`；不删除现有公共函数；不写业务逻辑。

### T3 设备信息页（picokey info 全量）
- 依赖：T2
- 文件：`crates/app-gui/src/workspaces/device_info.rs`（新建）、`crates/app-gui/src/workspaces/mod.rs`
- 内容：`DeviceInfoState`、`load/ensure_loaded`、`InfoSection/InfoRow`、`build_sections`（6 组、字段映射见方案 3）、复制 VID:PID 与 AAGUID、折叠状态、`ui(state, device, ui)`；在 `Workspaces` 中挂载 `pub device_info`。
- 验收：`cargo test -p app-gui --lib workspaces::device_info` 全部通过（含字段完整性、空值占位、无 PIN 泄漏）；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：只读 `Device::descriptor/info/pin_retries`，不调用任何写操作；不改 `app.rs`（路由由 T8 接入）；除 `mod.rs` 的一行模块声明和 `Workspaces` 字段外不改其他文件。

### T4 安全页拆分 + 配置全量视图 + Passkey 库存
- 依赖：T2
- 文件：`crates/app-gui/src/workspaces/ctap.rs`
- 内容：`SecurityTab` 与页签栏；`ui_pin_config` 入口内部拆成 PIN 管理 / 策略配置 / 危险操作；`config_rows`、`config_command_name`、`CONFIG_OPTION_KEYS`；PIN 状态卡；alwaysUv、minPinLength/force/complexity 操作保留；危险区 `danger_card`；`load_resident` 增加 `credential_metadata` 与 `ResidentRp.error` 展示（已存/还可存、失败的 RP），并在 UI 显示；文件内单测覆盖上述纯函数与元数据流程。
- 验收：`cargo test -p app-gui --lib workspaces::ctap` 与 `cargo test -p app-gui` 全部通过（现有 114 个不回归）；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：不改 `app.rs`/`workspaces/mod.rs`/`tests/workspaces.rs`；不改变 `Device` 调用语义；PIN 只经 `SecretInput`。
- 注意：本卡与 T5/T6/T7 并行时文件不重叠；与 T3 无文件重叠。

### T5 OATH 能力补齐
- 依赖：T2
- 文件：`crates/app-gui/src/workspaces/oath.rs`
- 内容：`touch` 字段与复选框、`all_codes` + `generate_all` + tick 刷新全部 TOTP（HOTP 不自动推进）、OATH 摘要卡、账户表验证码列；文件内单测。
- 验收：`cargo test -p app-gui --lib workspaces::oath` 全部通过；`cargo test -p app-gui --test workspaces oath_` 不回归；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：验证码只显示在屏幕上，不写 `status`/日志；不改 `core-oath`；不改 `tests/workspaces.rs`。

### T6 EF_PHY 字段补齐
- 依赖：T2
- 文件：`crates/app-gui/src/workspaces/phy.rs`
- 内容：`led_driver`/`led_order` 状态、读取填充、`updates()` 写入、下拉 UI、卡片式字段展示；文件内单测。
- 验收：`cargo test -p app-gui --lib workspaces::phy` 全部通过；`cargo test -p app-gui --test workspaces phy_` 不回归；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：不触发真实设备；不改 `core-phy`；写入仍走 `PhyBackend` trait。

### T7 其余工作区视觉与日志过滤
- 依赖：T2
- 文件：`crates/app-gui/src/workspaces/backup.rs`、`crates/app-gui/src/workspaces/offline.rs`、`crates/app-gui/src/workspaces/log.rs`、`crates/app-gui/src/workspaces/help.rs`
- 内容：backup 步骤条/结果卡/“重启设备”按钮（真实后端且非忙时）；offline 分区卡片 + 危险区统一样式；log 级别/关键词过滤（复用 `filtered_items`）与计数；help 分组卡片。每个文件只做上述局部改造。
- 验收：`cargo test -p app-gui --lib workspaces::log` 全部通过；`cargo test -p app-gui` 全部通过（114 个不回归）；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：不改三个工作区的设备协议调用；演示模式下重启按钮必须禁用；不写日志文件。

### T8 导航分组、顶栏与概览仪表盘
- 依赖：T3、T4、T5
- 文件：`crates/app-gui/src/app.rs`、`crates/app-gui/src/dashboard.rs`
- 内容：`Workspace::DeviceInfo`（`ALL` 变 10、label/description/index）；`NavGroup`/`NAV_GROUPS` 常量与侧栏分组渲染（`nav_item`）；顶栏面包屑 + 全局动作；状态栏后端徽章；`r` 刷新当前页（仪表盘或设备信息）；内容区 `ScrollArea`；`render_workspace` 接入 `device_info::ui`；仪表盘指标卡/快捷入口/后端表/最近通知；`dashboard::MetricCard` 与 `overview_cards` 纯函数；更新 `app.rs` 内部测试（工作区数量、导航分组不变量、路由往返）。
- 验收：`cargo test -p app-gui --lib app::` 全部通过；`cargo test -p app-gui` 全量通过；`cargo clippy -p app-gui --all-targets -- -D warnings` 无警告。
- 边界：不改 `tests/theme.rs`（现有路由/断点断言保持通过，侧栏宽度仍为 240/180）；不改设备协议与工作区状态机；不改 `main.rs`；窗口尺寸/渲染后端不变。

### T9 Headless UI 烟测与文档
- 依赖：T1–T8
- 文件：`crates/app-gui/tests/ui_smoke.rs`（新建）、`docs/GUI.md`
- 内容：用 `egui::Context::default().run_ui(...)`（每次渲染后 `textures_delta.clear()`）在 `WorkspaceDeps::demo()` 上渲染每个工作区页面一次，断言不 panic；更新 `docs/GUI.md` 的导航、设备信息页、安全页页签、OATH/PHY 补齐、设计系统与快捷键说明。
- 验收：`cargo test -p app-gui --test ui_smoke` 全部通过；`cargo fmt --all -- --check`；`cargo clippy --workspace --all-targets -- -D warnings`；`cargo test --workspace` 全部通过。
- 边界：烟测只用内存 fake，不访问真实设备/文件系统写操作；文档不承诺未实现能力；不改源码逻辑。

## 测试策略

| 层级 | 覆盖 |
|---|---|
| 纯数据单测（每卡文件内） | 设备信息字段映射与分组、config 行/子命令名称、导航分组、指标卡、badge 色调、OATH 摘要、PHY 更新合并、日志过滤 |
| 状态机集成测试（`tests/workspaces.rs` 现有 + 各卡内部） | PIN set/change、config 写入、Passkey 元数据、OATH touch/全部验证码、PHY driver/order、备份向导 |
| Headless 渲染烟测（T9） | 每个工作区 UI 在 `egui::Context` 上渲染一次不 panic（无显示器 CI 可跑） |
| 现有回归 | `cargo test -p app-gui` 114 个测试保持通过 |
| 手工冒烟（有设备 + 显示器时） | 插入真机：设备信息页字段与 `picokey info` 对照、config show 对照、PIN 修改、Passkey 加载、OATH 验证码、PHY 读取、主题切换、窗口缩放 |

## 风险

1. **egui 0.38 API 细节**（`CornerRadius`/`Margin`/`Frame::new`/`run_ui`）：先写最小 UI 再扩展，每卡以 `cargo check`/`clippy` 早验证；已在计划中记录已确认的 API。
2. **视觉质量无自动化断言**：只能靠纯数据测试 + headless 不 panic；最终观感需要人工在显示器上验收（计划给出对照清单）。
3. **`ctap.rs` 改动面大**：保留 `ui_pin_config` 入口与现有公共字段/方法，先拆页签再改内部；每步跑全量测试。
4. **字段映射错误**（例如把 `min_pin_length` 默认值 4 当成设备值）：一律通过 `AuthenticatorInfo` 的访问器（`min_pin_length()`/`max_pin_length()`），缺失值显示“未提供”，并用 `FakeDevice` 断言。
5. **无新依赖约束**：不使用 `egui_extras`；表格用 `Grid`，折叠用 `CollapsingHeader`，弹窗用 `Window`/`Modal`。
6. **日志脱敏副作用**：消息含 “PIN/credential/OTP” 会被整条脱敏；设备信息刷新只写摘要，不把字段值写日志。
7. **CI 无设备/无显示器**：所有测试用 fake，不创建 eframe 窗口；headless 测试只跑 egui 纯 CPU 渲染。
8. **敏感信息**：设备信息页只读公共字段；复制仅限 VID:PID/AAGUID；不新增日志/导出路径。

## 回滚

- 所有改动集中在 `crates/app-gui`（T9 另加 `docs/GUI.md`），`core-*` 与 Python 工具零改动。
- 每张任务卡独立提交，可单独 `git revert`；T8 之前旧导航仍可用。
- 无数据库/配置迁移，应用状态全在内存，回滚无数据风险。
- 若设计系统需要整体回退：恢复 `theme.rs`/`widgets.rs` 到 T1/T2 之前的提交即可，各工作区功能卡不依赖视觉令牌的语义。
