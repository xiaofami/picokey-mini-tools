# PicoKey GUI 像素级设计规格（Design Spec v2）

> 状态：设计规格 + 任务卡拆分。**本文档只定义规格，不含实现代码。**
> 基线：`crates/app-gui`（eframe/egui 0.38，glow 渲染），HEAD `3dcf53c` + `ctap.rs` 未提交改动。
> 参考范式：VS Code / Linear / Raycast（侧栏）、GitHub Desktop / 1Password（卡片与表单）、
> macOS 系统设置 / Windows 11 设置（分组列表）、Figma / Notion（顶栏与图标按钮）。
> 所有数值单位为逻辑像素（pt），在 1× / 1.5× / 2× 缩放下按 egui 的 pixels_per_point 等比缩放。

## 设计原则

1. **层次靠表面色，不靠边框**：surface-0 → 3 四级明度差承担层次；1px 描边只做弱分隔。
2. **一个强调色**：accent 只用于选中、焦点、主按钮与关键图标；语义色只表达状态。
3. **4px 节奏**：所有间距、尺寸、圆角都是 2 或 4 的倍数（字号除外）。
4. **安静的工具型界面**：无渐变、无玻璃、无大色块；阴影极浅。
5. **中文优先**：中文字体在候选链最前；行高按 1.5× 字号设计。

---

## 1. 颜色体系

### 1.1 命名与 Rust 字段映射

语义 token 使用 kebab-case；`theme::DesignTokens` 的字段建议如下（A 卡落地）：

- v2 新增：`surface_0..3`、`border_subtle`、`border_strong`、`text_primary`、`text_secondary`、`text_tertiary`、`text_disabled`、`accent`、`accent_hover`、`accent_active`、`accent_soft`、`on_accent`、`focus_ring`、`success`/`success_bg`/`success_border`、`warning`/…、`danger`/…、`info`/…。
- **兼容策略**：保留现有字段名并赋新值（`window_bg = surface_0`、`panel_bg = surface_1`、`sidebar_bg = surface_1`、`card_bg = surface_2`、`stroke = border_subtle`、`text = text_primary`、`text_secondary` 不变名、`accent`、`success`、`warning`、`danger`、`info`、`is_dark`）。这样 A 卡不会破坏 `widgets.rs` 与各 workspace 的编译，C/E 卡再逐步迁移到新字段。

### 1.2 Surface 层次

| Token | 用途 | Dark | Light |
|---|---|---|---|
| `surface-0` | 窗口底 / 内容区底 | `#0B0D12` | `#F2F4F7` |
| `surface-1` | 面板：侧栏、顶栏、状态栏、表头、工具条底 | `#11141B` | `#FAFBFC` |
| `surface-2` | 卡片、表格行底、模态框内面板 | `#171B24` | `#FFFFFF` |
| `surface-3` | 输入框、下拉菜单、悬浮层、分段控件槽 | `#1E2430` | `#FFFFFF` |

浅色下 surface-2 与 surface-3 同为白色，靠 1px 边框 + 阴影区分；深色下逐级提亮。

### 1.3 Border

| Token | 用途 | Dark | Light | 对 surface-2 对比度 |
|---|---|---|---|---|
| `border-subtle` | 卡片/输入框/分隔线 | `#232A38` | `#E4E7EC` | 1.20 / 1.24（装饰性，不要求 3:1） |
| `border-strong` | hover 边框、分段控件、复选框 | `#333D4F` | `#C9D0DB` | 1.58 / 1.55 |
| `focus-ring` | 焦点环（2px 外环） | `#6BA6FF` | `#1D5FD6` | 6.99 / 5.74（≥3:1 ✔） |

### 1.4 Text

| Token | 用途 | Dark | Light | 最低对比度（对 surface-2） |
|---|---|---|---|---|
| `text-primary` | 正文、标题、表格主文本 | `#E7EAF0` | `#14181F` | 14.30 / 17.79 |
| `text-secondary` | 说明、表头、未选中导航 | `#9BA6B8` | `#5A6474` | 7.01 / 5.98 |
| `text-tertiary` | 占位符、弱提示、分组小标题 | `#828DA1` | `#656F7F` | 5.15 / 5.08 |
| `text-disabled` | 禁用控件文字 | `#4C5566` | `#B3BAC6` | 2.30 / 1.95（非必要信息，豁免） |

正文与说明文字全部 ≥ 4.5:1；图标 ≥ 3:1。`text-disabled` 只用于禁用态。

### 1.5 Accent（品牌蓝）

| Token | 用途 | Dark | Light |
|---|---|---|---|
| `accent` | 链接、选中图标、焦点、强调文字 | `#6BA6FF` | `#1D5FD6` |
| `accent-hover` | 主按钮 hover、强调 hover | `#245BD1` | `#1D4ED8` |
| `accent-active` | 主按钮按下 | `#1E4EBB` | `#1E40AF` |
| `accent-solid` | 主按钮填充 | `#2F6FED` | `#2563EB` |
| `accent-soft` | 选中/悬停底色（≈ accent 14% 叠在 surface-2 上） | `#1A2740` | `#E8F0FE` |
| `on-accent` | 主按钮文字 | `#FFFFFF` | `#FFFFFF` |

对比度：白字 on `accent-solid` = **4.55:1（Dark）/ 5.17:1（Light）**，均 ≥ 4.5。`accent` 文字对 surface-2 = 6.99 / 5.74。

**叠加规则**（用于 hover/选中，避免再定义一堆色）：
- hover 覆盖层 = accent 8%；选中 = accent 14%；按下 = accent 20%。
- 深色直接使用上表 `accent-soft`；浅色同。其它强度用 `accent_surface(strength)` 现有插值函数。

### 1.6 语义色（5 组，每组 fg / bg / border）

| Tone | Dark fg | Dark bg | Dark border | Light fg | Light bg | Light border |
|---|---|---|---|---|---|---|
| neutral | `#9BA6B8` | `#232A38` | `#333D4F` | `#5A6474` | `#EEF0F3` | `#DDE1E7` |
| success | `#4ADE80` | `#14261C` | `#2B4A33` | `#15803D` | `#EAF7EE` | `#B7E4C4` |
| warning | `#F5B84C` | `#2A2113` | `#4D3D1F` | `#96600A` | `#FDF5E3` | `#F0D9A8` |
| danger | `#FF6B6B` | `#2C1618` | `#55302F` | `#C62828` | `#FDECEC` | `#F5C2C2` |
| info | `#5CB8FF` | `#10222F` | `#23455C` | `#0B62B5` | `#E8F3FC` | `#BBDCF5` |

对比度（fg 对自身 bg）：neutral 5.85 / 5.24，success 9.10 / 4.55，warning 8.94 / 4.87，danger 6.13 / 4.92，info 7.55 / 5.44，全部 ≥ 4.5。

**实心危险按钮**：`danger-solid` Dark `#D1242F`（白字 5.24），hover `#B91C1C`（6.47），active `#991B1B`；Light `#C62828`（5.62），hover `#B91C1C`，active `#991B1B`。

### 1.7 egui Visuals 映射（A 卡）

| Visuals 字段 | 值 |
|---|---|
| `panel_fill` | surface-1 |
| `window_fill` | surface-2（模态）/ surface-3（菜单） |
| `window_stroke` | 1px border-subtle |
| `extreme_bg_color` | surface-3 |
| `faint_bg_color` | Dark: `#141821`；Light: `#F7F8FA` |
| `selection.bg_fill` | accent-soft；`selection.stroke` 1px accent |
| `hyperlink_color` | accent |
| `warn_fg_color` / `error_fg_color` | warning / danger |
| `widgets.inactive` | bg surface-3，边框 border-subtle，文字 text-primary |
| `widgets.hovered` | bg accent 8% 叠 surface-3，边框 border-strong，expansion 1 |
| `widgets.active` | bg accent 14%，边框 accent |
| `widgets.open` | bg accent 10%，边框 border-subtle |
| `widgets.noninteractive` | bg surface-2，边框 border-subtle，文字 text-primary |
| `window_corner_radius` | 12 |
| `menu_corner_radius` | 8 |

---

## 2. 字体与排版

### 2.1 字体族（中文优先回退）

UI（Proportional）候选链，按平台分组、组内顺序即优先级：

| 平台 | 候选（从高到低） |
|---|---|
| 通用首选 | `Noto Sans CJK SC`、`Source Han Sans SC`、`Noto Sans SC` |
| Linux 回退 | `WenQuanYi Micro Hei`、`Noto Sans CJK TC`、`DejaVu Sans` |
| macOS | `PingFang SC`、`Hiragino Sans GB`、`STHeiti` |
| Windows | `Microsoft YaHei UI`、`Microsoft YaHei`、`SimHei` |
| 拉丁补充（可选） | `Inter`、`SF Pro Text`、`Segoe UI`、`Roboto` |
| 最终回退 | egui 内置字体（必须保证不 panic、不方块化已有拉丁文本） |

Mono（验证码、凭据 ID、路径、十六进制）：
`JetBrains Mono` → `SF Mono` → `Cascadia Mono` → `Consolas` → `DejaVu Sans Mono` → egui 内置 monospace；中文回退同 UI 链。
**保留现有 `apply_cjk_font` 的“找不到字体则静默回退”行为，不得 panic。**

### 2.2 字号层级

| 名称 | 字号 | 行高 | 字重 | 用途 |
|---|---|---|---|---|
| app-title | 15 | 22 | 600 | 侧栏品牌 “PicoKey GUI” |
| page-title | 22 | 30 | 650 | 页面大标题 |
| section-title | 15 | 22 | 600 | 卡片/分区标题 |
| body | 13 | 20 | 400 | 正文、表格单元格、按钮 |
| body-strong | 13 | 20 | 600 | 强调正文、选中项 |
| label | 12.5 | 18 | 500 | 表单标签、键值表的键 |
| caption | 11.5 | 16 | 400 | 说明、提示、页脚 |
| caption-strong | 11.5 | 16 | 600 | 表头、徽章文字、分组小标题 |
| group-label | 10.5 | 14 | 650 | 侧栏分组标题 |
| mono | 12 | 18 | 400 | 路径、ID、十六进制 |
| mono-lg | 30 | 36 | 700 | 当前 TOTP/HOTP 验证码 |
| metric-value | 24 | 30 | 650 | 指标卡大数值 |
| nav-item | 13 | 20 | 500 | 导航项 |

> 实现约束：egui 的 `RichText::strong()` 只改颜色，不改变字重。规格中的 600/650 字重以加载到的字体 face 为准；无法提供多字重时，用 `strong()` + 字号/颜色层级表达层级，不得伪造粗体。

### 2.3 对齐与截断

- 键值表：键列左对齐，固定宽 140（两列布局时）；值列左对齐、可换行。
- 表格：文本列左对齐；计数/百分比列右对齐（等宽数字）。
- 长路径/ID：单行，最大宽度 = 容器宽 − 16；中间或尾部省略（`…`）；hover 显示完整 tooltip。
- 验证码/凭据 ID 一律 mono；验证码不得被复制按钮带出（保持现有安全语义）。
- 中英混排行高按 1.5× 字号；段落最大宽度 720（超过换行），避免超宽文本行。

---

## 3. 间距与栅格

### 3.1 尺度

| Token | 值 | 典型用途 |
|---|---|---|
| `space-1` | 4 | 图标与文字、徽章点与文字、行内微调 |
| `space-2` | 8 | 控件间距、卡片内元素、表单行距 |
| `space-3` | 12 | 卡片间距、两栏间距的一半、表格单元水平内边距 |
| `space-4` | 16 | 卡片 padding、页面左右 padding（紧凑） |
| `space-5` | 20 | 页面上下 padding、模态 padding |
| `space-6` | 24 | 页面 padding、分区之间 |
| `space-8` | 32 | 空状态、页面顶部大留白 |

### 3.2 应用规则

- **内容区 padding**：`24`（宽 ≥ 1100）／`16`（紧凑 < 1100）；底部额外 24，保证滚动到底有呼吸。
- **页面纵向节奏**：页头 → 16 → 第一个区块；区块之间 24；卡片之间 12；卡片内标题与正文 8。
- **卡片 padding**：16（默认）／12（指标卡、紧凑卡）。
- **表单**：标签与输入同一行（标签最小宽 96、理想 120）；行内控件间距 8；表单行之间 10；表单组之间 16。
- **侧栏**：左右 padding 12；品牌头下 12；分组之间 16；分组标题与首项 4；导航项之间 2；底部区上 12。
- **顶栏**：左右 padding 16；高度 44。
- **状态栏**：左右 padding 12；高度 26。
- **两栏布局断点**：内容宽 ≥ 640 时启用（PIN 管理页现有阈值保持）；左右栏间距 16。

---

## 4. 控件尺寸

| 控件 | 高度 | 宽度 | 其他 |
|---|---|---|---|
| 主/次按钮 | 32 | 内容自适应（padding 14 横向） | 圆角 6 |
| 小按钮（表格内、工具条） | 24 | 自适应（padding 8） | 字号 12 |
| 图标按钮 | 28 | 28 | 图标 16 |
| 小图标按钮 | 24 | 24 | 图标 14 |
| 输入框（单行） | 30 | 默认 200；路径 320；窄数值 48–64 | 圆角 6 |
| 输入框（多行） | ≥ 72 | 自适应 | padding 8×10 |
| 下拉触发器 | 30 | 同输入框 | 右侧 chevron 14 |
| 下拉菜单项 | 28 | 菜单宽 = 触发器宽（最小 120） | 圆角 4 |
| 复选框 | 16×16 | 标签 13 | 圆角 4 |
| 导航项 | 34 | 侧栏宽 − 24 | 图标 16，圆角 6 |
| 页签（underline） | 36 | 自适应（padding 12） | 下划线 2 |
| 分段控件 | 30（槽）/ 26（段） | 自适应 | 圆角 6 / 4 |
| 徽章 | 20 | 自适应（padding 8） | 胶囊圆角，字号 11.5 |
| 表格表头 | 32 | — | 单元格 padding 8×12 |
| 表格行 | 30（普通）/ 34（含徽章） | — | 单元格 padding 6×12 |
| 指标卡 | 96（最小） | 最小 180 | padding 14，圆角 10 |
| 卡片 | 自适应 | 全宽或网格列 | padding 16，圆角 10 |
| 折叠头 | 36 | 全宽 | chevron 14 |
| 工具条 | 最小 40 | 全宽 | padding 8×12 |
| 状态栏 | 26 | 全宽 | 三段 |
| 进度条 | 6（轨道） | 全宽 | 圆角 3 |
| 模态框 | 自适应 | 420（普通）/ 480（强确认） | padding 20，圆角 12 |
| Toast | 自适应 | 320 | padding 12，圆角 10 |
| 滚动条 | 宽 10 | — | 圆角 5，最小 thumb 24 |
| 分隔线 | 1 | 全宽 | border-subtle |

**图标尺寸**：导航 16；面包屑/页头内联 16；卡片标题 16；页面标题 20；指标卡 20；内联（表格、行内）14；按钮内 14；空状态 32。

---

## 5. 圆角与阴影

### 5.1 圆角

| 元素 | 圆角 |
|---|---|
| 输入框、按钮、下拉、分段控件、导航项、页签 chip、工具条 | 6 |
| 卡片、指标卡、表格外框、Toast、下拉菜单 | 10 |
| 模态框 | 12 |
| 徽章 | 999（胶囊） |
| 复选框 | 4 |
| 进度条 | 3 |
| 滚动条 | 5 |

### 5.2 阴影（offset x/y、blur、spread、color）

| 层级 | Dark | Light |
|---|---|---|
| card | `0 1 2 0 rgba(0,0,0,0.20)` | `0 1 2 0 rgba(16,24,40,0.06)` |
| dropdown / popup | `0 4 12 0 rgba(0,0,0,0.35)` | `0 4 12 0 rgba(16,24,40,0.12)` |
| modal | `0 12 32 0 rgba(0,0,0,0.45)` | `0 12 32 0 rgba(16,24,40,0.18)` |
| toast | `0 6 20 0 rgba(0,0,0,0.35)` | `0 6 20 0 rgba(16,24,40,0.12)` |

egui 的 `Shadow` 只有 offset/blur/spread/color；上述 blur 直接映射。卡片阴影必须极浅，深色下也不能发灰。

---

## 6. 组件规格

> 每个组件给出结构、尺寸与状态。状态缩写：N 普通、H hover、A 按下、D 禁用、F 焦点。
> 所有组件都必须支持键盘焦点（F）与 `Sense::click`；纯展示元素用 hover 光标默认值。

### 6.1 主按钮（Primary）

- 结构：`[图标 14 (可选)] 6 [文字 13/500]`，居中对齐。
- 尺寸：高 32，padding 6×14，圆角 6。
- 状态：
  - N：填充 accent-solid，文字 on-accent，无边框。
  - H：填充 accent-hover。
  - A：填充 accent-active，内部内容下移 1px。
  - D：填充 surface-3，文字 text-disabled，无阴影。
  - F：外环 2px focus-ring（offset 1px），内保留 1px on-accent 内描边。

### 6.2 次按钮（Secondary）

- 结构同主按钮。
- N：填充 surface-3，1px border-subtle，文字 text-primary。
- H：底色 accent 8%，边框 border-strong。
- A：底色 accent 14%，边框 accent。
- D：填充 surface-2，文字 text-disabled，边框 border-subtle。
- F：2px focus-ring。

### 6.3 幽灵/文字按钮（Ghost）

- 高 24–28，无底色无边框，文字 text-secondary，padding 4×8。
- H：底色 accent 8%，文字 text-primary。A：accent 14%。D：text-disabled。
- 用途：表格行内“删除…”、卡片“收起/展开”、“全部展开/折叠”。

### 6.4 危险按钮（Danger）

- 实心：填充 `danger-solid`，白字，H hover 红，A active 红。
- 柔和（危险卡内默认）：填充 danger-bg，1px danger-border，文字 danger。
- 必须配强制确认（现有 `ConfirmGate` 语义不变）。

### 6.5 图标按钮（Icon Button）

- 28×28，圆角 6，图标 16 居中，无文字。
- N：透明底，图标 text-secondary。
- H：底 accent 8%，图标 text-primary。
- A：底 accent 14%，图标 accent。
- D：图标 text-disabled。
- F：2px focus-ring。
- 必须带 tooltip（`on_hover_text`，延迟 0.4s，tooltip 见 6.24）。

### 6.6 输入框（Text Input）

- 高 30，padding 6×10，圆角 6，背景 surface-3，1px border-subtle，文字 13 text-primary，placeholder text-tertiary。
- N：如上。H：边框 border-strong。F：边框 accent + 2px focus-ring。
- D：背景 surface-2，文字 text-disabled。
- 错误：边框 danger；下方 4 处 11.5px danger 文案。
- 多行：最小高 72，padding 8×10，垂直滚动。

### 6.7 Secret 输入框

- 输入框 6.6 + 右侧内嵌眼睛图标按钮（24×24，图标 Eye/EyeOff 14，位置：右 padding 4）。
- 输入区右侧额外留 28 避免文字被按钮遮挡。
- 掩码字符 `•`；切换可见只影响显示，不改变 `SecretInput` 的 zeroize 语义。
- 不允许复制按钮；不允许写入 tooltip 或状态栏。
- 操作成功后清空并重绘为掩码态。

### 6.8 下拉（ComboBox）

- 触发器：同输入框 30 高，右侧 ChevronDown 14（距右 8），文字 13。
- 菜单：surface-3，圆角 10，1px border-subtle，popup 阴影，padding 4，最大高 320（超出滚动）。
- 选项：高 28，padding 6×10，圆角 4，文字 13 text-primary。
  - H：底 accent 8%。选中：底 accent-soft，文字 text-primary，左侧 Check 14 accent。
  - D：text-disabled。
- 菜单项之间 0 间距；分组标题用 group-label + 上下 6。

### 6.9 复选框（Checkbox）

- 框 16×16，圆角 4，1.5px border-strong，背景透明（浅色白）。
- 选中：填 accent-solid，Check 12 白色；半选：横线 12 白色。
- H：边框 accent。F：2px focus-ring。D：边框 text-disabled，标签 text-disabled。
- 标签 13 text-primary，与框间距 8；整行可点（包括标签）。

### 6.10 页签（Tabs，underline）

- 容器：高 36，底部 1px border-subtle；页签间距 4。
- 页签：padding 0×12，文字 13/500。
  - N：text-secondary。H：text-primary + 底 2px border-strong。
  - 选中：text-primary + 底 2px accent。
  - D：text-disabled。
  - F：2px focus-ring（内缩 2）。
- 可选左侧图标 16（现 PIN/策略/危险页签用图标）。

### 6.11 分段控件（Segmented）

- 槽：高 30，背景 surface-3，圆角 6，padding 2，1px border-subtle。
- 段：高 26，圆角 4，padding 0×10，文字 13。
  - 选中：背景 surface-2，文字 text-primary，card 阴影。
  - 未选中：透明，文字 text-secondary；H 文字 text-primary。
- 用途：Passkey 树形/表格、备份模式切换、主题切换（可选）。

### 6.12 导航项（Nav Item）

- 高 34，圆角 6，左 padding 10，图标 16 + 8 + 文字 13/500。
- N：透明底，图标 text-secondary，文字 text-secondary。
- H：底 accent 8%，图标 text-primary，文字 text-primary。
- 选中：底 accent-soft，左侧 2px accent 条（高 16，垂直居中，圆角 1），图标 accent，文字 text-primary/600。
- A：底 accent 14%。
- D：图标/文字 text-disabled。
- F：2px focus-ring。
- 紧凑模式（<1100）：只显示图标（16）居中，tooltip 显示名称；行高不变。

### 6.13 卡片（Card）

- 容器：surface-2，1px border-subtle，圆角 10，padding 16，card 阴影。
- 标题行：图标 16 accent + 8 + 标题 15/600 text-primary；标题行下 8。
- 可选右侧动作（徽章/图标按钮）。
- 卡片之间 12；卡片不得嵌套超过 2 层（危险区可嵌套在卡片内一层）。

### 6.14 指标卡（Metric Card）

- 最小宽 180，最小高 96，padding 14，圆角 10。
- 结构：`[图标 20 语义色] 6 [标题 11.5 text-secondary]` → 数值 24/30/650（语义色）→ 提示 11.5 text-tertiary（最多 2 行，尾部省略）。
- H（可点击时）：边框 border-strong，底色 accent 4%。
- 网格：可用宽 ≥ 880 → 4 列；< 880 → 2 列；间距 12。

### 6.15 徽章（Badge，5 色调）

- 高 20，padding 2×8，胶囊圆角，文字 11.5/600，无边框（默认）。
- 可选前置圆点 6（badge-dot 变体，点与文字间距 4）。
- 色值见 1.6；neutral 用 text-secondary + neutral bg。
- 变体 `outline`：透明底 + 1px 对应 border + fg 文字（用于表格内状态）。
- 徽章不换行；超长时截断并 tooltip。

### 6.16 表格（Table）

- 外框：1px border-subtle，圆角 10；表头单独 surface-1。
- 表头：高 32，文字 11.5/600 text-secondary，单元格 8×12；底部 1px border-subtle。
- 行：高 30（含徽章 34），单元格 6×12，文字 13 text-primary。
- 斑马纹：偶数行（第 2、4…行）填充 Dark `#141821` / Light `#F7F8FA`。
- H 行：accent 6%。
- 选中行：accent 12% + 首列文字 accent/600（egui 无整行选中时用首列 `selectable_label`）。
- 空表：显示空状态（6.21），不渲染表头。
- 列宽策略：固定列（项目 140、状态 110、操作 96）+ 弹性列（详情/名称）。超宽时水平滚动（`ScrollArea::horizontal`）。
- 表头必须加 `strong()` 但字号仍为 11.5。

### 6.17 折叠头（Collapsible Header）

- 高 36，整行可点，圆角 6。
- 左：ChevronRight/Down 14（折叠/展开），8，标题 13/600，8，计数徽章（可选）。
- H：底 accent 6%。F：2px focus-ring。
- 内容缩进：卡片内 0；独立分组 12。展开/折叠动画时长 120ms（egui 无内建动画时可即时切换，不做假动画）。

### 6.18 工具条（Toolbar）

- 最小高 40，padding 8×12，背景 surface-1，1px border-subtle，圆角 8。
- 内容 `horizontal_wrapped`，控件间距 8；右侧辅助文字 11.5 text-tertiary（`ui.with_layout(right_to_left)`）。
- 工具条之间 12；工具条与首个卡片 12。

### 6.19 状态栏（Status Bar）

- 高 26，背景 surface-1，顶部 1px border-subtle，左右 padding 12。
- 三段：
  - 左（flex 起始）：最近操作，11.5 text-secondary，单行截断。
  - 中（居中，可空）：上下文提示（如“r 刷新 · t 主题 · q 退出”），11.5 text-tertiary。
  - 右（右对齐）：后端徽章（高 18，badge-dot）+ 8 + 版本 `v0.1.0`（mono 11 text-tertiary）+ 8 + 主题名（11.5 text-tertiary）。
- 分隔点用 4 的圆形 `·`，不用竖线。

### 6.20 通知（Notification / Toast）

- **Toast**（右下浮层）：宽 320，padding 12，圆角 10，surface-3 + toast 阴影；左侧 4px 语义色条（圆角 2）。
  - 结构：标题行（语义色图标 14 + 标题 12/600 + 右关闭图标按钮 24×24）→ 4 → 正文 12 text-secondary（最多 3 行）。
  - 停留 4s 自动消失；hover 暂停；最多同时 3 条，垂直堆叠 8。
- **通知行**（仪表盘/日志）：高 26，`徽章(级别) + 8 + 文本 12 text-primary`，行间 4；hover 底 accent 4%。
- 级别映射：info → info、success → success、warn → warning、error → danger。

### 6.21 空状态（Empty State）

- 垂直 padding 32，水平居中，最大宽 360。
- 图标 32（线框图标，text-tertiary）或 40（emoji 兜底）；下 8。
- 标题 13/600 text-primary；下 4；说明 11.5 text-tertiary（可 2 行）。
- 可选次按钮（高 28）。
- 用于：空表格、无日志、未加载配置、搜索无结果。

### 6.22 危险卡片（Danger Card）

- 容器：danger-bg 背景，1px danger-border，圆角 10，padding 16。不投影。
- 标题行：WarningCircle 16 danger + 8 + 标题 15/600 danger；下 8。
- 正文 13 text-primary；说明 11.5 text-tertiary。
- 动作按钮：柔和危险按钮（6.4），必须位于卡片内底部，与说明间距 8。
- 嵌套：最多一层（外层普通卡片内）。

### 6.23 进度条（Progress Bar）

- 轨道高 6，圆角 3，背景 surface-3，1px border-subtle（可选）。
- 填充：accent，圆角 3；不确定态用左右往返动画（egui `animate(true)`）。
- 标签：条上方 4，11.5 text-secondary，左标签 + 右百分比（mono 11.5）。
- 宽度全宽（卡片内）。

### 6.24 Tooltip

- 背景 surface-3，1px border-subtle，圆角 6，padding 6×8，文字 11.5 text-primary，popup 阴影。
- 最大宽 280，自动换行；延迟 0.4s（egui 默认即可）。

### 6.25 模态确认框（Modal / Confirm）

- **普通确认**（退出）：宽 420，padding 20，圆角 12，surface-2，modal 阴影；标题 16/600；正文 13 text-secondary；底部按钮右对齐：取消（次按钮）→ 确认（主按钮，间距 8）。
- **强确认**（RESET/DELETE/BOOTSEL/BACKUP/RESTORE/FLASH/AUDIT/EXPORT）：
  - 宽 480；标题行 WarningCircle 16 warning + 8 + 标题 16/600。
  - 警告文本 13 warning。
  - 对象行 12 text-secondary（`对象：…`）。
  - 触摸提示 11.5 text-tertiary。
  - 输入标签 13：`请输入 RESET 以确认：`；输入框 30 高，非密码。
  - 错误文本 11.5 danger。
  - 按钮：取消（次）→ 确认执行（实心危险，`danger-solid`）。
- 遮罩：Dark `rgba(0,0,0,0.55)`；Light `rgba(16,24,40,0.35)`。
- 位置：窗口中心（anchor center）；Esc = 取消；Enter = 提交（仅当输入匹配）。

### 6.26 分隔线

- 1px border-subtle，上下各留 8（`ui.separator()` 后按上下文补 4–8）。
- 分组之间优先用间距而不是分隔线；分隔线只用于工具条/页签/长表单分节。

### 6.27 滚动条

- 宽 10，槽透明；thumb border-strong（hover 时 text-tertiary），圆角 5，最小长 24。
- 内容滚动区统一 `ScrollArea::vertical().auto_shrink([false,false])`。

---

## 7. 图标规格

### 7.1 网格与几何

- 统一 **24×24 逻辑网格**，所有图标在此网格上设计，再等比缩放到 16/20/24。
- 安全区：图形落在 `2..22` 内；常用范围 `3..21`；细节点不得贴边。
- 线宽（渲染时按目标尺寸分档）：

| 目标尺寸 | 网格线宽 | 实际线宽（逻辑 px） |
|---|---|---|
| 14 | 1.6 | 1.0（最小可见线宽，允许 1.0） |
| 16 | 1.75 | 1.25 |
| 20 | 1.75 | 1.5 |
| 24 | 1.75 | 1.75 |

  实现公式：`line_width = max(1.0, 1.75 * size / 24.0)`（14→1.02、16→1.17 取 1.25 档、20→1.46、24→1.75）。
- 端点与拐角：**round**（用半径 = 线宽/2 的实心圆补点，保留现有 Pen::cap 做法）。
- 视觉重量一致原则：
  - 圆形类外接直径 17（r = 8.5）；方形类 14–17；三角形类 18。
  - 同类图标笔画数 2–5，细节最小间隙 ≥ 2 网格单位。
  - 实心点直径 2–3.2；不用大面积填充（除选中/徽章点）。
  - 图标在 16px 下仍应可辨识：细节少于 3 个时优先简化。
- 对齐：图标矩形与相邻文字基线垂直居中（`rect.center().y`）。

### 7.2 现有 26 个 IconKind 绘制要点

| IconKind | 要点（24 网格坐标） |
|---|---|
| Dashboard | 四宫格 4 个圆角方块 6.5×6.5，圆角 2，位置 (4,4)/(13.5,4)/(4,13.5)/(13.5,13.5)，间距 3 |
| Device | 芯片本体 rect(7,7)-(17,17) 圆角 2；上下左右各 3 根引脚（长 3.5）；中心实心点 r1.2 |
| Shield | 六点盾牌 (12,3)(19,6.2)(19,11)(12,21)(5,11)(5,6.2)；内部对勾 (8.6,11.4)(11,13.8)(15.4,9) |
| Passkey | 钥匙：左下手柄圆 r3.6 @(8,16)；斜杆到 (19.5,4.5)；两道齿 |
| Oath | 时钟：圆 r8.2 @(12,12)；分针到 (12,6.8)；时针到 (16.2,14) |
| Led | 灯泡：玻璃圆 r5 @(12,9)；灯颈两道竖线；底座两条横线；底部短线 |
| Backup | 下载：竖线 (12,3)-(12,13.5)；箭头折线；托盘 U 形 (4.5,16.5)-(4.5,20.5)-(19.5,20.5)-(19.5,16.5) |
| Offline | 扳手：开口弧 r4.5 @(15.5,8.5) 30°–250°；手柄到 (4,20) |
| Log | 列表：3 个实心点 r1 @x5，y 6.5/12/17.5；三条横线到 x20/20/16 |
| Help | 圆 r8.5；问号曲线 9 点（顶部弧→下行→点）；实心点 r1 @(12,16.8) |
| Refresh | 弧 r6.8 40°–320°；箭头头部在缺口 (17.2,7.6)，方向切向 |
| Sun | 中心圆 r4.4；8 条射线 r7→r9.4，每 45° |
| Moon | 新月：外弧 r7.5 @(11,12) 55°–305° + 内弧 r6.2 @(16.5,12) 258.9°–101.1°，闭合 |
| Copy | 双矩形 (8.5,3.5)-(20.5,15.5) 与 (3.5,8.5)-(15.5,20.5)，圆角 2，偏移 5 |
| Check | 折线 (4.5,12.5)(9.5,17.5)(19.5,6.5) |
| Warning | 三角 (12,3.2)(21,20)(3,20)；感叹号竖线 (12,9)-(12,14)；点 r1 @(12,17) |
| Danger | 圆 r8.5；叉线 (8.7,8.7)-(15.3,15.3) 与反向 |
| ChevronDown | 折线 (6,9)(12,15)(18,9) |
| ChevronRight | 折线 (9,6)(15,12)(9,18) |
| Usb | 三叉戟：底部实心点 r1.6 @(12,20)；主干到 (12,4)；顶部箭头；左分支到 (8,8) + 点 r1.3；右分支到 (16,5.8) + 点 |
| Lock | 锁体 rect(4.5,10.5)-(19.5,20.5) 圆角 2；锁梁半圆 r4.2 180°–360° @(12,10.5)；钥匙孔点 r1.2 + 竖线 |
| Pin | 图钉：顶帽 rect(7.5,3.5)-(16.5,6) 圆角 2；两侧收窄到 y12.5；横线 (8,12.5)-(16,12.5)；针到 (12,20.5) |
| Export | 上传：竖线 (12,14)-(12,3.5)；箭头；托盘同 Backup 但向上 |
| Search | 圆 r6.5 @(10.5,10.5)；手柄 (15.2,15.2)-(20.5,20.5) |
| Trash | 盖线 (3.5,6.5)-(20.5,6.5)；提手 (9,6.5)(9,3.5)(15,3.5)(15,6.5)；桶身梯形；两条竖线 |
| Plus | 十字 (12,4)-(12,20) 与 (4,12)-(20,12) |

### 7.3 建议新增 IconKind（12 个）

| IconKind | 用途 | 绘制要点 |
|---|---|---|
| ChevronUp | 展开态/向上 | ChevronDown 镜像：(6,15)(12,9)(18,15) |
| ChevronLeft | 返回/折叠 | ChevronRight 镜像：(15,6)(9,12)(15,18) |
| Settings | 设置/策略 | 齿轮：圆 r3 @(12,12) + 外圆 r7 的 8 齿（每齿 2 线，简化为 6 齿） |
| Info | 信息提示 | 圆 r8.5；竖线 (12,10.5)-(12,16)；点 r1 @(12,7.5) |
| Eye | 显示密码 | 眼形：上下两条弧（r9，±30°）交于 (3,12)/(21,12)；瞳孔圆 r2.8 |
| EyeOff | 隐藏密码 | Eye + 斜线 (4,20)-(20,4)，斜线两侧破开眼形（用背景色 2px 间隙或断开弧） |
| Filter | 过滤 | 漏斗：折线 (3.5,5)(20.5,5)(14,12.5)(14,19)(10,20.5)(10,12.5) 闭合 |
| Sort | 排序 | 上下双箭头：左竖线 (8,4)-(8,20) + 上箭头；右竖线 (16,4)-(16,20) + 下箭头 |
| Upload | 上传/导入 | 同 Export 的箭头向上出托盘（与 Export 复用几何，语义区分靠上下文） |
| Download | 下载/导出 | 同 Backup 的箭头向下入托盘 |
| CheckCircle | 成功 | 圆 r8.5 + Check 缩小到 (7.5,12.2)(10.6,15.2)(16.5,8.6) |
| WarningCircle | 危险卡片/错误 | 圆 r8.5 + 感叹号竖线 (12,7.5)-(12,13)；点 r1 @(12,16.5) |

> 新增图标必须同步更新 `ALL_ICONS`、`label()`、`draw()` 与 `all_lists_every_kind_once` 的数量断言；不得改变已有变体的顺序（app.rs 的 `workspace_icon` 映射依赖变体存在，不依赖顺序）。

### 7.4 应用图标（窗口图标）

- 保持现有 64×64 纯 Rust 生成：圆形渐变蓝底 + 浅色钥匙孔；v2 规格：圆心 (32,32)，半径 30，渐变 `#123E6E → #2A8C8C`（对角左上→右下），钥匙孔头部 r7.5 @(32,25)、柄部向下变宽；边缘 1px 抗锯齿。
- 不引入外部图片资源。

---

## 8. 导航信息架构

### 8.1 侧栏结构（宽 240；紧凑 180）

```
┌ 侧栏 (surface-1, 右 1px border-subtle) ─────────┐
│ 12 padding                                      │
│ [Passkey 20 accent]  PicoKey GUI  15/600        │ 品牌头 高 40
│                      原生 Rust 管理工具 11.5    │
│ 8                                               │
│ [徽章: 硬件后端 3/4 / 演示后端]                   │ 20 高
│ 12 ── 1px 分隔线 ── 12                           │
│ 概览                            group-label     │ 10.5/650 text-tertiary
│   [▦] 仪表盘                     nav 34          │ 选中：accent-soft + 左条
│ 设备                                            │
│   [芯片] 设备信息                                │
│   [盾] 安全与配置                                │
│ 凭据                                            │
│   [钥匙] Passkey                                │
│   [时钟] OATH / TOTP / HOTP                      │
│ 硬件与备份                                       │
│   [灯] EF_PHY / LED                             │
│   [下载] 备份 / 恢复 / 刷固件                     │
│ 工具                                            │
│   [扳手] 离线工具 / 安全审计                      │
│   [列表] 操作日志                                │
│ 帮助                                            │
│   [问号] 帮助 / 关于                             │
│ （弹性空白）                                     │
│ 快捷键 r/t/q（caption，可折叠）                   │
│ [主题：深色（t）] 次按钮 28                       │
│ 敏感值不写入日志 11.5 text-tertiary              │
└─────────────────────────────────────────────────┘
```

### 8.2 分组、顺序与图标映射（与 `NAV_GROUPS` 一致）

| # | 分组 | 页面 | 图标 |
|---|---|---|---|
| 1 | 概览 | 仪表盘 | Dashboard |
| 2 | 设备 | 设备信息 | Device |
| 3 | 设备 | 安全与配置 | Shield |
| 4 | 凭据 | Passkey | Passkey |
| 5 | 凭据 | OATH / TOTP / HOTP | Oath |
| 6 | 硬件与备份 | EF_PHY / LED | Led |
| 7 | 硬件与备份 | 备份 / 恢复 / 刷固件 | Backup |
| 8 | 工具 | 离线工具 / 安全审计 | Offline |
| 9 | 工具 | 操作日志 | Log |
| 10 | 帮助 | 帮助 / 关于 | Help |

分组不可为空、并集必须等于 `Workspace::ALL`（保持现有测试不变量）。

### 8.3 顶栏（高 44）

```
[当前页图标 16 accent]  8  分组名 11.5 text-secondary  6  ›  6  页面名 13/600   [弹性]   [刷新 28] 8 [主题 28]
```

- 左右 padding 16，底部 1px border-subtle，背景 surface-1。
- 面包屑只在顶栏出现，页面内页头不重复“分组”。
- 右侧动作：刷新当前页（r）、切换主题（t）；均为图标按钮 + tooltip。
- 紧凑模式（<1100）：隐藏分组名，只保留 `页面名`。

### 8.4 状态栏（高 26，三段）

- 左：最近一次操作的状态文字（最多 1 行，截断，text-secondary）。
- 中：上下文提示（默认 `r 刷新 · t 主题 · q 退出`，text-tertiary；窄窗口隐藏）。
- 右：后端徽章 `后端 N / M`（dot 6 + 文字 11.5，dot 色 = success/warning/neutral）+ 8 + `v0.1.0`（mono 11）+ 8 + `深色`（11.5）。

---

## 9. 每页布局规格

> 所有页面都在 `CentralPanel → ScrollArea::vertical` 内，内容宽 = 窗口宽 − 侧栏宽 − 2×页面 padding。
> 断点：宽 ≥ 1100 为“宽”，< 1100 为“紧凑”。页头统一：标题 22/650 + 描述 13 text-secondary（最多 2 行）+ 16 + 1px 分隔线 + 16。

### 9.1 仪表盘

纵向节奏（间距值）：

1. **页头**：`仪表盘` + 描述；页头右侧放图标按钮“刷新 28”（与标题同一行，右对齐）。
2. `16` → **指标卡网格**：4 张（设备连接 / PIN 状态 / OATH 账户 / resident 凭据）。
   - 宽 ≥ 880：4 列 × 1 行；否则 2×2。卡片最小 180，间距 12。
   - 数值用语义色：success/warning/danger/info/neutral；占位 `—`。
3. `20` → **快捷操作**：section header（ChevronRight 15 + 标题 15/600 + 说明 11.5）。
   - `8` → 按钮行：5 个次按钮（设备信息 / 安全与配置 / Passkey / OATH / 备份），图标 14 + 文字 13，间距 8，自动换行。
4. `20` → **后端探测**：section header（Search）+ `8` → 表格（3 列：项目 140 / 状态 110 / 详情 flex；5 行；斑马纹）。
5. `20` → **设备后端**：section header（Usb）+ `8` → 表格（4 行，同上）。
6. `20` → **最近操作**：section header（Log）+ `8` → 通知行列表（最多 6 条，行高 26，倒序最新在上，空则空状态“暂无通知”）。
7. 底部 `24`。

### 9.2 设备信息

1. **页头**（本页自带，app.rs 不重复）：`设备信息` + 描述 + 分隔线。
2. **关键摘要卡**：card（padding 16），标题行 Dashboard 16 + `关键摘要` 15/600；`8` → 芯片流：
   - chip 结构：键 11 text-tertiary + 4 + 值 13/600 text-primary；chip 间距 12×8（换行）；10 项。
   - 值过长（AAGUID）截断为前 8 字符 + `…`，hover tooltip 全文。
3. `12` → **工具条**：刷新（次按钮 32）、复制 VID:PID（次 32，禁用态）、复制 AAGUID（次 32，禁用态）、状态徽章（20）、可选“已复制 …” caption。
4. `8` → 状态行（11.5；成功 text-secondary，失败 warning）。
5. `12` → **六组折叠卡片**（device / firmware / pin / limits / options / algorithms），每组：
   - card，标题行图标 16 accent + 标题 15/600；右侧 `收起/展开` 幽灵按钮 24 + `N 项` neutral 徽章 20。
   - 展开内容：键值两列（键 140 宽，label 12.5 text-secondary；值 13 text-primary）；`options` 组两列均分；可复制行：mono 12 值 + `复制` 小按钮 24。
   - 卡片间距 12；组内行距 4（Grid spacing [16, 8]）。
6. 底部 `24`。

### 9.3 安全与配置

1. **工具条**：`刷新设备信息`（次 32）+ 右侧提示 `PIN 只存在于内存…` 11.5 text-tertiary。
2. `8` → **页签栏**：3 个 underline 页签（图标 16 + 文字）：PIN 管理 / 策略配置 / 危险操作；下边框 1px。
3. `12` → 页签内容：
   - **PIN 管理**（宽 ≥ 640 两栏）：
     - 左栏（62%，360–560）：`PIN 状态`卡（徽章行：状态/重试/锁定/提示，间距 8；`6`；键值表）→ `12` → `PIN 操作`卡（secret 输入 ×2–3，行距 10；长度提示 11.5；`8`；主按钮）。
     - 右栏（38%，≥200）：`策略摘要`卡（徽章流：alwaysUv/clientPin/…/resident 剩余）→ `12` → `提示`卡（项目符号行，行距 8）。
     - < 640：单栏顺序 = 状态 → 表单 → 策略 → 提示。
   - **策略配置**：`只读配置（getInfo）`卡（说明 11.5 + 键值表 14 行）→ `12` → `可修改项（需要 PIN）`卡（secret PIN 行；`8`；min 长度 DragValue + 两个复选框（行距 8）；`8`；按钮行：写入配置（主）、alwaysUv 切换（次）；说明 11.5）。
   - **危险操作**：危险卡（最大宽 640）：标题 + 说明两行 + `8` + `重置设备…`（柔和危险按钮）。
4. `12` → 状态行（若存在）。
5. 强确认模态（见 6.25）。

### 9.4 Passkey

1. **PIN 行**：Lock 16 text-secondary + `PIN` 12.5 + secret 输入（240）+ 眼睛按钮 24。
2. `8` → **过滤行**：Search 16 + `RP 过滤` 12.5 + 输入（flex，hint 留空=全部）+ `加载`（主按钮 32）。
3. `8` → **视图行**：`视图` 12.5 + 分段控件（树形 / 表格）+ `全部展开`/`全部折叠` 幽灵按钮 24（仅树形且非空）。
4. `8` → **库存徽章行**：`已存 X / 还可存 Y` info 徽章 + `已满…` warning 徽章。
5. `12` → **列表**：
   - 树形：每个 RP 折叠头（36 高，Chevron 14 + RP 名称 13/600 + 计数 11.5 text-tertiary + 错误 warning 徽章）；凭据行（28 高，缩进 16，选中态 accent-soft，文字 13；右侧元数据 11.5 text-tertiary；`删除…` 幽灵 24）。
   - 表格：7 列（RP / 用户 / 凭据 ID / credProtect / largeBlobKey / 第三方支付 / 操作），行高 30，斑马纹，选中首列 accent。
   - 空：空状态“暂无 resident passkey（或尚未加载）”。
6. `12` → **详情卡**：标题 Passkey 16 + `Passkey 详情`；右侧展开/收起幽灵；键值两列（键 strong 13，值 13）；`8`；按钮行（复制凭据 ID 次按钮 + `已复制` success 徽章）；凭据 ID 全文 mono 12 可换行。
7. `12` → **导出卡**：标题 Export 16 + `导出元数据`；路径行（标签 12.5 + 输入 flex 360 + hint）；`8`；按钮行（导出 JSON 主、导出 CSV 次）+ 说明 11.5。
8. `12` → 状态行；强确认模态。

### 9.5 OATH / TOTP / HOTP

1. **摘要卡**：Oath 16 + `OATH 摘要`；键值表（版本/设备名/读卡器/access code/算法/账户数），键 140。
2. `8` → **连接行**：`连接 / 刷新`（主按钮 32）+ 说明 11.5。
3. `8` → **access code 行**：`access code` 12.5 + secret 输入（240）+ 眼睛 24 + `验证`（次按钮 32）。
4. `12` → 分隔线 → **账户列表** section header（Oath 15 + 标题）；`8` → `生成全部`（次按钮 32）+ 说明 11.5。
5. `8` → **账户表格**（5 列：账户 flex / 类型 64 / 算法 72 / 验证码 120 mono / 操作 96；行高 30；选中首列 accent；空则弱提示）。
6. `8` → **当前验证码卡**（若选中并生成）：标题 `名称（TOTP）`；`6` → 验证码 mono-lg 30/700 居中；`6` → 进度条（TOTP，高 6，文字 `Ns 后刷新`）或 HOTP 行（计数器 12 + `推进 HOTP 计数器` 次按钮）。
7. `8` → **生成行**：`生成验证码`（主 32）+ `周期` 12.5 + DragValue（48）+ 说明 11.5。
8. `12` → 分隔线 → **新增账户** section（Plus）：
   - 行 1：名称 12.5 + 输入（flex）+ `secret 为十六进制` 复选框。
   - 行 2：secret 12.5 + secret 输入（flex）+ 眼睛。
   - 行 3：类型下拉（96）+ 算法下拉（96）+ 位数下拉（64）+ `需要触摸（touch）` 复选框 +（HOTP 时）计数器 DragValue。
   - 行 4：`或 otpauth URI` + 输入（360）+ `添加`（主 32）。
9. `12` → 分隔线 → **重命名** section（Passkey 图标）：旧名输入 + 新名输入 + `重命名`（次 32）。
10. `12` → 分隔线 → **access code 管理** section（Lock）：secret 输入 + 眼睛 + 算法下拉 + `设置`（主 32）+ `清除`（次 32）。
11. `12` → **危险卡**：`清空 OATH 数据…` 柔和危险按钮。
12. `12` → 状态行；强确认模态。

### 9.6 EF_PHY / LED

1. **工具条**：Refresh 16 + `读取 EF_PHY`（次 32）+ 说明 11.5。
2. `12` → **字段卡**（有数据时）：Led 16 + `EF_PHY 字段`；3 列表格（字段 140 / 值 hex flex mono / 说明 flex；表头 32，行 30，斑马纹）。
3. `12` → **修改字段卡**：Led 16 + `修改字段`；
   - 行 1（数值）：`LED 亮度` + 输入 48、`LED GPIO` + 48、`按键超时` + 48，间距 8。
   - 行 2（下拉）：`LED 驱动` + 下拉 140、`色彩顺序` + 下拉 120。
   - 行 3（动作）：`仅预览（dry-run）` 复选框 + `写入后重启` 复选框 + `应用修改`（主 32）+ `应用 RP2040-Zero 预设`（次 32）。
   - 说明 11.5（两行）。
4. `12` → **设备控制卡**：Device 16 + `设备控制`；`重启设备`（次）、`进入 BOOTSEL…`（柔和危险）。
5. `12` → 状态行；强确认模态。

### 9.7 备份 / 恢复 / 刷固件

1. **模式行**：Backup 16 accent + 分段控件（导出备份 / 恢复备份 / 刷写固件）+ 右侧 `阶段：…` 11.5 text-tertiary。
2. `8` → **步骤条**（4 步，高 40）：`确认 → 等待 BOOTSEL → 执行 → 完成`；每步：圆 20（完成 success 实心 Check、进行中 accent 环、未开始 border-strong 空心、失败 danger 实心 X）+ 6 + 标签 12；步骤之间连接线 1px border-subtle（flex 1）。
3. `8` → 演示警告行（warning 徽章 + 文字）或空。
4. `8` → **BOOTSEL 提示卡**：Usb 16 + `BOOTSEL 提示`；4 步说明 13；辅助说明 11.5；动态提示 13/600。
5. `8` → **路径行**：Export 16 + 标签 13/600（`备份输出路径` 等）+ 输入全宽（30，hint）。
6. `8` → **动作行**：`开始…`（主 32，禁用条件 enabled && !busy）+ `刷新进度`（次 32）+ spinner 16（忙时）。
7. `8` → **进度卡**（若存在）：ProgressBar 6 + 阶段标签。
8. `8` → **消息列表**（若存在）：ScrollArea 最大高 160；行 = 徽章 20 + 8 + 文字 13；行高 26。
9. `8` → **结果卡**（若存在）：Backup 16 + `备份结果`；`已完成` success 徽章 + 8 + 键值表（路径/大小/SHA-256，mono 12）。
10. `8` → **重启行**（仅备份完成）：`重启设备（退出 BOOTSEL）`（次 32，禁用态带原因）。
11. `8` → 状态行；强确认模态。

### 9.8 离线工具 / 安全审计

1. **共享输入工具条**：`备份文件` 12.5 + 输入 320 + `UID 覆盖` + 输入 140 + 说明。
2. `12` → **结构查看卡**：Search 16 + 标题；`读取结构`（次 32）+ `只读，无需 PIN` 11.5；`8`；kv 表（键 140）或空状态 `🧱 尚未读取结构摘要`；警告行 = Warning 14 warning + 文字 warning，行距 4。
3. `12` → **PIN 校验与提取卡**：Lock 16；secret PIN 行；`8`；`提取凭据元数据`（次 32）+ 说明；`8`；`resident：N 个` info 徽章 + 元数据行（缩进 8，mono 可选）；`OATH：N 个` neutral 徽章 + 行；警告行。
4. `12` → **跨设备迁移卡**：Export 16；
   - 行 1：`源 JSON` + 输入 260；`目标备份` + 输入 240。
   - `8` → 危险子卡（不投影，padding 12）：`敏感输出：不会写回设备` + 说明。
   - `8` → 行 2：secret `目标 PIN` + secret `OATH access code` + `输出目录` + 输入 200 + `生成 patched 备份`（主 32）。
5. `12` → **PIN 审计危险卡**：标题 + 警告；进行中/完成徽章；行（起点 110 / 终点 110 / 线程 DragValue 64 / `开始审计…` 主 32 / spinner）；进度条；候选行（warning 徽章 + `候选 PIN：` + mono 掩码 + 显示/隐藏 次 24）。
6. `12` → 状态行；强确认模态。

### 9.9 操作日志

1. 说明行 11.5 text-tertiary。
2. `8` → **过滤行**：`级别` 12.5 + 下拉 120 + `关键词` + Search 14 + 输入 200 + `清除过滤`（次 24，无过滤时禁用）。
3. `8` → **级别计数徽章行**：info/success/warning/danger 各一枚 `级别：N`，间距 6。
4. `8` → 1px 分隔线。
5. `8` → **计数行**：`显示 N / 总数` 13 + `已过滤` info 徽章。
6. `8` → **日志列表**（ScrollArea，stick to bottom，占满剩余高度）：行高 26 = 徽章 20 + 8 + 消息 12.5 text-primary；空/无匹配时空状态（🗒 / 🔍）。
7. 底部 `16`。

### 9.10 帮助 / 关于

1. **关于卡**：Help 16 + `PicoKey GUI`；kv 表（版本/平台/构建/界面技术栈）；说明 11.5。
2. `12` → **分组卡 × N**（快捷键 / 页面说明 / …）：card 标题图标 + 15/600；2 列 Grid（左列 13/600，右列 13 text-secondary；行距 8；斑马纹）。
3. `12` → **安全说明卡**：Shield 16；项目符号行 13，行距 8。
4. 底部 `24`。

---

## 10. 交互状态

| 状态 | 视觉 | 触发/规则 |
|---|---|---|
| hover | 底色 accent 8%（或边框 border-strong） | 鼠标进入；指针变手形（仅可点元素） |
| focus | 外环 2px focus-ring，offset 1 | 键盘 Tab；焦点环必须在暗/亮背景上都 ≥3:1 |
| active/pressed | 底色 accent 14%，内容下移 1px | 鼠标按下 |
| disabled | 文字 text-disabled，底 surface-2，无 hover | 不可点，必须带原因 tooltip 或旁注 |
| loading | spinner 16 + 文字 `进行中…`；按钮禁用但保持宽度 | 后台任务运行中 |
| empty | 空状态（6.21），不渲染空表格表头 | 无数据 |
| error | danger 徽章 + danger 文字 + （表单）danger 边框 | 操作失败；错误文本不得含 secret |
| selected | accent-soft + 左 2px accent 条或首列 accent 文字 | 导航/表格行/页签 |

**键盘可达性**
- Tab / Shift+Tab 遍历可交互元素；顺序 = 视觉顺序（顶栏 → 侧栏 → 内容 → 状态栏）。
- Enter/Space 激活按钮与复选框；Esc 关闭模态/菜单；Enter 在强确认输入匹配时提交。
- 全局快捷键 `r` / `t` / `q` 只在没有文本输入焦点时生效（保持现有 `egui_wants_keyboard_input` 判断）。
- 验证码/审计结果等敏感值不支持一键复制（保持现状）。
- 所有图标按钮必须有 tooltip 文本（也是无障碍名称）。

---

## 11. 任务卡拆分

> 执行顺序：G1 = A ∥ B → C（依赖 A+B）→ D（依赖 A+B+C）→ G3 = E1 ∥ E2 ∥ E3 → F。
> 每卡的文件字段是**白名单**：只允许改列出的文件。
> 基线：`cargo test -p app-gui` 当前 212 个测试全绿（163 lib + 6 security + 6 theme + 2 ui_smoke + 35 workspaces）；`cargo fmt --all -- --check` 干净。
> 注意：`crates/app-gui/src/workspaces/ctap.rs` 工作区有未提交改动，E1 必须串行在最后且以当时文件为准，不得回退这些改动。

### T-A 设计令牌 v2（theme.rs）

- 依赖：无（并行组 G1）
- 文件：`crates/app-gui/src/theme.rs`
- 内容：
  1. `DesignTokens` 新增 1.2–1.6 全部字段（surface_0..3、border_subtle/strong、text_primary/secondary/tertiary/disabled、accent_hover/active/soft、on_accent、focus_ring、success/warning/danger/info 的 bg/border、neutral 系列），并保留旧字段名（1.1 兼容策略）。
  2. `tokens(Dark)` / `tokens(Light)` 更新为第 1 节色值；旧字段与新字段同值。
  3. 间距常量扩展到 4/8/12/16/20/24/32（新增 `SPACING_XXL = 32`、`SPACING_2XL = 20`）。
  4. 圆角常量：`RADIUS_INPUT = 6`、`RADIUS_TAB = 6`、`RADIUS_CARD = 10`、`RADIUS_MODAL = 12`、`RADIUS_BADGE = 10`（胶囊用固定高）。
  5. 字号常量按 2.2 更新：`FONT_PAGE_TITLE = 22`、`FONT_SECTION = 15`、`FONT_BODY = 13`、`FONT_CAPTION = 11.5`、`FONT_MONO = 12`、`FONT_APP_TITLE = 15`、`FONT_GROUP = 10.5`、`FONT_METRIC = 24`。
  6. `apply_theme` 按 1.7 映射 Visuals；`interact_size.y = 30`、`item_spacing = (8, 8)`、`button_padding = (10, 6)`；注册自定义 TextStyle：`section`、`caption-strong`、`nav-item`、`mono-lg`。
  7. 侧栏宽度保持 240 / 180（不改 `sidebar_width`，避免动 `tests/theme.rs`）；断点保持 960/640/1100。
  8. 更新 theme.rs 内全部相关测试：色值断言、字号断言、新增字段断言、对比度辅助测试（用相对亮度计算，断言正文 ≥4.5、图标/焦点 ≥3）。
- 验收：
  - `cargo test -p app-gui --lib theme::tests` → 全部通过（含新增对比度测试）。
  - `cargo test -p app-gui --lib` → 通过（旧字段兼容，不破坏 widgets 测试）。
  - `cargo clippy -p app-gui --all-targets -- -D warnings` → 无警告。
  - `cargo fmt --all -- --check` → 干净。
- 边界：不改 `sidebar_width`/断点常量；不改其它文件；不删除旧字段；不引入新 crate。

### T-B 图标 v2（icons.rs）

- 依赖：无（并行组 G1）
- 文件：`crates/app-gui/src/icons.rs`
- 内容：
  1. 线宽按 7.1 改为尺寸分档（`Pen::new` 根据目标 rect 计算 `line_width`），端点/拐角保持补圆。
  2. 保持现有 26 个图标几何不变或仅按 7.2 微调（安全区 2..22）。
  3. 新增 7.3 的 12 个变体（ChevronUp、ChevronLeft、Settings、Info、Eye、EyeOff、Filter、Sort、Upload、Download、CheckCircle、WarningCircle），同步 `ALL_ICONS`（长度 38）、`label()`、`draw()`。
  4. 新增 `IconSize` 常量：`ICON_NAV = 16`、`ICON_INLINE = 14`、`ICON_TITLE = 20`、`ICON_BUTTON = 14`、`ICON_EMPTY = 32`；保留现有 `paint_icon`/`icon` 签名。
  5. 更新测试：数量 38、每个变体在 14/16/20/24 都能绘制、线宽公式测试、标签唯一。
- 验收：
  - `cargo test -p app-gui --lib icons::tests` → 通过。
  - `cargo test -p app-gui --lib` → 通过。
  - `cargo clippy -p app-gui --all-targets -- -D warnings`、`cargo fmt --all -- --check`。
- 边界：不改 `app.rs` 的 `workspace_icon` 映射；不改其它文件；不引入图标字体或图片资源。

### T-C 组件库 v2（widgets.rs + workspaces/mod.rs）

- 依赖：A、B
- 文件：`crates/app-gui/src/widgets.rs`、`crates/app-gui/src/workspaces/mod.rs`（仅 UI 辅助：`secret_field`、`confirm_modal` 的视觉）
- 内容：
  1. 按第 6 节实现/升级组件：`button_primary`、`button_secondary`、`button_ghost`、`button_danger`、`icon_button`、`text_input`、`secret_field`（含 Eye/EyeOff）、`combo`、`checkbox`、`tabs`、`segmented`、`nav_item_icon`（34 高、16 图标）、`card_frame`（圆角 10、padding 16、card 阴影）、`metric_card_icon`、`badge`/`badge_dot`（5 色调、20 高）、`table`（或表格样式辅助）、`collapsible_header`、`toolbar`、`status_bar`（三段）、`notification_toast`、`empty_state`、`danger_card`、`progress_bar`、`tooltip`。
  2. **保持所有现有公共函数签名不变**（`probe_table`、`status_badge`、`key_value_table`、`progress_bar`、`confirm_dialog`、`notifications_panel`、`status_bar`、`form_field`、`kv_grid`、`copyable_value`、`danger_card`、`empty_state`、`toolbar`、`card`、`card_icon`、`metric_card`、`nav_item`、`nav_item_icon`、`badge`、`badge_dot`、`section_header`、`section_header_icon`、`page_header`、`badge_frame`、`badge_fg`、`badge_bg`、`card_frame`、`danger_frame`、`toolbar_frame`、`status_color*`、`notify_color*`、`theme_mode_for`、`current_tokens`、`current_theme_mode`），内部改用 v2 令牌。
  3. `confirm_modal`（mod.rs）：按 6.25 的强确认样式；`secret_field`：按 6.7；两者签名不变。
  4. 新增组件全部 `pub` 并在本文件测试中做 headless 渲染断言。
  5. 更新 widgets.rs 内部测试：色值/尺寸/状态断言（导航高 34、徽章高 20、卡片圆角 10、输入高 30 等）。
- 验收：
  - `cargo test -p app-gui --lib widgets::tests` → 通过。
  - `cargo test -p app-gui --lib workspaces::tests` → 通过。
  - `cargo test -p app-gui` → 通过（现有页面仍可编译、渲染）。
  - `cargo clippy -p app-gui --all-targets -- -D warnings`、`cargo fmt --all -- --check`。
- 边界：不改任何 workspace 的业务状态机；不改 `state.rs`/`security.rs`；不删除现有公共 API（可标记 deprecated 但不移除）。

### T-D 框架 / 导航 / 顶栏 / 状态栏（app.rs + dashboard.rs）

- 依赖：A、B、C
- 文件：`crates/app-gui/src/app.rs`、`crates/app-gui/src/dashboard.rs`
- 内容：
  1. 侧栏按 8.1：品牌头（Icon 20 + 两行文字）、环境徽章、6 组导航（group-label 10.5 + nav 34）、底部快捷键与主题按钮；宽度 240/180 不变；紧凑模式只显示图标 + tooltip。
  2. 顶栏按 8.3：面包屑（图标 16 + 分组 11.5 + › + 页面名 13/600）+ 右侧刷新/主题图标按钮 28。
  3. 状态栏按 8.4：三段布局。
  4. 仪表盘按 9.1：页头、指标卡 4 列/2 列断点、快捷操作、探测表、后端表、最近操作；`dashboard.rs` 只调整指标卡数据断点辅助（如需要），不改探测语义。
  5. 更新 app.rs 内部测试：导航项尺寸、状态栏三段、指标网格断点、顶栏动作存在性；保留所有现有不变量测试（10 项、分组覆盖、图标唯一等）。
- 验收：
  - `cargo test -p app-gui --lib app::tests` → 通过。
  - `cargo test -p app-gui --lib dashboard::tests` → 通过。
  - `cargo test -p app-gui --test theme` → 通过（未改 sidebar_width）。
  - `cargo test -p app-gui` → 通过。
  - `cargo clippy -p app-gui --all-targets -- -D warnings`、`cargo fmt --all -- --check`。
- 边界：不改工作区路由顺序/索引；不改快捷键语义；不改探测源与后端接线；不改 `native_options`（窗口尺寸/glow）。

### T-E1 页面 v2：ctap + device_info

- 依赖：A、B、C、D（串行：ctap.rs 有未提交改动）
- 文件：`crates/app-gui/src/workspaces/ctap.rs`、`crates/app-gui/src/workspaces/device_info.rs`
- 内容：
  1. 安全与配置页按 9.3：underline 页签、两栏 PIN、策略卡、危险卡；使用 v2 组件。
  2. Passkey 页按 9.4：PIN/过滤/视图行、树/表、详情、导出；不改变任何命令语义与安全行为。
  3. 设备信息页按 9.2：摘要芯片、工具条、六组折叠卡（两列断点 1000）。
  4. 不改状态机命令、不改确认文本、不新增持久化。
- 验收：
  - `cargo test -p app-gui --lib workspaces::` → 通过。
  - `cargo test -p app-gui --test ui_smoke` → 通过（所有页面仍能 headless 渲染）。
  - `cargo test -p app-gui` → 通过。
  - `cargo clippy -p app-gui --all-targets -- -D warnings`、`cargo fmt --all -- --check`。
- 边界：只改 UI 渲染与同文件测试；不回退 ctap.rs 未提交改动；不改 `workspaces/mod.rs`/`widgets.rs`/`state.rs`。

### T-E2 页面 v2：oath + phy

- 依赖：A、B、C、D
- 文件：`crates/app-gui/src/workspaces/oath.rs`、`crates/app-gui/src/workspaces/phy.rs`
- 内容：
  1. OATH 页按 9.5：摘要卡、连接/access code 行、账户表、验证码卡（mono-lg + 进度条）、新增/重命名/access code 管理、危险卡。
  2. PHY 页按 9.6：工具条、字段表、修改字段卡三行、设备控制卡。
  3. 不改任何状态机命令与安全语义（验证码不写状态/日志、HOTP 不自动推进）。
- 验收：
  - `cargo test -p app-gui --lib workspaces::` → 通过。
  - `cargo test -p app-gui --test ui_smoke` → 通过。
  - `cargo test -p app-gui` → 通过。
  - `cargo clippy -p app-gui --all-targets -- -D warnings`、`cargo fmt --all -- --check`。
- 边界：只改 UI 渲染与同文件测试；不改 `widgets.rs`。

### T-E3 页面 v2：backup + offline + log + help

- 依赖：A、B、C、D
- 文件：`crates/app-gui/src/workspaces/backup.rs`、`offline.rs`、`log.rs`、`help.rs`
- 内容：
  1. 备份页按 9.7：模式分段、步骤条、BOOTSEL 卡、路径、动作、进度、消息、结果、重启。
  2. 离线页按 9.8：共享工具条、四张卡（含迁移危险子卡与审计危险卡）。
  3. 日志页按 9.9：过滤行、计数徽章、分隔、列表。
  4. 帮助页按 9.10：关于卡、分组卡、安全卡。
- 验收：
  - `cargo test -p app-gui --lib workspaces::` → 通过。
  - `cargo test -p app-gui --test ui_smoke` → 通过。
  - `cargo test -p app-gui` → 通过。
  - `cargo clippy -p app-gui --all-targets -- -D warnings`、`cargo fmt --all -- --check`。
- 边界：只改 UI 渲染与同文件测试；不改后台任务/文件写入逻辑；不改 `state.rs`。

### T-F 冒烟、文档与最终发布

- 依赖：E1、E2、E3
- 文件：`crates/app-gui/tests/ui_smoke.rs`、`crates/app-gui/tests/theme.rs`、`docs/GUI.md`
- 内容：
  1. 扩展 `ui_smoke.rs`：深/浅两主题下渲染全部 10 页 + 关键交互态（页签、空状态、危险卡、强确认模态）；断言图元数 > 0，渲染后清空 textures_delta。
  2. `theme.rs` 集成测试补充 v2 关键值（可选，不重复 lib 断言）。
  3. 更新 `docs/GUI.md`：设计系统一节改为指向本规格（颜色/字号/尺寸/组件/图标/导航），并同步“界面布局与设计系统”的数值。
  4. 最终全量验证（见验收）。
- 验收：
  - `cargo test -p app-gui` → 全部通过（≥212 + 新增）。
  - `cargo test --workspace` → 全部通过。
  - `cargo clippy --workspace --all-targets -- -D warnings` → 通过。
  - `cargo fmt --all -- --check` → 干净。
  - `cargo build --release -p app-gui` → 成功。
- 边界：不新增功能；不改业务逻辑；若发现前序卡遗留问题，只能在本卡文件白名单内修复，否则退回对应卡。

---

## 12. 风险与回滚

| 风险 | 影响 | 缓解 |
|---|---|---|
| 视觉无法自动断言 | 回归只能靠人眼 | headless 渲染烟测断言“能画、尺寸常量、色值 token”；另附手工冒烟清单（9 节每页 + 深浅主题 + 960×640/1200×760） |
| egui 0.38 API 限制 | 某些效果（真阴影、字重、行高、letter-spacing、表格整行选中）不可用 | 规格已标注实现约束；用 Frame/Shadow/Painter 自绘等价实现；不升级 egui |
| 并行文件冲突 | 编译失败/互相覆盖 | 文件白名单 + 串行组；`ctap.rs` 有未提交改动，E1 最后串行执行 |
| 破坏已有功能/测试 | 212 个基线测试失败 | 每卡必须跑 `cargo test -p app-gui`；保持公共函数签名；旧 token 字段兼容 |
| 真实后端被 GUI 改动影响 | 设备操作回归 | E 卡只改 UI 渲染；不改 `Workspaces` 状态机方法与 `WorkspaceDeps` |
| 中文字体缺失 | 方块字 | 保留多平台候选与静默回退；不 panic |
| 对比度不达标 | 可读性 | 第 1 节所有组合已用 WCAG 公式核算；A 卡测试内置对比度断言 |
| 色值改动导致“太跳/太灰” | 审美返工 | 所有色值集中 theme.rs；单卡可整体回滚 |

**回滚**：每个任务卡都是独立提交；回滚单卡 = `git revert <commit>`。A 卡保留旧字段，因此回滚 C/E 卡不会破坏编译。设计规格本身回滚只需删除 `docs/plans/gui-design-spec.md`。

---

## 附：手工冒烟清单（发布前）

- [ ] 1200×760 与 960×640 各页无溢出、无截断错位；滚动到底有 24 留白。
- [ ] 深浅主题切换（`t`）：所有页面颜色正确，无残留硬编码色。
- [ ] 侧栏 10 项选中态、hover、紧凑模式图标 tooltip。
- [ ] 顶栏刷新（`r`）在仪表盘/设备信息生效；状态栏三段更新。
- [ ] 安全与配置：三页签切换；PIN 表单掩码/显示；危险卡强确认模态。
- [ ] Passkey：树/表切换、选中详情、导出确认。
- [ ] OATH：连接、验证码倒计时、HOTP 手动推进。
- [ ] PHY：读取、修改字段下拉、dry-run。
- [ ] 备份：三模式切换、步骤条、演示禁用提示。
- [ ] 离线：结构读取、提取、审计危险卡。
- [ ] 日志过滤；帮助页分组卡。
- [ ] 键盘：Tab 焦点环可见；`q` 退出确认；输入框聚焦时 `r/t/q` 不触发。
