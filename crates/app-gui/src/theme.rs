use egui::{Color32, FontId, TextStyle, Visuals};

/// 主题模式。默认浅色：商业管理软件常见观感，且白天使用更舒适。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::Light,
        }
    }

    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }
}

/// 布局断点（逻辑像素）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LayoutBreakpoints {
    pub min_width: f32,
    pub min_height: f32,
    pub compact_width: f32,
}

impl Default for LayoutBreakpoints {
    fn default() -> Self {
        Self {
            min_width: 960.0,
            min_height: 640.0,
            compact_width: 1100.0,
        }
    }
}

/// 根据可用宽度决定是否使用紧凑布局（隐藏侧栏文字/缩窄等由调用方决定）。
pub fn is_compact_layout(available_width: f32, breakpoints: LayoutBreakpoints) -> bool {
    available_width < breakpoints.compact_width
}

/// 侧栏宽度（逻辑像素）。
pub fn sidebar_width(available_width: f32, breakpoints: LayoutBreakpoints) -> f32 {
    if is_compact_layout(available_width, breakpoints) {
        180.0
    } else {
        240.0
    }
}

/// 中文优先字体候选（按优先级）。实际存在性由运行时检查。
pub fn preferred_font_candidates() -> &'static [&'static str] {
    &[
        // Noto CJK（Linux 常见）
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto/NotoSansCJK-Regular.ttc",
        // 文泉驿/思源
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/arphic/uming.ttc",
        // macOS
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        // Windows
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "C:\\Windows\\Fonts\\simhei.ttf",
    ]
}

/// 从候选路径中选择第一个存在的字体文件。
pub fn pick_first_existing_font<I, P>(candidates: I) -> Option<String>
where
    I: IntoIterator<Item = P>,
    P: AsRef<std::path::Path>,
{
    candidates.into_iter().find_map(|p| {
        let path = p.as_ref();
        if path.is_file() {
            Some(path.to_string_lossy().into_owned())
        } else {
            None
        }
    })
}

// ---------------------------------------------------------------------------
// 设计令牌 v2（数值来自 docs/plans/gui-design-spec.md）
// ---------------------------------------------------------------------------

/// 间距尺度（逻辑像素），4 基准：4 / 8 / 12 / 16 / 20 / 24 / 32。
pub const SPACING_XS: f32 = 4.0;
pub const SPACING_SM: f32 = 8.0;
pub const SPACING_MD: f32 = 12.0;
pub const SPACING_LG: f32 = 16.0;
/// `space-5`：页面上下 padding、模态 padding。
pub const SPACING_2XL: f32 = 20.0;
pub const SPACING_XL: f32 = 24.0;
/// `space-8`：空状态、页面顶部大留白。
pub const SPACING_XXL: f32 = 32.0;

/// 圆角（逻辑像素）。
pub const RADIUS_BUTTON: u8 = 6;
pub const RADIUS_INPUT: u8 = 6;
/// 页签 chip / 分段控件段。
pub const RADIUS_TAB: u8 = 6;
/// 卡片、指标卡、表格外框、Toast、下拉菜单。
pub const RADIUS_CARD: u8 = 10;
/// 下拉菜单 / 悬浮层（与卡片同值，语义分开便于以后微调）。
pub const RADIUS_MENU: u8 = 10;
/// 模态框。
pub const RADIUS_MODAL: u8 = 12;
/// 徽章：胶囊用固定高度实现，这里给非胶囊变体的圆角。
pub const RADIUS_BADGE: u8 = 10;
/// 复选框。
pub const RADIUS_CHECKBOX: u8 = 4;
/// 进度条。
pub const RADIUS_PROGRESS: u8 = 3;
/// 滚动条。
pub const RADIUS_SCROLLBAR: u8 = 5;

// 字体族：UI 用 Proportional，等宽（验证码/ID/路径）用 Monospace。
// 中文字体由 `apply_cjk_font` 插到两个家族的最前面。

/// 字号层级（规格 2.2）。
///
/// 旧版“标题”字号，保留给既有调用方；v2 页面标题请用 [`FONT_PAGE_TITLE`]。
pub const FONT_TITLE: f32 = 20.0;
/// app-title：侧栏品牌。
pub const FONT_APP_TITLE: f32 = 15.0;
/// page-title：页面大标题（密度收紧：22 → 20）。
pub const FONT_PAGE_TITLE: f32 = 20.0;
/// section-title：卡片/分区标题。
pub const FONT_SECTION: f32 = 15.0;
/// body：正文、表格单元格、按钮。
pub const FONT_BODY: f32 = 13.0;
/// label：表单标签、键值表的键。
pub const FONT_LABEL: f32 = 12.5;
/// caption：说明、提示、页脚。
pub const FONT_CAPTION: f32 = 11.5;
/// group-label：侧栏分组标题。
pub const FONT_GROUP: f32 = 10.5;
/// mono：路径、ID、十六进制。
pub const FONT_MONO: f32 = 12.0;
/// mono-lg：当前 TOTP/HOTP 验证码。
pub const FONT_MONO_LG: f32 = 30.0;
/// metric-value：指标卡大数值。
pub const FONT_METRIC: f32 = 24.0;
/// nav-item：导航项。
pub const FONT_NAV: f32 = 13.0;

/// 行高（规格 2.2）。egui 的 [`FontId`] 不携带行高，行高由字体度量决定；
/// 这些常量供需要手动排版（`ui.add_space`、固定行高）的组件使用。
pub const LINE_HEIGHT_APP_TITLE: f32 = 22.0;
pub const LINE_HEIGHT_PAGE_TITLE: f32 = 30.0;
pub const LINE_HEIGHT_SECTION: f32 = 22.0;
pub const LINE_HEIGHT_BODY: f32 = 20.0;
pub const LINE_HEIGHT_LABEL: f32 = 18.0;
pub const LINE_HEIGHT_CAPTION: f32 = 16.0;
pub const LINE_HEIGHT_GROUP: f32 = 14.0;
pub const LINE_HEIGHT_MONO: f32 = 18.0;
pub const LINE_HEIGHT_MONO_LG: f32 = 36.0;
pub const LINE_HEIGHT_METRIC: f32 = 30.0;

/// 字重（规格 2.2）。
///
/// egui 0.38 的 [`FontId`] 没有字重字段，`RichText::strong()` 只改变颜色、
/// 不改变字形粗细。若加载的字体只提供单一 face，600/650 无法真正呈现：
/// 此时用 `strong()` + 字号/颜色层级表达层级，不伪造粗体。
pub const WEIGHT_REGULAR: u16 = 400;
pub const WEIGHT_MEDIUM: u16 = 500;
pub const WEIGHT_SEMIBOLD: u16 = 600;
pub const WEIGHT_BOLD: u16 = 700;

/// 控件尺寸（逻辑像素，规格第 4 节）。
///
/// 密度收紧：整体按 ~20% 压缩，但保持“按钮 > 输入 > 表格行 / 徽章”的层级，
/// 正文字号不变，因此只压缩留白与控件外框。
pub const CONTROL_HEIGHT: f32 = 26.0;
pub const CONTROL_HEIGHT_SMALL: f32 = 22.0;
pub const CONTROL_HEIGHT_INPUT: f32 = 24.0;
pub const CONTROL_HEIGHT_ICON: f32 = 24.0;
pub const CONTROL_HEIGHT_ICON_SMALL: f32 = 22.0;
pub const CONTROL_HEIGHT_MENU_ITEM: f32 = 24.0;
pub const CONTROL_HEIGHT_NAV: f32 = 28.0;
pub const CONTROL_HEIGHT_TAB: f32 = 26.0;
pub const CONTROL_HEIGHT_SEGMENTED: f32 = 28.0;
pub const CONTROL_HEIGHT_SEGMENT: f32 = 24.0;
pub const CONTROL_HEIGHT_BADGE: f32 = 18.0;
pub const CONTROL_HEIGHT_TOOLBAR: f32 = 32.0;
pub const CONTROL_HEIGHT_TOPBAR: f32 = 36.0;
pub const CONTROL_HEIGHT_STATUSBAR: f32 = 24.0;
pub const CONTROL_HEIGHT_TABLE_HEADER: f32 = 26.0;
pub const CONTROL_HEIGHT_TABLE_ROW: f32 = 24.0;
pub const CONTROL_HEIGHT_TABLE_ROW_BADGE: f32 = 28.0;
pub const CONTROL_HEIGHT_COLLAPSIBLE: f32 = 30.0;
pub const CHECKBOX_SIZE: f32 = 16.0;
pub const PROGRESS_HEIGHT: f32 = 6.0;
pub const SCROLLBAR_WIDTH: f32 = 10.0;
pub const SCROLLBAR_MIN_HANDLE: f32 = 24.0;
pub const MODAL_WIDTH: f32 = 420.0;
pub const MODAL_WIDTH_STRONG: f32 = 480.0;
pub const TOAST_WIDTH: f32 = 320.0;

/// 自定义 [`TextStyle`] 名称（由 [`apply_theme`] 注册）。
pub const SECTION_TEXT_STYLE: &str = "section";
pub const CAPTION_STRONG_TEXT_STYLE: &str = "caption-strong";
pub const NAV_ITEM_TEXT_STYLE: &str = "nav-item";
pub const MONO_LG_TEXT_STYLE: &str = "mono-lg";

/// 阴影规格：offset x/y、blur、spread、非预乘 RGBA。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowSpec {
    pub offset: [i8; 2],
    pub blur: u8,
    pub spread: u8,
    pub rgba: [u8; 4],
}

impl ShadowSpec {
    pub const fn new(offset: [i8; 2], blur: u8, spread: u8, rgba: [u8; 4]) -> Self {
        Self {
            offset,
            blur,
            spread,
            rgba,
        }
    }

    /// 转成 egui 的阴影（颜色按非预乘 RGBA 解释）。
    pub fn to_shadow(self) -> egui::Shadow {
        let [r, g, b, a] = self.rgba;
        egui::Shadow {
            offset: self.offset,
            blur: self.blur,
            spread: self.spread,
            color: Color32::from_rgba_unmultiplied(r, g, b, a),
        }
    }
}

/// 卡片阴影（规格 5.2）。
pub const SHADOW_CARD_DARK: ShadowSpec = ShadowSpec::new([0, 1], 2, 0, [0, 0, 0, 51]);
pub const SHADOW_CARD_LIGHT: ShadowSpec = ShadowSpec::new([0, 1], 2, 0, [16, 24, 40, 15]);
/// 下拉 / 弹出层阴影。
pub const SHADOW_POPUP_DARK: ShadowSpec = ShadowSpec::new([0, 4], 12, 0, [0, 0, 0, 89]);
pub const SHADOW_POPUP_LIGHT: ShadowSpec = ShadowSpec::new([0, 4], 12, 0, [16, 24, 40, 31]);
/// 模态框阴影。
pub const SHADOW_MODAL_DARK: ShadowSpec = ShadowSpec::new([0, 12], 32, 0, [0, 0, 0, 115]);
pub const SHADOW_MODAL_LIGHT: ShadowSpec = ShadowSpec::new([0, 12], 32, 0, [16, 24, 40, 46]);
/// Toast 阴影。
pub const SHADOW_TOAST_DARK: ShadowSpec = ShadowSpec::new([0, 6], 20, 0, [0, 0, 0, 89]);
pub const SHADOW_TOAST_LIGHT: ShadowSpec = ShadowSpec::new([0, 6], 20, 0, [16, 24, 40, 31]);

/// 卡片阴影（按主题）。
pub fn shadow_card(is_dark: bool) -> egui::Shadow {
    if is_dark {
        SHADOW_CARD_DARK
    } else {
        SHADOW_CARD_LIGHT
    }
    .to_shadow()
}

/// 下拉 / 弹出层阴影（按主题）。
pub fn shadow_popup(is_dark: bool) -> egui::Shadow {
    if is_dark {
        SHADOW_POPUP_DARK
    } else {
        SHADOW_POPUP_LIGHT
    }
    .to_shadow()
}

/// 模态框阴影（按主题）。
pub fn shadow_modal(is_dark: bool) -> egui::Shadow {
    if is_dark {
        SHADOW_MODAL_DARK
    } else {
        SHADOW_MODAL_LIGHT
    }
    .to_shadow()
}

/// Toast 阴影（按主题）。
pub fn shadow_toast(is_dark: bool) -> egui::Shadow {
    if is_dark {
        SHADOW_TOAST_DARK
    } else {
        SHADOW_TOAST_LIGHT
    }
    .to_shadow()
}

/// 一套设计令牌 v2：语义颜色 + 主题标记。
///
/// 字段分为两类：
/// - v2 语义字段（`surface_*`、`border_*`、`text_*`、`accent_*`、语义色 `*_bg`/`*_border` 等）；
/// - 兼容旧字段（`window_bg`、`panel_bg`、`sidebar_bg`、`card_bg`、`stroke`、`text`
///   等），赋值为对应的 v2 字段，保证旧组件继续工作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesignTokens {
    /// 窗口背景（兼容字段，= [`Self::surface_0`]）。
    pub window_bg: Color32,
    /// 中央面板背景（兼容字段，= [`Self::surface_1`]）。
    pub panel_bg: Color32,
    /// 侧栏背景（兼容字段，= [`Self::surface_1`]）。
    pub sidebar_bg: Color32,
    /// 卡片背景（兼容字段，= [`Self::surface_2`]）。
    pub card_bg: Color32,
    /// 描边/分隔线（兼容字段，= [`Self::border_subtle`]）。
    pub stroke: Color32,
    /// 正文文字（兼容字段，= [`Self::text_primary`]）。
    pub text: Color32,
    /// 次要文字。
    pub text_secondary: Color32,
    /// 品牌强调色。
    pub accent: Color32,
    /// 成功色（前景）。
    pub success: Color32,
    /// 警告色（前景）。
    pub warning: Color32,
    /// 危险色（前景）。
    pub danger: Color32,
    /// 信息色（前景）。
    pub info: Color32,
    /// 是否为深色主题（派生颜色时使用）。
    pub is_dark: bool,

    /// 窗口底 / 内容区底。
    pub surface_0: Color32,
    /// 面板：侧栏、顶栏、状态栏、表头、工具条底。
    pub surface_1: Color32,
    /// 卡片、表格行底、模态框内面板。
    pub surface_2: Color32,
    /// 输入框、下拉菜单、悬浮层、分段控件槽。
    pub surface_3: Color32,

    /// 卡片/输入框/分隔线描边。
    pub border_subtle: Color32,
    /// hover 边框、分段控件、复选框描边。
    pub border_strong: Color32,

    /// 正文、标题、表格主文本。
    pub text_primary: Color32,
    /// 占位符、弱提示、分组小标题。
    pub text_tertiary: Color32,
    /// 禁用控件文字（只用于禁用态）。
    pub text_disabled: Color32,

    /// 主按钮 hover、强调 hover。
    pub accent_hover: Color32,
    /// 主按钮按下。
    pub accent_active: Color32,
    /// 主按钮填充。
    pub accent_solid: Color32,
    /// 选中/悬停底色（≈ accent 14% 叠在 surface-2 上）。
    pub accent_soft: Color32,
    /// 主按钮文字。
    pub on_accent: Color32,
    /// 焦点环（2px 外环）。
    pub focus_ring: Color32,

    /// 中性语义色前景。
    pub neutral: Color32,
    /// 中性语义色底。
    pub neutral_bg: Color32,
    /// 中性语义色边框。
    pub neutral_border: Color32,

    /// 成功色底。
    pub success_bg: Color32,
    /// 成功色边框。
    pub success_border: Color32,
    /// 警告色底。
    pub warning_bg: Color32,
    /// 警告色边框。
    pub warning_border: Color32,
    /// 危险色底。
    pub danger_bg: Color32,
    /// 危险色边框。
    pub danger_border: Color32,
    /// 信息色底。
    pub info_bg: Color32,
    /// 信息色边框。
    pub info_border: Color32,

    /// 实心危险按钮填充。
    pub danger_solid: Color32,
    /// 实心危险按钮 hover。
    pub danger_solid_hover: Color32,
    /// 实心危险按钮按下。
    pub danger_solid_active: Color32,
}

impl DesignTokens {
    /// 输入框、滚动条等“极端”背景：= [`Self::surface_3`]。
    pub fn extreme_bg(self) -> Color32 {
        self.surface_3
    }

    /// 表格斑马纹等“极淡”背景（规格 1.7）。
    pub fn faint_bg(self) -> Color32 {
        if self.is_dark {
            Color32::from_rgb(0x14, 0x18, 0x21)
        } else {
            Color32::from_rgb(0xF7, 0xF8, 0xFA)
        }
    }

    /// 把强调色按强度混入卡片色，用于选中/悬停态背景。
    pub fn accent_surface(self, strength: f32) -> Color32 {
        mix(self.surface_2, self.accent, strength)
    }

    /// hover 覆盖层：accent 8% 叠在 surface-3 上。
    pub fn hover_surface(self) -> Color32 {
        mix(self.surface_3, self.accent, 0.08)
    }

    /// 选中/按下覆盖层：accent 14%。
    pub fn active_surface(self) -> Color32 {
        mix(self.surface_3, self.accent, 0.14)
    }

    /// 展开/打开覆盖层：accent 10%。
    pub fn open_surface(self) -> Color32 {
        mix(self.surface_3, self.accent, 0.10)
    }
}

/// v2 调色板：与主题模式无关的“原始色值”，再派生兼容字段。
#[derive(Debug, Clone, Copy)]
struct V2Palette {
    is_dark: bool,
    surface_0: Color32,
    surface_1: Color32,
    surface_2: Color32,
    surface_3: Color32,
    border_subtle: Color32,
    border_strong: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_tertiary: Color32,
    text_disabled: Color32,
    accent: Color32,
    accent_hover: Color32,
    accent_active: Color32,
    accent_solid: Color32,
    accent_soft: Color32,
    on_accent: Color32,
    focus_ring: Color32,
    neutral: Color32,
    neutral_bg: Color32,
    neutral_border: Color32,
    success: Color32,
    success_bg: Color32,
    success_border: Color32,
    warning: Color32,
    warning_bg: Color32,
    warning_border: Color32,
    danger: Color32,
    danger_bg: Color32,
    danger_border: Color32,
    info: Color32,
    info_bg: Color32,
    info_border: Color32,
    danger_solid: Color32,
    danger_solid_hover: Color32,
    danger_solid_active: Color32,
}

impl V2Palette {
    fn into_tokens(self) -> DesignTokens {
        DesignTokens {
            // 兼容旧字段：与 v2 字段同值（规格 1.1 兼容策略）。
            window_bg: self.surface_0,
            panel_bg: self.surface_1,
            sidebar_bg: self.surface_1,
            card_bg: self.surface_2,
            stroke: self.border_subtle,
            text: self.text_primary,
            text_secondary: self.text_secondary,
            accent: self.accent,
            success: self.success,
            warning: self.warning,
            danger: self.danger,
            info: self.info,
            is_dark: self.is_dark,

            // v2 字段。
            surface_0: self.surface_0,
            surface_1: self.surface_1,
            surface_2: self.surface_2,
            surface_3: self.surface_3,
            border_subtle: self.border_subtle,
            border_strong: self.border_strong,
            text_primary: self.text_primary,
            text_tertiary: self.text_tertiary,
            text_disabled: self.text_disabled,
            accent_hover: self.accent_hover,
            accent_active: self.accent_active,
            accent_solid: self.accent_solid,
            accent_soft: self.accent_soft,
            on_accent: self.on_accent,
            focus_ring: self.focus_ring,
            neutral: self.neutral,
            neutral_bg: self.neutral_bg,
            neutral_border: self.neutral_border,
            success_bg: self.success_bg,
            success_border: self.success_border,
            warning_bg: self.warning_bg,
            warning_border: self.warning_border,
            danger_bg: self.danger_bg,
            danger_border: self.danger_border,
            info_bg: self.info_bg,
            info_border: self.info_border,
            danger_solid: self.danger_solid,
            danger_solid_hover: self.danger_solid_hover,
            danger_solid_active: self.danger_solid_active,
        }
    }
}

const DARK_PALETTE: V2Palette = V2Palette {
    is_dark: true,
    surface_0: Color32::from_rgb(0x0B, 0x0D, 0x12),
    surface_1: Color32::from_rgb(0x11, 0x14, 0x1B),
    surface_2: Color32::from_rgb(0x17, 0x1B, 0x24),
    surface_3: Color32::from_rgb(0x1E, 0x24, 0x30),
    border_subtle: Color32::from_rgb(0x23, 0x2A, 0x38),
    border_strong: Color32::from_rgb(0x33, 0x3D, 0x4F),
    text_primary: Color32::from_rgb(0xE7, 0xEA, 0xF0),
    text_secondary: Color32::from_rgb(0x9B, 0xA6, 0xB8),
    text_tertiary: Color32::from_rgb(0x82, 0x8D, 0xA1),
    text_disabled: Color32::from_rgb(0x4C, 0x55, 0x66),
    accent: Color32::from_rgb(0x6B, 0xA6, 0xFF),
    accent_hover: Color32::from_rgb(0x24, 0x5B, 0xD1),
    accent_active: Color32::from_rgb(0x1E, 0x4E, 0xBB),
    accent_solid: Color32::from_rgb(0x2F, 0x6F, 0xED),
    accent_soft: Color32::from_rgb(0x1A, 0x27, 0x40),
    on_accent: Color32::WHITE,
    focus_ring: Color32::from_rgb(0x6B, 0xA6, 0xFF),
    neutral: Color32::from_rgb(0x9B, 0xA6, 0xB8),
    neutral_bg: Color32::from_rgb(0x23, 0x2A, 0x38),
    neutral_border: Color32::from_rgb(0x33, 0x3D, 0x4F),
    success: Color32::from_rgb(0x4A, 0xDE, 0x80),
    success_bg: Color32::from_rgb(0x14, 0x26, 0x1C),
    success_border: Color32::from_rgb(0x2B, 0x4A, 0x33),
    warning: Color32::from_rgb(0xF5, 0xB8, 0x4C),
    warning_bg: Color32::from_rgb(0x2A, 0x21, 0x13),
    warning_border: Color32::from_rgb(0x4D, 0x3D, 0x1F),
    danger: Color32::from_rgb(0xFF, 0x6B, 0x6B),
    danger_bg: Color32::from_rgb(0x2C, 0x16, 0x18),
    danger_border: Color32::from_rgb(0x55, 0x30, 0x2F),
    info: Color32::from_rgb(0x5C, 0xB8, 0xFF),
    info_bg: Color32::from_rgb(0x10, 0x22, 0x2F),
    info_border: Color32::from_rgb(0x23, 0x45, 0x5C),
    danger_solid: Color32::from_rgb(0xD1, 0x24, 0x2F),
    danger_solid_hover: Color32::from_rgb(0xB9, 0x1C, 0x1C),
    danger_solid_active: Color32::from_rgb(0x99, 0x1B, 0x1B),
};

const LIGHT_PALETTE: V2Palette = V2Palette {
    is_dark: false,
    // 暖白灰底 + 纯白面板/卡片：柔和、低饱和，接近商业管理软件的浅色观感。
    surface_0: Color32::from_rgb(0xF7, 0xF8, 0xFA),
    surface_1: Color32::from_rgb(0xFB, 0xFB, 0xFC),
    surface_2: Color32::WHITE,
    surface_3: Color32::WHITE,
    border_subtle: Color32::from_rgb(0xE3, 0xE7, 0xED),
    border_strong: Color32::from_rgb(0xD0, 0xD6, 0xDF),
    text_primary: Color32::from_rgb(0x1F, 0x23, 0x28),
    text_secondary: Color32::from_rgb(0x5B, 0x64, 0x70),
    text_tertiary: Color32::from_rgb(0x66, 0x70, 0x85),
    text_disabled: Color32::from_rgb(0xAE, 0xB6, 0xC2),
    // 沉稳青绿：低饱和、偏中性，和成功绿区分开。
    accent: Color32::from_rgb(0x0F, 0x76, 0x6E),
    accent_hover: Color32::from_rgb(0x11, 0x5E, 0x59),
    accent_active: Color32::from_rgb(0x13, 0x4E, 0x4A),
    accent_solid: Color32::from_rgb(0x0F, 0x76, 0x6E),
    accent_soft: Color32::from_rgb(0xE6, 0xF4, 0xF1),
    on_accent: Color32::WHITE,
    focus_ring: Color32::from_rgb(0x0F, 0x76, 0x6E),
    neutral: Color32::from_rgb(0x5B, 0x64, 0x70),
    neutral_bg: Color32::from_rgb(0xF1, 0xF3, 0xF6),
    neutral_border: Color32::from_rgb(0xDD, 0xE2, 0xE9),
    success: Color32::from_rgb(0x17, 0x70, 0x2F),
    success_bg: Color32::from_rgb(0xEE, 0xF8, 0xF1),
    success_border: Color32::from_rgb(0xB7, 0xDF, 0xC1),
    warning: Color32::from_rgb(0x8A, 0x5A, 0x00),
    warning_bg: Color32::from_rgb(0xFD, 0xF6, 0xE5),
    warning_border: Color32::from_rgb(0xEF, 0xD9, 0xA6),
    danger: Color32::from_rgb(0xB4, 0x23, 0x18),
    danger_bg: Color32::from_rgb(0xFD, 0xF0, 0xEE),
    danger_border: Color32::from_rgb(0xF2, 0xC6, 0xC1),
    info: Color32::from_rgb(0x17, 0x5C, 0xD3),
    info_bg: Color32::from_rgb(0xEB, 0xF2, 0xFC),
    info_border: Color32::from_rgb(0xC2, 0xD6, 0xF4),
    danger_solid: Color32::from_rgb(0xB4, 0x23, 0x18),
    danger_solid_hover: Color32::from_rgb(0x97, 0x17, 0x0F),
    danger_solid_active: Color32::from_rgb(0x7E, 0x12, 0x0C),
};

/// 线性混合两个不透明颜色（`strength` 会被夹到 0..=1）。
fn mix(base: Color32, overlay: Color32, strength: f32) -> Color32 {
    let t = strength.clamp(0.0, 1.0);
    let base = base.to_array();
    let overlay = overlay.to_array();
    let channel = |i: usize| (base[i] as f32 * (1.0 - t) + overlay[i] as f32 * t).round() as u8;
    Color32::from_rgba_premultiplied(channel(0), channel(1), channel(2), channel(3))
}

/// 按主题模式返回设计令牌（色值见规格第 1 节）。
pub fn tokens(mode: ThemeMode) -> DesignTokens {
    match mode {
        ThemeMode::Dark => DARK_PALETTE.into_tokens(),
        ThemeMode::Light => LIGHT_PALETTE.into_tokens(),
    }
}

/// 由令牌构造 egui 控件视觉样式（规格 1.7）。
fn widgets_for(t: DesignTokens) -> egui::style::Widgets {
    use egui::style::{WidgetVisuals, Widgets};

    let corner = egui::CornerRadius::same(RADIUS_INPUT);
    let text = egui::Stroke::new(1.0, t.text_primary);

    let visuals =
        |bg: Color32, border: egui::Stroke, fg: egui::Stroke, expansion: f32| WidgetVisuals {
            bg_fill: bg,
            weak_bg_fill: bg,
            bg_stroke: border,
            corner_radius: corner,
            fg_stroke: fg,
            expansion,
        };

    Widgets {
        // 不可交互元素（窗口、表头等）。
        noninteractive: visuals(
            t.surface_2,
            egui::Stroke::new(1.0, t.border_subtle),
            text,
            0.0,
        ),
        // 普通态（也是禁用态的基础，禁用时再乘 disabled_alpha）。
        inactive: visuals(
            t.surface_3,
            egui::Stroke::new(1.0, t.border_subtle),
            text,
            0.0,
        ),
        // hover：accent 8%，边框 border-strong，expansion 1。
        hovered: visuals(
            t.hover_surface(),
            egui::Stroke::new(1.0, t.border_strong),
            text,
            1.0,
        ),
        // 按下：accent 14%，边框 accent。
        active: visuals(
            t.active_surface(),
            egui::Stroke::new(1.0, t.accent),
            text,
            1.0,
        ),
        // 展开/打开：accent 10%，边框 border-subtle。
        open: visuals(
            t.open_surface(),
            egui::Stroke::new(1.0, t.border_subtle),
            text,
            0.0,
        ),
    }
}

/// 滚动条样式（规格 6.27）：宽 10、最小 thumb 24、悬浮。
fn scroll_style() -> egui::style::ScrollStyle {
    let mut scroll = egui::style::ScrollStyle::thin();
    scroll.bar_width = SCROLLBAR_WIDTH;
    scroll.handle_min_length = SCROLLBAR_MIN_HANDLE;
    scroll.bar_inner_margin = SPACING_XS;
    scroll.bar_outer_margin = 0.0;
    scroll
}

/// 应用主题到 egui Context。
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let egui_theme = match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    };
    ctx.set_theme(egui_theme);

    let t = tokens(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => Visuals::dark(),
        ThemeMode::Light => Visuals::light(),
    };
    visuals.dark_mode = mode.is_dark();

    // 表面：面板 = surface-1，窗口/浮层 = surface-2，输入框/悬浮层 = surface-3。
    // （egui 只有一个 window_fill，菜单与模态共用；模态内面板由组件库再用
    // surface-2/surface-3 的 Frame 覆盖。）
    visuals.panel_fill = t.surface_1;
    visuals.window_fill = t.surface_2;
    visuals.window_stroke = egui::Stroke::new(1.0, t.border_subtle);
    visuals.window_corner_radius = egui::CornerRadius::same(RADIUS_MODAL);
    visuals.menu_corner_radius = egui::CornerRadius::same(RADIUS_MENU);
    visuals.window_shadow = shadow_modal(mode.is_dark());
    visuals.popup_shadow = shadow_popup(mode.is_dark());

    // 输入框 / 斑马纹等背景。
    visuals.extreme_bg_color = t.surface_3;
    visuals.text_edit_bg_color = Some(t.surface_3);
    visuals.faint_bg_color = t.faint_bg();

    // 选中、链接与语义色。
    visuals.selection.bg_fill = t.accent_soft;
    visuals.selection.stroke = egui::Stroke::new(1.0, t.accent);
    visuals.hyperlink_color = t.accent;
    visuals.warn_fg_color = t.warning;
    visuals.error_fg_color = t.danger;
    visuals.weak_text_color = Some(t.text_tertiary);
    visuals.text_cursor.stroke = egui::Stroke::new(2.0, t.accent);

    // 表格 / 网格（规格 6.16）。
    visuals.grid.striped = true;
    visuals.grid.stripe_fill = Some(t.faint_bg());
    visuals.table.striped = true;
    visuals.table.stripe_fill = Some(t.faint_bg());
    visuals.table.header_fill = t.surface_1;
    visuals.table.hovered_row_fill = Some(mix(t.surface_2, t.accent, 0.06));
    visuals.table.selected_row_fill = Some(mix(t.surface_2, t.accent, 0.12));
    visuals.table.outer_stroke = egui::Stroke::new(1.0, t.border_subtle);

    // 代码块 / 内联代码。
    visuals.code.bg_color = t.surface_3;
    visuals.code.stroke = egui::Stroke::new(1.0, t.border_subtle);
    visuals.code.corner_radius = egui::CornerRadius::same(RADIUS_INPUT);

    // 控件五状态。
    visuals.widgets = widgets_for(t);
    visuals.button_frame = true;
    visuals.collapsing_header_frame = false;
    visuals.indent_has_left_vline = false;
    visuals.slider_trailing_fill = true;
    visuals.handle_shape = egui::style::HandleShape::Circle;
    visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);
    // 禁用态由 egui 用透明度叠加；显式 text_disabled 留给自行绘制的组件。
    visuals.disabled_alpha = 0.5;

    ctx.set_visuals_of(egui_theme, visuals);

    ctx.style_mut_of(egui_theme, |style| {
        // 留白（4px 节奏）：全局间距 8×5，按钮 10×5，窗口边距 12，
        // 密度收紧后仍保留 4px 基准的分层。
        style.spacing.item_spacing = egui::vec2(SPACING_SM, 5.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = CONTROL_HEIGHT_INPUT;
        style.spacing.window_margin = egui::Margin::same(SPACING_MD as i8);
        style.spacing.menu_margin = egui::Margin::same(6);
        style.spacing.indent = SPACING_LG;
        style.spacing.icon_width = CHECKBOX_SIZE;
        style.spacing.icon_width_inner = 12.0;
        style.spacing.icon_spacing = SPACING_SM;
        style.spacing.text_edit_width = 200.0;
        style.spacing.combo_width = 120.0;
        style.spacing.combo_height = 320.0;
        style.spacing.slider_rail_height = PROGRESS_HEIGHT;
        style.spacing.tooltip_width = 280.0;
        style.spacing.menu_width = 320.0;
        style.spacing.scroll = scroll_style();

        // 只指定字体家族与字号：中文字体由 apply_cjk_font 插入到
        // Proportional/Monospace 的候选链最前面，所以这里不能用别的家族。
        let styles = &mut style.text_styles;
        styles.insert(TextStyle::Heading, FontId::proportional(FONT_PAGE_TITLE));
        styles.insert(TextStyle::Body, FontId::proportional(FONT_BODY));
        styles.insert(TextStyle::Button, FontId::proportional(FONT_BODY));
        styles.insert(TextStyle::Small, FontId::proportional(FONT_CAPTION));
        styles.insert(TextStyle::Monospace, FontId::monospace(FONT_MONO));
        styles.insert(
            TextStyle::Name(SECTION_TEXT_STYLE.into()),
            FontId::proportional(FONT_SECTION),
        );
        styles.insert(
            TextStyle::Name(CAPTION_STRONG_TEXT_STYLE.into()),
            FontId::proportional(FONT_CAPTION),
        );
        styles.insert(
            TextStyle::Name(NAV_ITEM_TEXT_STYLE.into()),
            FontId::proportional(FONT_NAV),
        );
        styles.insert(
            TextStyle::Name(MONO_LG_TEXT_STYLE.into()),
            FontId::monospace(FONT_MONO_LG),
        );
    });
}

/// 尝试加载中文字体；找不到时保持 egui 默认字体（不崩溃）。
pub fn apply_cjk_font(ctx: &egui::Context) {
    let Some(font_path) = pick_first_existing_font(preferred_font_candidates()) else {
        return;
    };
    let Ok(bytes) = std::fs::read(&font_path) else {
        return;
    };

    let mut fonts = egui::FontDefinitions::default();
    fonts
        .font_data
        .insert("cjk".to_owned(), egui::FontData::from_owned(bytes).into());

    // 插入到 Proportional 和 Monospace 的最前面，保证中文优先回退。
    if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
        family.insert(0, "cjk".to_owned());
    }
    if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
        family.insert(0, "cjk".to_owned());
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgb(r: u8, g: u8, b: u8) -> Color32 {
        Color32::from_rgb(r, g, b)
    }

    /// WCAG 2.x 相对亮度。
    fn relative_luminance(c: Color32) -> f32 {
        fn channel(v: u8) -> f32 {
            let s = f32::from(v) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        let [r, g, b, _] = c.to_array();
        0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    }

    /// WCAG 对比度（1..21）。
    fn contrast_ratio(a: Color32, b: Color32) -> f32 {
        let (la, lb) = (relative_luminance(a), relative_luminance(b));
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn default_theme_mode_is_light() {
        assert_eq!(ThemeMode::default(), ThemeMode::Light);
        assert!(!ThemeMode::default().is_dark());
    }

    #[test]
    fn theme_toggle_roundtrip() {
        assert_eq!(ThemeMode::Dark.toggle(), ThemeMode::Light);
        assert_eq!(ThemeMode::Light.toggle(), ThemeMode::Dark);
        assert_eq!(ThemeMode::Dark.toggle().toggle(), ThemeMode::Dark);
    }

    #[test]
    fn theme_labels_are_chinese() {
        assert_eq!(ThemeMode::Dark.label(), "深色");
        assert_eq!(ThemeMode::Light.label(), "浅色");
    }

    #[test]
    fn layout_compact_breakpoint() {
        let bp = LayoutBreakpoints::default();
        assert!(is_compact_layout(800.0, bp));
        assert!(is_compact_layout(1099.0, bp));
        assert!(!is_compact_layout(1100.0, bp));
        assert!(!is_compact_layout(1400.0, bp));
    }

    #[test]
    fn sidebar_width_changes_with_layout() {
        let bp = LayoutBreakpoints::default();
        assert_eq!(sidebar_width(1400.0, bp), 240.0);
        assert_eq!(sidebar_width(900.0, bp), 180.0);
    }

    #[test]
    fn pick_first_existing_font_skips_missing() {
        let picked = pick_first_existing_font([
            "/definitely/not/exist/font-a.ttf",
            "/definitely/not/exist/font-b.ttf",
        ]);
        assert!(picked.is_none());
    }

    #[test]
    fn pick_first_existing_font_picks_existing() {
        let dir = std::env::temp_dir().join("picokey-gui-theme-test");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("fake-font.ttf");
        std::fs::write(&f, b"not-a-real-font").unwrap();
        let picked = pick_first_existing_font([
            "/definitely/not/exist/font-a.ttf".to_owned(),
            f.to_string_lossy().into_owned(),
        ]);
        assert_eq!(picked, Some(f.to_string_lossy().into_owned()));
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn font_candidates_not_empty() {
        assert!(!preferred_font_candidates().is_empty());
        assert!(preferred_font_candidates()
            .iter()
            .any(|p| p.contains("NotoSansCJK")));
    }

    // ------------------------------------------------------------------
    // 色值（逐字段）
    // ------------------------------------------------------------------

    #[test]
    fn dark_tokens_match_v2_spec() {
        let t = tokens(ThemeMode::Dark);
        assert!(t.is_dark);

        // Surface。
        assert_eq!(t.surface_0, rgb(0x0B, 0x0D, 0x12));
        assert_eq!(t.surface_1, rgb(0x11, 0x14, 0x1B));
        assert_eq!(t.surface_2, rgb(0x17, 0x1B, 0x24));
        assert_eq!(t.surface_3, rgb(0x1E, 0x24, 0x30));

        // Border / focus。
        assert_eq!(t.border_subtle, rgb(0x23, 0x2A, 0x38));
        assert_eq!(t.border_strong, rgb(0x33, 0x3D, 0x4F));
        assert_eq!(t.focus_ring, rgb(0x6B, 0xA6, 0xFF));

        // Text。
        assert_eq!(t.text_primary, rgb(0xE7, 0xEA, 0xF0));
        assert_eq!(t.text_secondary, rgb(0x9B, 0xA6, 0xB8));
        assert_eq!(t.text_tertiary, rgb(0x82, 0x8D, 0xA1));
        assert_eq!(t.text_disabled, rgb(0x4C, 0x55, 0x66));

        // Accent。
        assert_eq!(t.accent, rgb(0x6B, 0xA6, 0xFF));
        assert_eq!(t.accent_hover, rgb(0x24, 0x5B, 0xD1));
        assert_eq!(t.accent_active, rgb(0x1E, 0x4E, 0xBB));
        assert_eq!(t.accent_solid, rgb(0x2F, 0x6F, 0xED));
        assert_eq!(t.accent_soft, rgb(0x1A, 0x27, 0x40));
        assert_eq!(t.on_accent, Color32::WHITE);

        // 语义色：neutral。
        assert_eq!(t.neutral, rgb(0x9B, 0xA6, 0xB8));
        assert_eq!(t.neutral_bg, rgb(0x23, 0x2A, 0x38));
        assert_eq!(t.neutral_border, rgb(0x33, 0x3D, 0x4F));

        // 语义色：success。
        assert_eq!(t.success, rgb(0x4A, 0xDE, 0x80));
        assert_eq!(t.success_bg, rgb(0x14, 0x26, 0x1C));
        assert_eq!(t.success_border, rgb(0x2B, 0x4A, 0x33));

        // 语义色：warning。
        assert_eq!(t.warning, rgb(0xF5, 0xB8, 0x4C));
        assert_eq!(t.warning_bg, rgb(0x2A, 0x21, 0x13));
        assert_eq!(t.warning_border, rgb(0x4D, 0x3D, 0x1F));

        // 语义色：danger。
        assert_eq!(t.danger, rgb(0xFF, 0x6B, 0x6B));
        assert_eq!(t.danger_bg, rgb(0x2C, 0x16, 0x18));
        assert_eq!(t.danger_border, rgb(0x55, 0x30, 0x2F));
        assert_eq!(t.danger_solid, rgb(0xD1, 0x24, 0x2F));
        assert_eq!(t.danger_solid_hover, rgb(0xB9, 0x1C, 0x1C));
        assert_eq!(t.danger_solid_active, rgb(0x99, 0x1B, 0x1B));

        // 语义色：info。
        assert_eq!(t.info, rgb(0x5C, 0xB8, 0xFF));
        assert_eq!(t.info_bg, rgb(0x10, 0x22, 0x2F));
        assert_eq!(t.info_border, rgb(0x23, 0x45, 0x5C));
    }

    #[test]
    fn light_tokens_match_v2_spec() {
        let t = tokens(ThemeMode::Light);
        assert!(!t.is_dark);

        // Surface：暖白灰窗口底 + 近白面板 + 纯白卡片/输入框。
        assert_eq!(t.surface_0, rgb(0xF7, 0xF8, 0xFA));
        assert_eq!(t.surface_1, rgb(0xFB, 0xFB, 0xFC));
        assert_eq!(t.surface_2, Color32::WHITE);
        assert_eq!(t.surface_3, Color32::WHITE);

        // Border / focus：低对比柔和描边。
        assert_eq!(t.border_subtle, rgb(0xE3, 0xE7, 0xED));
        assert_eq!(t.border_strong, rgb(0xD0, 0xD6, 0xDF));
        assert_eq!(t.focus_ring, rgb(0x0F, 0x76, 0x6E));

        // Text。
        assert_eq!(t.text_primary, rgb(0x1F, 0x23, 0x28));
        assert_eq!(t.text_secondary, rgb(0x5B, 0x64, 0x70));
        assert_eq!(t.text_tertiary, rgb(0x66, 0x70, 0x85));
        assert_eq!(t.text_disabled, rgb(0xAE, 0xB6, 0xC2));

        // Accent：沉稳青绿。
        assert_eq!(t.accent, rgb(0x0F, 0x76, 0x6E));
        assert_eq!(t.accent_hover, rgb(0x11, 0x5E, 0x59));
        assert_eq!(t.accent_active, rgb(0x13, 0x4E, 0x4A));
        assert_eq!(t.accent_solid, rgb(0x0F, 0x76, 0x6E));
        assert_eq!(t.accent_soft, rgb(0xE6, 0xF4, 0xF1));
        assert_eq!(t.on_accent, Color32::WHITE);

        // 语义色：neutral。
        assert_eq!(t.neutral, rgb(0x5B, 0x64, 0x70));
        assert_eq!(t.neutral_bg, rgb(0xF1, 0xF3, 0xF6));
        assert_eq!(t.neutral_border, rgb(0xDD, 0xE2, 0xE9));

        // 语义色：success。
        assert_eq!(t.success, rgb(0x17, 0x70, 0x2F));
        assert_eq!(t.success_bg, rgb(0xEE, 0xF8, 0xF1));
        assert_eq!(t.success_border, rgb(0xB7, 0xDF, 0xC1));

        // 语义色：warning。
        assert_eq!(t.warning, rgb(0x8A, 0x5A, 0x00));
        assert_eq!(t.warning_bg, rgb(0xFD, 0xF6, 0xE5));
        assert_eq!(t.warning_border, rgb(0xEF, 0xD9, 0xA6));

        // 语义色：danger。
        assert_eq!(t.danger, rgb(0xB4, 0x23, 0x18));
        assert_eq!(t.danger_bg, rgb(0xFD, 0xF0, 0xEE));
        assert_eq!(t.danger_border, rgb(0xF2, 0xC6, 0xC1));
        assert_eq!(t.danger_solid, rgb(0xB4, 0x23, 0x18));
        assert_eq!(t.danger_solid_hover, rgb(0x97, 0x17, 0x0F));
        assert_eq!(t.danger_solid_active, rgb(0x7E, 0x12, 0x0C));

        // 语义色：info。
        assert_eq!(t.info, rgb(0x17, 0x5C, 0xD3));
        assert_eq!(t.info_bg, rgb(0xEB, 0xF2, 0xFC));
        assert_eq!(t.info_border, rgb(0xC2, 0xD6, 0xF4));
    }

    #[test]
    fn legacy_fields_alias_v2_fields() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            assert_eq!(t.window_bg, t.surface_0, "{mode:?} window_bg");
            assert_eq!(t.panel_bg, t.surface_1, "{mode:?} panel_bg");
            assert_eq!(t.sidebar_bg, t.surface_1, "{mode:?} sidebar_bg");
            assert_eq!(t.card_bg, t.surface_2, "{mode:?} card_bg");
            assert_eq!(t.stroke, t.border_subtle, "{mode:?} stroke");
            assert_eq!(t.text, t.text_primary, "{mode:?} text");
        }
    }

    #[test]
    fn tokens_differ_between_modes() {
        let dark = tokens(ThemeMode::Dark);
        let light = tokens(ThemeMode::Light);
        assert_ne!(dark, light);
        assert_ne!(dark.surface_0, light.surface_0);
        assert_ne!(dark.surface_2, light.surface_2);
        assert_ne!(dark.text_primary, light.text_primary);
        assert_ne!(dark.accent, light.accent);
        assert_ne!(dark.accent_soft, light.accent_soft);
        assert_ne!(dark.success_bg, light.success_bg);
        assert_ne!(dark.danger_border, light.danger_border);
    }

    // ------------------------------------------------------------------
    // 对比度（WCAG 相对亮度）
    // ------------------------------------------------------------------

    #[test]
    fn token_text_contrasts_with_background() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            let fg = t.text_primary;
            let bg = t.panel_bg;
            if mode.is_dark() {
                assert!(
                    relative_luminance(fg) > relative_luminance(bg),
                    "深色主题正文应比背景更亮"
                );
            } else {
                assert!(
                    relative_luminance(fg) < relative_luminance(bg),
                    "浅色主题正文应比背景更暗"
                );
            }
            assert!(
                contrast_ratio(fg, bg) >= 4.5,
                "{mode:?} 正文对背景对比度不足：{}",
                contrast_ratio(fg, bg)
            );
        }
    }

    #[test]
    fn text_contrast_is_at_least_4_5_on_every_surface() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            for (surface_name, surface) in [
                ("surface-0", t.surface_0),
                ("surface-1", t.surface_1),
                ("surface-2", t.surface_2),
                ("surface-3", t.surface_3),
            ] {
                for (text_name, text) in [
                    ("text-primary", t.text_primary),
                    ("text-secondary", t.text_secondary),
                    ("text-tertiary", t.text_tertiary),
                ] {
                    let ratio = contrast_ratio(text, surface);
                    assert!(
                        ratio >= 4.5,
                        "{mode:?} {text_name} on {surface_name} 对比度 {ratio:.2} < 4.5"
                    );
                }
            }
        }
    }

    #[test]
    fn icon_and_focus_contrast_is_at_least_3() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            for (surface_name, surface) in [
                ("surface-0", t.surface_0),
                ("surface-1", t.surface_1),
                ("surface-2", t.surface_2),
                ("surface-3", t.surface_3),
            ] {
                for (name, fg) in [
                    ("accent", t.accent),
                    ("focus-ring", t.focus_ring),
                    ("text-primary", t.text_primary),
                ] {
                    let ratio = contrast_ratio(fg, surface);
                    assert!(
                        ratio >= 3.0,
                        "{mode:?} {name} on {surface_name} 对比度 {ratio:.2} < 3.0"
                    );
                }
            }
        }
    }

    #[test]
    fn semantic_and_solid_contrast_is_at_least_4_5() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            for (name, fg, bg) in [
                ("neutral", t.neutral, t.neutral_bg),
                ("success", t.success, t.success_bg),
                ("warning", t.warning, t.warning_bg),
                ("danger", t.danger, t.danger_bg),
                ("info", t.info, t.info_bg),
            ] {
                let ratio = contrast_ratio(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "{mode:?} {name} 前景/背景对比度 {ratio:.2} < 4.5"
                );
            }

            // 主按钮白字。
            let ratio = contrast_ratio(t.on_accent, t.accent_solid);
            assert!(
                ratio >= 4.5,
                "{mode:?} on-accent/accent-solid 对比度 {ratio:.2} < 4.5"
            );
            // 实心危险按钮白字（普通/hover/按下）。
            for (state, solid) in [
                ("normal", t.danger_solid),
                ("hover", t.danger_solid_hover),
                ("active", t.danger_solid_active),
            ] {
                let ratio = contrast_ratio(Color32::WHITE, solid);
                assert!(
                    ratio >= 4.5,
                    "{mode:?} danger-solid {state} 白字对比度 {ratio:.2} < 4.5"
                );
            }
        }
    }

    #[test]
    fn accent_text_is_readable_on_soft_surface() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            let ratio = contrast_ratio(t.accent, t.accent_soft);
            assert!(
                ratio >= 4.5,
                "{mode:?} accent/accent-soft 对比度 {ratio:.2} < 4.5"
            );
        }
    }

    #[test]
    fn white_text_is_readable_on_accent_solid_states() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            for (state, solid) in [
                ("solid", t.accent_solid),
                ("hover", t.accent_hover),
                ("active", t.accent_active),
            ] {
                let ratio = contrast_ratio(t.on_accent, solid);
                assert!(
                    ratio >= 4.5,
                    "{mode:?} on-accent/accent {state} 对比度 {ratio:.2} < 4.5"
                );
            }
        }
    }

    // ------------------------------------------------------------------
    // 尺度常量
    // ------------------------------------------------------------------

    #[test]
    fn spacing_radius_and_font_scale() {
        assert_eq!(
            [
                SPACING_XS,
                SPACING_SM,
                SPACING_MD,
                SPACING_LG,
                SPACING_2XL,
                SPACING_XL,
                SPACING_XXL,
            ],
            [4.0, 8.0, 12.0, 16.0, 20.0, 24.0, 32.0]
        );
        assert_eq!(
            [
                RADIUS_BUTTON,
                RADIUS_INPUT,
                RADIUS_TAB,
                RADIUS_CARD,
                RADIUS_MODAL,
                RADIUS_BADGE,
            ],
            [6, 6, 6, 10, 12, 10]
        );
        assert_eq!(
            [
                FONT_PAGE_TITLE,
                FONT_APP_TITLE,
                FONT_SECTION,
                FONT_BODY,
                FONT_LABEL,
                FONT_CAPTION,
                FONT_GROUP,
                FONT_MONO,
                FONT_MONO_LG,
                FONT_METRIC,
                FONT_NAV,
            ],
            [20.0, 15.0, 15.0, 13.0, 12.5, 11.5, 10.5, 12.0, 30.0, 24.0, 13.0]
        );
        // 层级必须严格递减：页面标题 > 分区 > 正文 > 等宽 > 说明 > 分组。
        let scale = [
            FONT_PAGE_TITLE,
            FONT_SECTION,
            FONT_BODY,
            FONT_MONO,
            FONT_CAPTION,
            FONT_GROUP,
        ];
        assert!(scale.windows(2).all(|pair| pair[0] > pair[1]));
    }

    #[test]
    fn line_heights_and_weights_follow_spec() {
        assert_eq!(
            [
                LINE_HEIGHT_APP_TITLE,
                LINE_HEIGHT_PAGE_TITLE,
                LINE_HEIGHT_SECTION,
                LINE_HEIGHT_BODY,
                LINE_HEIGHT_LABEL,
                LINE_HEIGHT_CAPTION,
                LINE_HEIGHT_GROUP,
                LINE_HEIGHT_MONO,
                LINE_HEIGHT_MONO_LG,
                LINE_HEIGHT_METRIC,
            ],
            [22.0, 30.0, 22.0, 20.0, 18.0, 16.0, 14.0, 18.0, 36.0, 30.0]
        );
        assert_eq!(
            [WEIGHT_REGULAR, WEIGHT_MEDIUM, WEIGHT_SEMIBOLD, WEIGHT_BOLD],
            [400, 500, 600, 700]
        );
    }

    #[test]
    fn control_sizes_follow_spec() {
        assert_eq!(
            [
                CONTROL_HEIGHT,
                CONTROL_HEIGHT_SMALL,
                CONTROL_HEIGHT_INPUT,
                CONTROL_HEIGHT_ICON,
                CONTROL_HEIGHT_ICON_SMALL,
                CONTROL_HEIGHT_MENU_ITEM,
                CONTROL_HEIGHT_NAV,
                CONTROL_HEIGHT_TAB,
                CONTROL_HEIGHT_SEGMENTED,
                CONTROL_HEIGHT_SEGMENT,
                CONTROL_HEIGHT_BADGE,
                CONTROL_HEIGHT_TOOLBAR,
                CONTROL_HEIGHT_TOPBAR,
                CONTROL_HEIGHT_STATUSBAR,
                CONTROL_HEIGHT_TABLE_HEADER,
                CONTROL_HEIGHT_TABLE_ROW,
                CONTROL_HEIGHT_TABLE_ROW_BADGE,
                CONTROL_HEIGHT_COLLAPSIBLE,
            ],
            [
                26.0, 22.0, 24.0, 24.0, 22.0, 24.0, 28.0, 26.0, 28.0, 24.0, 18.0, 32.0, 36.0, 24.0,
                26.0, 24.0, 28.0, 30.0,
            ]
        );
        assert_eq!(CHECKBOX_SIZE, 16.0);
        assert_eq!(PROGRESS_HEIGHT, 6.0);
        assert_eq!(SCROLLBAR_WIDTH, 10.0);
        assert_eq!(SCROLLBAR_MIN_HANDLE, 24.0);
        assert_eq!(MODAL_WIDTH, 420.0);
        assert_eq!(MODAL_WIDTH_STRONG, 480.0);
        assert_eq!(TOAST_WIDTH, 320.0);
    }

    #[test]
    fn shadow_specs_follow_design() {
        assert_eq!(SHADOW_CARD_DARK.offset, [0, 1]);
        assert_eq!(SHADOW_CARD_DARK.blur, 2);
        assert_eq!(SHADOW_CARD_DARK.rgba, [0, 0, 0, 51]);
        assert_eq!(SHADOW_CARD_LIGHT.offset, [0, 1]);
        assert_eq!(SHADOW_CARD_LIGHT.blur, 2);
        assert_eq!(SHADOW_CARD_LIGHT.rgba, [16, 24, 40, 15]);

        assert_eq!(SHADOW_POPUP_DARK.offset, [0, 4]);
        assert_eq!(SHADOW_POPUP_DARK.blur, 12);
        assert_eq!(SHADOW_MODAL_DARK.offset, [0, 12]);
        assert_eq!(SHADOW_MODAL_DARK.blur, 32);
        assert_eq!(SHADOW_TOAST_DARK.offset, [0, 6]);
        assert_eq!(SHADOW_TOAST_DARK.blur, 20);

        for (is_dark, spec) in [
            (true, SHADOW_CARD_DARK),
            (false, SHADOW_CARD_LIGHT),
            (true, SHADOW_POPUP_DARK),
            (false, SHADOW_POPUP_LIGHT),
            (true, SHADOW_MODAL_DARK),
            (false, SHADOW_MODAL_LIGHT),
            (true, SHADOW_TOAST_DARK),
            (false, SHADOW_TOAST_LIGHT),
        ] {
            let shadow = spec.to_shadow();
            assert_eq!(shadow.offset, spec.offset);
            assert_eq!(shadow.blur, spec.blur);
            assert_eq!(shadow.spread, spec.spread);
            assert_eq!(shadow.color.a(), spec.rgba[3]);
            let _ = is_dark;
        }
        assert_eq!(shadow_card(true), SHADOW_CARD_DARK.to_shadow());
        assert_eq!(shadow_card(false), SHADOW_CARD_LIGHT.to_shadow());
        assert_eq!(shadow_popup(true), SHADOW_POPUP_DARK.to_shadow());
        assert_eq!(shadow_modal(false), SHADOW_MODAL_LIGHT.to_shadow());
        assert_eq!(shadow_toast(true), SHADOW_TOAST_DARK.to_shadow());
    }

    #[test]
    fn derived_surfaces_follow_tokens() {
        let dark = tokens(ThemeMode::Dark);
        assert_eq!(dark.extreme_bg(), dark.surface_3);
        assert_eq!(dark.faint_bg(), rgb(0x14, 0x18, 0x21));

        let light = tokens(ThemeMode::Light);
        assert_eq!(light.extreme_bg(), light.surface_3);
        assert_eq!(light.faint_bg(), rgb(0xF7, 0xF8, 0xFA));

        // accent_surface 是纯插值：0 为卡片色，1 为强调色。
        for t in [dark, light] {
            assert_eq!(t.accent_surface(0.0), t.surface_2);
            assert_eq!(t.accent_surface(1.0), t.accent);
            assert_eq!(t.accent_surface(-1.0), t.surface_2);
            assert_eq!(t.accent_surface(2.0), t.accent);

            // 叠加强度按规格：hover 8%、open 10%、active 14%。
            assert_eq!(t.hover_surface(), mix(t.surface_3, t.accent, 0.08));
            assert_eq!(t.open_surface(), mix(t.surface_3, t.accent, 0.10));
            assert_eq!(t.active_surface(), mix(t.surface_3, t.accent, 0.14));
        }
    }

    // ------------------------------------------------------------------
    // apply_theme 写回
    // ------------------------------------------------------------------

    #[test]
    fn apply_theme_uses_tokens_for_visuals() {
        let ctx = egui::Context::default();
        for (mode, egui_theme) in [
            (ThemeMode::Dark, egui::Theme::Dark),
            (ThemeMode::Light, egui::Theme::Light),
        ] {
            apply_theme(&ctx, mode);
            let t = tokens(mode);
            let style = ctx.style_of(egui_theme);
            let visuals = &style.visuals;

            // 表面 / 窗口。
            assert_eq!(visuals.panel_fill, t.surface_1);
            assert_eq!(visuals.window_fill, t.surface_2);
            assert_eq!(
                visuals.window_stroke,
                egui::Stroke::new(1.0, t.border_subtle)
            );
            assert_eq!(
                visuals.window_corner_radius,
                egui::CornerRadius::same(RADIUS_MODAL)
            );
            assert_eq!(
                visuals.menu_corner_radius,
                egui::CornerRadius::same(RADIUS_MENU)
            );
            assert_eq!(visuals.window_shadow, shadow_modal(mode.is_dark()));
            assert_eq!(visuals.popup_shadow, shadow_popup(mode.is_dark()));

            // 输入框 / 斑马纹。
            assert_eq!(visuals.extreme_bg_color, t.surface_3);
            assert_eq!(visuals.text_edit_bg_color, Some(t.surface_3));
            assert_eq!(visuals.faint_bg_color, t.faint_bg());

            // 选中 / 链接 / 语义色。
            assert_eq!(visuals.selection.bg_fill, t.accent_soft);
            assert_eq!(visuals.selection.stroke, egui::Stroke::new(1.0, t.accent));
            assert_eq!(visuals.hyperlink_color, t.accent);
            assert_eq!(visuals.warn_fg_color, t.warning);
            assert_eq!(visuals.error_fg_color, t.danger);
            assert_eq!(visuals.weak_text_color, Some(t.text_tertiary));

            // 控件五状态。
            assert_eq!(visuals.widgets.noninteractive.bg_fill, t.surface_2);
            assert_eq!(
                visuals.widgets.noninteractive.bg_stroke,
                egui::Stroke::new(1.0, t.border_subtle)
            );
            assert_eq!(
                visuals.widgets.noninteractive.fg_stroke.color,
                t.text_primary
            );

            assert_eq!(visuals.widgets.inactive.bg_fill, t.surface_3);
            assert_eq!(
                visuals.widgets.inactive.bg_stroke,
                egui::Stroke::new(1.0, t.border_subtle)
            );
            assert_eq!(visuals.widgets.inactive.fg_stroke.color, t.text_primary);

            assert_eq!(visuals.widgets.hovered.bg_fill, t.hover_surface());
            assert_eq!(
                visuals.widgets.hovered.bg_stroke,
                egui::Stroke::new(1.0, t.border_strong)
            );
            assert_eq!(visuals.widgets.hovered.expansion, 1.0);

            assert_eq!(visuals.widgets.active.bg_fill, t.active_surface());
            assert_eq!(
                visuals.widgets.active.bg_stroke,
                egui::Stroke::new(1.0, t.accent)
            );

            assert_eq!(visuals.widgets.open.bg_fill, t.open_surface());
            assert_eq!(
                visuals.widgets.open.bg_stroke,
                egui::Stroke::new(1.0, t.border_subtle)
            );

            // 表格 / 代码块 / 交互。
            assert!(visuals.grid.striped);
            assert_eq!(visuals.grid.stripe_fill, Some(t.faint_bg()));
            assert!(visuals.table.striped);
            assert_eq!(visuals.table.header_fill, t.surface_1);
            assert_eq!(
                visuals.table.outer_stroke,
                egui::Stroke::new(1.0, t.border_subtle)
            );
            assert_eq!(visuals.code.bg_color, t.surface_3);
            assert_eq!(
                visuals.code.corner_radius,
                egui::CornerRadius::same(RADIUS_INPUT)
            );
            assert_eq!(visuals.handle_shape, egui::style::HandleShape::Circle);
            assert_eq!(
                visuals.interact_cursor,
                Some(egui::CursorIcon::PointingHand)
            );
            assert_eq!(visuals.disabled_alpha, 0.5);
        }
    }

    #[test]
    fn apply_theme_sets_spacing() {
        let ctx = egui::Context::default();
        apply_theme(&ctx, ThemeMode::Dark);
        let style = ctx.style_of(egui::Theme::Dark);
        let spacing = &style.spacing;

        assert_eq!(spacing.item_spacing, egui::vec2(8.0, 5.0));
        assert_eq!(spacing.button_padding, egui::vec2(10.0, 5.0));
        assert_eq!(spacing.interact_size.y, CONTROL_HEIGHT_INPUT);
        assert_eq!(spacing.window_margin, egui::Margin::same(12));
        assert_eq!(spacing.menu_margin, egui::Margin::same(6));
        assert_eq!(spacing.indent, SPACING_LG);
        assert_eq!(spacing.icon_width, CHECKBOX_SIZE);
        assert_eq!(spacing.icon_spacing, SPACING_SM);
        assert_eq!(spacing.text_edit_width, 200.0);
        assert_eq!(spacing.combo_width, 120.0);
        assert_eq!(spacing.combo_height, 320.0);
        assert_eq!(spacing.slider_rail_height, PROGRESS_HEIGHT);
        assert_eq!(spacing.tooltip_width, 280.0);
        assert_eq!(spacing.scroll.bar_width, SCROLLBAR_WIDTH);
        assert_eq!(spacing.scroll.handle_min_length, SCROLLBAR_MIN_HANDLE);
    }

    #[test]
    fn apply_theme_registers_text_styles_and_keeps_font_families() {
        let ctx = egui::Context::default();
        apply_theme(&ctx, ThemeMode::Dark);
        let style = ctx.style_of(egui::Theme::Dark);
        let font = |ts: TextStyle| style.text_styles.get(&ts).cloned().unwrap();

        assert_eq!(font(TextStyle::Heading).size, FONT_PAGE_TITLE);
        assert_eq!(font(TextStyle::Body).size, FONT_BODY);
        assert_eq!(font(TextStyle::Button).size, FONT_BODY);
        assert_eq!(font(TextStyle::Small).size, FONT_CAPTION);
        assert_eq!(font(TextStyle::Monospace).size, FONT_MONO);
        assert_eq!(
            font(TextStyle::Name(SECTION_TEXT_STYLE.into())).size,
            FONT_SECTION
        );
        assert_eq!(
            font(TextStyle::Name(CAPTION_STRONG_TEXT_STYLE.into())).size,
            FONT_CAPTION
        );
        assert_eq!(
            font(TextStyle::Name(NAV_ITEM_TEXT_STYLE.into())).size,
            FONT_NAV
        );
        assert_eq!(
            font(TextStyle::Name(MONO_LG_TEXT_STYLE.into())).size,
            FONT_MONO_LG
        );

        // 中文字体挂在 Proportional/Monospace 家族里，字体样式必须保留家族选择。
        assert_eq!(font(TextStyle::Body).family, egui::FontFamily::Proportional);
        assert_eq!(
            font(TextStyle::Monospace).family,
            egui::FontFamily::Monospace
        );
        assert_eq!(
            font(TextStyle::Name(MONO_LG_TEXT_STYLE.into())).family,
            egui::FontFamily::Monospace
        );
    }
}
