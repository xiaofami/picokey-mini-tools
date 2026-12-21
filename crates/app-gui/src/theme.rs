use egui::{Color32, FontId, TextStyle, Visuals};

/// 主题模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    Light,
    #[default]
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
// 设计令牌
// ---------------------------------------------------------------------------

/// 间距尺度（逻辑像素）：4 / 8 / 12 / 16 / 24。
pub const SPACING_XS: f32 = 4.0;
pub const SPACING_SM: f32 = 8.0;
pub const SPACING_MD: f32 = 12.0;
pub const SPACING_LG: f32 = 16.0;
pub const SPACING_XL: f32 = 24.0;

/// 圆角（逻辑像素）：卡片 8，按钮 6。
pub const RADIUS_CARD: u8 = 8;
pub const RADIUS_BUTTON: u8 = 6;

/// 字号层级：标题 20 / 分区 16 / 正文 13.5 / 说明 12 / 等宽 12.5。
pub const FONT_TITLE: f32 = 20.0;
pub const FONT_SECTION: f32 = 16.0;
pub const FONT_BODY: f32 = 13.5;
pub const FONT_CAPTION: f32 = 12.0;
pub const FONT_MONO: f32 = 12.5;

/// 分区标题使用的自定义 [`TextStyle`] 名称（由 [`apply_theme`] 注册）。
pub const SECTION_TEXT_STYLE: &str = "section";

/// 一套设计令牌：语义颜色 + 主题标记。
///
/// 深浅两套具体色值见 [`tokens`]；间距/圆角/字号为与主题无关的常量。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesignTokens {
    /// 窗口背景。
    pub window_bg: Color32,
    /// 中央面板背景。
    pub panel_bg: Color32,
    /// 侧栏背景。
    pub sidebar_bg: Color32,
    /// 卡片背景。
    pub card_bg: Color32,
    /// 描边/分隔线。
    pub stroke: Color32,
    /// 正文文字。
    pub text: Color32,
    /// 次要文字。
    pub text_secondary: Color32,
    /// 品牌强调色。
    pub accent: Color32,
    /// 成功。
    pub success: Color32,
    /// 警告。
    pub warning: Color32,
    /// 危险。
    pub danger: Color32,
    /// 信息。
    pub info: Color32,
    /// 是否为深色主题（派生颜色时使用）。
    pub is_dark: bool,
}

impl DesignTokens {
    /// 文本输入框、滚动条等“极端”背景：深色比窗口更暗，浅色保持纯白。
    pub fn extreme_bg(self) -> Color32 {
        if self.is_dark {
            self.window_bg.gamma_multiply(0.75)
        } else {
            Color32::WHITE
        }
    }

    /// 表格斑马纹等“极淡”背景。
    pub fn faint_bg(self) -> Color32 {
        if self.is_dark {
            self.card_bg
        } else {
            self.window_bg
        }
    }

    /// 把强调色按强度混入卡片色，用于选中/悬停态背景。
    pub fn accent_surface(self, strength: f32) -> Color32 {
        mix(self.card_bg, self.accent, strength)
    }
}

/// 线性混合两个不透明颜色（`strength` 会被夹到 0..=1）。
fn mix(base: Color32, overlay: Color32, strength: f32) -> Color32 {
    let t = strength.clamp(0.0, 1.0);
    let base = base.to_array();
    let overlay = overlay.to_array();
    let channel = |i: usize| (base[i] as f32 * (1.0 - t) + overlay[i] as f32 * t).round() as u8;
    Color32::from_rgba_premultiplied(channel(0), channel(1), channel(2), channel(3))
}

/// 按主题模式返回设计令牌（色值见设计方案第 2 节）。
pub fn tokens(mode: ThemeMode) -> DesignTokens {
    match mode {
        ThemeMode::Dark => DesignTokens {
            window_bg: Color32::from_rgb(0x0E, 0x11, 0x16),
            panel_bg: Color32::from_rgb(0x13, 0x18, 0x20),
            sidebar_bg: Color32::from_rgb(0x0F, 0x14, 0x1B),
            card_bg: Color32::from_rgb(0x1A, 0x20, 0x29),
            stroke: Color32::from_rgb(0x2A, 0x34, 0x42),
            text: Color32::from_rgb(0xE8, 0xED, 0xF4),
            text_secondary: Color32::from_rgb(0x8B, 0x98, 0xA9),
            accent: Color32::from_rgb(0x4C, 0x9A, 0xFF),
            success: Color32::from_rgb(0x3F, 0xB9, 0x50),
            warning: Color32::from_rgb(0xD2, 0x99, 0x22),
            danger: Color32::from_rgb(0xF8, 0x51, 0x49),
            info: Color32::from_rgb(0x58, 0xA6, 0xFF),
            is_dark: true,
        },
        ThemeMode::Light => DesignTokens {
            window_bg: Color32::from_rgb(0xF3, 0xF5, 0xF8),
            panel_bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            sidebar_bg: Color32::from_rgb(0xF8, 0xFA, 0xFC),
            card_bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            stroke: Color32::from_rgb(0xDC, 0xE3, 0xEC),
            text: Color32::from_rgb(0x16, 0x20, 0x2B),
            text_secondary: Color32::from_rgb(0x5B, 0x6B, 0x7F),
            accent: Color32::from_rgb(0x0B, 0x66, 0xD0),
            success: Color32::from_rgb(0x1A, 0x7F, 0x37),
            warning: Color32::from_rgb(0x9A, 0x67, 0x00),
            danger: Color32::from_rgb(0xCF, 0x22, 0x2E),
            info: Color32::from_rgb(0x09, 0x69, 0xDA),
            is_dark: false,
        },
    }
}

/// 由令牌构造 egui 控件视觉样式。
fn widgets_for(t: DesignTokens) -> egui::style::Widgets {
    use egui::style::{WidgetVisuals, Widgets};

    let corner = egui::CornerRadius::same(RADIUS_BUTTON);
    let outline = egui::Stroke::new(1.0, t.stroke);
    let text = egui::Stroke::new(1.0, t.text);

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
        noninteractive: visuals(t.panel_bg, outline, text, 0.0),
        inactive: visuals(t.card_bg, outline, text, 0.0),
        hovered: visuals(
            t.accent_surface(0.18),
            egui::Stroke::new(1.0, t.accent),
            text,
            1.0,
        ),
        active: visuals(
            t.accent_surface(0.32),
            egui::Stroke::new(1.0, t.accent),
            text,
            1.0,
        ),
        open: visuals(
            t.accent_surface(0.24),
            egui::Stroke::new(1.0, t.accent),
            text,
            0.0,
        ),
    }
}

/// 应用主题到 egui Context。
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let egui_theme = match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    };
    ctx.set_theme(egui_theme);

    let tokens = tokens(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => Visuals::dark(),
        ThemeMode::Light => Visuals::light(),
    };
    visuals.dark_mode = mode.is_dark();

    // 背景与窗口。
    visuals.panel_fill = tokens.panel_bg;
    visuals.window_fill = tokens.window_bg;
    visuals.window_stroke = egui::Stroke::new(1.0, tokens.stroke);
    visuals.window_corner_radius = egui::CornerRadius::same(RADIUS_CARD);
    visuals.menu_corner_radius = egui::CornerRadius::same(RADIUS_BUTTON);
    visuals.window_shadow = egui::Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: Color32::from_black_alpha(if mode.is_dark() { 120 } else { 40 }),
    };
    visuals.popup_shadow = egui::Shadow {
        offset: [0, 4],
        blur: 16,
        spread: 0,
        color: Color32::from_black_alpha(if mode.is_dark() { 96 } else { 32 }),
    };

    // 输入框/斑马纹等派生背景。
    visuals.extreme_bg_color = tokens.extreme_bg();
    visuals.faint_bg_color = tokens.faint_bg();

    // 选中、链接与语义色。
    visuals.selection.bg_fill = tokens.accent_surface(0.35);
    visuals.selection.stroke = egui::Stroke::new(1.0, tokens.text);
    visuals.hyperlink_color = tokens.accent;
    visuals.warn_fg_color = tokens.warning;
    visuals.error_fg_color = tokens.danger;

    // 控件状态。
    visuals.widgets = widgets_for(tokens);
    ctx.set_visuals(visuals);

    ctx.style_mut_of(egui_theme, |style| {
        style.spacing.item_spacing = egui::vec2(SPACING_SM, SPACING_XS + 2.0);
        style.spacing.button_padding = egui::vec2(SPACING_SM + 2.0, SPACING_XS + 2.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.window_margin = egui::Margin::same(SPACING_MD as i8);
        style.spacing.menu_margin = egui::Margin::same(SPACING_SM as i8);

        // 只指定字体家族与字号：中文字体由 apply_cjk_font 插入到
        // Proportional/Monospace 的候选链最前面，所以这里不能用别的家族。
        let styles = &mut style.text_styles;
        styles.insert(TextStyle::Heading, FontId::proportional(FONT_TITLE));
        styles.insert(TextStyle::Body, FontId::proportional(FONT_BODY));
        styles.insert(TextStyle::Button, FontId::proportional(FONT_BODY));
        styles.insert(TextStyle::Small, FontId::proportional(FONT_CAPTION));
        styles.insert(TextStyle::Monospace, FontId::monospace(FONT_MONO));
        styles.insert(
            TextStyle::Name(SECTION_TEXT_STYLE.into()),
            FontId::proportional(FONT_SECTION),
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

    #[test]
    fn tokens_dark_matches_plan_palette() {
        let t = tokens(ThemeMode::Dark);
        assert!(t.is_dark);
        assert_eq!(t.window_bg, Color32::from_rgb(0x0E, 0x11, 0x16));
        assert_eq!(t.panel_bg, Color32::from_rgb(0x13, 0x18, 0x20));
        assert_eq!(t.sidebar_bg, Color32::from_rgb(0x0F, 0x14, 0x1B));
        assert_eq!(t.card_bg, Color32::from_rgb(0x1A, 0x20, 0x29));
        assert_eq!(t.stroke, Color32::from_rgb(0x2A, 0x34, 0x42));
        assert_eq!(t.text, Color32::from_rgb(0xE8, 0xED, 0xF4));
        assert_eq!(t.text_secondary, Color32::from_rgb(0x8B, 0x98, 0xA9));
        assert_eq!(t.accent, Color32::from_rgb(0x4C, 0x9A, 0xFF));
        assert_eq!(t.success, Color32::from_rgb(0x3F, 0xB9, 0x50));
        assert_eq!(t.warning, Color32::from_rgb(0xD2, 0x99, 0x22));
        assert_eq!(t.danger, Color32::from_rgb(0xF8, 0x51, 0x49));
        assert_eq!(t.info, Color32::from_rgb(0x58, 0xA6, 0xFF));
    }

    #[test]
    fn tokens_light_matches_plan_palette() {
        let t = tokens(ThemeMode::Light);
        assert!(!t.is_dark);
        assert_eq!(t.window_bg, Color32::from_rgb(0xF3, 0xF5, 0xF8));
        assert_eq!(t.panel_bg, Color32::from_rgb(0xFF, 0xFF, 0xFF));
        assert_eq!(t.sidebar_bg, Color32::from_rgb(0xF8, 0xFA, 0xFC));
        assert_eq!(t.card_bg, Color32::from_rgb(0xFF, 0xFF, 0xFF));
        assert_eq!(t.stroke, Color32::from_rgb(0xDC, 0xE3, 0xEC));
        assert_eq!(t.text, Color32::from_rgb(0x16, 0x20, 0x2B));
        assert_eq!(t.text_secondary, Color32::from_rgb(0x5B, 0x6B, 0x7F));
        assert_eq!(t.accent, Color32::from_rgb(0x0B, 0x66, 0xD0));
        assert_eq!(t.success, Color32::from_rgb(0x1A, 0x7F, 0x37));
        assert_eq!(t.warning, Color32::from_rgb(0x9A, 0x67, 0x00));
        assert_eq!(t.danger, Color32::from_rgb(0xCF, 0x22, 0x2E));
        assert_eq!(t.info, Color32::from_rgb(0x09, 0x69, 0xDA));
    }

    #[test]
    fn tokens_differ_between_modes() {
        let dark = tokens(ThemeMode::Dark);
        let light = tokens(ThemeMode::Light);
        assert_ne!(dark, light);
        assert_ne!(dark.window_bg, light.window_bg);
        assert_ne!(dark.text, light.text);
        assert_ne!(dark.accent, light.accent);
    }

    #[test]
    fn token_text_contrasts_with_background() {
        fn luminance(c: Color32) -> f32 {
            let [r, g, b, _] = c.to_array();
            0.299 * f32::from(r) + 0.587 * f32::from(g) + 0.114 * f32::from(b)
        }

        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let t = tokens(mode);
            let bg = luminance(t.panel_bg);
            let fg = luminance(t.text);
            if mode.is_dark() {
                assert!(fg > bg, "深色主题正文应比背景更亮");
            } else {
                assert!(fg < bg, "浅色主题正文应比背景更暗");
            }
            assert!((fg - bg).abs() > 100.0, "正文与背景的亮度差应足够大");
        }
    }

    #[test]
    fn spacing_radius_and_font_scale() {
        assert_eq!(
            [SPACING_XS, SPACING_SM, SPACING_MD, SPACING_LG, SPACING_XL],
            [4.0, 8.0, 12.0, 16.0, 24.0]
        );
        assert_eq!(RADIUS_CARD, 8);
        assert_eq!(RADIUS_BUTTON, 6);
        assert_eq!(
            [FONT_TITLE, FONT_SECTION, FONT_BODY, FONT_CAPTION, FONT_MONO],
            [20.0, 16.0, 13.5, 12.0, 12.5]
        );
        // 层级必须严格递减：标题 > 分区 > 正文 > 等宽 > 说明。
        let scale = [FONT_TITLE, FONT_SECTION, FONT_BODY, FONT_MONO, FONT_CAPTION];
        assert!(scale.windows(2).all(|pair| pair[0] > pair[1]));
    }

    #[test]
    fn derived_surfaces_follow_tokens() {
        let dark = tokens(ThemeMode::Dark);
        assert_ne!(dark.extreme_bg(), dark.window_bg);
        assert_eq!(dark.faint_bg(), dark.card_bg);

        let light = tokens(ThemeMode::Light);
        assert_eq!(light.extreme_bg(), Color32::WHITE);
        assert_eq!(light.faint_bg(), light.window_bg);

        // accent_surface 是纯插值：0 为卡片色，1 为强调色。
        for t in [dark, light] {
            assert_eq!(t.accent_surface(0.0), t.card_bg);
            assert_eq!(t.accent_surface(1.0), t.accent);
            assert_eq!(t.accent_surface(-1.0), t.card_bg);
            assert_eq!(t.accent_surface(2.0), t.accent);
        }
    }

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

            assert_eq!(visuals.panel_fill, t.panel_bg);
            assert_eq!(visuals.window_fill, t.window_bg);
            assert_eq!(visuals.window_stroke.color, t.stroke);
            assert_eq!(visuals.selection.bg_fill, t.accent_surface(0.35));
            assert_eq!(visuals.extreme_bg_color, t.extreme_bg());
            assert_eq!(visuals.faint_bg_color, t.faint_bg());
            assert_eq!(visuals.hyperlink_color, t.accent);
            assert_eq!(visuals.warn_fg_color, t.warning);
            assert_eq!(visuals.error_fg_color, t.danger);

            assert_eq!(visuals.widgets.inactive.bg_fill, t.card_bg);
            assert_eq!(visuals.widgets.noninteractive.fg_stroke.color, t.text);
            assert_eq!(
                visuals.window_corner_radius,
                egui::CornerRadius::same(RADIUS_CARD)
            );
            assert_eq!(
                visuals.widgets.inactive.corner_radius,
                egui::CornerRadius::same(RADIUS_BUTTON)
            );
            assert_eq!(visuals.window_shadow.offset, [0, 8]);
            assert!(visuals.window_shadow.blur > 0);

            assert_eq!(style.spacing.item_spacing, egui::vec2(SPACING_SM, 6.0));
            assert_eq!(style.spacing.button_padding, egui::vec2(10.0, 6.0));
        }
    }

    #[test]
    fn apply_theme_registers_text_styles_and_keeps_font_families() {
        let ctx = egui::Context::default();
        apply_theme(&ctx, ThemeMode::Dark);
        let style = ctx.style_of(egui::Theme::Dark);
        let font = |ts: TextStyle| style.text_styles.get(&ts).cloned().unwrap();

        assert_eq!(font(TextStyle::Heading).size, FONT_TITLE);
        assert_eq!(font(TextStyle::Body).size, FONT_BODY);
        assert_eq!(font(TextStyle::Button).size, FONT_BODY);
        assert_eq!(font(TextStyle::Small).size, FONT_CAPTION);
        assert_eq!(font(TextStyle::Monospace).size, FONT_MONO);
        assert_eq!(
            font(TextStyle::Name(SECTION_TEXT_STYLE.into())).size,
            FONT_SECTION
        );

        // 中文字体挂在 Proportional/Monospace 家族里，字体样式必须保留家族选择。
        assert_eq!(font(TextStyle::Body).family, egui::FontFamily::Proportional);
        assert_eq!(
            font(TextStyle::Monospace).family,
            egui::FontFamily::Monospace
        );
    }
}
