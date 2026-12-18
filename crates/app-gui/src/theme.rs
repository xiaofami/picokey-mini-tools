use egui::{Color32, Visuals};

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

/// 应用主题到 egui Context。
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let egui_theme = match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    };
    ctx.set_theme(egui_theme);

    let mut visuals = match mode {
        ThemeMode::Dark => Visuals::dark(),
        ThemeMode::Light => Visuals::light(),
    };
    // 统一的柔和强调色（商业感蓝绿）。
    let accent = if mode.is_dark() {
        Color32::from_rgb(86, 156, 214)
    } else {
        Color32::from_rgb(0, 120, 212)
    };
    visuals.selection.bg_fill = accent.gamma_multiply(0.35);
    visuals.hyperlink_color = accent;
    visuals.widgets.active.bg_fill = accent.gamma_multiply(0.45);
    visuals.widgets.active.fg_stroke.color = if mode.is_dark() {
        Color32::WHITE
    } else {
        Color32::BLACK
    };
    ctx.set_visuals(visuals);

    ctx.style_mut_of(egui_theme, |style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 6.0);
        style.spacing.interact_size.y = 28.0;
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
}
