//! 通用 UI 组件：全部基于设计令牌（[`crate::theme`]）与 egui [`Frame`]。
//!
//! 新组件（`page_header`、`card`、`badge`、`metric_card`、`nav_item` 等）供各工作区
//! 复用；原有组件（`probe_table`、`status_badge`、`confirm_dialog` 等）的公共签名保持不变，
//! 内部改用令牌配色。

use egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, StrokeKind,
    Vec2,
};

use crate::dashboard::ProbeStatus;
use crate::icons::{self, IconKind};
use crate::notifications::{Notification, NotifyLevel};
use crate::theme::{
    self, DesignTokens, ThemeMode, CHECKBOX_SIZE, CONTROL_HEIGHT, CONTROL_HEIGHT_BADGE,
    CONTROL_HEIGHT_COLLAPSIBLE, CONTROL_HEIGHT_ICON, CONTROL_HEIGHT_ICON_SMALL,
    CONTROL_HEIGHT_INPUT, CONTROL_HEIGHT_NAV, CONTROL_HEIGHT_SEGMENT, CONTROL_HEIGHT_SMALL,
    CONTROL_HEIGHT_STATUSBAR, CONTROL_HEIGHT_TAB, CONTROL_HEIGHT_TABLE_HEADER,
    CONTROL_HEIGHT_TABLE_ROW, FONT_BODY, FONT_CAPTION, FONT_LABEL, FONT_METRIC, FONT_MONO,
    FONT_PAGE_TITLE, FONT_SECTION, LINE_HEIGHT_CAPTION, MODAL_WIDTH, PROGRESS_HEIGHT, RADIUS_BADGE,
    RADIUS_BUTTON, RADIUS_CARD, RADIUS_CHECKBOX, RADIUS_MODAL, RADIUS_PROGRESS, RADIUS_TAB,
    SECTION_TEXT_STYLE, SPACING_2XL, SPACING_LG, SPACING_MD, SPACING_SM, SPACING_XS, SPACING_XXL,
    TOAST_WIDTH,
};

// ---------------------------------------------------------------------------
// 主题辅助
// ---------------------------------------------------------------------------

/// 由 egui 的 `dark_mode` 标志选择主题模式（不依赖任何全局状态）。
pub fn theme_mode_for(dark_mode: bool) -> ThemeMode {
    if dark_mode {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    }
}

/// 当前界面的主题模式。
pub fn current_theme_mode(ui: &egui::Ui) -> ThemeMode {
    theme_mode_for(ui.visuals().dark_mode)
}

/// 当前界面的设计令牌。
pub fn current_tokens(ui: &egui::Ui) -> DesignTokens {
    theme::tokens(current_theme_mode(ui))
}

/// 把前景色按强度混入底色（本地实现，避免依赖 theme 的私有 `mix`）。
fn blend(base: Color32, overlay: Color32, strength: f32) -> Color32 {
    let t = strength.clamp(0.0, 1.0);
    let base = base.to_array();
    let overlay = overlay.to_array();
    let channel = |i: usize| (base[i] as f32 * (1.0 - t) + overlay[i] as f32 * t).round() as u8;
    Color32::from_rgba_premultiplied(channel(0), channel(1), channel(2), channel(3))
}

// ---------------------------------------------------------------------------
// 徽章与色调
// ---------------------------------------------------------------------------

/// 语义色调：徽章、指标卡等共用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BadgeTone {
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

impl BadgeTone {
    /// 全部色调（顺序稳定，便于遍历与测试）。
    pub const ALL: [Self; 5] = [
        Self::Neutral,
        Self::Info,
        Self::Success,
        Self::Warning,
        Self::Danger,
    ];

    /// 中文名称。
    pub fn label(self) -> &'static str {
        match self {
            Self::Neutral => "中性",
            Self::Info => "信息",
            Self::Success => "成功",
            Self::Warning => "警告",
            Self::Danger => "危险",
        }
    }
}

/// 色调对应的前景语义色（取自当前主题令牌）。
pub fn badge_fg(tone: BadgeTone, t: DesignTokens) -> Color32 {
    match tone {
        BadgeTone::Neutral => t.neutral,
        BadgeTone::Info => t.info,
        BadgeTone::Success => t.success,
        BadgeTone::Warning => t.warning,
        BadgeTone::Danger => t.danger,
    }
}

/// 色调对应的淡色背景（语义色的专用底色令牌）。
pub fn badge_bg(tone: BadgeTone, t: DesignTokens) -> Color32 {
    match tone {
        BadgeTone::Neutral => t.neutral_bg,
        BadgeTone::Info => t.info_bg,
        BadgeTone::Success => t.success_bg,
        BadgeTone::Warning => t.warning_bg,
        BadgeTone::Danger => t.danger_bg,
    }
}

/// 色调对应的边框色（outline 变体使用）。
pub fn badge_border(tone: BadgeTone, t: DesignTokens) -> Color32 {
    match tone {
        BadgeTone::Neutral => t.neutral_border,
        BadgeTone::Info => t.info_border,
        BadgeTone::Success => t.success_border,
        BadgeTone::Warning => t.warning_border,
        BadgeTone::Danger => t.danger_border,
    }
}

/// 徽章胶囊内边距：横 6、纵 1（密度收紧：8×2 → 6×1）。
pub const BADGE_PADDING_X: f32 = 6.0;
pub const BADGE_PADDING_Y: f32 = 1.0;

/// 状态胶囊外框：无描边、胶囊圆角、小内边距。
pub fn badge_frame(t: DesignTokens, tone: BadgeTone) -> Frame {
    Frame::new()
        .fill(badge_bg(tone, t))
        .corner_radius(CornerRadius::same(RADIUS_BADGE))
        .inner_margin(Margin::symmetric(
            BADGE_PADDING_X as i8,
            BADGE_PADDING_Y as i8,
        ))
}

/// 状态胶囊徽章。
pub fn badge(ui: &mut egui::Ui, text: &str, tone: BadgeTone) {
    let t = current_tokens(ui);
    let fg = badge_fg(tone, t);
    badge_frame(t, tone).show(ui, |ui| {
        ui.set_min_height(CONTROL_HEIGHT_BADGE - 2.0 * BADGE_PADDING_Y);
        // 徽章是不可分割的单元：禁止文字换行，容器过窄时由调用方整体换行，
        // 否则会被压缩成逐字竖排。
        ui.add(
            egui::Label::new(RichText::new(text).size(FONT_CAPTION).strong().color(fg))
                .wrap_mode(egui::TextWrapMode::Extend),
        );
    });
}

/// 描边徽章：透明底 + 1px 语义边框 + 语义文字（表格内状态常用）。
pub fn badge_outline(ui: &mut egui::Ui, text: &str, tone: BadgeTone) {
    let t = current_tokens(ui);
    let fg = badge_fg(tone, t);
    Frame::new()
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, badge_border(tone, t)))
        .corner_radius(CornerRadius::same(RADIUS_BADGE))
        .inner_margin(Margin::symmetric(
            BADGE_PADDING_X as i8,
            BADGE_PADDING_Y as i8,
        ))
        .show(ui, |ui| {
            ui.set_min_height(CONTROL_HEIGHT_BADGE - 2.0 * BADGE_PADDING_Y);
            ui.add(
                egui::Label::new(RichText::new(text).size(FONT_CAPTION).strong().color(fg))
                    .wrap_mode(egui::TextWrapMode::Extend),
            );
        });
}

// ---------------------------------------------------------------------------
// 卡片与标题
// ---------------------------------------------------------------------------

/// 卡片内边距（密度收紧：16 → 10）。
pub const CARD_PADDING: f32 = 10.0;

/// 圆角卡片外框：卡片底色 + 1px 描边 + 内边距 + 轻阴影。
pub fn card_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.surface_2)
        .stroke(Stroke::new(1.0, t.border_subtle))
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::same(CARD_PADDING as i8))
        .shadow(theme::shadow_card(t.is_dark))
}

/// 带图标与标题的卡片；`id` 用作内部 UI 的 id salt，避免多个卡片冲突。
pub fn card(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    icon: &str,
    title: &str,
    body: impl FnOnce(&mut egui::Ui),
) {
    let t = current_tokens(ui);
    ui.push_id(id, |ui| {
        card_frame(t).show(ui, |ui| {
            if !icon.is_empty() || !title.is_empty() {
                ui.horizontal(|ui| {
                    if !icon.is_empty() {
                        ui.label(RichText::new(icon).size(FONT_SECTION));
                    }
                    if !title.is_empty() {
                        ui.label(
                            RichText::new(title)
                                .size(FONT_SECTION)
                                .strong()
                                .color(t.text),
                        );
                    }
                });
                ui.add_space(SPACING_SM);
            }
            body(ui);
        });
    });
}

/// 页面大标题 + 说明，带底部分隔线。
pub fn page_header(ui: &mut egui::Ui, title: &str, description: &str) {
    let t = current_tokens(ui);
    ui.label(
        RichText::new(title)
            .size(FONT_PAGE_TITLE)
            .strong()
            .color(t.text_primary),
    );
    if !description.is_empty() {
        ui.add(
            egui::Label::new(
                RichText::new(description)
                    .size(FONT_BODY)
                    .color(t.text_secondary),
            )
            .wrap(),
        );
    }
    ui.add_space(SPACING_SM);
    ui.separator();
    ui.add_space(SPACING_MD);
}

/// 分区标题 + 次要说明。
pub fn section_header(ui: &mut egui::Ui, title: &str, description: &str) {
    let t = current_tokens(ui);
    ui.label(
        RichText::new(title)
            .text_style(egui::TextStyle::Name(SECTION_TEXT_STYLE.into()))
            .strong()
            .color(t.text_primary),
    );
    if !description.is_empty() {
        ui.label(
            RichText::new(description)
                .size(FONT_CAPTION)
                .color(t.text_secondary),
        );
    }
}

/// 指标卡：小标题 + 大数值 + 提示 + 色调。
pub fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, hint: &str, tone: BadgeTone) {
    let t = current_tokens(ui);
    let accent = badge_fg(tone, t);
    metric_frame(t).show(ui, |ui| {
        ui.set_min_width(METRIC_CARD_MIN_WIDTH);
        ui.label(
            RichText::new(title)
                .size(FONT_CAPTION)
                .color(t.text_secondary),
        );
        ui.label(
            RichText::new(value)
                .size(FONT_METRIC)
                .strong()
                .color(accent),
        );
        if !hint.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new(hint)
                        .size(FONT_CAPTION)
                        .color(t.text_tertiary),
                )
                .truncate(),
            );
        }
    });
}

/// 导航项（文字图标版）：整行可点，选中态背景 + 左侧强调条。
pub fn nav_item(ui: &mut egui::Ui, icon: &str, text: &str, selected: bool) -> egui::Response {
    let t = current_tokens(ui);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), NAV_ITEM_HEIGHT),
        Sense::click(),
    );

    let radius = CornerRadius::same(RADIUS_BUTTON);
    if selected {
        ui.painter().rect_filled(rect, radius, t.accent_soft);
        let bar = egui::Rect::from_center_size(
            egui::pos2(rect.left() + NAV_ACCENT_BAR_WIDTH / 2.0, rect.center().y),
            egui::vec2(NAV_ACCENT_BAR_WIDTH, NAV_ACCENT_BAR_HEIGHT),
        );
        ui.painter()
            .rect_filled(bar, CornerRadius::same(1), t.accent);
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, radius, t.accent_surface(0.08));
    }

    let fg = if selected || response.hovered() {
        t.text_primary
    } else {
        t.text_secondary
    };
    let font = egui::FontId::proportional(FONT_BODY);
    let mut x = rect.left() + NAV_PADDING_X;
    if !icon.is_empty() {
        let galley = ui
            .painter()
            .layout_no_wrap(icon.to_owned(), font.clone(), fg);
        let size = galley.size();
        ui.painter()
            .galley(egui::pos2(x, rect.center().y - size.y / 2.0), galley, fg);
        x += size.x + SPACING_SM;
    }
    if !text.is_empty() {
        let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
        let size = galley.size();
        ui.painter()
            .galley(egui::pos2(x, rect.center().y - size.y / 2.0), galley, fg);
    }

    if focus_ring_visible(ui.is_enabled(), response.has_focus()) {
        paint_focus_ring(ui.painter(), rect, radius, t.focus_ring);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

// ---------------------------------------------------------------------------
// 带矢量图标的组件
// ---------------------------------------------------------------------------

/// 导航行高度（逻辑像素，规格 6.12）。
pub const NAV_ITEM_HEIGHT: f32 = CONTROL_HEIGHT_NAV;
/// 紧凑导航行高度：仅图标时更紧（24），比完整导航（28）矮。
pub const NAV_ITEM_HEIGHT_COMPACT: f32 = 24.0;
/// 导航图标尺寸（逻辑像素）。
pub const NAV_ICON_SIZE: f32 = icons::ICON_NAV;
/// 紧凑导航图标尺寸：仅图标时略大（18），保证可辨识。
pub const NAV_ICON_SIZE_COMPACT: f32 = 18.0;
/// 选中态左侧强调条宽度（逻辑像素）。
pub const NAV_ACCENT_BAR_WIDTH: f32 = 2.0;
/// 选中态左侧强调条高度（逻辑像素）。
pub const NAV_ACCENT_BAR_HEIGHT: f32 = 16.0;
/// 导航行左内边距（规格 6.12 的 10）。
pub const NAV_PADDING_X: f32 = 10.0;
/// 行内图标尺寸（按钮、表格、卡片标题）。
pub const ICON_INLINE_SIZE: f32 = icons::ICON_NAV;
/// 指标卡图标尺寸。
pub const ICON_METRIC_SIZE: f32 = icons::ICON_TITLE;
/// 圆点徽章中圆点的直径（逻辑像素）。
pub const BADGE_DOT_DIAMETER: f32 = 6.0;

/// 导航行的图标/文字颜色：选中时图标用强调色，未选中用次要文字色。
pub fn nav_item_icon_colors(t: DesignTokens, selected: bool) -> (Color32, Color32) {
    if selected {
        (t.accent, t.text_primary)
    } else {
        (t.text_secondary, t.text_secondary)
    }
}

/// 导航行内部布局：图标矩形与文字起点。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavItemLayout {
    pub icon: egui::Rect,
    pub text_x: f32,
}

/// 计算导航行内部布局：图标垂直居中，左内边距与图标/文字间距均取设计令牌。
pub fn nav_item_icon_layout(rect: egui::Rect) -> NavItemLayout {
    let icon = egui::Rect::from_center_size(
        egui::pos2(
            rect.left() + NAV_PADDING_X + NAV_ICON_SIZE / 2.0,
            rect.center().y,
        ),
        egui::vec2(NAV_ICON_SIZE, NAV_ICON_SIZE),
    );
    NavItemLayout {
        icon,
        text_x: icon.right() + SPACING_SM,
    }
}

/// 导航项背景与文字配色：返回 `(图标色, 文字色)`。
///
/// 绘制顺序：选中（accent-soft + 左条）> 按下（accent 14%）> hover（accent 8%）> 普通。
fn paint_nav_item(
    ui: &egui::Ui,
    rect: egui::Rect,
    response: &egui::Response,
    selected: bool,
    t: DesignTokens,
) -> (Color32, Color32) {
    let enabled = ui.is_enabled();
    let state = control_state(
        enabled,
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let radius = CornerRadius::same(RADIUS_BUTTON);

    let fill = if selected {
        t.accent_soft
    } else {
        match state {
            ControlState::Hovered => t.accent_surface(0.08),
            ControlState::Active => t.accent_surface(0.14),
            ControlState::Disabled => Color32::TRANSPARENT,
            ControlState::Normal => Color32::TRANSPARENT,
        }
    };
    if fill != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, radius, fill);
    }
    if selected {
        let bar = egui::Rect::from_center_size(
            egui::pos2(rect.left() + NAV_ACCENT_BAR_WIDTH / 2.0, rect.center().y),
            egui::vec2(NAV_ACCENT_BAR_WIDTH, NAV_ACCENT_BAR_HEIGHT),
        );
        ui.painter()
            .rect_filled(bar, CornerRadius::same(1), t.accent);
    }

    let (mut icon, mut text) = nav_item_icon_colors(t, selected);
    if !selected {
        match state {
            ControlState::Hovered => {
                icon = t.text_primary;
                text = t.text_primary;
            }
            ControlState::Active => {
                icon = t.accent;
                text = t.text_primary;
            }
            ControlState::Disabled => {
                icon = t.text_disabled;
                text = t.text_disabled;
            }
            ControlState::Normal => {}
        }
    }
    (icon, text)
}

/// 导航项（矢量图标版）：整行可点，选中态背景 + 左侧强调条 + 强调色图标。
///
/// 与 [`nav_item`] 行为一致，只是图标改为 [`IconKind`] 自绘图标。
pub fn nav_item_icon(
    ui: &mut egui::Ui,
    kind: IconKind,
    text: &str,
    selected: bool,
) -> egui::Response {
    let t = current_tokens(ui);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), NAV_ITEM_HEIGHT),
        Sense::click(),
    );

    let (icon_color, text_color) = paint_nav_item(ui, rect, &response, selected, t);
    let layout = nav_item_icon_layout(rect);
    icons::paint_icon(ui.painter(), layout.icon, kind, icon_color);
    if !text.is_empty() {
        let font = egui::FontId::proportional(FONT_BODY);
        let galley = ui
            .painter()
            .layout_no_wrap(text.to_owned(), font, text_color);
        let size = galley.size();
        ui.painter().galley(
            egui::pos2(layout.text_x, rect.center().y - size.y / 2.0),
            galley,
            text_color,
        );
    }

    if focus_ring_visible(ui.is_enabled(), response.has_focus()) {
        paint_focus_ring(
            ui.painter(),
            rect,
            CornerRadius::same(RADIUS_BUTTON),
            t.focus_ring,
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 紧凑导航项（<1200 宽）：只画居中的 18px 图标（行高 30），hover 用 tooltip 显示名称。
pub fn nav_item_icon_compact(
    ui: &mut egui::Ui,
    kind: IconKind,
    text: &str,
    selected: bool,
) -> egui::Response {
    let t = current_tokens(ui);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), NAV_ITEM_HEIGHT_COMPACT),
        Sense::click(),
    );
    let (icon_color, _) = paint_nav_item(ui, rect, &response, selected, t);
    let icon_rect = egui::Rect::from_center_size(
        rect.center(),
        egui::vec2(NAV_ICON_SIZE_COMPACT, NAV_ICON_SIZE_COMPACT),
    );
    icons::paint_icon(ui.painter(), icon_rect, kind, icon_color);
    if focus_ring_visible(ui.is_enabled(), response.has_focus()) {
        paint_focus_ring(
            ui.painter(),
            rect,
            CornerRadius::same(RADIUS_BUTTON),
            t.focus_ring,
        );
    }
    with_tooltip(
        response.on_hover_cursor(egui::CursorIcon::PointingHand),
        text,
    )
}

/// 带矢量图标与标题的卡片；`id` 用作内部 UI 的 id salt，避免多个卡片冲突。
pub fn card_icon(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    kind: IconKind,
    title: &str,
    body: impl FnOnce(&mut egui::Ui),
) {
    let t = current_tokens(ui);
    ui.push_id(id, |ui| {
        card_frame(t).show(ui, |ui| {
            if !title.is_empty() {
                ui.horizontal(|ui| {
                    icons::icon(ui, kind, ICON_INLINE_SIZE, t.accent);
                    ui.label(
                        RichText::new(title)
                            .size(FONT_SECTION)
                            .strong()
                            .color(t.text),
                    );
                });
                ui.add_space(SPACING_SM);
            }
            body(ui);
        });
    });
}

/// 指标卡（紧凑横版，矢量图标）：左侧语义色圆底图标，右侧标题 + 数值 + 说明。
///
/// 返回整卡响应，调用方可据此附加 tooltip（例如完整的提示文本）。
/// 高度自适应（规格上限见 [`METRIC_CARD_MAX_HEIGHT`]），宽度撑满所在列。
pub fn metric_card_icon_response(
    ui: &mut egui::Ui,
    kind: IconKind,
    title: &str,
    value: &str,
    hint: &str,
    tone: BadgeTone,
) -> egui::Response {
    let t = current_tokens(ui);
    let accent = badge_fg(tone, t);
    let bg = badge_bg(tone, t);
    let inner = metric_frame(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = METRIC_ICON_GAP;
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(METRIC_ICON_BADGE), Sense::hover());
            let painter = ui.painter();
            painter.circle_filled(rect.center(), METRIC_ICON_BADGE / 2.0, bg);
            let icon_rect =
                egui::Rect::from_center_size(rect.center(), Vec2::splat(icons::ICON_TITLE));
            icons::paint_icon(painter, icon_rect, kind, accent);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.add(
                    egui::Label::new(
                        RichText::new(title)
                            .size(METRIC_TITLE_FONT)
                            .color(t.text_secondary),
                    )
                    .truncate(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(value)
                            .size(METRIC_VALUE_FONT)
                            .strong()
                            .color(accent),
                    )
                    .truncate(),
                );
                if !hint.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(hint)
                                .size(METRIC_HINT_FONT)
                                .color(t.text_tertiary),
                        )
                        .truncate(),
                    );
                }
            });
        });
    });
    inner.response
}

/// 指标卡（矢量图标版，兼容旧签名）：见 [`metric_card_icon_response`]。
pub fn metric_card_icon(
    ui: &mut egui::Ui,
    kind: IconKind,
    title: &str,
    value: &str,
    hint: &str,
    tone: BadgeTone,
) {
    let _ = metric_card_icon_response(ui, kind, title, value, hint, tone);
}

/// 分区标题（矢量图标版）：图标 + 标题 + 次要说明。
pub fn section_header_icon(ui: &mut egui::Ui, kind: IconKind, title: &str, subtitle: &str) {
    let t = current_tokens(ui);
    ui.horizontal(|ui| {
        icons::icon(ui, kind, ICON_INLINE_SIZE, t.accent);
        ui.label(
            RichText::new(title)
                .text_style(egui::TextStyle::Name(SECTION_TEXT_STYLE.into()))
                .strong()
                .color(t.text),
        );
    });
    if !subtitle.is_empty() {
        ui.label(
            RichText::new(subtitle)
                .size(FONT_CAPTION)
                .color(t.text_secondary),
        );
    }
}

/// 带小圆点的胶囊徽章：圆点与文字同色（语义色调）。
pub fn badge_dot(ui: &mut egui::Ui, text: &str, tone: BadgeTone) {
    let t = current_tokens(ui);
    let fg = badge_fg(tone, t);
    badge_frame(t, tone).show(ui, |ui| {
        ui.horizontal(|ui| {
            // 圆点与文字之间只用最小间距，保持胶囊紧凑。
            ui.spacing_mut().item_spacing.x = SPACING_XS;
            let (rect, _) = ui.allocate_exact_size(
                egui::vec2(BADGE_DOT_DIAMETER, BADGE_DOT_DIAMETER),
                egui::Sense::hover(),
            );
            ui.painter()
                .circle_filled(rect.center(), BADGE_DOT_DIAMETER / 2.0, fg);
            ui.add(
                egui::Label::new(RichText::new(text).size(FONT_CAPTION).strong().color(fg))
                    .wrap_mode(egui::TextWrapMode::Extend),
            );
        });
    });
}

// ---------------------------------------------------------------------------
// 键值与复制
// ---------------------------------------------------------------------------

/// 空值统一占位文本。
pub const EMPTY_VALUE_PLACEHOLDER: &str = "未提供";

/// 规范化键值行：丢弃空键，空值显示占位符，首尾空白会被裁剪。
pub fn normalize_kv_rows(rows: &[(String, String)]) -> Vec<(&str, &str)> {
    rows.iter()
        .filter(|(key, _)| !key.trim().is_empty())
        .map(|(key, value)| {
            let value = value.trim();
            (
                key.trim(),
                if value.is_empty() {
                    EMPTY_VALUE_PLACEHOLDER
                } else {
                    value
                },
            )
        })
        .collect()
}

/// 两列键值表（键为次要色小字）。
///
/// 列宽上限为当前可用宽度：窄列（设备信息三列卡片等）内长值自动换行而不横向溢出。
pub fn kv_grid(ui: &mut egui::Ui, id: &str, rows: &[(String, String)]) {
    let t = current_tokens(ui);
    let max_width = ui.available_width();
    egui::Grid::new(id)
        .num_columns(2)
        .striped(true)
        .spacing([SPACING_LG, SPACING_XS])
        .max_col_width(max_width)
        .show(ui, |ui| {
            for (key, value) in normalize_kv_rows(rows) {
                ui.add(
                    egui::Label::new(
                        RichText::new(key)
                            .size(FONT_CAPTION)
                            .color(t.text_secondary),
                    )
                    .wrap(),
                );
                ui.add(egui::Label::new(RichText::new(value).size(FONT_BODY).color(t.text)).wrap());
                ui.end_row();
            }
        });
}

/// 显示值 + 复制按钮；返回是否点击了复制（复制内容写入系统剪贴板）。
pub fn copyable_value(ui: &mut egui::Ui, text: &str) -> bool {
    let t = current_tokens(ui);
    let mut copied = false;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(text)
                .monospace()
                .size(FONT_MONO)
                .color(t.text),
        );
        if ui.small_button("复制").clicked() {
            ui.ctx().copy_text(text.to_owned());
            copied = true;
        }
    });
    copied
}

// ---------------------------------------------------------------------------
// 危险区、空状态与工具条
// ---------------------------------------------------------------------------

/// 红色描边的危险区外框（危险卡底色 + 危险边框，不投影）。
pub fn danger_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.danger_bg)
        .stroke(Stroke::new(1.0, t.danger_border))
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::same(CARD_PADDING as i8))
}

/// 危险操作卡片：危险底色 + 警告标题 + 自定义内容。
pub fn danger_card(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    title: &str,
    body: impl FnOnce(&mut egui::Ui),
) {
    let t = current_tokens(ui);
    ui.push_id(id, |ui| {
        danger_frame(t).show(ui, |ui| {
            ui.horizontal(|ui| {
                icons::icon(ui, IconKind::WarningCircle, ICON_INLINE_SIZE, t.danger);
                ui.label(
                    RichText::new(title)
                        .size(FONT_SECTION)
                        .strong()
                        .color(t.danger),
                );
            });
            ui.add_space(SPACING_SM);
            body(ui);
        });
    });
}

/// 空状态：居中的图标与说明。
pub fn empty_state(ui: &mut egui::Ui, icon: &str, message: &str) {
    let t = current_tokens(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(SPACING_XXL);
        if !icon.is_empty() {
            ui.label(RichText::new(icon).size(40.0).color(t.text_tertiary));
            ui.add_space(SPACING_SM);
        }
        ui.label(
            RichText::new(message)
                .size(FONT_BODY)
                .color(t.text_tertiary),
        );
        ui.add_space(SPACING_XXL);
    });
}

/// 空状态 v2：线框图标 32 + 标题 + 说明（规格 6.21）。
pub fn empty_state_icon(ui: &mut egui::Ui, kind: IconKind, title: &str, description: &str) {
    let t = current_tokens(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(SPACING_XXL);
        icons::icon(ui, kind, icons::ICON_EMPTY, t.text_tertiary);
        ui.add_space(SPACING_SM);
        ui.label(
            RichText::new(title)
                .size(FONT_BODY)
                .strong()
                .color(t.text_primary),
        );
        if !description.is_empty() {
            ui.add_space(SPACING_XS);
            ui.add(
                egui::Label::new(
                    RichText::new(description)
                        .size(FONT_CAPTION)
                        .color(t.text_tertiary),
                )
                .wrap(),
            );
        }
        ui.add_space(SPACING_XXL);
    });
}

/// 带动作按钮的空状态 v2；返回按钮是否被点击。
pub fn empty_state_action(
    ui: &mut egui::Ui,
    kind: IconKind,
    title: &str,
    description: &str,
    action: &str,
) -> bool {
    let mut clicked = false;
    let t = current_tokens(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(SPACING_XXL);
        icons::icon(ui, kind, icons::ICON_EMPTY, t.text_tertiary);
        ui.add_space(SPACING_SM);
        ui.label(
            RichText::new(title)
                .size(FONT_BODY)
                .strong()
                .color(t.text_primary),
        );
        if !description.is_empty() {
            ui.add_space(SPACING_XS);
            ui.add(
                egui::Label::new(
                    RichText::new(description)
                        .size(FONT_CAPTION)
                        .color(t.text_tertiary),
                )
                .wrap(),
            );
        }
        ui.add_space(SPACING_MD);
        clicked = button_secondary(ui, action).clicked();
        ui.add_space(SPACING_XXL);
    });
    clicked
}

/// 工具条内边距：横 8、纵 4（随卡片内边距同比收紧）。
pub const TOOLBAR_PADDING_X: f32 = SPACING_SM;
pub const TOOLBAR_PADDING_Y: f32 = SPACING_XS;

/// 工具条外框：面板底色 + 描边 + 内边距（规格 6.18）。
pub fn toolbar_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.surface_1)
        .stroke(Stroke::new(1.0, t.border_subtle))
        .corner_radius(CornerRadius::same(RADIUS_BUTTON))
        .inner_margin(Margin::symmetric(
            TOOLBAR_PADDING_X as i8,
            TOOLBAR_PADDING_Y as i8,
        ))
}

/// 一行操作区（内容自动换行）。
pub fn toolbar(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui)) {
    let t = current_tokens(ui);
    toolbar_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            body(ui);
        });
    });
}

/// 工具条 + 右侧辅助文字（规格 6.18）。
pub fn toolbar_with_hint(ui: &mut egui::Ui, hint: &str, body: impl FnOnce(&mut egui::Ui)) {
    let t = current_tokens(ui);
    toolbar_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            body(ui);
            if !hint.is_empty() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(hint)
                            .size(FONT_CAPTION)
                            .color(t.text_tertiary),
                    );
                });
            }
        });
    });
}

// ---------------------------------------------------------------------------
// 状态栏数据与既有组件
// ---------------------------------------------------------------------------

/// 状态栏数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBarState {
    pub left: String,
    pub right: String,
}

impl StatusBarState {
    pub fn new(left: impl Into<String>, right: impl Into<String>) -> Self {
        Self {
            left: left.into(),
            right: right.into(),
        }
    }
}

impl Default for StatusBarState {
    fn default() -> Self {
        Self::new("就绪", "PicoKey GUI")
    }
}

/// 状态栏三段内容（规格 6.19 / 8.4）。
///
/// 这是 [`StatusBarState`] 的 v2 超集：保留旧两段字段的兼容渲染，
/// 同时支持中段提示与右段的“后端徽章 + 版本 + 主题名”。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusBarContent {
    /// 左段：最近操作（单行截断）。
    pub left: String,
    /// 中段：兼容旧调用的上下文提示（应用状态栏已不再显示快捷键提示）。
    pub center: String,
    /// 右段：兼容旧 `StatusBarState::right` 的文字。
    pub right: String,
    /// 右段后端徽章：`(文字, 色调)`。
    pub backend: Option<(String, BadgeTone)>,
    /// 右段版本号（mono）。
    pub version: Option<String>,
    /// 右段主题名。
    pub theme_name: Option<String>,
}

impl StatusBarContent {
    pub fn new(
        left: impl Into<String>,
        center: impl Into<String>,
        right: impl Into<String>,
    ) -> Self {
        Self {
            left: left.into(),
            center: center.into(),
            right: right.into(),
            ..Self::default()
        }
    }

    /// 由旧版两段状态构造（中段为空）。
    pub fn from_state(state: &StatusBarState) -> Self {
        Self::new(state.left.clone(), "", state.right.clone())
    }

    /// 设置后端徽章。
    pub fn backend(mut self, text: impl Into<String>, tone: BadgeTone) -> Self {
        self.backend = Some((text.into(), tone));
        self
    }

    /// 设置版本号与主题名。
    pub fn footer(mut self, version: impl Into<String>, theme_name: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self.theme_name = Some(theme_name.into());
        self
    }
}

/// 模态框状态（通用确认框）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmDialog {
    pub title: String,
    pub message: String,
    pub confirm_text: String,
    pub cancel_text: String,
    pub danger: bool,
    pub open: bool,
}

impl ConfirmDialog {
    pub fn new(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            confirm_text: "确认".to_owned(),
            cancel_text: "取消".to_owned(),
            danger: false,
            open: true,
        }
    }

    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
}

/// 进度状态。
#[derive(Debug, Clone, PartialEq)]
pub struct ProgressState {
    pub label: String,
    /// 0.0..=1.0；None 表示不确定进度。
    pub fraction: Option<f32>,
}

impl ProgressState {
    pub fn determinate(label: impl Into<String>, fraction: f32) -> Self {
        Self {
            label: label.into(),
            fraction: Some(fraction.clamp(0.0, 1.0)),
        }
    }

    pub fn indeterminate(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            fraction: None,
        }
    }

    pub fn percent_text(&self) -> String {
        match self.fraction {
            Some(f) => format!("{:.0}%", f * 100.0),
            None => "进行中…".to_owned(),
        }
    }
}

/// 将探测状态映射为颜色（统一视觉语义）。
///
/// 无 UI 上下文时使用深色令牌；需要跟随当前主题请用 [`status_color_for`]。
pub fn status_color(status: &ProbeStatus) -> Color32 {
    status_color_with(status, theme::tokens(ThemeMode::Dark))
}

/// 在当前主题下将探测状态映射为颜色。
pub fn status_color_for(ui: &egui::Ui, status: &ProbeStatus) -> Color32 {
    status_color_with(status, current_tokens(ui))
}

fn status_color_with(status: &ProbeStatus, t: DesignTokens) -> Color32 {
    match status {
        ProbeStatus::Ok(_) => t.success,
        ProbeStatus::Unavailable(_) => t.warning,
        ProbeStatus::Error(_) => t.danger,
    }
}

/// 将通知级别映射为颜色（无 UI 上下文时使用深色令牌）。
pub fn notify_color(level: NotifyLevel) -> Color32 {
    notify_color_with(level, theme::tokens(ThemeMode::Dark))
}

fn notify_color_with(level: NotifyLevel, t: DesignTokens) -> Color32 {
    match level {
        NotifyLevel::Info => t.info,
        NotifyLevel::Success => t.success,
        NotifyLevel::Warn => t.warning,
        NotifyLevel::Error => t.danger,
    }
}

/// 渲染一个状态标签。
pub fn status_badge(ui: &mut egui::Ui, status: &ProbeStatus) {
    let color = status_color_for(ui, status);
    let text = format!("● {}", status.label());
    ui.colored_label(color, RichText::new(text).strong());
}

/// 渲染键值表格（统一表格组件）。
pub fn key_value_table(ui: &mut egui::Ui, id: &str, rows: &[(&str, &str)]) {
    let t = current_tokens(ui);
    egui::Grid::new(id)
        .num_columns(2)
        .striped(true)
        .spacing([SPACING_LG, SPACING_XS])
        .show(ui, |ui| {
            for (k, v) in rows {
                ui.label(RichText::new(*k).size(FONT_LABEL).color(t.text_secondary));
                ui.label(RichText::new(*v).size(FONT_BODY).color(t.text_primary));
                ui.end_row();
            }
        });
}

/// 渲染探测结果表格。
pub fn probe_table(ui: &mut egui::Ui, rows: &[(&str, &ProbeStatus)]) {
    let t = current_tokens(ui);
    let header = |ui: &mut egui::Ui, text: &str| {
        ui.label(
            RichText::new(text)
                .size(FONT_CAPTION)
                .strong()
                .color(t.text_secondary),
        );
    };
    egui::Grid::new("dashboard-probe-table")
        .num_columns(3)
        .striped(true)
        .spacing([SPACING_LG, SPACING_XS])
        .show(ui, |ui| {
            header(ui, "项目");
            header(ui, "状态");
            header(ui, "详情");
            ui.end_row();

            for (name, status) in rows {
                ui.label(RichText::new(*name).size(FONT_BODY).color(t.text_primary));
                status_badge(ui, status);
                ui.label(
                    RichText::new(status.message())
                        .size(FONT_CAPTION)
                        .color(t.text_secondary),
                );
                ui.end_row();
            }
        });
}

/// 进度条：6pt 圆角轨道 + accent 填充（规格 6.23）。
///
/// 不确定态（`fraction == None`）用时间驱动的往返滑块并持续请求重绘。
pub fn progress_bar(ui: &mut egui::Ui, progress: &ProgressState) {
    let t = current_tokens(ui);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(&progress.label)
                .size(FONT_CAPTION)
                .color(t.text_secondary),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(progress.percent_text())
                    .monospace()
                    .size(FONT_CAPTION)
                    .color(t.text_secondary),
            );
        });
    });
    ui.add_space(SPACING_XS);

    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, PROGRESS_HEIGHT), Sense::hover());
    let radius = CornerRadius::same(RADIUS_PROGRESS);
    ui.painter().rect_filled(rect, radius, t.surface_3);
    ui.painter().rect_stroke(
        rect,
        radius,
        Stroke::new(1.0, t.border_subtle),
        StrokeKind::Inside,
    );
    match progress.fraction {
        Some(fraction) => {
            if fraction > 0.0 {
                let fill = egui::Rect::from_min_size(
                    rect.min,
                    Vec2::new(rect.width() * fraction, rect.height()),
                );
                ui.painter().rect_filled(fill, radius, t.accent);
            }
        }
        None => {
            let time = ui.input(|i| i.time) as f32;
            let segment = rect.width() * 0.3;
            let travel = (rect.width() - segment).max(0.0);
            let phase = (time * 0.8).fract();
            let ping_pong = 1.0 - (2.0 * phase - 1.0).abs();
            let min = egui::pos2(rect.left() + travel * ping_pong, rect.top());
            let fill = egui::Rect::from_min_size(min, Vec2::new(segment, rect.height()));
            ui.painter().rect_filled(fill, radius, t.accent);
            ui.ctx().request_repaint();
        }
    }
}

/// 通知级别 → 徽章色调。
pub fn notify_tone(level: NotifyLevel) -> BadgeTone {
    match level {
        NotifyLevel::Info => BadgeTone::Info,
        NotifyLevel::Success => BadgeTone::Success,
        NotifyLevel::Warn => BadgeTone::Warning,
        NotifyLevel::Error => BadgeTone::Danger,
    }
}

/// 通知级别 → 图标。
pub fn notify_icon(level: NotifyLevel) -> IconKind {
    match level {
        NotifyLevel::Info => IconKind::Info,
        NotifyLevel::Success => IconKind::CheckCircle,
        NotifyLevel::Warn => IconKind::Warning,
        NotifyLevel::Error => IconKind::WarningCircle,
    }
}

/// 通知行（仪表盘/日志）：级别徽章 + 8 + 文本，行高 26，hover 淡强调底。
pub fn notification_row(ui: &mut egui::Ui, notification: &Notification) -> egui::Response {
    let t = current_tokens(ui);
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), CONTROL_HEIGHT_STATUSBAR),
        Sense::hover(),
    );
    if response.hovered() {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(RADIUS_BUTTON),
            t.accent_surface(0.04),
        );
    }
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(SPACING_SM, 0.0)))
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            badge_dot(
                ui,
                notification.level.label(),
                notify_tone(notification.level),
            );
            ui.label(
                RichText::new(&notification.message)
                    .size(FONT_CAPTION)
                    .color(t.text_primary),
            );
        },
    );
    response
}

/// 渲染通知列表（最新在后，UI 可倒序显示）。
pub fn notifications_panel<'a>(ui: &mut egui::Ui, items: impl Iterator<Item = &'a Notification>) {
    let mut any = false;
    for n in items {
        any = true;
        notification_row(ui, n);
    }
    if !any {
        let t = current_tokens(ui);
        ui.label(
            RichText::new("暂无通知")
                .size(FONT_BODY)
                .color(t.text_tertiary),
        );
    }
}

/// 渲染状态栏（兼容两段旧结构）。
pub fn status_bar(ui: &mut egui::Ui, state: &StatusBarState) {
    status_bar_content(ui, &StatusBarContent::from_state(state));
}

/// 状态栏左右内边距。
pub const STATUS_BAR_PADDING_X: f32 = SPACING_MD;

/// 状态栏上下内边距：26px 栏高减去 4px 后仍有 22px，
/// 足以容纳 20px 的徽章与 16px 的字行高，文字垂直居中。
pub const STATUS_BAR_PADDING_Y: f32 = 2.0;

/// 状态栏内容区高度：总高减去上下内边距，永不为负。
pub fn status_bar_inner_height(total: f32) -> f32 {
    (total - 2.0 * STATUS_BAR_PADDING_Y).max(0.0)
}

/// 渲染状态栏三段（规格 6.19 / 8.4）：
/// 左 = 最近操作（单行截断），中 = 兼容旧提示（通常为空），右 = 后端徽章 + 版本 + 主题名。
pub fn status_bar_content(ui: &mut egui::Ui, content: &StatusBarContent) {
    let t = current_tokens(ui);
    let width = ui.available_width();
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(width, CONTROL_HEIGHT_STATUSBAR), Sense::hover());
    ui.painter().rect_filled(rect, 0, t.surface_1);
    ui.painter().hline(
        rect.x_range(),
        rect.top(),
        Stroke::new(1.0, t.border_subtle),
    );

    // 内容区：左右留边距，上下各留 2px；高度用纯函数计算并夹到非负，
    // 极窄/极矮的父容器也不会得到负高度。
    let inner = egui::Rect::from_min_size(
        egui::pos2(
            rect.left() + STATUS_BAR_PADDING_X,
            rect.top() + STATUS_BAR_PADDING_Y,
        ),
        Vec2::new(
            (rect.width() - 2.0 * STATUS_BAR_PADDING_X).max(0.0),
            status_bar_inner_height(rect.height()),
        ),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::left_to_right(Align::Center)),
    );
    // `horizontal` 的初始高度取 `interact_size.y`（全局 30），会把 20px 的徽章
    // 撑到 34 并顶出状态栏；这里压到一行文字的行高。
    child.spacing_mut().interact_size.y = LINE_HEIGHT_CAPTION;

    // 右侧先布局、左侧吃剩余空间并截断：长状态文字不会把右侧信息挤掉。
    let (left_rect, right_rect) = egui::Sides::new()
        .height(inner.height())
        .shrink_left()
        .truncate()
        .show(
            &mut child,
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(&content.left)
                            .size(FONT_CAPTION)
                            .color(t.text_secondary),
                    )
                    .truncate(),
                );
                ui.min_rect()
            },
            |ui| {
                if let Some(theme_name) = &content.theme_name {
                    ui.label(
                        RichText::new(theme_name)
                            .size(FONT_CAPTION)
                            .color(t.text_tertiary),
                    );
                    ui.add_space(SPACING_SM);
                }
                if let Some(version) = &content.version {
                    ui.label(
                        RichText::new(version)
                            .monospace()
                            .size(FONT_CAPTION)
                            .color(t.text_tertiary),
                    );
                    ui.add_space(SPACING_SM);
                }
                if let Some((text, tone)) = &content.backend {
                    badge_dot(ui, text, *tone);
                    ui.add_space(SPACING_SM);
                }
                if !content.right.is_empty() {
                    ui.label(
                        RichText::new(&content.right)
                            .size(FONT_CAPTION)
                            .color(t.text_secondary),
                    );
                }
                ui.min_rect()
            },
        );

    // 中段提示（兼容旧调用）：只在左右两段之间的空隙里居中绘制，空隙不足时裁剪。
    if !content.center.is_empty() {
        let gap = egui::Rect::from_min_max(
            egui::pos2(left_rect.right(), inner.top()),
            egui::pos2(right_rect.left(), inner.bottom()),
        );
        if gap.width() > 0.0 {
            let galley = child.painter().layout_no_wrap(
                content.center.clone(),
                egui::FontId::proportional(FONT_CAPTION),
                t.text_tertiary,
            );
            let pos = egui::pos2(
                gap.center().x - galley.size().x / 2.0,
                gap.center().y - galley.size().y / 2.0,
            );
            child
                .painter()
                .with_clip_rect(gap)
                .galley(pos, galley, t.text_tertiary);
        }
    }
}

/// 渲染模态确认框；返回 Some(true)=确认，Some(false)=取消，None=未操作。
///
/// 普通确认按规格 6.25：宽 420、标题 16/600、正文 13 次要色、按钮右对齐
/// （取消 → 确认）。Esc 等价于取消。
pub fn confirm_dialog(ctx: &egui::Context, dialog: &mut ConfirmDialog) -> Option<bool> {
    if !dialog.open {
        return None;
    }
    let dark = matches!(ctx.theme(), egui::Theme::Dark);
    let t = theme::tokens(theme_mode_for(dark));
    let mut result = None;
    let mut open = true;
    egui::Window::new(&dialog.title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .show(ctx, |ui| {
            ui.set_min_width(MODAL_WIDTH - SPACING_2XL * 2.0);
            ui.label(
                RichText::new(&dialog.message)
                    .size(FONT_BODY)
                    .color(t.text_secondary),
            );
            ui.add_space(SPACING_LG);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let confirm = if dialog.danger {
                    button_danger(ui, &dialog.confirm_text)
                } else {
                    button_primary(ui, &dialog.confirm_text)
                };
                if confirm.clicked() {
                    result = Some(true);
                }
                if button_secondary(ui, &dialog.cancel_text).clicked() {
                    result = Some(false);
                }
            });
        });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        result = Some(false);
    }
    if !open {
        // 用户点了窗口关闭
        result = Some(false);
    }
    if result.is_some() {
        dialog.open = false;
    }
    result
}

/// 模态框内面板外框（规格 6.25）：surface-2、圆角 12、padding 20、modal 阴影。
pub fn modal_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.surface_2)
        .stroke(Stroke::new(1.0, t.border_subtle))
        .corner_radius(CornerRadius::same(RADIUS_MODAL))
        .inner_margin(Margin::same(SPACING_2XL as i8))
        .shadow(theme::shadow_modal(t.is_dark))
}

/// 表单字段提示（统一表单组件的小辅助）。
pub fn form_field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str, password: bool) {
    let t = current_tokens(ui);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(label)
                .size(FONT_LABEL)
                .color(t.text_secondary),
        );
        let edit = egui::TextEdit::singleline(value)
            .hint_text(hint)
            .password(password)
            .margin(Margin::symmetric(
                INPUT_PADDING_X as i8,
                INPUT_PADDING_Y as i8,
            ));
        ui.add(edit);
    });
}

// ---------------------------------------------------------------------------
// v2 交互状态与控件配色
// ---------------------------------------------------------------------------

/// 控件交互状态（规格第 10 节）：普通 / 悬停 / 按下 / 禁用。
///
/// 焦点（focus）不是互斥状态，而是叠加态：用 [`focus_ring_visible`] 单独判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlState {
    Normal,
    Hovered,
    Active,
    Disabled,
}

impl ControlState {
    pub const ALL: [Self; 4] = [Self::Normal, Self::Hovered, Self::Active, Self::Disabled];

    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "普通",
            Self::Hovered => "悬停",
            Self::Active => "按下",
            Self::Disabled => "禁用",
        }
    }

    /// 是否是“点亮”的交互态（悬停或按下）。
    pub fn is_interactive(self) -> bool {
        matches!(self, Self::Hovered | Self::Active)
    }
}

/// 由可用性和响应推导控件状态：禁用优先，其次按下、悬停。
pub fn control_state(enabled: bool, hovered: bool, pressed: bool) -> ControlState {
    if !enabled {
        ControlState::Disabled
    } else if pressed {
        ControlState::Active
    } else if hovered {
        ControlState::Hovered
    } else {
        ControlState::Normal
    }
}

/// 是否显示焦点环：只有可用且获得键盘焦点时显示。
pub fn focus_ring_visible(enabled: bool, has_focus: bool) -> bool {
    enabled && has_focus
}

/// 一个控件在某种状态下的配色。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ControlColors {
    pub fill: Color32,
    pub border: Stroke,
    pub fg: Color32,
}

/// 主按钮配色（规格 6.1）。
pub fn primary_button_colors(t: DesignTokens, state: ControlState) -> ControlColors {
    match state {
        ControlState::Normal => ControlColors {
            fill: t.accent_solid,
            border: Stroke::NONE,
            fg: t.on_accent,
        },
        ControlState::Hovered => ControlColors {
            fill: t.accent_hover,
            border: Stroke::NONE,
            fg: t.on_accent,
        },
        ControlState::Active => ControlColors {
            fill: t.accent_active,
            border: Stroke::NONE,
            fg: t.on_accent,
        },
        ControlState::Disabled => ControlColors {
            fill: t.surface_3,
            border: Stroke::NONE,
            fg: t.text_disabled,
        },
    }
}

/// 次按钮配色（规格 6.2）。
pub fn secondary_button_colors(t: DesignTokens, state: ControlState) -> ControlColors {
    match state {
        ControlState::Normal => ControlColors {
            fill: t.surface_3,
            border: Stroke::new(1.0, t.border_subtle),
            fg: t.text_primary,
        },
        ControlState::Hovered => ControlColors {
            fill: t.hover_surface(),
            border: Stroke::new(1.0, t.border_strong),
            fg: t.text_primary,
        },
        ControlState::Active => ControlColors {
            fill: t.active_surface(),
            border: Stroke::new(1.0, t.accent),
            fg: t.text_primary,
        },
        ControlState::Disabled => ControlColors {
            fill: t.surface_2,
            border: Stroke::new(1.0, t.border_subtle),
            fg: t.text_disabled,
        },
    }
}

/// 幽灵/文字按钮配色（规格 6.3）。
pub fn ghost_button_colors(t: DesignTokens, state: ControlState) -> ControlColors {
    match state {
        ControlState::Normal => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::NONE,
            fg: t.text_secondary,
        },
        ControlState::Hovered => ControlColors {
            fill: t.accent_surface(0.08),
            border: Stroke::NONE,
            fg: t.text_primary,
        },
        ControlState::Active => ControlColors {
            fill: t.accent_surface(0.14),
            border: Stroke::NONE,
            fg: t.accent,
        },
        ControlState::Disabled => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::NONE,
            fg: t.text_disabled,
        },
    }
}

/// 实心危险按钮配色（规格 6.4）。
pub fn danger_button_colors(t: DesignTokens, state: ControlState) -> ControlColors {
    match state {
        ControlState::Normal => ControlColors {
            fill: t.danger_solid,
            border: Stroke::NONE,
            fg: Color32::WHITE,
        },
        ControlState::Hovered => ControlColors {
            fill: t.danger_solid_hover,
            border: Stroke::NONE,
            fg: Color32::WHITE,
        },
        ControlState::Active => ControlColors {
            fill: t.danger_solid_active,
            border: Stroke::NONE,
            fg: Color32::WHITE,
        },
        ControlState::Disabled => ControlColors {
            fill: t.surface_3,
            border: Stroke::NONE,
            fg: t.text_disabled,
        },
    }
}

/// 柔和危险按钮配色（危险卡内默认，规格 6.4）。
pub fn danger_soft_button_colors(t: DesignTokens, state: ControlState) -> ControlColors {
    match state {
        ControlState::Normal => ControlColors {
            fill: t.danger_bg,
            border: Stroke::new(1.0, t.danger_border),
            fg: t.danger,
        },
        ControlState::Hovered => ControlColors {
            fill: blend(t.danger_bg, t.danger, 0.10),
            border: Stroke::new(1.0, t.danger),
            fg: t.danger,
        },
        ControlState::Active => ControlColors {
            fill: blend(t.danger_bg, t.danger, 0.18),
            border: Stroke::new(1.0, t.danger),
            fg: t.danger,
        },
        ControlState::Disabled => ControlColors {
            fill: t.surface_2,
            border: Stroke::new(1.0, t.border_subtle),
            fg: t.text_disabled,
        },
    }
}

/// 图标按钮配色（规格 6.5）。
pub fn icon_button_colors(t: DesignTokens, state: ControlState) -> ControlColors {
    match state {
        ControlState::Normal => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::NONE,
            fg: t.text_secondary,
        },
        ControlState::Hovered => ControlColors {
            fill: t.accent_surface(0.08),
            border: Stroke::NONE,
            fg: t.text_primary,
        },
        ControlState::Active => ControlColors {
            fill: t.accent_surface(0.14),
            border: Stroke::NONE,
            fg: t.accent,
        },
        ControlState::Disabled => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::NONE,
            fg: t.text_disabled,
        },
    }
}

/// 复选框配色（规格 6.9）。
pub fn checkbox_colors(t: DesignTokens, checked: bool, state: ControlState) -> ControlColors {
    match (checked, state) {
        (true, ControlState::Disabled) => ControlColors {
            fill: t.surface_3,
            border: Stroke::new(1.5, t.text_disabled),
            fg: t.text_disabled,
        },
        (true, _) => ControlColors {
            fill: t.accent_solid,
            border: Stroke::new(1.5, t.accent_solid),
            fg: t.on_accent,
        },
        (false, ControlState::Disabled) => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::new(1.5, t.text_disabled),
            fg: t.text_disabled,
        },
        (false, ControlState::Hovered | ControlState::Active) => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::new(1.5, t.accent),
            fg: t.text_primary,
        },
        (false, ControlState::Normal) => ControlColors {
            fill: Color32::TRANSPARENT,
            border: Stroke::new(1.5, t.border_strong),
            fg: t.text_primary,
        },
    }
}

/// 页签配色：返回 `(文字色, 下划线色)`（规格 6.10）。
pub fn tab_colors(t: DesignTokens, selected: bool, state: ControlState) -> (Color32, Color32) {
    match state {
        ControlState::Disabled => (t.text_disabled, Color32::TRANSPARENT),
        _ if selected => (t.text_primary, t.accent),
        ControlState::Hovered | ControlState::Active => (t.text_primary, t.border_strong),
        ControlState::Normal => (t.text_secondary, Color32::TRANSPARENT),
    }
}

/// 在控件外侧绘制 2px 焦点环（offset 1px）。
pub fn paint_focus_ring(
    painter: &egui::Painter,
    rect: egui::Rect,
    radius: CornerRadius,
    color: Color32,
) {
    painter.rect_stroke(
        rect.expand(2.0),
        radius,
        Stroke::new(2.0, color),
        StrokeKind::Middle,
    );
}

// ---------------------------------------------------------------------------
// v2 按钮
// ---------------------------------------------------------------------------

/// 主/次按钮高度（规格第 4 节）。
pub const BUTTON_HEIGHT: f32 = CONTROL_HEIGHT;
/// 主/次按钮横向内边距。
pub const BUTTON_PADDING_X: f32 = 14.0;
/// 按钮内图标与文字的间距。
pub const BUTTON_ICON_GAP: f32 = 6.0;
/// 小按钮高度（表格内、工具条）。
pub const SMALL_BUTTON_HEIGHT: f32 = CONTROL_HEIGHT_SMALL;
/// 小按钮横向内边距。
pub const SMALL_BUTTON_PADDING_X: f32 = 8.0;
/// 图标按钮尺寸。
pub const ICON_BUTTON_SIZE: f32 = CONTROL_HEIGHT_ICON;
/// 小图标按钮尺寸。
pub const ICON_BUTTON_SIZE_SMALL: f32 = CONTROL_HEIGHT_ICON_SMALL;

/// 通用按钮绘制：自绘背景/边框/内容，支持禁用、按下位移与焦点环。
///
/// 参数较多（尺寸/内边距/字号/配色都是独立的样式维度），集中在此处统一绘制，
/// 避免每个具体按钮重复布局代码。
#[allow(clippy::too_many_arguments)]
fn paint_button(
    ui: &mut egui::Ui,
    text: &str,
    icon: Option<IconKind>,
    enabled: bool,
    height: f32,
    padding_x: f32,
    font_size: f32,
    colors: impl Fn(DesignTokens, ControlState) -> ControlColors,
) -> egui::Response {
    let t = current_tokens(ui);
    let font = egui::FontId::proportional(font_size);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER);
    let icon_size = icons::ICON_INLINE;
    let icon_extra = if icon.is_some() {
        icon_size + BUTTON_ICON_GAP
    } else {
        0.0
    };
    let desired_width = (galley.size().x + padding_x * 2.0 + icon_extra).max(height);
    let enabled = enabled && ui.is_enabled();
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(desired_width, height), sense);

    let state = control_state(
        enabled,
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let colors = colors(t, state);
    let radius = CornerRadius::same(RADIUS_BUTTON);
    if colors.fill != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, radius, colors.fill);
    }
    if colors.border != Stroke::NONE {
        ui.painter()
            .rect_stroke(rect, radius, colors.border, StrokeKind::Inside);
    }

    // 按下时内容下移 1px。
    let shift = if state == ControlState::Active {
        1.0
    } else {
        0.0
    };
    let mut x = rect.center().x - (galley.size().x + icon_extra) / 2.0;
    if let Some(kind) = icon {
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(x + icon_size / 2.0, rect.center().y + shift),
            Vec2::splat(icon_size),
        );
        icons::paint_icon(ui.painter(), icon_rect, kind, colors.fg);
        x += icon_extra;
    }
    ui.painter().galley(
        egui::pos2(x, rect.center().y - galley.size().y / 2.0 + shift),
        galley,
        colors.fg,
    );

    if focus_ring_visible(enabled, response.has_focus()) {
        paint_focus_ring(ui.painter(), rect, radius, t.focus_ring);
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// 主按钮（规格 6.1）。
pub fn button_primary(ui: &mut egui::Ui, text: &str) -> egui::Response {
    button_primary_enabled(ui, text, true)
}

/// 主按钮（可禁用）。
pub fn button_primary_enabled(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    paint_button(
        ui,
        text,
        None,
        enabled,
        BUTTON_HEIGHT,
        BUTTON_PADDING_X,
        FONT_BODY,
        primary_button_colors,
    )
}

/// 带图标的主按钮。
pub fn button_primary_icon(ui: &mut egui::Ui, kind: IconKind, text: &str) -> egui::Response {
    paint_button(
        ui,
        text,
        Some(kind),
        true,
        BUTTON_HEIGHT,
        BUTTON_PADDING_X,
        FONT_BODY,
        primary_button_colors,
    )
}

/// 次按钮（规格 6.2）。
pub fn button_secondary(ui: &mut egui::Ui, text: &str) -> egui::Response {
    button_secondary_enabled(ui, text, true)
}

/// 次按钮（可禁用）。
pub fn button_secondary_enabled(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    paint_button(
        ui,
        text,
        None,
        enabled,
        BUTTON_HEIGHT,
        BUTTON_PADDING_X,
        FONT_BODY,
        secondary_button_colors,
    )
}

/// 带图标的次按钮。
pub fn button_secondary_icon(ui: &mut egui::Ui, kind: IconKind, text: &str) -> egui::Response {
    paint_button(
        ui,
        text,
        Some(kind),
        true,
        BUTTON_HEIGHT,
        BUTTON_PADDING_X,
        FONT_BODY,
        secondary_button_colors,
    )
}

/// 幽灵/文字按钮（规格 6.3）。
pub fn button_ghost(ui: &mut egui::Ui, text: &str) -> egui::Response {
    paint_button(
        ui,
        text,
        None,
        true,
        SMALL_BUTTON_HEIGHT,
        SMALL_BUTTON_PADDING_X,
        FONT_BODY,
        ghost_button_colors,
    )
}

/// 小号次按钮（表格行内、工具条，规格第 4 节）。
pub fn button_small(ui: &mut egui::Ui, text: &str) -> egui::Response {
    paint_button(
        ui,
        text,
        None,
        true,
        SMALL_BUTTON_HEIGHT,
        SMALL_BUTTON_PADDING_X,
        FONT_CAPTION,
        secondary_button_colors,
    )
}

/// 实心危险按钮（规格 6.4）。
pub fn button_danger(ui: &mut egui::Ui, text: &str) -> egui::Response {
    paint_button(
        ui,
        text,
        None,
        true,
        BUTTON_HEIGHT,
        BUTTON_PADDING_X,
        FONT_BODY,
        danger_button_colors,
    )
}

/// 柔和危险按钮（危险卡内默认，规格 6.4）。
pub fn button_danger_soft(ui: &mut egui::Ui, text: &str) -> egui::Response {
    paint_button(
        ui,
        text,
        None,
        true,
        BUTTON_HEIGHT,
        BUTTON_PADDING_X,
        FONT_BODY,
        danger_soft_button_colors,
    )
}

/// 图标按钮（28×28，图标 16，必须带 tooltip，规格 6.5）。
pub fn icon_button(ui: &mut egui::Ui, kind: IconKind, tooltip: &str) -> egui::Response {
    icon_button_sized(ui, kind, ICON_BUTTON_SIZE, icons::ICON_NAV, tooltip)
}

/// 小图标按钮（24×24，图标 14）。
pub fn icon_button_small(ui: &mut egui::Ui, kind: IconKind, tooltip: &str) -> egui::Response {
    icon_button_sized(
        ui,
        kind,
        ICON_BUTTON_SIZE_SMALL,
        icons::ICON_INLINE,
        tooltip,
    )
}

/// 自定义尺寸的图标按钮。
pub fn icon_button_sized(
    ui: &mut egui::Ui,
    kind: IconKind,
    size: f32,
    icon_size: f32,
    tooltip: &str,
) -> egui::Response {
    let t = current_tokens(ui);
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let state = control_state(
        ui.is_enabled(),
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let colors = icon_button_colors(t, state);
    let radius = CornerRadius::same(RADIUS_BUTTON);
    if colors.fill != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, radius, colors.fill);
    }
    let icon_rect = egui::Rect::from_center_size(rect.center(), Vec2::splat(icon_size));
    icons::paint_icon(ui.painter(), icon_rect, kind, colors.fg);
    if focus_ring_visible(ui.is_enabled(), response.has_focus()) {
        paint_focus_ring(ui.painter(), rect, radius, t.focus_ring);
    }
    with_tooltip(
        response.on_hover_cursor(egui::CursorIcon::PointingHand),
        tooltip,
    )
}

// ---------------------------------------------------------------------------
// v2 输入框、下拉与复选框
// ---------------------------------------------------------------------------

/// 单行输入框高度。
pub const INPUT_HEIGHT: f32 = CONTROL_HEIGHT_INPUT;
/// 输入框横向内边距。
pub const INPUT_PADDING_X: f32 = 10.0;
/// 输入框纵向内边距（密度收紧：6 → 4，配合 24 高的输入框）。
pub const INPUT_PADDING_Y: f32 = 4.0;
/// 默认输入宽度。
pub const INPUT_DEFAULT_WIDTH: f32 = 200.0;
/// 路径类输入宽度。
pub const INPUT_PATH_WIDTH: f32 = 320.0;
/// 多行输入最小高度。
pub const MULTILINE_MIN_HEIGHT: f32 = 72.0;
/// secret 输入默认宽度。
pub const SECRET_INPUT_WIDTH: f32 = 240.0;

/// 单行输入框（规格 6.6）：样式由主题的 widget 五状态提供。
pub fn text_input(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
    text_input_sized(ui, value, hint, INPUT_DEFAULT_WIDTH)
}

/// 指定宽度的单行输入框。
pub fn text_input_sized(
    ui: &mut egui::Ui,
    value: &mut String,
    hint: &str,
    width: f32,
) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(width)
            .margin(Margin::symmetric(
                INPUT_PADDING_X as i8,
                INPUT_PADDING_Y as i8,
            )),
    )
}

/// 多行输入框（规格 6.6）：最小高 72、垂直滚动。
pub fn multiline_input(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
    let width = ui.available_width();
    ui.add(
        egui::TextEdit::multiline(value)
            .hint_text(hint)
            .desired_width(width)
            .desired_rows(3)
            .min_size(Vec2::new(width, MULTILINE_MIN_HEIGHT))
            .margin(Margin::symmetric(
                INPUT_PADDING_X as i8,
                INPUT_PADDING_Y as i8,
            )),
    )
}

/// 错误态输入框：danger 边框 + 下方 11.5 danger 文案（规格 6.6）。
pub fn text_input_error(
    ui: &mut egui::Ui,
    value: &mut String,
    hint: &str,
    error: &str,
) -> egui::Response {
    let t = current_tokens(ui);
    let response = ui
        .scope(|ui| {
            ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(1.0, t.danger);
            ui.visuals_mut().widgets.hovered.bg_stroke = Stroke::new(1.0, t.danger);
            ui.visuals_mut().widgets.active.bg_stroke = Stroke::new(1.0, t.danger);
            text_input(ui, value, hint)
        })
        .inner;
    if !error.is_empty() {
        ui.add_space(SPACING_XS);
        ui.label(RichText::new(error).size(FONT_CAPTION).color(t.danger));
    }
    response
}

/// secret 输入框（规格 6.7）：掩码显示 + 右侧眼睛图标按钮。
///
/// 只切换显示状态，不复制、不缓存、不写入 tooltip；值仍由调用方管理。
pub fn secret_input(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut String,
    visible: &mut bool,
    hint: &str,
) -> egui::Response {
    let t = current_tokens(ui);
    ui.horizontal(|ui| {
        if !label.is_empty() {
            ui.label(
                RichText::new(label)
                    .size(FONT_LABEL)
                    .color(t.text_secondary),
            );
        }
        let response = ui.add(
            egui::TextEdit::singleline(value)
                .hint_text(hint)
                .password(!*visible)
                .desired_width(SECRET_INPUT_WIDTH)
                .margin(Margin::symmetric(
                    INPUT_PADDING_X as i8,
                    INPUT_PADDING_Y as i8,
                )),
        );
        let (icon, tip) = if *visible {
            (IconKind::EyeOff, "隐藏")
        } else {
            (IconKind::Eye, "显示")
        };
        if icon_button_small(ui, icon, tip).clicked() {
            *visible = !*visible;
        }
        response
    })
    .inner
}

/// 下拉触发器 + 菜单（规格 6.8）。
pub fn combo(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    selected_text: &str,
    width: f32,
    body: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    let t = current_tokens(ui);
    egui::ComboBox::from_id_salt(id_salt)
        .selected_text(
            RichText::new(selected_text)
                .size(FONT_BODY)
                .color(t.text_primary),
        )
        .width(width)
        .height(320.0)
        .show_ui(ui, body)
        .response
}

/// 简单字符串下拉：选项变化时返回 true。
pub fn combo_options(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    options: &[&str],
    selected: &mut usize,
) -> bool {
    let current = options.get(*selected).copied().unwrap_or("");
    let mut changed = false;
    combo(ui, id_salt, current, INPUT_DEFAULT_WIDTH, |ui| {
        for (index, option) in options.iter().enumerate() {
            if ui.selectable_label(*selected == index, *option).clicked() {
                *selected = index;
                changed = true;
                ui.close();
            }
        }
    });
    changed
}

/// 复选框（规格 6.9）：16×16 框 + 8 间距标签，整行可点。
pub fn checkbox(ui: &mut egui::Ui, label: &str, checked: &mut bool) -> egui::Response {
    let t = current_tokens(ui);
    let font = egui::FontId::proportional(FONT_BODY);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, Color32::PLACEHOLDER);
    let row_height = CHECKBOX_SIZE.max(galley.size().y);
    let (rect, mut response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), row_height), Sense::click());
    if response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }
    let state = control_state(
        ui.is_enabled(),
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let colors = checkbox_colors(t, *checked, state);
    let box_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + CHECKBOX_SIZE / 2.0, rect.center().y),
        Vec2::splat(CHECKBOX_SIZE),
    );
    let radius = CornerRadius::same(RADIUS_CHECKBOX);
    if colors.fill != Color32::TRANSPARENT {
        ui.painter().rect_filled(box_rect, radius, colors.fill);
    }
    ui.painter()
        .rect_stroke(box_rect, radius, colors.border, StrokeKind::Inside);
    if *checked {
        icons::paint_icon(
            ui.painter(),
            box_rect.shrink(2.0),
            IconKind::Check,
            colors.fg,
        );
    }
    ui.painter().galley(
        egui::pos2(
            box_rect.right() + SPACING_SM,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        colors.fg,
    );
    if focus_ring_visible(ui.is_enabled(), response.has_focus()) {
        paint_focus_ring(ui.painter(), box_rect, radius, t.focus_ring);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

// ---------------------------------------------------------------------------
// v2 页签与分段控件
// ---------------------------------------------------------------------------

/// 页签定义（规格 6.10）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TabSpec<'a> {
    pub text: &'a str,
    pub icon: Option<IconKind>,
    pub enabled: bool,
}

impl<'a> TabSpec<'a> {
    pub const fn new(text: &'a str) -> Self {
        Self {
            text,
            icon: None,
            enabled: true,
        }
    }

    /// 左侧 16px 图标。
    pub const fn with_icon(mut self, icon: IconKind) -> Self {
        self.icon = Some(icon);
        self
    }

    /// 禁用页签。
    pub const fn disabled(mut self) -> Self {
        self.enabled = false;
        self
    }
}

/// 页签横向内边距。
pub const TAB_PADDING_X: f32 = 12.0;

/// 单个下划线页签（规格 6.10）。
pub fn tab_item(ui: &mut egui::Ui, tab: TabSpec<'_>, selected: bool) -> egui::Response {
    let t = current_tokens(ui);
    let font = egui::FontId::proportional(FONT_BODY);
    let galley = ui
        .painter()
        .layout_no_wrap(tab.text.to_owned(), font, Color32::PLACEHOLDER);
    let icon_extra = if tab.icon.is_some() {
        icons::ICON_NAV + SPACING_SM
    } else {
        0.0
    };
    let width = galley.size().x + icon_extra + TAB_PADDING_X * 2.0;
    let enabled = tab.enabled && ui.is_enabled();
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, CONTROL_HEIGHT_TAB), sense);
    let state = control_state(
        enabled,
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let (text_color, underline) = tab_colors(t, selected, state);
    if underline != Color32::TRANSPARENT {
        ui.painter().hline(
            rect.x_range(),
            rect.bottom() - 1.0,
            Stroke::new(2.0, underline),
        );
    }
    let mut x = rect.left() + TAB_PADDING_X;
    if let Some(kind) = tab.icon {
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(x + icons::ICON_NAV / 2.0, rect.center().y),
            Vec2::splat(icons::ICON_NAV),
        );
        let icon_color = if selected { t.accent } else { text_color };
        icons::paint_icon(ui.painter(), icon_rect, kind, icon_color);
        x += icons::ICON_NAV + SPACING_SM;
    }
    ui.painter().galley(
        egui::pos2(x, rect.center().y - galley.size().y / 2.0),
        galley,
        text_color,
    );
    if focus_ring_visible(enabled, response.has_focus()) {
        ui.painter().rect_stroke(
            rect.shrink(1.0),
            CornerRadius::same(RADIUS_BUTTON),
            Stroke::new(2.0, t.focus_ring),
            StrokeKind::Inside,
        );
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// 页签栏：整行页签 + 底部 1px 分隔线；返回选中项是否变化。
pub fn tab_bar(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    tabs: &[TabSpec<'_>],
    selected: &mut usize,
) -> bool {
    let t = current_tokens(ui);
    let mut changed = false;
    let row = ui
        .push_id(id_salt, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACING_XS;
                for (index, tab) in tabs.iter().enumerate() {
                    let is_selected = *selected == index;
                    let response = tab_item(ui, *tab, is_selected);
                    if response.clicked() && !is_selected && tab.enabled {
                        *selected = index;
                        changed = true;
                    }
                }
            })
            .response
        })
        .inner;
    ui.painter().hline(
        ui.max_rect().x_range(),
        row.rect.bottom(),
        Stroke::new(1.0, t.border_subtle),
    );
    changed
}

/// 分段控件（规格 6.11）：槽 30 高，段 26 高；返回选中项是否变化。
pub fn segmented(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    options: &[&str],
    selected: &mut usize,
) -> bool {
    let t = current_tokens(ui);
    let mut changed = false;
    Frame::new()
        .fill(t.surface_3)
        .stroke(Stroke::new(1.0, t.border_subtle))
        .corner_radius(CornerRadius::same(RADIUS_TAB))
        .inner_margin(Margin::same(2))
        .show(ui, |ui| {
            ui.push_id(id_salt, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for (index, option) in options.iter().enumerate() {
                        if segment_item(ui, option, *selected == index).clicked() {
                            *selected = index;
                            changed = true;
                        }
                    }
                });
            });
        });
    changed
}

/// 分段控件中的单个段。
fn segment_item(ui: &mut egui::Ui, text: &str, selected: bool) -> egui::Response {
    let t = current_tokens(ui);
    let font = egui::FontId::proportional(FONT_BODY);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER);
    let width = galley.size().x + 2.0 * TAB_PADDING_X;
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(width, CONTROL_HEIGHT_SEGMENT), Sense::click());
    let state = control_state(
        ui.is_enabled(),
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let radius = CornerRadius::same(RADIUS_CHECKBOX);
    if selected {
        ui.painter().rect_filled(rect, radius, t.surface_2);
        ui.painter().rect_stroke(
            rect,
            radius,
            Stroke::new(1.0, t.border_subtle),
            StrokeKind::Inside,
        );
    } else if state.is_interactive() {
        ui.painter()
            .rect_filled(rect, radius, t.accent_surface(0.06));
    }
    let fg = match state {
        ControlState::Disabled => t.text_disabled,
        _ if selected => t.text_primary,
        ControlState::Hovered | ControlState::Active => t.text_primary,
        ControlState::Normal => t.text_secondary,
    };
    ui.painter().galley(
        egui::pos2(
            rect.center().x - galley.size().x / 2.0,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        fg,
    );
    response
}

// ---------------------------------------------------------------------------
// v2 表格
// ---------------------------------------------------------------------------

/// 表格列定义（规格 6.16）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TableColumn<'a> {
    pub title: &'a str,
    /// 固定宽度；`None` 表示弹性列（均分剩余宽度）。
    pub width: Option<f32>,
}

impl<'a> TableColumn<'a> {
    /// 弹性列。
    pub const fn new(title: &'a str) -> Self {
        Self { title, width: None }
    }

    /// 固定宽度列。
    pub const fn fixed(title: &'a str, width: f32) -> Self {
        Self {
            title,
            width: Some(width),
        }
    }
}

/// 表格表头外框：surface-1、8×12 内边距（规格 6.16）。
pub fn table_header_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.surface_1)
        .inner_margin(Margin::symmetric(SPACING_MD as i8, SPACING_XS as i8))
}

/// 计算列宽：固定列原样，弹性列均分剩余宽度（不足时不小于 0）。
pub fn table_column_widths(columns: &[TableColumn<'_>], total_width: f32) -> Vec<f32> {
    let fixed: f32 = columns.iter().filter_map(|column| column.width).sum();
    let flex_count = columns
        .iter()
        .filter(|column| column.width.is_none())
        .count();
    let remaining = (total_width - fixed).max(0.0);
    let flex = if flex_count > 0 {
        remaining / flex_count as f32
    } else {
        0.0
    };
    columns
        .iter()
        .map(|column| column.width.unwrap_or(flex))
        .collect()
}

/// 表格行底色：选中 > hover > 斑马纹（第 2、4…行）。
pub fn table_row_fill(t: DesignTokens, row: usize, hovered: bool, selected: bool) -> Color32 {
    if selected {
        blend(t.surface_2, t.accent, 0.12)
    } else if hovered {
        blend(t.surface_2, t.accent, 0.06)
    } else if row % 2 == 1 {
        t.faint_bg()
    } else {
        Color32::TRANSPARENT
    }
}

/// 通用表格（规格 6.16）：表头 32、行 30、斑马纹、hover、首列选中强调。
///
/// `rows` 每个元素是一行的单元格文本；`selected` 为选中行索引。
/// 返回本帧被点击的行索引（同时更新 `selected`）。
pub fn data_table(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    columns: &[TableColumn<'_>],
    rows: &[&[&str]],
    selected: &mut Option<usize>,
) -> Option<usize> {
    if columns.is_empty() {
        return None;
    }
    if rows.is_empty() {
        empty_state_icon(ui, IconKind::Search, "暂无数据", "没有可显示的记录");
        return None;
    }
    let t = current_tokens(ui);
    let mut clicked = None;
    ui.push_id(id_salt, |ui| {
        let width = ui.available_width();
        let widths = table_column_widths(columns, width);
        let row_height = CONTROL_HEIGHT_TABLE_ROW;
        let header_height = CONTROL_HEIGHT_TABLE_HEADER;

        let (header_rect, _) =
            ui.allocate_exact_size(Vec2::new(width, header_height), Sense::hover());
        ui.painter().rect_filled(
            header_rect,
            CornerRadius {
                nw: RADIUS_CARD,
                ne: RADIUS_CARD,
                sw: 0,
                se: 0,
            },
            t.surface_1,
        );
        ui.painter().hline(
            header_rect.x_range(),
            header_rect.bottom(),
            Stroke::new(1.0, t.border_subtle),
        );
        let mut x = header_rect.left();
        for (index, column) in columns.iter().enumerate() {
            let cell = egui::Rect::from_min_size(
                egui::pos2(x, header_rect.top()),
                Vec2::new(widths[index], header_rect.height()),
            );
            let galley = ui.painter().layout_no_wrap(
                column.title.to_owned(),
                egui::FontId::proportional(FONT_CAPTION),
                t.text_secondary,
            );
            ui.painter()
                .with_clip_rect(cell.shrink2(Vec2::new(SPACING_MD, 0.0)))
                .galley(
                    egui::pos2(
                        cell.left() + SPACING_MD,
                        cell.center().y - galley.size().y / 2.0,
                    ),
                    galley,
                    t.text_secondary,
                );
            x += widths[index];
        }

        for (row_index, row) in rows.iter().enumerate() {
            let (rect, response) =
                ui.allocate_exact_size(Vec2::new(width, row_height), Sense::click());
            let is_selected = *selected == Some(row_index);
            let fill = table_row_fill(t, row_index, response.hovered(), is_selected);
            if fill != Color32::TRANSPARENT {
                ui.painter().rect_filled(rect, 0, fill);
            }
            if response.clicked() {
                *selected = Some(row_index);
                clicked = Some(row_index);
            }
            let mut x = rect.left();
            for (column_index, column_width) in widths.iter().enumerate() {
                let cell = egui::Rect::from_min_size(
                    egui::pos2(x, rect.top()),
                    Vec2::new(*column_width, rect.height()),
                );
                let text = row.get(column_index).copied().unwrap_or("");
                let color = if is_selected && column_index == 0 {
                    t.accent
                } else {
                    t.text_primary
                };
                let galley = ui.painter().layout_no_wrap(
                    text.to_owned(),
                    egui::FontId::proportional(FONT_BODY),
                    Color32::PLACEHOLDER,
                );
                ui.painter()
                    .with_clip_rect(cell.shrink2(Vec2::new(SPACING_MD, 0.0)))
                    .galley(
                        egui::pos2(
                            cell.left() + SPACING_MD,
                            cell.center().y - galley.size().y / 2.0,
                        ),
                        galley,
                        color,
                    );
                x += *column_width;
            }
        }

        let total = egui::Rect::from_min_size(
            header_rect.min,
            Vec2::new(width, header_height + rows.len() as f32 * row_height),
        );
        ui.painter().rect_stroke(
            total,
            CornerRadius::same(RADIUS_CARD),
            Stroke::new(1.0, t.border_subtle),
            StrokeKind::Inside,
        );
    });
    clicked
}

// ---------------------------------------------------------------------------
// v2 折叠头与 tooltip
// ---------------------------------------------------------------------------

/// 折叠头（规格 6.17）：整行可点，chevron + 标题 + 可选计数徽章。
pub fn collapsible_header(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    title: &str,
    count: Option<usize>,
    open: &mut bool,
) -> egui::Response {
    let t = current_tokens(ui);
    ui.push_id(id_salt, |ui| {
        let (rect, response) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), CONTROL_HEIGHT_COLLAPSIBLE),
            Sense::click(),
        );
        if response.clicked() {
            *open = !*open;
        }
        let state = control_state(
            ui.is_enabled(),
            response.hovered(),
            response.is_pointer_button_down_on(),
        );
        if state.is_interactive() {
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(RADIUS_BUTTON),
                t.accent_surface(0.06),
            );
        }
        let chevron = if *open {
            IconKind::ChevronDown
        } else {
            IconKind::ChevronRight
        };
        let chevron_rect = egui::Rect::from_center_size(
            egui::pos2(
                rect.left() + SPACING_SM + icons::ICON_INLINE / 2.0,
                rect.center().y,
            ),
            Vec2::splat(icons::ICON_INLINE),
        );
        icons::paint_icon(ui.painter(), chevron_rect, chevron, t.text_secondary);
        let mut x = chevron_rect.right() + SPACING_SM;
        let galley = ui.painter().layout_no_wrap(
            title.to_owned(),
            egui::FontId::proportional(FONT_BODY),
            t.text_primary,
        );
        let size = galley.size();
        ui.painter().galley(
            egui::pos2(x, rect.center().y - size.y / 2.0),
            galley,
            t.text_primary,
        );
        x += size.x + SPACING_SM;
        if let Some(count) = count {
            let text = count.to_string();
            let galley = ui.painter().layout_no_wrap(
                text,
                egui::FontId::proportional(FONT_CAPTION),
                t.neutral,
            );
            let badge_width = galley.size().x + 2.0 * SPACING_SM;
            let badge_rect = egui::Rect::from_min_size(
                egui::pos2(x, rect.center().y - CONTROL_HEIGHT_BADGE / 2.0),
                Vec2::new(badge_width, CONTROL_HEIGHT_BADGE),
            );
            ui.painter()
                .rect_filled(badge_rect, CornerRadius::same(RADIUS_BADGE), t.neutral_bg);
            ui.painter().galley(
                egui::pos2(
                    badge_rect.center().x - galley.size().x / 2.0,
                    badge_rect.center().y - galley.size().y / 2.0,
                ),
                galley,
                t.neutral,
            );
        }
        if focus_ring_visible(ui.is_enabled(), response.has_focus()) {
            paint_focus_ring(
                ui.painter(),
                rect,
                CornerRadius::same(RADIUS_BUTTON),
                t.focus_ring,
            );
        }
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    })
    .inner
}

/// 折叠头 + 内容（展开时缩进 12）。
pub fn collapsible(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    title: &str,
    count: Option<usize>,
    open: &mut bool,
    body: impl FnOnce(&mut egui::Ui),
) {
    collapsible_header(ui, id_salt, title, count, open);
    if *open {
        ui.add_space(SPACING_XS);
        ui.indent("collapsible-body", |ui| body(ui));
    }
}

/// 工具提示文本样式（规格 6.24）。
pub fn tooltip_text(text: &str) -> RichText {
    RichText::new(text).size(FONT_CAPTION)
}

/// 给响应附加样式化 tooltip（空文本不显示）。
pub fn with_tooltip(response: egui::Response, text: &str) -> egui::Response {
    if text.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip_text(text))
    }
}

// ---------------------------------------------------------------------------
// v2 指标卡、Toast 与尺寸辅助
// ---------------------------------------------------------------------------

/// 指标卡最小宽度（规格 6.14）。
pub const METRIC_CARD_MIN_WIDTH: f32 = 180.0;
/// 指标卡最小高度：紧凑横版的内容约 55，留一点余量。
pub const METRIC_CARD_MIN_HEIGHT: f32 = 56.0;
/// 指标卡高度规格上限：横版布局内容自适应，不应超过该值（测试按 ≤64 验收）。
pub const METRIC_CARD_MAX_HEIGHT: f32 = 64.0;
/// 指标卡内边距（规格 6.14）：密度收紧后 6。
pub const METRIC_CARD_PADDING: f32 = 6.0;
/// 指标卡图标与标题的间距。
pub const METRIC_ICON_GAP: f32 = 8.0;
/// 指标卡左侧语义色圆底直径。
pub const METRIC_ICON_BADGE: f32 = 26.0;
/// 指标卡标题字号。
pub const METRIC_TITLE_FONT: f32 = 11.5;
/// 指标卡数值字号。
pub const METRIC_VALUE_FONT: f32 = 20.0;
/// 指标卡说明字号（比 caption 更紧一档，仍可读）。
pub const METRIC_HINT_FONT: f32 = 11.0;
/// 指标卡网格宽屏断点：≥1000 四列。
pub const METRIC_GRID_BREAKPOINT: f32 = 1000.0;
/// 指标卡网格中屏断点：640–1000 两列，低于此值单列。
pub const METRIC_GRID_BREAKPOINT_SINGLE: f32 = 640.0;

/// 指标卡外框：surface-2、圆角 10、padding 14、card 阴影。
pub fn metric_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.surface_2)
        .stroke(Stroke::new(1.0, t.border_subtle))
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::same(METRIC_CARD_PADDING as i8))
        .shadow(theme::shadow_card(t.is_dark))
}

/// 指标卡网格列数（规格 6.14）：<640 一列、640–1000 两列、≥1000 四列。
pub fn metric_grid_columns(available_width: f32) -> usize {
    if available_width >= METRIC_GRID_BREAKPOINT {
        4
    } else if available_width >= METRIC_GRID_BREAKPOINT_SINGLE {
        2
    } else {
        1
    }
}

/// Toast 外框：surface-3、圆角 10、padding 12、toast 阴影（规格 6.20）。
pub fn toast_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.surface_3)
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::same(SPACING_MD as i8))
        .shadow(theme::shadow_toast(t.is_dark))
}

/// Toast 浮层（规格 6.20）：宽 320，左侧 4px 语义色条 + 标题行 + 正文。
///
/// 返回关闭按钮是否被点击；停留时间与堆叠由调用方负责。
pub fn notification_toast(ui: &mut egui::Ui, notification: &Notification) -> bool {
    let t = current_tokens(ui);
    let color = notify_color_with(notification.level, t);
    let mut dismissed = false;
    ui.scope(|ui| {
        ui.set_max_width(TOAST_WIDTH);
        let inner = toast_frame(t).show(ui, |ui| {
            ui.set_min_width(TOAST_WIDTH - 2.0 * SPACING_MD);
            ui.horizontal(|ui| {
                icons::icon(
                    ui,
                    notify_icon(notification.level),
                    icons::ICON_INLINE,
                    color,
                );
                ui.label(
                    RichText::new(notification.level.label())
                        .size(FONT_CAPTION)
                        .strong()
                        .color(t.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button_ghost(ui, "×").clicked() {
                        dismissed = true;
                    }
                });
            });
            ui.add_space(SPACING_XS);
            ui.add(
                egui::Label::new(
                    RichText::new(&notification.message)
                        .size(FONT_CAPTION)
                        .color(t.text_secondary),
                )
                .wrap(),
            );
        });
        // 左侧 4px 语义色条：在内容绘制后叠加，高度跟随 Toast。
        let outer = inner.response.rect;
        let bar = egui::Rect::from_min_max(
            egui::pos2(outer.left() + SPACING_XS, outer.top() + SPACING_MD),
            egui::pos2(outer.left() + SPACING_XS + 4.0, outer.bottom() - SPACING_MD),
        );
        ui.painter().rect_filled(bar, CornerRadius::same(2), color);
    });
    dismissed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dark() -> DesignTokens {
        theme::tokens(ThemeMode::Dark)
    }

    fn light() -> DesignTokens {
        theme::tokens(ThemeMode::Light)
    }

    #[test]
    fn progress_percent_text() {
        let p = ProgressState::determinate("x", 0.425);
        assert_eq!(p.percent_text(), "42%");
        let p2 = ProgressState::indeterminate("y");
        assert_eq!(p2.percent_text(), "进行中…");
    }

    #[test]
    fn progress_clamps_fraction() {
        let p = ProgressState::determinate("x", 2.0);
        assert_eq!(p.fraction, Some(1.0));
        let p = ProgressState::determinate("x", -1.0);
        assert_eq!(p.fraction, Some(0.0));
    }

    #[test]
    fn status_bar_default() {
        let s = StatusBarState::default();
        assert_eq!(s.left, "就绪");
        assert!(s.right.contains("PicoKey"));
    }

    #[test]
    fn confirm_dialog_danger() {
        let d = ConfirmDialog::new("重置", "确认？").danger();
        assert!(d.danger);
        assert!(d.open);
        assert_eq!(d.confirm_text, "确认");
    }

    #[test]
    fn status_color_distinguishes_states() {
        let ok = status_color(&ProbeStatus::ok("ok"));
        let un = status_color(&ProbeStatus::unavailable("no"));
        let err = status_color(&ProbeStatus::error("bad"));
        assert_ne!(ok, un);
        assert_ne!(ok, err);
        assert_ne!(un, err);
    }

    #[test]
    fn notify_color_distinguishes_levels() {
        assert_ne!(
            notify_color(NotifyLevel::Info),
            notify_color(NotifyLevel::Error)
        );
        assert_ne!(
            notify_color(NotifyLevel::Success),
            notify_color(NotifyLevel::Warn)
        );
    }

    #[test]
    fn theme_mode_follows_dark_flag() {
        assert_eq!(theme_mode_for(true), ThemeMode::Dark);
        assert_eq!(theme_mode_for(false), ThemeMode::Light);
        assert_eq!(theme::tokens(theme_mode_for(false)), light());
    }

    #[test]
    fn badge_tones_map_to_token_colors() {
        for t in [dark(), light()] {
            assert_eq!(badge_fg(BadgeTone::Neutral, t), t.text_secondary);
            assert_eq!(badge_fg(BadgeTone::Info, t), t.info);
            assert_eq!(badge_fg(BadgeTone::Success, t), t.success);
            assert_eq!(badge_fg(BadgeTone::Warning, t), t.warning);
            assert_eq!(badge_fg(BadgeTone::Danger, t), t.danger);

            let colors: Vec<Color32> = BadgeTone::ALL
                .iter()
                .map(|tone| badge_fg(*tone, t))
                .collect();
            for (i, a) in colors.iter().enumerate() {
                for b in &colors[i + 1..] {
                    assert_ne!(a, b, "不同色调应使用不同颜色");
                }
            }
        }
    }

    #[test]
    fn badge_tone_labels_are_distinct() {
        let labels: Vec<&str> = BadgeTone::ALL.iter().map(|tone| tone.label()).collect();
        assert_eq!(labels.len(), BadgeTone::ALL.len());
        for (i, a) in labels.iter().enumerate() {
            for b in &labels[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn badge_frame_uses_tone_fill_and_capsule() {
        let t = dark();
        for tone in BadgeTone::ALL {
            let frame = badge_frame(t, tone);
            assert_eq!(frame.fill, badge_bg(tone, t));
            assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_BADGE));
            assert_eq!(
                frame.inner_margin,
                Margin::symmetric(BADGE_PADDING_X as i8, BADGE_PADDING_Y as i8)
            );
            assert_eq!(frame.stroke, Stroke::NONE);
            // v2 使用不透明的语义底色令牌。
            assert_eq!(frame.fill.to_array()[3], 255);
        }
    }

    #[test]
    fn badge_v2_uses_tone_tokens() {
        for t in [dark(), light()] {
            for tone in BadgeTone::ALL {
                assert_eq!(
                    badge_fg(tone, t),
                    match tone {
                        BadgeTone::Neutral => t.neutral,
                        BadgeTone::Info => t.info,
                        BadgeTone::Success => t.success,
                        BadgeTone::Warning => t.warning,
                        BadgeTone::Danger => t.danger,
                    }
                );
                assert_eq!(
                    badge_bg(tone, t),
                    match tone {
                        BadgeTone::Neutral => t.neutral_bg,
                        BadgeTone::Info => t.info_bg,
                        BadgeTone::Success => t.success_bg,
                        BadgeTone::Warning => t.warning_bg,
                        BadgeTone::Danger => t.danger_bg,
                    }
                );
                assert_eq!(
                    badge_border(tone, t),
                    match tone {
                        BadgeTone::Neutral => t.neutral_border,
                        BadgeTone::Info => t.info_border,
                        BadgeTone::Success => t.success_border,
                        BadgeTone::Warning => t.warning_border,
                        BadgeTone::Danger => t.danger_border,
                    }
                );
            }
        }
    }

    #[test]
    fn card_frame_uses_tokens() {
        for t in [dark(), light()] {
            let frame = card_frame(t);
            assert_eq!(frame.fill, t.surface_2);
            assert_eq!(frame.stroke, Stroke::new(1.0, t.border_subtle));
            assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_CARD));
            assert_eq!(frame.inner_margin, Margin::same(CARD_PADDING as i8));
            assert_eq!(frame.shadow, theme::shadow_card(t.is_dark));
            assert_eq!(frame.shadow.offset, [0, 1]);
            assert!(frame.shadow.blur > 0);
            assert_ne!(frame.shadow.color, Color32::TRANSPARENT);
        }
    }

    #[test]
    fn danger_frame_uses_danger_tokens() {
        for t in [dark(), light()] {
            let frame = danger_frame(t);
            assert_eq!(frame.stroke, Stroke::new(1.0, t.danger_border));
            assert_eq!(frame.fill, t.danger_bg);
            assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_CARD));
            assert_eq!(frame.inner_margin, Margin::same(CARD_PADDING as i8));
            assert_eq!(frame.shadow, egui::epaint::Shadow::NONE);
        }
    }

    #[test]
    fn toolbar_frame_uses_surface_tokens() {
        for t in [dark(), light()] {
            let frame = toolbar_frame(t);
            assert_eq!(frame.fill, t.surface_1);
            assert_eq!(frame.stroke, Stroke::new(1.0, t.border_subtle));
            assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_BUTTON));
            assert_eq!(
                frame.inner_margin,
                Margin::symmetric(TOOLBAR_PADDING_X as i8, TOOLBAR_PADDING_Y as i8)
            );
        }
    }

    #[test]
    fn normalize_kv_rows_filters_empty_keys_and_fills_values() {
        let rows = vec![
            ("固件".to_owned(), "8.2".to_owned()),
            ("   ".to_owned(), "忽略".to_owned()),
            ("AAGUID".to_owned(), "  ".to_owned()),
            ("路径".to_owned(), " /dev/hidraw0 ".to_owned()),
        ];
        assert_eq!(
            normalize_kv_rows(&rows),
            vec![
                ("固件", "8.2"),
                ("AAGUID", EMPTY_VALUE_PLACEHOLDER),
                ("路径", "/dev/hidraw0"),
            ]
        );
    }

    #[test]
    fn normalize_kv_rows_empty_input() {
        assert!(normalize_kv_rows(&[]).is_empty());
    }

    // -----------------------------------------------------------------------
    // 带矢量图标的组件
    // -----------------------------------------------------------------------

    fn render_shapes(run: impl FnMut(&mut egui::Ui)) -> Vec<egui::Shape> {
        let ctx = egui::Context::default();
        // 注册自定义分区文字样式（section）并固定深色令牌。
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let mut output = ctx.run_ui(egui::RawInput::default(), run);
        // epaint 的 Drop 断言要求处理纹理增量。
        output.textures_delta.clear();
        output
            .shapes
            .into_iter()
            .map(|clipped| clipped.shape)
            .collect()
    }

    #[test]
    fn badges_never_wrap_into_vertical_text() {
        // 窄容器（60px）里放一个长文本徽章：文字必须保持单行（不逐字竖排）。
        let shapes = render_shapes(|ui| {
            ui.set_max_width(60.0);
            badge(ui, "minPinLength", BadgeTone::Neutral);
        });
        let texts: Vec<_> = shapes
            .iter()
            .filter_map(|shape| match shape {
                egui::Shape::Text(text) => Some(text),
                _ => None,
            })
            .collect();
        assert!(!texts.is_empty(), "没有渲染出徽章文本");
        for text in texts {
            let rect = text.visual_bounding_rect();
            // 单行行高远小于“每字一行”的竖直文本高度。
            assert!(
                rect.height() <= FONT_CAPTION * 2.0,
                "徽章文本被换行成竖排：高度 {:.1}",
                rect.height()
            );
        }
    }

    #[test]
    fn nav_item_icon_colors_highlight_selection() {
        for t in [dark(), light()] {
            assert_eq!(nav_item_icon_colors(t, true), (t.accent, t.text_primary));
            assert_eq!(
                nav_item_icon_colors(t, false),
                (t.text_secondary, t.text_secondary)
            );
        }
    }

    #[test]
    fn nav_item_dimensions_match_spec() {
        assert_eq!(NAV_ITEM_HEIGHT, 28.0);
        assert_eq!(NAV_ICON_SIZE, 16.0);
        assert_eq!(NAV_ACCENT_BAR_WIDTH, 2.0);
        assert_eq!(NAV_ACCENT_BAR_HEIGHT, 16.0);
        assert_eq!(NAV_PADDING_X, 10.0);
    }

    #[test]
    fn compact_nav_is_tighter_than_full_nav() {
        // 折叠窗口后的紧凑侧栏：行高 24（<28）、图标 18（>16）。
        assert_eq!(NAV_ITEM_HEIGHT_COMPACT, 24.0);
        assert_eq!(NAV_ICON_SIZE_COMPACT, 18.0);
        const { assert!(NAV_ITEM_HEIGHT_COMPACT < NAV_ITEM_HEIGHT) };
        const { assert!(NAV_ICON_SIZE_COMPACT > NAV_ICON_SIZE) };
    }

    #[test]
    fn nav_item_icon_layout_uses_tokens() {
        let rect =
            egui::Rect::from_min_size(egui::pos2(10.0, 20.0), egui::vec2(200.0, NAV_ITEM_HEIGHT));
        let layout = nav_item_icon_layout(rect);
        assert_eq!(layout.icon.size(), egui::vec2(NAV_ICON_SIZE, NAV_ICON_SIZE));
        assert_eq!(layout.icon.left(), rect.left() + NAV_PADDING_X);
        assert_eq!(layout.icon.center().y, rect.center().y);
        assert_eq!(layout.text_x, layout.icon.right() + SPACING_SM);
    }

    #[test]
    fn nav_item_icon_renders_and_marks_selection() {
        // 普通态可绘制。
        let normal = render_shapes(|ui| {
            nav_item_icon(ui, IconKind::Dashboard, "仪表盘", false);
        });
        assert!(!normal.is_empty());

        let selected = render_shapes(|ui| {
            nav_item_icon(ui, IconKind::Dashboard, "仪表盘", true);
        });
        let t = dark();
        let bar = selected.iter().any(|shape| {
            matches!(shape, egui::Shape::Rect(r)
                if r.fill == t.accent
                    && (r.rect.width() - NAV_ACCENT_BAR_WIDTH).abs() < 0.01
                    && (r.rect.height() - NAV_ACCENT_BAR_HEIGHT).abs() < 0.01)
        });
        assert!(bar, "选中态应有强调色左侧条");
        let bg = selected
            .iter()
            .any(|shape| matches!(shape, egui::Shape::Rect(r) if r.fill == t.accent_soft));
        assert!(bg, "选中态背景应为 accent-soft");
    }

    #[test]
    fn nav_item_icon_compact_renders_icon_only() {
        let shapes = render_shapes(|ui| {
            nav_item_icon_compact(ui, IconKind::Device, "设备信息", false);
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn card_and_section_headers_render_accent_icons() {
        let shapes = render_shapes(|ui| {
            card_icon(ui, "demo-card", IconKind::Shield, "安全", |ui| {
                ui.label("内容");
            });
            section_header_icon(ui, IconKind::Warning, "警告", "需要处理");
        });
        assert!(!shapes.is_empty());
        let t = dark();
        let has_accent = shapes.iter().any(|shape| match shape {
            egui::Shape::LineSegment { stroke, .. } => stroke.color == t.accent,
            egui::Shape::Circle(c) => c.fill == t.accent || c.stroke.color == t.accent,
            _ => false,
        });
        assert!(has_accent, "标题图标应使用强调色");
    }

    #[test]
    fn metric_card_icon_uses_tone_color() {
        let shapes = render_shapes(|ui| {
            metric_card_icon(
                ui,
                IconKind::Warning,
                "错误",
                "3",
                "需要处理",
                BadgeTone::Danger,
            );
        });
        let danger = badge_fg(BadgeTone::Danger, dark());
        let has_danger_stroke = shapes.iter().any(|shape| {
            matches!(shape, egui::Shape::LineSegment { stroke, .. } if stroke.color == danger)
        });
        assert!(has_danger_stroke, "指标卡图标应使用色调颜色");
    }

    #[test]
    fn badge_dot_draws_tone_colored_dot() {
        for tone in BadgeTone::ALL {
            let shapes = render_shapes(|ui| {
                badge_dot(ui, "在线", tone);
            });
            let expected = badge_fg(tone, dark());
            let dot = shapes.iter().any(|shape| {
                matches!(shape, egui::Shape::Circle(c)
                    if c.fill == expected
                        && (c.radius - BADGE_DOT_DIAMETER / 2.0).abs() < 0.01)
            });
            assert!(dot, "{tone:?} 徽章应绘制对应颜色的小圆点");
        }
    }

    // -----------------------------------------------------------------------
    // v2 组件
    // -----------------------------------------------------------------------

    #[test]
    fn control_state_precedence() {
        assert_eq!(control_state(false, true, true), ControlState::Disabled);
        assert_eq!(control_state(true, true, true), ControlState::Active);
        assert_eq!(control_state(true, true, false), ControlState::Hovered);
        assert_eq!(control_state(true, false, false), ControlState::Normal);
        assert_eq!(ControlState::ALL.len(), 4);
        assert!(ControlState::Hovered.is_interactive());
        assert!(!ControlState::Normal.is_interactive());
        let labels: Vec<&str> = ControlState::ALL.iter().map(|s| s.label()).collect();
        assert_eq!(labels, vec!["普通", "悬停", "按下", "禁用"]);
    }

    #[test]
    fn focus_ring_requires_enabled_and_focus() {
        assert!(focus_ring_visible(true, true));
        assert!(!focus_ring_visible(true, false));
        assert!(!focus_ring_visible(false, true));
        assert!(!focus_ring_visible(false, false));
    }

    #[test]
    fn button_colors_follow_state_matrix() {
        for t in [dark(), light()] {
            // 主按钮：普通=accent-solid，hover=accent-hover，按下=accent-active，禁用=surface-3。
            assert_eq!(
                primary_button_colors(t, ControlState::Normal).fill,
                t.accent_solid
            );
            assert_eq!(
                primary_button_colors(t, ControlState::Hovered).fill,
                t.accent_hover
            );
            assert_eq!(
                primary_button_colors(t, ControlState::Active).fill,
                t.accent_active
            );
            assert_eq!(
                primary_button_colors(t, ControlState::Disabled).fill,
                t.surface_3
            );
            assert_eq!(
                primary_button_colors(t, ControlState::Normal).fg,
                t.on_accent
            );
            assert_eq!(
                primary_button_colors(t, ControlState::Disabled).fg,
                t.text_disabled
            );

            // 次按钮：普通 surface-3 + subtle 边框；hover 边框加强；按下 accent 边框。
            assert_eq!(
                secondary_button_colors(t, ControlState::Normal).fill,
                t.surface_3
            );
            assert_eq!(
                secondary_button_colors(t, ControlState::Normal)
                    .border
                    .color,
                t.border_subtle
            );
            assert_eq!(
                secondary_button_colors(t, ControlState::Hovered)
                    .border
                    .color,
                t.border_strong
            );
            assert_eq!(
                secondary_button_colors(t, ControlState::Active)
                    .border
                    .color,
                t.accent
            );
            assert_eq!(
                secondary_button_colors(t, ControlState::Disabled).fg,
                t.text_disabled
            );

            // 幽灵按钮：普通透明；hover 有淡底；禁用无底。
            assert_eq!(
                ghost_button_colors(t, ControlState::Normal).fill,
                Color32::TRANSPARENT
            );
            assert_ne!(
                ghost_button_colors(t, ControlState::Hovered).fill,
                Color32::TRANSPARENT
            );
            assert_eq!(
                ghost_button_colors(t, ControlState::Disabled).fg,
                t.text_disabled
            );

            // 危险按钮：实心三态 + 柔和底。
            assert_eq!(
                danger_button_colors(t, ControlState::Normal).fill,
                t.danger_solid
            );
            assert_eq!(
                danger_button_colors(t, ControlState::Hovered).fill,
                t.danger_solid_hover
            );
            assert_eq!(
                danger_button_colors(t, ControlState::Active).fill,
                t.danger_solid_active
            );
            assert_eq!(
                danger_soft_button_colors(t, ControlState::Normal).fill,
                t.danger_bg
            );

            // 图标按钮。
            assert_eq!(
                icon_button_colors(t, ControlState::Normal).fill,
                Color32::TRANSPARENT
            );
            assert_ne!(
                icon_button_colors(t, ControlState::Hovered).fill,
                Color32::TRANSPARENT
            );
            assert_eq!(icon_button_colors(t, ControlState::Active).fg, t.accent);
            assert_eq!(
                icon_button_colors(t, ControlState::Disabled).fg,
                t.text_disabled
            );
        }
    }

    #[test]
    fn checkbox_colors_toggle_between_states() {
        let t = dark();
        assert_eq!(
            checkbox_colors(t, false, ControlState::Normal).border.color,
            t.border_strong
        );
        assert_eq!(
            checkbox_colors(t, false, ControlState::Hovered)
                .border
                .color,
            t.accent
        );
        assert_eq!(
            checkbox_colors(t, true, ControlState::Normal).fill,
            t.accent_solid
        );
        assert_eq!(
            checkbox_colors(t, true, ControlState::Normal).fg,
            t.on_accent
        );
        assert_eq!(
            checkbox_colors(t, true, ControlState::Disabled).fill,
            t.surface_3
        );
    }

    #[test]
    fn tab_colors_follow_selection_and_state() {
        let t = dark();
        assert_eq!(
            tab_colors(t, true, ControlState::Normal),
            (t.text_primary, t.accent)
        );
        assert_eq!(
            tab_colors(t, false, ControlState::Normal),
            (t.text_secondary, Color32::TRANSPARENT)
        );
        assert_eq!(
            tab_colors(t, false, ControlState::Hovered),
            (t.text_primary, t.border_strong)
        );
        assert_eq!(
            tab_colors(t, true, ControlState::Disabled).0,
            t.text_disabled
        );
    }

    #[test]
    fn metric_grid_breakpoint_matches_spec() {
        assert_eq!(metric_grid_columns(1600.0), 4);
        assert_eq!(metric_grid_columns(1000.0), 4);
        assert_eq!(metric_grid_columns(999.0), 2);
        assert_eq!(metric_grid_columns(640.0), 2);
        assert_eq!(metric_grid_columns(639.0), 1);
        assert_eq!(metric_grid_columns(320.0), 1);
        assert_eq!(METRIC_CARD_MIN_WIDTH, 180.0);
        assert_eq!(METRIC_CARD_MIN_HEIGHT, 56.0);
        assert_eq!(METRIC_CARD_MAX_HEIGHT, 64.0);
    }

    #[test]
    fn table_column_widths_share_remaining_space() {
        let columns = [
            TableColumn::fixed("项目", 140.0),
            TableColumn::fixed("状态", 110.0),
            TableColumn::new("详情"),
            TableColumn::new("名称"),
        ];
        let widths = table_column_widths(&columns, 500.0);
        assert_eq!(&widths[..2], &[140.0, 110.0]);
        // 剩余 250 由两个弹性列均分。
        assert!((widths[2] - 125.0).abs() < 0.01);
        assert!((widths[3] - 125.0).abs() < 0.01);
        // 宽度不足时弹性列不小于 0。
        let widths = table_column_widths(&columns, 100.0);
        assert!(widths.iter().all(|width| *width >= 0.0));
        assert_eq!(widths[2], 0.0);
    }

    #[test]
    fn table_row_fill_prefers_selected_then_hover_then_zebra() {
        let t = dark();
        let selected = table_row_fill(t, 1, true, true);
        let hovered = table_row_fill(t, 1, true, false);
        let zebra = table_row_fill(t, 1, false, false);
        let plain = table_row_fill(t, 0, false, false);
        assert_eq!(selected, blend(t.surface_2, t.accent, 0.12));
        assert_eq!(hovered, blend(t.surface_2, t.accent, 0.06));
        assert_eq!(zebra, t.faint_bg());
        assert_eq!(plain, Color32::TRANSPARENT);
        assert_ne!(selected, hovered);
        assert_ne!(hovered, zebra);
    }

    #[test]
    fn table_header_frame_uses_surface_1() {
        for t in [dark(), light()] {
            let frame = table_header_frame(t);
            assert_eq!(frame.fill, t.surface_1);
            assert_eq!(
                frame.inner_margin,
                Margin::symmetric(SPACING_MD as i8, SPACING_XS as i8)
            );
        }
    }

    #[test]
    fn tab_spec_builders() {
        let tab = TabSpec::new("PIN 管理");
        assert!(tab.enabled);
        assert_eq!(tab.icon, None);
        let tab = tab.with_icon(IconKind::Lock).disabled();
        assert_eq!(tab.icon, Some(IconKind::Lock));
        assert!(!tab.enabled);
    }

    #[test]
    fn notify_level_mappings_are_stable() {
        assert_eq!(notify_tone(NotifyLevel::Info), BadgeTone::Info);
        assert_eq!(notify_tone(NotifyLevel::Success), BadgeTone::Success);
        assert_eq!(notify_tone(NotifyLevel::Warn), BadgeTone::Warning);
        assert_eq!(notify_tone(NotifyLevel::Error), BadgeTone::Danger);
        assert_eq!(notify_icon(NotifyLevel::Info), IconKind::Info);
        assert_eq!(notify_icon(NotifyLevel::Success), IconKind::CheckCircle);
        assert_eq!(notify_icon(NotifyLevel::Warn), IconKind::Warning);
        assert_eq!(notify_icon(NotifyLevel::Error), IconKind::WarningCircle);
    }

    #[test]
    fn status_bar_content_builders() {
        let state = StatusBarState::new("已刷新", "v0.1.0");
        let content = StatusBarContent::from_state(&state);
        assert_eq!(content.left, "已刷新");
        assert_eq!(content.center, "");
        assert_eq!(content.right, "v0.1.0");
        let content = content
            .backend("后端 2 / 3", BadgeTone::Warning)
            .footer("v0.1.0", "深色");
        assert_eq!(
            content.backend,
            Some(("后端 2 / 3".to_owned(), BadgeTone::Warning))
        );
        assert_eq!(content.version.as_deref(), Some("v0.1.0"));
        assert_eq!(content.theme_name.as_deref(), Some("深色"));
    }

    #[test]
    fn modal_and_toast_frames_use_tokens() {
        for t in [dark(), light()] {
            let modal = modal_frame(t);
            assert_eq!(modal.fill, t.surface_2);
            assert_eq!(modal.corner_radius, CornerRadius::same(RADIUS_MODAL));
            assert_eq!(modal.inner_margin, Margin::same(SPACING_2XL as i8));
            assert_eq!(modal.shadow, theme::shadow_modal(t.is_dark));

            let toast = toast_frame(t);
            assert_eq!(toast.fill, t.surface_3);
            assert_eq!(toast.corner_radius, CornerRadius::same(RADIUS_CARD));
            assert_eq!(toast.shadow, theme::shadow_toast(t.is_dark));
        }
    }

    // UI 渲染测试：headless 下不 panic 且确有绘制输出。

    #[test]
    fn buttons_render_headless() {
        let shapes = render_shapes(|ui| {
            button_primary(ui, "保存");
            button_primary_enabled(ui, "不可用", false);
            button_primary_icon(ui, IconKind::Check, "应用");
            button_secondary(ui, "取消");
            button_secondary_icon(ui, IconKind::Refresh, "刷新");
            button_small(ui, "复制");
            button_ghost(ui, "收起");
            button_danger(ui, "删除");
            button_danger_soft(ui, "重置…");
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn icon_buttons_render_headless() {
        let shapes = render_shapes(|ui| {
            icon_button(ui, IconKind::Refresh, "刷新");
            icon_button_small(ui, IconKind::Eye, "显示");
            icon_button_sized(ui, IconKind::Settings, 32.0, 18.0, "设置");
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn inputs_and_checkbox_render_headless() {
        let mut value = String::from("demo");
        let mut visible = false;
        let mut checked = false;
        let shapes = render_shapes(|ui| {
            text_input(ui, &mut value, "名称");
            text_input_sized(ui, &mut value, "路径", INPUT_PATH_WIDTH);
            multiline_input(ui, &mut value, "多行");
            text_input_error(ui, &mut value, "错误", "不能为空");
            secret_input(ui, "PIN", &mut value, &mut visible, "6-63 位");
            checkbox(ui, "记住我", &mut checked);
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn combo_renders_headless() {
        let options = ["树形", "表格"];
        let mut selected = 0;
        let shapes = render_shapes(|ui| {
            combo_options(ui, "demo-combo", &options, &mut selected);
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn tabs_and_segmented_render_headless() {
        let tabs = [
            TabSpec::new("PIN 管理").with_icon(IconKind::Lock),
            TabSpec::new("策略配置"),
            TabSpec::new("危险操作").disabled(),
        ];
        let mut selected = 0;
        let mut segment = 0;
        let shapes = render_shapes(|ui| {
            tab_bar(ui, "demo-tabs", &tabs, &mut selected);
            segmented(ui, "demo-segmented", &["树形", "表格"], &mut segment);
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn data_table_renders_headless() {
        let columns = [
            TableColumn::fixed("项目", 140.0),
            TableColumn::fixed("状态", 110.0),
            TableColumn::new("详情"),
        ];
        let rows: [&[&str]; 2] = [
            &["CTAP/HID", "正常", "已连接"],
            &["OATH/PCSC", "不可用", "未发现读卡器"],
        ];
        let mut selected = Some(1);
        let shapes = render_shapes(|ui| {
            data_table(ui, "demo-table", &columns, &rows, &mut selected);
        });
        assert!(!shapes.is_empty());

        // 空表用空状态而不是表头。
        let empty: [&[&str]; 0] = [];
        let shapes = render_shapes(|ui| {
            data_table(ui, "demo-empty-table", &columns, &empty, &mut None);
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn collapsible_and_toolbar_render_headless() {
        let mut open = true;
        let shapes = render_shapes(|ui| {
            collapsible_header(ui, "demo-collapsible", "设备信息", Some(6), &mut open);
            collapsible(ui, "demo-collapsible-2", "固件", None, &mut open, |ui| {
                ui.label("内容");
            });
            toolbar_with_hint(ui, "只读", |ui| {
                button_secondary(ui, "刷新");
            });
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn toast_and_notifications_render_headless() {
        let notification = Notification {
            level: NotifyLevel::Warn,
            message: "设备未连接".to_owned(),
        };
        let shapes = render_shapes(|ui| {
            notification_toast(ui, &notification);
            notification_row(ui, &notification);
            notifications_panel(ui, std::iter::once(&notification));
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn empty_state_variants_render_headless() {
        let shapes = render_shapes(|ui| {
            empty_state(ui, "📭", "暂无内容");
            empty_state_icon(ui, IconKind::Search, "没有匹配", "换个关键词试试");
            let clicked = empty_state_action(ui, IconKind::Plus, "还没有账户", "", "新增");
            assert!(!clicked);
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn progress_bar_renders_both_modes() {
        let shapes = render_shapes(|ui| {
            progress_bar(ui, &ProgressState::determinate("写入", 0.5));
            progress_bar(ui, &ProgressState::indeterminate("等待"));
        });
        assert!(!shapes.is_empty());
    }

    #[test]
    fn status_bar_content_renders_without_shortcut_hint() {
        let content = StatusBarContent::new("已刷新", "", "演示")
            .backend("后端 1 / 3", BadgeTone::Warning)
            .footer("v0.1.0", "深色");
        let shapes = render_shapes(|ui| {
            status_bar_content(ui, &content);
            status_bar(ui, &StatusBarState::default());
        });
        assert!(!shapes.is_empty());
        let texts: Vec<String> = shapes
            .iter()
            .filter_map(|shape| match shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(!texts.iter().any(|text| text.contains("r 刷新")));
    }

    #[test]
    fn status_bar_inner_height_fits_caption_line() {
        let inner = status_bar_inner_height(CONTROL_HEIGHT_STATUSBAR);
        assert!(inner > 0.0);
        assert!(inner >= LINE_HEIGHT_CAPTION);
        // 26px 的状态栏也要放得下 20px 的徽章。
        assert!(inner >= CONTROL_HEIGHT_BADGE);
        // 极小高度被夹到 0，不会出现负数。
        assert_eq!(status_bar_inner_height(0.0), 0.0);
        assert_eq!(status_bar_inner_height(2.0), 0.0);
        assert_eq!(status_bar_inner_height(3.0), 0.0);
        assert_eq!(status_bar_inner_height(5.0), 1.0);
    }

    /// 在 960×640（最小窗口）下渲染状态栏，返回带裁剪信息的绘制结果。
    fn status_bar_shapes(
        content: &StatusBarContent,
        screen: egui::Vec2,
    ) -> Vec<egui::epaint::ClippedShape> {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, screen)),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| status_bar_content(ui, content));
        // epaint 的 Drop 断言要求处理纹理增量。
        output.textures_delta.clear();
        output.shapes
    }

    #[test]
    fn status_bar_content_stays_inside_its_rect() {
        // 左段故意很长：应被截断，而不是挤掉右侧信息或越界。
        let content = StatusBarContent::new("已加载设备信息并刷新了仪表盘的全部数据", "", "")
            .backend("后端 4 / 4", BadgeTone::Success)
            .footer("v0.1.0", "浅色");
        for width in [700.0, 960.0] {
            let shapes = status_bar_shapes(&content, egui::vec2(width, 640.0));
            let bar = egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, CONTROL_HEIGHT_STATUSBAR),
            );
            let inner_height = status_bar_inner_height(bar.height());
            let mut texts = Vec::new();
            for clipped in &shapes {
                let rect = clipped.shape.visual_bounding_rect();
                if !rect.is_finite() {
                    continue; // 空 shape 的包围盒是 NOTHING，没有可断言的内容。
                }
                if let egui::Shape::Text(text) = &clipped.shape {
                    assert!(
                        bar.contains_rect(rect),
                        "状态栏文字越界：{rect:?} 超出 {bar:?}"
                    );
                    let visible = clipped.clip_rect.intersect(rect);
                    assert!(
                        (visible.height() - rect.height()).abs() < 0.5,
                        "状态栏文字被裁切：{rect:?} 可见高度 {}",
                        visible.height()
                    );
                    assert!(
                        text.galley.size().y <= inner_height,
                        "文字行高 {} 超过内容区 {inner_height}",
                        text.galley.size().y
                    );
                    assert!(
                        (rect.center().y - bar.center().y).abs() <= 1.0,
                        "文字未垂直居中：{} vs {}",
                        rect.center().y,
                        bar.center().y
                    );
                    texts.push(text.galley.text().to_owned());
                } else {
                    // 背景/分隔线等装饰图形应与状态栏相交（1px 描边允许半像素外溢），
                    // 且单个图形不得高于状态栏本身（徽章曾被 horizontal 撑到 34）。
                    assert!(
                        bar.expand(1.0).intersects(rect),
                        "状态栏装饰图形完全在栏外：{rect:?}"
                    );
                    assert!(
                        rect.height() <= CONTROL_HEIGHT_STATUSBAR,
                        "状态栏装饰图形高于状态栏：{rect:?}"
                    );
                }
            }
            for expected in ["后端 4 / 4", "v0.1.0", "浅色"] {
                assert!(
                    texts.iter().any(|text| text == expected),
                    "缺少右侧文字 {expected:?}：{texts:?}"
                );
            }
        }
    }

    #[test]
    fn status_bar_legacy_state_renders_both_sides() {
        let content = StatusBarContent::from_state(&StatusBarState::default());
        let shapes = status_bar_shapes(&content, egui::vec2(960.0, 640.0));
        let texts: Vec<String> = shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(texts.iter().any(|text| text == "就绪"));
        assert!(texts.iter().any(|text| text == "PicoKey GUI"));
    }

    #[test]
    fn badge_outline_renders_headless() {
        for tone in BadgeTone::ALL {
            let shapes = render_shapes(|ui| {
                badge_outline(ui, "状态", tone);
            });
            assert!(!shapes.is_empty());
        }
    }
}
