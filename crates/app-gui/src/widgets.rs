//! 通用 UI 组件：全部基于设计令牌（[`crate::theme`]）与 egui [`Frame`]。
//!
//! 新组件（`page_header`、`card`、`badge`、`metric_card`、`nav_item` 等）供各工作区
//! 复用；原有组件（`probe_table`、`status_badge`、`confirm_dialog` 等）的公共签名保持不变，
//! 内部改用令牌配色。

use egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Shadow, Stroke};

use crate::dashboard::ProbeStatus;
use crate::icons::{self, IconKind};
use crate::notifications::{Notification, NotifyLevel};
use crate::theme::{
    self, DesignTokens, ThemeMode, FONT_BODY, FONT_CAPTION, FONT_MONO, FONT_SECTION, FONT_TITLE,
    RADIUS_BUTTON, RADIUS_CARD, SECTION_TEXT_STYLE, SPACING_LG, SPACING_MD, SPACING_SM, SPACING_XL,
    SPACING_XS,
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

/// 给颜色换上指定不透明度（RGB 不变）。
fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    let [r, g, b, _] = color.to_array();
    Color32::from_rgba_unmultiplied(r, g, b, alpha)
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
        BadgeTone::Neutral => t.text_secondary,
        BadgeTone::Info => t.info,
        BadgeTone::Success => t.success,
        BadgeTone::Warning => t.warning,
        BadgeTone::Danger => t.danger,
    }
}

/// 色调对应的淡色背景（半透明语义色，叠加在所属面板上）。
pub fn badge_bg(tone: BadgeTone, t: DesignTokens) -> Color32 {
    let (dark_alpha, light_alpha) = match tone {
        BadgeTone::Neutral => (30, 20),
        _ => (44, 28),
    };
    let alpha = if t.is_dark { dark_alpha } else { light_alpha };
    with_alpha(badge_fg(tone, t), alpha)
}

/// 状态胶囊外框：无描边、胶囊圆角、小内边距。
pub fn badge_frame(t: DesignTokens, tone: BadgeTone) -> Frame {
    Frame::new()
        .fill(badge_bg(tone, t))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(SPACING_SM as i8, 2))
}

/// 状态胶囊徽章。
pub fn badge(ui: &mut egui::Ui, text: &str, tone: BadgeTone) {
    let t = current_tokens(ui);
    let fg = badge_fg(tone, t);
    badge_frame(t, tone).show(ui, |ui| {
        ui.label(RichText::new(text).size(FONT_CAPTION).strong().color(fg));
    });
}

// ---------------------------------------------------------------------------
// 卡片与标题
// ---------------------------------------------------------------------------

/// 圆角卡片外框：卡片底色 + 1px 描边 + 内边距 + 轻阴影。
pub fn card_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.card_bg)
        .stroke(Stroke::new(1.0, t.stroke))
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::same(SPACING_LG as i8))
        .shadow(Shadow {
            offset: [0, 2],
            blur: 8,
            spread: 0,
            color: Color32::from_black_alpha(if t.is_dark { 48 } else { 16 }),
        })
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
    ui.label(RichText::new(title).size(FONT_TITLE).strong().color(t.text));
    if !description.is_empty() {
        ui.label(
            RichText::new(description)
                .size(FONT_BODY)
                .color(t.text_secondary),
        );
    }
    ui.add_space(SPACING_SM);
    ui.separator();
    ui.add_space(SPACING_SM);
}

/// 分区标题 + 次要说明。
pub fn section_header(ui: &mut egui::Ui, title: &str, description: &str) {
    let t = current_tokens(ui);
    ui.label(
        RichText::new(title)
            .text_style(egui::TextStyle::Name(SECTION_TEXT_STYLE.into()))
            .strong()
            .color(t.text),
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
    card_frame(t)
        .inner_margin(Margin::same(SPACING_MD as i8))
        .show(ui, |ui| {
            ui.set_min_width(140.0);
            ui.label(
                RichText::new(title)
                    .size(FONT_CAPTION)
                    .color(t.text_secondary),
            );
            ui.label(RichText::new(value).size(FONT_TITLE).strong().color(accent));
            if !hint.is_empty() {
                ui.label(
                    RichText::new(hint)
                        .size(FONT_CAPTION)
                        .color(t.text_secondary),
                );
            }
        });
}

/// 导航项：整行可点，选中态背景 + 左侧强调条。
pub fn nav_item(ui: &mut egui::Ui, icon: &str, text: &str, selected: bool) -> egui::Response {
    let t = current_tokens(ui);
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), egui::Sense::click());

    let radius = CornerRadius::same(RADIUS_BUTTON);
    if selected {
        ui.painter()
            .rect_filled(rect, radius, t.accent_surface(0.20));
        let bar = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.top() + SPACING_XS),
            egui::vec2(3.0, rect.height() - 2.0 * SPACING_XS),
        );
        ui.painter()
            .rect_filled(bar, CornerRadius::same(2), t.accent);
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, radius, t.accent_surface(0.10));
    }

    let fg = if selected { t.text } else { t.text_secondary };
    let font = egui::FontId::proportional(FONT_BODY);
    let mut x = rect.left() + SPACING_MD;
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

    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

// ---------------------------------------------------------------------------
// 带矢量图标的组件
// ---------------------------------------------------------------------------

/// 导航行高度（逻辑像素）。
pub const NAV_ITEM_HEIGHT: f32 = 32.0;
/// 导航图标尺寸（逻辑像素）。
pub const NAV_ICON_SIZE: f32 = 18.0;
/// 选中态左侧强调条宽度（逻辑像素）。
pub const NAV_ACCENT_BAR_WIDTH: f32 = 3.0;
/// 行内图标尺寸（与分区标题/正文视觉对齐）。
pub const ICON_INLINE_SIZE: f32 = 18.0;
/// 指标卡图标尺寸。
pub const ICON_METRIC_SIZE: f32 = 16.0;
/// 圆点徽章中圆点的直径（逻辑像素）。
pub const BADGE_DOT_DIAMETER: f32 = 6.0;

/// 导航行的图标/文字颜色：选中时图标用强调色，未选中用次要文字色。
pub fn nav_item_icon_colors(t: DesignTokens, selected: bool) -> (Color32, Color32) {
    if selected {
        (t.accent, t.text)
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
            rect.left() + SPACING_MD + NAV_ICON_SIZE / 2.0,
            rect.center().y,
        ),
        egui::vec2(NAV_ICON_SIZE, NAV_ICON_SIZE),
    );
    NavItemLayout {
        icon,
        text_x: icon.right() + SPACING_SM,
    }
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
        egui::Sense::click(),
    );

    let radius = CornerRadius::same(RADIUS_BUTTON);
    if selected {
        ui.painter()
            .rect_filled(rect, radius, t.accent_surface(0.20));
        let bar = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.top() + SPACING_XS),
            egui::vec2(NAV_ACCENT_BAR_WIDTH, rect.height() - 2.0 * SPACING_XS),
        );
        ui.painter()
            .rect_filled(bar, CornerRadius::same(2), t.accent);
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, radius, t.accent_surface(0.10));
    }

    let (icon_color, text_color) = nav_item_icon_colors(t, selected);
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

    response.on_hover_cursor(egui::CursorIcon::PointingHand)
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

/// 指标卡（矢量图标版）：图标 + 小标题 + 大数值 + 提示 + 色调。
pub fn metric_card_icon(
    ui: &mut egui::Ui,
    kind: IconKind,
    title: &str,
    value: &str,
    hint: &str,
    tone: BadgeTone,
) {
    let t = current_tokens(ui);
    let accent = badge_fg(tone, t);
    card_frame(t)
        .inner_margin(Margin::same(SPACING_MD as i8))
        .show(ui, |ui| {
            ui.set_min_width(140.0);
            ui.horizontal(|ui| {
                icons::icon(ui, kind, ICON_METRIC_SIZE, accent);
                ui.label(
                    RichText::new(title)
                        .size(FONT_CAPTION)
                        .color(t.text_secondary),
                );
            });
            ui.label(RichText::new(value).size(FONT_TITLE).strong().color(accent));
            if !hint.is_empty() {
                ui.label(
                    RichText::new(hint)
                        .size(FONT_CAPTION)
                        .color(t.text_secondary),
                );
            }
        });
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
            ui.label(RichText::new(text).size(FONT_CAPTION).strong().color(fg));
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
pub fn kv_grid(ui: &mut egui::Ui, id: &str, rows: &[(String, String)]) {
    let t = current_tokens(ui);
    egui::Grid::new(id)
        .num_columns(2)
        .striped(true)
        .spacing([SPACING_LG, SPACING_SM])
        .show(ui, |ui| {
            for (key, value) in normalize_kv_rows(rows) {
                ui.label(
                    RichText::new(key)
                        .size(FONT_CAPTION)
                        .color(t.text_secondary),
                );
                ui.label(RichText::new(value).size(FONT_BODY).color(t.text));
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

/// 红色描边的危险区外框。
pub fn danger_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(with_alpha(t.danger, if t.is_dark { 28 } else { 16 }))
        .stroke(Stroke::new(1.0, t.danger))
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::same(SPACING_LG as i8))
}

/// 危险操作卡片：红色描边 + 警告标题 + 自定义内容。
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
                ui.label(RichText::new("⚠").size(FONT_SECTION).color(t.danger));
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
        ui.add_space(SPACING_XL);
        ui.label(
            RichText::new(icon)
                .size(FONT_TITLE * 1.5)
                .color(t.text_secondary),
        );
        ui.add_space(SPACING_XS);
        ui.label(
            RichText::new(message)
                .size(FONT_BODY)
                .color(t.text_secondary),
        );
        ui.add_space(SPACING_XL);
    });
}

/// 工具条外框：淡背景 + 描边 + 内边距。
pub fn toolbar_frame(t: DesignTokens) -> Frame {
    Frame::new()
        .fill(t.faint_bg())
        .stroke(Stroke::new(1.0, t.stroke))
        .corner_radius(CornerRadius::same(RADIUS_BUTTON))
        .inner_margin(Margin::symmetric(SPACING_MD as i8, SPACING_SM as i8))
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
        .spacing([SPACING_LG, SPACING_SM])
        .show(ui, |ui| {
            for (k, v) in rows {
                ui.label(RichText::new(*k).size(FONT_CAPTION).color(t.text_secondary));
                ui.label(*v);
                ui.end_row();
            }
        });
}

/// 渲染探测结果表格。
pub fn probe_table(ui: &mut egui::Ui, rows: &[(&str, &ProbeStatus)]) {
    let t = current_tokens(ui);
    let header = |ui: &mut egui::Ui, text: &str| {
        ui.label(RichText::new(text).strong().color(t.text_secondary));
    };
    egui::Grid::new("dashboard-probe-table")
        .num_columns(3)
        .striped(true)
        .spacing([SPACING_LG, SPACING_SM])
        .show(ui, |ui| {
            header(ui, "项目");
            header(ui, "状态");
            header(ui, "详情");
            ui.end_row();

            for (name, status) in rows {
                ui.label(*name);
                status_badge(ui, status);
                ui.label(status.message());
                ui.end_row();
            }
        });
}

/// 渲染进度条。
pub fn progress_bar(ui: &mut egui::Ui, progress: &ProgressState) {
    let t = current_tokens(ui);
    ui.label(
        RichText::new(&progress.label)
            .size(FONT_CAPTION)
            .color(t.text_secondary),
    );
    let bar = match progress.fraction {
        Some(f) => egui::ProgressBar::new(f).show_percentage().fill(t.accent),
        None => egui::ProgressBar::new(0.0).animate(true).fill(t.accent),
    };
    ui.add(bar);
}

/// 渲染通知列表（最新在后，UI 可倒序显示）。
pub fn notifications_panel<'a>(ui: &mut egui::Ui, items: impl Iterator<Item = &'a Notification>) {
    let t = current_tokens(ui);
    let mut any = false;
    for n in items {
        any = true;
        let color = notify_color_with(n.level, t);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(n.level.label())
                    .size(FONT_CAPTION)
                    .strong()
                    .color(color),
            );
            ui.label(RichText::new(&n.message).size(FONT_BODY));
        });
    }
    if !any {
        ui.label(RichText::new("暂无通知").weak());
    }
}

/// 渲染状态栏。
pub fn status_bar(ui: &mut egui::Ui, state: &StatusBarState) {
    let t = current_tokens(ui);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&state.left).size(FONT_CAPTION).color(t.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(&state.right)
                    .size(FONT_CAPTION)
                    .color(t.text_secondary),
            );
        });
    });
}

/// 渲染模态确认框；返回 Some(true)=确认，Some(false)=取消，None=未操作。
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
            ui.label(&dialog.message);
            ui.add_space(SPACING_MD);
            ui.horizontal(|ui| {
                let confirm = if dialog.danger {
                    egui::Button::new(RichText::new(&dialog.confirm_text).color(Color32::WHITE))
                        .fill(t.danger)
                } else {
                    egui::Button::new(&dialog.confirm_text)
                };
                if ui.add(confirm).clicked() {
                    result = Some(true);
                }
                if ui.button(&dialog.cancel_text).clicked() {
                    result = Some(false);
                }
            });
        });
    if !open {
        // 用户点了窗口关闭
        result = Some(false);
    }
    if result.is_some() {
        dialog.open = false;
    }
    result
}

/// 表单字段提示（统一表单组件的小辅助）。
pub fn form_field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str, password: bool) {
    let t = current_tokens(ui);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(label)
                .size(FONT_CAPTION)
                .color(t.text_secondary),
        );
        let edit = egui::TextEdit::singleline(value)
            .hint_text(hint)
            .password(password);
        ui.add(edit);
    });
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
        let frame = badge_frame(t, BadgeTone::Success);
        assert_eq!(frame.fill, badge_bg(BadgeTone::Success, t));
        assert_eq!(frame.corner_radius, CornerRadius::same(10));
        assert_eq!(frame.inner_margin, Margin::symmetric(SPACING_SM as i8, 2));
        assert_eq!(frame.stroke, Stroke::NONE);
        // 背景是语义色的半透明版本：alpha 介于透明与不透明之间。
        let alpha = frame.fill.to_array()[3];
        assert!(alpha > 0 && alpha < 255);
    }

    #[test]
    fn card_frame_uses_tokens() {
        for t in [dark(), light()] {
            let frame = card_frame(t);
            assert_eq!(frame.fill, t.card_bg);
            assert_eq!(frame.stroke, Stroke::new(1.0, t.stroke));
            assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_CARD));
            assert_eq!(frame.inner_margin, Margin::same(SPACING_LG as i8));
            assert_eq!(frame.shadow.offset, [0, 2]);
            assert!(frame.shadow.blur > 0);
            assert_ne!(frame.shadow.color, Color32::TRANSPARENT);
        }
    }

    #[test]
    fn danger_frame_is_red_outlined() {
        let t = dark();
        let frame = danger_frame(t);
        assert_eq!(frame.stroke, Stroke::new(1.0, t.danger));
        assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_CARD));
        assert_eq!(frame.inner_margin, Margin::same(SPACING_LG as i8));
        assert_ne!(frame.fill, t.card_bg);
        // 半透明红色底：alpha 为深色主题的 28，且不是完全不透明。
        let alpha = frame.fill.to_array()[3];
        assert_eq!(alpha, 28);
    }

    #[test]
    fn toolbar_frame_is_muted_with_button_radius() {
        let t = light();
        let frame = toolbar_frame(t);
        assert_eq!(frame.fill, t.faint_bg());
        assert_eq!(frame.stroke, Stroke::new(1.0, t.stroke));
        assert_eq!(frame.corner_radius, CornerRadius::same(RADIUS_BUTTON));
        assert_eq!(
            frame.inner_margin,
            Margin::symmetric(SPACING_MD as i8, SPACING_SM as i8)
        );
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
    fn nav_item_icon_colors_highlight_selection() {
        for t in [dark(), light()] {
            assert_eq!(nav_item_icon_colors(t, true), (t.accent, t.text));
            assert_eq!(
                nav_item_icon_colors(t, false),
                (t.text_secondary, t.text_secondary)
            );
        }
    }

    #[test]
    fn nav_item_icon_layout_uses_tokens() {
        let rect =
            egui::Rect::from_min_size(egui::pos2(10.0, 20.0), egui::vec2(200.0, NAV_ITEM_HEIGHT));
        let layout = nav_item_icon_layout(rect);
        assert_eq!(layout.icon.size(), egui::vec2(NAV_ICON_SIZE, NAV_ICON_SIZE));
        assert_eq!(layout.icon.left(), rect.left() + SPACING_MD);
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
                if r.fill == t.accent && (r.rect.width() - NAV_ACCENT_BAR_WIDTH).abs() < 0.01)
        });
        assert!(bar, "选中态应有强调色左侧条");
        let bg = selected
            .iter()
            .any(|shape| matches!(shape, egui::Shape::Rect(r) if r.fill == t.accent_surface(0.20)));
        assert!(bg, "选中态背景应为强调色淡面");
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
}
