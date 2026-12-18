use egui::{self, RichText};

use crate::dashboard::ProbeStatus;
use crate::notifications::{Notification, NotifyLevel};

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
pub fn status_color(status: &ProbeStatus) -> egui::Color32 {
    match status {
        ProbeStatus::Ok(_) => egui::Color32::from_rgb(88, 184, 120),
        ProbeStatus::Unavailable(_) => egui::Color32::from_rgb(220, 170, 60),
        ProbeStatus::Error(_) => egui::Color32::from_rgb(220, 90, 90),
    }
}

pub fn notify_color(level: NotifyLevel) -> egui::Color32 {
    match level {
        NotifyLevel::Info => egui::Color32::from_rgb(120, 170, 220),
        NotifyLevel::Success => egui::Color32::from_rgb(88, 184, 120),
        NotifyLevel::Warn => egui::Color32::from_rgb(220, 170, 60),
        NotifyLevel::Error => egui::Color32::from_rgb(220, 90, 90),
    }
}

/// 渲染一个状态标签。
pub fn status_badge(ui: &mut egui::Ui, status: &ProbeStatus) {
    let color = status_color(status);
    let text = format!("● {}", status.label());
    ui.colored_label(color, RichText::new(text).strong());
}

/// 渲染键值表格（统一表格组件）。
pub fn key_value_table(ui: &mut egui::Ui, id: &str, rows: &[(&str, &str)]) {
    egui::Grid::new(id)
        .num_columns(2)
        .striped(true)
        .spacing([16.0, 8.0])
        .show(ui, |ui| {
            for (k, v) in rows {
                ui.label(RichText::new(*k).strong());
                ui.label(*v);
                ui.end_row();
            }
        });
}

/// 渲染探测结果表格。
pub fn probe_table(ui: &mut egui::Ui, rows: &[(&str, &ProbeStatus)]) {
    egui::Grid::new("dashboard-probe-table")
        .num_columns(3)
        .striped(true)
        .spacing([16.0, 8.0])
        .show(ui, |ui| {
            ui.label(RichText::new("项目").strong());
            ui.label(RichText::new("状态").strong());
            ui.label(RichText::new("详情").strong());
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
    ui.label(&progress.label);
    let bar = match progress.fraction {
        Some(f) => egui::ProgressBar::new(f).show_percentage(),
        None => egui::ProgressBar::new(0.0).animate(true),
    };
    ui.add(bar);
}

/// 渲染通知列表（最新在后，UI 可倒序显示）。
pub fn notifications_panel<'a>(ui: &mut egui::Ui, items: impl Iterator<Item = &'a Notification>) {
    let mut any = false;
    for n in items {
        any = true;
        let color = notify_color(n.level);
        ui.horizontal(|ui| {
            ui.colored_label(color, RichText::new(n.level.label()).strong());
            ui.label(&n.message);
        });
    }
    if !any {
        ui.label(RichText::new("暂无通知").weak());
    }
}

/// 渲染状态栏。
pub fn status_bar(ui: &mut egui::Ui, state: &StatusBarState) {
    ui.horizontal(|ui| {
        ui.label(&state.left);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(&state.right).weak());
        });
    });
}

/// 渲染模态确认框；返回 Some(true)=确认，Some(false)=取消，None=未操作。
pub fn confirm_dialog(ctx: &egui::Context, dialog: &mut ConfirmDialog) -> Option<bool> {
    if !dialog.open {
        return None;
    }
    let mut result = None;
    let mut open = true;
    egui::Window::new(&dialog.title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .show(ctx, |ui| {
            ui.label(&dialog.message);
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let confirm = if dialog.danger {
                    egui::Button::new(
                        RichText::new(&dialog.confirm_text).color(egui::Color32::WHITE),
                    )
                    .fill(egui::Color32::from_rgb(180, 60, 60))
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
    ui.horizontal(|ui| {
        ui.label(label);
        let edit = egui::TextEdit::singleline(value)
            .hint_text(hint)
            .password(password);
        ui.add(edit);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
