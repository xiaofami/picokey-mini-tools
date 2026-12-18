use egui::{self, RichText};

use crate::dashboard::{DashboardSnapshot, NoopProbeSource, ProbeSource};
use crate::notifications::{NotificationRing, NotifyLevel};
use crate::state::SystemClock;
use crate::theme::{self, LayoutBreakpoints, ThemeMode};
use crate::widgets::{self, ConfirmDialog, StatusBarState};
use crate::workspaces::{self, WorkspaceDeps, Workspaces};

/// 工作区路由。后续 T5 在对应分支接入真实页面。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Workspace {
    #[default]
    Dashboard,
    PinConfigReset,
    Passkey,
    Oath,
    PhyLed,
    BackupRestoreFlash,
    OfflineAudit,
    Logs,
    HelpAbout,
}

impl Workspace {
    pub const ALL: [Workspace; 9] = [
        Workspace::Dashboard,
        Workspace::PinConfigReset,
        Workspace::Passkey,
        Workspace::Oath,
        Workspace::PhyLed,
        Workspace::BackupRestoreFlash,
        Workspace::OfflineAudit,
        Workspace::Logs,
        Workspace::HelpAbout,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Workspace::Dashboard => "仪表盘",
            Workspace::PinConfigReset => "PIN / 配置 / 重置",
            Workspace::Passkey => "Passkey",
            Workspace::Oath => "OATH / TOTP / HOTP",
            Workspace::PhyLed => "EF_PHY / LED",
            Workspace::BackupRestoreFlash => "备份 / 恢复 / 刷固件",
            Workspace::OfflineAudit => "离线工具 / 安全审计",
            Workspace::Logs => "操作日志",
            Workspace::HelpAbout => "帮助 / 关于",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Workspace::Dashboard => "查看设备、PCSC、工具、审计后端与 OATH 摘要。",
            Workspace::PinConfigReset => "设置/修改 PIN、查看配置、重置设备（需强确认）。",
            Workspace::Passkey => "管理 resident passkey：列表、搜索与删除。",
            Workspace::Oath => "管理 OATH/TOTP/HOTP 账户、验证码与 access code。",
            Workspace::PhyLed => "读取/写入 EF_PHY、LED 预设与 BOOTSEL。",
            Workspace::BackupRestoreFlash => "BOOTSEL 备份、恢复与刷固件向导。",
            Workspace::OfflineAudit => "离线结构查看、提取、迁移与 PIN 审计。",
            Workspace::Logs => "查看本次会话内存日志（不落盘、不记录敏感值）。",
            Workspace::HelpAbout => "查看快捷键、版本与安全说明。",
        }
    }

    /// 用于快捷键/路由索引（稳定顺序）。
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|w| *w == self).unwrap_or(0)
    }

    pub fn from_index(index: usize) -> Self {
        Self::ALL
            .get(index)
            .copied()
            .unwrap_or(Workspace::Dashboard)
    }
}

/// 应用状态（可测试）。
pub struct AppState {
    pub active: Workspace,
    pub theme: ThemeMode,
    pub dashboard: DashboardSnapshot,
    pub notifications: NotificationRing,
    pub logs: NotificationRing,
    pub status: StatusBarState,
    pub breakpoints: LayoutBreakpoints,
    pub confirm_exit: Option<ConfirmDialog>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            active: Workspace::Dashboard,
            theme: ThemeMode::default(),
            dashboard: DashboardSnapshot::default(),
            notifications: NotificationRing::new(100),
            logs: NotificationRing::new(500),
            status: StatusBarState::default(),
            breakpoints: LayoutBreakpoints::default(),
            confirm_exit: None,
        }
    }
}

impl AppState {
    pub fn navigate(&mut self, to: Workspace) {
        if self.active != to {
            self.active = to;
            self.status.left = format!("已切换到：{}", to.label());
            // 日志只记录序号：工作区名称（如 OATH/TOTP）可能命中脱敏标记，写入日志会被整条脱敏。
            self.push_log(
                NotifyLevel::Info,
                format!("切换工作区：第 {} 项", to.index() + 1),
            );
        }
    }

    pub fn toggle_theme(&mut self) {
        self.theme = self.theme.toggle();
        self.status.left = format!("主题已切换为：{}", self.theme.label());
        self.push_log(
            NotifyLevel::Info,
            format!("切换主题：{}", self.theme.label()),
        );
    }

    pub fn refresh_dashboard(&mut self, source: &dyn ProbeSource) {
        self.dashboard = source.probe();
        self.status.left = "仪表盘已刷新".to_owned();
        self.push_log(NotifyLevel::Info, "刷新仪表盘探测结果".to_owned());
        self.notifications
            .push(NotifyLevel::Success, "仪表盘已刷新（各探测项已隔离）");
    }

    pub fn push_log(&mut self, level: NotifyLevel, message: impl Into<String>) {
        self.logs.push(level, message);
    }

    pub fn push_notification(&mut self, level: NotifyLevel, message: impl Into<String>) {
        let msg: String = message.into();
        self.logs.push(level, msg.clone());
        self.notifications.push(level, msg);
    }
}

/// eframe App。
pub struct PicoKeyApp {
    pub state: AppState,
    pub workspaces: Workspaces,
    pub deps: WorkspaceDeps,
    probe: Box<dyn ProbeSource>,
}

impl PicoKeyApp {
    pub fn new(cc: &eframe::CreationContext<'_>, probe: Box<dyn ProbeSource>) -> Self {
        theme::apply_cjk_font(&cc.egui_ctx);
        theme::apply_theme(&cc.egui_ctx, ThemeMode::default());
        let mut state = AppState {
            dashboard: probe.probe(),
            ..AppState::default()
        };
        state.push_log(NotifyLevel::Info, "PicoKey GUI 启动".to_owned());
        state.notifications.push(
            NotifyLevel::Info,
            "欢迎使用 PicoKey GUI。按 r 刷新仪表盘，按 q 退出。",
        );
        Self {
            state,
            workspaces: Workspaces::default(),
            deps: WorkspaceDeps::demo(),
            probe,
        }
    }

    pub fn with_default_probe(cc: &eframe::CreationContext<'_>) -> Self {
        Self::new(cc, Box::new(NoopProbeSource))
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.egui_wants_keyboard_input() {
            return;
        }
        let mut refresh = false;
        let mut quit = false;
        let mut toggle_theme = false;
        ctx.input(|i| {
            for event in &i.events {
                if let egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } = event
                {
                    if modifiers.ctrl || modifiers.alt || modifiers.command {
                        continue;
                    }
                    match key {
                        egui::Key::R => refresh = true,
                        egui::Key::Q => quit = true,
                        egui::Key::T => toggle_theme = true,
                        _ => {}
                    }
                }
            }
        });
        if refresh {
            self.state.refresh_dashboard(self.probe.as_ref());
        }
        if toggle_theme {
            self.state.toggle_theme();
            theme::apply_theme(ctx, self.state.theme);
        }
        if quit {
            self.state.confirm_exit = Some(ConfirmDialog::new(
                "退出 PicoKey GUI",
                "确定要退出吗？未保存的界面状态不会保留。",
            ));
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let width = theme::sidebar_width(ui.ctx().viewport_rect().width(), self.state.breakpoints);
        let ctx = ui.ctx().clone();
        egui::Panel::left("workspace-nav")
            .resizable(false)
            .exact_size(width)
            .show(ui, |ui| {
                ui.add_space(8.0);
                ui.heading(RichText::new("PicoKey GUI").strong());
                ui.label(RichText::new("原生 Rust 管理工具").weak());
                if self.deps.demo {
                    ui.colored_label(
                        egui::Color32::from_rgb(220, 170, 60),
                        "演示后端：不连接真实设备",
                    );
                }
                ui.separator();

                for ws in Workspace::ALL {
                    let selected = self.state.active == ws;
                    let text = if selected {
                        RichText::new(format!("▶ {}", ws.label())).strong()
                    } else {
                        RichText::new(ws.label())
                    };
                    if ui.selectable_label(selected, text).clicked() {
                        self.state.navigate(ws);
                    }
                }

                ui.separator();
                ui.label(RichText::new("快捷键").strong());
                ui.label("r：刷新仪表盘");
                ui.label("t：切换主题");
                ui.label("q：退出");

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(8.0);
                    let mode_label = format!("主题：{}", self.state.theme.label());
                    if ui.button(mode_label).clicked() {
                        self.state.toggle_theme();
                        theme::apply_theme(&ctx, self.state.theme);
                    }
                    ui.label(RichText::new("敏感值不写入日志").weak());
                });
            });
    }

    fn render_status_bar(&self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status-bar").show(ui, |ui| {
            ui.add_space(4.0);
            widgets::status_bar(ui, &self.state.status);
            ui.add_space(4.0);
        });
    }

    fn render_workspace(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading(self.state.active.label());
            ui.label(RichText::new(self.state.active.description()).weak());
            ui.separator();

            match self.state.active {
                Workspace::Dashboard => self.render_dashboard(ui),
                Workspace::PinConfigReset => workspaces::ctap::ui_pin_config(
                    &mut self.workspaces.ctap,
                    self.deps.device.as_mut(),
                    ui,
                ),
                Workspace::Passkey => workspaces::ctap::ui_passkey(
                    &mut self.workspaces.ctap,
                    self.deps.device.as_mut(),
                    ui,
                ),
                Workspace::Oath => workspaces::oath::ui(
                    &mut self.workspaces.oath,
                    &mut self.deps.oath,
                    &SystemClock,
                    ui,
                ),
                Workspace::PhyLed => {
                    workspaces::phy::ui(&mut self.workspaces.phy, self.deps.phy.as_mut(), ui)
                }
                Workspace::BackupRestoreFlash => workspaces::backup::ui(
                    &mut self.workspaces.backup,
                    &self.deps.picotool,
                    !self.deps.demo,
                    ui,
                ),
                Workspace::OfflineAudit => {
                    workspaces::offline::ui(&mut self.workspaces.offline, ui)
                }
                Workspace::Logs => workspaces::log::ui(&self.state.logs, ui),
                Workspace::HelpAbout => workspaces::help::ui(ui),
            }
        });
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("刷新（r）").clicked() {
                self.state.refresh_dashboard(self.probe.as_ref());
            }
            ui.label(RichText::new("探测失败会隔离显示，不影响其他项目。").weak());
        });
        ui.add_space(8.0);

        let rows = self.state.dashboard.rows();
        widgets::probe_table(ui, &rows);

        ui.add_space(12.0);
        ui.separator();
        ui.label(RichText::new("最近通知").strong());
        // 只显示最近几条
        let items: Vec<_> = self
            .state
            .notifications
            .items()
            .rev()
            .take(6)
            .cloned()
            .collect();
        widgets::notifications_panel(ui, items.iter().rev());
    }

    fn handle_exit_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.state.confirm_exit.as_mut() else {
            return;
        };
        match widgets::confirm_dialog(ctx, dialog) {
            Some(true) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(false) => {
                self.state.confirm_exit = None;
            }
            None => {}
        }
    }
}

impl eframe::App for PicoKeyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_shortcuts(&ctx);
        self.render_sidebar(ui);
        self.render_status_bar(ui);
        self.render_workspace(ui);
        self.handle_exit_dialog(&ctx);
    }
}

/// 构建 NativeOptions（窗口标题/最小尺寸/图标）。
pub fn native_options() -> eframe::NativeOptions {
    let viewport = egui::ViewportBuilder::default()
        .with_title("PicoKey GUI")
        .with_inner_size([1200.0, 760.0])
        .with_min_inner_size([960.0, 640.0])
        .with_icon(app_icon());
    eframe::NativeOptions {
        viewport,
        ..Default::default()
    }
}

/// 纯 Rust 生成的 64x64 窗口图标（圆形渐变底 + 钥匙孔），不依赖外部图片资源。
pub fn app_icon() -> egui::IconData {
    const SIZE: u32 = 64;
    const RADIUS: f32 = 30.0;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    let center = (SIZE as f32 - 1.0) / 2.0;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let (fx, fy) = (x as f32, y as f32);
            let dx = fx - center;
            let dy = fy - center;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > RADIUS {
                continue; // 圆外透明
            }
            let i = ((y * SIZE + x) * 4) as usize;
            // 边缘 1px 抗锯齿
            let alpha = ((RADIUS - dist) * 255.0).clamp(0.0, 255.0) as u8;
            // 对角渐变：深蓝 → 蓝绿
            let t = (fx + fy) / (2.0 * (SIZE - 1) as f32);
            let mut rgb = [
                (18.0 + 30.0 * t) as u8,
                (62.0 + 78.0 * t) as u8,
                (110.0 + 60.0 * t) as u8,
            ];
            // 钥匙孔：头部圆 + 向下变宽的柄
            let head = (dx * dx + (fy - 25.0) * (fy - 25.0)).sqrt() <= 7.5;
            let stem_half = 3.0 + (fy - 33.0) * 0.25;
            let stem = (33.0..=46.0).contains(&fy) && (fx - center).abs() <= stem_half;
            if head || stem {
                rgb = [235, 242, 250];
            }
            rgba[i] = rgb[0];
            rgba[i + 1] = rgb[1];
            rgba[i + 2] = rgb[2];
            rgba[i + 3] = alpha;
        }
    }

    egui::IconData {
        rgba,
        width: SIZE,
        height: SIZE,
    }
}

/// 解析简单 CLI 参数。返回 Some(退出码) 表示应直接退出，不启动 GUI。
pub fn handle_cli_args<I, S>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args.into_iter().skip(1) {
        match arg.as_ref() {
            "--help" | "-h" => {
                print_help();
                return Some(0);
            }
            "--version" | "-V" => {
                println!("picokey-gui {}", env!("CARGO_PKG_VERSION"));
                return Some(0);
            }
            _ => {}
        }
    }
    None
}

fn print_help() {
    println!("PicoKey GUI - 原生 Rust 桌面管理工具");
    println!();
    println!("用法:");
    println!("  picokey-gui [选项]");
    println!();
    println!("选项:");
    println!("  -h, --help       显示帮助（不启动 GUI）");
    println!("  -V, --version    显示版本（不启动 GUI）");
    println!();
    println!("快捷键:");
    println!("  r    刷新仪表盘");
    println!("  t    切换深浅主题");
    println!("  q    退出");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_labels_are_unique_and_complete() {
        let labels: Vec<_> = Workspace::ALL.iter().map(|w| w.label()).collect();
        assert_eq!(labels.len(), 9);
        let mut uniq = labels.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), labels.len());
    }

    #[test]
    fn workspace_index_roundtrip() {
        for (i, ws) in Workspace::ALL.iter().copied().enumerate() {
            assert_eq!(ws.index(), i);
            assert_eq!(Workspace::from_index(i), ws);
        }
        assert_eq!(Workspace::from_index(999), Workspace::Dashboard);
    }

    #[test]
    fn navigate_updates_state_and_log() {
        let mut state = AppState::default();
        state.navigate(Workspace::Oath);
        assert_eq!(state.active, Workspace::Oath);
        assert!(state.status.left.contains("OATH"));
        let last = state.logs.latest().unwrap();
        assert!(last.message.contains("切换工作区"));
        // 名称含 OTP 等敏感标记时日志必须脱敏，不能出现原文。
        assert!(!last.message.contains("TOTP"));
    }

    #[test]
    fn toggle_theme_updates_state() {
        let mut state = AppState::default();
        assert_eq!(state.theme, ThemeMode::Dark);
        state.toggle_theme();
        assert_eq!(state.theme, ThemeMode::Light);
        state.toggle_theme();
        assert_eq!(state.theme, ThemeMode::Dark);
    }

    #[test]
    fn refresh_dashboard_uses_probe() {
        let mut state = AppState::default();
        let snap = DashboardSnapshot {
            device: crate::dashboard::ProbeStatus::ok("PicoKey"),
            ..DashboardSnapshot::default()
        };
        let probe = crate::dashboard::StaticProbeSource::new(snap.clone());
        state.refresh_dashboard(&probe);
        assert_eq!(state.dashboard, snap);
        assert!(state.status.left.contains("刷新"));
    }

    #[test]
    fn cli_help_and_version_exit() {
        assert_eq!(handle_cli_args(["picokey-gui", "--help"]), Some(0));
        assert_eq!(handle_cli_args(["picokey-gui", "-h"]), Some(0));
        assert_eq!(handle_cli_args(["picokey-gui", "--version"]), Some(0));
        assert_eq!(handle_cli_args(["picokey-gui", "-V"]), Some(0));
    }

    #[test]
    fn cli_no_args_starts_gui() {
        assert_eq!(handle_cli_args(["picokey-gui"]), None);
        assert_eq!(handle_cli_args(Vec::<String>::new()), None);
    }

    #[test]
    fn app_icon_is_generated_rgba() {
        let icon = app_icon();
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), (64 * 64 * 4) as usize);
        let idx = |x: u32, y: u32| ((y * 64 + x) * 4) as usize;
        // 圆心不透明，圆角透明。
        assert_eq!(icon.rgba[idx(32, 32) + 3], 255);
        assert_eq!(icon.rgba[idx(0, 0) + 3], 0);
        // 钥匙孔为浅色，背景为深色。
        let hole = idx(32, 25);
        let bg = idx(16, 16);
        assert!(icon.rgba[hole] > 200);
        assert!(icon.rgba[bg] < 200);
    }

    #[test]
    fn native_options_include_icon() {
        let opts = native_options();
        assert!(opts.viewport.icon.is_some());
        assert_eq!(opts.viewport.inner_size, Some(egui::vec2(1200.0, 760.0)));
    }
}
