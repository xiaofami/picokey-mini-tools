use egui::{self, RichText};

use crate::dashboard::{self, DashboardSnapshot, OverviewSummary, ProbeSource};
use crate::icons::{self, IconKind};
use crate::notifications::{NotificationRing, NotifyLevel};
use crate::state::SystemClock;
use crate::theme::{
    self, LayoutBreakpoints, ThemeMode, FONT_BODY, FONT_CAPTION, FONT_SECTION, SPACING_MD,
    SPACING_SM, SPACING_XS,
};
use crate::widgets::{self, BadgeTone, ConfirmDialog, StatusBarState};
use crate::workspaces::{self, BackendProbeSource, WorkspaceDeps, Workspaces};

/// 工作区路由。顺序即路由索引（[`Workspace::ALL`]），必须保持稳定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Workspace {
    #[default]
    Dashboard,
    DeviceInfo,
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
    /// 全部工作区（10 项，顺序稳定，与 `index/from_index` 一一对应）。
    pub const ALL: [Workspace; 10] = [
        Workspace::Dashboard,
        Workspace::DeviceInfo,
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
            Workspace::DeviceInfo => "设备信息",
            Workspace::PinConfigReset => "安全与配置",
            Workspace::Passkey => "Passkey",
            Workspace::Oath => "OATH / TOTP / HOTP",
            Workspace::PhyLed => "EF_PHY / LED",
            Workspace::BackupRestoreFlash => "备份 / 恢复 / 刷固件",
            Workspace::OfflineAudit => "离线工具 / 安全审计",
            Workspace::Logs => "操作日志",
            Workspace::HelpAbout => "帮助 / 关于",
        }
    }

    /// 导航图标（egui 默认字体可渲染的符号）。
    pub fn icon(self) -> &'static str {
        match self {
            Workspace::Dashboard => "▦",
            Workspace::DeviceInfo => "🔌",
            Workspace::PinConfigReset => "🔒",
            Workspace::Passkey => "🔑",
            Workspace::Oath => "⏱",
            Workspace::PhyLed => "💡",
            Workspace::BackupRestoreFlash => "💾",
            Workspace::OfflineAudit => "🛠",
            Workspace::Logs => "📜",
            Workspace::HelpAbout => "❓",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Workspace::Dashboard => "查看设备、PCSC、工具、审计后端与 OATH 摘要。",
            Workspace::DeviceInfo => {
                "只读展示 picokey info 的全部字段（固件、策略、能力、选项与算法）。"
            }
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

    /// 该页所属的导航分组标题（用于面包屑）。
    pub fn group_title(self) -> &'static str {
        NAV_GROUPS
            .iter()
            .find(|group| group.items.contains(&self))
            .map(|group| group.title)
            .unwrap_or("概览")
    }
}

/// 工作区对应的矢量图标：侧栏导航、顶栏面包屑与快捷操作共用同一映射。
pub fn workspace_icon(workspace: Workspace) -> IconKind {
    match workspace {
        Workspace::Dashboard => IconKind::Dashboard,
        Workspace::DeviceInfo => IconKind::Device,
        Workspace::PinConfigReset => IconKind::Shield,
        Workspace::Passkey => IconKind::Passkey,
        Workspace::Oath => IconKind::Oath,
        Workspace::PhyLed => IconKind::Led,
        Workspace::BackupRestoreFlash => IconKind::Backup,
        Workspace::OfflineAudit => IconKind::Offline,
        Workspace::Logs => IconKind::Log,
        Workspace::HelpAbout => IconKind::Help,
    }
}

/// 侧栏导航分组（纯数据，便于测试不变量）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavGroup {
    pub title: &'static str,
    pub items: &'static [Workspace],
}

/// 全部分组：并集等于 [`Workspace::ALL`]，每组非空且无重复。
pub const NAV_GROUPS: [NavGroup; 6] = [
    NavGroup {
        title: "概览",
        items: &[Workspace::Dashboard],
    },
    NavGroup {
        title: "设备",
        items: &[Workspace::DeviceInfo, Workspace::PinConfigReset],
    },
    NavGroup {
        title: "凭据",
        items: &[Workspace::Passkey, Workspace::Oath],
    },
    NavGroup {
        title: "硬件与备份",
        items: &[Workspace::PhyLed, Workspace::BackupRestoreFlash],
    },
    NavGroup {
        title: "工具",
        items: &[Workspace::OfflineAudit, Workspace::Logs],
    },
    NavGroup {
        title: "帮助",
        items: &[Workspace::HelpAbout],
    },
];

/// 图标 + 文本的自绘按钮：整块可点，配色复用当前主题的控件视觉，悬停显示提示。
fn icon_text_button(
    ui: &mut egui::Ui,
    kind: IconKind,
    text: &str,
    tooltip: &str,
) -> egui::Response {
    // 按钮内图标边长与最小高度（与主题的交互尺寸一致）。
    const ICON_SIZE: f32 = 16.0;
    const MIN_HEIGHT: f32 = 28.0;

    // 先用占位色排版取得尺寸，真正颜色在拿到响应状态后再回填。
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(FONT_BODY),
        egui::Color32::PLACEHOLDER,
    );
    let padding = egui::vec2(SPACING_SM + 2.0, SPACING_XS + 2.0);
    let size = egui::vec2(
        padding.x * 2.0 + ICON_SIZE + SPACING_XS + galley.size().x,
        (padding.y * 2.0 + galley.size().y).max(MIN_HEIGHT),
    );
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let visuals = ui.style().interact(&response);
    ui.painter().rect(
        rect,
        visuals.corner_radius,
        visuals.weak_bg_fill,
        visuals.bg_stroke,
        egui::StrokeKind::Inside,
    );
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + padding.x + ICON_SIZE / 2.0, rect.center().y),
        egui::vec2(ICON_SIZE, ICON_SIZE),
    );
    icons::paint_icon(ui.painter(), icon_rect, kind, visuals.fg_stroke.color);
    ui.painter().galley(
        egui::pos2(
            icon_rect.right() + SPACING_XS,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        visuals.fg_stroke.color,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tooltip)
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
    /// 默认入口：接线真实硬件后端（每个后端独立尝试，失败时逐项回退到 fake）。
    pub fn new(cc: &eframe::CreationContext<'_>, probe: Box<dyn ProbeSource>) -> Self {
        Self::with_deps(cc, probe, WorkspaceDeps::hardware())
    }

    /// 注入后端依赖的构造器（测试/演示可传 [`WorkspaceDeps::demo`]）。
    pub fn with_deps(
        cc: &eframe::CreationContext<'_>,
        probe: Box<dyn ProbeSource>,
        deps: WorkspaceDeps,
    ) -> Self {
        theme::apply_cjk_font(&cc.egui_ctx);
        theme::apply_theme(&cc.egui_ctx, ThemeMode::default());
        let mut state = AppState {
            dashboard: probe.probe(),
            ..AppState::default()
        };
        state.push_log(NotifyLevel::Info, "PicoKey GUI 启动".to_owned());
        // 后端接线结果写入内存日志（只有名称与中文状态，不含任何 secret）。
        for backend in &deps.backends {
            let level = if backend.real {
                NotifyLevel::Success
            } else {
                NotifyLevel::Warn
            };
            state.push_log(level, format!("后端 {}：{}", backend.name, backend.detail));
        }
        state.notifications.push(
            NotifyLevel::Info,
            "欢迎使用 PicoKey GUI。按 r 刷新当前页，按 t 切换主题，按 q 退出。",
        );
        Self {
            state,
            workspaces: Workspaces::default(),
            deps,
            probe,
        }
    }

    /// 默认探测源 + 硬件后端：仪表盘直接反映启动时的真实接线结果。
    pub fn with_default_probe(cc: &eframe::CreationContext<'_>) -> Self {
        let deps = WorkspaceDeps::hardware();
        let probe = Box::new(BackendProbeSource::from_deps(&deps));
        Self::with_deps(cc, probe, deps)
    }

    /// 演示模式入口（`--demo`）：强制全部使用内存 fake，不访问真实设备；
    /// 仪表盘显示各后端的演示/回退状态，而不是写死的“不可用”。
    pub fn with_demo_probe(cc: &eframe::CreationContext<'_>) -> Self {
        let deps = WorkspaceDeps::demo();
        let probe = Box::new(BackendProbeSource::from_deps(&deps));
        Self::with_deps(cc, probe, deps)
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
            self.refresh_current();
        }
        if toggle_theme {
            self.toggle_theme(ctx);
        }
        if quit {
            self.state.confirm_exit = Some(ConfirmDialog::new(
                "退出 PicoKey GUI",
                "确定要退出吗？未保存的界面状态不会保留。",
            ));
        }
    }

    /// 切换深浅主题并立即应用（快捷键 `t` 与顶栏按钮共用）。
    fn toggle_theme(&mut self, ctx: &egui::Context) {
        self.state.toggle_theme();
        theme::apply_theme(ctx, self.state.theme);
    }

    /// 刷新当前页：仪表盘刷新探测、设备信息页重新读取设备；
    /// 其余页面各自有页内刷新按钮，全局快捷键不做隐式设备访问。
    fn refresh_current(&mut self) {
        match self.state.active {
            Workspace::Dashboard => self.state.refresh_dashboard(self.probe.as_ref()),
            Workspace::DeviceInfo => {
                self.workspaces.device_info.load(self.deps.device.as_mut());
                self.state.status.left = "设备信息已刷新".to_owned();
                self.state
                    .push_log(NotifyLevel::Info, "刷新设备信息".to_owned());
            }
            _ => {
                self.state.status.left =
                    format!("{}：请使用页内刷新按钮", self.state.active.label());
            }
        }
    }

    /// 已连接的真实后端数与后端总数。
    fn backend_counts(&self) -> (usize, usize) {
        let total = self.deps.backends.len();
        let real = self
            .deps
            .backends
            .iter()
            .filter(|backend| backend.real)
            .count();
        (real, total)
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let width = theme::sidebar_width(ui.ctx().viewport_rect().width(), self.state.breakpoints);
        let ctx = ui.ctx().clone();
        egui::Panel::left("workspace-nav")
            .resizable(false)
            .exact_size(width)
            .show(ui, |ui| {
                let tokens = widgets::current_tokens(ui);
                ui.add_space(SPACING_SM);
                ui.horizontal(|ui| {
                    icons::icon(ui, IconKind::Passkey, 20.0, tokens.accent);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("PicoKey GUI")
                                .size(FONT_SECTION)
                                .strong()
                                .color(tokens.text),
                        );
                        ui.label(
                            RichText::new("原生 Rust 管理工具")
                                .size(FONT_CAPTION)
                                .color(tokens.text_secondary),
                        );
                    });
                });
                let (real, total) = self.backend_counts();
                if self.deps.demo {
                    widgets::badge(ui, "演示后端：不连接真实设备", BadgeTone::Warning);
                } else {
                    let tone = if real == total {
                        BadgeTone::Success
                    } else if real == 0 {
                        BadgeTone::Neutral
                    } else {
                        BadgeTone::Warning
                    };
                    widgets::badge(ui, &format!("硬件后端：{real} / {total} 项已连接"), tone);
                }
                ui.separator();

                // 分组导航：组标题小字，组内整行可点。
                for group in NAV_GROUPS {
                    ui.add_space(SPACING_MD);
                    ui.label(
                        RichText::new(group.title)
                            .size(FONT_CAPTION)
                            .strong()
                            .color(tokens.text_secondary),
                    );
                    ui.add_space(SPACING_XS);
                    for workspace in group.items {
                        let selected = self.state.active == *workspace;
                        if widgets::nav_item_icon(
                            ui,
                            workspace_icon(*workspace),
                            workspace.label(),
                            selected,
                        )
                        .clicked()
                        {
                            self.state.navigate(*workspace);
                        }
                    }
                }

                ui.add_space(SPACING_MD);
                ui.separator();
                ui.label(
                    RichText::new("快捷键")
                        .size(FONT_CAPTION)
                        .strong()
                        .color(tokens.text),
                );
                for hint in ["r：刷新当前页", "t：切换主题", "q：退出"] {
                    ui.label(
                        RichText::new(hint)
                            .size(FONT_CAPTION)
                            .color(tokens.text_secondary),
                    );
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(SPACING_SM);
                    let mode_label = format!("主题：{}（t）", self.state.theme.label());
                    if ui.button(mode_label).clicked() {
                        self.toggle_theme(&ctx);
                    }
                    ui.label(
                        RichText::new("敏感值不写入日志")
                            .size(FONT_CAPTION)
                            .color(tokens.text_secondary),
                    );
                });
            });
    }

    /// 顶栏：面包屑（分组 › 页面名）+ 右侧全局动作（刷新当前页、主题切换）。
    fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("top-bar").show(ui, |ui| {
            let tokens = widgets::current_tokens(ui);
            ui.add_space(SPACING_XS);
            ui.horizontal(|ui| {
                // 面包屑左侧的当前页图标。
                icons::icon(ui, workspace_icon(self.state.active), 16.0, tokens.accent);
                ui.label(
                    RichText::new(self.state.active.group_title())
                        .size(FONT_CAPTION)
                        .color(tokens.text_secondary),
                );
                ui.label(
                    RichText::new("›")
                        .size(FONT_CAPTION)
                        .color(tokens.text_secondary),
                );
                ui.label(
                    RichText::new(self.state.active.label())
                        .size(FONT_BODY)
                        .strong()
                        .color(tokens.text),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // 图标表示“切换后”的目标主题。
                    let (theme_icon, theme_tip) = match self.state.theme {
                        ThemeMode::Dark => (IconKind::Sun, "切换到浅色主题（t）"),
                        ThemeMode::Light => (IconKind::Moon, "切换到深色主题（t）"),
                    };
                    if icon_text_button(ui, theme_icon, "主题", theme_tip).clicked() {
                        self.toggle_theme(&ctx);
                    }
                    if icon_text_button(ui, IconKind::Refresh, "刷新", "刷新当前页（r）").clicked()
                    {
                        self.refresh_current();
                    }
                });
            });
            ui.add_space(SPACING_XS);
        });
    }

    /// 底部状态栏：最近状态 + 后端连接数徽章 + 版本。
    fn render_status_bar(&self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status-bar").show(ui, |ui| {
            let tokens = widgets::current_tokens(ui);
            ui.add_space(SPACING_XS);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(&self.state.status.left)
                        .size(FONT_CAPTION)
                        .color(tokens.text),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(FONT_CAPTION)
                            .color(tokens.text_secondary),
                    );
                    let (real, total) = self.backend_counts();
                    let tone = if total > 0 && real == total {
                        BadgeTone::Success
                    } else if real == 0 {
                        BadgeTone::Neutral
                    } else {
                        BadgeTone::Warning
                    };
                    widgets::badge_dot(ui, &format!("后端 {real} / {total}"), tone);
                    if !self.state.status.right.is_empty() {
                        ui.label(
                            RichText::new(&self.state.status.right)
                                .size(FONT_CAPTION)
                                .color(tokens.text_secondary),
                        );
                    }
                });
            });
            ui.add_space(SPACING_XS);
        });
    }

    fn render_workspace(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            // 长页面（设备信息、OATH、离线工具等）必须可滚动。
            egui::ScrollArea::vertical()
                .id_salt("workspace-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // 设备信息页自带页头，避免重复标题。
                    if self.state.active != Workspace::DeviceInfo {
                        widgets::page_header(
                            ui,
                            self.state.active.label(),
                            self.state.active.description(),
                        );
                    }

                    match self.state.active {
                        Workspace::Dashboard => self.render_dashboard(ui),
                        Workspace::DeviceInfo => workspaces::device_info::ui(
                            &mut self.workspaces.device_info,
                            self.deps.device.as_mut(),
                            ui,
                        ),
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
                        Workspace::PhyLed => workspaces::phy::ui(
                            &mut self.workspaces.phy,
                            self.deps.phy.as_mut(),
                            ui,
                        ),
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
        });
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if icon_text_button(ui, IconKind::Refresh, "刷新", "重新探测仪表盘（r）").clicked()
            {
                self.state.refresh_dashboard(self.probe.as_ref());
            }
            ui.label(RichText::new("探测失败会隔离显示，不影响其他项目。").weak());
        });
        ui.add_space(SPACING_MD);

        // 指标卡：设备连接 / PIN 状态 / OATH 账户 / resident 凭据。
        let summary = self.overview_summary();
        let cards = dashboard::overview_cards(&self.state.dashboard, &summary);
        ui.horizontal_wrapped(|ui| {
            for card in &cards {
                widgets::metric_card_icon(
                    ui,
                    card.icon,
                    &card.title,
                    &card.value,
                    &card.hint,
                    card.tone,
                );
            }
        });

        ui.add_space(SPACING_MD);
        widgets::section_header_icon(ui, IconKind::ChevronRight, "快捷操作", "跳转到常用页面");
        ui.add_space(SPACING_SM);
        ui.horizontal_wrapped(|ui| {
            for workspace in [
                Workspace::DeviceInfo,
                Workspace::PinConfigReset,
                Workspace::Passkey,
                Workspace::Oath,
                Workspace::BackupRestoreFlash,
            ] {
                if icon_text_button(
                    ui,
                    workspace_icon(workspace),
                    workspace.label(),
                    workspace.description(),
                )
                .clicked()
                {
                    self.state.navigate(workspace);
                }
            }
        });

        ui.add_space(SPACING_MD);
        widgets::section_header_icon(
            ui,
            IconKind::Search,
            "后端探测",
            "失败会隔离显示，不影响其他项目",
        );
        ui.add_space(SPACING_SM);
        let rows = self.state.dashboard.rows();
        widgets::probe_table(ui, &rows);

        ui.add_space(SPACING_MD);
        widgets::section_header_icon(ui, IconKind::Usb, "设备后端", "启动时接线结果");
        ui.add_space(SPACING_SM);
        let backends = self.deps.backend_rows();
        let backend_rows: Vec<(&str, &crate::dashboard::ProbeStatus)> = backends
            .iter()
            .map(|(name, status)| (*name, status))
            .collect();
        widgets::probe_table(ui, &backend_rows);

        ui.add_space(SPACING_MD);
        widgets::section_header_icon(
            ui,
            IconKind::Log,
            "最近操作",
            "本次会话内存通知（最新在后）",
        );
        ui.add_space(SPACING_SM);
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

    /// 从各工作区收集只读摘要（不触发任何设备访问）。
    fn overview_summary(&self) -> OverviewSummary {
        let ctap = &self.workspaces.ctap;
        let oath = &self.workspaces.oath;
        OverviewSummary {
            pin_set: ctap.info.as_ref().map(|info| info.pin_set()),
            pin_retries: ctap.retries.map(|retries| retries.retries),
            // 空列表无法区分“未加载”和“确实为 0”：用占位而不是误报 0。
            oath_accounts: (!oath.credentials.is_empty()).then_some(oath.credentials.len()),
            resident_credentials: ctap
                .metadata
                .and_then(|metadata| metadata.existing_count)
                .map(|count| count as usize)
                .or_else(|| (!ctap.resident.is_empty()).then_some(ctap.resident.len())),
        }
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
        self.render_top_bar(ui);
        self.render_status_bar(ui);
        self.render_workspace(ui);
        self.handle_exit_dialog(&ctx);
    }
}

/// 构建 NativeOptions（窗口标题/最小尺寸/图标/渲染后端）。
pub fn native_options() -> eframe::NativeOptions {
    let viewport = egui::ViewportBuilder::default()
        .with_title("PicoKey GUI")
        .with_inner_size([1200.0, 760.0])
        .with_min_inner_size([960.0, 640.0])
        .with_icon(app_icon());
    eframe::NativeOptions {
        viewport,
        // 显式使用 glow（OpenGL）后端：部分本机 Vulkan 驱动（如 musa libVK_MT.so）
        // 在创建 surface 时会崩溃，而 wgpu 是 eframe 的默认后端。
        renderer: eframe::Renderer::Glow,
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
            // 由 [`demo_requested`] 处理：强制演示模式，但仍启动 GUI。
            "--demo" => {}
            _ => {}
        }
    }
    None
}

/// 是否请求演示模式（`--demo`）：强制使用内存 fake，不访问真实设备。
pub fn demo_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().skip(1).any(|arg| arg.as_ref() == "--demo")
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
    println!("      --demo       强制演示模式：只用内存 fake，不连接真实设备");
    println!();
    println!("默认启动会尝试连接真实 FIDO HID / PC/SC 设备；");
    println!("未检测到的后端会在仪表盘显示中文原因并回退到演示数据。");
    println!("无硬件支持的构建（--no-default-features）始终以演示模式运行。");
    println!();
    println!("快捷键:");
    println!("  r    刷新当前页");
    println!("  t    切换深浅主题");
    println!("  q    退出");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_labels_are_unique_and_complete() {
        let labels: Vec<_> = Workspace::ALL.iter().map(|w| w.label()).collect();
        assert_eq!(labels.len(), 10);
        let mut uniq = labels.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), labels.len());
        // 旧的“PIN / 配置 / 重置”已更名为“安全与配置”。
        assert!(labels.contains(&"安全与配置"));
        assert!(labels.contains(&"设备信息"));
    }

    #[test]
    fn nav_groups_cover_all_workspaces_exactly_once() {
        let mut seen: Vec<Workspace> = Vec::new();
        for group in NAV_GROUPS {
            assert!(!group.title.is_empty(), "分组标题不能为空");
            assert!(!group.items.is_empty(), "分组 {} 不能为空", group.title);
            for workspace in group.items {
                assert!(
                    !seen.contains(workspace),
                    "{workspace:?} 重复出现在多个分组"
                );
                seen.push(*workspace);
            }
        }
        assert_eq!(seen.len(), Workspace::ALL.len());
        for workspace in Workspace::ALL {
            assert!(seen.contains(&workspace), "{workspace:?} 不在任何分组中");
        }
    }

    #[test]
    fn workspace_group_title_resolves_to_containing_group() {
        for workspace in Workspace::ALL {
            let title = workspace.group_title();
            let group = NAV_GROUPS
                .iter()
                .find(|group| group.title == title)
                .unwrap_or_else(|| panic!("{workspace:?} 的分组标题 {title} 不存在"));
            assert!(group.items.contains(&workspace));
        }
        assert_eq!(Workspace::Dashboard.group_title(), "概览");
        assert_eq!(Workspace::DeviceInfo.group_title(), "设备");
        assert_eq!(Workspace::PinConfigReset.group_title(), "设备");
        assert_eq!(Workspace::Oath.group_title(), "凭据");
        assert_eq!(Workspace::HelpAbout.group_title(), "帮助");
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
    fn workspace_icons_map_every_workspace() {
        let expected = [
            (Workspace::Dashboard, IconKind::Dashboard),
            (Workspace::DeviceInfo, IconKind::Device),
            (Workspace::PinConfigReset, IconKind::Shield),
            (Workspace::Passkey, IconKind::Passkey),
            (Workspace::Oath, IconKind::Oath),
            (Workspace::PhyLed, IconKind::Led),
            (Workspace::BackupRestoreFlash, IconKind::Backup),
            (Workspace::OfflineAudit, IconKind::Offline),
            (Workspace::Logs, IconKind::Log),
            (Workspace::HelpAbout, IconKind::Help),
        ];
        for (workspace, kind) in expected {
            assert_eq!(workspace_icon(workspace), kind, "{workspace:?}");
        }
        // 10 个工作区各有不同图标，侧栏不会出现重复。
        let unique: std::collections::HashSet<IconKind> =
            Workspace::ALL.iter().map(|w| workspace_icon(*w)).collect();
        assert_eq!(unique.len(), Workspace::ALL.len());
    }

    #[test]
    fn icon_text_button_renders_icon_and_label() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            icon_text_button(ui, IconKind::Refresh, "刷新", "提示");
        });
        // epaint 的 Drop 断言要求处理纹理增量。
        output.textures_delta.clear();
        assert!(!output.shapes.is_empty(), "按钮应绘制背景、图标与文字");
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

    /// 测试用应用：演示后端 + 空探测源，不访问真实设备。
    fn test_app() -> PicoKeyApp {
        PicoKeyApp {
            state: AppState::default(),
            workspaces: Workspaces::default(),
            deps: WorkspaceDeps::demo(),
            probe: Box::new(crate::dashboard::NoopProbeSource),
        }
    }

    #[test]
    fn refresh_current_routes_by_active_workspace() {
        let mut app = test_app();
        app.state.active = Workspace::DeviceInfo;
        app.refresh_current();
        assert!(app.workspaces.device_info.loaded);
        assert!(app.state.status.left.contains("设备信息"));

        // 其它页面不做隐式设备访问，只提示使用页内按钮。
        app.state.active = Workspace::Logs;
        app.refresh_current();
        assert!(app.state.status.left.contains("页内刷新"));
    }

    #[test]
    fn all_workspaces_render_headless_without_panic() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let mut app = test_app();
        for workspace in Workspace::ALL {
            app.state.active = workspace;
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                app.render_top_bar(ui);
                app.render_sidebar(ui);
                app.render_status_bar(ui);
                app.render_workspace(ui);
            });
            // epaint 的 Drop 断言要求处理纹理增量。
            output.textures_delta.clear();
        }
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
    fn cli_demo_flag_keeps_gui_running() {
        // --demo 不退出，只切换后端模式。
        assert_eq!(handle_cli_args(["picokey-gui", "--demo"]), None);
        assert!(demo_requested(["picokey-gui", "--demo"]));
        assert!(!demo_requested(["picokey-gui"]));
        assert!(!demo_requested(["picokey-gui", "--help"]));
        assert!(!demo_requested(Vec::<String>::new()));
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

    #[test]
    fn native_options_use_glow_renderer() {
        // 本机 Vulkan 驱动在 create_surface 时会崩溃，必须固定走 glow（OpenGL）。
        let opts = native_options();
        assert_eq!(opts.renderer, eframe::Renderer::Glow);
    }
}
