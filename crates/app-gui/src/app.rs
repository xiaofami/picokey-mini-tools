use egui::{self, RichText};

use crate::dashboard::{self, DashboardSnapshot, MetricCard, OverviewSummary, ProbeSource};
use crate::icons::{self, IconKind};
use crate::notifications::{Notification, NotificationRing, NotifyLevel};
use crate::state::SystemClock;
use crate::theme::{
    self, LayoutBreakpoints, ThemeMode, FONT_APP_TITLE, FONT_BODY, FONT_CAPTION, FONT_GROUP,
    FONT_LABEL, FONT_PAGE_TITLE, SPACING_2XL, SPACING_LG, SPACING_MD, SPACING_SM, SPACING_XL,
    SPACING_XS,
};
use crate::widgets::{self, BadgeTone, ConfirmDialog, StatusBarContent, StatusBarState};
use crate::workspaces::{self, BackendProbeSource, WorkspaceDeps, Workspaces};
use std::collections::VecDeque;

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

    /// 窄侧栏（180px）下的短标签：保证图标右侧的文字不换行、不溢出。
    pub fn short_label(self) -> &'static str {
        match self {
            Workspace::Dashboard => "仪表盘",
            Workspace::DeviceInfo => "设备信息",
            Workspace::PinConfigReset => "安全配置",
            Workspace::Passkey => "Passkey",
            Workspace::Oath => "OATH",
            Workspace::PhyLed => "LED",
            Workspace::BackupRestoreFlash => "备份",
            Workspace::OfflineAudit => "离线工具",
            Workspace::Logs => "操作日志",
            Workspace::HelpAbout => "帮助",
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

/// 后端计数徽章文字（状态栏三段、侧栏底部共用）。
pub fn backend_badge_text(real: usize, total: usize) -> String {
    format!("后端 {real} / {total}")
}

/// 后端连接状态色调：全部连接为成功、全未连接为中性、部分连接为警告。
pub fn backend_tone(real: usize, total: usize) -> BadgeTone {
    if total > 0 && real == total {
        BadgeTone::Success
    } else if real == 0 {
        BadgeTone::Neutral
    } else {
        BadgeTone::Warning
    }
}

/// 侧栏环境徽章（规格 8.1）：演示后端或硬件后端计数；紧凑模式用短文本。
pub fn environment_badge(
    real: usize,
    total: usize,
    demo: bool,
    compact: bool,
) -> (String, BadgeTone) {
    if demo {
        let text = if compact { "演示" } else { "演示后端" };
        (text.to_owned(), BadgeTone::Warning)
    } else {
        let text = if compact {
            format!("{real}/{total}")
        } else {
            format!("硬件后端 {real}/{total}")
        };
        (text, backend_tone(real, total))
    }
}

/// 侧栏响应式模式（按窗口宽度）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarMode {
    /// ≥1200：完整宽度（240，文字 + 图标）；
    /// 700–1200：仍是文字侧栏，宽度复用 [`theme::sidebar_width`]（800 时为 180）。
    Full,
    /// 紧凑侧栏：仅图标（hover 显示 tooltip）。保留给更窄的窗口，当前断点不产生。
    Compact,
    /// <700：隐藏侧栏，顶栏汉堡按钮临时展开覆盖层。
    Hidden,
}

/// 宽屏断点：达到后侧栏使用完整宽度 240。
pub const SIDEBAR_FULL_WIDTH: f32 = 1200.0;
/// 侧栏文字模式的最小宽度：低于此值隐藏（改用汉堡菜单）。
pub const SIDEBAR_MIN_WIDTH: f32 = 700.0;
/// 紧凑侧栏宽度（逻辑像素）。
pub const SIDEBAR_COMPACT_WIDTH_PX: f32 = 180.0;
/// 完整侧栏宽度（逻辑像素）。
pub const SIDEBAR_FULL_WIDTH_PX: f32 = 240.0;

/// 宽度 → 侧栏模式：≥700 显示文字侧栏，<700 隐藏。
pub fn sidebar_mode(available_width: f32) -> SidebarMode {
    if available_width >= SIDEBAR_MIN_WIDTH {
        SidebarMode::Full
    } else {
        SidebarMode::Hidden
    }
}

/// 侧栏实际宽度：文字侧栏复用 [`theme::sidebar_width`]（800 → 180，1400 → 240）。
pub fn sidebar_width_for(available_width: f32) -> f32 {
    match sidebar_mode(available_width) {
        SidebarMode::Full => theme::sidebar_width(available_width, LayoutBreakpoints::default()),
        SidebarMode::Compact => SIDEBAR_COMPACT_WIDTH_PX,
        SidebarMode::Hidden => 0.0,
    }
}

/// 文本的显示宽度（半角单位）：CJK 全角字符记 2，其余记 1。
pub fn text_width_units(text: &str) -> usize {
    text.chars().map(char_width_units).sum()
}

fn char_width_units(c: char) -> usize {
    if (c as u32) >= 0x2E80 {
        2
    } else {
        1
    }
}

/// 侧栏导航文字可用的半角单位数（按 13px 正文字号估算）。
pub fn nav_label_max_units(sidebar_width: f32) -> usize {
    let inner = sidebar_width - 2.0 * SPACING_MD;
    let text_width = inner - widgets::NAV_PADDING_X - widgets::NAV_ICON_SIZE - SPACING_SM;
    (text_width / (FONT_BODY / 2.0)).floor().max(0.0) as usize
}

/// 超出可用宽度时截断并补省略号（保证单行不换行）。
pub fn fit_nav_label(label: &str, max_units: usize) -> String {
    if max_units == 0 {
        return String::new();
    }
    if text_width_units(label) <= max_units {
        return label.to_owned();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in label.chars() {
        let width = char_width_units(c);
        // 预留 1 个半角单位给省略号。
        if used + width + 1 > max_units {
            break;
        }
        out.push(c);
        used += width;
    }
    out.push('…');
    out
}

/// 侧栏导航文字：窄侧栏用短标签，再按可用宽度截断。
pub fn nav_text(workspace: Workspace, sidebar_width: f32) -> String {
    let label = if sidebar_width < SIDEBAR_FULL_WIDTH_PX {
        workspace.short_label()
    } else {
        workspace.label()
    };
    fit_nav_label(label, nav_label_max_units(sidebar_width))
}

/// 内容区页面内边距（规格 3.2）：宽 24 / 中 16 / 窄 12。
pub fn page_padding(available_width: f32) -> f32 {
    match sidebar_mode(available_width) {
        SidebarMode::Full => SPACING_XL,
        SidebarMode::Compact => SPACING_LG,
        SidebarMode::Hidden => SPACING_MD,
    }
}

/// 侧栏 footer 的内容项（从上到下）。
///
/// 后端连接计数与快捷键提示只保留在底部状态栏，避免两处重复。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarFooterItem {
    /// 安全提示（敏感值不写入日志）。
    SecurityNote,
    /// 主题切换按钮。
    ThemeButton,
}

impl SidebarFooterItem {
    /// 高度估算（宁可偏大，避免 footer 覆盖导航）。
    pub fn height(self) -> f32 {
        match self {
            Self::SecurityNote => FONT_CAPTION * 2.0,
            Self::ThemeButton => widgets::BUTTON_HEIGHT,
        }
    }
}

/// footer 内容项：紧凑模式只保留主题按钮；完整模式保留安全提示 + 主题按钮。
pub fn sidebar_footer_items(compact: bool) -> &'static [SidebarFooterItem] {
    const FULL: &[SidebarFooterItem] = &[
        SidebarFooterItem::SecurityNote,
        SidebarFooterItem::ThemeButton,
    ];
    const COMPACT: &[SidebarFooterItem] = &[SidebarFooterItem::ThemeButton];
    if compact {
        COMPACT
    } else {
        FULL
    }
}

/// 侧栏底部固定区高度：底部留白 + 各项高度 + 项间距。
pub fn sidebar_footer_height(compact: bool) -> f32 {
    let items = sidebar_footer_items(compact);
    let mut height = SPACING_MD;
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            height += SPACING_XS;
        }
        height += item.height();
    }
    height
}

/// 导航滚动区高度：总高减去 footer 与间距（永不为负，不会覆盖 footer）。
pub fn nav_area_height(total_height: f32, footer_height: f32) -> f32 {
    (total_height - footer_height - SPACING_MD).max(0.0)
}

/// 导航滚动到最底部时最后一项的可见 y 范围 `(top, bottom)`；空间不足时为 `None`。
pub fn last_nav_item_range(total_height: f32, footer_height: f32) -> Option<(f32, f32)> {
    let nav_height = nav_area_height(total_height, footer_height);
    if nav_height < widgets::NAV_ITEM_HEIGHT {
        return None;
    }
    Some((nav_height - widgets::NAV_ITEM_HEIGHT, nav_height))
}

/// 导航分组之间的留白：紧凑模式 8（并画极细分隔线），完整模式 12。
pub fn nav_group_gap(compact: bool) -> f32 {
    if compact {
        SPACING_SM
    } else {
        SPACING_MD
    }
}

/// 紧凑分组间隔：占 [`nav_group_gap`] 高度，在留白中央画 1px 分隔线。
fn compact_group_gap(ui: &mut egui::Ui, tokens: theme::DesignTokens) {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), nav_group_gap(true)),
        egui::Sense::hover(),
    );
    ui.painter().hline(
        (rect.left() + SPACING_SM)..=(rect.right() - SPACING_SM),
        rect.center().y,
        egui::Stroke::new(1.0, tokens.border_subtle),
    );
}

/// 顶栏右侧动作（规格 8.3）：刷新当前页 + 切换主题。
///
/// 主题按钮的图标表示“切换后的目标主题”，与现有快捷键语义一致。
pub fn top_bar_actions(theme: ThemeMode) -> [(IconKind, &'static str); 2] {
    let (theme_icon, theme_tip) = match theme {
        ThemeMode::Dark => (IconKind::Sun, "切换到浅色主题（t）"),
        ThemeMode::Light => (IconKind::Moon, "切换到深色主题（t）"),
    };
    [
        (IconKind::Refresh, "刷新当前页（r）"),
        (theme_icon, theme_tip),
    ]
}

/// 窄屏顶栏汉堡按钮：自绘三条横线，不依赖新增图标资源。
fn hamburger_button(ui: &mut egui::Ui) -> egui::Response {
    let tokens = widgets::current_tokens(ui);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
    let color = if response.hovered() {
        tokens.text_primary
    } else {
        tokens.text_secondary
    };
    let center = rect.center();
    for offset in [-5.0, 0.0, 5.0] {
        ui.painter().hline(
            (center.x - 7.0)..=(center.x + 7.0),
            center.y + offset,
            egui::Stroke::new(1.5, color),
        );
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text("展开导航")
}

/// 面包屑分段 `(分组名, 页面名)`；紧凑模式隐藏分组名（规格 8.3）。
pub fn breadcrumb_segments(
    workspace: Workspace,
    compact: bool,
) -> (Option<&'static str>, &'static str) {
    let group = if compact {
        None
    } else {
        Some(workspace.group_title())
    };
    (group, workspace.label())
}

/// 状态栏内容（规格 8.4）：
/// 左 = 最近操作，右 = 后端徽章 + 版本 + 主题名；中间留空（快捷键提示见帮助页）。
pub fn status_bar_data(
    left: &str,
    backend: (usize, usize),
    theme: ThemeMode,
    version: &str,
) -> StatusBarContent {
    let (real, total) = backend;
    StatusBarContent::new(left, "", "")
        .backend(backend_badge_text(real, total), backend_tone(real, total))
        .footer(format!("v{version}"), theme.label())
}

/// 右下角 Toast 的显示状态（规格 6.20：4s 自动消失，hover 暂停）。
#[derive(Debug, Clone, Default)]
pub struct ToastState {
    /// 当前显示的通知。
    pub notification: Option<Notification>,
    /// 自动消失的时间点（秒，来自 egui 输入时钟）。
    pub until: f64,
}

impl ToastState {
    /// 当前是否仍在显示。
    pub fn is_visible(&self, now: f64) -> bool {
        self.notification.is_some() && now < self.until
    }

    /// 显示新通知并重置倒计时。
    pub fn show(&mut self, notification: Notification, now: f64, seconds: f64) {
        self.notification = Some(notification);
        self.until = now + seconds;
    }
}

/// 通知 ring 的容量（“最近操作”时间戳队列与之同步）。
pub const NOTIFICATION_CAPACITY: usize = 100;

/// 应用状态（可测试）。
pub struct AppState {
    pub active: Workspace,
    pub theme: ThemeMode,
    pub dashboard: DashboardSnapshot,
    pub notifications: NotificationRing,
    /// 与 `notifications` 一一对应的 unix 时间戳（仪表盘“最近操作”的时间列）。
    ///
    /// 通知 ring 本身不携带时间；这里在 app 层记录并在容量满时同步丢弃最旧项。
    /// 长度不一致时（例如测试直接向 ring 推送）时间显示为占位符。
    pub notification_times: VecDeque<u64>,
    pub logs: NotificationRing,
    pub status: StatusBarState,
    pub breakpoints: LayoutBreakpoints,
    /// 窄屏（<820）汉堡菜单打开的临时侧栏覆盖层。
    pub sidebar_overlay_open: bool,
    pub confirm_exit: Option<ConfirmDialog>,
    pub toast: ToastState,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            active: Workspace::Dashboard,
            theme: ThemeMode::default(),
            dashboard: DashboardSnapshot::default(),
            notifications: NotificationRing::new(NOTIFICATION_CAPACITY),
            notification_times: VecDeque::new(),
            logs: NotificationRing::new(500),
            status: StatusBarState::default(),
            breakpoints: LayoutBreakpoints::default(),
            sidebar_overlay_open: false,
            confirm_exit: None,
            toast: ToastState::default(),
        }
    }
}

impl AppState {
    /// 记录一条通知的时间戳，并与通知 ring 同步丢弃最旧项。
    fn record_notification_time(&mut self, now: u64) {
        if self.notification_times.len() >= NOTIFICATION_CAPACITY {
            self.notification_times.pop_front();
        }
        self.notification_times.push_back(now);
    }

    /// 倒数第 `rev_index` 条（0 = 最新）通知的 unix 时间；时间戳缺失时为 `None`。
    pub fn notification_time(&self, rev_index: usize) -> Option<u64> {
        if self.notification_times.len() != self.notifications.len() {
            return None;
        }
        let index = self.notification_times.len().checked_sub(1 + rev_index)?;
        self.notification_times.get(index).copied()
    }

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
        self.record_notification_time(unix_now());
    }
}

/// 当前 unix 秒；系统时钟异常时退回 0（时间列显示占位）。
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
        state.record_notification_time(unix_now());
        let mut app = Self {
            state,
            workspaces: Workspaces::default(),
            deps,
            probe,
        };
        // 启动时读取一次设备信息：仪表盘直接显示 PIN 状态、固件与 AAGUID。
        app.load_device_overview();
        app
    }

    /// 读取设备信息与 PIN 重试次数，填充仪表盘指标。
    ///
    /// `getInfo` / `getPinRetries` 都不需要 PIN、不触发触摸；失败只把中文原因留在
    /// 设备信息状态里，不 panic，也不阻塞其他页面。
    fn load_device_overview(&mut self) {
        self.workspaces.device_info.load(self.deps.device.as_mut());
    }

    /// 刷新仪表盘：探测快照 + 设备信息（PIN / 固件 / AAGUID）。
    fn refresh_dashboard(&mut self) {
        self.state.refresh_dashboard(self.probe.as_ref());
        self.load_device_overview();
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
            Workspace::Dashboard => self.refresh_dashboard(),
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

    /// 当前窗口宽度对应的侧栏模式（三档断点）。
    fn layout_mode(&self, ui: &egui::Ui) -> SidebarMode {
        sidebar_mode(ui.ctx().viewport_rect().width())
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let window_width = ui.ctx().viewport_rect().width();
        let mode = sidebar_mode(window_width);
        if mode == SidebarMode::Hidden {
            // 窄屏：侧栏不占位，仅在汉堡菜单打开时绘制覆盖层。
            if self.state.sidebar_overlay_open {
                self.render_sidebar_overlay(ui);
            }
            return;
        }
        let compact = mode == SidebarMode::Compact;
        let width = sidebar_width_for(window_width);
        let ctx = ui.ctx().clone();
        let tokens = widgets::current_tokens(ui);
        let panel = egui::Panel::left("workspace-nav")
            .resizable(false)
            .exact_size(width)
            .frame(
                egui::Frame::new()
                    .fill(tokens.surface_1)
                    .inner_margin(egui::Margin::symmetric(SPACING_MD as i8, SPACING_MD as i8)),
            )
            .show(ui, |ui| {
                // 导航区高度严格扣除 footer：footer 固定在导航下方，永不覆盖最后一项。
                let footer_height = sidebar_footer_height(compact);
                let nav_height = nav_area_height(ui.available_height(), footer_height);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar-scroll")
                    .auto_shrink([false, false])
                    .max_height(nav_height)
                    .show(ui, |ui| self.sidebar_nav(ui, compact, width, tokens));
                self.sidebar_footer(ui, compact, &ctx, tokens);
            });
        // 侧栏右侧 1px 分隔线（规格 8.1）。
        ui.painter().vline(
            panel.response.rect.right() - 0.5,
            panel.response.rect.y_range(),
            egui::Stroke::new(1.0, tokens.border_subtle),
        );
    }

    /// 窄屏临时侧栏：覆盖在内容区之上的完整导航（不挤压布局）。
    fn render_sidebar_overlay(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let tokens = widgets::current_tokens(ui);
        let screen = ctx.content_rect();
        let top = screen.top() + theme::CONTROL_HEIGHT_TOPBAR;
        let height = (screen.height() - theme::CONTROL_HEIGHT_TOPBAR).max(240.0);
        egui::Area::new(egui::Id::unique("sidebar-overlay"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(screen.left(), top))
            .show(&ctx, |ui| {
                egui::Frame::new()
                    .fill(tokens.surface_1)
                    .shadow(theme::shadow_card(tokens.is_dark))
                    .inner_margin(egui::Margin::symmetric(SPACING_MD as i8, SPACING_MD as i8))
                    .show(ui, |ui| {
                        ui.set_width(SIDEBAR_FULL_WIDTH_PX - 2.0 * SPACING_MD);
                        ui.set_height(height - 2.0 * SPACING_MD);
                        let footer_height = sidebar_footer_height(false);
                        let nav_height = nav_area_height(ui.available_height(), footer_height);
                        egui::ScrollArea::vertical()
                            .id_salt("sidebar-overlay-scroll")
                            .auto_shrink([false, false])
                            .max_height(nav_height)
                            .show(ui, |ui| {
                                self.sidebar_nav(ui, false, SIDEBAR_FULL_WIDTH_PX, tokens)
                            });
                        self.sidebar_footer(ui, false, &ctx, tokens);
                    });
            });
    }

    /// 侧栏品牌头、环境徽章与六组导航（可滚动部分）。
    ///
    /// `sidebar_width` 决定导航文字：180px 窄侧栏用短标签并按宽度截断，240px 用完整标签。
    fn sidebar_nav(
        &mut self,
        ui: &mut egui::Ui,
        compact: bool,
        sidebar_width: f32,
        tokens: theme::DesignTokens,
    ) {
        let narrow = sidebar_width < SIDEBAR_FULL_WIDTH_PX;
        if compact {
            // 品牌区只显示居中的图标，hover 用 tooltip 给出名称。
            let (rect, response) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), icons::ICON_TITLE),
                egui::Sense::hover(),
            );
            let icon_rect =
                egui::Rect::from_center_size(rect.center(), egui::Vec2::splat(icons::ICON_TITLE));
            icons::paint_icon(ui.painter(), icon_rect, IconKind::Passkey, tokens.accent);
            widgets::with_tooltip(response, "PicoKey GUI");
        } else if narrow {
            // 180px 窄侧栏：只保留品牌图标 + 短标题，避免副标题换行。
            ui.horizontal(|ui| {
                icons::icon(ui, IconKind::Passkey, icons::ICON_TITLE, tokens.accent);
                ui.label(
                    RichText::new("PicoKey")
                        .size(FONT_APP_TITLE)
                        .strong()
                        .color(tokens.text_primary),
                );
            });
        } else {
            ui.horizontal(|ui| {
                icons::icon(ui, IconKind::Passkey, icons::ICON_TITLE, tokens.accent);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("PicoKey GUI")
                            .size(FONT_APP_TITLE)
                            .strong()
                            .color(tokens.text_primary),
                    );
                    ui.label(
                        RichText::new("原生 Rust 管理工具")
                            .size(FONT_CAPTION)
                            .color(tokens.text_secondary),
                    );
                });
            });
        }
        ui.add_space(SPACING_SM);
        let (real, total) = self.backend_counts();
        let (text, tone) = environment_badge(real, total, self.deps.demo, compact || narrow);
        widgets::badge_dot(ui, &text, tone);
        // 窄侧栏与紧凑模式整体收紧：徽章与分隔线、分隔线与导航之间只用 8。
        let dense = compact || narrow;
        let section_gap = if dense { SPACING_SM } else { SPACING_MD };
        ui.add_space(section_gap);
        ui.separator();
        ui.add_space(section_gap);

        // 分组导航：完整模式行高 28、组间 12；紧凑/窄侧栏行高更紧，
        // 并用极细分隔线保留分组语义。
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for (index, group) in NAV_GROUPS.iter().enumerate() {
                if index > 0 {
                    if dense {
                        compact_group_gap(ui, tokens);
                    } else {
                        ui.add_space(nav_group_gap(false));
                    }
                }
                if !compact {
                    ui.label(
                        RichText::new(group.title)
                            .size(FONT_GROUP)
                            .strong()
                            .color(tokens.text_tertiary),
                    );
                    ui.add_space(SPACING_XS);
                }
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = if dense { 1.0 } else { 2.0 };
                    for workspace in group.items {
                        let selected = self.state.active == *workspace;
                        let response = if compact {
                            widgets::nav_item_icon_compact(
                                ui,
                                workspace_icon(*workspace),
                                workspace.label(),
                                selected,
                            )
                        } else {
                            let label = nav_text(*workspace, sidebar_width);
                            widgets::nav_item_icon(ui, workspace_icon(*workspace), &label, selected)
                        };
                        if response.clicked() {
                            self.state.navigate(*workspace);
                            self.state.sidebar_overlay_open = false;
                        }
                    }
                });
            }
        });
    }

    /// 侧栏底部固定区：主题切换按钮与安全提示。
    ///
    /// 后端连接计数和快捷键提示只保留在底部状态栏，避免两处重复；
    /// 高度与 [`sidebar_footer_height`] 严格对应，不覆盖导航。
    fn sidebar_footer(
        &mut self,
        ui: &mut egui::Ui,
        compact: bool,
        ctx: &egui::Context,
        tokens: theme::DesignTokens,
    ) {
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(SPACING_MD);
            for (index, item) in sidebar_footer_items(compact).iter().rev().enumerate() {
                if index > 0 {
                    ui.add_space(SPACING_XS);
                }
                match item {
                    SidebarFooterItem::ThemeButton => {
                        let text = if compact {
                            self.state.theme.label().to_owned()
                        } else {
                            format!("主题：{}（t）", self.state.theme.label())
                        };
                        if widgets::button_secondary(ui, &text).clicked() {
                            self.toggle_theme(ctx);
                        }
                    }
                    SidebarFooterItem::SecurityNote => {
                        ui.label(
                            RichText::new("敏感值不写入日志")
                                .size(FONT_CAPTION)
                                .color(tokens.text_tertiary),
                        );
                    }
                }
            }
        });
    }

    /// 顶栏（规格 8.3）：面包屑（图标 16 + 分组 11.5 + › + 页面名 13/600）+ 右侧图标按钮。
    fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        let mode = self.layout_mode(ui);
        let compact = mode != SidebarMode::Full;
        let ctx = ui.ctx().clone();
        let tokens = widgets::current_tokens(ui);
        let panel = egui::Panel::top("top-bar")
            .exact_size(theme::CONTROL_HEIGHT_TOPBAR)
            .frame(
                egui::Frame::new()
                    .fill(tokens.surface_1)
                    .inner_margin(egui::Margin::symmetric(SPACING_LG as i8, 0)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    // 窄屏：汉堡按钮临时展开侧栏覆盖层。
                    if mode == SidebarMode::Hidden && hamburger_button(ui).clicked() {
                        self.state.sidebar_overlay_open = !self.state.sidebar_overlay_open;
                    }
                    icons::icon(
                        ui,
                        workspace_icon(self.state.active),
                        icons::ICON_NAV,
                        tokens.accent,
                    );
                    let (group, page) = breadcrumb_segments(self.state.active, compact);
                    if let Some(group) = group {
                        ui.label(
                            RichText::new(group)
                                .size(FONT_CAPTION)
                                .color(tokens.text_secondary),
                        );
                        ui.label(
                            RichText::new("›")
                                .size(FONT_CAPTION)
                                .color(tokens.text_tertiary),
                        );
                    }
                    ui.label(
                        RichText::new(page)
                            .size(FONT_BODY)
                            .strong()
                            .color(tokens.text_primary),
                    );
                    // 右对齐动作：主题在最右，刷新在其左（right_to_left 顺序）。
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let [(refresh_icon, refresh_tip), (theme_icon, theme_tip)] =
                            top_bar_actions(self.state.theme);
                        if widgets::icon_button(ui, theme_icon, theme_tip).clicked() {
                            self.toggle_theme(&ctx);
                        }
                        if widgets::icon_button(ui, refresh_icon, refresh_tip).clicked() {
                            self.refresh_current();
                        }
                    });
                });
            });
        // 顶栏底部 1px 分隔线。
        ui.painter().hline(
            panel.response.rect.x_range(),
            panel.response.rect.bottom() - 0.5,
            egui::Stroke::new(1.0, tokens.border_subtle),
        );
    }

    /// 底部状态栏（规格 8.4）：左 = 最近操作，右 = 后端徽章 + 版本 + 主题；中间留空。
    fn render_status_bar(&self, ui: &mut egui::Ui) {
        let mode = self.layout_mode(ui);
        let mut content = status_bar_data(
            &self.state.status.left,
            self.backend_counts(),
            self.state.theme,
            env!("CARGO_PKG_VERSION"),
        );
        // 窄屏只保留最近操作与后端徽章：版本号、主题名属于次要信息。
        if mode == SidebarMode::Hidden {
            content.version = None;
            content.theme_name = None;
        }
        egui::Panel::bottom("status-bar")
            .exact_size(theme::CONTROL_HEIGHT_STATUSBAR)
            .frame(egui::Frame::new())
            .show(ui, |ui| widgets::status_bar_content(ui, &content));
    }

    fn render_workspace(&mut self, ui: &mut egui::Ui) {
        let padding = page_padding(ui.ctx().viewport_rect().width());
        let tokens = widgets::current_tokens(ui);
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(tokens.surface_0)
                    .inner_margin(egui::Margin {
                        left: padding as i8,
                        right: padding as i8,
                        top: padding as i8,
                        bottom: SPACING_XL as i8,
                    }),
            )
            .show(ui, |ui| {
                // 长页面（设备信息、OATH、离线工具等）必须可滚动。
                egui::ScrollArea::vertical()
                    .id_salt("workspace-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // 仪表盘与设备信息页自带页头，避免重复标题。
                        if !matches!(
                            self.state.active,
                            Workspace::Dashboard | Workspace::DeviceInfo
                        ) {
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

    /// 仪表盘（规格 9.1）：页头 + 指标卡网格 + 快捷操作 + 探测表 + 后端表 + 最近操作。
    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        let tokens = widgets::current_tokens(ui);
        // 页头：标题 22/650 + 描述 + 右侧刷新图标按钮。
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(Workspace::Dashboard.label())
                        .size(FONT_PAGE_TITLE)
                        .strong()
                        .color(tokens.text_primary),
                );
                ui.label(
                    RichText::new(Workspace::Dashboard.description())
                        .size(FONT_BODY)
                        .color(tokens.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::icon_button(ui, IconKind::Refresh, "刷新仪表盘（r）").clicked() {
                    self.refresh_dashboard();
                }
            });
        });
        ui.add_space(SPACING_SM);
        ui.separator();
        ui.add_space(SPACING_MD);

        // 指标卡网格：≥880 四列 × 1 行，否则 2×2（规格 6.14 / 9.1）。
        let summary = self.overview_summary();
        let cards = dashboard::overview_cards(&self.state.dashboard, &summary);
        let columns = widgets::metric_grid_columns(ui.available_width());
        for (index, row) in cards.chunks(columns).enumerate() {
            if index > 0 {
                ui.add_space(SPACING_SM);
            }
            ui.columns(row.len(), |cols| {
                for (col, card) in cols.iter_mut().zip(row) {
                    Self::metric_card_rich(col, card);
                }
            });
        }

        // 设备概览卡：把 getInfo 的关键信息铺开，填补指标卡与后续分区之间的空白。
        let overview = dashboard::DeviceOverview::from_parts(
            self.workspaces.device_info.descriptor.as_ref(),
            self.workspaces.device_info.info.as_ref(),
        );
        if !overview.is_empty() {
            ui.add_space(SPACING_MD);
            widgets::card_icon(
                ui,
                "device-overview",
                IconKind::Device,
                "设备概览",
                |ui| {
                    egui::Grid::new("device-overview-grid")
                        .num_columns(2)
                        .spacing([SPACING_LG, SPACING_XS])
                        .show(ui, |ui| {
                            for (key, value) in overview.info_rows() {
                                ui.label(
                                    RichText::new(key)
                                        .size(FONT_LABEL)
                                        .color(tokens.text_secondary),
                                );
                                ui.label(
                                    RichText::new(value)
                                        .size(FONT_BODY)
                                        .color(tokens.text_primary),
                                );
                                ui.end_row();
                            }
                            if let Some(vid_pid) = &overview.vid_pid {
                                ui.label(
                                    RichText::new("VID:PID")
                                        .size(FONT_LABEL)
                                        .color(tokens.text_secondary),
                                );
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(vid_pid).size(FONT_BODY).monospace());
                                    if ui.small_button("复制").clicked() {
                                        ui.ctx().copy_text(vid_pid.clone());
                                    }
                                });
                                ui.end_row();
                            }
                            if let Some(firmware) = &overview.firmware {
                                ui.label(
                                    RichText::new("固件")
                                        .size(FONT_LABEL)
                                        .color(tokens.text_secondary),
                                );
                                ui.label(
                                    RichText::new(firmware)
                                        .size(FONT_BODY)
                                        .color(tokens.text_primary),
                                );
                                ui.end_row();
                            }
                            if let Some(aaguid) = &overview.aaguid_short {
                                ui.label(
                                    RichText::new("AAGUID")
                                        .size(FONT_LABEL)
                                        .color(tokens.text_secondary),
                                );
                                ui.label(RichText::new(aaguid).size(FONT_BODY).monospace())
                                    .on_hover_text(
                                        overview.aaguid_full.as_deref().unwrap_or(aaguid.as_str()),
                                    );
                                ui.end_row();
                            }
                        });
                    if !overview.versions.is_empty() || !overview.extensions.is_empty() {
                        ui.add_space(SPACING_SM);
                        ui.horizontal_wrapped(|ui| {
                            for version in &overview.versions {
                                widgets::badge(ui, version, widgets::BadgeTone::Info);
                            }
                            for extension in &overview.extensions {
                                widgets::badge(ui, extension, widgets::BadgeTone::Neutral);
                            }
                        });
                    }
                },
            );
        }

        ui.add_space(SPACING_LG);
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
                if widgets::button_secondary_icon(ui, workspace_icon(workspace), workspace.label())
                    .on_hover_text(workspace.description())
                    .clicked()
                {
                    self.state.navigate(workspace);
                }
            }
        });

        ui.add_space(SPACING_LG);
        widgets::section_header_icon(
            ui,
            IconKind::Search,
            "后端探测",
            "失败会隔离显示，不影响其他项目",
        );
        ui.add_space(SPACING_SM);
        let rows = self.state.dashboard.rows();
        widgets::probe_table(ui, &rows);

        ui.add_space(SPACING_LG);
        widgets::section_header_icon(ui, IconKind::Usb, "设备后端", "启动时接线结果");
        ui.add_space(SPACING_SM);
        let backends = self.deps.backend_rows();
        let backend_rows: Vec<(&str, &crate::dashboard::ProbeStatus)> = backends
            .iter()
            .map(|(name, status)| (*name, status))
            .collect();
        widgets::probe_table(ui, &backend_rows);

        ui.add_space(SPACING_LG);
        widgets::section_header_icon(
            ui,
            IconKind::Log,
            "最近操作",
            "本次会话内存通知（最新在上）",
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
        if items.is_empty() {
            widgets::empty_state_icon(
                ui,
                IconKind::Log,
                "暂无通知",
                "操作与探测结果会显示在这里。",
            );
        } else {
            for notification in &items {
                widgets::notification_row(ui, notification);
            }
        }
        ui.add_space(SPACING_LG);
    }

    /// 仪表盘指标卡：左侧语义色圆底图标，右侧标题 + 大数值 + 说明小字。
    ///
    /// `hint` 作为 hover tooltip，避免卡片里堆两行小字被截断。
    fn metric_card_rich(ui: &mut egui::Ui, card: &MetricCard) {
        let response = widgets::metric_card_icon_response(
            ui,
            card.icon,
            &card.title,
            &card.value,
            &card.detail,
            card.tone,
        );
        widgets::with_tooltip(response, &card.hint);
    }

    /// 从各工作区收集只读摘要（不触发任何设备访问）。
    fn overview_summary(&self) -> OverviewSummary {
        let ctap = &self.workspaces.ctap;
        let oath = &self.workspaces.oath;
        let device = &self.workspaces.device_info;
        // 设备信息页与 CTAP 页都可能读过 PIN；设备信息页优先（它是启动时主动读取的）。
        let info = device.info.as_ref().or(ctap.info.as_ref());
        let retries = device
            .retries
            .map(|retries| retries.retries)
            .or(ctap.retries.map(|retries| retries.retries));
        let pin_note = if device.info.is_none() && !device.status.is_empty() {
            Some(device.status.clone())
        } else {
            None
        };
        OverviewSummary {
            pin_set: info.map(|info| info.pin_set()),
            pin_retries: retries,
            // 空列表无法区分“未加载”和“确实为 0”：用占位而不是误报 0。
            oath_accounts: (!oath.credentials.is_empty()).then_some(oath.credentials.len()),
            resident_credentials: ctap
                .metadata
                .and_then(|metadata| metadata.existing_count)
                .map(|count| count as usize)
                .or_else(|| (!ctap.resident.is_empty()).then_some(ctap.resident.len())),
            firmware: device
                .info
                .as_ref()
                .and_then(|info| dashboard::short_firmware(info.firmware_version)),
            aaguid: device
                .info
                .as_ref()
                .map(|info| dashboard::short_aaguid(&info.aaguid_hex())),
            pin_note,
        }
    }

    /// 退出确认模态（规格 6.25）：用 `modal_frame` 绘制，Esc 取消。
    fn handle_exit_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.state.confirm_exit.clone() else {
            return;
        };
        let tokens = theme::tokens(self.state.theme);
        let mut choice: Option<bool> = None;
        let mut open = true;
        egui::Window::new(&dialog.title)
            .id(egui::Id::unique("exit-confirm"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(widgets::modal_frame(tokens))
            .open(&mut open)
            .show(ctx, |ui| {
                ui.set_min_width(theme::MODAL_WIDTH - SPACING_2XL * 2.0);
                ui.label(
                    RichText::new(&dialog.message)
                        .size(FONT_BODY)
                        .color(tokens.text_secondary),
                );
                ui.add_space(SPACING_LG);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::button_primary(ui, &dialog.confirm_text).clicked() {
                        choice = Some(true);
                    }
                    if widgets::button_secondary(ui, &dialog.cancel_text).clicked() {
                        choice = Some(false);
                    }
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) || !open {
            choice = Some(false);
        }
        match choice {
            Some(true) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                self.state.confirm_exit = None;
            }
            Some(false) => self.state.confirm_exit = None,
            None => {}
        }
    }

    /// 右下角 Toast（规格 6.20）：显示最新通知，4s 后自动消失，hover 暂停。
    fn render_toast(&mut self, ctx: &egui::Context) {
        const TOAST_SECONDS: f64 = 4.0;
        let now = ctx.input(|i| i.time);
        if let Some(latest) = self.state.notifications.latest() {
            let is_new = self
                .state
                .toast
                .notification
                .as_ref()
                .map(|shown| shown.message.as_str())
                != Some(latest.message.as_str());
            if is_new {
                self.state.toast.show(latest.clone(), now, TOAST_SECONDS);
            }
        }
        let Some(notification) = self.state.toast.notification.clone() else {
            return;
        };
        if !self.state.toast.is_visible(now) {
            return;
        }
        let mut dismissed = false;
        let area = egui::Area::new(egui::Id::unique("app-toast"))
            .order(egui::Order::Foreground)
            .anchor(
                egui::Align2::RIGHT_BOTTOM,
                [-SPACING_MD, -(theme::CONTROL_HEIGHT_STATUSBAR + SPACING_MD)],
            )
            .show(ctx, |ui| {
                dismissed = widgets::notification_toast(ui, &notification);
            });
        if area.response.hovered() {
            // hover 暂停：重置倒计时。
            self.state.toast.until = now + TOAST_SECONDS;
        }
        if dismissed {
            self.state.toast.until = 0.0;
        } else {
            let remaining = (self.state.toast.until - now).max(0.0);
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(remaining));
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
        self.render_toast(&ctx);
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

    /// 指定窗口尺寸的 headless 输入（用于覆盖宽/紧凑两种布局）。
    fn headless_input(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, height),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn nav_geometry_matches_spec() {
        assert_eq!(widgets::NAV_ITEM_HEIGHT, 28.0);
        assert_eq!(widgets::NAV_ICON_SIZE, 16.0);
        assert_eq!(theme::CONTROL_HEIGHT_NAV, 28.0);
        assert_eq!(NAV_GROUPS.len(), 6);
        let titles: Vec<_> = NAV_GROUPS.iter().map(|group| group.title).collect();
        assert_eq!(
            titles,
            ["概览", "设备", "凭据", "硬件与备份", "工具", "帮助"]
        );
        assert_eq!(
            NAV_GROUPS
                .iter()
                .map(|group| group.items.len())
                .sum::<usize>(),
            Workspace::ALL.len()
        );
    }

    #[test]
    fn page_padding_and_sidebar_footer_heights() {
        assert_eq!(page_padding(699.0), 12.0);
        assert_eq!(page_padding(700.0), 24.0);
        assert_eq!(page_padding(900.0), 24.0);
        assert_eq!(page_padding(1200.0), 24.0);
        assert_eq!(page_padding(1600.0), 24.0);
        assert!(sidebar_footer_height(true) < sidebar_footer_height(false));
    }

    #[test]
    fn compact_footer_height_fits_its_single_button() {
        // 紧凑 footer 只剩主题按钮：预留高度必须容纳按钮 + 底部留白。
        assert_eq!(
            sidebar_footer_height(true),
            widgets::BUTTON_HEIGHT + SPACING_MD
        );
        assert!(sidebar_footer_height(true) >= widgets::BUTTON_HEIGHT);
        // 完整 footer = 安全提示 + 主题按钮（不含后端徽章/快捷键）。
        assert_eq!(
            sidebar_footer_height(false),
            SPACING_MD
                + SidebarFooterItem::SecurityNote.height()
                + SPACING_XS
                + SidebarFooterItem::ThemeButton.height()
        );
    }

    #[test]
    fn sidebar_footer_has_no_backend_badge_or_shortcut_hint() {
        // 后端连接计数与快捷键提示只保留在底部状态栏。
        assert_eq!(
            sidebar_footer_items(false),
            &[
                SidebarFooterItem::SecurityNote,
                SidebarFooterItem::ThemeButton
            ]
        );
        assert_eq!(
            sidebar_footer_items(true),
            &[SidebarFooterItem::ThemeButton]
        );
    }

    #[test]
    fn footer_never_overlaps_last_nav_item() {
        for total in [640.0, 760.0, 900.0, 1200.0] {
            for compact in [false, true] {
                let footer = sidebar_footer_height(compact);
                let nav = nav_area_height(total, footer);
                assert!(nav > 0.0);
                let (top, bottom) = last_nav_item_range(total, footer).expect("应能显示至少一项");
                assert!(top >= 0.0);
                assert!(bottom <= nav);
                assert!(
                    bottom <= total - footer,
                    "最后一项压在 footer 上：{bottom} > {}",
                    total - footer
                );
            }
        }
        // 空间不足时明确返回空，而不是负高度。
        assert_eq!(nav_area_height(40.0, 100.0), 0.0);
        assert_eq!(last_nav_item_range(40.0, 100.0), None);
    }

    #[test]
    fn nav_group_gap_tightens_in_compact_mode() {
        assert_eq!(nav_group_gap(true), SPACING_SM);
        assert_eq!(nav_group_gap(false), SPACING_MD);
        assert!(nav_group_gap(true) < nav_group_gap(false));
    }

    #[test]
    fn sidebar_mode_breakpoints() {
        assert_eq!(sidebar_mode(0.0), SidebarMode::Hidden);
        assert_eq!(sidebar_mode(699.0), SidebarMode::Hidden);
        assert_eq!(sidebar_mode(700.0), SidebarMode::Full);
        assert_eq!(sidebar_mode(819.0), SidebarMode::Full);
        assert_eq!(sidebar_mode(820.0), SidebarMode::Full);
        assert_eq!(sidebar_mode(1199.0), SidebarMode::Full);
        assert_eq!(sidebar_mode(1200.0), SidebarMode::Full);
        assert_eq!(sidebar_mode(1600.0), SidebarMode::Full);
    }

    #[test]
    fn sidebar_width_keeps_theme_contract() {
        // tests/theme.rs 的契约：800 → 180、1400 → 240（不改 theme.rs）。
        let bp = LayoutBreakpoints::default();
        assert_eq!(theme::sidebar_width(800.0, bp), 180.0);
        assert_eq!(theme::sidebar_width(1400.0, bp), 240.0);

        assert_eq!(sidebar_width_for(699.0), 0.0);
        assert_eq!(sidebar_width_for(700.0), 180.0);
        assert_eq!(sidebar_width_for(800.0), 180.0);
        assert_eq!(sidebar_width_for(1099.0), 180.0);
        assert_eq!(sidebar_width_for(1100.0), 240.0);
        assert_eq!(sidebar_width_for(1200.0), 240.0);
        assert_eq!(sidebar_width_for(1400.0), 240.0);
    }

    #[test]
    fn nav_text_fits_narrow_sidebar() {
        assert_eq!(text_width_units("设备ABC"), 2 * 2 + 3);
        for width in [180.0, 240.0] {
            let max = nav_label_max_units(width);
            assert!(max > 0);
            for workspace in Workspace::ALL {
                let text = nav_text(workspace, width);
                assert!(!text.is_empty(), "{workspace:?} 在 {width} 宽下没有文字");
                assert!(
                    text_width_units(&text) <= max,
                    "{workspace:?} 在 {width} 宽下溢出：{text}（{} > {max}）",
                    text_width_units(&text)
                );
            }
        }
        // 240 宽用完整标签，180 宽用短标签。
        assert_eq!(nav_text(Workspace::Oath, 240.0), Workspace::Oath.label());
        assert_eq!(
            nav_text(Workspace::Oath, 180.0),
            Workspace::Oath.short_label()
        );

        assert_eq!(fit_nav_label("abcdef", 4), "abc…");
        assert_eq!(fit_nav_label("设备信息", 8), "设备信息");
        assert_eq!(fit_nav_label("设备信息", 5), "设备…");
        assert_eq!(fit_nav_label("abc", 0), "");
    }

    #[test]
    fn backend_tone_reflects_connection_state() {
        assert_eq!(backend_tone(4, 4), BadgeTone::Success);
        assert_eq!(backend_tone(2, 4), BadgeTone::Warning);
        assert_eq!(backend_tone(0, 4), BadgeTone::Neutral);
        assert_eq!(backend_tone(0, 0), BadgeTone::Neutral);
        assert_eq!(backend_badge_text(2, 4), "后端 2 / 4");
    }

    #[test]
    fn environment_badge_switches_between_demo_and_hardware() {
        assert_eq!(
            environment_badge(4, 4, false, false),
            ("硬件后端 4/4".to_owned(), BadgeTone::Success)
        );
        assert_eq!(
            environment_badge(2, 4, false, false),
            ("硬件后端 2/4".to_owned(), BadgeTone::Warning)
        );
        assert_eq!(
            environment_badge(2, 4, false, true),
            ("2/4".to_owned(), BadgeTone::Warning)
        );
        assert_eq!(
            environment_badge(0, 0, true, false),
            ("演示后端".to_owned(), BadgeTone::Warning)
        );
        assert_eq!(
            environment_badge(0, 0, true, true),
            ("演示".to_owned(), BadgeTone::Warning)
        );
    }

    #[test]
    fn breadcrumb_hides_group_when_compact() {
        let (group, page) = breadcrumb_segments(Workspace::PinConfigReset, false);
        assert_eq!(group, Some("设备"));
        assert_eq!(page, "安全与配置");
        let (group, page) = breadcrumb_segments(Workspace::PinConfigReset, true);
        assert_eq!(group, None);
        assert_eq!(page, "安全与配置");
    }

    #[test]
    fn top_bar_actions_follow_theme() {
        let dark = top_bar_actions(ThemeMode::Dark);
        assert_eq!(dark[0].0, IconKind::Refresh);
        assert_eq!(dark[1].0, IconKind::Sun);
        let light = top_bar_actions(ThemeMode::Light);
        assert_eq!(light[0].0, IconKind::Refresh);
        assert_eq!(light[1].0, IconKind::Moon);
    }

    #[test]
    fn status_bar_data_has_left_and_right_segments_without_shortcut_hint() {
        let content = status_bar_data("已刷新", (2, 4), ThemeMode::Dark, "1.2.3");
        assert_eq!(content.left, "已刷新");
        assert!(content.center.is_empty(), "状态栏中间不应再有快捷键提示");
        assert!(!content.center.contains("r 刷新"));
        assert_eq!(
            content.backend,
            Some(("后端 2 / 4".to_owned(), BadgeTone::Warning))
        );
        assert_eq!(content.version.as_deref(), Some("v1.2.3"));
        assert_eq!(content.theme_name.as_deref(), Some("深色"));
        assert!(content.right.is_empty());
    }

    #[test]
    fn status_bar_renders_fully_at_min_window_size() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let app = test_app();
        let screen = egui::vec2(960.0, 640.0);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, screen)),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.render_status_bar(ui));
        output.textures_delta.clear();
        let bar = egui::Rect::from_min_max(
            egui::pos2(0.0, screen.y - theme::CONTROL_HEIGHT_STATUSBAR),
            egui::pos2(screen.x, screen.y),
        );
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            let rect = clipped.shape.visual_bounding_rect();
            if !rect.is_finite() {
                continue; // 空 shape 的包围盒是 NOTHING。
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
                texts.push(text.galley.text().to_owned());
            } else {
                assert!(
                    bar.expand(1.0).intersects(rect),
                    "状态栏装饰图形完全在栏外：{rect:?}"
                );
            }
        }
        assert!(
            !texts.iter().any(|text| text.contains("r 刷新")),
            "状态栏不应显示快捷键提示：{texts:?}"
        );
        assert!(texts.iter().any(|text| text.starts_with("v")));
    }

    #[test]
    fn toast_state_expires_after_timeout() {
        let mut toast = ToastState::default();
        assert!(!toast.is_visible(0.0));
        let notification = Notification {
            level: NotifyLevel::Info,
            message: "已刷新".to_owned(),
        };
        toast.show(notification.clone(), 10.0, 4.0);
        assert!(toast.is_visible(10.0));
        assert!(toast.is_visible(13.9));
        assert!(!toast.is_visible(14.0));
        assert_eq!(toast.notification, Some(notification));
    }

    #[test]
    fn top_bar_renders_actions_headless() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        for width in [1200.0, 1000.0] {
            let mut app = test_app();
            let mut output = ctx.run_ui(headless_input(width, 760.0), |ui| app.render_top_bar(ui));
            // epaint 的 Drop 断言要求处理纹理增量。
            output.textures_delta.clear();
            assert!(!output.shapes.is_empty(), "顶栏应绘制面包屑与动作按钮");
        }
    }

    #[test]
    fn layout_renders_at_responsive_widths_without_panic() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        for (width, height) in [
            (700.0, 640.0),
            (900.0, 640.0),
            (1200.0, 760.0),
            (1600.0, 900.0),
        ] {
            let mut app = test_app();
            app.state.active = Workspace::Dashboard;
            let mut output = ctx.run_ui(headless_input(width, height), |ui| {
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
    fn narrow_sidebar_overlay_renders_headless() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let mut app = test_app();
        app.state.sidebar_overlay_open = true;
        // 699 < 700：侧栏隐藏，只有汉堡覆盖层。
        let mut output = ctx.run_ui(headless_input(699.0, 640.0), |ui| {
            app.render_top_bar(ui);
            app.render_sidebar(ui);
            app.render_status_bar(ui);
            app.render_workspace(ui);
        });
        output.textures_delta.clear();
        assert!(app.state.sidebar_overlay_open);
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
        let initial = state.theme;
        state.toggle_theme();
        assert_eq!(state.theme, initial.toggle());
        state.toggle_theme();
        assert_eq!(state.theme, initial);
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
    fn dashboard_refresh_reads_device_info_and_pin_state() {
        let mut app = test_app();
        app.deps.device = Box::new(core_ctap::FakeDevice::with_pin("1234").with_retries(2));
        app.state.active = Workspace::Dashboard;
        app.refresh_current();
        assert!(app.workspaces.device_info.loaded);

        let summary = app.overview_summary();
        assert_eq!(summary.pin_set, Some(true));
        assert_eq!(summary.pin_retries, Some(2));
        assert!(summary.firmware.is_some());
        assert!(summary.aaguid.is_some());

        let cards = dashboard::overview_cards(&app.state.dashboard, &summary);
        assert_eq!(cards[1].value, "已设置");
        // 只剩 2 次重试 → 警告。
        assert_eq!(cards[1].tone, BadgeTone::Warning);
        assert!(cards[0].hint.contains("固件"));
    }

    #[test]
    fn dashboard_pin_metric_shows_locked_after_zero_retries() {
        let mut app = test_app();
        app.deps.device = Box::new(core_ctap::FakeDevice::with_pin("1234").with_retries(0));
        app.load_device_overview();
        let cards = dashboard::overview_cards(&app.state.dashboard, &app.overview_summary());
        assert_eq!(cards[1].value, "已锁定");
        assert_eq!(cards[1].tone, BadgeTone::Danger);
    }

    #[test]
    fn all_workspaces_render_headless_without_panic() {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let mut app = test_app();
        app.state.notifications.push(NotifyLevel::Info, "测试通知");
        // 宽屏（240 侧栏 + 四列指标）与最小窗口（180 侧栏 + 图标导航）都要能画。
        for (width, height) in [(1200.0, 760.0), (960.0, 640.0)] {
            for workspace in Workspace::ALL {
                app.state.active = workspace;
                let mut output = ctx.run_ui(headless_input(width, height), |ui| {
                    app.render_top_bar(ui);
                    app.render_sidebar(ui);
                    app.render_status_bar(ui);
                    app.render_workspace(ui);
                    app.render_toast(ui.ctx());
                });
                // epaint 的 Drop 断言要求处理纹理增量。
                output.textures_delta.clear();
            }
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

    // -----------------------------------------------------------------------
    // 密度审查：headless 渲染并测量内容/卡片高度
    // -----------------------------------------------------------------------

    /// 单张卡片的度量。
    #[derive(Debug, Clone, PartialEq)]
    struct CardMetrics {
        rect: egui::Rect,
        content_height: f32,
    }

    /// 一帧 UI 的布局度量。
    #[derive(Debug, Clone, PartialEq)]
    struct LayoutMetrics {
        viewport: egui::Vec2,
        content_height: f32,
        max_card_height: f32,
        fill_ratio: f32,
        empty_ratio: f32,
        cards: Vec<CardMetrics>,
    }

    /// 卡片最小宽度：排除徽章、按钮等小控件背景。
    const CARD_MIN_WIDTH: f32 = 140.0;
    /// 卡片最小高度：排除工具条、按钮等单行控件。
    const CARD_MIN_HEIGHT: f32 = 36.0;
    /// 卡片高度相对内容高度允许的余量：2×卡片内边距 + 2px 描边/舍入。
    const CARD_CONTENT_SLACK: f32 = 2.0 * widgets::CARD_PADDING + 2.0;

    fn viewport_rect(width: f32, height: f32) -> egui::Rect {
        egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, height))
    }

    /// 近似“铺满视口”的背景（中央面板底色），不算内容。
    fn is_viewport_background(rect: egui::Rect, viewport: egui::Rect) -> bool {
        rect.width() >= viewport.width() * 0.95 && rect.height() >= viewport.height() * 0.95
    }

    fn same_rect(a: egui::Rect, b: egui::Rect) -> bool {
        (a.min - b.min).length() < 0.5 && (a.max - b.max).length() < 0.5
    }

    /// 递归展开 [`egui::Shape::Vec`]：Frame 的背景与阴影常被合并在一个 Vec 里。
    fn flatten_shape(shape: &egui::Shape, out: &mut Vec<egui::Shape>) {
        match shape {
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    flatten_shape(shape, out);
                }
            }
            other => out.push(other.clone()),
        }
    }

    /// 卡片内可见图形/文本的并集高度（近似内容高度）。
    fn card_content_height(card: egui::Rect, shapes: &[egui::Shape]) -> f32 {
        let mut bounds = egui::Rect::NOTHING;
        for shape in shapes {
            let rect = shape.visual_bounding_rect();
            if !rect.is_finite() || same_rect(rect, card) {
                continue;
            }
            if card.expand(1.0).contains_rect(rect) {
                bounds = bounds.union(rect);
            }
        }
        if bounds.is_finite() {
            bounds.height()
        } else {
            0.0
        }
    }

    impl LayoutMetrics {
        fn from_shapes(viewport: egui::Rect, shapes: &[egui::Shape]) -> Self {
            let mut bounds = egui::Rect::NOTHING;
            let mut cards = Vec::new();
            for shape in shapes {
                let rect = shape.visual_bounding_rect();
                if !rect.is_finite() || is_viewport_background(rect, viewport) {
                    continue;
                }
                bounds = bounds.union(rect);
                // 卡片候选：不透明、无模糊（阴影）、足够大的纯色矩形。
                if let egui::Shape::Rect(rect_shape) = shape {
                    if rect_shape.blur_width == 0.0
                        && rect_shape.fill.a() == 255
                        && rect.width() >= CARD_MIN_WIDTH
                        && rect.height() >= CARD_MIN_HEIGHT
                    {
                        cards.push(CardMetrics {
                            rect,
                            content_height: card_content_height(rect, shapes),
                        });
                    }
                }
            }
            let content_height = if bounds.is_finite() {
                bounds.height()
            } else {
                0.0
            };
            let fill_ratio = if viewport.height() > 0.0 {
                content_height / viewport.height()
            } else {
                0.0
            };
            let max_card_height = cards
                .iter()
                .map(|card| card.rect.height())
                .fold(0.0, f32::max);
            Self {
                viewport: viewport.size(),
                content_height,
                max_card_height,
                fill_ratio,
                empty_ratio: (1.0 - fill_ratio).clamp(0.0, 1.0),
                cards,
            }
        }
    }

    /// 渲染 `width × height` 的 headless UI 并测量布局（跑两帧让布局稳定）。
    fn measure_ui(width: f32, height: f32, mut build: impl FnMut(&mut egui::Ui)) -> LayoutMetrics {
        let ctx = egui::Context::default();
        theme::apply_theme(&ctx, ThemeMode::Dark);
        let viewport = viewport_rect(width, height);
        let input = headless_input(width, height);
        let mut shapes = Vec::new();
        for _ in 0..2 {
            let mut output = ctx.run_ui(input.clone(), |ui| build(ui));
            // epaint 的 Drop 断言要求处理纹理增量。
            output.textures_delta.clear();
            let mut flat = Vec::new();
            for clipped in output.shapes {
                flatten_shape(&clipped.shape, &mut flat);
            }
            shapes = flat;
        }
        LayoutMetrics::from_shapes(viewport, &shapes)
    }

    /// 每张卡片的高度不应超过其内容高度 + 内边距。
    fn assert_cards_fit_content(metrics: &LayoutMetrics, page: &str) {
        assert!(!metrics.cards.is_empty(), "{page}：没有识别到任何卡片");
        for card in &metrics.cards {
            assert!(
                card.rect.height() <= card.content_height + CARD_CONTENT_SLACK,
                "{page}：卡片 {:?} 高 {:.1} 超出内容 {:.1} + 内边距 {:.1}",
                card.rect,
                card.rect.height(),
                card.content_height,
                CARD_CONTENT_SLACK
            );
        }
    }

    #[test]
    fn metric_cards_are_compact() {
        let app = test_app();
        let summary = app.overview_summary();
        let cards = dashboard::overview_cards(&app.state.dashboard, &summary);
        for width in [732.0, 1100.0] {
            let metrics = measure_ui(width, 640.0, |ui| {
                let columns = widgets::metric_grid_columns(ui.available_width());
                for (index, row) in cards.chunks(columns).enumerate() {
                    if index > 0 {
                        ui.add_space(SPACING_MD);
                    }
                    ui.columns(row.len(), |cols| {
                        for (col, card) in cols.iter_mut().zip(row) {
                            PicoKeyApp::metric_card_rich(col, card);
                        }
                    });
                }
            });
            assert!(
                metrics.max_card_height <= widgets::METRIC_CARD_MAX_HEIGHT + 2.0,
                "width={width}：指标卡高 {:.1} 超过上限 {}",
                metrics.max_card_height,
                widgets::METRIC_CARD_MAX_HEIGHT
            );
            assert_cards_fit_content(&metrics, &format!("指标卡 width={width}"));
        }
    }

    #[test]
    fn dashboard_content_fills_viewport() {
        for (width, height) in [(960.0, 640.0), (960.0, 760.0)] {
            let mut app = test_app();
            let metrics = measure_ui(width, height, |ui| app.render_dashboard(ui));
            assert!(
                metrics.fill_ratio >= 0.6,
                "width={width} height={height}：填充率 {:.2} 过低（页面过稀疏）",
                metrics.fill_ratio
            );
        }
    }
}
