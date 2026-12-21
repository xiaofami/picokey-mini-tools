//! T9 Headless UI 烟测：在 egui 的纯 CPU 渲染上下文里，把可驱动的
//! [`Workspace`] 页面各渲染一帧，断言不 panic。
//!
//! 约束：
//! - 只用 [`WorkspaceDeps::demo`] 的内存 fake，不访问真实设备、不写文件；
//! - 必须先 `theme::apply_theme`：`section_header` 使用自定义 `section`
//!   text style，未注册时会 panic；
//! - egui/epaint 的 Drop 断言要求每次渲染后清空 `textures_delta`。
//!
//! 仪表盘页面的完整渲染方法在 `PicoKeyApp` 内部（私有），集成测试无法从外部
//! 驱动；这里渲染其主体组件，完整页面由 `app.rs` 内部的 headless 测试覆盖。

use app_gui::app::Workspace;
use app_gui::clock::SystemClock;
use app_gui::dashboard::{self, OverviewSummary, ProbeStatus};
use app_gui::notifications::{NotificationRing, NotifyLevel};
use app_gui::theme::{self, ThemeMode};
use app_gui::widgets;
use app_gui::workspaces::{self, BackendProbeSource, WorkspaceDeps, Workspaces};

/// 模仿 `PicoKeyApp::render_workspace` 的页面包装：中央面板 + 可滚动内容区 +
/// 页头（设备信息页自带页头）。每次渲染后清空纹理增量，返回绘制的图元数。
fn render_page(
    ctx: &egui::Context,
    workspace: Workspace,
    mut body: impl FnMut(&mut egui::Ui),
) -> usize {
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt(("ui-smoke-scroll", workspace.index()))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if workspace != Workspace::DeviceInfo {
                        widgets::page_header(ui, workspace.label(), workspace.description());
                    }
                    body(ui);
                });
        });
    });
    output.textures_delta.clear();
    output.shapes.len()
}

/// 仪表盘主体：指标卡 + 后端状态表（纯内存快照，不访问设备）。
fn dashboard_body(ui: &mut egui::Ui, deps: &WorkspaceDeps) {
    let snapshot = BackendProbeSource::from_deps(deps).snapshot();
    let cards = dashboard::overview_cards(&snapshot, &OverviewSummary::default());
    ui.horizontal_wrapped(|ui| {
        for card in &cards {
            widgets::metric_card(ui, &card.title, &card.value, &card.hint, card.tone);
        }
    });
    let rows = deps.backend_rows();
    let rows: Vec<(&str, &ProbeStatus)> =
        rows.iter().map(|(name, status)| (*name, status)).collect();
    widgets::probe_table(ui, &rows);
}

#[test]
fn every_workspace_page_renders_headless_without_panic() {
    let ctx = egui::Context::default();
    theme::apply_theme(&ctx, ThemeMode::Dark);

    let mut deps = WorkspaceDeps::demo();
    let mut state = Workspaces::default();
    let mut logs = NotificationRing::new(100);
    logs.push(NotifyLevel::Info, "烟测日志：仅内存，不访问设备");
    let clock = SystemClock;

    assert_eq!(Workspace::ALL.len(), 10, "导航应为 10 项");
    for workspace in Workspace::ALL {
        let shapes = match workspace {
            Workspace::Dashboard => render_page(&ctx, workspace, |ui| dashboard_body(ui, &deps)),
            Workspace::DeviceInfo => render_page(&ctx, workspace, |ui| {
                workspaces::device_info::ui(&mut state.device_info, deps.device.as_mut(), ui);
            }),
            Workspace::PinConfigReset => render_page(&ctx, workspace, |ui| {
                workspaces::ctap::ui_pin_config(&mut state.ctap, deps.device.as_mut(), ui);
            }),
            Workspace::Passkey => render_page(&ctx, workspace, |ui| {
                workspaces::ctap::ui_passkey(&mut state.ctap, deps.device.as_mut(), ui);
            }),
            Workspace::Oath => render_page(&ctx, workspace, |ui| {
                workspaces::oath::ui(&mut state.oath, &mut deps.oath, &clock, ui);
            }),
            Workspace::PhyLed => render_page(&ctx, workspace, |ui| {
                workspaces::phy::ui(&mut state.phy, deps.phy.as_mut(), ui);
            }),
            Workspace::BackupRestoreFlash => render_page(&ctx, workspace, |ui| {
                // 演示后端：备份/恢复/刷机等写真实文件的操作禁用。
                workspaces::backup::ui(&mut state.backup, &deps.picotool, !deps.demo, ui);
            }),
            Workspace::OfflineAudit => render_page(&ctx, workspace, |ui| {
                workspaces::offline::ui(&mut state.offline, ui);
            }),
            Workspace::Logs => render_page(&ctx, workspace, |ui| {
                workspaces::log::ui(&logs, ui);
            }),
            Workspace::HelpAbout => render_page(&ctx, workspace, |ui| {
                workspaces::help::ui(ui);
            }),
        };
        // 不只是“没 panic”：页面确实绘制了内容。
        assert!(shapes > 0, "{} 页面没有任何绘制输出", workspace.label());
    }

    // 设备信息页首帧应自动加载（内存 fake）。
    assert!(state.device_info.loaded, "设备信息页首帧应自动加载");
}

/// 浅色主题使用另一套设计令牌：关键页面在浅色下也必须能渲染。
#[test]
fn pages_render_in_light_theme() {
    let ctx = egui::Context::default();
    theme::apply_theme(&ctx, ThemeMode::Light);

    let mut deps = WorkspaceDeps::demo();
    let mut state = Workspaces::default();

    render_page(&ctx, Workspace::Dashboard, |ui| dashboard_body(ui, &deps));
    render_page(&ctx, Workspace::DeviceInfo, |ui| {
        workspaces::device_info::ui(&mut state.device_info, deps.device.as_mut(), ui);
    });
    render_page(&ctx, Workspace::PinConfigReset, |ui| {
        workspaces::ctap::ui_pin_config(&mut state.ctap, deps.device.as_mut(), ui);
    });
    render_page(&ctx, Workspace::HelpAbout, |ui| {
        workspaces::help::ui(ui);
    });
}
