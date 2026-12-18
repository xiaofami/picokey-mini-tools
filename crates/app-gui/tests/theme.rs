use app_gui::app::{handle_cli_args, AppState, Workspace};
use app_gui::dashboard::{DashboardSnapshot, ProbeStatus, StaticProbeSource};
use app_gui::notifications::{NotificationRing, NotifyLevel};
use app_gui::theme::{self, LayoutBreakpoints, ThemeMode};

#[test]
fn theme_toggle_and_labels() {
    let mut mode = ThemeMode::Dark;
    mode = mode.toggle();
    assert_eq!(mode, ThemeMode::Light);
    assert_eq!(mode.label(), "浅色");
    mode = mode.toggle();
    assert_eq!(mode, ThemeMode::Dark);
    assert_eq!(mode.label(), "深色");
}

#[test]
fn layout_breakpoints_drive_sidebar_width() {
    let bp = LayoutBreakpoints::default();
    assert!(theme::is_compact_layout(800.0, bp));
    assert!(!theme::is_compact_layout(1400.0, bp));
    assert_eq!(theme::sidebar_width(800.0, bp), 180.0);
    assert_eq!(theme::sidebar_width(1400.0, bp), 240.0);
}

#[test]
fn route_navigation_changes_active_workspace() {
    let mut state = AppState::default();
    assert_eq!(state.active, Workspace::Dashboard);
    state.navigate(Workspace::Oath);
    assert_eq!(state.active, Workspace::Oath);
    state.navigate(Workspace::HelpAbout);
    assert_eq!(state.active, Workspace::HelpAbout);
}

#[test]
fn notification_ring_caps_and_redacts_sensitive_values() {
    let mut ring = NotificationRing::new(2);
    ring.push(NotifyLevel::Info, "ok");
    ring.push(NotifyLevel::Warn, "PIN=123456");
    ring.push(NotifyLevel::Error, "access_code: secret");
    // cap=2, oldest dropped
    assert_eq!(ring.len(), 2);
    let msgs: Vec<String> = ring.items().map(|n| n.message.clone()).collect();
    assert!(msgs.iter().all(|m| !m.contains("123456")));
    assert!(msgs.iter().all(|m| !m.contains("secret")));
    assert!(msgs.iter().any(|m| m.contains("[已脱敏]")));
}

#[test]
fn dashboard_refresh_uses_injected_probe() {
    let mut state = AppState::default();
    let snap = DashboardSnapshot {
        device: ProbeStatus::ok("PicoKey 8.2"),
        pcsc: ProbeStatus::unavailable("未检测到 PC/SC"),
        tools: ProbeStatus::ok("picokey-oath 可用"),
        audit_backend: ProbeStatus::ok("sha-ni"),
        oath_summary: ProbeStatus::ok("2 个账户"),
    };
    let probe = StaticProbeSource::new(snap.clone());
    state.refresh_dashboard(&probe);
    assert_eq!(state.dashboard, snap);
    assert_eq!(state.dashboard.device.message(), "PicoKey 8.2");
}

#[test]
fn cli_args_do_not_start_gui() {
    assert_eq!(handle_cli_args(["picokey-gui", "--help"]), Some(0));
    assert_eq!(handle_cli_args(["picokey-gui", "--version"]), Some(0));
    assert_eq!(handle_cli_args(["picokey-gui"]), None);
}
