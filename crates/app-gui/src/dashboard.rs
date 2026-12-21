use crate::icons::IconKind;
use crate::widgets::BadgeTone;

/// 单项探测状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    /// 探测成功，携带摘要文本。
    Ok(String),
    /// 功能不可用/未检测到（非崩溃）。
    Unavailable(String),
    /// 探测失败（已隔离，不影响其他项）。
    Error(String),
}

impl ProbeStatus {
    pub fn ok(msg: impl Into<String>) -> Self {
        Self::Ok(msg.into())
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::Unavailable(msg.into())
    }

    pub fn error(msg: impl Into<String>) -> Self {
        Self::Error(msg.into())
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok(_) => "正常",
            Self::Unavailable(_) => "不可用",
            Self::Error(_) => "错误",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Ok(m) | Self::Unavailable(m) | Self::Error(m) => m,
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(_))
    }
}

/// 仪表盘探测快照。各字段独立，失败隔离。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardSnapshot {
    pub device: ProbeStatus,
    pub pcsc: ProbeStatus,
    pub tools: ProbeStatus,
    pub audit_backend: ProbeStatus,
    pub oath_summary: ProbeStatus,
}

impl DashboardSnapshot {
    /// 默认快照：不访问真实设备，全部给出中文原因。
    pub fn unavailable_default() -> Self {
        Self {
            device: ProbeStatus::unavailable("未检测到 FIDO 设备（请检查插入或 hidraw 权限）"),
            pcsc: ProbeStatus::unavailable("未检测到 PC/SC 读卡器（请检查 pcscd/libccid）"),
            tools: ProbeStatus::unavailable("未加载工具状态（后续工作区接入）"),
            audit_backend: ProbeStatus::unavailable("未检测到 PIN 审计后端（后续工作区接入）"),
            oath_summary: ProbeStatus::unavailable(
                "未加载 OATH 摘要（按 r 刷新或进入 OATH 工作区）",
            ),
        }
    }

    /// 用于展示的行列表（标题, 状态）。
    pub fn rows(&self) -> Vec<(&'static str, &ProbeStatus)> {
        vec![
            ("FIDO 设备", &self.device),
            ("PC/SC", &self.pcsc),
            ("脚本与工具", &self.tools),
            ("PIN 审计后端", &self.audit_backend),
            ("OATH 摘要", &self.oath_summary),
        ]
    }
}

impl Default for DashboardSnapshot {
    fn default() -> Self {
        Self::unavailable_default()
    }
}

// ---------------------------------------------------------------------------
// 概览指标卡
// ---------------------------------------------------------------------------

/// 摘要尚未加载时的占位数值。
pub const METRIC_PLACEHOLDER: &str = "—";

/// 仪表盘指标卡（纯数据，便于测试值与色调）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricCard {
    pub title: String,
    pub value: String,
    pub hint: String,
    pub tone: BadgeTone,
    /// 指标语义图标（设备/锁/OATH 时钟/钥匙）。
    pub icon: IconKind,
}

/// 来自各工作区的只读摘要：`None` 表示尚未读取，指标卡显示占位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OverviewSummary {
    /// PIN 是否已设置。
    pub pin_set: Option<bool>,
    /// PIN 剩余重试次数。
    pub pin_retries: Option<u8>,
    /// OATH 账户数。
    pub oath_accounts: Option<usize>,
    /// resident 凭据数。
    pub resident_credentials: Option<usize>,
}

/// 概览指标卡：设备连接、PIN 状态、OATH 账户、resident 凭据。
pub fn overview_cards(snapshot: &DashboardSnapshot, summary: &OverviewSummary) -> Vec<MetricCard> {
    vec![
        device_metric(&snapshot.device),
        pin_metric(summary),
        oath_metric(summary),
        resident_metric(summary),
    ]
}

fn device_metric(status: &ProbeStatus) -> MetricCard {
    let (value, tone) = match status {
        ProbeStatus::Ok(_) => ("已连接", BadgeTone::Success),
        ProbeStatus::Unavailable(_) => ("未连接", BadgeTone::Neutral),
        ProbeStatus::Error(_) => ("探测失败", BadgeTone::Danger),
    };
    MetricCard {
        title: "设备连接".to_owned(),
        value: value.to_owned(),
        hint: status.message().to_owned(),
        tone,
        icon: IconKind::Device,
    }
}

fn pin_metric(summary: &OverviewSummary) -> MetricCard {
    let (value, hint, tone) = match (summary.pin_set, summary.pin_retries) {
        (Some(true), Some(0)) => (
            "已锁定",
            "剩余重试 0 次：请断电重启（power cycle）后再试",
            BadgeTone::Danger,
        ),
        (Some(false), _) => ("未设置", "可在“安全与配置”中设置 PIN", BadgeTone::Warning),
        (Some(true), Some(retries)) => (
            "已设置",
            if retries <= 3 {
                "剩余重试次数偏低"
            } else {
                "PIN 状态正常"
            },
            if retries <= 3 {
                BadgeTone::Warning
            } else {
                BadgeTone::Success
            },
        ),
        (Some(true), None) => ("已设置", "剩余重试次数未知", BadgeTone::Success),
        (None, Some(0)) => ("未知", "剩余重试 0 次", BadgeTone::Danger),
        (None, Some(_)) => ("未知", "尚未读取 PIN 状态", BadgeTone::Neutral),
        (None, None) => ("未知", "尚未读取设备信息", BadgeTone::Neutral),
    };
    MetricCard {
        title: "PIN 状态".to_owned(),
        value: value.to_owned(),
        hint: hint.to_owned(),
        tone,
        icon: IconKind::Lock,
    }
}

fn oath_metric(summary: &OverviewSummary) -> MetricCard {
    match summary.oath_accounts {
        Some(count) => MetricCard {
            title: "OATH 账户".to_owned(),
            value: format!("{count} 个"),
            hint: "TOTP / HOTP 账户".to_owned(),
            tone: BadgeTone::Info,
            icon: IconKind::Oath,
        },
        None => MetricCard {
            title: "OATH 账户".to_owned(),
            value: METRIC_PLACEHOLDER.to_owned(),
            hint: "进入 OATH 页后加载".to_owned(),
            tone: BadgeTone::Neutral,
            icon: IconKind::Oath,
        },
    }
}

fn resident_metric(summary: &OverviewSummary) -> MetricCard {
    match summary.resident_credentials {
        Some(count) => MetricCard {
            title: "resident 凭据".to_owned(),
            value: format!("{count} 条"),
            hint: "Passkey 页加载后更新".to_owned(),
            tone: BadgeTone::Info,
            icon: IconKind::Passkey,
        },
        None => MetricCard {
            title: "resident 凭据".to_owned(),
            value: METRIC_PLACEHOLDER.to_owned(),
            hint: "进入 Passkey 页后加载".to_owned(),
            tone: BadgeTone::Neutral,
            icon: IconKind::Passkey,
        },
    }
}

/// 探测源 trait：GUI/TUI 通过它注入探测结果，测试可注入 fake。
pub trait ProbeSource {
    fn probe(&self) -> DashboardSnapshot;
}

/// 默认探测源：不触碰真实设备/备份，仅返回不可用原因。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProbeSource;

impl ProbeSource for NoopProbeSource {
    fn probe(&self) -> DashboardSnapshot {
        DashboardSnapshot::unavailable_default()
    }
}

/// 固定结果探测源（测试/演示用）。
#[derive(Debug, Clone)]
pub struct StaticProbeSource {
    snapshot: DashboardSnapshot,
}

impl StaticProbeSource {
    pub fn new(snapshot: DashboardSnapshot) -> Self {
        Self { snapshot }
    }
}

impl ProbeSource for StaticProbeSource {
    fn probe(&self) -> DashboardSnapshot {
        self.snapshot.clone()
    }
}

/// 安全地执行单项探测：捕获 panic/错误并转换为中文错误状态。
pub fn isolate_probe<F>(name: &str, f: F) -> ProbeStatus
where
    F: FnOnce() -> Result<String, String> + std::panic::UnwindSafe,
{
    match std::panic::catch_unwind(f) {
        Ok(Ok(msg)) => ProbeStatus::ok(msg),
        Ok(Err(err)) => ProbeStatus::error(format!("{name}探测失败：{err}")),
        Err(_) => ProbeStatus::error(format!("{name}探测异常：内部错误已隔离")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_snapshot_has_chinese_reasons() {
        let snap = DashboardSnapshot::default();
        assert!(!snap.device.is_ok());
        assert!(snap.device.message().contains("未检测到"));
        assert!(snap.pcsc.message().contains("PC/SC"));
        assert!(snap.oath_summary.message().contains("OATH"));
    }

    #[test]
    fn rows_cover_all_fields() {
        let snap = DashboardSnapshot::default();
        let rows = snap.rows();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].0, "FIDO 设备");
        assert_eq!(rows[4].0, "OATH 摘要");
    }

    #[test]
    fn static_probe_source_returns_snapshot() {
        let snap = DashboardSnapshot {
            device: ProbeStatus::ok("PicoKey"),
            pcsc: ProbeStatus::unavailable("无"),
            tools: ProbeStatus::error("坏了"),
            audit_backend: ProbeStatus::ok("sha-ni"),
            oath_summary: ProbeStatus::ok("3 个账户"),
        };
        let src = StaticProbeSource::new(snap.clone());
        assert_eq!(src.probe(), snap);
    }

    #[test]
    fn isolate_probe_catches_panic() {
        let status = isolate_probe("设备", || -> Result<String, String> {
            panic!("boom");
        });
        match status {
            ProbeStatus::Error(msg) => {
                assert!(msg.contains("设备探测异常"));
                assert!(msg.contains("已隔离"));
            }
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[test]
    fn isolate_probe_maps_err() {
        let status = isolate_probe("PCSC", || Err("权限不足".to_owned()));
        assert_eq!(
            status,
            ProbeStatus::Error("PCSC探测失败：权限不足".to_owned())
        );
    }

    #[test]
    fn isolate_probe_maps_ok() {
        let status = isolate_probe("工具", || Ok("picokey-oath 可用".to_owned()));
        assert_eq!(status, ProbeStatus::Ok("picokey-oath 可用".to_owned()));
    }

    fn all_ok_snapshot() -> DashboardSnapshot {
        DashboardSnapshot {
            device: ProbeStatus::ok("PicoKey 8.2"),
            pcsc: ProbeStatus::ok("OATH applet"),
            tools: ProbeStatus::ok("picotool"),
            audit_backend: ProbeStatus::ok("sha-ni"),
            oath_summary: ProbeStatus::ok("OATH v1.0"),
        }
    }

    #[test]
    fn overview_cards_without_device_use_placeholders() {
        let cards = overview_cards(&DashboardSnapshot::default(), &OverviewSummary::default());
        assert_eq!(cards.len(), 4);
        assert_eq!(
            cards.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(),
            ["设备连接", "PIN 状态", "OATH 账户", "resident 凭据"]
        );

        assert_eq!(cards[0].value, "未连接");
        assert_eq!(cards[0].tone, BadgeTone::Neutral);
        assert!(cards[0].hint.contains("未检测到"));

        assert_eq!(cards[1].value, "未知");
        assert_eq!(cards[1].tone, BadgeTone::Neutral);

        for card in &cards[2..] {
            assert_eq!(card.value, METRIC_PLACEHOLDER);
            assert_eq!(card.tone, BadgeTone::Neutral);
            assert!(!card.hint.is_empty());
        }
    }

    #[test]
    fn overview_cards_use_semantic_icons() {
        let cards = overview_cards(&DashboardSnapshot::default(), &OverviewSummary::default());
        assert_eq!(
            cards.iter().map(|card| card.icon).collect::<Vec<_>>(),
            [
                IconKind::Device,
                IconKind::Lock,
                IconKind::Oath,
                IconKind::Passkey,
            ]
        );
        // 图标不随数值/色调变化：三态数据下仍保持同一映射。
        let summary = OverviewSummary {
            pin_set: Some(true),
            pin_retries: Some(0),
            oath_accounts: Some(3),
            resident_credentials: Some(2),
        };
        let cards = overview_cards(&all_ok_snapshot(), &summary);
        assert_eq!(cards[0].icon, IconKind::Device);
        assert_eq!(cards[1].icon, IconKind::Lock);
        assert_eq!(cards[2].icon, IconKind::Oath);
        assert_eq!(cards[3].icon, IconKind::Passkey);
    }

    #[test]
    fn overview_cards_all_normal_show_values_and_tones() {
        let summary = OverviewSummary {
            pin_set: Some(true),
            pin_retries: Some(5),
            oath_accounts: Some(3),
            resident_credentials: Some(2),
        };
        let cards = overview_cards(&all_ok_snapshot(), &summary);
        assert_eq!(cards[0].value, "已连接");
        assert_eq!(cards[0].tone, BadgeTone::Success);
        assert_eq!(cards[1].value, "已设置");
        assert_eq!(cards[1].tone, BadgeTone::Success);
        assert_eq!(cards[2].value, "3 个");
        assert_eq!(cards[2].tone, BadgeTone::Info);
        assert_eq!(cards[3].value, "2 条");
        assert_eq!(cards[3].tone, BadgeTone::Info);
    }

    #[test]
    fn overview_cards_pin_locked_is_danger() {
        let summary = OverviewSummary {
            pin_set: Some(true),
            pin_retries: Some(0),
            ..OverviewSummary::default()
        };
        let cards = overview_cards(&all_ok_snapshot(), &summary);
        let pin = &cards[1];
        assert_eq!(pin.value, "已锁定");
        assert_eq!(pin.tone, BadgeTone::Danger);
        assert!(pin.hint.contains("power cycle"));
    }

    #[test]
    fn overview_cards_low_retries_warn_and_unset_pin_warns() {
        let low = OverviewSummary {
            pin_set: Some(true),
            pin_retries: Some(2),
            ..OverviewSummary::default()
        };
        assert_eq!(
            overview_cards(&all_ok_snapshot(), &low)[1].tone,
            BadgeTone::Warning
        );

        let unset = OverviewSummary {
            pin_set: Some(false),
            ..OverviewSummary::default()
        };
        let pin = &overview_cards(&all_ok_snapshot(), &unset)[1];
        assert_eq!(pin.value, "未设置");
        assert_eq!(pin.tone, BadgeTone::Warning);
    }

    #[test]
    fn overview_cards_device_error_is_danger() {
        let snapshot = DashboardSnapshot {
            device: ProbeStatus::error("权限不足"),
            ..DashboardSnapshot::default()
        };
        let cards = overview_cards(&snapshot, &OverviewSummary::default());
        assert_eq!(cards[0].value, "探测失败");
        assert_eq!(cards[0].tone, BadgeTone::Danger);
        assert_eq!(cards[0].hint, "权限不足");
    }
}
