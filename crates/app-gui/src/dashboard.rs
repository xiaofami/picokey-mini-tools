use crate::icons::IconKind;
use crate::widgets::{BadgeTone, EMPTY_VALUE_PLACEHOLDER};
use core_ctap::{AuthenticatorInfo, DeviceDescriptor};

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

/// 指标卡语义色调：与徽章共用同一套语义色（成功/警告/危险/中性/信息）。
pub type BadgeOrMetricTone = BadgeTone;

/// 仪表盘指标卡（纯数据，便于测试值与色调）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricCard {
    pub title: String,
    pub value: String,
    /// 补充说明（tooltip 或次级提示）。
    pub hint: String,
    /// 一行说明小字（如“已连接 FIDO HID 设备”“未读取”）。
    pub detail: String,
    pub tone: BadgeOrMetricTone,
    /// 指标语义图标（设备/锁/OATH 时钟/钥匙）。
    pub icon: IconKind,
}

/// 来自各工作区的只读摘要：`None` 表示尚未读取，指标卡显示占位。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OverviewSummary {
    /// PIN 是否已设置。
    pub pin_set: Option<bool>,
    /// PIN 剩余重试次数。
    pub pin_retries: Option<u8>,
    /// OATH 账户数。
    pub oath_accounts: Option<usize>,
    /// resident 凭据数。
    pub resident_credentials: Option<usize>,
    /// 设备固件短版本（如 `8.2.0`）；未读取为 `None`。
    pub firmware: Option<String>,
    /// AAGUID 短值（前 8 个字符 + 省略号）；未读取为 `None`。
    pub aaguid: Option<String>,
    /// PIN / 设备信息读取失败时的中文原因。
    pub pin_note: Option<String>,
}

/// 固件短版本：`major.minor.0`（如 `0x0802` → `8.2.0`）。
pub fn short_firmware(version: Option<u32>) -> Option<String> {
    version.map(|v| format!("{}.{}.0", v >> 8, v & 0xFF))
}

/// AAGUID 短值：前 8 个字符 + 省略号（不超过 8 字符则原样）。
pub fn short_aaguid(aaguid_hex: &str) -> String {
    if aaguid_hex.chars().count() > 8 {
        let head: String = aaguid_hex.chars().take(8).collect();
        format!("{head}…")
    } else {
        aaguid_hex.to_owned()
    }
}

/// 概览指标卡：设备连接、PIN 状态、OATH 账户、resident 凭据。
pub fn overview_cards(snapshot: &DashboardSnapshot, summary: &OverviewSummary) -> Vec<MetricCard> {
    vec![
        device_metric(&snapshot.device, summary),
        pin_metric(summary),
        oath_metric(summary),
        resident_metric(summary),
    ]
}

/// 设备摘要文本：固件版本 + AAGUID 短值（有哪项显示哪项）。
pub fn device_summary_text(summary: &OverviewSummary) -> Option<String> {
    match (&summary.firmware, &summary.aaguid) {
        (Some(firmware), Some(aaguid)) => Some(format!("固件 {firmware} · AAGUID {aaguid}")),
        (Some(firmware), None) => Some(format!("固件 {firmware}")),
        (None, Some(aaguid)) => Some(format!("AAGUID {aaguid}")),
        (None, None) => None,
    }
}

fn device_metric(status: &ProbeStatus, summary: &OverviewSummary) -> MetricCard {
    let (value, tone, detail) = match status {
        ProbeStatus::Ok(_) => ("已连接", BadgeOrMetricTone::Success, "已连接 FIDO HID 设备"),
        ProbeStatus::Unavailable(_) => ("未连接", BadgeOrMetricTone::Neutral, "未检测到设备"),
        ProbeStatus::Error(_) => ("探测失败", BadgeOrMetricTone::Danger, "后端探测异常"),
    };
    MetricCard {
        title: "设备连接".to_owned(),
        value: value.to_owned(),
        hint: device_summary_text(summary).unwrap_or_else(|| status.message().to_owned()),
        detail: detail.to_owned(),
        tone,
        icon: IconKind::Device,
    }
}

fn pin_metric(summary: &OverviewSummary) -> MetricCard {
    let (value, detail, hint, tone) = match (summary.pin_set, summary.pin_retries) {
        (Some(true), Some(0)) => (
            "已锁定",
            "剩余重试 0 次".to_owned(),
            "请断电重启（power cycle）后再试".to_owned(),
            BadgeOrMetricTone::Danger,
        ),
        (Some(false), _) => (
            "未设置",
            "尚未设置 PIN".to_owned(),
            "可在“安全与配置”中设置 PIN".to_owned(),
            BadgeOrMetricTone::Warning,
        ),
        (Some(true), Some(retries)) => (
            "已设置",
            format!("剩余重试 {retries} 次"),
            if retries <= 3 {
                "剩余重试次数偏低".to_owned()
            } else {
                "PIN 状态正常".to_owned()
            },
            if retries <= 3 {
                BadgeOrMetricTone::Warning
            } else {
                BadgeOrMetricTone::Success
            },
        ),
        (Some(true), None) => (
            "已设置",
            "剩余重试未知".to_owned(),
            "PIN 已设置".to_owned(),
            BadgeOrMetricTone::Success,
        ),
        (None, Some(0)) => (
            "未知",
            "剩余重试 0 次".to_owned(),
            "PIN 可能已锁定，请谨慎尝试".to_owned(),
            BadgeOrMetricTone::Danger,
        ),
        (None, Some(retries)) => (
            "未知",
            format!("剩余重试 {retries} 次"),
            "尚未读取 PIN 设置状态".to_owned(),
            BadgeOrMetricTone::Neutral,
        ),
        (None, None) => (
            "未知",
            summary
                .pin_note
                .clone()
                .unwrap_or_else(|| "未读取".to_owned()),
            summary
                .pin_note
                .clone()
                .unwrap_or_else(|| "尚未读取设备信息".to_owned()),
            BadgeOrMetricTone::Neutral,
        ),
    };
    MetricCard {
        title: "PIN 状态".to_owned(),
        value: value.to_owned(),
        hint,
        detail,
        tone,
        icon: IconKind::Lock,
    }
}

fn oath_metric(summary: &OverviewSummary) -> MetricCard {
    match summary.oath_accounts {
        Some(count) => MetricCard {
            title: "OATH 账户".to_owned(),
            value: format!("{count} 个"),
            hint: "已从 OATH 卡读取".to_owned(),
            detail: "TOTP / HOTP 账户".to_owned(),
            tone: BadgeOrMetricTone::Info,
            icon: IconKind::Oath,
        },
        None => MetricCard {
            title: "OATH 账户".to_owned(),
            value: METRIC_PLACEHOLDER.to_owned(),
            hint: "进入 OATH 页后加载".to_owned(),
            detail: "未加载".to_owned(),
            tone: BadgeOrMetricTone::Neutral,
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
            detail: "已读取 resident 凭据".to_owned(),
            tone: BadgeOrMetricTone::Info,
            icon: IconKind::Passkey,
        },
        None => MetricCard {
            title: "resident 凭据".to_owned(),
            value: METRIC_PLACEHOLDER.to_owned(),
            hint: "进入 Passkey 页后加载".to_owned(),
            detail: "未加载".to_owned(),
            tone: BadgeOrMetricTone::Neutral,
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

// ---------------------------------------------------------------------------
// 设备概览与相对时间（仪表盘填充信息）
// ---------------------------------------------------------------------------

/// 仪表盘“设备概览”卡的数据：只来自设备描述与 getInfo，不含任何 secret。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceOverview {
    /// 产品名（HID 描述）。
    pub product: Option<String>,
    /// 设备路径（如 `/dev/hidraw0`）。
    pub path: Option<String>,
    /// `vid:pid`（十六进制，可复制）。
    pub vid_pid: Option<String>,
    /// 短固件版本（`major.minor.0`）。
    pub firmware: Option<String>,
    /// 短 AAGUID（前 8 字符 + 省略号，悬停显示全文）。
    pub aaguid_short: Option<String>,
    /// 完整 AAGUID。
    pub aaguid_full: Option<String>,
    /// 支持的 CTAP/FIDO 版本。
    pub versions: Vec<String>,
    /// 支持的扩展。
    pub extensions: Vec<String>,
}

impl DeviceOverview {
    /// 从已加载的设备描述与 getInfo 结果映射；任一缺失时对应字段为 `None`。
    pub fn from_parts(
        descriptor: Option<&DeviceDescriptor>,
        info: Option<&AuthenticatorInfo>,
    ) -> Self {
        let provided = |value: &str| {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        };
        Self {
            product: descriptor.and_then(|descriptor| provided(&descriptor.product)),
            path: descriptor.and_then(|descriptor| provided(&descriptor.path)),
            vid_pid: descriptor.map(DeviceDescriptor::vid_pid),
            firmware: info.and_then(|info| short_firmware(info.firmware_version)),
            aaguid_short: info.map(|info| short_aaguid(&info.aaguid_hex())),
            aaguid_full: info.map(AuthenticatorInfo::aaguid_hex),
            versions: info.map(|info| info.versions.clone()).unwrap_or_default(),
            extensions: info.map(|info| info.extensions.clone()).unwrap_or_default(),
        }
    }

    /// 基本信息行（产品名/路径）；缺失值统一为占位文本。
    pub fn info_rows(&self) -> Vec<(&'static str, &str)> {
        vec![
            (
                "产品名",
                self.product.as_deref().unwrap_or(EMPTY_VALUE_PLACEHOLDER),
            ),
            (
                "路径",
                self.path.as_deref().unwrap_or(EMPTY_VALUE_PLACEHOLDER),
            ),
        ]
    }

    /// 是否完全没有任何设备数据（全部字段缺失）。
    pub fn is_empty(&self) -> bool {
        self.product.is_none()
            && self.path.is_none()
            && self.vid_pid.is_none()
            && self.firmware.is_none()
            && self.aaguid_short.is_none()
            && self.versions.is_empty()
            && self.extensions.is_empty()
    }
}

/// 相对时间文本（最近操作列表用）：刚刚 / N 秒前 / N 分钟前 / N 小时前 / N 天前。
///
/// 时钟回拨（`then > now`）按“刚刚”处理，不产生负数。
pub fn relative_time(now: u64, then: u64) -> String {
    let delta = now.saturating_sub(then);
    match delta {
        0..=9 => "刚刚".to_owned(),
        10..=59 => format!("{delta} 秒前"),
        60..=3599 => format!("{} 分钟前", delta / 60),
        3600..=86_399 => format!("{} 小时前", delta / 3600),
        _ => format!("{} 天前", delta / 86_400),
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
            ..OverviewSummary::default()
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
            ..OverviewSummary::default()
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

    #[test]
    fn device_metric_tones_cover_three_probe_states() {
        let ok = DashboardSnapshot {
            device: ProbeStatus::ok("已连接"),
            ..DashboardSnapshot::default()
        };
        let unavailable = DashboardSnapshot::default();
        let error = DashboardSnapshot {
            device: ProbeStatus::error("坏了"),
            ..DashboardSnapshot::default()
        };
        let tone = |snapshot: &DashboardSnapshot| {
            overview_cards(snapshot, &OverviewSummary::default())[0].tone
        };
        assert_eq!(tone(&ok), BadgeOrMetricTone::Success);
        assert_eq!(tone(&unavailable), BadgeOrMetricTone::Neutral);
        assert_eq!(tone(&error), BadgeOrMetricTone::Danger);
        assert_eq!(
            overview_cards(&unavailable, &OverviewSummary::default())[0].detail,
            "未检测到设备"
        );
    }

    #[test]
    fn overview_fields_feed_device_card() {
        let summary = OverviewSummary {
            firmware: Some("8.2.0".to_owned()),
            aaguid: Some("01234567…".to_owned()),
            ..OverviewSummary::default()
        };
        let card = &overview_cards(&all_ok_snapshot(), &summary)[0];
        assert!(card.hint.contains("固件 8.2.0"));
        assert!(card.hint.contains("AAGUID 01234567…"));

        // 只有一项时也只显示该项。
        let firmware_only = OverviewSummary {
            firmware: Some("1.0.0".to_owned()),
            ..OverviewSummary::default()
        };
        assert_eq!(
            device_summary_text(&firmware_only).as_deref(),
            Some("固件 1.0.0")
        );
        assert_eq!(device_summary_text(&OverviewSummary::default()), None);

        assert_eq!(short_firmware(Some(0x0802)).as_deref(), Some("8.2.0"));
        assert_eq!(short_firmware(None), None);
        assert_eq!(short_aaguid("0123456789abcdef"), "01234567…");
        assert_eq!(short_aaguid("01234567"), "01234567");
        assert_eq!(short_aaguid(""), "");
    }

    #[test]
    fn pin_metric_handles_unknown_set_and_locked() {
        // info 未知：中性，说明“未读取”。
        let unknown = &overview_cards(&all_ok_snapshot(), &OverviewSummary::default())[1];
        assert_eq!(unknown.value, "未知");
        assert_eq!(unknown.tone, BadgeOrMetricTone::Neutral);
        assert_eq!(unknown.detail, "未读取");

        // 读取失败：保留中文原因。
        let failed = OverviewSummary {
            pin_note: Some("读取设备信息失败：权限不足".to_owned()),
            ..OverviewSummary::default()
        };
        let failed = &overview_cards(&all_ok_snapshot(), &failed)[1];
        assert_eq!(failed.value, "未知");
        assert_eq!(failed.tone, BadgeOrMetricTone::Neutral);
        assert_eq!(failed.detail, "读取设备信息失败：权限不足");

        // 已设置且重试充足：成功。
        let set = OverviewSummary {
            pin_set: Some(true),
            pin_retries: Some(8),
            ..OverviewSummary::default()
        };
        let set = &overview_cards(&all_ok_snapshot(), &set)[1];
        assert_eq!(set.value, "已设置");
        assert_eq!(set.tone, BadgeOrMetricTone::Success);
        assert_eq!(set.detail, "剩余重试 8 次");

        // 锁定：危险。
        let locked = OverviewSummary {
            pin_set: Some(true),
            pin_retries: Some(0),
            ..OverviewSummary::default()
        };
        let locked = &overview_cards(&all_ok_snapshot(), &locked)[1];
        assert_eq!(locked.value, "已锁定");
        assert_eq!(locked.tone, BadgeOrMetricTone::Danger);
        assert!(locked.hint.contains("power cycle"));
    }

    #[test]
    fn every_metric_card_has_detail_and_hint() {
        let cards = overview_cards(&all_ok_snapshot(), &OverviewSummary::default());
        for card in &cards {
            assert!(!card.detail.is_empty(), "{} 缺少说明", card.title);
            assert!(!card.hint.is_empty(), "{} 缺少提示", card.title);
        }
    }

    #[test]
    fn device_overview_maps_descriptor_and_info() {
        let descriptor = DeviceDescriptor {
            product: "PicoKey".to_owned(),
            path: "/dev/hidraw0".to_owned(),
            vendor_id: 0x1209,
            product_id: 0x0001,
        };
        let info = AuthenticatorInfo {
            firmware_version: Some(0x0802),
            versions: vec!["FIDO_2_0".to_owned(), "FIDO_2_1".to_owned()],
            extensions: vec!["hmac-secret".to_owned()],
            ..AuthenticatorInfo::default()
        };
        let overview = DeviceOverview::from_parts(Some(&descriptor), Some(&info));
        assert_eq!(overview.product.as_deref(), Some("PicoKey"));
        assert_eq!(overview.path.as_deref(), Some("/dev/hidraw0"));
        assert_eq!(overview.vid_pid.as_deref(), Some("1209:0001"));
        assert_eq!(overview.firmware.as_deref(), Some("8.2.0"));
        assert!(overview.aaguid_short.as_deref().unwrap().ends_with('…'));
        assert_eq!(overview.aaguid_full.as_deref().unwrap().len(), 32);
        assert_eq!(overview.versions, ["FIDO_2_0", "FIDO_2_1"]);
        assert_eq!(overview.extensions, ["hmac-secret"]);
        assert!(!overview.is_empty());

        // 缺失数据：全部为 None/空，行使用占位文本。
        let empty = DeviceOverview::from_parts(None, None);
        assert!(empty.is_empty());
        assert!(empty.versions.is_empty());
        let rows = empty.info_rows();
        assert_eq!(rows.len(), 2);
        for (_, value) in rows {
            assert_eq!(value, EMPTY_VALUE_PLACEHOLDER);
        }

        // 空字符串也按缺失处理。
        let blank = DeviceDescriptor::default();
        let overview = DeviceOverview::from_parts(Some(&blank), None);
        assert_eq!(overview.product, None);
        assert_eq!(overview.path, None);
    }

    #[test]
    fn relative_time_buckets() {
        assert_eq!(relative_time(100, 100), "刚刚");
        assert_eq!(relative_time(109, 100), "刚刚");
        assert_eq!(relative_time(110, 100), "10 秒前");
        assert_eq!(relative_time(159, 100), "59 秒前");
        assert_eq!(relative_time(160, 100), "1 分钟前");
        assert_eq!(relative_time(3_699, 100), "59 分钟前");
        assert_eq!(relative_time(3_700, 100), "1 小时前");
        assert_eq!(relative_time(86_499, 100), "23 小时前");
        assert_eq!(relative_time(86_500, 100), "1 天前");
        // 时钟回拨不产生负数。
        assert_eq!(relative_time(0, 100), "刚刚");
    }
}
