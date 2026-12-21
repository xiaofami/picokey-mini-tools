//! 工作区：按 TUI 主菜单映射的 CTAP / OATH / PHY / 备份 / 离线 / 日志 / 帮助页面。
//!
//! 每个工作区由三部分组成：
//! - 纯状态机与命令方法（不依赖 egui，可在 headless 测试中用 fake backend 驱动）；
//! - `ui` 渲染函数（只做表单/表格与按钮分发）；
//! - 强确认通过 [`crate::state::ConfirmGate`] 统一处理。

pub mod backup;
pub mod ctap;
pub mod device_info;
pub mod help;
pub mod log;
pub mod oath;
pub mod offline;
pub mod phy;

use std::sync::Arc;

#[cfg(feature = "hardware")]
use core_backup::picotool::ProcessPicotool;
use core_backup::picotool::{BootselDevice, PicotoolError, PicotoolRunner};
use core_ctap::{Device, FakeDevice};
use core_oath::card::{ApduResponse, CcidCard, OathCard, OathInfo};
use core_oath::fake::FakeCard;
use core_oath::{OathAlgorithm, Result as OathResult};
use core_phy::{FakePhyBackend, PhyBackend};
use egui::RichText;

use crate::dashboard::{DashboardSnapshot, ProbeSource, ProbeStatus};
use crate::state::{ConfirmGate, Confirmed, SecretInput};

/// 所有工作区的状态集合，挂在应用状态上。
#[derive(Default)]
pub struct Workspaces {
    pub ctap: ctap::CtapWorkspace,
    pub device_info: device_info::DeviceInfoState,
    pub oath: oath::OathWorkspace,
    pub phy: phy::PhyWorkspace,
    pub backup: backup::BackupWorkspace,
    pub offline: offline::OfflineWorkspace,
}

/// 把 `Box<dyn CcidCard>` 适配成 [`OathCard`] 可用的具体类型。
pub struct DynCard(pub Box<dyn CcidCard>);

impl std::fmt::Debug for DynCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynCard").finish_non_exhaustive()
    }
}

impl CcidCard for DynCard {
    fn transmit(&mut self, apdu: &[u8]) -> OathResult<ApduResponse> {
        self.0.transmit(apdu)
    }

    fn reader_name(&self) -> Option<&str> {
        self.0.reader_name()
    }
}

/// 单个设备后端的接线结果，用于界面展示“真实 / 演示 + 中文原因”。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendStatus {
    /// 后端名称（如 “CTAP/HID”）。
    pub name: &'static str,
    /// `true` = 已连接真实后端；`false` = 回退到内存 fake。
    pub real: bool,
    /// 状态说明：真实后端为已连接信息，回退时为中文原因。
    pub detail: String,
}

impl BackendStatus {
    pub fn real(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            real: true,
            detail: detail.into(),
        }
    }

    pub fn fallback(name: &'static str, reason: impl Into<String>) -> Self {
        Self {
            name,
            real: false,
            detail: reason.into(),
        }
    }

    /// 转成仪表盘的探测状态：真实 = 正常，回退 = 不可用（带原因）。
    pub fn probe_status(&self) -> crate::dashboard::ProbeStatus {
        if self.real {
            crate::dashboard::ProbeStatus::ok(self.detail.clone())
        } else {
            crate::dashboard::ProbeStatus::unavailable(self.detail.clone())
        }
    }
}

/// 工作区共享的后端依赖（GUI 注入真实后端；测试直接传 fake 给各函数）。
pub struct WorkspaceDeps {
    pub device: Box<dyn Device>,
    pub oath: OathCard<DynCard>,
    pub phy: Box<dyn PhyBackend>,
    pub picotool: Arc<dyn PicotoolRunner + Send + Sync>,
    /// 演示模式：全部使用内存 fake，备份/刷机等会写真实文件的操作禁用。
    pub demo: bool,
    /// 各后端的接线结果（真实/演示 + 中文原因），供仪表盘展示。
    pub backends: Vec<BackendStatus>,
}

/// 带一个演示账户的内存 OATH 卡（仅用于 `--demo` 演示模式）。
fn demo_oath_card() -> OathCard<DynCard> {
    let mut card = FakeCard::new();
    card.add_totp(
        "demo:alice@example.com",
        b"12345678901234567890",
        OathAlgorithm::Sha1,
        6,
    );
    OathCard::new(DynCard(Box::new(card)))
}

/// 空的内存 OATH 卡（硬件回退用）：不带任何演示账户，
/// 避免真机模式下的界面出现 `demo:alice@example.com` 这类误导信息。
#[cfg(feature = "hardware")]
fn empty_oath_card() -> OathCard<DynCard> {
    OathCard::new(DynCard(Box::new(FakeCard::new())))
}

impl WorkspaceDeps {
    /// 本机无设备时的默认演示后端（不访问真实设备/备份）。
    pub fn demo() -> Self {
        Self {
            device: Box::new(FakeDevice::new()),
            oath: demo_oath_card(),
            phy: Box::new(FakePhyBackend::empty()),
            picotool: Arc::new(DemoPicotool),
            demo: true,
            backends: vec![
                BackendStatus::fallback(
                    "CTAP/HID",
                    "演示模式：使用内存 FakeDevice，不连接 FIDO 设备",
                ),
                BackendStatus::fallback(
                    "OATH/PCSC",
                    "演示模式：使用内存 FakeCard，不访问 PC/SC 读卡器",
                ),
                BackendStatus::fallback(
                    "EF_PHY/PCSC",
                    "演示模式：使用内存 FakePhyBackend，不访问 rescue CCID",
                ),
                BackendStatus::fallback("picotool", "演示模式：不执行本机 picotool"),
            ],
        }
    }

    /// 真实硬件后端（默认 feature `hardware`）。
    ///
    /// 每个后端独立尝试：失败时回退到对应的内存 fake 并记录中文原因，
    /// 不会因为某个后端缺失而整体崩溃。`picotool` 是外部进程，构造总是成功
    /// （运行期才检测是否安装），因此硬件构建下 `demo` 恒为 false：
    /// 即使设备在 BOOTSEL 模式（CTAP/OATH/PHY 均不可用），备份/恢复仍可工作。
    #[cfg(feature = "hardware")]
    pub fn hardware() -> Self {
        let mut backends = Vec::with_capacity(4);

        let device: Box<dyn Device> = match core_ctap::HidTransport::open_client(None) {
            Ok(client) => {
                backends.push(BackendStatus::real("CTAP/HID", "已连接 FIDO HID 设备"));
                Box::new(client)
            }
            Err(error) => {
                backends.push(BackendStatus::fallback(
                    "CTAP/HID",
                    format!("未检测到 FIDO 设备：{error}"),
                ));
                Box::new(FakeDevice::new())
            }
        };

        let oath = match core_oath::transport_pcsc::PcscCard::open(None) {
            Ok(card) => {
                backends.push(BackendStatus::real(
                    "OATH/PCSC",
                    "已连接 OATH applet（PC/SC）",
                ));
                OathCard::new(DynCard(Box::new(card)))
            }
            Err(error) => {
                backends.push(BackendStatus::fallback(
                    "OATH/PCSC",
                    format!("未发现 PC/SC 读卡器：{error}"),
                ));
                empty_oath_card()
            }
        };

        let phy: Box<dyn PhyBackend> = match core_phy::RescueCcidBackend::open(None) {
            Ok(backend) => {
                backends.push(BackendStatus::real(
                    "EF_PHY/PCSC",
                    "已连接 rescue CCID applet",
                ));
                Box::new(backend)
            }
            Err(error) => {
                backends.push(BackendStatus::fallback(
                    "EF_PHY/PCSC",
                    format!("未发现 PC/SC 读卡器：{error}"),
                ));
                Box::new(FakePhyBackend::empty())
            }
        };

        let picotool: Arc<dyn PicotoolRunner + Send + Sync> = Arc::new(ProcessPicotool::new());
        backends.push(BackendStatus::real(
            "picotool",
            "已启用本机 picotool 进程后端（运行期检测）",
        ));

        Self {
            device,
            oath,
            phy,
            picotool,
            demo: false,
            backends,
        }
    }

    /// 未编译硬件后端时：等价于演示模式（不访问任何真实设备）。
    #[cfg(not(feature = "hardware"))]
    pub fn hardware() -> Self {
        Self::demo()
    }

    /// 仪表盘用的后端状态行（真实/演示 + 中文原因）。
    pub fn backend_rows(&self) -> Vec<(&'static str, ProbeStatus)> {
        self.backends
            .iter()
            .map(|status| (status.name, status.probe_status()))
            .collect()
    }
}

/// 基于后端接线结果的仪表盘探测源。
///
/// 只读取启动时记录的接线结果与已缓存的 OATH 元数据，**不发送任何 APDU/HID 命令**：
/// 因此不会在真机上阻塞，也不会在不需要时触发触摸或 PIN 要求。
/// 后端状态在启动时固定，`r` 刷新只是用同一状态重新生成快照。
#[derive(Debug, Clone)]
pub struct BackendProbeSource {
    backends: Vec<BackendStatus>,
    oath_info: OathInfo,
    oath_reader: Option<String>,
}

impl BackendProbeSource {
    /// 从当前后端依赖生成探测源（只复制状态文本与只读元数据）。
    pub fn from_deps(deps: &WorkspaceDeps) -> Self {
        Self {
            backends: deps.backends.clone(),
            oath_info: deps.oath.info().clone(),
            oath_reader: deps.oath.reader_name().map(str::to_owned),
        }
    }

    fn backend_status(&self, name: &str) -> ProbeStatus {
        self.backends
            .iter()
            .find(|status| status.name == name)
            .map(BackendStatus::probe_status)
            .unwrap_or_else(|| ProbeStatus::unavailable(format!("未接线 {name} 后端")))
    }

    /// 生成仪表盘快照（纯内存，不访问设备）。
    pub fn snapshot(&self) -> DashboardSnapshot {
        DashboardSnapshot {
            device: self.backend_status("CTAP/HID"),
            pcsc: self.backend_status("OATH/PCSC"),
            tools: self.backend_status("picotool"),
            audit_backend: self.backend_status("EF_PHY/PCSC"),
            oath_summary: self.oath_summary(),
        }
    }

    /// OATH 摘要：补充已缓存的连接元数据（不触发新的 APDU），否则退回后端接线说明。
    fn oath_summary(&self) -> ProbeStatus {
        let base = self.backend_status("OATH/PCSC");
        let mut parts = Vec::new();
        if let Some(version) = &self.oath_info.version {
            parts.push(format!("OATH v{version}"));
        }
        if let Some(name) = &self.oath_info.card_name {
            parts.push(format!("卡名：{name}"));
        }
        if self.oath_info.access_code_protected() {
            parts.push("access code 已启用".to_owned());
        }
        if let Some(reader) = &self.oath_reader {
            parts.push(format!("读卡器：{reader}"));
        }
        if parts.is_empty() {
            return base;
        }
        let detail = format!("{}；{}", parts.join("，"), base.message());
        match base {
            ProbeStatus::Ok(_) => ProbeStatus::ok(detail),
            ProbeStatus::Unavailable(_) => ProbeStatus::unavailable(detail),
            ProbeStatus::Error(_) => ProbeStatus::error(detail),
        }
    }
}

impl ProbeSource for BackendProbeSource {
    fn probe(&self) -> DashboardSnapshot {
        self.snapshot()
    }
}

/// 演示用 picotool：永远报告“未检测到 BOOTSEL 设备”，绝不触碰真实文件/设备。
#[derive(Debug, Default, Clone, Copy)]
pub struct DemoPicotool;

impl PicotoolRunner for DemoPicotool {
    fn probe(&self) -> std::result::Result<BootselDevice, PicotoolError> {
        Err(PicotoolError::DeviceNotDetected)
    }

    fn dump_bin(&self, _output: &std::path::Path) -> std::result::Result<(), PicotoolError> {
        Err(PicotoolError::DeviceNotDetected)
    }

    fn load_image(&self, _input: &std::path::Path) -> std::result::Result<(), PicotoolError> {
        Err(PicotoolError::DeviceNotDetected)
    }

    fn flash_firmware(
        &self,
        _firmware: &std::path::Path,
    ) -> std::result::Result<(), PicotoolError> {
        Err(PicotoolError::DeviceNotDetected)
    }

    fn reboot(&self) -> std::result::Result<(), PicotoolError> {
        Err(PicotoolError::DeviceNotDetected)
    }
}

/// 统一的强确认模态框。
///
/// 返回 `Some(Confirmed)` 表示用户已输入正确文本；调用方随后执行动作。
/// 取消或关闭窗口会清理 [`ConfirmGate`]。
pub fn confirm_modal(ctx: &egui::Context, gate: &mut ConfirmGate) -> Option<Confirmed> {
    let request = gate.pending()?.clone();
    let expected = request.kind.required_text();
    let mut open = true;
    let mut confirmed = None;
    let mut error: Option<String> = None;
    egui::Window::new(request.kind.title())
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(request.kind.warning())
                    .color(egui::Color32::from_rgb(220, 120, 90))
                    .strong(),
            );
            if let Some(subject) = &request.subject {
                ui.label(format!("对象：{subject}"));
            }
            if let Some(hint) = request.kind.touch_hint() {
                ui.label(RichText::new(hint).weak());
            }
            ui.add_space(8.0);
            ui.label(format!("请输入 {expected} 以确认："));
            ui.add(
                egui::TextEdit::singleline(gate.input_mut())
                    .hint_text(expected)
                    .password(false),
            );
            if let Some(message) = &error {
                ui.colored_label(egui::Color32::from_rgb(220, 90, 90), message);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let confirm =
                    egui::Button::new(RichText::new("确认执行").color(egui::Color32::WHITE))
                        .fill(egui::Color32::from_rgb(180, 60, 60));
                if ui.add(confirm).clicked() {
                    match gate.try_confirm() {
                        Ok(done) => confirmed = Some(done),
                        Err(err) => error = Some(err.to_string()),
                    }
                }
                if ui.button("取消").clicked() {
                    gate.cancel();
                }
            });
        });
    if !open {
        gate.cancel();
    }
    confirmed
}

/// 密码框：默认隐藏，可切换显示；值只存在于内存。
pub fn secret_field(ui: &mut egui::Ui, label: &str, secret: &mut SecretInput, hint: &str) {
    let visible = secret.visible();
    ui.horizontal(|ui| {
        ui.label(label);
        ui.add(
            egui::TextEdit::singleline(secret.as_mut_string())
                .hint_text(hint)
                .password(!visible),
        );
        let toggle = if visible { "隐藏" } else { "显示" };
        if ui.small_button(toggle).clicked() {
            secret.toggle_visible();
        }
    });
}

/// 消息级别颜色（工作区内部复用组件语义）。
pub fn level_color(level: crate::notifications::NotifyLevel) -> egui::Color32 {
    crate::widgets::notify_color(level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_deps_never_touch_real_devices() {
        let mut deps = WorkspaceDeps::demo();
        assert!(deps.demo);
        assert!(deps.picotool.probe().is_err());
        assert!(deps.phy.read().is_ok());
        assert!(deps.device.info().is_ok());
        // 演示模式下所有后端都必须是 fake，且给出非空中文原因。
        assert!(!deps.backends.is_empty());
        for status in &deps.backends {
            assert!(!status.real, "演示模式不应连接真实后端：{}", status.name);
            assert!(
                !status.detail.is_empty(),
                "回退原因不能为空：{}",
                status.name
            );
        }
        assert!(deps.backend_rows().iter().all(|(_, s)| !s.is_ok()));
    }

    #[test]
    fn backend_status_maps_to_probe_status() {
        let real = BackendStatus::real("CTAP/HID", "已连接");
        assert!(real.probe_status().is_ok());
        let fake = BackendStatus::fallback("OATH/PCSC", "未发现 PC/SC 读卡器");
        let status = fake.probe_status();
        assert!(!status.is_ok());
        assert!(status.message().contains("PC/SC"));
    }

    #[cfg(not(feature = "hardware"))]
    #[test]
    fn hardware_without_feature_is_demo() {
        // 未启用 hardware feature 时必须完全回退到演示后端，不访问任何设备。
        let deps = WorkspaceDeps::hardware();
        assert!(deps.demo);
        assert!(deps.backends.iter().all(|status| !status.real));
    }

    #[test]
    fn dyn_card_delegates_to_inner() {
        let mut card = DynCard(Box::new(FakeCard::new()));
        // FakeCard 未 SELECT 时返回 0x6985，说明 APDU 确实到达内层。
        let response = card.transmit(&[0x00, 0xA1, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(response.sw, 0x6985);
        assert!(card.reader_name().is_none());
    }

    /// 用固定后端状态构造 deps（其余字段复用内存 fake，不访问真实设备）。
    fn deps_with_backends(backends: Vec<BackendStatus>) -> WorkspaceDeps {
        WorkspaceDeps {
            backends,
            demo: false,
            ..WorkspaceDeps::demo()
        }
    }

    #[test]
    fn backend_probe_reports_connected_hardware() {
        let deps = deps_with_backends(vec![
            BackendStatus::real("CTAP/HID", "已连接 FIDO HID 设备"),
            BackendStatus::real("OATH/PCSC", "已连接 OATH applet（PC/SC）"),
            BackendStatus::real("EF_PHY/PCSC", "已连接 rescue CCID applet"),
            BackendStatus::real("picotool", "已启用本机 picotool 进程后端（运行期检测）"),
        ]);
        let snapshot = BackendProbeSource::from_deps(&deps).probe();

        assert!(snapshot.device.is_ok());
        assert!(snapshot.device.message().contains("FIDO HID"));
        assert!(snapshot.pcsc.is_ok());
        assert!(snapshot.pcsc.message().contains("OATH"));
        assert!(snapshot.tools.is_ok());
        assert!(snapshot.audit_backend.is_ok());
        assert!(snapshot.oath_summary.is_ok());
        assert!(snapshot.oath_summary.message().contains("OATH"));
        // 关键目标：真实接线时不能满屏“不可用”。
        for (name, status) in snapshot.rows() {
            assert!(status.is_ok(), "{name} 应显示正常：{status:?}");
            assert!(!status.message().is_empty(), "{name} 详情不能为空");
        }
    }

    #[test]
    fn backend_probe_reports_fallback_reasons() {
        let deps = WorkspaceDeps::demo();
        let snapshot = BackendProbeSource::from_deps(&deps).probe();

        for (name, status) in snapshot.rows() {
            assert!(!status.is_ok(), "{name} 演示模式不得显示为正常");
            assert!(
                status.message().contains("演示"),
                "{name} 应说明演示原因：{}",
                status.message()
            );
        }
        assert!(snapshot.device.message().contains("FIDO"));
        assert!(snapshot.pcsc.message().contains("PC/SC"));
        assert!(snapshot.tools.message().contains("picotool"));
    }

    #[test]
    fn backend_probe_keeps_mixed_states_independent() {
        let deps = deps_with_backends(vec![
            BackendStatus::real("CTAP/HID", "已连接 FIDO HID 设备"),
            BackendStatus::fallback("OATH/PCSC", "未发现 PC/SC 读卡器：无读卡器"),
            BackendStatus::fallback("EF_PHY/PCSC", "未发现 PC/SC 读卡器：无读卡器"),
            BackendStatus::real("picotool", "已启用本机 picotool 进程后端（运行期检测）"),
        ]);
        let snapshot = BackendProbeSource::from_deps(&deps).probe();

        assert!(snapshot.device.is_ok());
        assert!(!snapshot.pcsc.is_ok());
        assert!(snapshot.pcsc.message().contains("读卡器"));
        assert!(!snapshot.audit_backend.is_ok());
        assert!(snapshot.tools.is_ok());
        assert!(!snapshot.oath_summary.is_ok());
    }

    #[cfg(feature = "hardware")]
    #[test]
    fn oath_fallback_card_has_no_demo_account() {
        // 硬件回退卡必须是空卡：不能出现 demo:alice@example.com。
        let mut card = empty_oath_card();
        card.connect().unwrap();
        assert!(card.list().unwrap().is_empty());
    }

    #[test]
    fn demo_oath_card_keeps_demo_account() {
        let mut card = demo_oath_card();
        card.connect().unwrap();
        let names: Vec<_> = card.list().unwrap().into_iter().map(|c| c.name).collect();
        assert_eq!(names, ["demo:alice@example.com"]);
    }
}
