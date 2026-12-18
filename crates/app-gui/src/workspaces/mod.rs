//! 工作区：按 TUI 主菜单映射的 CTAP / OATH / PHY / 备份 / 离线 / 日志 / 帮助页面。
//!
//! 每个工作区由三部分组成：
//! - 纯状态机与命令方法（不依赖 egui，可在 headless 测试中用 fake backend 驱动）；
//! - `ui` 渲染函数（只做表单/表格与按钮分发）；
//! - 强确认通过 [`crate::state::ConfirmGate`] 统一处理。

pub mod backup;
pub mod ctap;
pub mod help;
pub mod log;
pub mod oath;
pub mod offline;
pub mod phy;

use std::sync::Arc;

use core_backup::picotool::{BootselDevice, PicotoolError, PicotoolRunner};
use core_ctap::{Device, FakeDevice};
use core_oath::card::{ApduResponse, CcidCard, OathCard};
use core_oath::fake::FakeCard;
use core_oath::{OathAlgorithm, Result as OathResult};
use core_phy::{FakePhyBackend, PhyBackend};
use egui::RichText;

use crate::state::{ConfirmGate, Confirmed, SecretInput};

/// 所有工作区的状态集合，挂在应用状态上。
#[derive(Default)]
pub struct Workspaces {
    pub ctap: ctap::CtapWorkspace,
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

/// 工作区共享的后端依赖（GUI 注入真实后端；测试直接传 fake 给各函数）。
pub struct WorkspaceDeps {
    pub device: Box<dyn Device>,
    pub oath: OathCard<DynCard>,
    pub phy: Box<dyn PhyBackend>,
    pub picotool: Arc<dyn PicotoolRunner + Send + Sync>,
    /// 演示模式：全部使用内存 fake，备份/刷机等会写真实文件的操作禁用。
    pub demo: bool,
}

impl WorkspaceDeps {
    /// 本机无设备时的默认演示后端（不访问真实设备/备份）。
    pub fn demo() -> Self {
        let mut card = FakeCard::new();
        card.add_totp(
            "demo:alice@example.com",
            b"12345678901234567890",
            OathAlgorithm::Sha1,
            6,
        );
        Self {
            device: Box::new(FakeDevice::new()),
            oath: OathCard::new(DynCard(Box::new(card))),
            phy: Box::new(FakePhyBackend::empty()),
            picotool: Arc::new(DemoPicotool),
            demo: true,
        }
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
    }

    #[test]
    fn dyn_card_delegates_to_inner() {
        let mut card = DynCard(Box::new(FakeCard::new()));
        // FakeCard 未 SELECT 时返回 0x6985，说明 APDU 确实到达内层。
        let response = card.transmit(&[0x00, 0xA1, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(response.sw, 0x6985);
        assert!(card.reader_name().is_none());
    }
}
