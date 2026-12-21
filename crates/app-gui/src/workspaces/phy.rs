//! EF_PHY 工作区：读取/写入/预设/重启/BOOTSEL。
//!
//! 写入通过 [`PhyBackend`] 注入（fake 或真实 rescue CCID 后端）；BOOTSEL 属于
//! 危险操作，必须强确认文本 `BOOTSEL`。

use core_phy::tlv::{
    describe, ColorOrder, LedDriver, PhyDescription, PhyUpdates, TAG_LED_BRIGHTNESS, TAG_LED_GPIO,
    TAG_UP_BUTTON,
};
use core_phy::{
    ApplyOptions, PhyBackend, PhyTlv, BOOTSEL_FALLBACK_PROMPT, BOOTSEL_PROMPT, NO_REBOOT_PROMPT,
    REBOOT_PROMPT, WRITE_OK_PROMPT, WRITE_TOUCH_PROMPT,
};

use crate::icons::IconKind;
use crate::state::{ConfirmGate, ConfirmKind, Confirmed};
use crate::theme::{SPACING_LG, SPACING_MD, SPACING_SM};
use crate::widgets;

/// 下拉框中表示“保持设备原值”的选项。
const KEEP_LABEL: &str = "不修改";

/// EF_PHY 工作区状态机。
#[derive(Debug)]
pub struct PhyWorkspace {
    pub description: Option<PhyDescription>,
    /// LED 驱动；`None` = 不修改。
    pub led_driver: Option<LedDriver>,
    /// 色彩顺序；`None` = 不修改。
    pub led_order: Option<ColorOrder>,
    pub brightness: String,
    pub led_gpio: String,
    pub button_timeout: String,
    pub dry_run: bool,
    pub reboot_after: bool,
    pub confirm: ConfirmGate,
    pub status: String,
}

impl Default for PhyWorkspace {
    fn default() -> Self {
        Self {
            description: None,
            led_driver: None,
            led_order: None,
            brightness: String::new(),
            led_gpio: String::new(),
            button_timeout: String::new(),
            dry_run: false,
            reboot_after: true,
            confirm: ConfirmGate::default(),
            status: String::new(),
        }
    }
}

fn parse_u8(text: &str, field: &str) -> Result<Option<u8>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<u8>()
        .map(Some)
        .map_err(|_| format!("{field} 必须是 0-255 的整数"))
}

/// LED 驱动下拉框的显示文本（`None` = 不修改）。
fn driver_label(value: Option<LedDriver>) -> String {
    match value {
        None => KEEP_LABEL.to_owned(),
        Some(driver) => format!("{} (0x{:02X})", driver.name(), driver.id()),
    }
}

/// 色彩顺序下拉框的显示文本（`None` = 不修改）。
fn order_label(value: Option<ColorOrder>) -> String {
    match value {
        None => KEEP_LABEL.to_owned(),
        Some(order) => format!("{} ({})", order.name(), order.id()),
    }
}

impl PhyWorkspace {
    /// 读取并解析当前 EF_PHY，同时把可编辑字段填入表单。
    pub fn read(&mut self, backend: &mut dyn PhyBackend) -> Result<(), String> {
        let raw = backend.read().map_err(|e| e.to_string())?;
        let bytes = raw.encode().map_err(|e| e.to_string())?;
        let description = describe(&bytes).map_err(|e| e.to_string())?;
        // LED 驱动/色彩顺序：未知取值时 `led_config()` 返回 None，保持“不修改”。
        match description.led_config() {
            Some(config) => {
                self.led_driver = Some(config.driver);
                self.led_order = config.order;
            }
            None => {
                self.led_driver = None;
                self.led_order = None;
            }
        }
        self.brightness = description
            .field(TAG_LED_BRIGHTNESS)
            .and_then(|f| f.value.first())
            .map(|v| v.to_string())
            .unwrap_or_default();
        self.led_gpio = description
            .field(TAG_LED_GPIO)
            .and_then(|f| f.value.first())
            .map(|v| v.to_string())
            .unwrap_or_default();
        self.button_timeout = description
            .field(TAG_UP_BUTTON)
            .and_then(|f| f.value.first())
            .map(|v| v.to_string())
            .unwrap_or_default();
        self.description = Some(description);
        self.status = "EF_PHY 已读取".to_owned();
        Ok(())
    }

    pub fn updates(&self) -> Result<PhyUpdates, String> {
        Ok(PhyUpdates {
            led_driver: self.led_driver,
            led_order: self.led_order,
            brightness: parse_u8(&self.brightness, "亮度")?,
            led_gpio: parse_u8(&self.led_gpio, "LED GPIO")?,
            button_timeout: parse_u8(&self.button_timeout, "按键超时")?,
        })
    }

    /// 应用表单修改（读-改-写 + 回读校验，可选重启）。
    pub fn apply(&mut self, backend: &mut dyn PhyBackend) -> Result<(), String> {
        let updates = self.updates()?;
        self.apply_updates(updates, backend)
    }

    /// 应用 RP2040-Zero 预设。
    pub fn preset_zero(&mut self, backend: &mut dyn PhyBackend) -> Result<(), String> {
        self.apply_updates(PhyUpdates::preset_zero(), backend)
    }

    fn apply_updates(
        &mut self,
        updates: PhyUpdates,
        backend: &mut dyn PhyBackend,
    ) -> Result<(), String> {
        if updates.is_empty() {
            return Err("没有指定任何要修改的字段".to_owned());
        }
        let current = backend.read().map_err(|e| e.to_string())?;
        let planned = updates.apply(&current).map_err(|e| e.to_string())?;
        if planned == current {
            self.status = "与当前配置相同，无需写入".to_owned();
            return Ok(());
        }
        if self.dry_run {
            let bytes = planned.encode().map_err(|e| e.to_string())?;
            self.description = Some(describe(&bytes).map_err(|e| e.to_string())?);
            self.status = "预览（dry-run）：未写入设备".to_owned();
            return Ok(());
        }
        // 写入可能等待用户在设备上按键。
        self.status = WRITE_TOUCH_PROMPT.to_owned();
        backend.write(&planned).map_err(|e| e.to_string())?;
        let after_raw = backend.read().map_err(|e| e.to_string())?;
        if after_raw != planned {
            return Err("写入后回读的数据与预期不一致".to_owned());
        }
        let after_bytes = after_raw.encode().map_err(|e| e.to_string())?;
        self.description = Some(describe(&after_bytes).map_err(|e| e.to_string())?);
        let mut message = WRITE_OK_PROMPT.to_owned();
        if self.reboot_after {
            backend.reboot().map_err(|e| e.to_string())?;
            message.push(' ');
            message.push_str(REBOOT_PROMPT);
        } else {
            message.push(' ');
            message.push_str(NO_REBOOT_PROMPT);
        }
        self.status = message;
        Ok(())
    }

    /// 普通重启（非危险操作）。
    pub fn reboot(&mut self, backend: &mut dyn PhyBackend) -> Result<(), String> {
        backend.reboot().map_err(|e| e.to_string())?;
        self.status = REBOOT_PROMPT.to_owned();
        Ok(())
    }

    /// 请求进入 BOOTSEL（强确认 BOOTSEL）。
    pub fn request_bootsel(&mut self) {
        self.confirm.request(ConfirmKind::Bootsel);
        self.status = BOOTSEL_PROMPT.to_owned();
    }

    pub fn handle_confirm(&mut self, backend: &mut dyn PhyBackend) -> bool {
        match self.confirm.try_confirm() {
            Ok(confirmed) => {
                self.handle_confirmed(backend, confirmed);
                true
            }
            Err(err) => {
                self.status = err.to_string();
                false
            }
        }
    }

    pub fn handle_confirmed(&mut self, backend: &mut dyn PhyBackend, confirmed: Confirmed) {
        match confirmed.kind {
            ConfirmKind::Bootsel => match backend.bootsel() {
                Ok(()) => {
                    self.status = format!("{BOOTSEL_PROMPT}\n{BOOTSEL_FALLBACK_PROMPT}");
                }
                Err(error) => self.status = format!("进入 BOOTSEL 失败：{error}"),
            },
            _ => self.status = "该确认动作不属于 PHY 工作区".to_owned(),
        }
    }

    /// 供 `ApplyOptions` 语义对齐的只读视图（dry-run/reboot）。
    pub fn apply_options(&self) -> ApplyOptions {
        ApplyOptions {
            dry_run: self.dry_run,
            reboot: self.reboot_after,
        }
    }

    /// 当前 TLV 的原始字节（预览/测试用）。
    pub fn current_tlv(&self) -> Option<PhyTlv> {
        self.description
            .as_ref()
            .and_then(|d| PhyTlv::parse(&d.raw).ok())
    }
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

pub fn ui(state: &mut PhyWorkspace, backend: &mut dyn PhyBackend, ui: &mut egui::Ui) {
    widgets::toolbar(ui, |ui| {
        let t = widgets::current_tokens(ui);
        crate::icons::icon(ui, IconKind::Refresh, 16.0, t.text_secondary);
        if ui.button("读取 EF_PHY").clicked() {
            if let Err(error) = state.read(backend) {
                state.status = error;
            }
        }
        ui.label(egui::RichText::new("写入前请确认设备处于 rescue/可写模式。").weak());
    });

    if let Some(description) = &state.description {
        ui.add_space(SPACING_MD);
        widgets::card_icon(ui, "phy-fields", IconKind::Led, "EF_PHY 字段", |ui| {
            egui::Grid::new("phy-fields-grid")
                .num_columns(3)
                .striped(true)
                .spacing([SPACING_LG, SPACING_SM])
                .show(ui, |ui| {
                    for header in ["字段", "值 (hex)", "说明"] {
                        ui.label(egui::RichText::new(header).strong());
                    }
                    ui.end_row();
                    for field in &description.fields {
                        ui.label(field.name);
                        ui.label(hex::encode(&field.value));
                        ui.label(field.detail.as_deref().unwrap_or("-"));
                        ui.end_row();
                    }
                });
        });
    }

    ui.add_space(SPACING_MD);
    widgets::card_icon(ui, "phy-edit", IconKind::Led, "修改字段", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("LED 亮度");
            ui.add(egui::TextEdit::singleline(&mut state.brightness).desired_width(48.0));
            ui.label("LED GPIO");
            ui.add(egui::TextEdit::singleline(&mut state.led_gpio).desired_width(48.0));
            ui.label("按键超时");
            ui.add(egui::TextEdit::singleline(&mut state.button_timeout).desired_width(48.0));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("LED 驱动");
            egui::ComboBox::from_id_salt("phy-led-driver")
                .selected_text(driver_label(state.led_driver))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.led_driver, None, KEEP_LABEL);
                    for driver in LedDriver::ALL {
                        ui.selectable_value(&mut state.led_driver, Some(driver), driver.name());
                    }
                });
            ui.label("色彩顺序");
            egui::ComboBox::from_id_salt("phy-led-order")
                .selected_text(order_label(state.led_order))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.led_order, None, KEEP_LABEL);
                    for order in ColorOrder::ALL {
                        ui.selectable_value(&mut state.led_order, Some(order), order.name());
                    }
                });
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut state.dry_run, "仅预览（dry-run）");
            ui.checkbox(&mut state.reboot_after, "写入后重启");
            if ui.button("应用修改").clicked() {
                if let Err(error) = state.apply(backend) {
                    state.status = error;
                }
            }
            if ui.button("应用 RP2040-Zero 预设").clicked() {
                if let Err(error) = state.preset_zero(backend) {
                    state.status = error;
                }
            }
        });
        ui.label(
            egui::RichText::new(
                "下拉选择“不修改”表示保持设备原值；色彩顺序只在设置 LED 驱动时生效。",
            )
            .weak(),
        );
    });

    ui.add_space(SPACING_MD);
    widgets::card_icon(ui, "phy-control", IconKind::Device, "设备控制", |ui| {
        ui.horizontal_wrapped(|ui| {
            if ui.button("重启设备").clicked() {
                if let Err(error) = state.reboot(backend) {
                    state.status = error;
                }
            }
            if ui.button("进入 BOOTSEL…").clicked() {
                state.request_bootsel();
            }
        });
    });

    if !state.status.is_empty() {
        ui.add_space(SPACING_SM);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(backend, confirmed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_phy::tlv::{PhyTlv, TAG_LED_DRIVER};
    use core_phy::FakePhyBackend;

    fn backend_with_led() -> FakePhyBackend {
        let mut tlv = PhyTlv::new();
        tlv.set(
            TAG_LED_DRIVER,
            vec![LedDriver::Ws2812.id(), ColorOrder::Bgr.id()],
        );
        tlv.set(TAG_LED_BRIGHTNESS, vec![15]);
        FakePhyBackend::new(tlv)
    }

    #[test]
    fn read_fills_led_driver_and_order_into_updates() {
        let mut backend = backend_with_led();
        let mut ws = PhyWorkspace::default();
        ws.read(&mut backend).unwrap();

        assert_eq!(ws.led_driver, Some(LedDriver::Ws2812));
        assert_eq!(ws.led_order, Some(ColorOrder::Bgr));
        let updates = ws.updates().unwrap();
        assert_eq!(updates.led_driver, Some(LedDriver::Ws2812));
        assert_eq!(updates.led_order, Some(ColorOrder::Bgr));
    }

    #[test]
    fn write_driver_and_order_roundtrips() {
        let mut backend = FakePhyBackend::empty();
        let mut ws = PhyWorkspace {
            led_driver: Some(LedDriver::Pico),
            led_order: Some(ColorOrder::Rgb),
            reboot_after: false,
            ..PhyWorkspace::default()
        };

        ws.apply(&mut backend).unwrap();
        assert_eq!(backend.writes().len(), 1);
        assert_eq!(backend.reboots(), 0);

        ws.read(&mut backend).unwrap();
        assert_eq!(ws.led_driver, Some(LedDriver::Pico));
        assert_eq!(ws.led_order, Some(ColorOrder::Rgb));
        let config = ws.description.as_ref().unwrap().led_config().unwrap();
        assert_eq!(config.driver, LedDriver::Pico);
        assert_eq!(config.order, Some(ColorOrder::Rgb));
    }

    #[test]
    fn unselected_driver_and_order_are_not_in_updates() {
        let empty = PhyWorkspace::default().updates().unwrap();
        assert!(empty.led_driver.is_none());
        assert!(empty.led_order.is_none());
        assert!(empty.is_empty(), "空表单不应产生任何更新");

        // 读取后手动改回“不修改”：不进入 updates。
        let mut backend = backend_with_led();
        let mut ws = PhyWorkspace::default();
        ws.read(&mut backend).unwrap();
        ws.led_driver = None;
        ws.led_order = None;
        let updates = ws.updates().unwrap();
        assert!(updates.led_driver.is_none());
        assert!(updates.led_order.is_none());
    }

    #[test]
    fn read_without_led_driver_keeps_unmodified() {
        let mut tlv = PhyTlv::new();
        tlv.set(TAG_LED_BRIGHTNESS, vec![9]);
        let mut backend = FakePhyBackend::new(tlv);
        let mut ws = PhyWorkspace::default();
        ws.read(&mut backend).unwrap();

        assert_eq!(ws.led_driver, None);
        assert_eq!(ws.led_order, None);
    }

    #[test]
    fn unknown_led_driver_is_never_rewritten() {
        // 未知驱动 id：led_config() 返回 None，表单保持“不修改”，避免覆盖固件新值。
        let mut tlv = PhyTlv::new();
        tlv.set(TAG_LED_DRIVER, vec![0x42]);
        tlv.set(TAG_LED_BRIGHTNESS, vec![7]);
        let mut backend = FakePhyBackend::new(tlv);
        let mut ws = PhyWorkspace::default();
        ws.read(&mut backend).unwrap();

        assert_eq!(ws.led_driver, None);
        assert_eq!(ws.led_order, None);
        let updates = ws.updates().unwrap();
        assert!(updates.led_driver.is_none());
        assert!(updates.led_order.is_none());
    }

    #[test]
    fn dropdown_labels_show_keep_and_values() {
        assert_eq!(driver_label(None), KEEP_LABEL);
        assert_eq!(driver_label(Some(LedDriver::Ws2812)), "ws2812 (0x03)");
        assert_eq!(order_label(None), KEEP_LABEL);
        assert_eq!(order_label(Some(ColorOrder::Grb)), "GRB (2)");
    }
}
