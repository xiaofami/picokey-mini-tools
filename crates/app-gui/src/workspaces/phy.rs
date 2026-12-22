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
use crate::theme::{
    CONTROL_HEIGHT_TABLE_HEADER, CONTROL_HEIGHT_TABLE_ROW, FONT_BODY, FONT_CAPTION, FONT_LABEL,
    FONT_MONO, RADIUS_CARD, SPACING_MD, SPACING_SM, SPACING_XS,
};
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
    let t = widgets::current_tokens(ui);

    // 工具条：读取 EF_PHY。
    widgets::toolbar_with_hint(
        ui,
        "写入前请确认设备处于 rescue/可写模式。",
        |ui| {
            crate::icons::icon(ui, IconKind::Refresh, 16.0, t.text_secondary);
            if widgets::button_secondary(ui, "读取 EF_PHY").clicked() {
                if let Err(error) = state.read(backend) {
                    state.status = error;
                }
            }
        },
    );

    // 字段卡：TLV 字段表（字段 / 值 hex mono / 说明）。
    if let Some(description) = &state.description {
        ui.add_space(SPACING_SM);
        widgets::card_icon(ui, "phy-fields", IconKind::Led, "EF_PHY 字段", |ui| {
            field_table(ui, description);
        });
    }

    // 修改字段卡：数值行 / 下拉行 / 动作行。
    ui.add_space(SPACING_SM);
    widgets::card_icon(ui, "phy-edit", IconKind::Led, "修改字段", |ui| {
        let mut errors = Vec::new();
        ui.horizontal_wrapped(|ui| {
            errors.extend(numeric_field(ui, "LED 亮度", &mut state.brightness));
            errors.extend(numeric_field(ui, "LED GPIO", &mut state.led_gpio));
            errors.extend(numeric_field(ui, "按键超时", &mut state.button_timeout));
        });
        ui.horizontal_wrapped(|ui| {
            field_label(ui, "LED 驱动");
            let driver = driver_label(state.led_driver);
            widgets::combo(ui, "phy-led-driver", &driver, 140.0, |ui| {
                ui.selectable_value(&mut state.led_driver, None, KEEP_LABEL);
                for driver in LedDriver::ALL {
                    ui.selectable_value(&mut state.led_driver, Some(driver), driver.name());
                }
            });
            field_label(ui, "色彩顺序");
            let order = order_label(state.led_order);
            widgets::combo(ui, "phy-led-order", &order, 120.0, |ui| {
                ui.selectable_value(&mut state.led_order, None, KEEP_LABEL);
                for order in ColorOrder::ALL {
                    ui.selectable_value(&mut state.led_order, Some(order), order.name());
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            inline_checkbox(ui, "仅预览（dry-run）", &mut state.dry_run);
            inline_checkbox(ui, "写入后重启", &mut state.reboot_after);
            if widgets::button_primary(ui, "应用修改").clicked() {
                if let Err(error) = state.apply(backend) {
                    state.status = error;
                }
            }
            if widgets::button_secondary(ui, "应用 RP2040-Zero 预设").clicked() {
                if let Err(error) = state.preset_zero(backend) {
                    state.status = error;
                }
            }
        });
        if let Some(error) = errors.first() {
            ui.colored_label(t.danger, egui::RichText::new(error).size(FONT_CAPTION));
        }
        ui.add_space(SPACING_XS);
        caption(
            ui,
            "下拉选择“不修改”表示保持设备原值；色彩顺序只在设置 LED 驱动时生效。",
        );
        caption(ui, "空字段不会写入设备；数值必须是 0-255 的整数。");
    });

    // 设备控制卡：重启 / BOOTSEL（强确认）。
    ui.add_space(SPACING_SM);
    widgets::card_icon(ui, "phy-control", IconKind::Device, "设备控制", |ui| {
        ui.horizontal_wrapped(|ui| {
            if widgets::button_secondary(ui, "重启设备").clicked() {
                if let Err(error) = state.reboot(backend) {
                    state.status = error;
                }
            }
            if widgets::button_danger_soft(ui, "进入 BOOTSEL…").clicked() {
                state.request_bootsel();
            }
        });
        ui.add_space(SPACING_XS);
        caption(ui, "BOOTSEL 需要强确认；进入后设备会以 RPI-RP2 盘符出现。");
    });

    // 状态行。
    if !state.status.is_empty() {
        ui.add_space(SPACING_SM);
        ui.label(
            egui::RichText::new(&state.status)
                .size(FONT_BODY)
                .color(t.text_secondary),
        );
    }

    // 强确认模态（BOOTSEL）。
    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(backend, confirmed);
    }
}

/// EF_PHY 字段表（规格 9.6）：3 列（字段 140 / 值 hex flex mono / 说明 flex），
/// 表头 32、行 30、斑马纹；列宽与行底色复用 v2 表格辅助函数。
fn field_table(ui: &mut egui::Ui, description: &PhyDescription) {
    let t = widgets::current_tokens(ui);
    let columns = [
        widgets::TableColumn::fixed("字段", 140.0),
        widgets::TableColumn::new("值 (hex)"),
        widgets::TableColumn::new("说明"),
    ];
    let width = ui.available_width();
    let widths = widgets::table_column_widths(&columns, width);

    let (header, _) = ui.allocate_exact_size(
        egui::vec2(width, CONTROL_HEIGHT_TABLE_HEADER),
        egui::Sense::hover(),
    );
    ui.painter().rect_filled(
        header,
        egui::CornerRadius {
            nw: RADIUS_CARD,
            ne: RADIUS_CARD,
            sw: 0,
            se: 0,
        },
        t.surface_1,
    );
    ui.painter().hline(
        header.x_range(),
        header.bottom(),
        egui::Stroke::new(1.0, t.border_subtle),
    );
    let mut x = header.left();
    for (column, column_width) in columns.iter().zip(&widths) {
        let cell = egui::Rect::from_min_size(
            egui::pos2(x, header.top()),
            egui::vec2(*column_width, header.height()),
        );
        paint_cell(
            ui,
            cell,
            column.title,
            egui::FontId::proportional(FONT_CAPTION),
            t.text_secondary,
        );
        x += column_width;
    }

    for (index, field) in description.fields.iter().enumerate() {
        let (row, response) = ui.allocate_exact_size(
            egui::vec2(width, CONTROL_HEIGHT_TABLE_ROW),
            egui::Sense::hover(),
        );
        let fill = widgets::table_row_fill(t, index, response.hovered(), false);
        if fill != egui::Color32::TRANSPARENT {
            ui.painter().rect_filled(row, 0, fill);
        }
        let value = hex::encode_upper(&field.value);
        let detail = field.detail.as_deref().unwrap_or("-");
        let cells = [
            (
                field.name,
                egui::FontId::proportional(FONT_BODY),
                t.text_primary,
            ),
            (
                value.as_str(),
                egui::FontId::monospace(FONT_MONO),
                t.text_primary,
            ),
            (
                detail,
                egui::FontId::proportional(FONT_BODY),
                t.text_secondary,
            ),
        ];
        let mut x = row.left();
        for ((text, font, color), column_width) in cells.into_iter().zip(&widths) {
            let cell = egui::Rect::from_min_size(
                egui::pos2(x, row.top()),
                egui::vec2(*column_width, row.height()),
            );
            paint_cell(ui, cell, text, font, color);
            x += column_width;
        }
    }

    let total = egui::Rect::from_min_size(
        header.min,
        egui::vec2(
            width,
            CONTROL_HEIGHT_TABLE_HEADER
                + description.fields.len() as f32 * CONTROL_HEIGHT_TABLE_ROW,
        ),
    );
    ui.painter().rect_stroke(
        total,
        egui::CornerRadius::same(RADIUS_CARD),
        egui::Stroke::new(1.0, t.border_subtle),
        egui::StrokeKind::Inside,
    );
}

/// 表格单元格：左内边距 12、垂直居中、超出裁剪。
fn paint_cell(
    ui: &egui::Ui,
    rect: egui::Rect,
    text: &str,
    font: egui::FontId,
    color: egui::Color32,
) {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    ui.painter()
        .with_clip_rect(rect.shrink2(egui::vec2(SPACING_MD, 0.0)))
        .galley(
            egui::pos2(
                rect.left() + SPACING_MD,
                rect.center().y - galley.size().y / 2.0,
            ),
            galley,
            color,
        );
}

/// 数值输入（宽 48）：非法时描边标红并返回中文错误。
fn numeric_field(ui: &mut egui::Ui, label: &str, value: &mut String) -> Option<String> {
    let t = widgets::current_tokens(ui);
    field_label(ui, label);
    let error = parse_u8(value, label).err();
    ui.scope(|ui| {
        if error.is_some() {
            ui.visuals_mut().widgets.inactive.bg_stroke = egui::Stroke::new(1.0, t.danger);
            ui.visuals_mut().widgets.hovered.bg_stroke = egui::Stroke::new(1.0, t.danger);
            ui.visuals_mut().widgets.active.bg_stroke = egui::Stroke::new(1.0, t.danger);
        }
        widgets::text_input_sized(ui, value, "0-255", 48.0);
    });
    error
}

/// 行内复选框：限制宽度，避免 v2 复选框占满整行把后续按钮挤到下一行。
fn inline_checkbox(ui: &mut egui::Ui, label: &str, checked: &mut bool) -> egui::Response {
    let width = label.chars().count() as f32 * 14.0 + 24.0;
    ui.allocate_ui_with_layout(
        egui::vec2(width, widgets::SMALL_BUTTON_HEIGHT),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| widgets::checkbox(ui, label, checked),
    )
    .inner
}

/// 次要说明文字（11.5，text-tertiary）。
fn caption(ui: &mut egui::Ui, text: &str) {
    let t = widgets::current_tokens(ui);
    ui.label(
        egui::RichText::new(text)
            .size(FONT_CAPTION)
            .color(t.text_tertiary),
    );
}

/// 表单字段标签（12.5，text-secondary）。
fn field_label(ui: &mut egui::Ui, text: &str) {
    let t = widgets::current_tokens(ui);
    ui.label(
        egui::RichText::new(text)
            .size(FONT_LABEL)
            .color(t.text_secondary),
    );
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
    fn numeric_fields_use_chinese_range_error() {
        assert_eq!(parse_u8("", "亮度").unwrap(), None);
        assert_eq!(parse_u8(" 15 ", "亮度").unwrap(), Some(15));
        let error = parse_u8("256", "亮度").unwrap_err();
        assert!(error.contains("亮度"), "错误应指明字段：{error}");
        assert!(error.contains("0-255"), "错误应给出范围：{error}");
    }

    #[test]
    fn dropdown_labels_show_keep_and_values() {
        assert_eq!(driver_label(None), KEEP_LABEL);
        assert_eq!(driver_label(Some(LedDriver::Ws2812)), "ws2812 (0x03)");
        assert_eq!(order_label(None), KEEP_LABEL);
        assert_eq!(order_label(Some(ColorOrder::Grb)), "GRB (2)");
    }
}
