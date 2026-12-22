//! 设备信息页：只读展示 `picokey info` 的全部字段。
//!
//! 数据只来自 [`Device::descriptor`]、[`Device::info`] 与 [`Device::pin_retries`]，
//! 不发送任何写操作。页面不显示 PIN、token 或任何密钥材料；复制内容仅限
//! VID:PID 与 AAGUID。

use std::collections::BTreeSet;

use core_ctap::{AuthenticatorInfo, CoseAlgorithm, Device, DeviceDescriptor, PinRetries};
use egui::RichText;

use crate::icons::IconKind;
use crate::theme::{FONT_BODY, FONT_CAPTION, SPACING_MD, SPACING_SM, SPACING_XS};
use crate::widgets::{self, BadgeTone};

/// 缺失值的统一占位文本（与 [`widgets::EMPTY_VALUE_PLACEHOLDER`] 一致）。
const NOT_PROVIDED: &str = widgets::EMPTY_VALUE_PLACEHOLDER;

/// 可复制字段的键名：只允许这两个字段被复制。
pub const VID_PID_KEY: &str = "VID:PID";
pub const AAGUID_KEY: &str = "AAGUID";

/// 可复制的字段目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CopyTarget {
    VidPid,
    Aaguid,
}

impl CopyTarget {
    /// 全部可复制目标（顺序稳定）。
    pub const ALL: [Self; 2] = [Self::VidPid, Self::Aaguid];

    pub fn label(self) -> &'static str {
        match self {
            Self::VidPid => VID_PID_KEY,
            Self::Aaguid => AAGUID_KEY,
        }
    }
}

/// 键值行：`copyable` 标记该值可以被复制到剪贴板。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoRow {
    pub key: String,
    pub value: String,
    pub copyable: bool,
}

impl InfoRow {
    fn plain(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            copyable: false,
        }
    }

    fn copyable(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            copyable: true,
        }
    }

    /// 可复制字段但当前没有值：显示占位文本，复制按钮不出现。
    fn missing_copy(key: impl Into<String>) -> Self {
        Self::plain(key, NOT_PROVIDED)
    }
}

/// 一组字段（对应页面中的一个折叠分区）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoSection {
    pub id: &'static str,
    pub title: &'static str,
    /// 分区标题图标（矢量图标）。
    pub icon: IconKind,
    /// 内容列数（1 或 2）：条目多且值短的分区用两列减少纵向长度。
    pub columns: usize,
    pub rows: Vec<InfoRow>,
}

impl InfoSection {
    fn new(id: &'static str, title: &'static str, icon: IconKind, rows: Vec<InfoRow>) -> Self {
        Self {
            id,
            title,
            icon,
            columns: 1,
            rows,
        }
    }

    /// 改为两列展示（仅用于值较短、条目较多的分区）。
    fn two_columns(mut self) -> Self {
        self.columns = 2;
        self
    }
}

/// 设备信息页状态机（不依赖 egui，可在 headless 测试中驱动）。
#[derive(Debug, Default)]
pub struct DeviceInfoState {
    pub descriptor: Option<DeviceDescriptor>,
    pub info: Option<AuthenticatorInfo>,
    pub retries: Option<PinRetries>,
    pub status: String,
    /// 最近复制的字段。
    pub copied: Option<CopyTarget>,
    /// 已折叠的分区 id（默认全部展开）。
    pub collapsed: BTreeSet<&'static str>,
    pub loaded: bool,
}

impl DeviceInfoState {
    /// 只读加载设备描述、getInfo 与 PIN 重试次数。
    ///
    /// `descriptor()` 为 `None` 时页面显示占位；`info()` 失败时记录中文原因并清空旧值；
    /// `pin_retries()` 失败只影响重试行（按计划忽略错误）。
    pub fn load(&mut self, device: &mut dyn Device) {
        self.descriptor = device.descriptor();
        match device.info() {
            Ok(info) => {
                self.info = Some(info);
                self.status = "设备信息已加载".to_owned();
            }
            Err(error) => {
                self.info = None;
                self.status = format!("读取设备信息失败：{error}");
            }
        }
        self.retries = device.pin_retries().ok();
        self.loaded = true;
    }

    /// 首次进入页面时自动加载；已加载过则不重复访问设备。
    pub fn ensure_loaded(&mut self, device: &mut dyn Device) {
        if !self.loaded {
            self.load(device);
        }
    }

    /// 当前状态对应的全部分区（纯数据）。
    pub fn sections(&self) -> Vec<InfoSection> {
        build_sections(self.descriptor.as_ref(), self.info.as_ref(), self.retries)
    }

    /// 状态徽章：未加载 / 已就绪 / 读取失败。
    pub fn badge(&self) -> (&'static str, BadgeTone) {
        if !self.loaded {
            ("未加载", BadgeTone::Neutral)
        } else if self.info.is_some() {
            ("已就绪", BadgeTone::Success)
        } else {
            ("读取失败", BadgeTone::Warning)
        }
    }

    /// 可复制字段的当前文本；只有 VID:PID 与 AAGUID 有值。
    pub fn copy_text(&self, target: CopyTarget) -> Option<String> {
        match target {
            CopyTarget::VidPid => self.descriptor.as_ref().map(DeviceDescriptor::vid_pid),
            CopyTarget::Aaguid => self.info.as_ref().map(AuthenticatorInfo::aaguid_hex),
        }
    }

    /// 首屏摘要：`picokey info` 中最常用的信息（键值顺序稳定）。
    ///
    /// 缺失值统一为“未提供”；不含任何 PIN/token/secret。
    pub fn summary_rows(&self) -> Vec<(String, String)> {
        let info = self.info.as_ref();
        vec![
            ("固件版本".to_owned(), info_text(info, firmware_text)),
            ("AAGUID".to_owned(), info_text(info, short_aaguid)),
            (
                "PIN 已设置".to_owned(),
                info_text(info, |info| yes_no(info.pin_set())),
            ),
            ("剩余重试".to_owned(), retries_summary(self.retries)),
            (
                "PIN 长度".to_owned(),
                info_text(info, |info| {
                    format!("{}–{}", info.min_pin_length(), info.max_pin_length())
                }),
            ),
            (
                "max_msg_size".to_owned(),
                info_text(info, |info| number(info.max_msg_size)),
            ),
            (
                "max_creds_in_list".to_owned(),
                info_text(info, |info| number(info.max_credential_count_in_list)),
            ),
            (
                "large blob".to_owned(),
                info_text(info, |info| number(info.max_serialized_large_blob_array)),
            ),
            (
                "剩余 resident 槽位".to_owned(),
                info_text(info, |info| number(info.remaining_discoverable_credentials)),
            ),
            (
                "config 子命令".to_owned(),
                info_text(info, |info| {
                    format!("{} 个", info.authenticator_config_commands.len())
                }),
            ),
        ]
    }

    pub fn is_collapsed(&self, id: &str) -> bool {
        self.collapsed.contains(id)
    }

    /// 折叠/展开一个分区。
    pub fn toggle_section(&mut self, id: &'static str) {
        if !self.collapsed.remove(id) {
            self.collapsed.insert(id);
        }
    }
}

// ---------------------------------------------------------------------------
// 字段映射
// ---------------------------------------------------------------------------

/// Authenticator Info 的已知 authenticatorConfig 子命令名称。
pub fn config_command_name(command: u32) -> &'static str {
    match command {
        0x01 => "企业认证",
        0x02 => "切换 alwaysUv",
        0x03 => "设置最小 PIN 长度",
        0x04 => "读取最小 PIN 长度",
        _ => "未知子命令",
    }
}

fn provided(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        NOT_PROVIDED.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn info_text(
    info: Option<&AuthenticatorInfo>,
    f: impl FnOnce(&AuthenticatorInfo) -> String,
) -> String {
    match info {
        Some(info) => f(info),
        None => NOT_PROVIDED.to_owned(),
    }
}

fn number(value: Option<u32>) -> String {
    match value {
        Some(n) => n.to_string(),
        None => NOT_PROVIDED.to_owned(),
    }
}

fn list(values: &[String]) -> String {
    if values.is_empty() {
        NOT_PROVIDED.to_owned()
    } else {
        values.join(", ")
    }
}

fn u32_list(values: &[u32]) -> String {
    if values.is_empty() {
        NOT_PROVIDED.to_owned()
    } else {
        values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn yes_no(value: bool) -> String {
    if value { "是" } else { "否" }.to_owned()
}

fn optional_flag(value: Option<bool>) -> String {
    match value {
        Some(flag) => yes_no(flag),
        None => NOT_PROVIDED.to_owned(),
    }
}

fn firmware_text(info: &AuthenticatorInfo) -> String {
    // `firmware_string()` 在缺失时返回“未知”；本页统一使用占位文本。
    if info.firmware_version.is_some() {
        info.firmware_string()
    } else {
        NOT_PROVIDED.to_owned()
    }
}

fn certifications_text(info: &AuthenticatorInfo) -> String {
    if info.certifications.is_empty() {
        return NOT_PROVIDED.to_owned();
    }
    info.certifications
        .iter()
        .map(|(name, level)| format!("{name}={level}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn uv_modality_text(value: Option<u32>) -> String {
    match value {
        Some(v) => format!("{v} (0x{v:02x})"),
        None => NOT_PROVIDED.to_owned(),
    }
}

fn retries_text(retries: Option<PinRetries>) -> String {
    let Some(retries) = retries else {
        return NOT_PROVIDED.to_owned();
    };
    let power_cycle = match retries.power_cycle_state {
        Some(state) => state.to_string(),
        None => NOT_PROVIDED.to_owned(),
    };
    format!("{}（power_cycle_state={power_cycle}）", retries.retries)
}

/// 摘要用的重试次数：只显示数字，详细状态留给 PIN 分区。
fn retries_summary(retries: Option<PinRetries>) -> String {
    match retries {
        Some(retries) => retries.retries.to_string(),
        None => NOT_PROVIDED.to_owned(),
    }
}

/// 摘要用的短 AAGUID：前 8 个十六进制字符 + 省略号。
fn short_aaguid(info: &AuthenticatorInfo) -> String {
    let full = info.aaguid_hex();
    if full.chars().count() > 8 {
        let head: String = full.chars().take(8).collect();
        format!("{head}…")
    } else {
        full
    }
}

fn config_commands_text(info: &AuthenticatorInfo) -> String {
    if info.authenticator_config_commands.is_empty() {
        return NOT_PROVIDED.to_owned();
    }
    info.authenticator_config_commands
        .iter()
        .map(|command| format!("0x{command:02x} {}", config_command_name(*command)))
        .collect::<Vec<_>>()
        .join("，")
}

fn vendor_config_commands_text(info: &AuthenticatorInfo) -> String {
    if info.vendor_prototype_config_commands.is_empty() {
        return NOT_PROVIDED.to_owned();
    }
    info.vendor_prototype_config_commands
        .iter()
        .map(|command| format!("0x{command:04x}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn algorithm_row(algorithm: &CoseAlgorithm) -> InfoRow {
    InfoRow::plain(
        format!("alg {}", algorithm.alg),
        format!("→ {}, type={}", algorithm.name(), algorithm.key_type),
    )
}

fn device_section(
    descriptor: Option<&DeviceDescriptor>,
    info: Option<&AuthenticatorInfo>,
) -> InfoSection {
    let mut rows = Vec::new();
    match descriptor {
        Some(descriptor) => {
            rows.push(InfoRow::plain("产品名", provided(&descriptor.product)));
            rows.push(InfoRow::plain("路径", provided(&descriptor.path)));
            rows.push(InfoRow::copyable(VID_PID_KEY, descriptor.vid_pid()));
        }
        None => {
            rows.push(InfoRow::plain("产品名", NOT_PROVIDED));
            rows.push(InfoRow::plain("路径", NOT_PROVIDED));
            rows.push(InfoRow::missing_copy(VID_PID_KEY));
        }
    }
    rows.push(InfoRow::plain(
        "传输方式",
        info_text(info, |info| list(&info.transports)),
    ));
    InfoSection::new("device", "设备", IconKind::Device, rows)
}

fn firmware_section(info: Option<&AuthenticatorInfo>) -> InfoSection {
    let rows = vec![
        InfoRow::plain("固件版本", info_text(info, firmware_text)),
        InfoRow::plain("支持版本", info_text(info, |info| list(&info.versions))),
        InfoRow::plain("扩展", info_text(info, |info| list(&info.extensions))),
        InfoRow::plain(
            "attestation 格式",
            info_text(info, |info| list(&info.attestation_formats)),
        ),
        InfoRow::plain("认证", info_text(info, certifications_text)),
        InfoRow::plain(
            "uv modality",
            info_text(info, |info| uv_modality_text(info.uv_modality)),
        ),
        InfoRow::plain(
            "pinUvAuthProtocols",
            info_text(info, |info| u32_list(&info.pin_uv_auth_protocols)),
        ),
        match info {
            Some(info) => InfoRow::copyable(AAGUID_KEY, info.aaguid_hex()),
            None => InfoRow::missing_copy(AAGUID_KEY),
        },
    ];
    InfoSection::new("firmware", "固件与协议", IconKind::Shield, rows)
}

fn pin_section(info: Option<&AuthenticatorInfo>, retries: Option<PinRetries>) -> InfoSection {
    let rows = vec![
        InfoRow::plain("PIN 已设置", info_text(info, |info| yes_no(info.pin_set()))),
        InfoRow::plain("剩余重试", retries_text(retries)),
        InfoRow::plain(
            "最小 PIN 长度",
            info_text(info, |info| info.min_pin_length().to_string()),
        ),
        InfoRow::plain(
            "最大 PIN 长度",
            info_text(info, |info| info.max_pin_length().to_string()),
        ),
        InfoRow::plain(
            "强制修改 PIN",
            info_text(info, |info| yes_no(info.force_pin_change)),
        ),
        InfoRow::plain(
            "复杂度策略",
            info_text(info, |info| optional_flag(info.pin_complexity_policy)),
        ),
        InfoRow::plain(
            "复杂度策略 URL",
            info_text(info, |info| match &info.pin_complexity_policy_url {
                Some(url) => provided(url),
                None => NOT_PROVIDED.to_owned(),
            }),
        ),
    ];
    InfoSection::new("pin", "PIN 与策略", IconKind::Lock, rows)
}

fn limits_section(info: Option<&AuthenticatorInfo>) -> InfoSection {
    let rows = vec![
        InfoRow::plain(
            "max_msg_size",
            info_text(info, |info| number(info.max_msg_size)),
        ),
        InfoRow::plain(
            "max_creds_in_list",
            info_text(info, |info| number(info.max_credential_count_in_list)),
        ),
        InfoRow::plain(
            "max_cred_id_length",
            info_text(info, |info| number(info.max_credential_id_length)),
        ),
        InfoRow::plain(
            "large blob 最大值",
            info_text(info, |info| number(info.max_serialized_large_blob_array)),
        ),
        InfoRow::plain(
            "max_cred_blob_length",
            info_text(info, |info| number(info.max_cred_blob_length)),
        ),
        InfoRow::plain(
            "剩余 resident 槽位",
            info_text(info, |info| number(info.remaining_discoverable_credentials)),
        ),
        InfoRow::plain(
            "authenticator config 子命令",
            info_text(info, config_commands_text),
        ),
        InfoRow::plain(
            "vendor prototype config 子命令",
            info_text(info, vendor_config_commands_text),
        ),
    ];
    InfoSection::new("limits", "能力与限制", IconKind::Usb, rows)
}

fn options_section(info: Option<&AuthenticatorInfo>) -> InfoSection {
    let mut rows: Vec<InfoRow> = match info {
        Some(info) => info
            .options
            .iter()
            .map(|(key, value)| InfoRow::plain(key.clone(), yes_no(*value)))
            .collect(),
        None => Vec::new(),
    };
    if rows.is_empty() {
        rows.push(InfoRow::plain("选项", NOT_PROVIDED));
    }
    InfoSection::new("options", "选项", IconKind::Check, rows).two_columns()
}

fn algorithms_section(info: Option<&AuthenticatorInfo>) -> InfoSection {
    let mut rows: Vec<InfoRow> = match info {
        Some(info) => info.algorithms.iter().map(algorithm_row).collect(),
        None => Vec::new(),
    };
    if rows.is_empty() {
        rows.push(InfoRow::plain("算法", NOT_PROVIDED));
    }
    InfoSection::new("algorithms", "算法", IconKind::Oath, rows)
}

/// 六个分区的纯数据映射（严格按设计方案第 3 节的字段顺序）。
///
/// 缺失值统一为“未提供”；不包含任何 PIN/token/secret。
pub fn build_sections(
    descriptor: Option<&DeviceDescriptor>,
    info: Option<&AuthenticatorInfo>,
    retries: Option<PinRetries>,
) -> Vec<InfoSection> {
    vec![
        device_section(descriptor, info),
        firmware_section(info),
        pin_section(info, retries),
        limits_section(info),
        options_section(info),
        algorithms_section(info),
    ]
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

fn copy_target_for_key(key: &str) -> Option<CopyTarget> {
    match key {
        VID_PID_KEY => Some(CopyTarget::VidPid),
        AAGUID_KEY => Some(CopyTarget::Aaguid),
        _ => None,
    }
}

/// 摘要卡中的一个紧凑条目（规格 9.2）：键 11 三级文字 + 4 + 值 13/600 主文字。
fn summary_chip(ui: &mut egui::Ui, key: &str, value: &str) -> egui::Response {
    let tokens = widgets::current_tokens(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = SPACING_XS;
        ui.label(
            RichText::new(key)
                .size(FONT_CAPTION)
                .color(tokens.text_tertiary),
        );
        ui.label(
            RichText::new(value)
                .size(FONT_BODY)
                .strong()
                .color(tokens.text_primary),
        );
    })
    .response
}

/// 首屏关键摘要卡：不滚动即可看到 picokey info 的核心信息。
///
/// AAGUID 在摘要中截断为前 8 字符 + `…`，hover 时用 tooltip 显示完整值。
fn summary_card(state: &DeviceInfoState, ui: &mut egui::Ui) {
    let full_aaguid = state.info.as_ref().map(AuthenticatorInfo::aaguid_hex);
    widgets::card_icon(
        ui,
        "device-info-summary",
        IconKind::Dashboard,
        "关键摘要",
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(SPACING_MD, SPACING_SM);
                for (key, value) in state.summary_rows() {
                    let response = summary_chip(ui, &key, &value);
                    if key == AAGUID_KEY {
                        if let Some(full) = &full_aaguid {
                            let _ = widgets::with_tooltip(response, full);
                        }
                    }
                }
            });
        },
    );
}

/// 一组键值行：普通行走 [`widgets::kv_grid`]，可复制行用带按钮的组件。
fn rows_ui(state: &mut DeviceInfoState, ui: &mut egui::Ui, grid_id: &str, rows: &[InfoRow]) {
    let plain: Vec<(String, String)> = rows
        .iter()
        .filter(|row| !row.copyable)
        .map(|row| (row.key.clone(), row.value.clone()))
        .collect();
    if !plain.is_empty() {
        widgets::kv_grid(ui, grid_id, &plain);
    }
    let tokens = widgets::current_tokens(ui);
    for row in rows.iter().filter(|row| row.copyable) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(&row.key)
                    .size(FONT_CAPTION)
                    .color(tokens.text_secondary),
            );
            if widgets::copyable_value(ui, &row.value) {
                state.copied = copy_target_for_key(&row.key);
            }
        });
    }
}

/// 单组内容；`columns > 1` 时把行均分到多列（每列 Grid id 唯一）。
fn section_body(state: &mut DeviceInfoState, ui: &mut egui::Ui, section: &InfoSection) {
    if section.columns > 1 && section.rows.len() > 1 {
        let split = section.rows.len().div_ceil(section.columns).max(1);
        ui.columns(section.columns, |columns| {
            for (index, (column, rows)) in columns
                .iter_mut()
                .zip(section.rows.chunks(split))
                .enumerate()
            {
                rows_ui(state, column, &format!("{}-col{index}", section.id), rows);
            }
        });
    } else {
        rows_ui(state, ui, section.id, &section.rows);
    }
}

/// 一个分区卡片：矢量图标标题 + 收起/展开幽灵按钮 + 条目数徽章 + 内容。
fn section_card(state: &mut DeviceInfoState, ui: &mut egui::Ui, section: &InfoSection) {
    let open = !state.is_collapsed(section.id);
    let mut toggle = false;
    widgets::card_icon(
        ui,
        ("device-info-card", section.id),
        section.icon,
        section.title,
        |ui| {
            ui.horizontal(|ui| {
                let label = if open { "收起" } else { "展开" };
                if widgets::button_ghost(ui, label).clicked() {
                    toggle = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    widgets::badge(
                        ui,
                        &format!("{} 项", section.rows.len()),
                        BadgeTone::Neutral,
                    );
                });
            });
            if open {
                ui.add_space(SPACING_XS);
                section_body(state, ui, section);
            }
        },
    );
    if toggle {
        state.toggle_section(section.id);
    }
}

/// 六组信息卡的列数：<760 一列、760–1100 两列、≥1100 三列。
pub fn info_card_columns(available_width: f32) -> usize {
    if available_width >= 1100.0 {
        3
    } else if available_width >= 760.0 {
        2
    } else {
        1
    }
}

/// 设备信息页：工具条（刷新/复制/状态）+ 首屏摘要 + 六组折叠卡片。
pub fn ui(state: &mut DeviceInfoState, device: &mut dyn Device, ui: &mut egui::Ui) {
    state.ensure_loaded(device);

    widgets::page_header(
        ui,
        "设备信息",
        "只读展示 picokey info 的全部字段；不显示 PIN、token 或任何密钥材料。",
    );

    summary_card(state, ui);
    ui.add_space(SPACING_SM);

    let vid_pid = state.copy_text(CopyTarget::VidPid);
    let aaguid = state.copy_text(CopyTarget::Aaguid);

    widgets::toolbar(ui, |ui| {
        if widgets::button_secondary(ui, "刷新").clicked() {
            state.load(device);
        }
        if widgets::button_secondary_enabled(ui, "复制 VID:PID", vid_pid.is_some()).clicked() {
            if let Some(text) = vid_pid.clone() {
                ui.ctx().copy_text(text);
                state.copied = Some(CopyTarget::VidPid);
            }
        }
        if widgets::button_secondary_enabled(ui, "复制 AAGUID", aaguid.is_some()).clicked() {
            if let Some(text) = aaguid.clone() {
                ui.ctx().copy_text(text);
                state.copied = Some(CopyTarget::Aaguid);
            }
        }
        let (label, tone) = state.badge();
        widgets::badge(ui, label, tone);
        if let Some(copied) = state.copied {
            let tokens = widgets::current_tokens(ui);
            ui.label(
                RichText::new(format!("已复制 {}", copied.label()))
                    .size(FONT_CAPTION)
                    .color(tokens.text_tertiary),
            );
        }
    });

    if !state.status.is_empty() {
        ui.add_space(SPACING_SM);
        let tokens = widgets::current_tokens(ui);
        let color = if state.status.contains("失败") {
            tokens.warning
        } else {
            tokens.text_secondary
        };
        ui.label(RichText::new(&state.status).size(FONT_CAPTION).color(color));
    }

    ui.add_space(SPACING_MD);
    let sections = state.sections();
    // 六组折叠卡按可用宽度排成 1/2/3 列，窄列内键值自动换行。
    let column_count = info_card_columns(ui.available_width());
    if column_count > 1 {
        ui.columns(column_count, |columns| {
            let split = sections.len().div_ceil(column_count);
            for (column, chunk) in columns.iter_mut().zip(sections.chunks(split)) {
                for section in chunk {
                    section_card(state, column, section);
                    column.add_space(SPACING_MD);
                }
            }
        });
    } else {
        for section in &sections {
            section_card(state, ui, section);
            ui.add_space(SPACING_MD);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ctap::{FakeCall, FakeDevice};

    fn loaded_state() -> DeviceInfoState {
        let mut device = FakeDevice::new();
        let mut state = DeviceInfoState::default();
        state.load(&mut device);
        state
    }

    fn find_section<'a>(sections: &'a [InfoSection], id: &str) -> &'a InfoSection {
        sections
            .iter()
            .find(|section| section.id == id)
            .unwrap_or_else(|| panic!("缺少分区 {id}"))
    }

    fn find_row<'a>(section: &'a InfoSection, key: &str) -> &'a InfoRow {
        section
            .rows
            .iter()
            .find(|row| row.key == key)
            .unwrap_or_else(|| panic!("分区 {} 缺少字段 {key}", section.id))
    }

    #[test]
    fn sections_cover_all_six_groups() {
        let sections = loaded_state().sections();
        let ids: Vec<&str> = sections.iter().map(|section| section.id).collect();
        assert_eq!(
            ids,
            [
                "device",
                "firmware",
                "pin",
                "limits",
                "options",
                "algorithms"
            ]
        );
        for section in &sections {
            assert!(!section.title.is_empty());
            assert!(!section.icon.label().is_empty());
            assert!(!section.rows.is_empty(), "分区 {} 不应为空", section.id);
        }
    }

    #[test]
    fn section_icons_match_group_semantics() {
        let sections = loaded_state().sections();
        let expected = [
            ("device", IconKind::Device),
            ("firmware", IconKind::Shield),
            ("pin", IconKind::Lock),
            ("limits", IconKind::Usb),
            ("options", IconKind::Check),
            ("algorithms", IconKind::Oath),
        ];
        for (id, icon) in expected {
            assert_eq!(find_section(&sections, id).icon, icon);
        }
    }

    #[test]
    fn sections_keep_all_fields() {
        let sections = loaded_state().sections();
        // 逐组基线：字段只允许增加，不允许减少。
        let baseline = [
            ("device", 4),
            ("firmware", 8),
            ("pin", 7),
            ("limits", 8),
            ("options", 11),
            ("algorithms", 2),
        ];
        for (id, minimum) in baseline {
            let section = find_section(&sections, id);
            assert!(
                section.rows.len() >= minimum,
                "分区 {id} 字段数减少：{} < {minimum}",
                section.rows.len()
            );
        }
    }

    fn find_summary<'a>(rows: &'a [(String, String)], key: &str) -> &'a str {
        rows.iter()
            .find(|(row_key, _)| row_key == key)
            .map(|(_, value)| value.as_str())
            .unwrap_or_else(|| panic!("摘要缺少字段 {key}"))
    }

    #[test]
    fn summary_rows_show_key_fields() {
        let mut state = loaded_state();
        let full_aaguid = state.info.as_ref().unwrap().aaguid_hex();
        let rows = state.summary_rows();
        assert_eq!(rows.len(), 10);
        assert_eq!(find_summary(&rows, "固件版本"), "8.2.0 (raw=0x0802)");
        let short = find_summary(&rows, "AAGUID");
        assert!(short.ends_with('…'));
        assert_eq!(short, format!("{}…", &full_aaguid[..8]));
        assert_eq!(find_summary(&rows, "PIN 已设置"), "否");
        assert_eq!(find_summary(&rows, "剩余重试"), "8");
        assert_eq!(find_summary(&rows, "PIN 长度"), "4–63");
        assert_eq!(find_summary(&rows, "max_msg_size"), "7609");
        assert_eq!(find_summary(&rows, "max_creds_in_list"), "8");
        assert_eq!(find_summary(&rows, "large blob"), "4096");
        assert_eq!(find_summary(&rows, "剩余 resident 槽位"), "32");
        assert_eq!(find_summary(&rows, "config 子命令"), "0 个");

        state.info.as_mut().unwrap().authenticator_config_commands = vec![0x01, 0x02];
        assert_eq!(find_summary(&state.summary_rows(), "config 子命令"), "2 个");
    }

    #[test]
    fn summary_reflects_pin_state_and_retries() {
        let mut device = FakeDevice::with_pin("1234").with_retries(3);
        let mut state = DeviceInfoState::default();
        state.load(&mut device);
        let rows = state.summary_rows();
        assert_eq!(find_summary(&rows, "PIN 已设置"), "是");
        assert_eq!(find_summary(&rows, "剩余重试"), "3");
    }

    #[test]
    fn summary_uses_placeholder_without_info() {
        let rows = DeviceInfoState::default().summary_rows();
        assert_eq!(rows.len(), 10);
        for (key, value) in &rows {
            assert_eq!(value, NOT_PROVIDED, "摘要 {key} 应为占位文本");
        }
    }

    #[test]
    fn key_fields_are_populated() {
        let mut state = loaded_state();
        let aaguid = state.info.as_ref().unwrap().aaguid_hex();
        // FakeDevice 默认不声明 config 子命令：注入后验证带名称的映射。
        {
            let info = state.info.as_mut().unwrap();
            info.authenticator_config_commands = vec![0x01, 0x02, 0x03, 0x04];
            info.vendor_prototype_config_commands = vec![0x0001, 0x0002];
        }
        let sections = state.sections();

        let firmware = find_section(&sections, "firmware");
        assert_eq!(find_row(firmware, "固件版本").value, "8.2.0 (raw=0x0802)");
        assert_eq!(find_row(firmware, AAGUID_KEY).value, aaguid);
        assert!(find_row(firmware, AAGUID_KEY).copyable);

        let limits = find_section(&sections, "limits");
        assert_eq!(find_row(limits, "max_msg_size").value, "7609");
        assert_eq!(find_row(limits, "max_creds_in_list").value, "8");
        assert_eq!(find_row(limits, "max_cred_id_length").value, "64");
        assert_eq!(find_row(limits, "large blob 最大值").value, "4096");
        assert_eq!(find_row(limits, "max_cred_blob_length").value, "32");
        assert_eq!(find_row(limits, "剩余 resident 槽位").value, "32");

        let config = find_row(limits, "authenticator config 子命令");
        for name in [
            "企业认证",
            "切换 alwaysUv",
            "设置最小 PIN 长度",
            "读取最小 PIN 长度",
        ] {
            assert!(
                config.value.contains(name),
                "缺少子命令 {name}：{}",
                config.value
            );
        }
        assert!(config.value.contains("0x01"));
        let vendor = find_row(limits, "vendor prototype config 子命令");
        assert!(vendor.value.contains("0x0001"));
        assert!(vendor.value.contains("0x0002"));

        let pin = find_section(&sections, "pin");
        assert_eq!(find_row(pin, "最小 PIN 长度").value, "4");
        assert_eq!(find_row(pin, "最大 PIN 长度").value, "63");
        assert_eq!(find_row(pin, "PIN 已设置").value, "否");
        assert!(find_row(pin, "剩余重试").value.starts_with('8'));

        assert_eq!(find_section(&sections, "algorithms").rows.len(), 2);
        assert_eq!(find_section(&sections, "options").rows.len(), 11);
    }

    #[test]
    fn algorithm_rows_show_name_and_type() {
        let sections = loaded_state().sections();
        let algorithms = find_section(&sections, "algorithms");
        let es256 = find_row(algorithms, "alg -7");
        assert_eq!(es256.value, "→ ES256 (P-256), type=public-key");
        let eddsa = find_row(algorithms, "alg -8");
        assert_eq!(eddsa.value, "→ EdDSA (Ed25519), type=public-key");
        // 文本键 `alg -7` 与名称 `ES256` 必须出现在同一行。
        assert!(es256.key.contains("-7") && es256.value.contains("ES256"));
    }

    #[test]
    fn options_follow_btree_order() {
        let state = loaded_state();
        let expected: Vec<String> = state
            .info
            .as_ref()
            .unwrap()
            .options
            .keys()
            .cloned()
            .collect();
        let sections = state.sections();
        let actual: Vec<String> = find_section(&sections, "options")
            .rows
            .iter()
            .map(|row| row.key.clone())
            .collect();
        assert_eq!(actual, expected);
        assert!(actual.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[test]
    fn copy_targets_are_only_vid_pid_and_aaguid() {
        let state = loaded_state();
        assert_eq!(
            state.copy_text(CopyTarget::VidPid).as_deref(),
            Some("2e8a:10fe")
        );
        assert_eq!(
            state.copy_text(CopyTarget::Aaguid),
            state.info.as_ref().map(AuthenticatorInfo::aaguid_hex)
        );
        assert_eq!(CopyTarget::ALL.len(), 2);
        assert_eq!(CopyTarget::VidPid.label(), VID_PID_KEY);
        assert_eq!(CopyTarget::Aaguid.label(), AAGUID_KEY);

        // 所有可复制行都必须映射到这两个目标之一。
        for section in state.sections() {
            for row in section.rows.iter().filter(|row| row.copyable) {
                assert!(
                    copy_target_for_key(&row.key).is_some(),
                    "意外可复制字段：{}",
                    row.key
                );
            }
        }
    }

    #[test]
    fn missing_values_use_placeholder() {
        let sections = build_sections(None, None, None);
        assert_eq!(sections.len(), 6);

        let device = find_section(&sections, "device");
        assert_eq!(find_row(device, "产品名").value, NOT_PROVIDED);
        assert_eq!(find_row(device, "路径").value, NOT_PROVIDED);
        assert_eq!(find_row(device, VID_PID_KEY).value, NOT_PROVIDED);
        assert!(!find_row(device, VID_PID_KEY).copyable);

        let firmware = find_section(&sections, "firmware");
        assert_eq!(find_row(firmware, "固件版本").value, NOT_PROVIDED);
        assert_eq!(find_row(firmware, AAGUID_KEY).value, NOT_PROVIDED);

        let pin = find_section(&sections, "pin");
        assert_eq!(find_row(pin, "剩余重试").value, NOT_PROVIDED);
        assert_eq!(find_row(pin, "PIN 已设置").value, NOT_PROVIDED);

        let limits = find_section(&sections, "limits");
        assert_eq!(find_row(limits, "max_msg_size").value, NOT_PROVIDED);

        assert_eq!(find_section(&sections, "options").rows.len(), 1);
        assert_eq!(find_section(&sections, "algorithms").rows.len(), 1);
    }

    #[test]
    fn no_pin_leaks_into_sections_or_status() {
        let pin = "hunter2-canary";
        let mut device = FakeDevice::with_pin(pin);
        let mut state = DeviceInfoState::default();
        state.load(&mut device);

        assert!(!state.status.contains(pin));
        assert!(state.status.contains("已加载"));
        let mut text = String::new();
        for section in state.sections() {
            text.push_str(section.title);
            for row in section.rows {
                text.push_str(&row.key);
                text.push_str(&row.value);
            }
        }
        assert!(!text.contains(pin), "设备信息页泄漏 PIN");
        assert!(text.contains("PIN 已设置"));
        assert_eq!(find_row(&state.sections()[2], "PIN 已设置").value, "是");

        let summary: String = state
            .summary_rows()
            .into_iter()
            .flat_map(|(key, value)| [key, value])
            .collect();
        assert!(!summary.contains(pin), "摘要卡泄漏 PIN");
    }

    #[test]
    fn power_cycle_state_is_shown() {
        let mut device = FakeDevice::with_pin("1234").with_retries(0);
        let mut state = DeviceInfoState::default();
        state.load(&mut device);
        let sections = state.sections();
        let retries = find_row(find_section(&sections, "pin"), "剩余重试");
        assert!(retries.value.contains('0'));
        assert!(
            retries.value.contains("power_cycle_state=1"),
            "{}",
            retries.value
        );
    }

    #[test]
    fn info_card_columns_follow_available_width() {
        assert_eq!(info_card_columns(320.0), 1);
        assert_eq!(info_card_columns(759.0), 1);
        assert_eq!(info_card_columns(760.0), 2);
        assert_eq!(info_card_columns(1099.0), 2);
        assert_eq!(info_card_columns(1100.0), 3);
        assert_eq!(info_card_columns(1600.0), 3);
    }

    #[test]
    fn collapsed_state_toggles() {
        let mut state = DeviceInfoState::default();
        assert!(!state.is_collapsed("device"));
        state.toggle_section("device");
        assert!(state.is_collapsed("device"));
        state.toggle_section("device");
        assert!(!state.is_collapsed("device"));
    }

    #[test]
    fn collapsed_section_renders_headless() {
        let ctx = egui::Context::default();
        let mut device = FakeDevice::new();
        let mut state = DeviceInfoState::default();
        state.ensure_loaded(&mut device);
        state.toggle_section("device");

        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            super::ui(&mut state, &mut device, ui);
        });
        output.textures_delta.clear();

        assert!(state.is_collapsed("device"));
        // 折叠只影响渲染，不影响数据。
        assert!(!state.sections().is_empty());
    }

    fn call_count(device: &FakeDevice, call: fn(&FakeCall) -> bool) -> usize {
        device.calls().iter().filter(|c| call(c)).count()
    }

    #[test]
    fn ensure_loaded_queries_device_once() {
        let mut device = FakeDevice::new();
        let mut state = DeviceInfoState::default();
        state.ensure_loaded(&mut device);
        state.ensure_loaded(&mut device);

        assert_eq!(call_count(&device, |c| matches!(c, FakeCall::Info)), 1);
        assert_eq!(
            call_count(&device, |c| matches!(c, FakeCall::PinRetries)),
            1
        );
        assert!(state.loaded);

        // 显式刷新会再次查询。
        state.load(&mut device);
        assert_eq!(call_count(&device, |c| matches!(c, FakeCall::Info)), 2);
    }

    #[test]
    fn ui_renders_headless_and_loads_once() {
        let ctx = egui::Context::default();
        let mut device = FakeDevice::new();
        let mut state = DeviceInfoState::default();

        for _ in 0..2 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                super::ui(&mut state, &mut device, ui);
            });
            // epaint 的 Drop 断言要求处理纹理增量。
            output.textures_delta.clear();
        }

        assert!(state.loaded);
        assert_eq!(call_count(&device, |c| matches!(c, FakeCall::Info)), 1);
    }

    #[test]
    fn config_command_names_cover_known_commands() {
        assert_eq!(config_command_name(0x01), "企业认证");
        assert_eq!(config_command_name(0x02), "切换 alwaysUv");
        assert_eq!(config_command_name(0x03), "设置最小 PIN 长度");
        assert_eq!(config_command_name(0x04), "读取最小 PIN 长度");
        assert_eq!(config_command_name(0x7F), "未知子命令");
    }
}
