//! CTAP 工作区：PIN 设置/修改/重试次数、authenticator 配置、重置、resident passkey。
//!
//! 所有命令都接收 `&mut dyn Device`，因此同一套状态机可在真实 HID 后端与
//! [`core_ctap::FakeDevice`] 上运行；测试不接触真实设备。PIN 只存在于
//! [`SecretInput`] 中，状态文本与日志从不包含 PIN。

use core_ctap::{
    AuthenticatorInfo, Device, MinPinLengthUpdate, PinRetries, RESET_CONFIRM_TEXT, RESET_PROMPT,
    TOUCH_PROMPT,
};

use crate::state::{ConfirmGate, ConfirmKind, Confirmed, SecretInput};

/// resident passkey 的一行（不含私钥/密钥材料）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentRow {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub credential_id: Vec<u8>,
    pub credential_id_hex: String,
    pub cred_protect: Option<u8>,
    pub has_large_blob_key: bool,
}

impl ResidentRow {
    /// 表格展示用摘要（凭据 ID 截断）。
    pub fn summary(&self) -> String {
        let user = self
            .user_name
            .as_deref()
            .or(self.user_display_name.as_deref())
            .unwrap_or("-");
        format!("{} / {} / {}", self.rp_id, user, self.short_id())
    }

    pub fn short_id(&self) -> String {
        let hex = &self.credential_id_hex;
        if hex.len() <= 16 {
            hex.clone()
        } else {
            format!("{}…", &hex[..16])
        }
    }
}

/// CTAP 工作区状态机。
#[derive(Debug)]
pub struct CtapWorkspace {
    pub pin: SecretInput,
    pub new_pin: SecretInput,
    pub confirm_pin: SecretInput,
    pub rp_filter: String,
    pub info: Option<AuthenticatorInfo>,
    pub retries: Option<PinRetries>,
    pub resident: Vec<ResidentRow>,
    pub min_pin_length: u32,
    pub force_change_pin: bool,
    pub pin_complexity_policy: bool,
    pub confirm: ConfirmGate,
    pub pending_delete: Option<(String, Vec<u8>)>,
    pub status: String,
}

impl Default for CtapWorkspace {
    fn default() -> Self {
        Self {
            pin: SecretInput::default(),
            new_pin: SecretInput::default(),
            confirm_pin: SecretInput::default(),
            rp_filter: String::new(),
            info: None,
            retries: None,
            resident: Vec::new(),
            min_pin_length: 4,
            force_change_pin: false,
            pin_complexity_policy: false,
            confirm: ConfirmGate::default(),
            pending_delete: None,
            status: String::new(),
        }
    }
}

impl CtapWorkspace {
    pub fn new() -> Self {
        Self {
            min_pin_length: 4,
            ..Self::default()
        }
    }

    /// 读取设备信息与 PIN 重试次数（不改变状态文本）。
    pub fn reload_info(&mut self, device: &mut dyn Device) -> Result<(), String> {
        let info = device.info().map_err(|e| e.to_string())?;
        self.min_pin_length = info.min_pin_length() as u32;
        self.retries = device.pin_retries().ok();
        self.info = Some(info);
        Ok(())
    }

    /// 读取设备信息并给出显式反馈。
    pub fn refresh(&mut self, device: &mut dyn Device) -> Result<(), String> {
        self.reload_info(device)?;
        self.status = "设备信息已刷新".to_owned();
        Ok(())
    }

    /// 动作成功后的收尾：刷新信息，但保留成功反馈（刷新失败也不掩盖成功）。
    fn finish_action(&mut self, device: &mut dyn Device, success: &str) {
        match self.reload_info(device) {
            Ok(()) => self.status = success.to_owned(),
            Err(error) => self.status = format!("{success}（刷新设备信息失败：{error}）"),
        }
    }

    pub fn pin_set(&self) -> bool {
        self.info.as_ref().map(|i| i.pin_set()).unwrap_or(false)
    }

    /// 首次设置 PIN（两次输入必须一致）。
    pub fn set_pin(&mut self, device: &mut dyn Device) -> Result<(), String> {
        if self.new_pin.is_empty() {
            return Err("请输入新 PIN".to_owned());
        }
        if self.new_pin.value() != self.confirm_pin.value() {
            return Err("两次输入的 PIN 不一致".to_owned());
        }
        device
            .pin_set(self.new_pin.value())
            .map_err(|e| e.to_string())?;
        self.new_pin.clear();
        self.confirm_pin.clear();
        self.pin.clear();
        self.finish_action(device, "PIN 已设置");
        Ok(())
    }

    /// 修改 PIN。
    pub fn change_pin(&mut self, device: &mut dyn Device) -> Result<(), String> {
        if self.pin.is_empty() {
            return Err("请输入当前 PIN".to_owned());
        }
        if self.new_pin.value() != self.confirm_pin.value() {
            return Err("两次输入的新 PIN 不一致".to_owned());
        }
        device
            .pin_change(self.pin.value(), self.new_pin.value())
            .map_err(|e| e.to_string())?;
        self.pin.clear();
        self.new_pin.clear();
        self.confirm_pin.clear();
        self.finish_action(device, "PIN 已修改");
        Ok(())
    }

    pub fn toggle_always_uv(&mut self, device: &mut dyn Device) -> Result<(), String> {
        device
            .toggle_always_uv(self.pin.value())
            .map_err(|e| e.to_string())?;
        self.pin.clear();
        self.finish_action(device, "alwaysUv 已切换");
        Ok(())
    }

    pub fn apply_config(&mut self, device: &mut dyn Device) -> Result<(), String> {
        if self.pin.is_empty() {
            return Err("请输入 PIN".to_owned());
        }
        device
            .set_min_pin_length(
                self.pin.value(),
                MinPinLengthUpdate {
                    min_pin_length: self.min_pin_length,
                    force_change_pin: self.force_change_pin,
                    pin_complexity_policy: self.pin_complexity_policy,
                },
            )
            .map_err(|e| e.to_string())?;
        self.pin.clear();
        self.finish_action(device, "配置已写入");
        Ok(())
    }

    /// 请求重置（强确认 RESET + 触摸提示）。
    pub fn request_reset(&mut self) {
        self.confirm.request(ConfirmKind::ResetDevice);
        self.status = RESET_PROMPT.to_owned();
    }

    /// 校验确认文本并执行；没有待确认请求时返回 false。
    pub fn handle_confirm(&mut self, device: &mut dyn Device) -> bool {
        match self.confirm.try_confirm() {
            Ok(confirmed) => {
                self.handle_confirmed(device, confirmed);
                true
            }
            Err(err) => {
                self.status = err.to_string();
                false
            }
        }
    }

    pub fn handle_confirmed(&mut self, device: &mut dyn Device, confirmed: Confirmed) {
        match confirmed.kind {
            ConfirmKind::ResetDevice => self.execute_reset(device),
            ConfirmKind::DeletePasskey => self.execute_delete(device),
            _ => {
                self.status = "该确认动作不属于 CTAP 工作区".to_owned();
            }
        }
    }

    fn execute_reset(&mut self, device: &mut dyn Device) {
        match device.reset(RESET_CONFIRM_TEXT) {
            Ok(()) => {
                self.info = None;
                self.retries = None;
                self.resident.clear();
                self.pending_delete = None;
                self.status = format!("设备已重置。{TOUCH_PROMPT}");
            }
            Err(error) => self.status = format!("重置失败：{error}"),
        }
    }

    /// 列出 resident passkey（PIN 必需；RP 过滤为空表示全部）。
    pub fn load_resident(&mut self, device: &mut dyn Device) -> Result<(), String> {
        if self.pin.is_empty() {
            return Err("请输入 PIN".to_owned());
        }
        let filter = self.rp_filter.trim();
        let filter = if filter.is_empty() {
            None
        } else {
            Some(filter)
        };
        let groups = device
            .resident_credentials(self.pin.value(), filter)
            .map_err(|e| e.to_string())?;
        self.resident.clear();
        for group in groups {
            for credential in group.credentials {
                self.resident.push(ResidentRow {
                    rp_id: credential.rp.id.clone(),
                    rp_name: credential.rp.name.clone(),
                    user_name: credential.user.name.clone(),
                    user_display_name: credential.user.display_name.clone(),
                    credential_id_hex: hex::encode(&credential.credential_id),
                    credential_id: credential.credential_id,
                    cred_protect: credential.cred_protect,
                    has_large_blob_key: credential.has_large_blob_key,
                });
            }
        }
        self.pin.clear();
        self.status = format!("已加载 {} 个 resident passkey", self.resident.len());
        Ok(())
    }

    /// 请求删除某个 resident passkey（强确认 DELETE）。
    pub fn request_delete(&mut self, rp_id: impl Into<String>, credential_id: Vec<u8>) {
        let rp_id = rp_id.into();
        self.confirm
            .request_for(ConfirmKind::DeletePasskey, Some(rp_id.clone()));
        self.pending_delete = Some((rp_id, credential_id));
    }

    fn execute_delete(&mut self, device: &mut dyn Device) {
        // 先校验 PIN：失败时保留 pending_delete，用户补输 PIN 后仍可重试。
        if self.pin.is_empty() {
            self.status = "请输入 PIN 后再确认删除".to_owned();
            return;
        }
        let Some((rp_id, credential_id)) = self.pending_delete.take() else {
            self.status = "没有待删除的 passkey".to_owned();
            return;
        };
        match device.delete_resident_credential(self.pin.value(), &rp_id, &credential_id) {
            Ok(()) => {
                self.pin.clear();
                self.resident
                    .retain(|row| !(row.rp_id == rp_id && row.credential_id == credential_id));
                self.status = format!("已删除 {rp_id} 的 resident passkey");
            }
            Err(error) => self.status = format!("删除失败：{error}"),
        }
    }

    /// 信息表格行（不含任何 secret）。
    pub fn info_rows(&self) -> Vec<(String, String)> {
        let mut rows = Vec::new();
        if let Some(info) = &self.info {
            rows.push((
                "固件".to_owned(),
                format!("{} / {}", info.firmware_string(), info.versions.join(", ")),
            ));
            rows.push(("AAGUID".to_owned(), info.aaguid_hex()));
            rows.push(("PIN 已设置".to_owned(), yes_no(info.pin_set())));
            rows.push(("alwaysUv".to_owned(), yes_no(info.supports("alwaysUv"))));
            rows.push((
                "最小 PIN 长度".to_owned(),
                info.min_pin_length().to_string(),
            ));
            rows.push((
                "剩余 resident 槽位".to_owned(),
                info.remaining_discoverable_credentials
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "未知".to_owned()),
            ));
        }
        if let Some(retries) = self.retries {
            rows.push((
                "PIN 剩余次数".to_owned(),
                format!(
                    "{}{}",
                    retries.retries,
                    retries
                        .power_cycle_state
                        .map(|_| "（已锁定，需断电重置）")
                        .unwrap_or("")
                ),
            ));
        }
        rows
    }
}

fn yes_no(value: bool) -> String {
    if value { "是" } else { "否" }.to_owned()
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

/// PIN / 配置 / 重置页面。
pub fn ui_pin_config(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        if ui.button("刷新设备信息").clicked() {
            if let Err(error) = state.refresh(device) {
                state.status = error;
            }
        }
        ui.label(egui::RichText::new("PIN 只存在于内存，不会写入日志或配置。").weak());
    });

    if !state.info_rows().is_empty() {
        ui.add_space(6.0);
        let rows: Vec<(String, String)> = state.info_rows();
        egui::Grid::new("ctap-info")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                for (key, value) in rows {
                    ui.label(egui::RichText::new(key).strong());
                    ui.label(value);
                    ui.end_row();
                }
            });
    }

    ui.add_space(8.0);
    ui.separator();
    if state.pin_set() {
        ui.label(egui::RichText::new("修改 PIN").strong());
        super::secret_field(ui, "当前 PIN", &mut state.pin, "当前 PIN");
        super::secret_field(ui, "新 PIN", &mut state.new_pin, "新 PIN");
        super::secret_field(ui, "确认新 PIN", &mut state.confirm_pin, "再次输入新 PIN");
        if ui.button("修改 PIN").clicked() {
            if let Err(error) = state.change_pin(device) {
                state.status = error;
            }
        }
    } else {
        ui.label(egui::RichText::new("设置 PIN").strong());
        super::secret_field(ui, "新 PIN", &mut state.new_pin, "新 PIN");
        super::secret_field(ui, "确认 PIN", &mut state.confirm_pin, "再次输入 PIN");
        if ui.button("设置 PIN").clicked() {
            if let Err(error) = state.set_pin(device) {
                state.status = error;
            }
        }
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label(egui::RichText::new("设备配置").strong());
    super::secret_field(ui, "PIN", &mut state.pin, "配置操作需要 PIN");
    ui.horizontal(|ui| {
        ui.label("最小 PIN 长度");
        ui.add(egui::DragValue::new(&mut state.min_pin_length).range(4..=63));
        ui.checkbox(&mut state.force_change_pin, "下次强制修改 PIN");
        ui.checkbox(&mut state.pin_complexity_policy, "启用复杂度策略");
    });
    ui.horizontal(|ui| {
        if ui.button("写入配置").clicked() {
            if let Err(error) = state.apply_config(device) {
                state.status = error;
            }
        }
        if ui.button("切换 alwaysUv").clicked() {
            if let Err(error) = state.toggle_always_uv(device) {
                state.status = error;
            }
        }
    });

    ui.add_space(8.0);
    ui.separator();
    ui.label(
        egui::RichText::new("危险操作")
            .strong()
            .color(egui::Color32::from_rgb(220, 90, 90)),
    );
    ui.label("重置会清空 passkey、PIN 与配置，需要输入 RESET 并在设备上触摸。");
    if ui.button("重置设备…").clicked() {
        state.request_reset();
    }

    if !state.status.is_empty() {
        ui.add_space(6.0);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(device, confirmed);
    }
}

/// resident passkey 列表/搜索/删除页面。
pub fn ui_passkey(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.label("PIN");
        let visible = state.pin.visible();
        ui.add(
            egui::TextEdit::singleline(state.pin.as_mut_string())
                .hint_text("resident 操作需要 PIN")
                .password(!visible),
        );
        if ui
            .small_button(if visible { "隐藏" } else { "显示" })
            .clicked()
        {
            state.pin.toggle_visible();
        }
    });
    ui.horizontal(|ui| {
        ui.label("RP 过滤");
        ui.add(egui::TextEdit::singleline(&mut state.rp_filter).hint_text("留空=全部"));
        if ui.button("加载").clicked() {
            if let Err(error) = state.load_resident(device) {
                state.status = error;
            }
        }
    });

    ui.add_space(6.0);
    if state.resident.is_empty() {
        ui.label(egui::RichText::new("暂无 resident passkey（或尚未加载）").weak());
    } else {
        let mut pending_delete = None;
        egui::Grid::new("ctap-resident-table")
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                for header in ["RP", "用户", "凭据 ID", "credProtect", "操作"] {
                    ui.label(egui::RichText::new(header).strong());
                }
                ui.end_row();
                for row in &state.resident {
                    ui.label(&row.rp_id);
                    ui.label(
                        row.user_name
                            .as_deref()
                            .or(row.user_display_name.as_deref())
                            .unwrap_or("-"),
                    );
                    ui.label(row.short_id());
                    ui.label(
                        row.cred_protect
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".to_owned()),
                    );
                    if ui.small_button("删除…").clicked() {
                        pending_delete = Some((row.rp_id.clone(), row.credential_id.clone()));
                    }
                    ui.end_row();
                }
            });
        if let Some((rp, id)) = pending_delete {
            state.request_delete(rp, id);
        }
    }

    if !state.status.is_empty() {
        ui.add_space(6.0);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(device, confirmed);
    }
}
