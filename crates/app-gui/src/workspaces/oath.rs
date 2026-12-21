//! OATH 工作区：账户增删改、验证码、access code、TOTP 倒计时自动刷新、HOTP 手动推进。
//!
//! TOTP 的自动刷新由注入的 [`Clock`] 驱动：同一个时间步内不重复计算，
//! 跨步时自动重新生成；HOTP 计数器**只在用户手动点击时**推进。
//!
//! 批量验证码（[`OathWorkspace::generate_all`]）只计算 TOTP 账户：HOTP 每算一次
//! 就会消耗一个一次性计数器，GUI 不做隐式推进，仍由用户在选中账户上手动生成。

use std::collections::BTreeMap;

use core_oath::card::{CcidCard, OathCard, OathCode, OathCredential, OathCredentialSpec};
use core_oath::otp::{remaining_seconds, totp_step, OathAlgorithm, OathKind};
use core_oath::{DEFAULT_PERIOD, PERIOD_HINT, RESET_CONFIRM_TEXT, RESET_PROMPT};
use zeroize::Zeroizing;

use crate::icons::IconKind;
use crate::state::{Clock, ConfirmGate, ConfirmKind, Confirmed, SecretInput};
use crate::theme::SPACING_SM;
use crate::widgets;

/// 最近生成的验证码（仅内存；`Debug` 隐藏验证码）。
pub struct CodeView {
    pub name: String,
    pub code: Zeroizing<String>,
    pub kind: OathKind,
    pub remaining: Option<u32>,
    pub counter: Option<u64>,
}

impl std::fmt::Debug for CodeView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeView")
            .field("name", &self.name)
            .field("code", &"<已隐藏>")
            .field("kind", &self.kind)
            .field("remaining", &self.remaining)
            .field("counter", &self.counter)
            .finish()
    }
}

impl CodeView {
    /// 供 UI 显示的验证码（调用方不得写入日志）。
    pub fn display_code(&self) -> &str {
        &self.code
    }

    pub fn masked(&self) -> String {
        "•".repeat(self.code.chars().count())
    }
}

impl From<OathCode> for CodeView {
    fn from(code: OathCode) -> Self {
        Self {
            name: code.name,
            code: code.code,
            kind: code.kind,
            remaining: code.remaining,
            counter: code.counter,
        }
    }
}

/// OATH 工作区状态机。
#[derive(Debug)]
pub struct OathWorkspace {
    pub access_code: SecretInput,
    pub new_access_code: SecretInput,
    pub new_access_algorithm: OathAlgorithm,
    pub name: String,
    pub secret: SecretInput,
    pub secret_is_hex: bool,
    /// 新增账户时是否要求触摸确认（写入 YKOATH 的 touch 属性）。
    pub touch: bool,
    pub kind: OathKind,
    pub algorithm: OathAlgorithm,
    pub digits: u8,
    pub counter: u64,
    pub period: u32,
    pub uri: String,
    pub credentials: Vec<OathCredential>,
    pub selected: Option<String>,
    pub code: Option<CodeView>,
    /// 全部 TOTP 账户的验证码（按账户名排序；只含屏幕显示，不写日志）。
    pub all_codes: BTreeMap<String, CodeView>,
    /// `all_codes` 对应的时间步与周期；窗口变化时 [`OathWorkspace::tick`] 重算。
    all_codes_window: Option<(u64, u32)>,
    pub last_step: Option<u64>,
    pub rename_from: String,
    pub rename_to: String,
    pub confirm: ConfirmGate,
    pub status: String,
}

impl Default for OathWorkspace {
    fn default() -> Self {
        Self {
            access_code: SecretInput::default(),
            new_access_code: SecretInput::default(),
            new_access_algorithm: OathAlgorithm::Sha1,
            name: String::new(),
            secret: SecretInput::default(),
            secret_is_hex: false,
            touch: false,
            kind: OathKind::Totp,
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            counter: 0,
            period: DEFAULT_PERIOD,
            uri: String::new(),
            credentials: Vec::new(),
            selected: None,
            code: None,
            all_codes: BTreeMap::new(),
            all_codes_window: None,
            last_step: None,
            rename_from: String::new(),
            rename_to: String::new(),
            confirm: ConfirmGate::default(),
            status: String::new(),
        }
    }
}

impl OathWorkspace {
    /// SELECT applet 并刷新账户列表（有 access code 时需先解锁）。
    pub fn connect<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        let info = card.connect().map_err(|e| e.to_string())?;
        if info.access_code_protected() {
            self.status = "设备已启用 access code，请先验证".to_owned();
            self.credentials.clear();
        } else {
            self.refresh_list(card)?;
            self.status = format!(
                "已连接{}{}",
                info.card_name
                    .as_deref()
                    .map(|n| format!("：{n}"))
                    .unwrap_or_default(),
                info.version
                    .as_deref()
                    .map(|v| format!("（v{v}）"))
                    .unwrap_or_default()
            );
        }
        Ok(())
    }

    /// 验证 access code；成功后立即从内存清除输入。
    pub fn unlock<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        if self.access_code.is_empty() {
            return Err("请输入 access code".to_owned());
        }
        card.unlock(self.access_code.value())
            .map_err(|e| e.to_string())?;
        self.access_code.clear();
        self.status = "access code 验证通过".to_owned();
        self.refresh_list(card)
    }

    pub fn refresh_list<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        self.credentials = card.list().map_err(|e| e.to_string())?;
        // 已删除/重命名的账户不再保留旧验证码。
        let names: Vec<&str> = self.credentials.iter().map(|c| c.name.as_str()).collect();
        self.all_codes
            .retain(|name, _| names.contains(&name.as_str()));
        if self
            .selected
            .as_ref()
            .map(|name| !self.credentials.iter().any(|c| &c.name == name))
            .unwrap_or(false)
        {
            self.selected = None;
            self.code = None;
            self.last_step = None;
        }
        Ok(())
    }

    /// 新增/更新账户：URI 优先，否则用表单字段。
    pub fn add<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        if !self.uri.trim().is_empty() {
            card.add_from_uri(self.uri.trim(), None)
                .map_err(|e| e.to_string())?;
            self.uri.clear();
        } else {
            let spec = self.credential_spec()?;
            card.add(&spec).map_err(|e| e.to_string())?;
            self.secret.clear();
        }
        self.status = "账户已保存".to_owned();
        self.refresh_list(card)
    }

    /// 由当前表单构造凭据参数（touch 属性随表单传入）。
    fn credential_spec(&self) -> Result<OathCredentialSpec, String> {
        if self.name.trim().is_empty() {
            return Err("请输入账户名".to_owned());
        }
        OathCredentialSpec::from_secret_text(
            self.name.trim(),
            self.secret.value(),
            self.secret_is_hex,
            self.kind,
            self.algorithm,
            self.digits,
            self.counter,
            self.touch,
        )
        .map_err(|e| e.to_string())
    }

    pub fn rename<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        if self.rename_from.trim().is_empty() || self.rename_to.trim().is_empty() {
            return Err("请输入旧名与新名".to_owned());
        }
        card.rename(self.rename_from.trim(), self.rename_to.trim())
            .map_err(|e| e.to_string())?;
        self.status = "账户已重命名".to_owned();
        self.rename_to.clear();
        self.refresh_list(card)
    }

    /// 请求删除账户（强确认 DELETE）。
    pub fn request_delete(&mut self, name: impl Into<String>) {
        let name = name.into();
        self.confirm
            .request_for(ConfirmKind::DeleteOath, Some(name));
    }

    pub fn handle_confirm<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> bool {
        match self.confirm.try_confirm() {
            Ok(confirmed) => {
                self.handle_confirmed(card, confirmed);
                true
            }
            Err(err) => {
                self.status = err.to_string();
                false
            }
        }
    }

    pub fn handle_confirmed<C: CcidCard>(&mut self, card: &mut OathCard<C>, confirmed: Confirmed) {
        match confirmed.kind {
            ConfirmKind::DeleteOath => {
                if let Some(name) = confirmed.subject {
                    match card.delete(&name) {
                        Ok(()) => {
                            self.status = format!("已删除账户 {name}");
                            self.all_codes.remove(&name);
                            if self.selected.as_deref() == Some(name.as_str()) {
                                self.selected = None;
                                self.code = None;
                                self.last_step = None;
                            }
                            let _ = self.refresh_list(card);
                        }
                        Err(error) => self.status = format!("删除失败：{error}"),
                    }
                }
            }
            ConfirmKind::OathReset => match card.reset(RESET_CONFIRM_TEXT) {
                Ok(()) => {
                    self.credentials.clear();
                    self.selected = None;
                    self.code = None;
                    self.all_codes.clear();
                    self.all_codes_window = None;
                    self.last_step = None;
                    self.status = "OATH 数据已清空".to_owned();
                }
                Err(error) => self.status = format!("重置失败：{error}"),
            },
            _ => self.status = "该确认动作不属于 OATH 工作区".to_owned(),
        }
    }

    /// 为选中账户生成验证码（TOTP 用当前时间步，HOTP 由设备推进计数器）。
    pub fn generate_selected<C: CcidCard>(
        &mut self,
        card: &mut OathCard<C>,
        unix_time: u64,
    ) -> Result<(), String> {
        let Some(name) = self.selected.clone() else {
            return Err("请先选择一个账户".to_owned());
        };
        self.generate_name(card, &name, unix_time)
    }

    fn generate_name<C: CcidCard>(
        &mut self,
        card: &mut OathCard<C>,
        name: &str,
        unix_time: u64,
    ) -> Result<(), String> {
        let code = card
            .code_at(name, self.period, unix_time)
            .map_err(|e| e.to_string())?;
        self.last_step = match code.kind {
            OathKind::Totp => Some(totp_step(unix_time, self.period)),
            OathKind::Hotp => None,
        };
        // 日志只记录类型与账户名，不记录验证码。
        self.status = format!("已生成 {} 验证码（账户已脱敏显示）", code.kind.name());
        self.code = Some(CodeView::from(code));
        Ok(())
    }

    /// 为全部 TOTP 账户生成验证码；HOTP 只计数并提示，绝不消耗计数器。
    pub fn generate_all<C: CcidCard>(
        &mut self,
        card: &mut OathCard<C>,
        unix_time: u64,
    ) -> Result<(), String> {
        let mut codes = BTreeMap::new();
        let mut hotp_count = 0usize;
        let mut first_error: Option<String> = None;
        for credential in &self.credentials {
            match credential.kind {
                OathKind::Totp => match card.code_at(&credential.name, self.period, unix_time) {
                    Ok(code) => {
                        codes.insert(code.name.clone(), CodeView::from(code));
                    }
                    Err(error) => {
                        first_error.get_or_insert_with(|| error.to_string());
                    }
                },
                OathKind::Hotp => hotp_count += 1,
            }
        }
        self.all_codes = codes;
        self.all_codes_window = Some((totp_step(unix_time, self.period), self.period));

        let mut status = format!("已生成 {} 个 TOTP 验证码", self.all_codes.len());
        if hotp_count > 0 {
            status.push_str(&format!(
                "；{hotp_count} 个 HOTP 账户需选中后手动生成（批量操作不推进计数器）"
            ));
        }
        if let Some(error) = &first_error {
            status.push_str(&format!("；部分账户失败：{error}"));
        }
        self.status = status;
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// 每帧调用：TOTP 跨时间步自动刷新，同一时间步只更新剩余秒数；
    /// HOTP 永不自动推进计数器。
    pub fn tick<C: CcidCard>(&mut self, card: &mut OathCard<C>, clock: &dyn Clock) {
        let now = clock.unix_now();
        if !self.all_codes.is_empty() {
            self.tick_all_codes(card, now);
        }
        let Some(selected) = self.selected.clone() else {
            return;
        };
        let kind = self.code.as_ref().map(|c| c.kind).or_else(|| {
            self.credentials
                .iter()
                .find(|c| c.name == selected)
                .map(|c| c.kind)
        });
        match kind {
            Some(OathKind::Totp) => {
                let step = totp_step(now, self.period);
                if self.last_step != Some(step) {
                    if let Err(error) = self.generate_name(card, &selected, now) {
                        self.status = error;
                    }
                } else if let Some(code) = &mut self.code {
                    code.remaining = Some(remaining_seconds(now, self.period));
                }
            }
            Some(OathKind::Hotp) => {
                // HOTP 只手动推进，tick 不做任何事。
            }
            None => {}
        }
    }

    /// 批量验证码的 TOTP 刷新：只在时间步/周期变化时重算，永不触碰 HOTP。
    fn tick_all_codes<C: CcidCard>(&mut self, card: &mut OathCard<C>, unix_time: u64) {
        let window = (totp_step(unix_time, self.period), self.period);
        if self.all_codes_window == Some(window) {
            for code in self.all_codes.values_mut() {
                if code.kind == OathKind::Totp {
                    code.remaining = Some(remaining_seconds(unix_time, self.period));
                }
            }
            return;
        }
        let names: Vec<String> = self.all_codes.keys().cloned().collect();
        for name in names {
            match card.code_at(&name, self.period, unix_time) {
                Ok(code) => {
                    self.all_codes
                        .insert(code.name.clone(), CodeView::from(code));
                }
                Err(error) => {
                    self.all_codes.remove(&name);
                    self.status = format!("刷新 {name} 验证码失败：{error}");
                }
            }
        }
        self.all_codes_window = Some(window);
    }

    /// 手动推进 HOTP 计数器（只有用户点击才会调用）。
    pub fn advance_hotp<C: CcidCard>(
        &mut self,
        card: &mut OathCard<C>,
        unix_time: u64,
    ) -> Result<(), String> {
        let is_hotp = self
            .code
            .as_ref()
            .map(|c| c.kind == OathKind::Hotp)
            .or_else(|| {
                self.selected.as_ref().and_then(|name| {
                    self.credentials
                        .iter()
                        .find(|c| &c.name == name)
                        .map(|c| c.kind == OathKind::Hotp)
                })
            })
            .unwrap_or(false);
        if !is_hotp {
            return Err("只有 HOTP 账户需要手动推进".to_owned());
        }
        self.generate_selected(card, unix_time)
    }

    pub fn set_access_code<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        if self.new_access_code.is_empty() {
            return Err("请输入新的 access code".to_owned());
        }
        card.set_access_code(self.new_access_code.value(), self.new_access_algorithm)
            .map_err(|e| e.to_string())?;
        self.new_access_code.clear();
        self.status = "access code 已设置".to_owned();
        Ok(())
    }

    pub fn clear_access_code<C: CcidCard>(&mut self, card: &mut OathCard<C>) -> Result<(), String> {
        card.clear_access_code().map_err(|e| e.to_string())?;
        self.status = "access code 已清除".to_owned();
        Ok(())
    }

    pub fn request_reset(&mut self) {
        self.confirm.request(ConfirmKind::OathReset);
        self.status = RESET_PROMPT.to_owned();
    }

    /// 选中账户的类型（表格展示用）。
    pub fn selected_kind(&self) -> Option<OathKind> {
        self.selected.as_ref().and_then(|name| {
            self.credentials
                .iter()
                .find(|c| &c.name == name)
                .map(|c| c.kind)
        })
    }

    /// 顶部摘要卡字段：来自 SELECT 返回的 [`OathCard::info`] 与账户列表。
    pub fn summary_rows<C: CcidCard>(&self, card: &OathCard<C>) -> Vec<(String, String)> {
        let info = card.info();
        vec![
            (
                "版本".to_owned(),
                info.version.clone().unwrap_or_else(|| "未知".to_owned()),
            ),
            (
                "设备名".to_owned(),
                info.card_name.clone().unwrap_or_else(|| "未知".to_owned()),
            ),
            (
                "读卡器".to_owned(),
                card.reader_name().unwrap_or("未指定").to_owned(),
            ),
            (
                "access code".to_owned(),
                if info.access_code_protected() {
                    "已启用（需验证）"
                } else {
                    "未启用"
                }
                .to_owned(),
            ),
            (
                "算法".to_owned(),
                info.algorithm
                    .map(|algorithm| algorithm.name().to_owned())
                    .unwrap_or_else(|| "未知".to_owned()),
            ),
            ("账户数".to_owned(), self.credentials.len().to_string()),
        ]
    }
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

/// OATH 页面；每帧调用 [`OathWorkspace::tick`] 驱动 TOTP 自动刷新。
pub fn ui<C: CcidCard>(
    state: &mut OathWorkspace,
    card: &mut OathCard<C>,
    clock: &dyn Clock,
    ui: &mut egui::Ui,
) {
    state.tick(card, clock);

    widgets::card_icon(ui, "oath-summary", IconKind::Oath, "OATH 摘要", |ui| {
        widgets::kv_grid(ui, "oath-summary-grid", &state.summary_rows(card));
    });
    ui.add_space(SPACING_SM);

    ui.horizontal(|ui| {
        if ui.button("连接 / 刷新").clicked() {
            if let Err(error) = state.connect(card) {
                state.status = error;
            }
        }
        ui.label(egui::RichText::new("access code 只存在于内存，不写入日志。").weak());
    });

    ui.horizontal(|ui| {
        ui.label("access code");
        let visible = state.access_code.visible();
        ui.add(
            egui::TextEdit::singleline(state.access_code.as_mut_string())
                .hint_text("设备启用时必填")
                .password(!visible),
        );
        if ui.small_button("验证").clicked() {
            if let Err(error) = state.unlock(card) {
                state.status = error;
            }
        }
    });

    ui.add_space(6.0);
    ui.separator();
    widgets::section_header_icon(ui, IconKind::Oath, "账户列表", "");
    ui.horizontal(|ui| {
        if ui.button("生成全部").clicked() {
            let now = clock.unix_now();
            if let Err(error) = state.generate_all(card, now) {
                state.status = format!("{}（{error}）", state.status);
            }
        }
        ui.label(
            egui::RichText::new("批量只生成 TOTP；HOTP 不会自动推进，需选中后手动生成。").weak(),
        );
    });
    if state.credentials.is_empty() {
        ui.label(egui::RichText::new("暂无账户（连接后加载）").weak());
    } else {
        let mut select = None;
        let mut delete = None;
        egui::Grid::new("oath-table")
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                for header in ["账户", "类型", "算法", "验证码", "操作"] {
                    ui.label(egui::RichText::new(header).strong());
                }
                ui.end_row();
                for credential in &state.credentials {
                    let selected = state.selected.as_deref() == Some(credential.name.as_str());
                    if ui.selectable_label(selected, &credential.name).clicked() {
                        select = Some(credential.name.clone());
                    }
                    ui.label(credential.kind.name());
                    ui.label(credential.algorithm.map(|a| a.name()).unwrap_or("未知"));
                    // 验证码只显示在屏幕上，不写 status / 日志。
                    match state.all_codes.get(&credential.name) {
                        Some(view) => {
                            ui.label(
                                egui::RichText::new(view.display_code())
                                    .monospace()
                                    .strong(),
                            );
                        }
                        None if credential.kind == OathKind::Hotp => {
                            ui.label(egui::RichText::new("需手动生成").weak());
                        }
                        None => {
                            ui.label(egui::RichText::new("—").weak());
                        }
                    }
                    if ui.small_button("删除…").clicked() {
                        delete = Some(credential.name.clone());
                    }
                    ui.end_row();
                }
            });
        if let Some(name) = select {
            state.selected = Some(name);
            state.last_step = None;
            state.code = None;
            state.rename_from = state.selected.clone().unwrap_or_default();
        }
        if let Some(name) = delete {
            state.request_delete(name);
        }
    }

    let code_snapshot = state.code.as_ref().map(|code| {
        (
            code.name.clone(),
            code.kind,
            Zeroizing::new(code.display_code().to_owned()),
            code.remaining.unwrap_or(0),
            code.counter,
        )
    });
    if let Some((name, kind, display, remaining, counter)) = code_snapshot {
        ui.add_space(8.0);
        let title = format!("{}（{}）", name, kind.name());
        widgets::card_icon(ui, "oath-current-code", IconKind::Oath, &title, |ui| {
            ui.label(
                egui::RichText::new(display.as_str())
                    .monospace()
                    .size(30.0)
                    .strong(),
            );
            match kind {
                OathKind::Totp => {
                    ui.add(
                        egui::ProgressBar::new(remaining as f32 / state.period.max(1) as f32)
                            .text(format!("{remaining}s 后刷新（自动）")),
                    );
                }
                OathKind::Hotp => {
                    ui.label(format!(
                        "计数器：{}（仅手动推进）",
                        counter.map(|c| c.to_string()).unwrap_or("未知".into())
                    ));
                    if ui.button("推进 HOTP 计数器").clicked() {
                        let now = clock.unix_now();
                        if let Err(error) = state.advance_hotp(card, now) {
                            state.status = error;
                        }
                    }
                }
            }
        });
    }

    ui.horizontal(|ui| {
        if ui.button("生成验证码").clicked() {
            let now = clock.unix_now();
            if let Err(error) = state.generate_selected(card, now) {
                state.status = error;
            }
        }
        ui.label(egui::RichText::new(PERIOD_HINT).weak());
        ui.label("周期");
        if ui
            .add(egui::DragValue::new(&mut state.period).range(1..=3600))
            .changed()
        {
            // 周期变了，批量验证码需按新窗口重算。
            state.all_codes_window = None;
        }
    });

    ui.add_space(8.0);
    ui.separator();
    widgets::section_header_icon(ui, IconKind::Plus, "新增账户", "");
    ui.horizontal(|ui| {
        ui.label("名称");
        ui.add(egui::TextEdit::singleline(&mut state.name).hint_text("issuer:account"));
        ui.checkbox(&mut state.secret_is_hex, "secret 为十六进制");
    });
    ui.horizontal(|ui| {
        ui.label("secret");
        let visible = state.secret.visible();
        ui.add(
            egui::TextEdit::singleline(state.secret.as_mut_string())
                .hint_text("Base32 / hex")
                .password(!visible),
        );
        if ui
            .small_button(if visible { "隐藏" } else { "显示" })
            .clicked()
        {
            state.secret.toggle_visible();
        }
    });
    ui.horizontal(|ui| {
        ui.label("类型");
        egui::ComboBox::from_id_salt("oath-kind")
            .selected_text(state.kind.name())
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut state.kind, OathKind::Totp, "TOTP");
                ui.selectable_value(&mut state.kind, OathKind::Hotp, "HOTP");
            });
        ui.label("算法");
        egui::ComboBox::from_id_salt("oath-alg")
            .selected_text(state.algorithm.name())
            .show_ui(ui, |ui| {
                for alg in [
                    OathAlgorithm::Sha1,
                    OathAlgorithm::Sha256,
                    OathAlgorithm::Sha512,
                ] {
                    ui.selectable_value(&mut state.algorithm, alg, alg.name());
                }
            });
        ui.label("位数");
        egui::ComboBox::from_id_salt("oath-digits")
            .selected_text(state.digits.to_string())
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut state.digits, 6, "6");
                ui.selectable_value(&mut state.digits, 8, "8");
            });
        ui.checkbox(&mut state.touch, "需要触摸（touch）");
        if state.kind == OathKind::Hotp {
            ui.label("计数器");
            ui.add(egui::DragValue::new(&mut state.counter));
        }
    });
    ui.horizontal(|ui| {
        ui.label("或 otpauth URI");
        ui.add(
            egui::TextEdit::singleline(&mut state.uri)
                .hint_text("otpauth://totp/...")
                .desired_width(360.0),
        );
        if ui.button("添加").clicked() {
            if let Err(error) = state.add(card) {
                state.status = error;
            }
        }
    });

    ui.add_space(8.0);
    ui.separator();
    widgets::section_header_icon(ui, IconKind::Passkey, "重命名", "");
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut state.rename_from).hint_text("旧名"));
        ui.add(egui::TextEdit::singleline(&mut state.rename_to).hint_text("新名"));
        if ui.button("重命名").clicked() {
            if let Err(error) = state.rename(card) {
                state.status = error;
            }
        }
    });

    ui.add_space(8.0);
    ui.separator();
    widgets::section_header_icon(ui, IconKind::Lock, "access code 管理", "");
    ui.horizontal(|ui| {
        let visible = state.new_access_code.visible();
        ui.add(
            egui::TextEdit::singleline(state.new_access_code.as_mut_string())
                .hint_text("新 access code")
                .password(!visible),
        );
        if ui
            .small_button(if visible { "隐藏" } else { "显示" })
            .clicked()
        {
            state.new_access_code.toggle_visible();
        }
        egui::ComboBox::from_id_salt("oath-access-alg")
            .selected_text(state.new_access_algorithm.name())
            .show_ui(ui, |ui| {
                for alg in [
                    OathAlgorithm::Sha1,
                    OathAlgorithm::Sha256,
                    OathAlgorithm::Sha512,
                ] {
                    ui.selectable_value(&mut state.new_access_algorithm, alg, alg.name());
                }
            });
        if ui.button("设置").clicked() {
            if let Err(error) = state.set_access_code(card) {
                state.status = error;
            }
        }
        if ui.button("清除").clicked() {
            if let Err(error) = state.clear_access_code(card) {
                state.status = error;
            }
        }
    });

    ui.add_space(8.0);
    widgets::danger_card(ui, "oath-danger", "危险操作", |ui| {
        if ui.button("清空 OATH 数据…").clicked() {
            state.request_reset();
        }
    });

    if !state.status.is_empty() {
        ui.add_space(6.0);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(card, confirmed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_oath::card::INS_PUT;
    use core_oath::fake::FakeCard;

    use crate::state::FixedClock;

    /// RFC 4226 测试密钥 "12345678901234567890" 的 Base32 形式。
    const SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SECRET: &[u8] = b"12345678901234567890";

    fn last_put_data_len(card: &OathCard<FakeCard>) -> usize {
        card.card()
            .apdu_log()
            .iter()
            .rev()
            .find(|apdu| apdu.ins == INS_PUT)
            .expect("应有 PUT APDU")
            .data_len
    }

    fn row_value<'a>(rows: &'a [(String, String)], key: &str) -> &'a str {
        rows.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .expect("缺少摘要字段")
    }

    #[test]
    fn add_saves_touch_flag() {
        let mut card = OathCard::new(FakeCard::new());
        card.connect().unwrap();
        let mut ws = OathWorkspace {
            name: "touchy".into(),
            ..OathWorkspace::default()
        };
        ws.secret.set(SECRET_B32);
        ws.add(&mut card).unwrap();
        let plain = last_put_data_len(&card);

        ws.secret.set(SECRET_B32);
        ws.touch = true;
        assert!(ws.credential_spec().unwrap().touch);
        ws.add(&mut card).unwrap();
        let touched = last_put_data_len(&card);
        assert_eq!(
            touched,
            plain + 3,
            "touch 属性（tag+len+value）应写入 PUT 载荷"
        );
    }

    #[test]
    fn generate_all_only_fills_totp_and_keeps_hotp_counter() {
        let mut fake = FakeCard::new().with_time(59);
        fake.add_totp("totp", SECRET, OathAlgorithm::Sha1, 6);
        fake.add_hotp("hotp", SECRET, OathAlgorithm::Sha1, 6, 7);
        let mut card = OathCard::new(fake);
        let mut ws = OathWorkspace::default();
        ws.connect(&mut card).unwrap();

        ws.generate_all(&mut card, 59).unwrap();
        assert!(ws.all_codes.contains_key("totp"));
        assert!(!ws.all_codes.contains_key("hotp"));
        assert_eq!(
            card.card().counter_of("hotp"),
            Some(7),
            "批量生成不得推进 HOTP"
        );
        assert!(ws.status.contains("HOTP"), "应提示 HOTP 需手动生成");
    }

    #[test]
    fn tick_refreshes_all_totp_only_on_window_change() {
        let mut fake = FakeCard::new().with_time(59);
        fake.add_totp("totp", SECRET, OathAlgorithm::Sha1, 6);
        fake.add_hotp("hotp", SECRET, OathAlgorithm::Sha1, 6, 5);
        let mut card = OathCard::new(fake);
        let mut ws = OathWorkspace::default();
        ws.connect(&mut card).unwrap();
        ws.generate_all(&mut card, 59).unwrap();
        let first = ws.all_codes["totp"].display_code().to_owned();

        let clock = FixedClock::new(59);
        ws.tick(&mut card, &clock);
        assert_eq!(ws.all_codes["totp"].display_code(), first, "同一步不重算");
        assert_eq!(ws.all_codes["totp"].remaining, Some(1));

        clock.set(60);
        ws.tick(&mut card, &clock);
        assert_ne!(ws.all_codes["totp"].display_code(), first, "跨步刷新 TOTP");
        assert_eq!(ws.all_codes["totp"].remaining, Some(30));
        assert_eq!(
            card.card().counter_of("hotp"),
            Some(5),
            "tick 永不推进 HOTP"
        );
    }

    #[test]
    fn summary_rows_show_info_and_account_count() {
        let mut card = OathCard::new(FakeCard::new());
        card.connect().unwrap();
        let mut ws = OathWorkspace {
            name: "a".into(),
            ..Default::default()
        };
        ws.secret.set(SECRET_B32);
        ws.add(&mut card).unwrap();

        let rows = ws.summary_rows(&card);
        assert_eq!(row_value(&rows, "版本"), "3.7.3");
        assert_eq!(row_value(&rows, "设备名"), "Pico OATH");
        assert_eq!(row_value(&rows, "读卡器"), "未指定");
        assert_eq!(row_value(&rows, "access code"), "未启用");
        assert_eq!(row_value(&rows, "算法"), "SHA1");
        assert_eq!(row_value(&rows, "账户数"), "1");

        let mut locked = OathCard::new(FakeCard::with_access_code("code"));
        locked.connect().unwrap();
        let rows = OathWorkspace::default().summary_rows(&locked);
        assert!(row_value(&rows, "access code").contains("已启用"));
    }

    #[test]
    fn codes_never_enter_status() {
        let mut fake = FakeCard::new().with_time(59);
        fake.add_totp("totp", SECRET, OathAlgorithm::Sha1, 6);
        let mut card = OathCard::new(fake);
        let mut ws = OathWorkspace::default();
        ws.connect(&mut card).unwrap();

        ws.generate_all(&mut card, 59).unwrap();
        let batch = ws.all_codes["totp"].display_code().to_owned();
        assert!(!ws.status.contains(&batch), "批量验证码不得写入 status");

        ws.selected = Some("totp".into());
        ws.generate_selected(&mut card, 59).unwrap();
        let single = ws.code.as_ref().unwrap().display_code().to_owned();
        assert!(!ws.status.contains(&single), "单个验证码不得写入 status");
    }
}
