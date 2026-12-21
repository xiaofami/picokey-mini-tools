//! CTAP 工作区：PIN 设置/修改/重试次数、authenticator 配置、重置、resident passkey。
//!
//! 所有命令都接收 `&mut dyn Device`，因此同一套状态机可在真实 HID 后端与
//! [`core_ctap::FakeDevice`] 上运行；测试不接触真实设备。PIN 只存在于
//! [`SecretInput`] 中，状态文本与日志从不包含 PIN。

use core_ctap::{
    AuthenticatorInfo, Device, MinPinLengthUpdate, PinRetries, RESET_CONFIRM_TEXT, RESET_PROMPT,
    TOUCH_PROMPT,
};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::state::{ConfirmGate, ConfirmKind, Confirmed, SecretInput};

/// resident passkey 的一行（不含私钥/密钥材料）。
///
/// 只包含 discoverable credential 的公开元数据：RP、用户、凭据 ID、
/// credProtect、largeBlobKey、第三方支付标志。私钥、PIN、PIN token 永远不会进入此结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentRow {
    pub rp_id: String,
    pub rp_name: Option<String>,
    /// RP ID 的 SHA-256（credMgmt 枚举时由设备返回），hex 编码。
    pub rp_id_hash_hex: String,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    /// WebAuthn user handle（`user.id`），hex 编码。
    pub user_id_hex: String,
    pub credential_id: Vec<u8>,
    pub credential_id_hex: String,
    pub cred_protect: Option<u8>,
    pub has_large_blob_key: bool,
    pub third_party_payment: Option<bool>,
}

impl ResidentRow {
    /// 表格展示用摘要（凭据 ID 截断）。
    pub fn summary(&self) -> String {
        format!(
            "{} / {} / {}",
            self.rp_id,
            self.user_label(),
            self.short_id()
        )
    }

    /// 表格展示用的截断凭据 ID（完整值见 [`Self::credential_id_hex`]）。
    pub fn short_id(&self) -> String {
        let hex = &self.credential_id_hex;
        if hex.len() <= 16 {
            hex.clone()
        } else {
            format!("{}…", &hex[..16])
        }
    }

    /// 用户名：优先 name，缺则 displayName；两者都有且不同则合并显示。
    pub fn user_label(&self) -> String {
        match (&self.user_name, &self.user_display_name) {
            (Some(name), Some(display)) if name != display => format!("{name}（{display}）"),
            (Some(name), _) => name.clone(),
            (None, Some(display)) => display.clone(),
            (None, None) => "-".to_owned(),
        }
    }

    /// credProtect 数值的可读描述（CTAP2.1 §6.1.2.1）。
    pub fn cred_protect_label(&self) -> &'static str {
        match self.cred_protect {
            Some(1) => "userVerificationOptional",
            Some(2) => "userVerificationOptionalWithCredentialIDList",
            Some(3) => "userVerificationRequired",
            Some(_) => "未知取值",
            None => "未设置",
        }
    }

    /// credProtect 的完整展示：数值 + 可读描述。
    pub fn cred_protect_display(&self) -> String {
        match self.cred_protect {
            Some(value) => format!("{value}（{}）", self.cred_protect_label()),
            None => self.cred_protect_label().to_owned(),
        }
    }

    pub fn large_blob_key_label(&self) -> &'static str {
        if self.has_large_blob_key {
            "有"
        } else {
            "无"
        }
    }

    pub fn third_party_payment_label(&self) -> &'static str {
        match self.third_party_payment {
            Some(true) => "是",
            Some(false) => "否",
            None => "未知",
        }
    }

    /// user.id 的展示值；设备未返回时显示 `-`。
    pub fn user_id_display(&self) -> &str {
        if self.user_id_hex.is_empty() {
            "-"
        } else {
            &self.user_id_hex
        }
    }

    /// rpIdHash 的展示值；设备未返回时显示 `-`。
    pub fn rp_id_hash_display(&self) -> &str {
        if self.rp_id_hash_hex.is_empty() {
            "-"
        } else {
            &self.rp_id_hash_hex
        }
    }
}

// ---------------------------------------------------------------------------
// resident passkey 视图与导出（纯数据，便于 headless 测试）
// ---------------------------------------------------------------------------

/// resident passkey 的视图模式；默认树形（结构化）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PasskeyView {
    #[default]
    Tree,
    Table,
}

/// 树形视图的折叠状态：记录被折叠的 RP ID（默认全部展开）。
///
/// 纯数据 + 纯操作，不依赖 egui，可在测试中直接驱动。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpTreeState {
    collapsed: BTreeSet<String>,
}

impl RpTreeState {
    pub fn is_collapsed(&self, rp_id: &str) -> bool {
        self.collapsed.contains(rp_id)
    }

    /// 折叠/展开单个 RP。
    pub fn toggle(&mut self, rp_id: &str) {
        if !self.collapsed.remove(rp_id) {
            self.collapsed.insert(rp_id.to_owned());
        }
    }

    /// 折叠当前列表中的全部 RP。
    pub fn collapse_all(&mut self, rows: &[ResidentRow]) {
        for row in rows {
            self.collapsed.insert(row.rp_id.clone());
        }
    }

    /// 展开全部（清空折叠集合）。
    pub fn expand_all(&mut self) {
        self.collapsed.clear();
    }
}

/// 按 RP 聚合的一组 resident 凭据；`rows` 是 [`CtapWorkspace::resident`] 的索引。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpGroup {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub rows: Vec<usize>,
}

/// 纯函数：把 resident 行按 RP 分组（按 `rp_id` 排序，显示顺序稳定）。
pub fn group_by_rp(rows: &[ResidentRow]) -> Vec<RpGroup> {
    let mut groups: BTreeMap<String, RpGroup> = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        let group = groups.entry(row.rp_id.clone()).or_insert_with(|| RpGroup {
            rp_id: row.rp_id.clone(),
            rp_name: row.rp_name.clone(),
            rows: Vec::new(),
        });
        if group.rp_name.is_none() {
            group.rp_name = row.rp_name.clone();
        }
        group.rows.push(index);
    }
    groups.into_values().collect()
}

/// 导出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
}

impl ExportFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
        }
    }
}

/// JSON 导出的 schema 标识。
pub const EXPORT_SCHEMA: &str = "picokey-passkeys/1";

/// CSV 导出的固定表头（只含非敏感元数据）。
pub const EXPORT_CSV_HEADER: &str = "rp_id,rp_name,rp_id_hash_hex,user_name,user_display_name,user_id_hex,credential_id_hex,cred_protect,cred_protect_label,large_blob_key,third_party_payment";

/// 构建 JSON 导出：字段白名单，绝不包含 PIN/私钥/secret。
///
/// 每个凭据只输出 [`ResidentRow`] 中的公开元数据；`credential_id` 的原始字节
/// 不导出（只导出 hex 文本），`large_blob_key` 只表示“是否存在”。
pub fn build_export_json(rows: &[ResidentRow]) -> String {
    let credentials: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "rp_id": row.rp_id,
                "rp_name": row.rp_name,
                "rp_id_hash_hex": row.rp_id_hash_hex,
                "user_name": row.user_name,
                "user_display_name": row.user_display_name,
                "user_id_hex": row.user_id_hex,
                "credential_id_hex": row.credential_id_hex,
                "cred_protect": row.cred_protect,
                "cred_protect_label": row.cred_protect_label(),
                "large_blob_key": row.has_large_blob_key,
                "third_party_payment": row.third_party_payment,
            })
        })
        .collect();
    let document = serde_json::json!({
        "schema": EXPORT_SCHEMA,
        "count": rows.len(),
        "credentials": credentials,
    });
    serde_json::to_string_pretty(&document).expect("JSON Value 序列化不会失败")
}

/// 构建 CSV 导出：固定表头 + 每行一个凭据（只含非敏感元数据）。
pub fn build_export_csv(rows: &[ResidentRow]) -> String {
    let mut out = String::from(EXPORT_CSV_HEADER);
    out.push('\n');
    for row in rows {
        let fields = [
            row.rp_id.clone(),
            row.rp_name.clone().unwrap_or_default(),
            row.rp_id_hash_hex.clone(),
            row.user_name.clone().unwrap_or_default(),
            row.user_display_name.clone().unwrap_or_default(),
            row.user_id_hex.clone(),
            row.credential_id_hex.clone(),
            row.cred_protect
                .map(|value| value.to_string())
                .unwrap_or_default(),
            row.cred_protect_label().to_owned(),
            row.has_large_blob_key.to_string(),
            row.third_party_payment
                .map(|value| value.to_string())
                .unwrap_or_default(),
        ];
        let line: Vec<String> = fields.iter().map(|field| csv_field(field)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}

/// CSV 字段转义：先中和公式注入，再按需加引号、双写内部引号。
///
/// 电子表格会把以 `=`、`+`、`-`、`@`、tab、CR 开头的单元格当公式执行；
/// RP 名/用户名来自设备元数据，可能被不可信方控制，因此统一加 `'` 前缀使其保持文本。
fn csv_field(value: &str) -> String {
    let neutralized = if matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if neutralized
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

/// 把导出内容写到用户指定路径：拒绝符号链接/目录，强制 `0600`。
///
/// 复用 `core-backup` 的 [`core_backup::secure_io`]：先 `symlink_metadata`
/// 预检，再以 `O_NOFOLLOW` + `mode(0o600)` 打开并再次强制权限。
pub fn write_export(path: &Path, content: &str) -> Result<(), String> {
    crate::security::write_secure_output(path, content.as_bytes())
        .map_err(|error| error.to_string())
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
    /// 表格中选中的 resident 行（索引进 [`CtapWorkspace::resident`]）。
    pub selected: Option<usize>,
    /// 最近复制的完整凭据 ID hex；用于显示“已复制”内存提示。
    pub copied_credential_id: Option<String>,
    /// resident 视图模式：树形（默认）/ 表格。
    pub view: PasskeyView,
    /// 树形视图的 RP 折叠状态。
    pub tree: RpTreeState,
    /// 详情面板是否展开（默认展开；选中新行时自动展开）。
    pub detail_open: bool,
    /// 导出目标路径（用户输入）。
    pub export_path: String,
    /// 等待二次确认的导出（覆盖已有文件时）。
    pub pending_export: Option<(PathBuf, ExportFormat)>,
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
            selected: None,
            copied_credential_id: None,
            view: PasskeyView::Tree,
            tree: RpTreeState::default(),
            detail_open: true,
            export_path: String::new(),
            pending_export: None,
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
            ConfirmKind::ExportPasskeys => self.execute_export(),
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
                self.clear_selection();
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
        self.clear_selection();
        for group in groups {
            let rp_id_hash_hex = hex::encode(&group.rp_id_hash);
            for credential in group.credentials {
                self.resident.push(ResidentRow {
                    rp_id: credential.rp.id.clone(),
                    rp_name: credential.rp.name.clone(),
                    rp_id_hash_hex: rp_id_hash_hex.clone(),
                    user_name: credential.user.name.clone(),
                    user_display_name: credential.user.display_name.clone(),
                    user_id_hex: hex::encode(&credential.user.id),
                    credential_id_hex: hex::encode(&credential.credential_id),
                    credential_id: credential.credential_id,
                    cred_protect: credential.cred_protect,
                    has_large_blob_key: credential.has_large_blob_key,
                    third_party_payment: credential.third_party_payment,
                });
            }
        }
        self.pin.clear();
        // 重新加载得到的是全新快照：清空折叠集合，避免已消失的 RP
        // 或同一 RP 的旧折叠项残留（否则再出现时仍显示为折叠）。
        self.tree.expand_all();
        self.status = format!("已加载 {} 个 resident passkey", self.resident.len());
        Ok(())
    }

    /// 选中表格行；越界索引视为取消选择。切换选中行会清除“已复制”提示，
    /// 并自动展开详情面板。
    pub fn select_row(&mut self, index: Option<usize>) {
        let next = index.filter(|index| *index < self.resident.len());
        if self.selected != next {
            self.copied_credential_id = None;
            if next.is_some() {
                self.detail_open = true;
            }
        }
        self.selected = next;
    }

    /// 折叠/展开详情面板。
    pub fn toggle_detail(&mut self) {
        self.detail_open = !self.detail_open;
    }

    /// 当前 resident 列表的 RP 分组（纯函数 `group_by_rp` 的便捷入口）。
    pub fn rp_groups(&self) -> Vec<RpGroup> {
        group_by_rp(&self.resident)
    }

    /// 折叠/展开单个 RP 节点。
    pub fn toggle_rp(&mut self, rp_id: &str) {
        self.tree.toggle(rp_id);
    }

    /// 展开全部 RP 节点。
    pub fn expand_all_rps(&mut self) {
        self.tree.expand_all();
    }

    /// 折叠全部 RP 节点。
    pub fn collapse_all_rps(&mut self) {
        self.tree.collapse_all(&self.resident);
    }

    /// 清除选中行与复制提示（列表重载/删除/重置后调用）。
    pub fn clear_selection(&mut self) {
        self.selected = None;
        self.copied_credential_id = None;
    }

    pub fn selected_row(&self) -> Option<&ResidentRow> {
        self.selected.and_then(|index| self.resident.get(index))
    }

    /// 复制动作的状态机部分：返回选中行的完整凭据 ID hex，并记录“已复制”。
    ///
    /// 真正的剪贴板写入由 UI 层完成（`egui::Context::copy_text`）。
    pub fn copy_selected_credential_id(&mut self) -> Option<String> {
        let hex = self.selected_row()?.credential_id_hex.clone();
        self.copied_credential_id = Some(hex.clone());
        Some(hex)
    }

    /// 当前选中行是否刚被复制（用于显示短提示）。
    pub fn copied_selected(&self) -> bool {
        match (self.selected_row(), &self.copied_credential_id) {
            (Some(row), Some(copied)) => row.credential_id_hex == *copied,
            _ => false,
        }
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
                self.clear_selection();
                self.status = format!("已删除 {rp_id} 的 resident passkey");
            }
            Err(error) => self.status = format!("删除失败：{error}"),
        }
    }

    /// 用户点击导出按钮：校验路径，必要时先走覆盖确认，否则立即写入。
    ///
    /// 只导出 [`ResidentRow`] 中的非敏感元数据；PIN 永远不会进入导出内容。
    pub fn request_export(&mut self, format: ExportFormat) {
        if self.resident.is_empty() {
            self.status = "暂无可导出的 resident passkey".to_owned();
            return;
        }
        let path_text = self.export_path.trim();
        if path_text.is_empty() {
            self.status = "请输入导出文件路径".to_owned();
            return;
        }
        let path = PathBuf::from(path_text);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                self.status = format!("拒绝写入符号链接路径：{}", path.display());
                return;
            }
            Ok(meta) if meta.is_dir() => {
                self.status = format!("路径是目录，无法导出：{}", path.display());
                return;
            }
            Ok(_) => {
                // 覆盖已有文件：必须二次确认。
                self.pending_export = Some((path.clone(), format));
                self.confirm.request_for(
                    ConfirmKind::ExportPasskeys,
                    Some(path.display().to_string()),
                );
                self.status = format!(
                    "文件已存在，请输入 {} 确认覆盖：{}",
                    ConfirmKind::ExportPasskeys.required_text(),
                    path.display()
                );
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                self.status = format!("无法检查导出路径：{error}");
                return;
            }
        }
        self.write_export_now(&path, format);
    }

    /// 覆盖确认通过后执行导出。
    pub fn execute_export(&mut self) {
        let Some((path, format)) = self.pending_export.take() else {
            self.status = "没有待确认的导出".to_owned();
            return;
        };
        self.write_export_now(&path, format);
    }

    /// 取消尚未确认的导出（确认框被取消时调用）。
    pub fn cancel_pending_export(&mut self) {
        self.pending_export = None;
    }

    fn write_export_now(&mut self, path: &Path, format: ExportFormat) {
        let content = match format {
            ExportFormat::Json => build_export_json(&self.resident),
            ExportFormat::Csv => build_export_csv(&self.resident),
        };
        match write_export(path, &content) {
            Ok(()) => {
                self.status = format!(
                    "已导出 {} 个 passkey（{}）到 {}",
                    self.resident.len(),
                    format.label(),
                    path.display()
                )
            }
            Err(error) => self.status = format!("导出失败：{error}"),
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

    // 视图切换：树形（默认，结构化）/ 紧凑表格。
    ui.horizontal(|ui| {
        ui.label("视图");
        ui.selectable_value(&mut state.view, PasskeyView::Tree, "树形");
        ui.selectable_value(&mut state.view, PasskeyView::Table, "表格");
        if state.view == PasskeyView::Tree && !state.resident.is_empty() {
            if ui.small_button("全部展开").clicked() {
                state.expand_all_rps();
            }
            if ui.small_button("全部折叠").clicked() {
                state.collapse_all_rps();
            }
        }
    });

    ui.add_space(6.0);
    if state.resident.is_empty() {
        ui.label(egui::RichText::new("暂无 resident passkey（或尚未加载）").weak());
    } else {
        match state.view {
            PasskeyView::Tree => ui_passkey_tree(state, ui),
            PasskeyView::Table => ui_passkey_table(state, ui),
        }
    }

    ui_passkey_detail(state, ui);
    ui_passkey_export(state, ui);

    if !state.status.is_empty() {
        ui.add_space(6.0);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(device, confirmed);
    }
    // 确认框被取消时丢弃待确认的导出（避免残留请求）。
    if state.pending_export.is_some() && !state.confirm.is_pending() {
        state.cancel_pending_export();
    }
}

/// 树形视图：`RP（rp_id / 名称） → 各凭据`，每个 RP 节点可折叠。
fn ui_passkey_tree(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    let groups = state.rp_groups();
    let mut toggled_rp = None;
    let mut clicked_row = None;
    let mut pending_delete = None;

    for group in &groups {
        let collapsed = state.tree.is_collapsed(&group.rp_id);
        let arrow = if collapsed { "▸" } else { "▾" };
        let name = group
            .rp_name
            .as_deref()
            .filter(|name| *name != group.rp_id)
            .map(|name| format!(" / {name}"))
            .unwrap_or_default();
        let title = format!(
            "{arrow} {}{name} · {} 个凭据",
            group.rp_id,
            group.rows.len()
        );
        if ui
            .selectable_label(false, egui::RichText::new(title).strong())
            .clicked()
        {
            toggled_rp = Some(group.rp_id.clone());
        }
        if collapsed {
            continue;
        }
        for &index in &group.rows {
            let row = &state.resident[index];
            let selected = state.selected == Some(index);
            ui.horizontal(|ui| {
                ui.add_space(16.0);
                let label = format!("{} · {}", row.user_label(), row.short_id());
                if ui.selectable_label(selected, label).clicked() {
                    clicked_row = Some(index);
                }
                ui.label(
                    egui::RichText::new(format!(
                        "credProtect {} / largeBlobKey {} / 第三方支付 {}",
                        row.cred_protect_display(),
                        row.large_blob_key_label(),
                        row.third_party_payment_label()
                    ))
                    .weak(),
                );
                if ui.small_button("删除…").clicked() {
                    pending_delete = Some((row.rp_id.clone(), row.credential_id.clone()));
                }
            });
        }
    }

    if let Some(rp_id) = toggled_rp {
        state.toggle_rp(&rp_id);
    }
    if let Some(index) = clicked_row {
        state.select_row(Some(index));
    }
    if let Some((rp_id, credential_id)) = pending_delete {
        state.request_delete(rp_id, credential_id);
    }
}

/// 紧凑表格视图（保留原有 7 列布局）。
fn ui_passkey_table(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    let mut pending_delete = None;
    let mut clicked_row = None;
    egui::Grid::new("ctap-resident-table")
        .num_columns(7)
        .striped(true)
        .show(ui, |ui| {
            for header in [
                "RP",
                "用户",
                "凭据 ID",
                "credProtect",
                "largeBlobKey",
                "第三方支付",
                "操作",
            ] {
                ui.label(egui::RichText::new(header).strong());
            }
            ui.end_row();
            for (index, row) in state.resident.iter().enumerate() {
                let selected = state.selected == Some(index);
                let rp_text = if selected {
                    format!("▶ {}", row.rp_id)
                } else {
                    row.rp_id.clone()
                };
                let mut clicked = ui.selectable_label(selected, rp_text).clicked();
                clicked |= ui
                    .add(egui::Label::new(row.user_label()).sense(egui::Sense::click()))
                    .clicked();
                clicked |= ui
                    .add(egui::Label::new(row.short_id()).sense(egui::Sense::click()))
                    .clicked();
                clicked |= ui
                    .add(
                        egui::Label::new(
                            row.cred_protect
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "-".to_owned()),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .clicked();
                clicked |= ui
                    .add(egui::Label::new(row.large_blob_key_label()).sense(egui::Sense::click()))
                    .clicked();
                clicked |= ui
                    .add(
                        egui::Label::new(row.third_party_payment_label())
                            .sense(egui::Sense::click()),
                    )
                    .clicked();
                if clicked {
                    clicked_row = Some(index);
                }
                if ui.small_button("删除…").clicked() {
                    pending_delete = Some((row.rp_id.clone(), row.credential_id.clone()));
                }
                ui.end_row();
            }
        });
    if let Some(index) = clicked_row {
        state.select_row(Some(index));
    }
    if let Some((rp_id, credential_id)) = pending_delete {
        state.request_delete(rp_id, credential_id);
    }
}

/// 详情面板：可折叠，默认展开；选中新行时自动展开。
fn ui_passkey_detail(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    ui.add_space(8.0);
    ui.separator();
    let selected = state.selected_row().cloned();
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Passkey 详情").strong());
        if selected.is_some() {
            let toggle = if state.detail_open {
                "收起"
            } else {
                "展开"
            };
            if ui.small_button(toggle).clicked() {
                state.toggle_detail();
            }
        }
    });
    if !state.detail_open {
        return;
    }
    let Some(row) = selected else {
        ui.label(egui::RichText::new("点击树形/表格中的凭据查看完整信息").weak());
        return;
    };
    egui::Grid::new("ctap-resident-detail")
        .num_columns(2)
        .striped(true)
        .show(ui, |ui| {
            let fields = [
                ("RP ID", row.rp_id.clone()),
                (
                    "RP 名称",
                    row.rp_name.clone().unwrap_or_else(|| "-".to_owned()),
                ),
                ("rpIdHash", row.rp_id_hash_display().to_owned()),
                (
                    "用户名",
                    row.user_name.clone().unwrap_or_else(|| "-".to_owned()),
                ),
                (
                    "显示名",
                    row.user_display_name
                        .clone()
                        .unwrap_or_else(|| "-".to_owned()),
                ),
                ("用户 ID", row.user_id_display().to_owned()),
                ("credProtect", row.cred_protect_display()),
                ("largeBlobKey", row.large_blob_key_label().to_owned()),
                ("第三方支付", row.third_party_payment_label().to_owned()),
            ];
            for (key, value) in fields {
                ui.label(egui::RichText::new(key).strong());
                ui.label(value);
                ui.end_row();
            }
        });
    ui.horizontal(|ui| {
        if ui.button("复制凭据 ID").clicked() {
            if let Some(hex) = state.copy_selected_credential_id() {
                ui.ctx().copy_text(hex);
            }
        }
        if state.copied_selected() {
            ui.label(egui::RichText::new("已复制").weak());
        }
    });
    ui.label(egui::RichText::new("凭据 ID（完整）").strong());
    ui.add(egui::Label::new(egui::RichText::new(&row.credential_id_hex).monospace()).wrap());
}

/// 导出面板：路径输入 + JSON/CSV 按钮；只导出非敏感元数据。
fn ui_passkey_export(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    ui.add_space(8.0);
    ui.separator();
    ui.label(egui::RichText::new("导出元数据").strong());
    ui.horizontal(|ui| {
        ui.label("文件路径");
        ui.add(
            egui::TextEdit::singleline(&mut state.export_path)
                .hint_text("/home/user/passkeys.json")
                .desired_width(360.0),
        );
    });
    ui.horizontal(|ui| {
        if ui.button("导出 JSON").clicked() {
            state.request_export(ExportFormat::Json);
        }
        if ui.button("导出 CSV").clicked() {
            state.request_export(ExportFormat::Csv);
        }
        ui.label(egui::RichText::new("仅公开元数据：不含 PIN、私钥或 secret。").weak());
    });
}
