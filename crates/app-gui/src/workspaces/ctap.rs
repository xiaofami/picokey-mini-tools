//! CTAP 工作区：PIN 设置/修改/重试次数、authenticator 配置、重置、resident passkey。
//!
//! 所有命令都接收 `&mut dyn Device`，因此同一套状态机可在真实 HID 后端与
//! [`core_ctap::FakeDevice`] 上运行；测试不接触真实设备。PIN 只存在于
//! [`SecretInput`] 中，状态文本与日志从不包含 PIN。

use core_ctap::{
    AuthenticatorInfo, CredentialMetadata, Device, MinPinLengthUpdate, PinRetries,
    RESET_CONFIRM_TEXT, RESET_PROMPT, TOUCH_PROMPT,
};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::icons::IconKind;
use crate::state::{ConfirmGate, ConfirmKind, Confirmed, SecretInput};
use crate::theme::{FONT_CAPTION, SPACING_MD, SPACING_SM, SPACING_XS};
use crate::widgets::{BadgeTone, TabSpec};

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

/// “安全与配置”页内的子页签：PIN 管理 / 策略配置 / 危险操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SecurityTab {
    /// PIN 状态卡与设置/修改表单。
    #[default]
    Pin,
    /// getInfo 的完整策略配置（只读）+ 可修改项。
    Config,
    /// 重置等不可撤销操作（独立红色危险区）。
    Danger,
}

impl SecurityTab {
    /// 全部页签（顺序即页签栏顺序）。
    pub const ALL: [Self; 3] = [Self::Pin, Self::Config, Self::Danger];

    pub fn label(self) -> &'static str {
        match self {
            Self::Pin => "PIN 管理",
            Self::Config => "策略配置",
            Self::Danger => "危险操作",
        }
    }

    /// 页签图标：PIN→锁、策略→盾牌、危险→圆叉。
    pub fn icon(self) -> IconKind {
        match self {
            Self::Pin => IconKind::Lock,
            Self::Config => IconKind::Shield,
            Self::Danger => IconKind::Danger,
        }
    }
}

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
    /// 枚举该 RP 凭据时的 CTAP 错误状态码（来自 `ResidentRp.error`）；
    /// `None` 表示读取成功。仅失败的 RP 也会保留一个 `rows` 为空的组。
    pub error: Option<u8>,
}

/// 纯函数：把 resident 行按 RP 分组（按 `rp_id` 排序，显示顺序稳定）。
pub fn group_by_rp(rows: &[ResidentRow]) -> Vec<RpGroup> {
    group_by_rp_with_errors(rows, &BTreeMap::new())
}

/// 纯函数：按 RP 分组并附加枚举错误。
///
/// `errors` 来自 [`ResidentRp::error`](core_ctap::ResidentRp)：读取某个 RP 的凭据
/// 失败时，该 RP 仍会出现在列表里（带警告），不会静默消失。
pub fn group_by_rp_with_errors(
    rows: &[ResidentRow],
    errors: &BTreeMap<String, u8>,
) -> Vec<RpGroup> {
    let mut groups: BTreeMap<String, RpGroup> = errors
        .iter()
        .map(|(rp_id, code)| {
            (
                rp_id.clone(),
                RpGroup {
                    rp_id: rp_id.clone(),
                    rp_name: None,
                    rows: Vec::new(),
                    error: Some(*code),
                },
            )
        })
        .collect();
    for (index, row) in rows.iter().enumerate() {
        let group = groups.entry(row.rp_id.clone()).or_insert_with(|| RpGroup {
            rp_id: row.rp_id.clone(),
            rp_name: row.rp_name.clone(),
            rows: Vec::new(),
            error: None,
        });
        if group.rp_name.is_none() {
            group.rp_name = row.rp_name.clone();
        }
        group.rows.push(index);
    }
    groups.into_values().collect()
}

/// resident 库存摘要：`已存 X / 还可存 Y`（缺失的一半单独显示）。
pub fn metadata_summary(metadata: &CredentialMetadata) -> String {
    match (metadata.existing_count, metadata.remaining_count) {
        (Some(existing), Some(remaining)) => format!("已存 {existing} / 还可存 {remaining}"),
        (Some(existing), None) => format!("已存 {existing}（剩余未知）"),
        (None, Some(remaining)) => format!("还可存 {remaining}（已存未知）"),
        (None, None) => "库存未知".to_owned(),
    }
}

/// 单个 RP 枚举失败的警告文本（对齐 CLI 的“读取该 RP 的凭据失败”提示）。
pub fn rp_error_label(code: u8) -> String {
    format!("读取该 RP 的凭据失败（CTAP 状态 0x{code:02x}）")
}

// ---------------------------------------------------------------------------
// 策略配置（`picokey config show` 的 GUI 版本）
// ---------------------------------------------------------------------------

/// `picokey config show` 展示的选项顺序（与 CLI 完全一致）。
pub const CONFIG_OPTION_KEYS: [&str; 14] = [
    "alwaysUv",
    "makeCredUvNotRqd",
    "credMgmt",
    "perCredMgmtRO",
    "clientPin",
    "pinUvAuthToken",
    "largeBlobs",
    "authnrCfg",
    "setMinPINLength",
    "rk",
    "up",
    "uv",
    "plat",
    "credentialMgmtPreview",
];

/// authenticatorConfig 子命令名称（CTAP2.1 §6.11）。
pub fn config_command_name(command: u32) -> &'static str {
    match command {
        0x01 => "企业认证",
        0x02 => "切换 alwaysUv",
        0x03 => "设置最小 PIN 长度",
        0x04 => "读取最小 PIN 长度",
        _ => "未知子命令",
    }
}

/// 配置子命令列表的展示：`0x02（切换 alwaysUv）, 0x03（设置最小 PIN 长度）`。
fn config_commands_display(commands: &[u32]) -> String {
    if commands.is_empty() {
        return "未提供".to_owned();
    }
    commands
        .iter()
        .map(|command| format!("0x{command:02x}（{}）", config_command_name(*command)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// 策略配置行（顺序稳定，便于与 `picokey config show` 对照）：
/// [`CONFIG_OPTION_KEYS`] 14 项 + min/max PIN 长度 + force/复杂度/URL + config 子命令。
pub fn config_rows(info: &AuthenticatorInfo) -> Vec<(String, String)> {
    let mut rows = Vec::with_capacity(CONFIG_OPTION_KEYS.len() + 6);
    for key in CONFIG_OPTION_KEYS {
        let value = match info.options.get(key) {
            Some(true) => "启用".to_owned(),
            Some(false) => "禁用".to_owned(),
            None => "未提供".to_owned(),
        };
        rows.push((key.to_owned(), value));
    }
    rows.push(("minPINLength".to_owned(), info.min_pin_length().to_string()));
    rows.push(("maxPINLength".to_owned(), info.max_pin_length().to_string()));
    rows.push(("forcePINChange".to_owned(), yes_no(info.force_pin_change)));
    rows.push((
        "pinComplexityPolicy".to_owned(),
        match info.pin_complexity_policy {
            Some(true) => "已启用".to_owned(),
            Some(false) => "未启用".to_owned(),
            None => "未提供".to_owned(),
        },
    ));
    rows.push((
        "pinComplexityPolicyURL".to_owned(),
        info.pin_complexity_policy_url
            .clone()
            .unwrap_or_else(|| "未提供".to_owned()),
    ));
    rows.push((
        "authenticatorConfigCommands".to_owned(),
        config_commands_display(&info.authenticator_config_commands),
    ));
    rows
}

/// PIN 的三态：尚未读取设备信息时是 [`PinState::Unknown`]，绝不能当成“未设置”。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinState {
    /// 尚未读取设备信息（`info` 为 `None`）。
    Unknown,
    /// 设备已设置 PIN（`clientPin` 选项为真）。
    Set,
    /// 设备未设置 PIN。
    NotSet,
}

impl PinState {
    /// 由设备信息判定三态；`None` 表示尚未读取。
    pub fn from_info(info: Option<&AuthenticatorInfo>) -> Self {
        match info {
            None => Self::Unknown,
            Some(info) if info.pin_set() => Self::Set,
            Some(_) => Self::NotSet,
        }
    }

    /// 徽章文案。
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "未知",
            Self::Set => "已设置",
            Self::NotSet => "未设置",
        }
    }

    /// 徽章色调：未知=中性、已设置=成功、未设置=警告。
    pub fn tone(self) -> BadgeTone {
        match self {
            Self::Unknown => BadgeTone::Neutral,
            Self::Set => BadgeTone::Success,
            Self::NotSet => BadgeTone::Warning,
        }
    }

    /// 状态卡中的完整文案（未知时说明原因）。
    pub fn status_label(self) -> &'static str {
        match self {
            Self::Unknown => "未知（尚未读取设备信息）",
            Self::Set => "已设置",
            Self::NotSet => "未设置",
        }
    }

    /// PIN 表单标题；`None` 表示尚未加载，不显示表单。
    pub fn form_title(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Set => Some("修改 PIN"),
            Self::NotSet => Some("设置 PIN"),
        }
    }
}

/// 选项的三态展示：启用 / 禁用 / 未提供（不把缺失当成禁用）。
fn option_label(info: &AuthenticatorInfo, key: &str) -> String {
    match info.options.get(key) {
        Some(true) => "启用".to_owned(),
        Some(false) => "禁用".to_owned(),
        None => "未提供".to_owned(),
    }
}

/// 可选布尔值的展示：缺失时统一为“未提供”。
fn optional_bool_label(value: Option<bool>, yes: &str, no: &str) -> String {
    match value {
        Some(true) => yes.to_owned(),
        Some(false) => no.to_owned(),
        None => "未提供".to_owned(),
    }
}

/// PIN 管理页的状态行（不含任何 PIN 值）。
pub fn pin_status_rows(
    info: Option<&AuthenticatorInfo>,
    retries: Option<PinRetries>,
) -> Vec<(String, String)> {
    let pin_state = PinState::from_info(info);
    let mut rows = vec![
        ("PIN 状态".to_owned(), pin_state.status_label().to_owned()),
        (
            "剩余重试次数".to_owned(),
            retries
                .map(|retries| format!("{} 次", retries.retries))
                .unwrap_or_else(|| "未知".to_owned()),
        ),
    ];
    if let Some(power_cycle) = retries.and_then(|retries| retries.power_cycle_state) {
        rows.push((
            "电源周期锁定".to_owned(),
            format!("已锁定（power_cycle_state={power_cycle}），需断电重启后才能继续尝试"),
        ));
    }
    if let Some(info) = info {
        rows.push((
            "PIN 长度范围".to_owned(),
            format!("{}–{} 位", info.min_pin_length(), info.max_pin_length()),
        ));
        rows.push(("强制修改 PIN".to_owned(), yes_no(info.force_pin_change)));
        rows.push((
            "PIN 复杂度策略".to_owned(),
            optional_bool_label(info.pin_complexity_policy, "已启用", "未启用"),
        ));
        for key in [
            "alwaysUv",
            "clientPin",
            "pinUvAuthToken",
            "authnrCfg",
            "setMinPINLength",
            "credMgmt",
        ] {
            rows.push((key.to_owned(), option_label(info, key)));
        }
        rows.push((
            "剩余 resident 槽位".to_owned(),
            info.remaining_discoverable_credentials
                .map(|count| count.to_string())
                .unwrap_or_else(|| "未提供".to_owned()),
        ));
    }
    rows
}

/// 策略摘要展示的 getInfo 选项（顺序稳定，覆盖 PIN/UV 与配置能力）。
pub const POLICY_BADGE_KEYS: [&str; 6] = [
    "alwaysUv",
    "clientPin",
    "pinUvAuthToken",
    "authnrCfg",
    "credMgmt",
    "setMinPINLength",
];

/// 策略摘要徽章：getInfo 关键选项 + resident 剩余槽位（纯数据，UI 负责换行）。
///
/// 每个徽章为 `(文本, 色调)`：启用=成功，禁用/未提供=中性，未读取=中性；
/// resident 剩余槽位用信息色，余量为 0 时用警告色。任何徽章文本都不含 secret。
pub fn policy_badges(info: Option<&AuthenticatorInfo>) -> Vec<(String, BadgeTone)> {
    let mut badges = Vec::with_capacity(POLICY_BADGE_KEYS.len() + 1);
    for key in POLICY_BADGE_KEYS {
        let (text, tone) = match info {
            None => (format!("{key} 未知"), BadgeTone::Neutral),
            Some(info) => match info.options.get(key) {
                Some(true) => (format!("{key} 启用"), BadgeTone::Success),
                Some(false) => (format!("{key} 禁用"), BadgeTone::Neutral),
                None => (format!("{key} 未提供"), BadgeTone::Neutral),
            },
        };
        badges.push((text, tone));
    }
    if let Some(info) = info {
        let (text, tone) = match info.remaining_discoverable_credentials {
            Some(0) => ("resident 剩余 0".to_owned(), BadgeTone::Warning),
            Some(count) => (format!("resident 剩余 {count}"), BadgeTone::Info),
            None => ("resident 剩余 未提供".to_owned(), BadgeTone::Neutral),
        };
        badges.push((text, tone));
    }
    badges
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
    /// “安全与配置”页是否已尝试自动读取设备信息：无论成功或失败都只尝试一次，
    /// 防止每帧重复访问设备；用户仍可手动“刷新设备信息”。
    pub auto_load_attempted: bool,
    pub resident: Vec<ResidentRow>,
    /// resident 凭据库存（`credentialMetadata`）；读取失败时为 `None`（不阻断枚举）。
    pub metadata: Option<CredentialMetadata>,
    /// 枚举失败的 RP → CTAP 状态码（来自 `ResidentRp.error`），用于显示警告徽章。
    pub rp_errors: BTreeMap<String, u8>,
    pub min_pin_length: u32,
    pub force_change_pin: bool,
    pub pin_complexity_policy: bool,
    pub confirm: ConfirmGate,
    pub pending_delete: Option<(String, Vec<u8>)>,
    /// “安全与配置”页当前子页签（PIN 管理 / 策略配置 / 危险操作）。
    pub tab: SecurityTab,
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
            auto_load_attempted: false,
            resident: Vec::new(),
            metadata: None,
            rp_errors: BTreeMap::new(),
            min_pin_length: 4,
            force_change_pin: false,
            pin_complexity_policy: false,
            confirm: ConfirmGate::default(),
            pending_delete: None,
            tab: SecurityTab::default(),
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

    /// 进入“安全与配置”页时自动读取一次设备信息。
    ///
    /// 只在 `info` 为空且尚未尝试过时调用 [`Self::reload_info`]；失败只写中文原因，
    /// 不 panic、不循环重试。三个子页签（PIN/策略/危险）共用这份状态。
    pub fn ensure_info_loaded(&mut self, device: &mut dyn Device) {
        if self.info.is_none() && !self.auto_load_attempted {
            self.auto_load_attempted = true;
            if let Err(error) = self.reload_info(device) {
                self.status = format!("读取设备信息失败：{error}");
            }
        }
    }

    /// 动作成功后的收尾：刷新信息，但保留成功反馈（刷新失败也不掩盖成功）。
    fn finish_action(&mut self, device: &mut dyn Device, success: &str) {
        match self.reload_info(device) {
            Ok(()) => self.status = success.to_owned(),
            Err(error) => self.status = format!("{success}（刷新设备信息失败：{error}）"),
        }
    }

    /// PIN 三态；尚未读取设备信息时为 [`PinState::Unknown`]（不是“未设置”）。
    pub fn pin_state(&self) -> PinState {
        PinState::from_info(self.info.as_ref())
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
                self.metadata = None;
                self.rp_errors.clear();
                self.pending_delete = None;
                self.clear_selection();
                self.status = format!("设备已重置。{TOUCH_PROMPT}");
            }
            Err(error) => self.status = format!("重置失败：{error}"),
        }
    }

    /// 列出 resident passkey（PIN 必需；RP 过滤为空表示全部）。
    ///
    /// 枚举前先读取库存元数据（已存 / 还可存）：元数据失败**不阻断**枚举，
    /// 只把 [`CtapWorkspace::metadata`] 置为 `None`（与 CLI 的“忽略并提示”一致）。
    /// 单个 RP 的枚举错误（`ResidentRp.error`）记录到 [`CtapWorkspace::rp_errors`]，
    /// 不会丢弃，也不会让该 RP 从列表消失。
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
        self.metadata = device.credential_metadata(self.pin.value()).ok();
        let groups = match device.resident_credentials(self.pin.value(), filter) {
            Ok(groups) => groups,
            Err(error) => {
                // 枚举失败时库存元数据可能与列表不一致，一并丢弃。
                self.metadata = None;
                return Err(error.to_string());
            }
        };
        self.resident.clear();
        self.rp_errors.clear();
        self.clear_selection();
        for group in groups {
            if let Some(error) = group.error {
                if !group.rp.id.is_empty() {
                    self.rp_errors.insert(group.rp.id.clone(), error);
                }
            }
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

    /// 当前 resident 列表的 RP 分组（含枚举失败的 RP；纯函数 `group_by_rp_with_errors` 的便捷入口）。
    pub fn rp_groups(&self) -> Vec<RpGroup> {
        group_by_rp_with_errors(&self.resident, &self.rp_errors)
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
                // 库存计数同步减一/加一，避免列表与“已存 X / 还可存 Y”不一致。
                if let Some(metadata) = &mut self.metadata {
                    metadata.existing_count = metadata.existing_count.map(|n| n.saturating_sub(1));
                    metadata.remaining_count =
                        metadata.remaining_count.map(|n| n.saturating_add(1));
                }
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

/// PIN / 配置 / 重置页面：页签栏 + 三个子页（PIN 管理 / 策略配置 / 危险操作）。
///
/// 入口签名保持不变（`app.rs` 的路由不需要改）；状态与确认框在入口统一处理，
/// 子页只负责自己的表单。
pub fn ui_pin_config(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    // 首次进入本页自动读取设备信息：三个子页签（PIN/策略/危险）共用同一份状态。
    state.ensure_info_loaded(device);

    crate::widgets::toolbar_with_hint(
        ui,
        "PIN 只存在于内存，不会写入日志或配置。",
        |ui| {
            if crate::widgets::button_secondary(ui, "刷新设备信息").clicked() {
                if let Err(error) = state.refresh(device) {
                    state.status = error;
                }
            }
        },
    );

    ui.add_space(SPACING_SM);
    security_tab_bar(state, ui);
    ui.add_space(SPACING_MD);

    match state.tab {
        SecurityTab::Pin => ui_pin_tab(state, device, ui),
        SecurityTab::Config => ui_config_tab(state, device, ui),
        SecurityTab::Danger => ui_danger_tab(state, ui),
    }

    if !state.status.is_empty() {
        ui.add_space(SPACING_MD);
        crate::widgets::badge_dot(ui, &state.status, status_tone(&state.status));
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        state.handle_confirmed(device, confirmed);
    }
}

/// 状态行色调：失败/校验类消息用警告色，其余成功与提示用成功色。
fn status_tone(status: &str) -> BadgeTone {
    if ["失败", "错误", "不一致", "拒绝", "不属于", "请输入"]
        .iter()
        .any(|needle| status.contains(needle))
    {
        BadgeTone::Warning
    } else {
        BadgeTone::Success
    }
}

/// 页签栏（规格 9.3）：下划线页签，图标 + 标题，当前页高亮。
fn security_tab_bar(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    let tabs: Vec<TabSpec<'_>> = SecurityTab::ALL
        .iter()
        .map(|tab| TabSpec::new(tab.label()).with_icon(tab.icon()))
        .collect();
    let mut selected = SecurityTab::ALL
        .iter()
        .position(|tab| *tab == state.tab)
        .unwrap_or(0);
    if crate::widgets::tab_bar(ui, "ctap-security-tabs", &tabs, &mut selected) {
        state.tab = SecurityTab::ALL[selected];
    }
}

/// 剩余重试次数的语义色调：0 次=危险，≤3 次=警告，其余=正常。
fn retries_tone(retries: u8) -> BadgeTone {
    if retries == 0 {
        BadgeTone::Danger
    } else if retries <= 3 {
        BadgeTone::Warning
    } else {
        BadgeTone::Success
    }
}

/// PIN 管理页切两栏的最小内容宽：低于它右栏放不下策略徽章。
pub const PIN_TWO_COLUMN_MIN_WIDTH: f32 = 900.0;
/// 两栏时右栏的最小宽度（策略徽章换行的下限）。
pub const PIN_RIGHT_COLUMN_MIN_WIDTH: f32 = 280.0;

/// PIN 管理页的列宽分配：内容宽 <900 时单栏（`None`），否则两栏 `(左, 右)`。
///
/// 两栏先扣除 [`SPACING_MD`] 列间距，再按左 60% / 右 40% 分配；
/// 右栏不小于 [`PIN_RIGHT_COLUMN_MIN_WIDTH`]，差额从左栏扣除，两栏之和恒为 `total_width - SPACING_MD`。
pub fn pin_columns(total_width: f32) -> Option<(f32, f32)> {
    if total_width < PIN_TWO_COLUMN_MIN_WIDTH {
        return None;
    }
    let content = total_width - SPACING_MD;
    let right = (content * 0.4).max(PIN_RIGHT_COLUMN_MIN_WIDTH);
    let left = content - right;
    Some((left, right))
}

/// 卡片内容撑满所在列宽：卡片不设固定最大宽度，随列宽伸缩。
fn fill_column(ui: &mut egui::Ui) {
    ui.set_min_width(ui.available_width());
}

/// PIN 管理页：≥900 时两栏（左状态卡 + 表单，右策略摘要/提示）；否则单栏纵向堆叠。
fn ui_pin_tab(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    match pin_columns(ui.available_width()) {
        Some((left_width, right_width)) => {
            ui.horizontal_top(|ui| {
                // 两栏宽度已扣除列间距，这里由 add_space 精确提供间距。
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.vertical(|ui| {
                    ui.set_width(left_width);
                    pin_status_card(state, ui);
                    ui.add_space(SPACING_MD);
                    pin_form_card(state, device, ui);
                });
                ui.add_space(SPACING_MD);
                ui.vertical(|ui| {
                    ui.set_width(right_width);
                    pin_side_panel(state, ui);
                });
            });
        }
        None => {
            pin_status_card(state, ui);
            ui.add_space(SPACING_MD);
            pin_form_card(state, device, ui);
            ui.add_space(SPACING_MD);
            pin_side_panel(state, ui);
        }
    }
}

/// PIN 状态卡：三态徽章 + 重试/锁定 + 完整键值表。
fn pin_status_card(state: &CtapWorkspace, ui: &mut egui::Ui) {
    crate::widgets::card_icon(ui, "ctap-pin-status", IconKind::Lock, "PIN 状态", |ui| {
        fill_column(ui);
        let pin_state = state.pin_state();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = SPACING_SM;
            crate::widgets::badge_dot(ui, pin_state.label(), pin_state.tone());
            if let Some(retries) = state.retries {
                crate::widgets::badge_dot(
                    ui,
                    &format!("剩余重试 {} 次", retries.retries),
                    retries_tone(retries.retries),
                );
                if retries.power_cycle_state.is_some() {
                    crate::widgets::badge_dot(ui, "已锁定：需断电重启", BadgeTone::Danger);
                }
            }
            if pin_state == PinState::Unknown {
                crate::widgets::badge_dot(ui, "请先刷新设备信息", BadgeTone::Info);
            }
        });
        ui.add_space(SPACING_XS);
        let rows = pin_status_rows(state.info.as_ref(), state.retries);
        crate::widgets::kv_grid(ui, "ctap-pin-status-grid", &rows);
    });
}

/// PIN 输入行：复用 v2 secret 输入框（掩码 + 眼睛按钮）。
fn pin_secret_field(ui: &mut egui::Ui, label: &str, secret: &mut SecretInput, hint: &str) {
    let mut visible = secret.visible();
    crate::widgets::secret_input(ui, label, secret.as_mut_string(), &mut visible, hint);
    if visible != secret.visible() {
        secret.toggle_visible();
    }
}

/// PIN 长度提示（11.5，次要色）。
fn pin_length_hint(state: &CtapWorkspace, ui: &mut egui::Ui) {
    let (min, max) = pin_length_range(state.info.as_ref());
    let t = crate::widgets::current_tokens(ui);
    ui.add_space(SPACING_XS);
    ui.add(
        egui::Label::new(
            egui::RichText::new(format!("长度需在 {min}–{max} 位之间。"))
                .size(FONT_CAPTION)
                .color(t.text_tertiary),
        )
        .wrap(),
    );
}

/// PIN 表单：未知时只提示刷新；已设置→修改；未设置→首次设置。
fn pin_form_card(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    match state.pin_state() {
        PinState::Unknown => {
            crate::widgets::card_icon(
                ui,
                "ctap-pin-form-unknown",
                IconKind::Lock,
                "PIN 操作",
                |ui| {
                    fill_column(ui);
                    ui.add(egui::Label::new("尚未读取设备信息，无法判断 PIN 是否已设置。").wrap());
                    let t = crate::widgets::current_tokens(ui);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new("请点击上方“刷新设备信息”后重试。")
                                .size(FONT_CAPTION)
                                .color(t.text_tertiary),
                        )
                        .wrap(),
                    );
                },
            );
        }
        PinState::Set => {
            crate::widgets::card_icon(ui, "ctap-pin-change", IconKind::Lock, "修改 PIN", |ui| {
                fill_column(ui);
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = SPACING_SM;
                    pin_secret_field(ui, "当前 PIN", &mut state.pin, "当前 PIN");
                    pin_secret_field(ui, "新 PIN", &mut state.new_pin, "新 PIN");
                    pin_secret_field(ui, "确认新 PIN", &mut state.confirm_pin, "再次输入新 PIN");
                });
                pin_length_hint(state, ui);
                ui.add_space(SPACING_SM);
                if crate::widgets::button_primary(ui, "修改 PIN").clicked() {
                    if let Err(error) = state.change_pin(device) {
                        state.status = error;
                    }
                }
            });
        }
        PinState::NotSet => {
            crate::widgets::card_icon(ui, "ctap-pin-set", IconKind::Lock, "设置 PIN", |ui| {
                fill_column(ui);
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = SPACING_SM;
                    pin_secret_field(ui, "新 PIN", &mut state.new_pin, "新 PIN");
                    pin_secret_field(ui, "确认 PIN", &mut state.confirm_pin, "再次输入 PIN");
                });
                pin_length_hint(state, ui);
                ui.add_space(SPACING_SM);
                if crate::widgets::button_primary(ui, "设置 PIN").clicked() {
                    if let Err(error) = state.set_pin(device) {
                        state.status = error;
                    }
                }
            });
        }
    }
}

/// 右栏：策略摘要（badge 逐行换行）+ 操作提示，填补状态卡旁的空白。
fn pin_side_panel(state: &CtapWorkspace, ui: &mut egui::Ui) {
    crate::widgets::card_icon(
        ui,
        "ctap-pin-policy-summary",
        IconKind::Shield,
        "策略摘要",
        |ui| {
            fill_column(ui);
            ui.horizontal_wrapped(|ui| {
                // 横向 8、纵向 4：徽章按列宽逐个换行，绝不横向溢出。
                ui.spacing_mut().item_spacing = egui::vec2(SPACING_SM, SPACING_XS);
                for (text, tone) in policy_badges(state.info.as_ref()) {
                    crate::widgets::badge_dot(ui, &text, tone);
                }
            });
            ui.add_space(SPACING_XS);
            let t = crate::widgets::current_tokens(ui);
            ui.add(
                egui::Label::new(
                    egui::RichText::new("这些选项来自 getInfo；完整列表见“策略配置”页签。")
                        .size(FONT_CAPTION)
                        .color(t.text_tertiary),
                )
                .wrap(),
            );
        },
    );

    ui.add_space(SPACING_MD);
    crate::widgets::card_icon(ui, "ctap-pin-hints", IconKind::Help, "提示", |ui| {
        fill_column(ui);
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = SPACING_SM;
            ui.add(egui::Label::new("• PIN 只存在于内存，操作完成后立即清除。").wrap());
            ui.add(egui::Label::new("• 设置/修改 PIN 可能需要在设备上触摸确认。").wrap());
            if state
                .retries
                .and_then(|retries| retries.power_cycle_state)
                .is_some()
            {
                let tokens = crate::widgets::current_tokens(ui);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "• 设备已锁定：需断电重启（power cycle）后才能继续尝试。",
                        )
                        .color(tokens.danger),
                    )
                    .wrap(),
                );
            } else {
                ui.add(egui::Label::new("• 剩余重试为 0 时会被锁定，需要断电重启。").wrap());
            }
        });
    });
}

/// 设备声明的 PIN 长度范围；未读取信息时用规范默认值。
fn pin_length_range(info: Option<&AuthenticatorInfo>) -> (usize, usize) {
    info.map(|info| (info.min_pin_length(), info.max_pin_length()))
        .unwrap_or((4, AuthenticatorInfo::MAX_PIN_LENGTH))
}

/// 策略配置页：只读全量配置表 + 可修改项（alwaysUv / minPinLength / force / complexity）。
fn ui_config_tab(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    // 自动加载后的 info 在这里显示完整配置；读取失败时只提示刷新。
    let Some((rows, always_uv)) = state
        .info
        .as_ref()
        .map(|info| (config_rows(info), info.supports("alwaysUv")))
    else {
        crate::widgets::empty_state(ui, "📭", "请先刷新设备信息");
        return;
    };

    crate::widgets::card_icon(
        ui,
        "ctap-config-readonly",
        IconKind::Shield,
        "只读配置（getInfo）",
        |ui| {
            let t = crate::widgets::current_tokens(ui);
            ui.label(
                egui::RichText::new(
                    "与 picokey config show 对齐；虚线以下的策略只能通过设备命令修改。",
                )
                .size(FONT_CAPTION)
                .color(t.text_tertiary),
            );
            ui.add_space(SPACING_SM);
            crate::widgets::kv_grid(ui, "ctap-config-grid", &rows);
        },
    );

    ui.add_space(SPACING_MD);
    crate::widgets::card_icon(
        ui,
        "ctap-config-write",
        IconKind::Shield,
        "可修改项（需要 PIN）",
        |ui| {
            pin_secret_field(ui, "PIN", &mut state.pin, "配置操作需要 PIN");
            ui.add_space(SPACING_SM);
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = SPACING_SM;
                ui.horizontal_wrapped(|ui| {
                    ui.label("最小 PIN 长度");
                    ui.add(egui::DragValue::new(&mut state.min_pin_length).range(4..=63));
                });
                crate::widgets::checkbox(ui, "下次强制修改 PIN", &mut state.force_change_pin);
                crate::widgets::checkbox(ui, "启用复杂度策略", &mut state.pin_complexity_policy);
            });
            ui.add_space(SPACING_SM);
            ui.horizontal_wrapped(|ui| {
                if crate::widgets::button_primary(ui, "写入配置").clicked() {
                    if let Err(error) = state.apply_config(device) {
                        state.status = error;
                    }
                }
                let toggle = if always_uv {
                    "关闭 alwaysUv"
                } else {
                    "开启 alwaysUv"
                };
                if crate::widgets::button_secondary(ui, toggle).clicked() {
                    if let Err(error) = state.toggle_always_uv(device) {
                        state.status = error;
                    }
                }
            });
            ui.add_space(SPACING_SM);
            let t = crate::widgets::current_tokens(ui);
            ui.label(
                egui::RichText::new("alwaysUv 会强制后续所有认证使用 UV；配置写入后会立即生效。")
                    .size(FONT_CAPTION)
                    .color(t.text_tertiary),
            );
        },
    );
}

/// 危险操作页：独立红色危险区（最大宽 640），重置说明与按钮只出现在这里。
fn ui_danger_tab(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    ui.scope(|ui| {
        ui.set_max_width(640.0);
        crate::widgets::danger_card(
            ui,
            "ctap-danger-reset",
            "重置设备（不可撤销）",
            |ui| {
                ui.label("重置会清空设备上的全部 passkey、PIN 与配置。");
                let t = crate::widgets::current_tokens(ui);
                ui.label(
                    egui::RichText::new("操作需要输入 RESET 强确认，并在设备上触摸按钮。")
                        .size(FONT_CAPTION)
                        .color(t.text_tertiary),
                );
                ui.add_space(SPACING_SM);
                if crate::widgets::button_danger_soft(ui, "重置设备…").clicked() {
                    state.request_reset();
                }
                if state.confirm.is_pending() {
                    ui.add_space(SPACING_XS);
                    ui.label(
                        egui::RichText::new("确认框已打开：请输入 RESET 完成确认。")
                            .size(FONT_CAPTION)
                            .color(t.text_tertiary),
                    );
                }
            },
        );
    });
}

/// resident passkey 列表/搜索/删除页面。
pub fn ui_passkey(state: &mut CtapWorkspace, device: &mut dyn Device, ui: &mut egui::Ui) {
    let t = crate::widgets::current_tokens(ui);
    ui.horizontal(|ui| {
        crate::icons::icon(ui, IconKind::Lock, 16.0, t.text_secondary);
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
        crate::icons::icon(ui, IconKind::Search, 16.0, t.text_secondary);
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

    ui.add_space(SPACING_XS);
    if let Some(metadata) = state.metadata {
        ui.horizontal_wrapped(|ui| {
            crate::widgets::badge_dot(ui, &metadata_summary(&metadata), BadgeTone::Info);
            if metadata.remaining_count == Some(0) {
                crate::widgets::badge_dot(ui, "已满：需先删除凭据", BadgeTone::Warning);
            }
        });
    }
    if state.resident.is_empty() && state.rp_errors.is_empty() {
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
        ui.add_space(SPACING_XS);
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
    let t = crate::widgets::current_tokens(ui);
    let groups = state.rp_groups();
    let mut toggled_rp = None;
    let mut clicked_row = None;
    let mut pending_delete = None;

    for group in &groups {
        let collapsed = state.tree.is_collapsed(&group.rp_id);
        let name = group
            .rp_name
            .as_deref()
            .filter(|name| *name != group.rp_id)
            .map(|name| format!(" / {name}"))
            .unwrap_or_default();
        let count = if group.error.is_some() && group.rows.is_empty() {
            "读取失败".to_owned()
        } else {
            format!("{} 个凭据", group.rows.len())
        };
        let title = format!("{}{name} · {count}", group.rp_id);
        ui.horizontal(|ui| {
            let chevron = if collapsed {
                IconKind::ChevronRight
            } else {
                IconKind::ChevronDown
            };
            crate::icons::icon(ui, chevron, 14.0, t.text_secondary);
            if ui
                .selectable_label(false, egui::RichText::new(title).strong())
                .clicked()
            {
                toggled_rp = Some(group.rp_id.clone());
            }
            if let Some(code) = group.error {
                crate::widgets::badge_dot(ui, &rp_error_label(code), BadgeTone::Warning);
            }
        });
        if collapsed {
            continue;
        }
        for &index in &group.rows {
            let row = &state.resident[index];
            let selected = state.selected == Some(index);
            ui.horizontal(|ui| {
                ui.add_space(SPACING_MD);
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
                let mut rp_text = row.rp_id.clone();
                if state.rp_errors.contains_key(&row.rp_id) {
                    rp_text.push_str(" ⚠");
                }
                if selected {
                    rp_text = format!("▶ {rp_text}");
                }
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
            // 仅枚举失败、没有凭据的 RP 也要出现在表格里（对齐 CLI 的警告行）。
            let listed: BTreeSet<&str> = state
                .resident
                .iter()
                .map(|row| row.rp_id.as_str())
                .collect();
            for (rp_id, code) in &state.rp_errors {
                if listed.contains(rp_id.as_str()) {
                    continue;
                }
                ui.label(format!("{rp_id} ⚠"));
                for _ in 0..5 {
                    ui.label("-");
                }
                ui.label(rp_error_label(*code));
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
    let selected = state.selected_row().cloned();
    crate::widgets::card_icon(
        ui,
        "ctap-passkey-detail",
        IconKind::Passkey,
        "Passkey 详情",
        |ui| {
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
                    crate::widgets::badge_dot(ui, "已复制", BadgeTone::Success);
                }
            });
            ui.label(egui::RichText::new("凭据 ID（完整）").strong());
            ui.add(
                egui::Label::new(egui::RichText::new(&row.credential_id_hex).monospace()).wrap(),
            );
        },
    );
}

/// 导出面板：路径输入 + JSON/CSV 按钮；只导出非敏感元数据。
fn ui_passkey_export(state: &mut CtapWorkspace, ui: &mut egui::Ui) {
    ui.add_space(8.0);
    crate::widgets::card_icon(
        ui,
        "ctap-export",
        IconKind::Export,
        "导出元数据",
        |ui| {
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
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ctap::{sample_resident, CtapError, FakeCall, FakeDevice, ResidentRp};

    /// 统计 FakeDevice 记录的某类调用次数（调用日志不含敏感内容）。
    fn call_count(device: &FakeDevice, predicate: impl Fn(&FakeCall) -> bool) -> usize {
        device.calls().iter().filter(|call| predicate(call)).count()
    }

    /// 最小窗口尺寸（960x640）下的 headless 输入，用于覆盖两栏布局。
    fn raw_input_min_window() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(960.0, 640.0),
            )),
            ..egui::RawInput::default()
        }
    }

    /// 测试用的 resident 行（只填展示需要的字段）。
    fn resident_row(rp_id: &str) -> ResidentRow {
        ResidentRow {
            rp_id: rp_id.to_owned(),
            rp_name: None,
            rp_id_hash_hex: String::new(),
            user_name: None,
            user_display_name: None,
            user_id_hex: String::new(),
            credential_id: vec![1],
            credential_id_hex: "01".to_owned(),
            cred_protect: None,
            has_large_blob_key: false,
            third_party_payment: None,
        }
    }

    fn pin_device() -> FakeDevice {
        let mut device = FakeDevice::new()
            .with_max_resident(3)
            .with_resident(sample_resident("github.com", "alice", &[1, 2, 3]))
            .with_resident(sample_resident("example.com", "bob", &[4, 5, 6]));
        device.pin_set("1234").unwrap();
        device
    }

    /// 包装 FakeDevice：只让 `credential_metadata` 失败，验证“失败不阻断枚举”。
    struct MetadataFails {
        inner: FakeDevice,
    }

    impl Device for MetadataFails {
        fn info(&mut self) -> core_ctap::Result<AuthenticatorInfo> {
            self.inner.info()
        }

        fn pin_retries(&mut self) -> core_ctap::Result<PinRetries> {
            self.inner.pin_retries()
        }

        fn pin_set(&mut self, pin: &str) -> core_ctap::Result<()> {
            self.inner.pin_set(pin)
        }

        fn pin_change(&mut self, old_pin: &str, new_pin: &str) -> core_ctap::Result<()> {
            self.inner.pin_change(old_pin, new_pin)
        }

        fn credential_metadata(&mut self, _pin: &str) -> core_ctap::Result<CredentialMetadata> {
            Err(CtapError::Unsupported("测试注入：库存元数据不可用"))
        }

        fn resident_credentials(
            &mut self,
            pin: &str,
            rp_filter: Option<&str>,
        ) -> core_ctap::Result<Vec<ResidentRp>> {
            self.inner.resident_credentials(pin, rp_filter)
        }

        fn delete_resident_credential(
            &mut self,
            pin: &str,
            rp_id: &str,
            credential_id: &[u8],
        ) -> core_ctap::Result<()> {
            self.inner
                .delete_resident_credential(pin, rp_id, credential_id)
        }

        fn toggle_always_uv(&mut self, pin: &str) -> core_ctap::Result<()> {
            self.inner.toggle_always_uv(pin)
        }

        fn set_min_pin_length(
            &mut self,
            pin: &str,
            update: MinPinLengthUpdate,
        ) -> core_ctap::Result<()> {
            self.inner.set_min_pin_length(pin, update)
        }

        fn reset(&mut self, confirmation: &str) -> core_ctap::Result<()> {
            self.inner.reset(confirmation)
        }
    }

    /// 包装 FakeDevice：让指定 RP 的枚举结果带 `error`（对齐真实设备的部分失败）。
    struct RpErrorDevice {
        inner: FakeDevice,
        failing_rp: String,
        code: u8,
    }

    impl Device for RpErrorDevice {
        fn info(&mut self) -> core_ctap::Result<AuthenticatorInfo> {
            self.inner.info()
        }

        fn pin_retries(&mut self) -> core_ctap::Result<PinRetries> {
            self.inner.pin_retries()
        }

        fn pin_set(&mut self, pin: &str) -> core_ctap::Result<()> {
            self.inner.pin_set(pin)
        }

        fn pin_change(&mut self, old_pin: &str, new_pin: &str) -> core_ctap::Result<()> {
            self.inner.pin_change(old_pin, new_pin)
        }

        fn credential_metadata(&mut self, pin: &str) -> core_ctap::Result<CredentialMetadata> {
            self.inner.credential_metadata(pin)
        }

        fn resident_credentials(
            &mut self,
            pin: &str,
            rp_filter: Option<&str>,
        ) -> core_ctap::Result<Vec<ResidentRp>> {
            let mut groups = self.inner.resident_credentials(pin, rp_filter)?;
            for group in &mut groups {
                if group.rp.id == self.failing_rp {
                    group.credentials.clear();
                    group.error = Some(self.code);
                }
            }
            Ok(groups)
        }

        fn delete_resident_credential(
            &mut self,
            pin: &str,
            rp_id: &str,
            credential_id: &[u8],
        ) -> core_ctap::Result<()> {
            self.inner
                .delete_resident_credential(pin, rp_id, credential_id)
        }

        fn toggle_always_uv(&mut self, pin: &str) -> core_ctap::Result<()> {
            self.inner.toggle_always_uv(pin)
        }

        fn set_min_pin_length(
            &mut self,
            pin: &str,
            update: MinPinLengthUpdate,
        ) -> core_ctap::Result<()> {
            self.inner.set_min_pin_length(pin, update)
        }

        fn reset(&mut self, confirmation: &str) -> core_ctap::Result<()> {
            self.inner.reset(confirmation)
        }
    }

    /// 包装 FakeDevice：只让 `info` 失败，并记录调用次数（验证不循环重试）。
    struct InfoFails {
        inner: FakeDevice,
        info_calls: usize,
    }

    impl InfoFails {
        fn new() -> Self {
            Self {
                inner: FakeDevice::new(),
                info_calls: 0,
            }
        }
    }

    impl Device for InfoFails {
        fn info(&mut self) -> core_ctap::Result<AuthenticatorInfo> {
            self.info_calls += 1;
            Err(CtapError::Unsupported("测试注入：设备信息不可用"))
        }

        fn pin_retries(&mut self) -> core_ctap::Result<PinRetries> {
            self.inner.pin_retries()
        }

        fn pin_set(&mut self, pin: &str) -> core_ctap::Result<()> {
            self.inner.pin_set(pin)
        }

        fn pin_change(&mut self, old_pin: &str, new_pin: &str) -> core_ctap::Result<()> {
            self.inner.pin_change(old_pin, new_pin)
        }

        fn credential_metadata(&mut self, pin: &str) -> core_ctap::Result<CredentialMetadata> {
            self.inner.credential_metadata(pin)
        }

        fn resident_credentials(
            &mut self,
            pin: &str,
            rp_filter: Option<&str>,
        ) -> core_ctap::Result<Vec<ResidentRp>> {
            self.inner.resident_credentials(pin, rp_filter)
        }

        fn delete_resident_credential(
            &mut self,
            pin: &str,
            rp_id: &str,
            credential_id: &[u8],
        ) -> core_ctap::Result<()> {
            self.inner
                .delete_resident_credential(pin, rp_id, credential_id)
        }

        fn toggle_always_uv(&mut self, pin: &str) -> core_ctap::Result<()> {
            self.inner.toggle_always_uv(pin)
        }

        fn set_min_pin_length(
            &mut self,
            pin: &str,
            update: MinPinLengthUpdate,
        ) -> core_ctap::Result<()> {
            self.inner.set_min_pin_length(pin, update)
        }

        fn reset(&mut self, confirmation: &str) -> core_ctap::Result<()> {
            self.inner.reset(confirmation)
        }
    }

    // -- 页签 ---------------------------------------------------------------

    #[test]
    fn security_tabs_are_stable_and_distinct() {
        assert_eq!(SecurityTab::default(), SecurityTab::Pin);
        assert_eq!(SecurityTab::ALL.len(), 3);
        let labels: BTreeSet<&str> = SecurityTab::ALL.iter().map(|tab| tab.label()).collect();
        assert_eq!(labels.len(), 3);
        assert!(labels.contains("PIN 管理"));
        assert!(labels.contains("策略配置"));
        assert!(labels.contains("危险操作"));
    }

    #[test]
    fn security_tab_icons_are_semantic_and_distinct() {
        assert_eq!(SecurityTab::Pin.icon(), IconKind::Lock);
        assert_eq!(SecurityTab::Config.icon(), IconKind::Shield);
        assert_eq!(SecurityTab::Danger.icon(), IconKind::Danger);
        assert_ne!(SecurityTab::Pin.icon(), SecurityTab::Config.icon());
        assert_ne!(SecurityTab::Pin.icon(), SecurityTab::Danger.icon());
        assert_ne!(SecurityTab::Config.icon(), SecurityTab::Danger.icon());
    }

    // -- 策略配置 -----------------------------------------------------------

    fn sample_info() -> AuthenticatorInfo {
        let mut info = AuthenticatorInfo {
            min_pin_length: Some(6),
            max_pin_length: Some(40),
            force_pin_change: true,
            pin_complexity_policy: Some(true),
            pin_complexity_policy_url: Some("https://example.com/pin-policy".to_owned()),
            authenticator_config_commands: vec![0x02, 0x03, 0x04],
            ..AuthenticatorInfo::default()
        };
        for (key, value) in [
            ("alwaysUv", true),
            ("makeCredUvNotRqd", false),
            ("credMgmt", true),
        ] {
            info.options.insert(key.to_owned(), value);
        }
        info
    }

    fn row_value<'a>(rows: &'a [(String, String)], key: &str) -> &'a str {
        rows.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_else(|| panic!("缺少配置行：{key}"))
    }

    #[test]
    fn config_rows_follow_cli_order_and_cover_all_fields() {
        let rows = config_rows(&sample_info());
        let expected: Vec<String> = CONFIG_OPTION_KEYS
            .iter()
            .map(|key| (*key).to_owned())
            .chain(
                [
                    "minPINLength",
                    "maxPINLength",
                    "forcePINChange",
                    "pinComplexityPolicy",
                    "pinComplexityPolicyURL",
                    "authenticatorConfigCommands",
                ]
                .map(str::to_owned),
            )
            .collect();
        let keys: Vec<String> = rows.iter().map(|(key, _)| key.clone()).collect();
        assert_eq!(keys, expected, "顺序必须与 picokey config show 一致");

        assert_eq!(row_value(&rows, "alwaysUv"), "启用");
        assert_eq!(row_value(&rows, "makeCredUvNotRqd"), "禁用");
        assert_eq!(row_value(&rows, "credMgmt"), "启用");
        assert_eq!(row_value(&rows, "rk"), "未提供");
        assert_eq!(row_value(&rows, "minPINLength"), "6");
        assert_eq!(row_value(&rows, "maxPINLength"), "40");
        assert_eq!(row_value(&rows, "forcePINChange"), "是");
        assert_eq!(row_value(&rows, "pinComplexityPolicy"), "已启用");
        assert_eq!(
            row_value(&rows, "pinComplexityPolicyURL"),
            "https://example.com/pin-policy"
        );
        assert_eq!(
            row_value(&rows, "authenticatorConfigCommands"),
            "0x02（切换 alwaysUv）, 0x03（设置最小 PIN 长度）, 0x04（读取最小 PIN 长度）"
        );
    }

    #[test]
    fn config_rows_use_spec_defaults_when_fields_are_missing() {
        let rows = config_rows(&AuthenticatorInfo::default());
        assert_eq!(row_value(&rows, "minPINLength"), "4");
        assert_eq!(row_value(&rows, "maxPINLength"), "63");
        assert_eq!(row_value(&rows, "forcePINChange"), "否");
        assert_eq!(row_value(&rows, "pinComplexityPolicy"), "未提供");
        assert_eq!(row_value(&rows, "pinComplexityPolicyURL"), "未提供");
        assert_eq!(row_value(&rows, "authenticatorConfigCommands"), "未提供");
    }

    #[test]
    fn config_command_names_cover_known_commands() {
        assert_eq!(config_command_name(0x01), "企业认证");
        assert_eq!(config_command_name(0x02), "切换 alwaysUv");
        assert_eq!(config_command_name(0x03), "设置最小 PIN 长度");
        assert_eq!(config_command_name(0x04), "读取最小 PIN 长度");
        assert_eq!(config_command_name(0x05), "未知子命令");
        assert_eq!(config_command_name(0xff), "未知子命令");
    }

    // -- PIN 状态 -----------------------------------------------------------

    #[test]
    fn pin_status_rows_report_state_retries_and_lockout() {
        let mut info = AuthenticatorInfo {
            min_pin_length: Some(8),
            max_pin_length: Some(32),
            force_pin_change: true,
            pin_complexity_policy: Some(false),
            ..AuthenticatorInfo::default()
        };
        info.options.insert("clientPin".to_owned(), true);

        let retries = PinRetries {
            retries: 0,
            power_cycle_state: Some(1),
        };
        let rows = pin_status_rows(Some(&info), Some(retries));
        assert_eq!(row_value(&rows, "PIN 状态"), "已设置");
        assert_eq!(row_value(&rows, "剩余重试次数"), "0 次");
        assert!(row_value(&rows, "电源周期锁定").contains("需断电重启"));
        assert_eq!(row_value(&rows, "PIN 长度范围"), "8–32 位");
        assert_eq!(row_value(&rows, "强制修改 PIN"), "是");
        assert_eq!(row_value(&rows, "PIN 复杂度策略"), "未启用");

        // 正常状态：没有锁定行。
        let healthy = pin_status_rows(
            Some(&AuthenticatorInfo::default()),
            Some(PinRetries {
                retries: 8,
                power_cycle_state: None,
            }),
        );
        assert!(!healthy.iter().any(|(key, _)| key.contains("锁定")));
        assert_eq!(row_value(&healthy, "PIN 状态"), "未设置");

        // 未读取设备信息：状态未知，不编造数值。
        let unknown = pin_status_rows(None, None);
        assert_eq!(unknown[0].1, "未知（尚未读取设备信息）");
        assert!(!unknown.iter().any(|(key, _)| key.contains("长度")));
    }

    #[test]
    fn retries_tone_escalates_with_remaining_attempts() {
        assert_eq!(retries_tone(8), BadgeTone::Success);
        assert_eq!(retries_tone(4), BadgeTone::Success);
        assert_eq!(retries_tone(3), BadgeTone::Warning);
        assert_eq!(retries_tone(1), BadgeTone::Warning);
        assert_eq!(retries_tone(0), BadgeTone::Danger);
    }

    // -- PIN 管理页布局与策略摘要 -------------------------------------------

    #[test]
    fn pin_columns_switch_to_two_columns_at_900() {
        assert!(pin_columns(700.0).is_none(), "中等窗口应保持单栏堆叠");
        assert!(pin_columns(899.0).is_none());
        assert!(pin_columns(PIN_TWO_COLUMN_MIN_WIDTH - 1.0).is_none());

        let (left, right) = pin_columns(900.0).expect("900 应切换两栏");
        assert!(right >= PIN_RIGHT_COLUMN_MIN_WIDTH);
        assert!((left + right + SPACING_MD - 900.0).abs() < 0.01);

        let (left, right) = pin_columns(1000.0).expect("1000 应为两栏");
        assert!(right >= PIN_RIGHT_COLUMN_MIN_WIDTH, "右栏不得窄于 280");
        let content = 1000.0 - SPACING_MD;
        assert!((left - content * 0.6).abs() < 0.01, "左栏应为 60%");
        assert!((right - content * 0.4).abs() < 0.01, "右栏应为 40%");
        assert!(left > right);
    }

    #[test]
    fn policy_badges_cover_info_fields_and_resident_slots() {
        let mut info = sample_info();
        info.options.insert("clientPin".to_owned(), true);
        info.options.insert("pinUvAuthToken".to_owned(), false);
        info.remaining_discoverable_credentials = Some(7);

        let badges = policy_badges(Some(&info));
        let badge = |key: &str| {
            badges
                .iter()
                .find(|(text, _)| text.starts_with(key))
                .map(|(text, tone)| (text.as_str(), *tone))
                .unwrap_or_else(|| panic!("缺少徽章：{key}"))
        };
        for key in POLICY_BADGE_KEYS {
            badge(key); // 六个 getInfo 字段全部出现
        }
        assert_eq!(badge("alwaysUv"), ("alwaysUv 启用", BadgeTone::Success));
        assert_eq!(badge("clientPin"), ("clientPin 启用", BadgeTone::Success));
        assert_eq!(
            badge("pinUvAuthToken"),
            ("pinUvAuthToken 禁用", BadgeTone::Neutral)
        );
        assert_eq!(badge("authnrCfg"), ("authnrCfg 未提供", BadgeTone::Neutral));
        assert_eq!(
            badge("setMinPINLength"),
            ("setMinPINLength 未提供", BadgeTone::Neutral)
        );
        assert_eq!(badge("credMgmt"), ("credMgmt 启用", BadgeTone::Success));
        assert_eq!(badge("resident"), ("resident 剩余 7", BadgeTone::Info));

        // 槽位耗尽时升级为警告色。
        info.remaining_discoverable_credentials = Some(0);
        assert!(policy_badges(Some(&info))
            .iter()
            .any(|(text, tone)| text == "resident 剩余 0" && *tone == BadgeTone::Warning));

        // 未读取设备信息：只显示“未知”，不编造启用/禁用。
        let unknown = policy_badges(None);
        assert_eq!(unknown.len(), POLICY_BADGE_KEYS.len());
        assert!(unknown
            .iter()
            .all(|(text, tone)| { text.ends_with("未知") && *tone == BadgeTone::Neutral }));
    }

    #[test]
    fn policy_badge_texts_fit_the_minimum_right_column() {
        let mut info = sample_info();
        info.remaining_discoverable_credentials = Some(32);
        let badges = policy_badges(Some(&info));

        // 右栏 280 减去卡片内边距、徽章胶囊内边距、圆点与间距 = 文本预算。
        let chrome = 2.0 * crate::widgets::CARD_PADDING
            + 2.0 * crate::widgets::BADGE_PADDING_X
            + crate::widgets::BADGE_DOT_DIAMETER
            + SPACING_XS;
        let budget = PIN_RIGHT_COLUMN_MIN_WIDTH - chrome;
        assert!(budget > 0.0);

        for (text, _) in &badges {
            // 每个字符按 1em 估算：中英混排宽度的保守上界，保证横向不溢出。
            let upper = text.chars().count() as f32 * FONT_CAPTION;
            assert!(
                upper <= budget,
                "徽章“{text}”最坏宽度 {upper} 超过右栏文本预算 {budget}"
            );
        }
    }

    // -- PIN 三态与自动加载 --------------------------------------------------

    #[test]
    fn pin_state_distinguishes_unknown_from_not_set() {
        assert_eq!(PinState::from_info(None), PinState::Unknown);
        let mut info = AuthenticatorInfo::default();
        assert_eq!(PinState::from_info(Some(&info)), PinState::NotSet);
        info.options.insert("clientPin".to_owned(), true);
        assert_eq!(PinState::from_info(Some(&info)), PinState::Set);

        assert_eq!(PinState::Unknown.label(), "未知");
        assert_eq!(PinState::Unknown.tone(), BadgeTone::Neutral);
        assert_eq!(PinState::Set.label(), "已设置");
        assert_eq!(PinState::Set.tone(), BadgeTone::Success);
        assert_eq!(PinState::NotSet.label(), "未设置");
        assert_eq!(PinState::NotSet.tone(), BadgeTone::Warning);

        // 表单分支：未知时不显示表单。
        assert_eq!(PinState::Unknown.form_title(), None);
        assert_eq!(PinState::Set.form_title(), Some("修改 PIN"));
        assert_eq!(PinState::NotSet.form_title(), Some("设置 PIN"));

        let workspace = CtapWorkspace::default();
        assert!(!workspace.auto_load_attempted);
        assert_eq!(workspace.pin_state(), PinState::Unknown);
    }

    #[test]
    fn first_frame_auto_loads_pin_state_and_retries() {
        let ctx = egui::Context::default();
        let mut device = FakeDevice::with_pin("1234").with_retries(6);
        let mut state = CtapWorkspace::default();

        let mut output = ctx.run_ui(raw_input_min_window(), |ui| {
            ui_pin_config(&mut state, &mut device, ui);
        });
        output.textures_delta.clear();

        assert!(state.auto_load_attempted);
        assert_eq!(state.pin_state(), PinState::Set);
        assert_eq!(state.retries.map(|retries| retries.retries), Some(6));
        assert_eq!(
            call_count(&device, |call| matches!(call, FakeCall::Info)),
            1
        );
        assert_eq!(
            call_count(&device, |call| matches!(call, FakeCall::PinRetries)),
            1
        );
        assert!(!state.status.contains("1234"), "状态不得包含 PIN");
    }

    #[test]
    fn auto_load_attempts_only_once_after_success() {
        let ctx = egui::Context::default();
        let mut device = FakeDevice::new();
        let mut state = CtapWorkspace::default();

        for _ in 0..2 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui_pin_config(&mut state, &mut device, ui);
            });
            output.textures_delta.clear();
        }

        assert_eq!(
            call_count(&device, |call| matches!(call, FakeCall::Info)),
            1
        );
        assert_eq!(
            call_count(&device, |call| matches!(call, FakeCall::PinRetries)),
            1
        );

        // 手动“刷新设备信息”仍可再次读取。
        state.refresh(&mut device).unwrap();
        assert_eq!(
            call_count(&device, |call| matches!(call, FakeCall::Info)),
            2
        );
    }

    #[test]
    fn auto_load_failure_is_reported_once_in_chinese_without_panic() {
        let ctx = egui::Context::default();
        let mut device = InfoFails::new();
        let mut state = CtapWorkspace::default();

        for _ in 0..2 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui_pin_config(&mut state, &mut device, ui);
            });
            output.textures_delta.clear();
        }

        assert_eq!(device.info_calls, 1, "失败后不得循环重试");
        assert!(state.info.is_none());
        assert_eq!(state.pin_state(), PinState::Unknown);
        assert!(state.status.starts_with("读取设备信息失败"));
        assert!(
            state
                .status
                .chars()
                .any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch)),
            "状态必须是中文原因：{}",
            state.status
        );
    }

    #[test]
    fn pin_status_rows_cover_config_fields_and_missing_values() {
        let mut info = sample_info();
        info.options.insert("clientPin".to_owned(), true);
        info.remaining_discoverable_credentials = Some(7);
        let rows = pin_status_rows(
            Some(&info),
            Some(PinRetries {
                retries: 5,
                power_cycle_state: None,
            }),
        );

        for key in [
            "PIN 状态",
            "剩余重试次数",
            "PIN 长度范围",
            "强制修改 PIN",
            "PIN 复杂度策略",
            "alwaysUv",
            "clientPin",
            "pinUvAuthToken",
            "authnrCfg",
            "setMinPINLength",
            "credMgmt",
            "剩余 resident 槽位",
        ] {
            assert!(
                rows.iter().any(|(row_key, _)| row_key == key),
                "缺少字段：{key}"
            );
        }
        assert_eq!(row_value(&rows, "PIN 状态"), "已设置");
        assert_eq!(row_value(&rows, "剩余重试次数"), "5 次");
        assert_eq!(row_value(&rows, "PIN 长度范围"), "6–40 位");
        assert_eq!(row_value(&rows, "alwaysUv"), "启用");
        assert_eq!(row_value(&rows, "clientPin"), "启用");
        assert_eq!(row_value(&rows, "pinUvAuthToken"), "未提供");
        assert_eq!(row_value(&rows, "authnrCfg"), "未提供");
        assert_eq!(row_value(&rows, "剩余 resident 槽位"), "7");
    }

    #[test]
    fn pin_values_never_leak_into_status_or_debug() {
        let mut state = CtapWorkspace::default();
        state.pin.set("987654");
        state.new_pin.set("112233");
        state.confirm_pin.set("112233");
        state.status = "等待操作".to_owned();

        for secret in ["987654", "112233"] {
            assert!(!state.status.contains(secret));
            assert!(!format!("{state:?}").contains(secret), "Debug 不得包含 PIN");
        }

        let rows = pin_status_rows(state.info.as_ref(), state.retries);
        let joined: String = rows
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        assert!(!joined.contains("987654"));

        // 错误路径的错误文本同样不含 PIN。
        let mut device = FakeDevice::with_pin("1234");
        state.pin.set("999900");
        state.new_pin.set("4321");
        state.confirm_pin.set("4321");
        let error = state.change_pin(&mut device).unwrap_err();
        assert!(!error.contains("999900"));
        assert!(!state.status.contains("999900"));
    }

    // -- Passkey 库存与枚举错误 --------------------------------------------

    #[test]
    fn metadata_summary_handles_missing_counts() {
        assert_eq!(
            metadata_summary(&CredentialMetadata {
                existing_count: Some(2),
                remaining_count: Some(1),
            }),
            "已存 2 / 还可存 1"
        );
        assert_eq!(
            metadata_summary(&CredentialMetadata {
                existing_count: Some(2),
                remaining_count: None,
            }),
            "已存 2（剩余未知）"
        );
        assert_eq!(
            metadata_summary(&CredentialMetadata {
                existing_count: None,
                remaining_count: Some(5),
            }),
            "还可存 5（已存未知）"
        );
        assert_eq!(metadata_summary(&CredentialMetadata::default()), "库存未知");
    }

    #[test]
    fn load_resident_fills_metadata_and_clears_pin() {
        let mut device = pin_device();
        let mut ws = CtapWorkspace::default();
        ws.pin.set("1234");
        ws.load_resident(&mut device).unwrap();

        let metadata = ws.metadata.expect("库存元数据应在加载后填充");
        assert_eq!(metadata.existing_count, Some(2));
        assert_eq!(metadata.remaining_count, Some(1));
        assert_eq!(metadata_summary(&metadata), "已存 2 / 还可存 1");
        assert!(ws.pin.is_empty(), "加载后 PIN 必须清除");
        assert!(!ws.status.contains("1234"), "状态文本不得包含 PIN");
    }

    #[test]
    fn load_resident_metadata_failure_does_not_block_enumeration() {
        let mut device = MetadataFails {
            inner: pin_device(),
        };
        let mut ws = CtapWorkspace::default();
        ws.pin.set("1234");
        ws.load_resident(&mut device).unwrap();

        assert_eq!(ws.resident.len(), 2, "元数据失败不得阻断枚举");
        assert!(ws.metadata.is_none(), "失败时库存未知");
        assert!(ws.rp_errors.is_empty());
    }

    #[test]
    fn group_by_rp_attaches_errors_and_keeps_error_only_rps() {
        let rows = vec![
            resident_row("github.com"),
            resident_row("example.com"),
            resident_row("github.com"),
        ];
        let mut errors = BTreeMap::new();
        errors.insert("github.com".to_owned(), 0x33);
        errors.insert("broken.example".to_owned(), 0x2d);

        let groups = group_by_rp_with_errors(&rows, &errors);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].rp_id, "broken.example");
        assert_eq!(groups[0].error, Some(0x2d));
        assert!(groups[0].rows.is_empty());
        assert_eq!(groups[1].rp_id, "example.com");
        assert_eq!(groups[1].error, None);
        assert_eq!(groups[2].rp_id, "github.com");
        assert_eq!(groups[2].error, Some(0x33));
        assert_eq!(groups[2].rows, vec![0, 2]);

        // 无错误时与原分组行为一致。
        let plain = group_by_rp(&rows);
        assert_eq!(plain.len(), 2);
        assert!(plain.iter().all(|group| group.error.is_none()));
    }

    #[test]
    fn load_resident_records_rp_errors_for_display() {
        let mut device = RpErrorDevice {
            inner: pin_device(),
            failing_rp: "github.com".to_owned(),
            code: 0x33,
        };
        let mut ws = CtapWorkspace::default();
        ws.pin.set("1234");
        ws.load_resident(&mut device).unwrap();

        assert_eq!(ws.rp_errors.get("github.com"), Some(&0x33));
        assert_eq!(ws.resident.len(), 1, "其他 RP 的凭据仍应加载");
        let groups = ws.rp_groups();
        let failing = groups
            .iter()
            .find(|group| group.rp_id == "github.com")
            .expect("失败的 RP 不得从列表消失");
        assert_eq!(failing.error, Some(0x33));
        assert!(failing.rows.is_empty());
        assert!(rp_error_label(0x33).contains("0x33"));
        assert!(!ws.status.contains("1234"));
    }

    // -- 危险操作 -----------------------------------------------------------

    #[test]
    fn reset_clears_inventory_and_rp_errors() {
        let mut device = FakeDevice::with_pin("1234");
        let mut ws = CtapWorkspace {
            metadata: Some(CredentialMetadata {
                existing_count: Some(1),
                remaining_count: Some(31),
            }),
            ..CtapWorkspace::default()
        };
        ws.rp_errors.insert("github.com".to_owned(), 0x33);

        ws.request_reset();
        *ws.confirm.input_mut() = "RESET".to_owned();
        assert!(ws.handle_confirm(&mut device));

        assert!(ws.metadata.is_none());
        assert!(ws.rp_errors.is_empty());
    }
}
