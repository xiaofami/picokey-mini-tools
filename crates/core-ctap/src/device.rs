//! CTAP2.3 协议核心：领域类型、`Device` trait、CBOR 编解码、HID 报文分片与
//! PIN/凭据管理/配置客户端。
//!
//! 分层：
//! - [`Transport`]：发送一条 CBOR 命令并取回原始响应（真实 HID 或测试脚本）；
//! - [`Ctap2Client`]：CTAP2 高层协议（PIN 协议、credMgmt、authenticatorConfig），
//!   在任意 `Transport` 上复用；
//! - [`Device`]：GUI 使用的领域接口，由 [`Ctap2Client`] 与 fake 实现。
//!
//! 安全约定：PIN 只以 `&str` 传入并立即复制到 `Zeroizing` 缓冲；错误与 `Debug`
//! 不包含 PIN、密钥、token 或凭据内容。

use std::collections::BTreeMap;
use std::fmt;

use aes::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
use ciborium::value::Value;
use zeroize::Zeroizing;

use crate::{CtapError, Result, TOUCH_PROMPT};

// ---------------------------------------------------------------------------
// CTAP2 状态码
// ---------------------------------------------------------------------------

/// CTAP2 状态码（响应第一个字节）。
pub mod status {
    pub const OK: u8 = 0x00;
    pub const INVALID_COMMAND: u8 = 0x01;
    pub const INVALID_PARAMETER: u8 = 0x02;
    pub const INVALID_LENGTH: u8 = 0x03;
    pub const INVALID_SEQ: u8 = 0x04;
    pub const TIMEOUT: u8 = 0x05;
    pub const CHANNEL_BUSY: u8 = 0x06;
    pub const LOCK_REQUIRED: u8 = 0x0A;
    pub const INVALID_CHANNEL: u8 = 0x0B;
    pub const CBOR_UNEXPECTED_TYPE: u8 = 0x11;
    pub const INVALID_CBOR: u8 = 0x12;
    pub const MISSING_PARAMETER: u8 = 0x14;
    pub const LIMIT_EXCEEDED: u8 = 0x15;
    pub const UNSUPPORTED_EXTENSION: u8 = 0x16;
    pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
    pub const PROCESSING: u8 = 0x21;
    pub const INVALID_CREDENTIAL: u8 = 0x22;
    pub const USER_ACTION_PENDING: u8 = 0x23;
    pub const OPERATION_PENDING: u8 = 0x24;
    pub const NO_OPERATIONS: u8 = 0x25;
    pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub const OPERATION_DENIED: u8 = 0x27;
    pub const KEY_STORE_FULL: u8 = 0x28;
    pub const UNSUPPORTED_OPTION: u8 = 0x2B;
    pub const INVALID_OPTION: u8 = 0x2C;
    pub const KEEPALIVE_CANCEL: u8 = 0x2D;
    pub const NO_CREDENTIALS: u8 = 0x2E;
    pub const USER_ACTION_TIMEOUT: u8 = 0x2F;
    pub const NOT_ALLOWED: u8 = 0x30;
    pub const PIN_INVALID: u8 = 0x31;
    pub const PIN_BLOCKED: u8 = 0x32;
    pub const PIN_AUTH_INVALID: u8 = 0x33;
    pub const PIN_AUTH_BLOCKED: u8 = 0x34;
    pub const PIN_NOT_SET: u8 = 0x35;
    pub const PIN_POLICY_VIOLATION: u8 = 0x36;
    pub const PIN_TOKEN_EXPIRED: u8 = 0x37;
    pub const REQUEST_TOO_LARGE: u8 = 0x39;
    pub const ACTION_TIMEOUT: u8 = 0x3A;
    pub const UP_REQUIRED: u8 = 0x3B;
    pub const UV_REQUIRED: u8 = 0x3C;
    pub const UV_INVALID: u8 = 0x3D;
    pub const UNAUTHORIZED_PERMISSION: u8 = 0x3E;
    pub const OTHER: u8 = 0x7F;
}

/// 状态码的中文说明（不包含任何敏感数据）。
pub fn status_message(code: u8) -> &'static str {
    match code {
        status::OK => "成功",
        status::INVALID_COMMAND => "无效命令",
        status::INVALID_PARAMETER => "参数无效",
        status::INVALID_LENGTH => "长度无效",
        status::INVALID_SEQ => "包序号无效",
        status::TIMEOUT => "超时",
        status::CHANNEL_BUSY => "通道忙",
        status::LOCK_REQUIRED => "需要加锁",
        status::INVALID_CHANNEL => "通道无效",
        status::CBOR_UNEXPECTED_TYPE => "CBOR 类型不符",
        status::INVALID_CBOR => "CBOR 数据无效",
        status::MISSING_PARAMETER => "缺少参数",
        status::LIMIT_EXCEEDED => "超出限制",
        status::UNSUPPORTED_EXTENSION => "不支持的扩展",
        status::CREDENTIAL_EXCLUDED => "凭据已被排除",
        status::PROCESSING => "处理中",
        status::INVALID_CREDENTIAL => "凭据无效",
        status::USER_ACTION_PENDING => "等待用户操作",
        status::OPERATION_PENDING => "操作正在进行",
        status::NO_OPERATIONS => "没有待处理操作",
        status::UNSUPPORTED_ALGORITHM => "不支持的算法",
        status::OPERATION_DENIED => "操作被拒绝（可能需要触摸设备）",
        status::KEY_STORE_FULL => "凭据存储已满",
        status::UNSUPPORTED_OPTION => "不支持的选项",
        status::INVALID_OPTION => "选项无效",
        status::KEEPALIVE_CANCEL => "操作已取消",
        status::NO_CREDENTIALS => "没有找到凭据",
        status::USER_ACTION_TIMEOUT => "等待用户操作超时",
        status::NOT_ALLOWED => "设备拒绝该操作（可能需要触摸设备）",
        status::PIN_INVALID => "PIN 错误",
        status::PIN_BLOCKED => "PIN 已锁定",
        status::PIN_AUTH_INVALID => "PIN 验证失败",
        status::PIN_AUTH_BLOCKED => "PIN/UV 验证已锁定",
        status::PIN_NOT_SET => "设备尚未设置 PIN",
        status::PIN_POLICY_VIOLATION => "PIN 不满足设备策略",
        status::PIN_TOKEN_EXPIRED => "PIN token 已过期",
        status::REQUEST_TOO_LARGE => "请求数据过大",
        status::ACTION_TIMEOUT => "操作超时",
        status::UP_REQUIRED => "需要用户在场（触摸设备）",
        status::UV_REQUIRED => "需要用户验证",
        status::UV_INVALID => "UV 验证失败",
        status::UNAUTHORIZED_PERMISSION => "权限不足",
        _ => "未知 CTAP 错误",
    }
}

// ---------------------------------------------------------------------------
// CBOR 命令
// ---------------------------------------------------------------------------

pub const CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CMD_GET_ASSERTION: u8 = 0x02;
pub const CMD_GET_INFO: u8 = 0x04;
pub const CMD_CLIENT_PIN: u8 = 0x06;
pub const CMD_RESET: u8 = 0x07;
pub const CMD_CREDENTIAL_MGMT: u8 = 0x0A;
pub const CMD_CONFIG: u8 = 0x0D;

/// ClientPIN 子命令。
pub mod client_pin {
    pub const GET_RETRIES: u64 = 0x01;
    pub const GET_KEY_AGREEMENT: u64 = 0x02;
    pub const SET_PIN: u64 = 0x03;
    pub const CHANGE_PIN: u64 = 0x04;
    pub const GET_PIN_TOKEN: u64 = 0x05;
    pub const GET_UV_RETRIES: u64 = 0x07;
    pub const GET_PIN_TOKEN_WITH_PERMISSIONS: u64 = 0x09;
}

/// ClientPIN 权限位。
pub mod permission {
    pub const MAKE_CREDENTIAL: u32 = 0x01;
    pub const GET_ASSERTION: u32 = 0x02;
    pub const CREDENTIAL_MGMT: u32 = 0x04;
    pub const BIO_ENROLLMENT: u32 = 0x08;
    pub const LARGE_BLOB_WRITE: u32 = 0x10;
    pub const AUTHENTICATOR_CFG: u32 = 0x20;
}

/// CredentialManagement 子命令。
pub mod cred_mgmt {
    pub const GET_METADATA: u64 = 0x01;
    pub const ENUMERATE_RPS_BEGIN: u64 = 0x02;
    pub const ENUMERATE_RPS_NEXT: u64 = 0x03;
    pub const ENUMERATE_CREDS_BEGIN: u64 = 0x04;
    pub const ENUMERATE_CREDS_NEXT: u64 = 0x05;
    pub const DELETE_CREDENTIAL: u64 = 0x06;
}

/// AuthenticatorConfig 子命令（CTAP2.3 数值，与 python-fido2 参考一致）。
pub mod config_cmd {
    pub const ENABLE_ENTERPRISE_ATTESTATION: u64 = 0x01;
    pub const TOGGLE_ALWAYS_UV: u64 = 0x02;
    pub const SET_MIN_PIN_LENGTH: u64 = 0x03;
    pub const GET_MIN_PIN_LENGTH: u64 = 0x04;
}

/// setMinPINLength 的 subCommandParams 键。
pub mod min_pin_param {
    pub const NEW_MIN_PIN_LENGTH: i64 = 0x01;
    pub const MIN_PIN_LENGTH_RPIDS: i64 = 0x02;
    pub const FORCE_CHANGE_PIN: i64 = 0x03;
    pub const PIN_COMPLEXITY_POLICY: i64 = 0x04;
}

// ---------------------------------------------------------------------------
// CBOR helpers
// ---------------------------------------------------------------------------

fn integer(value: i64) -> Value {
    Value::Integer(value.into())
}

fn unsigned(value: u64) -> Value {
    Value::Integer(value.into())
}

/// 编码任意 CBOR 值。
pub fn cbor_encode(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out)
        .map_err(|e| CtapError::Cbor(format!("CBOR 编码失败: {e}")))?;
    Ok(out)
}

/// 解码单个 CBOR 值。
pub fn cbor_decode(data: &[u8]) -> Result<Value> {
    ciborium::de::from_reader(data).map_err(|e| CtapError::Cbor(format!("CBOR 解码失败: {e}")))
}

/// 构造整数键 map。
pub fn cbor_map(entries: Vec<(i64, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (integer(k), v)).collect())
}

pub fn map_get(value: &Value, key: i64) -> Option<&Value> {
    let Value::Map(entries) = value else {
        return None;
    };
    entries
        .iter()
        .find(|(k, _)| *k == integer(key))
        .map(|(_, v)| v)
}

pub fn map_get_uint(value: &Value, key: i64) -> Option<u64> {
    match map_get(value, key)? {
        Value::Integer(n) => u64::try_from(*n).ok(),
        _ => None,
    }
}

pub fn map_get_int(value: &Value, key: i64) -> Option<i64> {
    match map_get(value, key)? {
        Value::Integer(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

pub fn map_get_bool(value: &Value, key: i64) -> Option<bool> {
    match map_get(value, key)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

pub fn map_get_text(value: &Value, key: i64) -> Option<&str> {
    match map_get(value, key)? {
        Value::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

pub fn map_get_bytes(value: &Value, key: i64) -> Option<&[u8]> {
    match map_get(value, key)? {
        Value::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

/// 按文本键查找 map 成员。
///
/// WebAuthn 的 entity（RP / user）与 `PublicKeyCredentialDescriptor` 在 CTAP
/// CBOR 中使用文本键（`"id"`、`"name"`、`"displayName"`、`"type"` 等），
/// 而不是整数键。
pub fn map_get_str<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Map(entries) = value else {
        return None;
    };
    entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(text) if text == key))
        .map(|(_, v)| v)
}

fn map_get_array(value: &Value, key: i64) -> Option<&[Value]> {
    match map_get(value, key)? {
        Value::Array(items) => Some(items.as_slice()),
        _ => None,
    }
}

fn text_array(value: &Value, key: i64) -> Vec<String> {
    map_get_array(value, key)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| match v {
                    Value::Text(s) => Some(s.clone()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn uint_array(value: &Value, key: i64) -> Vec<u32> {
    map_get_array(value, key)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| match v {
                    Value::Integer(n) => u32::try_from(u64::try_from(*n).ok()?).ok(),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

// ---------------------------------------------------------------------------
// 领域类型
// ---------------------------------------------------------------------------

/// HID 设备描述（不包含任何密钥）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceDescriptor {
    pub product: String,
    pub path: String,
    pub vendor_id: u16,
    pub product_id: u16,
}

impl DeviceDescriptor {
    pub fn vid_pid(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor_id, self.product_id)
    }
}

/// COSE 算法条目（getInfo 的 algorithms）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseAlgorithm {
    pub alg: i64,
    /// `public-key` 等 COSE 类型。
    pub key_type: String,
}

impl CoseAlgorithm {
    /// 常见算法的显示名。
    pub fn name(&self) -> &'static str {
        match self.alg {
            -7 => "ES256 (P-256)",
            -8 => "EdDSA (Ed25519)",
            -35 => "ES384 (P-384)",
            -36 => "ES512 (P-521)",
            -37 => "PS256",
            -257 => "RS256",
            _ => "未知",
        }
    }
}

/// getInfo 返回的 authenticator 信息。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthenticatorInfo {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    pub aaguid: [u8; 16],
    pub options: BTreeMap<String, bool>,
    pub max_msg_size: Option<u32>,
    pub pin_uv_auth_protocols: Vec<u32>,
    pub max_credential_count_in_list: Option<u32>,
    pub max_credential_id_length: Option<u32>,
    pub transports: Vec<String>,
    pub algorithms: Vec<CoseAlgorithm>,
    pub max_serialized_large_blob_array: Option<u32>,
    pub force_pin_change: bool,
    pub min_pin_length: Option<u32>,
    pub firmware_version: Option<u32>,
    pub max_cred_blob_length: Option<u32>,
    pub remaining_discoverable_credentials: Option<u32>,
    pub vendor_prototype_config_commands: Vec<u32>,
    pub attestation_formats: Vec<String>,
    pub uv_modality: Option<u32>,
    pub certifications: BTreeMap<String, u32>,
    pub pin_complexity_policy: Option<bool>,
    pub pin_complexity_policy_url: Option<String>,
    pub max_pin_length: Option<u32>,
    pub authenticator_config_commands: Vec<u32>,
}

impl AuthenticatorInfo {
    /// `clientPin` 选项为真表示已设置 PIN。
    pub fn pin_set(&self) -> bool {
        self.options.get("clientPin").copied().unwrap_or(false)
    }

    pub fn supports(&self, option: &str) -> bool {
        self.options.get(option).copied().unwrap_or(false)
    }

    /// 与 Python 参考一致的固件显示：`major.minor.0 (raw=0xXXXX)`。
    pub fn firmware_string(&self) -> String {
        match self.firmware_version {
            Some(v) => format!("{}.{}.0 (raw=0x{:04x})", v >> 8, v & 0xFF, v),
            None => "未知".to_string(),
        }
    }

    pub fn aaguid_hex(&self) -> String {
        hex::encode(self.aaguid)
    }

    pub fn min_pin_length(&self) -> usize {
        self.min_pin_length.unwrap_or(4) as usize
    }

    pub fn max_pin_length(&self) -> usize {
        self.max_pin_length.unwrap_or(Self::MAX_PIN_LENGTH as u32) as usize
    }

    /// CTAP2.1 规范最大 PIN 长度。
    pub const MAX_PIN_LENGTH: usize = 63;

    /// 当前启用的 pinUvAuthProtocol（优先 2；没有则报不支持）。
    pub fn pin_uv_auth_protocol(&self) -> Result<u32> {
        if self.pin_uv_auth_protocols.contains(&2) {
            Ok(2)
        } else if self.pin_uv_auth_protocols.contains(&1) {
            Err(CtapError::Unsupported("设备只支持 pinUvAuthProtocol 1"))
        } else {
            Err(CtapError::Unsupported("设备未声明 pinUvAuthProtocols"))
        }
    }
}

/// PIN 剩余次数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinRetries {
    pub retries: u8,
    pub power_cycle_state: Option<u8>,
}

/// resident 凭据库存元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CredentialMetadata {
    pub existing_count: Option<u32>,
    pub remaining_count: Option<u32>,
}

/// RP 信息。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelyingParty {
    pub id: String,
    pub name: Option<String>,
}

/// 用户信息。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserInfo {
    pub id: Vec<u8>,
    pub name: Option<String>,
    pub display_name: Option<String>,
}

/// 一个 resident passkey。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentCredential {
    pub rp: RelyingParty,
    pub user: UserInfo,
    pub credential_id: Vec<u8>,
    pub cred_protect: Option<u8>,
    pub has_large_blob_key: bool,
    pub third_party_payment: Option<bool>,
}

/// 按 RP 分组的枚举结果；单个 RP 读取失败只影响该组。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentRp {
    pub rp: RelyingParty,
    pub rp_id_hash: Vec<u8>,
    pub credentials: Vec<ResidentCredential>,
    pub error: Option<u8>,
}

/// authenticatorConfig setMinPINLength 参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinPinLengthUpdate {
    pub min_pin_length: u32,
    pub force_change_pin: bool,
    pub pin_complexity_policy: bool,
}

// ---------------------------------------------------------------------------
// credMgmt 响应解析
// ---------------------------------------------------------------------------

/// entity 字段：优先规范文本键，回退旧版假定的整数键。
fn entity_field<'a>(value: &'a Value, text_key: &str, int_key: i64) -> Option<&'a Value> {
    map_get_str(value, text_key).or_else(|| map_get(value, int_key))
}

fn entity_text<'a>(value: &'a Value, text_key: &str, int_key: i64) -> Option<&'a str> {
    match entity_field(value, text_key, int_key)? {
        Value::Text(text) => Some(text),
        _ => None,
    }
}

fn entity_bytes<'a>(value: &'a Value, text_key: &str, int_key: i64) -> Option<&'a [u8]> {
    match entity_field(value, text_key, int_key)? {
        Value::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}

/// credentialID 可能是裸 bytes，也可能是 `PublicKeyCredentialDescriptor` map：
/// 规范文本键 `{"id": bytes, "type": "public-key"}`，兼容整数键 `{1: bytes, 2: ...}`。
fn credential_id_bytes(value: &Value) -> Option<&[u8]> {
    match value {
        Value::Bytes(id) => Some(id),
        _ => entity_bytes(value, "id", 1),
    }
}

fn parse_rp_entity(value: &Value) -> RelyingParty {
    RelyingParty {
        id: entity_text(value, "id", 2).unwrap_or_default().to_string(),
        name: entity_text(value, "name", 3).map(str::to_string),
    }
}

fn parse_user_entity(value: &Value) -> UserInfo {
    UserInfo {
        id: entity_bytes(value, "id", 1)
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
        name: entity_text(value, "name", 2).map(str::to_string),
        display_name: entity_text(value, "displayName", 3).map(str::to_string),
    }
}

fn parse_resident_credential(value: &Value, rp: &RelyingParty) -> ResidentCredential {
    ResidentCredential {
        rp: rp.clone(),
        user: map_get(value, 6).map(parse_user_entity).unwrap_or_default(),
        credential_id: map_get(value, 7)
            .and_then(credential_id_bytes)
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
        cred_protect: map_get_uint(value, 10).and_then(|v| u8::try_from(v).ok()),
        has_large_blob_key: map_get_bytes(value, 11).is_some(),
        third_party_payment: map_get_bool(value, 12),
    }
}

// ---------------------------------------------------------------------------
// Device trait
// ---------------------------------------------------------------------------

/// GUI / 上层使用的 CTAP2 领域接口。
///
/// 所有方法都是 `&mut self`：真实 HID 句柄与 fake 状态都需要可变访问。
pub trait Device {
    fn descriptor(&self) -> Option<DeviceDescriptor> {
        None
    }

    fn info(&mut self) -> Result<AuthenticatorInfo>;

    fn pin_retries(&mut self) -> Result<PinRetries>;

    /// 首次设置 PIN。
    fn pin_set(&mut self, pin: &str) -> Result<()>;

    /// 修改 PIN。
    fn pin_change(&mut self, old_pin: &str, new_pin: &str) -> Result<()>;

    fn credential_metadata(&mut self, pin: &str) -> Result<CredentialMetadata>;

    /// 列出 resident passkey；`rp_filter` 非空时只返回该 RP。
    fn resident_credentials(
        &mut self,
        pin: &str,
        rp_filter: Option<&str>,
    ) -> Result<Vec<ResidentRp>>;

    fn delete_resident_credential(
        &mut self,
        pin: &str,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<()>;

    fn toggle_always_uv(&mut self, pin: &str) -> Result<()>;

    fn set_min_pin_length(&mut self, pin: &str, update: MinPinLengthUpdate) -> Result<()>;

    /// 重置设备；调用方必须已完成强确认（输入 `RESET`）。
    fn reset(&mut self, confirmation: &str) -> Result<()>;

    /// 操作可能要求触摸时展示的提示。
    fn touch_prompt(&self) -> &'static str {
        TOUCH_PROMPT
    }
}

/// 校验危险操作的强确认文本（去首尾空白后精确比较）。
pub fn check_confirmation(input: &str, expected: &'static str) -> Result<()> {
    if input.trim() == expected {
        Ok(())
    } else {
        Err(CtapError::ConfirmationRequired(expected))
    }
}

fn validate_pin(pin: &str, min: usize, max: usize) -> Result<()> {
    let len = pin.len();
    if len < min || len > max {
        return Err(CtapError::PinLength { min, max });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Transport / Ctap2 客户端
// ---------------------------------------------------------------------------

/// 原始 CTAP CBOR 消息通道：`command` + 请求载荷 → 响应载荷（含状态字节）。
pub trait Transport {
    fn send(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>>;

    fn descriptor(&self) -> Option<DeviceDescriptor> {
        None
    }
}

/// COSE 公钥（仅解析 getKeyAgreement 的 P-256 公钥）。
#[derive(Clone, PartialEq, Eq)]
pub struct CoseKey {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl fmt::Debug for CoseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoseKey")
            .field("x", &"<已隐藏>")
            .field("y", &"<已隐藏>")
            .finish()
    }
}

fn parse_cose_key(value: &Value) -> Result<CoseKey> {
    let kty = map_get_int(value, 1).ok_or_else(|| CtapError::Cbor("COSE key 缺少 kty".into()))?;
    if kty != 2 {
        return Err(CtapError::Unsupported("设备密钥不是 EC2"));
    }
    let alg = map_get_int(value, 3);
    if alg != Some(-25) {
        return Err(CtapError::Unsupported("设备密钥算法不是 ECDH-ES+HKDF-256"));
    }
    let crv = map_get_int(value, -1);
    if crv != Some(1) {
        return Err(CtapError::Unsupported("设备密钥不是 P-256"));
    }
    let x = map_get_bytes(value, -2).ok_or_else(|| CtapError::Cbor("COSE key 缺少 x".into()))?;
    let y = map_get_bytes(value, -3).ok_or_else(|| CtapError::Cbor("COSE key 缺少 y".into()))?;
    let mut key = CoseKey {
        x: [0u8; 32],
        y: [0u8; 32],
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(CtapError::Cbor("COSE key 坐标长度无效".into()));
    }
    key.x.copy_from_slice(x);
    key.y.copy_from_slice(y);
    Ok(key)
}

fn cose_key_value(key: &CoseKey) -> Value {
    cbor_map(vec![
        (1, integer(2)),
        (3, integer(-25)),
        (-1, integer(1)),
        (-2, bytes(&key.x)),
        (-3, bytes(&key.y)),
    ])
}

/// PIN 协议派生出的会话密钥（Drop 时清零）。
struct PinKeys {
    protocol: u32,
    aes_key: Zeroizing<[u8; 32]>,
    hmac_key: Zeroizing<[u8; 32]>,
    key_agreement: CoseKey,
}

fn random_32() -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    // getrandom 在 Linux/macOS/Windows 上都可用；失败时不回退到弱随机。
    getrandom::getrandom(&mut out)
        .map_err(|e| CtapError::Transport(format!("无法获取系统随机数: {e}")))?;
    Ok(out)
}

fn hkdf_sha256(ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|_| CtapError::Cbor("HKDF 输出长度无效".into()))?;
    Ok(out)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 接受任意 key 长度");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(CtapError::InvalidLength(
            "AES-CBC 数据长度必须是 16 的整数倍",
        ));
    }
    type Enc = cbc::Encryptor<aes::Aes256>;
    let mut buf = Zeroizing::new(data.to_vec());
    let len = buf.len();
    let out = Enc::new(key.into(), iv.into())
        .encrypt_padded_mut::<NoPadding>(&mut buf, len)
        .map_err(|_| CtapError::InvalidLength("AES-CBC 加密失败"))?;
    Ok(out.to_vec())
}

fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use aes::cipher::BlockDecryptMut;
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(CtapError::InvalidLength(
            "AES-CBC 密文长度必须是 16 的整数倍",
        ));
    }
    type Dec = cbc::Decryptor<aes::Aes256>;
    let mut buf = Zeroizing::new(data.to_vec());
    let out = Dec::new(key.into(), iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| CtapError::InvalidLength("AES-CBC 解密失败"))?;
    Ok(Zeroizing::new(out.to_vec()))
}

impl PinKeys {
    /// 按 pinUvAuthProtocol 加密。
    ///
    /// - v1：全零 IV、无填充；
    /// - v2：随机 16 字节 IV 前置在密文前（CTAP2.1 §6.5.7）。
    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if self.protocol == 2 {
            let mut iv = [0u8; 16];
            getrandom::getrandom(&mut iv)
                .map_err(|e| CtapError::Transport(format!("无法获取系统随机数: {e}")))?;
            let mut out = iv.to_vec();
            out.extend_from_slice(&aes256_cbc_encrypt(&self.aes_key, &iv, data)?);
            Ok(out)
        } else {
            aes256_cbc_encrypt(&self.aes_key, &[0u8; 16], data)
        }
    }

    /// 按 pinUvAuthProtocol 解密（v2 先取出前置 IV）。
    fn decrypt(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.protocol == 2 {
            if data.len() < 32 {
                return Err(CtapError::InvalidLength(
                    "PIN 协议 2 的密文至少为 32 字节（16 字节 IV + 密文）",
                ));
            }
            let (iv, ciphertext) = data.split_at(16);
            aes256_cbc_decrypt(
                &self.aes_key,
                iv.try_into().expect("16 字节 IV"),
                ciphertext,
            )
        } else {
            aes256_cbc_decrypt(&self.aes_key, &[0u8; 16], data)
        }
    }

    /// pinUvAuthParam：v1 取 HMAC 前 16 字节，v2 用完整 32 字节。
    fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        pin_auth(&self.hmac_key[..], message, self.protocol)
    }
}

fn derive_pin_keys(device_key: &CoseKey, protocol: u32) -> Result<PinKeys> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let secret_bytes = Zeroizing::new(random_32()?);
    let secret = p256::SecretKey::from_slice(&secret_bytes[..])
        .map_err(|_| CtapError::InvalidParameter("生成的 P-256 私钥无效"))?;
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&device_key.x);
    sec1.extend_from_slice(&device_key.y);
    let device_public = p256::PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| CtapError::Cbor("设备公钥不是有效的 P-256 点".into()))?;
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), device_public.as_affine());
    let shared_x = shared.raw_secret_bytes();
    let hmac_key = hkdf_sha256(shared_x.as_slice(), b"CTAP2 HMAC key")?;
    let aes_key = hkdf_sha256(shared_x.as_slice(), b"CTAP2 AES key")?;
    let encoded = secret.public_key().to_encoded_point(false);
    let mut key_agreement = CoseKey {
        x: [0u8; 32],
        y: [0u8; 32],
    };
    key_agreement
        .x
        .copy_from_slice(encoded.x().ok_or(CtapError::Cbor("公钥缺少 x".into()))?);
    key_agreement
        .y
        .copy_from_slice(encoded.y().ok_or(CtapError::Cbor("公钥缺少 y".into()))?);
    Ok(PinKeys {
        protocol,
        aes_key,
        hmac_key,
        key_agreement,
    })
}

fn pin_hash_enc(pin: &str, keys: &PinKeys) -> Result<Vec<u8>> {
    let digest = sha256(pin.as_bytes());
    let hash = Zeroizing::new(digest[..16].to_vec());
    keys.encrypt(&hash)
}

fn new_pin_enc(pin: &str, keys: &PinKeys) -> Result<Vec<u8>> {
    let mut block = Zeroizing::new([0u8; 64]);
    let pin_bytes = pin.as_bytes();
    if pin_bytes.len() > 63 {
        return Err(CtapError::PinLength { min: 4, max: 63 });
    }
    block[..pin_bytes.len()].copy_from_slice(pin_bytes);
    keys.encrypt(&block[..])
}

/// pinUvAuthParam：v1 取 HMAC-SHA-256 的前 16 字节，v2 用完整 32 字节。
fn pin_auth(hmac_key: &[u8], msg: &[u8], protocol: u32) -> Vec<u8> {
    let full = hmac_sha256(hmac_key, msg);
    let len = if protocol == 2 { 32 } else { 16 };
    full[..len].to_vec()
}

/// CTAP2 高层客户端，在任意 [`Transport`] 上实现 [`Device`]。
pub struct Ctap2Client<T: Transport> {
    transport: T,
    info: Option<AuthenticatorInfo>,
}

impl<T: Transport> fmt::Debug for Ctap2Client<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctap2Client")
            .field("descriptor", &self.transport.descriptor())
            .finish()
    }
}

impl<T: Transport> Ctap2Client<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            info: None,
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn into_transport(self) -> T {
        self.transport
    }

    /// 发送一条 CBOR 命令；处理状态字节与空响应。
    fn call(&mut self, command: u8, request: &Value) -> Result<Value> {
        let payload = cbor_encode(request)?;
        let response = self.transport.send(command, &payload)?;
        match response.first().copied() {
            Some(status::OK) => {
                if response.len() == 1 {
                    Ok(cbor_map(Vec::new()))
                } else {
                    cbor_decode(&response[1..])
                }
            }
            Some(code) => Err(CtapError::Status(code, status_message(code))),
            None => Err(CtapError::Transport("设备返回空响应".into())),
        }
    }

    fn load_info(&mut self) -> Result<AuthenticatorInfo> {
        if let Some(info) = &self.info {
            return Ok(info.clone());
        }
        let response = self.call(CMD_GET_INFO, &cbor_map(Vec::new()))?;
        let info = parse_authenticator_info(&response)?;
        self.info = Some(info.clone());
        Ok(info)
    }

    fn refresh_info(&mut self) -> Result<AuthenticatorInfo> {
        self.info = None;
        self.load_info()
    }

    fn protocol(&mut self) -> Result<u32> {
        self.load_info()?.pin_uv_auth_protocol()
    }

    fn get_key_agreement(&mut self) -> Result<CoseKey> {
        let protocol = self.protocol()?;
        // CTAP2.1 §6.5.5：clientPin 请求里 key 1 = pinUvAuthProtocol，key 2 = subCommand。
        let request = cbor_map(vec![
            (1, unsigned(protocol as u64)),
            (2, unsigned(client_pin::GET_KEY_AGREEMENT)),
        ]);
        let response = self.call(CMD_CLIENT_PIN, &request)?;
        let key = map_get(&response, 1)
            .ok_or_else(|| CtapError::Cbor("getKeyAgreement 响应缺少公钥".into()))?;
        parse_cose_key(key)
    }

    fn pin_keys(&mut self) -> Result<PinKeys> {
        let protocol = self.protocol()?;
        let device_key = self.get_key_agreement()?;
        derive_pin_keys(&device_key, protocol)
    }

    /// 获取 pin token（CTAP2.1 优先 getPinUvAuthTokenUsingPinWithPermissions）。
    fn get_pin_token(&mut self, pin: &str, permissions: u32) -> Result<Zeroizing<[u8; 32]>> {
        let info = self.load_info()?;
        validate_pin(
            pin,
            info.min_pin_length(),
            AuthenticatorInfo::MAX_PIN_LENGTH,
        )?;
        let protocol = info.pin_uv_auth_protocol()?;
        let keys = self.pin_keys()?;
        let hash_enc = pin_hash_enc(pin, &keys)?;
        let use_permissions = info.supports("pinUvAuthToken");
        let sub_command = if use_permissions {
            client_pin::GET_PIN_TOKEN_WITH_PERMISSIONS
        } else {
            client_pin::GET_PIN_TOKEN
        };
        // 规范键位：1=pinUvAuthProtocol，2=subCommand，3=keyAgreement，
        // 6=pinHashEnc，9=permissions（getPinUvAuthTokenUsingPinWithPermissions）。
        let mut request = vec![
            (1, unsigned(protocol as u64)),
            (2, unsigned(sub_command)),
            (3, cose_key_value(&keys.key_agreement)),
            (6, bytes(&hash_enc)),
        ];
        if use_permissions {
            request.push((9, unsigned(permissions as u64)));
        }
        let response = self.call(CMD_CLIENT_PIN, &cbor_map(request))?;
        let token_enc = map_get_bytes(&response, 2)
            .ok_or_else(|| CtapError::Cbor("getPinToken 响应缺少 token".into()))?;
        // 响应里的 token 是加密的，必须用会话密钥解密（v2 还带前置 IV）。
        let token_plain = keys.decrypt(token_enc)?;
        if token_plain.len() != 32 {
            return Err(CtapError::Cbor("PIN token 长度无效".into()));
        }
        let mut token = Zeroizing::new([0u8; 32]);
        token.copy_from_slice(&token_plain);
        Ok(token)
    }
}

/// 解析 getInfo 响应。
pub fn parse_authenticator_info(value: &Value) -> Result<AuthenticatorInfo> {
    if !matches!(value, Value::Map(_)) {
        return Err(CtapError::Cbor("getInfo 响应不是 map".into()));
    }
    let mut info = AuthenticatorInfo {
        versions: text_array(value, 1),
        extensions: text_array(value, 2),
        max_msg_size: map_get_uint(value, 5).and_then(|v| u32::try_from(v).ok()),
        pin_uv_auth_protocols: uint_array(value, 6),
        max_credential_count_in_list: map_get_uint(value, 7).and_then(|v| u32::try_from(v).ok()),
        max_credential_id_length: map_get_uint(value, 8).and_then(|v| u32::try_from(v).ok()),
        transports: text_array(value, 9),
        max_serialized_large_blob_array: map_get_uint(value, 11)
            .and_then(|v| u32::try_from(v).ok()),
        force_pin_change: map_get_bool(value, 12).unwrap_or(false),
        min_pin_length: map_get_uint(value, 13).and_then(|v| u32::try_from(v).ok()),
        firmware_version: map_get_uint(value, 14).and_then(|v| u32::try_from(v).ok()),
        max_cred_blob_length: map_get_uint(value, 15).and_then(|v| u32::try_from(v).ok()),
        uv_modality: map_get_uint(value, 18).and_then(|v| u32::try_from(v).ok()),
        remaining_discoverable_credentials: map_get_uint(value, 20)
            .and_then(|v| u32::try_from(v).ok()),
        vendor_prototype_config_commands: uint_array(value, 21),
        attestation_formats: text_array(value, 22),
        pin_complexity_policy: map_get_bool(value, 27),
        pin_complexity_policy_url: map_get_text(value, 28).map(str::to_string),
        max_pin_length: map_get_uint(value, 29).and_then(|v| u32::try_from(v).ok()),
        authenticator_config_commands: uint_array(value, 31),
        ..AuthenticatorInfo::default()
    };
    if let Some(aaguid) = map_get_bytes(value, 3) {
        if aaguid.len() != 16 {
            return Err(CtapError::Cbor("AAGUID 长度不是 16".into()));
        }
        info.aaguid.copy_from_slice(aaguid);
    }
    if let Some(Value::Map(entries)) = map_get(value, 4) {
        for (k, v) in entries {
            if let (Value::Text(name), Value::Bool(flag)) = (k, v) {
                info.options.insert(name.clone(), *flag);
            }
        }
    }
    if let Some(items) = map_get_array(value, 10) {
        for item in items {
            // 真机固件（pico-fido）与 python-fido2 的 algorithms 项使用 COSE
            // 文本键 {"alg": -7, "type": "public-key"}；旧 fixture 用整数键
            // 1=type / 2=alg。文本键优先，整数键回退兼容，避免 alg=0/type=unknown。
            let alg = entity_field(item, "alg", 2)
                .and_then(|v| match v {
                    Value::Integer(n) => i64::try_from(*n).ok(),
                    _ => None,
                })
                .unwrap_or_default();
            let key_type = entity_text(item, "type", 1)
                .unwrap_or("unknown")
                .to_string();
            info.algorithms.push(CoseAlgorithm { alg, key_type });
        }
    }
    if let Some(Value::Map(entries)) = map_get(value, 19) {
        for (k, v) in entries {
            if let (Value::Text(name), Value::Integer(n)) = (k, v) {
                if let Ok(n) = u32::try_from(*n) {
                    info.certifications.insert(name.clone(), n);
                }
            }
        }
    }
    Ok(info)
}

// ---------------------------------------------------------------------------
// Device：在 Ctap2Client 上实现领域接口
// ---------------------------------------------------------------------------

fn cred_mgmt_request(
    sub_command: u64,
    params: Option<Value>,
    token: &[u8; 32],
    protocol: u32,
) -> (Value, Vec<u8>) {
    // pinUvAuthParam 的消息 = subCommand || subCommandParams 的 CBOR 字节。
    let mut msg = vec![sub_command as u8];
    let mut request = vec![(1, unsigned(sub_command))];
    if let Some(params) = &params {
        if let Ok(encoded) = cbor_encode(params) {
            msg.extend_from_slice(&encoded);
        }
        request.push((2, params.clone()));
    }
    request.push((3, unsigned(protocol as u64)));
    let auth = pin_auth(&token[..], &msg, protocol);
    request.push((4, bytes(&auth)));
    (cbor_map(request), auth)
}

/// 构造 authenticatorConfig 请求；返回 (CBOR 请求, pinUvAuthParam)。
///
/// CTAP2.3 的 pinUvAuthParam 消息 =
/// `32×0xFF || 0x0D || subCommand || subCommandParams 的 CBOR 字节`。
fn config_request(
    sub_command: u64,
    params: Option<Value>,
    token: &[u8; 32],
    protocol: u32,
) -> (Value, Vec<u8>) {
    let mut msg = vec![0xFFu8; 32];
    msg.push(CMD_CONFIG);
    msg.push(sub_command as u8);
    let mut request = vec![(1, unsigned(sub_command))];
    if let Some(params) = &params {
        if let Ok(encoded) = cbor_encode(params) {
            msg.extend_from_slice(&encoded);
        }
        request.push((2, params.clone()));
    }
    request.push((3, unsigned(protocol as u64)));
    let auth = pin_auth(&token[..], &msg, protocol);
    request.push((4, bytes(&auth)));
    (cbor_map(request), auth)
}

impl<T: Transport> Device for Ctap2Client<T> {
    fn descriptor(&self) -> Option<DeviceDescriptor> {
        self.transport.descriptor()
    }

    fn info(&mut self) -> Result<AuthenticatorInfo> {
        self.load_info()
    }

    fn pin_retries(&mut self) -> Result<PinRetries> {
        let protocol = self.protocol()?;
        // 请求：1=pinUvAuthProtocol，2=subCommand；
        // 响应：3=pinRetries，4=powerCycleState（与 python-fido2 ClientPin.RESULT 一致）。
        let request = cbor_map(vec![
            (1, unsigned(protocol as u64)),
            (2, unsigned(client_pin::GET_RETRIES)),
        ]);
        let response = self.call(CMD_CLIENT_PIN, &request)?;
        let retries = map_get_uint(&response, 3)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| CtapError::Cbor("getPinRetries 响应缺少 pinRetries".into()))?;
        // CTAP2.1 规范与本机真机固件把 powerCycleState 编码为 CBOR 布尔值；
        // 兼容老固件的 uint 编码（0=false，非 0=true）。
        let power_cycle_state = map_get_bool(&response, 4)
            .map(u8::from)
            .or_else(|| map_get_uint(&response, 4).map(|v| u8::from(v != 0)));
        Ok(PinRetries {
            retries,
            power_cycle_state,
        })
    }

    fn pin_set(&mut self, pin: &str) -> Result<()> {
        let info = self.load_info()?;
        if info.pin_set() {
            return Err(CtapError::PinAlreadySet);
        }
        validate_pin(
            pin,
            info.min_pin_length(),
            AuthenticatorInfo::MAX_PIN_LENGTH,
        )?;
        let protocol = info.pin_uv_auth_protocol()?;
        let keys = self.pin_keys()?;
        let new_pin_enc = new_pin_enc(pin, &keys)?;
        let auth = keys.authenticate(&new_pin_enc);
        let request = cbor_map(vec![
            (1, unsigned(protocol as u64)),
            (2, unsigned(client_pin::SET_PIN)),
            (3, cose_key_value(&keys.key_agreement)),
            (4, bytes(&auth)),
            (5, bytes(&new_pin_enc)),
        ]);
        self.call(CMD_CLIENT_PIN, &request)?;
        self.refresh_info()?;
        Ok(())
    }

    fn pin_change(&mut self, old_pin: &str, new_pin: &str) -> Result<()> {
        let info = self.load_info()?;
        if !info.pin_set() {
            return Err(CtapError::PinNotSet);
        }
        validate_pin(
            new_pin,
            info.min_pin_length(),
            AuthenticatorInfo::MAX_PIN_LENGTH,
        )?;
        if old_pin == new_pin {
            return Err(CtapError::InvalidParameter("新旧 PIN 相同，无需修改"));
        }
        let protocol = info.pin_uv_auth_protocol()?;
        let keys = self.pin_keys()?;
        let new_pin_enc = new_pin_enc(new_pin, &keys)?;
        let hash_enc = pin_hash_enc(old_pin, &keys)?;
        let mut auth_msg = new_pin_enc.clone();
        auth_msg.extend_from_slice(&hash_enc);
        let auth = keys.authenticate(&auth_msg);
        let request = cbor_map(vec![
            (1, unsigned(protocol as u64)),
            (2, unsigned(client_pin::CHANGE_PIN)),
            (3, cose_key_value(&keys.key_agreement)),
            (4, bytes(&auth)),
            (5, bytes(&new_pin_enc)),
            (6, bytes(&hash_enc)),
        ]);
        self.call(CMD_CLIENT_PIN, &request)?;
        Ok(())
    }

    fn credential_metadata(&mut self, pin: &str) -> Result<CredentialMetadata> {
        let token = self.get_pin_token(pin, permission::CREDENTIAL_MGMT)?;
        let protocol = self.protocol()?;
        let (request, _) = cred_mgmt_request(cred_mgmt::GET_METADATA, None, &token, protocol);
        let response = self.call(CMD_CREDENTIAL_MGMT, &request)?;
        Ok(CredentialMetadata {
            existing_count: map_get_uint(&response, 1).and_then(|v| u32::try_from(v).ok()),
            remaining_count: map_get_uint(&response, 2).and_then(|v| u32::try_from(v).ok()),
        })
    }

    fn resident_credentials(
        &mut self,
        pin: &str,
        rp_filter: Option<&str>,
    ) -> Result<Vec<ResidentRp>> {
        let token = self.get_pin_token(pin, permission::CREDENTIAL_MGMT)?;
        let protocol = self.protocol()?;

        let (request, _) =
            cred_mgmt_request(cred_mgmt::ENUMERATE_RPS_BEGIN, None, &token, protocol);
        let first = match self.call(CMD_CREDENTIAL_MGMT, &request) {
            Ok(value) => value,
            Err(CtapError::Status(status::NO_CREDENTIALS, _)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let total_rps = map_get_uint(&first, 5).unwrap_or(1).max(1);
        let mut raw_rps = vec![first];
        for _ in 1..total_rps.min(1024) {
            let (request, _) =
                cred_mgmt_request(cred_mgmt::ENUMERATE_RPS_NEXT, None, &token, protocol);
            match self.call(CMD_CREDENTIAL_MGMT, &request) {
                Ok(value) => raw_rps.push(value),
                Err(_) => break,
            }
        }

        let mut out = Vec::with_capacity(raw_rps.len());
        for raw in raw_rps {
            let rp = map_get(&raw, 3).map(parse_rp_entity).unwrap_or_default();
            let rp_hash = map_get_bytes(&raw, 4).unwrap_or(&[]).to_vec();
            // 过滤在客户端完成：只返回匹配的 RP（CTAP2.3 的 RP 枚举本身无过滤参数）。
            if let Some(filter) = rp_filter {
                if rp.id != filter {
                    continue;
                }
            }
            let params = cbor_map(vec![(1, bytes(&rp_hash))]);
            let (request, _) = cred_mgmt_request(
                cred_mgmt::ENUMERATE_CREDS_BEGIN,
                Some(params),
                &token,
                protocol,
            );
            let mut item = ResidentRp {
                rp: rp.clone(),
                rp_id_hash: rp_hash,
                credentials: Vec::new(),
                error: None,
            };
            match self.call(CMD_CREDENTIAL_MGMT, &request) {
                Ok(first_cred) => {
                    let total = map_get_uint(&first_cred, 9).unwrap_or(1).max(1);
                    let mut creds = vec![first_cred];
                    for _ in 1..total.min(1024) {
                        let (request, _) = cred_mgmt_request(
                            cred_mgmt::ENUMERATE_CREDS_NEXT,
                            None,
                            &token,
                            protocol,
                        );
                        match self.call(CMD_CREDENTIAL_MGMT, &request) {
                            Ok(value) => creds.push(value),
                            Err(_) => break,
                        }
                    }
                    for cred in creds {
                        item.credentials.push(parse_resident_credential(&cred, &rp));
                    }
                }
                Err(CtapError::Status(code, _)) => {
                    item.error = Some(code);
                }
                Err(e) => return Err(e),
            }
            out.push(item);
        }
        Ok(out)
    }

    fn delete_resident_credential(
        &mut self,
        pin: &str,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<()> {
        if rp_id.is_empty() {
            return Err(CtapError::InvalidParameter("RP ID 不能为空"));
        }
        if credential_id.is_empty() {
            return Err(CtapError::InvalidParameter("凭据 ID 不能为空"));
        }
        let token = self.get_pin_token(pin, permission::CREDENTIAL_MGMT)?;
        let protocol = self.protocol()?;
        let params = cbor_map(vec![(2, bytes(credential_id))]);
        let (request, _) =
            cred_mgmt_request(cred_mgmt::DELETE_CREDENTIAL, Some(params), &token, protocol);
        self.call(CMD_CREDENTIAL_MGMT, &request)?;
        Ok(())
    }

    fn toggle_always_uv(&mut self, pin: &str) -> Result<()> {
        let token = self.get_pin_token(pin, permission::AUTHENTICATOR_CFG)?;
        let protocol = self.protocol()?;
        let (request, _) = config_request(config_cmd::TOGGLE_ALWAYS_UV, None, &token, protocol);
        self.call(CMD_CONFIG, &request)?;
        self.refresh_info()?;
        Ok(())
    }

    fn set_min_pin_length(&mut self, pin: &str, update: MinPinLengthUpdate) -> Result<()> {
        if !(4..=63).contains(&update.min_pin_length) {
            return Err(CtapError::InvalidParameter("最小 PIN 长度必须在 4-63 之间"));
        }
        let token = self.get_pin_token(pin, permission::AUTHENTICATOR_CFG)?;
        let protocol = self.protocol()?;
        let mut params = vec![
            (
                min_pin_param::NEW_MIN_PIN_LENGTH,
                unsigned(update.min_pin_length as u64),
            ),
            (
                min_pin_param::FORCE_CHANGE_PIN,
                Value::Bool(update.force_change_pin),
            ),
        ];
        // 与 python-fido2 参考一致：仅在启用时发送 pinComplexityPolicy，
        // 避免在不支持该策略的设备上被拒绝。
        if update.pin_complexity_policy {
            params.push((min_pin_param::PIN_COMPLEXITY_POLICY, Value::Bool(true)));
        }
        let (request, _) = config_request(
            config_cmd::SET_MIN_PIN_LENGTH,
            Some(cbor_map(params)),
            &token,
            protocol,
        );
        self.call(CMD_CONFIG, &request)?;
        self.refresh_info()?;
        Ok(())
    }

    fn reset(&mut self, confirmation: &str) -> Result<()> {
        check_confirmation(confirmation, crate::RESET_CONFIRM_TEXT)?;
        self.call(CMD_RESET, &cbor_map(Vec::new()))?;
        self.info = None;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CTAPHID 报文分片 / 重组（纯逻辑，便于无设备测试）
// ---------------------------------------------------------------------------

/// CTAPHID 帧格式：`CID(4) | CMD/SEQ(1) | BCNT(2) | payload`。
pub mod hid {
    use crate::{CtapError, Result};

    pub const PACKET_SIZE: usize = 64;
    pub const INIT_HEADER_SIZE: usize = 7;
    pub const CONT_HEADER_SIZE: usize = 5;
    pub const MAX_INIT_PAYLOAD: usize = PACKET_SIZE - INIT_HEADER_SIZE;
    pub const MAX_CONT_PAYLOAD: usize = PACKET_SIZE - CONT_HEADER_SIZE;

    pub const BROADCAST_CID: u32 = 0xFFFF_FFFF;
    pub const CMD_PING: u8 = 0x01;
    pub const CMD_MSG: u8 = 0x03;
    pub const CMD_LOCK: u8 = 0x04;
    pub const CMD_INIT: u8 = 0x06;
    pub const CMD_WINK: u8 = 0x08;
    pub const CMD_CBOR: u8 = 0x10;
    pub const CMD_CANCEL: u8 = 0x11;
    pub const CMD_KEEPALIVE: u8 = 0x3B;
    pub const CMD_ERROR: u8 = 0x3F;

    /// CTAPHID 错误码。
    pub const ERR_INVALID_CMD: u8 = 0x01;
    pub const ERR_INVALID_PAR: u8 = 0x02;
    pub const ERR_INVALID_LEN: u8 = 0x03;
    pub const ERR_INVALID_SEQ: u8 = 0x04;
    pub const ERR_MSG_TIMEOUT: u8 = 0x05;
    pub const ERR_CHANNEL_BUSY: u8 = 0x06;
    pub const ERR_LOCK_REQUIRED: u8 = 0x0A;
    pub const ERR_INVALID_CHANNEL: u8 = 0x0B;
    pub const ERR_OTHER: u8 = 0x7F;

    /// CTAPHID 协议最大消息长度：1 个初始包 + 128 个续包（续包序号只有 7 位）。
    pub const MAX_MSG_SIZE: usize = MAX_INIT_PAYLOAD + 128 * MAX_CONT_PAYLOAD;

    /// 默认最大消息长度（与 CTAP2.3 常见值一致）。
    pub const DEFAULT_MAX_MSG_SIZE: usize = MAX_MSG_SIZE;

    /// 生成一个初始包（`CMD` 的最高位为 1）。
    pub fn init_packet(cid: u32, cmd: u8, payload: &[u8]) -> [u8; PACKET_SIZE] {
        let mut packet = [0u8; PACKET_SIZE];
        packet[..4].copy_from_slice(&cid.to_be_bytes());
        packet[4] = cmd | 0x80;
        packet[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let n = payload.len().min(MAX_INIT_PAYLOAD);
        packet[INIT_HEADER_SIZE..INIT_HEADER_SIZE + n].copy_from_slice(&payload[..n]);
        packet
    }

    /// 生成续包（序号从 0 开始）。
    pub fn continuation_packet(cid: u32, seq: u8, payload: &[u8]) -> [u8; PACKET_SIZE] {
        let mut packet = [0u8; PACKET_SIZE];
        packet[..4].copy_from_slice(&cid.to_be_bytes());
        packet[4] = seq;
        let n = payload.len().min(MAX_CONT_PAYLOAD);
        packet[CONT_HEADER_SIZE..CONT_HEADER_SIZE + n].copy_from_slice(&payload[..n]);
        packet
    }

    /// 把一条消息切成 CTAPHID 包。
    ///
    /// 上限为 [`MAX_MSG_SIZE`]（7609 = 57 + 128×59）：续包序号只占 7 位，
    /// 超过 128 个续包的消息无法被正确编号和重组。
    pub fn fragment(cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<[u8; PACKET_SIZE]>> {
        if payload.len() > MAX_MSG_SIZE {
            return Err(CtapError::InvalidLength(
                "CTAPHID 消息超过协议上限 7609 字节（57 + 128×59）",
            ));
        }
        let mut packets = Vec::new();
        packets.push(init_packet(cid, cmd, payload));
        let mut offset = MAX_INIT_PAYLOAD.min(payload.len());
        let mut seq = 0u8;
        while offset < payload.len() {
            packets.push(continuation_packet(cid, seq, &payload[offset..]));
            offset += MAX_CONT_PAYLOAD;
            seq = seq
                .checked_add(1)
                .ok_or(CtapError::InvalidLength("CTAPHID 续包序号溢出"))?;
        }
        Ok(packets)
    }

    /// 一个已重组完成的 CTAPHID 消息。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HidMessage {
        pub cid: u32,
        pub cmd: u8,
        pub payload: Vec<u8>,
    }

    /// 逐包重组 CTAPHID 消息。
    #[derive(Debug, Default)]
    pub struct Reassembler {
        cid: Option<u32>,
        cmd: u8,
        expected: usize,
        next_seq: u8,
        buffer: Vec<u8>,
        max_size: usize,
    }

    impl Reassembler {
        pub fn new(max_size: usize) -> Self {
            Self {
                max_size,
                ..Self::default()
            }
        }

        /// 是否有未完成的消息。
        pub fn in_progress(&self) -> bool {
            self.cid.is_some()
        }

        /// 丢弃未完成的消息。
        pub fn clear(&mut self) {
            self.cid = None;
            self.buffer.clear();
            self.expected = 0;
            self.next_seq = 0;
            self.cmd = 0;
        }

        /// 送入一个 64 字节包；消息完整时返回它。
        pub fn push(&mut self, packet: &[u8]) -> Result<Option<HidMessage>> {
            if packet.len() != PACKET_SIZE {
                return Err(CtapError::Transport(format!(
                    "CTAPHID 包长度必须为 {PACKET_SIZE}"
                )));
            }
            let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
            let header = packet[4];
            if header & 0x80 != 0 {
                let cmd = header & 0x7F;
                let expected = u16::from_be_bytes([packet[5], packet[6]]) as usize;
                if expected > self.max_size {
                    return Err(CtapError::Transport(format!(
                        "CTAPHID 消息过长: {expected} > {}",
                        self.max_size
                    )));
                }
                // 续包序号的 bit7 必须为 0；在消息未完成时收到 bit7 置位的包，
                // 说明对方发了“伪 init 续包”，不能静默当作新消息。
                if self.cid.is_some() {
                    return Err(CtapError::Transport(
                        "CTAPHID 上一条消息未完成就收到新的初始包".into(),
                    ));
                }
                self.cid = Some(cid);
                self.cmd = cmd;
                self.expected = expected;
                self.next_seq = 0;
                self.buffer.clear();
                let n = expected.min(MAX_INIT_PAYLOAD);
                self.buffer
                    .extend_from_slice(&packet[INIT_HEADER_SIZE..INIT_HEADER_SIZE + n]);
            } else {
                if self.cid != Some(cid) {
                    return Err(CtapError::Transport("CTAPHID 续包通道不匹配".into()));
                }
                if header != self.next_seq {
                    return Err(CtapError::Transport(format!(
                        "CTAPHID 续包序号错误: 期望 {}，实际 {header}",
                        self.next_seq
                    )));
                }
                let remaining = self.expected.saturating_sub(self.buffer.len());
                let n = remaining.min(MAX_CONT_PAYLOAD);
                self.buffer
                    .extend_from_slice(&packet[CONT_HEADER_SIZE..CONT_HEADER_SIZE + n]);
                self.next_seq = self.next_seq.wrapping_add(1);
            }
            if self.buffer.len() >= self.expected {
                let message = HidMessage {
                    cid: self.cid.unwrap_or(cid),
                    cmd: self.cmd,
                    payload: std::mem::take(&mut self.buffer),
                };
                self.clear();
                return Ok(Some(message));
            }
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -------------------------------------------------------------------
    // CBOR helpers
    // -------------------------------------------------------------------

    #[test]
    fn cbor_roundtrip_and_map_access() {
        let value = cbor_map(vec![
            (1, unsigned(7)),
            (2, integer(-3)),
            (3, Value::Bool(true)),
            (4, Value::Text("hello".into())),
            (5, bytes(&[1, 2, 3])),
            (6, Value::Array(vec![unsigned(1), unsigned(2)])),
        ]);
        let encoded = cbor_encode(&value).unwrap();
        assert_eq!(cbor_decode(&encoded).unwrap(), value);

        assert_eq!(map_get_uint(&value, 1), Some(7));
        assert_eq!(map_get_int(&value, 2), Some(-3));
        assert_eq!(map_get_bool(&value, 3), Some(true));
        assert_eq!(map_get_text(&value, 4), Some("hello"));
        assert_eq!(map_get_bytes(&value, 5), Some(&[1, 2, 3][..]));
        // 类型不匹配与缺键都返回 None，而不是 panic。
        assert_eq!(map_get_uint(&value, 2), None);
        assert_eq!(map_get_bool(&value, 1), None);
        assert_eq!(map_get_text(&value, 1), None);
        assert_eq!(map_get_uint(&value, 99), None);
        assert_eq!(map_get(&cbor_map(Vec::new()), 1), None);
    }

    #[test]
    fn cbor_decode_rejects_garbage() {
        assert!(matches!(
            cbor_decode(&[0xFF, 0xFF]),
            Err(CtapError::Cbor(_))
        ));
        assert!(matches!(cbor_decode(&[0xA1]), Err(CtapError::Cbor(_))));
    }

    // -------------------------------------------------------------------
    // getInfo 解析与能力
    // -------------------------------------------------------------------

    fn full_info_value() -> Value {
        cbor_map(vec![
            (
                1,
                Value::Array(vec![
                    Value::Text("FIDO_2_0".into()),
                    Value::Text("FIDO_2_1".into()),
                    Value::Text("CTAP2_1".into()),
                ]),
            ),
            (
                2,
                Value::Array(vec![
                    Value::Text("credProtect".into()),
                    Value::Text("hmac-secret".into()),
                ]),
            ),
            (3, bytes(&[0x11; 16])),
            (
                4,
                Value::Map(vec![
                    (Value::Text("rk".into()), Value::Bool(true)),
                    (Value::Text("clientPin".into()), Value::Bool(true)),
                    (Value::Text("alwaysUv".into()), Value::Bool(false)),
                    // 非 bool 的 value 应被忽略。
                    (Value::Text("bogus".into()), Value::Integer(1.into())),
                ]),
            ),
            (5, unsigned(7609)),
            (6, Value::Array(vec![unsigned(2), unsigned(1)])),
            (7, unsigned(8)),
            (8, unsigned(64)),
            (
                9,
                Value::Array(vec![Value::Text("usb".into()), Value::Text("nfc".into())]),
            ),
            (
                10,
                Value::Array(vec![Value::Map(vec![
                    (Value::Integer(1.into()), Value::Text("public-key".into())),
                    (Value::Integer(2.into()), integer(-7)),
                ])]),
            ),
            (11, unsigned(4096)),
            (12, Value::Bool(true)),
            (13, unsigned(6)),
            (14, unsigned(0x0802)),
            (15, unsigned(128)),
            (16, unsigned(10)),
            (17, unsigned(5)),
            (18, unsigned(2)),
            (
                19,
                Value::Map(vec![(Value::Text("FIPS".into()), unsigned(1))]),
            ),
            (20, unsigned(24)),
            (21, Value::Array(vec![unsigned(0xFF)])),
            (
                22,
                Value::Array(vec![
                    Value::Text("packed".into()),
                    Value::Text("none".into()),
                ]),
            ),
            (23, unsigned(3)),
            (24, Value::Bool(true)),
            (25, bytes(&[1, 2, 3])),
            (26, Value::Array(vec![Value::Text("usb".into())])),
            (27, Value::Bool(true)),
            (28, Value::Text("https://example.com/pin-policy".into())),
            (29, unsigned(63)),
            (30, bytes(&[9])),
            (31, Value::Array(vec![unsigned(2), unsigned(3)])),
        ])
    }

    #[test]
    fn parse_get_info_algorithms_with_cose_text_keys() {
        // 真机固件（pico-fido 8.2）按 CTAP2.1 §6.4 用 COSE 文本键返回算法。
        let entry = |alg: i64| {
            Value::Map(vec![
                (Value::Text("alg".into()), integer(alg)),
                (Value::Text("type".into()), Value::Text("public-key".into())),
            ])
        };
        let value = cbor_map(vec![(10, Value::Array(vec![entry(-7), entry(-35)]))]);
        let info = parse_authenticator_info(&value).unwrap();
        assert_eq!(
            info.algorithms,
            vec![
                CoseAlgorithm {
                    alg: -7,
                    key_type: "public-key".into()
                },
                CoseAlgorithm {
                    alg: -35,
                    key_type: "public-key".into()
                },
            ]
        );
        assert_eq!(info.algorithms[0].name(), "ES256 (P-256)");
        assert_eq!(info.algorithms[1].name(), "ES384 (P-384)");
    }

    #[test]
    fn parse_get_info_full() {
        let info = parse_authenticator_info(&full_info_value()).unwrap();
        assert_eq!(info.versions.len(), 3);
        assert_eq!(info.extensions, vec!["credProtect", "hmac-secret"]);
        assert_eq!(info.aaguid, [0x11; 16]);
        assert_eq!(info.options.get("rk"), Some(&true));
        assert_eq!(info.options.get("clientPin"), Some(&true));
        assert_eq!(info.options.get("bogus"), None);
        assert_eq!(info.max_msg_size, Some(7609));
        assert_eq!(info.pin_uv_auth_protocols, vec![2, 1]);
        assert_eq!(info.max_credential_count_in_list, Some(8));
        assert_eq!(info.max_credential_id_length, Some(64));
        assert_eq!(info.transports, vec!["usb", "nfc"]);
        assert_eq!(
            info.algorithms,
            vec![CoseAlgorithm {
                alg: -7,
                key_type: "public-key".into()
            }]
        );
        assert_eq!(info.max_serialized_large_blob_array, Some(4096));
        assert!(info.force_pin_change);
        assert_eq!(info.min_pin_length, Some(6));
        assert_eq!(info.firmware_version, Some(0x0802));
        assert_eq!(info.max_cred_blob_length, Some(128));
        assert_eq!(info.uv_modality, Some(2));
        assert_eq!(info.certifications.get("FIPS"), Some(&1));
        assert_eq!(info.remaining_discoverable_credentials, Some(24));
        assert_eq!(info.vendor_prototype_config_commands, vec![0xFF]);
        assert_eq!(info.attestation_formats, vec!["packed", "none"]);
        assert_eq!(info.pin_complexity_policy, Some(true));
        assert_eq!(
            info.pin_complexity_policy_url.as_deref(),
            Some("https://example.com/pin-policy")
        );
        assert_eq!(info.max_pin_length, Some(63));
        assert_eq!(info.authenticator_config_commands, vec![2, 3]);
    }

    #[test]
    fn parse_get_info_rejects_bad_input() {
        assert!(matches!(
            parse_authenticator_info(&Value::Array(Vec::new())),
            Err(CtapError::Cbor(_))
        ));
        let bad_aaguid = cbor_map(vec![(3, bytes(&[0u8; 15]))]);
        assert!(matches!(
            parse_authenticator_info(&bad_aaguid),
            Err(CtapError::Cbor(_))
        ));
    }

    #[test]
    fn info_helpers() {
        let mut info = AuthenticatorInfo {
            firmware_version: Some(0x0802),
            min_pin_length: Some(6),
            max_pin_length: Some(63),
            ..AuthenticatorInfo::default()
        };
        assert_eq!(info.firmware_string(), "8.2.0 (raw=0x0802)");
        assert_eq!(info.min_pin_length(), 6);
        assert_eq!(info.max_pin_length(), 63);
        assert!(!info.pin_set());
        info.options.insert("clientPin".into(), true);
        assert!(info.pin_set());
        assert!(info.supports("clientPin"));
        assert!(!info.supports("uv"));

        info.pin_uv_auth_protocols = vec![2, 1];
        assert_eq!(info.pin_uv_auth_protocol().unwrap(), 2);
        info.pin_uv_auth_protocols = vec![1];
        assert!(matches!(
            info.pin_uv_auth_protocol(),
            Err(CtapError::Unsupported(_))
        ));
        info.pin_uv_auth_protocols = Vec::new();
        assert!(matches!(
            info.pin_uv_auth_protocol(),
            Err(CtapError::Unsupported(_))
        ));

        let empty = AuthenticatorInfo::default();
        assert_eq!(empty.firmware_string(), "未知");
        assert_eq!(empty.min_pin_length(), 4);
        assert_eq!(empty.max_pin_length(), AuthenticatorInfo::MAX_PIN_LENGTH);
    }

    #[test]
    fn status_messages_are_defined() {
        assert_eq!(status_message(status::PIN_INVALID), "PIN 错误");
        assert_eq!(status_message(status::PIN_BLOCKED), "PIN 已锁定");
        assert_eq!(status_message(status::NO_CREDENTIALS), "没有找到凭据");
        assert_eq!(status_message(0xEE), "未知 CTAP 错误");
    }

    // -------------------------------------------------------------------
    // CTAPHID 分片 / 重组
    // -------------------------------------------------------------------

    fn hid_roundtrip(payload_len: usize) {
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let cid = 0x0102_0304;
        let packets = hid::fragment(cid, hid::CMD_CBOR, &payload).unwrap();
        let expected_packets = if payload_len <= hid::MAX_INIT_PAYLOAD {
            1
        } else {
            let rest = payload_len - hid::MAX_INIT_PAYLOAD;
            1 + rest.div_ceil(hid::MAX_CONT_PAYLOAD)
        };
        assert_eq!(packets.len(), expected_packets, "payload_len={payload_len}");
        let mut reassembler = hid::Reassembler::new(hid::DEFAULT_MAX_MSG_SIZE);
        let mut message = None;
        for packet in &packets {
            assert_eq!(packet.len(), hid::PACKET_SIZE);
            if let Some(done) = reassembler.push(packet).unwrap() {
                assert!(message.is_none(), "不应提前完成");
                message = Some(done);
            }
        }
        let message = message.expect("消息未完成");
        assert_eq!(message.cid, cid);
        assert_eq!(message.cmd, hid::CMD_CBOR);
        assert_eq!(message.payload, payload);
        assert!(!reassembler.in_progress());
    }

    #[test]
    fn hid_fragment_roundtrip_boundaries() {
        // 单包边界 0/1/57，恰好需要续包的 58，以及 57+59 的倍数边界。
        for len in [0, 1, 56, 57, 58, 116, 117, 118, 2000, 7609] {
            hid_roundtrip(len);
        }
    }

    #[test]
    fn hid_fragment_rejects_oversize() {
        let payload = vec![0u8; u16::MAX as usize + 1];
        assert!(matches!(
            hid::fragment(1, hid::CMD_CBOR, &payload),
            Err(CtapError::InvalidLength(_))
        ));
    }

    #[test]
    fn hid_reassembler_rejects_bad_packets() {
        let mut reassembler = hid::Reassembler::new(hid::DEFAULT_MAX_MSG_SIZE);
        assert!(matches!(
            reassembler.push(&[0u8; hid::PACKET_SIZE - 1]),
            Err(CtapError::Transport(_))
        ));

        // 没有初始包就送续包。
        let cont = hid::continuation_packet(1, 0, &[0u8; 4]);
        assert!(matches!(
            reassembler.push(&cont),
            Err(CtapError::Transport(_))
        ));

        // 序号错误。
        let packets = hid::fragment(1, hid::CMD_CBOR, &[7u8; 200]).unwrap();
        reassembler.push(&packets[0]).unwrap();
        let mut wrong = packets[1];
        wrong[4] = 5;
        assert!(matches!(
            reassembler.push(&wrong),
            Err(CtapError::Transport(_))
        ));

        // 通道不匹配。
        let mut reassembler = hid::Reassembler::new(hid::DEFAULT_MAX_MSG_SIZE);
        reassembler.push(&packets[0]).unwrap();
        let other_cid = hid::continuation_packet(2, 0, &[0u8; 4]);
        assert!(matches!(
            reassembler.push(&other_cid),
            Err(CtapError::Transport(_))
        ));

        // 声明的消息长度超过上限。
        let mut small = hid::Reassembler::new(16);
        let init = hid::init_packet(1, hid::CMD_CBOR, &[0u8; 32]);
        assert!(matches!(small.push(&init), Err(CtapError::Transport(_))));
    }

    #[test]
    fn hid_reassembler_rejects_init_while_in_progress() {
        let mut reassembler = hid::Reassembler::new(hid::DEFAULT_MAX_MSG_SIZE);
        let first = hid::fragment(1, hid::CMD_CBOR, &[1u8; 200]).unwrap();
        reassembler.push(&first[0]).unwrap();
        assert!(reassembler.in_progress());
        // 未完成的消息不能被新的初始包静默覆盖。
        let second = hid::fragment(1, hid::CMD_PING, &[2u8; 3]).unwrap();
        assert!(matches!(
            reassembler.push(&second[0]),
            Err(CtapError::Transport(_))
        ));
        // 显式 clear 之后可以重新开始。
        reassembler.clear();
        let message = reassembler.push(&second[0]).unwrap().expect("新消息应完成");
        assert_eq!(message.cmd, hid::CMD_PING);
        assert_eq!(message.payload, vec![2u8; 3]);
    }

    #[test]
    fn hid_fragment_enforces_protocol_limit() {
        // 57 + 128×59 = 7609，正好用满 7 位续包序号。
        assert_eq!(hid::MAX_MSG_SIZE, 7609);
        let payload: Vec<u8> = (0..hid::MAX_MSG_SIZE).map(|i| (i % 241) as u8).collect();
        let packets = hid::fragment(1, hid::CMD_CBOR, &payload).unwrap();
        assert_eq!(packets.len(), 129);
        assert_eq!(packets.last().unwrap()[4], 127);

        let mut reassembler = hid::Reassembler::new(hid::MAX_MSG_SIZE);
        let mut done = None;
        for packet in &packets {
            if let Some(message) = reassembler.push(packet).unwrap() {
                done = Some(message);
            }
        }
        assert_eq!(done.unwrap().payload, payload);

        // 7610 需要第 129 个续包（序号 128），7 位序号放不下，必须拒绝。
        assert!(matches!(
            hid::fragment(1, hid::CMD_CBOR, &vec![0u8; hid::MAX_MSG_SIZE + 1]),
            Err(CtapError::InvalidLength(_))
        ));
    }

    #[test]
    fn hid_reassembler_rejects_pseudo_init_continuation() {
        let mut reassembler = hid::Reassembler::new(hid::MAX_MSG_SIZE);
        let packets = hid::fragment(1, hid::CMD_CBOR, &[7u8; 200]).unwrap();
        reassembler.push(&packets[0]).unwrap();
        // 续包的 bit7 必须为 0；置位后不能被当作 init。
        let mut pseudo = packets[1];
        pseudo[4] = 0x80;
        assert!(matches!(
            reassembler.push(&pseudo),
            Err(CtapError::Transport(_))
        ));
    }

    // -------------------------------------------------------------------
    // 脚本化 authenticator：在 Transport 层模拟设备端协议
    // -------------------------------------------------------------------

    const TOKEN: [u8; 32] = [0x42u8; 32];
    const TEST_PIN: &str = "1234";

    #[derive(Clone)]
    struct TestResident {
        rp_id: String,
        rp_name: String,
        user_id: Vec<u8>,
        user_name: String,
        credential_id: Vec<u8>,
    }

    struct ScriptedAuthenticator {
        device_key: p256::SecretKey,
        pin: Option<String>,
        retries: u8,
        power_cycle_state: Option<u8>,
        always_uv: bool,
        min_pin_length: u32,
        pin_complexity_policy: bool,
        requests: Vec<(u8, Value)>,
        resident: Vec<TestResident>,
        rp_cursor: Option<usize>,
        cred_cursor: Option<usize>,
        cred_rp: Option<String>,
        reset_count: u32,
    }

    fn ok_response(value: Option<Value>) -> Vec<u8> {
        let mut out = vec![status::OK];
        if let Some(value) = value {
            out.extend_from_slice(&cbor_encode(&value).unwrap());
        }
        out
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_string())
    }

    /// 对齐真机固件的 `cbor_encode_boolean`：布尔值按 CBOR bool 编码。
    fn cbor_encode_boolean(value: bool) -> Value {
        Value::Bool(value)
    }

    fn encrypt_cbc(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        type Enc = cbc::Encryptor<aes::Aes256>;
        let mut buf = data.to_vec();
        let len = buf.len();
        Enc::new(key.into(), iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .unwrap()
            .to_vec()
    }

    fn decrypt_cbc(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        use aes::cipher::BlockDecryptMut;
        type Dec = cbc::Decryptor<aes::Aes256>;
        let mut buf = data.to_vec();
        Dec::new(key.into(), iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .unwrap()
            .to_vec()
    }

    /// 测试用固定 IV；协议 2 的密文格式是 `IV || AES-CBC(...)`。
    const TEST_IV: [u8; 16] = [0x5A; 16];

    fn encrypt_v2(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let mut out = TEST_IV.to_vec();
        out.extend_from_slice(&encrypt_cbc(key, &TEST_IV, data));
        out
    }

    fn decrypt_v2(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let (iv, ciphertext) = data.split_at(16);
        decrypt_cbc(key, iv.try_into().expect("16 字节 IV"), ciphertext)
    }

    fn decrypt_pin(key: &[u8; 32], data: &[u8]) -> String {
        let plain = decrypt_v2(key, data);
        let end = plain.iter().position(|&b| b == 0).unwrap_or(plain.len());
        String::from_utf8(plain[..end].to_vec()).unwrap()
    }

    /// pinUvAuthProtocol 2 的 pinUvAuthParam：完整 HMAC-SHA-256。
    fn pin_auth_v2(key: &[u8], msg: &[u8]) -> Vec<u8> {
        hmac_sha256(key, msg).to_vec()
    }

    impl ScriptedAuthenticator {
        fn new() -> Self {
            Self {
                device_key: p256::SecretKey::from_slice(&[7u8; 32]).unwrap(),
                pin: None,
                retries: 8,
                power_cycle_state: None,
                always_uv: false,
                min_pin_length: 4,
                pin_complexity_policy: false,
                requests: Vec::new(),
                resident: Vec::new(),
                rp_cursor: None,
                cred_cursor: None,
                cred_rp: None,
                reset_count: 0,
            }
        }

        fn with_pin(pin: &str) -> Self {
            Self {
                pin: Some(pin.to_string()),
                ..Self::new()
            }
        }

        fn with_resident(mut self, rp_id: &str, user: &str, credential_id: &[u8]) -> Self {
            self.resident.push(TestResident {
                rp_id: rp_id.to_string(),
                rp_name: rp_id.to_string(),
                user_id: format!("user-{user}").into_bytes(),
                user_name: user.to_string(),
                credential_id: credential_id.to_vec(),
            });
            self
        }

        fn commands(&self) -> Vec<u8> {
            self.requests.iter().map(|(command, _)| *command).collect()
        }

        fn request_with_sub(&self, command: u8, sub: u64) -> &Value {
            // clientPin 的 subCommand 在 key 2；credMgmt / config 在 key 1。
            let key = if command == CMD_CLIENT_PIN { 2 } else { 1 };
            self.requests
                .iter()
                .rev()
                .find(|(c, v)| *c == command && map_get_uint(v, key) == Some(sub))
                .map(|(_, v)| v)
                .expect("没有该命令/子命令的请求")
        }

        fn info_map(&self) -> Value {
            let options = vec![
                (text("rk"), Value::Bool(true)),
                (text("clientPin"), Value::Bool(self.pin.is_some())),
                (text("alwaysUv"), Value::Bool(self.always_uv)),
                (text("pinUvAuthToken"), Value::Bool(true)),
                (text("authnrCfg"), Value::Bool(true)),
                (text("credMgmt"), Value::Bool(true)),
            ];
            cbor_map(vec![
                (1, Value::Array(vec![text("FIDO_2_0"), text("CTAP2_1")])),
                (2, Value::Array(Vec::new())),
                (3, bytes(&[0xAA; 16])),
                (4, Value::Map(options)),
                (5, unsigned(7609)),
                (6, Value::Array(vec![unsigned(2)])),
                (13, unsigned(self.min_pin_length as u64)),
                (27, Value::Bool(self.pin_complexity_policy)),
                (29, unsigned(63)),
                (31, Value::Array(vec![unsigned(2), unsigned(3)])),
            ])
        }

        fn device_cose_key(&self) -> Value {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let point = self.device_key.public_key().to_encoded_point(false);
            cbor_map(vec![
                (1, integer(2)),
                (3, integer(-25)),
                (-1, integer(1)),
                (-2, bytes(point.x().unwrap())),
                (-3, bytes(point.y().unwrap())),
            ])
        }

        fn derive_client_keys(
            &self,
            client_key: &Value,
        ) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
            let x = map_get_bytes(client_key, -2).expect("client COSE key 缺少 x");
            let y = map_get_bytes(client_key, -3).expect("client COSE key 缺少 y");
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            let client_public = p256::PublicKey::from_sec1_bytes(&sec1).expect("client 公钥无效");
            let shared = p256::ecdh::diffie_hellman(
                self.device_key.to_nonzero_scalar(),
                client_public.as_affine(),
            );
            let shared_x = shared.raw_secret_bytes();
            let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, shared_x.as_slice());
            let mut hmac_key = Zeroizing::new([0u8; 32]);
            hk.expand(b"CTAP2 HMAC key", &mut hmac_key[..]).unwrap();
            let mut aes_key = Zeroizing::new([0u8; 32]);
            hk.expand(b"CTAP2 AES key", &mut aes_key[..]).unwrap();
            (hmac_key, aes_key)
        }

        fn client_key(request: &Value) -> &Value {
            map_get(request, 3).expect("请求缺少 keyAgreement")
        }

        fn handle_client_pin(&mut self, request: &Value) -> Result<Vec<u8>> {
            // 按 CTAP2.1 §6.5.5 的规范键位解析：1=pinUvAuthProtocol，2=subCommand。
            let protocol = map_get_uint(request, 1).expect("ClientPIN 缺少 pinUvAuthProtocol");
            assert_eq!(protocol, 2, "pinUvAuthProtocol 应为 2");
            let sub = map_get_uint(request, 2).expect("ClientPIN 缺少 subCommand");
            match sub {
                client_pin::GET_RETRIES => {
                    let mut retries = vec![(3, unsigned(self.retries as u64))];
                    if let Some(state) = self.power_cycle_state {
                        // 真机固件用 cbor_encode_boolean 编码 powerCycleState。
                        retries.push((4, cbor_encode_boolean(state != 0)));
                    }
                    Ok(ok_response(Some(cbor_map(retries))))
                }
                client_pin::GET_KEY_AGREEMENT => Ok(ok_response(Some(cbor_map(vec![(
                    1,
                    self.device_cose_key(),
                )])))),
                client_pin::SET_PIN => {
                    let (hmac_key, aes_key) = self.derive_client_keys(Self::client_key(request));
                    let auth = map_get_bytes(request, 4).expect("setPIN 缺少 pinAuth");
                    let new_pin_enc = map_get_bytes(request, 5).expect("setPIN 缺少 newPinEnc");
                    assert_eq!(
                        new_pin_enc.len(),
                        80,
                        "协议 2 的 newPinEnc 应为 IV + 64 字节"
                    );
                    assert_eq!(
                        auth,
                        &pin_auth_v2(&hmac_key[..], new_pin_enc)[..],
                        "setPIN pinAuth 不正确"
                    );
                    self.pin = Some(decrypt_pin(&aes_key, new_pin_enc));
                    self.retries = 8;
                    self.power_cycle_state = None;
                    Ok(ok_response(None))
                }
                client_pin::CHANGE_PIN => {
                    let (hmac_key, aes_key) = self.derive_client_keys(Self::client_key(request));
                    let auth = map_get_bytes(request, 4).expect("changePIN 缺少 pinAuth");
                    let new_pin_enc = map_get_bytes(request, 5).expect("changePIN 缺少 newPinEnc");
                    let hash_enc = map_get_bytes(request, 6).expect("changePIN 缺少 pinHashEnc");
                    assert_eq!(
                        new_pin_enc.len(),
                        80,
                        "协议 2 的 newPinEnc 应为 IV + 64 字节"
                    );
                    assert_eq!(hash_enc.len(), 32, "协议 2 的 pinHashEnc 应为 IV + 16 字节");
                    let Some(current) = self.pin.clone() else {
                        return Ok(vec![status::PIN_NOT_SET]);
                    };
                    if self.retries == 0 {
                        return Ok(vec![status::PIN_BLOCKED]);
                    }
                    if decrypt_v2(&aes_key, hash_enc) != sha256(current.as_bytes())[..16] {
                        self.retries = self.retries.saturating_sub(1);
                        if self.retries == 0 {
                            self.power_cycle_state = Some(1);
                        }
                        return Ok(vec![status::PIN_INVALID]);
                    }
                    let mut msg = new_pin_enc.to_vec();
                    msg.extend_from_slice(hash_enc);
                    assert_eq!(
                        auth,
                        &pin_auth_v2(&hmac_key[..], &msg)[..],
                        "changePIN pinAuth 不正确"
                    );
                    self.pin = Some(decrypt_pin(&aes_key, new_pin_enc));
                    self.retries = 8;
                    self.power_cycle_state = None;
                    Ok(ok_response(None))
                }
                client_pin::GET_PIN_TOKEN_WITH_PERMISSIONS => {
                    let (_hmac_key, aes_key) = self.derive_client_keys(Self::client_key(request));
                    let hash_enc = map_get_bytes(request, 6).expect("getPinToken 缺少 pinHashEnc");
                    assert_eq!(hash_enc.len(), 32, "协议 2 的 pinHashEnc 应为 IV + 16 字节");
                    let permissions = map_get_uint(request, 9).expect("缺少 permissions");
                    assert!(
                        permissions & permission::AUTHENTICATOR_CFG as u64 != 0
                            || permissions & permission::CREDENTIAL_MGMT as u64 != 0
                    );
                    let Some(current) = self.pin.clone() else {
                        return Ok(vec![status::PIN_NOT_SET]);
                    };
                    if self.retries == 0 {
                        return Ok(vec![status::PIN_BLOCKED]);
                    }
                    if decrypt_v2(&aes_key, hash_enc) != sha256(current.as_bytes())[..16] {
                        self.retries = self.retries.saturating_sub(1);
                        if self.retries == 0 {
                            self.power_cycle_state = Some(1);
                        }
                        return Ok(vec![status::PIN_INVALID]);
                    }
                    // token 在响应里也是加密的（协议 2：IV || AES-CBC）。
                    Ok(ok_response(Some(cbor_map(vec![(
                        2,
                        bytes(&encrypt_v2(&aes_key, &TOKEN)),
                    )]))))
                }
                _ => Ok(vec![status::INVALID_COMMAND]),
            }
        }

        fn unique_rps(&self) -> Vec<(String, String)> {
            let mut seen: Vec<(String, String)> = Vec::new();
            for resident in &self.resident {
                if !seen.iter().any(|(id, _)| id == &resident.rp_id) {
                    seen.push((resident.rp_id.clone(), resident.rp_name.clone()));
                }
            }
            seen
        }

        fn rp_response(&self, index: usize) -> Vec<u8> {
            let rps = self.unique_rps();
            let (id, name) = &rps[index];
            ok_response(Some(Value::Map(vec![
                (
                    unsigned(3),
                    Value::Map(vec![(text("id"), text(id)), (text("name"), text(name))]),
                ),
                (unsigned(4), bytes(&sha256(id.as_bytes()))),
                (unsigned(5), unsigned(rps.len() as u64)),
            ])))
        }

        fn creds_of_rp(&self, rp_id: &str) -> Vec<&TestResident> {
            self.resident
                .iter()
                .filter(|resident| resident.rp_id == rp_id)
                .collect()
        }

        fn cred_response(&self, rp_id: &str, index: usize) -> Vec<u8> {
            let creds = self.creds_of_rp(rp_id);
            let cred = creds[index];
            ok_response(Some(Value::Map(vec![
                (
                    unsigned(6),
                    Value::Map(vec![
                        (text("id"), bytes(&cred.user_id)),
                        (text("name"), text(&cred.user_name)),
                        (text("displayName"), text(&cred.user_name)),
                    ]),
                ),
                (
                    unsigned(7),
                    Value::Map(vec![
                        (text("id"), bytes(&cred.credential_id)),
                        (text("type"), text("public-key")),
                    ]),
                ),
                (unsigned(9), unsigned(creds.len() as u64)),
                (unsigned(10), unsigned(1)),
            ])))
        }

        fn handle_cred_mgmt(&mut self, request: &Value) -> Result<Vec<u8>> {
            let sub = map_get_uint(request, 1).expect("credMgmt 缺少 subCommand");
            let auth = map_get_bytes(request, 4).expect("credMgmt 缺少 pinAuth");
            let params = map_get(request, 2);
            let mut msg = vec![sub as u8];
            if let Some(params) = params {
                msg.extend_from_slice(&cbor_encode(params).unwrap());
            }
            assert_eq!(
                auth,
                &pin_auth_v2(&TOKEN, &msg)[..],
                "credMgmt pinUvAuthParam 消息不正确"
            );
            match sub {
                cred_mgmt::GET_METADATA => Ok(ok_response(Some(cbor_map(vec![
                    (1, unsigned(self.resident.len() as u64)),
                    (
                        2,
                        unsigned(32u64.saturating_sub(self.resident.len() as u64)),
                    ),
                ])))),
                cred_mgmt::ENUMERATE_RPS_BEGIN => {
                    if self.resident.is_empty() {
                        return Ok(vec![status::NO_CREDENTIALS]);
                    }
                    self.rp_cursor = Some(0);
                    Ok(self.rp_response(0))
                }
                cred_mgmt::ENUMERATE_RPS_NEXT => {
                    let index = self.rp_cursor.expect("未开始枚举 RP") + 1;
                    self.rp_cursor = Some(index);
                    Ok(self.rp_response(index))
                }
                cred_mgmt::ENUMERATE_CREDS_BEGIN => {
                    let hash = map_get_bytes(params.expect("缺少 rpIDHash 参数"), 1)
                        .expect("缺少 rpIDHash");
                    let rp_id = self
                        .unique_rps()
                        .into_iter()
                        .find(|(id, _)| &sha256(id.as_bytes())[..] == hash)
                        .map(|(id, _)| id)
                        .expect("rpIDHash 不匹配任何 RP");
                    self.cred_cursor = Some(0);
                    self.cred_rp = Some(rp_id.clone());
                    Ok(self.cred_response(&rp_id, 0))
                }
                cred_mgmt::ENUMERATE_CREDS_NEXT => {
                    let index = self.cred_cursor.expect("未开始枚举凭据") + 1;
                    self.cred_cursor = Some(index);
                    let rp_id = self.cred_rp.clone().expect("未开始枚举凭据");
                    Ok(self.cred_response(&rp_id, index))
                }
                cred_mgmt::DELETE_CREDENTIAL => {
                    let params = params.expect("缺少 delete 参数");
                    let cred_id = map_get_bytes(params, 2).expect("缺少 credentialId");
                    if !self.resident.iter().any(|r| r.credential_id == cred_id) {
                        return Ok(vec![status::NO_CREDENTIALS]);
                    }
                    self.resident.retain(|r| r.credential_id != cred_id);
                    Ok(ok_response(None))
                }
                _ => Ok(vec![status::INVALID_COMMAND]),
            }
        }

        fn handle_config(&mut self, request: &Value) -> Result<Vec<u8>> {
            let sub = map_get_uint(request, 1).expect("config 缺少 subCommand");
            let protocol = map_get_uint(request, 3).expect("config 缺少 pinUvAuthProtocol");
            assert_eq!(protocol, 2);
            let auth = map_get_bytes(request, 4).expect("config 缺少 pinUvAuthParam");
            let params = map_get(request, 2);
            let mut msg = vec![0xFFu8; 32];
            msg.push(CMD_CONFIG);
            msg.push(sub as u8);
            if let Some(params) = params {
                msg.extend_from_slice(&cbor_encode(params).unwrap());
            }
            assert_eq!(
                auth,
                &pin_auth_v2(&TOKEN, &msg)[..],
                "config pinUvAuthParam 消息不正确"
            );
            match sub {
                config_cmd::TOGGLE_ALWAYS_UV => {
                    self.always_uv = !self.always_uv;
                    Ok(ok_response(None))
                }
                config_cmd::SET_MIN_PIN_LENGTH => {
                    let params = params.expect("setMinPINLength 缺少参数");
                    self.min_pin_length = map_get_uint(params, min_pin_param::NEW_MIN_PIN_LENGTH)
                        .expect("缺少 newMinPINLength")
                        as u32;
                    if let Some(policy) = map_get_bool(params, min_pin_param::PIN_COMPLEXITY_POLICY)
                    {
                        self.pin_complexity_policy = policy;
                    }
                    Ok(ok_response(None))
                }
                _ => Ok(vec![status::UNSUPPORTED_OPTION]),
            }
        }
    }

    impl Transport for ScriptedAuthenticator {
        fn send(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>> {
            let value = cbor_decode(request)?;
            self.requests.push((command, value.clone()));
            match command {
                CMD_GET_INFO => Ok(ok_response(Some(self.info_map()))),
                CMD_CLIENT_PIN => self.handle_client_pin(&value),
                CMD_CREDENTIAL_MGMT => self.handle_cred_mgmt(&value),
                CMD_CONFIG => self.handle_config(&value),
                CMD_RESET => {
                    self.reset_count += 1;
                    self.pin = None;
                    self.resident.clear();
                    Ok(vec![status::OK])
                }
                _ => Ok(vec![status::INVALID_COMMAND]),
            }
        }
    }

    fn client(auth: ScriptedAuthenticator) -> Ctap2Client<ScriptedAuthenticator> {
        Ctap2Client::new(auth)
    }

    // -------------------------------------------------------------------
    // PIN：set / change / retries
    // -------------------------------------------------------------------

    #[test]
    fn pin_set_sends_well_formed_request() {
        let mut ctap = client(ScriptedAuthenticator::new());
        ctap.pin_set(TEST_PIN).unwrap();

        let auth = ctap.transport();
        assert_eq!(auth.pin.as_deref(), Some(TEST_PIN));
        let request = auth.request_with_sub(CMD_CLIENT_PIN, client_pin::SET_PIN);
        assert_eq!(
            map_get_uint(request, 1),
            Some(2),
            "pinUvAuthProtocol 必须在 key 1"
        );
        assert_eq!(
            map_get_uint(request, 2),
            Some(client_pin::SET_PIN),
            "subCommand 必须在 key 2"
        );
        assert!(map_get(request, 3).is_some(), "缺少 keyAgreement");
        assert_eq!(map_get_bytes(request, 4).unwrap().len(), 32);
        assert_eq!(map_get_bytes(request, 5).unwrap().len(), 80);
        assert!(map_get(request, 6).is_none(), "setPIN 不应带 pinHashEnc");
        // 设置后 getInfo 应反映 clientPin=true。
        assert!(ctap.info().unwrap().pin_set());
    }

    #[test]
    fn pin_change_verifies_old_pin_and_resets_retries() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        let err = ctap.pin_change("0000", "5678").unwrap_err();
        assert!(matches!(err, CtapError::Status(status::PIN_INVALID, _)));
        let retries = ctap.pin_retries().unwrap();
        assert_eq!(retries.retries, 7);
        assert_eq!(retries.power_cycle_state, None);

        ctap.pin_change(TEST_PIN, "5678").unwrap();
        assert_eq!(ctap.transport().pin.as_deref(), Some("5678"));
        assert_eq!(ctap.pin_retries().unwrap().retries, 8);
        let request = ctap
            .transport()
            .request_with_sub(CMD_CLIENT_PIN, client_pin::CHANGE_PIN);
        assert_eq!(
            map_get_uint(request, 1),
            Some(2),
            "pinUvAuthProtocol 在 key 1"
        );
        assert_eq!(
            map_get_uint(request, 2),
            Some(client_pin::CHANGE_PIN),
            "subCommand 在 key 2"
        );
        assert!(map_get_bytes(request, 6).is_some(), "缺少 pinHashEnc");
        assert_eq!(map_get_bytes(request, 6).unwrap().len(), 32);
    }

    #[test]
    fn client_pin_requests_use_spec_key_layout() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        // 覆盖 getPinRetries、getKeyAgreement 与 getPinToken（带权限）。
        ctap.pin_retries().unwrap();
        ctap.credential_metadata(TEST_PIN).unwrap();

        let auth = ctap.transport();
        let mut subs = Vec::new();
        for (command, request) in &auth.requests {
            if *command != CMD_CLIENT_PIN {
                continue;
            }
            // CTAP2.1 §6.5.5：1=pinUvAuthProtocol，2=subCommand；旧代码把两者放反。
            assert_eq!(
                map_get_uint(request, 1),
                Some(2),
                "pinUvAuthProtocol 必须在 key 1: {request:?}"
            );
            let sub = map_get_uint(request, 2).expect("subCommand 必须在 key 2");
            subs.push(sub);
            if sub == client_pin::GET_PIN_TOKEN_WITH_PERMISSIONS {
                assert!(
                    matches!(map_get(request, 3), Some(Value::Map(_))),
                    "keyAgreement 必须在 key 3"
                );
                assert_eq!(
                    map_get_bytes(request, 6).map(|v| v.len()),
                    Some(32),
                    "pinHashEnc 必须在 key 6（协议 2 为 IV + 16 字节）"
                );
                assert_eq!(
                    map_get_uint(request, 9),
                    Some(permission::CREDENTIAL_MGMT as u64),
                    "permissions 必须在 key 9"
                );
                // key 5 是 newPinEnc，只在 set/change PIN 时出现。
                assert!(map_get(request, 5).is_none());
            }
        }
        assert!(subs.contains(&client_pin::GET_RETRIES));
        assert!(subs.contains(&client_pin::GET_KEY_AGREEMENT));
        assert!(subs.contains(&client_pin::GET_PIN_TOKEN_WITH_PERMISSIONS));
    }

    #[test]
    fn pin_change_rejects_same_pin_without_request() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        let err = ctap.pin_change(TEST_PIN, TEST_PIN).unwrap_err();
        assert!(matches!(err, CtapError::InvalidParameter(_)));
        assert!(ctap
            .transport()
            .requests
            .iter()
            .all(|(c, _)| *c != CMD_CLIENT_PIN));
    }

    #[test]
    fn pin_set_rejects_when_already_set() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        assert!(matches!(
            ctap.pin_set("5678"),
            Err(CtapError::PinAlreadySet)
        ));
    }

    #[test]
    fn pin_retries_parses_power_cycle_state() {
        let mut auth = ScriptedAuthenticator::with_pin(TEST_PIN);
        auth.retries = 3;
        auth.power_cycle_state = Some(1);
        let mut ctap = client(auth);
        let retries = ctap.pin_retries().unwrap();
        assert_eq!(retries.retries, 3);
        // 真机风格响应是 Bool(true)，必须解析出 power_cycle_state。
        assert_eq!(retries.power_cycle_state, Some(1));
    }

    #[test]
    fn pin_retries_accepts_boolean_and_uint_power_cycle_state() {
        struct PowerCycleResponse(ScriptedAuthenticator, Value);
        impl Transport for PowerCycleResponse {
            fn send(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>> {
                let value = cbor_decode(request)?;
                if command == CMD_CLIENT_PIN
                    && map_get_uint(&value, 2) == Some(client_pin::GET_RETRIES)
                {
                    return Ok(ok_response(Some(cbor_map(vec![
                        (3, unsigned(5)),
                        (4, self.1.clone()),
                    ]))));
                }
                self.0.send(command, request)
            }
        }

        for (encoded, expected) in [
            (cbor_encode_boolean(true), Some(1)),
            (cbor_encode_boolean(false), Some(0)),
            // 兼容老固件的 uint 编码。
            (unsigned(2), Some(1)),
            (unsigned(0), Some(0)),
        ] {
            let mut ctap = Ctap2Client::new(PowerCycleResponse(
                ScriptedAuthenticator::with_pin(TEST_PIN),
                encoded,
            ));
            let retries = ctap.pin_retries().unwrap();
            assert_eq!(retries.retries, 5);
            assert_eq!(retries.power_cycle_state, expected);
        }
    }

    #[test]
    fn pin_blocked_surfaces_status_error() {
        let mut auth = ScriptedAuthenticator::with_pin(TEST_PIN);
        auth.retries = 1;
        let mut ctap = client(auth);
        assert!(matches!(
            ctap.pin_change("0000", "5678"),
            Err(CtapError::Status(status::PIN_INVALID, _))
        ));
        // 次数耗尽后，即使 PIN 正确也返回 PIN_BLOCKED（设备端锁定）。
        assert!(matches!(
            ctap.pin_change(TEST_PIN, "5678"),
            Err(CtapError::Status(status::PIN_BLOCKED, _))
        ));
        assert_eq!(ctap.pin_retries().unwrap().power_cycle_state, Some(1));
    }

    #[test]
    fn get_pin_token_rejects_missing_token() {
        struct NoToken(ScriptedAuthenticator);
        impl Transport for NoToken {
            fn send(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>> {
                let value = cbor_decode(request)?;
                if command == CMD_CLIENT_PIN
                    && map_get_uint(&value, 2) == Some(client_pin::GET_PIN_TOKEN_WITH_PERMISSIONS)
                {
                    return Ok(ok_response(None));
                }
                self.0.send(command, request)
            }
        }
        let mut ctap = Ctap2Client::new(NoToken(ScriptedAuthenticator::with_pin(TEST_PIN)));
        assert!(matches!(
            ctap.credential_metadata(TEST_PIN),
            Err(CtapError::Cbor(_))
        ));
    }

    // -------------------------------------------------------------------
    // credMgmt
    // -------------------------------------------------------------------

    fn authenticator_with_residents() -> ScriptedAuthenticator {
        ScriptedAuthenticator::with_pin(TEST_PIN)
            .with_resident("github.com", "alice", &[1, 2, 3])
            .with_resident("github.com", "bob", &[4, 5, 6])
            .with_resident("example.com", "carol", &[7, 8, 9])
    }

    #[test]
    fn cred_mgmt_metadata_and_delete() {
        let mut ctap = client(authenticator_with_residents());
        let metadata = ctap.credential_metadata(TEST_PIN).unwrap();
        assert_eq!(metadata.existing_count, Some(3));
        assert_eq!(metadata.remaining_count, Some(29));

        ctap.delete_resident_credential(TEST_PIN, "github.com", &[1, 2, 3])
            .unwrap();
        assert_eq!(ctap.transport().resident.len(), 2);
        let request = ctap
            .transport()
            .request_with_sub(CMD_CREDENTIAL_MGMT, cred_mgmt::DELETE_CREDENTIAL);
        assert_eq!(
            map_get_bytes(map_get(request, 2).unwrap(), 2),
            Some(&[1, 2, 3][..])
        );
        // 已删除的凭据不能再删。
        assert!(ctap
            .delete_resident_credential(TEST_PIN, "github.com", &[1, 2, 3])
            .is_err());
    }

    #[test]
    fn cred_mgmt_rejects_empty_arguments() {
        let mut ctap = client(authenticator_with_residents());
        assert!(matches!(
            ctap.delete_resident_credential(TEST_PIN, "", &[1]),
            Err(CtapError::InvalidParameter(_))
        ));
        assert!(matches!(
            ctap.delete_resident_credential(TEST_PIN, "github.com", &[]),
            Err(CtapError::InvalidParameter(_))
        ));
    }

    #[test]
    fn resident_enumeration_groups_and_filters() {
        let mut ctap = client(authenticator_with_residents());
        let all = ctap.resident_credentials(TEST_PIN, None).unwrap();
        assert_eq!(all.len(), 2);
        let github = all
            .iter()
            .find(|rp| rp.rp.id == "github.com")
            .expect("缺少 github.com");
        assert_eq!(github.credentials.len(), 2);
        let names: Vec<&str> = github
            .credentials
            .iter()
            .filter_map(|c| c.user.name.as_deref())
            .collect();
        assert!(names.contains(&"alice") && names.contains(&"bob"));
        assert_eq!(github.rp_id_hash, sha256(b"github.com"));

        let filtered = ctap
            .resident_credentials(TEST_PIN, Some("example.com"))
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].rp.id, "example.com");
        assert_eq!(filtered[0].credentials.len(), 1);

        let none = ctap
            .resident_credentials(TEST_PIN, Some("missing.example"))
            .unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn resident_enumeration_empty_store() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        assert!(ctap
            .resident_credentials(TEST_PIN, None)
            .unwrap()
            .is_empty());
    }

    /// 规范/真机固件形态：RP entity 与 user entity 使用文本键，
    /// credentialID 是 `PublicKeyCredentialDescriptor` map。
    #[test]
    fn resident_credential_parses_spec_entities() {
        let rp_value = Value::Map(vec![
            (text("id"), text("example.com")),
            (text("name"), text("Example")),
        ]);
        let rp = parse_rp_entity(&rp_value);
        assert_eq!(rp.id, "example.com");
        assert_eq!(rp.name.as_deref(), Some("Example"));

        let cred_value = Value::Map(vec![
            (
                unsigned(6),
                Value::Map(vec![
                    (text("id"), bytes(b"user-1")),
                    (text("name"), text("alice")),
                    (text("displayName"), text("Alice")),
                ]),
            ),
            (
                unsigned(7),
                Value::Map(vec![
                    (text("id"), bytes(&[1, 2, 3])),
                    (text("type"), text("public-key")),
                ]),
            ),
            (unsigned(10), unsigned(2)),
            (unsigned(11), bytes(&[9u8; 32])),
            (unsigned(12), Value::Bool(true)),
        ]);
        // 经过 CBOR 编解码，模拟真机响应到解析器的完整路径。
        let cred_value = cbor_decode(&cbor_encode(&cred_value).unwrap()).unwrap();
        let parsed = parse_resident_credential(&cred_value, &rp);
        assert_eq!(parsed.rp, rp);
        assert_eq!(parsed.user.id, b"user-1".to_vec());
        assert_eq!(parsed.user.name.as_deref(), Some("alice"));
        assert_eq!(parsed.user.display_name.as_deref(), Some("Alice"));
        assert_eq!(parsed.credential_id, vec![1, 2, 3]);
        assert_eq!(parsed.cred_protect, Some(2));
        assert!(parsed.has_large_blob_key);
        assert_eq!(parsed.third_party_payment, Some(true));
    }

    /// credentialID 兼容裸 bytes 与整数键 descriptor 两种形态。
    #[test]
    fn resident_credential_accepts_map_and_raw_credential_id() {
        let rp = RelyingParty::default();
        let map_form = Value::Map(vec![(
            unsigned(7),
            Value::Map(vec![
                (text("id"), bytes(&[4, 5, 6])),
                (text("type"), text("public-key")),
            ]),
        )]);
        assert_eq!(
            parse_resident_credential(&map_form, &rp).credential_id,
            vec![4, 5, 6]
        );

        let raw_form = Value::Map(vec![(unsigned(7), bytes(&[7, 8, 9]))]);
        assert_eq!(
            parse_resident_credential(&raw_form, &rp).credential_id,
            vec![7, 8, 9]
        );

        let legacy_form = Value::Map(vec![(
            unsigned(7),
            cbor_map(vec![(1, bytes(&[10, 11])), (2, text("public-key"))]),
        )]);
        assert_eq!(
            parse_resident_credential(&legacy_form, &rp).credential_id,
            vec![10, 11]
        );
    }

    /// 旧版代码假定的整数子键仍可解析（向后兼容）。
    #[test]
    fn resident_credential_parses_legacy_integer_entities() {
        let rp = parse_rp_entity(&cbor_map(vec![
            (2, text("legacy.example")),
            (3, text("Legacy")),
        ]));
        assert_eq!(rp.id, "legacy.example");
        assert_eq!(rp.name.as_deref(), Some("Legacy"));

        let user = parse_user_entity(&cbor_map(vec![
            (1, bytes(&[1, 2])),
            (2, text("bob")),
            (3, text("Bob")),
        ]));
        assert_eq!(user.id, vec![1, 2]);
        assert_eq!(user.name.as_deref(), Some("bob"));
        assert_eq!(user.display_name.as_deref(), Some("Bob"));
    }

    // -------------------------------------------------------------------
    // authenticatorConfig
    // -------------------------------------------------------------------

    #[test]
    fn config_toggle_always_uv_request() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        assert!(!ctap.info().unwrap().supports("alwaysUv"));
        ctap.toggle_always_uv(TEST_PIN).unwrap();
        assert!(ctap.transport().always_uv);
        let request = ctap
            .transport()
            .request_with_sub(CMD_CONFIG, config_cmd::TOGGLE_ALWAYS_UV);
        assert_eq!(map_get_uint(request, 2), None, "toggle 不应带参数");
        assert_eq!(map_get_uint(request, 3), Some(2));
        // refresh_info 后应反映新状态。
        assert!(ctap.info().unwrap().supports("alwaysUv"));
    }

    #[test]
    fn config_set_min_pin_length_request() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        ctap.set_min_pin_length(
            TEST_PIN,
            MinPinLengthUpdate {
                min_pin_length: 8,
                force_change_pin: true,
                pin_complexity_policy: true,
            },
        )
        .unwrap();
        let auth = ctap.transport();
        assert_eq!(auth.min_pin_length, 8);
        assert!(auth.pin_complexity_policy);
        let request = auth.request_with_sub(CMD_CONFIG, config_cmd::SET_MIN_PIN_LENGTH);
        let params = map_get(request, 2).expect("缺少 subCommandParams");
        assert_eq!(
            map_get_uint(params, min_pin_param::NEW_MIN_PIN_LENGTH),
            Some(8)
        );
        assert_eq!(
            map_get_bool(params, min_pin_param::FORCE_CHANGE_PIN),
            Some(true)
        );
        assert_eq!(
            map_get_bool(params, min_pin_param::PIN_COMPLEXITY_POLICY),
            Some(true)
        );
    }

    #[test]
    fn config_set_min_pin_length_omits_disabled_policy() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        ctap.set_min_pin_length(
            TEST_PIN,
            MinPinLengthUpdate {
                min_pin_length: 6,
                force_change_pin: false,
                pin_complexity_policy: false,
            },
        )
        .unwrap();
        let request = ctap
            .transport()
            .request_with_sub(CMD_CONFIG, config_cmd::SET_MIN_PIN_LENGTH);
        let params = map_get(request, 2).unwrap();
        assert_eq!(
            map_get_bool(params, min_pin_param::FORCE_CHANGE_PIN),
            Some(false)
        );
        assert_eq!(
            map_get_bool(params, min_pin_param::PIN_COMPLEXITY_POLICY),
            None
        );
    }

    #[test]
    fn config_set_min_pin_length_validates_range() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        for length in [3, 64] {
            assert!(matches!(
                ctap.set_min_pin_length(
                    TEST_PIN,
                    MinPinLengthUpdate {
                        min_pin_length: length,
                        force_change_pin: false,
                        pin_complexity_policy: false,
                    }
                ),
                Err(CtapError::InvalidParameter(_))
            ));
        }
    }

    // -------------------------------------------------------------------
    // reset 强确认
    // -------------------------------------------------------------------

    #[test]
    fn reset_requires_confirmation_text() {
        let mut ctap = client(ScriptedAuthenticator::with_pin(TEST_PIN));
        for wrong in ["", "reset", "Reset", "yes"] {
            let err = ctap.reset(wrong).unwrap_err();
            assert!(
                matches!(err, CtapError::ConfirmationRequired(t) if t == "RESET"),
                "输入 {wrong:?} 应被拒绝"
            );
        }
        assert!(ctap.transport().reset_count == 0);
        assert!(!ctap.transport().commands().contains(&CMD_RESET));

        // 前后空白允许，大小写必须精确。
        ctap.reset(" RESET\n").unwrap();
        assert_eq!(ctap.transport().reset_count, 1);
        assert!(ctap.transport().pin.is_none());
        // reset 后 getInfo 缓存失效，重新查询返回 clientPin=false。
        assert!(!ctap.info().unwrap().pin_set());
    }

    #[test]
    fn check_confirmation_trims_but_is_case_sensitive() {
        assert!(check_confirmation(" RESET ", "RESET").is_ok());
        assert!(check_confirmation("Reset", "RESET").is_err());
    }

    // -------------------------------------------------------------------------
    // 错误映射
    // -------------------------------------------------------------------------

    #[test]
    fn transport_status_maps_to_ctap_error() {
        struct ErrorTransport;
        impl Transport for ErrorTransport {
            fn send(&mut self, _command: u8, _request: &[u8]) -> Result<Vec<u8>> {
                Ok(vec![status::PIN_BLOCKED])
            }
        }
        let mut ctap = Ctap2Client::new(ErrorTransport);
        assert!(matches!(
            ctap.info(),
            Err(CtapError::Status(status::PIN_BLOCKED, _))
        ));
    }

    #[test]
    fn empty_transport_response_is_error() {
        struct EmptyTransport;
        impl Transport for EmptyTransport {
            fn send(&mut self, _command: u8, _request: &[u8]) -> Result<Vec<u8>> {
                Ok(Vec::new())
            }
        }
        let mut ctap = Ctap2Client::new(EmptyTransport);
        assert!(matches!(ctap.info(), Err(CtapError::Transport(_))));
    }
}
