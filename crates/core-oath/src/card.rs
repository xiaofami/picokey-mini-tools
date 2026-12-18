//! YKOATH over CCID/PCSC：APDU 协议、凭据管理与 access code。
//!
//! 设备访问经 [`CcidCard`] trait（真实 PC/SC 或 fake）；
//! 上层 [`OathCard`] 只处理 APDU/TLV 与领域状态，可在无设备环境完整测试。
//!
//! 安全约定：
//! - access code 保存在 `Zeroizing<String>` 中，`Debug` 永远不显示；
//! - 错误文本只包含 SW、长度、tag 等结构信息，不包含 secret / access code；
//! - secret 在写入 APDU 前由调用方以 `Zeroizing` 持有。

use std::fmt;

use core_crypto::secret::constant_time_eq;
use zeroize::Zeroizing;

use crate::otp::{
    decode_secret, hmac, parse_otpauth_uri, remaining_seconds, totp_step, OathAlgorithm, OathKind,
    OtpAuthUri,
};
use crate::{OathError, Result};

// ---------------------------------------------------------------------------
// YKOATH 常量（与 scripts/picokey-oath 和固件一致）
// ---------------------------------------------------------------------------

/// OATH applet AID。
pub const OATH_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];

pub const INS_SELECT: u8 = 0xA4;
pub const INS_PUT: u8 = 0x01;
pub const INS_DELETE: u8 = 0x02;
pub const INS_SET_CODE: u8 = 0x03;
pub const INS_RESET: u8 = 0x04;
pub const INS_RENAME: u8 = 0x05;
pub const INS_LIST: u8 = 0xA1;
pub const INS_CALCULATE: u8 = 0xA2;
pub const INS_VALIDATE: u8 = 0xA3;
pub const INS_SEND_REMAINING: u8 = 0xA5;

pub const TAG_NAME: u16 = 0x71;
pub const TAG_NAME_LIST: u16 = 0x72;
pub const TAG_KEY: u16 = 0x73;
pub const TAG_CHALLENGE: u16 = 0x74;
pub const TAG_RESPONSE: u16 = 0x75;
pub const TAG_T_RESPONSE: u16 = 0x76;
pub const TAG_PROPERTY: u16 = 0x78;
pub const TAG_T_VERSION: u16 = 0x79;
pub const TAG_IMF: u16 = 0x7A;
pub const TAG_ALGO: u16 = 0x7B;

pub const PROP_INC: u8 = 0x01;
pub const PROP_TOUCH: u8 = 0x02;

/// 默认 TOTP 周期（秒）。
pub const DEFAULT_PERIOD: u32 = 30;
/// TOTP 周期提示（YKOATH 不存储 period）。
pub const PERIOD_HINT: &str =
    "提示: YKOATH 不存储 period，设备默认按 30 秒计；可用 period 参数指定。";

/// 状态字对应的中文说明。
pub fn sw_message(sw: u16) -> &'static str {
    match sw {
        0x9000 => "成功",
        0x6100 => "还有响应数据",
        0x6982 => "需要 access code/PIN 验证",
        0x6985 => "条件不满足",
        0x6984 => "凭据/参数不存在或无效",
        0x6A80 => "参数错误",
        0x6A84 => "存储已满",
        0x6D00 => "不支持该指令",
        0x6700 => "长度错误",
        0x6A82 => "未找到应用",
        _ => "未知状态",
    }
}

// ---------------------------------------------------------------------------
// APDU
// ---------------------------------------------------------------------------

/// 一次 APDU 交换的响应。
#[derive(Clone, PartialEq, Eq)]
pub struct ApduResponse {
    pub data: Vec<u8>,
    pub sw: u16,
}

impl fmt::Debug for ApduResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApduResponse")
            .field("data_len", &self.data.len())
            .field("sw", &format_args!("0x{:04X}", self.sw))
            .finish()
    }
}

impl ApduResponse {
    pub fn new(data: Vec<u8>, sw: u16) -> Self {
        Self { data, sw }
    }

    pub fn ok(data: Vec<u8>) -> Self {
        Self { data, sw: 0x9000 }
    }

    pub fn is_ok(&self) -> bool {
        self.sw == 0x9000
    }
}

/// 智能卡传输抽象：发送完整 APDU，返回数据 + SW。
pub trait CcidCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<ApduResponse>;

    /// 读卡器名称（真实后端可覆盖）。
    fn reader_name(&self) -> Option<&str> {
        None
    }
}

fn build_apdu(ins: u8, p1: u8, p2: u8, data: Option<&[u8]>, le: Option<u8>) -> Result<Vec<u8>> {
    let mut apdu = vec![0x00, ins, p1, p2];
    match data {
        Some(d) if !d.is_empty() => {
            if d.len() > 255 {
                return Err(OathError::Format(
                    "APDU 数据过长（当前实现限制 255 字节）".into(),
                ));
            }
            apdu.push(d.len() as u8);
            apdu.extend_from_slice(d);
            if let Some(le) = le {
                apdu.push(le);
            }
        }
        _ => {
            if let Some(le) = le {
                apdu.push(le);
            }
        }
    }
    Ok(apdu)
}

// ---------------------------------------------------------------------------
// TLV
// ---------------------------------------------------------------------------

/// 编码一个 TLV（单字节 tag，长度支持短格式与 0x81/0x82）。
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 3);
    out.push(tag);
    let n = value.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.push(0x81);
        out.push(n as u8);
    } else {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    out.extend_from_slice(value);
    out
}

/// 严格解析 TLV 序列；截断时返回格式错误（不猜测剩余内容）。
pub fn parse_tlvs(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let mut tag = data[i] as u16;
        i += 1;
        if tag & 0x1F == 0x1F {
            if i >= data.len() {
                return Err(OathError::Format("TLV 双字节 tag 截断".into()));
            }
            tag = (tag << 8) | data[i] as u16;
            i += 1;
        }
        if i >= data.len() {
            return Err(OathError::Format("TLV 缺少长度字段".into()));
        }
        let mut len = data[i] as usize;
        i += 1;
        if len == 0x81 {
            if i >= data.len() {
                return Err(OathError::Format("TLV 0x81 长度字段截断".into()));
            }
            len = data[i] as usize;
            i += 1;
        } else if len == 0x82 {
            if i + 2 > data.len() {
                return Err(OathError::Format("TLV 0x82 长度字段截断".into()));
            }
            len = ((data[i] as usize) << 8) | data[i + 1] as usize;
            i += 2;
        }
        if i + len > data.len() {
            return Err(OathError::Format(format!(
                "TLV 值截断: tag=0x{tag:02X} len={len} remaining={}",
                data.len() - i
            )));
        }
        out.push((tag, data[i..i + len].to_vec()));
        i += len;
    }
    Ok(out)
}

/// 取第一个匹配 tag 的值。
pub fn first_tag(items: &[(u16, Vec<u8>)], tag: u16) -> Option<&[u8]> {
    items
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, v)| v.as_slice())
}

// ---------------------------------------------------------------------------
// 领域结构
// ---------------------------------------------------------------------------

/// SELECT 返回的 OATH 应用信息。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OathInfo {
    pub version: Option<String>,
    pub card_name: Option<String>,
    /// access code 已启用时设备给出的 challenge。
    pub challenge: Option<Vec<u8>>,
    pub algorithm: Option<OathAlgorithm>,
}

impl OathInfo {
    pub fn access_code_protected(&self) -> bool {
        self.challenge.is_some()
    }
}

/// LIST 返回的凭据摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OathCredential {
    pub name: String,
    pub kind: OathKind,
    pub algorithm: Option<OathAlgorithm>,
    /// KEY 载荷首字节（类型位 + 算法位）。
    pub raw_type: u8,
}

/// CALCULATE 返回的验证码。
#[derive(Clone, PartialEq, Eq)]
pub struct OathCode {
    pub name: String,
    pub code: Zeroizing<String>,
    pub kind: OathKind,
    pub digits: u8,
    /// TOTP 剩余秒数；HOTP 为 `None`。
    pub remaining: Option<u32>,
    /// HOTP 推进后的计数器；TOTP 为 `None`。
    pub counter: Option<u64>,
}

impl fmt::Debug for OathCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OathCode")
            .field("name", &self.name)
            .field("code", &"<已隐藏>")
            .field("kind", &self.kind)
            .field("digits", &self.digits)
            .field("remaining", &self.remaining)
            .field("counter", &self.counter)
            .finish()
    }
}

/// 新增/更新凭据的参数。
#[derive(Clone, PartialEq, Eq)]
pub struct OathCredentialSpec {
    pub name: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub kind: OathKind,
    pub algorithm: OathAlgorithm,
    pub digits: u8,
    pub counter: u64,
    pub touch: bool,
}

impl fmt::Debug for OathCredentialSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OathCredentialSpec")
            .field("name", &self.name)
            .field("secret_len", &self.secret.len())
            .field("kind", &self.kind)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("counter", &self.counter)
            .field("touch", &self.touch)
            .finish()
    }
}

impl OathCredentialSpec {
    /// 从文本 secret 构造（Base32 或十六进制）。
    #[allow(clippy::too_many_arguments)]
    pub fn from_secret_text(
        name: impl Into<String>,
        secret: &str,
        is_hex: bool,
        kind: OathKind,
        algorithm: OathAlgorithm,
        digits: u8,
        counter: u64,
        touch: bool,
    ) -> Result<Self> {
        if digits != 6 && digits != 8 {
            return Err(OathError::InvalidDigits(digits));
        }
        Ok(Self {
            name: name.into(),
            secret: decode_secret(secret, is_hex)?,
            kind,
            algorithm,
            digits,
            counter,
            touch,
        })
    }

    /// 从 otpauth URI 构造；`issuer_override` 可补充 issuer 前缀。
    pub fn from_uri(uri: &str, issuer_override: Option<&str>) -> Result<Self> {
        let parsed = parse_otpauth_uri(uri)?;
        Self::from_parsed_uri(&parsed, issuer_override)
    }

    pub fn from_parsed_uri(parsed: &OtpAuthUri, issuer_override: Option<&str>) -> Result<Self> {
        let mut name = parsed.account_name();
        if let Some(issuer) = issuer_override {
            if !name.contains(':') {
                name = format!("{issuer}:{name}");
            }
        }
        Ok(Self {
            name,
            secret: decode_secret(&parsed.secret, false)?,
            kind: parsed.kind,
            algorithm: parsed.algorithm,
            digits: parsed.digits,
            counter: parsed.counter,
            touch: false,
        })
    }
}

// ---------------------------------------------------------------------------
// OathCard
// ---------------------------------------------------------------------------

/// YKOATH 高层会话。
pub struct OathCard<C: CcidCard> {
    card: C,
    info: OathInfo,
    access_code: Option<Zeroizing<String>>,
    /// 已用当前 access code 完成验证。
    validated: bool,
}

impl<C: CcidCard> fmt::Debug for OathCard<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OathCard")
            .field("info", &self.info)
            .field(
                "access_code",
                &self.access_code.as_ref().map(|_| "<已隐藏>"),
            )
            .field("validated", &self.validated)
            .finish()
    }
}

impl<C: CcidCard> OathCard<C> {
    pub fn new(card: C) -> Self {
        Self {
            card,
            info: OathInfo::default(),
            access_code: None,
            validated: false,
        }
    }

    pub fn card(&self) -> &C {
        &self.card
    }

    pub fn card_mut(&mut self) -> &mut C {
        &mut self.card
    }

    pub fn info(&self) -> &OathInfo {
        &self.info
    }

    pub fn reader_name(&self) -> Option<&str> {
        self.card.reader_name()
    }

    /// 发送 APDU，并自动处理 0x61XX（SEND REMAINING）。
    fn exchange(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        let mut next = apdu.to_vec();
        for _ in 0..64 {
            let response = self.card.transmit(&next)?;
            data.extend_from_slice(&response.data);
            if response.sw == 0x9000 {
                return Ok(data);
            }
            if response.sw & 0xFF00 == 0x6100 {
                next = vec![0x00, INS_SEND_REMAINING, 0x00, 0x00, 0x00];
                continue;
            }
            return Err(OathError::Status(
                sw_message(response.sw).to_string(),
                response.sw,
            ));
        }
        Err(OathError::Format(
            "APDU 分片过多（疑似设备未正确结束响应）".into(),
        ))
    }

    /// SELECT OATH applet 并刷新 [`OathInfo`]。
    pub fn connect(&mut self) -> Result<OathInfo> {
        let apdu = build_apdu(INS_SELECT, 0x04, 0x00, Some(&OATH_AID), Some(0x00))?;
        let response = self.exchange(&apdu)?;
        let items = parse_tlvs(&response)?;
        let version = first_tag(&items, TAG_T_VERSION).map(|v| {
            v.iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(".")
        });
        let card_name =
            first_tag(&items, TAG_NAME).map(|v| String::from_utf8_lossy(v).into_owned());
        let challenge = first_tag(&items, TAG_CHALLENGE).map(|v| v.to_vec());
        let algorithm = first_tag(&items, TAG_ALGO)
            .and_then(|v| v.first().copied())
            .and_then(OathAlgorithm::from_id);
        self.info = OathInfo {
            version,
            card_name,
            challenge,
            algorithm,
        };
        // 重新连接后之前的验证状态失效。
        self.validated = false;
        Ok(self.info.clone())
    }

    fn algorithm(&self) -> OathAlgorithm {
        self.info.algorithm.unwrap_or(OathAlgorithm::Sha1)
    }

    /// 寄存器上的 access code 是否已通过验证（或设备未启用 access code）。
    pub fn is_unlocked(&self) -> bool {
        !self.info.access_code_protected() || self.validated
    }

    /// 设置本次会话使用的 access code，并在设备要求时验证。
    pub fn unlock(&mut self, code: &str) -> Result<()> {
        if code.is_empty() {
            return Err(OathError::AccessCodeInvalid);
        }
        if self.info.challenge.is_none() {
            self.access_code = Some(Zeroizing::new(code.to_string()));
            self.validated = true;
            return Ok(());
        }
        let challenge = self.info.challenge.clone().unwrap_or_default();
        let algorithm = self.algorithm();
        let response = hmac(code.as_bytes(), &challenge, algorithm);
        let client_challenge = random_challenge()?;
        let payload = [
            tlv(TAG_CHALLENGE as u8, &client_challenge),
            tlv(TAG_RESPONSE as u8, &response),
        ]
        .concat();
        let apdu = build_apdu(INS_VALIDATE, 0x00, 0x00, Some(&payload), Some(0x00))?;
        let out = self.exchange(&apdu).map_err(|e| match e {
            OathError::Status(_, 0x6982) => OathError::AccessCodeInvalid,
            other => other,
        })?;
        let items = parse_tlvs(&out)?;
        if let Some(returned) = first_tag(&items, TAG_RESPONSE) {
            let expected = hmac(code.as_bytes(), &client_challenge, algorithm);
            if !constant_time_eq(returned, &expected) {
                return Err(OathError::AccessCodeInvalid);
            }
        }
        self.access_code = Some(Zeroizing::new(code.to_string()));
        self.validated = true;
        self.info.challenge = None;
        Ok(())
    }

    /// 清除会话中的 access code 与验证状态。
    pub fn lock(&mut self) {
        self.access_code = None;
        self.validated = false;
    }

    fn require_unlocked(&self) -> Result<()> {
        if self.is_unlocked() {
            Ok(())
        } else {
            Err(OathError::AccessCodeRequired)
        }
    }

    /// 列出凭据。
    pub fn list(&mut self) -> Result<Vec<OathCredential>> {
        self.require_unlocked()?;
        let apdu = build_apdu(INS_LIST, 0x00, 0x00, None, Some(0x00))?;
        let data = self.exchange(&apdu)?;
        let items = parse_tlvs(&data)?;
        let mut out = Vec::new();
        for (tag, value) in items {
            if tag != TAG_NAME_LIST || value.is_empty() {
                continue;
            }
            let raw_type = value[0];
            let name = String::from_utf8_lossy(&value[1..]).into_owned();
            let kind = OathKind::from_type_byte(raw_type)
                .ok_or_else(|| OathError::Format(format!("凭据 {name} 的类型不受支持")))?;
            let algorithm = OathAlgorithm::from_id(raw_type & 0x0F);
            out.push(OathCredential {
                name,
                kind,
                algorithm,
                raw_type,
            });
        }
        Ok(out)
    }

    /// 新增或更新凭据。
    pub fn add(&mut self, spec: &OathCredentialSpec) -> Result<()> {
        self.require_unlocked()?;
        if spec.name.is_empty() {
            return Err(OathError::Format("账户名不能为空".into()));
        }
        if spec.secret.is_empty() {
            return Err(OathError::InvalidSecret);
        }
        if spec.digits != 6 && spec.digits != 8 {
            return Err(OathError::InvalidDigits(spec.digits));
        }
        let type_byte = spec.kind.type_byte() | spec.algorithm.id();
        let mut key_data = Zeroizing::new(Vec::with_capacity(spec.secret.len() + 2));
        key_data.push(type_byte);
        key_data.push(spec.digits);
        key_data.extend_from_slice(&spec.secret);

        let mut payload = tlv(TAG_NAME as u8, spec.name.as_bytes());
        payload.extend_from_slice(&tlv(TAG_KEY as u8, &key_data));
        if spec.touch {
            payload.extend_from_slice(&tlv(TAG_PROPERTY as u8, &[PROP_TOUCH]));
        }
        if spec.kind == OathKind::Hotp {
            payload.extend_from_slice(&tlv(TAG_IMF as u8, &spec.counter.to_be_bytes()));
        }
        let apdu = build_apdu(INS_PUT, 0x00, 0x00, Some(&payload), None)?;
        self.exchange(&apdu)?;
        Ok(())
    }

    /// 从 otpauth URI 新增凭据。
    pub fn add_from_uri(&mut self, uri: &str, issuer_override: Option<&str>) -> Result<()> {
        let parsed = parse_otpauth_uri(uri)?;
        let spec = OathCredentialSpec::from_parsed_uri(&parsed, issuer_override)?;
        self.add(&spec)
    }

    /// 删除凭据。
    pub fn delete(&mut self, name: &str) -> Result<()> {
        self.require_unlocked()?;
        if !self.list()?.iter().any(|c| c.name == name) {
            return Err(OathError::NotFound(name.to_string()));
        }
        let payload = tlv(TAG_NAME as u8, name.as_bytes());
        let apdu = build_apdu(INS_DELETE, 0x00, 0x00, Some(&payload), None)?;
        self.exchange(&apdu)?;
        Ok(())
    }

    /// 重命名凭据。
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        self.require_unlocked()?;
        if new.is_empty() {
            return Err(OathError::Format("新账户名不能为空".into()));
        }
        if !self.list()?.iter().any(|c| c.name == old) {
            return Err(OathError::NotFound(old.to_string()));
        }
        let mut payload = tlv(TAG_NAME as u8, old.as_bytes());
        payload.extend_from_slice(&tlv(TAG_NAME as u8, new.as_bytes()));
        let apdu = build_apdu(INS_RENAME, 0x00, 0x00, Some(&payload), None)?;
        self.exchange(&apdu)?;
        Ok(())
    }

    /// 在指定时间生成验证码（TOTP 用当前时间步，HOTP 用设备计数器）。
    pub fn code_at(&mut self, name: &str, period: u32, unix_time: u64) -> Result<OathCode> {
        self.require_unlocked()?;
        let credential = self
            .list()?
            .into_iter()
            .find(|c| c.name == name)
            .ok_or_else(|| OathError::NotFound(name.to_string()))?;
        let challenge: [u8; 8] = match credential.kind {
            OathKind::Totp => totp_step(unix_time, period).to_be_bytes(),
            OathKind::Hotp => 0u64.to_be_bytes(),
        };
        let payload = [
            tlv(TAG_CHALLENGE as u8, &challenge),
            tlv(TAG_NAME as u8, name.as_bytes()),
        ]
        .concat();
        let apdu = build_apdu(INS_CALCULATE, 0x00, 0x01, Some(&payload), Some(0x00))?;
        let out = self.exchange(&apdu)?;
        let items = parse_tlvs(&out)?;
        let value = first_tag(&items, TAG_T_RESPONSE)
            .or_else(|| first_tag(&items, TAG_RESPONSE))
            .ok_or_else(|| OathError::Format("无法解析验证码响应".into()))?;
        if value.len() < 5 {
            return Err(OathError::Format("验证码响应长度不足".into()));
        }
        let digits = value[0];
        if digits != 6 && digits != 8 {
            return Err(OathError::InvalidDigits(digits));
        }
        let raw = u32::from_be_bytes([value[1], value[2], value[3], value[4]]);
        let code = raw % 10u32.pow(digits as u32);
        let remaining = match credential.kind {
            OathKind::Totp => Some(remaining_seconds(unix_time, period)),
            OathKind::Hotp => None,
        };
        let counter = first_tag(&items, TAG_IMF)
            .filter(|v| v.len() == 8)
            .map(|v| {
                let mut b = [0u8; 8];
                b.copy_from_slice(v);
                u64::from_be_bytes(b)
            });
        Ok(OathCode {
            name: name.to_string(),
            code: Zeroizing::new(format!("{code:0width$}", width = digits as usize)),
            kind: credential.kind,
            digits,
            remaining,
            counter,
        })
    }

    /// 用系统时钟生成验证码。
    pub fn code_now(&mut self, name: &str, period: u32) -> Result<OathCode> {
        self.code_at(name, period, unix_now())
    }

    /// 为所有凭据生成验证码（可选过滤）。
    pub fn code_all(&mut self, period: u32, unix_time: u64) -> Result<Vec<OathCode>> {
        let names: Vec<String> = self.list()?.into_iter().map(|c| c.name).collect();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            out.push(self.code_at(&name, period, unix_time)?);
        }
        Ok(out)
    }

    /// 设置/修改 access code。
    pub fn set_access_code(&mut self, new_code: &str, algorithm: OathAlgorithm) -> Result<()> {
        if new_code.is_empty() {
            return Err(OathError::AccessCodeInvalid);
        }
        if self.info.access_code_protected() && !self.validated {
            return Err(OathError::AccessCodeRequired);
        }
        let challenge = random_challenge()?;
        let response = hmac(new_code.as_bytes(), &challenge, algorithm);
        let mut key = Zeroizing::new(Vec::with_capacity(new_code.len() + 1));
        key.push(algorithm.id());
        key.extend_from_slice(new_code.as_bytes());
        let payload = [
            tlv(TAG_KEY as u8, &key),
            tlv(TAG_CHALLENGE as u8, &challenge),
            tlv(TAG_RESPONSE as u8, &response),
        ]
        .concat();
        let apdu = build_apdu(INS_SET_CODE, 0x00, 0x00, Some(&payload), None)?;
        self.exchange(&apdu)?;
        self.access_code = Some(Zeroizing::new(new_code.to_string()));
        self.validated = true;
        self.info.challenge = None;
        self.info.algorithm = Some(algorithm);
        Ok(())
    }

    /// 清除 access code（需先验证旧 code）。
    pub fn clear_access_code(&mut self) -> Result<()> {
        if self.info.access_code_protected() && !self.validated {
            return Err(OathError::AccessCodeRequired);
        }
        let apdu = build_apdu(INS_SET_CODE, 0x00, 0x00, None, None)?;
        self.exchange(&apdu)?;
        self.access_code = None;
        self.validated = true;
        self.info.challenge = None;
        Ok(())
    }

    /// 清空所有 OATH 凭据与 access code；需要文字强确认。
    pub fn reset(&mut self, confirmation: &str) -> Result<()> {
        if confirmation.trim() != crate::RESET_CONFIRM_TEXT {
            return Err(OathError::ConfirmationRequired(crate::RESET_CONFIRM_TEXT));
        }
        let sel = build_apdu(INS_SELECT, 0x04, 0x00, Some(&OATH_AID), Some(0x00))?;
        self.exchange(&sel)?;
        let apdu = build_apdu(INS_RESET, 0xDE, 0xAD, None, None)?;
        self.exchange(&apdu)?;
        self.info = OathInfo::default();
        self.access_code = None;
        self.validated = true;
        Ok(())
    }
}

/// 生成 8 字节 challenge。
///
/// 用于 access code 验证（响应是对 challenge 的 HMAC），必须来自 CSPRNG：
/// Python 参考实现用 `os.urandom(8)`。不可用时直接报错，绝不回退到
/// 时间/PID 等可预测值。
fn random_challenge() -> Result<[u8; 8]> {
    let mut out = [0u8; 8];
    getrandom::getrandom(&mut out)
        .map_err(|e| OathError::Transport(format!("无法获取系统随机数: {e}")))?;
    Ok(out)
}

/// 当前 Unix 时间（秒）。
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_roundtrip_short_and_long() {
        let short = tlv(TAG_NAME as u8, b"abc");
        assert_eq!(short, vec![0x71, 3, b'a', b'b', b'c']);
        let long_value = vec![0x42u8; 200];
        let encoded = tlv(TAG_KEY as u8, &long_value);
        assert_eq!(encoded[..3], [0x73, 0x81, 200]);
        let parsed = parse_tlvs(&encoded).unwrap();
        assert_eq!(parsed, vec![(TAG_KEY, long_value)]);
    }

    #[test]
    fn tlv_parse_rejects_truncation() {
        assert!(parse_tlvs(&[0x71]).is_err());
        assert!(parse_tlvs(&[0x71, 3, 1]).is_err());
        assert!(parse_tlvs(&[0x71, 0x82, 0]).is_err());
    }

    #[test]
    fn apdu_building_matches_python_exchange() {
        // SELECT: 00 A4 04 00 07 AID 00
        let select = build_apdu(INS_SELECT, 0x04, 0x00, Some(&OATH_AID), Some(0)).unwrap();
        assert_eq!(&select[..5], &[0x00, 0xA4, 0x04, 0x00, 0x07]);
        assert_eq!(select.len(), 5 + 7 + 1);
        assert_eq!(*select.last().unwrap(), 0x00);
        // LIST: 00 A1 00 00 00
        let list = build_apdu(INS_LIST, 0, 0, None, Some(0)).unwrap();
        assert_eq!(list, vec![0x00, 0xA1, 0x00, 0x00, 0x00]);
        // CALCULATE: 00 A2 00 01 len data 00
        let calc = build_apdu(INS_CALCULATE, 0, 1, Some(&[0x74, 1, 0]), Some(0)).unwrap();
        assert_eq!(calc, vec![0x00, 0xA2, 0x00, 0x01, 3, 0x74, 1, 0, 0]);
    }

    #[test]
    fn apdu_rejects_oversized_data() {
        assert!(build_apdu(INS_PUT, 0, 0, Some(&[0u8; 256]), None).is_err());
    }

    #[test]
    fn sw_messages_are_chinese() {
        assert_eq!(sw_message(0x9000), "成功");
        assert!(sw_message(0x6982).contains("access code"));
    }

    #[test]
    fn random_challenge_comes_from_csprng() {
        // 8 字节随机值连续两次相同的概率为 2^-64，可视为不会发生。
        let first = random_challenge().unwrap();
        let second = random_challenge().unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), 8);
    }

    #[test]
    fn spec_debug_hides_secret() {
        let spec = OathCredentialSpec::from_secret_text(
            "GitHub",
            "JBSWY3DPEHPK3PXP",
            false,
            OathKind::Totp,
            OathAlgorithm::Sha1,
            6,
            0,
            false,
        )
        .unwrap();
        let text = format!("{spec:?}");
        assert!(!text.contains("JBSWY3DP"));
        assert!(text.contains("secret_len"));
    }
}
