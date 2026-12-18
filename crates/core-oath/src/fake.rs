//! 内存版 `CcidCard`：模拟 YKOATH applet 的 APDU 行为。
//!
//! 用于无读卡器/无 pcscd 环境下的单元测试与 GUI 注入。日志只记录
//! `INS/P1/P2/data 长度`，不记录 APDU 数据，避免 secret 泄漏。

use std::fmt;

use zeroize::Zeroizing;

use crate::card::{
    first_tag, parse_tlvs, tlv, ApduResponse, CcidCard, OATH_AID, PROP_TOUCH, TAG_CHALLENGE,
    TAG_IMF, TAG_KEY, TAG_NAME, TAG_NAME_LIST, TAG_PROPERTY, TAG_RESPONSE, TAG_T_RESPONSE,
    TAG_T_VERSION,
};
use crate::otp::{hmac, OathAlgorithm, OathKind};
use crate::{OathError, Result, DEFAULT_PERIOD};

/// 一次 APDU 的结构化记录（不含数据内容）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeApdu {
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data_len: usize,
}

#[derive(Clone)]
struct FakeCredential {
    name: String,
    type_byte: u8,
    digits: u8,
    secret: Zeroizing<Vec<u8>>,
    counter: u64,
    touch: bool,
}

impl fmt::Debug for FakeCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeCredential")
            .field("name", &self.name)
            .field("type_byte", &self.type_byte)
            .field("digits", &self.digits)
            .field("secret_len", &self.secret.len())
            .field("counter", &self.counter)
            .field("touch", &self.touch)
            .finish()
    }
}

/// 可注入的 fake OATH 卡。
#[derive(Clone)]
pub struct FakeCard {
    credentials: Vec<FakeCredential>,
    access_code: Option<Zeroizing<String>>,
    access_algorithm: OathAlgorithm,
    challenge: Option<[u8; 8]>,
    challenge_counter: u64,
    validated: bool,
    selected: bool,
    time: u64,
    chunk_size: Option<usize>,
    pending: Vec<u8>,
    fail_next: Option<u16>,
    apdu_log: Vec<FakeApdu>,
    puts: Vec<String>,
}

impl fmt::Debug for FakeCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeCard")
            .field("credentials", &self.credentials)
            .field(
                "access_code",
                &self.access_code.as_ref().map(|_| "<已隐藏>"),
            )
            .field("validated", &self.validated)
            .field("selected", &self.selected)
            .field("time", &self.time)
            .field("chunk_size", &self.chunk_size)
            .finish()
    }
}

impl Default for FakeCard {
    fn default() -> Self {
        Self {
            credentials: Vec::new(),
            access_code: None,
            access_algorithm: OathAlgorithm::Sha1,
            challenge: None,
            challenge_counter: 0,
            validated: true,
            selected: false,
            time: 0,
            chunk_size: None,
            pending: Vec::new(),
            fail_next: None,
            apdu_log: Vec::new(),
            puts: Vec::new(),
        }
    }
}

impl FakeCard {
    pub fn new() -> Self {
        Self::default()
    }

    /// 预置 access code；连接后需要先 `unlock`。
    pub fn with_access_code(code: &str) -> Self {
        let mut card = Self::new();
        card.access_code = Some(Zeroizing::new(code.to_string()));
        card.validated = false;
        card
    }

    /// 设置 fake 时钟（Unix 秒）。
    pub fn with_time(mut self, time: u64) -> Self {
        self.time = time;
        self
    }

    pub fn set_time(&mut self, time: u64) {
        self.time = time;
    }

    pub fn advance_time(&mut self, seconds: u64) {
        self.time = self.time.saturating_add(seconds);
    }

    pub fn time(&self) -> u64 {
        self.time
    }

    /// 预置一个 TOTP 凭据。
    pub fn add_totp(&mut self, name: &str, secret: &[u8], algorithm: OathAlgorithm, digits: u8) {
        self.credentials.push(FakeCredential {
            name: name.to_string(),
            type_byte: OathKind::Totp.type_byte() | algorithm.id(),
            digits,
            secret: Zeroizing::new(secret.to_vec()),
            counter: 0,
            touch: false,
        });
    }

    /// 预置一个 HOTP 凭据。
    pub fn add_hotp(
        &mut self,
        name: &str,
        secret: &[u8],
        algorithm: OathAlgorithm,
        digits: u8,
        counter: u64,
    ) {
        self.credentials.push(FakeCredential {
            name: name.to_string(),
            type_byte: OathKind::Hotp.type_byte() | algorithm.id(),
            digits,
            secret: Zeroizing::new(secret.to_vec()),
            counter,
            touch: false,
        });
    }

    /// 设置响应分片大小，模拟设备返回 0x61XX / SEND REMAINING。
    pub fn set_chunk_size(&mut self, size: Option<usize>) {
        self.chunk_size = size;
    }

    /// 让下一条 APDU 返回指定状态字。
    pub fn fail_next(&mut self, sw: u16) {
        self.fail_next = Some(sw);
    }

    pub fn apdu_log(&self) -> &[FakeApdu] {
        &self.apdu_log
    }

    /// 记录 PUT 过的账户名（不含 secret）。
    pub fn puts(&self) -> &[String] {
        &self.puts
    }

    pub fn credential_count(&self) -> usize {
        self.credentials.len()
    }

    pub fn counter_of(&self, name: &str) -> Option<u64> {
        self.credentials
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.counter)
    }

    pub fn is_validated(&self) -> bool {
        self.validated
    }

    pub fn access_code(&self) -> Option<&str> {
        self.access_code.as_deref().map(|s| s.as_str())
    }

    fn next_challenge(&mut self) -> [u8; 8] {
        self.challenge_counter = self.challenge_counter.wrapping_add(1);
        // 可预测但每次不同的 challenge 足够 fake 使用。
        let mut out = [0u8; 8];
        out[..8].copy_from_slice(&self.challenge_counter.to_be_bytes());
        out
    }

    fn require_access(&self) -> Option<u16> {
        if self.access_code.is_some() && !self.validated {
            Some(0x6982)
        } else {
            None
        }
    }

    fn find_credential(&self, name: &str) -> Option<usize> {
        self.credentials.iter().position(|c| c.name == name)
    }

    fn respond(&mut self, data: Vec<u8>, sw: u16) -> ApduResponse {
        if sw == 0x9000 {
            if let Some(chunk) = self.chunk_size {
                if data.len() > chunk {
                    let rest = data[chunk..].to_vec();
                    let remaining = rest.len();
                    self.pending = rest;
                    return ApduResponse::new(
                        data[..chunk].to_vec(),
                        0x6100 | remaining.min(0xFF) as u16,
                    );
                }
            }
        }
        ApduResponse::new(data, sw)
    }

    fn handle(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> ApduResponse {
        if let Some(sw) = self.fail_next.take() {
            return ApduResponse::new(Vec::new(), sw);
        }
        match ins {
            crate::card::INS_SELECT => {
                if data != OATH_AID {
                    return ApduResponse::new(Vec::new(), 0x6A82);
                }
                self.selected = true;
                self.validated = self.access_code.is_none();
                let mut response = tlv(TAG_T_VERSION as u8, &[3, 7, 3]);
                response.extend_from_slice(&tlv(TAG_NAME as u8, b"Pico OATH"));
                if self.access_code.is_some() {
                    let challenge = self.next_challenge();
                    self.challenge = Some(challenge);
                    response.extend_from_slice(&tlv(TAG_CHALLENGE as u8, &challenge));
                } else {
                    self.challenge = None;
                }
                response.extend_from_slice(&tlv(0x7B, &[self.access_algorithm.id()]));
                self.respond(response, 0x9000)
            }
            crate::card::INS_SEND_REMAINING => {
                if self.pending.is_empty() {
                    return ApduResponse::new(Vec::new(), 0x9000);
                }
                let chunk = self
                    .chunk_size
                    .unwrap_or(usize::MAX)
                    .min(self.pending.len());
                let out: Vec<u8> = self.pending.drain(..chunk).collect();
                let remaining = self.pending.len();
                let sw = if remaining == 0 {
                    0x9000
                } else {
                    0x6100 | remaining.min(0xFF) as u16
                };
                ApduResponse::new(out, sw)
            }
            _ if !self.selected => ApduResponse::new(Vec::new(), 0x6985),
            crate::card::INS_LIST => {
                if let Some(sw) = self.require_access() {
                    return ApduResponse::new(Vec::new(), sw);
                }
                let mut response = Vec::new();
                for cred in &self.credentials {
                    let mut value = vec![cred.type_byte];
                    value.extend_from_slice(cred.name.as_bytes());
                    response.extend_from_slice(&tlv(TAG_NAME_LIST as u8, &value));
                }
                self.respond(response, 0x9000)
            }
            crate::card::INS_PUT => {
                if let Some(sw) = self.require_access() {
                    return ApduResponse::new(Vec::new(), sw);
                }
                let Ok(items) = parse_tlvs(data) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let Some(name_raw) = first_tag(&items, TAG_NAME) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let Some(key) = first_tag(&items, TAG_KEY) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                if key.len() < 3 {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                }
                let name = String::from_utf8_lossy(name_raw).into_owned();
                let type_byte = key[0];
                let digits = key[1];
                if digits != 6 && digits != 8 {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                }
                let secret = Zeroizing::new(key[2..].to_vec());
                let touch = first_tag(&items, TAG_PROPERTY)
                    .and_then(|v| v.first().copied())
                    .map(|p| p & PROP_TOUCH != 0)
                    .unwrap_or(false);
                let counter = first_tag(&items, TAG_IMF)
                    .filter(|v| v.len() == 8)
                    .map(|v| {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(v);
                        u64::from_be_bytes(b)
                    })
                    .unwrap_or(0);
                if let Some(index) = self.find_credential(&name) {
                    self.credentials[index] = FakeCredential {
                        name: name.clone(),
                        type_byte,
                        digits,
                        secret,
                        counter,
                        touch,
                    };
                } else {
                    self.credentials.push(FakeCredential {
                        name: name.clone(),
                        type_byte,
                        digits,
                        secret,
                        counter,
                        touch,
                    });
                }
                self.puts.push(name);
                self.respond(Vec::new(), 0x9000)
            }
            crate::card::INS_DELETE => {
                if let Some(sw) = self.require_access() {
                    return ApduResponse::new(Vec::new(), sw);
                }
                let Ok(items) = parse_tlvs(data) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let Some(name) = first_tag(&items, TAG_NAME) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let name = String::from_utf8_lossy(name).into_owned();
                match self.find_credential(&name) {
                    Some(index) => {
                        self.credentials.remove(index);
                        self.respond(Vec::new(), 0x9000)
                    }
                    None => ApduResponse::new(Vec::new(), 0x6984),
                }
            }
            crate::card::INS_RENAME => {
                if let Some(sw) = self.require_access() {
                    return ApduResponse::new(Vec::new(), sw);
                }
                let Ok(items) = parse_tlvs(data) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let names: Vec<String> = items
                    .iter()
                    .filter(|(t, _)| *t == TAG_NAME)
                    .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
                    .collect();
                if names.len() != 2 {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                }
                let Some(index) = self.find_credential(&names[0]) else {
                    return ApduResponse::new(Vec::new(), 0x6984);
                };
                if self.find_credential(&names[1]).is_some() {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                }
                self.credentials[index].name = names[1].clone();
                self.respond(Vec::new(), 0x9000)
            }
            crate::card::INS_CALCULATE => {
                if let Some(sw) = self.require_access() {
                    return ApduResponse::new(Vec::new(), sw);
                }
                let Ok(items) = parse_tlvs(data) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let Some(name) = first_tag(&items, TAG_NAME) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let name = String::from_utf8_lossy(name).into_owned();
                let Some(index) = self.find_credential(&name) else {
                    return ApduResponse::new(Vec::new(), 0x6984);
                };
                let challenge = first_tag(&items, TAG_CHALLENGE).unwrap_or(&[]);
                let counter = {
                    let cred = &self.credentials[index];
                    match OathKind::from_type_byte(cred.type_byte) {
                        Some(OathKind::Totp) => {
                            if challenge.len() == 8 {
                                let mut b = [0u8; 8];
                                b.copy_from_slice(challenge);
                                u64::from_be_bytes(b)
                            } else {
                                self.time / DEFAULT_PERIOD as u64
                            }
                        }
                        _ => self.credentials[index].counter,
                    }
                };
                let cred = &self.credentials[index];
                let algorithm =
                    OathAlgorithm::from_id(cred.type_byte & 0x0F).unwrap_or(OathAlgorithm::Sha1);
                let kind = OathKind::from_type_byte(cred.type_byte).unwrap_or(OathKind::Totp);
                let full = hmac(&cred.secret, &counter.to_be_bytes(), algorithm);
                let offset = (full[full.len() - 1] & 0x0F) as usize;
                let binary = u32::from_be_bytes([
                    full[offset],
                    full[offset + 1],
                    full[offset + 2],
                    full[offset + 3],
                ]) & 0x7FFF_FFFF;
                let digits = cred.digits;
                let mut value = vec![digits];
                value.extend_from_slice(&binary.to_be_bytes());
                let mut response = tlv(TAG_T_RESPONSE as u8, &value);
                if kind == OathKind::Hotp {
                    let cred = &mut self.credentials[index];
                    cred.counter = cred.counter.wrapping_add(1);
                    response.extend_from_slice(&tlv(TAG_IMF as u8, &cred.counter.to_be_bytes()));
                }
                self.respond(response, 0x9000)
            }
            crate::card::INS_VALIDATE => {
                let Ok(items) = parse_tlvs(data) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let client_challenge = first_tag(&items, TAG_CHALLENGE).unwrap_or(&[]);
                let response = first_tag(&items, TAG_RESPONSE).unwrap_or(&[]);
                let Some(code) = self.access_code.clone() else {
                    self.validated = true;
                    return self.respond(Vec::new(), 0x9000);
                };
                let Some(challenge) = self.challenge else {
                    return ApduResponse::new(Vec::new(), 0x6982);
                };
                let expected = hmac(code.as_bytes(), &challenge, self.access_algorithm);
                if expected.as_slice() != response {
                    self.validated = false;
                    return ApduResponse::new(Vec::new(), 0x6982);
                }
                self.validated = true;
                let returned = hmac(code.as_bytes(), client_challenge, self.access_algorithm);
                let out = tlv(TAG_RESPONSE as u8, &returned);
                self.respond(out, 0x9000)
            }
            crate::card::INS_SET_CODE => {
                if self.access_code.is_some() && !self.validated {
                    return ApduResponse::new(Vec::new(), 0x6982);
                }
                if data.is_empty() {
                    self.access_code = None;
                    self.challenge = None;
                    self.validated = true;
                    return self.respond(Vec::new(), 0x9000);
                }
                let Ok(items) = parse_tlvs(data) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                let Some(key) = first_tag(&items, TAG_KEY) else {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                };
                if key.len() < 2 {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                }
                let algorithm = OathAlgorithm::from_id(key[0]).unwrap_or(OathAlgorithm::Sha1);
                let code = Zeroizing::new(String::from_utf8_lossy(&key[1..]).into_owned());
                if code.is_empty() {
                    return ApduResponse::new(Vec::new(), 0x6A80);
                }
                self.access_code = Some(code);
                self.access_algorithm = algorithm;
                self.challenge = None;
                self.validated = true;
                self.respond(Vec::new(), 0x9000)
            }
            crate::card::INS_RESET => {
                if p1 == 0xDE && p2 == 0xAD {
                    self.credentials.clear();
                    self.access_code = None;
                    self.challenge = None;
                    self.validated = true;
                    self.respond(Vec::new(), 0x9000)
                } else {
                    ApduResponse::new(Vec::new(), 0x6A80)
                }
            }
            _ => ApduResponse::new(Vec::new(), 0x6D00),
        }
    }
}

impl CcidCard for FakeCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<ApduResponse> {
        if apdu.len() < 4 {
            return Err(OathError::Format("APDU 长度不足".into()));
        }
        let ins = apdu[1];
        let p1 = apdu[2];
        let p2 = apdu[3];
        let (data, _le) = if apdu.len() == 4 {
            (Vec::new(), None)
        } else if apdu.len() == 5 {
            (Vec::new(), Some(apdu[4]))
        } else {
            let lc = apdu[4] as usize;
            if apdu.len() < 5 + lc {
                return Err(OathError::Format("APDU Lc 超出数据长度".into()));
            }
            let le = apdu.get(5 + lc).copied();
            (apdu[5..5 + lc].to_vec(), le)
        };
        self.apdu_log.push(FakeApdu {
            ins,
            p1,
            p2,
            data_len: data.len(),
        });
        Ok(self.handle(ins, p1, p2, &data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::OathCard;

    const SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn fake_card_list_put_delete_rename() {
        let mut card = OathCard::new(FakeCard::new());
        card.connect().unwrap();
        assert!(card.list().unwrap().is_empty());
        let spec = crate::card::OathCredentialSpec {
            name: "GitHub:alice".into(),
            secret: Zeroizing::new(SECRET.to_vec()),
            kind: OathKind::Totp,
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            counter: 0,
            touch: false,
        };
        card.add(&spec).unwrap();
        let list = card.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "GitHub:alice");
        card.rename("GitHub:alice", "GitHub:bob").unwrap();
        assert_eq!(card.list().unwrap()[0].name, "GitHub:bob");
        card.delete("GitHub:bob").unwrap();
        assert!(card.list().unwrap().is_empty());
    }

    #[test]
    fn fake_card_totp_code_and_countdown() {
        let mut card = OathCard::new(FakeCard::new().with_time(59));
        card.connect().unwrap();
        card.add(&crate::card::OathCredentialSpec {
            name: "rfc".into(),
            secret: Zeroizing::new(SECRET.to_vec()),
            kind: OathKind::Totp,
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            counter: 0,
            touch: false,
        })
        .unwrap();
        let code = card.code_at("rfc", 30, 59).unwrap();
        // RFC 6238 8 位向量 94287082 → 6 位为 287082。
        assert_eq!(&*code.code, "287082");
        assert_eq!(code.remaining, Some(1));
        let code = card.code_at("rfc", 30, 60).unwrap();
        assert_eq!(code.remaining, Some(30));
    }

    #[test]
    fn fake_card_hotp_counter_advances() {
        let mut card = OathCard::new(FakeCard::new());
        card.connect().unwrap();
        card.add(&crate::card::OathCredentialSpec {
            name: "hotp".into(),
            secret: Zeroizing::new(SECRET.to_vec()),
            kind: OathKind::Hotp,
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            counter: 0,
            touch: false,
        })
        .unwrap();
        let first = card.code_at("hotp", 30, 0).unwrap();
        assert_eq!(&*first.code, "755224");
        assert_eq!(first.counter, Some(1));
        let second = card.code_at("hotp", 30, 0).unwrap();
        assert_eq!(&*second.code, "287082");
        assert_eq!(second.counter, Some(2));
        assert_eq!(card.card().counter_of("hotp"), Some(2));
    }

    #[test]
    fn fake_card_access_code_flow() {
        let mut card = OathCard::new(FakeCard::with_access_code("s3cret"));
        let info = card.connect().unwrap();
        assert!(info.access_code_protected());
        assert!(!card.is_unlocked());
        assert!(matches!(card.list(), Err(OathError::AccessCodeRequired)));
        assert!(matches!(
            card.unlock("wrong"),
            Err(OathError::AccessCodeInvalid)
        ));
        card.unlock("s3cret").unwrap();
        assert!(card.is_unlocked());
        card.list().unwrap();

        card.set_access_code("new-code", OathAlgorithm::Sha256)
            .unwrap();
        card.clear_access_code().unwrap();
        assert!(!card.card().access_code().is_some());
    }

    #[test]
    fn fake_card_chunked_responses() {
        let mut fake = FakeCard::new();
        fake.add_totp("a", SECRET, OathAlgorithm::Sha1, 6);
        fake.add_totp("b", SECRET, OathAlgorithm::Sha1, 6);
        fake.set_chunk_size(Some(3));
        let mut card = OathCard::new(fake);
        card.connect().unwrap();
        let list = card.list().unwrap();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn fake_card_reset_requires_confirmation() {
        let mut card = OathCard::new(FakeCard::new());
        card.connect().unwrap();
        card.add(&crate::card::OathCredentialSpec {
            name: "x".into(),
            secret: Zeroizing::new(SECRET.to_vec()),
            kind: OathKind::Totp,
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            counter: 0,
            touch: false,
        })
        .unwrap();
        assert!(matches!(
            card.reset("reset"),
            Err(OathError::ConfirmationRequired(_))
        ));
        card.reset("RESET").unwrap();
        assert_eq!(card.card().credential_count(), 0);
    }
}
