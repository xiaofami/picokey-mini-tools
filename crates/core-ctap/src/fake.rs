//! 内存版 `Device`：模拟一台 CTAP2.3 authenticator。
//!
//! 用于无设备环境下的单元测试与 GUI 注入。调用日志只记录操作名与
//! 非敏感参数（RP、长度、策略），绝不记录 PIN、token 或凭据内容。

use std::collections::BTreeMap;
use std::fmt;

use core_crypto::secret::constant_time_eq;
use zeroize::Zeroizing;

use crate::device::{
    check_confirmation, status, status_message, AuthenticatorInfo, CoseAlgorithm,
    CredentialMetadata, Device, DeviceDescriptor, MinPinLengthUpdate, PinRetries, RelyingParty,
    ResidentCredential, ResidentRp, UserInfo,
};
use crate::{CtapError, Result};

fn default_info() -> AuthenticatorInfo {
    let mut info = AuthenticatorInfo {
        versions: vec!["FIDO_2_0".into(), "FIDO_2_1".into(), "CTAP2_1".into()],
        extensions: vec!["credProtect".into(), "hmac-secret".into()],
        aaguid: *b"PicoFIDO-Fake-01",
        max_msg_size: Some(7609),
        pin_uv_auth_protocols: vec![2],
        max_credential_count_in_list: Some(8),
        max_credential_id_length: Some(64),
        transports: vec!["usb".into()],
        algorithms: vec![
            CoseAlgorithm {
                alg: -7,
                key_type: "public-key".into(),
            },
            CoseAlgorithm {
                alg: -8,
                key_type: "public-key".into(),
            },
        ],
        max_serialized_large_blob_array: Some(4096),
        firmware_version: Some(0x0802),
        max_cred_blob_length: Some(32),
        remaining_discoverable_credentials: Some(32),
        attestation_formats: vec!["packed".into(), "none".into()],
        ..AuthenticatorInfo::default()
    };
    for (key, value) in [
        ("rk", true),
        ("up", true),
        ("uv", true),
        ("plat", false),
        ("clientPin", false),
        ("credMgmt", true),
        ("authnrCfg", true),
        ("pinUvAuthToken", true),
        ("largeBlobs", true),
        ("alwaysUv", false),
        ("setMinPINLength", true),
    ] {
        info.options.insert(key.to_string(), value);
    }
    info
}

/// FakeDevice 记录的一次调用（不含敏感内容）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeCall {
    Info,
    PinRetries,
    PinSet,
    PinChange,
    CredentialMetadata,
    ResidentCredentials {
        rp_filter: Option<String>,
    },
    DeleteCredential {
        rp_id: String,
        credential_id_len: usize,
    },
    ToggleAlwaysUv,
    SetMinPinLength {
        min_pin_length: u32,
        force_change_pin: bool,
        pin_complexity_policy: bool,
    },
    Reset,
}

/// 可注入的 fake authenticator。
#[derive(Clone)]
pub struct FakeDevice {
    info: AuthenticatorInfo,
    pin: Option<Zeroizing<String>>,
    retries: u8,
    power_cycle_state: Option<u8>,
    resident: Vec<ResidentCredential>,
    always_uv: bool,
    min_pin_length: u32,
    force_pin_change: bool,
    pin_complexity_policy: bool,
    max_resident: usize,
    reset_count: u32,
    calls: Vec<FakeCall>,
}

impl fmt::Debug for FakeDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeDevice")
            .field("pin", &self.pin.as_ref().map(|_| "<已隐藏>"))
            .field("retries", &self.retries)
            .field("resident", &self.resident)
            .field("always_uv", &self.always_uv)
            .field("min_pin_length", &self.min_pin_length)
            .field("reset_count", &self.reset_count)
            .finish()
    }
}

impl Default for FakeDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeDevice {
    pub fn new() -> Self {
        Self {
            info: default_info(),
            pin: None,
            retries: 8,
            power_cycle_state: None,
            resident: Vec::new(),
            always_uv: false,
            min_pin_length: 4,
            force_pin_change: false,
            pin_complexity_policy: false,
            max_resident: 32,
            reset_count: 0,
            calls: Vec::new(),
        }
    }

    pub fn with_pin(pin: &str) -> Self {
        let mut device = Self::new();
        device.pin = Some(Zeroizing::new(pin.to_string()));
        device.calls.push(FakeCall::PinSet);
        device.sync_info();
        device
    }

    pub fn with_retries(mut self, retries: u8) -> Self {
        self.retries = retries;
        if retries == 0 {
            self.power_cycle_state = Some(1);
        }
        self
    }

    pub fn with_always_uv(mut self, always_uv: bool) -> Self {
        self.always_uv = always_uv;
        self.sync_info();
        self
    }

    pub fn with_max_resident(mut self, max: usize) -> Self {
        self.max_resident = max;
        self
    }

    pub fn with_resident(mut self, credential: ResidentCredential) -> Self {
        self.resident.push(credential);
        self
    }

    pub fn pin_is_set(&self) -> bool {
        self.pin.is_some()
    }

    pub fn retries(&self) -> u8 {
        self.retries
    }

    pub fn always_uv(&self) -> bool {
        self.always_uv
    }

    pub fn min_pin_length_value(&self) -> u32 {
        self.min_pin_length
    }

    pub fn reset_count(&self) -> u32 {
        self.reset_count
    }

    pub fn resident_count(&self) -> usize {
        self.resident.len()
    }

    pub fn calls(&self) -> &[FakeCall] {
        &self.calls
    }

    fn sync_info(&mut self) {
        self.info
            .options
            .insert("clientPin".into(), self.pin.is_some());
        self.info.options.insert("alwaysUv".into(), self.always_uv);
        self.info.min_pin_length = Some(self.min_pin_length);
        self.info.force_pin_change = self.force_pin_change;
        self.info.pin_complexity_policy = Some(self.pin_complexity_policy);
        self.info.remaining_discoverable_credentials =
            Some(self.max_resident.saturating_sub(self.resident.len()) as u32);
    }

    fn verify_pin(&mut self, pin: &str) -> Result<()> {
        let Some(expected) = &self.pin else {
            return Err(CtapError::PinNotSet);
        };
        if self.retries == 0 {
            return Err(CtapError::Status(
                status::PIN_BLOCKED,
                status_message(status::PIN_BLOCKED),
            ));
        }
        if constant_time_eq(expected.as_bytes(), pin.as_bytes()) {
            return Ok(());
        }
        self.retries = self.retries.saturating_sub(1);
        if self.retries == 0 {
            self.power_cycle_state = Some(1);
        }
        Err(CtapError::Status(
            status::PIN_INVALID,
            status_message(status::PIN_INVALID),
        ))
    }

    fn check_new_pin(&self, pin: &str) -> Result<()> {
        let len = pin.len();
        let min = self.min_pin_length as usize;
        if len < min || len > AuthenticatorInfo::MAX_PIN_LENGTH {
            return Err(CtapError::PinLength {
                min,
                max: AuthenticatorInfo::MAX_PIN_LENGTH,
            });
        }
        Ok(())
    }
}

impl Device for FakeDevice {
    fn descriptor(&self) -> Option<DeviceDescriptor> {
        Some(DeviceDescriptor {
            product: "Pico FIDO (Fake)".into(),
            path: "fake://ctap".into(),
            vendor_id: 0x2E8A,
            product_id: 0x10FE,
        })
    }

    fn info(&mut self) -> Result<AuthenticatorInfo> {
        self.calls.push(FakeCall::Info);
        self.sync_info();
        Ok(self.info.clone())
    }

    fn pin_retries(&mut self) -> Result<PinRetries> {
        self.calls.push(FakeCall::PinRetries);
        Ok(PinRetries {
            retries: self.retries,
            power_cycle_state: self.power_cycle_state,
        })
    }

    fn pin_set(&mut self, pin: &str) -> Result<()> {
        if self.pin.is_some() {
            return Err(CtapError::PinAlreadySet);
        }
        self.check_new_pin(pin)?;
        self.calls.push(FakeCall::PinSet);
        self.pin = Some(Zeroizing::new(pin.to_string()));
        self.retries = 8;
        self.power_cycle_state = None;
        self.sync_info();
        Ok(())
    }

    fn pin_change(&mut self, old_pin: &str, new_pin: &str) -> Result<()> {
        if self.pin.is_none() {
            return Err(CtapError::PinNotSet);
        }
        self.check_new_pin(new_pin)?;
        if old_pin == new_pin {
            return Err(CtapError::InvalidParameter("新旧 PIN 相同，无需修改"));
        }
        self.verify_pin(old_pin)?;
        self.calls.push(FakeCall::PinChange);
        self.pin = Some(Zeroizing::new(new_pin.to_string()));
        self.retries = 8;
        self.power_cycle_state = None;
        Ok(())
    }

    fn credential_metadata(&mut self, pin: &str) -> Result<CredentialMetadata> {
        self.verify_pin(pin)?;
        self.calls.push(FakeCall::CredentialMetadata);
        Ok(CredentialMetadata {
            existing_count: Some(self.resident.len() as u32),
            remaining_count: Some(self.max_resident.saturating_sub(self.resident.len()) as u32),
        })
    }

    fn resident_credentials(
        &mut self,
        pin: &str,
        rp_filter: Option<&str>,
    ) -> Result<Vec<ResidentRp>> {
        self.verify_pin(pin)?;
        self.calls.push(FakeCall::ResidentCredentials {
            rp_filter: rp_filter.map(str::to_string),
        });
        let mut grouped: BTreeMap<String, Vec<ResidentCredential>> = BTreeMap::new();
        for credential in &self.resident {
            if let Some(filter) = rp_filter {
                if credential.rp.id != filter {
                    continue;
                }
            }
            grouped
                .entry(credential.rp.id.clone())
                .or_default()
                .push(credential.clone());
        }
        Ok(grouped
            .into_iter()
            .map(|(rp_id, credentials)| {
                let rp = credentials
                    .first()
                    .map(|c| c.rp.clone())
                    .unwrap_or(RelyingParty {
                        id: rp_id,
                        name: None,
                    });
                ResidentRp {
                    rp_id_hash: core_crypto::kdf::sha256(rp.id.as_bytes()).to_vec(),
                    rp,
                    credentials,
                    error: None,
                }
            })
            .collect())
    }

    fn delete_resident_credential(
        &mut self,
        pin: &str,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<()> {
        self.verify_pin(pin)?;
        if rp_id.is_empty() {
            return Err(CtapError::InvalidParameter("RP ID 不能为空"));
        }
        if credential_id.is_empty() {
            return Err(CtapError::InvalidParameter("凭据 ID 不能为空"));
        }
        let index = self.resident.iter().position(|credential| {
            credential.rp.id == rp_id && credential.credential_id == credential_id
        });
        let Some(index) = index else {
            return Err(CtapError::Status(
                status::NO_CREDENTIALS,
                status_message(status::NO_CREDENTIALS),
            ));
        };
        self.calls.push(FakeCall::DeleteCredential {
            rp_id: rp_id.to_string(),
            credential_id_len: credential_id.len(),
        });
        self.resident.remove(index);
        Ok(())
    }

    fn toggle_always_uv(&mut self, pin: &str) -> Result<()> {
        self.verify_pin(pin)?;
        self.calls.push(FakeCall::ToggleAlwaysUv);
        self.always_uv = !self.always_uv;
        self.sync_info();
        Ok(())
    }

    fn set_min_pin_length(&mut self, pin: &str, update: MinPinLengthUpdate) -> Result<()> {
        self.verify_pin(pin)?;
        if !(4..=63).contains(&update.min_pin_length) {
            return Err(CtapError::InvalidParameter("最小 PIN 长度必须在 4-63 之间"));
        }
        self.calls.push(FakeCall::SetMinPinLength {
            min_pin_length: update.min_pin_length,
            force_change_pin: update.force_change_pin,
            pin_complexity_policy: update.pin_complexity_policy,
        });
        self.min_pin_length = update.min_pin_length;
        self.force_pin_change = update.force_change_pin;
        self.pin_complexity_policy = update.pin_complexity_policy;
        self.sync_info();
        Ok(())
    }

    fn reset(&mut self, confirmation: &str) -> Result<()> {
        check_confirmation(confirmation, crate::RESET_CONFIRM_TEXT)?;
        self.calls.push(FakeCall::Reset);
        self.pin = None;
        self.retries = 8;
        self.power_cycle_state = None;
        self.resident.clear();
        self.always_uv = false;
        self.force_pin_change = false;
        self.pin_complexity_policy = false;
        self.reset_count += 1;
        self.sync_info();
        Ok(())
    }
}

/// 构造一个 resident 凭据（测试/演示用）。
pub fn sample_resident(rp_id: &str, user_name: &str, credential_id: &[u8]) -> ResidentCredential {
    ResidentCredential {
        rp: RelyingParty {
            id: rp_id.to_string(),
            name: Some(rp_id.to_string()),
        },
        user: UserInfo {
            id: format!("user-{user_name}").into_bytes(),
            name: Some(user_name.to_string()),
            display_name: Some(user_name.to_string()),
        },
        credential_id: credential_id.to_vec(),
        cred_protect: Some(1),
        has_large_blob_key: false,
        third_party_payment: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_set_change_and_retries() {
        let mut device = FakeDevice::new();
        assert!(!device.pin_is_set());
        assert!(device.pin_change("old", "new").is_err());
        device.pin_set("1234").unwrap();
        assert!(device.pin_is_set());
        assert!(matches!(
            device.pin_set("1234"),
            Err(CtapError::PinAlreadySet)
        ));
        assert!(device.pin_change("wrong", "5678").is_err());
        assert_eq!(device.pin_retries().unwrap().retries, 7);
        device.pin_change("1234", "5678").unwrap();
        assert_eq!(device.pin_retries().unwrap().retries, 8);
    }

    #[test]
    fn pin_lock_after_retries_exhausted() {
        let mut device = FakeDevice::with_pin("1234").with_retries(1);
        assert!(device.pin_change("bad", "5678").is_err());
        let retries = device.pin_retries().unwrap();
        assert_eq!(retries.retries, 0);
        assert_eq!(retries.power_cycle_state, Some(1));
        assert!(matches!(
            device.pin_change("1234", "5678"),
            Err(CtapError::Status(status::PIN_BLOCKED, _))
        ));
    }

    #[test]
    fn pin_length_policy() {
        let mut device = FakeDevice::new();
        assert!(matches!(
            device.pin_set("123"),
            Err(CtapError::PinLength { min: 4, max: 63 })
        ));
        device.pin_set("1234").unwrap();
        device
            .set_min_pin_length(
                "1234",
                MinPinLengthUpdate {
                    min_pin_length: 8,
                    force_change_pin: false,
                    pin_complexity_policy: false,
                },
            )
            .unwrap();
        assert_eq!(device.min_pin_length_value(), 8);
        assert!(device
            .set_min_pin_length(
                "1234",
                MinPinLengthUpdate {
                    min_pin_length: 3,
                    force_change_pin: false,
                    pin_complexity_policy: false,
                },
            )
            .is_err());
    }

    #[test]
    fn resident_list_search_delete() {
        let mut device = FakeDevice::new()
            .with_resident(sample_resident("github.com", "alice", &[1, 2, 3]))
            .with_resident(sample_resident("github.com", "bob", &[4, 5, 6]))
            .with_resident(sample_resident("example.com", "carol", &[7, 8, 9]));
        device.pin_set("1234").unwrap();

        // RP 枚举顺序由 authenticator 决定（CTAP2.3 不保证顺序），按 rp_id 查找分组。
        let all = device.resident_credentials("1234", None).unwrap();
        assert_eq!(all.len(), 2);
        let github = all
            .iter()
            .find(|rp| rp.rp.id == "github.com")
            .expect("缺少 github.com 分组");
        assert_eq!(github.credentials.len(), 2);
        assert!(github.credentials.iter().all(|c| c.rp.id == "github.com"));
        assert_eq!(github.rp_id_hash, core_crypto::kdf::sha256(b"github.com"));
        let example = all
            .iter()
            .find(|rp| rp.rp.id == "example.com")
            .expect("缺少 example.com 分组");
        assert_eq!(example.credentials.len(), 1);

        let filtered = device
            .resident_credentials("1234", Some("example.com"))
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].rp.id, "example.com");
        assert_eq!(filtered[0].credentials.len(), 1);
        assert!(device
            .resident_credentials("1234", Some("missing.example"))
            .unwrap()
            .is_empty());

        let metadata = device.credential_metadata("1234").unwrap();
        assert_eq!(metadata.existing_count, Some(3));
        assert_eq!(metadata.remaining_count, Some(29));

        device
            .delete_resident_credential("1234", "github.com", &[1, 2, 3])
            .unwrap();
        assert_eq!(device.resident_count(), 2);
        // RP 与凭据 ID 必须同时匹配，不能误删其他 RP 的凭据。
        assert!(device
            .delete_resident_credential("1234", "example.com", &[4, 5, 6])
            .is_err());
        assert!(device
            .delete_resident_credential("1234", "github.com", &[1, 2, 3])
            .is_err());
        assert_eq!(device.resident_count(), 2);
    }

    #[test]
    fn resident_operations_require_pin() {
        let mut device =
            FakeDevice::new().with_resident(sample_resident("github.com", "alice", &[1, 2, 3]));
        assert!(matches!(
            device.resident_credentials("1234", None),
            Err(CtapError::PinNotSet)
        ));
        assert!(matches!(
            device.credential_metadata("1234"),
            Err(CtapError::PinNotSet)
        ));
        device.pin_set("1234").unwrap();
        // 空字符串 filter 视为一个不存在的 RP，返回空而不是全部。
        assert!(device
            .resident_credentials("1234", Some(""))
            .unwrap()
            .is_empty());
        assert_eq!(device.resident_credentials("1234", None).unwrap().len(), 1);
    }

    #[test]
    fn always_uv_toggle_and_reset() {
        let mut device = FakeDevice::new();
        device.pin_set("1234").unwrap();
        assert!(!device.always_uv());
        device.toggle_always_uv("1234").unwrap();
        assert!(device.always_uv());
        assert!(matches!(
            device.reset("reset"),
            Err(CtapError::ConfirmationRequired("RESET"))
        ));
        device.reset("RESET").unwrap();
        assert!(!device.pin_is_set());
        assert!(!device.always_uv());
        assert_eq!(device.reset_count(), 1);
        assert!(device.calls().contains(&FakeCall::Reset));
    }

    #[test]
    fn debug_never_shows_pin() {
        let device = FakeDevice::with_pin("hunter2");
        let text = format!("{device:?}");
        assert!(!text.contains("hunter2"));
        assert!(text.contains("已隐藏"));
    }
}
