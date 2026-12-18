//! `picokey-flash-extract/1` 与 `picokey-flash-extract/structure/1` JSON schema。
//!
//! 字段语义与 Python 参考 `flash_extract.py` 兼容：
//! - 已知字段强类型；
//! - 未知字段通过 `#[serde(flatten)] extra` 原样保留，读写往返不丢字段；
//! - 读入时对缺失字段使用默认值（Python 输出里大量字段为 null）。

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::secure_io;
use crate::{BackupError, Result};

/// 凭据提取 JSON schema 标识。
pub const EXTRACT_SCHEMA: &str = "picokey-flash-extract/1";
/// 结构摘要 JSON schema 标识。
pub const STRUCTURE_SCHEMA: &str = "picokey-flash-extract/structure/1";

fn default_extract_schema() -> String {
    EXTRACT_SCHEMA.to_string()
}

fn default_structure_schema() -> String {
    STRUCTURE_SCHEMA.to_string()
}

fn is_extract_schema(value: &str) -> bool {
    value == EXTRACT_SCHEMA
}

fn is_structure_schema(value: &str) -> bool {
    value == STRUCTURE_SCHEMA
}

/// 设备身份摘要（`device` 对象）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceJson {
    #[serde(default)]
    pub serial_uid: Option<String>,
    #[serde(default)]
    pub serial_hash: Option<String>,
    #[serde(default)]
    pub pin_retries: Option<u32>,
    #[serde(default)]
    pub keydev_format: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// resident passkey 条目（字段名与 Python `ResidentCredential.as_dict()` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CredentialJson {
    #[serde(default)]
    pub slot: u32,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub rp_id_hash: Option<String>,
    #[serde(default)]
    pub user_id_hex: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    #[serde(default)]
    pub credential_id_hex: String,
    #[serde(default)]
    pub credential_id_b64url: Option<String>,
    #[serde(default)]
    pub resident_id_hex: String,
    #[serde(default)]
    pub alg: i64,
    #[serde(default)]
    pub alg_name: Option<String>,
    #[serde(default)]
    pub curve: i64,
    #[serde(default)]
    pub curve_name: Option<String>,
    #[serde(default)]
    pub public_key_cose_hex: Option<String>,
    #[serde(default)]
    pub private_key_hex: Option<String>,
    #[serde(default)]
    pub private_key_pem: Option<String>,
    #[serde(default)]
    pub private_key_encoding: Option<String>,
    #[serde(default)]
    pub cred_protect: u32,
    #[serde(default)]
    pub cred_blob_hex: Option<String>,
    #[serde(default)]
    pub hmac_secret: bool,
    #[serde(default)]
    pub large_blob_key_hex: Option<String>,
    #[serde(default)]
    pub third_party_payment: bool,
    #[serde(default)]
    pub use_sign_count: bool,
    #[serde(default)]
    pub imported: bool,
    #[serde(default)]
    pub status: u32,
    #[serde(default)]
    pub status_name: Option<String>,
    #[serde(default)]
    pub properties: u32,
    #[serde(default)]
    pub expiration: u32,
    #[serde(default)]
    pub board_creation: u32,
    #[serde(default)]
    pub rtc_creation: Option<u32>,
    #[serde(default)]
    pub opts_rk: Option<bool>,
    #[serde(default)]
    pub hmac_secret_key_hex: Option<String>,
    #[serde(default)]
    pub large_blob_key_enabled: bool,
    #[serde(default)]
    pub public_key_kty: Option<i64>,
    #[serde(default)]
    pub public_key_alg: Option<i64>,
    #[serde(default)]
    pub public_key_crv: Option<i64>,
    #[serde(default)]
    pub public_key_x_hex: Option<String>,
    #[serde(default)]
    pub public_key_y_hex: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// OATH/TOTP/HOTP 条目（字段名与 Python `OathAccount.as_dict()` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OathAccountJson {
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "type")]
    pub account_type: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub digits: u32,
    #[serde(default)]
    pub secret_base32: Option<String>,
    #[serde(default)]
    pub secret_hex: Option<String>,
    #[serde(default)]
    pub period: Option<u64>,
    #[serde(default)]
    pub counter: Option<u64>,
    #[serde(default)]
    pub touch_required: Option<bool>,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// 凭据提取文档（`picokey-flash-extract/1`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractDocument {
    #[serde(default = "default_extract_schema")]
    pub schema: String,
    #[serde(default)]
    pub device: Option<DeviceJson>,
    #[serde(default)]
    pub resident_credentials: Vec<CredentialJson>,
    #[serde(default)]
    pub oath_accounts: Vec<OathAccountJson>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for ExtractDocument {
    fn default() -> Self {
        Self {
            schema: EXTRACT_SCHEMA.to_string(),
            device: None,
            resident_credentials: Vec::new(),
            oath_accounts: Vec::new(),
            warnings: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl ExtractDocument {
    /// 校验 schema 标识（兼容读取要求 `picokey-flash-extract/1`）。
    pub fn validate(&self) -> Result<()> {
        if !is_extract_schema(&self.schema) {
            return Err(BackupError::Format(format!(
                "源 JSON schema 必须为 {EXTRACT_SCHEMA}，实际为 {}",
                self.schema
            )));
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    pub fn from_json_str(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }

    pub fn read(path: &Path) -> Result<Self> {
        let raw = secure_io::read_file(path)?;
        let text = String::from_utf8(raw)
            .map_err(|_| BackupError::Format("源 JSON 文件不是有效 UTF-8".into()))?;
        let document = Self::from_json_str(&text)?;
        document.validate()?;
        Ok(document)
    }

    /// 以 0600 写入（拒绝符号链接）。
    pub fn write_secure(&self, path: &Path) -> Result<()> {
        let text = self.to_json_pretty()?;
        secure_io::write_secure(path, text.as_bytes())?;
        Ok(())
    }
}

/// phy marker 摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PhyMarkerJson {
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub version: u16,
    #[serde(default)]
    pub flags: u16,
    #[serde(default)]
    pub crc_ok: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// EF_PIN 摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PinSummaryJson {
    #[serde(default)]
    pub present: bool,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub retries: Option<u32>,
    #[serde(default)]
    pub power_cycle_locked: Option<bool>,
    #[serde(default)]
    pub legacy: Option<bool>,
    #[serde(default)]
    pub format_version: Option<u32>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// EF_KEY_DEV 摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KeyDevSummaryJson {
    #[serde(default)]
    pub present: bool,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// 单条 Flash 记录摘要（不含 payload）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlashRecordJson {
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub addr: u32,
    #[serde(default)]
    pub next_ptr: u32,
    #[serde(default)]
    pub prev_ptr: u32,
    #[serde(default)]
    pub fid: u16,
    #[serde(default)]
    pub length: usize,
    #[serde(default)]
    pub extended: bool,
    #[serde(default)]
    pub orphan: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Flash 文件系统结构摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlashStructureJson {
    #[serde(default)]
    pub base: u32,
    #[serde(default)]
    pub size: usize,
    #[serde(default)]
    pub end_flash: u32,
    #[serde(default)]
    pub end_rom_pool: u32,
    #[serde(default)]
    pub start_rom_pool: u32,
    #[serde(default)]
    pub end_data_pool: u32,
    #[serde(default)]
    pub start_data_pool: u32,
    #[serde(default)]
    pub sentinel_rom_next: u32,
    #[serde(default)]
    pub sentinel_data_next: u32,
    #[serde(default)]
    pub chain_errors: BTreeMap<String, String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub record_count: usize,
    #[serde(default)]
    pub records: Vec<FlashRecordJson>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// manifest 内 descriptor 摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DescriptorJson {
    #[serde(default)]
    pub object_type: u16,
    #[serde(default)]
    pub object_tag: u16,
    #[serde(default)]
    pub generation: u32,
    #[serde(default)]
    pub logical_size: u32,
    #[serde(default)]
    pub stored_size: u32,
    #[serde(default)]
    pub record_id: u64,
    #[serde(default)]
    pub policy_id: u16,
    #[serde(default)]
    pub key_domain: u8,
    #[serde(default)]
    pub protection: u8,
    #[serde(default)]
    pub flags: u16,
    #[serde(default)]
    pub record_present: bool,
    #[serde(default)]
    pub record_length: Option<usize>,
    #[serde(default)]
    pub record_header_ok: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// resident manifest 摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestJson {
    #[serde(default)]
    pub manifest_slot: u8,
    #[serde(default)]
    pub fid: u16,
    #[serde(default)]
    pub present: bool,
    #[serde(default)]
    pub parsed: bool,
    #[serde(default)]
    pub layout_valid: bool,
    #[serde(default)]
    pub generation: Option<u32>,
    #[serde(default)]
    pub previous_generation: Option<u32>,
    #[serde(default)]
    pub namespace_id: Option<u16>,
    #[serde(default)]
    pub container_kind: Option<u16>,
    #[serde(default)]
    pub container_id: Option<u32>,
    #[serde(default)]
    pub object_count: Option<u16>,
    #[serde(default)]
    pub descriptors: Vec<DescriptorJson>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// resident 容器概要。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResidentContainerJson {
    #[serde(default)]
    pub slot: u8,
    #[serde(default)]
    pub marker_fid: u16,
    #[serde(default)]
    pub marker_valid: bool,
    #[serde(default)]
    pub marker_version: Option<u8>,
    #[serde(default)]
    pub manifests: Vec<ManifestJson>,
    #[serde(default)]
    pub pkoc_record_count: usize,
    #[serde(default)]
    pub pkor_record_count: usize,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// OATH 记录概要（不解密、不含 secret）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OathOverviewJson {
    #[serde(default)]
    pub container_markers: usize,
    #[serde(default)]
    pub legacy_records: usize,
    #[serde(default)]
    pub container_fids: Vec<String>,
    #[serde(default)]
    pub legacy_fids: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// 结构摘要文档（`picokey-flash-extract/structure/1`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureDocument {
    #[serde(default = "default_structure_schema")]
    pub schema: String,
    #[serde(default)]
    pub device: DeviceJson,
    #[serde(default)]
    pub phymarker: Option<PhyMarkerJson>,
    #[serde(default)]
    pub pin: PinSummaryJson,
    #[serde(default)]
    pub keydev: KeyDevSummaryJson,
    #[serde(default)]
    pub flash: FlashStructureJson,
    #[serde(default)]
    pub resident_containers: Vec<ResidentContainerJson>,
    #[serde(default)]
    pub oath: OathOverviewJson,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for StructureDocument {
    fn default() -> Self {
        Self {
            schema: STRUCTURE_SCHEMA.to_string(),
            device: DeviceJson::default(),
            phymarker: None,
            pin: PinSummaryJson::default(),
            keydev: KeyDevSummaryJson::default(),
            flash: FlashStructureJson::default(),
            resident_containers: Vec::new(),
            oath: OathOverviewJson::default(),
            warnings: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl StructureDocument {
    pub fn validate(&self) -> Result<()> {
        if !is_structure_schema(&self.schema) {
            return Err(BackupError::Format(format!(
                "结构 JSON schema 必须为 {STRUCTURE_SCHEMA}，实际为 {}",
                self.schema
            )));
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    pub fn from_json_str(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }

    pub fn read(path: &Path) -> Result<Self> {
        let raw = secure_io::read_file(path)?;
        let text = String::from_utf8(raw)
            .map_err(|_| BackupError::Format("结构 JSON 文件不是有效 UTF-8".into()))?;
        let document = Self::from_json_str(&text)?;
        document.validate()?;
        Ok(document)
    }

    pub fn write_secure(&self, path: &Path) -> Result<()> {
        let text = self.to_json_pretty()?;
        secure_io::write_secure(path, text.as_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential() -> CredentialJson {
        CredentialJson {
            slot: 7,
            rp_id: "example.com".into(),
            rp_id_hash: Some("aa".repeat(32)),
            user_id_hex: "0102".into(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            credential_id_hex: "deadbeef".into(),
            credential_id_b64url: Some("3q2-7w".into()),
            resident_id_hex: "c5".repeat(42),
            alg: -7,
            alg_name: Some("ES256".into()),
            curve: 1,
            curve_name: Some("P-256".into()),
            public_key_cose_hex: Some("a5010203262001215820".into()),
            private_key_hex: Some("11".repeat(32)),
            private_key_encoding: Some("raw".into()),
            imported: true,
            status_name: Some("active".into()),
            ..CredentialJson::default()
        }
    }

    fn oath() -> OathAccountJson {
        OathAccountJson {
            name: "alice@example.com".into(),
            account_type: "TOTP".into(),
            algorithm: "SHA1".into(),
            digits: 6,
            secret_base32: Some("JBSWY3DPEHPK3PXP".into()),
            secret_hex: Some("48656c6c6f21deadbeef".into()),
            period: Some(30),
            touch_required: Some(false),
            ..OathAccountJson::default()
        }
    }

    #[test]
    fn extract_document_roundtrips_with_unknown_fields() {
        let mut document = ExtractDocument {
            device: Some(DeviceJson {
                serial_uid: Some("0102030405060708".into()),
                serial_hash: Some("66".repeat(32)),
                pin_retries: Some(8),
                keydev_format: Some("0x03".into()),
                ..DeviceJson::default()
            }),
            resident_credentials: vec![credential()],
            oath_accounts: vec![oath()],
            warnings: vec!["w".into()],
            ..ExtractDocument::default()
        };
        document
            .extra
            .insert("future_field".into(), Value::String("keep".into()));
        document.resident_credentials[0]
            .extra
            .insert("future_cred".into(), Value::Bool(true));

        let text = document.to_json_pretty().unwrap();
        assert!(text.contains("picokey-flash-extract/1"));
        assert!(text.contains("future_field"));
        let parsed = ExtractDocument::from_json_str(&text).unwrap();
        assert_eq!(parsed, document);
        parsed.validate().unwrap();
    }

    #[test]
    fn extract_document_accepts_python_style_nulls_and_rejects_wrong_schema() {
        let text = r#"{
            "schema": "picokey-flash-extract/1",
            "device": {"serial_uid": "0102030405060708", "serial_hash": "66", "pin_retries": null, "keydev_format": null},
            "resident_credentials": [{"slot": 0, "rp_id": "x", "rp_id_hash": null, "alg": -7, "curve": 1, "private_key_hex": null}],
            "oath_accounts": [],
            "warnings": []
        }"#;
        let document = ExtractDocument::from_json_str(text).unwrap();
        document.validate().unwrap();
        assert!(document.resident_credentials[0].private_key_hex.is_none());

        let mut bad = document.clone();
        bad.schema = "picokey-flash-extract/2".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn structure_document_roundtrips() {
        let document = StructureDocument {
            device: DeviceJson {
                serial_uid: Some("0102030405060708".into()),
                serial_hash: Some("66".repeat(32)),
                pin_retries: Some(8),
                keydev_format: Some("raw32".into()),
                ..DeviceJson::default()
            },
            phymarker: Some(PhyMarkerJson {
                addr: "0x10100000".into(),
                version: 1,
                flags: 0,
                crc_ok: true,
                ..PhyMarkerJson::default()
            }),
            pin: PinSummaryJson {
                present: true,
                length: Some(35),
                retries: Some(8),
                power_cycle_locked: Some(false),
                legacy: Some(false),
                format_version: Some(1),
                ..PinSummaryJson::default()
            },
            keydev: KeyDevSummaryJson {
                present: true,
                length: Some(61),
                format: Some("0x03".into()),
                ..KeyDevSummaryJson::default()
            },
            flash: FlashStructureJson {
                base: 0x1000_0000,
                size: 2 * 1024 * 1024,
                record_count: 1,
                records: vec![FlashRecordJson {
                    region: "data".into(),
                    fid: 0x1080,
                    length: 35,
                    ..FlashRecordJson::default()
                }],
                ..FlashStructureJson::default()
            },
            resident_containers: vec![ResidentContainerJson {
                slot: 0,
                marker_fid: 0xCF00,
                marker_valid: true,
                manifests: vec![ManifestJson {
                    manifest_slot: 0,
                    fid: 0xD100,
                    present: true,
                    parsed: true,
                    generation: Some(1),
                    object_count: Some(7),
                    descriptors: vec![DescriptorJson {
                        object_type: 1,
                        record_id: 0xD300,
                        logical_size: 32,
                        stored_size: 32,
                        policy_id: 0x0200,
                        protection: 1,
                        record_present: true,
                        record_header_ok: true,
                        ..DescriptorJson::default()
                    }],
                    ..ManifestJson::default()
                }],
                ..ResidentContainerJson::default()
            }],
            oath: OathOverviewJson {
                container_markers: 1,
                legacy_records: 0,
                container_fids: vec!["0xba00".into()],
                ..OathOverviewJson::default()
            },
            ..StructureDocument::default()
        };
        let text = document.to_json_pretty().unwrap();
        let parsed = StructureDocument::from_json_str(&text).unwrap();
        assert_eq!(parsed, document);
        parsed.validate().unwrap();
    }
}
