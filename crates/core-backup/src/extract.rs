//! 离线只读解析：结构摘要（无需 PIN）与 PIN 校验后的领域提取。

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use core_crypto::container;
use core_crypto::error::CryptoError;
use core_crypto::kdf;
use core_flash::constants::FLASH_BASE;
use core_flash::credential::{self, FidoRoots, ResidentSlot};
use core_flash::fs::FlashImage;
use core_flash::phymarker::{self, PhyMarker};
use core_flash::{ef, oath};
use zeroize::Zeroizing;

use crate::json_schema::{
    CredentialJson, DescriptorJson, DeviceJson, ExtractDocument, FlashRecordJson,
    FlashStructureJson, KeyDevSummaryJson, ManifestJson, OathAccountJson, OathOverviewJson,
    PhyMarkerJson, PinSummaryJson, ResidentContainerJson, StructureDocument,
};
use crate::{BackupError, Result};

/// FIDO resident 对象类型（与 core-flash 容器布局一致）。
pub const OBJ_RP_ID_HASH: u16 = 0x0001;
pub const OBJ_CLIENT_ID: u16 = 0x0002;
pub const OBJ_CREDENTIAL: u16 = 0x0003;
pub const OBJ_PUBLIC_KEY: u16 = 0x0004;
pub const OBJ_METADATA: u16 = 0x0005;
pub const OBJ_PRIVATE_KEY: u16 = 0x0006;
pub const OBJ_STATE: u16 = 0x0007;

/// resident STATE 对象长度：status + properties + expiration(u32)。
pub const RESIDENT_METADATA_SIZE: usize = 6;
/// resident properties：imported 标志。
pub const RESIDENT_PROPERTY_IMPORTED: u8 = 0x01;
/// resident id 长度。
pub const CRED_RESIDENT_LEN: usize = 42;
/// resident 协议标识（2.3 / 2.6）在 resident id 偏移 4 处。
pub const CRED_PROTO_RESIDENT_23: [u8; 4] = [0xF1, 0xD0, 0x02, 0x23];
pub const CRED_PROTO_RESIDENT_26: [u8; 4] = [0xF1, 0xD0, 0x02, 0x26];

pub const ALG_ES256: i64 = -7;
pub const ALG_ES384: i64 = -35;
pub const ALG_ES512: i64 = -36;
pub const ALG_ES256K: i64 = -47;
pub const CURVE_P256: i64 = 1;
pub const CURVE_P384: i64 = 2;
pub const CURVE_P521: i64 = 3;
pub const CURVE_P256K1: i64 = 8;

/// 设备身份解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub uid: [u8; 8],
    pub serial_hash: [u8; 32],
    pub phymarker: Option<PhyMarker>,
    pub warnings: Vec<String>,
}

fn hex_upper_lower(raw: &[u8]) -> String {
    hex::encode(raw)
}

/// 解析设备身份；`uid_override` 等价 Python `--device-uid-hex`。
pub fn resolve_device_identity(
    data: &[u8],
    uid_override: Option<[u8; 8]>,
) -> Result<DeviceIdentity> {
    if let Some(uid) = uid_override {
        return Ok(DeviceIdentity {
            uid,
            serial_hash: kdf::sha256(&uid),
            phymarker: None,
            warnings: vec!["已使用显式 UID 覆盖设备序列号并重算 serial_hash".into()],
        });
    }
    let marker = phymarker::parse_phymarker(data, FLASH_BASE)?;
    if !marker.crc_ok {
        return Err(BackupError::Integrity(
            "phy marker CRC 校验失败；若确认设备 UID 可显式指定 uid_override".into(),
        ));
    }
    Ok(DeviceIdentity {
        uid: marker.uid,
        serial_hash: marker.serial_hash,
        phymarker: Some(marker),
        warnings: Vec::new(),
    })
}

/// 解析整片镜像（保留链错误供结构摘要展示）。
pub fn parse_image(data: &[u8]) -> Result<FlashImage> {
    Ok(FlashImage::parse(data)?)
}

/// 严格解析：链表损坏直接报错（导入目标镜像使用）。
pub fn parse_image_strict(data: &[u8]) -> Result<FlashImage> {
    let image = FlashImage::parse(data)?;
    if !image.chain_errors.is_empty() {
        let details = image
            .chain_errors
            .iter()
            .map(|(region, error)| format!("{region}: {error}"))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(BackupError::Integrity(format!(
            "Flash 池链表损坏: {details}"
        )));
    }
    Ok(image)
}

/// `EF_KEY_DEV` 格式标签（与 Python `_keydev_format_label` 一致）。
pub fn keydev_format_label(payload: Option<&[u8]>) -> Option<String> {
    let payload = payload?;
    if payload.len() == 32 {
        return Some("raw32".into());
    }
    if payload.len() == 33 && payload[0] == 0x01 {
        return Some("0x01".into());
    }
    if payload.len() == 61 && (payload[0] == 0x02 || payload[0] == 0x03) {
        return Some(format!("0x{:02x}", payload[0]));
    }
    if payload.is_empty() {
        return Some("empty".into());
    }
    Some(format!(
        "unsupported(len={},fmt=0x{:02x})",
        payload.len(),
        payload[0]
    ))
}

/// 算法名称（与 Python `algorithm_name` 一致）。
pub fn algorithm_name(alg: i64) -> String {
    match alg {
        -7 => "ES256",
        -8 => "EdDSA",
        -9 => "ESP256",
        -19 => "Ed25519",
        -25 => "ECDH-ES+HKDF-256",
        -35 => "ES384",
        -36 => "ES512",
        -47 => "ES256K",
        -51 => "ESP384",
        -52 => "ESP512",
        -53 => "Ed448",
        -257 => "RS256",
        -258 => "RS384",
        -259 => "RS512",
        -265 => "ESB256",
        -267 => "ESB384",
        -268 => "ESB512",
        _ => return format!("unknown({alg})"),
    }
    .to_string()
}

/// 曲线名称（与 Python `curve_name` 一致）。
pub fn curve_name(curve: i64) -> String {
    match curve {
        1 => "P-256",
        2 => "P-384",
        3 => "P-521",
        4 => "X25519",
        5 => "X448",
        6 => "Ed25519",
        7 => "Ed448",
        8 => "P-256K1",
        9 => "BP256R1",
        10 => "BP384R1",
        11 => "BP512R1",
        _ => return format!("unknown({curve})"),
    }
    .to_string()
}

fn status_name(status: u8) -> &'static str {
    match status {
        0 => "active",
        1 => "expired",
        2 => "revoked",
        _ => "unknown",
    }
}

fn credential_protocol_is_resident(resident_id: &[u8]) -> bool {
    resident_id.len() >= 8
        && (resident_id[4..8] == CRED_PROTO_RESIDENT_23
            || resident_id[4..8] == CRED_PROTO_RESIDENT_26)
}

fn resident_id_uses_stable_keys(resident_id: &[u8]) -> bool {
    resident_id.len() == CRED_RESIDENT_LEN && resident_id[4..8] == CRED_PROTO_RESIDENT_26
}

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    if offset + 4 > data.len() {
        return 0;
    }
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

// ---------------------------------------------------------------------------
// 结构摘要（无需 PIN）
// ---------------------------------------------------------------------------

fn manifest_layout_valid(manifest: &container::Manifest, slot: u8) -> bool {
    manifest.namespace_id == credential::FIDO_OBJECT_NAMESPACE
        && manifest.container_kind == credential::FIDO_RESIDENT_CONTAINER_KIND
        && manifest.container_id == slot as u32
        && manifest.object_count > 0
}

fn describe_manifest(image: &FlashImage, slot: u8, manifest_slot: u8) -> ManifestJson {
    let fid = credential::manifest_fid(slot, manifest_slot);
    let raw = image.get_file(fid);
    let mut entry = ManifestJson {
        manifest_slot,
        fid,
        present: raw.is_some(),
        ..ManifestJson::default()
    };
    let Some(raw) = raw else {
        return entry;
    };
    match container::parse_manifest(raw, None, false) {
        Ok(manifest) => {
            entry.parsed = true;
            entry.generation = Some(manifest.generation);
            entry.previous_generation = Some(manifest.previous_generation);
            entry.namespace_id = Some(manifest.namespace_id);
            entry.container_kind = Some(manifest.container_kind);
            entry.container_id = Some(manifest.container_id);
            entry.object_count = Some(manifest.object_count);
            for desc in &manifest.objects {
                let mut summary = DescriptorJson {
                    object_type: desc.object_type,
                    object_tag: desc.object_tag,
                    generation: desc.generation,
                    logical_size: desc.logical_size,
                    stored_size: desc.stored_size,
                    record_id: desc.record_id,
                    policy_id: desc.policy_id,
                    key_domain: desc.key_domain,
                    protection: desc.protection,
                    flags: desc.flags,
                    ..DescriptorJson::default()
                };
                if desc.record_id <= 0xFFFF {
                    if let Some(record_raw) = image.get_file(desc.record_id as u16) {
                        summary.record_present = true;
                        summary.record_length = Some(record_raw.len());
                        summary.record_header_ok =
                            container::parse_record(record_raw, desc).is_ok();
                    }
                }
                entry.descriptors.push(summary);
            }
            entry.layout_valid = manifest_layout_valid(&manifest, slot);
        }
        Err(error) => entry.error = Some(error.to_string()),
    }
    entry
}

fn describe_resident_containers(image: &FlashImage) -> Vec<ResidentContainerJson> {
    let pkoc_count = image
        .all_records()
        .filter(|record| record.payload.starts_with(b"PKOC"))
        .count();
    let pkor_count = image
        .all_records()
        .filter(|record| record.payload.starts_with(b"PKOR"))
        .count();
    let mut slots: BTreeSet<u8> = BTreeSet::new();
    for marker in credential::scan_markers(image) {
        slots.insert(marker.slot);
    }
    slots
        .into_iter()
        .map(|slot| {
            let marker_fid = credential::resident_marker_fid(slot);
            let marker_raw = image.get_file(marker_fid).unwrap_or(&[]);
            ResidentContainerJson {
                slot,
                marker_fid,
                marker_valid: credential::is_resident_marker(marker_raw, marker_fid),
                marker_version: marker_raw.get(4).copied(),
                manifests: vec![
                    describe_manifest(image, slot, 0),
                    describe_manifest(image, slot, 1),
                ],
                pkoc_record_count: pkoc_count,
                pkor_record_count: pkor_count,
                ..ResidentContainerJson::default()
            }
        })
        .collect()
}

fn describe_oath(image: &FlashImage) -> OathOverviewJson {
    let mut overview = OathOverviewJson::default();
    for slot in 0..=oath::MAX_OATH_CRED {
        let fid = oath::EF_OATH_CRED + slot;
        let Some(payload) = image.get_file(fid) else {
            continue;
        };
        if oath::is_oath_marker(payload, fid) {
            overview.container_markers += 1;
            overview.container_fids.push(format!("0x{fid:04x}"));
        } else if payload.starts_with(oath::OATH_MARKER_MAGIC) {
            // marker 损坏：只记录 FID，不输出 payload。
            overview.container_markers += 1;
            overview.container_fids.push(format!("0x{fid:04x}"));
        } else {
            overview.legacy_records += 1;
            overview.legacy_fids.push(format!("0x{fid:04x}"));
        }
    }
    overview
}

fn describe_flash(image: &FlashImage, data: &[u8]) -> FlashStructureJson {
    let records = image
        .all_records()
        .map(|record| FlashRecordJson {
            region: record.region.to_string(),
            addr: record.addr,
            next_ptr: record.next_ptr,
            prev_ptr: record.prev_ptr,
            fid: record.fid,
            length: record.payload.len(),
            extended: record.extended,
            orphan: record.orphan,
            ..FlashRecordJson::default()
        })
        .collect::<Vec<_>>();
    FlashStructureJson {
        base: FLASH_BASE,
        size: data.len(),
        end_flash: image.end_flash,
        end_rom_pool: image.end_rom_pool,
        start_rom_pool: image.start_rom_pool,
        end_data_pool: image.end_data_pool,
        start_data_pool: image.start_data_pool,
        sentinel_rom_next: read_u32_le(data, (image.end_rom_pool - FLASH_BASE) as usize),
        sentinel_data_next: read_u32_le(data, (image.end_data_pool - FLASH_BASE) as usize),
        chain_errors: image.chain_errors.clone(),
        warnings: image.warnings.clone(),
        record_count: records.len(),
        records,
        ..FlashStructureJson::default()
    }
}

/// 生成 `picokey-flash-extract/structure/1` 结构摘要（不需要 PIN）。
pub fn structure_summary(data: &[u8], uid_override: Option<[u8; 8]>) -> Result<StructureDocument> {
    let identity = resolve_device_identity(data, uid_override)?;
    let image = parse_image(data)?;

    let ef_pin = image.get_file(ef::EF_PIN_FID);
    let mut warnings = identity.warnings.clone();
    let mut pin = PinSummaryJson {
        present: ef_pin.is_some(),
        length: ef_pin.map(|payload| payload.len()),
        ..PinSummaryJson::default()
    };
    if let Some(payload) = ef_pin {
        match kdf::parse_pin_payload(payload) {
            Ok(info) => {
                pin.retries = Some(info.retries as u32);
                pin.power_cycle_locked = Some(info.power_cycle_locked);
                pin.legacy = Some(info.legacy);
                pin.format_version = Some(info.format_version as u32);
            }
            Err(error) => {
                pin.error = Some(error.to_string());
                warnings.push(format!("EF_PIN 解析失败: {error}"));
            }
        }
    } else {
        warnings.push("备份中缺少 EF_PIN".into());
    }

    let ef_keydev = image.get_file(ef::EF_KEY_DEV_FID);
    let keydev = KeyDevSummaryJson {
        present: ef_keydev.is_some(),
        length: ef_keydev.map(|payload| payload.len()),
        format: keydev_format_label(ef_keydev),
        ..KeyDevSummaryJson::default()
    };
    if ef_keydev.is_none() {
        warnings.push("备份中缺少 EF_KEY_DEV".into());
    }

    let flash = describe_flash(&image, data);
    for warning in &image.warnings {
        if !warnings.contains(warning) {
            warnings.push(warning.clone());
        }
    }

    Ok(StructureDocument {
        device: DeviceJson {
            serial_uid: Some(hex_upper_lower(&identity.uid)),
            serial_hash: Some(hex_upper_lower(&identity.serial_hash)),
            pin_retries: pin.retries,
            keydev_format: keydev.format.clone(),
            ..DeviceJson::default()
        },
        phymarker: identity.phymarker.as_ref().map(|marker| PhyMarkerJson {
            addr: format!("0x{:08x}", marker.addr),
            version: marker.version,
            flags: marker.flags,
            crc_ok: marker.crc_ok,
            ..PhyMarkerJson::default()
        }),
        pin,
        keydev,
        flash,
        resident_containers: describe_resident_containers(&image),
        oath: describe_oath(&image),
        warnings,
        ..StructureDocument::default()
    })
}

// ---------------------------------------------------------------------------
// PIN 校验后的凭据提取
// ---------------------------------------------------------------------------

fn metadata_from_slot(slot: &ResidentSlot) -> BTreeMap<u16, Vec<u8>> {
    slot.objects
        .iter()
        .map(|object| (object.object_type, object.plaintext.clone()))
        .collect()
}

pub(crate) fn extract_resident(
    image: &FlashImage,
    serial_hash: &[u8; 32],
    keydev: &[u8; 32],
) -> Result<Vec<CredentialJson>> {
    let kbase = kdf::derive_kbase(serial_hash)?;
    let mut slots: BTreeSet<u8> = BTreeSet::new();
    for marker in credential::scan_markers(image) {
        slots.insert(marker.slot);
    }
    let mut out = Vec::new();
    for slot in slots {
        let primary = FidoRoots {
            manifest_root: Zeroizing::new(*kbase),
            public_root: Zeroizing::new(*kbase),
            secret_root: Zeroizing::new(*keydev),
        };
        let legacy = FidoRoots {
            manifest_root: Zeroizing::new(*keydev),
            public_root: Zeroizing::new(*keydev),
            secret_root: Zeroizing::new(*keydev),
        };
        let parsed = match credential::read_slot(image, slot, &primary) {
            Ok(parsed) => parsed,
            Err(primary_error) => match credential::read_slot(image, slot, &legacy) {
                Ok(parsed) => parsed,
                Err(legacy_error) => {
                    return Err(BackupError::Integrity(format!(
                        "resident 容器解析/解密失败 (slot={slot}): \
                         primary={primary_error}; legacy={legacy_error}"
                    )))
                }
            },
        };
        out.push(slot_to_credential(&parsed, keydev)?);
    }
    Ok(out)
}

fn required_object(objects: &BTreeMap<u16, Vec<u8>>, object_type: u16) -> Result<&[u8]> {
    objects.get(&object_type).map(Vec::as_slice).ok_or_else(|| {
        BackupError::Integrity(format!("resident 对象缺失 (object_type={object_type})"))
    })
}

fn slot_to_credential(slot: &ResidentSlot, keydev: &[u8; 32]) -> Result<CredentialJson> {
    let objects = metadata_from_slot(slot);
    let slot_id = slot.slot;

    let (status, properties, expiration) = match objects.get(&OBJ_STATE) {
        Some(raw) => {
            if raw.len() != RESIDENT_METADATA_SIZE {
                return Err(BackupError::Integrity(format!(
                    "STATE 长度无效 (slot={slot_id})"
                )));
            }
            let status = raw[0];
            if status > 2 {
                return Err(BackupError::Integrity(format!(
                    "STATE 状态无效 (slot={slot_id}, status={status})"
                )));
            }
            (
                status,
                raw[1],
                u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]),
            )
        }
        None => (0, 0, 0),
    };

    let rp_id_hash = required_object(&objects, OBJ_RP_ID_HASH)?.to_vec();
    if rp_id_hash.len() != 32 {
        return Err(BackupError::Integrity(format!(
            "RP_ID_HASH 长度无效 (slot={slot_id})"
        )));
    }
    let client_id = required_object(&objects, OBJ_CLIENT_ID)?.to_vec();
    if client_id.len() < CRED_RESIDENT_LEN {
        return Err(BackupError::Integrity(format!(
            "CLIENT_ID 长度不足 (slot={slot_id})"
        )));
    }
    let credential_raw = required_object(&objects, OBJ_CREDENTIAL)?.to_vec();
    if credential_raw.is_empty() {
        return Err(BackupError::Integrity(format!(
            "CREDENTIAL 对象缺失 (slot={slot_id})"
        )));
    }
    let public_key_raw = objects.get(&OBJ_PUBLIC_KEY).cloned();
    let resident_id = client_id[..CRED_RESIDENT_LEN].to_vec();
    if !credential_protocol_is_resident(&resident_id) {
        return Err(BackupError::Integrity(format!(
            "resident_id 协议标识无效 (slot={slot_id})"
        )));
    }
    let imported = properties & RESIDENT_PROPERTY_IMPORTED != 0;
    let stable_keys = resident_id_uses_stable_keys(&resident_id);

    let (metadata, private_key_hex, private_key_encoding) = if imported {
        let metadata_raw = required_object(&objects, OBJ_METADATA)?;
        let private_key_raw = required_object(&objects, OBJ_PRIVATE_KEY)?.to_vec();
        if private_key_raw.is_empty() {
            return Err(BackupError::Integrity(format!(
                "PRIVATE_KEY 对象缺失 (slot={slot_id})"
            )));
        }
        (
            decode_metadata(metadata_raw)?,
            Some(hex::encode(&private_key_raw)),
            "raw".to_string(),
        )
    } else {
        let decrypted = kdf::decrypt_credential_envelope(&credential_raw, keydev, &rp_id_hash)
            .map_err(|_| {
                BackupError::Integrity(format!("凭据 envelope 解密/校验失败 (slot={slot_id})"))
            })?;
        (
            decode_metadata(&decrypted.plaintext)?,
            None,
            "scalar".to_string(),
        )
    };

    let key_seed: &[u8] = if stable_keys {
        &resident_id
    } else {
        &credential_raw
    };
    let extensions = &metadata.extensions;
    let hmac_secret_key_hex = if extensions.hmac_secret {
        Some(hex::encode(*kdf::derive_hmac_secret_key(key_seed, keydev)?))
    } else {
        None
    };
    let large_blob_key_hex = if extensions.large_blob_key {
        Some(hex::encode(*kdf::derive_large_blob_key(key_seed, keydev)?))
    } else {
        None
    };
    let cose = decode_cose_key(public_key_raw.as_deref());

    Ok(CredentialJson {
        slot: slot_id as u32,
        rp_id: metadata.rp_id.clone(),
        rp_id_hash: Some(hex::encode(&rp_id_hash)),
        user_id_hex: hex::encode(&metadata.user_id),
        user_name: metadata.user_name.clone(),
        user_display_name: metadata.user_display_name.clone(),
        credential_id_hex: hex::encode(&credential_raw),
        credential_id_b64url: Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&credential_raw),
        ),
        resident_id_hex: hex::encode(&resident_id),
        alg: metadata.alg,
        alg_name: Some(algorithm_name(metadata.alg)),
        curve: metadata.curve,
        curve_name: Some(curve_name(metadata.curve)),
        public_key_cose_hex: public_key_raw.as_ref().map(hex::encode),
        private_key_hex,
        private_key_pem: None,
        private_key_encoding: Some(private_key_encoding),
        cred_protect: extensions.cred_protect,
        cred_blob_hex: extensions.cred_blob.as_ref().map(hex::encode),
        hmac_secret: extensions.hmac_secret,
        large_blob_key_hex,
        third_party_payment: extensions.third_party_payment,
        use_sign_count: metadata.use_sign_count,
        imported,
        status: status as u32,
        status_name: Some(status_name(status).to_string()),
        properties: properties as u32,
        expiration,
        board_creation: metadata.board_creation,
        rtc_creation: metadata.rtc_creation,
        opts_rk: metadata.opts_rk,
        hmac_secret_key_hex,
        large_blob_key_enabled: extensions.large_blob_key,
        public_key_kty: cose.kty,
        public_key_alg: cose.alg,
        public_key_crv: cose.crv,
        public_key_x_hex: cose.x_hex,
        public_key_y_hex: cose.y_hex,
        ..CredentialJson::default()
    })
}

/// 提取结果：JSON 文档 + 领域结构（resident/OATH 条目）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedBundle {
    pub document: ExtractDocument,
}

impl ExtractedBundle {
    pub fn resident(&self) -> &[CredentialJson] {
        &self.document.resident_credentials
    }

    pub fn oath(&self) -> &[OathAccountJson] {
        &self.document.oath_accounts
    }
}

pub(crate) fn oath_to_json(account: &oath::OathAccount) -> OathAccountJson {
    OathAccountJson {
        name: account.name.clone(),
        account_type: account.kind.clone(),
        algorithm: account.algorithm.clone(),
        digits: account.digits as u32,
        secret_base32: Some(crate::base32_encode(&account.secret)),
        secret_hex: Some(hex::encode(&account.secret)),
        period: account.period.map(u64::from),
        counter: account.counter,
        touch_required: Some(account.touch_required),
        uri: None,
        ..OathAccountJson::default()
    }
}

/// PIN 校验后提取 resident passkey 与 OATH 账户。
///
/// 只读：不修改输入镜像；PIN 仅参与 KDF，不写入结果或错误。
pub fn extract_credentials(
    data: &[u8],
    pin: &[u8],
    uid_override: Option<[u8; 8]>,
) -> Result<ExtractedBundle> {
    let identity = resolve_device_identity(data, uid_override)?;
    let image = parse_image(data)?;
    let ef_pin = image
        .get_file(ef::EF_PIN_FID)
        .ok_or_else(|| BackupError::Format("备份中缺少 EF_PIN，无法校验 PIN".into()))?;
    let ef_keydev = image
        .get_file(ef::EF_KEY_DEV_FID)
        .ok_or_else(|| BackupError::Format("备份中缺少 EF_KEY_DEV，无法解密凭据".into()))?;
    let pin_info = kdf::parse_pin_payload(ef_pin)?;

    kdf::verify_pin(ef_pin, pin, &identity.serial_hash, Some(&identity.uid)).map_err(|error| {
        match error {
            CryptoError::InvalidPin => BackupError::InvalidPin,
            other => BackupError::Crypto(other),
        }
    })?;

    let session = kdf::derive_session_pin(pin, &identity.serial_hash)?;
    let keydev = match kdf::derive_keydev(ef_keydev, Some(&session), &identity.serial_hash) {
        Ok(keydev) => keydev,
        Err(CryptoError::InvalidPin) => {
            return Err(BackupError::Integrity(
                "设备密钥解密校验失败：密文损坏或数据不匹配".into(),
            ))
        }
        Err(error) => return Err(BackupError::Crypto(error)),
    };

    let resident = extract_resident(&image, &identity.serial_hash, &keydev)?;
    let oath_accounts = oath::extract_accounts(&image, &identity.serial_hash)?;
    let oath_json = oath_accounts.iter().map(oath_to_json).collect::<Vec<_>>();

    if resident.is_empty() && oath_json.is_empty() {
        return Err(BackupError::NoCredentials);
    }

    let mut warnings = identity.warnings.clone();
    for warning in &image.warnings {
        if !warnings.contains(warning) {
            warnings.push(warning.clone());
        }
    }

    Ok(ExtractedBundle {
        document: ExtractDocument {
            device: Some(DeviceJson {
                serial_uid: Some(hex::encode(identity.uid)),
                serial_hash: Some(hex::encode(identity.serial_hash)),
                pin_retries: Some(pin_info.retries as u32),
                keydev_format: keydev_format_label(Some(ef_keydev)),
                ..DeviceJson::default()
            }),
            resident_credentials: resident,
            oath_accounts: oath_json,
            warnings,
            ..ExtractDocument::default()
        },
    })
}

/// 提取并写出 `picokey-flash-extract/1` JSON（0600、拒绝符号链接）。
pub fn extract_to_json_file(
    data: &[u8],
    pin: &[u8],
    uid_override: Option<[u8; 8]>,
    output: &std::path::Path,
) -> Result<ExtractDocument> {
    let bundle = extract_credentials(data, pin, uid_override)?;
    bundle.document.write_secure(output)?;
    Ok(bundle.document)
}

/// 生成结构摘要并写出 JSON（0600、拒绝符号链接）。
pub fn structure_to_json_file(
    data: &[u8],
    uid_override: Option<[u8; 8]>,
    output: &std::path::Path,
) -> Result<StructureDocument> {
    let document = structure_summary(data, uid_override)?;
    document.write_secure(output)?;
    Ok(document)
}

/// 解析 `Value` 的整数键（metadata/COSE map 使用非负或负整数键）。
pub(crate) fn value_key(value: &ciborium::value::Value) -> Option<i128> {
    match value {
        ciborium::value::Value::Integer(integer) => Some(i128::from(*integer)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// CBOR 元数据 / COSE 公钥解析（ciborium）
// ---------------------------------------------------------------------------

/// 凭据元数据中的扩展标志。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetadataExtensions {
    pub cred_protect: u32,
    pub cred_blob: Option<Vec<u8>>,
    pub hmac_secret: bool,
    pub large_blob_key: bool,
    pub third_party_payment: bool,
}

/// 凭据/导入元数据（CBOR 字段 1..=13）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialMetadata {
    pub rp_id: String,
    pub rp_id_hash: Option<Vec<u8>>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub board_creation: u32,
    pub extensions: MetadataExtensions,
    pub use_sign_count: bool,
    pub alg: i64,
    pub curve: i64,
    pub opts_rk: Option<bool>,
    pub rtc_creation: Option<u32>,
    pub resident_id: Option<Vec<u8>>,
}

impl Default for CredentialMetadata {
    fn default() -> Self {
        Self {
            rp_id: String::new(),
            rp_id_hash: None,
            user_id: Vec::new(),
            user_name: String::new(),
            user_display_name: String::new(),
            board_creation: 0,
            extensions: MetadataExtensions::default(),
            use_sign_count: false,
            alg: ALG_ES256,
            curve: CURVE_P256,
            opts_rk: None,
            rtc_creation: None,
            resident_id: None,
        }
    }
}

fn cbor_u32(value: &ciborium::value::Value) -> Option<u32> {
    match value {
        ciborium::value::Value::Integer(integer) => {
            let raw = i128::from(*integer);
            u32::try_from(raw).ok()
        }
        _ => None,
    }
}

fn cbor_i64(value: &ciborium::value::Value) -> Option<i64> {
    match value {
        ciborium::value::Value::Integer(integer) => i64::try_from(*integer).ok(),
        _ => None,
    }
}

/// 解码凭据元数据 CBOR；字段类型与 Python `parse_credential_metadata_cbor` 一致。
pub fn decode_metadata(raw: &[u8]) -> Result<CredentialMetadata> {
    use ciborium::value::Value as Cbor;

    let value: Cbor = ciborium::de::from_reader(raw)
        .map_err(|_| BackupError::Integrity("凭据元数据 CBOR 无效".into()))?;
    let Cbor::Map(entries) = value else {
        return Err(BackupError::Integrity(
            "凭据元数据 CBOR 顶层不是 map".into(),
        ));
    };
    let mut metadata = CredentialMetadata::default();
    for (key, value) in entries {
        let Some(key) = value_key(&key) else {
            return Err(BackupError::Integrity(
                "凭据元数据 CBOR map 键不是整数".into(),
            ));
        };
        match key {
            0x01 => match value {
                Cbor::Text(text) => metadata.rp_id = text,
                _ => return Err(BackupError::Integrity("CBOR 字段 1 rpId 类型无效".into())),
            },
            0x02 => match value {
                Cbor::Bytes(bytes) => metadata.rp_id_hash = Some(bytes),
                _ => {
                    return Err(BackupError::Integrity(
                        "CBOR 字段 2 rpIdHash 类型无效".into(),
                    ))
                }
            },
            0x03 => match value {
                Cbor::Bytes(bytes) => metadata.user_id = bytes,
                _ => return Err(BackupError::Integrity("CBOR 字段 3 userId 类型无效".into())),
            },
            0x04 => match value {
                Cbor::Text(text) => metadata.user_name = text,
                _ => {
                    return Err(BackupError::Integrity(
                        "CBOR 字段 4 userName 类型无效".into(),
                    ))
                }
            },
            0x05 => match value {
                Cbor::Text(text) => metadata.user_display_name = text,
                _ => {
                    return Err(BackupError::Integrity(
                        "CBOR 字段 5 userDisplayName 类型无效".into(),
                    ))
                }
            },
            0x06 => {
                metadata.board_creation = cbor_u32(&value).ok_or_else(|| {
                    BackupError::Integrity("CBOR 字段 6 board_creation 类型无效".into())
                })?
            }
            0x07 => {
                let Cbor::Map(entries) = value else {
                    return Err(BackupError::Integrity("CBOR extensions 不是 map".into()));
                };
                for (key, value) in entries {
                    let Cbor::Text(key) = key else {
                        return Err(BackupError::Integrity("CBOR extensions 键不是文本".into()));
                    };
                    match key.as_str() {
                        "credProtect" => {
                            metadata.extensions.cred_protect =
                                cbor_u32(&value).ok_or_else(|| {
                                    BackupError::Integrity("CBOR credProtect 类型无效".into())
                                })?
                        }
                        "credBlob" => match value {
                            Cbor::Bytes(bytes) => metadata.extensions.cred_blob = Some(bytes),
                            _ => {
                                return Err(BackupError::Integrity("CBOR credBlob 类型无效".into()))
                            }
                        },
                        "hmac-secret" | "largeBlobKey" | "thirdPartyPayment" => {
                            let Cbor::Bool(flag) = value else {
                                return Err(BackupError::Integrity(format!("CBOR {key} 类型无效")));
                            };
                            match key.as_str() {
                                "hmac-secret" => metadata.extensions.hmac_secret = flag,
                                "largeBlobKey" => metadata.extensions.large_blob_key = flag,
                                _ => metadata.extensions.third_party_payment = flag,
                            }
                        }
                        _ => {}
                    }
                }
            }
            0x08 => match value {
                Cbor::Bool(flag) => metadata.use_sign_count = flag,
                _ => {
                    return Err(BackupError::Integrity(
                        "CBOR 字段 8 use_sign_count 类型无效".into(),
                    ))
                }
            },
            0x09 => {
                metadata.alg = cbor_i64(&value)
                    .ok_or_else(|| BackupError::Integrity("CBOR 字段 9 alg 类型无效".into()))?
            }
            0x0A => {
                metadata.curve = cbor_i64(&value)
                    .ok_or_else(|| BackupError::Integrity("CBOR 字段 10 curve 类型无效".into()))?
            }
            0x0B => {
                let Cbor::Map(entries) = value else {
                    return Err(BackupError::Integrity("CBOR opts 不是 map".into()));
                };
                for (key, value) in entries {
                    if let Cbor::Text(key) = key {
                        if key == "rk" {
                            let Cbor::Bool(flag) = value else {
                                return Err(BackupError::Integrity("CBOR opts.rk 类型无效".into()));
                            };
                            metadata.opts_rk = Some(flag);
                        }
                    }
                }
            }
            0x0C => {
                metadata.rtc_creation = Some(cbor_u32(&value).ok_or_else(|| {
                    BackupError::Integrity("CBOR 字段 12 rtc_creation 类型无效".into())
                })?)
            }
            0x0D => match value {
                Cbor::Bytes(bytes) => metadata.resident_id = Some(bytes),
                _ => {
                    return Err(BackupError::Integrity(
                        "CBOR 字段 13 residentId 类型无效".into(),
                    ))
                }
            },
            _ => {}
        }
    }
    Ok(metadata)
}

/// COSE EC2 公钥摘要（软解析：无效时返回全 `None`）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoseKey {
    pub kty: Option<i64>,
    pub alg: Option<i64>,
    pub crv: Option<i64>,
    pub x_hex: Option<String>,
    pub y_hex: Option<String>,
}

/// 软解析 COSE key map（与 Python `_decode_cose_key_soft` 一致）。
pub fn decode_cose_key(raw: Option<&[u8]>) -> CoseKey {
    use ciborium::value::Value as Cbor;

    let mut result = CoseKey::default();
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return result;
    };
    let Ok(Cbor::Map(entries)) = ciborium::de::from_reader::<Cbor, _>(raw) else {
        return result;
    };
    for (key, value) in entries {
        let Some(key) = value_key(&key) else {
            continue;
        };
        match key {
            1 => result.kty = cbor_i64(&value),
            3 => result.alg = cbor_i64(&value),
            -1 => result.crv = cbor_i64(&value),
            -2 => {
                if let Cbor::Bytes(bytes) = value {
                    result.x_hex = Some(hex::encode(bytes));
                }
            }
            -3 => {
                if let Cbor::Bytes(bytes) = value {
                    result.y_hex = Some(hex::encode(bytes));
                }
            }
            _ => {}
        }
    }
    result
}
