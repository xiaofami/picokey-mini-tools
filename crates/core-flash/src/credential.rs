//! Resident credential 容器（PKF1 / PKOC / PKOR）只读解析。
//!
//! 对齐 Python 参考 `src/picokey_tools/containers.py` 的 resident 路径：
//! marker 校验、双 manifest slot 验签与 generation 选择、descriptor/FID 校验、
//! record 解封。只在 current manifest 缺少目标对象时禁止跨 generation 回退；
//! current 存在 descriptor 但 record 缺失/解封失败时，允许尝试旧有效 manifest。

use core_crypto::container::{
    self, Manifest, ObjectDescriptor, FILE_OBJECT_POLICY_HASH_SIZE,
    FILE_OBJECT_PROTECTION_AEAD_SECRET, FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
    FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL,
};
use core_crypto::error::{ContainerError, ContainerResult};
use zeroize::Zeroizing;

use crate::fs::FlashImage;

pub const EF_CRED: u16 = 0xCF00;
pub const FIDO_OBJECT_NAMESPACE: u16 = 0x0002;
pub const FIDO_RESIDENT_CONTAINER_KIND: u16 = 0x0001;
pub const FIDO_RESIDENT_POLICY_ID: u16 = 0x0200;

pub const OBJ_RP_ID_HASH: u16 = 0x0001;
pub const OBJ_CLIENT_ID: u16 = 0x0002;
pub const OBJ_CREDENTIAL: u16 = 0x0003;
pub const OBJ_PUBLIC_KEY: u16 = 0x0004;
pub const OBJ_METADATA: u16 = 0x0005;
pub const OBJ_PRIVATE_KEY: u16 = 0x0006;
pub const OBJ_STATE: u16 = 0x0007;

pub const RESIDENT_MARKER_MAGIC: &[u8; 4] = b"PKF1";
pub const RESIDENT_MARKER_VERSION: u8 = 1;
pub const RESIDENT_MARKER_SIZE: usize = 8;

pub const MANIFEST_SLOT0_PREFIX: u8 = 0xD1;
pub const MANIFEST_SLOT1_PREFIX: u8 = 0xD2;
pub const RECORD_SLOT0_PREFIX: u8 = 0xD3;
pub const RECORD_SLOT1_PREFIX: u8 = 0xD7;
pub const RECORD_PRIVATE_SLOT0_PREFIX: u8 = 0xE0;
pub const RECORD_PRIVATE_SLOT1_PREFIX: u8 = 0xE1;
pub const RECORD_STATE_SLOT0_PREFIX: u8 = 0xE2;
pub const RECORD_STATE_SLOT1_PREFIX: u8 = 0xE3;
pub const RECORD_METADATA_SLOT0_PREFIX: u8 = 0xDB;
pub const RECORD_METADATA_SLOT1_PREFIX: u8 = 0xDC;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentMarker {
    pub slot: u8,
    pub fid: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentObject {
    pub object_type: u16,
    pub logical_size: u32,
    pub protection: u8,
    pub plaintext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentSlot {
    pub slot: u8,
    pub marker_fid: u16,
    pub manifest: Manifest,
    pub objects: Vec<ResidentObject>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FidoRoots {
    pub manifest_root: Zeroizing<[u8; 32]>,
    pub public_root: Zeroizing<[u8; 32]>,
    pub secret_root: Zeroizing<[u8; 32]>,
}

pub fn resident_marker_fid(slot: u8) -> u16 {
    EF_CRED + slot as u16
}

pub fn manifest_fid(slot: u8, manifest_slot: u8) -> u16 {
    let prefix = if manifest_slot == 0 {
        MANIFEST_SLOT0_PREFIX
    } else {
        MANIFEST_SLOT1_PREFIX
    };
    ((prefix as u16) << 8) | slot as u16
}

/// resident record FID（manifest slot 0/1 × object_type）。
pub fn resident_record_fid(slot: u8, manifest_slot: u8, object_type: u16) -> u16 {
    let prefix = match object_type {
        OBJ_METADATA => {
            if manifest_slot == 0 {
                RECORD_METADATA_SLOT0_PREFIX
            } else {
                RECORD_METADATA_SLOT1_PREFIX
            }
        }
        OBJ_PRIVATE_KEY => {
            if manifest_slot == 0 {
                RECORD_PRIVATE_SLOT0_PREFIX
            } else {
                RECORD_PRIVATE_SLOT1_PREFIX
            }
        }
        OBJ_STATE => {
            if manifest_slot == 0 {
                RECORD_STATE_SLOT0_PREFIX
            } else {
                RECORD_STATE_SLOT1_PREFIX
            }
        }
        _ => {
            let base = if manifest_slot == 0 {
                RECORD_SLOT0_PREFIX
            } else {
                RECORD_SLOT1_PREFIX
            };
            base.wrapping_add((object_type - 1) as u8)
        }
    };
    ((prefix as u16) << 8) | slot as u16
}

/// 旧固件对 private key / state 使用通用 record 前缀。
pub fn resident_record_fid_legacy(slot: u8, manifest_slot: u8, object_type: u16) -> u16 {
    let prefix = if object_type == OBJ_METADATA {
        if manifest_slot == 0 {
            RECORD_METADATA_SLOT0_PREFIX
        } else {
            RECORD_METADATA_SLOT1_PREFIX
        }
    } else {
        let base = if manifest_slot == 0 {
            RECORD_SLOT0_PREFIX
        } else {
            RECORD_SLOT1_PREFIX
        };
        base.wrapping_add((object_type - 1) as u8)
    };
    ((prefix as u16) << 8) | slot as u16
}

/// 判断 payload 是否是指定 FID 的有效 `PKF1` resident marker。
pub fn is_resident_marker(payload: &[u8], fid: u16) -> bool {
    if payload.len() != RESIDENT_MARKER_SIZE {
        return false;
    }
    if &payload[0..4] != RESIDENT_MARKER_MAGIC {
        return false;
    }
    if payload[4] != RESIDENT_MARKER_VERSION {
        return false;
    }
    let offset = fid.wrapping_sub(EF_CRED);
    if offset > 0xFF {
        return false;
    }
    payload[5] == (fid as u8) && payload[6] == 0 && payload[7] == 0
}

pub fn parse_marker(payload: &[u8], fid: u16) -> ContainerResult<ResidentMarker> {
    if !is_resident_marker(payload, fid) {
        return Err(ContainerError::Format("resident marker 无效".into()));
    }
    Ok(ResidentMarker {
        slot: payload[5],
        fid,
    })
}

pub fn scan_markers(image: &FlashImage) -> Vec<ResidentMarker> {
    let mut out = Vec::new();
    for rec in image.all_records() {
        if let Ok(m) = parse_marker(&rec.payload, rec.fid) {
            out.push(m);
        }
    }
    out.sort_by_key(|m| m.slot);
    out
}

fn object_type_valid(object_type: u16) -> bool {
    (OBJ_RP_ID_HASH..=OBJ_STATE).contains(&object_type)
}

fn record_id_valid(slot: u8, descriptor: &ObjectDescriptor) -> bool {
    if !object_type_valid(descriptor.object_type) {
        return false;
    }
    if descriptor.record_id > 0xFFFF {
        return false;
    }
    let record_fid = descriptor.record_id as u16;
    let obj_type = descriptor.object_type;
    if record_fid == resident_record_fid(slot, 0, obj_type)
        || record_fid == resident_record_fid(slot, 1, obj_type)
    {
        return true;
    }
    if obj_type == OBJ_PRIVATE_KEY || obj_type == OBJ_STATE {
        return record_fid == resident_record_fid_legacy(slot, 0, obj_type)
            || record_fid == resident_record_fid_legacy(slot, 1, obj_type);
    }
    false
}

fn validate_manifest_layout(manifest: &Manifest, slot: u8) -> ContainerResult<()> {
    if manifest.namespace_id != FIDO_OBJECT_NAMESPACE {
        return Err(ContainerError::Format(format!(
            "resident manifest namespace 不匹配 (slot={slot})"
        )));
    }
    if manifest.container_kind != FIDO_RESIDENT_CONTAINER_KIND {
        return Err(ContainerError::Format(format!(
            "resident manifest container_kind 不匹配 (slot={slot})"
        )));
    }
    if manifest.container_id != slot as u32 {
        return Err(ContainerError::Format(format!(
            "resident manifest container_id 不匹配 (slot={slot})"
        )));
    }
    if manifest.object_count == 0 {
        return Err(ContainerError::Format(format!(
            "resident manifest 没有对象 (slot={slot})"
        )));
    }
    for desc in &manifest.objects {
        if desc.object_tag != 0 {
            return Err(ContainerError::Format(format!(
                "resident manifest object_tag 非 0 (slot={slot}, object_type={})",
                desc.object_type
            )));
        }
        if !record_id_valid(slot, desc) {
            return Err(ContainerError::Format(format!(
                "resident record_id 无效 (slot={slot}, object_type={})",
                desc.object_type
            )));
        }
        if desc.policy_id != FIDO_RESIDENT_POLICY_ID {
            return Err(ContainerError::Format(format!(
                "resident policy_id 无效 (slot={slot}, object_type={})",
                desc.object_type
            )));
        }
        if desc.key_domain != 0 {
            return Err(ContainerError::Format(format!(
                "resident key_domain 无效 (slot={slot}, object_type={})",
                desc.object_type
            )));
        }
    }
    Ok(())
}

fn root_for_protection(protection: u8, roots: &FidoRoots) -> ContainerResult<&[u8; 32]> {
    match protection {
        FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC => Ok(&roots.public_root),
        FILE_OBJECT_PROTECTION_AEAD_SECRET | FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL => {
            Ok(&roots.secret_root)
        }
        _ => Err(ContainerError::Format("record protection 不支持".into())),
    }
}

/// 在有效 manifest 集合（generation 降序）中读取一个对象。
fn read_object(
    image: &FlashImage,
    valid: &[(u8, Manifest)],
    object_type: u16,
    roots: &FidoRoots,
    policy_hash: &[u8; FILE_OBJECT_POLICY_HASH_SIZE],
) -> ContainerResult<Zeroizing<Vec<u8>>> {
    let current = &valid[0].1;
    let current_desc = current.find(object_type, 0).ok_or_else(|| {
        ContainerError::Format(format!(
            "current manifest 缺少对象 (object_type={object_type})"
        ))
    })?;
    let mut attempts: Vec<(&Manifest, &ObjectDescriptor)> = vec![(current, current_desc)];
    for (_, manifest) in &valid[1..] {
        if let Some(desc) = manifest.find(object_type, 0) {
            attempts.push((manifest, desc));
        }
    }

    let mut last_error: Option<ContainerError> = None;
    for (manifest, desc) in attempts {
        if desc.record_id > 0xFFFF {
            last_error = Some(ContainerError::Integrity(format!(
                "record_id 超出范围 (object_type={object_type})"
            )));
            continue;
        }
        let fid = desc.record_id as u16;
        let Some(rec_raw) = image.get_file(fid) else {
            last_error = Some(ContainerError::Integrity(format!(
                "记录缺失 (fid=0x{fid:04x}, object_type={object_type})"
            )));
            continue;
        };
        let root = root_for_protection(desc.protection, roots)?;
        match container::unseal_record(rec_raw, root, manifest, desc, policy_hash) {
            Ok(plain) => return Ok(plain),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        ContainerError::Integrity(format!("record 读取失败 (object_type={object_type})"))
    }))
}

/// 读取并解封一个 resident slot。`roots` 为候选根
/// （primary：manifest/public=kbase、secret=keydev）。
pub fn read_slot(image: &FlashImage, slot: u8, roots: &FidoRoots) -> ContainerResult<ResidentSlot> {
    let marker_fid = resident_marker_fid(slot);
    let marker_payload = image
        .get_file(marker_fid)
        .ok_or_else(|| ContainerError::Format("缺少 resident marker".into()))?;
    parse_marker(marker_payload, marker_fid)?;

    let mut valid: Vec<(u8, Manifest)> = Vec::new();
    let mut last_error: Option<String> = None;
    let mut storage_present = false;
    for ms in [0u8, 1u8] {
        let fid = manifest_fid(slot, ms);
        let Some(raw) = image.get_file(fid) else {
            continue;
        };
        storage_present = true;
        match container::parse_manifest(raw, Some(&*roots.manifest_root), true) {
            Ok(manifest) => {
                if let Err(e) = validate_manifest_layout(&manifest, slot) {
                    last_error = Some(e.to_string());
                    continue;
                }
                let mut records_ok = true;
                for desc in &manifest.objects {
                    if desc.record_id > 0xFFFF {
                        last_error = Some(format!("resident record_id 超出范围 (slot={slot})"));
                        records_ok = false;
                        break;
                    }
                    let fid = desc.record_id as u16;
                    let Some(rec_raw) = image.get_file(fid) else {
                        last_error = Some(format!(
                            "resident record 缺失 (slot={slot}, record_id={fid})"
                        ));
                        records_ok = false;
                        break;
                    };
                    if let Err(e) = container::parse_record(rec_raw, desc) {
                        last_error = Some(e.to_string());
                        records_ok = false;
                        break;
                    }
                }
                if records_ok {
                    valid.push((ms, manifest));
                }
            }
            Err(ContainerError::Integrity(_)) => {
                // 单个 manifest slot 校验失败不影响另一个有效 slot。
            }
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    if !storage_present {
        return Err(ContainerError::Format(format!(
            "没有 resident manifest (slot={slot})"
        )));
    }
    if valid.is_empty() {
        return Err(ContainerError::Integrity(format!(
            "resident 容器 manifest 校验失败 (slot={slot}){}",
            last_error.map(|e| format!(": {e}")).unwrap_or_default()
        )));
    }
    if valid.len() == 2 && valid[0].1.generation == valid[1].1.generation {
        return Err(ContainerError::Integrity(format!(
            "两个 manifest slot generation 相同 (slot={slot})"
        )));
    }
    valid.sort_by_key(|a| std::cmp::Reverse(a.1.generation));

    let policy_hash = resident_policy_hash();
    for (_, manifest) in &valid {
        for desc in &manifest.objects {
            if desc.policy_id != FIDO_RESIDENT_POLICY_ID {
                return Err(ContainerError::Format(format!(
                    "resident object policy_id 不支持 (slot={slot}, object_type={})",
                    desc.object_type
                )));
            }
        }
    }

    let current = &valid[0].1;
    let mut objects = Vec::with_capacity(current.objects.len());
    for desc in &current.objects {
        let plain = read_object(image, &valid, desc.object_type, roots, &policy_hash)?;
        objects.push(ResidentObject {
            object_type: desc.object_type,
            logical_size: desc.logical_size,
            protection: desc.protection,
            plaintext: plain.to_vec(),
        });
    }

    Ok(ResidentSlot {
        slot,
        marker_fid,
        manifest: current.clone(),
        objects,
    })
}

pub fn resident_policy_hash() -> [u8; FILE_OBJECT_POLICY_HASH_SIZE] {
    // RESIDENT_INTERNAL_POLICY = 01011fff000004600000000000010000
    // sha256(policy)[:16]
    let policy = hex_literal("01011fff000004600000000000010000");
    let digest = core_crypto::kdf::sha256(&policy);
    let mut out = [0u8; FILE_OBJECT_POLICY_HASH_SIZE];
    out.copy_from_slice(&digest[..FILE_OBJECT_POLICY_HASH_SIZE]);
    out
}

fn hex_literal(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let h = (bytes[i] as char).to_digit(16).unwrap() as u8;
        let l = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((h << 4) | l);
        i += 2;
    }
    out
}
