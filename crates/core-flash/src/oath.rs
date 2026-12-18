//! OATH 凭据只读解析（legacy TLV + PKO1 容器）。
//!
//! 对齐 Python 参考 `src/picokey_tools/oath_extract.py`：按 slot 依次读取
//! `EF_OATH_CRED + slot`，marker 记录走 PKO1 容器，其余走 legacy TLV。
//! secret 不会出现在错误文本中。

use core_crypto::container::{self, Manifest, ObjectDescriptor};
use core_crypto::error::{ContainerError, ContainerResult};
use core_crypto::kdf;
use zeroize::Zeroizing;

use crate::fs::FlashImage;

pub const EF_OATH_CRED: u16 = 0xBA00;
pub const EF_OATH_CODE: u16 = 0xBAFF;
pub const MAX_OATH_CRED: u16 = 255;

pub const TAG_NAME: u16 = 0x71;
pub const TAG_KEY: u16 = 0x73;
pub const TAG_PROPERTY: u16 = 0x78;
pub const TAG_IMF: u16 = 0x7A;

pub const OATH_TYPE_HOTP: u8 = 0x10;
pub const OATH_TYPE_TOTP: u8 = 0x20;
pub const OATH_TYPE_MASK: u8 = 0xF0;
pub const ALG_MASK: u8 = 0x0F;
pub const PROP_INC: u8 = 0x01;
pub const PROP_TOUCH: u8 = 0x02;

pub const FIDO_OATH_OBJECT_NAMESPACE: u16 = 0x0003;
pub const FIDO_OATH_CONTAINER_KIND: u16 = 0x0002;
pub const FIDO_OATH_POLICY_ID: u16 = 0x0201;
pub const OATH_OBJECT_CREDENTIAL: u16 = 0x0001;
pub const OATH_OBJECT_METADATA: u16 = 0x0002;

pub const OATH_MARKER_MAGIC: &[u8; 4] = b"PKO1";
pub const OATH_MARKER_VERSION: u8 = 1;
pub const OATH_MARKER_SIZE: usize = 8;

pub const OATH_MANIFEST_SLOT0_PREFIX: u8 = 0xB0;
pub const OATH_MANIFEST_SLOT1_PREFIX: u8 = 0xB1;
pub const OATH_CRED_SLOT0_PREFIX: u8 = 0xB2;
pub const OATH_META_SLOT0_PREFIX: u8 = 0xB3;
pub const OATH_CRED_SLOT1_PREFIX: u8 = 0xB4;
pub const OATH_META_SLOT1_PREFIX: u8 = 0xB5;

/// credential descriptor：MUTABLE | NON_EXPORTABLE | TRANSACTION_GROUP。
pub const OATH_CREDENTIAL_FLAGS: u16 = container::FILE_OBJECT_FLAG_MUTABLE
    | container::FILE_OBJECT_FLAG_NON_EXPORTABLE
    | container::FILE_OBJECT_FLAG_TRANSACTION_GROUP;
/// metadata descriptor：MUTABLE | TRANSACTION_GROUP。
pub const OATH_METADATA_FLAGS: u16 =
    container::FILE_OBJECT_FLAG_MUTABLE | container::FILE_OBJECT_FLAG_TRANSACTION_GROUP;
pub const OATH_TRANSACTION_GROUP: u16 = 1;

const TOTP_PERIOD: u32 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OathAccount {
    pub name: String,
    pub kind: String,
    pub algorithm: String,
    pub digits: u8,
    pub secret: Vec<u8>,
    pub period: Option<u32>,
    pub counter: Option<u64>,
    pub touch_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OathMarker {
    pub slot: u8,
    pub fid: u16,
}

pub fn is_oath_marker(payload: &[u8], fid: u16) -> bool {
    if payload.len() != OATH_MARKER_SIZE
        || &payload[0..4] != OATH_MARKER_MAGIC
        || payload[4] != OATH_MARKER_VERSION
    {
        return false;
    }
    let offset = fid.wrapping_sub(EF_OATH_CRED);
    if offset > 0xFF {
        return false;
    }
    payload[5] == (fid as u8) && payload[6] == 0 && payload[7] == 0
}

pub fn parse_oath_marker(payload: &[u8], fid: u16) -> ContainerResult<OathMarker> {
    if !is_oath_marker(payload, fid) {
        return Err(ContainerError::Format("OATH marker 无效".into()));
    }
    Ok(OathMarker {
        slot: payload[5],
        fid,
    })
}

pub fn oath_manifest_fid(slot: u8, manifest_slot: u8) -> u16 {
    let prefix = if manifest_slot == 0 {
        OATH_MANIFEST_SLOT0_PREFIX
    } else {
        OATH_MANIFEST_SLOT1_PREFIX
    };
    ((prefix as u16) << 8) | slot as u16
}

pub fn oath_record_fid(slot: u8, manifest_slot: u8, object_type: u16) -> ContainerResult<u16> {
    let prefix = match (manifest_slot, object_type) {
        (0, OATH_OBJECT_CREDENTIAL) => OATH_CRED_SLOT0_PREFIX,
        (0, OATH_OBJECT_METADATA) => OATH_META_SLOT0_PREFIX,
        (1, OATH_OBJECT_CREDENTIAL) => OATH_CRED_SLOT1_PREFIX,
        (1, OATH_OBJECT_METADATA) => OATH_META_SLOT1_PREFIX,
        _ => return Err(ContainerError::Format("OATH record FID 参数无效".into())),
    };
    Ok(((prefix as u16) << 8) | slot as u16)
}

pub fn oath_policy_hash() -> [u8; 16] {
    let policy = hex_to_bytes("01011fff000004600000000000010000");
    let digest = core_crypto::kdf::sha256(&policy);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let h = (b[i] as char).to_digit(16).unwrap() as u8;
        let l = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((h << 4) | l);
        i += 2;
    }
    out
}

/// 简单 TLV 解析（与 `flashfs.parse_tlv` / 固件 `tlv_walk` 一致）：
/// 单字节 tag（低 5 位为 0x1f 时读第二字节）、短长度、0x81/0x82 长长度。
pub fn parse_tlv(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, ContainerError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let n = data.len();
    while pos < n {
        let mut tag = data[pos] as u16;
        pos += 1;
        let mut two_byte_tag = false;
        if tag & 0x1F == 0x1F {
            if pos >= n {
                return Err(ContainerError::Format("TLV 双字节 tag 截断".into()));
            }
            tag = (tag << 8) | data[pos] as u16;
            pos += 1;
            two_byte_tag = true;
        }
        if pos >= n {
            if two_byte_tag {
                return Err(ContainerError::Format("TLV 双字节 tag 缺少长度".into()));
            }
            out.push((tag, Vec::new()));
            break;
        }
        let mut len = data[pos] as usize;
        pos += 1;
        if len == 0x82 {
            if n - pos < 2 {
                return Err(ContainerError::Format("TLV 0x82 长度字段截断".into()));
            }
            len = ((data[pos] as usize) << 8) | data[pos + 1] as usize;
            pos += 2;
        } else if len == 0x81 {
            if n - pos < 1 {
                return Err(ContainerError::Format("TLV 0x81 长度字段截断".into()));
            }
            len = data[pos] as usize;
            pos += 1;
        }
        if len > n - pos {
            return Err(ContainerError::Format(format!(
                "TLV 值截断: tag=0x{tag:x} len={len} remaining={}",
                n - pos
            )));
        }
        out.push((tag, data[pos..pos + len].to_vec()));
        pos += len;
    }
    Ok(out)
}

fn first_tag(items: &[(u16, Vec<u8>)], tag: u16) -> Option<&[u8]> {
    items
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, v)| v.as_slice())
}

fn decode_name(raw: &[u8]) -> Result<String, ContainerError> {
    String::from_utf8(raw.to_vec())
        .map_err(|_| ContainerError::Format("OATH 名称不是有效 UTF-8".into()))
}

fn alg_name(alg: u8) -> Option<&'static str> {
    match alg {
        0x01 => Some("SHA1"),
        0x02 => Some("SHA256"),
        0x03 => Some("SHA512"),
        _ => None,
    }
}

fn account_from_items(
    items: &[(u16, Vec<u8>)],
    serial_hash: &[u8],
    context: &str,
) -> Result<OathAccount, ContainerError> {
    let name_raw = first_tag(items, TAG_NAME)
        .ok_or_else(|| ContainerError::Format(format!("OATH 记录缺少 NAME 标签 ({context})")))?;
    let key_raw = first_tag(items, TAG_KEY)
        .ok_or_else(|| ContainerError::Format(format!("OATH 记录缺少 KEY 标签 ({context})")))?;
    let name =
        decode_name(name_raw).map_err(|e| ContainerError::Format(format!("{e} ({context})")))?;

    let plain = kdf::decrypt_oath_key(key_raw, serial_hash)
        .map_err(|_| ContainerError::Integrity(format!("OATH 密钥解密/校验失败 ({context})")))?;
    if plain.len() < 3 {
        return Err(ContainerError::Format(format!(
            "OATH key 长度不足 ({context}, len={})",
            plain.len()
        )));
    }
    let type_byte = plain[0];
    let kind = match type_byte & OATH_TYPE_MASK {
        OATH_TYPE_TOTP => "TOTP",
        OATH_TYPE_HOTP => "HOTP",
        _ => {
            return Err(ContainerError::Format(format!(
                "OATH 类型不受支持 ({context})"
            )))
        }
    }
    .to_string();
    let algorithm = alg_name(type_byte & ALG_MASK)
        .ok_or_else(|| ContainerError::Format(format!("OATH 算法不受支持 ({context})")))?
        .to_string();
    let digits = plain[1];
    if digits != 6 && digits != 8 {
        return Err(ContainerError::Format(format!(
            "OATH digits 不受支持 ({context})"
        )));
    }
    let secret = plain[2..].to_vec();
    if secret.is_empty() {
        return Err(ContainerError::Format(format!(
            "OATH secret 为空 ({context})"
        )));
    }

    let touch_required = first_tag(items, TAG_PROPERTY)
        .and_then(|v| v.first().copied())
        .map(|p| p & PROP_TOUCH != 0)
        .unwrap_or(false);

    let (period, counter) = if kind == "HOTP" {
        let imf = first_tag(items, TAG_IMF).ok_or_else(|| {
            ContainerError::Format(format!("OATH HOTP counter 无效或缺失 ({context})"))
        })?;
        if imf.len() != 8 {
            return Err(ContainerError::Format(format!(
                "OATH HOTP counter 无效或缺失 ({context})"
            )));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(imf);
        (None, Some(u64::from_be_bytes(b)))
    } else {
        (Some(TOTP_PERIOD), None)
    };

    Ok(OathAccount {
        name,
        kind,
        algorithm,
        digits,
        secret,
        period,
        counter,
        touch_required,
    })
}

fn parse_legacy_account(
    payload: &[u8],
    serial_hash: &[u8],
    fid: u16,
) -> Result<OathAccount, ContainerError> {
    let context = format!("fid=0x{fid:04x}");
    let items = parse_tlv(payload)
        .map_err(|e| ContainerError::Format(format!("OATH TLV 无效 ({context}): {e}")))?;
    account_from_items(&items, serial_hash, &context)
}

fn validate_oath_descriptor(slot: u8, desc: &ObjectDescriptor) -> ContainerResult<()> {
    if desc.object_type != OATH_OBJECT_CREDENTIAL && desc.object_type != OATH_OBJECT_METADATA {
        return Err(ContainerError::Format(format!(
            "OATH descriptor object_type 无效 (slot={slot}, object_type={})",
            desc.object_type
        )));
    }
    if desc.object_tag != 0 {
        return Err(ContainerError::Format(format!(
            "OATH descriptor object_tag 非 0 (slot={slot}, object_type={})",
            desc.object_type
        )));
    }
    if desc.policy_id != FIDO_OATH_POLICY_ID {
        return Err(ContainerError::Format(format!(
            "OATH descriptor policy_id 无效 (slot={slot}, object_type={})",
            desc.object_type
        )));
    }
    if desc.key_domain != 0 {
        return Err(ContainerError::Format(format!(
            "OATH descriptor key_domain 非 0 (slot={slot}, object_type={})",
            desc.object_type
        )));
    }
    if desc.record_id > 0xFFFF {
        return Err(ContainerError::Format(format!(
            "OATH descriptor record_id 超出范围 (slot={slot}, object_type={})",
            desc.object_type
        )));
    }
    let record_fid = desc.record_id as u16;
    let expected0 = oath_record_fid(slot, 0, desc.object_type)?;
    let expected1 = oath_record_fid(slot, 1, desc.object_type)?;
    if record_fid != expected0 && record_fid != expected1 {
        return Err(ContainerError::Format(format!(
            "OATH descriptor record_id 与布局不匹配 (slot={slot}, object_type={}, fid=0x{record_fid:04x})",
            desc.object_type
        )));
    }
    if desc.object_type == OATH_OBJECT_CREDENTIAL {
        if desc.protection != container::FILE_OBJECT_PROTECTION_AEAD_SECRET
            || desc.flags != OATH_CREDENTIAL_FLAGS
            || desc.transaction_group != OATH_TRANSACTION_GROUP
        {
            return Err(ContainerError::Format(format!(
                "OATH credential descriptor protection/flags 无效 (slot={slot}, object_type={})",
                desc.object_type
            )));
        }
    } else if desc.protection != container::FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
        || desc.flags != OATH_METADATA_FLAGS
        || desc.transaction_group != OATH_TRANSACTION_GROUP
    {
        return Err(ContainerError::Format(format!(
            "OATH metadata descriptor protection/flags 无效 (slot={slot}, object_type={})",
            desc.object_type
        )));
    }
    Ok(())
}

fn validate_manifest_layout(manifest: &Manifest, slot: u8) -> ContainerResult<()> {
    if manifest.namespace_id != FIDO_OATH_OBJECT_NAMESPACE {
        return Err(ContainerError::Format(format!(
            "OATH manifest namespace 不匹配 (slot={slot})"
        )));
    }
    if manifest.container_kind != FIDO_OATH_CONTAINER_KIND {
        return Err(ContainerError::Format(format!(
            "OATH manifest container_kind 不匹配 (slot={slot})"
        )));
    }
    if manifest.container_id != slot as u32 {
        return Err(ContainerError::Format(format!(
            "OATH manifest container_id 不匹配 (slot={slot})"
        )));
    }
    if manifest.object_count == 0 {
        return Err(ContainerError::Format(format!(
            "OATH manifest 没有对象 (slot={slot})"
        )));
    }
    for desc in &manifest.objects {
        validate_oath_descriptor(slot, desc)?;
    }
    Ok(())
}

fn load_manifests(
    image: &FlashImage,
    slot: u8,
    kbase: &[u8; 32],
) -> ContainerResult<Vec<(u8, Manifest)>> {
    let mut valid: Vec<(u8, Manifest)> = Vec::new();
    let mut last_error: Option<String> = None;
    for manifest_slot in [0u8, 1u8] {
        let fid = oath_manifest_fid(slot, manifest_slot);
        let Some(raw) = image.get_file(fid) else {
            continue;
        };
        let result = (|| -> ContainerResult<Manifest> {
            let manifest = container::parse_manifest(raw, Some(kbase), true)?;
            validate_manifest_layout(&manifest, slot)?;
            for desc in &manifest.objects {
                if desc.record_id > 0xFFFF {
                    return Err(ContainerError::Format(format!(
                        "OATH record_id 超出范围 (slot={slot}, object_type={})",
                        desc.object_type
                    )));
                }
                let fid = desc.record_id as u16;
                let rec_raw = image.get_file(fid).ok_or_else(|| {
                    ContainerError::Format(format!(
                        "OATH record 缺失 (slot={slot}, fid=0x{fid:04x}, object_type={})",
                        desc.object_type
                    ))
                })?;
                container::parse_record(rec_raw, desc)?;
            }
            Ok(manifest)
        })();
        match result {
            Ok(manifest) => valid.push((manifest_slot, manifest)),
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    if valid.is_empty() {
        return Err(ContainerError::Format(format!(
            "OATH 容器缺少有效 manifest 或校验失败 (slot={slot}){}",
            last_error.map(|e| format!(": {e}")).unwrap_or_default()
        )));
    }
    if valid.len() == 2 && valid[0].1.generation == valid[1].1.generation {
        return Err(ContainerError::Format(format!(
            "OATH 容器两个 manifest generation 相同 (slot={slot})"
        )));
    }
    valid.sort_by_key(|a| std::cmp::Reverse(a.1.generation));
    Ok(valid)
}

fn read_oath_object(
    image: &FlashImage,
    slot: u8,
    object_type: u16,
    valid: &[(u8, Manifest)],
    kbase: &[u8; 32],
) -> ContainerResult<Zeroizing<Vec<u8>>> {
    let current = &valid[0].1;
    let current_desc = current.find(object_type, 0).ok_or_else(|| {
        ContainerError::Format(format!(
            "OATH 当前 manifest 缺少对象 (slot={slot}, object_type={object_type})"
        ))
    })?;
    let mut attempts: Vec<(&Manifest, &ObjectDescriptor)> = vec![(current, current_desc)];
    for (_, manifest) in &valid[1..] {
        if let Some(desc) = manifest.find(object_type, 0) {
            attempts.push((manifest, desc));
        }
    }
    let policy = oath_policy_hash();
    let mut last_error: Option<ContainerError> = None;
    for (manifest, desc) in attempts {
        let fid = desc.record_id;
        let Some(rec_raw) = image.get_file(fid as u16) else {
            last_error = Some(ContainerError::Integrity(format!(
                "record 缺失 (slot={slot}, fid=0x{fid:04x}, object_type={object_type})"
            )));
            continue;
        };
        match container::unseal_record(rec_raw, kbase, manifest, desc, &policy) {
            Ok(plain) => return Ok(plain),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        ContainerError::Integrity(format!(
            "OATH 容器对象读取/解密失败 (slot={slot}, object_type={object_type})"
        ))
    }))
}

fn extract_container_account(
    image: &FlashImage,
    slot: u8,
    serial_hash: &[u8],
    kbase: &[u8; 32],
) -> ContainerResult<OathAccount> {
    let valid = load_manifests(image, slot, kbase)?;

    let metadata_raw = read_oath_object(image, slot, OATH_OBJECT_METADATA, &valid, kbase)?;
    let metadata_items = parse_tlv(&metadata_raw).map_err(|e| {
        ContainerError::Format(format!("OATH metadata TLV 无效 (slot={slot}): {e}"))
    })?;
    if first_tag(&metadata_items, TAG_NAME).is_none() {
        return Err(ContainerError::Format(format!(
            "OATH metadata 缺少 NAME 标签 (slot={slot})"
        )));
    }
    let metadata_key = first_tag(&metadata_items, TAG_KEY);
    if metadata_key.is_none() || metadata_key.map(|k| k.len() < 2).unwrap_or(true) {
        return Err(ContainerError::Format(format!(
            "OATH metadata KEY 无效 (slot={slot})"
        )));
    }

    let credential_raw = read_oath_object(image, slot, OATH_OBJECT_CREDENTIAL, &valid, kbase)?;
    let credential_items = parse_tlv(&credential_raw).map_err(|e| {
        ContainerError::Format(format!("OATH credential TLV 无效 (slot={slot}): {e}"))
    })?;
    account_from_items(&credential_items, serial_hash, &format!("slot={slot}"))
}

/// 提取全部 OATH/TOTP/HOTP 账户（按 slot 升序）。
pub fn extract_accounts(
    image: &FlashImage,
    serial_hash: &[u8],
) -> Result<Vec<OathAccount>, ContainerError> {
    let kbase = kdf::derive_kbase(serial_hash)
        .map_err(|_| ContainerError::Format("serial_hash 无效或 kbase 派生失败".into()))?;
    let mut accounts = Vec::new();
    for slot in 0..MAX_OATH_CRED {
        let fid = EF_OATH_CRED + slot;
        let Some(payload) = image.get_file(fid) else {
            continue;
        };
        if is_oath_marker(payload, fid) {
            accounts.push(extract_container_account(
                image,
                slot as u8,
                serial_hash,
                &kbase,
            )?);
            continue;
        }
        if payload.starts_with(OATH_MARKER_MAGIC) {
            return Err(ContainerError::Format(format!(
                "OATH 容器 marker 无效 (fid=0x{fid:04x})"
            )));
        }
        accounts.push(parse_legacy_account(payload, serial_hash, fid)?);
    }
    Ok(accounts)
}
