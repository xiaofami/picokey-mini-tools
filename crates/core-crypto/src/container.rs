//! PKOC/PKOR 对象容器原语（manifest/record）。
//!
//! 逐字段对齐 Python 参考 `src/picokey_tools/containers.py` 与固件
//! `object_container.c` 的布局：
//!
//! - manifest 头 32 字节：`PKOC | version | header_size | flags | namespace |
//!   container_kind | container_id(u32) | generation | previous_generation |
//!   object_count | descriptor_size | reserved | extension_size | total_size`；
//! - descriptor 36 字节（`record_id` 为 u64，`logical_size`/`stored_size` 为 u32）；
//! - record 头 40 字节：`PKOR | version | protection | header_size |
//!   record_id(u64) | stored_size | logical_size | generation |
//!   nonce_record_id(u64) | nonce_generation`；
//! - record AAD 55 字节，见 [`build_record_aad`]。
//!
//! 只做结构解析、HMAC/AEAD 校验与解密；不接触 GUI/设备。
//! 错误不包含 PIN、密钥、明文或密文。

use aes_gcm::{aead::Aead, aead::KeyInit, aead::Payload, Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{ContainerError, ContainerResult};
use crate::secret::constant_time_eq;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// 结构常量（与 containers.py / object_container.h 一致）
// ---------------------------------------------------------------------------

pub const FILE_OBJECT_MANIFEST_FORMAT_VERSION: u8 = 1;
pub const FILE_OBJECT_MANIFEST_HEADER_SIZE: usize = 32;
pub const FILE_OBJECT_DESCRIPTOR_SIZE: usize = 36;
pub const FILE_OBJECT_MANIFEST_MAX_OBJECTS: usize = 8;
pub const FILE_OBJECT_AUTH_TAG_SIZE: usize = 16;

pub const FILE_OBJECT_RECORD_FORMAT_VERSION: u8 = 1;
pub const FILE_OBJECT_RECORD_HEADER_SIZE: usize = 40;
pub const FILE_OBJECT_RECORD_NONCE_SIZE: usize = 12;
pub const FILE_OBJECT_RECORD_AAD_SIZE: usize = 55;
pub const FILE_OBJECT_POLICY_HASH_SIZE: usize = 16;

pub const FILE_OBJECT_EXTENSION_HEADER_SIZE: usize = 4;
pub const FILE_OBJECT_EXTENSION_FLAG_CRITICAL: u8 = 0x01;

pub const FILE_OBJECT_FLAG_INLINE: u16 = 0x0001;
pub const FILE_OBJECT_FLAG_MUTABLE: u16 = 0x0002;
pub const FILE_OBJECT_FLAG_NON_EXPORTABLE: u16 = 0x0004;
pub const FILE_OBJECT_FLAG_GENERIC_READABLE: u16 = 0x0008;
pub const FILE_OBJECT_FLAG_TRANSACTION_GROUP: u16 = 0x0010;
pub const FILE_OBJECT_FLAG_MONOTONIC: u16 = 0x0020;
pub const FILE_OBJECT_FLAG_MASK: u16 = 0x003F;

pub const FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC: u8 = 1;
pub const FILE_OBJECT_PROTECTION_AEAD_SECRET: u8 = 2;
pub const FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL: u8 = 3;

pub const MANIFEST_MAGIC: &[u8; 4] = b"PKOC";
pub const RECORD_MAGIC: &[u8; 4] = b"PKOR";

pub const MANIFEST_LABEL: &[u8] = b"PKOC/manifest/v1";
pub const DOMAIN_LABEL: &[u8] = b"PKOC/domain/v1";
pub const OBJECT_LABEL: &[u8] = b"PKOC/object/v1";

// ---------------------------------------------------------------------------
// 数据结构
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDescriptor {
    pub object_type: u16,
    pub object_tag: u16,
    pub generation: u32,
    pub logical_size: u32,
    /// 16 位 FID 存储在 u64 字段中；使用前由上层校验 `<= 0xFFFF`。
    pub record_id: u64,
    pub stored_size: u32,
    pub policy_id: u16,
    pub key_domain: u8,
    pub protection: u8,
    pub flags: u16,
    pub extension_offset: u16,
    pub extension_size: u16,
    pub transaction_group: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub flags: u16,
    pub namespace_id: u16,
    pub container_kind: u16,
    pub container_id: u32,
    pub generation: u32,
    pub previous_generation: u32,
    pub extension_offset: u16,
    pub extension_size: u16,
    pub total_size: u16,
    pub object_count: u16,
    pub objects: Vec<ObjectDescriptor>,
}

impl Manifest {
    pub fn find(&self, object_type: u16, object_tag: u16) -> Option<&ObjectDescriptor> {
        self.objects
            .iter()
            .find(|o| o.object_type == object_type && o.object_tag == object_tag)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordHeader {
    pub record_id: u64,
    pub stored_size: u32,
    pub logical_size: u32,
    pub generation: u32,
    pub protection: u8,
    pub payload_offset: usize,
    pub tag_offset: usize,
    pub nonce: [u8; FILE_OBJECT_RECORD_NONCE_SIZE],
}

// ---------------------------------------------------------------------------
// 大端字段读取
// ---------------------------------------------------------------------------

fn be_u16(data: &[u8], off: usize) -> ContainerResult<u16> {
    if off + 2 > data.len() {
        return Err(ContainerError::Format("字段越界(u16)".into()));
    }
    Ok(u16::from_be_bytes([data[off], data[off + 1]]))
}

fn be_u32(data: &[u8], off: usize) -> ContainerResult<u32> {
    if off + 4 > data.len() {
        return Err(ContainerError::Format("字段越界(u32)".into()));
    }
    Ok(u32::from_be_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn be_u64(data: &[u8], off: usize) -> ContainerResult<u64> {
    if off + 8 > data.len() {
        return Err(ContainerError::Format("字段越界(u64)".into()));
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&data[off..off + 8]);
    Ok(u64::from_be_bytes(arr))
}

// ---------------------------------------------------------------------------
// HMAC / HKDF
// ---------------------------------------------------------------------------

fn hkdf_sha256_32(ikm: &[u8], info: &[u8]) -> ContainerResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .map_err(|_| ContainerError::Format("HKDF 输出长度无效".into()))?;
    Ok(out)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> ContainerResult<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| ContainerError::Format("HMAC key 无效".into()))?;
    mac.update(msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

fn hmac_sha256_trunc16(key: &[u8], msg: &[u8]) -> ContainerResult<[u8; 16]> {
    let full = hmac_sha256(key, msg)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    Ok(out)
}

fn manifest_hmac_key(root: &[u8], namespace_id: u16) -> ContainerResult<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(2 + MANIFEST_LABEL.len());
    info.extend_from_slice(&namespace_id.to_be_bytes());
    info.extend_from_slice(MANIFEST_LABEL);
    hkdf_sha256_32(root, &info)
}

fn domain_key(
    root: &[u8],
    namespace_id: u16,
    key_domain: u8,
) -> ContainerResult<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(2 + 1 + DOMAIN_LABEL.len());
    info.extend_from_slice(&namespace_id.to_be_bytes());
    info.push(key_domain);
    info.extend_from_slice(DOMAIN_LABEL);
    hkdf_sha256_32(root, &info)
}

fn record_key(
    root: &[u8],
    namespace_id: u16,
    key_domain: u8,
    aad: &[u8; FILE_OBJECT_RECORD_AAD_SIZE],
) -> ContainerResult<Zeroizing<[u8; 32]>> {
    let dk = domain_key(root, namespace_id, key_domain)?;
    let mut info = Vec::with_capacity(OBJECT_LABEL.len() + aad.len());
    info.extend_from_slice(OBJECT_LABEL);
    info.extend_from_slice(aad);
    hkdf_sha256_32(&*dk, &info)
}

fn require_root(root: &[u8]) -> ContainerResult<()> {
    if root.len() != 32 {
        return Err(ContainerError::Format("root 长度必须为 32 字节".into()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// descriptor / extension 校验
// ---------------------------------------------------------------------------

fn decode_descriptor(raw: &[u8], off: usize) -> ContainerResult<ObjectDescriptor> {
    Ok(ObjectDescriptor {
        object_type: be_u16(raw, off)?,
        object_tag: be_u16(raw, off + 2)?,
        generation: be_u32(raw, off + 4)?,
        logical_size: be_u32(raw, off + 8)?,
        record_id: be_u64(raw, off + 12)?,
        stored_size: be_u32(raw, off + 20)?,
        policy_id: be_u16(raw, off + 24)?,
        key_domain: raw[off + 26],
        protection: raw[off + 27],
        flags: be_u16(raw, off + 28)?,
        extension_offset: be_u16(raw, off + 30)?,
        extension_size: be_u16(raw, off + 32)?,
        transaction_group: be_u16(raw, off + 34)?,
    })
}

fn descriptor_core_valid(obj: &ObjectDescriptor) -> bool {
    if obj.object_type == 0 || obj.object_type == 0xFFFF {
        return false;
    }
    if obj.generation == 0 || obj.record_id == 0 {
        return false;
    }
    if obj.protection < FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
        || obj.protection > FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL
    {
        return false;
    }
    if obj.flags & !FILE_OBJECT_FLAG_MASK != 0 {
        return false;
    }
    if obj.flags & FILE_OBJECT_FLAG_INLINE != 0 {
        return false;
    }
    let grouped = obj.flags & FILE_OBJECT_FLAG_TRANSACTION_GROUP != 0;
    if grouped != (obj.transaction_group != 0) {
        return false;
    }
    if (obj.extension_offset == 0) != (obj.extension_size == 0) {
        return false;
    }
    true
}

fn validate_extensions_blob(data: &[u8]) -> ContainerResult<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        if data.len() - offset < FILE_OBJECT_EXTENSION_HEADER_SIZE {
            return Err(ContainerError::Format("容器扩展头部截断".into()));
        }
        let kind = data[offset];
        let flags = data[offset + 1];
        let value_size = be_u16(data, offset + 2)? as usize;
        if kind == 0 {
            return Err(ContainerError::Format("容器扩展 kind 不能为 0".into()));
        }
        if flags & !FILE_OBJECT_EXTENSION_FLAG_CRITICAL != 0 {
            return Err(ContainerError::Format("容器扩展 flags 含未知位".into()));
        }
        // 存储路径不传 extension_supported，任何 critical 扩展都不被支持。
        if flags & FILE_OBJECT_EXTENSION_FLAG_CRITICAL != 0 {
            return Err(ContainerError::Format(
                "容器包含不支持的 critical 扩展".into(),
            ));
        }
        if value_size > data.len() - offset - FILE_OBJECT_EXTENSION_HEADER_SIZE {
            return Err(ContainerError::Format("容器扩展值长度越界".into()));
        }
        offset += FILE_OBJECT_EXTENSION_HEADER_SIZE + value_size;
    }
    if offset != data.len() {
        return Err(ContainerError::Format("容器扩展长度不一致".into()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// manifest
// ---------------------------------------------------------------------------

/// 解析 PKOC manifest（可选校验 HMAC）。`root` 为 manifest root
/// （primary 为 kbase，legacy 为 keydev）。
pub fn parse_manifest(raw: &[u8], root: Option<&[u8]>, verify: bool) -> ContainerResult<Manifest> {
    let minimum = FILE_OBJECT_MANIFEST_HEADER_SIZE + FILE_OBJECT_AUTH_TAG_SIZE;
    if raw.len() < minimum {
        return Err(ContainerError::Format(format!(
            "manifest 长度不足: len={} min={minimum}",
            raw.len()
        )));
    }
    if raw.len() > 0xFFFF {
        return Err(ContainerError::Format(
            "manifest 长度超过 uint16 上限".into(),
        ));
    }
    if &raw[0..4] != MANIFEST_MAGIC {
        return Err(ContainerError::Format("manifest magic 不是 PKOC".into()));
    }
    if raw[4] != FILE_OBJECT_MANIFEST_FORMAT_VERSION {
        return Err(ContainerError::Format("manifest 版本不受支持".into()));
    }
    if raw[5] as usize != FILE_OBJECT_MANIFEST_HEADER_SIZE {
        return Err(ContainerError::Format("manifest header_size 无效".into()));
    }
    if raw[26] as usize != FILE_OBJECT_DESCRIPTOR_SIZE {
        return Err(ContainerError::Format(
            "manifest descriptor_size 无效".into(),
        ));
    }
    if raw[27] != 0 {
        return Err(ContainerError::Format("manifest reserved 字段非 0".into()));
    }

    let flags = be_u16(raw, 6)?;
    let namespace_id = be_u16(raw, 8)?;
    let container_kind = be_u16(raw, 10)?;
    let container_id = be_u32(raw, 12)?;
    let generation = be_u32(raw, 16)?;
    let previous_generation = be_u32(raw, 20)?;
    let object_count = be_u16(raw, 24)? as usize;
    let _descriptor_size = raw[26];
    let _reserved = raw[27];
    let extension_size = be_u16(raw, 28)? as usize;
    let total_size = be_u16(raw, 30)? as usize;

    if object_count > FILE_OBJECT_MANIFEST_MAX_OBJECTS {
        return Err(ContainerError::Format(format!(
            "manifest object_count 过多: {object_count}"
        )));
    }
    if total_size != raw.len() {
        return Err(ContainerError::Format(format!(
            "manifest total_size 不匹配: total={total_size} len={}",
            raw.len()
        )));
    }
    let descriptor_bytes = object_count * FILE_OBJECT_DESCRIPTOR_SIZE;
    let extension_start = FILE_OBJECT_MANIFEST_HEADER_SIZE + descriptor_bytes;
    let extension_end = extension_start + extension_size;
    let expected_size = extension_end + FILE_OBJECT_AUTH_TAG_SIZE;
    if expected_size != raw.len() {
        return Err(ContainerError::Format(format!(
            "manifest 长度布局不一致: expected={expected_size} len={}",
            raw.len()
        )));
    }
    if generation == 0 || previous_generation >= generation {
        return Err(ContainerError::Format("manifest generation 无效".into()));
    }

    let mut objects = Vec::with_capacity(object_count);
    for i in 0..object_count {
        let off = FILE_OBJECT_MANIFEST_HEADER_SIZE + i * FILE_OBJECT_DESCRIPTOR_SIZE;
        let desc = decode_descriptor(raw, off)?;
        if !descriptor_core_valid(&desc) {
            return Err(ContainerError::Format(format!(
                "descriptor 无效: object_type={} index={i}",
                desc.object_type
            )));
        }
        if desc.extension_size > 0 {
            let eo = desc.extension_offset as usize;
            let es = desc.extension_size as usize;
            if eo < extension_start || eo > extension_end || es > extension_end - eo {
                return Err(ContainerError::Format(format!(
                    "descriptor 扩展范围越界: object_type={}",
                    desc.object_type
                )));
            }
        }
        if let Some(prev) = objects.last() {
            let prev: &ObjectDescriptor = prev;
            if prev.object_type > desc.object_type
                || (prev.object_type == desc.object_type && prev.object_tag >= desc.object_tag)
            {
                return Err(ContainerError::Format(
                    "manifest descriptor 未按类型排序或重复".into(),
                ));
            }
        }
        objects.push(desc);
    }

    let extensions = &raw[extension_start..extension_end];
    validate_extensions_blob(extensions)?;
    for desc in &objects {
        if desc.extension_size > 0 {
            let eo = desc.extension_offset as usize;
            let es = desc.extension_size as usize;
            validate_extensions_blob(&raw[eo..eo + es])?;
        }
    }

    if verify {
        let root =
            root.ok_or_else(|| ContainerError::Format("校验 manifest 需要提供根密钥".into()))?;
        require_root(root)?;
        let key = manifest_hmac_key(root, namespace_id)?;
        let tag_off = raw.len() - FILE_OBJECT_AUTH_TAG_SIZE;
        let calculated = hmac_sha256_trunc16(&*key, &raw[..tag_off])?;
        if !constant_time_eq(&calculated, &raw[tag_off..]) {
            return Err(ContainerError::Integrity(format!(
                "manifest HMAC 校验失败 (container_id={container_id}, generation={generation})"
            )));
        }
    }

    Ok(Manifest {
        flags,
        namespace_id,
        container_kind,
        container_id,
        generation,
        previous_generation,
        extension_offset: extension_start as u16,
        extension_size: extension_size as u16,
        total_size: total_size as u16,
        object_count: object_count as u16,
        objects,
    })
}

pub fn unseal_manifest(raw: &[u8], root: &[u8]) -> ContainerResult<Manifest> {
    parse_manifest(raw, Some(root), true)
}

// ---------------------------------------------------------------------------
// record
// ---------------------------------------------------------------------------

/// 校验 PKOR record header 与 descriptor 的绑定关系。
pub fn parse_record(raw: &[u8], descriptor: &ObjectDescriptor) -> ContainerResult<RecordHeader> {
    if !descriptor_core_valid(descriptor) {
        return Err(ContainerError::Format(format!(
            "record descriptor 无效: object_type={}",
            descriptor.object_type
        )));
    }
    let minimum = FILE_OBJECT_RECORD_HEADER_SIZE + FILE_OBJECT_AUTH_TAG_SIZE;
    if raw.len() < minimum {
        return Err(ContainerError::Format(format!(
            "record 长度不足: len={} min={minimum}",
            raw.len()
        )));
    }
    let expected = FILE_OBJECT_RECORD_HEADER_SIZE
        + descriptor.stored_size as usize
        + FILE_OBJECT_AUTH_TAG_SIZE;
    if raw.len() != expected {
        return Err(ContainerError::Format(format!(
            "record 长度不匹配: expected={expected} len={}",
            raw.len()
        )));
    }
    if &raw[0..4] != RECORD_MAGIC {
        return Err(ContainerError::Format("record magic 不是 PKOR".into()));
    }
    if raw[4] != FILE_OBJECT_RECORD_FORMAT_VERSION {
        return Err(ContainerError::Format("record 版本不受支持".into()));
    }
    let protection = raw[5];
    let header_size = be_u16(raw, 6)? as usize;
    let record_id = be_u64(raw, 8)?;
    let stored_size = be_u32(raw, 16)?;
    let logical_size = be_u32(raw, 20)?;
    let generation = be_u32(raw, 24)?;
    let nonce_record_id = be_u64(raw, 28)?;
    let nonce_generation = be_u32(raw, 36)?;
    if protection != descriptor.protection
        || header_size != FILE_OBJECT_RECORD_HEADER_SIZE
        || record_id != descriptor.record_id
        || stored_size != descriptor.stored_size
        || logical_size != descriptor.logical_size
        || generation != descriptor.generation
        || nonce_record_id != record_id
        || nonce_generation != generation
    {
        return Err(ContainerError::Format(format!(
            "record header 与 descriptor 不一致 (record_id={}, object_type={})",
            descriptor.record_id, descriptor.object_type
        )));
    }
    let mut nonce = [0u8; FILE_OBJECT_RECORD_NONCE_SIZE];
    nonce.copy_from_slice(&raw[28..40]);
    Ok(RecordHeader {
        record_id,
        stored_size,
        logical_size,
        generation,
        protection,
        payload_offset: FILE_OBJECT_RECORD_HEADER_SIZE,
        tag_offset: FILE_OBJECT_RECORD_HEADER_SIZE + stored_size as usize,
        nonce,
    })
}

/// 构造 55 字节 PKOR record AAD（布局与固件 / Python 参考一致）：
///
/// `PKOR | version | namespace | container_kind | container_id |
/// object_type | object_tag | generation | logical_size | policy_id |
/// policy_hash(16) | key_domain | protection | flags | record_id(u64)`。
pub fn build_record_aad(
    manifest: &Manifest,
    descriptor: &ObjectDescriptor,
    policy_hash: &[u8; FILE_OBJECT_POLICY_HASH_SIZE],
) -> [u8; FILE_OBJECT_RECORD_AAD_SIZE] {
    let mut aad = [0u8; FILE_OBJECT_RECORD_AAD_SIZE];
    aad[0..4].copy_from_slice(RECORD_MAGIC);
    aad[4] = FILE_OBJECT_RECORD_FORMAT_VERSION;
    aad[5..7].copy_from_slice(&manifest.namespace_id.to_be_bytes());
    aad[7..9].copy_from_slice(&manifest.container_kind.to_be_bytes());
    aad[9..13].copy_from_slice(&manifest.container_id.to_be_bytes());
    aad[13..15].copy_from_slice(&descriptor.object_type.to_be_bytes());
    aad[15..17].copy_from_slice(&descriptor.object_tag.to_be_bytes());
    aad[17..21].copy_from_slice(&descriptor.generation.to_be_bytes());
    aad[21..25].copy_from_slice(&descriptor.logical_size.to_be_bytes());
    aad[25..27].copy_from_slice(&descriptor.policy_id.to_be_bytes());
    aad[27..43].copy_from_slice(policy_hash);
    aad[43] = descriptor.key_domain;
    aad[44] = descriptor.protection;
    aad[45..47].copy_from_slice(&descriptor.flags.to_be_bytes());
    aad[47..55].copy_from_slice(&descriptor.record_id.to_be_bytes());
    aad
}

/// 解封 record。`root` 为该 protection 对应的 root
/// （public=kbase/legacy keydev，secret=keydev）。
pub fn unseal_record(
    raw: &[u8],
    root: &[u8],
    manifest: &Manifest,
    descriptor: &ObjectDescriptor,
    policy_hash: &[u8; FILE_OBJECT_POLICY_HASH_SIZE],
) -> ContainerResult<Zeroizing<Vec<u8>>> {
    let context = format!(
        "slot={} fid={} object_type={}",
        manifest.container_id, descriptor.record_id, descriptor.object_type
    );
    let header = parse_record(raw, descriptor)
        .map_err(|e| ContainerError::Integrity(format!("record 格式无效 ({context}): {e}")))?;
    if header.logical_size != header.stored_size {
        return Err(ContainerError::Integrity(format!(
            "record logical_size 与 stored_size 不一致 ({context})"
        )));
    }
    require_root(root).map_err(|e| ContainerError::Integrity(format!("{e} ({context})")))?;

    let aad = build_record_aad(manifest, descriptor, policy_hash);
    let stored = &raw[header.payload_offset..header.tag_offset];
    let tag = &raw[header.tag_offset..header.tag_offset + FILE_OBJECT_AUTH_TAG_SIZE];
    let key = record_key(root, manifest.namespace_id, descriptor.key_domain, &aad)?;

    match header.protection {
        FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC => {
            let mut msg = Vec::with_capacity(aad.len() + header.nonce.len() + stored.len());
            msg.extend_from_slice(&aad);
            msg.extend_from_slice(&header.nonce);
            msg.extend_from_slice(stored);
            let calculated = hmac_sha256_trunc16(&*key, &msg)?;
            if !constant_time_eq(&calculated, tag) {
                return Err(ContainerError::Integrity(format!(
                    "record 校验/解密失败 ({context})"
                )));
            }
            Ok(Zeroizing::new(stored.to_vec()))
        }
        FILE_OBJECT_PROTECTION_AEAD_SECRET | FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL => {
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key));
            let nonce = Nonce::from_slice(&header.nonce);
            let mut sealed = Vec::with_capacity(stored.len() + FILE_OBJECT_AUTH_TAG_SIZE);
            sealed.extend_from_slice(stored);
            sealed.extend_from_slice(tag);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &sealed,
                        aad: &aad,
                    },
                )
                .map(Zeroizing::new)
                .map_err(|_| ContainerError::Integrity(format!("record 校验/解密失败 ({context})")))
        }
        _ => Err(ContainerError::Format("record protection 不支持".into())),
    }
}

/// 选择有效 manifest：两者都有效时取 generation 较新的；相同 generation 视为损坏。
pub fn select_manifest<'a>(
    slot0: Option<(Manifest, &'a [u8])>,
    slot1: Option<(Manifest, &'a [u8])>,
) -> ContainerResult<Option<(Manifest, &'a [u8])>> {
    match (slot0, slot1) {
        (None, None) => Ok(None),
        (Some(a), None) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (Some(a), Some(b)) => {
            if a.0.generation == b.0.generation {
                return Err(ContainerError::Integrity("manifest generation 冲突".into()));
            }
            if a.0.generation > b.0.generation {
                Ok(Some(a))
            } else {
                Ok(Some(b))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aad_layout_matches_reference() {
        let manifest = Manifest {
            flags: 0,
            namespace_id: 2,
            container_kind: 1,
            container_id: 5,
            generation: 3,
            previous_generation: 2,
            extension_offset: 32,
            extension_size: 0,
            total_size: 48,
            object_count: 0,
            objects: Vec::new(),
        };
        let desc = ObjectDescriptor {
            object_type: 3,
            object_tag: 0,
            generation: 2,
            logical_size: 8,
            record_id: 0x1235,
            stored_size: 8,
            policy_id: 0x0200,
            key_domain: 0,
            protection: 2,
            flags: 6,
            extension_offset: 0,
            extension_size: 0,
            transaction_group: 0,
        };
        let policy = [0xAAu8; 16];
        let aad = build_record_aad(&manifest, &desc, &policy);
        assert_eq!(&aad[0..4], b"PKOR");
        assert_eq!(aad[4], 1);
        assert_eq!(u16::from_be_bytes([aad[5], aad[6]]), 2);
        assert_eq!(u16::from_be_bytes([aad[7], aad[8]]), 1);
        assert_eq!(u32::from_be_bytes([aad[9], aad[10], aad[11], aad[12]]), 5);
        assert_eq!(u16::from_be_bytes([aad[13], aad[14]]), 3);
        assert_eq!(u32::from_be_bytes([aad[17], aad[18], aad[19], aad[20]]), 2);
        assert_eq!(u16::from_be_bytes([aad[25], aad[26]]), 0x0200);
        assert_eq!(&aad[27..43], &policy);
        assert_eq!(aad[43], 0);
        assert_eq!(aad[44], 2);
        assert_eq!(u16::from_be_bytes([aad[45], aad[46]]), 6);
        assert_eq!(u64::from_be_bytes(aad[47..55].try_into().unwrap()), 0x1235);
    }
}
