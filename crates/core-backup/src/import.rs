//! 跨设备导入：把源设备凭据重建为目标设备的 imported resident / OATH 容器，
//! 在目标整片备份副本上追加记录并生成 `patched.bin` / `patched.uf2`。
//!
//! 关键安全性质：
//! - 只读源文件和目标备份，输出为新文件（0600、拒绝符号链接）；
//! - 重建容器只使用**目标设备**的 `kbase`/`keydev`，绝不复制源设备的密封记录；
//! - 错误与摘要不含 PIN、secret、私钥、keydev 或 access code。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ciborium::value::Value as Cbor;
use core_crypto::container::{self, ObjectDescriptor};
use core_crypto::error::CryptoError;
use core_crypto::kdf;
use core_crypto::secret::constant_time_eq;
use core_flash::constants::{
    EXTENDED_LENGTH, FID_RECORD_EXTENDED_HEADER_SIZE, FID_RECORD_HEADER_SIZE, FLASH_BASE,
    PHY_MARKER_ADDR,
};
use core_flash::credential;
use core_flash::fs::FlashImage;
use core_flash::oath;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::extract::{
    self, ALG_ES256, ALG_ES256K, ALG_ES384, ALG_ES512, CURVE_P256, CURVE_P256K1, CURVE_P384,
    CURVE_P521,
};
use crate::json_schema::{CredentialJson, ExtractDocument, OathAccountJson};
use crate::secure_io::{SecretString, SecureTempFile};
use crate::{uf2, BackupError, Result};

const MANIFEST_LABEL: &[u8] = b"PKOC/manifest/v1";
const DOMAIN_LABEL: &[u8] = b"PKOC/domain/v1";
const OBJECT_LABEL: &[u8] = b"PKOC/object/v1";

/// resident 容器策略 ID（`RESIDENT_INTERNAL_POLICY`）。
pub const FIDO_RESIDENT_POLICY_ID: u16 = 0x0200;
/// OATH 容器策略 ID。
pub const FIDO_OATH_POLICY_ID: u16 = 0x0201;
/// OATH 容器 namespace / kind。
pub const FIDO_OATH_OBJECT_NAMESPACE: u16 = 0x0003;
pub const FIDO_OATH_CONTAINER_KIND: u16 = 0x0002;
/// OATH credential / metadata 对象类型。
pub const OATH_OBJECT_CREDENTIAL: u16 = 0x0001;
pub const OATH_OBJECT_METADATA: u16 = 0x0002;
/// `EF_OATH_CODE` 与 `EF_OTP_PIN`。
pub const EF_OATH_CODE: u16 = oath::EF_OATH_CODE;
pub const EF_OTP_PIN: u16 = 0x10A0;

/// data 池保留区终点：phy marker 扇区 + 2 个 firmware journal/redo 扇区。
pub const DATA_POOL_RESERVED_END: u32 = PHY_MARKER_ADDR + 0x3000;

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC 接受任意 key 长度");
    mac.update(message);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn hmac_sha256_trunc16(key: &[u8], message: &[u8]) -> [u8; 16] {
    let full = hmac_sha256(key, message);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn hkdf_sha256_32(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .expect("32 字节 HKDF 输出固定有效");
    out
}

fn manifest_key(root: &[u8; 32], namespace_id: u16) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(2 + MANIFEST_LABEL.len());
    info.extend_from_slice(&namespace_id.to_be_bytes());
    info.extend_from_slice(MANIFEST_LABEL);
    hkdf_sha256_32(root, &info)
}

fn domain_key(root: &[u8; 32], namespace_id: u16, key_domain: u8) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(3 + DOMAIN_LABEL.len());
    info.extend_from_slice(&namespace_id.to_be_bytes());
    info.push(key_domain);
    info.extend_from_slice(DOMAIN_LABEL);
    hkdf_sha256_32(root, &info)
}

fn record_key(
    root: &[u8; 32],
    namespace_id: u16,
    key_domain: u8,
    aad: &[u8; container::FILE_OBJECT_RECORD_AAD_SIZE],
) -> Zeroizing<[u8; 32]> {
    let dk = domain_key(root, namespace_id, key_domain);
    let mut info = Vec::with_capacity(OBJECT_LABEL.len() + aad.len());
    info.extend_from_slice(OBJECT_LABEL);
    info.extend_from_slice(aad);
    hkdf_sha256_32(&dk[..], &info)
}

// ---------------------------------------------------------------------------
// 容器构建（与 container.rs 的解析端交叉验证）
// ---------------------------------------------------------------------------

fn put_be_u16(out: &mut [u8], offset: usize, value: u16) {
    out[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}
fn put_be_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}
fn put_be_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn pack_descriptor(desc: &ObjectDescriptor) -> [u8; container::FILE_OBJECT_DESCRIPTOR_SIZE] {
    let mut raw = [0u8; container::FILE_OBJECT_DESCRIPTOR_SIZE];
    put_be_u16(&mut raw, 0, desc.object_type);
    put_be_u16(&mut raw, 2, desc.object_tag);
    put_be_u32(&mut raw, 4, desc.generation);
    put_be_u32(&mut raw, 8, desc.logical_size);
    put_be_u64(&mut raw, 12, desc.record_id);
    put_be_u32(&mut raw, 20, desc.stored_size);
    put_be_u16(&mut raw, 24, desc.policy_id);
    raw[26] = desc.key_domain;
    raw[27] = desc.protection;
    put_be_u16(&mut raw, 28, desc.flags);
    put_be_u16(&mut raw, 30, desc.extension_offset);
    put_be_u16(&mut raw, 32, desc.extension_size);
    put_be_u16(&mut raw, 34, desc.transaction_group);
    raw
}

/// 构建 PKOC manifest（32 字节头 + N×36 descriptor + 16 字节 HMAC tag）。
// 参数对应 manifest 头的固定字段，拆结构体收益不大，保持与格式文档一一对应。
#[allow(clippy::too_many_arguments)]
pub fn build_manifest(
    descriptors: &[ObjectDescriptor],
    root: &[u8; 32],
    namespace_id: u16,
    container_kind: u16,
    container_id: u32,
    generation: u32,
    previous_generation: u32,
    flags: u16,
) -> Result<Vec<u8>> {
    if descriptors.is_empty() || descriptors.len() > container::FILE_OBJECT_MANIFEST_MAX_OBJECTS {
        return Err(BackupError::Format(format!(
            "manifest 对象数量无效: {}",
            descriptors.len()
        )));
    }
    if generation == 0 || previous_generation >= generation {
        return Err(BackupError::Format("manifest generation 无效".into()));
    }
    let mut sorted = descriptors.to_vec();
    sorted.sort_by_key(|desc| (desc.object_type, desc.object_tag));
    for pair in sorted.windows(2) {
        if pair[0].object_type == pair[1].object_type && pair[0].object_tag == pair[1].object_tag {
            return Err(BackupError::Format(
                "descriptor object_type/object_tag 重复".into(),
            ));
        }
    }
    let body_len = container::FILE_OBJECT_MANIFEST_HEADER_SIZE
        + sorted.len() * container::FILE_OBJECT_DESCRIPTOR_SIZE;
    let total = body_len + container::FILE_OBJECT_AUTH_TAG_SIZE;
    if total > 0xFFFF {
        return Err(BackupError::Format(
            "manifest 总长度超过 uint16 上限".into(),
        ));
    }
    let mut raw = vec![0u8; total];
    raw[0..4].copy_from_slice(container::MANIFEST_MAGIC);
    raw[4] = container::FILE_OBJECT_MANIFEST_FORMAT_VERSION;
    raw[5] = container::FILE_OBJECT_MANIFEST_HEADER_SIZE as u8;
    put_be_u16(&mut raw, 6, flags);
    put_be_u16(&mut raw, 8, namespace_id);
    put_be_u16(&mut raw, 10, container_kind);
    put_be_u32(&mut raw, 12, container_id);
    put_be_u32(&mut raw, 16, generation);
    put_be_u32(&mut raw, 20, previous_generation);
    put_be_u16(&mut raw, 24, sorted.len() as u16);
    raw[26] = container::FILE_OBJECT_DESCRIPTOR_SIZE as u8;
    raw[27] = 0;
    put_be_u16(&mut raw, 28, 0);
    put_be_u16(&mut raw, 30, total as u16);
    for (index, desc) in sorted.iter().enumerate() {
        let offset = container::FILE_OBJECT_MANIFEST_HEADER_SIZE
            + index * container::FILE_OBJECT_DESCRIPTOR_SIZE;
        raw[offset..offset + container::FILE_OBJECT_DESCRIPTOR_SIZE]
            .copy_from_slice(&pack_descriptor(desc));
    }
    let key = manifest_key(root, namespace_id);
    let tag = hmac_sha256_trunc16(&key[..], &raw[..body_len]);
    raw[body_len..].copy_from_slice(&tag);
    Ok(raw)
}

/// 构建并密封 PKOR record（40 字节头 + stored + 16 字节 tag）。
pub fn build_record(
    plaintext: &[u8],
    manifest_raw: &[u8],
    desc: &ObjectDescriptor,
    policy_hash: &[u8; container::FILE_OBJECT_POLICY_HASH_SIZE],
    root: &[u8; 32],
) -> Result<Vec<u8>> {
    if plaintext.len() != desc.logical_size as usize || plaintext.len() != desc.stored_size as usize
    {
        return Err(BackupError::Format(
            "plaintext 长度与 descriptor 不一致".into(),
        ));
    }
    let manifest = container::parse_manifest(manifest_raw, None, false)?;
    let aad = container::build_record_aad(&manifest, desc, policy_hash);
    let key = record_key(root, manifest.namespace_id, desc.key_domain, &aad);
    let nonce_bytes = {
        let mut nonce = [0u8; container::FILE_OBJECT_RECORD_NONCE_SIZE];
        put_be_u64(&mut nonce, 0, desc.record_id);
        put_be_u32(&mut nonce, 8, desc.generation);
        nonce
    };

    let (stored, tag): (Vec<u8>, Vec<u8>) = match desc.protection {
        container::FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC => {
            let mut message = Vec::with_capacity(aad.len() + nonce_bytes.len() + plaintext.len());
            message.extend_from_slice(&aad);
            message.extend_from_slice(&nonce_bytes);
            message.extend_from_slice(plaintext);
            let full = hmac_sha256(&key[..], &message);
            (plaintext.to_vec(), full[..16].to_vec())
        }
        container::FILE_OBJECT_PROTECTION_AEAD_SECRET
        | container::FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL => {
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
            let nonce = Nonce::from_slice(&nonce_bytes);
            let sealed = cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|_| BackupError::Integrity("record 加密失败".into()))?;
            let split = sealed.len() - container::FILE_OBJECT_AUTH_TAG_SIZE;
            (sealed[..split].to_vec(), sealed[split..].to_vec())
        }
        _ => return Err(BackupError::Format("record protection 不支持".into())),
    };

    let mut raw = vec![0u8; container::FILE_OBJECT_RECORD_HEADER_SIZE + stored.len() + tag.len()];
    raw[0..4].copy_from_slice(container::RECORD_MAGIC);
    raw[4] = container::FILE_OBJECT_RECORD_FORMAT_VERSION;
    raw[5] = desc.protection;
    put_be_u16(
        &mut raw,
        6,
        container::FILE_OBJECT_RECORD_HEADER_SIZE as u16,
    );
    put_be_u64(&mut raw, 8, desc.record_id);
    put_be_u32(&mut raw, 16, desc.stored_size);
    put_be_u32(&mut raw, 20, desc.logical_size);
    put_be_u32(&mut raw, 24, desc.generation);
    put_be_u64(&mut raw, 28, desc.record_id);
    put_be_u32(&mut raw, 36, desc.generation);
    raw[container::FILE_OBJECT_RECORD_HEADER_SIZE
        ..container::FILE_OBJECT_RECORD_HEADER_SIZE + stored.len()]
        .copy_from_slice(&stored);
    let tag_offset = container::FILE_OBJECT_RECORD_HEADER_SIZE + stored.len();
    raw[tag_offset..].copy_from_slice(&tag);
    Ok(raw)
}

// ---------------------------------------------------------------------------
// 源凭据规范化
// ---------------------------------------------------------------------------

/// 规范化后的 resident 源凭据（私钥不进入 Debug）。
#[derive(Clone, PartialEq, Eq)]
pub struct SourceCredential {
    pub rp_id: String,
    pub rp_id_hash: [u8; 32],
    pub credential_id: Vec<u8>,
    pub resident_id: Vec<u8>,
    pub alg: i64,
    pub curve: i64,
    pub private_key: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub cred_protect: u32,
    pub cred_blob: Option<Vec<u8>>,
    pub hmac_secret: bool,
    pub large_blob_key_enabled: bool,
    pub third_party_payment: bool,
    pub use_sign_count: bool,
    pub status: u32,
    pub expiration: u32,
    pub board_creation: u32,
    pub rtc_creation: Option<u32>,
    pub opts_rk: Option<bool>,
}

impl std::fmt::Debug for SourceCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceCredential")
            .field("rp_id", &self.rp_id)
            .field("credential_id_hex", &hex::encode(&self.credential_id))
            .field("alg", &self.alg)
            .field("curve", &self.curve)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// 规范化后的 OATH 源账户（secret 不进入 Debug）。
#[derive(Clone, PartialEq, Eq)]
pub struct SourceOathAccount {
    pub name: String,
    pub account_type: String,
    pub algorithm: String,
    pub digits: u8,
    pub secret: Vec<u8>,
    pub period: Option<u32>,
    pub counter: Option<u64>,
    pub touch_required: bool,
}

impl std::fmt::Debug for SourceOathAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceOathAccount")
            .field("name", &self.name)
            .field("account_type", &self.account_type)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// 一份源（JSON 或旧备份）的规范化内容。
#[derive(Debug, Clone, Default)]
pub struct SourceBundle {
    pub serial_uid: Option<[u8; 8]>,
    pub serial_hash: Option<[u8; 32]>,
    pub credentials: Vec<SourceCredential>,
    pub oath_accounts: Vec<SourceOathAccount>,
    pub warnings: Vec<String>,
}

fn decode_hex_field(value: &str, field: &str) -> Result<Vec<u8>> {
    let text = value.trim();
    if !text.len().is_multiple_of(2) {
        return Err(BackupError::Format(format!(
            "{field} 不是有效的十六进制字符串"
        )));
    }
    hex::decode(text).map_err(|_| BackupError::Format(format!("{field} 不是有效的十六进制字符串")))
}

fn scalar_length(curve: i64) -> Option<usize> {
    match curve {
        CURVE_P256 | CURVE_P256K1 => Some(32),
        CURVE_P384 => Some(48),
        CURVE_P521 => Some(66),
        _ => None,
    }
}

fn supported_curve_alg(curve: i64) -> Option<i64> {
    match curve {
        CURVE_P256 => Some(ALG_ES256),
        CURVE_P384 => Some(ALG_ES384),
        CURVE_P521 => Some(ALG_ES512),
        CURVE_P256K1 => Some(ALG_ES256K),
        _ => None,
    }
}

fn is_resident_id(raw: &[u8]) -> bool {
    raw.len() >= 8
        && (raw[4..8] == [0xF1, 0xD0, 0x02, 0x23] || raw[4..8] == [0xF1, 0xD0, 0x02, 0x26])
}

fn credential_from_json(
    entry: &CredentialJson,
    index: usize,
    serial_uid: Option<[u8; 8]>,
) -> Result<SourceCredential> {
    let context = format!("resident_credentials[{index}]");
    if entry.rp_id.is_empty() {
        return Err(BackupError::Format(format!("{context}.rp_id 不能为空")));
    }
    let expected_hash = kdf::sha256(entry.rp_id.as_bytes());
    let rp_id_hash = match &entry.rp_id_hash {
        Some(raw) => {
            let decoded = decode_hex_field(raw, &format!("{context}.rp_id_hash"))?;
            if decoded.len() != 32 {
                return Err(BackupError::Format(format!(
                    "{context}.rp_id_hash 长度必须为 32 字节"
                )));
            }
            if decoded != expected_hash {
                return Err(BackupError::Format(format!(
                    "{context}.rp_id_hash 与 SHA256(rp_id) 不一致"
                )));
            }
            expected_hash
        }
        None => expected_hash,
    };
    let credential_id = decode_hex_field(
        &entry.credential_id_hex,
        &format!("{context}.credential_id_hex"),
    )?;
    if credential_id.is_empty() {
        return Err(BackupError::Format(format!(
            "{context}.credential_id_hex 不能为空"
        )));
    }
    let resident_id = match &entry.resident_id_hex {
        raw if !raw.is_empty() => {
            let decoded = decode_hex_field(raw, &format!("{context}.resident_id_hex"))?;
            if !is_resident_id(&decoded) || decoded.len() != extract::CRED_RESIDENT_LEN {
                return Err(BackupError::Format(format!(
                    "{context}.resident_id_hex 无效"
                )));
            }
            decoded
        }
        _ => match serial_uid {
            Some(uid) if credential_id.len() >= 4 => {
                let derived = kdf::derive_resident_id(&credential_id, &uid)?;
                if !is_resident_id(&derived) {
                    return Err(BackupError::Format(format!(
                        "{context}.resident_id_hex 缺失且无法从源 UID 推导"
                    )));
                }
                derived.to_vec()
            }
            _ => {
                return Err(BackupError::Format(format!(
                    "{context}.resident_id_hex 缺失且无法从源 UID 推导"
                )))
            }
        },
    };
    if supported_curve_alg(entry.curve).is_none() {
        return Err(BackupError::Format(format!(
            "{context}.curve 不受支持（仅支持 P-256/P-384/P-521/P-256K1）"
        )));
    }
    if supported_curve_alg(entry.curve) != Some(entry.alg) {
        return Err(BackupError::Format(format!(
            "{context}.alg 与 curve 不匹配"
        )));
    }
    let scalar_len = scalar_length(entry.curve).expect("curve 已校验");
    let private_key = match &entry.private_key_hex {
        Some(raw) => decode_hex_field(raw, &format!("{context}.private_key_hex"))?,
        None => {
            return Err(BackupError::Format(format!(
                "{context} 缺少必填字段 private_key_hex"
            )))
        }
    };
    if private_key.is_empty() || private_key.len() > scalar_len {
        return Err(BackupError::Format(format!(
            "{context}.private_key_hex 长度无效"
        )));
    }
    // 左补零到曲线标量固定长度（与 Python 参考一致）。
    let mut normalized_key = vec![0u8; scalar_len - private_key.len()];
    normalized_key.extend_from_slice(&private_key);
    if normalized_key.iter().all(|byte| *byte == 0) {
        return Err(BackupError::Format(format!(
            "{context}.private_key_hex 无效"
        )));
    }
    let public_key_cose = match &entry.public_key_cose_hex {
        Some(raw) => {
            let decoded = decode_hex_field(raw, &format!("{context}.public_key_cose_hex"))?;
            if decoded.is_empty() {
                return Err(BackupError::Format(format!(
                    "{context}.public_key_cose_hex 不能为空"
                )));
            }
            decoded
        }
        None => {
            return Err(BackupError::Format(format!(
                "{context} 缺少 public_key_cose_hex（离线导入需要公钥）"
            )))
        }
    };
    let user_id = if entry.user_id_hex.is_empty() {
        Vec::new()
    } else {
        decode_hex_field(&entry.user_id_hex, &format!("{context}.user_id_hex"))?
    };
    let cred_blob = match &entry.cred_blob_hex {
        Some(raw) => Some(decode_hex_field(raw, &format!("{context}.cred_blob_hex"))?),
        None => None,
    };
    Ok(SourceCredential {
        rp_id: entry.rp_id.clone(),
        rp_id_hash,
        credential_id,
        resident_id,
        alg: entry.alg,
        curve: entry.curve,
        private_key: normalized_key,
        public_key_cose,
        user_id,
        user_name: entry.user_name.clone(),
        user_display_name: entry.user_display_name.clone(),
        cred_protect: entry.cred_protect,
        cred_blob,
        hmac_secret: entry.hmac_secret,
        large_blob_key_enabled: entry.large_blob_key_enabled,
        third_party_payment: entry.third_party_payment,
        use_sign_count: entry.use_sign_count,
        status: entry.status,
        expiration: entry.expiration,
        board_creation: entry.board_creation,
        rtc_creation: entry.rtc_creation,
        opts_rk: entry.opts_rk,
    })
}

fn oath_from_json(entry: &OathAccountJson, index: usize) -> Result<SourceOathAccount> {
    let context = format!("oath_accounts[{index}]");
    if entry.name.is_empty() {
        return Err(BackupError::Format(format!("{context}.name 不能为空")));
    }
    if entry.account_type != "TOTP" && entry.account_type != "HOTP" {
        return Err(BackupError::Format(format!(
            "{context}.type 不受支持（仅支持 TOTP/HOTP）"
        )));
    }
    if !matches!(entry.algorithm.as_str(), "SHA1" | "SHA256" | "SHA512") {
        return Err(BackupError::Format(format!(
            "{context}.algorithm 不受支持（仅支持 SHA1/SHA256/SHA512）"
        )));
    }
    if entry.digits != 6 && entry.digits != 8 {
        return Err(BackupError::Format(format!(
            "{context}.digits 不受支持（仅支持 6 或 8）"
        )));
    }
    let from_hex = match &entry.secret_hex {
        Some(raw) => Some(decode_hex_field(raw, &format!("{context}.secret_hex"))?),
        None => None,
    };
    let from_base32 = match &entry.secret_base32 {
        Some(raw) => Some(crate::base32_decode(raw).ok_or_else(|| {
            BackupError::Format(format!("{context}.secret_base32 不是有效 Base32"))
        })?),
        None => None,
    };
    let secret = match (from_hex, from_base32) {
        (Some(hex), Some(base32)) => {
            if hex != base32 {
                return Err(BackupError::Format(format!(
                    "{context}.secret_base32 与 secret_hex 不一致"
                )));
            }
            hex
        }
        (Some(hex), None) => hex,
        (None, Some(base32)) => base32,
        (None, None) => {
            return Err(BackupError::Format(format!(
                "{context} 缺少 secret_hex 或 secret_base32"
            )))
        }
    };
    if secret.is_empty() {
        return Err(BackupError::Format(format!("{context}.secret 不能为空")));
    }
    let (period, counter) = if entry.account_type == "TOTP" {
        if entry.counter.is_some() {
            return Err(BackupError::Format(format!(
                "{context}.counter 仅 HOTP 允许"
            )));
        }
        match entry.period {
            Some(30) | None => (Some(30), None),
            Some(_) => return Err(BackupError::Format(format!("{context}.period 仅支持 30"))),
        }
    } else {
        let counter = entry
            .counter
            .ok_or_else(|| BackupError::Format(format!("{context}.counter 必须是整数")))?;
        (None, Some(counter))
    };
    Ok(SourceOathAccount {
        name: entry.name.clone(),
        account_type: entry.account_type.clone(),
        algorithm: entry.algorithm.clone(),
        digits: entry.digits as u8,
        secret,
        period,
        counter,
        touch_required: entry.touch_required.unwrap_or(false),
    })
}

impl SourceBundle {
    /// 从 `picokey-flash-extract/1` JSON 文档规范化。
    pub fn from_json(document: &ExtractDocument) -> Result<Self> {
        document.validate()?;
        let mut serial_uid = None;
        let mut serial_hash = None;
        if let Some(device) = &document.device {
            if let Some(raw) = &device.serial_uid {
                let decoded = decode_hex_field(raw, "device.serial_uid")?;
                if decoded.len() != 8 {
                    return Err(BackupError::Format(
                        "device.serial_uid 长度必须为 8 字节".into(),
                    ));
                }
                let mut uid = [0u8; 8];
                uid.copy_from_slice(&decoded);
                serial_uid = Some(uid);
            }
            if let Some(raw) = &device.serial_hash {
                let decoded = decode_hex_field(raw, "device.serial_hash")?;
                if decoded.len() != 32 {
                    return Err(BackupError::Format(
                        "device.serial_hash 长度必须为 32 字节".into(),
                    ));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&decoded);
                serial_hash = Some(hash);
            }
            if let Some(uid) = serial_uid {
                let expected = kdf::sha256(&uid);
                match serial_hash {
                    None => serial_hash = Some(expected),
                    Some(hash) if hash != expected => {
                        return Err(BackupError::Format(
                            "device.serial_hash 与 SHA256(serial_uid) 不一致".into(),
                        ))
                    }
                    _ => {}
                }
            }
        }

        let mut credentials = Vec::new();
        let mut seen_ids: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (index, entry) in document.resident_credentials.iter().enumerate() {
            let credential = credential_from_json(entry, index, serial_uid)?;
            if !seen_ids.insert(credential.credential_id.clone()) {
                return Err(BackupError::Format(format!(
                    "resident_credentials[{index}]: credential_id 重复"
                )));
            }
            credentials.push(credential);
        }
        let mut accounts = Vec::new();
        let mut seen_names: BTreeSet<String> = BTreeSet::new();
        for (index, entry) in document.oath_accounts.iter().enumerate() {
            let account = oath_from_json(entry, index)?;
            if !seen_names.insert(account.name.clone()) {
                return Err(BackupError::Format(format!(
                    "oath_accounts[{index}]: OATH 账户名重复: {}",
                    account.name
                )));
            }
            accounts.push(account);
        }
        Ok(Self {
            serial_uid,
            serial_hash,
            credentials,
            oath_accounts: accounts,
            warnings: document.warnings.clone(),
        })
    }

    /// 从旧设备整片备份 + PIN 规范化（只读）。
    pub fn from_backup(data: &[u8], pin: &[u8]) -> Result<Self> {
        let bundle = extract::extract_credentials(data, pin, None)?;
        Self::from_json(&bundle.document)
    }

    /// 是否有任何可迁移项。
    pub fn has_credentials(&self) -> bool {
        !self.credentials.is_empty() || !self.oath_accounts.is_empty()
    }
}

/// 目标设备校验结果；`keydev` 不进入 Debug。
pub struct TargetDeviceKey {
    pub uid: [u8; 8],
    pub serial_hash: [u8; 32],
    pub keydev: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for TargetDeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetDeviceKey")
            .field("uid", &hex::encode(self.uid))
            .field("keydev", &"<redacted>")
            .finish()
    }
}

/// 校验目标镜像（2 MiB/phy marker/EF_PIN/EF_KEY_DEV/池链表）与 PIN，派生 keydev。
pub fn derive_target_key(image: &[u8], pin: &[u8]) -> Result<TargetDeviceKey> {
    if image.len() != 2 * 1024 * 1024 {
        return Err(BackupError::Format(format!(
            "目标镜像大小必须为 2 MiB（{} 字节），实际为 {} 字节",
            2 * 1024 * 1024,
            image.len()
        )));
    }
    let identity = extract::resolve_device_identity(image, None)?;
    let flash = extract::parse_image_strict(image)?;
    let ef_pin = flash.get_file(core_flash::ef::EF_PIN_FID).ok_or_else(|| {
        BackupError::Format("目标镜像缺少 EF_PIN（请先为新设备设置 PIN 并重新备份）".into())
    })?;
    let ef_keydev = flash
        .get_file(core_flash::ef::EF_KEY_DEV_FID)
        .ok_or_else(|| {
            BackupError::Format("目标镜像缺少 EF_KEY_DEV（请确认目标备份完整）".into())
        })?;
    kdf::parse_pin_payload(ef_pin)?;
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
                "目标设备密钥解密校验失败：密文损坏或数据不匹配".into(),
            ))
        }
        Err(error) => return Err(BackupError::Crypto(error)),
    };
    Ok(TargetDeviceKey {
        uid: identity.uid,
        serial_hash: identity.serial_hash,
        keydev,
    })
}

// ---------------------------------------------------------------------------
// data 池追加（移植 flash_patch.append_records）
// ---------------------------------------------------------------------------

fn record_header_size(extended: bool) -> usize {
    if extended {
        FID_RECORD_EXTENDED_HEADER_SIZE
    } else {
        FID_RECORD_HEADER_SIZE
    }
}

fn write_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn write_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// 在 data 池链尾下方追加 `(fid, payload)` 记录，返回新镜像。
///
/// 只修改链结构必要字段（原链尾/哨兵的 next 指针），其它字节逐字节保留；
/// 预留 phy marker 与 firmware journal 扇区；拒绝重复/已存在 FID、空间不足。
pub fn append_records(image_bytes: &[u8], records: &[(u16, Vec<u8>)]) -> Result<Vec<u8>> {
    if records.is_empty() {
        return Err(BackupError::Format("records 不能为空".into()));
    }
    let mut seen: BTreeSet<u16> = BTreeSet::new();
    for (index, (fid, payload)) in records.iter().enumerate() {
        if *fid == 0 || *fid == 0xFFFF {
            return Err(BackupError::Format(format!(
                "records[{index}] FID 无效: 0x{fid:04x}"
            )));
        }
        if payload.len() > u32::MAX as usize {
            return Err(BackupError::Format(format!(
                "records[{index}] payload 过长"
            )));
        }
        if !seen.insert(*fid) {
            return Err(BackupError::Format(format!(
                "追加记录 FID 重复: 0x{fid:04x}"
            )));
        }
    }

    let flash = extract::parse_image_strict(image_bytes)?;
    let existing_fids: BTreeSet<u16> = flash.all_records().map(|record| record.fid).collect();
    for (fid, _) in records {
        if existing_fids.contains(fid) {
            return Err(BackupError::Format(format!("FID 已存在: 0x{fid:04x}")));
        }
    }

    let data_chain: Vec<_> = flash
        .records()
        .iter()
        .filter(|record| record.region == "data")
        .collect();
    let tail = data_chain.last().copied();
    let min_addr = if flash.start_data_pool < DATA_POOL_RESERVED_END
        && DATA_POOL_RESERVED_END < flash.end_data_pool
    {
        DATA_POOL_RESERVED_END
    } else {
        flash.start_data_pool
    };
    if let Some(tail) = tail {
        if tail.addr < min_addr {
            return Err(BackupError::Format(format!(
                "data 池链尾地址 0x{:08x} 位于保留区/下界以下，拒绝写入保留区域",
                tail.addr
            )));
        }
    }

    let mut cursor = tail
        .map(|record| record.addr)
        .unwrap_or(flash.end_data_pool);
    let existing_intervals: Vec<(u32, u32, u16)> = flash
        .all_records()
        .map(|record| {
            let end = record.addr as u64
                + record_header_size(record.extended) as u64
                + record.payload.len() as u64;
            (record.addr, end as u32, record.fid)
        })
        .collect();

    struct Allocation {
        fid: u16,
        payload: Vec<u8>,
        extended: bool,
        addr: u32,
        next_addr: u32,
        prev_addr: u32,
    }
    let mut allocations: Vec<Allocation> = Vec::new();
    for (fid, payload) in records {
        let extended = payload.len() >= EXTENDED_LENGTH as usize;
        let header = record_header_size(extended);
        let total = header + payload.len();
        let addr = cursor
            .checked_sub(total as u32)
            .ok_or_else(|| BackupError::NoSpace(format!("data 池空间不足: fid=0x{fid:04x}")))?;
        if addr < min_addr {
            return Err(BackupError::NoSpace(format!(
                "data 池空间不足: fid=0x{fid:04x} 需要 {total} 字节，可用 {} 字节",
                cursor.saturating_sub(min_addr)
            )));
        }
        let new_end = addr as u64 + total as u64;
        for (start, end, existing_fid) in &existing_intervals {
            if (addr as u64) < *end as u64 && (*start as u64) < new_end {
                return Err(BackupError::Format(format!(
                    "追加记录与已有记录区间重叠: fid=0x{fid:04x} \
                     addr=0x{addr:08x} existing_fid=0x{existing_fid:04x}"
                )));
            }
        }
        allocations.push(Allocation {
            fid: *fid,
            payload: payload.clone(),
            extended,
            addr,
            next_addr: 0,
            prev_addr: 0,
        });
        cursor = addr;
    }

    for index in 0..allocations.len() {
        let next_addr = if index + 1 < allocations.len() {
            allocations[index + 1].addr
        } else {
            0
        };
        let prev_addr = if index == 0 {
            tail.map(|record| record.addr)
                .unwrap_or(flash.end_data_pool)
        } else {
            allocations[index - 1].addr
        };
        allocations[index].next_addr = next_addr;
        allocations[index].prev_addr = prev_addr;
    }

    let mut image = image_bytes.to_vec();
    for allocation in &allocations {
        let offset = (allocation.addr - FLASH_BASE) as usize;
        write_u32(&mut image, offset, allocation.next_addr);
        write_u32(&mut image, offset + 4, allocation.prev_addr);
        write_u16(&mut image, offset + 8, allocation.fid);
        let payload_offset = if allocation.extended {
            write_u16(&mut image, offset + 10, EXTENDED_LENGTH);
            write_u32(&mut image, offset + 12, allocation.payload.len() as u32);
            offset + FID_RECORD_EXTENDED_HEADER_SIZE
        } else {
            write_u16(&mut image, offset + 10, allocation.payload.len() as u16);
            offset + FID_RECORD_HEADER_SIZE
        };
        image[payload_offset..payload_offset + allocation.payload.len()]
            .copy_from_slice(&allocation.payload);
    }

    let head_addr = allocations[0].addr;
    if let Some(tail) = tail {
        let offset = (tail.addr - FLASH_BASE) as usize;
        write_u32(&mut image, offset, head_addr);
    } else {
        let offset = (flash.end_data_pool - FLASH_BASE) as usize;
        write_u32(&mut image, offset, head_addr);
    }

    // 读回自检：链必须合法且新 FID 可读。
    let patched = extract::parse_image_strict(&image)?;
    for allocation in &allocations {
        let record = patched.get_record(allocation.fid).ok_or_else(|| {
            BackupError::Integrity(format!("追加后记录回读失败: fid=0x{:04x}", allocation.fid))
        })?;
        if record.addr != allocation.addr
            || record.payload != allocation.payload
            || record.extended != allocation.extended
        {
            return Err(BackupError::Integrity(format!(
                "追加后记录回读失败: fid=0x{:04x}",
                allocation.fid
            )));
        }
    }
    Ok(image)
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

/// 迁移范围。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImportOnly {
    #[default]
    All,
    Resident,
    Oath,
}

/// 导入参数。OATH access code 用 [`SecretString`] 传递，绝不进 argv。
#[derive(Debug, Default)]
pub struct ImportOptions {
    pub only: ImportOnly,
    pub oath_access_code: Option<SecretString>,
}

/// 导入后的 resident 摘要（不含私钥）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedResidentSummary {
    pub slot: u8,
    pub rp_id: String,
    pub credential_id_hex: String,
    pub alg: i64,
    pub curve: i64,
}

/// 一次导入的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportOutcome {
    pub patched: Vec<u8>,
    pub resident: Vec<ImportedResidentSummary>,
    pub oath_imported: Vec<String>,
    pub oath_skipped: Vec<String>,
    pub warnings: Vec<String>,
}

impl ImportOutcome {
    /// 把 patched 镜像编码为 RP2040 UF2。
    pub fn patched_uf2(&self) -> Result<Vec<u8>> {
        Ok(uf2::encode_flash(&self.patched)?)
    }
}

fn resident_object_layout(object_type: u16) -> (u8, u16) {
    match object_type {
        1 | 2 | 4 => (container::FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC, 0),
        3 | 6 => (
            container::FILE_OBJECT_PROTECTION_AEAD_SECRET,
            container::FILE_OBJECT_FLAG_MUTABLE | container::FILE_OBJECT_FLAG_NON_EXPORTABLE,
        ),
        5 | 7 => (
            container::FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
            container::FILE_OBJECT_FLAG_MUTABLE,
        ),
        _ => unreachable!("resident object_type 固定 1..=7"),
    }
}

fn cbor_int(value: i64) -> Cbor {
    Cbor::Integer(value.into())
}

fn encode_metadata(credential: &SourceCredential) -> Result<Vec<u8>> {
    let mut extensions: Vec<(Cbor, Cbor)> = Vec::new();
    if credential.cred_protect != 0 {
        extensions.push((
            Cbor::Text("credProtect".into()),
            cbor_int(credential.cred_protect as i64),
        ));
    }
    if let Some(blob) = &credential.cred_blob {
        extensions.push((Cbor::Text("credBlob".into()), Cbor::Bytes(blob.clone())));
    }
    if credential.hmac_secret {
        extensions.push((Cbor::Text("hmac-secret".into()), Cbor::Bool(true)));
    }
    if credential.large_blob_key_enabled {
        extensions.push((Cbor::Text("largeBlobKey".into()), Cbor::Bool(true)));
    }
    if credential.third_party_payment {
        extensions.push((Cbor::Text("thirdPartyPayment".into()), Cbor::Bool(true)));
    }

    let mut entries: Vec<(Cbor, Cbor)> = vec![
        (cbor_int(1), Cbor::Text(credential.rp_id.clone())),
        (cbor_int(2), Cbor::Bytes(credential.rp_id_hash.to_vec())),
        (cbor_int(3), Cbor::Bytes(credential.user_id.clone())),
        (cbor_int(4), Cbor::Text(credential.user_name.clone())),
        (
            cbor_int(5),
            Cbor::Text(credential.user_display_name.clone()),
        ),
        (cbor_int(6), cbor_int(credential.board_creation as i64)),
        (cbor_int(7), Cbor::Map(extensions)),
        (cbor_int(8), Cbor::Bool(credential.use_sign_count)),
    ];
    if credential.alg != ALG_ES256 || credential.curve != CURVE_P256 {
        entries.push((cbor_int(9), cbor_int(credential.alg)));
        entries.push((cbor_int(10), cbor_int(credential.curve)));
    }
    if let Some(rk) = credential.opts_rk {
        entries.push((
            cbor_int(0x0B),
            Cbor::Map(vec![(Cbor::Text("rk".into()), Cbor::Bool(rk))]),
        ));
    }
    if let Some(rtc) = credential.rtc_creation {
        entries.push((cbor_int(0x0C), cbor_int(rtc as i64)));
    }
    entries.push((cbor_int(0x0D), Cbor::Bytes(credential.resident_id.clone())));

    let value = Cbor::Map(entries);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&value, &mut out)
        .map_err(|_| BackupError::Format("metadata CBOR 编码失败".into()))?;
    Ok(out)
}

fn resident_object_payloads(credential: &SourceCredential) -> Result<BTreeMap<u16, Vec<u8>>> {
    let mut state = Vec::with_capacity(extract::RESIDENT_METADATA_SIZE);
    state.push((credential.status.min(2)) as u8);
    state.push(extract::RESIDENT_PROPERTY_IMPORTED);
    state.extend_from_slice(&credential.expiration.to_be_bytes());
    Ok(BTreeMap::from([
        (extract::OBJ_RP_ID_HASH, credential.rp_id_hash.to_vec()),
        (extract::OBJ_CLIENT_ID, credential.resident_id.clone()),
        (extract::OBJ_CREDENTIAL, credential.credential_id.clone()),
        (extract::OBJ_PUBLIC_KEY, credential.public_key_cose.clone()),
        (extract::OBJ_METADATA, encode_metadata(credential)?),
        (extract::OBJ_PRIVATE_KEY, credential.private_key.clone()),
        (extract::OBJ_STATE, state),
    ]))
}

fn slot_fids(slot: u8) -> BTreeSet<u16> {
    let mut fids = BTreeSet::new();
    fids.insert(credential::resident_marker_fid(slot));
    for manifest_slot in [0u8, 1u8] {
        fids.insert(credential::manifest_fid(slot, manifest_slot));
        for object_type in 1..=7u16 {
            fids.insert(credential::resident_record_fid(
                slot,
                manifest_slot,
                object_type,
            ));
            fids.insert(credential::resident_record_fid_legacy(
                slot,
                manifest_slot,
                object_type,
            ));
        }
    }
    fids
}

fn allocate_slots(existing: &BTreeSet<u16>, count: usize) -> Result<Vec<u8>> {
    let mut slots = Vec::new();
    for slot in 0..=255u8 {
        if slot_fids(slot).is_disjoint(existing) {
            slots.push(slot);
            if slots.len() == count {
                return Ok(slots);
            }
        }
    }
    Err(BackupError::NoSpace(format!(
        "无可用 resident slot：需要 {count} 个，仅剩 {} 个",
        slots.len()
    )))
}

/// `plan_resident_records` 的产物：新增记录、resident 摘要、警告。
type PlannedResidentRecords = (
    Vec<(u16, Vec<u8>)>,
    Vec<ImportedResidentSummary>,
    Vec<String>,
);

fn plan_resident_records(
    image: &[u8],
    serial_hash: &[u8; 32],
    keydev: &[u8; 32],
    credentials: &[SourceCredential],
) -> Result<PlannedResidentRecords> {
    if credentials.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let flash = extract::parse_image_strict(image)?;
    let existing: BTreeSet<u16> = flash.all_records().map(|record| record.fid).collect();
    let slots = allocate_slots(&existing, credentials.len())?;
    let kbase = kdf::derive_kbase(serial_hash)?;
    let policy_hash = credential::resident_policy_hash();

    let mut records = Vec::new();
    let mut summaries = Vec::new();
    let mut warnings = Vec::new();
    for (credential, slot) in credentials.iter().zip(slots) {
        let payloads = resident_object_payloads(credential)?;
        let mut descriptors = Vec::new();
        for object_type in 1..=7u16 {
            let payload = &payloads[&object_type];
            let (protection, flags) = resident_object_layout(object_type);
            descriptors.push(ObjectDescriptor {
                object_type,
                object_tag: 0,
                generation: 1,
                logical_size: payload.len() as u32,
                record_id: credential::resident_record_fid(slot, 0, object_type) as u64,
                stored_size: payload.len() as u32,
                policy_id: FIDO_RESIDENT_POLICY_ID,
                key_domain: 0,
                protection,
                flags,
                extension_offset: 0,
                extension_size: 0,
                transaction_group: 0,
            });
        }
        let manifest_raw = build_manifest(
            &descriptors,
            &kbase,
            credential::FIDO_OBJECT_NAMESPACE,
            credential::FIDO_RESIDENT_CONTAINER_KIND,
            slot as u32,
            1,
            0,
            0,
        )?;
        let mut marker = Vec::with_capacity(8);
        marker.extend_from_slice(credential::RESIDENT_MARKER_MAGIC);
        marker.push(credential::RESIDENT_MARKER_VERSION);
        marker.push(slot);
        marker.extend_from_slice(&[0, 0]);
        records.push((credential::resident_marker_fid(slot), marker));
        records.push((credential::manifest_fid(slot, 0), manifest_raw.clone()));
        for desc in &descriptors {
            let root = if desc.protection == container::FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
            {
                &kbase
            } else {
                keydev
            };
            let record = build_record(
                &payloads[&desc.object_type],
                &manifest_raw,
                desc,
                &policy_hash,
                root,
            )?;
            records.push((desc.record_id as u16, record));
        }
        if credential.hmac_secret || credential.large_blob_key_enabled {
            let mut names = Vec::new();
            if credential.hmac_secret {
                names.push("hmac-secret");
            }
            if credential.large_blob_key_enabled {
                names.push("largeBlobKey");
            }
            warnings.push(format!(
                "resident slot {slot} (rp_id={}): 已保留 {} 扩展标志，但新设备 keydev 派生值会变化",
                credential.rp_id,
                names.join("/")
            ));
        }
        summaries.push(ImportedResidentSummary {
            slot,
            rp_id: credential.rp_id.clone(),
            credential_id_hex: hex::encode(&credential.credential_id),
            alg: credential.alg,
            curve: credential.curve,
        });
    }
    Ok((records, summaries, warnings))
}

fn oath_type_byte(account: &SourceOathAccount) -> Result<u8> {
    let kind = match account.account_type.as_str() {
        "TOTP" => oath::OATH_TYPE_TOTP,
        "HOTP" => oath::OATH_TYPE_HOTP,
        _ => return Err(BackupError::Format("OATH 类型不受支持".into())),
    };
    let alg = match account.algorithm.as_str() {
        "SHA1" => 0x01,
        "SHA256" => 0x02,
        "SHA512" => 0x03,
        _ => return Err(BackupError::Format("OATH 算法不受支持".into())),
    };
    Ok(kind | alg)
}

/// TLV 编码（与 `flashfs.parse_tlv` / 固件 `tlv_walk` 对应）。
pub fn encode_tlv(tag: u16, value: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() + 4);
    if tag <= 0xFF {
        if tag & 0x1F == 0x1F {
            return Err(BackupError::Format(
                "单字节 TLV tag 低 5 位不能为 0x1F".into(),
            ));
        }
        out.push(tag as u8);
    } else {
        let high = (tag >> 8) as u8;
        if high & 0x1F != 0x1F {
            return Err(BackupError::Format(
                "双字节 TLV tag 高字节低 5 位必须为 0x1F".into(),
            ));
        }
        out.push(high);
        out.push((tag & 0xFF) as u8);
    }
    let length = value.len();
    if length < 0x80 {
        out.push(length as u8);
    } else if length <= 0xFF {
        out.push(0x81);
        out.push(length as u8);
    } else if length <= 0xFFFF {
        out.push(0x82);
        out.push((length >> 8) as u8);
        out.push((length & 0xFF) as u8);
    } else {
        return Err(BackupError::Format("TLV 值长度超过 uint16 上限".into()));
    }
    out.extend_from_slice(value);
    Ok(out)
}

fn oath_slot_fids(slot: u8) -> BTreeSet<u16> {
    let mut fids = BTreeSet::new();
    fids.insert(oath::EF_OATH_CRED + slot as u16);
    for manifest_slot in [0u8, 1u8] {
        fids.insert(oath::oath_manifest_fid(slot, manifest_slot));
        for object_type in [OATH_OBJECT_CREDENTIAL, OATH_OBJECT_METADATA] {
            if let Ok(fid) = oath::oath_record_fid(slot, manifest_slot, object_type) {
                fids.insert(fid);
            }
        }
    }
    fids
}

fn verify_oath_access(
    flash: &FlashImage,
    serial_hash: &[u8; 32],
    code: Option<&SecretString>,
) -> Result<()> {
    if flash.get_file(EF_OTP_PIN).is_some() {
        return Err(BackupError::OathAccess);
    }
    let Some(ef_code) = flash.get_file(EF_OATH_CODE) else {
        return Ok(());
    };
    let code = code.ok_or(BackupError::OathAccess)?;
    let plain = kdf::decrypt_oath_key(ef_code, serial_hash)
        .map_err(|_| BackupError::Integrity("目标 OATH access code 密文解密/校验失败".into()))?;
    if plain.len() < 2 || !(1..=3).contains(&plain[0]) {
        return Err(BackupError::Integrity(
            "目标 OATH access code 记录格式无效".into(),
        ));
    }
    if !constant_time_eq(code.expose().as_bytes(), &plain[1..]) {
        return Err(BackupError::OathAccess);
    }
    Ok(())
}

/// `plan_oath_records` 的产物：新增记录、导入名、跳过名、警告。
type PlannedOathRecords = (Vec<(u16, Vec<u8>)>, Vec<String>, Vec<String>, Vec<String>);

fn plan_oath_records(
    image: &[u8],
    serial_hash: &[u8; 32],
    accounts: &[SourceOathAccount],
    access_code: Option<&SecretString>,
) -> Result<PlannedOathRecords> {
    if accounts.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    }
    let flash = extract::parse_image_strict(image)?;
    verify_oath_access(&flash, serial_hash, access_code)?;

    let existing_accounts = oath::extract_accounts(&flash, serial_hash)?;
    let existing_names: BTreeSet<String> = existing_accounts
        .iter()
        .map(|account| account.name.clone())
        .collect();

    let mut to_import = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = BTreeSet::new();
    for account in accounts {
        if !seen.insert(account.name.clone()) {
            return Err(BackupError::Format(format!(
                "源 OATH 账户名重复: {}",
                account.name
            )));
        }
        if existing_names.contains(&account.name) {
            skipped.push(account.name.clone());
            warnings.push(format!(
                "目标已存在同名 OATH 账户，已跳过: {}",
                account.name
            ));
        } else {
            to_import.push(account);
        }
    }
    if to_import.is_empty() {
        return Ok((Vec::new(), Vec::new(), skipped, warnings));
    }

    let existing_fids: BTreeSet<u16> = flash.all_records().map(|record| record.fid).collect();
    let mut slots = Vec::new();
    for slot in 0..oath::MAX_OATH_CRED as u8 {
        if oath_slot_fids(slot).is_disjoint(&existing_fids) {
            slots.push(slot);
            if slots.len() == to_import.len() {
                break;
            }
        }
    }
    if slots.len() < to_import.len() {
        return Err(BackupError::NoSpace(format!(
            "没有足够的空 OATH slot（需要 {} 个，可用 {} 个）",
            to_import.len(),
            slots.len()
        )));
    }

    let kbase = kdf::derive_kbase(serial_hash)?;
    let policy_hash = oath::oath_policy_hash();
    let mut records = Vec::new();
    let mut imported = Vec::new();
    for (account, slot) in to_import.iter().zip(slots) {
        let type_byte = oath_type_byte(account)?;
        let mut key_value = vec![type_byte, account.digits];
        key_value.extend_from_slice(&account.secret);

        let mut credential_payload = encode_tlv(oath::TAG_NAME, account.name.as_bytes())?;
        credential_payload.extend_from_slice(&encode_tlv(oath::TAG_KEY, &key_value)?);
        if account.touch_required {
            credential_payload
                .extend_from_slice(&encode_tlv(oath::TAG_PROPERTY, &[oath::PROP_TOUCH])?);
        }
        if account.account_type == "HOTP" {
            let counter = account
                .counter
                .ok_or_else(|| BackupError::Format("HOTP counter 缺失".into()))?;
            credential_payload
                .extend_from_slice(&encode_tlv(oath::TAG_IMF, &counter.to_be_bytes())?);
        }

        let mut metadata_payload = encode_tlv(oath::TAG_NAME, account.name.as_bytes())?;
        metadata_payload
            .extend_from_slice(&encode_tlv(oath::TAG_KEY, &[type_byte, account.digits])?);
        if account.touch_required {
            metadata_payload
                .extend_from_slice(&encode_tlv(oath::TAG_PROPERTY, &[oath::PROP_TOUCH])?);
        }

        let cred_fid = oath::oath_record_fid(slot, 0, OATH_OBJECT_CREDENTIAL)?;
        let meta_fid = oath::oath_record_fid(slot, 0, OATH_OBJECT_METADATA)?;
        let cred_desc = ObjectDescriptor {
            object_type: OATH_OBJECT_CREDENTIAL,
            object_tag: 0,
            generation: 1,
            logical_size: credential_payload.len() as u32,
            record_id: cred_fid as u64,
            stored_size: credential_payload.len() as u32,
            policy_id: FIDO_OATH_POLICY_ID,
            key_domain: 0,
            protection: container::FILE_OBJECT_PROTECTION_AEAD_SECRET,
            flags: container::FILE_OBJECT_FLAG_MUTABLE
                | container::FILE_OBJECT_FLAG_NON_EXPORTABLE
                | container::FILE_OBJECT_FLAG_TRANSACTION_GROUP,
            extension_offset: 0,
            extension_size: 0,
            transaction_group: 1,
        };
        let meta_desc = ObjectDescriptor {
            object_type: OATH_OBJECT_METADATA,
            object_tag: 0,
            generation: 1,
            logical_size: metadata_payload.len() as u32,
            record_id: meta_fid as u64,
            stored_size: metadata_payload.len() as u32,
            policy_id: FIDO_OATH_POLICY_ID,
            key_domain: 0,
            protection: container::FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
            flags: container::FILE_OBJECT_FLAG_MUTABLE
                | container::FILE_OBJECT_FLAG_TRANSACTION_GROUP,
            extension_offset: 0,
            extension_size: 0,
            transaction_group: 1,
        };
        let manifest_raw = build_manifest(
            &[cred_desc.clone(), meta_desc.clone()],
            &kbase,
            FIDO_OATH_OBJECT_NAMESPACE,
            FIDO_OATH_CONTAINER_KIND,
            slot as u32,
            1,
            0,
            0,
        )?;
        let cred_record = build_record(
            &credential_payload,
            &manifest_raw,
            &cred_desc,
            &policy_hash,
            &kbase,
        )?;
        let meta_record = build_record(
            &metadata_payload,
            &manifest_raw,
            &meta_desc,
            &policy_hash,
            &kbase,
        )?;

        let mut marker = Vec::with_capacity(8);
        marker.extend_from_slice(oath::OATH_MARKER_MAGIC);
        marker.push(oath::OATH_MARKER_VERSION);
        marker.push(slot);
        marker.extend_from_slice(&[0, 0]);
        records.push((oath::EF_OATH_CRED + slot as u16, marker));
        records.push((oath::oath_manifest_fid(slot, 0), manifest_raw));
        records.push((cred_fid, cred_record));
        records.push((meta_fid, meta_record));
        imported.push(account.name.clone());
    }
    Ok((records, imported, skipped, warnings))
}

fn self_check(
    original: &[u8],
    patched: &[u8],
    target: &TargetDeviceKey,
    baseline_resident: &[CredentialJson],
    baseline_oath: &[OathAccountJson],
    outcome: &ImportOutcome,
    _source: &SourceBundle,
) -> Result<()> {
    if patched.len() != original.len() {
        return Err(BackupError::Integrity(
            "输出镜像大小与目标镜像不一致".into(),
        ));
    }
    let original_flash = extract::parse_image_strict(original)?;
    let patched_flash = extract::parse_image_strict(patched)?;

    for fid in [core_flash::ef::EF_PIN_FID, core_flash::ef::EF_KEY_DEV_FID] {
        if patched_flash.get_file(fid) != original_flash.get_file(fid) {
            return Err(BackupError::Integrity(format!(
                "写盘前自检失败: FID 0x{fid:04x} 字节发生变化"
            )));
        }
    }
    let marker = core_flash::phymarker::parse_phymarker(patched, FLASH_BASE)?;
    if !marker.crc_ok || marker.uid != target.uid {
        return Err(BackupError::Integrity(
            "写盘前自检失败: 输出镜像 phy marker 与目标设备不一致".into(),
        ));
    }
    let new_records: BTreeMap<u16, &[u8]> = patched_flash
        .all_records()
        .map(|record| (record.fid, record.payload.as_slice()))
        .collect();
    for record in original_flash.all_records() {
        match new_records.get(&record.fid) {
            Some(payload) if *payload == record.payload.as_slice() => {}
            _ => {
                return Err(BackupError::Integrity(format!(
                    "写盘前自检失败: 原有记录 payload 发生变化 (fid=0x{:04x})",
                    record.fid
                )))
            }
        }
    }

    let new_resident =
        extract::extract_resident(&patched_flash, &target.serial_hash, &target.keydev)?;
    let new_oath = oath::extract_accounts(&patched_flash, &target.serial_hash)?;
    for baseline in baseline_resident {
        let current = new_resident
            .iter()
            .find(|entry| entry.slot == baseline.slot);
        if current != Some(baseline) {
            return Err(BackupError::Integrity(format!(
                "写盘前自检失败: 目标原有 resident 凭据发生变化 (slot={})",
                baseline.slot
            )));
        }
    }
    for summary in &outcome.resident {
        let current = new_resident
            .iter()
            .find(|entry| entry.slot == summary.slot as u32);
        let Some(current) = current else {
            return Err(BackupError::Integrity(format!(
                "写盘前自检失败: 新增 resident 凭据无法提取 (slot={})",
                summary.slot
            )));
        };
        if current.rp_id != summary.rp_id || current.credential_id_hex != summary.credential_id_hex
        {
            return Err(BackupError::Integrity(format!(
                "写盘前自检失败: 新增 resident 凭据内容不匹配 (slot={})",
                summary.slot
            )));
        }
    }
    let new_oath_json: Vec<OathAccountJson> = new_oath.iter().map(extract::oath_to_json).collect();
    let new_oath_by_name: BTreeMap<&str, &OathAccountJson> = new_oath_json
        .iter()
        .map(|account| (account.name.as_str(), account))
        .collect();
    for baseline in baseline_oath {
        if new_oath_by_name.get(baseline.name.as_str()) != Some(&baseline) {
            return Err(BackupError::Integrity(format!(
                "写盘前自检失败: 目标原有 OATH 账户发生变化: {}",
                baseline.name
            )));
        }
    }
    for name in &outcome.oath_imported {
        if !new_oath_by_name.contains_key(name.as_str()) {
            return Err(BackupError::Integrity(format!(
                "写盘前自检失败: 新增 OATH 账户无法提取: {name}"
            )));
        }
    }
    Ok(())
}

/// 执行跨设备导入：只读 `target_image`，返回 patched 镜像与摘要。
pub fn import_credentials(
    source: &SourceBundle,
    target_image: &[u8],
    target_pin: &[u8],
    options: &ImportOptions,
) -> Result<ImportOutcome> {
    let target = derive_target_key(target_image, target_pin)?;
    if let Some(source_uid) = source.serial_uid {
        if source_uid == target.uid {
            return Err(BackupError::Format(
                "源与目标设备的 serial_uid 相同；本工具用于不同设备之间的凭据迁移".into(),
            ));
        }
    }
    let selected_resident: Vec<&SourceCredential> = match options.only {
        ImportOnly::All | ImportOnly::Resident => source.credentials.iter().collect(),
        ImportOnly::Oath => Vec::new(),
    };
    let selected_oath: Vec<&SourceOathAccount> = match options.only {
        ImportOnly::All | ImportOnly::Oath => source.oath_accounts.iter().collect(),
        ImportOnly::Resident => Vec::new(),
    };
    if selected_resident.is_empty() && selected_oath.is_empty() {
        return Err(BackupError::NoCredentials);
    }

    let target_flash = extract::parse_image_strict(target_image)?;
    let baseline_resident =
        extract::extract_resident(&target_flash, &target.serial_hash, &target.keydev)?;
    let baseline_oath = oath::extract_accounts(&target_flash, &target.serial_hash)?;
    let baseline_oath_json: Vec<OathAccountJson> = baseline_oath
        .iter()
        .map(|account| OathAccountJson {
            name: account.name.clone(),
            account_type: account.kind.clone(),
            algorithm: account.algorithm.clone(),
            digits: account.digits as u32,
            secret_base32: Some(crate::base32_encode(&account.secret)),
            secret_hex: Some(hex::encode(&account.secret)),
            period: account.period.map(u64::from),
            counter: account.counter,
            touch_required: Some(account.touch_required),
            ..OathAccountJson::default()
        })
        .collect();

    let mut patched = target_image.to_vec();
    let mut warnings = source.warnings.clone();
    let mut resident_summaries = Vec::new();
    if !selected_resident.is_empty() {
        let owned: Vec<SourceCredential> = selected_resident.iter().map(|c| (*c).clone()).collect();
        let (records, summaries, resident_warnings) =
            plan_resident_records(&patched, &target.serial_hash, &target.keydev, &owned)?;
        patched = append_records(&patched, &records)?;
        resident_summaries = summaries;
        warnings.extend(resident_warnings);
    }
    let mut oath_imported = Vec::new();
    let mut oath_skipped = Vec::new();
    if !selected_oath.is_empty() {
        let owned: Vec<SourceOathAccount> = selected_oath.iter().map(|a| (*a).clone()).collect();
        let (records, imported, skipped, oath_warnings) = plan_oath_records(
            &patched,
            &target.serial_hash,
            &owned,
            options.oath_access_code.as_ref(),
        )?;
        if !records.is_empty() {
            patched = append_records(&patched, &records)?;
        }
        oath_imported = imported;
        oath_skipped = skipped;
        warnings.extend(oath_warnings);
    }

    let mut seen = BTreeSet::new();
    warnings.retain(|warning| seen.insert(warning.clone()));

    let outcome = ImportOutcome {
        patched,
        resident: resident_summaries,
        oath_imported,
        oath_skipped,
        warnings,
    };
    self_check(
        target_image,
        &outcome.patched,
        &target,
        &baseline_resident,
        &baseline_oath_json,
        &outcome,
        source,
    )?;
    Ok(outcome)
}

/// 以 0600 原子写入 patched `.bin` 与可选 `.uf2`（拒绝符号链接/路径冲突）。
pub fn write_patched_outputs(
    outcome: &ImportOutcome,
    bin: &Path,
    uf2_path: Option<&Path>,
) -> Result<()> {
    if let Some(uf2_path) = uf2_path {
        if uf2_path == bin {
            return Err(BackupError::Format(
                "uf2 与 bin 输出不能指向同一文件".into(),
            ));
        }
    }
    let bin_parent = bin
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut bin_tmp = SecureTempFile::create_in(bin_parent, ".picokey-cred-import-")?;
    bin_tmp.write_all(&outcome.patched)?;

    let uf2_tmp = if let Some(uf2_path) = uf2_path {
        let encoded = outcome.patched_uf2()?;
        let parent = uf2_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = SecureTempFile::create_in(parent, ".picokey-cred-import-")?;
        file.write_all(&encoded)?;
        Some((file, uf2_path.to_path_buf()))
    } else {
        None
    };

    bin_tmp.commit(bin)?;
    if let Some((file, path)) = uf2_tmp {
        file.commit(&path)?;
    }
    Ok(())
}
