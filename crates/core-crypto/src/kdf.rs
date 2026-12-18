//! KDF / PIN / keydev / OATH / credential 派生原语。
//!
//! 与 Pico FIDO v8.2 / Pico Keys SDK 行为对齐。所有比较使用常量时间；
//! 中间密钥使用 `Zeroizing` 清零。错误不包含 PIN/密钥/密文。

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes256;
use aes_gcm::{aead::Aead, aead::Payload, Aes256Gcm, Key, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, CryptoResult};
use crate::secret::{constant_time_eq, PinInfo};
use crate::{
    AES_BLOCK_LEN, DEVICE_ROOT_INFO, EF_PIN_NEW_LEN, EF_PIN_OLD_LEN, ENCRYPTION_KEY_INFO,
    GCM_NONCE_LEN, GCM_TAG_LEN, HKDF_SALT_NO_OTP, HMAC_SECRET_INFO, KEY_DEV_CBC, KEY_DEV_GCM_V1,
    KEY_DEV_GCM_V2, KEY_DEV_RAW_LEN, LARGE_BLOB_INFO, OATH_KEYS_INFO, PIN_ENC2_INFO, PIN_ENC_INFO,
    PIN_RETRY_COUNT_MASK, PIN_RETRY_POWER_CYCLE, PIN_TOKEN_INFO, PIN_VERIFY_INFO, RESIDENT_INFO,
    SHA256_LEN, SLIP22_INFO,
};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

const OATH_SECURE_MAGIC: &[u8] = b"OATH";
const OATH_SECURE_VERSION: u8 = 0x01;
const OATH_SECURE_OVERHEAD: usize = 4 + 1 + GCM_NONCE_LEN + GCM_TAG_LEN; // 33

fn hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out: &mut [u8]) -> CryptoResult<()> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out)
        .map_err(|_| CryptoError::Length("HKDF 输出长度无效"))
}

fn hkdf_sha256_32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> CryptoResult<[u8; 32]> {
    let mut out = [0u8; 32];
    hkdf_sha256(ikm, salt, info, &mut out)?;
    Ok(out)
}

/// SHA-256 摘要（公开工具，供 core-flash 复用）。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> CryptoResult<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| CryptoError::Length("HMAC-SHA256 key 长度无效"))?;
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> CryptoResult<[u8; 64]> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key)
        .map_err(|_| CryptoError::Length("HMAC-SHA512 key 长度无效"))?;
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    Ok(arr)
}

fn require_len(data: &[u8], expected: usize, name: &'static str) -> CryptoResult<()> {
    if data.len() != expected {
        return Err(CryptoError::Length(name));
    }
    Ok(())
}

/// `derive_kbase`：RP2040 无 OTP，HKDF(salt="NO-OTP", ikm=SHA256(uid), info="DEVICE/ROOT\0")。
pub fn derive_kbase(serial_hash: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    let out = hkdf_sha256_32(serial_hash, Some(HKDF_SALT_NO_OTP), DEVICE_ROOT_INFO)?;
    Ok(Zeroizing::new(out))
}

/// CTAP pinHash 的 16 字节前缀：SHA256(UTF-8(pin))[:16]。
pub fn pin_digest16(pin: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(pin);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// HMAC-SHA256(key=kbase, msg=pin16)。
pub fn derive_kver(pin16: &[u8; 16], kbase: &[u8; 32]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(hmac_sha256(kbase, pin16)?))
}

/// HKDF(salt=serial_hash, ikm=HMAC(kbase,pin16), info="PIN/VERIFY", len=32)。
pub fn pin_derive_verifier(pin16: &[u8; 16], serial_hash: &[u8]) -> CryptoResult<[u8; 32]> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    let kbase = derive_kbase(serial_hash)?;
    let kver = derive_kver(pin16, &kbase)?;
    hkdf_sha256_32(&*kver, Some(serial_hash), PIN_VERIFY_INFO)
}

/// HKDF(salt=serial_hash, ikm=HMAC(kbase,pin16), info="PIN/TOKEN", len=32)。
pub fn pin_derive_session(
    pin16: &[u8; 16],
    serial_hash: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    let kbase = derive_kbase(serial_hash)?;
    let kver = derive_kver(pin16, &kbase)?;
    let out = hkdf_sha256_32(&*kver, Some(serial_hash), PIN_TOKEN_INFO)?;
    Ok(Zeroizing::new(out))
}

/// 计划别名。
pub fn derive_pin16_session(
    pin16: &[u8; 16],
    serial_hash: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    pin_derive_session(pin16, serial_hash)
}

/// 从原始 PIN 直接派生 session_pin（PIN/TOKEN）。
pub fn derive_session_pin(pin: &[u8], serial_hash: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    let pin16 = pin_digest16(pin);
    pin_derive_session(&pin16, serial_hash)
}

/// V1：HKDF(salt=serial_hash, ikm=pin_token, info="PIN/ENC", len=32)。
pub fn pin_derive_kenc(
    pin_token: &[u8; 32],
    serial_hash: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    let out = hkdf_sha256_32(pin_token, Some(serial_hash), PIN_ENC_INFO)?;
    Ok(Zeroizing::new(out))
}

/// V2：HKDF(salt=serial_hash, ikm=kbase || key, info="PIN/ENC2", len=32)。
pub fn pin_derive_kenc2(key: &[u8; 32], serial_hash: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    let kbase = derive_kbase(serial_hash)?;
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(&*kbase);
    ikm[32..].copy_from_slice(key);
    let out = hkdf_sha256_32(&ikm[..], Some(serial_hash), PIN_ENC2_INFO)?;
    Ok(Zeroizing::new(out))
}

fn hash_multi(data: &[u8], serial_uid: &[u8; 8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(serial_uid);
    let mut remaining: usize = 256;
    if data.is_empty() {
        return [0u8; 32];
    }
    while remaining > data.len() {
        hasher.update(data);
        remaining -= data.len();
    }
    if remaining > 0 {
        hasher.update(&data[..remaining]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 旧格式 EF_PIN 的 `double_hash_pin`（需要 8 字节设备 UID）。
pub fn double_hash_pin(pin16: &[u8; 16], serial_uid: &[u8; 8]) -> [u8; 32] {
    let mut o1 = hash_multi(pin16, serial_uid);
    for (i, b) in o1.iter_mut().enumerate() {
        *b ^= pin16[i % pin16.len()];
    }
    let out = hash_multi(&o1, serial_uid);
    // o1 为敏感中间值，使用 zeroize 清零而不是普通 fill(0)。
    o1.zeroize();
    out
}

/// 解析 EF_PIN payload（35 字节新格式或 34 字节旧格式）。
pub fn parse_pin_payload(payload: &[u8]) -> CryptoResult<PinInfo> {
    if payload.len() != EF_PIN_OLD_LEN && payload.len() != EF_PIN_NEW_LEN {
        return Err(CryptoError::UnsupportedPinFormat);
    }
    let flags = payload[0];
    let retries = flags & PIN_RETRY_COUNT_MASK;
    let power_cycle_locked = (flags & PIN_RETRY_POWER_CYCLE) != 0;
    let pin_length = payload[1];
    if payload.len() == EF_PIN_OLD_LEN {
        return Ok(PinInfo {
            retries,
            power_cycle_locked,
            pin_length,
            legacy: true,
            format_version: 0,
        });
    }
    let format_version = payload[2];
    if format_version != 1 {
        return Err(CryptoError::UnsupportedPinFormat);
    }
    Ok(PinInfo {
        retries,
        power_cycle_locked,
        pin_length,
        legacy: false,
        format_version,
    })
}

/// 用 16 字节 PIN digest 校验 EF_PIN payload。
pub fn verify_pin16(
    pin16: &[u8; 16],
    ef_pin_payload: &[u8],
    serial_hash: &[u8],
    serial_uid: Option<&[u8; 8]>,
) -> CryptoResult<PinInfo> {
    let info = parse_pin_payload(ef_pin_payload)?;
    let (expected, stored): ([u8; 32], &[u8]) = if info.legacy {
        let uid = serial_uid.ok_or(CryptoError::UnsupportedPinFormat)?;
        (double_hash_pin(pin16, uid), &ef_pin_payload[2..34])
    } else {
        (
            pin_derive_verifier(pin16, serial_hash)?,
            &ef_pin_payload[3..35],
        )
    };
    if !constant_time_eq(&expected, stored) {
        return Err(CryptoError::InvalidPin);
    }
    Ok(info)
}

/// 校验 PIN（UTF-8 字节）；仅做常量时间比较。
pub fn verify_pin(
    ef_pin_payload: &[u8],
    pin: &[u8],
    serial_hash: &[u8],
    serial_uid: Option<&[u8; 8]>,
) -> CryptoResult<PinInfo> {
    let pin16 = pin_digest16(pin);
    verify_pin16(&pin16, ef_pin_payload, serial_hash, serial_uid)
}

fn gcm_kenc(key: &[u8; 32], version: u8, serial_hash: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    match version {
        1 => pin_derive_kenc(key, serial_hash),
        2 => pin_derive_kenc2(key, serial_hash),
        _ => Err(CryptoError::UnsupportedVersion),
    }
}

/// AES-256-GCM 解密，输入 `nonce(12) | ciphertext | tag(16)`，AAD=serial_hash。
pub fn decrypt_with_aad(
    key: &[u8; 32],
    blob: &[u8],
    version: u8,
    serial_hash: &[u8],
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    if blob.len() < GCM_NONCE_LEN + GCM_TAG_LEN {
        return Err(CryptoError::Length("密文长度不足"));
    }
    let kenc = gcm_kenc(key, version, serial_hash)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*kenc));
    let nonce = Nonce::from_slice(&blob[..GCM_NONCE_LEN]);
    let sealed = &blob[GCM_NONCE_LEN..];
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: sealed,
                aad: serial_hash,
            },
        )
        .map_err(|_| CryptoError::Integrity("AES-GCM 解密/校验失败".into()))?;
    Ok(Zeroizing::new(plain))
}

fn aes256_cbc_decrypt_nopad(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> CryptoResult<Vec<u8>> {
    if !data.len().is_multiple_of(AES_BLOCK_LEN) {
        return Err(CryptoError::Length("AES-CBC 数据长度无效"));
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut out = data.to_vec();
    let mut prev = *iv;
    for chunk in out.chunks_mut(AES_BLOCK_LEN) {
        let mut block = GenericArray::clone_from_slice(chunk);
        let cipher_copy = block;
        cipher.decrypt_block(&mut block);
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(cipher_copy.as_slice());
    }
    Ok(out)
}

/// 解密 EF_KEY_DEV payload，返回 32 字节 keydev。
pub fn derive_keydev(
    ef_keydev_payload: &[u8],
    session_pin: Option<&[u8; 32]>,
    serial_hash: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    if ef_keydev_payload.len() == KEY_DEV_RAW_LEN {
        let mut out = [0u8; 32];
        out.copy_from_slice(ef_keydev_payload);
        return Ok(Zeroizing::new(out));
    }
    if ef_keydev_payload.len() != 33 && ef_keydev_payload.len() != 61 {
        return Err(CryptoError::Length("设备密钥长度不受支持"));
    }
    let fmt = ef_keydev_payload[0];
    let body: Zeroizing<Vec<u8>> = match fmt {
        KEY_DEV_CBC => {
            if ef_keydev_payload.len() != 33 {
                return Err(CryptoError::Format("设备密钥格式与长度不匹配".into()));
            }
            Zeroizing::new(ef_keydev_payload[1..33].to_vec())
        }
        KEY_DEV_GCM_V1 | KEY_DEV_GCM_V2 => {
            if ef_keydev_payload.len() != 61 {
                return Err(CryptoError::Format("设备密钥格式与长度不匹配".into()));
            }
            let sp = session_pin.ok_or(CryptoError::InvalidPin)?;
            let version = if fmt == KEY_DEV_GCM_V2 { 2 } else { 1 };
            match decrypt_with_aad(sp, &ef_keydev_payload[1..61], version, serial_hash) {
                Ok(v) => v,
                Err(CryptoError::Integrity(_)) => return Err(CryptoError::InvalidPin),
                Err(e) => return Err(e),
            }
        }
        _ => return Err(CryptoError::Format("设备密钥格式不受支持".into())),
    };
    if body.len() != 32 {
        return Err(CryptoError::Length("设备密钥明文长度无效"));
    }
    let kbase = derive_kbase(serial_hash)?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&serial_hash[..16]);
    let plain = Zeroizing::new(aes256_cbc_decrypt_nopad(&kbase, &iv, &body)?);
    let mut out = [0u8; 32];
    out.copy_from_slice(&plain);
    Ok(Zeroizing::new(out))
}

/// HKDF(salt=serial_hash, ikm=kbase, info="OATH/KEYS", len=32)。
pub fn derive_oath_key(serial_hash: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    require_len(serial_hash, SHA256_LEN, "serial_hash 必须为 32 字节")?;
    let kbase = derive_kbase(serial_hash)?;
    let out = hkdf_sha256_32(&*kbase, Some(serial_hash), OATH_KEYS_INFO)?;
    Ok(Zeroizing::new(out))
}

pub fn is_secure_oath_key(blob: &[u8]) -> bool {
    blob.len() > OATH_SECURE_OVERHEAD
        && blob.starts_with(OATH_SECURE_MAGIC)
        && blob[OATH_SECURE_MAGIC.len()] == OATH_SECURE_VERSION
}

/// 解密 OATH key：secure 格式用 V2 GCM（AAD=serial_hash），否则原样返回。
pub fn decrypt_oath_key(blob: &[u8], serial_hash: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
    if !is_secure_oath_key(blob) {
        return Ok(Zeroizing::new(blob.to_vec()));
    }
    let key = derive_oath_key(serial_hash)?;
    let sealed = &blob[OATH_SECURE_MAGIC.len() + 1..];
    let plain = decrypt_with_aad(&key, sealed, 2, serial_hash)
        .map_err(|_| CryptoError::Integrity("OATH 密钥解密失败或数据损坏".into()))?;
    Ok(plain)
}

/// ChaCha20-Poly1305 envelope key：HMAC-SHA256 链 keydev -> "SLIP-0022" -> proto_prefix(4B) -> "Encryption key"。
pub fn credential_chacha_key(
    keydev: &[u8; 32],
    proto_prefix: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    if proto_prefix.len() < 4 {
        return Err(CryptoError::Length("proto_prefix 长度不足"));
    }
    let k = Zeroizing::new(hmac_sha256(keydev, SLIP22_INFO)?);
    let k = Zeroizing::new(hmac_sha256(&*k, &proto_prefix[..4])?);
    let k = hmac_sha256(&*k, ENCRYPTION_KEY_INFO)?;
    Ok(Zeroizing::new(k))
}

/// largeBlobKey：HMAC-SHA256 链 keydev -> "SLIP-0022" -> seed[:4] -> "largeBlobKey" -> seed。
pub fn derive_large_blob_key(
    key_seed: &[u8],
    keydev: &[u8; 32],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    if key_seed.len() < 4 {
        return Err(CryptoError::Length("key_seed 长度不足"));
    }
    let k = Zeroizing::new(hmac_sha256(keydev, SLIP22_INFO)?);
    let k = Zeroizing::new(hmac_sha256(&*k, &key_seed[..4])?);
    let k = Zeroizing::new(hmac_sha256(&*k, LARGE_BLOB_INFO)?);
    let k = hmac_sha256(&*k, key_seed)?;
    Ok(Zeroizing::new(k))
}

/// hmac-secret 密钥材料（64 字节）：HMAC-SHA512 链，key 取上一输出前 32 字节。
pub fn derive_hmac_secret_key(
    key_seed: &[u8],
    keydev: &[u8; 32],
) -> CryptoResult<Zeroizing<[u8; 64]>> {
    if key_seed.len() < 4 {
        return Err(CryptoError::Length("key_seed 长度不足"));
    }
    let k = Zeroizing::new(hmac_sha512(keydev, SLIP22_INFO)?);
    let k = Zeroizing::new(hmac_sha512(&k[..32], &key_seed[..4])?);
    let k = Zeroizing::new(hmac_sha512(&k[..32], HMAC_SECRET_INFO)?);
    let k = hmac_sha512(&k[..32], key_seed)?;
    Ok(Zeroizing::new(k))
}

// ---------------------------------------------------------------------------
// Credential envelope / resident id（对齐 flash_crypto.py）
// ---------------------------------------------------------------------------

/// envelope 协议前缀长度。
pub const CRED_PROTO_LEN: usize = 4;
/// envelope IV 长度。
pub const CRED_IV_LEN: usize = 12;
/// envelope AEAD tag 长度。
pub const CRED_TAG_LEN: usize = 16;
/// 2.2/2.5 envelope 末尾 silent tag 长度。
pub const CRED_SILENT_TAG_LEN: usize = 16;
/// resident id 总长度。
pub const CRED_RESIDENT_LEN: usize = 42;
/// resident id 头长度（协议前缀 + 6 字节）。
pub const CRED_RESIDENT_HEADER_LEN: usize = CRED_PROTO_LEN + 6;

pub const CRED_PROTO_21: [u8; CRED_PROTO_LEN] = [0xF1, 0xD0, 0x02, 0x01];
pub const CRED_PROTO_22: [u8; CRED_PROTO_LEN] = [0xF1, 0xD0, 0x02, 0x02];
pub const CRED_PROTO_25: [u8; CRED_PROTO_LEN] = [0xF1, 0xD0, 0x02, 0x05];
pub const CRED_PROTO_26: [u8; CRED_PROTO_LEN] = [0xF1, 0xD0, 0x02, 0x06];

/// 解密后的 CTAP credential envelope。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedCredentialEnvelope {
    /// envelope 前 4 字节协议标识。
    pub proto_prefix: [u8; CRED_PROTO_LEN],
    /// 协议版本（2.1 -> 1，2.2 -> 2，2.5 -> 5）。
    pub proto_version: u8,
    /// 是否包含末尾 silent tag（2.2/2.5）。
    pub has_silent_tag: bool,
    /// silent tag（若存在）。
    pub silent_tag: Option<[u8; CRED_SILENT_TAG_LEN]>,
    /// 解密后的 CBOR map 字节（由上层解码）。
    pub plaintext: Vec<u8>,
}

/// `credential_derive_resident`：生成 42 字节 resident id。
///
/// 忠实复现参考实现：初始 `HMAC-SHA256(key=32*0x00, msg=uid)` 写入前 32 字节，
/// 偏移 4 写入 `2.6` 协议标识与 2 个零字节；偏移 10..42 作为链式 HMAC 的初始
/// key（即 H0[10:32] || 10 个零字节），依次做
/// `"SLIP-0022" -> envelope[:4] -> "resident" -> envelope`。
pub fn derive_resident_id(
    cred_envelope: &[u8],
    pico_serial_id: &[u8; 8],
) -> CryptoResult<[u8; CRED_RESIDENT_LEN]> {
    if cred_envelope.len() < CRED_PROTO_LEN {
        return Err(CryptoError::Length("cred_envelope 长度不足"));
    }
    let h0 = Zeroizing::new(hmac_sha256(&[0u8; 32], pico_serial_id)?);
    let mut out = [0u8; CRED_RESIDENT_LEN];
    out[..32].copy_from_slice(&*h0);
    out[4..8].copy_from_slice(&CRED_PROTO_26);
    out[8] = 0;
    out[9] = 0;
    let mut cred = Zeroizing::new([0u8; 32]);
    cred[..22].copy_from_slice(&h0[10..32]);
    for msg in [SLIP22_INFO, &cred_envelope[..CRED_PROTO_LEN], RESIDENT_INFO] {
        let next = hmac_sha256(&*cred, msg)?;
        cred.copy_from_slice(&next);
    }
    let next = hmac_sha256(&*cred, cred_envelope)?;
    cred.copy_from_slice(&next);
    out[CRED_RESIDENT_HEADER_LEN..].copy_from_slice(&*cred);
    Ok(out)
}

/// 解密 CTAP credential envelope（ChaCha20-Poly1305，AAD=rp_id_hash）。
///
/// 协议标识处理与参考实现一致：
/// - 2.1：`tag` 位于末尾，无 silent tag；
/// - 2.2 / 2.5：`tag` 在末尾 16 字节 silent tag 之前。
pub fn decrypt_credential_envelope(
    blob: &[u8],
    keydev: &[u8; 32],
    rp_id_hash: &[u8],
) -> CryptoResult<DecryptedCredentialEnvelope> {
    require_len(rp_id_hash, SHA256_LEN, "rp_id_hash 必须为 32 字节")?;
    if blob.len() < CRED_PROTO_LEN + CRED_IV_LEN + CRED_TAG_LEN {
        return Err(CryptoError::Length("凭据 envelope 长度不足"));
    }
    let mut proto_prefix = [0u8; CRED_PROTO_LEN];
    proto_prefix.copy_from_slice(&blob[..CRED_PROTO_LEN]);
    let (proto_version, has_silent_tag) = match proto_prefix {
        CRED_PROTO_21 => (1, false),
        CRED_PROTO_22 => (2, true),
        CRED_PROTO_25 => (5, true),
        _ => return Err(CryptoError::Format("不支持的凭据 envelope 协议标识".into())),
    };
    let header_len = CRED_PROTO_LEN
        + CRED_IV_LEN
        + CRED_TAG_LEN
        + if has_silent_tag {
            CRED_SILENT_TAG_LEN
        } else {
            0
        };
    if blob.len() < header_len {
        return Err(CryptoError::Length("凭据 envelope 长度不足"));
    }
    let iv = &blob[CRED_PROTO_LEN..CRED_PROTO_LEN + CRED_IV_LEN];
    let tag_offset = blob.len()
        - CRED_TAG_LEN
        - if has_silent_tag {
            CRED_SILENT_TAG_LEN
        } else {
            0
        };
    let ciphertext = &blob[CRED_PROTO_LEN + CRED_IV_LEN..tag_offset];
    let tag = &blob[tag_offset..tag_offset + CRED_TAG_LEN];
    let silent_tag = if has_silent_tag {
        let mut st = [0u8; CRED_SILENT_TAG_LEN];
        st.copy_from_slice(&blob[blob.len() - CRED_SILENT_TAG_LEN..]);
        Some(st)
    } else {
        None
    };

    let key = credential_chacha_key(keydev, &proto_prefix)?;
    let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&*key));
    let nonce = GenericArray::from_slice(iv);
    let mut sealed = Vec::with_capacity(ciphertext.len() + CRED_TAG_LEN);
    sealed.extend_from_slice(ciphertext);
    sealed.extend_from_slice(tag);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &sealed,
                aad: rp_id_hash,
            },
        )
        .map_err(|_| {
            CryptoError::Integrity("凭据 envelope 解密/校验失败（PIN 错误或数据损坏）".into())
        })?;
    Ok(DecryptedCredentialEnvelope {
        proto_prefix,
        proto_version,
        has_silent_tag,
        silent_tag,
        plaintext,
    })
}
