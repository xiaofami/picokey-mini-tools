//! `core-crypto`：常量、KDF、加密原语、敏感类型与清零。
//!
//! 提供与 Pico FIDO / Pico Keys 固件一致的派生与容器原语。
//! 本 crate 不接触真实设备、真实 PIN、GUI 或 Python。

pub mod container;
pub mod error;
pub mod kdf;
pub mod perf;
pub mod secret;

// ---------------------------------------------------------------------------
// HKDF info 与 salt（与固件字面量逐字节一致）
// ---------------------------------------------------------------------------

/// 派生 kbase 的 HKDF info：`DEVICE/ROOT\x00`，**12 字节且以 NUL 结尾**。
///
/// 固件调用 `mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)`，长度 12 已包含字面量
/// 结尾 NUL。切勿截断成 11 字节无 NUL 的形式，否则派生结果会与设备不一致。
pub const DEVICE_ROOT_INFO: &[u8; 12] = b"DEVICE/ROOT\x00";

/// 无 OTP 的 RP2040 使用的 HKDF salt。
pub const HKDF_SALT_NO_OTP: &[u8] = b"NO-OTP";

/// PIN verifier / token / 加解密的 HKDF info。
pub const PIN_VERIFY_INFO: &[u8] = b"PIN/VERIFY";
pub const PIN_TOKEN_INFO: &[u8] = b"PIN/TOKEN";
pub const PIN_ENC_INFO: &[u8] = b"PIN/ENC";
pub const PIN_ENC2_INFO: &[u8] = b"PIN/ENC2";

/// OATH 密钥派生 info。
pub const OATH_KEYS_INFO: &[u8] = b"OATH/KEYS";

/// 凭据 / 密钥派生的 HMAC 链 info（字符长度，不含 NUL）。
pub const SLIP22_INFO: &[u8] = b"SLIP-0022";
pub const ENCRYPTION_KEY_INFO: &[u8] = b"Encryption key";
pub const LARGE_BLOB_INFO: &[u8] = b"largeBlobKey";
pub const HMAC_SECRET_INFO: &[u8] = b"hmac-secret";
pub const RESIDENT_INFO: &[u8] = b"resident";

// ---------------------------------------------------------------------------
// EF_PIN / EF_KEY_DEV / 容器
// ---------------------------------------------------------------------------

/// `EF_PIN` 新格式 payload 长度（字节）。
pub const EF_PIN_NEW_LEN: usize = 35;
/// `EF_PIN` 旧格式 payload 长度（字节）。
pub const EF_PIN_OLD_LEN: usize = 34;
/// PIN 重试次数掩码。
pub const PIN_RETRY_COUNT_MASK: u8 = 0x7F;
/// PIN 重试状态中的 power-cycle 标志。
pub const PIN_RETRY_POWER_CYCLE: u8 = 0x80;

/// `EF_KEY_DEV` 格式：0x01 = AES-CBC。
pub const KEY_DEV_CBC: u8 = 0x01;
/// `EF_KEY_DEV` 格式：0x02 = AES-GCM V1。
pub const KEY_DEV_GCM_V1: u8 = 0x02;
/// `EF_KEY_DEV` 格式：0x03 = AES-GCM V2。
pub const KEY_DEV_GCM_V2: u8 = 0x03;
/// `EF_KEY_DEV` 裸 keydev 长度（字节）。
pub const KEY_DEV_RAW_LEN: usize = 32;

/// CTAP SHA256 digest 长度。
pub const SHA256_LEN: usize = 32;
/// AES-GCM nonce 长度。
pub const GCM_NONCE_LEN: usize = 12;
/// AES-GCM tag 长度。
pub const GCM_TAG_LEN: usize = 16;
/// AES block / CBC IV 长度。
pub const AES_BLOCK_LEN: usize = 16;

/// 容器标签实际写入长度：`sizeof(label) - 1`，即不含 C 字符串结尾 NUL。
pub const fn container_label_len(label: &[u8]) -> usize {
    label.len().saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_root_info_is_twelve_bytes_with_trailing_nul() {
        assert_eq!(DEVICE_ROOT_INFO.len(), 12);
        assert_eq!(DEVICE_ROOT_INFO[11], 0);
        assert_eq!(&DEVICE_ROOT_INFO[..3], b"DEV");
        let without_nul = &DEVICE_ROOT_INFO[..11];
        assert_eq!(without_nul.len(), 11);
        assert_ne!(without_nul, DEVICE_ROOT_INFO.as_slice());
        assert_eq!(*without_nul.last().expect("11 字节前缀非空"), b'T');
    }

    #[test]
    fn hkdf_constants_match_firmware_literals() {
        assert_eq!(HKDF_SALT_NO_OTP, b"NO-OTP");
        assert_eq!(PIN_VERIFY_INFO, b"PIN/VERIFY");
        assert_eq!(PIN_TOKEN_INFO, b"PIN/TOKEN");
        assert_eq!(PIN_ENC_INFO, b"PIN/ENC");
        assert_eq!(PIN_ENC2_INFO, b"PIN/ENC2");
        assert_eq!(OATH_KEYS_INFO, b"OATH/KEYS");
        assert_eq!(SLIP22_INFO, b"SLIP-0022");
        assert_eq!(ENCRYPTION_KEY_INFO, b"Encryption key");
        assert_eq!(LARGE_BLOB_INFO, b"largeBlobKey");
        assert_eq!(HMAC_SECRET_INFO, b"hmac-secret");
        assert_eq!(RESIDENT_INFO, b"resident");
    }

    #[test]
    fn ef_pin_and_keydev_constants() {
        assert_eq!(EF_PIN_NEW_LEN, 35);
        assert_eq!(EF_PIN_OLD_LEN, 34);
        assert_eq!(PIN_RETRY_COUNT_MASK, 0x7F);
        assert_eq!(PIN_RETRY_POWER_CYCLE, 0x80);
        assert_eq!(KEY_DEV_CBC, 0x01);
        assert_eq!(KEY_DEV_GCM_V1, 0x02);
        assert_eq!(KEY_DEV_GCM_V2, 0x03);
        assert_eq!(KEY_DEV_RAW_LEN, 32);
    }

    #[test]
    fn container_label_len_drops_trailing_nul() {
        assert_eq!(container_label_len(b"PKOC\x00"), 4);
        assert_eq!(container_label_len(b"PKOR\x00"), 4);
    }
}
