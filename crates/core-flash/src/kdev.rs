//! EF_KEY_DEV 解析与 keydev 派生。

use core_crypto::error::CryptoResult;
use core_crypto::kdf;
use zeroize::Zeroizing;

use crate::ef::read_ef_key_dev;
use crate::fs::FlashImage;

/// 从镜像中的 EF_KEY_DEV + PIN/session 派生 32 字节 keydev。
///
/// - raw32：无需 PIN
/// - 0x01 CBC：使用 kbase（不需要 session pin，但需要 serial_hash）
/// - 0x02/0x03 GCM：需要 session_pin（PIN/TOKEN 派生值）
pub fn derive_keydev_from_image(
    image: &FlashImage,
    session_pin: Option<&[u8; 32]>,
    serial_hash: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    let ef = read_ef_key_dev(image)?;
    kdf::derive_keydev(&ef.payload, session_pin, serial_hash)
}

/// 便捷：用原始 PIN 校验 EF_PIN 并派生 keydev。
pub fn unlock_keydev_with_pin(
    image: &FlashImage,
    pin: &[u8],
    serial_hash: &[u8],
    serial_uid: Option<&[u8; 8]>,
) -> CryptoResult<(Zeroizing<[u8; 32]>, core_crypto::secret::PinInfo)> {
    let ef_pin = crate::ef::read_ef_pin(image)?;
    let pin_info = kdf::verify_pin(&ef_pin.payload, pin, serial_hash, serial_uid)?;
    let session = kdf::derive_session_pin(pin, serial_hash)?;
    let keydev = derive_keydev_from_image(image, Some(&session), serial_hash)?;
    Ok((keydev, pin_info))
}
