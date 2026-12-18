//! EF（Elementary File）读取：EF_PIN / EF_KEY_DEV。

use core_crypto::error::{CryptoError, CryptoResult};
use core_crypto::kdf;
use core_crypto::secret::PinInfo;

use crate::fs::FlashImage;

/// Pico FIDO 固件静态 FID：EF_PIN。
pub const EF_PIN_FID: u16 = 0x1080;
/// Pico FIDO 固件静态 FID：EF_KEY_DEV。
pub const EF_KEY_DEV_FID: u16 = 0xCC00;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfPin {
    pub fid: u16,
    pub payload: Vec<u8>,
    pub info: PinInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfKeyDev {
    pub fid: u16,
    pub payload: Vec<u8>,
    pub format: EfKeyDevFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfKeyDevFormat {
    Raw32,
    CbcV1,
    GcmV2,
    GcmV3,
}

impl EfKeyDevFormat {
    pub fn from_payload(payload: &[u8]) -> Option<Self> {
        match payload.len() {
            32 => Some(Self::Raw32),
            33 if payload.first().copied() == Some(0x01) => Some(Self::CbcV1),
            61 if payload.first().copied() == Some(0x02) => Some(Self::GcmV2),
            61 if payload.first().copied() == Some(0x03) => Some(Self::GcmV3),
            _ => None,
        }
    }
}

pub fn read_ef_pin(image: &FlashImage) -> CryptoResult<EfPin> {
    let payload = image
        .get_file(EF_PIN_FID)
        .ok_or_else(|| CryptoError::Format("缺少 EF_PIN".into()))?;
    let info = kdf::parse_pin_payload(payload)?;
    Ok(EfPin {
        fid: EF_PIN_FID,
        payload: payload.to_vec(),
        info,
    })
}

pub fn read_ef_key_dev(image: &FlashImage) -> CryptoResult<EfKeyDev> {
    let payload = image
        .get_file(EF_KEY_DEV_FID)
        .ok_or_else(|| CryptoError::Format("缺少 EF_KEY_DEV".into()))?;
    let format = EfKeyDevFormat::from_payload(payload)
        .ok_or_else(|| CryptoError::Format("EF_KEY_DEV 格式不支持".into()))?;
    Ok(EfKeyDev {
        fid: EF_KEY_DEV_FID,
        payload: payload.to_vec(),
        format,
    })
}
