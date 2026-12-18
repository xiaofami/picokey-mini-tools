//! `core-backup`：备份/恢复/刷固件与离线工具核心。
//!
//! 覆盖 T3 的四条主线：
//!
//! - [`picotool`]：`PicotoolRunner` trait（可注入 fake）、BOOTSEL 手动进入提示与
//!   自动检测等待、`picotool` dump/load 与刷固件命令拼装；**不调用 Python**。
//! - [`export`] / [`uf2`]：整片备份导出 `.bin` + `.uf2` + `.sha256`，UF2 由纯 Rust
//!   按 512 字节块生成；输出强制 0600、拒绝符号链接。
//! - [`extract`] / [`json_schema`]：离线只读解析（结构摘要无需 PIN；PIN 校验后提取
//!   resident/OATH 领域结构），并兼容 `picokey-flash-extract/1` /
//!   `picokey-flash-extract/structure/1` JSON。
//! - [`import`]：跨设备导入，在目标备份副本上追加 imported resident 与 OATH 容器，
//!   输出 `patched.bin` / 可选 `patched.uf2`。
//!
//! 另含离线 PIN 审计核心（[`audit`]）：仅在调用方提供的自有备份上枚举纯数字
//! PIN，`std::thread` 分块并行，不回写、不联网。
//!
//! 本 crate 不接触真实设备、真实备份或真实 PIN；所有测试使用合成 fixture。

pub mod export;
pub mod extract;
pub mod import;
pub mod json_schema;
pub mod picotool;
pub mod secure_io;
pub mod uf2;

/// 离线 PIN 审计核心。
///
/// 只对调用方提供的**自有备份**做纯数字 PIN 空间枚举：不写回镜像、不访问网络、
/// 不接触设备。使用 `std::thread` 按连续区间分块；SHA-256 由 `sha2` 实现，
/// 在支持的 CPU 上自动启用 SHA-NI。
pub mod audit {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use core_crypto::kdf;
    use core_crypto::secret::constant_time_eq;
    use core_flash::{ef, fs::FlashImage, phymarker};
    use hkdf::Hkdf;
    use sha2::Sha256;

    use crate::Result;

    /// 审计参数。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AuditOptions {
        /// 并行线程数（至少 1；默认机器可用并行度）。
        pub threads: usize,
        /// 枚举区间起点（含）。
        pub start: u64,
        /// 枚举区间终点（含）；`None` 表示整个 PIN 空间。
        pub end: Option<u64>,
    }

    impl Default for AuditOptions {
        fn default() -> Self {
            Self {
                threads: std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
                start: 0,
                end: None,
            }
        }
    }

    /// 审计结果。`found` 为补零到 PIN 长度的十进制字符串。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AuditResult {
        pub found: Option<String>,
        pub tried: u64,
        pub elapsed: Duration,
    }

    /// 审计错误（消息不含 PIN 或密钥）。
    #[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
    pub enum AuditError {
        #[error("phy marker 解析失败: {0}")]
        Marker(#[from] core_flash::phymarker::PhyMarkerError),
        #[error("phy marker CRC 校验失败，无法确定设备 UID")]
        MarkerCrc,
        #[error("Flash 镜像格式错误: {0}")]
        Flash(#[from] core_flash::fs::FlashFsError),
        #[error("EF_PIN 读取/解析失败: {0}")]
        Pin(#[from] core_crypto::error::CryptoError),
        #[error("PIN 长度无效: {0}")]
        InvalidPinLength(u8),
        #[error("线程数无效: {0}")]
        InvalidThreads(usize),
        #[error("审计范围无效: start={start} end={end}")]
        InvalidRange { start: u64, end: u64 },
        #[error("审计范围超出 {0} 位 PIN 空间")]
        RangeOutOfSpace(usize),
    }

    fn candidate_verifier(pin: &[u8], kbase: &[u8; 32], serial_hash: &[u8; 32]) -> [u8; 32] {
        let pin16 = kdf::pin_digest16(pin);
        let kver = kdf::derive_kver(&pin16, kbase).expect("HMAC 接受任意 32 字节 key");
        let hk = Hkdf::<Sha256>::new(Some(serial_hash), &*kver);
        let mut out = [0u8; 32];
        hk.expand(core_crypto::PIN_VERIFY_INFO, &mut out)
            .expect("32 字节 HKDF 输出固定有效");
        out
    }

    /// 在自有备份上审计 PIN；返回找到的候选或未找到。
    pub fn audit_pin(image: &[u8], options: &AuditOptions) -> Result<AuditResult> {
        audit_pin_with_progress(image, options, None)
    }

    /// 同 [`audit_pin`]，并可通过 `progress` 回调报告累计已尝试次数。
    ///
    /// 回调来自多个工作线程，必须线程安全；只在每 1024 次尝试时调用一次。
    pub fn audit_pin_with_progress(
        image: &[u8],
        options: &AuditOptions,
        progress: Option<&(dyn Fn(u64) + Sync)>,
    ) -> Result<AuditResult> {
        if options.threads == 0 {
            return Err(AuditError::InvalidThreads(0).into());
        }
        let marker = phymarker::parse_phymarker(image, core_flash::constants::FLASH_BASE)?;
        if !marker.crc_ok {
            return Err(AuditError::MarkerCrc.into());
        }
        let flash = FlashImage::parse(image)?;
        let ef_pin = ef::read_ef_pin(&flash)?;
        let info = kdf::parse_pin_payload(&ef_pin.payload)?;
        let pin_len = info.pin_length as usize;
        if pin_len == 0 || pin_len > 8 {
            return Err(AuditError::InvalidPinLength(info.pin_length).into());
        }
        let space = 10u64.pow(pin_len as u32);
        let end = options.end.unwrap_or(space - 1);
        if options.start > end {
            return Err(AuditError::InvalidRange {
                start: options.start,
                end,
            }
            .into());
        }
        if end >= space {
            return Err(AuditError::RangeOutOfSpace(pin_len).into());
        }

        let kbase = kdf::derive_kbase(&marker.serial_hash)?;
        let target: [u8; 32] = if info.legacy {
            let mut out = [0u8; 32];
            out.copy_from_slice(&ef_pin.payload[2..34]);
            out
        } else {
            let mut out = [0u8; 32];
            out.copy_from_slice(&ef_pin.payload[3..35]);
            out
        };
        let legacy = info.legacy;
        let uid = marker.uid;
        let serial_hash = marker.serial_hash;

        let total = end - options.start + 1;
        let threads = options.threads.min(total as usize).max(1);
        let chunk = total.div_ceil(threads as u64);
        let counter = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let started = Instant::now();
        let mut found: Option<u64> = None;
        let kbase_ref = &kbase;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(threads);
            for index in 0..threads as u64 {
                let lo = options.start + index * chunk;
                if lo > end {
                    break;
                }
                let hi = (lo + chunk - 1).min(end);
                let counter = Arc::clone(&counter);
                let stop = Arc::clone(&stop);
                handles.push(scope.spawn(move || -> Option<u64> {
                    let mut local = 0u64;
                    for candidate in lo..=hi {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        local += 1;
                        if local.is_multiple_of(1024) {
                            let done = counter.fetch_add(1024, Ordering::Relaxed) + 1024;
                            if let Some(cb) = progress {
                                cb(done);
                            }
                        }
                        let text = format!("{candidate:0width$}", width = pin_len);
                        let matched = if legacy {
                            let digest =
                                kdf::double_hash_pin(&kdf::pin_digest16(text.as_bytes()), &uid);
                            constant_time_eq(&digest, &target)
                        } else {
                            let verifier =
                                candidate_verifier(text.as_bytes(), kbase_ref, &serial_hash);
                            constant_time_eq(&verifier, &target)
                        };
                        if matched {
                            stop.store(true, Ordering::Relaxed);
                            return Some(candidate);
                        }
                    }
                    let remainder = local % 1024;
                    if remainder > 0 {
                        counter.fetch_add(remainder, Ordering::Relaxed);
                    }
                    None
                }));
            }
            for handle in handles {
                if let Ok(Some(candidate)) = handle.join() {
                    found = Some(found.map_or(candidate, |current| current.min(candidate)));
                }
            }
        });

        Ok(AuditResult {
            found: found.map(|n| format!("{n:0width$}", width = pin_len)),
            tried: counter.load(Ordering::Relaxed).min(total),
            elapsed: started.elapsed(),
        })
    }
}

use thiserror::Error;

/// 本 crate 的统一结果类型。
pub type Result<T> = std::result::Result<T, BackupError>;

/// 跨模块错误。所有错误文本只包含结构/字段信息，绝不包含 PIN、secret、
/// 私钥或 keydev。
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("Flash 文件系统错误: {0}")]
    Flash(#[from] core_flash::fs::FlashFsError),
    #[error("phy marker 解析失败: {0}")]
    PhyMarker(#[from] core_flash::phymarker::PhyMarkerError),
    #[error("密码学错误: {0}")]
    Crypto(#[from] core_crypto::error::CryptoError),
    #[error("容器错误: {0}")]
    Container(#[from] core_crypto::error::ContainerError),
    #[error("JSON 错误: {0}")]
    Json(#[from] serde_json::Error),
    #[error("UF2 错误: {0}")]
    Uf2(#[from] uf2::Uf2Error),
    #[error("picotool 错误: {0}")]
    Picotool(#[from] picotool::PicotoolError),
    #[error("安全 IO 错误: {0}")]
    SecureIo(#[from] secure_io::SecureIoError),
    #[error("PIN 审计错误: {0}")]
    Audit(#[from] audit::AuditError),
    #[error("PIN 验证失败（PIN 错误）")]
    InvalidPin,
    #[error("未发现可导出的凭据（没有 resident passkey，也没有 OATH 账户）")]
    NoCredentials,
    #[error("OATH access code 缺失或校验失败")]
    OathAccess,
    #[error("空间不足: {0}")]
    NoSpace(String),
    #[error("格式错误: {0}")]
    Format(String),
    #[error("完整性错误: {0}")]
    Integrity(String),
    #[error("不支持的输入: {0}")]
    Unsupported(String),
}

// ---------------------------------------------------------------------------
// Base32（RFC 4648，无 padding 输出；用于 OATH secret 的 JSON 兼容字段）
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 标准 Base32 编码（大写、无 `=` padding），与 Python
/// `base64.b32encode(secret).rstrip("=")` 一致。
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            let index = ((buffer >> (bits - 5)) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[index] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[index] as char);
    }
    out
}

/// 标准 Base32 解码：大小写不敏感，忽略空白与末尾 `=` padding。
///
/// 非法字符返回 `None`；不检查 padding 的规范性（与 Python 的宽松读取一致）。
pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in text.chars() {
        if ch == '=' {
            break;
        }
        if ch.is_ascii_whitespace() {
            continue;
        }
        let value = match ch.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u8 - b'A',
            c @ '2'..='7' => c as u8 - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            out.push(((buffer >> (bits - 8)) & 0xFF) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip_and_reference_values() {
        // RFC 4648 测试向量。
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");

        for raw in [
            b"".to_vec(),
            b"f".to_vec(),
            b"foobar".to_vec(),
            vec![0u8; 20],
            (0..=255u8).collect::<Vec<_>>(),
        ] {
            let encoded = base32_encode(&raw);
            assert_eq!(base32_decode(&encoded).unwrap(), raw);
            // 小写与 padding 也应可读。
            let padded = format!("{encoded}========");
            assert_eq!(base32_decode(&padded.to_lowercase()).unwrap(), raw);
        }
        assert!(base32_decode("MZXW1").is_none());
    }
}
