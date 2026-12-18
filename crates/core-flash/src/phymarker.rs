//! phy marker 解析（`PICOKEYS`，位于 0x10100000 / offset 0x100000）。

use core_crypto::kdf;

use crate::constants::{
    FLASH_BASE, PHY_MARKER_MAGIC, PHY_MARKER_OFFSET, PHY_MARKER_PREFIX_SIZE, PHY_MARKER_SIZE,
};

const PHY_MARKER_MAGIC_BYTES: [u8; 8] = PHY_MARKER_MAGIC.to_le_bytes();
const PHY_MARKER_LITERAL_BYTES: &[u8; 8] = b"PICOKEYS";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhyMarker {
    pub uid: [u8; 8],
    pub serial_hash: [u8; 32],
    pub version: u16,
    pub flags: u16,
    pub crc_ok: bool,
    pub addr: u32,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum PhyMarkerError {
    #[error("Flash 镜像为空")]
    Empty,
    #[error("未找到 PICOKEYS phy marker")]
    NotFound,
    #[error("镜像中发现 {0} 个有效 PICOKEYS phy marker，无法唯一确定")]
    AmbiguousValid(usize),
    #[error("镜像中发现 {0} 个无法校验的 PICOKEYS phy marker")]
    AmbiguousInvalid(usize),
}

fn parse_u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}
fn parse_u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
fn parse_u64_le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

fn parse_marker_at(data: &[u8], base: u32, offset: usize) -> Option<PhyMarker> {
    if offset + PHY_MARKER_SIZE > data.len() {
        return None;
    }
    let raw = &data[offset..offset + PHY_MARKER_SIZE];
    let magic_bytes = &raw[..8];
    if magic_bytes != PHY_MARKER_MAGIC_BYTES && magic_bytes != PHY_MARKER_LITERAL_BYTES {
        return None;
    }
    let magic = parse_u64_le(raw, 0);
    if magic_bytes == PHY_MARKER_LITERAL_BYTES {
        let be = u64::from_be_bytes(magic_bytes.try_into().ok()?);
        if be != PHY_MARKER_MAGIC {
            return None;
        }
    } else if magic != PHY_MARKER_MAGIC {
        return None;
    }
    let version = parse_u16_le(raw, 8);
    let flags = parse_u16_le(raw, 10);
    let mut uid = [0u8; 8];
    uid.copy_from_slice(&raw[12..20]);
    let stored_crc = parse_u32_le(raw, 20);
    let calc_crc = crc32fast::hash(&raw[..PHY_MARKER_PREFIX_SIZE]);
    let serial_hash = kdf::sha256(&uid);
    Some(PhyMarker {
        uid,
        serial_hash,
        version,
        flags,
        crc_ok: stored_crc == calc_crc,
        addr: base + offset as u32,
    })
}

fn find_marker_offsets(data: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    for pattern in [
        PHY_MARKER_MAGIC_BYTES.as_slice(),
        PHY_MARKER_LITERAL_BYTES.as_slice(),
    ] {
        let mut start = 0usize;
        while start + pattern.len() <= data.len() {
            if let Some(pos) = data[start..]
                .windows(pattern.len())
                .position(|w| w == pattern)
            {
                let off = start + pos;
                if !offsets.contains(&off) {
                    offsets.push(off);
                }
                start = off + 1;
            } else {
                break;
            }
        }
    }
    offsets.sort_unstable();
    offsets
}

/// 解析 phy marker。
///
/// 优先读取 `0x10100000`（offset 0x100000）；缺失/损坏时在镜像内搜索 magic。
/// 若优先位置结构存在但 CRC 失败且无其他有效候选，返回 `crc_ok=false` 的 marker。
pub fn parse_phymarker(data: &[u8], base: u32) -> Result<PhyMarker, PhyMarkerError> {
    if data.is_empty() {
        return Err(PhyMarkerError::Empty);
    }
    let preferred_offset = PHY_MARKER_ADDR_U32.checked_sub(base).map(|v| v as usize);
    let mut preferred: Option<PhyMarker> = None;
    if let Some(preferred_offset) = preferred_offset {
        if preferred_offset + PHY_MARKER_SIZE <= data.len() {
            preferred = parse_marker_at(data, base, preferred_offset);
            if let Some(ref m) = preferred {
                if m.crc_ok {
                    return Ok(m.clone());
                }
            }
        }
    }

    let mut valid = Vec::new();
    let mut parsed = Vec::new();
    for off in find_marker_offsets(data) {
        if let Some(marker) = parse_marker_at(data, base, off) {
            if marker.crc_ok {
                valid.push(marker.clone());
            }
            parsed.push(marker);
        }
    }
    if valid.len() == 1 {
        return Ok(valid.remove(0));
    }
    if valid.len() > 1 {
        return Err(PhyMarkerError::AmbiguousValid(valid.len()));
    }
    if let Some(p) = preferred {
        return Ok(p);
    }
    match parsed.len() {
        0 => Err(PhyMarkerError::NotFound),
        1 => Ok(parsed.remove(0)),
        n => Err(PhyMarkerError::AmbiguousInvalid(n)),
    }
}

const PHY_MARKER_ADDR_U32: u32 = FLASH_BASE + PHY_MARKER_OFFSET as u32;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::FLASH_BASE;
    use crate::testing::{build_phymarker, make_flash_image, TEST_UID};

    #[test]
    fn parse_default_marker() {
        let img = make_flash_image(&[], &TEST_UID);
        let m = parse_phymarker(&img, FLASH_BASE).unwrap();
        assert_eq!(m.uid, TEST_UID);
        assert!(m.crc_ok);
        assert_eq!(m.addr, FLASH_BASE + PHY_MARKER_OFFSET as u32);
    }

    #[test]
    fn parse_corrupt_crc_marker() {
        let mut img = make_flash_image(&[], &TEST_UID);
        let bad = build_phymarker(&TEST_UID, true);
        img[PHY_MARKER_OFFSET..PHY_MARKER_OFFSET + PHY_MARKER_SIZE].copy_from_slice(&bad);
        let m = parse_phymarker(&img, FLASH_BASE).unwrap();
        assert!(!m.crc_ok);
        assert_eq!(m.uid, TEST_UID);
    }
}
