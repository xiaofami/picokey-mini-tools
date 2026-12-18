//! Flash 物理布局常量，逐项对齐 Python 参考 `tests/synth.py` 与固件布局。

/// XIP 映射基址（整片 2 MiB 视图的起点）。
pub const FLASH_BASE: u32 = 0x1000_0000;

/// phy marker 物理地址（`0x10100000`，相对基址偏移 `0x100000`）。
pub const PHY_MARKER_ADDR: u32 = 0x1010_0000;
/// phy marker 相对 `FLASH_BASE` 的偏移。
pub const PHY_MARKER_OFFSET: usize = (PHY_MARKER_ADDR - FLASH_BASE) as usize;

/// `"PICOKEYS"` 八字节 ASCII 的大端数值（marker 内以小端 u64 写入）。
pub const PHY_MARKER_MAGIC: u64 = 0x5049_434F_4B45_5953;
/// marker 总长度：`magic(8) + version(2) + flags(2) + uid(8) + crc32(4)`。
pub const PHY_MARKER_SIZE: usize = 24;
/// 参与 CRC 计算的前缀长度（不含末尾 4 字节 CRC）。
pub const PHY_MARKER_PREFIX_SIZE: usize = 20;
/// 合成 marker 的默认 version / flags。
pub const PHY_MARKER_VERSION: u16 = 1;
pub const PHY_MARKER_FLAGS: u16 = 0;

/// 默认合成镜像尺寸：2 MiB。
pub const FLASH_IMAGE_SIZE: usize = 2 * 1024 * 1024;
/// 每个池末尾的哨兵头大小（next + prev，各 4 字节）。
pub const FLASH_DATA_HEADER_SIZE: usize = 8;
/// 永久（ROM）区域大小：4 个 4 KiB 页。
pub const FLASH_PERMANENT_REGION: usize = 4 * 0x1000;

/// 扩展长度标志：长度字段先写 `0xFFFF`，随后 4 字节写真实长度。
pub const EXTENDED_LENGTH: u16 = 0xFFFF;
/// 普通 FID 记录头：`next(4) + prev(4) + fid(2) + len(2)`。
pub const FID_RECORD_HEADER_SIZE: usize = 12;
/// 扩展 FID 记录头：`next(4) + prev(4) + fid(2) + 0xFFFF(2) + len(4)`。
pub const FID_RECORD_EXTENDED_HEADER_SIZE: usize = 16;
/// FID 合法范围：`0x0001..=0xFFFE`。
pub const FID_MIN: u32 = 0x0001;
pub const FID_MAX: u32 = 0xFFFE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flash_geometry_matches_python_reference() {
        assert_eq!(FLASH_BASE, 0x1000_0000);
        assert_eq!(PHY_MARKER_ADDR - FLASH_BASE, 0x0010_0000);
        assert_eq!(PHY_MARKER_OFFSET, 0x0010_0000);
        assert_eq!(FLASH_IMAGE_SIZE, 0x20_0000);
        assert_eq!(FLASH_PERMANENT_REGION, 0x4000);
    }

    #[test]
    fn phy_marker_magic_and_sizes() {
        assert_eq!(PHY_MARKER_MAGIC, u64::from_be_bytes(*b"PICOKEYS"));
        assert_eq!(PHY_MARKER_SIZE, 24);
        assert_eq!(PHY_MARKER_PREFIX_SIZE, PHY_MARKER_SIZE - 4);
        assert_eq!(FID_RECORD_HEADER_SIZE, 12);
        assert_eq!(FID_RECORD_EXTENDED_HEADER_SIZE, 16);
    }
}
