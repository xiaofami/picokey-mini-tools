//! Rust 端合成 Flash fixture（等价 Python `tests/synth.py`）。
//!
//! 仅供测试与后续 T1/T3 的固定向量使用：UID 固定为非真实测试值，不含任何
//! 真实备份、PIN 或密钥。链表布局、扩展长度与 phy marker CRC 与 Python 一致。

use crate::constants::*;

/// 固定的非真实测试 UID：`0102030405060708`。
pub const TEST_UID: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

/// FID 池中的一条记录。列表顺序即链表顺序：第 0 条为哨兵指向的头记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlashRecord {
    pub fid: u32,
    pub payload: Vec<u8>,
    pub force_extended: bool,
}

impl FlashRecord {
    /// 普通记录；载荷长度达到 `EXTENDED_LENGTH` 时仍会自动使用扩展头。
    pub fn new(fid: u32, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            fid,
            payload: payload.into(),
            force_extended: false,
        }
    }

    /// 强制使用扩展长度头（用于测试 0xFFFF 边界，无需真的准备大载荷）。
    pub fn extended(fid: u32, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            fid,
            payload: payload.into(),
            force_extended: true,
        }
    }

    fn is_extended(&self) -> bool {
        self.force_extended || self.payload.len() >= EXTENDED_LENGTH as usize
    }
}

/// 构造 24 字节 phy marker；`corrupt_crc = true` 时把 CRC 按位取反。
pub fn build_phymarker(uid: &[u8], corrupt_crc: bool) -> [u8; PHY_MARKER_SIZE] {
    assert_eq!(uid.len(), 8, "uid 必须为 8 字节");

    let mut prefix = [0u8; PHY_MARKER_PREFIX_SIZE];
    prefix[0..8].copy_from_slice(&PHY_MARKER_MAGIC.to_le_bytes());
    prefix[8..10].copy_from_slice(&PHY_MARKER_VERSION.to_le_bytes());
    prefix[10..12].copy_from_slice(&PHY_MARKER_FLAGS.to_le_bytes());
    prefix[12..20].copy_from_slice(uid);

    let mut crc = crc32fast::hash(&prefix);
    if corrupt_crc {
        crc ^= 0xFFFF_FFFF;
    }

    let mut marker = [0u8; PHY_MARKER_SIZE];
    marker[..PHY_MARKER_PREFIX_SIZE].copy_from_slice(&prefix);
    marker[PHY_MARKER_PREFIX_SIZE..].copy_from_slice(&crc.to_le_bytes());
    marker
}

fn write_u16(image: &mut [u8], off: usize, value: u16) {
    image[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(image: &mut [u8], off: usize, value: u32) {
    image[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// 与 Python `_write_region` 等价：按倒序分配地址，头尾互相链接。
fn write_region(image: &mut [u8], specs: &[FlashRecord], sentinel: u32, pool_start: u32) {
    let sentinel_off = (sentinel - FLASH_BASE) as usize;
    if specs.is_empty() {
        write_u32(image, sentinel_off, 0);
        write_u32(image, sentinel_off + 4, 0);
        return;
    }

    let mut addrs = Vec::with_capacity(specs.len());
    let mut cursor = sentinel;
    for rec in specs {
        assert!(
            (FID_MIN..=FID_MAX).contains(&rec.fid),
            "FID 超出范围: 0x{:x}",
            rec.fid
        );
        let header = if rec.is_extended() {
            FID_RECORD_EXTENDED_HEADER_SIZE
        } else {
            FID_RECORD_HEADER_SIZE
        };
        let total = header + rec.payload.len();
        let addr = cursor.checked_sub(total as u32).expect("记录地址下溢");
        assert!(addr >= pool_start, "记录超出对应 Flash 池容量");
        addrs.push(addr);
        cursor = addr;
    }

    for (idx, (rec, addr)) in specs.iter().zip(addrs.iter()).enumerate() {
        let next = if idx + 1 < addrs.len() {
            addrs[idx + 1]
        } else {
            0
        };
        let prev = if idx == 0 { sentinel } else { addrs[idx - 1] };
        let off = (addr - FLASH_BASE) as usize;

        write_u32(image, off, next);
        write_u32(image, off + 4, prev);
        write_u16(image, off + 8, rec.fid as u16);

        let payload_off = if rec.is_extended() {
            write_u16(image, off + 10, EXTENDED_LENGTH);
            write_u32(image, off + 12, rec.payload.len() as u32);
            off + FID_RECORD_EXTENDED_HEADER_SIZE
        } else {
            write_u16(image, off + 10, rec.payload.len() as u16);
            off + FID_RECORD_HEADER_SIZE
        };
        image[payload_off..payload_off + rec.payload.len()].copy_from_slice(&rec.payload);
    }

    write_u32(image, sentinel_off, addrs[0]);
    write_u32(image, sentinel_off + 4, 0);
}

/// 构造 2 MiB 全 `0xFF` 合成镜像，写入 FID 链表、ROM 池哨兵与 phy marker。
///
/// `records[0]` 是哨兵指向的头记录，其后依次指向更低地址；尾记录 `next = 0`。
pub fn make_flash_image(records: &[FlashRecord], uid: &[u8]) -> Vec<u8> {
    assert_eq!(uid.len(), 8, "uid 必须为 8 字节");

    let size = FLASH_IMAGE_SIZE;
    let end_flash = FLASH_BASE + size as u32;
    let end_rom_pool = end_flash - FLASH_DATA_HEADER_SIZE as u32 - 4;
    let start_rom_pool = end_rom_pool - FLASH_PERMANENT_REGION as u32;
    let end_data_pool = start_rom_pool - FLASH_DATA_HEADER_SIZE as u32;
    let start_data_pool = FLASH_BASE + (size / 2) as u32;

    let mut image = vec![0xFFu8; size];
    write_region(&mut image, &[], end_rom_pool, start_rom_pool);
    write_region(&mut image, records, end_data_pool, start_data_pool);

    let marker = build_phymarker(uid, false);
    image[PHY_MARKER_OFFSET..PHY_MARKER_OFFSET + PHY_MARKER_SIZE].copy_from_slice(&marker);
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_u16(image: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([image[off], image[off + 1]])
    }

    fn read_u32(image: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([image[off], image[off + 1], image[off + 2], image[off + 3]])
    }

    #[test]
    fn phymarker_layout_and_crc() {
        let marker = build_phymarker(&TEST_UID, false);
        assert_eq!(marker.len(), PHY_MARKER_SIZE);
        assert_eq!(&marker[0..8], &PHY_MARKER_MAGIC.to_le_bytes());
        assert_eq!(read_u16(&marker, 8), PHY_MARKER_VERSION);
        assert_eq!(read_u16(&marker, 10), PHY_MARKER_FLAGS);
        assert_eq!(&marker[12..20], &TEST_UID);
        assert_eq!(read_u32(&marker, 20), crc32fast::hash(&marker[..20]));

        let corrupt = build_phymarker(&TEST_UID, true);
        assert_eq!(corrupt[..20], marker[..20]);
        assert_eq!(read_u32(&corrupt, 20), read_u32(&marker, 20) ^ 0xFFFF_FFFF);
        assert_ne!(corrupt, marker);
    }

    #[test]
    fn flash_image_is_two_mib_with_marker() {
        let image = make_flash_image(&[], &TEST_UID);
        assert_eq!(image.len(), 2 * 1024 * 1024);
        assert_eq!(image[0], 0xFF);
        assert_eq!(
            &image[PHY_MARKER_OFFSET..PHY_MARKER_OFFSET + PHY_MARKER_SIZE],
            &build_phymarker(&TEST_UID, false)
        );
        let end_rom_pool = FLASH_BASE + image.len() as u32 - FLASH_DATA_HEADER_SIZE as u32 - 4;
        assert_eq!(read_u32(&image, (end_rom_pool - FLASH_BASE) as usize), 0);
    }

    #[test]
    fn fid_linked_list_and_extended_length() {
        let small = b"hello".to_vec();
        let big = vec![0xABu8; EXTENDED_LENGTH as usize + 3];
        let records = vec![
            FlashRecord::new(0x11, small.clone()),
            FlashRecord::extended(0x22, big.clone()),
        ];
        let image = make_flash_image(&records, &TEST_UID);

        let end_rom_pool = FLASH_BASE + image.len() as u32 - FLASH_DATA_HEADER_SIZE as u32 - 4;
        let start_rom_pool = end_rom_pool - FLASH_PERMANENT_REGION as u32;
        let end_data_pool = start_rom_pool - FLASH_DATA_HEADER_SIZE as u32;
        let first = read_u32(&image, (end_data_pool - FLASH_BASE) as usize);
        assert_ne!(first, 0);

        let off1 = (first - FLASH_BASE) as usize;
        assert_eq!(read_u16(&image, off1 + 8), 0x11);
        let len1 = read_u16(&image, off1 + 10) as usize;
        assert_eq!(len1, small.len());
        assert_eq!(&image[off1 + 12..off1 + 12 + len1], &small[..]);
        assert_eq!(read_u32(&image, off1 + 4), end_data_pool);

        let second = read_u32(&image, off1);
        assert_ne!(second, 0);
        let off2 = (second - FLASH_BASE) as usize;
        assert_eq!(read_u16(&image, off2 + 8), 0x22);
        assert_eq!(read_u16(&image, off2 + 10), EXTENDED_LENGTH);
        let len2 = read_u32(&image, off2 + 12) as usize;
        assert_eq!(len2, big.len());
        assert_eq!(&image[off2 + 16..off2 + 16 + len2], &big[..]);
        assert_eq!(read_u32(&image, off2), 0);
        assert_eq!(read_u32(&image, off2 + 4), first);
    }
}
