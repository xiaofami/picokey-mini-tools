//! RP2040 UF2 编码/解码（纯 Rust，逐字段对齐 `flash_patch.py`）。
//!
//! 每块 512 字节、little-endian：
//! `magic0(0x0A324655) | magic1(0x9E5D5157) | flags(0x00002000) | targetAddr |
//! payloadSize | blockNo | numBlocks | familyID | payload | 0 填充 | magicEnd`。
//!
//! 默认 payload 256 字节、起始地址 `0x10000000`、family `0xE48BFF56`（RP2040）。

use core_flash::constants::FLASH_BASE;

pub const UF2_BLOCK_SIZE: usize = 512;
pub const UF2_MAGIC_START0: u32 = 0x0A32_4655;
pub const UF2_MAGIC_START1: u32 = 0x9E5D_5157;
pub const UF2_MAGIC_END: u32 = 0x0AB1_6F30;
pub const UF2_FLAG_FAMILY_ID_PRESENT: u32 = 0x0000_2000;
pub const UF2_MAX_PAYLOAD_SIZE: usize = UF2_BLOCK_SIZE - 32 - 4;
pub const UF2_TARGET_ADDR: u32 = FLASH_BASE;
pub const RP2040_FAMILY_ID: u32 = 0xE48B_FF56;
pub const UF2_DEFAULT_PAYLOAD_SIZE: usize = 256;

/// UF2 编解码错误（消息只包含块号/长度等结构信息）。
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Uf2Error {
    #[error("UF2 输入镜像为空")]
    EmptyImage,
    #[error("UF2 payload_size 无效: {0}（范围 1..={UF2_MAX_PAYLOAD_SIZE}）")]
    InvalidPayloadSize(usize),
    #[error("镜像长度 {length} 不能被 payload_size {payload_size} 整除")]
    NotAligned { length: usize, payload_size: usize },
    #[error("UF2 块数超出 uint32 范围")]
    TooManyBlocks,
    #[error("UF2 长度不是 512 的整数倍: {0}")]
    InvalidLength(usize),
    #[error("UF2 块 {block} magic 无效")]
    BadMagic { block: usize },
    #[error("UF2 块 {block} flags 无效: 0x{flags:08x}")]
    BadFlags { block: usize, flags: u32 },
    #[error("UF2 块 {block} payloadSize 无效: {size}")]
    BadPayloadSize { block: usize, size: u32 },
    #[error("UF2 块 {block} payloadSize 不一致: {size} != {expected}")]
    PayloadSizeMismatch {
        block: usize,
        size: u32,
        expected: u32,
    },
    #[error("UF2 块 {block} familyID 不一致")]
    FamilyMismatch { block: usize },
    #[error("UF2 块 {block} blockNo 不一致: {value}")]
    BlockNumberMismatch { block: usize, value: u32 },
    #[error("UF2 块 {block} numBlocks 不一致: {value}")]
    NumBlocksMismatch { block: usize, value: u32 },
    #[error("UF2 块 {block} targetAddr 无效: 0x{addr:08x} expected=0x{expected:08x}")]
    TargetAddress {
        block: usize,
        addr: u32,
        expected: u32,
    },
}

fn put_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn get_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

/// 把完整 Flash 镜像编码为标准 RP2040 UF2。
pub fn encode(image: &[u8], family_id: u32, payload_size: usize) -> Result<Vec<u8>, Uf2Error> {
    if image.is_empty() {
        return Err(Uf2Error::EmptyImage);
    }
    if payload_size == 0 || payload_size > UF2_MAX_PAYLOAD_SIZE {
        return Err(Uf2Error::InvalidPayloadSize(payload_size));
    }
    if !image.len().is_multiple_of(payload_size) {
        return Err(Uf2Error::NotAligned {
            length: image.len(),
            payload_size,
        });
    }
    let num_blocks = image.len() / payload_size;
    let num_blocks_u32 = u32::try_from(num_blocks).map_err(|_| Uf2Error::TooManyBlocks)?;

    let mut output = vec![0u8; num_blocks * UF2_BLOCK_SIZE];
    for index in 0..num_blocks {
        let block_off = index * UF2_BLOCK_SIZE;
        let target_addr = UF2_TARGET_ADDR + (index * payload_size) as u32;
        put_u32(&mut output, block_off, UF2_MAGIC_START0);
        put_u32(&mut output, block_off + 4, UF2_MAGIC_START1);
        put_u32(&mut output, block_off + 8, UF2_FLAG_FAMILY_ID_PRESENT);
        put_u32(&mut output, block_off + 12, target_addr);
        put_u32(&mut output, block_off + 16, payload_size as u32);
        put_u32(&mut output, block_off + 20, index as u32);
        put_u32(&mut output, block_off + 24, num_blocks_u32);
        put_u32(&mut output, block_off + 28, family_id);
        let chunk = &image[index * payload_size..(index + 1) * payload_size];
        output[block_off + 32..block_off + 32 + payload_size].copy_from_slice(chunk);
        put_u32(&mut output, block_off + 508, UF2_MAGIC_END);
    }
    Ok(output)
}

/// 以默认 RP2040 参数（payload 256）编码。
pub fn encode_flash(image: &[u8]) -> Result<Vec<u8>, Uf2Error> {
    encode(image, RP2040_FAMILY_ID, UF2_DEFAULT_PAYLOAD_SIZE)
}

/// 严格解码由 [`encode`] 生成的 UF2，返回原始镜像。
///
/// 校验：512 字节块对齐、每块 magic0/magic1/magicEnd、flags、payloadSize
/// 一致、blockNo/numBlocks 连续、targetAddr 从 `0x10000000` 起递增、
/// familyID 一致。
pub fn decode(data: &[u8]) -> Result<Vec<u8>, Uf2Error> {
    if data.is_empty() || !data.len().is_multiple_of(UF2_BLOCK_SIZE) {
        return Err(Uf2Error::InvalidLength(data.len()));
    }
    let num_blocks = data.len() / UF2_BLOCK_SIZE;
    let mut out = Vec::new();
    let mut expected_payload_size: Option<u32> = None;
    let mut expected_family: Option<u32> = None;
    for index in 0..num_blocks {
        let block_off = index * UF2_BLOCK_SIZE;
        let magic0 = get_u32(data, block_off);
        let magic1 = get_u32(data, block_off + 4);
        let flags = get_u32(data, block_off + 8);
        let target_addr = get_u32(data, block_off + 12);
        let payload_size = get_u32(data, block_off + 16);
        let block_no = get_u32(data, block_off + 20);
        let num_blocks_field = get_u32(data, block_off + 24);
        let family_id = get_u32(data, block_off + 28);
        let end_magic = get_u32(data, block_off + 508);

        if magic0 != UF2_MAGIC_START0 || magic1 != UF2_MAGIC_START1 || end_magic != UF2_MAGIC_END {
            return Err(Uf2Error::BadMagic { block: index });
        }
        if flags != UF2_FLAG_FAMILY_ID_PRESENT {
            return Err(Uf2Error::BadFlags {
                block: index,
                flags,
            });
        }
        if payload_size == 0 || payload_size as usize > UF2_MAX_PAYLOAD_SIZE {
            return Err(Uf2Error::BadPayloadSize {
                block: index,
                size: payload_size,
            });
        }
        match expected_payload_size {
            None => expected_payload_size = Some(payload_size),
            Some(expected) if payload_size != expected => {
                return Err(Uf2Error::PayloadSizeMismatch {
                    block: index,
                    size: payload_size,
                    expected,
                })
            }
            _ => {}
        }
        match expected_family {
            None => expected_family = Some(family_id),
            Some(expected) if family_id != expected => {
                return Err(Uf2Error::FamilyMismatch { block: index })
            }
            _ => {}
        }
        if block_no != index as u32 {
            return Err(Uf2Error::BlockNumberMismatch {
                block: index,
                value: block_no,
            });
        }
        if num_blocks_field != num_blocks as u32 {
            return Err(Uf2Error::NumBlocksMismatch {
                block: index,
                value: num_blocks_field,
            });
        }
        let expected_addr = UF2_TARGET_ADDR + (index as u32) * payload_size;
        if target_addr != expected_addr {
            return Err(Uf2Error::TargetAddress {
                block: index,
                addr: target_addr,
                expected: expected_addr,
            });
        }
        let payload_off = block_off + 32;
        out.extend_from_slice(&data[payload_off..payload_off + payload_size as usize]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_image(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn two_mib_roundtrip_and_block_layout() {
        let image = sample_image(2 * 1024 * 1024);
        let encoded = encode_flash(&image).unwrap();
        assert_eq!(encoded.len(), (image.len() / 256) * 512);
        assert_eq!(encoded.len() % UF2_BLOCK_SIZE, 0);

        assert_eq!(get_u32(&encoded, 0), UF2_MAGIC_START0);
        assert_eq!(get_u32(&encoded, 4), UF2_MAGIC_START1);
        assert_eq!(get_u32(&encoded, 8), UF2_FLAG_FAMILY_ID_PRESENT);
        assert_eq!(get_u32(&encoded, 12), UF2_TARGET_ADDR);
        assert_eq!(get_u32(&encoded, 16), 256);
        assert_eq!(get_u32(&encoded, 20), 0);
        assert_eq!(get_u32(&encoded, 24), 8192);
        assert_eq!(get_u32(&encoded, 28), RP2040_FAMILY_ID);
        assert_eq!(get_u32(&encoded, 508), UF2_MAGIC_END);
        assert_eq!(&encoded[32..32 + 256], &image[..256]);

        let second = UF2_BLOCK_SIZE;
        assert_eq!(get_u32(&encoded, second + 12), UF2_TARGET_ADDR + 256);
        assert_eq!(get_u32(&encoded, second + 20), 1);

        assert_eq!(decode(&encoded).unwrap(), image);
    }

    #[test]
    fn custom_payload_size_roundtrip() {
        let image = sample_image(4096);
        let encoded = encode(&image, RP2040_FAMILY_ID, 64).unwrap();
        assert_eq!(decode(&encoded).unwrap(), image);
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(
            encode(&[], RP2040_FAMILY_ID, 256),
            Err(Uf2Error::EmptyImage)
        );
        assert_eq!(
            encode(&[0u8; 10], RP2040_FAMILY_ID, 256),
            Err(Uf2Error::NotAligned {
                length: 10,
                payload_size: 256
            })
        );
        assert!(matches!(
            encode(&[0u8; 256], RP2040_FAMILY_ID, 0),
            Err(Uf2Error::InvalidPayloadSize(0))
        ));
        assert!(matches!(
            encode(&[0u8; 256], RP2040_FAMILY_ID, UF2_MAX_PAYLOAD_SIZE + 1),
            Err(Uf2Error::InvalidPayloadSize(_))
        ));
        assert!(matches!(decode(&[]), Err(Uf2Error::InvalidLength(0))));
        assert!(matches!(
            decode(&[0u8; 511]),
            Err(Uf2Error::InvalidLength(511))
        ));
    }

    #[test]
    fn rejects_corrupt_blocks() {
        let image = sample_image(1024);
        let encoded = encode_flash(&image).unwrap();

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(decode(&bad_magic), Err(Uf2Error::BadMagic { block: 0 }));

        let mut bad_end = encoded.clone();
        bad_end[508] ^= 0xFF;
        assert_eq!(decode(&bad_end), Err(Uf2Error::BadMagic { block: 0 }));

        let mut bad_flags = encoded.clone();
        put_u32(&mut bad_flags, 8, 0);
        assert_eq!(
            decode(&bad_flags),
            Err(Uf2Error::BadFlags { block: 0, flags: 0 })
        );

        let mut bad_block_no = encoded.clone();
        put_u32(&mut bad_block_no, UF2_BLOCK_SIZE + 20, 7);
        assert_eq!(
            decode(&bad_block_no),
            Err(Uf2Error::BlockNumberMismatch { block: 1, value: 7 })
        );

        let mut bad_addr = encoded;
        put_u32(&mut bad_addr, UF2_BLOCK_SIZE + 12, UF2_TARGET_ADDR);
        assert_eq!(
            decode(&bad_addr),
            Err(Uf2Error::TargetAddress {
                block: 1,
                addr: UF2_TARGET_ADDR,
                expected: UF2_TARGET_ADDR + 256
            })
        );
    }
}
