"""Flash 镜像只读输入上的 data 池链追加器与 RP2040 UF2 输出。

布局对照（只读参考 pico-keys-sdk ``src/fs/flash.c``、``file.c`` 与
本仓库 ``flashfs.py``）：

- RP2040 2 MiB 镜像 physical base ``0x10000000``；
  ``end_data_pool`` 处是 data 池哨兵（前 4 字节为链头地址）；
- 记录头（little-endian）：
  legacy 12 字节 ``next(u32)||prev(u32)||fid(u16)||len(u16)``；
  当 ``len == 0xFFFF`` 时使用 extended 16 字节头，额外 ``len32(u32)``；
- 链从哨兵指向最高地址（head，最新记录），再沿 ``next`` 向**更低地址**
  遍历，最后一条记录 ``next=0``。每条记录 ``prev`` 指向更高地址的
  前驱记录（head 为哨兵）；``prev`` 还必须被后继记录的 ``next`` 指回。

追加规则：

- 新记录放在 data 池链表尾（最低地址记录）下方，按给定顺序依次向低地址
  分配，地址单调递减；新记录 ``prev``/``next`` 双向一致；
- 非空池时，原链尾记录的 ``next`` 4 字节被更新为第一条新记录地址
  （这是既有链结构的必要修改；原链尾记录的其余头字段与 payload 保持不变）；
- 空池时更新 data pool 哨兵头的 next 指针；
- 预留 ``PHY_MARKER_ADDR`` 所在 4 KiB 扇区，并为其后 firmware
  journal/redo 至少预留 2 个 4 KiB 扇区，绝不写入
  ``[PHY_MARKER_ADDR, PHY_MARKER_ADDR + 0x3000)``；
- 输入 bytes 只读（内部复制到 bytearray），其它既有区域与 ROM/persistent
  池字节逐字节保留；空间不足/已有 FID/重复 FID/链损坏均拒绝。

UF2（RP2040 family ID ``0xe48bff56``）：
- 每块 512 字节、little-endian：magic0 ``0x0A324655``、
  magic1 ``0x9E5D5157``、flags ``0x00002000``（family ID present）、
  targetAddr、payloadSize、blockNo、numBlocks、familyID、payload、
  0 填充、magicEnd ``0x0AB16F30``；
- 默认 payloadSize=256（2 MiB 镜像 8192 块整除），起始地址
  ``0x10000000``。

所有错误信息仅包含地址/FID/长度等结构信息，绝不包含 payload/密钥。
"""
from __future__ import annotations

import struct
from typing import Any, Iterable, Sequence

from .flashfs import (
    FLASH_BASE,
    FLASH_FILE_EXTENDED_LENGTH,
    PHY_MARKER_ADDR,
    RECORD_EXTENDED_HEADER_SIZE,
    RECORD_LEGACY_HEADER_SIZE,
    FlashFormatError,
    FlashImage,
)

# 1 个 phy marker 扇区 + 至少 2 个 firmware journal/redo 扇区。
FLASH_SECTOR_SIZE = 0x1000
PHY_MARKER_SECTOR_SIZE = FLASH_SECTOR_SIZE
FIRMWARE_JOURNAL_SECTORS = 2
DATA_POOL_RESERVED_SIZE = PHY_MARKER_SECTOR_SIZE * (
    1 + FIRMWARE_JOURNAL_SECTORS
)
DATA_POOL_RESERVED_END = PHY_MARKER_ADDR + DATA_POOL_RESERVED_SIZE

UF2_BLOCK_SIZE = 512
UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID_PRESENT = 0x00002000
UF2_MAX_PAYLOAD_SIZE = UF2_BLOCK_SIZE - 32 - 4
UF2_TARGET_ADDR = FLASH_BASE
RP2040_FAMILY_ID = 0xE48BFF56


class FlashPatchError(FlashFormatError):
    """Flash 链追加或 UF2 编码/解码错误（消息不含 payload）。"""


def _normalize_records(records: Any) -> list[tuple[int, bytes]]:
    if isinstance(records, (str, bytes, bytearray, memoryview)):
        raise TypeError("records 必须是 (fid, payload) 序列")
    try:
        items = list(records)
    except TypeError:
        raise TypeError("records 必须是 (fid, payload) 序列") from None
    if not items:
        raise FlashPatchError("records 不能为空")
    result: list[tuple[int, bytes]] = []
    seen_fids: set[int] = set()
    for index, item in enumerate(items):
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise TypeError(f"records[{index}] 必须为 (fid, payload)")
        fid, payload = item
        if isinstance(fid, bool) or not isinstance(fid, int):
            raise TypeError(f"records[{index}] fid 必须是整数")
        if not 1 <= fid <= 0xFFFE:
            raise FlashPatchError(
                f"records[{index}] FID 无效: 0x{fid & 0xFFFF:04x}"
            )
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise TypeError(f"records[{index}] payload 必须是 bytes 类")
        raw_payload = bytes(payload)
        if len(raw_payload) > 0xFFFFFFFF:
            raise FlashPatchError(
                f"records[{index}] payload 过长: len={len(raw_payload)}"
            )
        if fid in seen_fids:
            raise FlashPatchError(f"追加记录 FID 重复: 0x{fid:04x}")
        seen_fids.add(fid)
        result.append((fid, raw_payload))
    return result


def _record_header_size(extended: bool) -> int:
    return RECORD_EXTENDED_HEADER_SIZE if extended else RECORD_LEGACY_HEADER_SIZE


def _existing_record_intervals(
    flash: FlashImage,
) -> list[tuple[int, int, int]]:
    intervals: list[tuple[int, int, int]] = []
    for rec in flash.all_records:
        start = rec.addr
        end = start + _record_header_size(rec.extended) + len(rec.payload)
        intervals.append((start, end, rec.fid))
    return intervals


def _data_pool_min_addr(flash: FlashImage) -> int:
    """data 池可写记录起始地址下界（预留 marker 与 journal/redo 扇区）。"""
    min_addr = flash.start_data_pool
    if (
        flash.start_data_pool < DATA_POOL_RESERVED_END < flash.end_data_pool
    ):
        min_addr = DATA_POOL_RESERVED_END
    return min_addr


def append_records(
    image_bytes: bytes,
    records: Sequence[tuple[int, bytes]],
) -> bytes:
    """在 data 池链尾下方追加记录，返回新的完整镜像 bytes。

    - 不修改调用方输入；保留 phy marker、ROM/persistent 池、原有记录
      payload 与其头字段（唯一例外：非空池时更新原 chain tail 的 4 字节
      next 指针；空池时更新 data sentinel 的 next 指针）。
    - 校验 ``FlashImage.chain_errors`` 为空；拒绝空/重复/已存在 FID
      （含 ``all_records`` 中所有记录及 orphan）。
    - 空间不足（含侵入 marker/journal 保留区）报错。
    """
    if not isinstance(image_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("image_bytes 必须是 bytes/bytearray/memoryview")
    normalized = _normalize_records(records)
    raw = bytes(image_bytes)

    flash = FlashImage(raw)
    if flash.chain_errors:
        detail = "; ".join(
            f"{region}: {message}"
            for region, message in sorted(flash.chain_errors.items())
        )
        raise FlashPatchError(f"Flash 池链表损坏，拒绝追加 ({detail})")

    existing_fids = {rec.fid for rec in flash.all_records}
    for fid, _payload in normalized:
        if fid in existing_fids:
            raise FlashPatchError(f"FID 已存在: 0x{fid:04x}")

    data_chain = [
        rec for rec in flash.records if rec.region == FlashImage.REGION_DATA
    ]
    tail = data_chain[-1] if data_chain else None
    min_addr = _data_pool_min_addr(flash)

    if tail is not None and tail.addr < min_addr:
        raise FlashPatchError(
            f"data 池链尾地址 0x{tail.addr:08x} 位于保留区/下界以下，"
            "拒绝写入保留区域"
        )

    cursor = tail.addr if tail is not None else flash.end_data_pool
    existing_intervals = _existing_record_intervals(flash)
    allocations: list[dict[str, Any]] = []
    for fid, payload in normalized:
        extended = len(payload) >= FLASH_FILE_EXTENDED_LENGTH
        header_size = _record_header_size(extended)
        total_size = header_size + len(payload)
        addr = cursor - total_size
        if addr < min_addr:
            raise FlashPatchError(
                f"data 池空间不足: fid=0x{fid:04x} 需要 {total_size} 字节，"
                f"可用 {max(0, cursor - min_addr)} 字节"
            )
        new_end = addr + total_size
        for ex_start, ex_end, ex_fid in existing_intervals:
            if addr < ex_end and ex_start < new_end:
                raise FlashPatchError(
                    f"追加记录与已有记录区间重叠: fid=0x{fid:04x} "
                    f"addr=0x{addr:08x} existing_fid=0x{ex_fid:04x}"
                )
        allocations.append(
            {
                "fid": fid,
                "payload": payload,
                "extended": extended,
                "header_size": header_size,
                "total_size": total_size,
                "addr": addr,
            }
        )
        cursor = addr

    for index, alloc in enumerate(allocations):
        if index + 1 < len(allocations):
            next_addr = allocations[index + 1]["addr"]
        else:
            next_addr = 0
        if index == 0:
            if tail is not None:
                prev_addr = tail.addr
            else:
                prev_addr = flash.end_data_pool
        else:
            prev_addr = allocations[index - 1]["addr"]
        alloc["next_addr"] = next_addr
        alloc["prev_addr"] = prev_addr

    image = bytearray(raw)
    for alloc in allocations:
        addr = alloc["addr"]
        off = addr - flash.base
        fid = alloc["fid"]
        payload = alloc["payload"]
        header_size = alloc["header_size"]
        if alloc["extended"]:
            struct.pack_into(
                "<IIHHI",
                image,
                off,
                alloc["next_addr"],
                alloc["prev_addr"],
                fid,
                FLASH_FILE_EXTENDED_LENGTH,
                len(payload),
            )
        else:
            struct.pack_into(
                "<IIHH",
                image,
                off,
                alloc["next_addr"],
                alloc["prev_addr"],
                fid,
                len(payload),
            )
        payload_off = off + header_size
        image[payload_off : payload_off + len(payload)] = payload

    if tail is None:
        # data 池为空：哨兵 next 指向第一条（最高地址）新记录。
        struct.pack_into(
            "<I",
            image,
            flash.end_data_pool - flash.base,
            allocations[0]["addr"],
        )
    else:
        # 非空链：仅更新原链尾记录的 4 字节 next 指针。
        struct.pack_into(
            "<I",
            image,
            tail.addr - flash.base,
            allocations[0]["addr"],
        )

    result = bytes(image)

    # 读回自检：链必须合法且新 FID 可读（失败说明本模块有 bug，直接报错）。
    patched = FlashImage(result)
    if patched.chain_errors:
        raise FlashPatchError("追加后链校验失败")
    for alloc in allocations:
        rec = patched.get_record(alloc["fid"])
        if (
            rec is None
            or rec.addr != alloc["addr"]
            or rec.payload != alloc["payload"]
            or rec.extended != alloc["extended"]
        ):
            raise FlashPatchError(
                f"追加后记录回读失败: fid=0x{alloc['fid']:04x}"
            )
    return result


def encode_uf2(
    image_bytes: bytes,
    family_id: int = RP2040_FAMILY_ID,
    payload_size: int = 256,
) -> bytes:
    """把完整 Flash 镜像编码为标准 RP2040 UF2（每块 512 字节）。"""
    if not isinstance(image_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("image_bytes 必须是 bytes/bytearray/memoryview")
    if isinstance(payload_size, bool) or not isinstance(payload_size, int):
        raise TypeError("payload_size 必须是整数")
    if not 1 <= payload_size <= UF2_MAX_PAYLOAD_SIZE:
        raise FlashPatchError(
            f"UF2 payload_size 无效: {payload_size} "
            f"(范围 1..{UF2_MAX_PAYLOAD_SIZE})"
        )
    if isinstance(family_id, bool) or not isinstance(family_id, int):
        raise TypeError("family_id 必须是整数")
    if not 0 <= family_id <= 0xFFFFFFFF:
        raise FlashPatchError("family_id 超出 uint32 范围")
    raw = bytes(image_bytes)
    if not raw:
        raise FlashPatchError("UF2 输入镜像为空")
    if len(raw) % payload_size != 0:
        raise FlashPatchError(
            f"镜像长度 {len(raw)} 不能被 payload_size {payload_size} 整除"
        )
    num_blocks = len(raw) // payload_size
    if num_blocks > 0xFFFFFFFF:
        raise FlashPatchError("UF2 块数超出 uint32 范围")
    output = bytearray(num_blocks * UF2_BLOCK_SIZE)
    flags = UF2_FLAG_FAMILY_ID_PRESENT
    for index in range(num_blocks):
        block_off = index * UF2_BLOCK_SIZE
        target_addr = UF2_TARGET_ADDR + index * payload_size
        struct.pack_into(
            "<IIIIIIII",
            output,
            block_off,
            UF2_MAGIC_START0,
            UF2_MAGIC_START1,
            flags,
            target_addr,
            payload_size,
            index,
            num_blocks,
            family_id,
        )
        chunk = raw[index * payload_size : (index + 1) * payload_size]
        payload_off = block_off + 32
        output[payload_off : payload_off + payload_size] = chunk
        struct.pack_into("<I", output, block_off + 508, UF2_MAGIC_END)
    return bytes(output)


def decode_uf2(data: bytes) -> bytes:
    """严格解码由 ``encode_uf2`` 生成的 UF2，返回原始镜像 bytes。

    校验：512 字节块对齐、每块 magic0/magic1/magicEnd、flags=0x2000、
    payloadSize、blockNo/numBlocks 连续、targetAddr 从 ``0x10000000``
    起按 payloadSize 递增、familyID 一致。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("UF2 数据必须是 bytes/bytearray/memoryview")
    raw = bytes(data)
    if not raw or len(raw) % UF2_BLOCK_SIZE != 0:
        raise FlashPatchError("UF2 长度不是 512 的整数倍")
    num_blocks = len(raw) // UF2_BLOCK_SIZE
    chunks: list[bytes] = []
    expected_payload_size = None
    expected_family = None
    for index in range(num_blocks):
        block_off = index * UF2_BLOCK_SIZE
        (
            magic0,
            magic1,
            flags,
            target_addr,
            payload_size,
            block_no,
            num_blocks_field,
            family_id,
        ) = struct.unpack_from("<8I", raw, block_off)
        end_magic = struct.unpack_from("<I", raw, block_off + 508)[0]
        if (
            magic0 != UF2_MAGIC_START0
            or magic1 != UF2_MAGIC_START1
            or end_magic != UF2_MAGIC_END
        ):
            raise FlashPatchError(f"UF2 块 {index} magic 无效")
        if flags != UF2_FLAG_FAMILY_ID_PRESENT:
            raise FlashPatchError(
                f"UF2 块 {index} flags 无效: 0x{flags:08x}"
            )
        if not 1 <= payload_size <= UF2_MAX_PAYLOAD_SIZE:
            raise FlashPatchError(
                f"UF2 块 {index} payloadSize 无效: {payload_size}"
            )
        if expected_payload_size is None:
            expected_payload_size = payload_size
        elif payload_size != expected_payload_size:
            raise FlashPatchError(
                f"UF2 块 {index} payloadSize 不一致: {payload_size} "
                f"!= {expected_payload_size}"
            )
        if expected_family is None:
            expected_family = family_id
        elif family_id != expected_family:
            raise FlashPatchError(f"UF2 块 {index} familyID 不一致")
        if block_no != index:
            raise FlashPatchError(
                f"UF2 块 {index} blockNo 不一致: {block_no}"
            )
        if num_blocks_field != num_blocks:
            raise FlashPatchError(
                f"UF2 块 {index} numBlocks 不一致: {num_blocks_field}"
            )
        expected_addr = UF2_TARGET_ADDR + index * payload_size
        if target_addr != expected_addr:
            raise FlashPatchError(
                f"UF2 块 {index} targetAddr 无效: 0x{target_addr:08x} "
                f"expected=0x{expected_addr:08x}"
            )
        payload_off = block_off + 32
        chunks.append(raw[payload_off : payload_off + payload_size])
    return b"".join(chunks)


__all__ = [
    "FlashPatchError",
    "FLASH_SECTOR_SIZE",
    "PHY_MARKER_SECTOR_SIZE",
    "FIRMWARE_JOURNAL_SECTORS",
    "DATA_POOL_RESERVED_SIZE",
    "DATA_POOL_RESERVED_END",
    "UF2_BLOCK_SIZE",
    "UF2_MAGIC_START0",
    "UF2_MAGIC_START1",
    "UF2_MAGIC_END",
    "UF2_FLAG_FAMILY_ID_PRESENT",
    "UF2_MAX_PAYLOAD_SIZE",
    "UF2_TARGET_ADDR",
    "RP2040_FAMILY_ID",
    "append_records",
    "encode_uf2",
    "decode_uf2",
]
