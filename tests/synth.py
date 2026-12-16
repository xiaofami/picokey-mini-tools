"""合成 Pico Keys Flash 镜像与 phy marker 的测试构建器。

这是 T2-T5 共用的稳定测试 API：

- ``TEST_UID`` / ``TEST_SERIAL_HASH``：固定的非真实测试设备 UID；
- ``build_phymarker(uid=TEST_UID)``：生成 24 字节 phy marker；
- ``make_flash_image(records, persistent_records=None, uid=TEST_UID,
  size=2*1024*1024)``：生成完整合成 Flash 镜像（bytes）。

``records`` / ``persistent_records`` 中每个元素为 ``(fid, payload)`` 或
``(fid, payload, force_extended)``。列表顺序即链表顺序：第 0 条是哨兵
指向的头记录（最新记录），后续依次指向更低地址。payload 长度 >= 0xffff
或 ``force_extended`` 为真时使用扩展长度头。
"""
from __future__ import annotations

import hashlib
import struct
import zlib

BASE = 0x10000000
PHY_MARKER_ADDR = 0x10100000
PHY_MARKER_MAGIC = 0x5049434F4B455953  # uint64 数值，"PICOKEYS" 的 ASCII 大端值
PHY_MARKER_FMT = "<QHH8sI"
PHY_MARKER_SIZE = 24
FLASH_DATA_HEADER_SIZE = 8
FLASH_PERMANENT_REGION = 4 * 0x1000
EXTENDED_LENGTH = 0xFFFF

TEST_UID = bytes.fromhex("0102030405060708")
TEST_SERIAL_HASH = hashlib.sha256(TEST_UID).digest()


def build_phymarker(
    uid: bytes = TEST_UID,
    *,
    version: int = 1,
    flags: int = 0,
    corrupt_crc: bool = False,
) -> bytes:
    """构造 24 字节 phy marker；可指定 uid/version/flags 或破坏 CRC。"""
    uid_bytes = bytes(uid)
    if len(uid_bytes) != 8:
        raise ValueError("uid 必须为 8 字节")
    prefix = struct.pack("<QHH8s", PHY_MARKER_MAGIC, version, flags, uid_bytes)
    crc = zlib.crc32(prefix) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xFFFFFFFF
    return prefix + struct.pack("<I", crc)


def _normalize_specs(records) -> list[tuple[int, bytes, bool]]:
    if records is None:
        return []
    specs: list[tuple[int, bytes, bool]] = []
    for item in records:
        if isinstance(item, tuple) and len(item) == 2:
            fid, payload = item
            force_extended = False
        elif isinstance(item, tuple) and len(item) == 3:
            fid, payload, force_extended = item
        else:
            raise TypeError("记录必须为 (fid, payload) 或 (fid, payload, force_extended)")
        fid = int(fid)
        if fid <= 0 or fid >= 0xFFFF:
            raise ValueError(f"FID 超出范围: 0x{fid:x}")
        payload = bytes(payload)
        if len(payload) > 0xFFFFFFFF:
            raise ValueError("payload 过长")
        extended = bool(force_extended) or len(payload) >= EXTENDED_LENGTH
        specs.append((fid, payload, extended))
    return specs


def _record_header_size(extended: bool) -> int:
    return 16 if extended else 12


def _write_region(
    image: bytearray,
    specs: list[tuple[int, bytes, bool]],
    sentinel: int,
    pool_start: int,
) -> None:
    if not specs:
        struct.pack_into("<II", image, sentinel - BASE, 0, 0)
        return
    addrs: list[int] = []
    cursor = sentinel
    for fid, payload, extended in specs:
        total = _record_header_size(extended) + len(payload)
        addr = cursor - total
        if addr < pool_start:
            raise ValueError("记录超出对应 Flash 池容量")
        addrs.append(addr)
        cursor = addr
    for idx, ((fid, payload, extended), addr) in enumerate(zip(specs, addrs)):
        next_ptr = addrs[idx + 1] if idx + 1 < len(addrs) else 0
        prev_ptr = sentinel if idx == 0 else addrs[idx - 1]
        off = addr - BASE
        struct.pack_into("<IIH", image, off, next_ptr, prev_ptr, fid)
        if extended:
            struct.pack_into("<HI", image, off + 10, EXTENDED_LENGTH, len(payload))
            payload_off = off + 16
        else:
            struct.pack_into("<H", image, off + 10, len(payload))
            payload_off = off + 12
        image[payload_off : payload_off + len(payload)] = payload
    struct.pack_into("<II", image, sentinel - BASE, addrs[0], 0)


def make_flash_image(
    records,
    persistent_records=None,
    uid: bytes = TEST_UID,
    size: int = 2 * 1024 * 1024,
    *,
    marker: bool = True,
    phymarker: bytes | None = None,
) -> bytes:
    """构造合成的 2 MiB（默认）Flash 镜像。

    - data 池记录来自 ``records``，rom/persistent 池记录来自 ``persistent_records``；
    - 镜像以 0xff 填充，写入哨兵指针与记录头/载荷；
    - 默认在 0x100000（物理地址 0x10100000）写入 phy marker；
      可传 ``marker=False`` 省略，或用 ``phymarker=<bytes>`` 写入自定义 marker。
    """
    size = int(size)
    if size < 0x10000:
        raise ValueError("合成镜像尺寸过小")
    end_flash = BASE + size
    end_rom_pool = end_flash - FLASH_DATA_HEADER_SIZE - 4
    start_rom_pool = end_rom_pool - FLASH_PERMANENT_REGION
    end_data_pool = start_rom_pool - FLASH_DATA_HEADER_SIZE
    start_data_pool = BASE + size // 2

    image = bytearray(b"\xff" * size)

    data_specs = _normalize_specs(records)
    rom_specs = _normalize_specs(persistent_records)
    _write_region(image, rom_specs, end_rom_pool, start_rom_pool)
    _write_region(image, data_specs, end_data_pool, start_data_pool)

    if phymarker is not None:
        pm = bytes(phymarker)
        if len(pm) != PHY_MARKER_SIZE:
            raise ValueError("phymarker 必须为 24 字节")
        marker_off = PHY_MARKER_ADDR - BASE
        if marker_off + len(pm) > size:
            raise ValueError("镜像尺寸不足以容纳 phy marker")
        image[marker_off : marker_off + len(pm)] = pm
    elif marker:
        marker_off = PHY_MARKER_ADDR - BASE
        if marker_off + PHY_MARKER_SIZE > size:
            raise ValueError("镜像尺寸不足以容纳 phy marker")
        image[marker_off : marker_off + PHY_MARKER_SIZE] = build_phymarker(uid)

    return bytes(image)
