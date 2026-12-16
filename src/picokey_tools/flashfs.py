"""Pico FIDO 8.2 / Pico Keys Flash 文件系统纯结构解析。

本模块只做结构和格式解析，不包含任何密码学逻辑：

- RP2040 2 MiB Flash 的 XIP 地址布局与 data / rom 池边界；
- 每个池的哨兵指针与记录链表（legacy / 扩展长度）；
- 0x10100000 处的 phy marker（PICOKEYS，magic 以 uint64 小端存储）；
- TLV 解析（与 SDK ``src/tlv.c`` 的 ``tlv_walk`` 行为一致）。

参考（只读）：pico-keys-sdk ``src/fs/flash.c``、``file.c``、``low_flash.c``
以及 ``src/tlv.c``。本模块不修改输入 bytes。
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from typing import Any

FLASH_BASE = 0x10000000
FLASH_PERMANENT_REGION = 4 * 0x1000
FLASH_DATA_HEADER_SIZE = 8  # sizeof(uintptr_t) + sizeof(uint32_t)，32 位目标

PHY_MARKER_ADDR = 0x10100000
PHY_MARKER_OFFSET = 0x100000
PHY_MARKER_MAGIC = 0x5049434F4B455953  # "PICOKEYS" 作为 uint64 数值
# 固件按 little-endian uint64 写入，因此镜像字节为 b"SYEKOCIP"。
PHY_MARKER_MAGIC_BYTES = struct.pack("<Q", PHY_MARKER_MAGIC)
# 也接受计划/文档中字面写法的字节形式，便于兼容手工构造的镜像。
PHY_MARKER_LITERAL_BYTES = b"PICOKEYS"
PHY_MARKER_SIZE = 24
PHY_MARKER_STRUCT = struct.Struct("<QHH8sI")

FLASH_FILE_EXTENDED_LENGTH = 0xFFFF
RECORD_LEGACY_HEADER_SIZE = 12  # next(4) + prev(4) + fid(2) + len16(2)
RECORD_EXTENDED_HEADER_SIZE = 16  # + len32(4)


class FlashFormatError(ValueError):
    """Flash 镜像结构、phy marker 或 TLV 格式错误。"""


@dataclass(frozen=True)
class FlashRecord:
    addr: int
    next_ptr: int
    prev_ptr: int
    fid: int
    payload: bytes
    extended: bool = False
    region: str = ""
    orphan: bool = False

    @property
    def length(self) -> int:
        return len(self.payload)


@dataclass(frozen=True)
class PhyMarker:
    uid: bytes
    serial_hash: bytes
    version: int
    flags: int
    crc_ok: bool
    addr: int


def _as_bytes_view(data: Any) -> memoryview:
    if isinstance(data, (bytes, bytearray)):
        return memoryview(data)
    if isinstance(data, memoryview):
        return data.cast("B") if data.format != "B" else data
    raise TypeError("data 必须是 bytes/bytearray/memoryview")


def _parse_marker_at(view: memoryview, base: int, offset: int) -> PhyMarker | None:
    if offset < 0 or offset + PHY_MARKER_SIZE > len(view):
        return None
    raw = bytes(view[offset : offset + PHY_MARKER_SIZE])
    magic_bytes = raw[:8]
    if magic_bytes not in (PHY_MARKER_MAGIC_BYTES, PHY_MARKER_LITERAL_BYTES):
        return None
    magic, version, flags, uid, stored_crc = PHY_MARKER_STRUCT.unpack(raw)
    if magic_bytes == PHY_MARKER_LITERAL_BYTES:
        # 字面量 b"PICOKEYS" 对应大端数值；字段仍按 little-endian 读取。
        if struct.unpack(">Q", magic_bytes)[0] != PHY_MARKER_MAGIC:
            return None
    elif magic != PHY_MARKER_MAGIC:
        return None
    calc_crc = zlib.crc32(raw[:20]) & 0xFFFFFFFF
    uid_bytes = bytes(uid)
    return PhyMarker(
        uid=uid_bytes,
        serial_hash=hashlib.sha256(uid_bytes).digest(),
        version=version,
        flags=flags,
        crc_ok=(stored_crc == calc_crc),
        addr=base + offset,
    )


def _find_marker_offsets(data: bytes) -> list[int]:
    offsets: set[int] = set()
    for pattern in (PHY_MARKER_MAGIC_BYTES, PHY_MARKER_LITERAL_BYTES):
        start = 0
        while True:
            pos = data.find(pattern, start)
            if pos < 0:
                break
            offsets.add(pos)
            start = pos + 1
    return sorted(offsets)


def parse_phymarker(data: bytes, base: int = FLASH_BASE) -> PhyMarker:
    """解析 phy marker，返回 uid 与 SHA256(uid)。

    优先读取物理地址 ``0x10100000``；该位置缺失/损坏时在镜像内搜索
    ``PICOKEYS`` magic，仅当存在唯一有效候选时采用。若 magic 结构存在但
    CRC 校验失败且没有有效候选，返回 ``crc_ok=False`` 的 ``PhyMarker``，
    由调用方决定是否拒绝继续（例如 ``--device-uid-hex`` 覆盖）。
    """
    view = _as_bytes_view(data)
    raw_data = view.tobytes()
    if not raw_data:
        raise FlashFormatError("Flash 镜像为空")
    preferred_offset = PHY_MARKER_ADDR - base
    preferred: PhyMarker | None = None
    if 0 <= preferred_offset < len(raw_data):
        preferred = _parse_marker_at(view, base, preferred_offset)
    if preferred is not None and preferred.crc_ok:
        return preferred

    valid: list[PhyMarker] = []
    parsed: list[PhyMarker] = []
    for off in _find_marker_offsets(raw_data):
        marker = _parse_marker_at(view, base, off)
        if marker is None:
            continue
        parsed.append(marker)
        if marker.crc_ok:
            valid.append(marker)
    if valid:
        if len(valid) == 1:
            return valid[0]
        raise FlashFormatError(
            f"镜像中发现 {len(valid)} 个有效 PICOKEYS phy marker，无法唯一确定"
        )
    if preferred is not None:
        return preferred
    if len(parsed) == 1:
        return parsed[0]
    if len(parsed) > 1:
        raise FlashFormatError(
            f"镜像中发现 {len(parsed)} 个无法校验的 PICOKEYS phy marker"
        )
    raise FlashFormatError("未找到 PICOKEYS phy marker")


class FlashImage:
    """只读 Flash 镜像结构视图。"""

    REGION_ROM = "rom"
    REGION_DATA = "data"

    def __init__(self, data: bytes, base: int = FLASH_BASE) -> None:
        view = _as_bytes_view(data)
        self._data = view.tobytes()  # 独立副本，绝不修改调用方输入
        self.base = base
        self.size = len(self._data)
        if self.size <= 0:
            raise FlashFormatError("Flash 镜像为空")

        # 与 flash.c: flash_set_bounds() 一致
        self.end_flash = base + self.size
        self.end_rom_pool = self.end_flash - FLASH_DATA_HEADER_SIZE - 4
        self.start_rom_pool = self.end_rom_pool - FLASH_PERMANENT_REGION
        self.end_data_pool = self.start_rom_pool - FLASH_DATA_HEADER_SIZE
        self.start_data_pool = base + self.size // 2
        if not (
            base <= self.start_data_pool < self.end_data_pool
            and self.end_data_pool < self.start_rom_pool < self.end_rom_pool
            and self.end_rom_pool + FLASH_DATA_HEADER_SIZE <= self.end_flash
        ):
            raise FlashFormatError(f"镜像尺寸/边界无效: size={self.size}")

        self.warnings: list[str] = []
        self.chain_errors: dict[str, str] = {}
        self._records: list[FlashRecord] = []
        self._orphan_records: list[FlashRecord] = []
        self._region_specs = (
            (self.REGION_ROM, self.end_rom_pool, self.start_rom_pool),
            (self.REGION_DATA, self.end_data_pool, self.start_data_pool),
        )

        for region, sentinel, start in self._region_specs:
            chain, error = self._read_chain(region, sentinel, start, sentinel)
            self._records.extend(chain)
            if error is not None:
                self.chain_errors[region] = error
                self.warnings.append(f"{region} 池链表损坏: {error}")
            if error is not None or not chain:
                recovered = self._scan_orphans(region, sentinel, start, sentinel)
                known = {r.addr for r in self._records}
                added = [r for r in recovered if r.addr not in known]
                if added:
                    self._orphan_records.extend(added)
                    self.warnings.append(
                        f"{region} 池发现 {len(added)} 条 orphan 记录（已用于恢复，未覆盖有效链表）"
                    )

        self._records = tuple(self._records)  # type: ignore[assignment]
        self._orphan_records = tuple(self._orphan_records)  # type: ignore[assignment]
        self._all_records = self._records + self._orphan_records
        self._by_fid: dict[int, FlashRecord] = {}
        for rec in self._all_records:
            if rec.fid not in self._by_fid:
                self._by_fid[rec.fid] = rec

    # ---- 基础读取 ----
    def _u16(self, addr: int) -> int:
        off = addr - self.base
        return struct.unpack_from("<H", self._data, off)[0]

    def _u32(self, addr: int) -> int:
        off = addr - self.base
        return struct.unpack_from("<I", self._data, off)[0]

    def _parse_record_at(
        self,
        addr: int,
        region: str,
        end: int,
        start: int,
        sentinel: int,
        *,
        orphan: bool = False,
    ) -> FlashRecord:
        if not (start <= addr <= end):
            raise FlashFormatError(f"记录地址 0x{addr:x} 超出 {region} 池范围")
        available = end - addr
        if available < RECORD_LEGACY_HEADER_SIZE:
            raise FlashFormatError(f"记录 0x{addr:x} 头部越界")
        next_ptr = self._u32(addr)
        prev_ptr = self._u32(addr + 4)
        fid = self._u16(addr + 8)
        stored_len = self._u16(addr + 10)
        if stored_len == FLASH_FILE_EXTENDED_LENGTH:
            if available < RECORD_EXTENDED_HEADER_SIZE:
                raise FlashFormatError(f"记录 0x{addr:x} 扩展长度越界")
            payload_len = self._u32(addr + 12)
            header_size = RECORD_EXTENDED_HEADER_SIZE
            extended = True
        else:
            payload_len = stored_len
            header_size = RECORD_LEGACY_HEADER_SIZE
            extended = False
        if fid == 0x0000 or fid == 0xFFFF:
            raise FlashFormatError(f"记录 0x{addr:x} 的 FID 无效: 0x{fid:04x}")
        if header_size > available or payload_len > available - header_size:
            raise FlashFormatError(f"记录 0x{addr:x} 长度越界: len={payload_len}")
        if next_ptr != 0 and not (start <= next_ptr < addr):
            raise FlashFormatError(
                f"记录 0x{addr:x} 的 next=0x{next_ptr:x} 未指向更低地址"
            )
        if prev_ptr != sentinel and not (addr < prev_ptr <= end):
            raise FlashFormatError(
                f"记录 0x{addr:x} 的 prev=0x{prev_ptr:x} 未指向更高地址/哨兵"
            )
        payload_addr = addr + header_size
        payload_off = payload_addr - self.base
        payload = self._data[payload_off : payload_off + payload_len]
        return FlashRecord(
            addr=addr,
            next_ptr=next_ptr,
            prev_ptr=prev_ptr,
            fid=fid,
            payload=payload,
            extended=extended,
            region=region,
            orphan=orphan,
        )

    def _read_chain(
        self, region: str, sentinel: int, start: int, end: int
    ) -> tuple[list[FlashRecord], str | None]:
        records: list[FlashRecord] = []
        head = self._u32(sentinel)
        if head == 0:
            return records, None
        current = head
        expected_prev = sentinel
        seen: set[int] = set()
        while current != 0:
            if current in seen:
                return records, f"检测到环: 0x{current:x}"
            seen.add(current)
            try:
                rec = self._parse_record_at(current, region, end, start, sentinel)
            except FlashFormatError as exc:
                return records, str(exc)
            if rec.prev_ptr != expected_prev:
                return records, (
                    f"记录 0x{current:x} 的 prev=0x{rec.prev_ptr:x} "
                    f"与期望 0x{expected_prev:x} 不一致"
                )
            records.append(rec)
            expected_prev = current
            current = rec.next_ptr
        return records, None

    def _scan_orphans(
        self, region: str, sentinel: int, start: int, end: int
    ) -> list[FlashRecord]:
        """在池范围内扫描满足头校验且 next/prev 一致的记录。"""
        if end - start < RECORD_LEGACY_HEADER_SIZE:
            return []
        found: list[FlashRecord] = []
        data = self._data
        base = self.base
        # 逐字节扫描；真实记录地址不一定 4 字节对齐，因此不能假设对齐。
        for addr in range(start, end - RECORD_LEGACY_HEADER_SIZE + 1):
            off = addr - base
            prev_ptr = struct.unpack_from("<I", data, off + 4)[0]
            if prev_ptr != sentinel and not (addr < prev_ptr <= end):
                continue
            next_ptr = struct.unpack_from("<I", data, off)[0]
            if next_ptr != 0 and not (start <= next_ptr < addr):
                continue
            fid = struct.unpack_from("<H", data, off + 8)[0]
            if fid == 0x0000 or fid == 0xFFFF:
                continue
            try:
                rec = self._parse_record_at(
                    addr, region, end, start, sentinel, orphan=True
                )
            except FlashFormatError:
                continue
            # next/prev 双向一致性校验
            if next_ptr != 0:
                try:
                    if self._u32(next_ptr + 4) != addr:
                        continue
                except (struct.error, IndexError):
                    continue
            if prev_ptr != sentinel:
                try:
                    if self._u32(prev_ptr) != addr:
                        continue
                except (struct.error, IndexError):
                    continue
            found.append(rec)
        # 地址越高越接近哨兵/越新，优先保留
        found.sort(key=lambda r: r.addr, reverse=True)
        return found

    # ---- 公开查询 ----
    @property
    def all_records(self) -> tuple[FlashRecord, ...]:
        """全部记录（含重复 FID；链表顺序 rom 在前、data 在后）。"""
        return self._all_records

    @property
    def orphan_records(self) -> tuple[FlashRecord, ...]:
        return self._orphan_records

    @property
    def records(self) -> tuple[FlashRecord, ...]:
        return self._records

    def get_record(self, fid: int) -> FlashRecord | None:
        return self._by_fid.get(fid)

    def get_file(self, fid: int) -> bytes | None:
        rec = self.get_record(fid)
        return None if rec is None else rec.payload

    def structure(self) -> dict[str, Any]:
        """返回不含 payload 内容的摘要结构。"""
        return {
            "base": self.base,
            "size": self.size,
            "end_flash": self.end_flash,
            "end_rom_pool": self.end_rom_pool,
            "start_rom_pool": self.start_rom_pool,
            "end_data_pool": self.end_data_pool,
            "start_data_pool": self.start_data_pool,
            "sentinel_rom_next": self._u32(self.end_rom_pool),
            "sentinel_data_next": self._u32(self.end_data_pool),
            "chain_errors": dict(self.chain_errors),
            "warnings": list(self.warnings),
            "record_count": len(self._all_records),
            "records": [
                {
                    "region": rec.region,
                    "addr": rec.addr,
                    "next_ptr": rec.next_ptr,
                    "prev_ptr": rec.prev_ptr,
                    "fid": rec.fid,
                    "length": rec.length,
                    "extended": rec.extended,
                    "orphan": rec.orphan,
                }
                for rec in self._all_records
            ],
        }


def parse_tlv(data: bytes) -> list[tuple[int, bytes]]:
    """严格按 ``tlv.c: tlv_walk`` 解析 TLV 列表。

    - 单字节 tag；若低 5 位为 0x1f 则再读一字节组成双字节 tag；
    - 长度：普通单字节 (<0x80 或按源码直接当长度)、0x81 + 1 字节、0x82 + 2 字节大端；
    - 末尾只剩一个 tag 字节时视为零长度 tag；
    - 截断/长度越界抛出 ``FlashFormatError``。
    """
    raw = _as_bytes_view(data).tobytes()
    result: list[tuple[int, bytes]] = []
    pos = 0
    n = len(raw)
    while pos < n:
        tag = raw[pos]
        pos += 1
        two_byte_tag = False
        if (tag & 0x1F) == 0x1F:
            if pos >= n:
                raise FlashFormatError("TLV 双字节 tag 截断")
            tag = (tag << 8) | raw[pos]
            pos += 1
            two_byte_tag = True
        if pos >= n:
            if two_byte_tag:
                raise FlashFormatError("TLV 双字节 tag 缺少长度")
            # 兼容末尾单字节零长 tag
            result.append((tag, b""))
            break
        length = raw[pos]
        pos += 1
        if length == 0x82:
            if n - pos < 2:
                raise FlashFormatError("TLV 0x82 长度字段截断")
            length = (raw[pos] << 8) | raw[pos + 1]
            pos += 2
        elif length == 0x81:
            if n - pos < 1:
                raise FlashFormatError("TLV 0x81 长度字段截断")
            length = raw[pos]
            pos += 1
        if length > n - pos:
            raise FlashFormatError(
                f"TLV 值截断: tag=0x{tag:x} len={length} remaining={n - pos}"
            )
        result.append((tag, raw[pos : pos + length]))
        pos += length
    return result
