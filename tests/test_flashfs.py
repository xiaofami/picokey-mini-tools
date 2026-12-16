"""T1: Flash 文件系统、phy marker、TLV 与合成镜像构建器测试。"""
from __future__ import annotations

import hashlib
import os
import struct
import unittest

try:  # unittest discover -s tests
    from synth import (
        TEST_SERIAL_HASH,
        TEST_UID,
        build_phymarker,
        make_flash_image,
    )
except ImportError:  # pragma: no cover
    from tests.synth import (
        TEST_SERIAL_HASH,
        TEST_UID,
        build_phymarker,
        make_flash_image,
    )

from picokey_tools.flashfs import (
    FlashFormatError,
    FlashImage,
    FlashRecord,
    PhyMarker,
    parse_phymarker,
    parse_tlv,
)

BASE = 0x10000000
# Pico FIDO 8.2 固件的标准静态 FID（非备份内地址，不下发到运行时逻辑）。
EF_PIN = 0x1080
EF_KEY_DEV = 0xCC00


class PhyMarkerTests(unittest.TestCase):
    def test_valid_marker_at_default_address(self):
        image = make_flash_image([])
        marker = parse_phymarker(image)
        self.assertIsInstance(marker, PhyMarker)
        self.assertEqual(marker.addr, 0x10100000)
        self.assertEqual(marker.uid, TEST_UID)
        self.assertEqual(marker.serial_hash, TEST_SERIAL_HASH)
        self.assertEqual(hashlib.sha256(TEST_UID).digest(), TEST_SERIAL_HASH)
        self.assertEqual(marker.version, 1)
        self.assertEqual(marker.flags, 0)
        self.assertTrue(marker.crc_ok)

    def test_build_phymarker_length_and_layout(self):
        raw = build_phymarker(TEST_UID, version=2, flags=0x1234)
        self.assertEqual(len(raw), 24)
        self.assertIn(b"SYEKOCIP", raw[:8])
        marker = parse_phymarker(
            make_flash_image([], phymarker=raw)
        )
        self.assertEqual(marker.version, 2)
        self.assertEqual(marker.flags, 0x1234)
        self.assertTrue(marker.crc_ok)

    def test_fallback_search_unique_marker(self):
        image = bytearray(make_flash_image([]))
        marker_off = 0x100000
        image[marker_off : marker_off + 24] = b"\xff" * 24
        alt_off = 0x1E0000
        image[alt_off : alt_off + 24] = build_phymarker(TEST_UID, flags=0x00AA)
        marker = parse_phymarker(bytes(image))
        self.assertEqual(marker.addr, BASE + alt_off)
        self.assertTrue(marker.crc_ok)
        self.assertEqual(marker.flags, 0x00AA)
        self.assertEqual(marker.uid, TEST_UID)

    def test_crc_error_reported(self):
        bad = build_phymarker(TEST_UID, corrupt_crc=True)
        image = make_flash_image([], phymarker=bad)
        marker = parse_phymarker(image)
        self.assertEqual(marker.addr, 0x10100000)
        self.assertFalse(marker.crc_ok)
        self.assertEqual(marker.uid, TEST_UID)
        self.assertEqual(marker.serial_hash, TEST_SERIAL_HASH)

    def test_missing_marker_raises(self):
        image = make_flash_image([], marker=False)
        with self.assertRaises(FlashFormatError):
            parse_phymarker(image)


class FlashImageTests(unittest.TestCase):
    def test_bounds_2mib(self):
        image = FlashImage(make_flash_image([]))
        self.assertEqual(image.size, 2 * 1024 * 1024)
        self.assertEqual(image.end_flash, 0x10200000)
        self.assertEqual(image.end_rom_pool, 0x101FFFF4)
        self.assertEqual(image.start_rom_pool, 0x101FBFF4)
        self.assertEqual(image.end_data_pool, 0x101FBFEC)
        self.assertEqual(image.start_data_pool, 0x10100000)
        self.assertEqual(image.all_records, ())
        self.assertEqual(image.warnings, [])

    def test_synthetic_records_and_links(self):
        payloads = {
            0x1001: b"alpha",
            0x1002: b"beta-payload",
            0x1003: b"x" * 200,
        }
        records = [(fid, payload) for fid, payload in payloads.items()]
        persistent = [(0xE020, b"p" * 26)]
        raw = make_flash_image(records, persistent_records=persistent)
        mutable = bytearray(raw)
        image = FlashImage(mutable)
        # 输入不被修改
        self.assertEqual(bytes(mutable), raw)

        for fid, payload in payloads.items():
            self.assertEqual(image.get_file(fid), payload)
        self.assertEqual(image.get_file(0xE020), b"p" * 26)
        self.assertIsNone(image.get_file(0x1234))

        recs = image.all_records
        self.assertEqual([r.fid for r in recs], [0xE020, 0x1001, 0x1002, 0x1003])
        self.assertTrue(all(isinstance(r, FlashRecord) for r in recs))

        rom = image.get_record(0xE020)
        self.assertEqual(rom.region, "rom")
        self.assertEqual(rom.prev_ptr, image.end_rom_pool)
        self.assertEqual(rom.next_ptr, 0)
        self.assertEqual(image.warnings, [])

        data_recs = [r for r in recs if r.region == "data"]
        self.assertEqual(data_recs[0].prev_ptr, image.end_data_pool)
        self.assertEqual(data_recs[0].addr, image.end_data_pool - 12 - 5)
        for i, rec in enumerate(data_recs):
            self.assertEqual(rec.fid, list(payloads)[i])
            self.assertEqual(rec.prev_ptr, image.end_data_pool if i == 0 else data_recs[i - 1].addr)
            expected_next = data_recs[i + 1].addr if i + 1 < len(data_recs) else 0
            self.assertEqual(rec.next_ptr, expected_next)
            self.assertFalse(rec.orphan)
            self.assertFalse(rec.extended)
        self.assertEqual(image._u32(image.end_data_pool), data_recs[0].addr)

    def test_forced_extended_and_large_payload(self):
        big = bytes(i & 0xFF for i in range(0xFFFF + 123))
        records = [
            (0x2001, b"small-but-extended", True),
            (0x2002, b"legacy-short"),
            (0x2003, big),
        ]
        image = FlashImage(make_flash_image(records))
        r0 = image.get_record(0x2001)
        self.assertTrue(r0.extended)
        self.assertEqual(image.get_file(0x2001), b"small-but-extended")
        r1 = image.get_record(0x2002)
        self.assertFalse(r1.extended)
        r2 = image.get_record(0x2003)
        self.assertTrue(r2.extended)
        self.assertEqual(image.get_file(0x2003), big)

    def test_payload_just_below_extended_limit(self):
        payload = b"z" * 0xFFFE
        image = FlashImage(make_flash_image([(0x2100, payload)]))
        rec = image.get_record(0x2100)
        self.assertFalse(rec.extended)
        self.assertEqual(rec.length, 0xFFFE)
        self.assertEqual(image.get_file(0x2100), payload)

    def test_duplicate_fid_first_in_chain_wins(self):
        image = FlashImage(
            make_flash_image([(0x3001, b"newest"), (0x3002, b"other"), (0x3001, b"older")])
        )
        self.assertEqual(image.get_file(0x3001), b"newest")
        same_fid = [r for r in image.all_records if r.fid == 0x3001]
        self.assertEqual([r.payload for r in same_fid], [b"newest", b"older"])

    def test_persistent_region_takes_lookup_priority(self):
        image = FlashImage(
            make_flash_image(
                [(0x4001, b"dynamic")],
                persistent_records=[(0x4001, b"persistent")],
            )
        )
        self.assertEqual(image.get_file(0x4001), b"persistent")
        self.assertEqual(len(image.all_records), 2)

    def test_structure_does_not_expose_payload(self):
        secret_marker = b"SUPER-SECRET-PAYLOAD"
        image = FlashImage(make_flash_image([(0x5001, secret_marker)]))
        summary = image.structure()
        text = repr(summary)
        self.assertNotIn("SUPER-SECRET", text)
        self.assertNotIn("payload", summary["records"][0])
        self.assertEqual(summary["record_count"], 1)
        rec_info = summary["records"][0]
        self.assertEqual(rec_info["fid"], 0x5001)
        self.assertEqual(rec_info["length"], len(secret_marker))
        self.assertEqual(rec_info["region"], "data")
        self.assertFalse(rec_info["orphan"])
        self.assertIn("end_data_pool", summary)
        self.assertIn("start_rom_pool", summary)

    def test_corrupt_sentinel_recovers_orphan_chain(self):
        raw = bytearray(
            make_flash_image([(0x6001, b"first"), (0x6002, b"second")])
        )
        # 破坏 data 哨兵 next 指针，使主链不可用
        end_data_pool = 0x101FBFEC
        struct.pack_into("<I", raw, end_data_pool - BASE, 0xDEADBEEF)
        image = FlashImage(bytes(raw))
        self.assertIn("data", image.chain_errors)
        self.assertTrue(image.warnings)
        self.assertEqual(len(image.orphan_records), 2)
        self.assertEqual(image.get_file(0x6001), b"first")
        self.assertEqual(image.get_file(0x6002), b"second")
        self.assertTrue(all(r.orphan for r in image.orphan_records))
        # 兜底结果不写入有效链记录列表
        self.assertEqual(image.records, ())

    def test_corrupt_record_length_does_not_crash(self):
        raw = bytearray(make_flash_image([(0x6101, b"abc")]))
        end_data_pool = 0x101FBFEC
        head = struct.unpack_from("<I", raw, end_data_pool - BASE)[0]
        off = head - BASE
        struct.pack_into("<H", raw, off + 10, 0x00FF)  # 越界长度
        image = FlashImage(bytes(raw))
        self.assertTrue(image.warnings)
        self.assertIsNone(image.get_file(0x6101))
        self.assertEqual(image.orphan_records, ())

    def test_corrupt_next_pointer_raises_chain_error_not_crash(self):
        raw = bytearray(make_flash_image([(0x6201, b"abc")]))
        end_data_pool = 0x101FBFEC
        head = struct.unpack_from("<I", raw, end_data_pool - BASE)[0]
        off = head - BASE
        struct.pack_into("<I", raw, off, head)  # 自环/未向低地址
        image = FlashImage(bytes(raw))
        self.assertIn("data", image.chain_errors)
        self.assertTrue(image.warnings)

    def test_invalid_small_image_raises(self):
        with self.assertRaises(FlashFormatError):
            FlashImage(b"\xff" * 16)


def _tlv_len(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    if length < 256:
        return bytes([0x81, length])
    return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])


class TlvTests(unittest.TestCase):
    def test_simple_tlvs(self):
        data = b"\x71\x03abc\x7a\x00\x73\x04wxyz"
        self.assertEqual(
            parse_tlv(data),
            [(0x71, b"abc"), (0x7A, b""), (0x73, b"wxyz")],
        )

    def test_length_forms(self):
        for length in (0, 1, 127, 128, 255, 256, 300, 1024):
            value = bytes((i + 1) % 251 for i in range(length))
            encoded = b"\x71" + _tlv_len(length) + value
            self.assertEqual(parse_tlv(encoded), [(0x71, value)])

        # 手工确认 0x81 / 0x82 字节布局
        self.assertEqual(parse_tlv(b"\x71\x81\x80" + b"a" * 128), [(0x71, b"a" * 128)])
        self.assertEqual(
            parse_tlv(b"\x71\x82\x01\x00" + b"b" * 256), [(0x71, b"b" * 256)]
        )

    def test_multi_byte_tag(self):
        data = b"\x7f\x10\x02hi\x9f\x01\x01z"
        self.assertEqual(
            parse_tlv(data),
            [(0x7F10, b"hi"), (0x9F01, b"z")],
        )

    def test_trailing_single_byte_tag_zero_length(self):
        self.assertEqual(parse_tlv(b"\x71\x02ab\x7a"), [(0x71, b"ab"), (0x7A, b"")])
        self.assertEqual(parse_tlv(b"\x7a"), [(0x7A, b"")])
        self.assertEqual(parse_tlv(b""), [])

    def test_truncated_inputs_raise(self):
        cases = [
            b"\x7f",            # 双字节 tag 截断
            b"\x7f\x10",        # 双字节 tag 缺长度
            b"\x71\x81",        # 0x81 缺长度字节
            b"\x71\x82\x01",    # 0x82 缺第二个长度字节
            b"\x71\x82\x00\x02a",  # 值不足
            b"\x71\x05ab",      # 普通长度值不足
        ]
        for case in cases:
            with self.assertRaises(FlashFormatError, msg=f"case={case.hex()}"):
                parse_tlv(case)


@unittest.skipUnless(
    os.environ.get("PICOKEY_FLASH_TEST_BIN"),
    "设置 PICOKEY_FLASH_TEST_BIN 后运行真实备份结构测试",
)
class RealBackupStructureTests(unittest.TestCase):
    def test_real_backup_structure(self):
        path = os.environ["PICOKEY_FLASH_TEST_BIN"]
        with open(path, "rb") as f:
            data = f.read()
        self.assertEqual(len(data), 2 * 1024 * 1024)

        marker = parse_phymarker(data)
        self.assertTrue(marker.crc_ok)
        self.assertEqual(len(marker.uid), 8)
        self.assertEqual(marker.serial_hash, hashlib.sha256(marker.uid).digest())

        image = FlashImage(data)
        self.assertFalse(image.chain_errors)
        self.assertTrue(image.all_records)

        ef_pin = image.get_file(EF_PIN)
        self.assertIsNotNone(ef_pin)
        self.assertEqual(len(ef_pin), 35)

        ef_keydev = image.get_file(EF_KEY_DEV)
        self.assertIsNotNone(ef_keydev)
        self.assertEqual(len(ef_keydev), 61)
        self.assertEqual(ef_keydev[0], 0x03)

        has_pkoc = any(r.payload[:4] == b"PKOC" for r in image.all_records)
        has_pkor = any(r.payload[:4] == b"PKOR" for r in image.all_records)
        self.assertTrue(has_pkoc)
        self.assertTrue(has_pkor)


if __name__ == "__main__":
    unittest.main()
