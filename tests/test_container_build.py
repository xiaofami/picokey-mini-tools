"""T2: 容器构建器、Flash 链追加器与 UF2 输出测试。"""
from __future__ import annotations

import hashlib
import struct
import unittest

try:  # unittest discover -s tests
    from synth import make_flash_image
except ImportError:  # pragma: no cover
    from tests.synth import make_flash_image

from picokey_tools import container_build as cb
from picokey_tools import containers as ct
from picokey_tools import oath_extract as oe
from picokey_tools.flash_patch import (
    DATA_POOL_RESERVED_END,
    DATA_POOL_RESERVED_SIZE,
    FLASH_SECTOR_SIZE,
    PHY_MARKER_ADDR,
    RP2040_FAMILY_ID,
    UF2_BLOCK_SIZE,
    UF2_FLAG_FAMILY_ID_PRESENT,
    UF2_MAGIC_END,
    UF2_MAGIC_START0,
    UF2_MAGIC_START1,
    FlashPatchError,
    append_records,
    decode_uf2,
    encode_uf2,
)
from picokey_tools.flashfs import FlashImage, parse_tlv

BASE = 0x10000000
END_DATA_POOL = 0x101FBFEC  # 2 MiB 镜像 data 哨兵地址
END_ROM_POOL = 0x101FFFF4
IMAGE_SIZE = 2 * 1024 * 1024
MARKER_OFFSET = PHY_MARKER_ADDR - BASE

KBASE = hashlib.sha256(b"t2-test-kbase").digest()
KEYDEV = hashlib.sha256(b"t2-test-keydev").digest()
WRONG_ROOT = hashlib.sha256(b"t2-test-wrong-root").digest()
RESIDENT_POLICY_HASH = ct.resident_policy_hash()


def _make_descriptors():
    """构造覆盖 protection=1/2/3 与 transaction_group 的 descriptor 集合。"""
    return [
        ct.ObjectDescriptor(
            object_type=3,
            object_tag=0,
            generation=1,
            logical_size=6,
            record_id=0xD303,
            stored_size=6,
            policy_id=ct.FIDO_RESIDENT_POLICY_ID,
            key_domain=0,
            protection=ct.FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL,
            flags=ct.FILE_OBJECT_FLAG_MUTABLE,
        ),
        ct.ObjectDescriptor(
            object_type=1,
            object_tag=0,
            generation=1,
            logical_size=32,
            record_id=0xD301,
            stored_size=32,
            policy_id=ct.FIDO_RESIDENT_POLICY_ID,
            key_domain=0,
            protection=ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
            flags=0,
        ),
        ct.ObjectDescriptor(
            object_type=2,
            object_tag=0,
            generation=1,
            logical_size=41,
            record_id=0xD302,
            stored_size=41,
            policy_id=ct.FIDO_RESIDENT_POLICY_ID,
            key_domain=0,
            protection=ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
            flags=(
                ct.FILE_OBJECT_FLAG_MUTABLE
                | ct.FILE_OBJECT_FLAG_NON_EXPORTABLE
                | ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP
            ),
            transaction_group=1,
        ),
    ]


def _build_manifest(container_id=7, generation=2, previous_generation=1):
    return cb.build_pkoc_manifest(
        _make_descriptors(),
        KBASE,
        ct.FIDO_OBJECT_NAMESPACE,
        ct.FIDO_RESIDENT_CONTAINER_KIND,
        container_id,
        generation=generation,
        previous_generation=previous_generation,
        flags=0x0003,
    )


def _assert_bytes_equal_except(original, patched, allowed_ranges):
    """断言 allowed_ranges（文件 offset 半开区间）之外的所有字节完全一致。"""
    assert len(original) == len(patched)
    ranges = sorted((int(start), int(end)) for start, end in allowed_ranges)
    merged = []
    for start, end in ranges:
        if start < 0 or end > len(original) or start > end:
            raise AssertionError("非法允许范围")
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    pos = 0
    for start, end in merged:
        if original[pos:start] != patched[pos:start]:
            raise AssertionError(f"范围外字节被修改: offset {pos}..{start}")
        pos = end
    if original[pos:] != patched[pos:]:
        raise AssertionError(f"范围外字节被修改: offset {pos}..{len(original)}")


class CborEncoderTests(unittest.TestCase):
    def test_uint_negint_exact_encoding(self):
        self.assertEqual(cb.encode_cbor(0), b"\x00")
        self.assertEqual(cb.encode_cbor(23), b"\x17")
        self.assertEqual(cb.encode_cbor(24), b"\x18\x18")
        self.assertEqual(cb.encode_cbor(256), b"\x19\x01\x00")
        self.assertEqual(cb.encode_cbor(0x10000), b"\x1a\x00\x01\x00\x00")
        self.assertEqual(cb.encode_cbor(1 << 32), b"\x1b\x00\x00\x00\x01\x00\x00\x00\x00")
        # COSE 使用的负整数 -1/-2/-3 -> major type 1 argument 0/1/2
        self.assertEqual(cb.encode_cbor(-1), b"\x20")
        self.assertEqual(cb.encode_cbor(-2), b"\x21")
        self.assertEqual(cb.encode_cbor(-3), b"\x22")
        self.assertEqual(cb.encode_cbor(-24), b"\x37")
        self.assertEqual(cb.encode_cbor(-25), b"\x38\x18")
        self.assertEqual(cb.encode_cbor(-(1 << 64)), b"\x3b\xff\xff\xff\xff\xff\xff\xff\xff")

    def test_simple_types_definite_containers_and_roundtrip(self):
        self.assertEqual(cb.encode_cbor(True), b"\xf5")
        self.assertEqual(cb.encode_cbor(False), b"\xf4")
        self.assertEqual(cb.encode_cbor(None), b"\xf6")
        self.assertEqual(cb.encode_cbor(b"\x00\xff"), b"\x42\x00\xff")
        self.assertEqual(cb.encode_cbor("hi"), b"\x62hi")

        # definite list / map（永不输出 0x9f / 0xbf）
        self.assertEqual(cb.encode_cbor([1, 2, 3]), b"\x83\x01\x02\x03")
        self.assertEqual(
            cb.encode_cbor({"a": 1, "b": 2}),
            b"\xa2\x61a\x01\x61b\x02",
        )
        self.assertEqual(cb.encode_cbor({}), b"\xa0")
        self.assertEqual(cb.encode_cbor([]), b"\x80")

        value = {
            1: 2,
            3: -7,
            -1: 1,
            -2: b"\x01\x02",
            -3: b"\x03" * 32,
            "names": ["a", "b", None, True, False],
            4: bytes(range(256)) * 2,
            "big": (1 << 63) + 7,
            -9: -(1 << 63),
        }
        encoded = cb.encode_cbor(value)
        self.assertEqual(encoded[0] >> 5, 5)
        self.assertEqual(ct.decode_cbor(encoded), value)

    def test_unsupported_types_rejected(self):
        for bad in (1.5, {1, 2}, object()):
            with self.assertRaises(TypeError):
                cb.encode_cbor(bad)
        with self.assertRaises(TypeError):
            cb.encode_cbor({1.5: 2})
        with self.assertRaises(ValueError):
            cb.encode_cbor(1 << 64)
        with self.assertRaises(ValueError):
            cb.encode_cbor(-(1 << 64) - 1)


class TlvEncoderTests(unittest.TestCase):
    def test_roundtrip_tags_and_length_forms(self):
        for tag in (0x71, 0x73, 0x78, 0x7A, 0x7F10, 0x9F01):
            for length in (0, 1, 127, 128, 255, 256, 1024):
                value = bytes((i + 1) % 251 for i in range(length))
                encoded = cb.encode_tlv(tag, value)
                self.assertEqual(parse_tlv(encoded), [(tag, value)])

    def test_exact_header_layout(self):
        self.assertEqual(cb.encode_tlv(0x71, b"abc"), b"\x71\x03abc")
        self.assertEqual(cb.encode_tlv(0x71, b"a" * 128)[:3], b"\x71\x81\x80")
        self.assertEqual(
            cb.encode_tlv(0x71, b"a" * 256)[:4], b"\x71\x82\x01\x00"
        )
        self.assertEqual(cb.encode_tlv(0x7F10, b"hi"), b"\x7f\x10\x02hi")
        self.assertEqual(cb.encode_tlv(0x9F01, b"z"), b"\x9f\x01\x01z")

    def test_oath_tlv_combination_roundtrip(self):
        payload = b"".join(
            (
                cb.encode_tlv(oe.TAG_NAME, b"acct:user"),
                cb.encode_tlv(oe.TAG_KEY, b"\x21\x06secret-bytes"),
                cb.encode_tlv(oe.TAG_PROPERTY, b"\x02"),
                cb.encode_tlv(oe.TAG_IMF, (5).to_bytes(8, "big")),
            )
        )
        self.assertEqual(
            parse_tlv(payload),
            [
                (oe.TAG_NAME, b"acct:user"),
                (oe.TAG_KEY, b"\x21\x06secret-bytes"),
                (oe.TAG_PROPERTY, b"\x02"),
                (oe.TAG_IMF, (5).to_bytes(8, "big")),
            ],
        )

    def test_reject_invalid_tag_or_value(self):
        for tag in (0x1F, 0x100, 0x10000, -1):
            with self.assertRaises(ValueError):
                cb.encode_tlv(tag, b"x")
        with self.assertRaises(TypeError):
            cb.encode_tlv(True, b"x")
        with self.assertRaises(TypeError):
            cb.encode_tlv(0x71, "not-bytes")
        with self.assertRaises(ValueError):
            cb.encode_tlv(0x71, b"a" * 0x10000)


class ManifestBuilderTests(unittest.TestCase):
    def test_build_and_verify_manifest(self):
        raw = _build_manifest()
        manifest = ct.parse_manifest(raw, root=KBASE, verify=True)
        self.assertEqual(manifest.flags, 0x0003)
        self.assertEqual(manifest.namespace_id, ct.FIDO_OBJECT_NAMESPACE)
        self.assertEqual(manifest.container_kind, ct.FIDO_RESIDENT_CONTAINER_KIND)
        self.assertEqual(manifest.container_id, 7)
        self.assertEqual(manifest.generation, 2)
        self.assertEqual(manifest.previous_generation, 1)
        self.assertEqual(manifest.object_count, 3)
        self.assertEqual(manifest.total_size, len(raw))
        self.assertEqual(len(raw), 32 + 3 * 36 + 16)
        self.assertEqual([d.object_type for d in manifest.objects], [1, 2, 3])
        by_type = {d.object_type: d for d in manifest.objects}
        self.assertEqual(by_type[1].protection, 1)
        self.assertEqual(by_type[2].protection, 2)
        self.assertEqual(
            by_type[2].flags,
            ct.FILE_OBJECT_FLAG_MUTABLE
            | ct.FILE_OBJECT_FLAG_NON_EXPORTABLE
            | ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP,
        )
        self.assertEqual(by_type[2].transaction_group, 1)
        self.assertEqual(by_type[3].protection, 3)
        self.assertEqual(by_type[1].record_id, 0xD301)
        self.assertEqual(by_type[1].logical_size, 32)
        self.assertEqual(by_type[1].stored_size, 32)
        self.assertEqual(by_type[1].policy_id, ct.FIDO_RESIDENT_POLICY_ID)
        self.assertEqual(by_type[1].key_domain, 0)

        # 错误根 / 篡改 tag 必须被拒绝
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.parse_manifest(raw, root=WRONG_ROOT, verify=True)
        tampered = bytearray(raw)
        tampered[-1] ^= 0x01
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.parse_manifest(bytes(tampered), root=KBASE, verify=True)

    def test_defaults_and_dict_descriptors_sorted_by_type_tag(self):
        objects = [
            {"object_type": 2, "object_tag": 1, "record_id": 0x100, "logical_size": 3, "stored_size": 3},
            {"object_type": 1, "object_tag": 0, "record_id": 0x101, "logical_size": 3, "stored_size": 3},
            {"object_type": 2, "object_tag": 0, "record_id": 0x102, "logical_size": 3, "stored_size": 3},
        ]
        raw = cb.build_pkoc_manifest(
            objects,
            KBASE,
            ct.FIDO_OBJECT_NAMESPACE,
            ct.FIDO_RESIDENT_CONTAINER_KIND,
            0,
        )
        manifest = ct.parse_manifest(raw, root=KBASE, verify=True)
        self.assertEqual(manifest.generation, 1)
        self.assertEqual(manifest.previous_generation, 0)
        self.assertEqual(manifest.flags, 0)
        self.assertEqual(
            [(d.object_type, d.object_tag) for d in manifest.objects],
            [(1, 0), (2, 0), (2, 1)],
        )
        self.assertEqual(manifest.objects[0].protection, 1)
        self.assertEqual(manifest.objects[0].generation, 1)
        self.assertEqual(manifest.objects[0].policy_id, ct.FIDO_RESIDENT_POLICY_ID)

    def test_manifest_validation_rejects_bad_inputs(self):
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkoc_manifest(
                [],
                KBASE,
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
            )
        too_many = [
            ct.ObjectDescriptor(
                object_type=i + 1,
                record_id=0x200 + i,
                generation=1,
                logical_size=1,
                stored_size=1,
            )
            for i in range(9)
        ]
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkoc_manifest(
                too_many,
                KBASE,
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
            )
        dup = [
            ct.ObjectDescriptor(object_type=1, record_id=0x201, generation=1, logical_size=1, stored_size=1),
            ct.ObjectDescriptor(object_type=1, record_id=0x202, generation=1, logical_size=1, stored_size=1),
        ]
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkoc_manifest(
                dup,
                KBASE,
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
            )
        bad_desc_cases = [
            {"object_type": 0, "record_id": 0x201, "generation": 1, "logical_size": 1, "stored_size": 1},
            {"object_type": 0xFFFF, "record_id": 0x201, "generation": 1, "logical_size": 1, "stored_size": 1},
            {"object_type": 1, "record_id": 0, "generation": 1, "logical_size": 1, "stored_size": 1},
            {"object_type": 1, "record_id": 0x201, "generation": 0, "logical_size": 1, "stored_size": 1},
            {"object_type": 1, "record_id": 0x201, "generation": 1, "logical_size": 1, "stored_size": 1, "protection": 4},
            {"object_type": 1, "record_id": 0x201, "generation": 1, "logical_size": 1, "stored_size": 1, "flags": 0x40},
            {"object_type": 1, "record_id": 0x201, "generation": 1, "logical_size": 1, "stored_size": 1, "flags": ct.FILE_OBJECT_FLAG_INLINE},
            {
                "object_type": 1,
                "record_id": 0x201,
                "generation": 1,
                "logical_size": 1,
                "stored_size": 1,
                "flags": ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP,
                "transaction_group": 0,
            },
            {
                "object_type": 1,
                "record_id": 0x201,
                "generation": 1,
                "logical_size": 1,
                "stored_size": 1,
                "extension_offset": 32,
                "extension_size": 4,
            },
        ]
        for spec in bad_desc_cases:
            with self.assertRaises(ct.ContainerFormatError, msg=str(spec)):
                cb.build_pkoc_manifest(
                    [spec],
                    KBASE,
                    ct.FIDO_OBJECT_NAMESPACE,
                    ct.FIDO_RESIDENT_CONTAINER_KIND,
                    0,
                )
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkoc_manifest(
                _make_descriptors(),
                KBASE,
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
                generation=1,
                previous_generation=1,
            )
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkoc_manifest(
                _make_descriptors(),
                KBASE,
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
                generation=0,
                previous_generation=0,
            )
        with self.assertRaises((ct.ContainerFormatError, TypeError)):
            cb.build_pkoc_manifest(
                _make_descriptors(),
                b"short",
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
            )
        with self.assertRaises((ct.ContainerFormatError, TypeError)):
            cb.build_pkoc_manifest(
                _make_descriptors(),
                "not-bytes",
                ct.FIDO_OBJECT_NAMESPACE,
                ct.FIDO_RESIDENT_CONTAINER_KIND,
                0,
            )


class RecordBuilderTests(unittest.TestCase):
    def setUp(self):
        self.manifest_raw = _build_manifest()
        self.manifest = ct.parse_manifest(self.manifest_raw, root=KBASE, verify=True)
        self.descriptors = {d.object_type: d for d in self.manifest.objects}
        self.plaintexts = {
            1: bytes(range(32)),
            2: bytes(range(41)),  # 41 字节，匹配 descriptor logical/stored_size
            3: b"\x00\x01\x00\x00\x00\x00",
        }
        self.roots = ct.RootCandidate(
            name="primary",
            namespace_id=ct.FIDO_OBJECT_NAMESPACE,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
        )

    def _record_for(self, object_type, *, root=None, policy_hash=None, manifest_info=None):
        desc = self.descriptors[object_type]
        plaintext = self.plaintexts[object_type]
        if root is None:
            root = KEYDEV if desc.protection >= 2 else KBASE
        if policy_hash is None:
            policy_hash = RESIDENT_POLICY_HASH
        if manifest_info is None:
            manifest_info = self.manifest
        return cb.build_pkor_record(
            plaintext, manifest_info, desc, policy_hash, root
        )

    def test_build_parse_and_unseal_protection_1_2_3(self):
        for object_type in (1, 2, 3):
            desc = self.descriptors[object_type]
            plaintext = self.plaintexts[object_type]
            raw = self._record_for(object_type)
            self.assertEqual(len(raw), 40 + len(plaintext) + 16)
            self.assertEqual(raw[:4], b"PKOR")
            self.assertEqual(raw[4], 1)
            self.assertEqual(raw[5], desc.protection)
            self.assertEqual(struct.unpack_from(">H", raw, 6)[0], 40)
            info = ct.parse_record(raw, self.manifest, desc)
            self.assertEqual(info.record_id, desc.record_id)
            self.assertEqual(info.stored_size, desc.stored_size)
            self.assertEqual(info.logical_size, desc.logical_size)
            self.assertEqual(info.generation, desc.generation)
            expected_nonce = struct.pack(">QI", desc.record_id, desc.generation)
            self.assertEqual(info.nonce, expected_nonce)
            self.assertEqual(raw[28:40], expected_nonce)

            unsealed = ct.unseal_record(
                raw, self.manifest, desc, self.roots, RESIDENT_POLICY_HASH
            )
            self.assertEqual(unsealed, plaintext)
            if desc.protection == 1:
                self.assertEqual(raw[40 : 40 + len(plaintext)], plaintext)
            else:
                self.assertNotEqual(raw[40 : 40 + len(plaintext)], plaintext)

    def test_manifest_info_dict_and_raw_bytes_supported(self):
        desc = self.descriptors[1]
        plaintext = self.plaintexts[1]
        fields = {
            "namespace_id": self.manifest.namespace_id,
            "container_kind": self.manifest.container_kind,
            "container_id": self.manifest.container_id,
        }
        for manifest_info in (fields, self.manifest_raw, self.manifest):
            raw = cb.build_pkor_record(
                plaintext, manifest_info, desc, RESIDENT_POLICY_HASH, KBASE
            )
            self.assertEqual(
                ct.unseal_record(
                    raw, self.manifest, desc, self.roots, RESIDENT_POLICY_HASH
                ),
                plaintext,
            )

    def test_wrong_root_policy_and_tamper_rejected(self):
        # protection=1：错误 public root 或错误 policy hash/tag 拒绝
        desc1 = self.descriptors[1]
        raw1 = self._record_for(1)
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(
                raw1,
                self.manifest,
                desc1,
                ct.RootCandidate(
                    name="bad",
                    namespace_id=ct.FIDO_OBJECT_NAMESPACE,
                    manifest_root=KBASE,
                    public_root=WRONG_ROOT,
                    secret_root=KEYDEV,
                ),
                RESIDENT_POLICY_HASH,
            )
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(
                raw1, self.manifest, desc1, self.roots, b"\x00" * 16
            )
        bad_root_record = self._record_for(1, root=WRONG_ROOT)
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(
                bad_root_record,
                self.manifest,
                desc1,
                self.roots,
                RESIDENT_POLICY_HASH,
            )

        # protection=2/3：错误 secret root、错误 policy hash、篡改密文/tag 拒绝
        for object_type in (2, 3):
            desc = self.descriptors[object_type]
            raw = self._record_for(object_type)
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    raw,
                    self.manifest,
                    desc,
                    ct.RootCandidate(
                        name="bad",
                        namespace_id=ct.FIDO_OBJECT_NAMESPACE,
                        manifest_root=KBASE,
                        public_root=KBASE,
                        secret_root=WRONG_ROOT,
                    ),
                    RESIDENT_POLICY_HASH,
                )
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    raw, self.manifest, desc, self.roots, b"\x11" * 16
                )
            bad_root_record = self._record_for(object_type, root=WRONG_ROOT)
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    bad_root_record,
                    self.manifest,
                    desc,
                    self.roots,
                    RESIDENT_POLICY_HASH,
                )

            tampered_payload = bytearray(raw)
            tampered_payload[40] ^= 0x01
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    bytes(tampered_payload),
                    self.manifest,
                    desc,
                    self.roots,
                    RESIDENT_POLICY_HASH,
                )
            tampered_tag = bytearray(raw)
            tampered_tag[-1] ^= 0x01
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    bytes(tampered_tag),
                    self.manifest,
                    desc,
                    self.roots,
                    RESIDENT_POLICY_HASH,
                )

        # protection=1 篡改 payload/tag 也拒绝
        tampered1 = bytearray(raw1)
        tampered1[40] ^= 0x01
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(
                bytes(tampered1),
                self.manifest,
                desc1,
                self.roots,
                RESIDENT_POLICY_HASH,
            )
        tampered1_tag = bytearray(raw1)
        tampered1_tag[-1] ^= 0x01
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(
                bytes(tampered1_tag),
                self.manifest,
                desc1,
                self.roots,
                RESIDENT_POLICY_HASH,
            )

    def test_aad_binding_rejects_other_manifest_and_descriptor(self):
        # 同一 root 但不同 container_id 的 manifest：record AAD 绑定失败
        other_manifest_raw = cb.build_pkoc_manifest(
            _make_descriptors(),
            KBASE,
            ct.FIDO_OBJECT_NAMESPACE,
            ct.FIDO_RESIDENT_CONTAINER_KIND,
            8,
            generation=2,
            previous_generation=1,
            flags=0x0003,
        )
        other_manifest = ct.parse_manifest(
            other_manifest_raw, root=KBASE, verify=True
        )
        other_descriptors = {d.object_type: d for d in other_manifest.objects}
        for object_type in (1, 2):
            desc = self.descriptors[object_type]
            raw = self._record_for(object_type)
            other_desc = other_descriptors[object_type]
            self.assertEqual(desc.record_id, other_desc.record_id)
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    raw,
                    other_manifest,
                    other_desc,
                    self.roots,
                    RESIDENT_POLICY_HASH,
                )

        # descriptor 字段不匹配：parse_record 抛格式错误
        desc1 = self.descriptors[1]
        raw1 = self._record_for(1)
        wrong_desc = ct.ObjectDescriptor(
            object_type=desc1.object_type,
            object_tag=desc1.object_tag,
            generation=desc1.generation,
            logical_size=desc1.logical_size,
            record_id=desc1.record_id + 1,
            stored_size=desc1.stored_size,
            policy_id=desc1.policy_id,
            key_domain=desc1.key_domain,
            protection=desc1.protection,
            flags=desc1.flags,
        )
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_record(raw1, self.manifest, wrong_desc)

    def test_build_record_validation(self):
        desc = self.descriptors[1]
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkor_record(
                b"short", self.manifest, desc, RESIDENT_POLICY_HASH, KBASE
            )
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkor_record(
                self.plaintexts[1],
                self.manifest,
                desc,
                b"\x00" * 15,
                KBASE,
            )
        with self.assertRaises((ct.ContainerFormatError, TypeError)):
            cb.build_pkor_record(
                self.plaintexts[1],
                self.manifest,
                desc,
                RESIDENT_POLICY_HASH,
                b"short",
            )
        with self.assertRaises(ct.ContainerFormatError):
            cb.build_pkor_record(
                self.plaintexts[1],
                {"namespace_id": 1, "container_kind": 1},
                desc,
                RESIDENT_POLICY_HASH,
                KBASE,
            )

    def test_constants_reference_existing_modules(self):
        self.assertEqual(cb.FIDO_OBJECT_NAMESPACE, ct.FIDO_OBJECT_NAMESPACE)
        self.assertEqual(cb.FIDO_RESIDENT_POLICY_ID, ct.FIDO_RESIDENT_POLICY_ID)
        self.assertEqual(cb.FILE_OBJECT_MANIFEST_HEADER_SIZE, 32)
        self.assertEqual(cb.FILE_OBJECT_DESCRIPTOR_SIZE, 36)
        self.assertEqual(cb.FILE_OBJECT_RECORD_HEADER_SIZE, 40)
        self.assertEqual(cb.FILE_OBJECT_AUTH_TAG_SIZE, 16)
        self.assertEqual(cb.OATH_POLICY_HASH, oe.OATH_POLICY_HASH)
        self.assertEqual(cb.FIDO_OATH_CONTAINER_KIND, oe.FIDO_OATH_CONTAINER_KIND)
        self.assertEqual(cb.FIDO_OATH_POLICY_ID, oe.FIDO_OATH_POLICY_ID)


class FlashAppendTests(unittest.TestCase):
    def test_append_to_empty_pool(self):
        original = make_flash_image([])
        input_copy = bytearray(original)
        patched = append_records(
            input_copy, [(0x1111, b"hello"), (0x2222, b"world")]
        )
        # 输入 bytearray 不被修改
        self.assertEqual(bytes(input_copy), original)
        self.assertEqual(len(patched), IMAGE_SIZE)
        # marker 与保留区字节保留
        self.assertEqual(
            patched[MARKER_OFFSET : MARKER_OFFSET + 24],
            original[MARKER_OFFSET : MARKER_OFFSET + 24],
        )
        self.assertEqual(
            patched[MARKER_OFFSET : MARKER_OFFSET + DATA_POOL_RESERVED_SIZE],
            original[MARKER_OFFSET : MARKER_OFFSET + DATA_POOL_RESERVED_SIZE],
        )

        flash = FlashImage(patched)
        self.assertFalse(flash.chain_errors)
        data = [r for r in flash.records if r.region == FlashImage.REGION_DATA]
        self.assertEqual([r.fid for r in data], [0x1111, 0x2222])
        self.assertEqual(flash.get_file(0x1111), b"hello")
        self.assertEqual(flash.get_file(0x2222), b"world")
        self.assertEqual(data[0].prev_ptr, flash.end_data_pool)
        self.assertEqual(data[0].next_ptr, data[1].addr)
        self.assertEqual(data[1].prev_ptr, data[0].addr)
        self.assertEqual(data[1].next_ptr, 0)
        self.assertGreater(data[0].addr, data[1].addr)
        self.assertEqual(data[0].addr, END_DATA_POOL - 12 - len(b"hello"))
        self.assertEqual(
            data[1].addr, data[0].addr - 12 - len(b"world")
        )
        self.assertEqual(
            struct.unpack_from("<I", patched, END_DATA_POOL - BASE)[0],
            data[0].addr,
        )

        allowed = [
            (data[0].addr - BASE, data[0].addr - BASE + 12 + len(b"hello")),
            (data[1].addr - BASE, data[1].addr - BASE + 12 + len(b"world")),
            (END_DATA_POOL - BASE, END_DATA_POOL - BASE + 4),
        ]
        _assert_bytes_equal_except(original, patched, allowed)

    def test_append_to_non_empty_chain_updates_tail_next_only(self):
        original = make_flash_image(
            [
                (0x3001, b"old-head"),
                (0x3002, b"old-middle-payload"),
                (0x3003, b"old-tail"),
            ],
            persistent_records=[(0xE020, b"persist-payload")],
        )
        input_bytes = bytearray(original)
        patched = append_records(
            input_bytes,
            [(0x4001, b"new-a"), (0x4002, b"new-b" * 10)],
        )
        self.assertEqual(bytes(input_bytes), original)

        orig_flash = FlashImage(original)
        flash = FlashImage(patched)
        self.assertFalse(flash.chain_errors)
        orig_data = [
            r for r in orig_flash.records if r.region == FlashImage.REGION_DATA
        ]
        data = [r for r in flash.records if r.region == FlashImage.REGION_DATA]
        self.assertEqual(
            [r.fid for r in data],
            [0x3001, 0x3002, 0x3003, 0x4001, 0x4002],
        )
        self.assertEqual(
            [r.fid for r in data[:3]], [r.fid for r in orig_data]
        )

        # 旧记录 payload 与地址/前驱不变；原链尾只有 next 4 字节变化
        for old in orig_data:
            self.assertEqual(flash.get_file(old.fid), old.payload)
        old_tail = orig_data[-1]
        new_tail = data[2]
        self.assertEqual(new_tail.addr, old_tail.addr)
        self.assertEqual(new_tail.prev_ptr, old_tail.prev_ptr)
        self.assertEqual(new_tail.payload, old_tail.payload)
        self.assertEqual(new_tail.next_ptr, data[3].addr)
        tail_off = old_tail.addr - BASE
        orig_tail_raw = original[tail_off : tail_off + 12 + len(old_tail.payload)]
        new_tail_raw = patched[tail_off : tail_off + 12 + len(old_tail.payload)]
        self.assertEqual(orig_tail_raw[4:], new_tail_raw[4:])
        self.assertNotEqual(orig_tail_raw[:4], new_tail_raw[:4])

        # 新记录 prev/next 与地址单调递减
        first_new, second_new = data[3], data[4]
        self.assertEqual(first_new.prev_ptr, old_tail.addr)
        self.assertEqual(first_new.next_ptr, second_new.addr)
        self.assertEqual(second_new.prev_ptr, first_new.addr)
        self.assertEqual(second_new.next_ptr, 0)
        self.assertLess(first_new.addr, old_tail.addr)
        self.assertLess(second_new.addr, first_new.addr)
        # sentinel head 不变
        self.assertEqual(
            struct.unpack_from("<I", patched, END_DATA_POOL - BASE)[0],
            orig_data[0].addr,
        )
        # ROM/persistent 池记录保留
        self.assertEqual(flash.get_file(0xE020), b"persist-payload")
        self.assertEqual(
            patched[MARKER_OFFSET : MARKER_OFFSET + 24],
            original[MARKER_OFFSET : MARKER_OFFSET + 24],
        )

        allowed = [
            (old_tail.addr - BASE, old_tail.addr - BASE + 4),
            (
                first_new.addr - BASE,
                first_new.addr - BASE + 12 + len(b"new-a"),
            ),
            (
                second_new.addr - BASE,
                second_new.addr - BASE + 12 + len(b"new-b" * 10),
            ),
        ]
        _assert_bytes_equal_except(original, patched, allowed)

    def test_extended_length_header_threshold(self):
        payload_legacy = b"L" * 0xFFFE
        payload_extended = b"E" * 0xFFFF
        original = make_flash_image([])
        patched = append_records(
            original,
            [(0x2100, payload_legacy), (0x2101, payload_extended)],
        )
        flash = FlashImage(patched)
        self.assertFalse(flash.chain_errors)
        rec_legacy = flash.get_record(0x2100)
        rec_extended = flash.get_record(0x2101)
        self.assertIsNotNone(rec_legacy)
        self.assertIsNotNone(rec_extended)
        self.assertFalse(rec_legacy.extended)
        self.assertTrue(rec_extended.extended)
        self.assertEqual(flash.get_file(0x2100), payload_legacy)
        self.assertEqual(flash.get_file(0x2101), payload_extended)

        legacy_off = rec_legacy.addr - BASE
        self.assertEqual(
            struct.unpack_from("<H", patched, legacy_off + 10)[0], 0xFFFE
        )
        extended_off = rec_extended.addr - BASE
        self.assertEqual(
            struct.unpack_from("<H", patched, extended_off + 10)[0], 0xFFFF
        )
        self.assertEqual(
            struct.unpack_from("<I", patched, extended_off + 12)[0], 0xFFFF
        )
        self.assertEqual(rec_extended.prev_ptr, rec_legacy.addr)
        self.assertEqual(rec_legacy.next_ptr, rec_extended.addr)
        self.assertEqual(rec_extended.next_ptr, 0)

    def test_reject_empty_duplicate_existing_and_invalid_fid(self):
        original = make_flash_image(
            [(0x3001, b"a")], persistent_records=[(0xE020, b"p")]
        )
        with self.assertRaises(FlashPatchError):
            append_records(original, [])
        with self.assertRaises(FlashPatchError):
            append_records(original, [(0x5001, b"x"), (0x5001, b"y")])
        for existing in (0x3001, 0xE020):
            with self.assertRaises(FlashPatchError):
                append_records(original, [(existing, b"x")])
        for bad_fid in (0, 0xFFFF, -1):
            with self.assertRaises(FlashPatchError):
                append_records(original, [(bad_fid, b"x")])
        with self.assertRaises(TypeError):
            append_records(original, [(0x5001, "not-bytes")])
        with self.assertRaises(TypeError):
            append_records(original, [(True, b"x")])

    def test_reject_existing_orphan_fid_and_overlap(self):
        raw = bytearray(make_flash_image([(0x5001, b"orphan-data")]))
        # 哨兵清 0：链为空且无 chain_errors，FlashImage 会扫描出 orphan 记录
        struct.pack_into("<I", raw, END_DATA_POOL - BASE, 0)
        orphan_image = bytes(raw)
        flash = FlashImage(orphan_image)
        self.assertEqual(flash.chain_errors, {})
        self.assertEqual(len(flash.orphan_records), 1)
        self.assertEqual(flash.orphan_records[0].fid, 0x5001)
        with self.assertRaises(FlashPatchError):
            append_records(orphan_image, [(0x5001, b"new")])
        # 即使 FID 不同，也不能覆盖 orphan 记录区间
        with self.assertRaises(FlashPatchError):
            append_records(orphan_image, [(0x6001, b"new")])

    def test_reject_corrupt_chain(self):
        bad_data = bytearray(
            make_flash_image([(0x6001, b"SUPER-SECRET-PAYLOAD"), (0x6002, b"second")])
        )
        struct.pack_into("<I", bad_data, END_DATA_POOL - BASE, 0xDEADBEEF)
        with self.assertRaises(FlashPatchError) as ctx:
            append_records(bytes(bad_data), [(0x6003, b"x")])
        self.assertNotIn("SUPER-SECRET", str(ctx.exception))

        bad_rom = bytearray(
            make_flash_image([], persistent_records=[(0xE020, b"persist")])
        )
        struct.pack_into("<I", bad_rom, END_ROM_POOL - BASE, 0xDEADBEEF)
        with self.assertRaises(FlashPatchError):
            append_records(bytes(bad_rom), [(0x6004, b"x")])

        self_loop = bytearray(make_flash_image([(0x6005, b"first")]))
        head = struct.unpack_from("<I", self_loop, END_DATA_POOL - BASE)[0]
        struct.pack_into("<I", self_loop, head - BASE, head)
        with self.assertRaises(FlashPatchError):
            append_records(bytes(self_loop), [(0x6006, b"x")])

    def test_space_exhaustion_and_reserved_region(self):
        original = make_flash_image([])
        min_addr = PHY_MARKER_ADDR + DATA_POOL_RESERVED_SIZE
        self.assertEqual(DATA_POOL_RESERVED_END, min_addr)
        self.assertEqual(DATA_POOL_RESERVED_SIZE, 3 * FLASH_SECTOR_SIZE)
        available = END_DATA_POOL - min_addr
        self.assertGreater(available, 0xFFFF)

        # 刚好填满可用空间：记录头为 extended(16 字节)，起始地址 == min_addr
        payload = b"A" * (available - 16)
        patched = append_records(original, [(0x7001, payload)])
        flash = FlashImage(patched)
        self.assertFalse(flash.chain_errors)
        rec = flash.get_record(0x7001)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.addr, min_addr)
        self.assertEqual(flash.get_file(0x7001), payload)

        # marker + journal/redo 保留区（3 个扇区）逐字节未变
        reserved_start = PHY_MARKER_ADDR - BASE
        reserved_end = reserved_start + DATA_POOL_RESERVED_SIZE
        reserved_before = original[reserved_start:reserved_end]
        self.assertEqual(
            patched[reserved_start:reserved_end],
            reserved_before,
        )

        # 空间耗尽后无法继续追加
        with self.assertRaises(FlashPatchError):
            append_records(patched, [(0x7002, b"B")])

        # 再多 1 字节：名义 data 池仍有余量，但会侵入保留区 -> 必须拒绝
        too_big = b"A" * (available - 16 + 1)
        with self.assertRaises(FlashPatchError):
            append_records(original, [(0x7003, too_big)])
        self.assertEqual(original[reserved_start:reserved_end], reserved_before)


class Uf2Tests(unittest.TestCase):
    def test_encode_decode_2mib_roundtrip_and_block_headers(self):
        image = make_flash_image([(0x1234, b"payload")])
        self.assertEqual(len(image), IMAGE_SIZE)
        source = bytearray(image)
        uf2 = encode_uf2(source)
        self.assertEqual(bytes(source), image)
        num_blocks = IMAGE_SIZE // 256
        self.assertEqual(num_blocks, 8192)
        self.assertEqual(len(uf2), num_blocks * UF2_BLOCK_SIZE)
        for index in range(num_blocks):
            base = index * UF2_BLOCK_SIZE
            (
                magic0,
                magic1,
                flags,
                target_addr,
                payload_size,
                block_no,
                num_blocks_field,
                family_id,
            ) = struct.unpack_from("<8I", uf2, base)
            end_magic = struct.unpack_from("<I", uf2, base + 508)[0]
            self.assertEqual(magic0, UF2_MAGIC_START0)
            self.assertEqual(magic1, UF2_MAGIC_START1)
            self.assertEqual(end_magic, UF2_MAGIC_END)
            self.assertEqual(flags, UF2_FLAG_FAMILY_ID_PRESENT)
            self.assertEqual(target_addr, BASE + index * 256)
            self.assertEqual(payload_size, 256)
            self.assertEqual(block_no, index)
            self.assertEqual(num_blocks_field, num_blocks)
            self.assertEqual(family_id, RP2040_FAMILY_ID)
            self.assertEqual(
                uf2[base + 32 : base + 32 + 256],
                image[index * 256 : (index + 1) * 256],
            )
        self.assertEqual(decode_uf2(uf2), image)

    def test_custom_family_and_payload_size(self):
        image = bytes(range(256)) * 4  # 1024 字节
        uf2 = encode_uf2(image, family_id=0x12345678, payload_size=128)
        self.assertEqual(len(uf2), 8 * 512)
        for index in range(8):
            base = index * 512
            values = struct.unpack_from("<8I", uf2, base)
            self.assertEqual(values[0], UF2_MAGIC_START0)
            self.assertEqual(values[1], UF2_MAGIC_START1)
            self.assertEqual(values[2], UF2_FLAG_FAMILY_ID_PRESENT)
            self.assertEqual(values[3], BASE + index * 128)
            self.assertEqual(values[4], 128)
            self.assertEqual(values[5], index)
            self.assertEqual(values[6], 8)
            self.assertEqual(values[7], 0x12345678)
            self.assertEqual(struct.unpack_from("<I", uf2, base + 508)[0], UF2_MAGIC_END)
        self.assertEqual(decode_uf2(uf2), image)

    def test_encode_uf2_rejects_bad_arguments(self):
        image = b"\x00" * 1024
        for payload_size in (0, -1, 477, True):
            with self.assertRaises((FlashPatchError, TypeError)):
                encode_uf2(image, payload_size=payload_size)
        with self.assertRaises(FlashPatchError):
            encode_uf2(b"", payload_size=256)
        with self.assertRaises(FlashPatchError):
            encode_uf2(b"a" * 1000, payload_size=256)
        with self.assertRaises(FlashPatchError):
            encode_uf2(image, family_id=0x100000000)
        with self.assertRaises(TypeError):
            encode_uf2("not-bytes")

    def test_decode_uf2_rejects_corruption(self):
        image = bytes(range(256)) * 2  # 512 字节 -> 2 块（payload 256）
        good = encode_uf2(image)
        self.assertEqual(decode_uf2(good), image)

        with self.assertRaises(FlashPatchError):
            decode_uf2(b"")
        with self.assertRaises(FlashPatchError):
            decode_uf2(good[:-1])

        def mutated(offset, value):
            buf = bytearray(good)
            buf[offset] = value
            return bytes(buf)

        cases = [
            mutated(0, 0x00),  # magic0
            mutated(4, 0x00),  # magic1
            mutated(8, 0x01),  # flags（0x2000 -> 0x2001）
            mutated(12, 0x01),  # targetAddr
            mutated(16, 128),  # payloadSize
            mutated(20, 1),  # blockNo
            mutated(24, 3),  # numBlocks
            mutated(28, 0x00),  # familyID
            mutated(508, 0x00),  # magicEnd
            mutated(512 + 28, 0x00),  # 第二块 familyID 不一致
        ]
        for case in cases:
            with self.assertRaises(FlashPatchError):
                decode_uf2(case)


if __name__ == "__main__":
    unittest.main()
