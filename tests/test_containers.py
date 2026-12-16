"""T3: PKO 容器与 resident passkey 解密测试。

除可选真实备份结构测试外，所有 fixture 均为合成数据，使用任意测试根密钥，
不依赖真实备份/真实 PIN。错误路径断言不泄露任何密钥或密文。
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import struct
import unittest

try:  # unittest discover -s tests
    from synth import TEST_SERIAL_HASH, TEST_UID, make_flash_image
    from container_kit import (
        CRED_PROTO_25,
        CRED_PROTO_26,
        CRED_RESIDENT_LEN,
        EF_CRED,
        OBJECT_CLIENT_ID,
        OBJECT_CREDENTIAL,
        OBJECT_METADATA,
        OBJECT_PRIVATE_KEY,
        OBJECT_PUBLIC_KEY,
        OBJECT_RP_ID_HASH,
        OBJECT_STATE,
        PROTECTION_AEAD_SECRET,
        PROTECTION_AUTHENTICATED_PUBLIC,
        build_credential_envelope,
        build_imported_metadata_map,
        build_native_metadata_map,
        build_pkoc_manifest,
        build_pkor_record,
        build_resident_container,
        encode_cbor,
        resident_marker,
        resident_policy_hash,
    )
except ImportError:  # pragma: no cover
    from tests.synth import TEST_SERIAL_HASH, TEST_UID, make_flash_image
    from tests.container_kit import (
        CRED_PROTO_25,
        CRED_PROTO_26,
        CRED_RESIDENT_LEN,
        EF_CRED,
        OBJECT_CLIENT_ID,
        OBJECT_CREDENTIAL,
        OBJECT_METADATA,
        OBJECT_PRIVATE_KEY,
        OBJECT_PUBLIC_KEY,
        OBJECT_RP_ID_HASH,
        OBJECT_STATE,
        PROTECTION_AEAD_SECRET,
        PROTECTION_AUTHENTICATED_PUBLIC,
        build_credential_envelope,
        build_imported_metadata_map,
        build_native_metadata_map,
        build_pkoc_manifest,
        build_pkor_record,
        build_resident_container,
        encode_cbor,
        resident_marker,
        resident_policy_hash,
    )

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from picokey_tools import containers as ct
from picokey_tools import flash_crypto as fc
from picokey_tools.flashfs import FlashImage

SERIAL_HASH = TEST_SERIAL_HASH
KEYDEV = bytes.fromhex(
    "00112233445566778899aabbccddeeff0f1e2d3c4b5a69788796a5b4c3d2e1f0"
)
WRONG_KEYDEV = bytes(
    b ^ 0xFF for b in KEYDEV
)
KBASE = fc.derive_kbase(SERIAL_HASH)
TEST_ROOT = bytes.fromhex("a1" * 32)
TEST_ROOT2 = bytes.fromhex("b2" * 32)
TEST_ROOT3 = bytes.fromhex("c3" * 32)

RP_ID = "example.com"
RP_HASH = hashlib.sha256(RP_ID.encode("utf-8")).digest()
USER_ID = bytes.fromhex("0102030405060708")
RESIDENT_ID_RAW = bytes(range(1, 43))  # 非 2.6，触发非稳定 key_seed
STATE_NATIVE = bytes([0, 0, 0, 0, 0, 0])


def _combine_bundles(*bundles, include_marker: bool = True) -> list[tuple[int, bytes]]:
    seen: set[int] = set()
    records: list[tuple[int, bytes]] = []
    for bundle in bundles:
        for fid, payload in bundle.flash_records:
            if not include_marker and fid == bundle.marker_fid:
                continue
            if fid in seen:
                continue
            seen.add(fid)
            records.append((fid, payload))
    return records


def _cose_key_for_derived(derived: fc.DerivedPrivateKey, alg: int = -7) -> bytes:
    return encode_cbor(
        {
            1: 2,  # EC2
            3: alg,
            -1: derived.curve,
            -2: derived.public_key_x,
            -3: derived.public_key_y,
        }
    )


def _native_fixture(
    *,
    slot: int = 0,
    rp_id: str = RP_ID,
    resident_id: bytes = RESIDENT_ID_RAW,
    stable: bool = False,
    status: int = 0,
    properties: int = 0,
    envelope_corrupt: bool = False,
    hmac_secret: bool = True,
    large_blob_key: bool = True,
    cred_protect: int = 2,
    cred_blob: bytes | None = b"test-blob",
    use_sign_count: bool = True,
    board_creation: int = 111,
    opts_rk: bool | None = True,
    alg: int = -7,
    curve: int = 1,
):
    if stable:
        assert len(resident_id) == CRED_RESIDENT_LEN
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    meta_map = build_native_metadata_map(
        rp_id=rp_id,
        rp_id_hash=rp_hash,
        user_id=USER_ID,
        user_name="alice",
        user_display_name="Alice Example",
        alg=alg,
        curve=curve,
        cred_protect=cred_protect,
        cred_blob=cred_blob,
        hmac_secret=hmac_secret,
        large_blob_key=large_blob_key,
        third_party_payment=True,
        use_sign_count=use_sign_count,
        board_creation=board_creation,
        opts_rk=opts_rk,
    )
    plaintext = encode_cbor(meta_map, indefinite_maps=True)
    envelope = build_credential_envelope(
        plaintext,
        keydev=KEYDEV,
        rp_id_hash=rp_hash,
        proto=CRED_PROTO_25,
        iv=bytes.fromhex("c0c1c2c3c4c5c6c7c8c9cacb"),
        silent_tag=bytes.fromhex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"),
    )
    if envelope_corrupt:
        env = bytearray(envelope)
        env[20] ^= 0x80
        envelope = bytes(env)
    if stable:
        assert resident_id[4:8] == CRED_PROTO_26
        key_seed = resident_id
    else:
        key_seed = envelope
    derived = fc.derive_private_key(
        KEYDEV, key_seed, curve, key_seed_is_stable=stable
    )
    client_id = resident_id[:CRED_RESIDENT_LEN] + bytes([1]) + b"\x00" * 16
    cose = _cose_key_for_derived(derived, alg=alg)
    state = bytes([status, properties]) + struct.pack(">I", 0)
    objects = {
        OBJECT_RP_ID_HASH: rp_hash,
        OBJECT_CLIENT_ID: client_id,
        OBJECT_CREDENTIAL: envelope,
        OBJECT_PUBLIC_KEY: cose,
        OBJECT_METADATA: state,
        OBJECT_STATE: state,
    }
    bundle = build_resident_container(
        slot,
        manifest_root=KBASE,
        public_root=KBASE,
        secret_root=KEYDEV,
        objects=objects,
        generation=1,
    )
    return {
        "bundle": bundle,
        "rp_id": rp_id,
        "rp_hash": rp_hash,
        "envelope": envelope,
        "derived": derived,
        "cose": cose,
        "client_id": client_id,
        "resident_id": resident_id[:CRED_RESIDENT_LEN],
        "state": state,
        "plaintext": plaintext,
        "key_seed": key_seed,
    }


def _flash_from_bundle(bundle) -> FlashImage:
    return FlashImage(make_flash_image(bundle.flash_records))


def _resident_objects(
    fx: dict,
    *,
    omit: frozenset[int] = frozenset(),
) -> dict[int, bytes]:
    objects = {
        OBJECT_RP_ID_HASH: fx["rp_hash"],
        OBJECT_CLIENT_ID: fx["client_id"],
        OBJECT_CREDENTIAL: fx["envelope"],
        OBJECT_PUBLIC_KEY: fx["cose"],
        OBJECT_METADATA: fx["state"],
        OBJECT_STATE: fx["state"],
    }
    for key in omit:
        objects.pop(key, None)
    return objects


class RootResolutionTests(unittest.TestCase):
    def test_primary_and_legacy_candidates_match_object_provider(self):
        roots = ct.resolve_fido_roots(SERIAL_HASH, KEYDEV)
        self.assertEqual([r.name for r in roots], ["primary", "legacy"])
        primary, legacy = roots
        self.assertEqual(primary.namespace_id, ct.FIDO_OBJECT_NAMESPACE)
        self.assertEqual(primary.manifest_root, KBASE)
        self.assertEqual(primary.public_root, KBASE)
        self.assertEqual(primary.secret_root, KEYDEV)
        self.assertEqual(legacy.namespace_id, ct.FIDO_OBJECT_NAMESPACE)
        self.assertEqual(legacy.manifest_root, KEYDEV)
        self.assertEqual(legacy.public_root, KEYDEV)
        self.assertEqual(legacy.secret_root, KEYDEV)

    def test_public_roots_available_without_keydev(self):
        roots = ct.resolve_fido_roots(SERIAL_HASH, None)
        self.assertEqual(len(roots), 1)
        primary = roots[0]
        self.assertEqual(primary.name, "primary")
        self.assertEqual(primary.manifest_root, KBASE)
        self.assertEqual(primary.public_root, KBASE)
        self.assertIsNone(primary.secret_root)
        self.assertEqual(
            primary.root_for_protection(PROTECTION_AUTHENTICATED_PUBLIC), KBASE
        )
        self.assertIsNone(primary.root_for_protection(PROTECTION_AEAD_SECRET))

    def test_invalid_serial_or_keydev_length_rejected(self):
        with self.assertRaises(ct.ContainerFormatError):
            ct.resolve_fido_roots(b"\x00" * 31, KEYDEV)
        with self.assertRaises(ct.ContainerFormatError):
            ct.resolve_fido_roots(SERIAL_HASH, b"\x00" * 31)


class ManifestTests(unittest.TestCase):
    def _sample_manifest(self, **kwargs):
        descs = [
            {
                "object_type": 2,
                "record_id": 0x2002,
                "logical_size": 8,
                "stored_size": 8,
            },
            {
                "object_type": 1,
                "record_id": 0x2001,
                "logical_size": 32,
                "stored_size": 32,
            },
        ]
        kwargs.setdefault("root", TEST_ROOT)
        return build_pkoc_manifest(descs, **kwargs)

    def test_manifest_parse_verify_and_known_structure(self):
        raw = self._sample_manifest(
            namespace_id=ct.FIDO_OBJECT_NAMESPACE,
            container_kind=ct.FIDO_RESIDENT_CONTAINER_KIND,
            container_id=3,
            generation=2,
            previous_generation=1,
        )
        manifest = ct.parse_manifest(raw, verify=False)
        self.assertEqual(manifest.namespace_id, 2)
        self.assertEqual(manifest.container_kind, 1)
        self.assertEqual(manifest.container_id, 3)
        self.assertEqual(manifest.generation, 2)
        self.assertEqual(manifest.previous_generation, 1)
        self.assertEqual(manifest.object_count, 2)
        self.assertEqual([d.object_type for d in manifest.objects], [1, 2])
        self.assertEqual(manifest.objects[0].record_id, 0x2001)
        self.assertEqual(manifest.extension_offset, 32 + 2 * 36)
        self.assertEqual(manifest.total_size, len(raw))
        self.assertTrue(manifest.has_object)

        verified = ct.parse_manifest(raw, root=TEST_ROOT, verify=True)
        self.assertEqual(verified, manifest)
        self.assertEqual(ct.unseal_manifest(raw, TEST_ROOT), manifest)
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_manifest(raw, TEST_ROOT2)
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_manifest(raw, verify=True)
        self.assertEqual(ct.parse_manifest(raw, root=TEST_ROOT), manifest)

    def test_manifest_structure_errors(self):
        raw = self._sample_manifest(generation=1, previous_generation=0)
        cases = []
        for offset, value in (
            (0, ord("X")),
            (4, 2),
            (5, 31),
            (26, 35),
            (27, 1),
        ):
            mutated = bytearray(raw)
            mutated[offset] = value
            cases.append(bytes(mutated))
        # total_size 字段错误
        mutated = bytearray(raw)
        struct.pack_into(">H", mutated, 30, len(raw) - 1)
        cases.append(bytes(mutated))
        # generation = 0 / previous_generation >= generation
        mutated = bytearray(raw)
        struct.pack_into(">I", mutated, 16, 0)
        cases.append(bytes(mutated))
        mutated = bytearray(raw)
        struct.pack_into(">I", mutated, 20, 1)
        cases.append(bytes(mutated))
        # 截断
        cases.append(raw[:-1])
        cases.append(raw[:40])
        for i, case in enumerate(cases):
            with self.assertRaises(ct.ContainerFormatError, msg=f"case={i}"):
                ct.parse_manifest(case)

    def test_manifest_descriptor_order_and_extension_boundaries(self):
        raw = self._sample_manifest()
        # 交换两个 descriptor（类型 2 在类型 1 前面）
        swapped = (
            raw[:32]
            + raw[32 + 36 : 32 + 72]
            + raw[32 : 32 + 36]
            + raw[32 + 72 :]
        )
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_manifest(swapped)

        # critical 扩展拒绝，非 critical 扩展接受
        critical = build_pkoc_manifest(
            [{"object_type": 1, "record_id": 0x3001, "logical_size": 4}],
            root=TEST_ROOT,
            extensions=bytes([1, 1, 0, 0]),
        )
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_manifest(critical)
        noncritical = build_pkoc_manifest(
            [{"object_type": 1, "record_id": 0x3001, "logical_size": 4}],
            root=TEST_ROOT,
            extensions=bytes([1, 0, 0, 0]),
        )
        manifest = ct.parse_manifest(noncritical)
        self.assertEqual(manifest.extension_size, 4)

        # descriptor 扩展范围越界 (offset < extension_start)
        bad_ext = build_pkoc_manifest(
            [
                {
                    "object_type": 1,
                    "record_id": 0x3002,
                    "logical_size": 4,
                    "extension_offset": 4,
                    "extension_size": 1,
                }
            ],
            root=TEST_ROOT,
        )
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_manifest(bad_ext)


class RecordTests(unittest.TestCase):
    def _build_pair(self):
        manifest_fields = {
            "namespace_id": ct.FIDO_OBJECT_NAMESPACE,
            "container_kind": ct.FIDO_RESIDENT_CONTAINER_KIND,
            "container_id": 5,
            "generation": 3,
            "previous_generation": 2,
            "object_count": 2,
        }
        desc_pub = {
            "object_type": 1,
            "record_id": 0x1234,
            "generation": 1,
            "logical_size": 5,
            "stored_size": 5,
            "policy_id": ct.FIDO_RESIDENT_POLICY_ID,
            "protection": PROTECTION_AUTHENTICATED_PUBLIC,
            "flags": 0,
        }
        desc_sec = {
            "object_type": 3,
            "record_id": 0x1235,
            "generation": 2,
            "logical_size": 8,
            "stored_size": 8,
            "policy_id": ct.FIDO_RESIDENT_POLICY_ID,
            "protection": PROTECTION_AEAD_SECRET,
            "flags": 6,
        }
        policy = ct.resident_policy_hash()
        rec_pub = build_pkor_record(
            b"hello",
            manifest=manifest_fields,
            descriptor=desc_pub,
            policy_hash=policy,
            root=TEST_ROOT,
        )
        rec_sec = build_pkor_record(
            b"secret!!",
            manifest=manifest_fields,
            descriptor=desc_sec,
            policy_hash=policy,
            root=TEST_ROOT2,
        )
        manifest_raw = build_pkoc_manifest(
            [desc_pub, desc_sec],
            root=TEST_ROOT,
            namespace_id=ct.FIDO_OBJECT_NAMESPACE,
            container_kind=ct.FIDO_RESIDENT_CONTAINER_KIND,
            container_id=5,
            generation=3,
            previous_generation=2,
        )
        manifest = ct.parse_manifest(manifest_raw, root=TEST_ROOT, verify=True)
        return manifest, desc_pub, desc_sec, rec_pub, rec_sec

    def test_policy_hash_matches_source_policy(self):
        self.assertEqual(
            ct.resident_policy_hash(),
            hashlib.sha256(ct.RESIDENT_INTERNAL_POLICY).digest()[:16],
        )
        self.assertEqual(ct.resident_policy_hash(), resident_policy_hash())

    def test_record_aad_layout_and_header_binding(self):
        manifest, desc_pub, desc_sec, rec_pub, rec_sec = self._build_pair()
        info = ct.parse_record(
            rec_pub,
            manifest,
            ct.ObjectDescriptor(**desc_pub),
        )
        self.assertEqual(info.record_id, 0x1234)
        self.assertEqual(info.stored_size, 5)
        self.assertEqual(info.logical_size, 5)
        self.assertEqual(info.generation, 1)
        self.assertEqual(info.protection, 1)
        self.assertEqual(info.payload_offset, 40)
        self.assertEqual(info.tag_offset, 45)
        self.assertEqual(info.nonce, struct.pack(">QI", 0x1234, 1))

        policy = ct.resident_policy_hash()
        aad = ct.build_record_aad(
            manifest, ct.ObjectDescriptor(**desc_sec), policy
        )
        self.assertEqual(len(aad), 55)
        self.assertEqual(aad[0:4], b"PKOR")
        self.assertEqual(aad[4], 1)
        self.assertEqual(struct.unpack_from(">H", aad, 5)[0], 2)
        self.assertEqual(struct.unpack_from(">H", aad, 7)[0], 1)
        self.assertEqual(struct.unpack_from(">I", aad, 9)[0], 5)
        self.assertEqual(struct.unpack_from(">H", aad, 13)[0], 3)
        self.assertEqual(struct.unpack_from(">I", aad, 17)[0], 2)
        self.assertEqual(struct.unpack_from(">I", aad, 21)[0], 8)
        self.assertEqual(struct.unpack_from(">H", aad, 25)[0], 0x0200)
        self.assertEqual(aad[27:43], policy)
        self.assertEqual(aad[43], 0)
        self.assertEqual(aad[44], 2)
        self.assertEqual(struct.unpack_from(">H", aad, 45)[0], 6)
        self.assertEqual(struct.unpack_from(">Q", aad, 47)[0], 0x1235)

        # header 字段与 descriptor 不一致
        bad = bytearray(rec_pub)
        struct.pack_into(">Q", bad, 8, 0x9999)
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_record(bytes(bad), manifest, ct.ObjectDescriptor(**desc_pub))
        # 长度不匹配
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_record(rec_pub[:-1], manifest, ct.ObjectDescriptor(**desc_pub))

    def test_unseal_protection1_and_2(self):
        manifest, desc_pub, desc_sec, rec_pub, rec_sec = self._build_pair()
        policy = ct.resident_policy_hash()
        roots = ct.RootCandidate(
            "primary",
            ct.FIDO_OBJECT_NAMESPACE,
            manifest_root=TEST_ROOT,
            public_root=TEST_ROOT,
            secret_root=TEST_ROOT2,
        )
        desc_pub_obj = ct.ObjectDescriptor(**desc_pub)
        desc_sec_obj = ct.ObjectDescriptor(**desc_sec)
        self.assertEqual(
            ct.unseal_record(rec_pub, manifest, desc_pub_obj, roots, policy),
            b"hello",
        )
        self.assertEqual(
            ct.unseal_record(rec_sec, manifest, desc_sec_obj, roots, policy),
            b"secret!!",
        )

    def test_unseal_failure_errors_do_not_leak_ciphertext(self):
        manifest, desc_pub, desc_sec, rec_pub, rec_sec = self._build_pair()
        policy = ct.resident_policy_hash()
        wrong = ct.RootCandidate(
            "wrong",
            ct.FIDO_OBJECT_NAMESPACE,
            manifest_root=TEST_ROOT3,
            public_root=TEST_ROOT3,
            secret_root=TEST_ROOT3,
        )
        desc_pub_obj = ct.ObjectDescriptor(**desc_pub)
        desc_sec_obj = ct.ObjectDescriptor(**desc_sec)
        for rec, desc, secret, fid, obj_type in (
            (rec_pub, desc_pub_obj, b"hello", 0x1234, 1),
            (rec_sec, desc_sec_obj, b"secret!!", 0x1235, 3),
        ):
            with self.assertRaises(ct.ContainerIntegrityError) as ctx:
                ct.unseal_record(rec, manifest, desc, wrong, policy)
            msg = str(ctx.exception)
            self.assertIn("slot=5", msg)
            self.assertIn(f"fid={fid}", msg)
            self.assertIn(f"object_type={obj_type}", msg)
            self.assertNotIn(secret.decode("latin1"), msg)
            self.assertNotIn(secret.hex(), msg)
            self.assertNotIn(rec.hex(), msg)

            tampered = bytearray(rec)
            tampered[-1] ^= 0x01
            roots = ct.RootCandidate(
                "primary",
                ct.FIDO_OBJECT_NAMESPACE,
                manifest_root=TEST_ROOT,
                public_root=TEST_ROOT,
                secret_root=TEST_ROOT2,
            )
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    bytes(tampered), manifest, desc, roots, policy
                )

        # AAD 绑定：descriptor 元数据字段或 manifest 字段变化导致校验失败
        roots = ct.RootCandidate(
            "primary",
            ct.FIDO_OBJECT_NAMESPACE,
            manifest_root=TEST_ROOT,
            public_root=TEST_ROOT,
            secret_root=TEST_ROOT2,
        )
        modified_desc = dataclasses.replace(desc_pub_obj, object_type=2)
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(rec_pub, manifest, modified_desc, roots, policy)
        modified_manifest = dataclasses.replace(manifest, container_id=6)
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_record(
                rec_pub, modified_manifest, desc_pub_obj, roots, policy
            )
        # 根候选按顺序回退：错误在前、正确在后应能解出
        self.assertEqual(
            ct.unseal_record(
                rec_pub, manifest, desc_pub_obj, [wrong, roots], policy
            ),
            b"hello",
        )

    def test_unseal_protection3_firmware_internal(self):
        manifest_fields = {
            "namespace_id": ct.FIDO_OBJECT_NAMESPACE,
            "container_kind": ct.FIDO_RESIDENT_CONTAINER_KIND,
            "container_id": 7,
            "generation": 1,
        }
        desc = {
            "object_type": 4,
            "record_id": 0x7777,
            "generation": 1,
            "logical_size": 8,
            "stored_size": 8,
            "policy_id": ct.FIDO_RESIDENT_POLICY_ID,
            "protection": ct.FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL,
            "flags": 0,
        }
        policy = ct.resident_policy_hash()
        rec = build_pkor_record(
            b"firmwre!",
            manifest=manifest_fields,
            descriptor=desc,
            policy_hash=policy,
            root=TEST_ROOT2,
        )
        manifest_raw = build_pkoc_manifest(
            [desc],
            root=TEST_ROOT,
            container_id=7,
        )
        manifest = ct.parse_manifest(manifest_raw, root=TEST_ROOT, verify=True)
        roots = ct.RootCandidate(
            "primary",
            ct.FIDO_OBJECT_NAMESPACE,
            manifest_root=TEST_ROOT,
            public_root=TEST_ROOT,
            secret_root=TEST_ROOT2,
        )
        self.assertEqual(
            ct.unseal_record(
                rec, manifest, ct.ObjectDescriptor(**desc), roots, policy
            ),
            b"firmwre!",
        )


class CborTests(unittest.TestCase):
    def test_decode_supported_types_and_indefinite_map(self):
        encoded = encode_cbor(
            {
                1: "example.com",
                2: bytes.fromhex("aabb"),
                3: -7,
                4: True,
                5: [1, 2, 3],
                6: None,
            },
            indefinite_maps=True,
        )
        decoded = ct.decode_cbor(encoded)
        self.assertEqual(decoded[1], "example.com")
        self.assertEqual(decoded[2], b"\xaa\xbb")
        self.assertEqual(decoded[3], -7)
        self.assertIs(decoded[4], True)
        self.assertEqual(decoded[5], [1, 2, 3])
        self.assertIsNone(decoded[6])

    def test_decode_rejects_bad_inputs(self):
        cases = [
            b"\xfa\x00\x00\x00\x00",  # float32 不支持
            b"\xc0\x60",  # tag 不支持
            b"\xbf",  # indefinite map 缺 break
            b"\xa2\x01\x02\x01\x03",  # 重复 map 键
            b"\x18",  # 截断 uint
            b"\x62a",  # 截断 text
            b"\x01\x02",  # 尾随字节
        ]
        for case in cases:
            with self.assertRaises(ct.ContainerFormatError, msg=case.hex()):
                ct.decode_cbor(case)
        with self.assertRaises(ct.ContainerFormatError):
            ct.parse_credential_metadata_cbor(
                encode_cbor({1: 123}), source="credential"
            )


class ResidentExtractionTests(unittest.TestCase):
    def test_native_credential_full_fields(self):
        fx = _native_fixture()
        flash = _flash_from_bundle(fx["bundle"])
        creds = ct.extract_resident_credentials(flash, SERIAL_HASH, KEYDEV)
        self.assertEqual(len(creds), 1)
        cred = creds[0]
        self.assertEqual(cred.slot, 0)
        self.assertEqual(cred.rp_id, RP_ID)
        self.assertEqual(cred.rp_id_hash, fx["rp_hash"].hex())
        self.assertEqual(cred.user_id_hex, USER_ID.hex())
        self.assertEqual(cred.user_name, "alice")
        self.assertEqual(cred.user_display_name, "Alice Example")
        self.assertEqual(cred.credential_id_hex, fx["envelope"].hex())
        self.assertEqual(
            cred.credential_id_b64url,
            base64.urlsafe_b64encode(fx["envelope"]).decode().rstrip("="),
        )
        self.assertEqual(cred.resident_id_hex, fx["resident_id"].hex())
        self.assertEqual(cred.alg, -7)
        self.assertEqual(cred.alg_name, "ES256")
        self.assertEqual(cred.curve, 1)
        self.assertEqual(cred.curve_name, "P-256")
        self.assertEqual(cred.public_key_cose_hex, fx["cose"].hex())
        self.assertEqual(cred.private_key_hex, fx["derived"].scalar.hex())
        self.assertEqual(cred.private_key_pem, fx["derived"].private_key_pem)
        self.assertEqual(cred.private_key_encoding, "scalar")
        loaded = load_pem_private_key(
            cred.private_key_pem.encode("ascii"), password=None
        )
        self.assertEqual(
            loaded.public_key().public_numbers().x,
            int.from_bytes(fx["derived"].public_key_x, "big"),
        )
        self.assertEqual(cred.cred_protect, 2)
        self.assertEqual(cred.cred_blob_hex, b"test-blob".hex())
        self.assertTrue(cred.hmac_secret)
        self.assertTrue(cred.third_party_payment)
        self.assertTrue(cred.use_sign_count)
        self.assertFalse(cred.imported)
        self.assertEqual(cred.status, 0)
        self.assertEqual(cred.status_name, "active")
        self.assertEqual(cred.properties, 0)
        self.assertEqual(cred.expiration, 0)
        self.assertEqual(cred.board_creation, 111)
        self.assertIs(cred.opts_rk, True)
        self.assertEqual(
            cred.large_blob_key_hex,
            fc.derive_large_blob_key(fx["key_seed"], KEYDEV).hex(),
        )
        self.assertEqual(
            cred.hmac_secret_key_hex,
            fc.derive_hmac_secret_key(fx["key_seed"], KEYDEV).hex(),
        )
        self.assertEqual(cred.public_key_kty, 2)
        self.assertEqual(cred.public_key_alg, -7)
        self.assertEqual(cred.public_key_crv, 1)
        self.assertEqual(cred.public_key_x_hex, fx["derived"].public_key_x.hex())
        self.assertEqual(cred.public_key_y_hex, fx["derived"].public_key_y.hex())
        # as_dict 可 JSON 序列化且包含 schema 字段
        encoded = json.dumps(cred.as_dict(), ensure_ascii=False)
        self.assertIn("credential_id_hex", encoded)

    def test_native_stable_key_seed_uses_resident_id(self):
        stable_resident_id = b"\x11\x22\x33\x44" + CRED_PROTO_26 + b"\x55" * 34
        self.assertEqual(len(stable_resident_id), CRED_RESIDENT_LEN)
        fx = _native_fixture(
            rp_id="stable.example",
            resident_id=stable_resident_id,
            stable=True,
        )
        flash = _flash_from_bundle(fx["bundle"])
        cred = ct.extract_resident_credentials(flash, SERIAL_HASH, KEYDEV)[0]
        self.assertEqual(cred.resident_id_hex, stable_resident_id.hex())
        self.assertEqual(cred.private_key_hex, fx["derived"].scalar.hex())
        self.assertEqual(
            cred.large_blob_key_hex,
            fc.derive_large_blob_key(stable_resident_id, KEYDEV).hex(),
        )
        self.assertNotEqual(
            cred.large_blob_key_hex,
            fc.derive_large_blob_key(fx["envelope"], KEYDEV).hex(),
        )

    def test_imported_credential_full_fields(self):
        resident_id = bytes.fromhex("01" * CRED_RESIDENT_LEN)
        credential_id = b"imported-credential-id-123"
        raw_private = (1).to_bytes(32, "big")
        rp_id = "imported.example"
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        meta_map = build_imported_metadata_map(
            rp_id=rp_id,
            rp_id_hash=rp_hash,
            resident_id=resident_id,
            user_id=b"\xaa\xbb",
            user_name="bob",
            user_display_name="Bob Imported",
            alg=-7,
            curve=1,
            cred_protect=3,
            cred_blob=b"blob2",
            hmac_secret=False,
            large_blob_key=False,
            third_party_payment=True,
            use_sign_count=False,
            board_creation=222,
            rtc_creation=333,
            opts_rk=False,
        )
        metadata_cbor = encode_cbor(meta_map)
        cose = encode_cbor({1: 2, 3: -7, -1: 1, -2: b"\x01" * 32, -3: b"\x02" * 32})
        properties = ct.FIDO_RESIDENT_PROPERTY_IMPORTED | ct.FIDO_RESIDENT_PROPERTY_BUTTON_TRUE
        state = bytes([0, properties]) + struct.pack(">I", 1234)
        objects = {
            OBJECT_RP_ID_HASH: rp_hash,
            OBJECT_CLIENT_ID: resident_id,
            OBJECT_CREDENTIAL: credential_id,
            OBJECT_PUBLIC_KEY: cose,
            OBJECT_METADATA: metadata_cbor,
            OBJECT_PRIVATE_KEY: raw_private,
            OBJECT_STATE: state,
        }
        bundle = build_resident_container(
            3,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            objects=objects,
            generation=1,
        )
        cred = ct.extract_resident_credentials(
            _flash_from_bundle(bundle), SERIAL_HASH, KEYDEV
        )[0]
        self.assertEqual(cred.slot, 3)
        self.assertTrue(cred.imported)
        self.assertEqual(cred.rp_id, rp_id)
        self.assertEqual(cred.rp_id_hash, rp_hash.hex())
        self.assertEqual(cred.user_id_hex, "aabb")
        self.assertEqual(cred.user_name, "bob")
        self.assertEqual(cred.user_display_name, "Bob Imported")
        self.assertEqual(cred.credential_id_hex, credential_id.hex())
        self.assertEqual(cred.resident_id_hex, resident_id.hex())
        self.assertEqual(cred.private_key_hex, raw_private.hex())
        self.assertEqual(cred.private_key_encoding, "raw")
        self.assertIsNotNone(cred.private_key_pem)
        loaded = load_pem_private_key(
            cred.private_key_pem.encode("ascii"), password=None
        )
        self.assertEqual(loaded.private_numbers().private_value, 1)
        self.assertEqual(cred.cred_protect, 3)
        self.assertEqual(cred.cred_blob_hex, b"blob2".hex())
        self.assertFalse(cred.hmac_secret)
        self.assertIsNone(cred.large_blob_key_hex)
        self.assertIsNone(cred.hmac_secret_key_hex)
        self.assertTrue(cred.third_party_payment)
        self.assertFalse(cred.use_sign_count)
        self.assertEqual(cred.status, 0)
        self.assertEqual(cred.properties, properties)
        self.assertEqual(cred.expiration, 1234)
        self.assertEqual(cred.board_creation, 222)
        self.assertEqual(cred.rtc_creation, 333)
        self.assertIs(cred.opts_rk, False)
        self.assertEqual(cred.public_key_cose_hex, cose.hex())

    def test_generation_selects_newer_manifest_slot(self):
        old = _native_fixture(slot=0, rp_id="old.example")
        new = _native_fixture(slot=0, rp_id="new.example")
        # 分别使用 slot 0 / slot 1 的 manifest FID；重新生成合适 generation 的 bundle
        ms0 = build_resident_container(
            0,
            manifest_slot=0,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=1,
            objects={
                OBJECT_RP_ID_HASH: old["rp_hash"],
                OBJECT_CLIENT_ID: old["client_id"],
                OBJECT_CREDENTIAL: old["envelope"],
                OBJECT_PUBLIC_KEY: old["cose"],
                OBJECT_METADATA: old["state"],
                OBJECT_STATE: old["state"],
            },
        )
        ms1 = build_resident_container(
            0,
            manifest_slot=1,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=2,
            previous_generation=1,
            objects={
                OBJECT_RP_ID_HASH: new["rp_hash"],
                OBJECT_CLIENT_ID: new["client_id"],
                OBJECT_CREDENTIAL: new["envelope"],
                OBJECT_PUBLIC_KEY: new["cose"],
                OBJECT_METADATA: new["state"],
                OBJECT_STATE: new["state"],
            },
        )
        image = FlashImage(make_flash_image(_combine_bundles(ms0, ms1)))
        cred = ct.extract_resident_credentials(image, SERIAL_HASH, KEYDEV)[0]
        self.assertEqual(cred.rp_id, "new.example")

        summary = ct.list_resident_containers(image)[0]
        gens = {
            m["manifest_slot"]: m["generation"]
            for m in summary["manifests"]
            if m["present"]
        }
        self.assertEqual(gens, {0: 1, 1: 2})

    def test_equal_generation_manifests_rejected(self):
        a = _native_fixture(slot=0, rp_id="a.example")
        b = _native_fixture(slot=0, rp_id="b.example")
        ms0 = build_resident_container(
            0,
            manifest_slot=0,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=1,
            objects={
                OBJECT_RP_ID_HASH: a["rp_hash"],
                OBJECT_CLIENT_ID: a["client_id"],
                OBJECT_CREDENTIAL: a["envelope"],
                OBJECT_PUBLIC_KEY: a["cose"],
                OBJECT_METADATA: a["state"],
                OBJECT_STATE: a["state"],
            },
        )
        ms1 = build_resident_container(
            0,
            manifest_slot=1,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=1,
            objects={
                OBJECT_RP_ID_HASH: b["rp_hash"],
                OBJECT_CLIENT_ID: b["client_id"],
                OBJECT_CREDENTIAL: b["envelope"],
                OBJECT_PUBLIC_KEY: b["cose"],
                OBJECT_METADATA: b["state"],
                OBJECT_STATE: b["state"],
            },
        )
        image = FlashImage(make_flash_image(_combine_bundles(ms0, ms1)))
        with self.assertRaises(ct.ContainerIntegrityError) as ctx:
            ct.extract_resident_credentials(image, SERIAL_HASH, KEYDEV)
        self.assertIn("slot=0", str(ctx.exception))

    def test_newer_manifest_missing_object_rejected_without_older_fallback(self):
        old = _native_fixture(slot=0, rp_id="old-missing.example")
        new = _native_fixture(slot=0, rp_id="new-missing.example")
        old_bundle = build_resident_container(
            0,
            manifest_slot=0,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=1,
            objects=_resident_objects(old),
        )
        # current manifest（generation=2）缺少 OBJECT_CREDENTIAL，旧 manifest 完整
        new_bundle = build_resident_container(
            0,
            manifest_slot=1,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=2,
            previous_generation=1,
            objects=_resident_objects(new, omit=frozenset({OBJECT_CREDENTIAL})),
        )
        image = FlashImage(
            make_flash_image(_combine_bundles(old_bundle, new_bundle))
        )
        with self.assertRaises(ct.ContainerIntegrityError) as ctx:
            ct.extract_resident_credentials(image, SERIAL_HASH, KEYDEV)
        msg = str(ctx.exception)
        self.assertIn("slot=0", msg)
        self.assertIn(f"object_type={OBJECT_CREDENTIAL}", msg)
        self.assertNotIn(KEYDEV.hex(), msg)
        self.assertNotIn(old["envelope"].hex(), msg)
        self.assertNotIn(new["envelope"].hex(), msg)
        self.assertNotIn(old["plaintext"].hex(), msg)
        self.assertNotIn(new["plaintext"].hex(), msg)

    def test_newer_manifest_unseal_failure_falls_back_to_older(self):
        old = _native_fixture(slot=0, rp_id="old-fallback.example")
        new = _native_fixture(slot=0, rp_id="new-fallback.example")
        old_bundle = build_resident_container(
            0,
            manifest_slot=0,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=1,
            objects=_resident_objects(old),
        )
        new_bundle = build_resident_container(
            0,
            manifest_slot=1,
            manifest_root=KBASE,
            public_root=KBASE,
            secret_root=KEYDEV,
            generation=2,
            previous_generation=1,
            objects=_resident_objects(new),
        )
        # 保留 current manifest/descriptor 与 record header，仅篡改 record 末尾
        # tag，使 parse_record 通过但 unseal_record 失败。
        tampered_new: list[tuple[int, bytes]] = []
        for fid, payload in new_bundle.flash_records:
            if fid in new_bundle.record_payloads:
                raw = bytearray(payload)
                raw[-1] ^= 0x01
                tampered_new.append((fid, bytes(raw)))
            else:
                tampered_new.append((fid, payload))
        combined = _combine_bundles(old_bundle)
        existing_fids = {fid for fid, _ in combined}
        combined.extend(
            (fid, payload)
            for fid, payload in tampered_new
            if fid not in existing_fids
        )
        image = FlashImage(make_flash_image(combined))
        creds = ct.extract_resident_credentials(image, SERIAL_HASH, KEYDEV)
        self.assertEqual(len(creds), 1)
        self.assertEqual(creds[0].rp_id, old["rp_id"])
        self.assertNotEqual(creds[0].rp_id, new["rp_id"])

    def test_legacy_provider_root_fallback(self):
        fx = _native_fixture(slot=2, rp_id="legacy.example")
        legacy_bundle = build_resident_container(
            2,
            manifest_root=KEYDEV,
            public_root=KEYDEV,
            secret_root=KEYDEV,
            objects={
                OBJECT_RP_ID_HASH: fx["rp_hash"],
                OBJECT_CLIENT_ID: fx["client_id"],
                OBJECT_CREDENTIAL: fx["envelope"],
                OBJECT_PUBLIC_KEY: fx["cose"],
                OBJECT_METADATA: fx["state"],
                OBJECT_STATE: fx["state"],
            },
        )
        # primary 根（kbase）不应能校验 legacy manifest，legacy 回落 keydev 成功
        with self.assertRaises(ct.ContainerIntegrityError):
            ct.unseal_manifest(legacy_bundle.manifest, KBASE)
        cred = ct.extract_resident_credentials(
            _flash_from_bundle(legacy_bundle), SERIAL_HASH, KEYDEV
        )[0]
        self.assertEqual(cred.rp_id, "legacy.example")
        self.assertEqual(cred.slot, 2)

    def test_wrong_keydev_rejected_without_leaking(self):
        fx = _native_fixture()
        flash = _flash_from_bundle(fx["bundle"])
        with self.assertRaises(ct.ContainerIntegrityError) as ctx:
            ct.extract_resident_credentials(flash, SERIAL_HASH, WRONG_KEYDEV)
        msg = str(ctx.exception)
        self.assertIn("slot=0", msg)
        self.assertNotIn(WRONG_KEYDEV.hex(), msg)
        self.assertNotIn(KEYDEV.hex(), msg)
        self.assertNotIn(fx["envelope"].hex(), msg)

    def test_corrupt_credential_envelope_tag_rejected_without_leaking(self):
        fx = _native_fixture(envelope_corrupt=True)
        flash = _flash_from_bundle(fx["bundle"])
        with self.assertRaises(ct.ContainerIntegrityError) as ctx:
            ct.extract_resident_credentials(flash, SERIAL_HASH, KEYDEV)
        msg = str(ctx.exception)
        self.assertIn("slot=0", msg)
        self.assertIn(f"object_type={OBJECT_CREDENTIAL}", msg)
        self.assertNotIn(fx["envelope"].hex(), msg)
        self.assertNotIn(fx["envelope"][:16].hex(), msg)
        self.assertNotIn(KEYDEV.hex(), msg)
        self.assertNotIn(fx["plaintext"].hex(), msg)

    def test_status_marked_not_filtered(self):
        revoked = _native_fixture(
            slot=1,
            rp_id="revoked.example",
            status=ct.FIDO_RESIDENT_STATUS_REVOKED,
            properties=0,
        )
        cred = ct.extract_resident_credentials(
            _flash_from_bundle(revoked["bundle"]), SERIAL_HASH, KEYDEV
        )[0]
        self.assertEqual(cred.status, ct.FIDO_RESIDENT_STATUS_REVOKED)
        self.assertEqual(cred.status_name, "revoked")
        expired = _native_fixture(
            slot=2,
            rp_id="expired.example",
            status=ct.FIDO_RESIDENT_STATUS_EXPIRED,
        )
        cred2 = ct.extract_resident_credentials(
            _flash_from_bundle(expired["bundle"]), SERIAL_HASH, KEYDEV
        )[0]
        self.assertEqual(cred2.status, ct.FIDO_RESIDENT_STATUS_EXPIRED)
        self.assertEqual(cred2.status_name, "expired")

    def test_marker_validation_and_structure_only_no_secret(self):
        self.assertTrue(ct.is_resident_marker(resident_marker(0), EF_CRED + 0))
        self.assertFalse(ct.is_resident_marker(resident_marker(1), EF_CRED + 0))
        self.assertFalse(ct.is_resident_marker(resident_marker(0)[:-1], EF_CRED))
        self.assertFalse(ct.is_resident_marker(b"PKF2" + bytes(4), EF_CRED))
        self.assertEqual(ct.find_resident_marker_slots(
            _flash_from_bundle(_native_fixture()["bundle"])
        ), [0])

        fx = _native_fixture(
            rp_id="secret-marker.example",
        )
        flash = _flash_from_bundle(fx["bundle"])
        summaries = ct.list_resident_containers(flash)
        self.assertEqual(len(summaries), 1)
        summary = summaries[0]
        self.assertTrue(summary["marker_valid"])
        self.assertEqual(summary["slot"], 0)
        self.assertEqual(summary["marker_fid"], EF_CRED)
        parsed = [
            m for m in summary["manifests"] if m["present"] and m["parsed"]
        ]
        self.assertEqual(len(parsed), 1)
        self.assertTrue(parsed[0]["layout_valid"])
        types = {d["object_type"] for d in parsed[0]["descriptors"]}
        self.assertEqual(
            types,
            {
                OBJECT_RP_ID_HASH,
                OBJECT_CLIENT_ID,
                OBJECT_CREDENTIAL,
                OBJECT_PUBLIC_KEY,
                OBJECT_METADATA,
                OBJECT_STATE,
            },
        )
        self.assertTrue(
            all(d["record_present"] and d["record_header_ok"] for d in parsed[0]["descriptors"])
        )
        self.assertGreaterEqual(summary["pkor_record_count"], 6)
        self.assertGreaterEqual(summary["pkoc_record_count"], 1)

        # structure-only 摘要中不包含任何明文/密文/私钥内容
        text = json.dumps(summaries, ensure_ascii=False)
        self.assertNotIn(fx["envelope"].hex(), text)
        self.assertNotIn(fx["derived"].scalar.hex(), text)
        self.assertNotIn(fx["plaintext"].hex(), text)
        self.assertNotIn(KEYDEV.hex(), text)
        self.assertNotIn("payload", text)
        self.assertNotIn("private_key", text)


@unittest.skipUnless(
    os.environ.get("PICOKEY_FLASH_TEST_BIN"),
    "设置 PICOKEY_FLASH_TEST_BIN 后运行真实备份结构测试",
)
class RealBackupStructureTests(unittest.TestCase):
    def test_real_backup_resident_structure(self):
        path = os.environ["PICOKEY_FLASH_TEST_BIN"]
        with open(path, "rb") as f:
            data = f.read()
        self.assertEqual(len(data), 2 * 1024 * 1024)
        image = FlashImage(data)
        self.assertFalse(image.chain_errors)

        summaries = ct.list_resident_containers(image)
        self.assertTrue(summaries)

        manifest_count = 0
        descriptor_count = 0
        record_count = 0
        types: set[int] = set()
        for summary in summaries:
            self.assertTrue(summary["marker_valid"])
            self.assertGreaterEqual(summary["slot"], 0)
            self.assertLess(summary["slot"], 256)
            for manifest in summary["manifests"]:
                if not manifest["present"]:
                    continue
                self.assertTrue(manifest["parsed"])
                self.assertTrue(manifest["layout_valid"])
                manifest_count += 1
                for desc in manifest["descriptors"]:
                    descriptor_count += 1
                    types.add(desc["object_type"])
                    self.assertIn(desc["object_type"], range(1, 8))
                    if desc["record_present"]:
                        record_count += 1
                    self.assertTrue(desc["record_header_ok"])
        self.assertGreaterEqual(manifest_count, 1)
        self.assertGreaterEqual(descriptor_count, 1)
        self.assertGreaterEqual(record_count, descriptor_count)
        self.assertGreaterEqual(summaries[0]["pkoc_record_count"], 1)
        self.assertGreaterEqual(summaries[0]["pkor_record_count"], 1)
        # 原生 resident 容器核心对象类型集合（type 6 仅导入凭据存在）
        self.assertTrue(
            {
                OBJECT_RP_ID_HASH,
                OBJECT_CLIENT_ID,
                OBJECT_CREDENTIAL,
                OBJECT_PUBLIC_KEY,
                OBJECT_METADATA,
                OBJECT_STATE,
            }.issubset(types)
        )
        # 只输出结构计数；不打印/不解密任何 payload
        json.dumps(summaries, ensure_ascii=False)
        self.assertNotIn(KEYDEV.hex(), json.dumps(summaries))
        _ = TEST_UID  # 保持与 synth 接口一致性


if __name__ == "__main__":
    unittest.main()
