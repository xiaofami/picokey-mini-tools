"""T3: imported resident 凭据容器与目标镜像写入测试。

全部 fixture 来自 ``tests/import_kit.py`` 的固定合成值，不包含真实
PIN/secret/私钥/备份。
"""
from __future__ import annotations

import dataclasses
import json
import struct
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from picokey_tools import container_build as cb
from picokey_tools import containers as ct
from picokey_tools import credential_source as cs
from picokey_tools import flash_crypto as fc
from picokey_tools.flash_patch import DATA_POOL_RESERVED_END, FlashPatchError
from picokey_tools.flashfs import FlashImage, parse_phymarker
from picokey_tools.import_resident import (
    ImportedResidentCredential,
    ResidentImportError,
    apply_resident_import,
    plan_resident_import,
)

try:  # unittest discover -s tests
    import import_kit as ik
    from synth import make_flash_image
except ImportError:  # pragma: no cover
    from tests import import_kit as ik
    from tests.synth import make_flash_image

PHY_MARKER_OFFSET = 0x100000
PHY_MARKER_SIZE = 24
OBJECT_LAYOUT = {
    1: (1, 0x00),
    2: (1, 0x00),
    3: (2, 0x06),
    4: (1, 0x00),
    5: (1, 0x02),
    6: (2, 0x06),
    7: (1, 0x02),
}


class ResidentImportTestBase(unittest.TestCase):
    old_fixture = ik.build_old_device()
    target_fixture = ik.build_target_device()

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic-old.json"
            path.write_text(
                json.dumps(cls.old_fixture.json_payload(), ensure_ascii=False),
                encoding="utf-8",
            )
            cls.bundle = cs.load_source_json(path)
        cls.credentials = cls.bundle.credentials
        assert len(cls.credentials) == 2

    def setUp(self):
        self.image = self.target_fixture.image

    def _source_private_hexes(self) -> list[str]:
        return [cred.private_key.hex() for cred in self.credentials]

    def _assert_no_sensitive(self, text: str) -> None:
        for secret in self._source_private_hexes():
            self.assertNotIn(secret, text, "私钥出现在输出/异常中")
        self.assertNotIn(ik.OLD_PIN, text)
        self.assertNotIn(ik.TARGET_PIN, text)
        self.assertNotIn(ik.OLD_KEYDEV.hex(), text)
        self.assertNotIn(ik.TARGET_KEYDEV.hex(), text)

    def _plan(self, credentials=None, image=None):
        return plan_resident_import(
            self.image if image is None else image,
            ik.TARGET_SERIAL_HASH,
            ik.TARGET_KEYDEV,
            self.credentials if credentials is None else credentials,
        )

    def _apply(self, credentials=None, image=None):
        return apply_resident_import(
            self.image if image is None else image,
            ik.TARGET_SERIAL_HASH,
            ik.TARGET_KEYDEV,
            self.credentials if credentials is None else credentials,
        )

    def _records_by_fid(self) -> tuple[dict[int, bytes], list[str]]:
        records, warnings = self._plan()
        return dict(records), warnings

    def _primary_roots(self) -> ct.RootCandidate:
        return ct.RootCandidate(
            name="primary",
            namespace_id=ct.FIDO_OBJECT_NAMESPACE,
            manifest_root=ik.TARGET_KBASE,
            public_root=ik.TARGET_KBASE,
            secret_root=ik.TARGET_KEYDEV,
        )


class PlanTests(ResidentImportTestBase):
    def test_plan_fids_warnings_and_input_unchanged(self):
        before = bytes(self.image)
        records, warnings = self._plan()
        self.assertEqual(self.image, before)

        # 目标设备已有 slot 0，因此新凭据分配到 slot 1、2。
        self.assertEqual(len(records), 18)
        by_fid = dict(records)
        self.assertEqual(len(by_fid), 18)

        expected_slots = [1, 2]
        for slot in expected_slots:
            self.assertEqual(
                by_fid[ct.EF_CRED + slot],
                b"PKF1" + bytes([1, slot, 0, 0]),
            )
            self.assertIn(ct.resident_manifest_fid(slot, 0), by_fid)
            for object_type in range(1, 8):
                self.assertIn(
                    ct.resident_record_fid(slot, 0, object_type), by_fid
                )

        # 不覆盖目标已有记录 FID。
        original_fids = {fid for fid, _ in self.target_fixture.records}
        self.assertTrue(original_fids.isdisjoint(by_fid))

        # native 凭据启用 hmac-secret + largeBlobKey；imported 启用 largeBlobKey。
        self.assertEqual(len(warnings), 2)
        joined = "\n".join(warnings)
        self.assertIn("hmac-secret", warnings[0])
        self.assertIn("largeBlobKey", warnings[0])
        self.assertIn("largeBlobKey", warnings[1])
        self.assertNotIn("hmac-secret", warnings[1])
        self.assertIn("派生值", joined)
        self._assert_no_sensitive(joined)

    def test_plan_no_warnings_without_extension_flags(self):
        creds = [
            dataclasses.replace(
                cred,
                hmac_secret=False,
                large_blob_key_enabled=False,
            )
            for cred in self.credentials[:1]
        ]
        _records, warnings = self._plan(credentials=creds)
        self.assertEqual(warnings, [])

    def test_manifest_and_records_match_imported_layout(self):
        by_fid, _warnings = self._records_by_fid()
        primary = self._primary_roots()
        policy_hash = ct.resident_policy_hash()

        for slot, cred in zip([1, 2], self.credentials):
            manifest_raw = by_fid[ct.resident_manifest_fid(slot, 0)]
            manifest = ct.parse_manifest(
                manifest_raw, root=ik.TARGET_KBASE, verify=True
            )
            self.assertEqual(manifest.namespace_id, ct.FIDO_OBJECT_NAMESPACE)
            self.assertEqual(
                manifest.container_kind, ct.FIDO_RESIDENT_CONTAINER_KIND
            )
            self.assertEqual(manifest.container_id, slot)
            self.assertEqual(manifest.generation, 1)
            self.assertEqual(manifest.previous_generation, 0)
            self.assertEqual(manifest.object_count, 7)
            self.assertEqual(
                [d.object_type for d in manifest.objects],
                list(range(1, 8)),
            )

            for desc in manifest.objects:
                expected_protection, expected_flags = OBJECT_LAYOUT[
                    desc.object_type
                ]
                self.assertEqual(desc.object_tag, 0)
                self.assertEqual(desc.generation, 1)
                self.assertEqual(desc.policy_id, 0x0200)
                self.assertEqual(desc.key_domain, 0)
                self.assertEqual(desc.protection, expected_protection)
                self.assertEqual(desc.flags, expected_flags)
                self.assertEqual(
                    desc.record_id,
                    ct.resident_record_fid(slot, 0, desc.object_type),
                )
                self.assertEqual(desc.transaction_group, 0)

                rec_raw = by_fid[desc.record_id]
                ct.parse_record(rec_raw, manifest, desc)
                plain = ct.unseal_record(
                    rec_raw, manifest, desc, primary, policy_hash
                )
                self.assertEqual(len(plain), desc.logical_size)
                self.assertEqual(desc.logical_size, desc.stored_size)
                self._assert_object_payload(plain, desc.object_type, cred)

            # manifest 用目标 kbase 签名，不能用旧 kbase / keydev 验证。
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.parse_manifest(
                    manifest_raw, root=ik.OLD_KEYDEV, verify=True
                )

            # protection=2 record 用旧 keydev 无法解封。
            cred_desc = manifest.find(
                ct.FIDO_RESIDENT_OBJECT_CREDENTIAL, 0
            )
            self.assertIsNotNone(cred_desc)
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    by_fid[cred_desc.record_id],
                    manifest,
                    cred_desc,
                    ct.RootCandidate(
                        name="old",
                        namespace_id=ct.FIDO_OBJECT_NAMESPACE,
                        manifest_root=ik.OLD_KEYDEV,
                        public_root=ik.OLD_KEYDEV,
                        secret_root=ik.OLD_KEYDEV,
                    ),
                    policy_hash,
                )

    def _assert_object_payload(self, plain, object_type, cred):
        if object_type == 1:
            self.assertEqual(plain, cred.rp_id_hash)
            self.assertEqual(len(plain), 32)
        elif object_type == 2:
            self.assertEqual(plain, cred.resident_id)
            self.assertEqual(len(plain), 42)
        elif object_type == 3:
            self.assertEqual(plain, cred.credential_id)
        elif object_type == 4:
            cose = ct.decode_cbor(plain)
            self.assertEqual(cose.get(1), 2)
            self.assertEqual(cose.get(3), cred.alg)
            self.assertEqual(cose.get(-1), cred.curve)
            x = cose.get(-2)
            y = cose.get(-3)
            self.assertIsInstance(x, bytes)
            self.assertIsInstance(y, bytes)
            scalar_len = {1: 32, 2: 48, 3: 66, 8: 32}[cred.curve]
            self.assertEqual(len(x), scalar_len)
            self.assertEqual(len(y), scalar_len)
            if cred.public_key_cose_hex is not None:
                self.assertEqual(plain.hex(), cred.public_key_cose_hex)
        elif object_type == 5:
            meta = ct.parse_credential_metadata_cbor(plain)
            self.assertEqual(meta["rp_id"], cred.rp_id)
            self.assertEqual(meta["rp_id_hash"], cred.rp_id_hash)
            self.assertEqual(meta["user_id"], cred.user_id)
            self.assertEqual(meta["user_name"], cred.user_name)
            self.assertEqual(meta["user_display_name"], cred.user_display_name)
            self.assertEqual(meta["board_creation"], cred.board_creation)
            self.assertEqual(meta["use_sign_count"], cred.use_sign_count)
            self.assertEqual(meta["alg"], cred.alg)
            self.assertEqual(meta["curve"], cred.curve)
            self.assertEqual(meta["opts_rk"], cred.opts_rk)
            self.assertEqual(meta["rtc_creation"], cred.rtc_creation)
            self.assertEqual(meta["resident_id"], cred.resident_id)
            ext = meta["extensions"]
            self.assertEqual(ext["credProtect"], cred.cred_protect)
            self.assertEqual(ext["credBlob"], cred.cred_blob)
            self.assertEqual(ext["hmac-secret"], cred.hmac_secret)
            self.assertEqual(ext["largeBlobKey"], cred.large_blob_key_enabled)
            self.assertEqual(ext["thirdPartyPayment"], cred.third_party_payment)
        elif object_type == 6:
            scalar_len = {1: 32, 2: 48, 3: 66, 8: 32}[cred.curve]
            self.assertEqual(plain, cred.private_key)
            self.assertEqual(len(plain), scalar_len)
        elif object_type == 7:
            expected = (
                bytes([cred.status, 0x01])
                + struct.pack(">I", cred.expiration)
            )
            self.assertEqual(plain, expected)
            self.assertEqual(len(plain), 6)
        else:  # pragma: no cover
            self.fail(f"未覆盖 object_type={object_type}")

    def test_nondefault_alg_curve_fields_and_normalized_raw_key(self):
        # P-384 + 非默认 alg/curve，使用较短 raw 私钥验证左补零规范化。
        private_raw = b"\x00" * 46 + b"\x02\x03"  # 48 字节以内，前导零
        key_obj = ec.derive_private_key(
            int.from_bytes(private_raw, "big"), ec.SECP384R1()
        )
        nums = key_obj.public_key().public_numbers()
        base = self.credentials[0]
        cred = dataclasses.replace(
            base,
            alg=fc.FIDO2_ALG_ES384,
            curve=fc.FIDO2_CURVE_P384,
            private_key=private_raw.rjust(48, b"\x00"),
            public_key_cose_hex=None,
            hmac_secret=False,
            large_blob_key_enabled=False,
        )
        records, warnings = self._plan(credentials=[cred])
        self.assertEqual(warnings, [])
        by_fid = dict(records)
        slot = 1
        manifest = ct.parse_manifest(
            by_fid[ct.resident_manifest_fid(slot, 0)],
            root=ik.TARGET_KBASE,
            verify=True,
        )
        desc = manifest.find(ct.FIDO_RESIDENT_OBJECT_METADATA, 0)
        plain_meta = ct.unseal_record(
            by_fid[desc.record_id],
            manifest,
            desc,
            self._primary_roots(),
            ct.resident_policy_hash(),
        )
        meta = ct.parse_credential_metadata_cbor(plain_meta)
        self.assertEqual(meta["alg"], fc.FIDO2_ALG_ES384)
        self.assertEqual(meta["curve"], fc.FIDO2_CURVE_P384)
        raw_map = ct.decode_cbor(plain_meta)
        self.assertEqual(raw_map.get(0x09), fc.FIDO2_ALG_ES384)
        self.assertEqual(raw_map.get(0x0A), fc.FIDO2_CURVE_P384)
        # 固定宽度 x/y（P-384 为 48 字节）。
        self.assertEqual(
            nums.x.to_bytes(48, "big").hex(),
            ct.decode_cbor(
                ct.unseal_record(
                    by_fid[
                        manifest.find(ct.FIDO_RESIDENT_OBJECT_PUBLIC_KEY, 0).record_id
                    ],
                    manifest,
                    manifest.find(ct.FIDO_RESIDENT_OBJECT_PUBLIC_KEY, 0),
                    self._primary_roots(),
                    ct.resident_policy_hash(),
                )
            )[-2].hex(),
        )
        priv_desc = manifest.find(ct.FIDO_RESIDENT_OBJECT_PRIVATE_KEY, 0)
        plain_priv = ct.unseal_record(
            by_fid[priv_desc.record_id],
            manifest,
            priv_desc,
            self._primary_roots(),
            ct.resident_policy_hash(),
        )
        self.assertEqual(plain_priv, private_raw)
        self.assertEqual(len(plain_priv), 48)

    def test_slot_selection_skips_marker_manifest_and_legacy_conflicts(self):
        conflicts = [
            (ct.resident_record_fid(1, 0, 1), b"conflict-modern-record"),
            (ct.resident_manifest_fid(2, 1), b"conflict-manifest-slot1"),
            (ct.resident_record_fid_legacy(3, 0, 6), b"conflict-legacy-record"),
        ]
        image = make_flash_image(
            list(self.target_fixture.records) + conflicts,
            uid=ik.TARGET_UID,
        )
        records, _warnings = self._plan(image=image)
        by_fid = dict(records)
        self.assertIn(ct.EF_CRED + 4, by_fid)
        self.assertIn(ct.EF_CRED + 5, by_fid)
        for skipped in (1, 2, 3):
            self.assertNotIn(ct.EF_CRED + skipped, by_fid)

    def test_empty_credentials_returns_empty(self):
        records, warnings = self._plan(credentials=[])
        self.assertEqual(records, [])
        self.assertEqual(warnings, [])
        patched, summaries = self._apply(credentials=[])
        self.assertEqual(patched, bytes(self.image))
        self.assertEqual(summaries, [])


class ApplyTests(ResidentImportTestBase):
    def test_apply_preserves_existing_and_extracts_all_credentials(self):
        original = bytes(self.image)
        patched, summaries = self._apply()
        self.assertEqual(len(patched), len(original))
        self.assertNotEqual(patched, original)

        # 摘要只含 slot/rp_id/credential_id 等，不含私钥。
        self.assertEqual(len(summaries), 2)
        self.assertEqual([s.slot for s in summaries], [1, 2])
        for summary, cred in zip(summaries, self.credentials):
            self.assertIsInstance(summary, ImportedResidentCredential)
            self.assertEqual(summary.rp_id, cred.rp_id)
            self.assertEqual(summary.credential_id_hex, cred.credential_id.hex())
            self.assertEqual(summary.resident_id_hex, cred.resident_id.hex())
            self.assertTrue(summary.imported)
            self.assertFalse(hasattr(summary, "private_key"))
            self._assert_no_sensitive(repr(summary))
            self._assert_no_sensitive(json.dumps(summary.as_dict()))

        # 镜像结构、phy marker、目标 PIN/keydev 与已有记录 payload 不变。
        flash = FlashImage(patched)
        self.assertEqual(flash.chain_errors, {})
        marker = parse_phymarker(patched)
        self.assertTrue(marker.crc_ok)
        self.assertEqual(marker.uid, ik.TARGET_UID)
        self.assertEqual(
            patched[PHY_MARKER_OFFSET : PHY_MARKER_OFFSET + PHY_MARKER_SIZE],
            original[PHY_MARKER_OFFSET : PHY_MARKER_OFFSET + PHY_MARKER_SIZE],
        )
        original_flash = FlashImage(original)
        for fid in (ik.EF_PIN, ik.EF_KEY_DEV):
            self.assertEqual(
                flash.get_file(fid), original_flash.get_file(fid)
            )
        for fid, payload in self.target_fixture.records:
            self.assertEqual(flash.get_file(fid), payload)

        extracted = ct.extract_resident_credentials(
            flash, ik.TARGET_SERIAL_HASH, ik.TARGET_KEYDEV
        )
        self.assertEqual([c.slot for c in extracted], [0, 1, 2])

        # 目标原有凭据保持可读且字段不变。
        self._assert_existing_target_credential(extracted[0])

        # 新增 imported 凭据逐字段与源一致。
        for extracted_cred, source, summary in zip(
            extracted[1:], self.credentials, summaries
        ):
            self._assert_imported_matches_source(
                extracted_cred, source, summary.slot
            )

        # 旧 keydev 或旧 serial_hash 均无法解开新镜像中的新记录。
        with self.assertRaises(ct.ContainerError):
            ct.extract_resident_credentials(
                flash, ik.TARGET_SERIAL_HASH, ik.OLD_KEYDEV
            )
        with self.assertRaises(ct.ContainerError):
            ct.extract_resident_credentials(
                flash, ik.OLD_SERIAL_HASH, ik.TARGET_KEYDEV
            )
        with self.assertRaises(ct.ContainerError):
            ct.extract_resident_credentials(
                flash, ik.OLD_SERIAL_HASH, ik.OLD_KEYDEV
            )

    def _assert_existing_target_credential(self, extracted):
        expected = self.target_fixture.resident_credentials[0]
        self.assertEqual(extracted.slot, 0)
        self.assertEqual(extracted.rp_id, expected["rp_id"])
        self.assertEqual(extracted.rp_id_hash, expected["rp_id_hash"])
        self.assertEqual(extracted.user_id_hex, expected["user_id_hex"])
        self.assertEqual(extracted.user_name, expected["user_name"])
        self.assertEqual(
            extracted.user_display_name, expected["user_display_name"]
        )
        self.assertEqual(extracted.credential_id_hex, expected["credential_id_hex"])
        self.assertEqual(extracted.resident_id_hex, expected["resident_id_hex"])
        self.assertEqual(extracted.alg, expected["alg"])
        self.assertEqual(extracted.curve, expected["curve"])
        self.assertEqual(
            extracted.public_key_cose_hex, expected["public_key_cose_hex"]
        )
        self.assertEqual(extracted.private_key_hex, expected["private_key_hex"])
        self.assertEqual(
            extracted.private_key_encoding, expected["private_key_encoding"]
        )
        self.assertFalse(extracted.imported)
        self.assertEqual(extracted.status, expected["status"])
        self.assertEqual(extracted.properties, expected["properties"])
        self.assertEqual(extracted.expiration, expected["expiration"])
        self.assertEqual(extracted.cred_protect, expected["cred_protect"])
        self.assertEqual(extracted.cred_blob_hex, expected["cred_blob_hex"])
        self.assertEqual(extracted.hmac_secret, expected["hmac_secret"])
        self.assertEqual(
            extracted.large_blob_key_enabled,
            expected["large_blob_key_enabled"],
        )
        self.assertEqual(
            extracted.third_party_payment, expected["third_party_payment"]
        )
        self.assertEqual(extracted.use_sign_count, expected["use_sign_count"])
        self.assertEqual(extracted.board_creation, expected["board_creation"])
        self.assertEqual(extracted.rtc_creation, expected["rtc_creation"])
        self.assertEqual(extracted.opts_rk, expected["opts_rk"])

    def _assert_imported_matches_source(self, extracted, source, slot):
        self.assertEqual(extracted.slot, slot)
        self.assertEqual(extracted.rp_id, source.rp_id)
        self.assertEqual(extracted.rp_id_hash, source.rp_id_hash.hex())
        self.assertEqual(extracted.user_id_hex, source.user_id.hex())
        self.assertEqual(extracted.user_name, source.user_name)
        self.assertEqual(extracted.user_display_name, source.user_display_name)
        self.assertEqual(
            extracted.credential_id_hex, source.credential_id.hex()
        )
        self.assertEqual(extracted.resident_id_hex, source.resident_id.hex())
        self.assertEqual(extracted.alg, source.alg)
        self.assertEqual(extracted.curve, source.curve)
        self.assertEqual(
            extracted.public_key_cose_hex, source.public_key_cose_hex
        )
        self.assertEqual(extracted.private_key_hex, source.private_key.hex())
        self.assertEqual(extracted.private_key_encoding, "raw")
        self.assertIsNotNone(extracted.private_key_pem)
        self.assertTrue(extracted.imported)
        self.assertEqual(extracted.properties, 0x01)
        self.assertEqual(extracted.status, source.status)
        self.assertEqual(extracted.expiration, source.expiration)
        self.assertEqual(extracted.cred_protect, source.cred_protect)
        self.assertEqual(extracted.cred_blob_hex, source.cred_blob_hex)
        self.assertEqual(extracted.hmac_secret, source.hmac_secret)
        self.assertEqual(
            extracted.large_blob_key_enabled, source.large_blob_key_enabled
        )
        self.assertEqual(
            extracted.third_party_payment, source.third_party_payment
        )
        self.assertEqual(extracted.use_sign_count, source.use_sign_count)
        self.assertEqual(extracted.board_creation, source.board_creation)
        self.assertEqual(extracted.rtc_creation, source.rtc_creation)
        self.assertEqual(extracted.opts_rk, source.opts_rk)
        self.assertEqual(extracted.public_key_kty, 2)
        self.assertEqual(extracted.public_key_alg, source.alg)
        self.assertEqual(extracted.public_key_crv, source.curve)

        # 扩展派生材料改用目标 keydev，值变化但标志保留。
        if fc.credential_resident_id_uses_stable_keys(source.resident_id):
            key_seed = source.resident_id
        else:
            key_seed = source.credential_id
        if source.large_blob_key_enabled:
            self.assertEqual(
                extracted.large_blob_key_hex,
                fc.derive_large_blob_key(key_seed, ik.TARGET_KEYDEV).hex(),
            )
        else:
            self.assertIsNone(extracted.large_blob_key_hex)
        if source.hmac_secret:
            self.assertEqual(
                extracted.hmac_secret_key_hex,
                fc.derive_hmac_secret_key(key_seed, ik.TARGET_KEYDEV).hex(),
            )
        else:
            self.assertIsNone(extracted.hmac_secret_key_hex)

        # 与旧设备上的派生值不同（仅检查 fixture 中启用的扩展）。
        old_expected = self.old_fixture.resident_credentials[
            self.credentials.index(source)
        ]
        if source.large_blob_key_enabled:
            self.assertNotEqual(
                extracted.large_blob_key_hex,
                old_expected["large_blob_key_hex"],
            )
        if source.hmac_secret:
            self.assertNotEqual(
                extracted.hmac_secret_key_hex,
                old_expected["hmac_secret_key_hex"],
            )

    def test_plan_and_apply_reject_invalid_resident_id_without_leak(self):
        bad_creds = [
            dataclasses.replace(self.credentials[0], resident_id=b"\x00" * 42)
        ]
        with self.assertRaises(ResidentImportError) as ctx:
            self._plan(credentials=bad_creds)
        self._assert_no_sensitive(str(ctx.exception))
        with self.assertRaises(ResidentImportError) as ctx2:
            self._apply(credentials=bad_creds)
        self._assert_no_sensitive(str(ctx2.exception))

        # 长度不足同样拒绝。
        short_creds = [
            dataclasses.replace(
                self.credentials[0], resident_id=bytes(41)
            )
        ]
        with self.assertRaises(ResidentImportError):
            self._plan(credentials=short_creds)

    def test_no_empty_slot_rejected_without_leak(self):
        records = list(self.target_fixture.records)
        for slot in range(1, 256):
            records.append(
                (ct.EF_CRED + slot, b"PKF1" + bytes([1, slot, 0, 0]))
            )
        full_image = make_flash_image(records, uid=ik.TARGET_UID)
        with self.assertRaises(ResidentImportError) as ctx:
            self._plan(
                credentials=self.credentials[:1], image=full_image
            )
        self.assertIn("slot", str(ctx.exception))
        self._assert_no_sensitive(str(ctx.exception))
        with self.assertRaises(ResidentImportError):
            self._apply(credentials=self.credentials[:1], image=full_image)

    def test_insufficient_space_rejected_without_leak(self):
        base = make_flash_image(
            list(self.target_fixture.records), uid=ik.TARGET_UID
        )
        flash = FlashImage(base)
        data_chain = [
            rec for rec in flash.records if rec.region == FlashImage.REGION_DATA
        ]
        tail_addr = min(rec.addr for rec in data_chain)
        remaining = tail_addr - DATA_POOL_RESERVED_END
        self.assertGreater(remaining, 100)
        # 留出 32 字节，小于一个新增容器的总大小。
        filler_len = remaining - 16 - 32
        filler = b"\xaa" * filler_len
        tight_image = make_flash_image(
            list(self.target_fixture.records) + [(0xAB00, filler)],
            uid=ik.TARGET_UID,
        )
        with self.assertRaises(FlashPatchError) as ctx:
            self._apply(image=tight_image)
        self.assertIn("空间不足", str(ctx.exception))
        self._assert_no_sensitive(str(ctx.exception))

    def test_invalid_target_roots_rejected(self):
        with self.assertRaises(ResidentImportError):
            plan_resident_import(
                self.image, b"\x00" * 31, ik.TARGET_KEYDEV, self.credentials
            )
        with self.assertRaises(ResidentImportError):
            plan_resident_import(
                self.image, ik.TARGET_SERIAL_HASH, b"\x00" * 33, self.credentials
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
