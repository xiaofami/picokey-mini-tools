"""T4: OATH 容器写入、access code 校验与冲突处理测试。

所有 fixture 来自 ``tests/import_kit.py`` 与 ``tests/synth.py`` 的固定合成值，
不包含任何真实 PIN/secret/备份。
"""
from __future__ import annotations

import base64
import hashlib
import struct
import unittest
from dataclasses import replace

from picokey_tools import containers as ct
from picokey_tools import credential_source as cs
from picokey_tools import import_oath as oi
from picokey_tools import oath_extract as oe
from picokey_tools.flash_patch import DATA_POOL_RESERVED_END
from picokey_tools.flashfs import FlashImage, parse_tlv

try:  # unittest discover -s tests
    import import_kit as ik
    from synth import make_flash_image
except ImportError:  # pragma: no cover
    from tests import import_kit as ik
    from tests.synth import make_flash_image


ACCESS_CODE = "target-oath-code-7788"
WRONG_ACCESS_CODE = "wrong-oath-code-9999"


def build_account(
    name: str,
    account_type: str = "TOTP",
    algorithm: str = "SHA1",
    digits: int = 6,
    secret: bytes = b"T4-DEFAULT-SECRET",
    *,
    counter: int | None = None,
    touch_required: bool = False,
    period: int | None = None,
) -> cs.SourceOathAccount:
    """构造规范化 SourceOathAccount（uri 与提取端规范一致）。"""
    if account_type == "TOTP":
        resolved_period = 30 if period is None else period
    else:
        resolved_period = period
    uri = ik.build_otpauth_uri(
        name=name,
        account_type=account_type,
        algorithm=algorithm,
        digits=digits,
        secret=secret,
        period=resolved_period,
        counter=counter,
    )
    return cs.SourceOathAccount(
        name=name,
        type=account_type,
        algorithm=algorithm,
        digits=digits,
        secret=secret,
        period=resolved_period,
        counter=counter,
        touch_required=touch_required,
        uri=uri,
    )


class OathImportTestBase(unittest.TestCase):
    target_fixture = ik.build_target_device()
    access_fixture = ik.build_target_device(oath_access_code=ACCESS_CODE)
    otp_pin_fixture = ik.build_target_device(otp_pin_present=True)

    @staticmethod
    def _secret_forms(secret: bytes) -> set[str]:
        forms = {
            secret.hex(),
            secret.hex().upper(),
            base64.b32encode(secret).decode("ascii").rstrip("="),
        }
        try:
            forms.add(secret.decode("ascii"))
        except UnicodeDecodeError:
            pass
        return forms

    def _assert_no_sensitive(
        self,
        text: str,
        *,
        secrets: tuple[bytes, ...] | list[bytes] = (),
        codes: tuple[str, ...] | list[str] = (),
    ) -> None:
        haystack = f"{text}\n{text!r}"
        for secret in secrets:
            for form in self._secret_forms(bytes(secret)):
                self.assertNotIn(form, haystack, "secret 出现在错误信息中")
        for code in codes:
            if code:
                self.assertNotIn(code, haystack, "access code 出现在错误信息中")

    def _assert_account_matches(self, actual, source) -> None:
        self.assertEqual(actual.name, source.name)
        self.assertEqual(actual.type, source.type)
        self.assertEqual(actual.algorithm, source.algorithm)
        self.assertEqual(actual.digits, source.digits)
        self.assertEqual(actual.secret, source.secret)
        self.assertEqual(actual.period, source.period)
        self.assertEqual(actual.counter, source.counter)
        self.assertEqual(actual.touch_required, source.touch_required)
        self.assertEqual(actual.uri, source.uri)


class OathImportRoundTripTests(OathImportTestBase):
    def _mixed_accounts(self):
        return [
            build_account(
                "T4 Import TOTP SHA1:alice",
                "TOTP",
                "SHA1",
                6,
                b"T4-TOTP-SHA1-SECRET-0001",
            ),
            build_account(
                "T4 Import TOTP SHA256:bob",
                "TOTP",
                "SHA256",
                8,
                b"T4-TOTP-SHA256-SECRET-0002",
                touch_required=True,
            ),
            build_account(
                "T4 Import TOTP SHA512:carol",
                "TOTP",
                "SHA512",
                6,
                b"T4-TOTP-SHA512-SECRET-0003",
                touch_required=True,
            ),
            build_account(
                "T4 Import HOTP SHA1:dave",
                "HOTP",
                "SHA1",
                8,
                b"T4-HOTP-SHA1-SECRET-0004",
                counter=0,
            ),
            build_account(
                "T4 Import HOTP SHA256:erin",
                "HOTP",
                "SHA256",
                6,
                b"T4-HOTP-SHA256-SECRET-0005",
                counter=42,
                touch_required=True,
            ),
            build_account(
                "T4 Import HOTP SHA512:frank",
                "HOTP",
                "SHA512",
                8,
                b"T4-HOTP-SHA512-SECRET-0006",
                counter=0x123456789ABCDEF0,
            ),
        ]

    def test_mixed_accounts_roundtrip_and_target_preserved(self):
        target = self.target_fixture
        accounts = self._mixed_accounts()
        records, imported, skipped, warnings = oi.plan_oath_import(
            target.image, target.serial_hash, accounts
        )
        self.assertEqual(len(records), len(accounts) * 4)
        self.assertEqual(imported, [account.name for account in accounts])
        self.assertEqual(skipped, [])
        self.assertEqual(warnings, [])

        input_copy = bytearray(target.image)
        patched = oi.apply_oath_import(
            input_copy, target.serial_hash, accounts
        )
        self.assertEqual(bytes(input_copy), target.image)  # 输入不被修改
        self.assertEqual(len(patched), len(target.image))

        original_flash = FlashImage(target.image)
        flash = FlashImage(patched)
        self.assertEqual(flash.chain_errors, {})
        # 原目标所有记录 payload 保留（含已有 OATH/resident/PIN/keydev）
        for rec in original_flash.all_records:
            self.assertEqual(flash.get_file(rec.fid), rec.payload)

        extracted = oe.extract_oath(flash, target.serial_hash)
        by_name = {account.name: account for account in extracted}
        self.assertEqual(len(extracted), len(accounts) + 1)
        self.assertEqual(len(by_name), len(accounts) + 1)

        # 目标原有账户仍可提取且字段不变
        expected_target = target.oath_accounts[0]
        existing = by_name[expected_target["name"]]
        self.assertEqual(existing.type, expected_target["type"])
        self.assertEqual(existing.algorithm, expected_target["algorithm"])
        self.assertEqual(existing.digits, expected_target["digits"])
        self.assertEqual(
            existing.secret_base32, expected_target["secret_base32"]
        )
        self.assertEqual(existing.period, expected_target["period"])
        self.assertIsNone(existing.counter)
        self.assertFalse(existing.touch_required)
        self.assertEqual(existing.uri, expected_target["uri"])

        for source in accounts:
            self._assert_account_matches(by_name[source.name], source)

        # 新容器根密钥来自目标 serial_hash（kbase），换源 serial_hash 无法解开
        with self.assertRaises(oe.OathRecordError):
            oe.extract_oath(flash, ik.OLD_SERIAL_HASH)

    def test_old_fixture_accounts_import_into_target(self):
        old = ik.build_old_device()
        target = self.target_fixture
        accounts = [
            cs.SourceOathAccount(
                name=entry["name"],
                type=entry["type"],
                algorithm=entry["algorithm"],
                digits=entry["digits"],
                secret=bytes.fromhex(entry["secret_hex"]),
                period=entry["period"],
                counter=entry["counter"],
                touch_required=entry["touch_required"],
                uri=entry["uri"],
            )
            for entry in old.oath_accounts
        ]
        patched = oi.apply_oath_import(
            target.image, target.serial_hash, accounts
        )
        extracted = oe.extract_oath(FlashImage(patched), target.serial_hash)
        by_name = {account.name: account for account in extracted}
        self.assertEqual(
            set(by_name),
            {target.oath_accounts[0]["name"]}
            | {account.name for account in accounts},
        )
        for source in accounts:
            self._assert_account_matches(by_name[source.name], source)

    def test_empty_accounts_is_noop(self):
        target = self.target_fixture
        for accounts in ([], None):
            records, imported, skipped, warnings = oi.plan_oath_import(
                target.image, target.serial_hash, accounts
            )
            self.assertEqual(records, [])
            self.assertEqual(imported, [])
            self.assertEqual(skipped, [])
            self.assertEqual(warnings, [])
            patched = oi.apply_oath_import(
                target.image, target.serial_hash, accounts
            )
            self.assertEqual(patched, target.image)


class OathContainerLayoutTests(OathImportTestBase):
    def test_marker_manifest_records_policy_and_tlv_payloads(self):
        target = self.target_fixture
        accounts = [
            build_account(
                "T4 Layout TOTP:touch",
                "TOTP",
                "SHA512",
                8,
                b"T4-LAYOUT-TOTP-SECRET",
                touch_required=True,
            ),
            build_account(
                "T4 Layout HOTP:plain",
                "HOTP",
                "SHA256",
                6,
                b"T4-LAYOUT-HOTP-SECRET",
                counter=0x0102030405060708,
                touch_required=False,
            ),
        ]
        records, imported, skipped, warnings = oi.plan_oath_import(
            target.image, target.serial_hash, accounts
        )
        self.assertEqual(imported, [account.name for account in accounts])
        self.assertEqual(skipped, [])
        self.assertEqual(warnings, [])

        record_map: dict[int, bytes] = {}
        for fid, payload in records:
            self.assertNotIn(fid, record_map)
            record_map[fid] = payload

        root = ct.RootCandidate(
            name="oath",
            namespace_id=oe.FIDO_OATH_OBJECT_NAMESPACE,
            manifest_root=target.kbase,
            public_root=target.kbase,
            secret_root=target.kbase,
        )
        expected_slots = [1, 2]  # 目标 fixture 的 slot 0 已被旧式账户占用
        for slot, source in zip(expected_slots, accounts):
            marker_fid = oe.EF_OATH_CRED + slot
            marker = record_map[marker_fid]
            self.assertEqual(marker, b"PKO1" + bytes([1, slot, 0, 0]))
            self.assertTrue(oe.is_oath_marker(marker, marker_fid))

            manifest_fid = oe.oath_manifest_fid(slot, 0)
            self.assertEqual(manifest_fid, 0xB000 | slot)
            self.assertNotIn(oe.oath_manifest_fid(slot, 1), record_map)
            manifest_raw = record_map[manifest_fid]
            manifest = ct.parse_manifest(
                manifest_raw, root=target.kbase, verify=True
            )
            self.assertEqual(manifest.flags, 0)
            self.assertEqual(
                manifest.namespace_id, oe.FIDO_OATH_OBJECT_NAMESPACE
            )
            self.assertEqual(manifest.namespace_id, 3)
            self.assertEqual(
                manifest.container_kind, oe.FIDO_OATH_CONTAINER_KIND
            )
            self.assertEqual(manifest.container_kind, 2)
            self.assertEqual(manifest.container_id, slot)
            self.assertEqual(manifest.generation, 1)
            self.assertEqual(manifest.previous_generation, 0)
            self.assertEqual(manifest.object_count, 2)

            descs = {desc.object_type: desc for desc in manifest.objects}
            self.assertEqual(set(descs), {1, 2})

            cred_desc = descs[oe.FIDO_OATH_OBJECT_CREDENTIAL]
            self.assertEqual(
                cred_desc.record_id,
                oe.oath_record_fid(slot, 0, oe.FIDO_OATH_OBJECT_CREDENTIAL),
            )
            self.assertEqual(cred_desc.record_id, 0xB200 | slot)
            self.assertEqual(cred_desc.policy_id, oe.FIDO_OATH_POLICY_ID)
            self.assertEqual(cred_desc.policy_id, 0x0201)
            self.assertEqual(cred_desc.key_domain, 0)
            self.assertEqual(
                cred_desc.protection,
                ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
            )
            self.assertEqual(cred_desc.protection, 2)
            self.assertEqual(cred_desc.flags, 0x16)
            self.assertEqual(cred_desc.transaction_group, 1)
            self.assertEqual(cred_desc.generation, 1)

            meta_desc = descs[oe.FIDO_OATH_OBJECT_METADATA]
            self.assertEqual(
                meta_desc.record_id,
                oe.oath_record_fid(slot, 0, oe.FIDO_OATH_OBJECT_METADATA),
            )
            self.assertEqual(meta_desc.record_id, 0xB300 | slot)
            self.assertEqual(meta_desc.policy_id, 0x0201)
            self.assertEqual(meta_desc.key_domain, 0)
            self.assertEqual(
                meta_desc.protection,
                ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
            )
            self.assertEqual(meta_desc.protection, 1)
            self.assertEqual(meta_desc.flags, 0x12)
            self.assertEqual(meta_desc.transaction_group, 1)
            self.assertEqual(meta_desc.generation, 1)

            cred_raw = record_map[cred_desc.record_id]
            meta_raw = record_map[meta_desc.record_id]
            ct.parse_record(cred_raw, manifest, cred_desc)
            ct.parse_record(meta_raw, manifest, meta_desc)
            cred_plain = ct.unseal_record(
                cred_raw,
                manifest,
                cred_desc,
                root,
                oe.OATH_POLICY_HASH,
            )
            meta_plain = ct.unseal_record(
                meta_raw,
                manifest,
                meta_desc,
                root,
                oe.OATH_POLICY_HASH,
            )

            type_byte = (
                oe.OATH_TYPE_TOTP
                if source.type == "TOTP"
                else oe.OATH_TYPE_HOTP
            ) | {"SHA1": 1, "SHA256": 2, "SHA512": 3}[source.algorithm]

            cred_items = dict(parse_tlv(cred_plain))
            self.assertEqual(
                cred_items[oe.TAG_NAME], source.name.encode("utf-8")
            )
            self.assertEqual(
                cred_items[oe.TAG_KEY],
                bytes([type_byte, source.digits]) + source.secret,
            )
            if source.touch_required:
                self.assertEqual(
                    cred_items[oe.TAG_PROPERTY], bytes([oe.PROP_TOUCH])
                )
            else:
                self.assertNotIn(oe.TAG_PROPERTY, cred_items)
            if source.type == "HOTP":
                self.assertEqual(
                    cred_items[oe.TAG_IMF],
                    source.counter.to_bytes(8, "big"),
                )
            else:
                self.assertNotIn(oe.TAG_IMF, cred_items)

            meta_items = dict(parse_tlv(meta_plain))
            self.assertEqual(
                meta_items[oe.TAG_NAME], source.name.encode("utf-8")
            )
            self.assertEqual(
                meta_items[oe.TAG_KEY], bytes([type_byte, source.digits])
            )
            self.assertEqual(len(meta_items[oe.TAG_KEY]), 2)
            if source.touch_required:
                self.assertEqual(
                    meta_items[oe.TAG_PROPERTY], bytes([oe.PROP_TOUCH])
                )
            else:
                self.assertNotIn(oe.TAG_PROPERTY, meta_items)
            self.assertNotIn(oe.TAG_IMF, meta_items)

            # 错误 root 无法验证 manifest / 解封 record
            wrong_root = b"\x00" * 32
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.parse_manifest(
                    manifest_raw, root=wrong_root, verify=True
                )
            bad_roots = ct.RootCandidate(
                name="bad",
                namespace_id=oe.FIDO_OATH_OBJECT_NAMESPACE,
                manifest_root=wrong_root,
                public_root=wrong_root,
                secret_root=wrong_root,
            )
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    cred_raw,
                    manifest,
                    cred_desc,
                    bad_roots,
                    oe.OATH_POLICY_HASH,
                )
            with self.assertRaises(ct.ContainerIntegrityError):
                ct.unseal_record(
                    meta_raw,
                    manifest,
                    meta_desc,
                    bad_roots,
                    oe.OATH_POLICY_HASH,
                )

        patched = oi.apply_oath_import(
            target.image, target.serial_hash, accounts
        )
        patched_flash = FlashImage(patched)
        self.assertEqual(patched_flash.chain_errors, {})
        for fid, payload in records:
            self.assertEqual(patched_flash.get_file(fid), payload)
        self.assertEqual(
            oe.OATH_POLICY_HASH,
            hashlib.sha256(oe.OATH_INTERNAL_POLICY).digest()[:16],
        )


class OathSlotSelectionTests(OathImportTestBase):
    def test_slots_with_any_occupied_container_fid_are_skipped(self):
        base = self.target_fixture
        blocked = [
            oe.oath_manifest_fid(1, 0),
            oe.oath_manifest_fid(2, 1),
            oe.oath_record_fid(3, 0, oe.FIDO_OATH_OBJECT_CREDENTIAL),
            oe.oath_record_fid(4, 1, oe.FIDO_OATH_OBJECT_METADATA),
            oe.oath_record_fid(5, 0, oe.FIDO_OATH_OBJECT_METADATA),
        ]
        records = list(base.records) + [
            (fid, b"blocked-slot") for fid in blocked
        ]
        image = make_flash_image(records, uid=base.uid)
        account = build_account(
            "T4 Slot After Blocked:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-SLOT-SECRET-0001",
        )
        plan_records, imported, skipped, warnings = oi.plan_oath_import(
            image, base.serial_hash, [account]
        )
        self.assertEqual(imported, [account.name])
        self.assertEqual(skipped, [])
        self.assertEqual(warnings, [])
        slot = 6
        self.assertEqual(
            {fid for fid, _payload in plan_records},
            {
                oe.EF_OATH_CRED + slot,
                oe.oath_manifest_fid(slot, 0),
                oe.oath_record_fid(
                    slot, 0, oe.FIDO_OATH_OBJECT_CREDENTIAL
                ),
                oe.oath_record_fid(slot, 0, oe.FIDO_OATH_OBJECT_METADATA),
            },
        )

        patched = oi.apply_oath_import(image, base.serial_hash, [account])
        flash = FlashImage(patched)
        self.assertEqual(flash.chain_errors, {})
        extracted = oe.extract_oath(flash, base.serial_hash)
        by_name = {item.name: item for item in extracted}
        self.assertIn(base.oath_accounts[0]["name"], by_name)
        self._assert_account_matches(by_name[account.name], account)
        # 被占用的 FID 记录仍在且 payload 未变
        for fid in blocked:
            self.assertEqual(flash.get_file(fid), b"blocked-slot")

    def test_no_free_slot_raises(self):
        base = self.target_fixture
        records = list(base.records)
        full_secret = b"T4-FULL-SLOT-SECRET"
        for slot in range(1, oe.OATH_CREDENTIAL_SLOT_COUNT):
            records.append(
                (
                    oe.EF_OATH_CRED + slot,
                    ik.build_oath_tlv_payload(
                        name=f"T4 Full Slot {slot}:user@synth.example",
                        account_type="TOTP",
                        algorithm="SHA1",
                        digits=6,
                        secret=full_secret,
                    ),
                )
            )
        image = make_flash_image(records, uid=base.uid)
        self.assertEqual(
            len(oe.extract_oath(FlashImage(image), base.serial_hash)),
            oe.OATH_CREDENTIAL_SLOT_COUNT,
        )
        account = build_account(
            "T4 No Slot:new",
            "TOTP",
            "SHA256",
            8,
            b"T4-NO-SLOT-SECRET",
        )
        with self.assertRaises(oi.OathImportSpaceError) as cm:
            oi.plan_oath_import(image, base.serial_hash, [account])
        self._assert_no_sensitive(
            str(cm.exception),
            secrets=[full_secret, account.secret],
        )
        self._assert_no_sensitive(
            repr(cm.exception),
            secrets=[full_secret, account.secret],
        )
        with self.assertRaises(oi.OathImportError):
            oi.apply_oath_import(image, base.serial_hash, [account])


class OathSpaceTests(OathImportTestBase):
    def test_data_pool_space_exhaustion_raises(self):
        empty = make_flash_image([], uid=ik.TARGET_UID)
        flash = FlashImage(empty)
        available = flash.end_data_pool - DATA_POOL_RESERVED_END
        self.assertGreater(available, 0x20000)
        # 扩展长度记录头 16 字节；尾部仅留 64 字节可用空间
        payload_len = available - 16 - 64
        self.assertGreaterEqual(payload_len, 0xFFFF)
        image = make_flash_image(
            [(0x1234, b"\xaa" * payload_len)], uid=ik.TARGET_UID
        )
        self.assertEqual(FlashImage(image).chain_errors, {})
        account = build_account(
            "T4 Space Full:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-SPACE-SECRET",
        )
        records, imported, skipped, warnings = oi.plan_oath_import(
            image, ik.TARGET_SERIAL_HASH, [account]
        )
        self.assertEqual(imported, [account.name])
        self.assertEqual(skipped, [])
        self.assertEqual(warnings, [])
        self.assertGreater(
            sum(12 + len(payload) for _fid, payload in records), 64
        )

        with self.assertRaises(oi.OathImportSpaceError) as cm:
            oi.apply_oath_import(
                image, ik.TARGET_SERIAL_HASH, [account]
            )
        self._assert_no_sensitive(
            str(cm.exception), secrets=[account.secret]
        )
        # 失败后原镜像输入未被修改
        self.assertEqual(FlashImage(image).chain_errors, {})


class OathAccessCodeTests(OathImportTestBase):
    def test_missing_access_code_rejected(self):
        fixture = self.access_fixture
        account = build_account(
            "T4 Access Missing:user",
            "TOTP",
            "SHA256",
            8,
            b"T4-ACCESS-SECRET-0001",
        )
        for bad_code in (None, ""):
            with self.subTest(bad_code=repr(bad_code)):
                with self.assertRaises(oi.OathImportAccessError) as cm:
                    oi.plan_oath_import(
                        fixture.image,
                        fixture.serial_hash,
                        [account],
                        bad_code,
                    )
                self.assertIn("access code", str(cm.exception))
                self._assert_no_sensitive(
                    str(cm.exception),
                    secrets=[account.secret],
                    codes=[ACCESS_CODE, WRONG_ACCESS_CODE],
                )
                self._assert_no_sensitive(
                    repr(cm.exception),
                    secrets=[account.secret],
                    codes=[ACCESS_CODE, WRONG_ACCESS_CODE],
                )
                with self.assertRaises(oi.OathImportAccessError):
                    oi.apply_oath_import(
                        fixture.image,
                        fixture.serial_hash,
                        [account],
                        bad_code,
                    )

    def test_wrong_access_code_rejected_without_leaking(self):
        fixture = self.access_fixture
        account = build_account(
            "T4 Access Wrong:user",
            "HOTP",
            "SHA512",
            8,
            b"T4-WRONG-CODE-SECRET",
            counter=7,
        )
        with self.assertRaises(oi.OathImportAccessError) as cm:
            oi.plan_oath_import(
                fixture.image,
                fixture.serial_hash,
                [account],
                WRONG_ACCESS_CODE,
            )
        self._assert_no_sensitive(
            str(cm.exception),
            secrets=[account.secret],
            codes=[ACCESS_CODE, WRONG_ACCESS_CODE],
        )
        self._assert_no_sensitive(
            repr(cm.exception),
            secrets=[account.secret],
            codes=[ACCESS_CODE, WRONG_ACCESS_CODE],
        )
        with self.assertRaises(oi.OathImportAccessError):
            oi.apply_oath_import(
                fixture.image,
                fixture.serial_hash,
                [account],
                WRONG_ACCESS_CODE,
            )

    def test_correct_access_code_succeeds(self):
        fixture = self.access_fixture
        account = build_account(
            "T4 Access Correct:user",
            "TOTP",
            "SHA512",
            6,
            b"T4-CORRECT-CODE-SECRET",
            touch_required=True,
        )
        original_flash = FlashImage(fixture.image)
        patched = oi.apply_oath_import(
            fixture.image,
            fixture.serial_hash,
            [account],
            ACCESS_CODE,
        )
        flash = FlashImage(patched)
        self.assertEqual(flash.chain_errors, {})
        extracted = oe.extract_oath(flash, fixture.serial_hash)
        by_name = {item.name: item for item in extracted}
        self.assertEqual(
            set(by_name),
            {fixture.oath_accounts[0]["name"], account.name},
        )
        self._assert_account_matches(by_name[account.name], account)
        self.assertEqual(
            flash.get_file(ik.EF_OATH_CRED + 0),
            original_flash.get_file(ik.EF_OATH_CRED + 0),
        )
        self.assertEqual(
            flash.get_file(ik.EF_OATH_CODE),
            original_flash.get_file(ik.EF_OATH_CODE),
        )

    def test_legacy_unwrapped_access_code_accepted(self):
        code = "legacy-oath-code-5566"
        base = self.target_fixture
        records = [
            (fid, payload)
            for fid, payload in base.records
            if fid != ik.EF_OATH_CODE
        ]
        records.append((ik.EF_OATH_CODE, bytes([1]) + code.encode("utf-8")))
        image = make_flash_image(records, uid=base.uid)
        account = build_account(
            "T4 Legacy Code:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-LEGACY-CODE-SECRET",
        )
        with self.assertRaises(oi.OathImportAccessError) as cm:
            oi.plan_oath_import(
                image, base.serial_hash, [account], WRONG_ACCESS_CODE
            )
        self._assert_no_sensitive(
            str(cm.exception),
            secrets=[account.secret],
            codes=[code, WRONG_ACCESS_CODE],
        )
        patched = oi.apply_oath_import(
            image, base.serial_hash, [account], code
        )
        extracted = oe.extract_oath(FlashImage(patched), base.serial_hash)
        by_name = {item.name: item for item in extracted}
        self._assert_account_matches(by_name[account.name], account)

    def test_corrupt_access_code_record_rejected_without_leaking(self):
        fixture = self.access_fixture
        records = []
        for fid, payload in fixture.records:
            if fid == ik.EF_OATH_CODE:
                payload = payload[:-1] + bytes([payload[-1] ^ 0x01])
            records.append((fid, payload))
        image = make_flash_image(records, uid=fixture.uid)
        account = build_account(
            "T4 Corrupt Code:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-CORRUPT-CODE-SECRET",
        )
        with self.assertRaises(oi.OathImportIntegrityError) as cm:
            oi.plan_oath_import(
                image, fixture.serial_hash, [account], ACCESS_CODE
            )
        self._assert_no_sensitive(
            str(cm.exception),
            secrets=[account.secret],
            codes=[ACCESS_CODE],
        )
        self._assert_no_sensitive(
            repr(cm.exception),
            secrets=[account.secret],
            codes=[ACCESS_CODE],
        )

    def test_access_code_not_decryptable_with_wrong_serial_hash(self):
        fixture = self.access_fixture
        account = build_account(
            "T4 Wrong Hash:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-WRONG-HASH-SECRET",
        )
        with self.assertRaises(oi.OathImportIntegrityError) as cm:
            oi.plan_oath_import(
                fixture.image,
                ik.OLD_SERIAL_HASH,
                [account],
                ACCESS_CODE,
            )
        self._assert_no_sensitive(
            str(cm.exception),
            secrets=[account.secret],
            codes=[ACCESS_CODE],
        )


class OathOtpPinTests(OathImportTestBase):
    def test_ef_otp_pin_present_rejected(self):
        fixture = self.otp_pin_fixture
        account = build_account(
            "T4 OTP PIN:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-OTP-PIN-SECRET",
        )
        with self.assertRaises(oi.OathImportAccessError) as cm:
            oi.plan_oath_import(fixture.image, fixture.serial_hash, [account])
        text = str(cm.exception)
        self.assertIn("EF_OTP_PIN", text)
        self.assertIn("picokey-oath", text)
        self._assert_no_sensitive(text, secrets=[account.secret])
        self._assert_no_sensitive(repr(cm.exception), secrets=[account.secret])
        with self.assertRaises(oi.OathImportAccessError):
            oi.apply_oath_import(
                fixture.image, fixture.serial_hash, [account]
            )

    def test_ef_otp_pin_rejected_even_with_correct_access_code(self):
        fixture = ik.build_target_device(
            oath_access_code=ACCESS_CODE, otp_pin_present=True
        )
        account = build_account(
            "T4 Both Protections:user",
            "TOTP",
            "SHA256",
            8,
            b"T4-BOTH-SECRET",
        )
        with self.assertRaises(oi.OathImportAccessError) as cm:
            oi.plan_oath_import(
                fixture.image,
                fixture.serial_hash,
                [account],
                ACCESS_CODE,
            )
        text = str(cm.exception)
        self.assertIn("EF_OTP_PIN", text)
        self._assert_no_sensitive(
            text, secrets=[account.secret], codes=[ACCESS_CODE]
        )


class OathNameConflictTests(OathImportTestBase):
    def test_same_name_skipped_and_existing_payload_unchanged(self):
        target = self.target_fixture
        conflict_secret = b"T4-CONFLICT-SECRET-0001"
        conflict = build_account(
            ik.TARGET_OATH_NAME, "TOTP", "SHA512", 8, conflict_secret
        )
        new_account = build_account(
            "T4 Non Conflict:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-NON-CONFLICT-SECRET",
        )
        records, imported, skipped, warnings = oi.plan_oath_import(
            target.image, target.serial_hash, [conflict, new_account]
        )
        self.assertEqual(imported, [new_account.name])
        self.assertEqual(skipped, [ik.TARGET_OATH_NAME])
        self.assertEqual(len(records), 4)
        self.assertTrue(
            any(ik.TARGET_OATH_NAME in item for item in warnings)
        )
        self._assert_no_sensitive(
            "\n".join(warnings), secrets=[conflict_secret]
        )

        original_flash = FlashImage(target.image)
        patched = oi.apply_oath_import(
            target.image, target.serial_hash, [conflict, new_account]
        )
        flash = FlashImage(patched)
        self.assertEqual(flash.chain_errors, {})
        for rec in original_flash.all_records:
            self.assertEqual(flash.get_file(rec.fid), rec.payload)

        extracted = oe.extract_oath(flash, target.serial_hash)
        by_name = {item.name: item for item in extracted}
        self.assertEqual(
            set(by_name), {ik.TARGET_OATH_NAME, new_account.name}
        )
        existing = by_name[ik.TARGET_OATH_NAME]
        expected = target.oath_accounts[0]
        self.assertEqual(existing.algorithm, expected["algorithm"])
        self.assertEqual(existing.algorithm, "SHA256")
        self.assertEqual(existing.digits, expected["digits"])
        self.assertEqual(existing.secret, ik.TARGET_OATH_SECRET)
        self.assertNotEqual(existing.secret, conflict_secret)
        self._assert_account_matches(
            by_name[new_account.name], new_account
        )

    def test_all_conflicts_returns_original_bytes_unchanged(self):
        target = self.target_fixture
        conflict = build_account(
            ik.TARGET_OATH_NAME,
            "HOTP",
            "SHA512",
            8,
            b"T4-ALL-CONFLICT-SECRET",
            counter=9,
        )
        records, imported, skipped, warnings = oi.plan_oath_import(
            target.image, target.serial_hash, [conflict]
        )
        self.assertEqual(records, [])
        self.assertEqual(imported, [])
        self.assertEqual(skipped, [ik.TARGET_OATH_NAME])
        self.assertTrue(warnings)
        patched = oi.apply_oath_import(
            target.image, target.serial_hash, [conflict]
        )
        self.assertIsInstance(patched, bytes)
        self.assertEqual(patched, target.image)


class OathValidationTests(OathImportTestBase):
    def test_invalid_account_fields_rejected_without_leaking_secret(self):
        target = self.target_fixture
        secret = b"T4-VALIDATION-SECRET-UNIQUE"
        valid = build_account(
            "T4 Validation:user", "TOTP", "SHA1", 6, secret
        )
        hotp_valid = build_account(
            "T4 Validation HOTP:user",
            "HOTP",
            "SHA1",
            6,
            secret,
            counter=0,
        )
        cases = [
            replace(valid, name=""),
            replace(valid, name="A" * 70000),
            replace(valid, type="TOTP2"),
            replace(valid, algorithm="MD5"),
            replace(valid, digits=7),
            replace(valid, digits=True),
            replace(valid, secret=b""),
            replace(valid, secret="not-bytes"),
            replace(valid, secret=b"B" * 65534),
            replace(valid, period=60),
            replace(valid, period=None),
            replace(valid, counter=1),
            replace(hotp_valid, counter=None),
            replace(hotp_valid, counter=-1),
            replace(hotp_valid, counter=2**64),
            replace(hotp_valid, counter=True),
            replace(hotp_valid, period=60),
        ]
        for index, account in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(
                    oi.OathImportFormatError
                ) as cm:
                    oi.plan_oath_import(
                        target.image, target.serial_hash, [account]
                    )
                self._assert_no_sensitive(
                    str(cm.exception), secrets=[secret]
                )
                self._assert_no_sensitive(
                    repr(cm.exception), secrets=[secret]
                )

    def test_duplicate_source_names_rejected(self):
        target = self.target_fixture
        first = build_account(
            "T4 Duplicate:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-DUP-SECRET-0001",
        )
        second = build_account(
            "T4 Duplicate:user",
            "TOTP",
            "SHA256",
            8,
            b"T4-DUP-SECRET-0002",
        )
        with self.assertRaises(oi.OathImportFormatError) as cm:
            oi.plan_oath_import(
                target.image, target.serial_hash, [first, second]
            )
        self._assert_no_sensitive(
            str(cm.exception), secrets=[first.secret, second.secret]
        )

    def test_bad_inputs_and_corrupt_target_rejected(self):
        target = self.target_fixture
        account = build_account(
            "T4 Bad Input:user",
            "TOTP",
            "SHA1",
            6,
            b"T4-BAD-INPUT-SECRET",
        )
        with self.assertRaises(oi.OathImportFormatError):
            oi.plan_oath_import("not-bytes", target.serial_hash, [account])
        with self.assertRaises(oi.OathImportFormatError):
            oi.plan_oath_import(target.image, b"short", [account])
        with self.assertRaises(oi.OathImportFormatError):
            oi.plan_oath_import(
                target.image, target.serial_hash, "not-accounts"
            )

        # 损坏 data 池哨兵 -> chain_errors -> 拒绝
        original_flash = FlashImage(target.image)
        corrupted = bytearray(target.image)
        struct.pack_into(
            "<I",
            corrupted,
            original_flash.end_data_pool - original_flash.base,
            0xDEADBEEF,
        )
        with self.assertRaises(oi.OathImportIntegrityError) as cm:
            oi.plan_oath_import(
                bytes(corrupted), target.serial_hash, [account]
            )
        self._assert_no_sensitive(
            str(cm.exception), secrets=[account.secret]
        )

        # 目标 OATH marker 损坏（缺少 manifest）-> 目标账户解析失败
        bad_records = []
        for fid, payload in target.records:
            if fid == oe.EF_OATH_CRED:
                payload = b"PKO1" + bytes([1, 0, 0, 0])
            bad_records.append((fid, payload))
        bad_image = make_flash_image(bad_records, uid=target.uid)
        with self.assertRaises(oi.OathImportIntegrityError) as cm:
            oi.plan_oath_import(bad_image, target.serial_hash, [account])
        self._assert_no_sensitive(
            str(cm.exception), secrets=[account.secret]
        )


if __name__ == "__main__":
    unittest.main()
