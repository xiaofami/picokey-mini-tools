"""T1: 源凭据加载与规范化校验测试。

所有 fixture 来自 ``tests/import_kit.py`` 的固定合成值，不包含任何真实
PIN/secret/私钥/备份。
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from picokey_tools import credential_source as cs
from picokey_tools import flash_crypto as fc
from picokey_tools.flashfs import FlashImage

try:  # unittest discover -s tests
    import import_kit as ik
    from synth import build_phymarker, make_flash_image
except ImportError:  # pragma: no cover
    from tests import import_kit as ik
    from tests.synth import build_phymarker, make_flash_image


class SourceTestBase(unittest.TestCase):
    old_fixture = ik.build_old_device()
    target_fixture = ik.build_target_device()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.old_image_path = self.tmpdir / "synthetic-old.bin"
        self.old_image_path.write_bytes(self.old_fixture.image)
        self.target_image_path = self.tmpdir / "synthetic-target.bin"
        self.target_image_path.write_bytes(self.target_fixture.image)

    def _json_payload(self) -> dict:
        return copy.deepcopy(self.old_fixture.json_payload())

    def _write_json(self, payload, name: str = "source.json") -> Path:
        path = self.tmpdir / name
        path.write_text(
            json.dumps(payload, ensure_ascii=False), encoding="utf-8"
        )
        return path

    def _load_payload(self, payload):
        return cs.load_source_json(self._write_json(payload))

    def _old_sensitive_strings(self) -> list[str]:
        fixture = self.old_fixture
        values = [
            fixture.pin,
            fixture.wrong_pin,
            fixture.keydev.hex(),
            ik.OLD_TOTP_SECRET.hex(),
            base64.b32encode(ik.OLD_TOTP_SECRET).decode("ascii").rstrip("="),
            ik.OLD_HOTP_SECRET.hex(),
            base64.b32encode(ik.OLD_HOTP_SECRET).decode("ascii").rstrip("="),
        ]
        for cred in fixture.resident_credentials:
            values.append(cred["private_key_hex"])
            values.append(cred["private_key_pem"].splitlines()[0])
        return values

    def _assert_no_old_sensitive(self, text: str) -> None:
        for secret in self._old_sensitive_strings():
            self.assertNotIn(secret, text, "敏感值出现在输出/异常中")

    def _rebuild_old_image(self, records) -> bytes:
        return make_flash_image(records, uid=self.old_fixture.uid)

    def _replace_record(self, records, fid: int, transform) -> list:
        changed = []
        found = False
        for item_fid, payload in records:
            if item_fid == fid and not found:
                changed.append((item_fid, transform(bytes(payload))))
                found = True
            else:
                changed.append((item_fid, payload))
        self.assertTrue(found, f"未找到 FID 0x{fid:04x}")
        return changed


class JsonLoadingTests(SourceTestBase):
    def test_load_json_old_fixture_normalizes_all_fields(self):
        bundle = self._load_payload(self._json_payload())
        self.assertEqual(bundle.serial_uid, ik.OLD_UID)
        self.assertEqual(bundle.serial_hash, ik.OLD_SERIAL_HASH)
        self.assertEqual(len(bundle.credentials), 2)
        self.assertEqual(len(bundle.oath_accounts), 2)

        native, imported = bundle.credentials
        self.assertEqual(native.rp_id, ik.NATIVE_RP_ID)
        self.assertEqual(native.alg, -7)
        self.assertEqual(native.curve, 1)
        self.assertFalse(native.imported)
        self.assertEqual(native.status, 0)
        self.assertEqual(native.properties, 0)
        self.assertEqual(native.cred_protect, 2)
        self.assertEqual(native.cred_blob, ik.NATIVE_CRED_BLOB)
        self.assertTrue(native.hmac_secret)
        self.assertTrue(native.large_blob_key_enabled)
        self.assertTrue(native.use_sign_count)
        self.assertEqual(native.board_creation, ik.NATIVE_BOARD_CREATION)
        self.assertIsNone(native.rtc_creation)
        self.assertTrue(native.opts_rk)
        self.assertEqual(len(native.private_key), 32)
        self.assertEqual(
            native.rp_id_hash,
            hashlib.sha256(native.rp_id.encode("utf-8")).digest(),
        )
        self.assertEqual(len(native.resident_id), 42)
        self.assertTrue(fc.credential_is_resident(native.resident_id))

        self.assertEqual(imported.rp_id, ik.IMPORTED_RP_ID)
        self.assertTrue(imported.imported)
        self.assertEqual(imported.properties, 0x01)
        self.assertEqual(imported.expiration, ik.IMPORTED_EXPIRATION)
        self.assertEqual(imported.rtc_creation, ik.IMPORTED_RTC_CREATION)
        self.assertFalse(imported.opts_rk)
        self.assertTrue(imported.third_party_payment)
        self.assertTrue(imported.large_blob_key_enabled)
        self.assertFalse(imported.hmac_secret)
        self.assertEqual(imported.cred_protect, 3)
        self.assertEqual(imported.cred_blob, ik.IMPORTED_CRED_BLOB)
        # 原始 raw 私钥短于标量长度，应左补零到 32 字节。
        self.assertEqual(len(imported.private_key), 32)
        self.assertEqual(imported.private_key, ik.IMPORTED_PRIVATE_SCALAR)
        self.assertEqual(imported.resident_id, ik.IMPORTED_RESIDENT_ID)

        totp, hotp = bundle.oath_accounts
        self.assertEqual(totp.name, ik.OLD_TOTP_NAME)
        self.assertEqual(totp.type, "TOTP")
        self.assertEqual(totp.algorithm, "SHA1")
        self.assertEqual(totp.digits, 6)
        self.assertEqual(totp.secret, ik.OLD_TOTP_SECRET)
        self.assertEqual(totp.period, 30)
        self.assertIsNone(totp.counter)
        self.assertFalse(totp.touch_required)
        self.assertTrue(totp.uri.startswith("otpauth://totp/"))
        self.assertEqual(
            totp.secret_base32,
            base64.b32encode(ik.OLD_TOTP_SECRET).decode().rstrip("="),
        )
        self.assertEqual(hotp.type, "HOTP")
        self.assertEqual(hotp.algorithm, "SHA256")
        self.assertEqual(hotp.digits, 8)
        self.assertEqual(hotp.secret, ik.OLD_HOTP_SECRET)
        self.assertIsNone(hotp.period)
        self.assertEqual(hotp.counter, 42)
        self.assertTrue(hotp.touch_required)
        self.assertTrue(hotp.uri.startswith("otpauth://hotp/"))

    def test_missing_rp_id_hash_is_computed(self):
        payload = self._json_payload()
        payload["resident_credentials"][0].pop("rp_id_hash")
        bundle = self._load_payload(payload)
        cred = bundle.credentials[0]
        self.assertEqual(
            cred.rp_id_hash,
            hashlib.sha256(cred.rp_id.encode("utf-8")).digest(),
        )

    def test_resident_id_fallback_from_source_uid(self):
        payload = self._json_payload()
        payload["resident_credentials"][0].pop("resident_id_hex")
        bundle = self._load_payload(payload)
        cred = bundle.credentials[0]
        expected = fc.derive_resident_id(
            cred.credential_id, ik.OLD_UID
        )
        self.assertEqual(cred.resident_id, expected)
        self.assertTrue(fc.credential_is_resident(cred.resident_id))

        # 长度/协议标识无效也应走同一回退。
        payload2 = self._json_payload()
        payload2["resident_credentials"][0]["resident_id_hex"] = "00" * 42
        bundle2 = self._load_payload(payload2)
        self.assertEqual(bundle2.credentials[0].resident_id, expected)

    def test_resident_id_invalid_without_device_uid_fails(self):
        payload = self._json_payload()
        payload.pop("device", None)
        payload["resident_credentials"][0].pop("resident_id_hex")
        with self.assertRaises(cs.CredentialSourceFormatError) as cm:
            self._load_payload(payload)
        self._assert_no_old_sensitive(str(cm.exception))
        self._assert_no_old_sensitive(repr(cm.exception))

    def test_optional_fields_defaults_and_generated_uri(self):
        payload = self._json_payload()
        payload.pop("device", None)
        payload["resident_credentials"] = [
            {
                "rp_id": "minimal.synth.example",
                "credential_id_hex": "01" * 8,
                "resident_id_hex": (
                    b"\xaa\xbb\xcc\xdd" + fc.CRED_PROTO_RESIDENT + b"\x00" * 34
                ).hex(),
                "alg": -7,
                "curve": 1,
                "private_key_hex": "01" * 32,
            }
        ]
        payload["oath_accounts"] = [
            {
                "name": "Minimal:user",
                "type": "TOTP",
                "algorithm": "SHA1",
                "digits": 6,
                "secret_base32": "JBSWY3DPEHPK3PXP",
            }
        ]
        bundle = self._load_payload(payload)
        cred = bundle.credentials[0]
        self.assertEqual(cred.user_id, b"")
        self.assertEqual(cred.user_name, "")
        self.assertEqual(cred.user_display_name, "")
        self.assertIsNone(cred.public_key_cose_hex)
        self.assertIsNone(cred.cred_blob)
        self.assertFalse(cred.imported)
        self.assertFalse(cred.hmac_secret)
        self.assertFalse(cred.large_blob_key_enabled)
        self.assertFalse(cred.third_party_payment)
        self.assertFalse(cred.use_sign_count)
        self.assertEqual(cred.status, 0)
        self.assertEqual(cred.expiration, 0)
        self.assertEqual(cred.properties, 0)
        self.assertEqual(cred.board_creation, 0)
        self.assertIsNone(cred.rtc_creation)
        self.assertIsNone(cred.opts_rk)
        account = bundle.oath_accounts[0]
        self.assertEqual(account.period, 30)
        self.assertIsNone(account.counter)
        self.assertFalse(account.touch_required)
        self.assertEqual(
            account.secret, base64.b32decode("JBSWY3DPEHPK3PXP")
        )
        self.assertTrue(account.uri.startswith("otpauth://totp/"))
        self.assertIsNone(bundle.serial_uid)
        self.assertIsNone(bundle.serial_hash)

    def test_base32_padding_and_lowercase_accepted(self):
        payload = self._json_payload()
        entry = payload["oath_accounts"][0]
        secret = bytes.fromhex(entry["secret_hex"])
        padded_b32 = base64.b32encode(secret).decode("ascii")
        entry.pop("secret_hex")
        entry["secret_base32"] = padded_b32.lower()
        bundle = self._load_payload(payload)
        self.assertEqual(bundle.oath_accounts[0].secret, secret)

    def test_scalar_and_raw_encoding_both_normalized(self):
        payload = self._json_payload()
        scalar_hex = ik.IMPORTED_PRIVATE_SCALAR.hex()
        entry = payload["resident_credentials"][1]
        entry["private_key_hex"] = scalar_hex
        entry["private_key_encoding"] = "scalar"
        bundle = self._load_payload(payload)
        self.assertEqual(bundle.credentials[1].private_key, ik.IMPORTED_PRIVATE_SCALAR)

    def test_empty_credential_lists_allowed(self):
        payload = self._json_payload()
        payload["resident_credentials"] = []
        payload["oath_accounts"] = []
        bundle = self._load_payload(payload)
        self.assertEqual(bundle.credentials, ())
        self.assertEqual(bundle.oath_accounts, ())
        self.assertFalse(bundle.has_credentials)


class JsonValidationErrorTests(SourceTestBase):
    def _assert_invalid(self, payload, needle: str | None = None):
        with self.assertRaises(cs.CredentialSourceFormatError) as cm:
            self._load_payload(payload)
        self._assert_no_old_sensitive(str(cm.exception))
        self._assert_no_old_sensitive(repr(cm.exception))
        if needle is not None:
            self.assertIn(needle, str(cm.exception))
        return cm.exception

    def test_wrong_schema_rejected(self):
        payload = self._json_payload()
        payload["schema"] = "picokey-flash-extract/2"
        self._assert_invalid(payload, "schema")

    def test_missing_top_level_lists_rejected(self):
        payload = self._json_payload()
        payload.pop("resident_credentials")
        self._assert_invalid(payload, "resident_credentials")
        payload = self._json_payload()
        payload.pop("oath_accounts")
        self._assert_invalid(payload, "oath_accounts")
        payload = self._json_payload()
        payload["resident_credentials"] = {}
        self._assert_invalid(payload, "resident_credentials")

    def test_invalid_json_syntax_rejected(self):
        path = self.tmpdir / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(cs.CredentialSourceFormatError) as cm:
            cs.load_source_json(path)
        self.assertIn("JSON", str(cm.exception))

    def test_missing_required_resident_fields_rejected(self):
        for field_name in (
            "rp_id",
            "credential_id_hex",
            "alg",
            "curve",
            "private_key_hex",
        ):
            payload = self._json_payload()
            payload["resident_credentials"][0].pop(field_name)
            self._assert_invalid(payload, field_name)

    def test_invalid_hex_fields_rejected(self):
        for field_name in (
            "credential_id_hex",
            "private_key_hex",
            "user_id_hex",
            "public_key_cose_hex",
        ):
            payload = self._json_payload()
            payload["resident_credentials"][0][field_name] = "zz"
            self._assert_invalid(payload, field_name)

    def test_rp_id_hash_mismatch_rejected(self):
        payload = self._json_payload()
        payload["resident_credentials"][0]["rp_id_hash"] = "00" * 32
        self._assert_invalid(payload, "rp_id_hash")

    def test_unsupported_curves_and_algorithms_rejected(self):
        payload = self._json_payload()
        payload["resident_credentials"][0]["alg"] = -8
        payload["resident_credentials"][0]["curve"] = 6
        self._assert_invalid(payload, "curve")

        payload = self._json_payload()
        payload["resident_credentials"][0]["alg"] = -7
        payload["resident_credentials"][0]["curve"] = 2
        self._assert_invalid(payload, "不匹配")

        payload = self._json_payload()
        payload["resident_credentials"][0]["alg"] = 99
        self._assert_invalid(payload, "alg")

    def test_invalid_private_key_rejected(self):
        payload = self._json_payload()
        payload["resident_credentials"][0]["private_key_hex"] = "00" * 32
        self._assert_invalid(payload, "private_key_hex")

        payload = self._json_payload()
        payload["resident_credentials"][0]["private_key_hex"] = "01" * 33
        self._assert_invalid(payload, "private_key_hex")

        payload = self._json_payload()
        payload["resident_credentials"][0]["private_key_encoding"] = "pem"
        self._assert_invalid(payload, "private_key_encoding")

    def test_public_key_cose_mismatch_rejected(self):
        payload = self._json_payload()
        entry = payload["resident_credentials"][0]
        cose = bytearray.fromhex(entry["public_key_cose_hex"])
        cose[-1] ^= 0xFF
        entry["public_key_cose_hex"] = bytes(cose).hex()
        self._assert_invalid(payload, "public_key_cose_hex")

        payload = self._json_payload()
        payload["resident_credentials"][0]["public_key_cose_hex"] = "ff"
        self._assert_invalid(payload, "public_key_cose_hex")

    def test_duplicate_credential_id_rejected(self):
        payload = self._json_payload()
        payload["resident_credentials"][1]["credential_id_hex"] = (
            payload["resident_credentials"][0]["credential_id_hex"]
        )
        self._assert_invalid(payload, "credential_id")

    def test_oath_secret_base32_and_hex_mismatch_rejected(self):
        payload = self._json_payload()
        other = base64.b32encode(b"different-secret-bytes").decode().rstrip("=")
        payload["oath_accounts"][0]["secret_base32"] = other
        self._assert_invalid(payload, "secret_base32")

    def test_oath_invalid_secret_values_rejected(self):
        payload = self._json_payload()
        payload["oath_accounts"][0]["secret_hex"] = "zz"
        self._assert_invalid(payload, "secret_hex")

        payload = self._json_payload()
        payload["oath_accounts"][0]["secret_base32"] = "not-base32!"
        self._assert_invalid(payload, "secret_base32")

        payload = self._json_payload()
        payload["oath_accounts"][0].pop("secret_hex")
        payload["oath_accounts"][0].pop("secret_base32")
        self._assert_invalid(payload, "secret")

        payload = self._json_payload()
        payload["oath_accounts"][0]["secret_hex"] = ""
        payload["oath_accounts"][0].pop("secret_base32")
        self._assert_invalid(payload, "secret")

    def test_oath_invalid_type_algorithm_digits_period_rejected(self):
        cases = [
            (0, "type", "STEAM"),
            (0, "algorithm", "MD5"),
            (0, "digits", 7),
            (0, "period", 60),
            (0, "counter", 5),
            (1, "period", 60),
            (1, "counter", -1),
            (1, "counter", 2**64),
            (1, "counter", None),
        ]
        for idx, key, value in cases:
            payload = self._json_payload()
            payload["oath_accounts"][idx][key] = value
            with self.assertRaises(cs.CredentialSourceFormatError):
                self._load_payload(payload)

    def test_oath_duplicate_name_rejected(self):
        payload = self._json_payload()
        payload["oath_accounts"][1]["name"] = payload["oath_accounts"][0]["name"]
        self._assert_invalid(payload, "重复")

    def test_oath_missing_required_fields_rejected(self):
        for field_name in ("name", "type", "algorithm", "digits"):
            payload = self._json_payload()
            payload["oath_accounts"][0].pop(field_name)
            with self.assertRaises(cs.CredentialSourceFormatError):
                self._load_payload(payload)

    def test_device_serial_hash_mismatch_rejected(self):
        payload = self._json_payload()
        payload["device"]["serial_hash"] = "00" * 32
        self._assert_invalid(payload, "serial_hash")

        payload = self._json_payload()
        payload["device"]["serial_uid"] = "00"
        self._assert_invalid(payload, "serial_uid")


class BackupLoadingTests(SourceTestBase):
    def test_backup_equivalent_to_json_and_input_unchanged(self):
        before = self.old_image_path.read_bytes()
        calls = []

        def acquire():
            calls.append(True)
            return self.old_fixture.pin

        bundle = cs.load_source_backup(self.old_image_path, acquire)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.old_image_path.read_bytes(), before)
        json_bundle = self._load_payload(self._json_payload())
        self.assertEqual(bundle.serial_uid, json_bundle.serial_uid)
        self.assertEqual(bundle.serial_hash, json_bundle.serial_hash)
        self.assertEqual(bundle.credentials, json_bundle.credentials)
        self.assertEqual(bundle.oath_accounts, json_bundle.oath_accounts)
        # 镜像输入本身也未修改
        self.assertEqual(bundle.credentials[0].imported, False)
        self.assertEqual(bundle.credentials[1].imported, True)
        self.assertEqual(len(bundle.credentials[0].private_key), 32)

    def test_backup_accepts_bytes_pin_provider(self):
        bundle = cs.load_source_backup(
            self.old_image_path, lambda: self.old_fixture.pin.encode("utf-8")
        )
        self.assertEqual(len(bundle.credentials), 2)

    def test_wrong_pin_raises_pin_error_without_leak(self):
        before = self.old_image_path.read_bytes()
        with self.assertRaises(cs.CredentialSourcePinError) as cm:
            cs.load_source_backup(self.old_image_path, self.old_fixture.wrong_pin)
        self.assertEqual(self.old_image_path.read_bytes(), before)
        text = str(cm.exception) + repr(cm.exception)
        self.assertIn("PIN", text)
        self._assert_no_old_sensitive(text)

    def test_corrupt_keydev_raises_integrity_error_not_pin_error(self):
        records = self._replace_record(
            self.old_fixture.records,
            ik.EF_KEY_DEV,
            lambda raw: raw[:-1] + bytes([raw[-1] ^ 0xFF]),
        )
        path = self.tmpdir / "corrupt-keydev.bin"
        path.write_bytes(self._rebuild_old_image(records))
        with self.assertRaises(cs.CredentialSourceIntegrityError) as cm:
            cs.load_source_backup(path, self.old_fixture.pin)
        self.assertNotIsInstance(cm.exception, cs.CredentialSourcePinError)
        text = str(cm.exception) + repr(cm.exception)
        self.assertIn("设备密钥", text)
        self._assert_no_old_sensitive(text)

    def test_corrupt_container_raises_integrity_error_without_leak(self):
        records = list(self.old_fixture.records)
        changed = False
        for idx, (fid, payload) in enumerate(records):
            if payload[:4] == b"PKOR" and not changed:
                tampered = payload[:-1] + bytes([payload[-1] ^ 0xFF])
                records[idx] = (fid, tampered)
                changed = True
        self.assertTrue(changed)
        path = self.tmpdir / "corrupt-container.bin"
        path.write_bytes(self._rebuild_old_image(records))
        with self.assertRaises(cs.CredentialSourceIntegrityError) as cm:
            cs.load_source_backup(path, self.old_fixture.pin)
        text = str(cm.exception) + repr(cm.exception)
        self.assertIn("容器", text)
        self._assert_no_old_sensitive(text)

    def test_corrupt_or_missing_phy_marker_rejected_before_pin(self):
        corrupt = make_flash_image(
            self.old_fixture.records,
            uid=self.old_fixture.uid,
            phymarker=build_phymarker(
                self.old_fixture.uid, corrupt_crc=True
            ),
        )
        path = self.tmpdir / "corrupt-marker.bin"
        path.write_bytes(corrupt)
        called = []

        def fail_pin():
            called.append(True)
            raise AssertionError("结构校验失败时不应提示 PIN")

        with self.assertRaises(cs.CredentialSourceIntegrityError) as cm:
            cs.load_source_backup(path, fail_pin)
        self.assertIn("CRC", str(cm.exception))
        self.assertEqual(called, [])

        no_marker = make_flash_image(
            self.old_fixture.records,
            uid=self.old_fixture.uid,
            marker=False,
        )
        path2 = self.tmpdir / "no-marker.bin"
        path2.write_bytes(no_marker)
        with self.assertRaises(cs.CredentialSourceFormatError):
            cs.load_source_backup(path2, fail_pin)
        self.assertEqual(called, [])

    def test_missing_ef_pin_or_keydev_rejected(self):
        records = [
            (fid, payload)
            for fid, payload in self.old_fixture.records
            if fid != ik.EF_PIN
        ]
        path = self.tmpdir / "no-pin.bin"
        path.write_bytes(self._rebuild_old_image(records))
        with self.assertRaises(cs.CredentialSourceFormatError) as cm:
            cs.load_source_backup(path, self.old_fixture.pin)
        self.assertIn("EF_PIN", str(cm.exception))

        records = [
            (fid, payload)
            for fid, payload in self.old_fixture.records
            if fid != ik.EF_KEY_DEV
        ]
        path = self.tmpdir / "no-keydev.bin"
        path.write_bytes(self._rebuild_old_image(records))
        with self.assertRaises(cs.CredentialSourceFormatError) as cm:
            cs.load_source_backup(path, self.old_fixture.pin)
        self.assertIn("EF_KEY_DEV", str(cm.exception))

    def test_missing_file_raises_io_error(self):
        missing = self.tmpdir / "does-not-exist.bin"
        with self.assertRaises(cs.CredentialSourceIOError):
            cs.load_source_backup(missing, self.old_fixture.pin)


class TargetKeydevTests(SourceTestBase):
    def test_derive_target_keydev_success_and_unpack(self):
        before = bytes(self.target_fixture.image)
        result = cs.derive_target_keydev(
            self.target_fixture.image, self.target_fixture.pin
        )
        self.assertEqual(self.target_fixture.image, before)
        self.assertEqual(result.uid, ik.TARGET_UID)
        self.assertEqual(result.serial_hash, ik.TARGET_SERIAL_HASH)
        self.assertEqual(result.keydev, ik.TARGET_KEYDEV)
        uid, serial_hash, keydev = result
        self.assertEqual((uid, serial_hash, keydev), result.as_tuple())
        self.assertEqual(result.as_tuple(), (ik.TARGET_UID, ik.TARGET_SERIAL_HASH, ik.TARGET_KEYDEV))

    def test_wrong_target_pin_raises_pin_error_without_leak(self):
        with self.assertRaises(cs.CredentialSourcePinError) as cm:
            cs.derive_target_keydev(
                self.target_fixture.image, self.target_fixture.wrong_pin
            )
        text = str(cm.exception) + repr(cm.exception)
        self.assertIn("PIN", text)
        for secret in (
            self.target_fixture.pin,
            self.target_fixture.wrong_pin,
            self.target_fixture.keydev.hex(),
        ):
            self.assertNotIn(secret, text)

    def test_corrupt_target_keydev_raises_integrity_error(self):
        records = self._replace_record(
            self.target_fixture.records,
            ik.EF_KEY_DEV,
            lambda raw: raw[:-1] + bytes([raw[-1] ^ 0xFF]),
        )
        image = make_flash_image(records, uid=self.target_fixture.uid)
        with self.assertRaises(cs.CredentialSourceIntegrityError) as cm:
            cs.derive_target_keydev(image, self.target_fixture.pin)
        text = str(cm.exception) + repr(cm.exception)
        self.assertNotIn(self.target_fixture.pin, text)
        self.assertNotIn(self.target_fixture.keydev.hex(), text)

    def test_missing_target_pin_or_keydev_rejected(self):
        for missing_fid, needle in (
            (ik.EF_PIN, "EF_PIN"),
            (ik.EF_KEY_DEV, "EF_KEY_DEV"),
        ):
            records = [
                (fid, payload)
                for fid, payload in self.target_fixture.records
                if fid != missing_fid
            ]
            image = make_flash_image(records, uid=self.target_fixture.uid)
            with self.assertRaises(cs.CredentialSourceFormatError) as cm:
                cs.derive_target_keydev(image, self.target_fixture.pin)
            self.assertIn(needle, str(cm.exception))

    def test_corrupt_target_phy_marker_rejected(self):
        image = make_flash_image(
            self.target_fixture.records,
            uid=self.target_fixture.uid,
            phymarker=build_phymarker(
                self.target_fixture.uid, corrupt_crc=True
            ),
        )
        with self.assertRaises(cs.CredentialSourceIntegrityError) as cm:
            cs.derive_target_keydev(image, self.target_fixture.pin)
        self.assertIn("CRC", str(cm.exception))

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(cs.CredentialSourceFormatError):
            cs.derive_target_keydev("not-bytes", self.target_fixture.pin)
        with self.assertRaises(cs.CredentialSourceFormatError):
            cs.derive_target_keydev(self.target_fixture.image, None)


class SensitiveRedactionTests(SourceTestBase):
    def test_repr_hides_private_keys_secrets_and_keydev(self):
        bundle = self._load_payload(self._json_payload())
        renderings = [repr(bundle)]
        for cred in bundle.credentials:
            renderings.append(repr(cred))
        for account in bundle.oath_accounts:
            renderings.append(repr(account))
        result = cs.derive_target_keydev(
            self.target_fixture.image, self.target_fixture.pin
        )
        renderings.append(repr(result))
        combined = "\n".join(renderings)
        for secret in (
            self.old_fixture.pin,
            ik.OLD_TOTP_SECRET.hex(),
            base64.b32encode(ik.OLD_TOTP_SECRET).decode().rstrip("="),
            ik.OLD_HOTP_SECRET.hex(),
            base64.b32encode(ik.OLD_HOTP_SECRET).decode().rstrip("="),
            self.target_fixture.pin,
            self.target_fixture.keydev.hex(),
        ):
            self.assertNotIn(secret, combined)
        for cred in bundle.credentials:
            self.assertNotIn(cred.private_key.hex(), repr(cred))

    def test_error_messages_do_not_leak_sensitive_values(self):
        payload = self._json_payload()
        payload["oath_accounts"][0]["secret_hex"] = (
            ik.OLD_TOTP_SECRET.hex() + "zz"
        )
        try:
            self._load_payload(payload)
        except cs.CredentialSourceFormatError as exc:
            text = str(exc) + repr(exc)
            self._assert_no_old_sensitive(text)
        else:  # pragma: no cover
            self.fail("应抛出格式错误")

        try:
            cs.load_source_backup(
                self.old_image_path, self.old_fixture.wrong_pin
            )
        except cs.CredentialSourceError as exc:
            text = str(exc) + repr(exc)
            self._assert_no_old_sensitive(text)
        else:  # pragma: no cover
            self.fail("应抛出 PIN 错误")

        try:
            cs.derive_target_keydev(
                self.target_fixture.image, self.target_fixture.wrong_pin
            )
        except cs.CredentialSourceError as exc:
            text = str(exc) + repr(exc)
            self.assertNotIn(self.target_fixture.pin, text)
            self.assertNotIn(self.target_fixture.wrong_pin, text)
            self.assertNotIn(self.target_fixture.keydev.hex(), text)
        else:  # pragma: no cover
            self.fail("应抛出 PIN 错误")


class FixtureSanityTests(unittest.TestCase):
    def test_old_and_target_fixtures_are_distinct_and_valid(self):
        old = ik.build_old_device()
        target = ik.build_target_device()
        self.assertNotEqual(old.uid, target.uid)
        self.assertNotEqual(old.pin, target.pin)
        self.assertNotEqual(old.keydev, target.keydev)
        self.assertEqual(len(old.image), 2 * 1024 * 1024)
        self.assertEqual(len(target.image), 2 * 1024 * 1024)
        self.assertIsInstance(FlashImage(old.image), FlashImage)
        self.assertIsInstance(FlashImage(target.image), FlashImage)

        old_payload = old.json_payload()
        self.assertEqual(old_payload["schema"], cs.JSON_SCHEMA)
        self.assertEqual(
            [c["imported"] for c in old_payload["resident_credentials"]],
            [False, True],
        )
        self.assertEqual(
            [a["type"] for a in old_payload["oath_accounts"]],
            ["TOTP", "HOTP"],
        )
        self.assertEqual(len(target.resident_credentials), 1)
        self.assertEqual(len(target.oath_accounts), 1)
        # 旧/新设备各自的 PIN/keydev 都能独立通过校验
        cs.derive_target_keydev(old.image, old.pin)
        cs.derive_target_keydev(target.image, target.pin)
        with self.assertRaises(cs.CredentialSourcePinError):
            cs.derive_target_keydev(target.image, old.pin)

    def test_fixture_records_are_stable_and_do_not_require_real_data(self):
        old1 = ik.build_old_device()
        old2 = ik.build_old_device()
        self.assertEqual(old1.image, old2.image)
        self.assertEqual(old1.json_payload(), old2.json_payload())


if __name__ == "__main__":
    unittest.main()
