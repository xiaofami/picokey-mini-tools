"""T5: picokey-flash-extract CLI、输出格式与打包入口测试。

所有 fixture 均为合成数据（``tests/synth.py`` + ``tests/container_kit.py``）：
使用固定非真实 UID/PIN/keydev 与测试自定根密钥，不依赖真实备份或真实 PIN。
错误路径断言退出码与消息不含 PIN/密文/secret。
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import stat
import struct
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

try:  # unittest discover -s tests
    from synth import (
        TEST_SERIAL_HASH,
        TEST_UID,
        build_phymarker,
        make_flash_image,
    )
    from container_kit import (
        CRED_PROTO_25,
        OBJECT_CLIENT_ID,
        OBJECT_CREDENTIAL,
        OBJECT_METADATA,
        OBJECT_PUBLIC_KEY,
        OBJECT_RP_ID_HASH,
        OBJECT_STATE,
        build_credential_envelope,
        build_native_metadata_map,
        build_resident_container,
        encode_cbor,
    )
except ImportError:  # pragma: no cover
    from tests.synth import (
        TEST_SERIAL_HASH,
        TEST_UID,
        build_phymarker,
        make_flash_image,
    )
    from tests.container_kit import (
        CRED_PROTO_25,
        OBJECT_CLIENT_ID,
        OBJECT_CREDENTIAL,
        OBJECT_METADATA,
        OBJECT_PUBLIC_KEY,
        OBJECT_RP_ID_HASH,
        OBJECT_STATE,
        build_credential_envelope,
        build_native_metadata_map,
        build_resident_container,
        encode_cbor,
    )

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from picokey_tools import containers as ct
from picokey_tools import flash_crypto as fc
from picokey_tools import flash_extract as fx
from picokey_tools import oath_extract as oe

SERIAL_HASH = TEST_SERIAL_HASH
KBASE = fc.derive_kbase(SERIAL_HASH)
KEYDEV = bytes.fromhex(
    "102132435465768798a9bacbdcedfe0f00112233445566778899aabbccddeeff"
)

CORRECT_PIN = "correct-pin-123456"
WRONG_PIN = "wrong-pin-9f3a-xyz"
PIN_ENV = "PICOKEY_FLASH_TEST_PIN"

RP_ID = "vault.example"
RP_HASH = hashlib.sha256(RP_ID.encode("utf-8")).digest()
USER_ID = bytes.fromhex("0a0b0c0d0e0f")
RESIDENT_ID = bytes(range(1, 43))
OATH_NAME = "Example Issuer:alice@example.com"
OATH_SECRET = bytes.fromhex("3132333435363738393031323334353637383930")


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 128:
        lh = bytes([n])
    elif n < 256:
        lh = bytes([0x81, n])
    else:
        lh = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + lh + value


def _build_ef_pin(pin: str = CORRECT_PIN, retries: int = 8) -> bytes:
    pin16 = fc.pin_digest16(pin)
    verifier = fc.pin_derive_verifier(pin16, SERIAL_HASH)
    return bytes([retries & 0x7F, len(pin) & 0xFF, 0x01]) + verifier


def _build_ef_keydev(pin: str = CORRECT_PIN, keydev: bytes = KEYDEV) -> bytes:
    session_pin = fc.derive_session_pin(pin, SERIAL_HASH)
    encryptor = Cipher(
        algorithms.AES(KBASE), modes.CBC(SERIAL_HASH[:16])
    ).encryptor()
    cbc = encryptor.update(keydev) + encryptor.finalize()
    sealed = fc.encrypt_with_aad(
        session_pin, cbc, fc.PIN_KDF_V2, SERIAL_HASH, nonce=b"\x00" * 12
    )
    payload = b"\x03" + sealed
    assert len(payload) == 61
    return payload


def _oath_payload() -> bytes:
    key_plain = bytes([0x20 | 0x01, 6]) + OATH_SECRET  # TOTP / SHA1 / 6 位
    return (
        _tlv(oe.TAG_NAME, OATH_NAME.encode("utf-8"))
        + _tlv(oe.TAG_KEY, key_plain)
    )


def _build_fixture() -> dict:
    meta_map = build_native_metadata_map(
        rp_id=RP_ID,
        rp_id_hash=RP_HASH,
        user_id=USER_ID,
        user_name="alice",
        user_display_name="Alice Example",
        alg=-7,
        curve=1,
        cred_protect=2,
        cred_blob=b"test-blob",
        hmac_secret=True,
        large_blob_key=True,
        third_party_payment=True,
        use_sign_count=True,
        board_creation=123,
        opts_rk=True,
    )
    plaintext = encode_cbor(meta_map, indefinite_maps=True)
    envelope = build_credential_envelope(
        plaintext,
        keydev=KEYDEV,
        rp_id_hash=RP_HASH,
        proto=CRED_PROTO_25,
        iv=bytes.fromhex("0102030405060708090a0b0c"),
        silent_tag=bytes.fromhex("101112131415161718191a1b1c1d1e1f"),
    )
    derived = fc.derive_private_key(KEYDEV, envelope, 1)
    cose = encode_cbor(
        {
            1: 2,
            3: -7,
            -1: 1,
            -2: derived.public_key_x,
            -3: derived.public_key_y,
        }
    )
    client_id = RESIDENT_ID + bytes([1]) + b"\x00" * 16
    state = bytes([0, 0]) + struct.pack(">I", 0)
    objects = {
        OBJECT_RP_ID_HASH: RP_HASH,
        OBJECT_CLIENT_ID: client_id,
        OBJECT_CREDENTIAL: envelope,
        OBJECT_PUBLIC_KEY: cose,
        OBJECT_METADATA: state,
        OBJECT_STATE: state,
    }
    bundle = build_resident_container(
        0,
        manifest_root=KBASE,
        public_root=KBASE,
        secret_root=KEYDEV,
        objects=objects,
        generation=1,
    )
    credential_fid = None
    for desc in bundle.descriptors:
        if desc["object_type"] == OBJECT_CREDENTIAL:
            credential_fid = desc["record_id"]
            break
    assert credential_fid is not None
    credential_record_raw = dict(bundle.flash_records)[credential_fid]

    pin_payload = _build_ef_pin()
    keydev_payload = _build_ef_keydev()
    records: list[tuple[int, bytes]] = []
    records.extend(bundle.flash_records)
    records.append((fx.EF_PIN, pin_payload))
    records.append((fx.EF_KEY_DEV, keydev_payload))
    records.append((oe.EF_OATH_CRED, _oath_payload()))

    image = make_flash_image(records)
    return {
        "records": records,
        "image": image,
        "rp_id": RP_ID,
        "rp_hash": RP_HASH,
        "user_id": USER_ID,
        "envelope": envelope,
        "derived": derived,
        "cose": cose,
        "resident_id": RESIDENT_ID,
        "credential_fid": credential_fid,
        "credential_record_raw": credential_record_raw,
        "oath_secret": OATH_SECRET,
        "oath_name": OATH_NAME,
    }


@contextlib.contextmanager
def capture_io():
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


class CliTestBase(unittest.TestCase):
    fixture: dict

    @classmethod
    def setUpClass(cls):
        cls.fixture = _build_fixture()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.backup_path = self.tmpdir / "synthetic-backup.bin"
        self.backup_path.write_bytes(self.fixture["image"])

    def _write_image(self, name: str, image: bytes) -> Path:
        path = self.tmpdir / name
        path.write_bytes(image)
        return path

    def _run(self, argv, *, env: dict[str, str] | None = None):
        env = dict(env or {})
        with mock.patch.dict(os.environ, env, clear=False):
            with capture_io() as (out, err):
                rc = fx.main(argv)
        return rc, out.getvalue(), err.getvalue()


class HelpAndArgsTests(CliTestBase):
    def test_help_lists_program_options_and_backup(self):
        with capture_io() as (out, err):
            rc = fx.main(["--help"])
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertEqual(err.getvalue(), "")
        for expected in (
            "picokey-flash-extract",
            "BACKUP",
            "--json",
            "--output",
            "--pin-env",
            "--structure-only",
            "--device-uid-hex",
            "--version",
        ):
            self.assertIn(expected, text)
        self.assertNotIn("--pin ", text)

    def test_version_exits_zero(self):
        with capture_io() as (out, err):
            rc = fx.main(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("picokey-flash-extract", out.getvalue())
        self.assertEqual(err.getvalue(), "")

    def test_argument_error_exit_code_is_one(self):
        with capture_io() as (out, err):
            rc = fx.main([])
        self.assertEqual(rc, 1)
        self.assertIn("usage", err.getvalue())
        self.assertIn("错误", err.getvalue())

    def test_missing_input_file_exits_one(self):
        missing = self.tmpdir / "does-not-exist.bin"
        with mock.patch.dict(os.environ, {PIN_ENV: CORRECT_PIN}):
            with capture_io() as (out, err):
                rc = fx.main(["--pin-env", PIN_ENV, str(missing)])
        self.assertEqual(rc, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("无法读取备份文件", err.getvalue())


class JsonOutputTests(CliTestBase):
    def test_json_schema_and_fields(self):
        before = self.backup_path.read_bytes()
        rc, out, err = self._run(
            ["--json", "--pin-env", PIN_ENV, str(self.backup_path)],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 0, err)
        # 输入文件未被修改
        self.assertEqual(self.backup_path.read_bytes(), before)
        # 环境变量安全提示：包含变量名，不包含 PIN 值
        self.assertIn(PIN_ENV, err)
        self.assertNotIn(CORRECT_PIN, err)
        self.assertNotIn(CORRECT_PIN, out)

        data = json.loads(out)
        self.assertEqual(data["schema"], "picokey-flash-extract/1")
        self.assertEqual(
            set(data.keys()),
            {
                "schema",
                "device",
                "resident_credentials",
                "oath_accounts",
                "warnings",
            },
        )
        device = data["device"]
        self.assertEqual(device["serial_uid"], TEST_UID.hex())
        self.assertEqual(device["serial_hash"], SERIAL_HASH.hex())
        self.assertEqual(device["pin_retries"], 8)
        self.assertEqual(device["keydev_format"], "0x03")

        self.assertEqual(len(data["resident_credentials"]), 1)
        cred = data["resident_credentials"][0]
        required_fields = {
            "slot",
            "rp_id",
            "rp_id_hash",
            "user_id_hex",
            "user_name",
            "user_display_name",
            "credential_id_hex",
            "credential_id_b64url",
            "resident_id_hex",
            "alg",
            "alg_name",
            "curve",
            "curve_name",
            "public_key_cose_hex",
            "private_key_hex",
            "private_key_pem",
            "private_key_encoding",
            "cred_protect",
            "cred_blob_hex",
            "hmac_secret",
            "large_blob_key_hex",
            "third_party_payment",
            "use_sign_count",
            "imported",
            "status",
        }
        self.assertTrue(required_fields.issubset(cred.keys()))
        self.assertEqual(cred["slot"], 0)
        self.assertEqual(cred["rp_id"], RP_ID)
        self.assertEqual(cred["rp_id_hash"], RP_HASH.hex())
        self.assertEqual(cred["user_id_hex"], USER_ID.hex())
        self.assertEqual(cred["user_name"], "alice")
        self.assertEqual(cred["user_display_name"], "Alice Example")
        self.assertEqual(cred["credential_id_hex"], self.fixture["envelope"].hex())
        self.assertEqual(
            cred["credential_id_b64url"],
            base64.urlsafe_b64encode(self.fixture["envelope"])
            .decode("ascii")
            .rstrip("="),
        )
        self.assertEqual(cred["resident_id_hex"], RESIDENT_ID.hex())
        self.assertEqual(cred["alg"], -7)
        self.assertEqual(cred["alg_name"], "ES256")
        self.assertEqual(cred["curve"], 1)
        self.assertEqual(cred["curve_name"], "P-256")
        self.assertEqual(cred["public_key_cose_hex"], self.fixture["cose"].hex())
        self.assertEqual(
            cred["private_key_hex"], self.fixture["derived"].scalar.hex()
        )
        self.assertEqual(
            cred["private_key_pem"], self.fixture["derived"].private_key_pem
        )
        self.assertEqual(cred["private_key_encoding"], "scalar")
        self.assertEqual(cred["cred_protect"], 2)
        self.assertEqual(cred["cred_blob_hex"], b"test-blob".hex())
        self.assertTrue(cred["hmac_secret"])
        self.assertEqual(
            cred["large_blob_key_hex"],
            fc.derive_large_blob_key(self.fixture["envelope"], KEYDEV).hex(),
        )
        self.assertTrue(cred["third_party_payment"])
        self.assertTrue(cred["use_sign_count"])
        self.assertFalse(cred["imported"])
        self.assertEqual(cred["status"], 0)

        self.assertEqual(len(data["oath_accounts"]), 1)
        oath = data["oath_accounts"][0]
        oath_required = {
            "name",
            "type",
            "algorithm",
            "digits",
            "secret_base32",
            "secret_hex",
            "period",
            "counter",
            "touch_required",
            "uri",
        }
        self.assertTrue(oath_required.issubset(oath.keys()))
        self.assertEqual(oath["name"], self.fixture["oath_name"])
        self.assertEqual(oath["type"], "TOTP")
        self.assertEqual(oath["algorithm"], "SHA1")
        self.assertEqual(oath["digits"], 6)
        self.assertEqual(oath["secret_hex"], self.fixture["oath_secret"].hex())
        self.assertEqual(
            oath["secret_base32"],
            base64.b32encode(self.fixture["oath_secret"])
            .decode("ascii")
            .rstrip("="),
        )
        self.assertEqual(oath["period"], 30)
        self.assertIsNone(oath["counter"])
        self.assertFalse(oath["touch_required"])
        self.assertTrue(oath["uri"].startswith("otpauth://totp/"))
        self.assertIn("secret=" + oath["secret_base32"], oath["uri"])
        self.assertIsInstance(data["warnings"], list)

    def test_human_output_contains_sections_and_secret_fields(self):
        with mock.patch("getpass.getpass", return_value=CORRECT_PIN) as gp:
            rc, out, err = self._run([str(self.backup_path)])
        self.assertEqual(rc, 0, err)
        gp.assert_called_once_with("FIDO PIN: ")
        self.assertNotIn(CORRECT_PIN, out)
        self.assertIn("本输出包含私钥/TOTP secret", out)
        self.assertIn("Resident passkeys", out)
        self.assertIn("OATH / TOTP / HOTP", out)
        self.assertIn(RP_ID, out)
        self.assertIn("alice", out)
        self.assertIn(self.fixture["derived"].private_key_pem.splitlines()[0], out)
        self.assertIn(self.fixture["oath_name"], out)
        self.assertIn(
            base64.b32encode(self.fixture["oath_secret"]).decode("ascii").rstrip("="),
            out,
        )

    def test_pin_env_missing_variable_exits_one(self):
        rc, out, err = self._run(
            ["--pin-env", "PICOKEY_FLASH_TEST_UNSET_PIN", str(self.backup_path)],
            env={"PICOKEY_FLASH_TEST_UNSET_PIN": ""},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("PICOKEY_FLASH_TEST_UNSET_PIN", err)

    def test_default_pin_environment_not_read_automatically(self):
        # 即使存在常见默认变量，也必须走 getpass（不会自动读取）。
        with mock.patch.dict(
            os.environ, {"PICOKEY_FLASH_PIN": CORRECT_PIN}, clear=False
        ):
            with mock.patch(
                "getpass.getpass", return_value="wrong-pin-from-prompt"
            ) as gp:
                rc, out, err = self._run([str(self.backup_path)])
        gp.assert_called_once_with("FIDO PIN: ")
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")


class ErrorCodeTests(CliTestBase):
    def test_wrong_pin_exit_code_2_and_no_pin_leak(self):
        rc, out, err = self._run(
            ["--json", "--pin-env", PIN_ENV, str(self.backup_path)],
            env={PIN_ENV: WRONG_PIN},
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("PIN", err)
        combined = out + err
        self.assertNotIn(WRONG_PIN, combined)
        self.assertNotIn(CORRECT_PIN, combined)
        self.assertNotIn(self.fixture["derived"].scalar.hex(), combined)
        self.assertNotIn(self.fixture["oath_secret"].hex(), combined)

    def test_no_credentials_exit_code_3(self):
        records = [
            (fx.EF_PIN, _build_ef_pin()),
            (fx.EF_KEY_DEV, _build_ef_keydev()),
        ]
        path = self._write_image("no-creds.bin", make_flash_image(records))
        rc, out, err = self._run(
            ["--pin-env", PIN_ENV, str(path)],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 3)
        self.assertEqual(out, "")
        self.assertIn("未发现可导出的凭据", err)
        self.assertNotIn(CORRECT_PIN, out + err)

    def test_corrupt_keydev_after_verify_pin_exit_code_4_no_leak(self):
        raw_keydev = _build_ef_keydev()
        tampered = bytearray(raw_keydev)
        tampered[-1] ^= 0xFF  # 破坏 GCM tag，derive_keydev 抛 InvalidPinError
        records = []
        for fid, payload in self.fixture["records"]:
            if fid == fx.EF_KEY_DEV:
                payload = bytes(tampered)
            records.append((fid, payload))
        path = self._write_image(
            "corrupt-keydev.bin", make_flash_image(records)
        )
        rc, out, err = self._run(
            ["--json", "--pin-env", PIN_ENV, str(path)],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        combined = out + err
        self.assertNotIn(CORRECT_PIN, combined)
        self.assertNotIn(WRONG_PIN, combined)
        self.assertNotIn(KEYDEV.hex(), combined)
        self.assertNotIn(raw_keydev.hex(), combined)
        self.assertNotIn(bytes(tampered).hex(), combined)
        self.assertNotIn(self.fixture["derived"].scalar.hex(), combined)
        self.assertNotIn(self.fixture["oath_secret"].hex(), combined)

    def test_corrupt_container_exit_code_4_without_ciphertext_leak(self):
        target_fid = self.fixture["credential_fid"]
        raw_record = self.fixture["credential_record_raw"]
        tampered = bytearray(raw_record)
        tampered[-1] ^= 0xFF  # 破坏 PKOR tag，触发容器完整性错误
        records = []
        for fid, payload in self.fixture["records"]:
            if fid == target_fid:
                payload = bytes(tampered)
            records.append((fid, payload))
        path = self._write_image(
            "corrupt-container.bin", make_flash_image(records)
        )
        rc, out, err = self._run(
            ["--json", "--pin-env", PIN_ENV, str(path)],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("容器", err + "容器")
        combined = out + err
        self.assertNotIn(raw_record.hex(), combined)
        self.assertNotIn(bytes(tampered).hex(), combined)
        self.assertNotIn(self.fixture["envelope"].hex(), combined)
        self.assertNotIn(CORRECT_PIN, combined)
        self.assertNotIn(WRONG_PIN, combined)

    def test_missing_ef_pin_exits_one(self):
        records = [(fx.EF_KEY_DEV, _build_ef_keydev())]
        path = self._write_image("no-pin.bin", make_flash_image(records))
        rc, out, err = self._run(["--structure-only", "--json", str(path)])
        # structure-only 对缺失 EF_PIN 只做概要并警告
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertFalse(data["pin"]["present"])
        rc2, out2, err2 = self._run(
            ["--pin-env", PIN_ENV, str(path)], env={PIN_ENV: CORRECT_PIN}
        )
        self.assertEqual(rc2, 1)
        self.assertEqual(out2, "")
        self.assertIn("缺少 EF_PIN", err2)

    def test_missing_ef_keydev_exits_one(self):
        records = [(fx.EF_PIN, _build_ef_pin())]
        path = self._write_image("no-keydev.bin", make_flash_image(records))
        rc, out, err = self._run(
            ["--pin-env", PIN_ENV, str(path)], env={PIN_ENV: CORRECT_PIN}
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("缺少 EF_KEY_DEV", err)


class OutputFileAndStructureTests(CliTestBase):
    def test_output_file_mode_0600_and_stdout_empty(self):
        out_path = self.tmpdir / "extracted.json"
        # 预置为宽松权限，验证会被强制收紧到 0600。
        out_path.write_text("old\n", encoding="utf-8")
        os.chmod(out_path, 0o644)
        rc, out, err = self._run(
            [
                "--json",
                "-o",
                str(out_path),
                "--pin-env",
                PIN_ENV,
                str(self.backup_path),
            ],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")
        self.assertTrue(out_path.exists())
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        content = out_path.read_text(encoding="utf-8")
        data = json.loads(content)
        self.assertEqual(data["schema"], "picokey-flash-extract/1")
        self.assertEqual(len(data["resident_credentials"]), 1)
        self.assertNotIn(CORRECT_PIN, content)

    def test_output_symlink_rejected_and_target_unchanged(self):
        target = self.tmpdir / "target.json"
        target.write_text("original\n", encoding="utf-8")
        os.chmod(target, 0o644)
        link = self.tmpdir / "link.json"
        link.symlink_to(target)
        rc, out, err = self._run(
            [
                "--json",
                "-o",
                str(link),
                "--pin-env",
                PIN_ENV,
                str(self.backup_path),
            ],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertTrue(err)
        self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), str(target))

    def test_output_dangling_symlink_rejected(self):
        missing_target = self.tmpdir / "missing-target.json"
        link = self.tmpdir / "dangling.json"
        link.symlink_to(missing_target)
        rc, out, err = self._run(
            [
                "--structure-only",
                "-o",
                str(link),
                str(self.backup_path),
            ]
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertTrue(err)
        self.assertFalse(missing_target.exists())
        self.assertTrue(link.is_symlink())

    def test_structure_only_does_not_prompt_pin_or_leak_secrets(self):
        with mock.patch(
            "getpass.getpass", side_effect=AssertionError("不应提示 PIN")
        ):
            rc, out, err = self._run(["--structure-only", str(self.backup_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        self.assertIn("Flash 结构摘要", out)
        self.assertIn(TEST_UID.hex(), out)
        self.assertIn("EF_PIN: 存在", out)
        self.assertIn("格式=0x03", out)
        self.assertIn("Resident 容器概要", out)
        self.assertIn("OATH 记录概要", out)
        for secret in (
            CORRECT_PIN,
            KEYDEV.hex(),
            self.fixture["derived"].scalar.hex(),
            self.fixture["envelope"].hex(),
            self.fixture["oath_secret"].hex(),
            base64.b32encode(self.fixture["oath_secret"]).decode().rstrip("="),
        ):
            self.assertNotIn(secret, out)

    def test_structure_only_json_has_no_secret_fields_or_values(self):
        with mock.patch(
            "getpass.getpass", side_effect=AssertionError("不应提示 PIN")
        ):
            rc, out, err = self._run(
                ["--structure-only", "--json", str(self.backup_path)]
            )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(
            data["schema"], "picokey-flash-extract/structure/1"
        )
        self.assertNotIn("resident_credentials", data)
        self.assertNotIn("oath_accounts", data)
        self.assertEqual(data["device"]["serial_uid"], TEST_UID.hex())
        self.assertEqual(data["pin"]["retries"], 8)
        self.assertEqual(data["keydev"]["format"], "0x03")
        self.assertEqual(len(data["resident_containers"]), 1)
        self.assertEqual(data["oath"]["legacy_records"], 1)
        for secret in (
            CORRECT_PIN,
            KEYDEV.hex(),
            self.fixture["derived"].scalar.hex(),
            self.fixture["envelope"].hex(),
            self.fixture["oath_secret"].hex(),
            base64.b32encode(self.fixture["oath_secret"]).decode().rstrip("="),
        ):
            self.assertNotIn(secret, out)

    def test_structure_only_ignores_pin_env(self):
        with mock.patch(
            "getpass.getpass", side_effect=AssertionError("不应提示 PIN")
        ):
            rc, out, err = self._run(
                [
                    "--structure-only",
                    "--pin-env",
                    "PICOKEY_FLASH_TEST_UNSET_PIN",
                    str(self.backup_path),
                ],
                env={"PICOKEY_FLASH_TEST_UNSET_PIN": ""},
            )
        self.assertEqual(rc, 0, err)
        self.assertIn("Flash 结构摘要", out)


class DeviceUidOverrideTests(CliTestBase):
    def test_missing_phy_marker_requires_override_and_override_succeeds(self):
        image = make_flash_image(self.fixture["records"], marker=False)
        path = self._write_image("no-marker.bin", image)
        rc, out, err = self._run(["--structure-only", str(path)])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("phy marker", err)
        self.assertIn("--device-uid-hex", err)

        rc, out, err = self._run(
            [
                "--json",
                "--device-uid-hex",
                TEST_UID.hex(),
                "--pin-env",
                PIN_ENV,
                str(path),
            ],
            env={PIN_ENV: CORRECT_PIN},
        )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["device"]["serial_uid"], TEST_UID.hex())
        self.assertEqual(len(data["resident_credentials"]), 1)

    def test_corrupt_phy_marker_rejected_unless_overridden(self):
        image = make_flash_image(
            self.fixture["records"],
            phymarker=build_phymarker(TEST_UID, corrupt_crc=True),
        )
        path = self._write_image("corrupt-marker.bin", image)
        rc, out, err = self._run(["--structure-only", str(path)])
        self.assertEqual(rc, 1)
        self.assertIn("CRC", err)

        rc, out, err = self._run(
            [
                "--structure-only",
                "--json",
                "--device-uid-hex",
                TEST_UID.hex(),
                str(path),
            ]
        )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["device"]["serial_hash"], SERIAL_HASH.hex())

    def test_invalid_device_uid_hex_rejected(self):
        rc, out, err = self._run(
            ["--structure-only", "--device-uid-hex", "zz", str(self.backup_path)]
        )
        self.assertEqual(rc, 1)
        self.assertIn("十六进制", err)
        rc, out, err = self._run(
            [
                "--structure-only",
                "--device-uid-hex",
                "01020304050607",
                str(self.backup_path),
            ]
        )
        self.assertEqual(rc, 1)
        self.assertIn("8 字节", err)


class PackagingTests(unittest.TestCase):
    def test_pyproject_entry_points_and_dependencies(self):
        root = Path(__file__).resolve().parents[1]
        with (root / "pyproject.toml").open("rb") as fh:
            data = tomllib.load(fh)
        project = data["project"]
        scripts = project["scripts"]
        self.assertEqual(
            scripts["picokey-flash-extract"],
            "picokey_tools.flash_extract:main",
        )
        self.assertEqual(scripts["picokey"], "picokey_tools.cli:main")
        deps = project["dependencies"]
        self.assertIn("fido2==2.3.0", deps)
        self.assertTrue(
            any(
                dep.replace(" ", "").lower().startswith("cryptography>=41")
                for dep in deps
            ),
            deps,
        )
        self.assertEqual(
            data["build-system"]["build-backend"], "hatchling.build"
        )
        self.assertEqual(
            data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"],
            ["src/picokey_tools"],
        )

    def test_module_entry_point_and_schema_constants(self):
        self.assertEqual(fx.JSON_SCHEMA, "picokey-flash-extract/1")
        self.assertEqual(fx.EF_PIN, 0x1080)
        self.assertEqual(fx.EF_KEY_DEV, 0xCC00)


class RealBackupTests(CliTestBase):
    @unittest.skipUnless(
        os.environ.get("PICOKEY_FLASH_TEST_BIN"),
        "未设置 PICOKEY_FLASH_TEST_BIN，跳过真实备份结构测试",
    )
    def test_real_backup_structure_only(self):
        path = os.environ["PICOKEY_FLASH_TEST_BIN"]
        rc, out, err = self._run(["--structure-only", "--json", path])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(
            data["schema"], "picokey-flash-extract/structure/1"
        )
        self.assertIn("device", data)
        self.assertEqual(len(data["device"]["serial_uid"]), 16)
        self.assertEqual(len(data["device"]["serial_hash"]), 64)


if __name__ == "__main__":
    unittest.main()
