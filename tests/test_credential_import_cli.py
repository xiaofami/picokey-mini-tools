"""T5: picokey-credential-import CLI、输出安全与打包入口测试。

所有 fixture 均为 ``tests/import_kit.py`` 的固定合成数据（非真实设备/备份），
不依赖真实 PIN、secret、私钥或网络。断言 stdout/stderr 不出现合成敏感值，
输出文件强制 0600 且拒绝符号链接，退出码遵循 T5 约定。
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import stat
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

try:  # unittest discover -s tests
    import import_kit as ik
except ImportError:  # pragma: no cover
    from tests import import_kit as ik

from picokey_tools import containers as ct
from picokey_tools import credential_import as ci
from picokey_tools import credential_source as cs
from picokey_tools import flash_patch as fp
from picokey_tools import oath_extract as oe
from picokey_tools.flashfs import FlashImage, parse_phymarker

SOURCE_PIN_ENV = "SYNTH_CRED_IMPORT_SOURCE_PIN"
TARGET_PIN_ENV = "SYNTH_CRED_IMPORT_TARGET_PIN"
OATH_CODE_ENV = "SYNTH_CRED_IMPORT_OATH_CODE"
OATH_CODE = "synth-oath-code-8642"
WRONG_OATH_CODE = "synth-wrong-oath-code-0000"

_OLD = ik.build_old_device()
_TARGET = ik.build_target_device()
_TARGET_CODE = ik.build_target_device(oath_access_code=OATH_CODE)
_TARGET_OTP = ik.build_target_device(otp_pin_present=True)


def _secret_forms() -> set[str]:
    forms: set[str] = {OATH_CODE, WRONG_OATH_CODE}
    for fixture in (_OLD, _TARGET):
        forms.add(fixture.pin)
        forms.add(fixture.wrong_pin)
        forms.add(fixture.keydev.hex())
        # 摘要/错误输出不得包含源或目标设备的完整 UID（或 serial hash）。
        forms.add(fixture.uid.hex())
        forms.add(fixture.uid.hex().upper())
        forms.add(fixture.serial_hash.hex())
        forms.add(fixture.serial_hash.hex().upper())
        for cred in fixture.resident_credentials:
            raw_hex = cred["private_key_hex"]
            forms.add(raw_hex)
            forms.add(bytes.fromhex(raw_hex).rjust(32, b"\x00").hex())
        for account in fixture.oath_accounts:
            forms.add(account["secret_hex"])
            forms.add(account["secret_base32"])
    return {item for item in forms if item}


_SECRETS = sorted(_secret_forms())


@contextlib.contextmanager
def capture_io():
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


class CliTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.old_json = self.tmpdir / "old-creds.json"
        self.old_json.write_text(
            json.dumps(_OLD.json_payload()), encoding="utf-8"
        )
        self.old_bin = self.tmpdir / "old-device.bin"
        self.old_bin.write_bytes(_OLD.image)
        self.target_bin = self.tmpdir / "new-device.bin"
        self.target_bin.write_bytes(_TARGET.image)

    # ---- 写文件/运行辅助 ----
    def _write_target(self, name: str, fixture: ik.SyntheticDeviceFixture) -> Path:
        path = self.tmpdir / name
        path.write_bytes(fixture.image)
        return path

    def _write_json_payload(self, name: str, payload: dict) -> Path:
        path = self.tmpdir / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _run(self, argv, *, env=None):
        env = dict(env or {})
        with mock.patch.dict(os.environ, env, clear=False):
            with capture_io() as (out, err):
                rc = ci.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _run_json(
        self,
        output,
        *,
        uf2=None,
        target_path=None,
        only=None,
        json_path=None,
        target_pin=None,
        extra=(),
        env=None,
    ):
        argv = [
            "--from-json",
            str(json_path or self.old_json),
            "--target-backup",
            str(target_path or self.target_bin),
            "--target-pin-env",
            TARGET_PIN_ENV,
            "-o",
            str(output),
        ]
        if uf2 is not None:
            argv += ["--uf2", str(uf2)]
        if only is not None:
            argv += ["--only", only]
        argv += list(extra)
        merged_env = {
            TARGET_PIN_ENV: _TARGET.pin if target_pin is None else target_pin
        }
        if env:
            merged_env.update(env)
        return self._run(argv, env=merged_env)

    def _run_backup(
        self,
        output,
        *,
        uf2=None,
        target_path=None,
        only=None,
        source_pin=None,
        target_pin=None,
        extra=(),
        env=None,
    ):
        argv = [
            "--from-backup",
            str(self.old_bin),
            "--source-pin-env",
            SOURCE_PIN_ENV,
            "--target-backup",
            str(target_path or self.target_bin),
            "--target-pin-env",
            TARGET_PIN_ENV,
            "-o",
            str(output),
        ]
        if uf2 is not None:
            argv += ["--uf2", str(uf2)]
        if only is not None:
            argv += ["--only", only]
        argv += list(extra)
        merged_env = {
            SOURCE_PIN_ENV: _OLD.pin if source_pin is None else source_pin,
            TARGET_PIN_ENV: _TARGET.pin if target_pin is None else target_pin,
        }
        if env:
            merged_env.update(env)
        return self._run(argv, env=merged_env)

    def _assert_no_leak(self, out: str, err: str, *, extra=()):
        text = f"{out}\n{err}"
        for secret in list(_SECRETS) + list(extra):
            self.assertNotIn(secret, text, "合成敏感值出现在输出中")
        # 不应向 stdout 打印裸容器 magic/二进制内容。
        self.assertNotIn("PKF1", out)
        self.assertNotIn("PKO1", out)
        self.assertNotIn("PKOC", out)
        self.assertNotIn("PKOR", out)

    def _assert_no_temp_files(self):
        leftovers = [
            p.name
            for p in self.tmpdir.iterdir()
            if p.name.startswith(".picokey-cred-import-")
        ]
        self.assertEqual(leftovers, [])

    # ---- patched 镜像验证 ----
    def _assert_patched_full(
        self,
        patched: bytes,
        *,
        expect_resident: bool = True,
        expect_oath: bool = True,
    ):
        self.assertEqual(len(patched), len(_TARGET.image))
        original_flash = FlashImage(_TARGET.image)
        patched_flash = FlashImage(patched)
        self.assertEqual(patched_flash.chain_errors, {})

        marker = parse_phymarker(patched)
        self.assertTrue(marker.crc_ok)
        self.assertEqual(marker.uid, _TARGET.uid)
        self.assertEqual(
            patched[
                parse_phymarker(patched).addr
                - 0x10000000 : parse_phymarker(patched).addr
                - 0x10000000
                + 24
            ],
            _TARGET.image[
                parse_phymarker(_TARGET.image).addr
                - 0x10000000 : parse_phymarker(_TARGET.image).addr
                - 0x10000000
                + 24
            ],
        )

        # 原目标记录 payload、EF_PIN/EF_KEY_DEV 不变。
        for rec in original_flash.all_records:
            self.assertEqual(
                patched_flash.get_file(rec.fid),
                rec.payload,
                f"原记录 payload 改变 fid=0x{rec.fid:04x}",
            )
        for fid in (ik.EF_PIN, ik.EF_KEY_DEV):
            self.assertEqual(
                patched_flash.get_file(fid), original_flash.get_file(fid)
            )

        # 目标 PIN 仍有效。
        derived = cs.derive_target_keydev(patched, _TARGET.pin)
        self.assertEqual(derived.uid, _TARGET.uid)
        self.assertEqual(derived.serial_hash, _TARGET.serial_hash)
        with self.assertRaises(cs.CredentialSourcePinError):
            cs.derive_target_keydev(patched, _TARGET.wrong_pin)

        base_resident = ct.extract_resident_credentials(
            original_flash, _TARGET.serial_hash, _TARGET.keydev
        )
        new_resident = ct.extract_resident_credentials(
            patched_flash, _TARGET.serial_hash, _TARGET.keydev
        )
        new_by_slot = {cred.slot: cred for cred in new_resident}
        for base in base_resident:
            self.assertEqual(
                new_by_slot[base.slot].as_dict(), base.as_dict()
            )

        new_by_cred = {
            cred.credential_id_hex: cred for cred in new_resident
        }
        if expect_resident:
            self.assertEqual(
                len(new_resident),
                len(base_resident) + len(_OLD.resident_credentials),
            )
            for entry in _OLD.resident_credentials:
                cur = new_by_cred[entry["credential_id_hex"]]
                expected_priv = (
                    bytes.fromhex(entry["private_key_hex"])
                    .rjust(32, b"\x00")
                    .hex()
                )
                self.assertTrue(cur.imported)
                self.assertEqual(cur.private_key_encoding, "raw")
                self.assertEqual(cur.private_key_hex, expected_priv)
                self.assertEqual(cur.rp_id, entry["rp_id"])
                self.assertEqual(cur.rp_id_hash, entry["rp_id_hash"])
                self.assertEqual(cur.credential_id_hex, entry["credential_id_hex"])
                self.assertEqual(cur.resident_id_hex, entry["resident_id_hex"])
                self.assertEqual(cur.alg, entry["alg"])
                self.assertEqual(cur.curve, entry["curve"])
                self.assertEqual(cur.user_id_hex, entry["user_id_hex"])
                self.assertEqual(cur.user_name, entry["user_name"])
                self.assertEqual(
                    cur.user_display_name, entry["user_display_name"]
                )
                self.assertEqual(
                    cur.public_key_cose_hex, entry["public_key_cose_hex"]
                )
                self.assertEqual(cur.public_key_kty, entry["public_key_kty"])
                self.assertEqual(cur.public_key_alg, entry["public_key_alg"])
                self.assertEqual(cur.public_key_crv, entry["public_key_crv"])
                self.assertEqual(
                    cur.public_key_x_hex, entry["public_key_x_hex"]
                )
                self.assertEqual(
                    cur.public_key_y_hex, entry["public_key_y_hex"]
                )
                self.assertEqual(cur.cred_protect, entry["cred_protect"])
                self.assertEqual(cur.cred_blob_hex, entry["cred_blob_hex"])
                self.assertEqual(cur.hmac_secret, entry["hmac_secret"])
                self.assertEqual(
                    cur.large_blob_key_enabled,
                    entry["large_blob_key_enabled"],
                )
                self.assertEqual(
                    cur.third_party_payment, entry["third_party_payment"]
                )
                self.assertEqual(cur.use_sign_count, entry["use_sign_count"])
                self.assertEqual(cur.status, entry["status"])
                self.assertEqual(cur.expiration, entry["expiration"])
                self.assertEqual(cur.board_creation, entry["board_creation"])
                self.assertEqual(cur.rtc_creation, entry["rtc_creation"])
                self.assertEqual(cur.opts_rk, entry["opts_rk"])
        else:
            self.assertEqual(len(new_resident), len(base_resident))

        base_oath = oe.extract_oath(original_flash, _TARGET.serial_hash)
        new_oath = oe.extract_oath(patched_flash, _TARGET.serial_hash)
        by_name = {account.name: account for account in new_oath}
        self.assertEqual(len(by_name), len(new_oath))
        for base in base_oath:
            self.assertEqual(by_name[base.name].as_dict(), base.as_dict())
        if expect_oath:
            self.assertEqual(
                len(new_oath), len(base_oath) + len(_OLD.oath_accounts)
            )
            for entry in _OLD.oath_accounts:
                cur = by_name[entry["name"]]
                self.assertEqual(cur.type, entry["type"])
                self.assertEqual(cur.algorithm, entry["algorithm"])
                self.assertEqual(cur.digits, entry["digits"])
                self.assertEqual(cur.secret_hex, entry["secret_hex"])
                self.assertEqual(cur.secret_base32, entry["secret_base32"])
                self.assertEqual(cur.period, entry["period"])
                self.assertEqual(cur.counter, entry["counter"])
                self.assertEqual(cur.touch_required, entry["touch_required"])
                self.assertEqual(cur.uri, entry["uri"])
        else:
            self.assertEqual(
                set(by_name), {account.name for account in base_oath}
            )


class HelpAndArgumentTests(CliTestBase):
    def test_help_lists_options_and_safety_notice(self):
        rc, out, err = self._run(["--help"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        for text in (
            "picokey-credential-import",
            "--from-json",
            "--from-backup",
            "--source-pin-env",
            "--target-backup",
            "--target-pin-env",
            "--oath-code-env",
            "--only",
            "--output",
            "--uf2",
            "--dry-run",
            "--version",
            "0600",
            "敏感数据",
            "同一块新设备",
            "设置 PIN",
            "备份",
        ):
            self.assertIn(text, out)
        self.assertNotIn("--pin ", out)

    def test_version_exits_zero(self):
        rc, out, err = self._run(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("picokey-credential-import", out)
        self.assertEqual(err, "")

    def test_argument_errors_map_to_exit_code_one(self):
        out_path = str(self.tmpdir / "out.bin")
        base = [
            "--target-backup",
            str(self.target_bin),
            "-o",
            out_path,
        ]
        cases = [
            [],
            ["--from-json", str(self.old_json)]
            + ["--from-backup", str(self.old_bin)]
            + base,
            ["--from-json", str(self.old_json), "-o", out_path],
            ["--from-json", str(self.old_json), "--target-backup", str(self.target_bin)],
            [
                "--from-json",
                str(self.old_json),
                "--source-pin-env",
                SOURCE_PIN_ENV,
            ]
            + base,
            ["--from-json", str(self.old_json)]
            + base
            + ["--uf2", out_path],
        ]
        for argv in cases:
            rc, out, err = self._run(argv)
            self.assertEqual(rc, 1, (argv, err))
            self.assertEqual(out, "")
            self.assertIn("错误", err)
            self._assert_no_leak(out, err)

    def test_source_pin_env_with_json_specific_message(self):
        out_path = self.tmpdir / "out.bin"
        rc, out, err = self._run(
            [
                "--from-json",
                str(self.old_json),
                "--source-pin-env",
                SOURCE_PIN_ENV,
                "--target-backup",
                str(self.target_bin),
                "-o",
                str(out_path),
            ],
            env={SOURCE_PIN_ENV: "should-not-be-read"},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("--source-pin-env", err)
        self.assertNotIn("should-not-be-read", out + err)
        self.assertFalse(out_path.exists())

    def test_undefined_pin_like_options_not_abbreviated_or_echoed(self):
        out_path = self.tmpdir / "undefined-option.bin"
        secret_value = "999888777"
        base = [
            "--from-json",
            str(self.old_json),
            "--target-backup",
            str(self.target_bin),
            "--target-pin-env",
            TARGET_PIN_ENV,
            "-o",
            str(out_path),
        ]
        cases = []
        for option in ("--target-pin", "--source-pin", "--oath-code"):
            cases.append([option, secret_value] + base)
            cases.append([f"{option}={secret_value}"] + base)
        for argv in cases:
            rc, out, err = self._run(
                argv, env={TARGET_PIN_ENV: _TARGET.pin}
            )
            self.assertEqual(rc, 1, (argv, err))
            self.assertEqual(out, "")
            self.assertIn("错误", err)
            self.assertNotIn(secret_value, out)
            self.assertNotIn(secret_value, err)
            self._assert_no_leak(out, err, extra=[secret_value])
            self.assertFalse(out_path.exists())

    def test_empty_source_pin_env_with_json_rejected(self):
        out_path = self.tmpdir / "empty-source-env.bin"
        rc, out, err = self._run(
            [
                "--from-json",
                str(self.old_json),
                "--source-pin-env",
                "",
                "--target-backup",
                str(self.target_bin),
                "--target-pin-env",
                TARGET_PIN_ENV,
                "-o",
                str(out_path),
            ],
            env={TARGET_PIN_ENV: _TARGET.pin},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("--source-pin-env", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_default_getpass_prompts_for_pins(self):
        out_path = self.tmpdir / "prompt.bin"
        with mock.patch(
            "getpass.getpass", side_effect=[_OLD.pin, _TARGET.pin]
        ) as gp:
            with mock.patch.dict(os.environ, {}, clear=False):
                with capture_io() as (out, err):
                    rc = ci.main(
                        [
                            "--from-backup",
                            str(self.old_bin),
                            "--target-backup",
                            str(self.target_bin),
                            "-o",
                            str(out_path),
                        ]
                    )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(
            [call.args[0] for call in gp.call_args_list],
            ["旧设备 FIDO PIN: ", "新设备 FIDO PIN: "],
        )
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        self._assert_no_leak(out.getvalue(), err.getvalue())
        self._assert_patched_full(out_path.read_bytes())

    def test_default_getpass_prompts_for_oath_code_when_target_has_code(self):
        target_code_bin = self._write_target(
            "target-code.bin", _TARGET_CODE
        )
        out_path = self.tmpdir / "code-prompt.bin"
        with mock.patch(
            "getpass.getpass", side_effect=[_TARGET.pin, OATH_CODE]
        ) as gp:
            with mock.patch.dict(os.environ, {}, clear=False):
                with capture_io() as (out, err):
                    rc = ci.main(
                        [
                            "--from-json",
                            str(self.old_json),
                            "--target-backup",
                            str(target_code_bin),
                            "-o",
                            str(out_path),
                        ]
                    )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(
            [call.args[0] for call in gp.call_args_list],
            ["新设备 FIDO PIN: ", "新设备 OATH access code: "],
        )
        self._assert_no_leak(out.getvalue(), err.getvalue())
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)

    def test_no_oath_code_prompt_when_target_has_no_code(self):
        out_path = self.tmpdir / "no-code-prompt.bin"
        with mock.patch(
            "getpass.getpass", side_effect=[_TARGET.pin]
        ) as gp:
            with mock.patch.dict(os.environ, {}, clear=False):
                with capture_io() as (out, err):
                    rc = ci.main(
                        [
                            "--from-json",
                            str(self.old_json),
                            "--target-backup",
                            str(self.target_bin),
                            "-o",
                            str(out_path),
                        ]
                    )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(len(gp.call_args_list), 1)
        self.assertEqual(gp.call_args_list[0].args[0], "新设备 FIDO PIN: ")


class JsonImportTests(CliTestBase):
    def test_from_json_all_outputs_bin_and_uf2(self):
        target_before = self.target_bin.read_bytes()
        source_before = self.old_json.read_bytes()
        out_path = self.tmpdir / "patched.bin"
        uf2_path = self.tmpdir / "patched.uf2"
        rc, out, err = self._run_json(out_path, uf2=uf2_path)
        self.assertEqual(rc, 0, err)
        self.assertTrue(out)
        self.assertIn(TARGET_PIN_ENV, err)
        self._assert_no_leak(out, err)
        self.assertIn("新增 imported resident 凭据: 2", out)
        self.assertIn("新增 OATH 账户: 2", out)
        self.assertIn("已保留 hmac-secret/largeBlobKey 扩展标志", out)
        self.assertTrue(out_path.exists())
        self.assertTrue(uf2_path.exists())
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(uf2_path.stat().st_mode), 0o600)
        patched = out_path.read_bytes()
        self.assertEqual(fp.decode_uf2(uf2_path.read_bytes()), patched)
        self.assertNotEqual(patched, _TARGET.image)
        self.assertEqual(self.target_bin.read_bytes(), target_before)
        self.assertEqual(self.old_json.read_bytes(), source_before)
        self._assert_patched_full(patched)
        self._assert_no_temp_files()

    def test_uf2_only_and_bin_only_are_consistent(self):
        bin_only = self.tmpdir / "bin-only.bin"
        rc, out, err = self._run_json(bin_only)
        self.assertEqual(rc, 0, err)
        uf2_only = self.tmpdir / "uf2-only.uf2"
        bin_too = self.tmpdir / "bin-too.bin"
        rc, out, err = self._run_json(bin_too, uf2=uf2_only)
        self.assertEqual(rc, 0, err)
        self.assertEqual(bin_only.read_bytes(), bin_too.read_bytes())
        self.assertEqual(
            fp.decode_uf2(uf2_only.read_bytes()), bin_too.read_bytes()
        )
        self._assert_no_temp_files()


class BackupImportTests(CliTestBase):
    def test_from_backup_all_with_env_pins_matches_json(self):
        target_before = self.target_bin.read_bytes()
        source_before = self.old_bin.read_bytes()
        out_path = self.tmpdir / "patched-backup.bin"
        uf2_path = self.tmpdir / "patched-backup.uf2"
        rc, out, err = self._run_backup(out_path, uf2=uf2_path)
        self.assertEqual(rc, 0, err)
        self.assertIn(SOURCE_PIN_ENV, err)
        self.assertIn(TARGET_PIN_ENV, err)
        self._assert_no_leak(out, err)
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(uf2_path.stat().st_mode), 0o600)
        patched = out_path.read_bytes()
        self.assertEqual(fp.decode_uf2(uf2_path.read_bytes()), patched)
        self.assertEqual(self.target_bin.read_bytes(), target_before)
        self.assertEqual(self.old_bin.read_bytes(), source_before)
        self._assert_patched_full(patched)

        bin_json = self.tmpdir / "json.bin"
        rc, out2, err2 = self._run_json(bin_json)
        self.assertEqual(rc, 0, err2)
        self.assertEqual(bin_json.read_bytes(), patched)
        self._assert_no_temp_files()

    def test_wrong_source_pin_exit_2_without_leak(self):
        out_path = self.tmpdir / "wrong-source.bin"
        rc, out, err = self._run_backup(
            out_path, source_pin=_OLD.wrong_pin
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("PIN", err)
        self._assert_no_leak(out, err, extra=[_OLD.wrong_pin])
        self.assertFalse(out_path.exists())

    def test_wrong_target_pin_exit_2_without_leak(self):
        out_path = self.tmpdir / "wrong-target.bin"
        rc, out, err = self._run_json(
            out_path, target_pin=_TARGET.wrong_pin
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("PIN", err)
        self._assert_no_leak(out, err, extra=[_TARGET.wrong_pin])
        self.assertFalse(out_path.exists())

    def test_missing_source_pin_env_exits_one(self):
        out_path = self.tmpdir / "missing-env.bin"
        rc, out, err = self._run(
            [
                "--from-backup",
                str(self.old_bin),
                "--source-pin-env",
                SOURCE_PIN_ENV,
                "--target-backup",
                str(self.target_bin),
                "--target-pin-env",
                TARGET_PIN_ENV,
                "-o",
                str(out_path),
            ],
            env={SOURCE_PIN_ENV: "", TARGET_PIN_ENV: _TARGET.pin},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn(SOURCE_PIN_ENV, err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())


class OnlyScopeTests(CliTestBase):
    def test_only_resident_imports_resident_only(self):
        out_path = self.tmpdir / "only-resident.bin"
        rc, out, err = self._run_json(out_path, only="resident")
        self.assertEqual(rc, 0, err)
        self._assert_no_leak(out, err)
        self.assertIn("新增 imported resident 凭据: 2", out)
        self.assertIn("新增 OATH 账户: 0", out)
        patched = out_path.read_bytes()
        self._assert_patched_full(
            patched, expect_resident=True, expect_oath=False
        )

    def test_only_oath_imports_oath_only(self):
        out_path = self.tmpdir / "only-oath.bin"
        rc, out, err = self._run_json(out_path, only="oath")
        self.assertEqual(rc, 0, err)
        self._assert_no_leak(out, err)
        self.assertIn("新增 imported resident 凭据: 0", out)
        self.assertIn("新增 OATH 账户: 2", out)
        patched = out_path.read_bytes()
        self._assert_patched_full(
            patched, expect_resident=False, expect_oath=True
        )

    def test_only_selection_without_source_items_exits_3(self):
        payload = _OLD.json_payload()
        payload["oath_accounts"] = []
        no_oath_json = self._write_json_payload("old-no-oath.json", payload)
        out_path = self.tmpdir / "no-selection.bin"
        rc, out, err = self._run_json(
            out_path, only="oath", json_path=no_oath_json
        )
        self.assertEqual(rc, 3)
        self.assertEqual(out, "")
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

        payload2 = _OLD.json_payload()
        payload2["resident_credentials"] = []
        no_res_json = self._write_json_payload("old-no-resident.json", payload2)
        rc, out, err = self._run_json(
            out_path, only="resident", json_path=no_res_json
        )
        self.assertEqual(rc, 3)
        self.assertEqual(out, "")
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())


class DryRunTests(CliTestBase):
    def test_dry_run_validates_and_writes_nothing(self):
        out_path = self.tmpdir / "dry-run.bin"
        uf2_path = self.tmpdir / "dry-run.uf2"
        target_before = self.target_bin.read_bytes()
        rc, out, err = self._run_json(
            out_path, uf2=uf2_path, extra=["--dry-run"]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("dry-run", out)
        self.assertIn("新增 imported resident 凭据: 2", out)
        self.assertIn("新增 OATH 账户: 2", out)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())
        self.assertFalse(uf2_path.exists())
        self.assertEqual(self.target_bin.read_bytes(), target_before)
        self._assert_no_temp_files()

    def test_dry_run_does_not_overwrite_existing_outputs(self):
        out_path = self.tmpdir / "existing.bin"
        uf2_path = self.tmpdir / "existing.uf2"
        out_path.write_bytes(b"keep-bin")
        uf2_path.write_bytes(b"keep-uf2")
        os.chmod(out_path, 0o644)
        os.chmod(uf2_path, 0o644)
        rc, out, err = self._run_json(
            out_path, uf2=uf2_path, extra=["--dry-run"]
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out_path.read_bytes(), b"keep-bin")
        self.assertEqual(uf2_path.read_bytes(), b"keep-uf2")
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(uf2_path.stat().st_mode), 0o644)
        self._assert_no_leak(out, err)

    def test_dry_run_still_rejects_wrong_pin(self):
        out_path = self.tmpdir / "dry-run-wrong.bin"
        rc, out, err = self._run_json(
            out_path,
            target_pin=_TARGET.wrong_pin,
            extra=["--dry-run"],
        )
        self.assertEqual(rc, 2)
        self.assertFalse(out_path.exists())
        self._assert_no_leak(out, err, extra=[_TARGET.wrong_pin])


class OutputSafetyTests(CliTestBase):
    def test_outputs_force_0600_and_replace_existing_files(self):
        out_path = self.tmpdir / "existing.bin"
        uf2_path = self.tmpdir / "existing.uf2"
        out_path.write_bytes(b"old-bin")
        uf2_path.write_bytes(b"old-uf2")
        os.chmod(out_path, 0o644)
        os.chmod(uf2_path, 0o644)
        rc, out, err = self._run_json(out_path, uf2=uf2_path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(uf2_path.stat().st_mode), 0o600)
        self.assertEqual(
            fp.decode_uf2(uf2_path.read_bytes()), out_path.read_bytes()
        )
        self._assert_patched_full(out_path.read_bytes())
        self._assert_no_temp_files()

    def test_output_symlink_rejected_and_target_unchanged(self):
        victim = self.tmpdir / "victim.bin"
        victim.write_bytes(b"original-content")
        os.chmod(victim, 0o644)
        link = self.tmpdir / "link.bin"
        link.symlink_to(victim)
        rc, out, err = self._run_json(link)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("符号链接", err)
        self.assertEqual(victim.read_bytes(), b"original-content")
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o644)
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), str(victim))
        self._assert_no_temp_files()

    def test_uf2_symlink_rejected_and_bin_not_written(self):
        victim = self.tmpdir / "victim.uf2"
        victim.write_bytes(b"original-uf2")
        os.chmod(victim, 0o644)
        link = self.tmpdir / "link.uf2"
        link.symlink_to(victim)
        out_path = self.tmpdir / "should-not-exist.bin"
        rc, out, err = self._run_json(out_path, uf2=link)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("符号链接", err)
        self.assertEqual(victim.read_bytes(), b"original-uf2")
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o644)
        self.assertTrue(link.is_symlink())
        self.assertFalse(out_path.exists())
        self._assert_no_temp_files()

    def test_dangling_symlink_output_rejected(self):
        missing = self.tmpdir / "missing-target.bin"
        link = self.tmpdir / "dangling.bin"
        link.symlink_to(missing)
        rc, out, err = self._run_json(link)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("符号链接", err)
        self.assertFalse(missing.exists())
        self.assertTrue(link.is_symlink())
        self._assert_no_temp_files()

    def test_output_cannot_overwrite_inputs(self):
        before_target = self.target_bin.read_bytes()
        before_source = self.old_json.read_bytes()
        rc, out, err = self._run_json(self.target_bin)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("输入文件", err)
        self.assertEqual(self.target_bin.read_bytes(), before_target)

        rc, out, err = self._run_json(self.old_json)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertEqual(self.old_json.read_bytes(), before_source)
        self._assert_no_leak(out, err)


class ErrorCodeTests(CliTestBase):
    def _tamper_target_record(self, *, payload_prefix: bytes) -> Path:
        records = list(_TARGET.records)
        index = next(
            i
            for i, (fid, payload) in enumerate(records)
            if fid not in (ik.EF_PIN, ik.EF_KEY_DEV)
            and payload.startswith(payload_prefix)
        )
        fid, payload = records[index]
        tampered = bytearray(payload)
        tampered[-1] ^= 0xFF
        records[index] = (fid, bytes(tampered))
        path = self.tmpdir / f"tampered-{payload_prefix.decode('ascii')}.bin"
        path.write_bytes(ik.make_flash_image(records, uid=ik.TARGET_UID))
        return path

    def test_no_credentials_exit_3(self):
        payload = _OLD.json_payload()
        payload["resident_credentials"] = []
        payload["oath_accounts"] = []
        empty_json = self._write_json_payload("empty.json", payload)
        out_path = self.tmpdir / "no-creds.bin"
        rc, out, err = self._run_json(out_path, json_path=empty_json)
        self.assertEqual(rc, 3)
        self.assertEqual(out, "")
        self.assertIn("没有可迁移的凭据", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_corrupt_target_container_exit_4_without_leak(self):
        bad_target = self._tamper_target_record(payload_prefix=b"PKOR")
        out_path = self.tmpdir / "corrupt-container.bin"
        rc, out, err = self._run_json(out_path, target_path=bad_target)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("容器", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_corrupt_target_keydev_exit_4_without_leak(self):
        records = []
        for fid, payload in _TARGET.records:
            if fid == ik.EF_KEY_DEV:
                tampered = bytearray(payload)
                tampered[-1] ^= 0xFF
                payload = bytes(tampered)
            records.append((fid, payload))
        bad_target = self.tmpdir / "corrupt-keydev.bin"
        bad_target.write_bytes(
            ik.make_flash_image(records, uid=ik.TARGET_UID)
        )
        out_path = self.tmpdir / "corrupt-keydev-out.bin"
        rc, out, err = self._run_json(out_path, target_path=bad_target)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_corrupt_target_phy_marker_exit_4(self):
        bad_target = self.tmpdir / "corrupt-marker.bin"
        bad_target.write_bytes(
            ik.make_flash_image(
                list(_TARGET.records),
                uid=ik.TARGET_UID,
                phymarker=ik.build_phymarker(ik.TARGET_UID, corrupt_crc=True),
            )
        )
        out_path = self.tmpdir / "corrupt-marker-out.bin"
        rc, out, err = self._run_json(out_path, target_path=bad_target)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("marker", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_truncated_target_exit_1_without_output(self):
        bad_target = self.tmpdir / "short.bin"
        bad_target.write_bytes(_TARGET.image[: 1024 * 1024])
        out_path = self.tmpdir / "short-out.bin"
        rc, out, err = self._run_json(out_path, target_path=bad_target)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("2 MiB", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_same_uid_rejected_exit_1(self):
        payload = _OLD.json_payload()
        payload["device"]["serial_uid"] = ik.TARGET_UID.hex()
        payload["device"]["serial_hash"] = ik.TARGET_SERIAL_HASH.hex()
        same_json = self._write_json_payload("same-uid.json", payload)
        out_path = self.tmpdir / "same-uid.bin"
        rc, out, err = self._run_json(out_path, json_path=same_json)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("不同设备", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_self_check_failure_exit_4_and_existing_output_unchanged(self):
        out_path = self.tmpdir / "self-check.bin"
        out_path.write_bytes(b"keep-existing")
        os.chmod(out_path, 0o600)
        with mock.patch.object(
            ci, "_verify_resident_credential", return_value=False
        ):
            rc, out, err = self._run_json(out_path)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("自检", err)
        self._assert_no_leak(out, err)
        self.assertEqual(out_path.read_bytes(), b"keep-existing")
        self._assert_no_temp_files()

    def test_uf2_mismatch_self_check_exit_4_no_output(self):
        out_path = self.tmpdir / "uf2-mismatch.bin"
        uf2_path = self.tmpdir / "uf2-mismatch.uf2"
        with mock.patch.object(fp, "decode_uf2", return_value=b"bad"):
            rc, out, err = self._run_json(out_path, uf2=uf2_path)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("UF2", err)
        self.assertFalse(out_path.exists())
        self.assertFalse(uf2_path.exists())
        self._assert_no_temp_files()

    def test_target_missing_ef_pin_exits_one(self):
        records = [
            (fid, payload)
            for fid, payload in _TARGET.records
            if fid != ik.EF_PIN
        ]
        bad_target = self.tmpdir / "no-pin.bin"
        bad_target.write_bytes(
            ik.make_flash_image(records, uid=ik.TARGET_UID)
        )
        out_path = self.tmpdir / "no-pin-out.bin"
        rc, out, err = self._run_json(out_path, target_path=bad_target)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("EF_PIN", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_keyboard_interrupt_exits_130(self):
        out_path = self.tmpdir / "cancelled.bin"
        with mock.patch(
            "getpass.getpass", side_effect=KeyboardInterrupt
        ):
            with mock.patch.dict(os.environ, {}, clear=False):
                with capture_io() as (out, err):
                    rc = ci.main(
                        [
                            "--from-backup",
                            str(self.old_bin),
                            "--target-backup",
                            str(self.target_bin),
                            "-o",
                            str(out_path),
                        ]
                    )
        self.assertEqual(rc, 130)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("已取消", err.getvalue())
        self.assertFalse(out_path.exists())


class OathAccessTests(CliTestBase):
    def setUp(self):
        super().setUp()
        self.target_code_bin = self._write_target(
            "target-code.bin", _TARGET_CODE
        )
        self.target_otp_bin = self._write_target(
            "target-otp.bin", _TARGET_OTP
        )

    def test_correct_access_code_succeeds_without_leak(self):
        out_path = self.tmpdir / "oath-code-ok.bin"
        rc, out, err = self._run_json(
            out_path,
            target_path=self.target_code_bin,
            env={OATH_CODE_ENV: OATH_CODE},
            extra=["--oath-code-env", OATH_CODE_ENV],
        )
        self.assertEqual(rc, 0, err)
        self._assert_no_leak(out, err)
        patched = out_path.read_bytes()
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        flash = FlashImage(patched)
        accounts = oe.extract_oath(flash, ik.TARGET_SERIAL_HASH)
        self.assertEqual(
            {a.name for a in accounts},
            {
                _TARGET_CODE.oath_accounts[0]["name"],
                *[a["name"] for a in _OLD.oath_accounts],
            },
        )

    def test_wrong_access_code_exit_5_without_leak(self):
        out_path = self.tmpdir / "oath-code-wrong.bin"
        rc, out, err = self._run_json(
            out_path,
            target_path=self.target_code_bin,
            env={OATH_CODE_ENV: WRONG_OATH_CODE},
            extra=["--oath-code-env", OATH_CODE_ENV],
        )
        self.assertEqual(rc, 5)
        self.assertEqual(out, "")
        self.assertIn("access code", err)
        self._assert_no_leak(out, err, extra=[WRONG_OATH_CODE])
        self.assertFalse(out_path.exists())

    def test_missing_access_code_env_exit_5(self):
        out_path = self.tmpdir / "oath-code-missing.bin"
        rc, out, err = self._run_json(
            out_path,
            target_path=self.target_code_bin,
            env={OATH_CODE_ENV: ""},
            extra=["--oath-code-env", OATH_CODE_ENV],
        )
        self.assertEqual(rc, 5)
        self.assertEqual(out, "")
        self.assertIn(OATH_CODE_ENV, err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_empty_getpass_access_code_exit_5(self):
        out_path = self.tmpdir / "oath-code-empty.bin"
        with mock.patch("getpass.getpass", return_value="") as gp:
            rc, out, err = self._run_json(
                out_path, target_path=self.target_code_bin
            )
        self.assertEqual(rc, 5)
        self.assertEqual(out, "")
        self.assertEqual(gp.call_args_list[0].args[0], "新设备 OATH access code: ")
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_corrupt_access_code_record_exit_4(self):
        records = []
        for fid, payload in _TARGET_CODE.records:
            if fid == ik.EF_OATH_CODE:
                tampered = bytearray(payload)
                tampered[-1] ^= 0xFF
                payload = bytes(tampered)
            records.append((fid, payload))
        bad_target = self.tmpdir / "corrupt-oath-code.bin"
        bad_target.write_bytes(
            ik.make_flash_image(records, uid=ik.TARGET_UID)
        )
        out_path = self.tmpdir / "corrupt-oath-code-out.bin"
        rc, out, err = self._run_json(
            out_path,
            target_path=bad_target,
            env={OATH_CODE_ENV: OATH_CODE},
            extra=["--oath-code-env", OATH_CODE_ENV],
        )
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_ef_otp_pin_present_exit_5(self):
        out_path = self.tmpdir / "otp-pin.bin"
        rc, out, err = self._run_json(
            out_path, target_path=self.target_otp_bin
        )
        self.assertEqual(rc, 5)
        self.assertEqual(out, "")
        self.assertIn("EF_OTP_PIN", err)
        self._assert_no_leak(out, err)
        self.assertFalse(out_path.exists())

    def test_ef_otp_pin_ignored_when_only_resident(self):
        out_path = self.tmpdir / "otp-pin-only-resident.bin"
        rc, out, err = self._run_json(
            out_path, target_path=self.target_otp_bin, only="resident"
        )
        self.assertEqual(rc, 0, err)
        self._assert_no_leak(out, err)
        flash = FlashImage(out_path.read_bytes())
        self.assertEqual(
            flash.get_file(ik.EF_OTP_PIN),
            FlashImage(_TARGET_OTP.image).get_file(ik.EF_OTP_PIN),
        )


class PackagingTests(unittest.TestCase):
    def test_pyproject_entry_point_and_dependencies_unchanged(self):
        root = Path(__file__).resolve().parents[1]
        with (root / "pyproject.toml").open("rb") as fh:
            data = tomllib.load(fh)
        project = data["project"]
        scripts = project["scripts"]
        self.assertEqual(
            scripts["picokey-credential-import"],
            "picokey_tools.credential_import:main",
        )
        self.assertEqual(scripts["picokey"], "picokey_tools.cli:main")
        self.assertEqual(
            scripts["picokey-flash-extract"],
            "picokey_tools.flash_extract:main",
        )
        self.assertEqual(
            project["dependencies"], ["fido2==2.3.0", "cryptography>=41"]
        )
        self.assertEqual(project["version"], "0.1.0")
        self.assertEqual(
            data["build-system"]["build-backend"], "hatchling.build"
        )
        self.assertEqual(
            data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"],
            ["src/picokey_tools"],
        )

    def test_module_entry_point_callable(self):
        self.assertTrue(callable(ci.main))
        parser = ci.build_parser()
        args = parser.parse_args(
            [
                "--from-json",
                "a.json",
                "--target-backup",
                "b.bin",
                "-o",
                "c.bin",
            ]
        )
        self.assertEqual(args.only, "all")
        self.assertFalse(args.dry_run)
        self.assertIsNone(args.uf2)


if __name__ == "__main__":
    unittest.main()
