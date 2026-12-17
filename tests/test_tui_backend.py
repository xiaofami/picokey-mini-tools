"""T1: tui_backend 离线单元测试。

不依赖 fido2/curses/pyscard/真实设备/真实备份；所有子进程均使用 fake runner
或 unittest.mock 拦截，不访问网络或真实硬件。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from picokey_tools import tui_backend
from picokey_tools.tui_backend import (
    Backend,
    BackendError,
    CommandResult,
    DeviceInfo,
    DeviceStatus,
    FieldSpec,
    PcscStatus,
    PinAuditStatus,
    ScriptAvailability,
    ScriptStatus,
    backup_argv,
    command_summary,
    extract_argv,
    find_script,
    firmware_argv,
    import_argv,
    oath_add_argv,
    oath_add_stdin,
    oath_clear_code_argv,
    oath_clear_code_stdin,
    oath_code_argv,
    oath_code_stdin,
    oath_delete_argv,
    oath_delete_stdin,
    oath_info_argv,
    oath_info_stdin,
    oath_list_argv,
    oath_list_stdin,
    oath_rename_argv,
    oath_rename_stdin,
    oath_reset_argv,
    oath_reset_stdin,
    oath_set_code_argv,
    oath_set_code_stdin,
    parse_oath_code_lines,
    parse_oath_info,
    parse_oath_list_json,
    parse_phy_read,
    parse_pin_audit_version,
    phy_bootsel_argv,
    phy_preset_argv,
    phy_preset_zero_argv,
    phy_read_argv,
    phy_set_argv,
    pin_audit_argv,
    redact_text,
    restore_argv,
)

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# fake runner
# ---------------------------------------------------------------------------
class FakeRunner:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = list(responses or [])

    def __call__(self, argv, *, stdin_data=None, timeout=None, capture=True, env=None):
        self.calls.append(
            {
                "argv": list(argv),
                "stdin_data": stdin_data,
                "timeout": timeout,
                "capture": capture,
                "env": dict(env or {}),
            }
        )
        if not self.responses:
            return CommandResult(returncode=0, stdout="", stderr="")
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


# ---------------------------------------------------------------------------
# fake CTAP / fido2
# ---------------------------------------------------------------------------
class FakeCode:
    def __init__(self, name):
        self.name = name


class FakeCtapError(Exception):
    def __init__(self, code_name, message=None):
        super().__init__(message if message is not None else code_name)
        self.code = FakeCode(code_name)


class FakeConnectionFailure(Exception):
    pass


class FakeDescriptor:
    def __init__(self, product_name="Pico Key", path="/dev/hidraw0", vid=0x1209, pid=0x0001):
        self.product_name = product_name
        self.path = path
        self.vid = vid
        self.pid = pid


class FakeDevice:
    def __init__(self, **kwargs):
        self.descriptor = FakeDescriptor(**kwargs)


def make_info(**overrides):
    data = dict(
        firmware_version=0x0802,
        aaguid="00112233-4455-6677-8899-aabbccddeeff",
        versions=["FIDO_2_0", "FIDO_2_1"],
        extensions=["credProtect", "hmac-secret"],
        options={"clientPin": True, "rk": True, "credMgmt": True},
        min_pin_length=4,
        max_pin_length=63,
        algorithms=[{"alg": -7, "type": "public-key"}],
        max_msg_size=1024,
        max_creds_in_list=8,
        max_cred_id_length=32,
        max_large_blob=1024,
        force_pin_change=False,
        pin_complexity_policy=False,
        pin_complexity_policy_url=None,
        authenticator_config_commands=[1, 2],
    )
    data.update(overrides)
    return SimpleNamespace(**data)


class FakeClientPin:
    class PERMISSION:
        CREDENTIAL_MGMT = 0x04
        AUTHENTICATOR_CFG = 0x20

    def __init__(self, ctap):
        self.ctap = ctap
        self.protocol = "fake-pin-protocol"

    def get_pin_retries(self):
        if getattr(self.ctap, "retries_error", None) is not None:
            raise self.ctap.retries_error
        return getattr(self.ctap, "retries_result", (3, 0))

    def set_pin(self, pin):
        self.ctap.calls.append(("set_pin", pin))
        if getattr(self.ctap, "client_pin_error", None) is not None:
            raise self.ctap.client_pin_error

    def change_pin(self, old, new):
        self.ctap.calls.append(("change_pin", old, new))
        if getattr(self.ctap, "client_pin_error", None) is not None:
            raise self.ctap.client_pin_error

    def get_pin_token(self, pin, permissions=None):
        self.ctap.calls.append(("get_pin_token", pin, permissions))
        if getattr(self.ctap, "token_error", None) is not None:
            raise self.ctap.token_error
        return b"token"


class FakeCredentialManagement:
    class RESULT:
        RP = "rp"
        RP_ID_HASH = "rpIdHash"
        TOTAL_RPS = "totalRPs"
        USER = "user"
        CREDENTIAL_ID = "credentialId"
        CRED_PROTECT = "credProtect"
        LARGE_BLOB_KEY = "largeBlobKey"
        THIRD_PARTY_PAYMENT = "thirdPartyPayment"

    def __init__(self, ctap, protocol, token):
        self.ctap = ctap
        self.protocol = protocol
        self.token = token
        self._rps = None

    def enumerate_rps_begin(self):
        if getattr(self.ctap, "rps_begin_error", None) is not None:
            raise self.ctap.rps_begin_error
        entries = list(getattr(self.ctap, "rp_entries", []) or [])
        self._rps = entries[1:]
        if not entries:
            raise FakeCtapError("NO_CREDENTIALS")
        return entries[0]

    def enumerate_rps_next(self):
        if not self._rps:
            raise FakeCtapError("NO_CREDENTIALS")
        return self._rps.pop(0)

    def enumerate_creds(self, rp_hash):
        mapping = getattr(self.ctap, "creds_by_hash", {}) or {}
        return list(mapping.get(rp_hash, []))

    def delete_cred(self, desc):
        self.ctap.calls.append(("delete_cred", desc))
        if getattr(self.ctap, "delete_error", None) is not None:
            raise self.ctap.delete_error


class FakeConfig:
    def __init__(self, ctap, protocol, token):
        self.ctap = ctap
        self.protocol = protocol
        self.token = token

    def toggle_always_uv(self):
        self.ctap.calls.append(("toggle_always_uv",))
        if getattr(self.ctap, "config_error", None) is not None:
            raise self.ctap.config_error

    def set_min_pin_length(self, **kwargs):
        self.ctap.calls.append(("set_min_pin_length", kwargs))
        if getattr(self.ctap, "config_error", None) is not None:
            raise self.ctap.config_error


class FakeDescriptorClass:
    def __init__(self, descriptor, data=None):
        self.descriptor = descriptor
        self.data = data

    @classmethod
    def from_dict(cls, data):
        return cls("public-key", dict(data))


def make_fake_fido2():
    return SimpleNamespace(
        CtapError=FakeCtapError,
        Ctap2=lambda dev: dev.ctap,
        Config=FakeConfig,
        CredentialManagement=FakeCredentialManagement,
        ClientPin=FakeClientPin,
        ConnectionFailure=FakeConnectionFailure,
        CtapHidDevice=SimpleNamespace(list_devices=lambda: []),
        PublicKeyCredentialDescriptor=FakeDescriptorClass,
    )


def make_fake_ctap(**overrides):
    ctap = SimpleNamespace(info=make_info())
    ctap.calls = []
    ctap.reset_calls = 0

    def reset():
        ctap.reset_calls += 1
        ctap.calls.append(("reset",))
        if getattr(ctap, "reset_error", None) is not None:
            raise ctap.reset_error

    ctap.reset = reset
    for key, value in overrides.items():
        setattr(ctap, key, value)
    return ctap


def make_fake_device(ctap, **kwargs):
    dev = FakeDevice(**kwargs)
    dev.ctap = ctap
    return dev


# ---------------------------------------------------------------------------
# 导入安全 / 数据结构
# ---------------------------------------------------------------------------
class ImportSafetyTests(unittest.TestCase):
    def test_top_level_has_no_forbidden_imports(self):
        import ast

        source = (ROOT / "src" / "picokey_tools" / "tui_backend.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        forbidden = ("fido2", "curses", "smartcard")
        for node in tree.body:
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                for mod in forbidden:
                    self.assertFalse(
                        name == mod or name.startswith(mod + "."),
                        f"模块顶层不得导入 {mod}: {name}",
                    )
        # 整个文件也不应直接 import 这些模块（fido2 通过 importlib 延迟加载，
        # smartcard 只在子进程探针字符串里）。
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                for mod in ("fido2", "curses"):
                    self.assertFalse(
                        name == mod or name.startswith(mod + "."),
                        f"不得直接导入 {mod}: {name}",
                    )

    def test_fresh_import_does_not_load_fido2_curses_smartcard(self):
        code = (
            "import sys; from picokey_tools import tui_backend; "
            "bad=[m for m in ('fido2','curses','smartcard') if m in sys.modules]; "
            "assert not bad, bad; print('ok')"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            timeout=10,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"ok", proc.stdout)

    def test_dataclasses_defaults_and_alias(self):
        self.assertFalse(DeviceStatus().ok)
        self.assertEqual(DeviceStatus().versions, ())
        info = DeviceInfo()
        self.assertEqual(info.options, {})
        self.assertFalse(PcscStatus().has_pyscard)
        self.assertEqual(PinAuditStatus().backend, "unknown")
        self.assertIs(ScriptAvailability, ScriptStatus)
        field = FieldSpec(name="pin", label="PIN", kind="secret")
        self.assertEqual(field.kind, "secret")
        self.assertFalse(field.show_default)


# ---------------------------------------------------------------------------
# 脱敏 / 清理
# ---------------------------------------------------------------------------
class RedactTests(unittest.TestCase):
    def test_explicit_secrets_and_patterns(self):
        pin = "482913"
        code = "oath-secret-code"
        uri_secret = "JBSWY3DPEHPK3PXP"
        text = (
            f"PIN: {pin} failed; access code={code}; "
            f"PICOKEY_OATH_CODE={code}; --access-code {code}; "
            f"otpauth://totp/Site:me?secret={uri_secret}&issuer=Site"
        )
        out = redact_text(text, secrets=[pin, code, uri_secret])
        for secret in (pin, code, uri_secret):
            self.assertNotIn(secret, out)
        self.assertIn("PIN: ***", out)
        self.assertIn("issuer=Site", out)
        self.assertIn("otpauth://totp/Site:me?secret=***", out)

    def test_pattern_only_without_explicit_secrets(self):
        out = redact_text("FOUND PIN: 999999\nsecret=abc123\nok line")
        self.assertNotIn("999999", out)
        self.assertNotIn("abc123", out)
        self.assertIn("ok line", out)

    def test_command_summary_redacts(self):
        summary = command_summary(["picokey", "--access-code", "topsecret", "info"], ["topsecret"])
        self.assertNotIn("topsecret", summary)
        self.assertIn("--access-code", summary)

    def test_redact_preserves_safe_stdin_flag_names(self):
        # --access-code-stdin / --new-code-stdin / --pin-env 类标志名本身不能被误伤。
        text = (
            "picokey-oath --access-code-stdin --new-code-stdin add --secret-stdin "
            "--uri-stdin --reader Pico"
        )
        out = redact_text(text)
        self.assertEqual(out, text)
        self.assertIn("--access-code-stdin", out)
        self.assertNotIn("--access-code***", out)
        self.assertNotIn("--access-code-stdin***", out)
        self.assertEqual(
            command_summary(["picokey-oath", "--access-code-stdin", "info"]),
            "picokey-oath --access-code-stdin info",
        )
        # 旧式直接带值的参数仍然要脱敏。
        legacy = redact_text("picokey-oath --access-code OLDCODE --new-code NEWCODE info")
        self.assertNotIn("OLDCODE", legacy)
        self.assertNotIn("NEWCODE", legacy)
        self.assertIn("--access-code ***", legacy)
        self.assertIn("--new-code ***", legacy)
        # --access-code-stdin 后面即使跟了内容也不应把标志名改坏
        mixed = redact_text("--access-code-stdin --access-code SECRET")
        self.assertIn("--access-code-stdin", mixed)
        self.assertNotIn("SECRET", mixed)

    def test_clean_text_strips_ansi_and_truncates(self):
        out = tui_backend.clean_text("\x1b[31mred\x1b[0m\x00 text", max_length=5)
        self.assertTrue(out.startswith("red t"))
        self.assertIn("已截断", out)


# ---------------------------------------------------------------------------
# OATH 命令构建
# ---------------------------------------------------------------------------
class OathCommandTests(unittest.TestCase):
    def test_info_and_list(self):
        ac = "ACCESS-CODE-123"
        argv = oath_info_argv("/opt/picokey-oath", reader="Pico", access_code=ac)
        self.assertEqual(
            argv,
            [
                "/opt/picokey-oath",
                "--reader",
                "Pico",
                "--access-code-stdin",
                "info",
            ],
        )
        self.assertNotIn(ac, argv)
        self.assertEqual(oath_info_stdin(ac), ac + "\n")
        self.assertIsNone(oath_info_stdin(None))
        self.assertNotIn("--access-code-stdin", oath_info_argv())

        argv2 = oath_list_argv("/x", access_code=ac, json_output=True)
        self.assertEqual(argv2, ["/x", "--access-code-stdin", "list", "--json"])
        self.assertNotIn(ac, argv2)
        self.assertEqual(oath_list_stdin(ac), ac + "\n")
        self.assertEqual(
            oath_list_argv("/x", json_output=False),
            ["/x", "list"],
        )

    def test_code_and_stdin(self):
        ac = "ac-value"
        argv = oath_code_argv(
            "/x", name="GitHub:me", reader="R", access_code=ac, period=30, at=123.5
        )
        self.assertEqual(
            argv,
            [
                "/x",
                "--reader",
                "R",
                "--access-code-stdin",
                "code",
                "GitHub:me",
                "--period",
                "30",
                "--at",
                "123.5",
            ],
        )
        self.assertNotIn(ac, argv)
        self.assertEqual(oath_code_stdin(ac), ac + "\n")
        self.assertEqual(oath_code_stdin(""), "\n")

    def test_add_secret_stdin_and_uri_stdin(self):
        ac = "access-XYZ"
        secret = "JBSWY3DPEHPK3PXP"
        argv = oath_add_argv(
            "/x",
            name="GitHub:me",
            reader="R",
            access_code=ac,
            issuer="GitHub",
            otp_type="hotp",
            algo="SHA256",
            digits=8,
            counter=5,
            touch=True,
            hex_secret=True,
        )
        self.assertEqual(
            argv,
            [
                "/x",
                "--reader",
                "R",
                "--access-code-stdin",
                "add",
                "GitHub:me",
                "--secret-stdin",
                "--issuer",
                "GitHub",
                "--type",
                "hotp",
                "--algo",
                "SHA256",
                "--digits",
                "8",
                "--counter",
                "5",
                "--touch",
                "--hex",
            ],
        )
        self.assertNotIn(ac, argv)
        self.assertNotIn(secret, argv)
        self.assertEqual(oath_add_stdin(ac, secret=secret), f"{ac}\n{secret}\n")
        # 无 access code 时仍启用 --secret-stdin 且 stdin 只有 secret 行。
        argv_no_ac = oath_add_argv("/x", name="Site", use_uri=False)
        self.assertNotIn("--access-code-stdin", argv_no_ac)
        self.assertIn("--secret-stdin", argv_no_ac)
        self.assertEqual(oath_add_stdin(None, secret=secret), secret + "\n")

        uri = "otpauth://totp/Site:me?secret=ABC123&issuer=Site"
        uri_argv = oath_add_argv("/x", access_code=ac, use_uri=True, issuer="Site")
        self.assertIn("--uri-stdin", uri_argv)
        self.assertEqual(uri_argv[0:4], ["/x", "--access-code-stdin", "add", "--uri-stdin"])
        self.assertNotIn(uri, uri_argv)
        self.assertNotIn("Site:me", uri_argv)
        self.assertEqual(uri_argv[4:], ["--issuer", "Site"])
        self.assertEqual(oath_add_stdin(ac, uri=uri), f"{ac}\n{uri}\n")
        # URI 模式不带 issuer 时不应出现任何位置参数
        plain_uri_argv = oath_add_argv("/x", use_uri=True)
        self.assertEqual(plain_uri_argv, ["/x", "add", "--uri-stdin"])
        with self.assertRaises(ValueError):
            oath_add_stdin(ac, secret=secret, uri=uri)
        # secret/uri 均为 None：必须明确报错，不能返回 None 导致脚本读终端阻塞。
        with self.assertRaises(BackendError):
            oath_add_stdin(ac)
        with self.assertRaises(BackendError):
            oath_add_stdin(None)
        # 空字符串交由脚本校验，但 stdin 数据仍明确提供（不会阻塞读终端）。
        self.assertEqual(oath_add_stdin(ac, secret=""), f"{ac}\n\n")
        self.assertEqual(oath_add_stdin(None, secret=""), "\n")
        self.assertEqual(oath_add_stdin(ac, uri=""), f"{ac}\n\n")
        with self.assertRaises(ValueError):
            oath_add_argv("/x", use_uri=False)
        with self.assertRaises(ValueError):
            oath_add_argv("/x", name="n", digits=7)

    def test_delete_rename_reset(self):
        ac = "ac"
        argv = oath_delete_argv("/x", "GitHub:me", access_code=ac, reader="R")
        self.assertEqual(
            argv, ["/x", "--reader", "R", "--access-code-stdin", "delete", "GitHub:me"]
        )
        self.assertNotIn(ac, argv)
        self.assertEqual(oath_delete_stdin(ac), ac + "\n")
        self.assertIn("-y", oath_delete_argv("/x", "n", yes=True))
        self.assertNotIn("-y", oath_delete_argv("/x", "n"))

        rargv = oath_rename_argv("/x", "old", "new", access_code=ac)
        self.assertEqual(rargv, ["/x", "--access-code-stdin", "rename", "old", "new"])
        self.assertEqual(oath_rename_stdin(ac), ac + "\n")
        with self.assertRaises(ValueError):
            oath_rename_argv("/x", "old", "")

        reset = oath_reset_argv("/x", reader="R")
        self.assertEqual(reset, ["/x", "--reader", "R", "reset"])
        self.assertNotIn("--access-code-stdin", reset)
        self.assertIsNone(oath_reset_stdin())
        self.assertIn("-y", oath_reset_argv("/x", yes=True))

    def test_set_code_and_clear_code(self):
        old = "old-code"
        new = "new-code-XYZ"
        argv = oath_set_code_argv("/x", reader="R", algo="SHA256")
        self.assertEqual(
            argv,
            [
                "/x",
                "--reader",
                "R",
                "--access-code-stdin",
                "set-code",
                "--new-code-stdin",
                "--algo",
                "SHA256",
            ],
        )
        self.assertNotIn(old, argv)
        self.assertNotIn(new, argv)
        self.assertNotIn("--new-code", argv)
        self.assertNotIn("--access-code", argv)
        self.assertEqual(oath_set_code_stdin(old, new), f"{old}\n{new}\n")
        self.assertEqual(oath_set_code_stdin(None, new), f"\n{new}\n")
        with self.assertRaises(ValueError):
            oath_set_code_stdin(old, "")

        cargv = oath_clear_code_argv("/x", access_code=old)
        self.assertEqual(cargv, ["/x", "--access-code-stdin", "clear-code"])
        self.assertNotIn(old, cargv)
        self.assertEqual(oath_clear_code_stdin(old), old + "\n")
        self.assertIsNone(oath_clear_code_stdin(None))

    def test_access_code_none_semantics(self):
        # access_code=None 表示调用方没有提供 access code：不启用
        # --access-code-stdin，相关 stdin helper 返回 None（不消费第一行）。
        # 需要显式提供 access code 的屏幕代码应传入字符串（包括空串 ""）。
        for argv in (
            oath_info_argv("/x"),
            oath_list_argv("/x"),
            oath_code_argv("/x", name="n"),
            oath_add_argv("/x", name="n"),
            oath_add_argv("/x", use_uri=True),
            oath_delete_argv("/x", "n"),
            oath_rename_argv("/x", "old", "new"),
            oath_clear_code_argv("/x"),
        ):
            self.assertNotIn("--access-code-stdin", argv)
            self.assertFalse(any(a.startswith("--access-code") for a in argv))
        self.assertIsNone(oath_info_stdin())
        self.assertIsNone(oath_list_stdin())
        self.assertIsNone(oath_code_stdin())
        self.assertIsNone(oath_delete_stdin())
        self.assertIsNone(oath_rename_stdin())
        self.assertIsNone(oath_clear_code_stdin())
        # 显式空字符串是“有提供 access code（空）”：启用标志并输出空行。
        info_argv = oath_info_argv("/x", access_code="")
        self.assertIn("--access-code-stdin", info_argv)
        self.assertEqual(oath_info_stdin(""), "\n")
        self.assertEqual(oath_add_stdin("", secret="SECRET"), "\nSECRET\n")
        # set-code 按 T0 契约始终同时启用旧 code 行与新 code stdin。
        self.assertIn("--access-code-stdin", oath_set_code_argv("/x"))
        self.assertIn("--new-code-stdin", oath_set_code_argv("/x"))


# ---------------------------------------------------------------------------
# PHY / BOOTSEL / 离线命令构建
# ---------------------------------------------------------------------------
FORBIDDEN_OFFLINE_TOKENS = (
    "--pin-env",
    "--source-pin-env",
    "--target-pin-env",
    "--oath-code-env",
    "-y",
    "--yes",
    "--access-code",
    "--new-code",
)


class PhyCommandTests(unittest.TestCase):
    def test_read_set_preset_bootsel(self):
        self.assertEqual(phy_read_argv("/phy", reader="R"), ["/phy", "--reader", "R", "read"])
        argv = phy_set_argv(
            "/phy",
            reader="R",
            led_driver="ws2812",
            led_gpio=16,
            led_order="GRB",
            brightness=15,
            button_timeout=30,
            no_reboot=True,
            dry_run=True,
        )
        self.assertEqual(
            argv,
            [
                "/phy",
                "--reader",
                "R",
                "set",
                "--led-driver",
                "ws2812",
                "--led-gpio",
                "16",
                "--led-order",
                "GRB",
                "--brightness",
                "15",
                "--button-timeout",
                "30",
                "--no-reboot",
                "--dry-run",
            ],
        )
        # 空字段不传参
        self.assertEqual(phy_set_argv("/phy"), ["/phy", "set"])
        self.assertEqual(
            phy_preset_argv("/phy", "zero", no_reboot=True),
            ["/phy", "preset", "zero", "--no-reboot"],
        )
        self.assertEqual(
            phy_preset_zero_argv("/phy", dry_run=True),
            ["/phy", "preset", "zero", "--dry-run"],
        )
        self.assertEqual(phy_bootsel_argv("/phy"), ["/phy", "bootsel"])
        for bad in ({"led_gpio": 30}, {"brightness": 16}, {"button_timeout": 256},
                    {"led_driver": "bad"}, {"led_order": "BAD"}):
            with self.assertRaises(ValueError):
                phy_set_argv("/phy", **bad)
        with self.assertRaises(ValueError):
            phy_preset_argv("/phy", "other")

    def test_no_forbidden_tokens(self):
        argvs = [
            phy_read_argv("/phy"),
            phy_set_argv("/phy", brightness=3),
            phy_preset_argv("/phy"),
            phy_bootsel_argv("/phy"),
            backup_argv("/backup", "/tmp/out.uf2"),
            restore_argv("/restore", "/tmp/in.uf2"),
            firmware_argv("/fw.sh", "/tmp/fw.uf2"),
            extract_argv("/tmp/backup.bin", structure_only=True),
            extract_argv("/tmp/backup.bin", output="/tmp/out.json", json_output=True),
            import_argv(
                from_backup="/tmp/old.bin",
                target_backup="/tmp/new.bin",
                output="/tmp/patched.bin",
            ),
            pin_audit_argv("/audit", "/tmp/backup.bin", threads=4),
        ]
        for argv in argvs:
            for token in FORBIDDEN_OFFLINE_TOKENS:
                self.assertNotIn(token, argv, f"{token} in {argv}")
            for arg in argv:
                self.assertNotIn("pin-env", arg)
                self.assertNotIn("oath-code-env", arg)

    def test_bootsel_and_offline_builders(self):
        self.assertEqual(
            backup_argv("/bk", "/tmp/backup.uf2", stay_bootsel=True),
            ["/bk", "--stay-bootsel", "/tmp/backup.uf2"],
        )
        self.assertEqual(backup_argv("/bk"), ["/bk"])
        self.assertEqual(restore_argv("/rs", "/tmp/a.uf2"), ["/rs", "/tmp/a.uf2"])
        with self.assertRaises(ValueError):
            restore_argv("/rs", "")
        self.assertEqual(
            firmware_argv("/fw.sh", "/tmp/fw.uf2", "/media/u/RPI-RP2"),
            ["/fw.sh", "/tmp/fw.uf2", "/media/u/RPI-RP2"],
        )

        ex = extract_argv(
            "/tmp/backup.bin", structure_only=True, output="/tmp/out.txt", json_output=True
        )
        self.assertEqual(ex[:4], [sys.executable, "-m", "picokey_tools.flash_extract", "/tmp/backup.bin"])
        self.assertEqual(ex[4:], ["--json", "-o", "/tmp/out.txt", "--structure-only"])
        with self.assertRaises(ValueError):
            extract_argv("")

        im = import_argv(
            from_json="/tmp/creds.json",
            target_backup="/tmp/new.bin",
            output="/tmp/patched.bin",
            uf2="/tmp/patched.uf2",
            only="resident",
            dry_run=True,
            python="/usr/bin/python3",
        )
        self.assertEqual(
            im,
            [
                "/usr/bin/python3",
                "-m",
                "picokey_tools.credential_import",
                "--from-json",
                "/tmp/creds.json",
                "--target-backup",
                "/tmp/new.bin",
                "-o",
                "/tmp/patched.bin",
                "--uf2",
                "/tmp/patched.uf2",
                "--only",
                "resident",
                "--dry-run",
            ],
        )
        for kwargs in (
            dict(from_backup="a", from_json="b", target_backup="t", output="o"),
            dict(target_backup="t", output="o"),
            dict(from_backup="a", target_backup="t", output="o", only="bad"),
            dict(from_backup="a", output="o"),
        ):
            with self.assertRaises(ValueError):
                import_argv(**kwargs)

        pa = pin_audit_argv(
            "/audit", "/tmp/backup.bin", threads=8, start=100, end=200, quiet=True
        )
        self.assertEqual(
            pa,
            [
                "/audit",
                "--threads",
                "8",
                "--start",
                "100",
                "--end",
                "200",
                "--quiet",
                "/tmp/backup.bin",
            ],
        )
        for kwargs in (
            {"threads": 0},
            {"threads": 257},
            {"start": -1},
            {"end": -2},
            {"start": 10, "end": 5},
        ):
            with self.assertRaises(ValueError):
                pin_audit_argv("/audit", "/tmp/b.bin", **kwargs)


# ---------------------------------------------------------------------------
# 输出解析
# ---------------------------------------------------------------------------
class ParserTests(unittest.TestCase):
    def test_parse_oath_info(self):
        text = (
            "使用读卡器: Pico Key\n"
            "OATH 应用版本: 5.7\n"
            "设备名: Pico OATH\n"
            "Access code 保护: 是\n"
            "OATH 账户数量: 4\n"
        )
        parsed = parse_oath_info(text)
        self.assertEqual(parsed["version"], "5.7")
        self.assertEqual(parsed["card_name"], "Pico OATH")
        self.assertEqual(parsed["device_name"], "Pico OATH")
        self.assertIs(parsed["access_code_protected"], True)
        self.assertIs(parsed["has_access_code"], True)
        self.assertEqual(parsed["account_count"], 4)

        parsed2 = parse_oath_info("OATH 应用版本: 5.7\n设备名：X\nAccess code 保护：否\nOATH 账户数量: abc\n")
        self.assertEqual(parsed2["device_name"], "X")
        self.assertIs(parsed2["access_code_protected"], False)
        self.assertIsNone(parsed2["account_count"])

        malformed = parse_oath_info("garbage\n\n")
        self.assertIsNone(malformed["version"])
        self.assertEqual(malformed["card_name"], "")
        self.assertIsNone(malformed["access_code_protected"])
        self.assertIsNone(malformed["account_count"])
        self.assertEqual(malformed["raw"], "garbage\n\n")
        self.assertIsNone(parse_oath_info(None)["version"])

    def test_parse_oath_list_json(self):
        text = json.dumps(
            [
                {"name": "GitHub:me", "type": "totp", "algo": "SHA1"},
                {"name": "Bank", "type": "hotp", "algo": "SHA256"},
            ]
        )
        items = parse_oath_list_json(text)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["name"], "GitHub:me")
        self.assertEqual(items[0]["type"], "TOTP")
        self.assertEqual(items[1]["algo"], "SHA256")
        self.assertEqual(parse_oath_list_json("[]"), [])
        for bad in ("not json", "{}", "[1]", '[{"type":"totp"}]', "null"):
            with self.assertRaises(BackendError):
                parse_oath_list_json(bad)

        # 非字符串 type/algo：None 规整为空串，其他类型报格式无效，绝不出现 "None"/"NONE"。
        normalized = parse_oath_list_json(
            json.dumps(
                [
                    {"name": "A", "type": None, "algo": None},
                    {"name": "B", "type": "totp", "algo": None},
                    {"name": "C", "type": None, "algo": "SHA256"},
                ]
            )
        )
        self.assertEqual(normalized[0]["type"], "")
        self.assertEqual(normalized[0]["algo"], "")
        self.assertEqual(normalized[1]["type"], "TOTP")
        self.assertEqual(normalized[1]["algo"], "")
        self.assertEqual(normalized[2]["type"], "")
        self.assertEqual(normalized[2]["algo"], "SHA256")
        dumped = json.dumps(normalized)
        self.assertNotIn("None", dumped)
        self.assertNotIn("NONE", dumped)
        for bad in (
            json.dumps([{"name": "A", "type": 123, "algo": "SHA1"}]),
            json.dumps([{"name": "A", "type": "totp", "algo": 123}]),
            json.dumps([{"name": "A", "type": ["totp"], "algo": "SHA1"}]),
        ):
            with self.assertRaises(BackendError):
                parse_oath_list_json(bad)
        # 非字符串整体输入也不抛未捕获异常
        with self.assertRaises(BackendError):
            parse_oath_list_json(None)

    def test_parse_oath_code_lines(self):
        text = (
            "GitHub:me: 123456  [TOTP]  (剩余 17s)\n"
            "Bank: 654321  [HOTP]\n"
            "Other:acct: 000000  [TOTP]  (剩余 5s)\n"
            "没有找到 OATH/TOTP 账户。\n"
            "malformed line\n"
        )
        rows = parse_oath_code_lines(text)
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            (rows[0]["name"], rows[0]["code"], rows[0]["type"], rows[0]["remaining"]),
            ("GitHub:me", "123456", "TOTP", 17),
        )
        self.assertEqual((rows[1]["name"], rows[1]["code"]), ("Bank", "654321"))
        self.assertEqual(rows[1]["type"], "HOTP")
        self.assertIsNone(rows[1]["remaining"])
        self.assertEqual(rows[2]["name"], "Other:acct")
        self.assertEqual(rows[2]["remaining"], 5)
        self.assertEqual(parse_oath_code_lines(""), [])
        self.assertEqual(parse_oath_code_lines(None), [])

    def test_parse_phy_read(self):
        text = (
            "EF_PHY 原始数据 (23 字节): 0004000000010410\n"
            "  [VIDPID] len=4 hex=12090001\n"
            "    VID:PID = 1209:0001\n"
            "  [LED_GPIO] len=1 hex=10\n"
            "    LED GPIO = 16\n"
            "  [LED_BTNESS] len=1 hex=0f\n"
            "    LED brightness = 15\n"
            "  [OPTS] len=2 hex=0000\n"
            "    opts = 0x0000 (none)\n"
            "  [UP_BTN] len=1 hex=1e\n"
            "    user presence button timeout = 30s\n"
            "  [LED_DRIVER] len=2 hex=0302\n"
            "    LED driver = ws2812, order = GRB\n"
            "  [ENABLED_USB_ITF] len=1 hex=07\n"
            "    enabled USB interfaces = 0x07 (CCID, HID)\n"
            "  [USB_PRODUCT] len=8 hex=5069636f204649444f\n"
            "    USB product = Pico FIDO\n"
        )
        parsed = parse_phy_read(text)
        self.assertEqual(parsed["raw_length"], 23)
        self.assertEqual(parsed["raw_hex"], "0004000000010410")
        self.assertEqual(parsed["vid_pid"], "1209:0001")
        self.assertEqual(parsed["led_gpio"], 16)
        self.assertEqual(parsed["brightness"], 15)
        self.assertEqual(parsed["button_timeout"], 30)
        self.assertFalse(parsed["button_timeout_disabled"])
        self.assertEqual(parsed["led_driver"], "ws2812")
        self.assertEqual(parsed["led_order"], "GRB")
        self.assertEqual(parsed["opts_hex"], "0x0000")
        self.assertEqual(parsed["opts_names"], ["none"])
        self.assertEqual(parsed["enabled_usb_interfaces"], "0x07")
        self.assertEqual(parsed["enabled_usb_interface_names"], ["CCID", "HID"])
        self.assertEqual(parsed["usb_product"], "Pico FIDO")
        self.assertIn("LED_DRIVER", parsed["items"])

        disabled = parse_phy_read("user presence button timeout = 0s (disabled)")
        self.assertEqual(disabled["button_timeout"], 0)
        self.assertTrue(disabled["button_timeout_disabled"])
        malformed = parse_phy_read("完全不是 EF_PHY 输出")
        self.assertIsNone(malformed["raw_length"])
        self.assertEqual(malformed["raw"], "完全不是 EF_PHY 输出")

    def test_parse_pin_audit_version(self):
        self.assertEqual(
            parse_pin_audit_version("picokey-pin-audit 0.1.0\nsha256: sha-ni\n"),
            {"version": "0.1.0", "backend": "sha-ni"},
        )
        self.assertEqual(
            parse_pin_audit_version("picokey-pin-audit 0.1.0\nsha256: scalar"),
            {"version": "0.1.0", "backend": "scalar"},
        )
        malformed = parse_pin_audit_version("unknown")
        self.assertIsNone(malformed["version"])
        self.assertEqual(malformed["backend"], "unknown")


# ---------------------------------------------------------------------------
# run_command
# ---------------------------------------------------------------------------
class RunCommandTests(unittest.TestCase):
    def test_fake_runner_records_and_sanitizes_env(self):
        runner = FakeRunner([CommandResult(returncode=0, stdout="out", stderr="")])
        backend = Backend(
            runner=runner,
            env={"PICOKEY_OATH_CODE": "leak", "PATH": "/bin", "BASE": "1"},
        )
        res = backend.run_command(
            ["/x/script", "--flag", "val"],
            stdin_data="line1\n",
            timeout=2.5,
            capture=True,
            env_extra={"EXTRA": "2"},
        )
        self.assertTrue(res.ok)
        call = runner.calls[0]
        self.assertEqual(call["argv"], ["/x/script", "--flag", "val"])
        self.assertEqual(call["stdin_data"], "line1\n")
        self.assertEqual(call["timeout"], 2.5)
        self.assertTrue(call["capture"])
        self.assertNotIn("PICOKEY_OATH_CODE", call["env"])
        self.assertEqual(call["env"]["EXTRA"], "2")
        self.assertEqual(call["env"]["BASE"], "1")

    def test_default_runner_uses_shell_false_and_handles_bytes(self):
        recorded = {}

        def fake_run(argv, **kwargs):
            recorded["argv"] = argv
            recorded.update(kwargs)
            return completed(
                returncode=1,
                stdout=b"hello \xff world\n",
                stderr=b"\x1b[31merr line\x1b[0m\n",
            )

        backend = Backend(env={"PICOKEY_OATH_CODE": "leak", "PATH": "/bin"})
        with mock.patch.object(tui_backend.subprocess, "run", side_effect=fake_run):
            res = backend.run_command(["cmd", "arg"], stdin_data="输入\n", timeout=3)
        self.assertEqual(recorded["argv"], ["cmd", "arg"])
        self.assertIs(recorded["shell"], False)
        self.assertEqual(recorded["input"], "输入\n".encode("utf-8"))
        self.assertEqual(recorded["timeout"], 3)
        self.assertNotIn("PICOKEY_OATH_CODE", recorded["env"])
        self.assertEqual(res.returncode, 1)
        self.assertIn("hello", res.stdout)
        self.assertIn("err line", res.stderr)
        self.assertIn("命令退出码 1", res.error)
        self.assertIn("err line", res.error)

        # capture=False 时 stdout/stderr 为 None（继承终端）
        with mock.patch.object(tui_backend.subprocess, "run", side_effect=fake_run):
            backend.run_command(["cmd"], capture=False)
        self.assertIsNone(recorded["stdout"])
        self.assertIsNone(recorded["stderr"])

    def test_default_runner_error_cases(self):
        backend = Backend()
        with mock.patch.object(
            tui_backend.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["cmd"], 1),
        ):
            res = backend.run_command(["cmd"], timeout=1)
        self.assertEqual(res.returncode, 124)
        self.assertIn("超时", res.error)

        with mock.patch.object(
            tui_backend.subprocess, "run", side_effect=FileNotFoundError("missing")
        ):
            res = backend.run_command(["/no/such/script"])
        self.assertEqual(res.returncode, 127)
        self.assertIn("找不到", res.error)

        with mock.patch.object(
            tui_backend.subprocess, "run", side_effect=PermissionError("denied")
        ):
            res = backend.run_command(["/no/perm"])
        self.assertEqual(res.returncode, 126)
        self.assertIn("没有执行权限", res.error)

        with mock.patch.object(
            tui_backend.subprocess, "run", side_effect=OSError("boom")
        ):
            res = backend.run_command(["/x"])
        self.assertEqual(res.returncode, -1)
        self.assertIn("无法执行命令", res.error)

        with mock.patch.object(
            tui_backend.subprocess,
            "run",
            side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"),
        ):
            res = backend.run_command(["/x"])
        self.assertIn("解码", res.error)

    def test_runner_exceptions_and_nonzero(self):
        backend = Backend(runner=FakeRunner([subprocess.TimeoutExpired(["x"], 2)]))
        res = backend.run_command(["x"], timeout=2)
        self.assertEqual(res.returncode, 124)
        self.assertIn("超时", res.error)

        for exc, expect in (
            (FileNotFoundError("x"), "找不到"),
            (PermissionError("x"), "没有执行权限"),
            (OSError("x"), "无法执行命令"),
            (RuntimeError("x"), "命令执行失败"),
        ):
            backend = Backend(runner=FakeRunner([exc]))
            res = backend.run_command(["x"])
            self.assertIsNotNone(res.error)
            self.assertIn(expect, res.error)

        backend = Backend(runner=FakeRunner([CommandResult(returncode=2, stdout="", stderr="错误: 失败\n")]))
        res = backend.run_command(["x"])
        self.assertEqual(res.returncode, 2)
        self.assertIn("命令退出码 2", res.error)
        self.assertIn("失败", res.error)

        backend = Backend(runner=FakeRunner([completed(returncode=0, stdout=b"ok \xff", stderr=b"")]))
        res = backend.run_command(["x"])
        self.assertTrue(res.ok)
        self.assertIn("ok", res.stdout)

    def test_invalid_argv(self):
        backend = Backend(runner=FakeRunner([]))
        for bad, keyword in (
            ("not-a-list", "argv"),
            (b"not-a-list", "argv"),
            (None, "argv"),
            (123, "argv"),
            (3.14, "argv"),
            (object(), "argv"),
            ({"cmd": "x"}, "argv"),
        ):
            res = backend.run_command(bad)  # type: ignore[arg-type]
            self.assertIsInstance(res, CommandResult)
            self.assertNotEqual(res.returncode, 0)
            self.assertIsNotNone(res.error)
            self.assertIn(keyword, res.error.lower())
        for bad_item in (None, 123, ["nested"], {"a": 1}, 3.14):
            res = backend.run_command(["cmd", bad_item])  # type: ignore[list-item]
            self.assertIsInstance(res, CommandResult)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("argv", res.error)
            self.assertIn("非法", res.error)
        res = Backend().run_command([])
        self.assertIn("为空", res.error)
        # 合法列表/元组/Path 元素正常转换，不会把字符串拆成字符序列。
        res = backend.run_command(("cmd", Path("/tmp/x")))
        self.assertTrue(res.ok, res.error)
        self.assertEqual(backend._runner.calls[-1]["argv"], ["cmd", "/tmp/x"])
        backend.run_command([b"cmd", b"arg"])
        self.assertEqual(backend._runner.calls[-1]["argv"], ["cmd", "arg"])

    def test_chmod_000_permission_denied_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            denied = root / "denied"
            denied.mkdir()
            (denied / "picokey-oath").write_text("#!/bin/sh\n")
            empty_scripts = root / "repo" / "scripts"
            empty_scripts.mkdir(parents=True)
            mode = denied.stat().st_mode
            try:
                os.chmod(denied, 0)
                # 无权限目录作为 PICOKEY_TUI_SCRIPTS_DIR：不得抛未捕获异常。
                path, error = find_script(
                    "picokey-oath",
                    env={"PICOKEY_TUI_SCRIPTS_DIR": str(denied)},
                    which=lambda name: None,
                    repo_scripts_dir=empty_scripts,
                )
                self.assertIsNone(path)
                self.assertIn("未找到脚本 picokey-oath", error)

                backend = Backend(
                    env={"PICOKEY_TUI_SCRIPTS_DIR": str(denied)},
                    repo_scripts_dir=str(empty_scripts),
                    which=lambda name: None,
                    oath_script=str(denied / "picokey-oath"),
                    pin_audit_path=str(denied / "picokey-pin-audit"),
                )
                scripts = backend.probe_scripts()
                self.assertFalse(scripts["picokey-oath"].available)
                self.assertIn("无法检查", scripts["picokey-oath"].error)
                self.assertFalse(scripts["picokey-phy"].available)
                self.assertIn("未找到脚本", scripts["picokey-phy"].error)
                self.assertFalse(scripts["picokey-pin-audit"].available)
                self.assertTrue(scripts["flash-extract"].available)
                audit = backend.probe_pin_audit()
                self.assertFalse(audit.ok)
                self.assertTrue(audit.error)
                self.assertIn("picokey-oath", backend.find_script("picokey-oath")[1])
                with self.assertRaises(BackendError) as ctx:
                    backend.require_script("picokey-oath")
                self.assertIsNotNone(ctx.exception)
            finally:
                os.chmod(denied, mode)

    def test_path_isfile_permission_error_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_scripts = root / "repo" / "scripts"
            empty_scripts.mkdir(parents=True)
            out_dir = root / "repo" / "out"
            out_dir.mkdir()
            (out_dir / "picokey-pin-audit").write_text("#!/bin/sh\n")
            (root / "override").write_text("#!/bin/sh\n")
            with mock.patch.object(
                Path, "is_file", side_effect=PermissionError("Permission denied")
            ):
                path, error = find_script(
                    "picokey-oath",
                    env={"PICOKEY_TUI_SCRIPTS_DIR": str(root)},
                    which=lambda name: None,
                    repo_scripts_dir=empty_scripts,
                )
                self.assertIsNone(path)
                self.assertIn("无法访问", error)

                backend = Backend(
                    env={},
                    repo_scripts_dir=str(empty_scripts),
                    which=lambda name: None,
                    oath_script=str(root / "override"),
                    pin_audit_path=str(root / "override"),
                )
                self.assertIsNone(backend.find_script("picokey-oath")[0])
                self.assertIn("无法检查", backend.find_script("picokey-oath")[1])
                self.assertIsNone(backend.find_script("picokey-pin-audit")[0])
                self.assertIn("无法检查", backend.find_script("picokey-pin-audit")[
                    1
                ])
                scripts = backend.probe_scripts()
                self.assertFalse(scripts["picokey-oath"].available)
                self.assertFalse(scripts["picokey-pin-audit"].available)
                self.assertIsNotNone(scripts["picokey-pin-audit"].error)
                self.assertTrue(scripts["flash-extract"].available)
                audit = backend.probe_pin_audit()
                self.assertFalse(audit.ok)
                self.assertIsNotNone(audit.error)
                with self.assertRaises(BackendError):
                    backend.require_script("picokey-oath")

                # pin-audit 无 override 时仓库 out/ 候选抛 PermissionError 也被隔离。
                backend2 = Backend(
                    env={},
                    repo_scripts_dir=str(empty_scripts),
                    which=lambda name: None,
                )
                path, error = backend2.find_script("picokey-pin-audit")
                self.assertIsNone(path)
                self.assertIn("无法访问", error)
                self.assertFalse(backend2.probe_pin_audit().ok)


# ---------------------------------------------------------------------------
# 脚本定位与探测
# ---------------------------------------------------------------------------
class ScriptProbeTests(unittest.TestCase):
    def test_probe_scripts_search_order_and_missing_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_dir = root / "env-bin"
            repo_scripts = root / "repo" / "scripts"
            out_dir = root / "repo" / "out"
            env_dir.mkdir()
            repo_scripts.mkdir(parents=True)
            out_dir.mkdir()
            (env_dir / "picokey-oath").write_text("#!/bin/sh\n")
            (repo_scripts / "picokey-phy").write_text("#!/bin/sh\n")
            (out_dir / "picokey-pin-audit").write_text("#!/bin/sh\n")

            which_map = {
                "picokey-flash-backup": "/opt/bin/picokey-flash-backup",
                "picokey-oath": "/should/not/win",
            }
            backend = Backend(
                env={"PICOKEY_TUI_SCRIPTS_DIR": str(env_dir)},
                repo_scripts_dir=str(repo_scripts),
                which=lambda name: which_map.get(name),
            )
            scripts = backend.probe_scripts()
            self.assertTrue(scripts["picokey-oath"].available)
            self.assertEqual(scripts["picokey-oath"].path, str(env_dir / "picokey-oath"))
            self.assertTrue(scripts["picokey-phy"].available)
            self.assertEqual(scripts["picokey-phy"].path, str(repo_scripts / "picokey-phy"))
            self.assertTrue(scripts["picokey-flash-backup"].available)
            self.assertEqual(scripts["picokey-flash-backup"].path, "/opt/bin/picokey-flash-backup")
            self.assertFalse(scripts["picokey-flash-restore"].available)
            self.assertIsNone(scripts["picokey-flash-restore"].path)
            self.assertIn("未找到脚本", scripts["picokey-flash-restore"].error)
            self.assertFalse(scripts["flash-firmware.sh"].available)
            # pin-audit: PATH 无 -> 仓库 out/
            self.assertTrue(scripts["picokey-pin-audit"].available)
            self.assertEqual(
                scripts["picokey-pin-audit"].path, str(out_dir / "picokey-pin-audit")
            )
            # 内置离线工具始终可用
            self.assertTrue(scripts["flash-extract"].available)
            self.assertIn("picokey_tools.flash_extract", scripts["flash-extract"].path)
            self.assertTrue(scripts["credential-import"].available)
            self.assertIn("picokey_tools.credential_import", scripts["credential-import"].path)

    def test_which_fallback_and_direct_find_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_scripts = Path(tmp) / "scripts"
            empty_scripts.mkdir()
            path, err = find_script(
                "picokey-oath",
                env={},
                which=lambda name: "/usr/local/bin/picokey-oath",
                repo_scripts_dir=empty_scripts,
            )
            self.assertEqual(path, "/usr/local/bin/picokey-oath")
            self.assertIsNone(err)
            path, err = find_script(
                "picokey-oath",
                env={},
                which=lambda name: None,
                repo_scripts_dir=empty_scripts,
            )
            self.assertIsNone(path)
            self.assertIn("未找到脚本 picokey-oath", err)
            self.assertIn("PATH", err)

    def test_script_overrides_and_missing_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "custom-oath"
            p.write_text("#!/bin/sh\n")
            backend = Backend(oath_script=str(p), phy_script=str(Path(tmp) / "missing"))
            self.assertEqual(backend.probe_scripts()["picokey-oath"].path, str(p))
            missing = backend.probe_scripts()["picokey-phy"]
            self.assertFalse(missing.available)
            self.assertIn("指定的脚本不存在", missing.error)
            self.assertEqual(backend.require_script("picokey-oath"), str(p))
            with self.assertRaises(BackendError):
                backend.require_script("picokey-phy")

    def test_probe_pcsc_success_and_failures(self):
        python = "/usr/bin/python3"
        runner = FakeRunner(
            [completed(stdout="READER:Pico Key CCID 00 00\nCOUNT:1\n")]
        )
        backend = Backend(runner=runner, system_python=python, which=lambda n: None)
        status = backend.probe_pcsc()
        self.assertIsInstance(status, PcscStatus)
        self.assertTrue(status.ok)
        self.assertTrue(status.has_pyscard)
        self.assertEqual(status.readers, ("Pico Key CCID 00 00",))
        self.assertEqual(status.error, "")
        call = runner.calls[0]
        self.assertEqual(call["argv"][:2], [python, "-c"])
        self.assertIn("smartcard.System", call["argv"][2])
        self.assertLessEqual(call["timeout"], 5)

        # 无读卡器
        backend = Backend(runner=FakeRunner([completed(stdout="COUNT:0\n")]), which=lambda n: None)
        status = backend.probe_pcsc()
        self.assertFalse(status.ok)
        self.assertTrue(status.has_pyscard)
        self.assertIn("读卡器", status.error)

        # 缺 pyscard
        backend = Backend(
            runner=FakeRunner([completed(returncode=3, stderr="PSCARD_MISSING\n")]),
            which=lambda n: None,
        )
        status = backend.probe_pcsc()
        self.assertFalse(status.ok)
        self.assertFalse(status.has_pyscard)
        self.assertIn("python3-pyscard", status.error)

        # pcscd 错误
        backend = Backend(
            runner=FakeRunner([completed(returncode=4, stderr="PCSC_ERROR:Service not available\n")]),
            which=lambda n: None,
        )
        status = backend.probe_pcsc()
        self.assertFalse(status.ok)
        self.assertTrue(status.has_pyscard)
        self.assertIn("pcscd", status.error)
        self.assertIn("Service not available", status.error)

        # python3 缺失/超时/非零
        backend = Backend(runner=FakeRunner([FileNotFoundError("python3")]), which=lambda n: None)
        status = backend.probe_pcsc()
        self.assertFalse(status.ok)
        self.assertIn("python3", status.error)

        backend = Backend(
            runner=FakeRunner([subprocess.TimeoutExpired(["python3"], 3)]),
            which=lambda n: None,
        )
        status = backend.probe_pcsc()
        self.assertFalse(status.ok)
        self.assertIn("超时", status.error)

        backend = Backend(
            runner=FakeRunner([completed(returncode=1, stderr="boom\n")]),
            which=lambda n: None,
        )
        status = backend.probe_pcsc()
        self.assertFalse(status.ok)
        self.assertIn("boom", status.error)

    def test_probe_pin_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "picokey-pin-audit"
            binary.write_text("#!/bin/sh\n")

            runner = FakeRunner(
                [completed(stdout="picokey-pin-audit 0.1.0\nsha256: sha-ni\n")]
            )
            backend = Backend(pin_audit_path=str(binary), runner=runner)
            status = backend.probe_pin_audit()
            self.assertIsInstance(status, PinAuditStatus)
            self.assertTrue(status.ok)
            self.assertEqual(status.version, "0.1.0")
            self.assertEqual(status.backend, "sha-ni")
            self.assertEqual(status.error, "")
            self.assertEqual(runner.calls[0]["argv"], [str(binary), "--version"])

            backend = Backend(
                pin_audit_path=str(binary),
                runner=FakeRunner(
                    [completed(stdout="picokey-pin-audit 0.1.0\nsha256: scalar\n")]
                ),
            )
            status = backend.probe_pin_audit()
            self.assertTrue(status.ok)
            self.assertEqual(status.backend, "scalar")

            backend = Backend(
                pin_audit_path=str(binary),
                runner=FakeRunner([completed(stdout="garbage\n")]),
            )
            status = backend.probe_pin_audit()
            self.assertFalse(status.ok)
            self.assertIn("无法解析", status.error)

            backend = Backend(
                pin_audit_path=str(binary),
                runner=FakeRunner([completed(returncode=1, stderr="bad\n")]),
            )
            status = backend.probe_pin_audit()
            self.assertFalse(status.ok)
            self.assertIn("无法运行", status.error)

        # 缺失可执行文件
        with tempfile.TemporaryDirectory() as tmp:
            repo_scripts = Path(tmp) / "scripts"
            repo_scripts.mkdir()
            runner = FakeRunner([])
            backend = Backend(
                env={},
                repo_scripts_dir=str(repo_scripts),
                which=lambda name: None,
                runner=runner,
            )
            status = backend.probe_pin_audit()
            self.assertFalse(status.ok)
            self.assertIn("picokey-pin-audit", status.error)
            self.assertEqual(runner.calls, [])


# ---------------------------------------------------------------------------
# CTAP / fido2 适配
# ---------------------------------------------------------------------------
class CtapBackendTests(unittest.TestCase):
    def make_backend(self, ctap=None, devices=None, factory_exc=None, **kwargs):
        ctap = ctap or make_fake_ctap()
        dev = make_fake_device(ctap)
        if devices is None:
            devices = [dev]
        if factory_exc is not None:
            def factory():
                raise factory_exc
        else:
            if devices:
                first = devices[0]
                factory = lambda: (list(devices), first, getattr(first, "ctap", ctap))
            else:
                factory = lambda: ([], None, None)
        f2 = kwargs.pop("fido2", None) or make_fake_fido2()
        return Backend(device_factory=factory, fido2=f2, **kwargs), ctap

    def test_probe_device_success_and_multi_device(self):
        ctap = make_fake_ctap()
        dev1 = make_fake_device(
            ctap, product_name="Pico Key", path="/dev/hidraw0", vid=0x1209, pid=0x0001
        )
        dev2 = make_fake_device(
            ctap, product_name="Other", path="/dev/hidraw1", vid=0x1209, pid=0x0002
        )
        backend, _ = self.make_backend(ctap=ctap, devices=[dev1, dev2])
        status = backend.probe_device()
        self.assertIsInstance(status, DeviceStatus)
        self.assertTrue(status.ok, status.error)
        self.assertEqual(status.error, "")
        self.assertEqual(status.product, "Pico Key")
        self.assertEqual(status.path, "/dev/hidraw0")
        self.assertEqual(status.vid_pid, "1209:0001")
        self.assertEqual(status.firmware, "8.2.0 (raw=0x0802)")
        self.assertEqual(status.aaguid, "00112233-4455-6677-8899-aabbccddeeff")
        self.assertEqual(status.versions, ("FIDO_2_0", "FIDO_2_1"))
        self.assertEqual(status.extensions, ("credProtect", "hmac-secret"))
        self.assertEqual(status.options["clientPin"], True)
        self.assertTrue(status.pin_set)
        self.assertEqual(status.pin_retries, 3)
        self.assertEqual(status.power_cycle_state, 0)
        self.assertEqual(status.min_pin_length, 4)
        self.assertEqual(status.max_pin_length, 63)
        self.assertEqual(status.device_count, 2)
        self.assertEqual(status.algorithms, ({"alg": -7, "type": "public-key"},))

    def test_probe_device_no_device_and_factory_errors(self):
        backend, _ = self.make_backend(devices=[])
        status = backend.probe_device()
        self.assertFalse(status.ok)
        self.assertIn("未检测到 FIDO 设备", status.error)
        self.assertEqual(status.device_count, 0)

        backend, _ = self.make_backend(factory_exc=FakeConnectionFailure("gone"))
        status = backend.probe_device()
        self.assertFalse(status.ok)
        self.assertIn("通信失败", status.error)

        backend, _ = self.make_backend(factory_exc=RuntimeError("boom"))
        status = backend.probe_device()
        self.assertFalse(status.ok)
        self.assertIn("操作失败", status.error)

    def test_missing_fido2_reports_chinese_error_without_raising(self):
        blocked = {
            "fido2": None,
            "fido2.ctap": None,
            "fido2.hid": None,
            "fido2.ctap2": None,
            "fido2.ctap2.config": None,
            "fido2.ctap2.credman": None,
            "fido2.ctap2.pin": None,
            "fido2.webauthn": None,
        }
        with mock.patch.dict(sys.modules, blocked):
            backend = Backend(which=lambda n: None)
            status = backend.probe_device()
        self.assertFalse(status.ok)
        self.assertIn("fido2", status.error)
        with mock.patch.dict(sys.modules, blocked):
            with self.assertRaises(BackendError) as ctx:
                Backend().device_info()
        self.assertIn("fido2", str(ctx.exception))

    def test_lazy_import_via_fake_fido2_modules(self):
        ctap = make_fake_ctap()
        dev = make_fake_device(ctap, product_name="LazyPico", path="/dev/lazy", vid=1, pid=2)
        modules = {}

        def module(name, **attrs):
            mod = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(mod, key, value)
            modules[name] = mod
            return mod

        pkg = module("fido2")
        pkg.__path__ = []
        module("fido2.ctap", CtapError=FakeCtapError)
        module(
            "fido2.hid",
            ConnectionFailure=FakeConnectionFailure,
            CtapHidDevice=SimpleNamespace(list_devices=lambda: [dev]),
        )
        module("fido2.ctap2", Ctap2=lambda d: d.ctap)
        module("fido2.ctap2.config", Config=FakeConfig)
        module("fido2.ctap2.credman", CredentialManagement=FakeCredentialManagement)
        module("fido2.ctap2.pin", ClientPin=FakeClientPin)
        module("fido2.webauthn", PublicKeyCredentialDescriptor=FakeDescriptorClass)
        with mock.patch.dict(sys.modules, modules):
            backend = Backend()
            status = backend.probe_device()
            info = backend.device_info()
        self.assertTrue(status.ok, status.error)
        self.assertEqual(status.product, "LazyPico")
        self.assertEqual(status.path, "/dev/lazy")
        self.assertEqual(status.device_count, 1)
        self.assertEqual(info.product, "LazyPico")
        self.assertEqual(info.max_msg_size, 1024)
        self.assertEqual(info.force_pin_change, False)
        self.assertEqual(info.authenticator_config_commands, (1, 2))

    def test_device_info_and_pin_retries(self):
        ctap = make_fake_ctap()
        backend, _ = self.make_backend(ctap=ctap)
        info = backend.device_info()
        self.assertIsInstance(info, DeviceInfo)
        self.assertEqual(info.product, "Pico Key")
        self.assertEqual(info.pin_retries, 3)
        self.assertEqual(info.power_cycle_state, 0)
        self.assertEqual(backend.pin_retries(), (3, 0))

        ctap.retries_result = (1, None)
        self.assertEqual(backend.pin_retries(), (1, None))
        ctap.retries_error = FakeCtapError("PIN_BLOCKED")
        with self.assertRaises(BackendError) as ctx:
            backend.pin_retries()
        self.assertIn("锁定", str(ctx.exception))

    def test_set_pin_validation_and_success(self):
        ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
        backend, _ = self.make_backend(ctap=ctap)
        backend.set_pin("123456")
        self.assertIn(("set_pin", "123456"), ctap.calls)

        with self.assertRaises(BackendError) as ctx:
            backend.set_pin("123")
        self.assertIn("4-63", str(ctx.exception))
        with self.assertRaises(BackendError):
            backend.set_pin("")
        with self.assertRaises(BackendError):
            backend.set_pin(123456)  # type: ignore[arg-type]

        # 已设置 PIN 时拒绝
        ctap2 = make_fake_ctap()
        backend2, _ = self.make_backend(ctap=ctap2)
        with self.assertRaises(BackendError) as ctx:
            backend2.set_pin("123456")
        self.assertIn("已经设置", str(ctx.exception))

    def test_change_pin_validation_and_errors(self):
        ctap = make_fake_ctap()
        backend, _ = self.make_backend(ctap=ctap)
        backend.change_pin("123456", "654321")
        self.assertIn(("change_pin", "123456", "654321"), ctap.calls)
        with self.assertRaises(BackendError):
            backend.change_pin("123456", "123456")
        with self.assertRaises(BackendError) as ctx:
            backend.change_pin("123456", "12")
        self.assertIn("4-63", str(ctx.exception))

        pin_old = "old-pin-value"
        pin_new = "new-pin-value"
        ctap.client_pin_error = FakeCtapError("PIN_AUTH_INVALID", f"bad {pin_old} {pin_new}")
        with self.assertRaises(BackendError) as ctx:
            backend.change_pin(pin_old, pin_new)
        msg = str(ctx.exception)
        self.assertIn("PIN", msg)
        self.assertNotIn(pin_old, msg)
        self.assertNotIn(pin_new, msg)

        ctap3 = make_fake_ctap(info=make_info(options={"clientPin": False}))
        backend3, _ = self.make_backend(ctap=ctap3)
        with self.assertRaises(BackendError) as ctx:
            backend3.change_pin("123456", "654321")
        self.assertIn("还没有设置 PIN", str(ctx.exception))

    def test_ctap_error_mapping_and_no_pin_leak(self):
        pin = "super-secret-pin-999"
        cases = {
            "PIN_INVALID": "PIN",
            "PIN_AUTH_INVALID": "PIN",
            "PIN_BLOCKED": "锁定",
            "PIN_AUTH_BLOCKED": "锁定",
            "PIN_NOT_SET": "尚未设置 PIN",
            "PIN_POLICY_VIOLATION": "策略",
            "NO_CREDENTIALS": "没有找到凭据",
            "TIMEOUT": "超时",
            "NOT_ALLOWED": "拒绝",
            "INVALID_OPTION": "不支持",
        }
        for code, keyword in cases.items():
            ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
            ctap.client_pin_error = FakeCtapError(code, f"failed for {pin}")
            backend, _ = self.make_backend(ctap=ctap)
            with self.assertRaises(BackendError) as ctx:
                backend.set_pin(pin)
            msg = str(ctx.exception)
            self.assertIn(keyword, msg, (code, msg))
            self.assertNotIn(pin, msg, (code, msg))
            self.assertEqual(ctx.exception.code, code)

        # 普通异常消息里即使带 PIN 也必须脱敏
        ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
        ctap.client_pin_error = RuntimeError(f"oops {pin}")
        backend, _ = self.make_backend(ctap=ctap)
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(pin)
        self.assertNotIn(pin, str(ctx.exception))
        self.assertIn("***", str(ctx.exception))

        # ConnectionFailure 映射中文
        backend, _ = self.make_backend(factory_exc=FakeConnectionFailure("gone"))
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(pin)
        self.assertIn("通信失败", str(ctx.exception))
        self.assertNotIn(pin, str(ctx.exception))

        # 未知 CTAP 错误码也给中文消息，不泄露原始消息
        ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
        ctap.client_pin_error = FakeCtapError("VENDOR_ERR", f"secret {pin}")
        backend, _ = self.make_backend(ctap=ctap)
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(pin)
        self.assertIn("CTAP 错误 VENDOR_ERR", str(ctx.exception))
        self.assertNotIn(pin, str(ctx.exception))

        # 未知错误码路径即使错误码名本身混入敏感串也要脱敏
        secret_code = "SUPERSECRETPIN"
        ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
        ctap.client_pin_error = FakeCtapError(secret_code, f"leak {secret_code}")
        backend, _ = self.make_backend(ctap=ctap)
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(secret_code)
        msg = str(ctx.exception)
        self.assertIn("CTAP 错误", msg)
        self.assertNotIn(secret_code, msg)
        self.assertIn("***", msg)

        # BackendError / ConnectionFailure / 普通异常的原始文本全部经显式 secrets 脱敏
        ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
        ctap.client_pin_error = BackendError(f"inner {pin}")
        backend, _ = self.make_backend(ctap=ctap)
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(pin)
        self.assertNotIn(pin, str(ctx.exception))
        self.assertIn("***", str(ctx.exception))

        backend, _ = self.make_backend(factory_exc=FakeConnectionFailure(f"gone {pin}"))
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(pin)
        self.assertIn("通信失败", str(ctx.exception))
        self.assertNotIn(pin, str(ctx.exception))

        ctap = make_fake_ctap(info=make_info(options={"clientPin": False}))
        ctap.client_pin_error = RuntimeError(f"raw failure {pin}")
        backend, _ = self.make_backend(ctap=ctap)
        with self.assertRaises(BackendError) as ctx:
            backend.set_pin(pin)
        self.assertNotIn(pin, str(ctx.exception))
        self.assertIn("***", str(ctx.exception))

    def test_list_creds_and_delete(self):
        rp_hash1 = b"\x01" * 32
        rp_hash2 = b"\x02" * 32
        ctap = make_fake_ctap(
            rp_entries=[
                {
                    "rp": {"id": b"example.com", "name": "Example"},
                    "rpIdHash": rp_hash1,
                    "totalRPs": 2,
                },
                {
                    "rp": {"id": b"other.com", "name": ""},
                    "rpIdHash": rp_hash2,
                    "totalRPs": 2,
                },
            ],
            creds_by_hash={
                rp_hash1: [
                    {
                        "user": {
                            "id": b"user-1",
                            "name": "alice",
                            "displayName": "Alice",
                        },
                        "credentialId": {"id": b"\xaa\xbb\xcc", "type": "public-key"},
                        "credProtect": 2,
                        "largeBlobKey": b"\x00" * 32,
                        "thirdPartyPayment": False,
                    }
                ],
                rp_hash2: [],
            },
        )
        backend, _ = self.make_backend(ctap=ctap)
        pin = "123456"
        result = backend.list_creds(pin)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["rp_id"], "example.com")
        self.assertEqual(result[0]["rp_name"], "Example")
        cred = result[0]["credentials"][0]
        self.assertEqual(cred["index"], 1)
        self.assertEqual(cred["user_name"], "alice")
        self.assertEqual(cred["display_name"], "Alice")
        self.assertEqual(cred["user_id_hex"], b"user-1".hex())
        self.assertEqual(cred["cred_id_hex"], "aabbcc")
        self.assertEqual(cred["cred_protect"], 2)
        self.assertTrue(cred["has_large_blob_key"])
        self.assertIs(cred["third_party_payment"], False)
        self.assertEqual(result[1]["rp_id"], "other.com")
        self.assertEqual(result[1]["credentials"], [])

        # 按 RP 过滤
        filtered = backend.list_creds(pin, rp="example.com")
        self.assertEqual([x["rp_id"] for x in filtered], ["example.com"])
        self.assertEqual(backend.list_creds(pin, rp="missing.com"), [])
        self.assertIn(("get_pin_token", pin, 0x04), ctap.calls)

        # NO_CREDENTIALS -> 空列表
        ctap.rp_entries = []
        self.assertEqual(backend.list_creds(pin), [])

        # 错误映射且不泄露 PIN
        ctap.rps_begin_error = FakeCtapError("PIN_INVALID", f"bad {pin}")
        with self.assertRaises(BackendError) as ctx:
            backend.list_creds(pin)
        self.assertNotIn(pin, str(ctx.exception))
        self.assertIn("PIN", str(ctx.exception))
        del ctap.rps_begin_error

        # 删除凭据
        ctap.calls.clear()
        backend.delete_cred(pin, "example.com", "aabbcc")
        calls = [c for c in ctap.calls if c[0] == "delete_cred"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1].data, {"type": "public-key", "id": b"\xaa\xbb\xcc"})
        self.assertEqual(calls[0][1].descriptor, "public-key")
        self.assertNotIn(pin, repr(calls))

        with self.assertRaises(BackendError) as ctx:
            backend.delete_cred(pin, "example.com", "zz")
        self.assertIn("十六进制", str(ctx.exception))
        with self.assertRaises(BackendError):
            backend.delete_cred(pin, "example.com", " ")
        with self.assertRaises(BackendError):
            backend.delete_cred(pin, "", "aabb")

        ctap.delete_error = FakeCtapError("PIN_BLOCKED", f"pin {pin}")
        with self.assertRaises(BackendError) as ctx:
            backend.delete_cred(pin, "example.com", "aabb")
        self.assertIn("锁定", str(ctx.exception))
        self.assertNotIn(pin, str(ctx.exception))

    def test_config_methods_and_reset(self):
        ctap = make_fake_ctap()
        backend, _ = self.make_backend(ctap=ctap)
        pin = "123456"
        backend.toggle_always_uv(pin)
        self.assertIn(("get_pin_token", pin, 0x20), ctap.calls)
        self.assertIn(("toggle_always_uv",), ctap.calls)

        backend.set_min_pin_length(pin, 6, force_change=True, complexity=True)
        min_call = [c for c in ctap.calls if c[0] == "set_min_pin_length"][-1]
        self.assertEqual(
            min_call[1],
            {
                "min_pin_length": 6,
                "force_change_pin": True,
                "pin_complexity_policy": True,
            },
        )
        for bad in (3, 64, True, "6"):
            with self.assertRaises(BackendError):
                backend.set_min_pin_length(pin, bad)  # type: ignore[arg-type]

        self.assertFalse(ctap.reset_calls)
        backend.reset()
        self.assertEqual(ctap.reset_calls, 1)

        ctap.config_error = FakeCtapError("PIN_POLICY_VIOLATION", f"{pin}")
        for call in (
            lambda: backend.toggle_always_uv(pin),
            lambda: backend.set_min_pin_length(pin, 6),
        ):
            with self.assertRaises(BackendError) as ctx:
                call()
            self.assertIn("策略", str(ctx.exception))
            self.assertNotIn(pin, str(ctx.exception))
        del ctap.config_error

        ctap.reset_error = FakeCtapError("TIMEOUT", f"secret {pin}")
        with self.assertRaises(BackendError) as ctx:
            backend.reset()
        self.assertIn("超时", str(ctx.exception))
        self.assertNotIn(pin, str(ctx.exception))

    def test_config_show(self):
        ctap = make_fake_ctap()
        backend, _ = self.make_backend(ctap=ctap)
        cfg = backend.config_show()
        self.assertIsInstance(cfg, dict)
        self.assertEqual(cfg["clientPin"], True)
        self.assertEqual(cfg["rk"], True)
        self.assertEqual(cfg["min_pin_length"], 4)
        self.assertEqual(cfg["max_pin_length"], 63)
        self.assertIs(cfg["force_pin_change"], False)
        self.assertIs(cfg["pin_complexity_policy"], False)
        self.assertEqual(cfg["authenticator_config_commands"], [1, 2])
        self.assertEqual(cfg["firmware"], "8.2.0 (raw=0x0802)")
        self.assertEqual(cfg["versions"], ["FIDO_2_0", "FIDO_2_1"])


if __name__ == "__main__":
    unittest.main()
