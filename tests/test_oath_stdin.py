"""T0: picokey-oath 向后兼容的 stdin 安全输入参数测试。

仅使用标准库 unittest 与 fake smartcard，不访问真实读卡器、设备或网络。
测试覆盖：
- --access-code-stdin 与 --access-code 互斥；
- add 的 --secret-stdin/--uri-stdin 参数互斥与缺参数报错；
- 固定 stdin 行序（先 access code，后 secret/URI/new-code）；
- 敏感值不出现在 argv、stdout/stderr 或错误信息中；
- 旧参数路径不读取 stdin、行为保持不变；
- set-code --new-code-stdin 不二次确认、不打印新码；
- clear-code 等命令可通过 --access-code-stdin 验证。
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import importlib.machinery
import importlib.util
import io
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "picokey-oath"

SECRET_B32 = "JBSWY3DPEHPK3PXP"
SECRET_BYTES = base64.b32decode(SECRET_B32 + "=" * ((8 - len(SECRET_B32) % 8) % 8))
ACCESS_CODE = "stdin-access-code"
NEW_CODE = "stdin-new-code"
OLD_CODE = "old-access-code"


def _make_fake_smartcard():
    pkg = types.ModuleType("smartcard")
    system = types.ModuleType("smartcard.System")

    def readers():
        return []

    system.readers = readers
    pkg.System = system
    return pkg, system


class TrackingStdin(io.StringIO):
    def __init__(self, text=""):
        super().__init__(text)
        self.readline_calls = 0

    def readline(self, *args, **kwargs):
        self.readline_calls += 1
        return super().readline(*args, **kwargs)


class ForbiddenStdin:
    def __init__(self):
        self.readline_calls = 0

    def readline(self, *args, **kwargs):
        self.readline_calls += 1
        raise AssertionError("旧参数路径不应读取 stdin")


class FakeConnection:
    def __init__(self):
        self.disconnected = False

    def disconnect(self):
        self.disconnected = True


class FakeExchange:
    """记录 APDU 调用并按 INS 返回预设响应。"""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def __call__(self, conn, ins, p1=0, p2=0, data=None, le=None):
        self.calls.append(
            {"ins": ins, "p1": p1, "p2": p2, "data": data, "le": le}
        )
        return self.responses.get(ins, b"")

    def by_ins(self, ins):
        return [c for c in self.calls if c["ins"] == ins]


class OathStdinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_modules = {
            k: sys.modules.get(k) for k in ("smartcard", "smartcard.System")
        }
        pkg, system = _make_fake_smartcard()
        sys.modules["smartcard"] = pkg
        sys.modules["smartcard.System"] = system
        try:
            loader = importlib.machinery.SourceFileLoader(
                "picokey_oath_stdin_test_script", str(SCRIPT)
            )
            spec = importlib.util.spec_from_loader(loader.name, loader)
            module = importlib.util.module_from_spec(spec)
            loader.exec_module(module)
            cls.oath = module
        finally:
            for key, value in cls._saved_modules.items():
                if value is None:
                    sys.modules.pop(key, None)
                else:
                    sys.modules[key] = value

    def run_main(
        self,
        argv,
        *,
        stdin_text="",
        stdin_obj=None,
        responses=None,
        select_info=None,
        env=None,
        getpass_side_effect=None,
        set_argv=True,
    ):
        """运行脚本 main()，返回 (stdin, stdout, stderr, exchange, conn)。"""
        stdin = stdin_obj if stdin_obj is not None else TrackingStdin(stdin_text)
        stdout = io.StringIO()
        stderr = io.StringIO()
        conn = FakeConnection()
        exch = FakeExchange(responses)
        info = {} if select_info is None else select_info

        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(sys, "stdin", stdin))
        stack.enter_context(mock.patch.object(sys, "stdout", stdout))
        stack.enter_context(mock.patch.object(sys, "stderr", stderr))
        if set_argv:
            stack.enter_context(mock.patch.object(sys, "argv", ["picokey-oath"] + list(argv)))
        stack.enter_context(mock.patch.dict(os.environ, env or {}, clear=False))
        stack.enter_context(
            mock.patch.object(self.oath, "open_connection", return_value=(conn, "Fake Reader"))
        )
        stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
        stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value=info))
        if getpass_side_effect is not None:
            stack.enter_context(
                mock.patch.object(
                    self.oath.getpass, "getpass", side_effect=getpass_side_effect
                )
            )
        stack.enter_context(contextlib.redirect_stdout(stdout))
        stack.enter_context(contextlib.redirect_stderr(stderr))
        try:
            self.oath.main()
        finally:
            stack.close()
        return stdin, stdout, stderr, exch, conn

    # ---------- 参数互斥 ----------

    def test_access_code_and_stdin_are_mutually_exclusive(self):
        stdin = TrackingStdin("fresh\n")
        with self.assertRaises(SystemExit) as cm:
            self.run_main(
                ["--access-code", "ARGVCODE", "--access-code-stdin", "info"],
                stdin_obj=stdin,
            )
        self.assertNotEqual(cm.exception.code, 0)
        self.assertEqual(stdin.readline_calls, 0)

    def test_add_stdin_secret_and_uri_mutually_exclusive(self):
        cases = [
            ["add", "GitHub:u", "--secret-stdin", "--uri-stdin"],
            ["add", "GitHub:u", "POSITIONSECRET", "--secret-stdin"],
            ["add", "GitHub:u", "--secret-stdin", "--uri", "otpauth://totp/x?secret=abc"],
            ["add", "--uri-stdin", "--uri", "otpauth://totp/x?secret=abc"],
            ["add", "GitHub:u", "POSITIONSECRET", "--uri-stdin"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                stdin = TrackingStdin("SENTINEL-SECRET\n")
                with self.assertRaises(SystemExit) as cm:
                    self.run_main(argv, stdin_obj=stdin)
                self.assertNotEqual(cm.exception.code, 0)
                # 参数错误发生在读取 stdin 之前
                self.assertEqual(stdin.readline_calls, 0)

    def test_set_code_new_code_mutually_exclusive(self):
        stdin = TrackingStdin("SENTINEL-NEW\n")
        with self.assertRaises(SystemExit) as cm:
            self.run_main(
                ["set-code", "--new-code", "ARGVNEW", "--new-code-stdin"],
                stdin_obj=stdin,
            )
        self.assertNotEqual(cm.exception.code, 0)
        self.assertEqual(stdin.readline_calls, 0)

    def test_add_secret_stdin_missing_name_errors_without_leaking(self):
        stdin = TrackingStdin("SUPER-SECRET-VALUE\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(sys, "argv", ["picokey-oath", "add", "--secret-stdin"])
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            stack.enter_context(mock.patch.object(self.oath, "exchange", return_value=b""))
            with self.assertRaises(SystemExit) as cm:
                self.oath.main()
        self.assertNotEqual(cm.exception.code, 0)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn("SUPER-SECRET-VALUE", combined)

    # ---------- 全局 access code stdin ----------

    def test_access_code_stdin_priority_over_env_and_getpass(self):
        # 直接验证 get_access_code 优先级
        args = types.SimpleNamespace(
            access_code=None,
            access_code_stdin=True,
            _access_code_stdin_value=ACCESS_CODE,
        )
        with mock.patch.dict(os.environ, {"PICOKEY_OATH_CODE": "env-code"}):
            with mock.patch.object(
                self.oath.getpass, "getpass", side_effect=AssertionError("不应调用 getpass")
            ):
                self.assertEqual(self.oath.get_access_code(args), ACCESS_CODE)

    def test_info_with_access_code_stdin_validates_and_hides_code(self):
        stdin = TrackingStdin(ACCESS_CODE + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        conn = FakeConnection()
        exch = FakeExchange()
        challenge = b"server-challenge"
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys,
                    "argv",
                    ["picokey-oath", "--access-code-stdin", "info"],
                )
            )
            stack.enter_context(mock.patch.dict(os.environ, {"PICOKEY_OATH_CODE": "env-code"}))
            stack.enter_context(
                mock.patch.object(
                    self.oath.getpass,
                    "getpass",
                    side_effect=AssertionError("不应调用 getpass"),
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(conn, "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(
                mock.patch.object(
                    self.oath,
                    "select_oath",
                    return_value={"challenge": challenge, "code_algo": 1, "version": "1.0"},
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "list_creds_raw", return_value=[]))
            self.oath.main()

        combined = stdout.getvalue() + stderr.getvalue()
        self.assertEqual(stdin.readline_calls, 1)
        self.assertNotIn(ACCESS_CODE, combined)
        self.assertNotIn("env-code", combined)
        self.assertIn("使用读卡器: Fake Reader", stderr.getvalue())
        validates = exch.by_ins(self.oath.INS_VALIDATE)
        self.assertEqual(len(validates), 1)
        items = self.oath.parse_tlvs(validates[0]["data"])
        response = self.oath.first_tag(items, self.oath.TAG_RESPONSE)
        self.assertEqual(
            response,
            hmac.new(ACCESS_CODE.encode("utf-8"), challenge, hashlib.sha1).digest(),
        )
        self.assertTrue(conn.disconnected)

    def test_access_code_stdin_consumed_even_without_challenge(self):
        # 无 access code 设备：仍消费第一行，后续 secret 来自第二行
        stdin = TrackingStdin("unused-line\n" + SECRET_B32 + "\n")
        _stdin, stdout, stderr, exch, _conn = self.run_main(
            ["--access-code-stdin", "add", "GitHub:user", "--secret-stdin"],
            stdin_obj=stdin,
            select_info={},
        )
        self.assertEqual(stdin.readline_calls, 2)
        self.assertIn("已添加/更新 TOTP 账户: GitHub:user", stdout.getvalue())
        puts = exch.by_ins(self.oath.INS_PUT)
        self.assertEqual(len(puts), 1)
        items = self.oath.parse_tlvs(puts[0]["data"])
        key_data = self.oath.first_tag(items, self.oath.TAG_KEY)
        self.assertEqual(key_data[2:], SECRET_BYTES)

    def test_access_code_stdin_empty_when_validation_needed_errors_hidden(self):
        stdin = TrackingStdin("\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys, "argv", ["picokey-oath", "--access-code-stdin", "info"]
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath,
                    "select_oath",
                    return_value={"challenge": b"c", "code_algo": 1},
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", return_value=b""))
            with self.assertRaises(SystemExit) as cm:
                self.oath.main()
        self.assertNotEqual(cm.exception.code, 0)
        self.assertIn("access code 不能为空", stderr.getvalue())

    # ---------- 固定行序与 add ----------

    def test_add_order_access_then_secret_and_values_not_leaked(self):
        challenge = b"chal-123"
        stdin = TrackingStdin(ACCESS_CODE + "\n" + SECRET_B32 + "\n")
        stdin_obj, stdout, stderr, exch, _conn = self._run_add_with_challenge(
            ["--access-code-stdin", "add", "GitHub:user", "--secret-stdin"],
            stdin=stdin,
            challenge=challenge,
        )
        self.assertEqual(stdin_obj.readline_calls, 2)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(ACCESS_CODE, combined)
        self.assertNotIn(SECRET_B32, combined)
        self.assertNotIn(ACCESS_CODE, " ".join(sys.argv))
        self.assertNotIn(SECRET_B32, " ".join(sys.argv))
        validates = exch.by_ins(self.oath.INS_VALIDATE)
        self.assertEqual(len(validates), 1)
        validate_items = self.oath.parse_tlvs(validates[0]["data"])
        response = self.oath.first_tag(validate_items, self.oath.TAG_RESPONSE)
        self.assertEqual(
            response,
            hmac.new(ACCESS_CODE.encode("utf-8"), challenge, hashlib.sha1).digest(),
        )
        puts = exch.by_ins(self.oath.INS_PUT)
        self.assertEqual(len(puts), 1)
        items = self.oath.parse_tlvs(puts[0]["data"])
        name = self.oath.first_tag(items, self.oath.TAG_NAME).decode("utf-8")
        key_data = self.oath.first_tag(items, self.oath.TAG_KEY)
        self.assertEqual(name, "GitHub:user")
        self.assertEqual(key_data[2:], SECRET_BYTES)
        self.assertIn("已添加/更新 TOTP 账户: GitHub:user", stdout.getvalue())

    def _run_add_with_challenge(self, argv, *, stdin, challenge):
        stdout = io.StringIO()
        stderr = io.StringIO()
        conn = FakeConnection()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(mock.patch.object(sys, "argv", ["picokey-oath"] + list(argv)))
            stack.enter_context(
                mock.patch.object(
                    self.oath.getpass,
                    "getpass",
                    side_effect=AssertionError("不应调用 getpass"),
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(conn, "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(
                mock.patch.object(
                    self.oath,
                    "select_oath",
                    return_value={"challenge": challenge, "code_algo": 1},
                )
            )
            self.oath.main()
        return stdin, stdout, stderr, exch, conn

    def test_add_uri_stdin_from_next_line(self):
        uri = (
            "otpauth://totp/Example:alice?secret=" + SECRET_B32
            + "&issuer=Example&digits=8&algorithm=SHA256"
        )
        stdin = TrackingStdin(uri + "\n")
        _stdin, stdout, stderr, exch, _conn = self.run_main(
            ["add", "--uri-stdin"],
            stdin_obj=stdin,
            select_info={},
        )
        self.assertEqual(stdin.readline_calls, 1)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(SECRET_B32, combined)
        self.assertNotIn("otpauth://", combined)
        puts = exch.by_ins(self.oath.INS_PUT)
        self.assertEqual(len(puts), 1)
        items = self.oath.parse_tlvs(puts[0]["data"])
        name = self.oath.first_tag(items, self.oath.TAG_NAME).decode("utf-8")
        key_data = self.oath.first_tag(items, self.oath.TAG_KEY)
        self.assertEqual(name, "Example:alice")
        self.assertEqual(key_data[0], self.oath.TYPE_TOTP | self.oath.ALGOS["SHA256"])
        self.assertEqual(key_data[1], 8)
        self.assertEqual(key_data[2:], SECRET_BYTES)
        self.assertIn("已添加/更新 TOTP 账户: Example:alice", stdout.getvalue())

    def test_add_uri_stdin_with_access_code_consumes_two_lines_in_order(self):
        uri = "otpauth://totp/Example:bob?secret=" + SECRET_B32
        stdin = TrackingStdin(ACCESS_CODE + "\n" + uri + "\n")
        stdin_obj, _stdout, _stderr, exch, _conn = self._run_add_with_challenge(
            ["--access-code-stdin", "add", "--uri-stdin"],
            stdin=stdin,
            challenge=b"c",
        )
        self.assertEqual(stdin_obj.readline_calls, 2)
        validate_items = self.oath.parse_tlvs(exch.by_ins(self.oath.INS_VALIDATE)[0]["data"])
        self.assertEqual(
            self.oath.first_tag(validate_items, self.oath.TAG_RESPONSE),
            hmac.new(ACCESS_CODE.encode("utf-8"), b"c", hashlib.sha1).digest(),
        )
        puts = exch.by_ins(self.oath.INS_PUT)
        self.assertEqual(
            self.oath.first_tag(self.oath.parse_tlvs(puts[0]["data"]), self.oath.TAG_NAME),
            b"Example:bob",
        )

    def test_add_invalid_stdin_secret_message_hidden(self):
        bad_secret = "SUPERSECRET-!!!-NOTBASE32"
        stdin = TrackingStdin(bad_secret + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys, "argv", ["picokey-oath", "add", "GitHub:u", "--secret-stdin"]
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            stack.enter_context(mock.patch.object(self.oath, "exchange", return_value=b""))
            with self.assertRaises(SystemExit) as cm:
                self.oath.main()
        self.assertNotEqual(cm.exception.code, 0)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(bad_secret, combined)
        self.assertNotIn(bad_secret, " ".join(sys.argv))

    def test_add_invalid_stdin_uri_error_does_not_leak(self):
        bad_uri = "otpauth://weird/TOKEN-SECRET?secret=TOKEN-SECRET"
        stdin = TrackingStdin(bad_uri + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(sys, "argv", ["picokey-oath", "add", "--uri-stdin"])
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            stack.enter_context(mock.patch.object(self.oath, "exchange", return_value=b""))
            with self.assertRaises(SystemExit) as cm:
                self.oath.main()
        self.assertNotEqual(cm.exception.code, 0)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn("TOKEN-SECRET", combined)
        self.assertNotIn("weird", combined)
        self.assertNotIn("otpauth://", combined)

    # ---------- set-code / clear-code ----------

    def test_set_code_stdin_reads_new_code_without_confirmation(self):
        stdin = TrackingStdin("\n" + NEW_CODE + "\n")  # 旧码为空行 + 新码
        stdout = io.StringIO()
        stderr = io.StringIO()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys,
                    "argv",
                    ["picokey-oath", "--access-code-stdin", "set-code", "--new-code-stdin"],
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath.getpass,
                    "getpass",
                    side_effect=AssertionError("不应再调用 getpass 确认"),
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            self.oath.main()
        self.assertEqual(stdin.readline_calls, 2)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(NEW_CODE, combined)
        self.assertNotIn(NEW_CODE, " ".join(sys.argv))
        self.assertIn("OATH access code 已设置。", stdout.getvalue())
        sets = exch.by_ins(self.oath.INS_SET_CODE)
        self.assertEqual(len(sets), 1)
        items = self.oath.parse_tlvs(sets[0]["data"])
        key = self.oath.first_tag(items, self.oath.TAG_KEY)
        self.assertEqual(key[1:], NEW_CODE.encode("utf-8"))

    def test_set_code_stdin_old_access_code_order_and_hidden(self):
        challenge = b"old-chal"
        stdin = TrackingStdin(OLD_CODE + "\n" + NEW_CODE + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys,
                    "argv",
                    ["picokey-oath", "--access-code-stdin", "set-code", "--new-code-stdin"],
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath.getpass,
                    "getpass",
                    side_effect=AssertionError("不应调用 getpass"),
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(
                mock.patch.object(
                    self.oath,
                    "select_oath",
                    return_value={"challenge": challenge, "code_algo": 1},
                )
            )
            self.oath.main()
        self.assertEqual(stdin.readline_calls, 2)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(OLD_CODE, combined)
        self.assertNotIn(NEW_CODE, combined)
        validate_items = self.oath.parse_tlvs(exch.by_ins(self.oath.INS_VALIDATE)[0]["data"])
        self.assertEqual(
            self.oath.first_tag(validate_items, self.oath.TAG_RESPONSE),
            hmac.new(OLD_CODE.encode("utf-8"), challenge, hashlib.sha1).digest(),
        )
        set_calls = exch.by_ins(self.oath.INS_SET_CODE)
        self.assertEqual(len(set_calls), 1)
        key = self.oath.first_tag(self.oath.parse_tlvs(set_calls[0]["data"]), self.oath.TAG_KEY)
        self.assertEqual(key[1:], NEW_CODE.encode("utf-8"))

    def test_set_code_stdin_empty_new_code_rejected(self):
        stdin = TrackingStdin("\n\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys,
                    "argv",
                    ["picokey-oath", "--access-code-stdin", "set-code", "--new-code-stdin"],
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            with self.assertRaises(SystemExit) as cm:
                self.oath.main()
        self.assertNotEqual(cm.exception.code, 0)
        self.assertIn("access code 不能为空", stderr.getvalue())
        self.assertEqual(exch.by_ins(self.oath.INS_SET_CODE), [])

    def test_clear_code_with_access_code_stdin(self):
        challenge = b"cc"
        stdin = TrackingStdin(ACCESS_CODE + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", stdin))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys, "argv", ["picokey-oath", "--access-code-stdin", "clear-code"]
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(
                mock.patch.object(
                    self.oath,
                    "select_oath",
                    return_value={"challenge": challenge, "code_algo": 1},
                )
            )
            self.oath.main()
        self.assertEqual(stdin.readline_calls, 1)
        self.assertNotIn(ACCESS_CODE, stdout.getvalue() + stderr.getvalue())
        self.assertEqual(len(exch.by_ins(self.oath.INS_VALIDATE)), 1)
        self.assertEqual(len(exch.by_ins(self.oath.INS_SET_CODE)), 1)
        self.assertIn("OATH access code 已清除。", stdout.getvalue())

    # ---------- 旧参数路径向后兼容 ----------

    def test_legacy_add_positional_does_not_read_stdin(self):
        forbidden = ForbiddenStdin()
        _stdin, stdout, stderr, exch, _conn = self.run_main(
            ["add", "GitHub:user", SECRET_B32],
            stdin_obj=forbidden,
            select_info={},
            responses={self.oath.INS_PUT: b""},
        )
        self.assertEqual(forbidden.readline_calls, 0)
        self.assertIn("已添加/更新 TOTP 账户: GitHub:user (SHA1, 6 位)", stdout.getvalue())
        puts = exch.by_ins(self.oath.INS_PUT)
        self.assertEqual(len(puts), 1)
        key_data = self.oath.first_tag(
            self.oath.parse_tlvs(puts[0]["data"]), self.oath.TAG_KEY
        )
        self.assertEqual(key_data[2:], SECRET_BYTES)

    def test_legacy_access_code_arg_does_not_read_stdin(self):
        challenge = b"legacy-chal"
        forbidden = ForbiddenStdin()
        stdout = io.StringIO()
        stderr = io.StringIO()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", forbidden))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys, "argv", ["picokey-oath", "--access-code", "argv-code", "info"]
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(
                mock.patch.object(
                    self.oath,
                    "select_oath",
                    return_value={"challenge": challenge, "code_algo": 1},
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "list_creds_raw", return_value=[]))
            self.oath.main()
        self.assertEqual(forbidden.readline_calls, 0)
        self.assertNotIn("argv-code", stdout.getvalue() + stderr.getvalue())
        validate_items = self.oath.parse_tlvs(exch.by_ins(self.oath.INS_VALIDATE)[0]["data"])
        self.assertEqual(
            self.oath.first_tag(validate_items, self.oath.TAG_RESPONSE),
            hmac.new(b"argv-code", challenge, hashlib.sha1).digest(),
        )

    def test_legacy_set_code_uses_getpass_confirmation_and_no_stdin(self):
        forbidden = ForbiddenStdin()
        stdout = io.StringIO()
        stderr = io.StringIO()
        exch = FakeExchange()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", forbidden))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(sys, "argv", ["picokey-oath", "set-code"])
            )
            gp = stack.enter_context(
                mock.patch.object(
                    self.oath.getpass,
                    "getpass",
                    side_effect=[NEW_CODE, NEW_CODE],
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            self.oath.main()
        self.assertEqual(forbidden.readline_calls, 0)
        self.assertEqual(gp.call_count, 2)
        self.assertIn("OATH access code 已设置。", stdout.getvalue())
        key = self.oath.first_tag(
            self.oath.parse_tlvs(exch.by_ins(self.oath.INS_SET_CODE)[0]["data"]),
            self.oath.TAG_KEY,
        )
        self.assertEqual(key[1:], NEW_CODE.encode("utf-8"))

    def test_legacy_set_code_new_code_arg_no_stdin(self):
        forbidden = ForbiddenStdin()
        exch = FakeExchange()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", forbidden))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            stack.enter_context(
                mock.patch.object(
                    sys, "argv", ["picokey-oath", "set-code", "--new-code", NEW_CODE]
                )
            )
            gp = stack.enter_context(
                mock.patch.object(
                    self.oath.getpass,
                    "getpass",
                    side_effect=[NEW_CODE],
                )
            )
            stack.enter_context(
                mock.patch.object(
                    self.oath, "open_connection", return_value=(FakeConnection(), "Fake Reader")
                )
            )
            stack.enter_context(mock.patch.object(self.oath, "exchange", side_effect=exch))
            stack.enter_context(mock.patch.object(self.oath, "select_oath", return_value={}))
            self.oath.main()
        self.assertEqual(forbidden.readline_calls, 0)
        self.assertEqual(gp.call_count, 1)
        self.assertIn("OATH access code 已设置。", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
