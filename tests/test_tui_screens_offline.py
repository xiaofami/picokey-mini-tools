"""T7: tui_screens_offline 离线单元测试。

全部使用 fake App/Backend/run_external 与临时占位文件，不运行真实
flash_extract/credential_import/picokey-pin-audit，不访问设备/网络。
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from picokey_tools import tui_screens_offline as offline
from picokey_tools.tui_backend import (
    BackendError,
    CommandResult,
    PinAuditStatus,
    extract_argv,
    import_argv,
    pin_audit_argv,
)
from picokey_tools.tui_screens_offline import (
    FORBIDDEN_ARG_TOKENS,
    MENU_LABEL,
    OfflineValidationError,
    build_screen,
    describe_extract_exit,
    describe_import_exit,
    describe_pin_audit_exit,
    list_backup_candidates,
    parse_optional_int,
    validate_input_file,
    validate_output_path,
)
from picokey_tools.tui_ui import Screen, TextViewScreen

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")


# ---------------------------------------------------------------------------
# fake backend / app
# ---------------------------------------------------------------------------
class FakeBackend:
    def __init__(
        self,
        status=None,
        *,
        probe_error=None,
        require_script_error=None,
        require_path="/fake/bin/picokey-pin-audit",
        expose_helpers=True,
    ):
        self.status = (
            status
            if status is not None
            else PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni")
        )
        self.probe_error = probe_error
        self.require_script_error = require_script_error
        self.require_path = require_path
        self.probe_calls = 0
        self.require_calls = []
        self.extract_calls = []
        self.import_calls = []
        self.pin_audit_calls = []
        if not expose_helpers:
            self.extract_argv = None
            self.import_argv = None
            self.pin_audit_argv = None

    def probe_pin_audit(self):
        self.probe_calls += 1
        if self.probe_error is not None:
            raise self.probe_error
        return self.status

    def require_script(self, name):
        self.require_calls.append(name)
        if self.require_script_error is not None:
            raise self.require_script_error
        if name == "picokey-pin-audit":
            return self.require_path
        raise BackendError(f"未找到脚本 {name}")

    def extract_argv(self, backup="", **kwargs):
        self.extract_calls.append((backup, dict(kwargs)))
        return extract_argv(backup, **kwargs)

    def import_argv(self, **kwargs):
        self.import_calls.append(dict(kwargs))
        return import_argv(**kwargs)

    def pin_audit_argv(self, binary, backup, **kwargs):
        self.pin_audit_calls.append((binary, backup, dict(kwargs)))
        return pin_audit_argv(binary, backup, **kwargs)


class FakeApp:
    def __init__(self, backend=None):
        self.backend = backend if backend is not None else FakeBackend()
        self.form_responses = []
        self.form_calls = []
        self.confirm_responses = []
        self.confirm_calls = []
        self.run_results = []
        self.run_calls = []
        self.notifications = []
        self.statuses = []
        self.pushed = []
        self.raise_on = {}

    def prompt_form(self, title, fields):
        self.form_calls.append({"title": title, "fields": list(fields)})
        if "prompt_form" in self.raise_on:
            raise self.raise_on["prompt_form"]
        if not self.form_responses:
            return None
        return self.form_responses.pop(0)

    def confirm(self, title, message, *, require_text=None):
        self.confirm_calls.append(
            {"title": title, "message": message, "require_text": require_text}
        )
        if "confirm" in self.raise_on:
            raise self.raise_on["confirm"]
        if not self.confirm_responses:
            return False
        return bool(self.confirm_responses.pop(0))

    def run_external(
        self,
        argv,
        *,
        stdin_data=None,
        interactive=True,
        capture=False,
        warning=None,
    ):
        self.run_calls.append(
            {
                "argv": list(argv),
                "stdin_data": stdin_data,
                "interactive": interactive,
                "capture": capture,
                "warning": warning,
            }
        )
        if "run_external" in self.raise_on:
            raise self.raise_on["run_external"]
        if not self.run_results:
            return CommandResult(returncode=0, stdout="", stderr="")
        return self.run_results.pop(0)

    def notify(self, text, level="info"):
        self.notifications.append((str(text), level))

    def set_status(self, text):
        self.statuses.append(str(text))

    def push(self, screen):
        self.pushed.append(screen)

    @property
    def notification_text(self):
        return "\n".join(text for text, _level in self.notifications)


class OfflineTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def make_file(self, relative="backup.bin", content=b"\x00" * 32):
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def assert_no_forbidden_args(self, argv):
        argv_text = " ".join(str(a) for a in argv)
        for token in FORBIDDEN_ARG_TOKENS:
            self.assertNotIn(token, argv)
        for forbidden in ("pin-env", "oath-code-env", "access-code", "new-code"):
            self.assertNotIn(forbidden, argv_text)
        self.assertNotIn("PICOKEY_OATH_CODE", argv_text)

    def assert_not_leaked(self, app, *secrets):
        blobs = [app.notification_text]
        blobs.extend(app.statuses)
        for screen in app.pushed:
            blobs.append(getattr(screen, "text", "") or "")
        joined = "\n".join(blobs)
        for secret in secrets:
            self.assertNotIn(secret, joined)


# ---------------------------------------------------------------------------
# 导入安全与菜单契约
# ---------------------------------------------------------------------------
class ImportSafetyTests(OfflineTestBase):
    def test_menu_label_and_screen_protocol(self):
        self.assertEqual(MENU_LABEL, "离线工具 / 安全审计")
        app = FakeApp()
        screen = build_screen(app)
        self.assertIsInstance(screen, Screen)
        self.assertEqual(screen.title, MENU_LABEL)
        for method in (
            "on_enter",
            "render",
            "handle_key",
            "on_tick",
            "on_resize",
            "build_lines",
        ):
            self.assertTrue(callable(getattr(screen, method, None)), method)
        screen.on_enter()
        self.assertEqual(app.backend.probe_calls, 1)
        self.assertEqual(app.run_calls, [])
        labels = [item["label"] for item in screen.items]
        self.assertTrue(any("0.1.0" in label and "sha-ni" in label for label in labels))
        self.assertTrue(any("Flash" in label for label in labels))
        self.assertTrue(any("PIN" in label for label in labels))

    def test_top_level_has_no_forbidden_imports(self):
        source = (
            ROOT / "src" / "picokey_tools" / "tui_screens_offline.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in tree.body:
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                for mod in ("fido2", "curses", "smartcard"):
                    self.assertFalse(
                        name == mod or name.startswith(mod + "."),
                        f"顶层不得导入 {mod}: {name}",
                    )
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                for mod in ("fido2", "curses", "smartcard"):
                    self.assertFalse(
                        name == mod or name.startswith(mod + "."),
                        f"不得直接导入 {mod}: {name}",
                    )

    def test_fresh_import_does_not_load_forbidden_modules(self):
        code = (
            "import sys; "
            "from picokey_tools.tui_screens_offline import MENU_LABEL, build_screen; "
            "bad=[m for m in ('fido2','curses','smartcard') if m in sys.modules]; "
            "assert not bad, bad; "
            "print('ok')"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = SRC
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            timeout=10,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"ok", proc.stdout)

    def test_fresh_subprocess_can_build_screen_with_fake_app(self):
        code = "\n".join(
            [
                "from types import SimpleNamespace",
                "from picokey_tools.tui_screens_offline import MENU_LABEL, build_screen",
                "class B:",
                "    def probe_pin_audit(self):",
                "        return SimpleNamespace(ok=False, error='未找到 picokey-pin-audit')",
                "app = SimpleNamespace(backend=B())",
                "screen = build_screen(app)",
                "assert screen.title == MENU_LABEL",
                "print('ok')",
            ]
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = SRC
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            timeout=10,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"ok", proc.stdout)


# ---------------------------------------------------------------------------
# 候选/校验/退出码辅助
# ---------------------------------------------------------------------------
class ValidationHelperTests(OfflineTestBase):
    def test_list_backup_candidates_only_cwd_and_out(self):
        self.make_file("a.bin")
        self.make_file("b.txt")
        self.make_file("out/c.bin")
        self.make_file("out/d.json")
        (self.tmp / "other").mkdir()
        (self.tmp / "other" / "e.bin").write_bytes(b"\x00")

        bins = list_backup_candidates(self.tmp)
        self.assertIn(str(self.tmp / "a.bin"), bins)
        self.assertIn(str(self.tmp / "out" / "c.bin"), bins)
        self.assertNotIn(str(self.tmp / "b.txt"), bins)
        self.assertNotIn(str(self.tmp / "other" / "e.bin"), bins)
        self.assertEqual(len(list_backup_candidates(self.tmp, limit=1)), 1)

        jsons = list_backup_candidates(self.tmp, suffix=".json")
        self.assertEqual(jsons, [str(self.tmp / "out" / "d.json")])
        self.assertEqual(list_backup_candidates(self.tmp / "missing"), [])

    def test_validate_input_file(self):
        good = self.make_file("ok.bin")
        self.assertEqual(
            validate_input_file(str(good), suffix=".bin", label="备份文件"), str(good)
        )
        bad_ext = self.make_file("bad.txt")
        with self.assertRaises(OfflineValidationError) as ctx:
            validate_input_file(str(bad_ext), suffix=".bin", label="备份文件")
        self.assertIn("扩展名", str(ctx.exception))
        with self.assertRaises(OfflineValidationError) as ctx:
            validate_input_file(str(self.tmp / "missing.bin"), suffix=".bin", label="备份文件")
        self.assertIn("不存在", str(ctx.exception))
        with self.assertRaises(OfflineValidationError) as ctx:
            validate_input_file(str(self.tmp), label="目录")
        self.assertIn("不是普通文件", str(ctx.exception))
        with self.assertRaises(OfflineValidationError):
            validate_input_file("", suffix=".bin", label="备份文件")

    def test_validate_output_path(self):
        backup = self.make_file("backup.bin")
        out = self.tmp / "out.txt"
        path, exists = validate_output_path(str(out), label="输出文件", inputs=(str(backup),))
        self.assertEqual(path, str(out))
        self.assertFalse(exists)

        backup2 = self.make_file("backup2.bin")
        path2, exists2 = validate_output_path(
            str(backup2), label="输出文件", inputs=(str(backup),)
        )
        self.assertEqual(path2, str(backup2))
        self.assertTrue(exists2)

        with self.assertRaises(OfflineValidationError) as ctx:
            validate_output_path(
                str(backup), label="输出文件", inputs=(str(backup),)
            )
        self.assertIn("不能与输入文件相同", str(ctx.exception))

        link = self.tmp / "link.txt"
        os.symlink(str(backup), str(link))
        with self.assertRaises(OfflineValidationError) as ctx:
            validate_output_path(str(link), label="输出文件")
        self.assertIn("符号链接", str(ctx.exception))

        with self.assertRaises(OfflineValidationError) as ctx:
            validate_output_path(str(self.tmp), label="输出文件")
        self.assertIn("目录", str(ctx.exception))

        with self.assertRaises(OfflineValidationError) as ctx:
            validate_output_path(
                str(self.tmp / "nope" / "out.bin"), label="输出", suffix=".bin"
            )
        self.assertIn("父目录", str(ctx.exception))

        with self.assertRaises(OfflineValidationError) as ctx:
            validate_output_path(str(out), label="输出", suffix=".bin")
        self.assertIn("扩展名", str(ctx.exception))

    def test_parse_optional_int(self):
        self.assertIsNone(parse_optional_int(None, label="线程数", min_value=1, max_value=256))
        self.assertIsNone(parse_optional_int("", label="线程数", min_value=1, max_value=256))
        self.assertIsNone(parse_optional_int("  ", label="起始编号", min_value=0))
        self.assertEqual(parse_optional_int(" 8 ", label="线程数", min_value=1, max_value=256), 8)
        self.assertEqual(parse_optional_int(4, label="线程数", min_value=1, max_value=256), 4)
        self.assertEqual(parse_optional_int("0", label="起始编号", min_value=0), 0)
        for raw, label, kwargs, keyword in (
            ("0", "线程数", {"min_value": 1, "max_value": 256}, "1-256"),
            ("257", "线程数", {"min_value": 1, "max_value": 256}, "1-256"),
            ("abc", "线程数", {"min_value": 1, "max_value": 256}, "整数"),
            (True, "线程数", {"min_value": 1, "max_value": 256}, "整数"),
            ("-1", "起始编号", {"min_value": 0}, "非负"),
        ):
            with self.subTest(raw=raw, label=label):
                with self.assertRaises(OfflineValidationError) as ctx:
                    parse_optional_int(raw, label=label, **kwargs)
                self.assertIn(keyword, str(ctx.exception))

    def test_exit_code_descriptions(self):
        self.assertIn("PIN", describe_extract_exit(2))
        self.assertIn("格式", describe_extract_exit(1))
        self.assertIn("中断", describe_extract_exit(130))
        self.assertIn("PIN", describe_import_exit(2))
        self.assertIn("OATH", describe_import_exit(5))
        self.assertIn("中断", describe_import_exit(130))
        self.assertIn("找到", describe_pin_audit_exit(0))
        self.assertIn("未找到", describe_pin_audit_exit(2))
        self.assertIn("中断", describe_pin_audit_exit(130))


# ---------------------------------------------------------------------------
# Flash 结构查看
# ---------------------------------------------------------------------------
class ExtractStructureTests(OfflineTestBase):
    def test_structure_only_capture_and_display(self):
        backup = self.make_file("backup.bin")
        app = FakeApp()
        app.form_responses = [{"backup": str(backup), "json": True}]
        app.run_results = [
            CommandResult(
                returncode=0,
                stdout="== Flash 结构摘要 ==\nEF_PIN: 存在\n",
                stderr="",
            )
        ]
        screen = build_screen(app)
        screen.action_extract_structure()

        self.assertEqual(len(app.run_calls), 1)
        call = app.run_calls[0]
        argv = call["argv"]
        self.assertEqual(
            argv[:3], [sys.executable, "-m", "picokey_tools.flash_extract"]
        )
        self.assertEqual(argv[3], str(backup))
        self.assertIn("--structure-only", argv)
        self.assertIn("--json", argv)
        self.assertNotIn("-o", argv)
        self.assertNotIn("--pin-env", argv)
        self.assert_no_forbidden_args(argv)
        self.assertTrue(call["capture"])
        self.assertFalse(call["interactive"])
        self.assertIsNone(call["stdin_data"])

        self.assertEqual(len(app.backend.extract_calls), 1)
        self.assertEqual(app.backend.extract_calls[0][0], str(backup))
        self.assertTrue(app.backend.extract_calls[0][1]["structure_only"])
        self.assertTrue(app.backend.extract_calls[0][1]["json_output"])

        self.assertEqual(len(app.pushed), 1)
        shown = app.pushed[0]
        self.assertIsInstance(shown, TextViewScreen)
        self.assertIn("Flash 结构摘要", shown.text)
        self.assertIn("Flash 结构查看完成", app.notification_text)

    def test_structure_only_helper_fallback_and_failure_redaction(self):
        backup = self.make_file("backup.bin")
        backend = FakeBackend(expose_helpers=False)
        app = FakeApp(backend)
        app.form_responses = [{"backup": str(backup), "json": False}]
        app.run_results = [
            CommandResult(
                returncode=1,
                error="命令退出码 1: secret=TOPSECRET",
            )
        ]
        screen = build_screen(app)
        screen.action_extract_structure()

        self.assertEqual(len(app.run_calls), 1)
        argv = app.run_calls[0]["argv"]
        self.assertIn(str(backup), argv)
        self.assertIn("--structure-only", argv)
        self.assertNotIn("--json", argv)
        self.assertTrue(app.run_calls[0]["capture"])
        self.assertEqual(app.pushed, [])
        self.assertIn("Flash 结构查看失败", app.notification_text)
        self.assertIn("退出码 1", app.notification_text)
        self.assertNotIn("TOPSECRET", app.notification_text)

    def test_structure_only_cancel_and_validation(self):
        backup = self.make_file("backup.bin")
        wrong = self.make_file("wrong.txt")

        app = FakeApp()
        screen = build_screen(app)
        screen.action_extract_structure()
        self.assertEqual(app.run_calls, [])
        self.assertIn("取消", app.notification_text)

        for response, expected in (
            ({"backup": str(self.tmp / "missing.bin"), "json": False}, "不存在"),
            ({"backup": str(wrong), "json": False}, "扩展名"),
            ({"backup": "", "json": False}, "不能为空"),
        ):
            with self.subTest(response=response):
                app = FakeApp()
                app.form_responses = [response]
                screen = build_screen(app)
                screen.action_extract_structure()
                self.assertEqual(app.run_calls, [])
                self.assertIn(expected, app.notification_text)
                self.assertTrue(
                    any(level == "error" for _t, level in app.notifications)
                )

        # 空输出也显示提示，不崩溃
        app = FakeApp()
        app.form_responses = [{"backup": str(backup), "json": False}]
        app.run_results = [CommandResult(returncode=0, stdout="", stderr="")]
        screen = build_screen(app)
        screen.action_extract_structure()
        self.assertEqual(len(app.pushed), 1)
        self.assertIn("未返回结构概要输出", app.pushed[0].text)


# ---------------------------------------------------------------------------
# Flash 凭据提取
# ---------------------------------------------------------------------------
class ExtractCredentialsTests(OfflineTestBase):
    def test_extract_interactive_no_capture_and_no_leak(self):
        backup = self.make_file("backup.bin")
        out = self.tmp / "extracted.json"
        app = FakeApp()
        app.form_responses = [
            {"backup": str(backup), "output": str(out), "json": True}
        ]
        app.confirm_responses = [True]
        app.run_results = [
            CommandResult(
                returncode=0,
                stdout="FOUND PIN: 123456\nsecret=JBSWY3DPEHPK3PXP\n",
                stderr="PIN: 654321",
            )
        ]
        screen = build_screen(app)
        screen.action_extract_credentials()

        self.assertEqual(len(app.confirm_calls), 1)
        confirm_msg = app.confirm_calls[0]["message"]
        self.assertIn("隐藏输入", confirm_msg)
        self.assertIn("私钥", confirm_msg)
        self.assertIn("0600", confirm_msg)
        self.assertIn(str(out), confirm_msg)

        self.assertEqual(len(app.run_calls), 1)
        call = app.run_calls[0]
        argv = call["argv"]
        self.assertEqual(
            argv[:3], [sys.executable, "-m", "picokey_tools.flash_extract"]
        )
        self.assertIn(str(backup), argv)
        self.assertIn("-o", argv)
        self.assertEqual(argv[argv.index("-o") + 1], str(out))
        self.assertEqual(argv.count(str(out)), 1)
        self.assertIn("--json", argv)
        self.assertNotIn("--structure-only", argv)
        self.assert_no_forbidden_args(argv)
        self.assertTrue(call["interactive"])
        self.assertFalse(call["capture"])
        self.assertIsNone(call["stdin_data"])

        self.assertEqual(len(app.backend.extract_calls), 1)
        self.assertFalse(app.backend.extract_calls[0][1]["structure_only"])
        self.assertEqual(app.backend.extract_calls[0][1]["output"], str(out))

        self.assertEqual(app.pushed, [])
        self.assertIn(str(out), app.notification_text)
        self.assertIn("0600", app.notification_text)
        self.assert_not_leaked(
            app, "123456", "JBSWY3DPEHPK3PXP", "654321", "FOUND PIN"
        )

    def test_extract_confirm_cancel_does_not_run(self):
        backup = self.make_file("backup.bin")
        out = self.tmp / "extracted.txt"
        app = FakeApp()
        app.form_responses = [{"backup": str(backup), "output": str(out), "json": False}]
        app.confirm_responses = [False]
        screen = build_screen(app)
        screen.action_extract_credentials()
        self.assertEqual(app.run_calls, [])
        self.assertIn("取消", app.notification_text)

    def test_extract_existing_output_requires_second_confirm(self):
        backup = self.make_file("backup.bin")
        out = self.make_file("existing.txt", b"old")
        for responses, expect_run in (([True, False], False), ([True, True], True)):
            with self.subTest(responses=responses):
                app = FakeApp()
                app.form_responses = [
                    {"backup": str(backup), "output": str(out), "json": False}
                ]
                app.confirm_responses = list(responses)
                screen = build_screen(app)
                screen.action_extract_credentials()
                self.assertEqual(len(app.confirm_calls), 2)
                self.assertIn("已存在", app.confirm_calls[1]["message"])
                self.assertEqual(len(app.run_calls), 1 if expect_run else 0)
                if not expect_run:
                    self.assertIn("取消", app.notification_text)

    def test_extract_validation_errors(self):
        backup = self.make_file("backup.bin")
        wrong = self.make_file("wrong.txt")
        link = self.tmp / "link.out"
        os.symlink(str(backup), str(link))
        cases = (
            ({"output": ""}, "不能为空"),
            ({"output": str(self.tmp / "nope" / "out.txt")}, "父目录"),
            ({"output": str(link)}, "符号链接"),
            ({"output": str(backup)}, "不能与输入文件相同"),
            ({"output": str(self.tmp / "ok.txt"), "backup": str(wrong)}, "扩展名"),
            (
                {"output": str(self.tmp / "ok.txt"), "backup": str(self.tmp / "missing.bin")},
                "不存在",
            ),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                values = {
                    "backup": str(backup),
                    "output": str(self.tmp / "out.txt"),
                    "json": False,
                }
                values.update(overrides)
                app = FakeApp()
                app.form_responses = [values]
                screen = build_screen(app)
                screen.action_extract_credentials()
                self.assertEqual(app.run_calls, [])
                self.assertEqual(app.confirm_calls, [])
                self.assertIn(expected, app.notification_text)

    def test_extract_pin_failure_hint_and_redaction(self):
        backup = self.make_file("backup.bin")
        out = self.tmp / "out.txt"
        app = FakeApp()
        app.form_responses = [{"backup": str(backup), "output": str(out), "json": False}]
        app.confirm_responses = [True]
        app.run_results = [
            CommandResult(returncode=2, error="PIN: secret-pin-value")
        ]
        screen = build_screen(app)
        screen.action_extract_credentials()
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(app.run_calls[0]["interactive"], True)
        self.assertEqual(app.run_calls[0]["capture"], False)
        self.assertIn("PIN", app.notification_text)
        self.assertIn("退出码 2", app.notification_text)
        self.assertNotIn("secret-pin-value", app.notification_text)


# ---------------------------------------------------------------------------
# 跨设备迁移
# ---------------------------------------------------------------------------
class ImportTests(OfflineTestBase):
    def test_import_from_backup_full(self):
        old = self.make_file("old.bin")
        target = self.make_file("target.bin")
        out = self.tmp / "patched.bin"
        uf2 = self.tmp / "patched.uf2"
        app = FakeApp()
        app.form_responses = [
            {
                "source_type": "from-backup",
                "source_path": str(old),
                "target_backup": str(target),
                "only": "oath",
                "output": str(out),
                "uf2": str(uf2),
                "dry_run": False,
            }
        ]
        app.confirm_responses = [True]
        app.run_results = [
            CommandResult(
                returncode=0,
                stdout="secret=TOP-SECRET\nPIN: 999999\n",
                stderr="stderr-secret",
            )
        ]
        screen = build_screen(app)
        screen.action_import()

        self.assertEqual(len(app.confirm_calls), 1)
        confirm_msg = app.confirm_calls[0]["message"]
        for expected in (
            "同一块新设备",
            "敏感",
            "PIN",
            "access code",
            "不会自动执行",
            "0600",
            str(out),
            str(uf2),
        ):
            self.assertIn(expected, confirm_msg)

        self.assertEqual(len(app.run_calls), 1)
        call = app.run_calls[0]
        argv = call["argv"]
        self.assertEqual(
            argv[:3],
            [sys.executable, "-m", "picokey_tools.credential_import"],
        )
        self.assertIn("--from-backup", argv)
        self.assertEqual(argv[argv.index("--from-backup") + 1], str(old))
        self.assertNotIn("--from-json", argv)
        self.assertIn("--target-backup", argv)
        self.assertEqual(argv[argv.index("--target-backup") + 1], str(target))
        self.assertIn("-o", argv)
        self.assertEqual(argv[argv.index("-o") + 1], str(out))
        self.assertEqual(argv.count(str(out)), 1)
        self.assertIn("--uf2", argv)
        self.assertEqual(argv[argv.index("--uf2") + 1], str(uf2))
        self.assertIn("--only", argv)
        self.assertEqual(argv[argv.index("--only") + 1], "oath")
        self.assertNotIn("--dry-run", argv)
        self.assertEqual(argv.count(str(old)), 1)
        self.assertEqual(argv.count(str(target)), 1)
        self.assert_no_forbidden_args(argv)
        self.assertTrue(call["interactive"])
        self.assertFalse(call["capture"])
        self.assertIsNone(call["stdin_data"])

        self.assertEqual(len(app.backend.import_calls), 1)
        recorded = app.backend.import_calls[0]
        self.assertEqual(recorded["from_backup"], str(old))
        self.assertIsNone(recorded["from_json"])
        self.assertEqual(recorded["only"], "oath")
        self.assertEqual(recorded["output"], str(out))
        self.assertEqual(recorded["uf2"], str(uf2))

        self.assertEqual(app.pushed, [])
        self.assertIn(str(out), app.notification_text)
        self.assertIn(str(uf2), app.notification_text)
        self.assertIn("0600", app.notification_text)
        self.assertIn("未自动执行恢复", app.notification_text)
        self.assert_not_leaked(app, "TOP-SECRET", "999999", "stderr-secret")

    def test_import_from_json_dry_run(self):
        creds = self.make_file("creds.json", b"{}")
        target = self.make_file("target.bin")
        out = self.make_file("patched.bin", b"old-output")
        app = FakeApp()
        app.form_responses = [
            {
                "source_type": "from-json",
                "source_path": str(creds),
                "target_backup": str(target),
                "only": "all",
                "output": str(out),
                "uf2": "",
                "dry_run": True,
            }
        ]
        app.confirm_responses = [True]
        app.run_results = [CommandResult(returncode=0, stdout="summary", stderr="")]
        screen = build_screen(app)
        screen.action_import()

        # dry-run 即使输出路径已存在，也不弹覆盖确认。
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertIn("--dry-run", app.confirm_calls[0]["message"])
        self.assertEqual(len(app.run_calls), 1)
        argv = app.run_calls[0]["argv"]
        self.assertEqual(
            argv[:3],
            [sys.executable, "-m", "picokey_tools.credential_import"],
        )
        self.assertIn("--from-json", argv)
        self.assertEqual(argv[argv.index("--from-json") + 1], str(creds))
        self.assertNotIn("--from-backup", argv)
        self.assertIn("--dry-run", argv)
        self.assertNotIn("--uf2", argv)
        self.assertIn("--only", argv)
        self.assertEqual(argv[argv.index("--only") + 1], "all")
        self.assertEqual(argv[argv.index("--target-backup") + 1], str(target))
        self.assertEqual(argv[argv.index("-o") + 1], str(out))
        self.assert_no_forbidden_args(argv)
        self.assertTrue(app.run_calls[0]["interactive"])
        self.assertFalse(app.run_calls[0]["capture"])
        self.assertIn("dry-run", app.notification_text)
        self.assertIn("未写入", app.notification_text)
        self.assertEqual(app.backend.import_calls[0]["from_json"], str(creds))
        self.assertIsNone(app.backend.import_calls[0]["from_backup"])
        self.assertTrue(app.backend.import_calls[0]["dry_run"])

    def test_import_cancel_and_overwrite_confirm(self):
        old = self.make_file("old.bin")
        target = self.make_file("target.bin")
        out = self.tmp / "patched.bin"
        base_values = {
            "source_type": "from-backup",
            "source_path": str(old),
            "target_backup": str(target),
            "only": "resident",
            "output": str(out),
            "uf2": "",
            "dry_run": False,
        }
        for responses, expected_confirm_calls, expect_run in (
            ([False], 1, False),
            ([True, False], 2, False),
            ([True, True], 2, True),
        ):
            with self.subTest(responses=responses):
                # 所有场景都让输出文件已存在，以覆盖覆盖确认分支。
                out.write_bytes(b"existing")
                app = FakeApp()
                app.form_responses = [dict(base_values)]
                app.confirm_responses = list(responses)
                screen = build_screen(app)
                screen.action_import()
                self.assertEqual(len(app.confirm_calls), expected_confirm_calls)
                self.assertEqual(len(app.run_calls), 1 if expect_run else 0)
                if not expect_run:
                    self.assertIn("取消", app.notification_text)
                if expected_confirm_calls == 2:
                    self.assertIn("已存在", app.confirm_calls[1]["message"])

    def test_import_validation_errors(self):
        old = self.make_file("old.bin")
        target = self.make_file("target.bin")
        creds = self.make_file("creds.json", b"{}")
        wrong = self.make_file("wrong.txt")
        link = self.tmp / "link.bin"
        os.symlink(str(target), str(link))
        base = {
            "source_type": "from-backup",
            "source_path": str(old),
            "target_backup": str(target),
            "only": "all",
            "output": str(self.tmp / "patched.bin"),
            "uf2": "",
            "dry_run": False,
        }
        cases = (
            ({"source_type": "bad"}, "from-backup"),
            ({"source_path": str(wrong)}, "扩展名"),
            ({"source_path": str(self.tmp / "missing.bin")}, "不存在"),
            ({"source_type": "from-json", "source_path": str(old)}, "扩展名"),
            (
                {"source_type": "from-json", "source_path": str(self.tmp / "missing.json")},
                "不存在",
            ),
            ({"target_backup": str(self.tmp / "missing.bin")}, "不存在"),
            ({"target_backup": str(wrong)}, "扩展名"),
            ({"source_path": str(target), "target_backup": str(target)}, "同一个文件"),
            ({"only": "bad"}, "only"),
            ({"output": ""}, "不能为空"),
            ({"output": str(self.tmp / "patched.txt")}, "扩展名"),
            ({"output": str(target)}, "不能与输入文件相同"),
            ({"output": str(link)}, "符号链接"),
            ({"output": str(self.tmp / "nope" / "patched.bin")}, "父目录"),
            ({"uf2": str(self.tmp / "p.txt")}, "扩展名"),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                values = dict(base)
                values.update(overrides)
                app = FakeApp()
                app.form_responses = [values]
                screen = build_screen(app)
                screen.action_import()
                self.assertEqual(app.run_calls, [])
                self.assertEqual(app.confirm_calls, [])
                self.assertIn(expected, app.notification_text)
                self.assertTrue(
                    any(level == "error" for _t, level in app.notifications)
                )

    def test_import_helper_fallback(self):
        creds = self.make_file("creds.json", b"{}")
        target = self.make_file("target.bin")
        out = self.tmp / "patched.bin"
        backend = FakeBackend(expose_helpers=False)
        app = FakeApp(backend)
        app.form_responses = [
            {
                "source_type": "from-json",
                "source_path": str(creds),
                "target_backup": str(target),
                "only": "resident",
                "output": str(out),
                "uf2": "",
                "dry_run": False,
            }
        ]
        app.confirm_responses = [True]
        screen = build_screen(app)
        screen.action_import()
        self.assertEqual(len(app.run_calls), 1)
        argv = app.run_calls[0]["argv"]
        self.assertEqual(
            argv[:3],
            [sys.executable, "-m", "picokey_tools.credential_import"],
        )
        self.assertEqual(argv[argv.index("--from-json") + 1], str(creds))
        self.assertEqual(argv[argv.index("-o") + 1], str(out))
        self.assertEqual(argv[argv.index("--only") + 1], "resident")


# ---------------------------------------------------------------------------
# PIN 离线审计
# ---------------------------------------------------------------------------
class PinAuditTests(OfflineTestBase):
    def test_probe_status_display_and_refresh(self):
        app = FakeApp()
        screen = build_screen(app)
        screen.on_enter()
        labels = [item["label"] for item in screen.items]
        self.assertTrue(any("0.1.0" in label and "sha-ni" in label for label in labels))
        self.assertEqual(app.run_calls, [])
        self.assertIn("0.1.0", screen.pin_audit_summary())
        self.assertIn("sha-ni", screen.pin_audit_summary())

        screen.action_probe_pin_audit()
        self.assertEqual(app.backend.probe_calls, 2)
        self.assertIn("PIN 审计后端", app.notification_text)
        self.assertIn("0.1.0", app.notification_text)
        self.assertIn("sha-ni", app.notification_text)

    def test_probe_failure_blocks_audit(self):
        backend = FakeBackend(
            status=PinAuditStatus(
                ok=False, version="", backend="unknown", error="未找到 picokey-pin-audit"
            )
        )
        app = FakeApp(backend)
        screen = build_screen(app)
        screen.on_enter()
        labels = [item["label"] for item in screen.items]
        self.assertTrue(any("未找到 picokey-pin-audit" in label for label in labels))
        screen.action_pin_audit()
        self.assertEqual(app.form_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("PIN 审计不可用", app.notification_text)
        self.assertIn("未找到 picokey-pin-audit", app.notification_text)

        backend2 = FakeBackend(probe_error=BackendError("探测进程失败"))
        app2 = FakeApp(backend2)
        screen2 = build_screen(app2)
        screen2.on_enter()
        self.assertIn("探测进程失败", screen2.pin_audit_summary())
        screen2.action_pin_audit()
        self.assertEqual(app2.run_calls, [])
        self.assertIn("PIN 审计不可用", app2.notification_text)

    def test_pin_audit_found_flow(self):
        backup = self.make_file("backup.bin")
        app = FakeApp()
        app.form_responses = [
            {"backup": str(backup), "threads": "4", "start": "0", "end": "999"}
        ]
        app.confirm_responses = [True]
        app.run_results = [
            CommandResult(
                returncode=0,
                stdout="FOUND PIN: 123456\n",
                stderr="progress done",
            )
        ]
        screen = build_screen(app)
        screen.action_pin_audit()

        # 表单不预填真实路径/参数
        self.assertEqual(len(app.form_calls), 1)
        fields = app.form_calls[0]["fields"]
        self.assertEqual(
            [field.name for field in fields], ["backup", "threads", "start", "end"]
        )
        for field in fields:
            self.assertIn(field.default, (None, ""))

        self.assertEqual(app.backend.require_calls, ["picokey-pin-audit"])
        self.assertEqual(len(app.confirm_calls), 1)
        confirm_msg = app.confirm_calls[0]["message"]
        for expected in (
            "0.1.0",
            "sha-ni",
            "自有",
            "授权",
            "敏感",
            "PIN",
            "不连接设备",
            "不写入备份",
            str(backup),
            "--threads 4",
        ):
            self.assertIn(expected, confirm_msg)

        self.assertEqual(len(app.run_calls), 1)
        call = app.run_calls[0]
        argv = call["argv"]
        self.assertEqual(
            argv,
            [
                "/fake/bin/picokey-pin-audit",
                "--threads",
                "4",
                "--start",
                "0",
                "--end",
                "999",
                str(backup),
            ],
        )
        self.assertEqual(argv.count(str(backup)), 1)
        self.assert_no_forbidden_args(argv)
        self.assertTrue(call["interactive"])
        self.assertFalse(call["capture"])
        self.assertIsNone(call["stdin_data"])

        self.assertEqual(len(app.backend.pin_audit_calls), 1)
        binary, backup_arg, kwargs = app.backend.pin_audit_calls[0]
        self.assertEqual(binary, "/fake/bin/picokey-pin-audit")
        self.assertEqual(backup_arg, str(backup))
        self.assertEqual(kwargs["threads"], 4)
        self.assertEqual(kwargs["start"], 0)
        self.assertEqual(kwargs["end"], 999)

        self.assertEqual(app.pushed, [])
        self.assertIn("已找到 PIN", app.notification_text)
        self.assertIn("退出码 0", app.notification_text)
        self.assert_not_leaked(app, "123456", "FOUND PIN", "progress done")

    def test_pin_audit_optional_args_omitted_when_empty(self):
        backup = self.make_file("backup.bin")
        for values in (
            {"backup": str(backup), "threads": "", "start": "", "end": ""},
            {"backup": str(backup)},
        ):
            with self.subTest(values=values):
                app = FakeApp()
                app.form_responses = [values]
                app.confirm_responses = [True]
                screen = build_screen(app)
                screen.action_pin_audit()
                self.assertEqual(len(app.run_calls), 1)
                argv = app.run_calls[0]["argv"]
                self.assertEqual(
                    argv, ["/fake/bin/picokey-pin-audit", str(backup)]
                )
                self.assertNotIn("--threads", argv)
                self.assertNotIn("--start", argv)
                self.assertNotIn("--end", argv)
                self.assert_no_forbidden_args(argv)

    def test_pin_audit_exit_code_mapping(self):
        backup = self.make_file("backup.bin")
        cases = (
            (2, "命令退出码 2", "未找到 PIN", "info"),
            (130, "命令退出码 130", "中断", "warn"),
            (1, "错误: 格式错误", "退出码 1", "error"),
            (0, None, "已找到 PIN", "warn"),
        )
        for rc, error, expected, expected_level in cases:
            with self.subTest(rc=rc):
                app = FakeApp()
                app.form_responses = [
                    {"backup": str(backup), "threads": "", "start": "", "end": ""}
                ]
                app.confirm_responses = [True]
                app.run_results = [
                    CommandResult(returncode=rc, stdout="FOUND PIN: 777777\n", error=error)
                ]
                screen = build_screen(app)
                screen.action_pin_audit()
                self.assertEqual(len(app.run_calls), 1)
                self.assertIn(expected, app.notification_text)
                self.assertIn(f"退出码 {rc}", app.notification_text)
                last_text, last_level = app.notifications[-1]
                self.assertEqual(last_level, expected_level)
                self.assert_not_leaked(app, "777777", "FOUND PIN")

    def test_pin_audit_cancel_no_run(self):
        backup = self.make_file("backup.bin")
        app = FakeApp()
        app.form_responses = [
            {"backup": str(backup), "threads": "", "start": "", "end": ""}
        ]
        app.confirm_responses = [False]
        screen = build_screen(app)
        screen.action_pin_audit()
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.run_calls, [])
        self.assertIn("取消", app.notification_text)

    def test_pin_audit_form_cancel_no_run(self):
        app = FakeApp()
        screen = build_screen(app)
        screen.action_pin_audit()
        self.assertEqual(len(app.form_calls), 1)
        self.assertEqual(app.run_calls, [])

    def test_pin_audit_validation_errors(self):
        backup = self.make_file("backup.bin")
        wrong = self.make_file("wrong.txt")
        cases = (
            ({"backup": str(self.tmp / "missing.bin")}, "不存在"),
            ({"backup": str(wrong)}, "扩展名"),
            ({"backup": ""}, "不能为空"),
            ({"threads": "0"}, "1-256"),
            ({"threads": "257"}, "1-256"),
            ({"threads": "abc"}, "整数"),
            ({"start": "-1"}, "非负"),
            ({"end": "-5"}, "非负"),
            ({"start": "10", "end": "5"}, "不能大于"),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                values = {
                    "backup": str(backup),
                    "threads": "",
                    "start": "",
                    "end": "",
                }
                values.update(overrides)
                app = FakeApp()
                app.form_responses = [values]
                screen = build_screen(app)
                screen.action_pin_audit()
                self.assertEqual(app.run_calls, [])
                self.assertEqual(app.confirm_calls, [])
                self.assertIn(expected, app.notification_text)
                self.assertTrue(
                    any(level == "error" for _t, level in app.notifications)
                )

    def test_pin_audit_missing_binary_error(self):
        backup = self.make_file("backup.bin")
        backend = FakeBackend(
            require_script_error=BackendError("未找到脚本 picokey-pin-audit（已检查 PATH）")
        )
        app = FakeApp(backend)
        app.form_responses = [
            {"backup": str(backup), "threads": "", "start": "", "end": ""}
        ]
        screen = build_screen(app)
        screen.action_pin_audit()
        self.assertEqual(app.run_calls, [])
        self.assertEqual(app.confirm_calls, [])
        self.assertIn("picokey-pin-audit", app.notification_text)

    def test_pin_audit_helper_fallback(self):
        backup = self.make_file("backup.bin")
        backend = FakeBackend(expose_helpers=False)
        app = FakeApp(backend)
        app.form_responses = [
            {"backup": str(backup), "threads": "2", "start": "3", "end": "9"}
        ]
        app.confirm_responses = [True]
        screen = build_screen(app)
        screen.action_pin_audit()
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(
            app.run_calls[0]["argv"],
            [
                "/fake/bin/picokey-pin-audit",
                "--threads",
                "2",
                "--start",
                "3",
                "--end",
                "9",
                str(backup),
            ],
        )


if __name__ == "__main__":
    unittest.main()
