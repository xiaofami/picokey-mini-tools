"""T4: OATH / TOTP / HOTP 屏幕离线单元测试。

使用 fake App / fake backend / fake run_external 返回预设输出，不访问真实
读卡器、设备或网络，也不依赖 fido2/pyscard/curses。
"""
from __future__ import annotations

import ast
import json
import unittest
from pathlib import Path
from unittest import mock

from picokey_tools.tui_backend import BackendError, CommandResult
from picokey_tools.tui_screens_oath import (
    MENU_LABEL,
    OathScreen,
    add_form_fields,
    build_screen,
    describe_oath_error,
)
from picokey_tools.tui_ui import Screen

ROOT = Path(__file__).resolve().parent.parent
SOURCE_PATH = ROOT / "src" / "picokey_tools" / "tui_screens_oath.py"

INFO_TEXT = (
    "OATH 应用版本: 5.7\n"
    "设备名: TESTCARD\n"
    "Access code 保护: 是\n"
    "OATH 账户数量: 2\n"
)

TOTP_ACCOUNT = {"name": "GitHub:alice", "type": "TOTP", "algo": "SHA1"}
HOTP_ACCOUNT = {"name": "Site", "type": "HOTP", "algo": "SHA256"}


def ok(stdout: str = "") -> CommandResult:
    return CommandResult(returncode=0, stdout=stdout, stderr="")


def fail(stderr: str = "错误: 失败", rc: int = 1, error: str = None) -> CommandResult:
    if error is None:
        error = f"命令退出码 {rc}: {stderr}"
    return CommandResult(returncode=rc, stdout="", stderr=stderr, error=error)


def list_json(accounts):
    return json.dumps(accounts, ensure_ascii=False)


class FakeOathBackend:
    def __init__(self, script: str = "/fake/bin/picokey-oath", script_error=None):
        self.script = script
        self.script_error = script_error
        self.require_calls = []

    def require_script(self, name):
        self.require_calls.append(name)
        if self.script_error is not None:
            raise self.script_error
        return self.script


class FakeApp:
    """记录 run_external/prompt_form/confirm/notify，不触碰真实设备。"""

    def __init__(
        self,
        results=None,
        forms=None,
        confirms=None,
        backend=None,
        clock=None,
    ):
        self.backend = backend if backend is not None else FakeOathBackend()
        self.results = list(results or [])
        self.forms = list(forms or [])
        self.confirms = list(confirms or [])
        self.external_calls = []
        self.form_calls = []
        self.confirm_calls = []
        self.notices = []
        self.status = ""
        self.pop_called = 0
        self.quit_called = 0
        self.stack = []
        self.now = 1000.0
        self.clock = clock or (lambda: self.now)
        self.size_value = (24, 80)

    def notify(self, text, level="info"):
        self.notices.append((level, str(text)))

    def set_status(self, text):
        self.status = str(text)

    def run_external(
        self,
        argv,
        *,
        stdin_data=None,
        interactive=True,
        capture=False,
        warning=None,
        **kwargs,
    ):
        self.external_calls.append(
            {
                "argv": list(argv),
                "stdin_data": stdin_data,
                "interactive": bool(interactive),
                "capture": bool(capture),
                "warning": warning,
                "kwargs": dict(kwargs),
            }
        )
        if not self.results:
            return ok("")
        item = self.results.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(argv, stdin_data)
        return item

    def prompt_form(self, title, fields):
        self.form_calls.append({"title": title, "fields": list(fields)})
        if not self.forms:
            return None
        item = self.forms.pop(0)
        if callable(item):
            return item(title, fields)
        return item

    def confirm(self, title, message, *, require_text=None):
        self.confirm_calls.append(
            {"title": title, "message": message, "require_text": require_text}
        )
        if not self.confirms:
            return False
        return bool(self.confirms.pop(0))

    def pop(self):
        self.pop_called += 1

    def quit(self):
        self.quit_called += 1

    def push(self, screen):
        self.stack.append(screen)
        return screen

    def size(self):
        return self.size_value


class FakeWindow:
    def __init__(self, height=24, width=80):
        self.height = height
        self.width = width
        self.cells = []

    def getmaxyx(self):
        return (self.height, self.width)

    def erase(self):
        self.cells = []

    def addstr(self, y, x, text, attr=None):
        if y < 0 or y >= self.height or x < 0 or x >= self.width:
            raise RuntimeError("out of bounds")
        self.cells.append((y, x, str(text)))

    def refresh(self):
        pass

    def text(self):
        return "\n".join(text for _y, _x, text in sorted(self.cells))


def assert_no_secret_in_argv_and_notices(testcase, app, secrets):
    for call in app.external_calls:
        joined = " ".join(str(a) for a in call["argv"])
        testcase.assertNotIn("PICOKEY_OATH_CODE", joined)
        testcase.assertNotIn("env", call["kwargs"])
        for secret in secrets:
            testcase.assertNotIn(secret, joined)
    for _level, note in app.notices:
        for secret in secrets:
            testcase.assertNotIn(secret, note)


class ModuleContractTests(unittest.TestCase):
    def test_menu_label_build_screen_and_no_heavy_imports(self):
        self.assertEqual(MENU_LABEL, "OATH / TOTP / HOTP")
        app = FakeApp()
        screen = build_screen(app)
        self.assertIsInstance(screen, OathScreen)
        self.assertIsInstance(screen, Screen)
        self.assertEqual(screen.title, MENU_LABEL)
        source = SOURCE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        top_imports = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_imports.add(node.module.split(".")[0])
        self.assertFalse({"curses", "fido2", "smartcard"} & top_imports)


class RefreshTests(unittest.TestCase):
    def test_refresh_parses_info_and_list_with_access_code_stdin(self):
        accounts = [TOTP_ACCOUNT, HOTP_ACCOUNT]
        app = FakeApp(results=[ok(INFO_TEXT), ok(list_json(accounts))])
        screen = OathScreen(app)
        screen.access_code = "AC-SECRET-1"
        self.assertTrue(screen.refresh())
        self.assertEqual(len(app.external_calls), 2)
        info_call, list_call = app.external_calls
        self.assertEqual(info_call["argv"][0], "/fake/bin/picokey-oath")
        self.assertIn("--access-code-stdin", info_call["argv"])
        self.assertIn("info", info_call["argv"])
        self.assertNotIn("--access-code", info_call["argv"])
        self.assertTrue(info_call["interactive"])
        self.assertTrue(info_call["capture"])
        self.assertEqual(info_call["stdin_data"], "AC-SECRET-1\n")
        self.assertEqual(list_call["argv"][0], "/fake/bin/picokey-oath")
        self.assertIn("--access-code-stdin", list_call["argv"])
        self.assertEqual(list_call["argv"][-2:], ["list", "--json"])
        self.assertEqual(list_call["stdin_data"], "AC-SECRET-1\n")
        self.assertEqual(app.backend.require_calls, ["picokey-oath"])
        assert_no_secret_in_argv_and_notices(self, app, ["AC-SECRET-1"])
        # stdin 确实包含 access code 用于脚本验证，但不进入 argv/env/日志。
        text = "\n".join(screen.build_lines())
        self.assertIn("5.7", text)
        self.assertIn("TESTCARD", text)
        self.assertIn("Access code 保护：是", text)
        self.assertIn("账户数量：2", text)
        self.assertIn("GitHub:alice", text)
        self.assertIn("[TOTP]", text)
        self.assertIn("[HOTP]", text)
        self.assertIn("SHA1", text)
        self.assertIn("SHA256", text)
        self.assertIn("位数：未知（生成后确定）", text)
        self.assertIn("内存 access code：已设置", text)
        self.assertEqual(len(screen.accounts), 2)

    def test_refresh_without_access_code_sends_empty_first_line(self):
        for code in (None, ""):
            app = FakeApp(results=[ok(INFO_TEXT), ok("[]")])
            screen = OathScreen(app)
            screen.access_code = code
            self.assertTrue(screen.refresh())
            for call in app.external_calls:
                self.assertIn("--access-code-stdin", call["argv"])
                self.assertNotIn("--access-code", call["argv"])
                self.assertEqual(call["stdin_data"], "\n")
                joined = " ".join(call["argv"])
                self.assertNotIn("PICOKEY_OATH_CODE", joined)

    def test_refresh_failure_retry_and_script_missing(self):
        app = FakeApp(
            results=[
                fail("错误: 未发现 PC/SC 读卡器。请先运行 sudo ./scripts/setup-ccid.sh")
            ]
        )
        screen = OathScreen(app)
        screen.access_code = "AC-RETRY-1"
        self.assertFalse(screen.refresh())
        self.assertEqual(len(app.external_calls), 1)
        text = "\n".join(screen.build_lines())
        self.assertIn("未发现 PC/SC 读卡器", text)
        self.assertIn("按 r 重试", text)
        assert_no_secret_in_argv_and_notices(self, app, ["AC-RETRY-1"])
        # 可重试：r 键再次加载成功
        app.results = [ok(INFO_TEXT), ok(list_json([TOTP_ACCOUNT]))]
        screen.handle_key("r")
        self.assertEqual(len(app.external_calls), 3)
        text2 = "\n".join(screen.build_lines())
        self.assertIn("GitHub:alice", text2)
        self.assertNotIn("应用信息加载失败", text2)

        # list 失败：info 保留，显示列表错误
        app2 = FakeApp(
            results=[
                ok(INFO_TEXT),
                fail("错误: 设备返回的 access code 校验结果不匹配。"),
            ]
        )
        screen2 = OathScreen(app2)
        screen2.access_code = "AC-RETRY-2"
        self.assertFalse(screen2.refresh())
        text3 = "\n".join(screen2.build_lines())
        self.assertIn("TESTCARD", text3)
        self.assertIn("access code 错误", text3)
        self.assertIn("按 r 重试", text3)

        # list JSON 畸形
        app3 = FakeApp(results=[ok(INFO_TEXT), ok("not-json")])
        screen3 = OathScreen(app3)
        self.assertFalse(screen3.refresh())
        self.assertIn("账户列表解析失败", "\n".join(screen3.build_lines()))

        # 脚本缺失：不调用 run_external
        backend = FakeOathBackend(
            script_error=BackendError("未找到脚本 picokey-oath（已检查 仓库 scripts/、PATH）")
        )
        app4 = FakeApp(results=[ok(INFO_TEXT)], backend=backend)
        screen4 = OathScreen(app4)
        self.assertFalse(screen4.refresh())
        self.assertEqual(app4.external_calls, [])
        text4 = "\n".join(screen4.build_lines())
        self.assertIn("未找到脚本 picokey-oath", text4)
        self.assertIn("按 r 重试", text4)

        # run_external 异常不崩溃
        app5 = FakeApp(results=[RuntimeError("外部调用失败 boom")])
        screen5 = OathScreen(app5)
        self.assertFalse(screen5.refresh())
        self.assertIn("boom", "\n".join(screen5.build_lines()))

    def test_on_enter_loads_and_on_leave_clears_memory(self):
        app = FakeApp(results=[ok(INFO_TEXT), ok(list_json([TOTP_ACCOUNT]))])
        screen = OathScreen(app)
        screen.on_enter()
        self.assertEqual(len(app.external_calls), 2)
        screen.access_code = "AC-LEAVE-1"
        screen.active_code = {
            "name": "GitHub:alice",
            "code": "123456",
            "type": "TOTP",
            "deadline": 1005.0,
        }
        screen.known_digits["GitHub:alice"] = 6
        screen.touch_names.add("GitHub:alice")
        screen.on_leave()
        self.assertIsNone(screen.access_code)
        self.assertIsNone(screen.active_code)
        self.assertEqual(screen.known_digits, {})
        self.assertEqual(screen.touch_names, set())
        self.assertEqual(screen.accounts, [])
        self.assertEqual(screen.info, {})
        for name, value in vars(screen).items():
            if name == "access_code":
                continue
            if isinstance(value, str):
                self.assertNotIn("AC-LEAVE-1", value)


class AccessCodeTests(unittest.TestCase):
    def test_access_code_form_hidden_update_and_clear(self):
        app = FakeApp(
            forms=[{"access_code": "AC-FORM-1"}],
            results=[ok(INFO_TEXT), ok("[]"), ok(INFO_TEXT), ok("[]")],
        )
        screen = OathScreen(app)
        self.assertTrue(screen.set_access_code_form())
        self.assertEqual(len(app.form_calls), 1)
        fields = app.form_calls[0]["fields"]
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0].name, "access_code")
        self.assertEqual(fields[0].kind, "secret")
        self.assertIn(fields[0].default, (None, ""))
        self.assertEqual(screen.access_code, "AC-FORM-1")
        self.assertEqual(len(app.external_calls), 2)
        for call in app.external_calls:
            self.assertNotIn("AC-FORM-1", " ".join(call["argv"]))
            self.assertEqual(call["stdin_data"], "AC-FORM-1\n")
        for _level, note in app.notices:
            self.assertNotIn("AC-FORM-1", note)

        # 留空表单 -> 清除内存 access code；后续调用发送空行
        app.forms = [{"access_code": ""}]
        app.results = [ok(INFO_TEXT), ok("[]")]
        self.assertTrue(screen.set_access_code_form())
        self.assertIsNone(screen.access_code)
        self.assertEqual(app.external_calls[-1]["stdin_data"], "\n")

        # 取消不改内存值
        app.forms = [None]
        screen.access_code = "AC-KEEP-1"
        self.assertFalse(screen.set_access_code_form())
        self.assertEqual(screen.access_code, "AC-KEEP-1")

        # c 键清除
        app.notices.clear()
        screen.handle_key("c")
        self.assertIsNone(screen.access_code)
        self.assertTrue(any("已清除" in note for _lvl, note in app.notices))

    def test_clear_access_code_clears_active_code_and_notify_no_value(self):
        app = FakeApp()
        screen = OathScreen(app)
        screen.access_code = "AC-CLEAR-1"
        screen.active_code = {"name": "x", "code": "123456", "type": "TOTP"}
        screen.clear_access_code()
        self.assertIsNone(screen.access_code)
        self.assertIsNone(screen.active_code)
        for _lvl, note in app.notices:
            self.assertNotIn("AC-CLEAR-1", note)
            self.assertNotIn("123456", note)


class ListFilterTests(unittest.TestCase):
    def make_screen(self):
        accounts = [
            {"name": "GitHub:alice", "type": "TOTP", "algo": "SHA1"},
            {"name": "GitLab:bob", "type": "HOTP", "algo": "SHA256"},
            {"name": "Bank", "type": "TOTP", "algo": "SHA512"},
        ]
        app = FakeApp(results=[ok(INFO_TEXT), ok(list_json(accounts))])
        screen = OathScreen(app)
        screen.refresh()
        app.external_calls.clear()
        app.notices.clear()
        return app, screen

    def test_name_filter_case_insensitive_and_prompt_filter(self):
        app, screen = self.make_screen()
        screen.set_filter("git")
        names = [a["name"] for a in screen.filtered_accounts()]
        self.assertEqual(names, ["GitHub:alice", "GitLab:bob"])
        self.assertEqual(screen.selected_account()["name"], "GitHub:alice")
        text = "\n".join(screen.build_lines())
        self.assertIn("过滤：git", text)
        self.assertNotIn("Bank", text)
        self.assertIn("GitHub:alice", text)
        self.assertIn("GitLab:bob", text)

        # / 键通过表单修改过滤
        app.forms = [{"filter": "BANK"}]
        self.assertTrue(screen.prompt_filter())
        self.assertEqual(screen.filter_text, "BANK")
        self.assertEqual(
            [a["name"] for a in screen.filtered_accounts()], ["Bank"]
        )

        # 无匹配
        screen.set_filter("zzz-no-match")
        self.assertEqual(screen.filtered_accounts(), [])
        self.assertIsNone(screen.selected_account())
        text2 = "\n".join(screen.build_lines())
        self.assertIn("没有找到 OATH/TOTP 账户", text2)
        screen.set_filter("")
        self.assertEqual(len(screen.filtered_accounts()), 3)

    def test_selection_change_clears_active_code(self):
        app, screen = self.make_screen()
        screen.active_code = {
            "name": "GitHub:alice",
            "code": "123456",
            "type": "TOTP",
            "deadline": 1005.0,
        }
        screen.handle_key("down")
        self.assertEqual(screen.selected_account()["name"], "GitLab:bob")
        self.assertIsNone(screen.active_code)
        screen.handle_key("end")
        self.assertEqual(screen.selected_account()["name"], "Bank")
        screen.handle_key("home")
        self.assertEqual(screen.selected_account()["name"], "GitHub:alice")

        # 无账户时 Enter 提示，不调用外部命令
        screen.set_filter("zzz")
        screen.handle_key("enter")
        self.assertEqual(app.external_calls, [])
        self.assertIn("请先选择一个账户", screen.error)


class TotpHotpTests(unittest.TestCase):
    def make_totp_screen(self, extra_results=None, accounts=None):
        accounts = accounts or [TOTP_ACCOUNT]
        results = [ok(INFO_TEXT), ok(list_json(accounts))]
        results.extend(extra_results or [])
        app = FakeApp(results=results)
        screen = OathScreen(app)
        screen.access_code = "AC-TOTP-1"
        screen.refresh()
        app.external_calls.clear()
        app.notices.clear()
        return app, screen

    def test_totp_countdown_auto_refresh_and_stdin_reuse(self):
        app, screen = self.make_totp_screen(
            extra_results=[
                ok("GitHub:alice: 123456  [TOTP]  (剩余 5s)\n"),
                ok("GitHub:alice: 654321  [TOTP]  (剩余 30s)\n"),
            ]
        )
        app.now = 1000.0
        self.assertTrue(screen.generate_code())
        self.assertEqual(len(app.external_calls), 1)
        call = app.external_calls[0]
        argv = call["argv"]
        self.assertEqual(argv[0], "/fake/bin/picokey-oath")
        self.assertIn("--access-code-stdin", argv)
        self.assertIn("code", argv)
        self.assertIn("GitHub:alice", argv)
        self.assertIn("--period", argv)
        self.assertEqual(argv[argv.index("--period") + 1], "30")
        self.assertNotIn("--access-code", argv)
        self.assertNotIn("AC-TOTP-1", " ".join(argv))
        self.assertEqual(call["stdin_data"], "AC-TOTP-1\n")
        self.assertTrue(call["interactive"])
        self.assertTrue(call["capture"])
        assert_no_secret_in_argv_and_notices(self, app, ["AC-TOTP-1"])
        text = "\n".join(screen.build_lines())
        self.assertIn("123456", text)
        self.assertIn("[TOTP]", text)
        self.assertIn("(剩余 5s)", text)
        self.assertIn("位数：6", text)
        self.assertIn("可能需触摸设备", app.status)
        self.assertEqual(screen.remaining_now(), 5)
        for _level, note in app.notices:
            self.assertNotIn("123456", note)

        # 推进 3 秒：本地倒计时变化，但未到期不触发 code
        app.now = 1003.0
        self.assertEqual(screen.remaining_now(), 2)
        self.assertIn("(剩余 2s)", "\n".join(screen.build_lines()))
        screen.on_tick()
        self.assertEqual(len(app.external_calls), 1)

        # 到期：触发一次新的 code 调用，复用内存 access code
        app.now = 1005.0
        screen.on_tick()
        self.assertEqual(len(app.external_calls), 2)
        auto_call = app.external_calls[1]
        self.assertIn("code", auto_call["argv"])
        self.assertIn("GitHub:alice", auto_call["argv"])
        self.assertIn("--period", auto_call["argv"])
        self.assertEqual(auto_call["stdin_data"], "AC-TOTP-1\n")
        self.assertNotIn("AC-TOTP-1", " ".join(auto_call["argv"]))
        text2 = "\n".join(screen.build_lines())
        self.assertIn("654321", text2)
        self.assertIn("(剩余 30s)", text2)
        # 同一时刻继续 tick 不应重复调用
        screen.on_tick()
        screen.on_tick()
        self.assertEqual(len(app.external_calls), 2)
        assert_no_secret_in_argv_and_notices(self, app, ["AC-TOTP-1", "123456", "654321"])

    def test_totp_auto_refresh_failure_stops_and_manual_retry_works(self):
        app, screen = self.make_totp_screen(
            extra_results=[
                ok("GitHub:alice: 123456  [TOTP]  (剩余 5s)\n"),
                fail("错误: CONDITIONS_NOT_SATISFIED（条件不满足） (SW=6985)"),
                ok("GitHub:alice: 222333  [TOTP]  (剩余 30s)\n"),
            ]
        )
        app.now = 1000.0
        self.assertTrue(screen.generate_code())
        self.assertEqual(len(app.external_calls), 1)
        app.now = 1005.0
        screen.on_tick()
        self.assertEqual(len(app.external_calls), 2)
        self.assertTrue(screen.active_code["auto_failed"])
        text = "\n".join(screen.build_lines())
        self.assertIn("自动刷新失败", text)
        self.assertIn("条件不满足", text)
        # 自动刷新失败后不重复请求设备
        screen.on_tick()
        screen.on_tick()
        self.assertEqual(len(app.external_calls), 2)
        # 手动重新生成可恢复
        self.assertTrue(screen.generate_code())
        self.assertEqual(len(app.external_calls), 3)
        self.assertFalse(screen.active_code["auto_failed"])
        self.assertIn("222333", "\n".join(screen.build_lines()))
        for _level, note in app.notices:
            self.assertNotIn("123456", note)
            self.assertNotIn("222333", note)

    def test_hotp_only_manual_and_counter_hint(self):
        app = FakeApp(
            results=[
                ok(INFO_TEXT),
                ok(list_json([HOTP_ACCOUNT])),
                ok("Site: 987654  [HOTP]\n"),
                ok("Site: 111222  [HOTP]\n"),
            ]
        )
        screen = OathScreen(app)
        screen.access_code = "AC-HOTP-1"
        screen.refresh()
        app.external_calls.clear()
        app.notices.clear()
        app.now = 1000.0
        self.assertTrue(screen.generate_code())
        self.assertEqual(len(app.external_calls), 1)
        argv = app.external_calls[0]["argv"]
        self.assertIn("code", argv)
        self.assertIn("Site", argv)
        self.assertIn("--access-code-stdin", argv)
        self.assertNotIn("--period", argv)
        self.assertEqual(app.external_calls[0]["stdin_data"], "AC-HOTP-1\n")
        text = "\n".join(screen.build_lines())
        self.assertIn("987654", text)
        self.assertIn("[HOTP]", text)
        self.assertIn("推进", text)
        self.assertIn("不会自动刷新", text)
        self.assertIn("可能需触摸设备", app.status)
        for _level, note in app.notices:
            self.assertNotIn("987654", note)
        # 时间大幅推进并多次 tick，HOTP 绝不自动触发
        for delta in (10, 30, 1000):
            app.now += delta
            screen.on_tick()
            screen.on_tick()
        self.assertEqual(len(app.external_calls), 1)
        # 手动再次触发才会推进计数器
        self.assertTrue(screen.generate_code())
        self.assertEqual(len(app.external_calls), 2)
        self.assertIn("111222", "\n".join(screen.build_lines()))
        self.assertNotIn("--period", app.external_calls[1]["argv"])

    def test_generate_code_missing_script_and_parse_failure(self):
        backend = FakeOathBackend(
            script_error=BackendError("未找到脚本 picokey-oath（已检查 PATH）")
        )
        app = FakeApp(backend=backend)
        screen = OathScreen(app)
        screen.accounts = [dict(TOTP_ACCOUNT)]
        self.assertFalse(screen.generate_code())
        self.assertEqual(app.external_calls, [])
        self.assertIn("未找到脚本", screen.error)

        app2 = FakeApp(results=[ok("garbage output\n")])
        screen2 = OathScreen(app2)
        screen2.accounts = [dict(TOTP_ACCOUNT)]
        self.assertFalse(screen2.generate_code())
        self.assertEqual(len(app2.external_calls), 1)
        self.assertIn("无法解析验证码输出", screen2.error)
        self.assertIsNone(screen2.active_code)


class AddTests(unittest.TestCase):
    def test_add_form_fields_mapping(self):
        fields = add_form_fields()
        by_name = {field.name: field for field in fields}
        for expected in (
            "name",
            "secret",
            "uri",
            "issuer",
            "type",
            "algo",
            "digits",
            "counter",
            "touch",
        ):
            self.assertIn(expected, by_name)
        self.assertEqual(by_name["name"].kind, "text")
        self.assertEqual(by_name["secret"].kind, "secret")
        self.assertEqual(by_name["uri"].kind, "secret")
        self.assertEqual(by_name["issuer"].kind, "text")
        self.assertEqual(by_name["type"].kind, "choice")
        self.assertEqual(list(by_name["type"].choices), ["totp", "hotp"])
        self.assertEqual(by_name["algo"].kind, "choice")
        self.assertEqual(
            list(by_name["algo"].choices), ["SHA1", "SHA256", "SHA512"]
        )
        self.assertEqual(by_name["digits"].kind, "choice")
        self.assertEqual(list(by_name["digits"].choices), ["6", "8"])
        self.assertEqual(by_name["counter"].kind, "int")
        self.assertEqual(by_name["touch"].kind, "bool")

    def test_add_form_validation_errors_do_not_leak_secret_or_uri(self):
        secret = "SECRET-ADD-LEAK-1"
        uri = "otpauth://totp/Site:me?secret=SECRET-ADD-LEAK-1"
        base = {
            "name": "Site",
            "secret": "",
            "uri": "",
            "issuer": "",
            "type": "totp",
            "algo": "SHA1",
            "digits": "6",
            "counter": "0",
            "touch": False,
            "hex_secret": False,
        }
        cases = [
            (dict(base, secret=secret, uri=uri), "只能填写一个"),
            (dict(base), "必须填写 secret 或 otpauth URI"),
            (dict(base, secret=secret, name=""), "必须填写账户名称"),
            (dict(base, uri="https://example.com/not-otpauth"), "otpauth://"),
            (dict(base, secret=secret, digits="7"), "digits"),
            (dict(base, secret=secret, counter="-1"), "counter"),
            (dict(base, secret=secret, counter="abc"), "counter"),
            (dict(base, secret=secret, type="bad"), "类型"),
            (dict(base, secret=secret, algo="MD5"), "算法"),
        ]
        for form_values, needle in cases:
            app = FakeApp(forms=[form_values])
            screen = OathScreen(app)
            self.assertFalse(screen.add_account())
            self.assertEqual(app.external_calls, [])
            combined = "\n".join(screen.build_lines()) + "\n" + "\n".join(
                note for _lvl, note in app.notices
            )
            self.assertIn(needle, combined)
            self.assertNotIn(secret, combined)
            self.assertNotIn(uri, combined)
            self.assertNotIn("SECRET-ADD-LEAK-1", combined)

    def test_add_secret_stdin_argv_and_refresh(self):
        secret = "JBSWY3DPEHPK3PXP"
        app = FakeApp(
            forms=[
                {
                    "name": "GitHub:me",
                    "secret": secret,
                    "uri": "",
                    "issuer": "GitHub",
                    "type": "hotp",
                    "algo": "SHA256",
                    "digits": "8",
                    "counter": "5",
                    "touch": True,
                    "hex_secret": False,
                }
            ],
            results=[
                ok("已添加/更新 HOTP 账户: GitHub:GitHub:me (SHA256, 8 位)\n"),
                ok(INFO_TEXT),
                ok(
                    list_json(
                        [
                            {
                                "name": "GitHub:GitHub:me",
                                "type": "HOTP",
                                "algo": "SHA256",
                            }
                        ]
                    )
                ),
            ],
        )
        screen = OathScreen(app)
        screen.access_code = "AC-ADD-1"
        self.assertTrue(screen.add_account())
        self.assertEqual(len(app.external_calls), 3)
        add_call = app.external_calls[0]
        argv = add_call["argv"]
        self.assertEqual(argv[0], "/fake/bin/picokey-oath")
        self.assertIn("--access-code-stdin", argv)
        self.assertIn("add", argv)
        self.assertIn("GitHub:me", argv)
        self.assertIn("--secret-stdin", argv)
        self.assertNotIn("--uri-stdin", argv)
        self.assertNotIn(secret, " ".join(argv))
        self.assertNotIn("AC-ADD-1", " ".join(argv))
        self.assertNotIn("--access-code", argv)
        self.assertIn("--issuer", argv)
        self.assertIn("GitHub", argv)
        self.assertIn("--type", argv)
        self.assertIn("hotp", argv)
        self.assertIn("--algo", argv)
        self.assertIn("SHA256", argv)
        self.assertIn("--digits", argv)
        self.assertIn("8", argv)
        self.assertIn("--counter", argv)
        self.assertIn("5", argv)
        self.assertIn("--touch", argv)
        self.assertNotIn("--hex", argv)
        self.assertEqual(add_call["stdin_data"], f"AC-ADD-1\n{secret}\n")
        # 操作后刷新 info + list
        self.assertIn("info", app.external_calls[1]["argv"])
        self.assertIn("list", app.external_calls[2]["argv"])
        self.assertEqual(app.external_calls[1]["stdin_data"], "AC-ADD-1\n")
        self.assertEqual(app.external_calls[2]["stdin_data"], "AC-ADD-1\n")
        assert_no_secret_in_argv_and_notices(self, app, ["AC-ADD-1", secret])
        self.assertIn("GitHub:me", screen.touch_names)
        self.assertEqual(len(screen.accounts), 1)

    def test_add_uri_stdin_and_no_access_code_first_line_empty(self):
        uri = "otpauth://totp/Site:me?secret=URI-LEAK-1&issuer=Site&digits=8"
        app = FakeApp(
            forms=[
                {
                    "name": "",
                    "secret": "",
                    "uri": uri,
                    "issuer": "Site",
                    "type": "totp",
                    "algo": "SHA256",
                    "digits": "6",
                    "counter": "0",
                    "touch": False,
                    "hex_secret": False,
                }
            ],
            results=[
                ok("已添加/更新 TOTP 账户: Site:me (SHA1, 8 位)\n"),
                ok(INFO_TEXT),
                ok(
                    list_json(
                        [{"name": "Site:me", "type": "TOTP", "algo": "SHA1"}]
                    )
                ),
            ],
        )
        screen = OathScreen(app)
        self.assertIsNone(screen.access_code)
        self.assertTrue(screen.add_account())
        add_call = app.external_calls[0]
        argv = add_call["argv"]
        self.assertIn("--uri-stdin", argv)
        self.assertNotIn("--secret-stdin", argv)
        self.assertIn("--access-code-stdin", argv)
        self.assertNotIn(uri, " ".join(argv))
        self.assertNotIn("URI-LEAK-1", " ".join(argv))
        # URI 模式不覆盖 URI 中的 type/algo/digits/counter
        self.assertNotIn("--type", argv)
        self.assertNotIn("--algo", argv)
        self.assertNotIn("--digits", argv)
        self.assertNotIn("--counter", argv)
        self.assertIn("--issuer", argv)
        self.assertEqual(add_call["stdin_data"], f"\n{uri}\n")
        assert_no_secret_in_argv_and_notices(self, app, [uri, "URI-LEAK-1"])

    def test_add_secret_without_access_code_and_hex_flag(self):
        secret = "00ff11ee"
        app = FakeApp(
            forms=[
                {
                    "name": "HexSite",
                    "secret": secret,
                    "uri": "",
                    "issuer": "",
                    "type": "totp",
                    "algo": "SHA512",
                    "digits": "8",
                    "counter": "7",
                    "touch": False,
                    "hex_secret": True,
                }
            ],
            results=[
                ok("已添加/更新 TOTP 账户: HexSite (SHA512, 8 位)\n"),
                ok(INFO_TEXT),
                ok(list_json([{"name": "HexSite", "type": "TOTP", "algo": "SHA512"}])),
            ],
        )
        screen = OathScreen(app)
        self.assertIsNone(screen.access_code)
        self.assertTrue(screen.add_account())
        add_call = app.external_calls[0]
        argv = add_call["argv"]
        self.assertIn("--access-code-stdin", argv)
        self.assertIn("--secret-stdin", argv)
        self.assertIn("--hex", argv)
        # TOTP 不传 counter
        self.assertNotIn("--counter", argv)
        self.assertIn("--digits", argv)
        self.assertEqual(argv[argv.index("--digits") + 1], "8")
        self.assertEqual(argv[argv.index("--algo") + 1], "SHA512")
        self.assertEqual(add_call["stdin_data"], f"\n{secret}\n")
        assert_no_secret_in_argv_and_notices(self, app, [secret])

    def test_add_failure_redacts_secret_in_error_output(self):
        secret = "SECRET-STDERR-LEAK-1"
        app = FakeApp(
            forms=[
                {
                    "name": "Site",
                    "secret": secret,
                    "uri": "",
                    "issuer": "",
                    "type": "totp",
                    "algo": "SHA1",
                    "digits": "6",
                    "counter": "0",
                    "touch": False,
                    "hex_secret": False,
                }
            ],
            results=[fail(f"错误: 无效 secret {secret}")],
        )
        screen = OathScreen(app)
        screen.access_code = "AC-ADD-ERR-1"
        self.assertFalse(screen.add_account())
        self.assertIn("添加账户失败", screen.error)
        combined = "\n".join(screen.build_lines()) + "\n" + "\n".join(
            note for _lvl, note in app.notices
        )
        self.assertNotIn(secret, combined)
        self.assertNotIn("AC-ADD-ERR-1", combined)
        self.assertEqual(app.external_calls[0]["stdin_data"], f"AC-ADD-ERR-1\n{secret}\n")


class ManageTests(unittest.TestCase):
    def make_screen(self, extra_results=None, confirms=None, forms=None):
        accounts = [dict(TOTP_ACCOUNT), dict(HOTP_ACCOUNT)]
        results = [ok(INFO_TEXT), ok(list_json(accounts))]
        results.extend(extra_results or [])
        app = FakeApp(results=results, confirms=confirms, forms=forms)
        screen = OathScreen(app)
        screen.access_code = "AC-MANAGE-1"
        screen.refresh()
        app.external_calls.clear()
        app.notices.clear()
        app.confirm_calls.clear()
        app.form_calls.clear()
        return app, screen

    def test_delete_confirm_cancel_and_success(self):
        app, screen = self.make_screen(confirms=[False])
        self.assertFalse(screen.delete_selected())
        self.assertEqual(app.external_calls, [])
        self.assertEqual(app.confirm_calls[0]["title"], "删除 OATH 账户")

        app2, screen2 = self.make_screen(
            extra_results=[
                ok("已删除: GitHub:alice\n"),
                ok(INFO_TEXT),
                ok(list_json([HOTP_ACCOUNT])),
            ],
            confirms=[True],
        )
        screen2.known_digits["GitHub:alice"] = 6
        self.assertTrue(screen2.delete_selected())
        self.assertEqual(len(app2.external_calls), 3)
        call = app2.external_calls[0]
        argv = call["argv"]
        self.assertEqual(argv[0], "/fake/bin/picokey-oath")
        self.assertIn("delete", argv)
        self.assertIn("GitHub:alice", argv)
        self.assertIn("-y", argv)
        self.assertIn("--access-code-stdin", argv)
        self.assertNotIn("AC-MANAGE-1", " ".join(argv))
        self.assertEqual(call["stdin_data"], "AC-MANAGE-1\n")
        self.assertEqual(len(screen2.accounts), 1)
        self.assertNotIn("GitHub:alice", screen2.known_digits)
        assert_no_secret_in_argv_and_notices(self, app2, ["AC-MANAGE-1"])

    def test_rename_cancel_same_and_success(self):
        app, screen = self.make_screen(forms=[None])
        self.assertFalse(screen.rename_selected())
        self.assertEqual(app.external_calls, [])

        app2, screen2 = self.make_screen(forms=[{"new_name": "GitHub:alice"}])
        self.assertFalse(screen2.rename_selected())
        self.assertEqual(app2.external_calls, [])
        self.assertIn("相同", screen2.error)

        app3, screen3 = self.make_screen(
            extra_results=[
                ok("已重命名: GitHub:alice -> NewName\n"),
                ok(INFO_TEXT),
                ok(
                    list_json(
                        [
                            {"name": "NewName", "type": "TOTP", "algo": "SHA1"},
                            HOTP_ACCOUNT,
                        ]
                    )
                ),
            ],
            forms=[{"new_name": "NewName"}],
        )
        self.assertTrue(screen3.rename_selected())
        self.assertEqual(len(app3.external_calls), 3)
        call = app3.external_calls[0]
        argv = call["argv"]
        self.assertIn("rename", argv)
        self.assertIn("GitHub:alice", argv)
        self.assertIn("NewName", argv)
        self.assertIn("--access-code-stdin", argv)
        self.assertEqual(call["stdin_data"], "AC-MANAGE-1\n")
        self.assertNotIn("AC-MANAGE-1", " ".join(argv))

    def test_reset_requires_RESET_and_clears_memory(self):
        app, screen = self.make_screen(confirms=[False])
        screen.active_code = {"name": "GitHub:alice", "code": "123456", "type": "TOTP"}
        self.assertFalse(screen.reset_device())
        self.assertEqual(app.external_calls, [])
        self.assertEqual(app.confirm_calls[0]["require_text"], "RESET")
        self.assertEqual(screen.access_code, "AC-MANAGE-1")

        app2, screen2 = self.make_screen(
            extra_results=[
                ok("OATH 应用已清空。\n"),
                ok(INFO_TEXT),
                ok("[]"),
            ],
            confirms=[True],
        )
        screen2.active_code = {"name": "GitHub:alice", "code": "123456", "type": "TOTP"}
        screen2.known_digits["GitHub:alice"] = 6
        screen2.touch_names.add("GitHub:alice")
        self.assertTrue(screen2.reset_device())
        self.assertEqual(app2.confirm_calls[0]["require_text"], "RESET")
        call = app2.external_calls[0]
        argv = call["argv"]
        self.assertIn("reset", argv)
        self.assertIn("-y", argv)
        self.assertNotIn("--access-code-stdin", argv)
        self.assertIsNone(call["stdin_data"])
        self.assertIsNone(screen2.access_code)
        self.assertIsNone(screen2.active_code)
        self.assertEqual(screen2.known_digits, {})
        self.assertEqual(screen2.touch_names, set())
        self.assertEqual(app2.external_calls[1]["stdin_data"], "\n")
        assert_no_secret_in_argv_and_notices(self, app2, ["AC-MANAGE-1", "123456"])


class SetCodeTests(unittest.TestCase):
    def test_set_code_no_old_code_two_hidden_confirmations_and_update_memory(self):
        app = FakeApp(
            forms=[
                {"new_code": "NEW-CODE-1"},
                {"new_code_confirm": "NEW-CODE-1"},
            ],
            results=[
                ok("OATH access code 已设置。\n"),
                ok(INFO_TEXT),
                ok("[]"),
            ],
        )
        screen = OathScreen(app)
        self.assertIsNone(screen.access_code)
        self.assertTrue(screen.set_code_remote())
        self.assertEqual(len(app.form_calls), 2)
        for form in app.form_calls:
            self.assertEqual(len(form["fields"]), 1)
            self.assertEqual(form["fields"][0].kind, "secret")
            self.assertIn(form["fields"][0].default, (None, ""))
        self.assertEqual(len(app.external_calls), 3)
        call = app.external_calls[0]
        argv = call["argv"]
        self.assertEqual(argv[0], "/fake/bin/picokey-oath")
        self.assertIn("--access-code-stdin", argv)
        self.assertIn("set-code", argv)
        self.assertIn("--new-code-stdin", argv)
        self.assertNotIn("--new-code", argv)
        self.assertNotIn("--access-code", argv)
        self.assertNotIn("NEW-CODE-1", " ".join(argv))
        self.assertEqual(call["stdin_data"], "\nNEW-CODE-1\n")
        self.assertEqual(screen.access_code, "NEW-CODE-1")
        # 成功刷新使用新内存 access code
        self.assertEqual(app.external_calls[1]["stdin_data"], "NEW-CODE-1\n")
        self.assertEqual(app.external_calls[2]["stdin_data"], "NEW-CODE-1\n")
        assert_no_secret_in_argv_and_notices(self, app, ["NEW-CODE-1"])

    def test_set_code_with_old_code_stdin_order(self):
        app = FakeApp(
            forms=[
                {"new_code": "NEW-CODE-2"},
                {"new_code_confirm": "NEW-CODE-2"},
            ],
            results=[
                ok("OATH access code 已设置。\n"),
                ok(INFO_TEXT),
                ok("[]"),
            ],
        )
        screen = OathScreen(app)
        screen.access_code = "OLD-CODE-2"
        self.assertTrue(screen.set_code_remote())
        self.assertEqual(
            app.external_calls[0]["stdin_data"], "OLD-CODE-2\nNEW-CODE-2\n"
        )
        self.assertEqual(screen.access_code, "NEW-CODE-2")
        assert_no_secret_in_argv_and_notices(
            self, app, ["OLD-CODE-2", "NEW-CODE-2"]
        )

    def test_set_code_cancel_mismatch_empty_and_failure(self):
        cases = [
            ([None], None, False),
            ([{"new_code": ""}], None, False),
            ([{"new_code": "A1"}, None], None, False),
            ([{"new_code": "A1"}, {"new_code_confirm": "A2"}], "OLD-KEEP", False),
            (
                [
                    {"new_code": "NEW-FAIL-9"},
                    {"new_code_confirm": "NEW-FAIL-9"},
                ],
                "OLD-KEEP",
                True,
            ),
        ]
        for forms, old, with_failure_result in cases:
            results = []
            if with_failure_result:
                results = [
                    fail(
                        "错误: SECURITY_STATUS_NOT_SATISFIED（需要 access code/PIN 验证） (SW=6982)"
                    )
                ]
            app = FakeApp(forms=list(forms), results=results)
            screen = OathScreen(app)
            screen.access_code = old
            self.assertFalse(screen.set_code_remote())
            self.assertEqual(screen.access_code, old)
            if not with_failure_result:
                self.assertEqual(app.external_calls, [])
            else:
                self.assertEqual(len(app.external_calls), 1)
                self.assertIn("access code 错误", screen.error)
            combined = "\n".join(screen.build_lines()) + "\n" + "\n".join(
                note for _lvl, note in app.notices
            )
            for secret in ("A1", "A2", "NEW-FAIL-9", "OLD-KEEP"):
                self.assertNotIn(secret, combined)


class ClearCodeTests(unittest.TestCase):
    def test_clear_code_cancel_and_success_with_old_code(self):
        app = FakeApp(confirms=[False])
        screen = OathScreen(app)
        screen.access_code = "OLD-CLEAR-1"
        self.assertFalse(screen.clear_code_remote())
        self.assertEqual(app.external_calls, [])
        self.assertEqual(screen.access_code, "OLD-CLEAR-1")

        app2 = FakeApp(
            confirms=[True],
            results=[
                ok("OATH access code 已清除。\n"),
                ok(INFO_TEXT),
                ok("[]"),
            ],
        )
        screen2 = OathScreen(app2)
        screen2.access_code = "OLD-CLEAR-1"
        self.assertTrue(screen2.clear_code_remote())
        self.assertEqual(len(app2.external_calls), 3)
        call = app2.external_calls[0]
        argv = call["argv"]
        self.assertEqual(argv[0], "/fake/bin/picokey-oath")
        self.assertIn("clear-code", argv)
        self.assertIn("--access-code-stdin", argv)
        self.assertNotIn("--access-code", argv)
        self.assertNotIn("OLD-CLEAR-1", " ".join(argv))
        self.assertEqual(call["stdin_data"], "OLD-CLEAR-1\n")
        self.assertIsNone(screen2.access_code)
        self.assertEqual(app2.external_calls[1]["stdin_data"], "\n")
        assert_no_secret_in_argv_and_notices(self, app2, ["OLD-CLEAR-1"])

    def test_clear_code_without_old_code_and_failure(self):
        app = FakeApp(
            confirms=[True],
            results=[ok("OATH access code 已清除。\n"), ok(INFO_TEXT), ok("[]")],
        )
        screen = OathScreen(app)
        self.assertIsNone(screen.access_code)
        self.assertTrue(screen.clear_code_remote())
        call = app.external_calls[0]
        self.assertIn("--access-code-stdin", call["argv"])
        self.assertEqual(call["stdin_data"], "\n")
        self.assertIsNone(screen.access_code)

        app2 = FakeApp(
            confirms=[True],
            results=[
                fail("错误: CONDITIONS_NOT_SATISFIED（条件不满足） (SW=6985)")
            ],
        )
        screen2 = OathScreen(app2)
        screen2.access_code = "OLD-KEEP-1"
        self.assertFalse(screen2.clear_code_remote())
        self.assertEqual(screen2.access_code, "OLD-KEEP-1")
        self.assertIn("条件不满足", screen2.error)
        for _lvl, note in app2.notices:
            self.assertNotIn("OLD-KEEP-1", note)


class ErrorAndKeyTests(unittest.TestCase):
    def test_describe_oath_error_chinese_mapping_and_redaction(self):
        cases = [
            (
                "错误: SECURITY_STATUS_NOT_SATISFIED（需要 access code/PIN 验证） (SW=6982)",
                "access code",
            ),
            ("错误: CONDITIONS_NOT_SATISFIED（条件不满足） (SW=6985)", "条件不满足"),
            (
                "错误: 未发现 PC/SC 读卡器。请先运行 sudo ./scripts/setup-ccid.sh",
                "未发现 PC/SC 读卡器",
            ),
            (
                "错误: 缺少 python3-pyscard。请先运行: sudo apt-get install -y python3-pyscard",
                "python3-pyscard",
            ),
            ("错误: 未找到脚本 picokey-oath（已检查 PATH）", "未找到脚本 picokey-oath"),
            ("错误: 操作超时（可能需要在设备上触摸确认）", "触摸"),
            ("错误: FILE_FULL（存储已满） (SW=6A84)", "存储已满"),
            ("错误: 找不到账户: nope", "账户不存在"),
            ("", "未知错误"),
        ]
        for raw, needle in cases:
            message = describe_oath_error(raw, secrets=["AC-LEAK-1"])
            self.assertIn(needle, message)
            self.assertNotIn("AC-LEAK-1", message)
        redacted = describe_oath_error(
            "错误: 未知失败 AC-LEAK-1", secrets=["AC-LEAK-1"]
        )
        self.assertNotIn("AC-LEAK-1", redacted)
        self.assertIn("***", redacted)

    def test_key_routing(self):
        mapping = [
            ("a", "set_access_code_form"),
            ("c", "clear_access_code"),
            ("r", "refresh"),
            ("/", "prompt_filter"),
            ("p", "set_period_form"),
            ("n", "add_account"),
            ("d", "delete_selected"),
            ("e", "rename_selected"),
            ("t", "reset_device"),
            ("s", "set_code_remote"),
            ("x", "clear_code_remote"),
            ("enter", "generate_code"),
        ]
        for key, method in mapping:
            screen = OathScreen(FakeApp())
            called = []
            with mock.patch.object(
                screen, method, lambda *a, _m=method, **k: called.append(_m)
            ):
                screen.handle_key(key)
            self.assertEqual(called, [method], msg=f"key={key}")

    def test_q_and_esc_clear_memory_and_return(self):
        for key in ("q", "Q", "esc"):
            app = FakeApp()
            screen = OathScreen(app)
            app.stack = [object(), screen]
            screen.access_code = "AC-BACK-1"
            screen.active_code = {
                "name": "GitHub:alice",
                "code": "123456",
                "type": "TOTP",
                "deadline": 1005.0,
            }
            screen.handle_key(key)
            self.assertEqual(app.pop_called, 1)
            self.assertIsNone(screen.access_code)
            self.assertIsNone(screen.active_code)
        app = FakeApp()
        screen = OathScreen(app)
        with self.assertRaises(KeyboardInterrupt):
            screen.handle_key("\x03")

    def test_period_form_validation_and_code_argv(self):
        accounts = [dict(TOTP_ACCOUNT)]
        app = FakeApp(
            results=[
                ok(INFO_TEXT),
                ok(list_json(accounts)),
                ok("GitHub:alice: 123456  [TOTP]  (剩余 60s)\n"),
            ],
            forms=[{"period": "60"}],
        )
        screen = OathScreen(app)
        screen.refresh()
        app.external_calls.clear()
        self.assertTrue(screen.set_period_form())
        self.assertEqual(screen.period, 60)
        self.assertEqual(app.form_calls[0]["fields"][0].kind, "int")
        app.forms = [{"period": "0"}]
        self.assertFalse(screen.set_period_form())
        self.assertEqual(screen.period, 60)
        self.assertIn("1-86400", screen.error)
        app.forms = [{"period": "abc"}]
        self.assertFalse(screen.set_period_form())
        self.assertEqual(screen.period, 60)
        self.assertIn("整数", screen.error)
        self.assertTrue(screen.generate_code())
        argv = app.external_calls[-1]["argv"]
        self.assertIn("--period", argv)
        self.assertEqual(argv[argv.index("--period") + 1], "60")

    def test_render_smoke_and_no_file_writes(self):
        app = FakeApp(
            results=[
                ok(INFO_TEXT),
                ok(list_json([TOTP_ACCOUNT, HOTP_ACCOUNT])),
                ok("GitHub:alice: 123456  [TOTP]  (剩余 5s)\n"),
            ]
        )
        screen = OathScreen(app)
        screen.access_code = "AC-RENDER-1"
        with mock.patch(
            "builtins.open", side_effect=AssertionError("no file writes")
        ):
            screen.refresh()
            self.assertTrue(screen.generate_code())
            win = FakeWindow(24, 80)
            screen.render(win)
            text = win.text()
            self.assertIn("OATH / TOTP / HOTP", text)
            self.assertIn("GitHub:alice", text)
            self.assertIn("123456", text)
            self.assertIn("内存 access code：已设置", text)
            small = FakeWindow(10, 40)
            screen.render(small)
            self.assertIn("终端尺寸过小", small.text())
        for name, value in vars(screen).items():
            if name == "access_code":
                continue
            if isinstance(value, str):
                self.assertNotIn("AC-RENDER-1", value)


if __name__ == "__main__":
    unittest.main()
