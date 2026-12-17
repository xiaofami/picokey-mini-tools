"""T2: tui_ui / tui_app 离线单元测试。

使用 fake curses 模块/窗口与 fake backend/App，不访问真实设备、不启动真实
curses 终端、不依赖 fido2/pyscard；非 TTY 与 --help 路径用子进程验证。
"""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import subprocess
import sys
import types
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

from picokey_tools import tui_app, tui_ui
from picokey_tools.tui_backend import (
    BackendError,
    CommandResult,
    DeviceStatus,
    FieldSpec,
    PcscStatus,
    PinAuditStatus,
    ScriptStatus,
)
from picokey_tools.tui_ui import (
    App,
    ConfirmDialog,
    DashboardScreen,
    FormScreen,
    LogEntry,
    MenuScreen,
    Screen,
    TextViewScreen,
    TuiError,
    display_width,
    format_dashboard,
    init_colors,
    key_name,
    layout_for,
    safe_truncate,
    wrap_text,
)

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")


# ---------------------------------------------------------------------------
# fake curses 模块与窗口
# ---------------------------------------------------------------------------
class FakeCursesError(Exception):
    pass


class FakeCurses:
    error = FakeCursesError

    KEY_DOWN = 258
    KEY_UP = 259
    KEY_LEFT = 260
    KEY_RIGHT = 261
    KEY_HOME = 262
    KEY_BACKSPACE = 263
    KEY_DC = 330
    KEY_NPAGE = 338
    KEY_PPAGE = 339
    KEY_END = 360
    KEY_ENTER = 343
    KEY_RESIZE = 410

    A_REVERSE = 262144
    A_BOLD = 2097152
    COLOR_BLACK = 0
    COLOR_RED = 1
    COLOR_GREEN = 2
    COLOR_YELLOW = 3
    COLOR_BLUE = 4
    COLOR_CYAN = 6
    COLOR_WHITE = 7

    def __init__(self, colors=True, window=None):
        self.colors = bool(colors)
        self.calls = []
        self.pairs = {}
        self.window = window
        self.init_error = None

    def initscr(self):
        self.calls.append("initscr")
        if self.init_error is not None:
            raise self.init_error
        if self.window is None:
            self.window = FakeWindow(curses_obj=self)
        return self.window

    def noecho(self):
        self.calls.append("noecho")

    def cbreak(self):
        self.calls.append("cbreak")

    def nocbreak(self):
        self.calls.append("nocbreak")

    def echo(self):
        self.calls.append("echo")

    def has_colors(self):
        self.calls.append("has_colors")
        return self.colors

    def start_color(self):
        self.calls.append("start_color")

    def use_default_colors(self):
        self.calls.append("use_default_colors")

    def init_pair(self, idx, fg, bg):
        self.pairs[idx] = (fg, bg)
        self.calls.append(("init_pair", idx, fg, bg))

    def color_pair(self, idx):
        return int(idx) * 16

    def def_prog_mode(self):
        self.calls.append("def_prog_mode")

    def endwin(self):
        self.calls.append("endwin")

    def reset_prog_mode(self):
        self.calls.append("reset_prog_mode")

    def curs_set(self, value):
        self.calls.append(("curs_set", value))

    def clearok(self, win, flag):
        self.calls.append(("clearok", flag))

    def flushinp(self):
        self.calls.append("flushinp")

    def count(self, name):
        return sum(1 for c in self.calls if c == name)

    def count_tuple(self, prefix):
        return sum(1 for c in self.calls if isinstance(c, tuple) and c and c[0] == prefix)


class FakeWindow:
    def __init__(self, height=24, width=80, keys=None, curses_obj=None):
        self.height = height
        self.width = width
        self.keys = list(keys or [])
        self.curses = curses_obj
        self.cells = {}
        self.history = []
        self.timeouts = []
        self.erased = 0
        self.refreshed = 0
        self.keypad_flags = []

    def getmaxyx(self):
        return (self.height, self.width)

    def erase(self):
        self.erased += 1
        self.cells = {}

    def addstr(self, y, x, text, attr=None):
        if y < 0 or y >= self.height or x < 0 or x >= self.width:
            raise (self.curses.error if self.curses else FakeCursesError)("out of bounds")
        if x + display_width(text) > self.width:
            raise (self.curses.error if self.curses else FakeCursesError)("too long")
        self.cells[(y, x)] = str(text)
        self.history.append(str(text))

    def refresh(self):
        self.refreshed += 1

    def keypad(self, flag):
        self.keypad_flags.append(flag)

    def timeout(self, ms):
        self.timeouts.append(ms)

    def get_wch(self):
        if not self.keys:
            raise (self.curses.error if self.curses else FakeCursesError)("timeout")
        item = self.keys.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def text(self):
        rows = {}
        for (y, x), value in self.cells.items():
            rows.setdefault(y, []).append((x, value))
        out = []
        for y in sorted(rows):
            out.append("".join(v for _x, v in sorted(rows[y])))
        return "\n".join(out)

    def all_history(self):
        return "\n".join(self.history)


# ---------------------------------------------------------------------------
# fake App / backend / screen
# ---------------------------------------------------------------------------
class FakeBackend:
    def __init__(self, result=None, exc=None):
        self.result = result if result is not None else CommandResult(returncode=0, stdout="", stderr="")
        self.exc = exc
        self.calls = []

    def run_command(self, argv, *, stdin_data=None, capture=True):
        self.calls.append(
            {"argv": list(argv), "stdin_data": stdin_data, "capture": bool(capture)}
        )
        if self.exc is not None:
            raise self.exc
        return self.result


class RecordingScreen(Screen):
    def __init__(self, app=None, title="记录", on_key=None):
        super().__init__(app, title)
        self.entered = 0
        self.left = 0
        self.ticks = 0
        self.resizes = 0
        self.renders = 0
        self.keys = []
        self.on_key = on_key

    def on_enter(self):
        self.entered += 1

    def on_leave(self):
        self.left += 1

    def render(self, win):
        self.renders += 1
        self.draw_frame(win, ["记录屏幕正文"])

    def handle_key(self, key):
        self.keys.append(key)
        k = self.key_name(key)
        if self.on_key is not None:
            self.on_key(self, k)
            return
        super().handle_key(key)

    def on_tick(self):
        self.ticks += 1

    def on_resize(self):
        self.resizes += 1


class FakeApp:
    """轻量 fake App，用于仪表盘/菜单测试。"""

    def __init__(self, backend=None, external_results=None, stack=None):
        self.backend = backend
        self.stack = list(stack or [])
        self.notices = []
        self.status = ""
        self.last_notice = None
        self.quit_called = 0
        self.pop_called = 0
        self.push_called = []
        self.external_calls = []
        self.external_results = list(external_results or [])
        self.size_value = (24, 80)

    def notify(self, text, level="info"):
        self.notices.append((level, str(text)))
        self.last_notice = LogEntry("00:00:00", level, str(text))

    def set_status(self, text):
        self.status = str(text)

    def quit(self):
        self.quit_called += 1

    def pop(self):
        self.pop_called += 1
        if self.stack:
            return self.stack.pop()

    def push(self, screen):
        self.push_called.append(screen)
        self.stack.append(screen)
        return screen

    def size(self):
        return self.size_value

    def run_external(self, argv, *, stdin_data=None, interactive=True, capture=False, warning=None):
        self.external_calls.append(
            {
                "argv": list(argv),
                "stdin_data": stdin_data,
                "interactive": bool(interactive),
                "capture": bool(capture),
                "warning": warning,
            }
        )
        if not self.external_results:
            return CommandResult(returncode=0, stdout="", stderr="")
        item = self.external_results.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class DashboardBackend:
    def __init__(self, device=None, pcsc=None, scripts=None, pin_audit=None, raise_for=()):
        self.device = device
        self.pcsc = pcsc
        self.scripts = scripts
        self.pin_audit = pin_audit
        self.raise_for = set(raise_for)
        self.calls = []
        self.script_path = "/fake/bin/picokey-oath"

    def probe_device(self):
        self.calls.append("probe_device")
        if "device" in self.raise_for:
            raise RuntimeError("设备探测炸了")
        return self.device

    def probe_pcsc(self):
        self.calls.append("probe_pcsc")
        if "pcsc" in self.raise_for:
            raise RuntimeError("PCSC 探测炸了")
        return self.pcsc

    def probe_scripts(self):
        self.calls.append("probe_scripts")
        if "scripts" in self.raise_for:
            raise RuntimeError("脚本探测炸了")
        return self.scripts

    def probe_pin_audit(self):
        self.calls.append("probe_pin_audit")
        if "pin_audit" in self.raise_for:
            raise RuntimeError("审计探测炸了")
        return self.pin_audit

    def require_script(self, name):
        self.calls.append(f"require:{name}")
        if "require" in self.raise_for:
            raise BackendError("未找到 picokey-oath")
        return self.script_path


def make_full_device():
    return DeviceStatus(
        ok=True,
        product="Pico Key",
        path="/dev/hidraw0",
        vid_pid="2e8a:1234",
        firmware="1.2.3",
        aaguid="00112233-4455-6677-8899-aabbccddeeff",
        versions=("FIDO_2_0", "FIDO_2_1"),
        extensions=("credProtect",),
        options={"clientPin": True, "rk": True},
        pin_set=True,
        pin_retries=3,
        min_pin_length=4,
        max_pin_length=63,
        device_count=1,
    )


def make_scripts_all():
    return {
        "picokey-oath": ScriptStatus(available=True, path="/usr/local/bin/picokey-oath"),
        "picokey-phy": ScriptStatus(available=False, path=None, error="未找到 picokey-phy"),
        "picokey-flash-backup": ScriptStatus(available=True, path="/usr/local/bin/picokey-flash-backup"),
        "picokey-flash-restore": ScriptStatus(available=True, path="/usr/local/bin/picokey-flash-restore"),
        "flash-firmware.sh": ScriptStatus(available=False, path=None, error="未找到 flash-firmware.sh"),
        "picokey-pin-audit": ScriptStatus(available=True, path="/usr/local/bin/picokey-pin-audit"),
        "flash-extract": ScriptStatus(available=True, path="python -m picokey_tools.flash_extract"),
        "credential-import": ScriptStatus(available=True, path="python -m picokey_tools.credential_import"),
    }


# ---------------------------------------------------------------------------
# 文字宽度/截断/布局
# ---------------------------------------------------------------------------
class TextAndLayoutTests(unittest.TestCase):
    def test_display_width_chinese_and_ascii(self):
        self.assertEqual(display_width("中文abc"), 7)
        self.assertEqual(display_width(""), 0)
        self.assertEqual(display_width("A中"), 3)

    def test_safe_truncate_wide_chars(self):
        self.assertEqual(safe_truncate("abc", 5), "abc")
        self.assertEqual(safe_truncate("abcdef", 4), "abc…")
        self.assertEqual(safe_truncate("中文abc", 5), "中文…")
        self.assertLessEqual(display_width(safe_truncate("中文abc", 5)), 5)
        self.assertEqual(safe_truncate("中文", 3), "中…")
        self.assertEqual(safe_truncate("中文", 2, ellipsis=""), "中")
        self.assertEqual(safe_truncate("abc", 0), "")
        self.assertEqual(safe_truncate("a\nb\tc", 20), "a b c")
        # 宽字符边界不能超宽
        for width in range(1, 8):
            val = safe_truncate("混合中文与ASCII字符", width)
            self.assertLessEqual(display_width(val), width)

    def test_wrap_text(self):
        self.assertEqual(wrap_text("中文abc", 4), ["中文", "abc"])
        self.assertEqual(wrap_text("a\n\nb", 5), ["a", "", "b"])
        self.assertEqual(wrap_text("", 5), [""])

    def test_layout_min_size(self):
        normal = layout_for(24, 80)
        self.assertFalse(normal.too_small)
        self.assertEqual(normal.body_top, 1)
        self.assertEqual(normal.body_height, 22)
        self.assertEqual(normal.status_row, 23)

        small = layout_for(10, 40)
        self.assertTrue(small.too_small)
        self.assertIn("60x16", small.message)
        self.assertIn("终端尺寸过小", small.message)
        self.assertTrue(layout_for(16, 60).too_small is False)
        self.assertTrue(layout_for(15, 60).too_small)
        self.assertTrue(layout_for(16, 59).too_small)


# ---------------------------------------------------------------------------
# 颜色与按键
# ---------------------------------------------------------------------------
class ColorAndKeyTests(unittest.TestCase):
    def test_init_colors_fallback_and_success(self):
        fake_no = FakeCurses(colors=False)
        self.assertFalse(init_colors(fake_no, True))
        self.assertEqual(fake_no.pairs, {})
        self.assertFalse(init_colors(None, True))
        self.assertFalse(init_colors(FakeCurses(colors=True), False))

        fake_yes = FakeCurses(colors=True)
        self.assertTrue(init_colors(fake_yes, True))
        self.assertTrue(fake_yes.pairs)
        self.assertGreaterEqual(fake_yes.count("start_color"), 1)

    def test_app_color_fallback(self):
        fake_no = FakeCurses(colors=False)
        app = App(stdscr=FakeWindow(curses_obj=fake_no), use_color=True, curses_module=fake_no)
        self.assertFalse(app.init_colors())
        self.assertFalse(app.use_color)
        self.assertEqual(app.attr("title"), 0)
        # selected 仍可用反显
        self.assertEqual(app.attr("selected"), fake_no.A_REVERSE)

        fake_yes = FakeCurses(colors=True)
        app2 = App(stdscr=FakeWindow(curses_obj=fake_yes), use_color=True, curses_module=fake_yes)
        self.assertTrue(app2.init_colors())
        self.assertTrue(app2.use_color)
        self.assertNotEqual(app2.attr("title"), 0)

    def test_key_name_aliases_and_curses_constants(self):
        fake = FakeCurses()
        self.assertEqual(key_name("\x03", fake), "ctrl_c")
        self.assertEqual(key_name("\n", fake), "enter")
        self.assertEqual(key_name("\r", fake), "enter")
        self.assertEqual(key_name("\x1b", fake), "esc")
        self.assertEqual(key_name("\x7f", fake), "backspace")
        self.assertEqual(key_name("\t", fake), "tab")
        self.assertEqual(key_name(" ", fake), "space")
        self.assertEqual(key_name("a", fake), "a")
        self.assertEqual(key_name(3, fake), "ctrl_c")
        self.assertEqual(key_name(27, fake), "esc")
        self.assertEqual(key_name(fake.KEY_UP, fake), "up")
        self.assertEqual(key_name(fake.KEY_DOWN, fake), "down")
        self.assertEqual(key_name(fake.KEY_RESIZE, fake), "resize")
        self.assertEqual(key_name("enter", fake), "enter")
        self.assertIsNone(key_name(None, fake))


# ---------------------------------------------------------------------------
# 表单与确认框
# ---------------------------------------------------------------------------
class FormAndConfirmTests(unittest.TestCase):
    def test_form_invalid_spec_raises_tuierror(self):
        with self.assertRaises(TuiError):
            FormScreen(fields=[FieldSpec("x", "X", kind="weird")])
        with self.assertRaises(TuiError):
            FormScreen(fields=[FieldSpec("x", "X", kind="choice", choices=None)])
        with self.assertRaises(TuiError):
            FormScreen(fields=[FieldSpec("", "空")])

    def test_form_validation_and_secret_mask(self):
        fields = [
            FieldSpec("name", "名称", kind="text", default="abc"),
            FieldSpec("pin", "PIN", kind="secret"),
            FieldSpec("mode", "模式", kind="choice", choices=["a", "b"], default="b"),
            FieldSpec("flag", "开关", kind="bool", default=False),
            FieldSpec("count", "数量", kind="int", default="12"),
        ]
        form = FormScreen(fields=fields)
        # 名称末尾追加 Z
        form.handle_key("Z")
        self.assertEqual(form.raw_values[0], "abcZ")
        # 切换到 secret 并输入
        form.handle_key("tab")
        for ch in "123456":
            form.handle_key(ch)
        self.assertEqual(form.display_value(form.fields[1], form.raw_values[1]), "******")
        rendered = "\n".join(form.build_lines())
        self.assertNotIn("123456", rendered)
        self.assertIn("******", rendered)
        # choice: b -> 右循环回 a
        form.handle_key("tab")
        form.handle_key("right")
        self.assertEqual(form.raw_values[2], "a")
        # bool: 空格切换为真
        form.handle_key("tab")
        form.handle_key("space")
        self.assertTrue(form.raw_values[3])
        # int 输入非法字符并提交 -> 校验错误且不回显 secret
        form.handle_key("tab")
        form.handle_key("x")
        form.handle_key("enter")
        self.assertFalse(form.finished)
        self.assertIn("整数", form.error)
        self.assertNotIn("123456", form.error)
        self.assertNotIn("123456", "\n".join(form.build_lines()))
        # 修正后提交
        form.handle_key("backspace")
        form.handle_key("enter")
        self.assertTrue(form.finished)
        self.assertFalse(form.cancelled)
        self.assertEqual(
            form.result,
            {"name": "abcZ", "pin": "123456", "mode": "a", "flag": True, "count": 12},
        )

    def test_form_cancel_and_empty_form(self):
        form = FormScreen(fields=[FieldSpec("name", "名称")])
        form.handle_key("esc")
        self.assertTrue(form.finished)
        self.assertTrue(form.cancelled)
        self.assertIsNone(form.result)

        empty = FormScreen(fields=[])
        empty.handle_key("enter")
        self.assertTrue(empty.finished)
        self.assertEqual(empty.result, {})

    def test_form_q_cancels_bool_and_choice_fields(self):
        # 直接验证 bool / choice 按 q 或 Q 取消，不提交、不弹栈
        for field in (
            FieldSpec("flag", "开关", kind="bool", default=True),
            FieldSpec("mode", "模式", kind="choice", choices=["a", "b"], default="b"),
        ):
            for ch in ("q", "Q"):
                form = FormScreen(fields=[field])
                form.handle_key(ch)
                self.assertTrue(form.finished)
                self.assertTrue(form.cancelled)
                self.assertIsNone(form.result)
                # 后续 Enter 不应提交
                form.handle_key("enter")
                self.assertIsNone(form.result)
                self.assertTrue(form.cancelled)

        # 通过 App.prompt_form：q + Enter，返回 None 且不调用后端
        for field in (
            FieldSpec("flag", "开关", kind="bool", default=True),
            FieldSpec("mode", "模式", kind="choice", choices=["a", "b"], default="b"),
        ):
            backend = FakeBackend()
            fake = FakeCurses()
            win = FakeWindow(keys=["q", "enter"], curses_obj=fake)
            app = App(backend, win, curses_module=fake)
            result = app.prompt_form("表单", [field])
            self.assertIsNone(result)
            self.assertEqual(backend.calls, [])
            # 隐藏表单没有消费后续 Enter
            self.assertIn("enter", win.keys)

    def test_form_text_field_allows_q_characters(self):
        fake = FakeCurses()
        win = FakeWindow(keys=list("qQ") + ["enter"], curses_obj=fake)
        app = App(stdscr=win, curses_module=fake)
        result = app.prompt_form(
            "表单",
            [
                FieldSpec("name", "名称", kind="text"),
                FieldSpec("pin", "PIN", kind="secret"),
            ],
        )
        self.assertEqual(result, {"name": "qQ", "pin": ""})

    def test_modal_removed_does_not_silently_submit(self):
        fake = FakeCurses()
        win = FakeWindow(keys=["x", "enter"], curses_obj=fake)
        app = App(stdscr=win, curses_module=fake)
        parent = RecordingScreen(app, title="父屏幕")
        app.push(parent)
        original_handle = FormScreen.handle_key

        def rogue_handle(screen, key):
            k = screen.key_name(key)
            if k == "x":
                # 模拟表单在按键处理中被 pop 移除但未 finished
                app.pop()
                return
            original_handle(screen, key)

        with mock.patch.object(FormScreen, "handle_key", rogue_handle):
            result = app.prompt_form(
                "表单",
                [FieldSpec("name", "名称", kind="text", default="默认值")],
            )
        self.assertIsNone(result)
        self.assertEqual(app.stack, [parent])
        # 隐藏表单未继续消费 Enter，也未提交默认值
        self.assertEqual(win.keys, ["enter"])

    def test_prompt_form_via_fake_window_secret_hidden(self):
        fake = FakeCurses()
        win = FakeWindow(
            height=24,
            width=80,
            keys=list("topsecret") + ["tab", "x", "enter", "backspace", "enter"],
            curses_obj=fake,
        )
        app = App(stdscr=win, curses_module=fake)
        result = app.prompt_form(
            "输入 PIN",
            [
                FieldSpec("pin", "PIN", kind="secret"),
                FieldSpec("count", "数量", kind="int", default="1"),
            ],
        )
        self.assertEqual(result, {"pin": "topsecret", "count": 1})
        history = win.all_history()
        self.assertNotIn("topsecret", history)
        self.assertIn("*********", history)
        self.assertIn("必须是整数", history)
        self.assertEqual(app.stack, [])

    def test_confirm_require_text(self):
        fake = FakeCurses()
        # 错误输入 -> 报错且不关闭；退格修正后 Enter 成功
        win = FakeWindow(
            height=24,
            width=80,
            keys=list("RESETX") + ["enter", "backspace", "enter"],
            curses_obj=fake,
        )
        app = App(stdscr=win, curses_module=fake)
        self.assertTrue(app.confirm("重置", "危险操作", require_text="RESET"))
        history = win.all_history()
        self.assertIn("输入不匹配", history)
        self.assertIn("RESET", history)

        # 直接 Esc 取消
        win2 = FakeWindow(keys=["esc"], curses_obj=fake)
        app2 = App(stdscr=win2, curses_module=fake)
        self.assertFalse(app2.confirm("重置", "危险", require_text="RESET"))

        # 无 require_text: y 确认 n 取消
        win3 = FakeWindow(keys=["y"], curses_obj=fake)
        app3 = App(stdscr=win3, curses_module=fake)
        self.assertTrue(app3.confirm("继续", "确认吗？"))
        win4 = FakeWindow(keys=["n"], curses_obj=fake)
        app4 = App(stdscr=win4, curses_module=fake)
        self.assertFalse(app4.confirm("继续", "确认吗？"))

        # 对话框对象直接验证取消状态
        dialog = ConfirmDialog(title="重置", message="m", require_text="RESET")
        dialog.handle_key("esc")
        self.assertTrue(dialog.finished)
        self.assertTrue(dialog.cancelled)
        self.assertFalse(dialog.result)


# ---------------------------------------------------------------------------
# 菜单、文本屏幕、日志、屏幕栈
# ---------------------------------------------------------------------------
class MenuAndTextTests(unittest.TestCase):
    def test_menu_navigation_and_action(self):
        called = []
        app = FakeApp()
        menu = MenuScreen(
            app,
            title="测试菜单",
            items=[
                ("第一项", lambda: called.append("first"), "desc1"),
                ("禁用项", lambda: called.append("disabled"), "desc2", False),
                ("第三项", lambda: called.append("third"), "desc3"),
            ],
        )
        self.assertIn("第一项", "\n".join(menu.build_lines()))
        menu.handle_key("down")
        # 当前在禁用项，activate 不执行
        self.assertFalse(menu.activate())
        menu.handle_key("down")
        menu.handle_key("enter")
        self.assertEqual(called, ["third"])
        menu.handle_key("up")
        menu.handle_key("k")
        self.assertEqual(menu.selected, 0)
        menu.handle_key("end")
        self.assertEqual(menu.selected, 2)
        menu.handle_key("home")
        self.assertEqual(menu.selected, 0)
        menu.handle_key("q")
        # root (stack 长度 1) -> app.quit
        self.assertEqual(app.quit_called, 1)

    def test_text_view_scroll_and_render(self):
        app = FakeApp()
        app.stack = []
        lines = [f"line-{i}" for i in range(50)]
        view = TextViewScreen(app, title="日志", text="\n".join(lines))
        self.assertEqual(len(view.build_lines()), 50)
        view.handle_key("down")
        view.handle_key("pagedown")
        self.assertGreater(view._scroll, 0)
        view.handle_key("end")
        self.assertGreater(view._scroll, 0)
        win = FakeWindow(keys=[], curses_obj=FakeCurses())
        view.render(win)
        self.assertIn("line-49", win.text())
        view.handle_key("home")
        self.assertEqual(view._scroll, 0)
        view.render(win)
        self.assertIn("line-0", win.text())

    def test_screen_stack_push_pop_replace_and_hooks(self):
        app = App()
        s1 = RecordingScreen(title="一")
        s2 = RecordingScreen(title="二")
        s3 = RecordingScreen(title="三")
        app.push(s1)
        self.assertEqual(s1.entered, 1)
        app.push(s2)
        self.assertEqual(s2.entered, 1)
        app.replace(s3)
        self.assertEqual(s2.left, 1)
        self.assertEqual(s3.entered, 1)
        self.assertIs(app.stack[-1], s3)
        app.pop()
        self.assertEqual(s3.left, 1)
        self.assertIs(app.stack[-1], s1)
        app.close()
        self.assertEqual(s1.left, 1)
        self.assertEqual(app.stack, [])

        # 屏幕 on_enter 异常不会崩溃，转为通知
        class BadEnter(Screen):
            def on_enter(self):
                raise RuntimeError("boom")

        app.push(BadEnter())
        self.assertEqual(len(app.stack), 1)
        self.assertTrue(any("屏幕初始化失败" in e.text for e in app.logs))

    def test_render_tick_resize_min_size_and_run_loop(self):
        fake = FakeCurses()
        win = FakeWindow(
            height=24,
            width=80,
            keys=[FakeCursesError("timeout"), fake.KEY_RESIZE, "q"],
            curses_obj=fake,
        )
        app = App(stdscr=win, curses_module=fake)
        screen = RecordingScreen(app)
        rc = app.run(screen)
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(screen.ticks, 1)
        self.assertEqual(screen.resizes, 1)
        self.assertGreaterEqual(screen.renders, 2)
        self.assertIn("记录屏幕正文", win.text())
        self.assertTrue(all(t == 200 for t in win.timeouts))
        self.assertEqual(screen.left, 1)

        # 最小尺寸提示：仍可 q 退出
        small_win = FakeWindow(height=10, width=40, keys=["q"], curses_obj=fake)
        app_small = App(stdscr=small_win, curses_module=fake)
        screen_small = RecordingScreen(app_small)
        self.assertEqual(app_small.run(screen_small), 0)
        small_text = small_win.text()
        self.assertIn("终端尺寸过小", small_text)
        self.assertIn("60x16", small_text)
        self.assertIn("q", small_text)

    def test_log_ring_limit_no_file_writes_and_redaction(self):
        app = App()
        # 确认 notify 不调用文件写入
        with mock.patch("builtins.open", side_effect=AssertionError("no file writes")):
            for i in range(250):
                app.notify(f"动作 {i} 完成")
        self.assertEqual(len(app.logs), 200)
        self.assertEqual(app.logs[0].text, "动作 50 完成")
        self.assertEqual(app.logs[-1].text, "动作 249 完成")
        self.assertEqual(app.logs.maxlen, 200)

        app.notify("找到 PIN: 123456 与 access code: abcd")
        last = app.logs[-1].text
        self.assertNotIn("123456", last)
        self.assertNotIn("abcd", last)
        self.assertIn("***", last)

        app.notify("第一行\n第二行")
        self.assertNotIn("\n", app.logs[-1].text)
        app.set_status("状态 PIN=777777\n隐藏")
        self.assertNotIn("777777", app.status)
        self.assertNotIn("\n", app.status)

    def test_log_entry_time_and_format(self):
        entry = LogEntry("12:00:00", "info", "hello")
        self.assertEqual(entry.time, "12:00:00")
        self.assertIn("12:00:00", entry.format())
        self.assertEqual(str(entry), entry.format())


# ---------------------------------------------------------------------------
# run_external：endwin/恢复、interactive/capture、异常/Ctrl-C
# ---------------------------------------------------------------------------
class RunExternalTests(unittest.TestCase):
    def test_interactive_suspends_and_restores_and_waits_enter(self):
        fake = FakeCurses()
        win = FakeWindow(curses_obj=fake)
        backend = FakeBackend(CommandResult(returncode=0, stdout="SENSITIVE_OUT", stderr=""))
        waited = []
        app = App(
            backend,
            win,
            curses_module=fake,
            wait_enter=lambda: waited.append(True),
        )
        app.stack = [RecordingScreen(app)]
        result = app.run_external(
            ["picokey-flash-backup", "/tmp/out.uf2"],
            stdin_data="SECRET_STDIN\n",
            interactive=True,
            capture=False,
            warning="即将运行交互式备份",
        )
        self.assertTrue(result.ok)
        self.assertEqual(fake.count("def_prog_mode"), 1)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)
        self.assertEqual(len(waited), 1)
        self.assertFalse(app._suspended)
        self.assertEqual(len(backend.calls), 1)
        self.assertFalse(backend.calls[0]["capture"])
        self.assertEqual(backend.calls[0]["stdin_data"], "SECRET_STDIN\n")
        # 恢复后重绘
        self.assertGreaterEqual(win.refreshed, 1)
        log_text = "\n".join(e.text for e in app.logs)
        self.assertNotIn("SECRET_STDIN", log_text)
        self.assertNotIn("SENSITIVE_OUT", log_text)
        self.assertIn("退出码 0", log_text)

    def test_capture_mode_no_wait_and_output_not_logged(self):
        fake = FakeCurses()
        win = FakeWindow(curses_obj=fake)
        backend = FakeBackend(
            CommandResult(returncode=0, stdout="CAPTURED_SECRET_OUTPUT", stderr="ERR_OUT")
        )
        waited = []
        app = App(backend, win, curses_module=fake, wait_enter=lambda: waited.append(True))
        app.stack = [RecordingScreen(app)]
        result = app.run_external(
            ["picokey-oath", "info"], interactive=True, capture=True
        )
        self.assertEqual(result.stdout, "CAPTURED_SECRET_OUTPUT")
        self.assertEqual(waited, [])
        self.assertEqual(backend.calls[0]["capture"], True)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)
        log_text = "\n".join(e.text for e in app.logs)
        self.assertNotIn("CAPTURED_SECRET_OUTPUT", log_text)
        self.assertNotIn("ERR_OUT", log_text)

    def test_exception_restores_terminal_and_redraws(self):
        fake = FakeCurses()
        win = FakeWindow(curses_obj=fake)
        backend = FakeBackend(exc=RuntimeError("boom PIN: 999999"))
        app = App(backend, win, curses_module=fake, wait_enter=lambda: None)
        app.stack = [RecordingScreen(app)]
        result = app.run_external(["cmd"], interactive=False, capture=True)
        self.assertEqual(result.returncode, -1)
        self.assertIn("命令执行失败", result.error or "")
        self.assertNotIn("999999", result.error or "")
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)
        self.assertFalse(app._suspended)
        self.assertGreaterEqual(win.refreshed, 1)
        self.assertTrue(any("操作失败" not in e.text for e in app.logs))

    def test_keyboard_interrupt_restores_then_reraises(self):
        fake = FakeCurses()
        win = FakeWindow(curses_obj=fake)
        backend = FakeBackend(exc=KeyboardInterrupt())
        app = App(backend, win, curses_module=fake, wait_enter=lambda: None)
        app.stack = [RecordingScreen(app)]
        with self.assertRaises(KeyboardInterrupt):
            app.run_external(["cmd"], interactive=True, capture=False)
        self.assertFalse(app._suspended)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)
        self.assertGreaterEqual(win.refreshed, 1)

    def test_wait_enter_keyboard_interrupt_restores_then_reraises(self):
        fake = FakeCurses()
        win = FakeWindow(curses_obj=fake)
        backend = FakeBackend(CommandResult(returncode=0))

        def interrupt_wait():
            raise KeyboardInterrupt()

        app = App(backend, win, curses_module=fake, wait_enter=interrupt_wait)
        app.stack = [RecordingScreen(app)]
        with self.assertRaises(KeyboardInterrupt):
            app.run_external(["cmd"], interactive=True, capture=False)
        self.assertFalse(app._suspended)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)

    def test_fake_curses_injected_via_sys_modules(self):
        fake = FakeCurses()
        win = FakeWindow(curses_obj=fake)
        backend = FakeBackend(CommandResult(returncode=0))
        with mock.patch.dict(sys.modules, {"curses": fake}):
            app = App(backend, win)
            app.stack = [RecordingScreen(app)]
            app.init_colors()
            self.assertTrue(app.use_color)
            app.run_external(["cmd"], interactive=False, capture=True)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)


# ---------------------------------------------------------------------------
# 仪表盘
# ---------------------------------------------------------------------------
class DashboardTests(unittest.TestCase):
    def make_screen(self, backend, external_results=None, stack=None):
        app = FakeApp(backend=backend, external_results=external_results, stack=stack)
        screen = DashboardScreen(app)
        return app, screen

    def test_dashboard_probe_success(self):
        backend = DashboardBackend(
            device=make_full_device(),
            pcsc=PcscStatus(ok=True, readers=("Reader A",), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni"),
        )
        app, screen = self.make_screen(backend)
        screen.on_enter()
        text = "\n".join(screen.build_lines())
        self.assertIn("Pico Key", text)
        self.assertIn("1.2.3", text)
        self.assertIn("2e8a:1234", text)
        self.assertIn("/dev/hidraw0", text)
        self.assertIn("PIN 状态：已设置", text)
        self.assertIn("剩余尝试次数 3", text)
        self.assertIn("Reader A", text)
        self.assertIn("[可用] picokey-oath", text)
        self.assertIn("[缺失] picokey-phy", text)
        self.assertIn("未找到 picokey-phy", text)
        self.assertIn("0.1.0", text)
        self.assertIn("sha-ni", text)
        self.assertIn("不会自动执行备份/审计/写操作", text)
        self.assertEqual(
            set(backend.calls),
            {"probe_device", "probe_pcsc", "probe_scripts", "probe_pin_audit"},
        )
        self.assertEqual(app.external_calls, [])

    def test_dashboard_no_device_and_failures(self):
        backend = DashboardBackend(
            device=DeviceStatus(ok=False, error="未找到 FIDO 设备"),
            pcsc=PcscStatus(ok=False, error="未发现 PC/SC 读卡器", has_pyscard=False),
            scripts={
                "picokey-oath": ScriptStatus(available=False, error="未找到 picokey-oath"),
                "flash-extract": ScriptStatus(available=False, error="不可用"),
            },
            pin_audit=PinAuditStatus(ok=False, error="未找到 picokey-pin-audit"),
        )
        app, screen = self.make_screen(backend)
        screen.on_enter()
        text = "\n".join(screen.build_lines())
        self.assertIn("未检测到 FIDO 设备（请检查插入或 hidraw 权限）", text)
        self.assertIn("未找到 FIDO 设备", text)
        self.assertIn("未发现 PC/SC 读卡器", text)
        self.assertIn("[缺失] picokey-oath", text)
        self.assertIn("[缺失] flash-extract", text)
        self.assertIn("未找到 picokey-pin-audit", text)
        self.assertEqual(app.external_calls, [])

    def test_dashboard_multi_device(self):
        device = make_full_device()
        device.device_count = 3
        backend = DashboardBackend(
            device=device,
            pcsc=PcscStatus(ok=True, readers=("R1", "R2"), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="scalar"),
        )
        _app, screen = self.make_screen(backend)
        screen.on_enter()
        text = "\n".join(screen.build_lines())
        self.assertIn("检测到 3 个 FIDO 设备，默认使用第一个", text)
        self.assertIn("R1、R2", text)
        self.assertIn("scalar", text)

    def test_dashboard_probe_exceptions_isolated(self):
        backend = DashboardBackend(
            device=make_full_device(),
            pcsc=PcscStatus(ok=True, readers=("Reader X",), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni"),
            raise_for=("device", "pcsc"),
        )
        _app, screen = self.make_screen(backend)
        screen.on_enter()  # 不抛出
        text = "\n".join(screen.build_lines())
        self.assertIn("探测异常：设备探测炸了", text)
        self.assertIn("探测异常：PCSC 探测炸了", text)
        # 其它探测仍正常显示
        self.assertIn("[可用] picokey-oath", text)
        self.assertIn("sha-ni", text)
        self.assertEqual(
            backend.calls,
            ["probe_device", "probe_pcsc", "probe_scripts", "probe_pin_audit"],
        )

    def test_dashboard_r_refresh_and_q_exit(self):
        backend = DashboardBackend(
            device=make_full_device(),
            pcsc=PcscStatus(ok=True, readers=("Reader A",), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni"),
        )
        app, screen = self.make_screen(backend, stack=[])
        app.stack = [screen]
        screen.on_enter()
        backend.calls.clear()
        app.notices.clear()
        screen.handle_key("r")
        self.assertEqual(
            set(backend.calls),
            {"probe_device", "probe_pcsc", "probe_scripts", "probe_pin_audit"},
        )
        self.assertTrue(any("仪表盘已刷新" in text for _lvl, text in app.notices))
        screen.handle_key("q")
        self.assertEqual(app.quit_called, 1)

    def test_dashboard_q_exits_app_when_pushed_from_main_menu(self):
        backend = DashboardBackend(
            device=make_full_device(),
            pcsc=PcscStatus(ok=True, readers=("Reader A",), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni"),
        )
        app = FakeApp(backend=backend)
        orig_import = importlib.import_module

        def fake_import(name, package=None):
            simple = name.split(".")[-1]
            if simple.startswith("tui_screens_"):
                raise ModuleNotFoundError(name)
            return orig_import(name, package)

        with mock.patch.object(tui_app.importlib, "import_module", side_effect=fake_import):
            menu = tui_app.build_main_menu(app)
        app.stack.append(menu)
        # 主菜单第一项即仪表盘，经菜单 push 进入后栈中有主菜单 + 仪表盘
        menu.activate()
        self.assertIsInstance(app.stack[-1], DashboardScreen)
        self.assertEqual(len(app.stack), 2)
        app.stack[-1].handle_key("q")
        self.assertEqual(app.quit_called, 1)
        self.assertEqual(app.pop_called, 0)
        # 大写 Q 同样退出
        app.stack[-1].handle_key("Q")
        self.assertEqual(app.quit_called, 2)

    def test_dashboard_oath_summary_success_and_no_secret_in_log(self):
        backend = DashboardBackend(
            device=make_full_device(),
            pcsc=PcscStatus(ok=True, readers=("Reader A",), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni"),
        )
        info_text = "\n".join(
            [
                "OATH 应用版本: 5.7",
                "设备名: TESTCARD",
                "Access code 保护: 是",
                "OATH 账户数量: 2",
            ]
        )
        list_text = json.dumps(
            [
                {"name": "alice", "type": "TOTP", "algo": "SHA1"},
                {"name": "bob", "type": "HOTP", "algo": "SHA256"},
            ]
        )
        app, screen = self.make_screen(
            backend,
            external_results=[
                CommandResult(returncode=0, stdout=info_text),
                CommandResult(returncode=0, stdout=list_text),
            ],
        )
        screen.on_enter()
        self.assertEqual(app.external_calls, [])
        screen.handle_key("o")
        self.assertEqual(len(app.external_calls), 2)
        first = app.external_calls[0]
        second = app.external_calls[1]
        self.assertEqual(first["argv"][0], "/fake/bin/picokey-oath")
        self.assertIn("info", first["argv"])
        self.assertIn("list", second["argv"])
        self.assertIn("--json", second["argv"])
        self.assertNotIn("--access-code", " ".join(first["argv"] + second["argv"]))
        self.assertNotIn("--access-code", " ".join(first["argv"] + second["argv"]))
        self.assertTrue(first["interactive"])
        self.assertTrue(first["capture"])
        self.assertTrue(second["interactive"])
        self.assertTrue(second["capture"])
        text = "\n".join(screen.build_lines())
        self.assertIn("版本 5.7", text)
        self.assertIn("Access code 保护：是", text)
        self.assertIn("账户 2 个", text)
        # 原始输出/敏感内容不写入日志通知
        notices = "\n".join(text for _lvl, text in app.notices)
        self.assertNotIn("alice", notices)
        self.assertNotIn("bob", notices)
        self.assertNotIn("Access code", notices)

    def test_dashboard_oath_failures_do_not_crash(self):
        backend = DashboardBackend(
            device=DeviceStatus(ok=False, error="无设备"),
            pcsc=PcscStatus(ok=False, error="无读卡器"),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=False, error="无审计"),
        )
        # info 失败
        app, screen = self.make_screen(
            backend,
            external_results=[
                CommandResult(returncode=1, stderr="未发现读卡器", error="命令退出码 1: 未发现读卡器")
            ],
        )
        screen.on_enter()
        screen.handle_key("o")
        text = "\n".join(screen.build_lines())
        self.assertIn("刷新失败", text)
        self.assertIn("未发现读卡器", text)
        self.assertEqual(len(app.external_calls), 1)
        self.assertTrue(any("OATH 摘要刷新失败" in t for _l, t in app.notices))

        # info 成功、list 失败
        info_text = "OATH 应用版本: 5.7\n设备名: CARD\nAccess code 保护: 否\n"
        app2, screen2 = self.make_screen(
            backend,
            external_results=[
                CommandResult(returncode=0, stdout=info_text),
                CommandResult(returncode=2, stderr="列表失败原因"),
            ],
        )
        screen2.on_enter()
        screen2.handle_key("o")
        text2 = "\n".join(screen2.build_lines())
        self.assertIn("列表刷新失败", text2)
        self.assertIn("列表失败原因", text2)
        self.assertEqual(len(app2.external_calls), 2)

        # list JSON 畸形
        app3, screen3 = self.make_screen(
            backend,
            external_results=[
                CommandResult(returncode=0, stdout=info_text),
                CommandResult(returncode=0, stdout="not-json"),
            ],
        )
        screen3.on_enter()
        screen3.handle_key("o")
        text3 = "\n".join(screen3.build_lines())
        self.assertIn("刷新失败", text3)

        # 脚本缺失
        missing_backend = DashboardBackend(raise_for=("require",))
        app4, screen4 = self.make_screen(missing_backend)
        screen4.on_enter()
        screen4.handle_key("o")
        text4 = "\n".join(screen4.build_lines())
        self.assertIn("刷新失败", text4)
        self.assertIn("未找到 picokey-oath", text4)
        self.assertEqual(app4.external_calls, [])

        # run_external 抛异常也不崩溃
        app5, screen5 = self.make_screen(
            backend, external_results=[RuntimeError("外部调用失败 boom")]
        )
        screen5.on_enter()
        screen5.handle_key("o")
        text5 = "\n".join(screen5.build_lines())
        self.assertIn("刷新失败", text5)
        self.assertIn("boom", text5)

    def test_dashboard_render_scroll_and_resize(self):
        backend = DashboardBackend(
            device=make_full_device(),
            pcsc=PcscStatus(ok=True, readers=("Reader A",), has_pyscard=True),
            scripts=make_scripts_all(),
            pin_audit=PinAuditStatus(ok=True, version="0.1.0", backend="sha-ni"),
        )
        app, screen = self.make_screen(backend)
        screen.on_enter()
        win = FakeWindow(height=20, width=80, curses_obj=FakeCurses())
        screen.render(win)
        self.assertIn("仪表盘", win.text())
        before = screen._scroll
        screen.handle_key("j")
        self.assertGreater(screen._scroll, before)
        screen.handle_key("pagedown")
        self.assertGreater(screen._scroll, 0)
        screen.handle_key("home")
        self.assertEqual(screen._scroll, 0)
        screen.handle_key("up")
        self.assertEqual(screen._scroll, 0)
        app.size_value = (10, 40)
        screen.on_resize()
        screen.render(win)


# ---------------------------------------------------------------------------
# 主菜单装配
# ---------------------------------------------------------------------------
class MainMenuTests(unittest.TestCase):
    def test_build_main_menu_all_modules_loaded(self):
        created = []
        fake_modules = {}
        for module_name, label in tui_app.SCREEN_MODULES:
            mod = types.ModuleType(module_name)
            mod.MENU_LABEL = f"标签-{module_name}"
            mod.built_screens = []

            def make_builder(name):
                def builder(app):
                    screen = RecordingScreen(app, title=f"screen-{name}")
                    fake_modules[name].built_screens.append(screen)
                    created.append((name, app))
                    return screen
                return builder

            mod.build_screen = make_builder(module_name)
            fake_modules[module_name] = mod

        orig_import = importlib.import_module

        def fake_import(name, package=None):
            simple = name.split(".")[-1]
            if simple in fake_modules:
                return fake_modules[simple]
            return orig_import(name, package)

        app = FakeApp()
        with mock.patch.object(tui_app.importlib, "import_module", side_effect=fake_import):
            menu = tui_app.build_main_menu(app)
        labels = [item["label"] for item in menu.items]
        expected_labels = ["仪表盘"] + [f"标签-{m[0]}" for m in tui_app.SCREEN_MODULES] + [
            "操作日志",
            "帮助 / 关于",
            "退出",
        ]
        self.assertEqual(labels, expected_labels)
        self.assertEqual(len(created), len(tui_app.SCREEN_MODULES))
        # 每个模块只调用一次 build_screen
        for module_name, _label in tui_app.SCREEN_MODULES:
            self.assertEqual(len(fake_modules[module_name].built_screens), 1)

        # 模块项动作推送对应屏幕
        module_item = menu.items[1]
        module_item["action"]()
        self.assertIsInstance(app.push_called[-1], RecordingScreen)
        self.assertEqual(app.push_called[-1].title, f"screen-{tui_app.SCREEN_MODULES[0][0]}")

        # 仪表盘项
        menu.items[0]["action"]()
        self.assertIsInstance(app.push_called[-1], DashboardScreen)

        # 日志/帮助/退出
        app.logs = deque([LogEntry("10:00:00", "info", "测试日志")])
        logs_item = next(i for i in menu.items if i["label"] == "操作日志")
        logs_item["action"]()
        logs_screen = app.push_called[-1]
        self.assertIsInstance(logs_screen, TextViewScreen)
        self.assertIn("测试日志", "\n".join(logs_screen.build_lines()))
        help_item = next(i for i in menu.items if i["label"] == "帮助 / 关于")
        help_item["action"]()
        help_screen = app.push_called[-1]
        self.assertIsInstance(help_screen, TextViewScreen)
        self.assertIn("安全说明", "\n".join(help_screen.build_lines()))
        quit_item = next(i for i in menu.items if i["label"] == "退出")
        quit_item["action"]()
        self.assertEqual(app.quit_called, 1)

    def test_build_main_menu_missing_and_failing_modules(self):
        def fake_import(name, package=None):
            simple = name.split(".")[-1]
            if simple == "tui_screens_ctap":
                raise ModuleNotFoundError(name)  # 显式模拟模块缺失
            if simple == "tui_screens_passkey":
                mod = types.ModuleType(simple)
                mod.MENU_LABEL = "Passkey"
                mod.build_screen = lambda app: (_ for _ in ()).throw(
                    RuntimeError("构建失败")
                )
                return mod
            if simple == "tui_screens_oath":
                mod = types.ModuleType(simple)
                mod.MENU_LABEL = "OATH / TOTP / HOTP"
                mod.build_screen = lambda app: RecordingScreen(app, title="oath-ok")
                return mod
            raise ModuleNotFoundError(name)

        app = FakeApp()
        with mock.patch.object(tui_app.importlib, "import_module", side_effect=fake_import):
            menu = tui_app.build_main_menu(app)
        labels = [item["label"] for item in menu.items]
        self.assertIn("模块未加载（PIN / 配置 / 重置）", labels)
        self.assertIn("模块未加载（Passkey）", labels)
        self.assertIn("OATH / TOTP / HOTP", labels)
        self.assertIn("模块未加载（EF_PHY / LED）", labels)
        self.assertIn("模块未加载（备份 / 恢复 / 刷固件）", labels)
        self.assertIn("模块未加载（离线工具 / 安全审计）", labels)
        self.assertIn("仪表盘", labels)
        self.assertIn("退出", labels)
        # 失败项 disabled，无法 activate
        missing_item = next(i for i in menu.items if i["label"].startswith("模块未加载"))
        self.assertFalse(missing_item["enabled"])
        self.assertIsNone(missing_item["action"])
        # 正常模块项动作推送 screen
        oath_item = next(i for i in menu.items if i["label"] == "OATH / TOTP / HOTP")
        oath_item["action"]()
        self.assertEqual(app.push_called[-1].title, "oath-ok")

    def test_format_logs_redacts_secret(self):
        app = App()
        app.notify("PIN: 445566 添加成功")
        text = tui_app._format_logs(app)
        self.assertIn("仅内存", text)
        self.assertNotIn("445566", text)
        self.assertIn("***", text)


# ---------------------------------------------------------------------------
# 入口、非 TTY、pyproject
# ---------------------------------------------------------------------------
class EntryPointTests(unittest.TestCase):
    def run_module(self, args, timeout=10):
        env = dict(os.environ)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = SRC + (os.pathsep + existing if existing else "")
        return subprocess.run(
            [sys.executable, "-m", "picokey_tools.tui_app"] + list(args),
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )

    def test_help_subprocess(self):
        proc = self.run_module(["--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("picokey-tui", proc.stdout)
        self.assertIn("--no-color", proc.stdout)

    def test_version_subprocess(self):
        proc = self.run_module(["--version"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("picokey-tui", proc.stdout)
        self.assertIn("0.1.0", proc.stdout)

    def test_non_tty_subprocess_returns_2(self):
        proc = self.run_module([])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("终端", proc.stderr)
        self.assertIn("TTY", proc.stderr)

    def test_main_non_tty_in_process(self):
        stdin = io.StringIO("")
        stdout = io.StringIO("")
        stderr = io.StringIO()
        with mock.patch.object(sys, "stdin", stdin), mock.patch.object(
            sys, "stdout", stdout
        ), contextlib.redirect_stderr(stderr):
            rc = tui_app.main([])
        self.assertEqual(rc, 2)
        self.assertIn("终端", stderr.getvalue())

    def test_main_help_in_process(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tui_app.main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("picokey-tui", out.getvalue())

    def test_no_color_arg_parse(self):
        args, code = tui_app._parse_args(["--no-color"])
        self.assertEqual(code, 0)
        self.assertTrue(args.no_color)
        args2, code2 = tui_app._parse_args([])
        self.assertEqual(code2, 0)
        self.assertFalse(args2.no_color)

    def test_run_tui_keyboard_interrupt_returns_130_and_restores(self):
        fake = FakeCurses()
        win = FakeWindow(height=24, width=80, keys=["\x03"], curses_obj=fake)
        fake.window = win
        real_build = tui_app.build_main_menu
        with mock.patch.dict(sys.modules, {"curses": fake}), mock.patch.object(
            tui_app,
            "build_main_menu",
            side_effect=lambda app: tui_ui.MenuScreen(app, title="root", items=[]),
        ):
            rc = tui_app._run_tui(no_color=True)
        self.assertEqual(rc, 130)
        self.assertEqual(fake.count("initscr"), 1)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertIn("nocbreak", fake.calls)
        self.assertIn("echo", fake.calls)

    def test_run_tui_curses_import_failure_returns_1(self):
        import builtins

        real_import = builtins.__import__
        err = io.StringIO()

        def fake_import(name, *args, **kwargs):
            if name == "curses":
                raise ImportError("no curses module")
            return real_import(name, *args, **kwargs)

        saved = sys.modules.pop("curses", None)
        try:
            with mock.patch("builtins.__import__", side_effect=fake_import):
                with contextlib.redirect_stderr(err):
                    rc = tui_app._run_tui(no_color=False)
        finally:
            if saved is not None:
                sys.modules["curses"] = saved
        self.assertEqual(rc, 1)
        self.assertIn("curses", err.getvalue())

    def test_lazy_import_no_curses_or_fido2(self):
        code = (
            "import sys; import picokey_tools.tui_ui, picokey_tools.tui_app; "
            "assert 'curses' not in sys.modules, 'curses imported'; "
            "assert 'fido2' not in sys.modules, 'fido2 imported'; "
            "print('ok')"
        )
        env = dict(os.environ)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = SRC + (os.pathsep + existing if existing else "")
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "ok")

    def test_pyproject_console_script(self):
        content = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('picokey-tui = "picokey_tools.tui_app:main"', content)
        self.assertIn('dependencies = ["fido2==2.3.0", "cryptography>=41"]', content)
        try:
            import tomllib  # type: ignore
        except Exception:
            tomllib = None
        if tomllib is not None:
            data = tomllib.loads(content)
            self.assertEqual(
                data["project"]["scripts"]["picokey-tui"], "picokey_tools.tui_app:main"
            )


if __name__ == "__main__":
    unittest.main()
