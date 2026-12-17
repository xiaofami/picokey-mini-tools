"""T5 EF_PHY / LED 屏幕离线单元测试。

所有用例只使用 fake App/backend 与 fake 脚本输出，不访问真实读卡器、
设备或网络，也不调用真实 ``picokey-phy`` 脚本。
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from picokey_tools.tui_backend import CommandResult, FieldSpec
from picokey_tools.tui_screens_phy import (
    LED_DRIVERS,
    LED_ORDERS,
    MENU_LABEL,
    PHY_SCRIPT,
    PhyScreen,
    build_screen,
    build_set_fields,
    format_phy_read,
)
from picokey_tools.tui_ui import FormScreen, Screen, TextViewScreen

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")

FAKE_SCRIPT = "/fake/scripts/picokey-phy"

SAMPLE_READ_OUTPUT = """\
EF_PHY 原始数据 (18 字节): 0004120912090110100b01020f020002001e0101
  [0x00] len=4 hex=12091209
    VID:PID = 1209:0001
  [LED_GPIO] len=1 hex=10
    LED GPIO = 16
  [LED_BTNESS] len=1 hex=0f
    LED brightness = 15
  [LED_DRIVER] len=2 hex=0202
    LED driver = ws2812, order = GRB
  [OPTS] len=2 hex=0000
    opts = 0x0000 (none)
  [UP_BTN] len=1 hex=1e
    user presence button timeout = 30s
  [0x0B] len=1 hex=01
    enabled USB interfaces = 0x01 (fido)
  [0x09] len=8 hex=5069636f204b6579
    USB product = Pico Key
"""

SAMPLE_READ_DISABLED_OUTPUT = """\
EF_PHY 原始数据 (8 字节): 0004120912090b0100
  [0x00] len=4 hex=12091209
    VID:PID = 1209:0001
  [UP_BTN] len=1 hex=00
    user presence button timeout = 0s (disabled)
"""


# ---------------------------------------------------------------------------
# fake App / backend / window
# ---------------------------------------------------------------------------
class FakeBackend:
    def __init__(self, scripts=None, errors=None, require_mode=False):
        self.scripts = dict(scripts or {})
        self.errors = dict(errors or {})
        self.require_mode = require_mode
        self.find_calls = []
        self.require_calls = []
        if require_mode:
            self.require_script = self._require_script

    def find_script(self, name):
        self.find_calls.append(name)
        if name in self.errors:
            return None, self.errors[name]
        if name in self.scripts:
            return self.scripts[name], None
        return None, f"未找到脚本 {name}"

    def _require_script(self, name):
        self.require_calls.append(name)
        path, error = self.find_script(name)
        if not path:
            from picokey_tools.tui_backend import BackendError

            raise BackendError(error or f"未找到脚本 {name}")
        return path


class FakeApp:
    def __init__(self, backend=None):
        self.backend = backend if backend is not None else FakeBackend(DEFAULT_SCRIPTS)
        self.prompt_results = []
        self.confirm_results = []
        self.run_results = []
        self.run_side_effect = None
        self.form_calls = []
        self.confirm_calls = []
        self.run_calls = []
        self.notifications = []
        self.statuses = []
        self.pushed = []
        self.stack = [object(), object()]
        self.pop_calls = 0
        self.quit_calls = 0

    def prompt_form(self, title, fields):
        self.form_calls.append({"title": title, "fields": list(fields)})
        if not self.prompt_results:
            return None
        item = self.prompt_results.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def confirm(self, title, message, *, require_text=None):
        self.confirm_calls.append(
            {"title": title, "message": message, "require_text": require_text}
        )
        if not self.confirm_results:
            return False
        item = self.confirm_results.pop(0)
        if isinstance(item, BaseException):
            raise item
        return bool(item)

    def run_external(
        self, argv, *, stdin_data=None, interactive=True, capture=False, warning=None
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
        if self.run_side_effect is not None:
            self.run_side_effect(list(argv))
        if not self.run_results:
            return CommandResult(returncode=0)
        item = self.run_results.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def notify(self, text, level="info"):
        self.notifications.append((str(text), str(level)))

    def set_status(self, text):
        self.statuses.append(str(text))

    def push(self, screen):
        self.pushed.append(screen)
        self.stack.append(screen)
        return screen

    def pop(self):
        self.pop_calls += 1
        if self.stack:
            return self.stack.pop()
        return None

    def quit(self):
        self.quit_calls += 1

    def size(self):
        return (24, 80)

    def notification_text(self):
        return "\n".join(text for text, _level in self.notifications)

    def all_ui_text(self):
        parts = [self.notification_text(), "\n".join(self.statuses)]
        for call in self.confirm_calls:
            parts.append(str(call.get("title")))
            parts.append(str(call.get("message")))
            parts.append(str(call.get("require_text")))
        for call in self.form_calls:
            parts.append(str(call.get("title")))
            parts.append(repr(call.get("fields")))
        for call in self.run_calls:
            parts.append(repr(call.get("argv")))
            parts.append(str(call.get("warning")))
        for screen in self.pushed:
            parts.append(str(getattr(screen, "text", "")))
        return "\n".join(parts)


DEFAULT_SCRIPTS = {PHY_SCRIPT: FAKE_SCRIPT}


class FakeWindow:
    def __init__(self, height=24, width=80):
        self.height = height
        self.width = width
        self.writes = []
        self.erased = 0
        self.refreshed = 0

    def getmaxyx(self):
        return self.height, self.width

    def erase(self):
        self.erased += 1
        self.writes = []

    def addstr(self, y, x, text, *args):
        self.writes.append((y, x, str(text)))

    def refresh(self):
        self.refreshed += 1

    def text(self):
        return "\n".join(item[2] for item in self.writes)


class RealFormApp(FakeApp):
    """prompt_form 使用真实 ``tui_ui.FormScreen``，按脚本化按键驱动。

    不是返回预设字典的 fake prompt_form：键序列会经过真实 FormScreen 的
    初始值、逐字输入、choice/bool 切换、validate() 与 submit() 逻辑。
    """

    def __init__(self, backend=None):
        super().__init__(backend)
        self.form_key_sequences = []
        self.form_screens = []
        self.last_form = None

    def prompt_form(self, title, fields):
        self.form_calls.append({"title": title, "fields": list(fields)})
        form = FormScreen(self, title=title, fields=fields)
        self.form_screens.append(form)
        self.last_form = form
        keys = (
            self.form_key_sequences.pop(0)
            if self.form_key_sequences
            else ["enter"]
        )
        for key in keys:
            if form.finished:
                break
            form.handle_key(key)
        if form.finished and not form.cancelled:
            return form.result
        return None


class PhyScreenTestBase(unittest.TestCase):
    def make_app(
        self,
        *,
        scripts=None,
        errors=None,
        require_mode=False,
        prompts=None,
        confirms=None,
        runs=None,
        run_side_effect=None,
    ):
        backend = FakeBackend(
            DEFAULT_SCRIPTS if scripts is None else scripts,
            errors or {},
            require_mode=require_mode,
        )
        app = FakeApp(backend)
        app.prompt_results = list(prompts or [])
        app.confirm_results = list(confirms or [])
        app.run_results = list(runs or [])
        app.run_side_effect = run_side_effect
        return app

    def make_screen(self, app=None):
        if app is None:
            app = self.make_app()
        screen = build_screen(app)
        screen.on_enter()
        return screen, app


# ---------------------------------------------------------------------------
# 模块契约 / 屏幕协议
# ---------------------------------------------------------------------------
class ModuleContractTests(PhyScreenTestBase):
    def test_menu_label_build_screen_and_items(self):
        self.assertEqual(MENU_LABEL, "EF_PHY / LED")
        screen, app = self.make_screen()
        self.assertIsInstance(screen, Screen)
        self.assertIsInstance(screen, PhyScreen)
        self.assertEqual(screen.title, "EF_PHY / LED")
        labels = [item["label"] for item in screen.items]
        self.assertEqual(len(labels), 4)
        self.assertTrue(any("read" in label for label in labels))
        self.assertTrue(any("zero" in label for label in labels))
        self.assertTrue(any("set" in label for label in labels))
        self.assertTrue(any("bootsel" in label for label in labels))
        self.assertTrue(app.statuses)
        self.assertIn("EF_PHY", app.statuses[-1])

    def test_module_top_level_imports_no_forbidden_modules(self):
        path = (
            ROOT / "src" / "picokey_tools" / "tui_screens_phy.py"
        )
        import ast

        tree = ast.parse(path.read_text(encoding="utf-8"))
        top_level = []
        for node in tree.body:
            if isinstance(node, ast.Import):
                top_level.extend(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level.append(node.module.split(".")[0])
        for forbidden in ("fido2", "curses", "smartcard"):
            self.assertNotIn(forbidden, top_level)

    def test_import_without_curses_fido2_smartcard(self):
        code = (
            "import sys\n"
            "sys.modules['curses'] = None\n"
            "sys.modules['fido2'] = None\n"
            "sys.modules['smartcard'] = None\n"
            "from picokey_tools.tui_screens_phy import MENU_LABEL, build_screen\n"
            "print(MENU_LABEL)\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = SRC
        proc = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("EF_PHY / LED", proc.stdout)

    def test_render_normal_and_small_window(self):
        screen, _app = self.make_screen()
        win = FakeWindow(24, 80)
        screen.render(win)
        self.assertGreaterEqual(win.erased, 1)
        self.assertGreaterEqual(win.refreshed, 1)
        text = win.text()
        self.assertIn("EF_PHY", text)
        self.assertIn("read", text)
        small = FakeWindow(10, 30)
        screen.render(small)  # 最小尺寸提示路径也不崩溃
        self.assertGreaterEqual(small.refreshed, 1)

    def test_q_esc_pop_and_ctrl_c_raises(self):
        screen, app = self.make_screen()
        screen.handle_key("q")
        self.assertEqual(app.pop_calls, 1)
        # 栈从 2 项降为根屏幕后，再次 esc 应退出应用
        screen.handle_key("esc")
        self.assertEqual(app.quit_calls, 1)
        with self.assertRaises(KeyboardInterrupt):
            screen.handle_key("\x03")

    def test_enter_dispatches_menu_actions(self):
        app = self.make_app(
            prompts=[None, None],
            confirms=[False, False],
            runs=[CommandResult(returncode=0, stdout=SAMPLE_READ_OUTPUT)],
        )
        screen, _ = self.make_screen(app)
        # 第 1 项：read
        screen.handle_key("enter")
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(app.run_calls[0]["argv"], [FAKE_SCRIPT, "read"])
        # 第 2 项：preset zero（确认取消，不执行）
        screen.handle_key("down")
        screen.handle_key("enter")
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(len(app.run_calls), 1)
        # 第 3 项：set（表单取消）
        screen.handle_key("down")
        screen.handle_key("enter")
        self.assertEqual(len(app.form_calls), 1)
        # 第 4 项：bootsel（确认取消）
        screen.handle_key("down")
        screen.handle_key("enter")
        self.assertEqual(len(app.confirm_calls), 2)
        self.assertEqual(len(app.run_calls), 1)


# ---------------------------------------------------------------------------
# set 表单字段
# ---------------------------------------------------------------------------
class SetFieldsTests(unittest.TestCase):
    def test_fields_are_optional_text_with_blank_defaults(self):
        fields = build_set_fields()
        self.assertTrue(all(isinstance(f, FieldSpec) for f in fields))
        self.assertEqual(
            [f.name for f in fields],
            [
                "led-driver",
                "led-gpio",
                "led-order",
                "brightness",
                "button-timeout",
                "dry-run",
                "no-reboot",
            ],
        )
        by_name = {f.name: f for f in fields}
        # P1: 可留空表单——五个配置字段都用 text + default=""，真实 FormScreen
        # 默认空提交不会因为 int/choice 校验而失败，也不会自动带 pico/RGB。
        for name in (
            "led-driver",
            "led-gpio",
            "led-order",
            "brightness",
            "button-timeout",
        ):
            self.assertEqual(by_name[name].kind, "text", name)
            self.assertEqual(by_name[name].default, "", name)
            self.assertIsNone(by_name[name].choices, name)
            self.assertIn("留空", by_name[name].help)
        self.assertIn("pico / pimoroni / ws2812 / none", by_name["led-driver"].help)
        self.assertEqual(
            list(LED_DRIVERS), ["pico", "pimoroni", "ws2812", "none"]
        )
        self.assertIn("RGB / RBG / GRB / GBR / BRG / BGR", by_name["led-order"].help)
        self.assertEqual(
            list(LED_ORDERS), ["RGB", "RBG", "GRB", "GBR", "BRG", "BGR"]
        )
        self.assertIn("0-29", by_name["led-gpio"].help)
        self.assertIn("0-15", by_name["brightness"].help)
        self.assertIn("0-255", by_name["button-timeout"].help)
        self.assertEqual(by_name["dry-run"].kind, "bool")
        self.assertEqual(by_name["no-reboot"].kind, "bool")
        self.assertIs(by_name["dry-run"].default, False)
        self.assertIs(by_name["no-reboot"].default, False)
        # 没有 secret 字段
        self.assertEqual([f for f in fields if f.kind == "secret"], [])

    def test_real_form_screen_defaults_are_blank_and_valid(self):
        form = FormScreen(fields=build_set_fields())
        # 真实 FormScreen 初始化后所有配置字段均为空，不自动选中 pico/RGB。
        self.assertEqual(
            form.raw_values,
            ["", "", "", "", "", False, False],
        )
        values, error = form.validate()
        self.assertEqual(error, "")
        self.assertEqual(
            values,
            {
                "led-driver": "",
                "led-gpio": "",
                "led-order": "",
                "brightness": "",
                "button-timeout": "",
                "dry-run": False,
                "no-reboot": False,
            },
        )
        # 直接按 Enter 提交也能成功（不会像 int/choice 那样报空值错误）。
        form.handle_key("enter")
        self.assertTrue(form.finished)
        self.assertFalse(form.cancelled)
        self.assertEqual(form.result, values)


# ---------------------------------------------------------------------------
# 真实 FormScreen 集成测试（P1）
# ---------------------------------------------------------------------------
class RealFormIntegrationTests(PhyScreenTestBase):
    def make_real_app(self, keys, *, confirms=True, runs=None):
        app = RealFormApp(FakeBackend(DEFAULT_SCRIPTS))
        app.form_key_sequences = [list(keys)]
        app.confirm_results = [confirms] if confirms is not None else []
        app.run_results = (
            list(runs)
            if runs is not None
            else [CommandResult(returncode=0, stdout="ok")]
        )
        screen = build_screen(app)
        screen.on_enter()
        return screen, app

    def test_real_form_default_empty_submit_reports_chinese_error(self):
        screen, app = self.make_real_app(["enter"])
        screen.set_phy()
        # 真实 FormScreen 成功提交了全空值
        self.assertIsInstance(app.last_form, FormScreen)
        self.assertTrue(app.last_form.finished)
        self.assertFalse(app.last_form.cancelled)
        self.assertEqual(
            app.last_form.result,
            {
                "led-driver": "",
                "led-gpio": "",
                "led-order": "",
                "brightness": "",
                "button-timeout": "",
                "dry-run": False,
                "no-reboot": False,
            },
        )
        # 但屏幕拒绝全空写入，给出中文错误且不确认/不执行
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("参数校验失败", text)
        self.assertIn("未填写任何需要修改的字段", text)
        self.assertIn("仅 dry-run", text)
        self.assertEqual(app.notifications[-1][1], "error")

    def test_real_form_single_field_only_passes_filled_field(self):
        # 仅填写 brightness（跳过前 3 个字段），默认空值不应带出 pico/RGB
        keys = ["tab", "tab", "tab"] + list("7") + ["enter"]
        screen, app = self.make_real_app(keys)
        screen.set_phy()
        self.assertEqual(app.last_form.result["led-driver"], "")
        self.assertEqual(app.last_form.result["led-gpio"], "")
        self.assertEqual(app.last_form.result["led-order"], "")
        self.assertEqual(app.last_form.result["brightness"], "7")
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(
            app.run_calls[0]["argv"],
            [FAKE_SCRIPT, "set", "--brightness", "7"],
        )
        argv = app.run_calls[0]["argv"]
        for absent in (
            "--led-driver",
            "--led-gpio",
            "--led-order",
            "--button-timeout",
            "--dry-run",
            "--no-reboot",
        ):
            self.assertNotIn(absent, argv)
        message = app.confirm_calls[0]["message"]
        self.assertIn("亮度：7", message)
        self.assertNotIn("LED 驱动：", message)
        self.assertNotIn("LED 颜色顺序：", message)

    def test_real_form_partial_fields_typed_and_blank_skipped(self):
        # driver=pimoroni，gpio 留空，order=BGR，brightness 留空，timeout=30
        keys = (
            list("pimoroni")
            + ["tab", "tab"]
            + list("BGR")
            + ["tab", "tab"]
            + list("30")
            + ["enter"]
        )
        screen, app = self.make_real_app(keys)
        screen.set_phy()
        self.assertEqual(
            app.last_form.result,
            {
                "led-driver": "pimoroni",
                "led-gpio": "",
                "led-order": "BGR",
                "brightness": "",
                "button-timeout": "30",
                "dry-run": False,
                "no-reboot": False,
            },
        )
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(
            app.run_calls[0]["argv"],
            [
                FAKE_SCRIPT,
                "set",
                "--led-driver",
                "pimoroni",
                "--led-order",
                "BGR",
                "--button-timeout",
                "30",
            ],
        )

    def test_real_form_dry_run_and_no_reboot_toggles(self):
        # 第 6 个字段（索引 5）是 dry-run：输入 pico 后 5 次 Tab + space
        keys_dry = list("pico") + ["tab"] * 5 + ["space", "enter"]
        screen, app = self.make_real_app(
            keys_dry,
            runs=[CommandResult(returncode=0, stdout="dry-run 新 EF_PHY")],
        )
        screen.set_phy()
        self.assertTrue(app.last_form.result["dry-run"])
        self.assertFalse(app.last_form.result["no-reboot"])
        self.assertEqual(
            app.run_calls[0]["argv"],
            [FAKE_SCRIPT, "set", "--led-driver", "pico", "--dry-run"],
        )
        self.assertIn("dry-run 完成：未写入设备", app.pushed[0].text)

        # 第 7 个字段（索引 6）是 no-reboot：输入 pico 后 6 次 Tab + right
        keys_noreboot = list("pico") + ["tab"] * 6 + ["right", "enter"]
        screen2, app2 = self.make_real_app(keys_noreboot)
        screen2.set_phy()
        self.assertFalse(app2.last_form.result["dry-run"])
        self.assertTrue(app2.last_form.result["no-reboot"])
        self.assertEqual(
            app2.run_calls[0]["argv"],
            [FAKE_SCRIPT, "set", "--led-driver", "pico", "--no-reboot"],
        )
        self.assertIn("未自动重启", app2.pushed[0].text)

    def test_real_form_dry_run_only_with_blank_fields_allowed(self):
        keys = ["tab"] * 5 + ["space", "enter"]
        screen, app = self.make_real_app(
            keys,
            runs=[CommandResult(returncode=0, stdout="dry-run 新 EF_PHY")],
        )
        screen.set_phy()
        self.assertEqual(
            [app.last_form.result[name] for name in (
                "led-driver",
                "led-gpio",
                "led-order",
                "brightness",
                "button-timeout",
            )],
            ["", "", "", "", ""],
        )
        self.assertTrue(app.last_form.result["dry-run"])
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(
            app.run_calls[0]["argv"],
            [FAKE_SCRIPT, "set", "--dry-run"],
        )

    def test_real_form_no_reboot_only_with_blank_fields_rejected(self):
        keys = ["tab"] * 6 + ["space", "enter"]
        screen, app = self.make_real_app(keys)
        screen.set_phy()
        self.assertTrue(app.last_form.result["no-reboot"])
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("未填写任何需要修改的字段", app.notification_text())

    def test_real_form_invalid_options_and_scalars_chinese_errors(self):
        cases = [
            (list("red") + ["enter"], ["pico, pimoroni, ws2812, none"]),
            (["tab", "tab"] + list("rgb") + ["enter"], ["RGB, RBG, GRB, GBR, BRG, BGR"]),
            (["tab"] + list("30") + ["enter"], ["0-29"]),
            (["tab"] + list("abc") + ["enter"], ["整数"]),
            (["tab"] * 3 + list("16") + ["enter"], ["0-15"]),
            (["tab"] * 4 + list("256") + ["enter"], ["0-255"]),
        ]
        for keys, expected_parts in cases:
            with self.subTest(keys="".join(str(k) for k in keys)):
                screen, app = self.make_real_app(keys)
                screen.set_phy()
                self.assertIsInstance(app.last_form, FormScreen)
                self.assertEqual(app.confirm_calls, [])
                self.assertEqual(app.run_calls, [])
                text = app.notification_text()
                self.assertIn("参数校验失败", text)
                self.assertEqual(app.notifications[-1][1], "error")
                for part in expected_parts:
                    self.assertIn(part, text)
                    self.assertIn(part, screen.last_error)

    def test_real_form_whitespace_only_is_empty_and_cancel_esc(self):
        keys = ["tab", "tab", "tab", "space", "enter"]
        screen, app = self.make_real_app(keys)
        screen.set_phy()
        self.assertEqual(app.last_form.result["brightness"], "")
        self.assertEqual(app.run_calls, [])
        self.assertIn("未填写任何需要修改的字段", app.notification_text())

        screen2, app2 = self.make_real_app(["esc"])
        screen2.set_phy()
        self.assertTrue(app2.last_form.cancelled)
        self.assertEqual(app2.confirm_calls, [])
        self.assertEqual(app2.run_calls, [])
        self.assertIn("已取消修改 EF_PHY", app2.notification_text())


# ---------------------------------------------------------------------------
# 解析 / 回退
# ---------------------------------------------------------------------------
class FormatPhyReadTests(unittest.TestCase):
    def test_typical_output_parsed_and_formatted(self):
        text, parsed_ok = format_phy_read(SAMPLE_READ_OUTPUT)
        self.assertTrue(parsed_ok)
        self.assertIn("原始数据（18 字节）", text)
        self.assertIn("VID:PID：1209:0001", text)
        self.assertIn("LED 驱动：ws2812", text)
        self.assertIn("LED 颜色顺序：GRB", text)
        self.assertIn("LED GPIO：16", text)
        self.assertIn("LED 亮度：15", text)
        self.assertIn("按键确认超时：30 秒", text)
        self.assertIn("OPTS：0x0000", text)
        self.assertIn("启用的 USB 接口：0x01", text)
        self.assertIn("USB 产品名：Pico Key", text)
        self.assertIn("TLV 字段：", text)
        self.assertIn("原始输出：", text)

    def test_disabled_timeout_shown(self):
        text, parsed_ok = format_phy_read(SAMPLE_READ_DISABLED_OUTPUT)
        self.assertTrue(parsed_ok)
        self.assertIn("按键确认超时：0 秒（已禁用）", text)

    def test_malformed_output_falls_back_to_raw(self):
        raw = "这不是 picokey-phy 的正常输出\n第二行 %% 乱码"
        text, parsed_ok = format_phy_read(raw)
        self.assertFalse(parsed_ok)
        self.assertIn("未能解析 EF_PHY 字段", text)
        self.assertIn("以下为原始输出", text)
        self.assertIn(raw, text)

    def test_empty_output_fallback_message(self):
        for value in ("", "   \n  ", None):
            with self.subTest(value=value):
                text, parsed_ok = format_phy_read(value)
                self.assertFalse(parsed_ok)
                self.assertIn("未能解析 EF_PHY 字段", text)
                self.assertIn("（脚本没有输出可显示的内容）", text)

    def test_parser_exception_falls_back_to_raw(self):
        with mock.patch(
            "picokey_tools.tui_screens_phy.parse_phy_read",
            side_effect=RuntimeError("parser boom"),
        ):
            text, parsed_ok = format_phy_read("任意输出 RAW-XYZ")
        self.assertFalse(parsed_ok)
        self.assertIn("任意输出 RAW-XYZ", text)


# ---------------------------------------------------------------------------
# read
# ---------------------------------------------------------------------------
class ReadPhyTests(PhyScreenTestBase):
    def test_read_success_parsed(self):
        app = self.make_app(
            runs=[CommandResult(returncode=0, stdout=SAMPLE_READ_OUTPUT, stderr="")]
        )
        screen, _ = self.make_screen(app)
        screen.read_phy()
        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(run["argv"], [FAKE_SCRIPT, "read"])
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], True)
        self.assertIsNone(run["stdin_data"])
        self.assertEqual(len(app.pushed), 1)
        view = app.pushed[0]
        self.assertIsInstance(view, TextViewScreen)
        self.assertIn("LED 驱动：ws2812", view.text)
        self.assertIn("LED GPIO：16", view.text)
        self.assertIsNotNone(screen.last_parsed)
        self.assertEqual(screen.last_parsed["led_driver"], "ws2812")
        self.assertIn("已读取 EF_PHY 配置", app.notification_text())
        self.assertIn("EF_PHY 读取完成", app.statuses[-1])

    def test_read_malformed_output_shows_raw_with_warning(self):
        raw = "完全无法解析的输出 ABC123"
        app = self.make_app(runs=[CommandResult(returncode=0, stdout=raw)])
        screen, _ = self.make_screen(app)
        screen.read_phy()
        view = app.pushed[0]
        self.assertIn(raw, view.text)
        self.assertIn("未能解析 EF_PHY 字段", view.text)
        text = app.notification_text()
        self.assertIn("未能解析字段", text)
        self.assertIn("原始文本", text)
        # warn 级别通知
        self.assertTrue(any(level == "warn" for _t, level in app.notifications))

    def test_read_failure_reader_missing_chinese_hint(self):
        app = self.make_app(
            runs=[
                CommandResult(
                    returncode=1,
                    stderr="未发现 PC/SC 读卡器。请先运行 sudo ./scripts/setup-ccid.sh 并确认 pcscd 正在运行。",
                )
            ]
        )
        screen, _ = self.make_screen(app)
        screen.read_phy()
        # P2：notify 只记录动作名 + 退出码，不写脚本 stderr 详情
        text = app.notification_text()
        self.assertIn("读取 EF_PHY 失败", text)
        self.assertIn("退出码 1", text)
        self.assertNotIn("读卡器", text)
        self.assertNotIn("pcscd", text)
        self.assertEqual(len(app.run_calls), 1)  # 不重试/不自动执行其他操作
        # 详细输出仅在临时 TextViewScreen / 屏幕状态中
        self.assertEqual(len(app.pushed), 1)
        self.assertIn("读取 EF_PHY 失败", app.pushed[0].text)
        self.assertIn("读卡器", app.pushed[0].text)
        self.assertIn("pcscd", app.pushed[0].text)

    def test_read_failure_pyscard_and_timeout_hints(self):
        app = self.make_app(
            runs=[
                CommandResult(returncode=1, stderr="ModuleNotFoundError: No module named 'smartcard'")
            ]
        )
        screen, _ = self.make_screen(app)
        screen.read_phy()
        # notify 不含脚本 stderr；排查提示只在 TextView 详情/last_error
        text = app.notification_text()
        self.assertIn("读取 EF_PHY 失败", text)
        self.assertIn("退出码 1", text)
        self.assertNotIn("python3-pyscard", text)
        detail = app.pushed[0].text
        self.assertIn("python3-pyscard", detail)
        self.assertIn("apt-get install", detail)

        app2 = self.make_app(
            runs=[CommandResult(returncode=124, error="命令超时（timeout）")]
        )
        screen2, _ = self.make_screen(app2)
        screen2.read_phy()
        text2 = app2.notification_text()
        self.assertIn("读取 EF_PHY 失败", text2)
        self.assertIn("退出码 124", text2)
        self.assertIn("超时", text2)
        self.assertNotIn("BOOTSEL", text2)
        self.assertIn("BOOTSEL", app2.pushed[0].text)
        self.assertEqual(len(app2.run_calls), 1)

    def test_read_error_field_without_returncode_failure(self):
        app = self.make_app(runs=[CommandResult(returncode=0, error="无法启动脚本")])
        screen, _ = self.make_screen(app)
        screen.read_phy()
        self.assertIn("读取 EF_PHY 失败", app.notification_text())
        self.assertNotIn("无法启动脚本", app.notification_text())
        self.assertEqual(len(app.pushed), 1)
        self.assertIn("无法启动脚本", app.pushed[0].text)

    def test_read_missing_script_chinese_no_run(self):
        app = self.make_app(
            errors={PHY_SCRIPT: "未找到脚本 picokey-phy（测试缺失）"},
            runs=[CommandResult(returncode=0, stdout=SAMPLE_READ_OUTPUT)],
        )
        screen, _ = self.make_screen(app)
        screen.read_phy()
        self.assertEqual(app.run_calls, [])
        self.assertIn(PHY_SCRIPT, app.backend.find_calls)
        text = app.notification_text()
        self.assertIn("未找到 picokey-phy 脚本", text)
        self.assertNotIn("测试缺失", text)
        self.assertIn("测试缺失", screen.last_error)
        self.assertEqual(app.pushed, [])

    def test_read_require_script_backenderror_chinese_no_run(self):
        app = self.make_app(
            errors={PHY_SCRIPT: "未找到脚本 picokey-phy（require 模式）"},
            require_mode=True,
        )
        screen, _ = self.make_screen(app)
        screen.read_phy()
        self.assertEqual(app.run_calls, [])
        self.assertIn(PHY_SCRIPT, app.backend.require_calls)
        self.assertIn("无法定位 picokey-phy 脚本", app.notification_text())

    def test_read_run_external_exception_reported_chinese(self):
        app = self.make_app()
        app.run_results = [RuntimeError("run boom")]
        screen, _ = self.make_screen(app)
        screen.read_phy()
        self.assertIn("执行 picokey-phy 失败", app.notification_text())
        self.assertNotIn("run boom", app.notification_text())
        self.assertIn("run boom", screen.last_error)

    def test_read_backend_unavailable(self):
        app = self.make_app()
        app.backend = None
        screen, _ = self.make_screen(app)
        screen.read_phy()
        self.assertEqual(app.run_calls, [])
        self.assertIn("无法定位 picokey-phy 脚本", app.notification_text())
        self.assertNotIn("app.backend", app.notification_text())
        self.assertIn("app.backend", screen.last_error)


# ---------------------------------------------------------------------------
# preset zero
# ---------------------------------------------------------------------------
class PresetZeroTests(PhyScreenTestBase):
    def test_preset_zero_confirm_and_success_reboot_hint(self):
        app = self.make_app(
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=0,
                    stdout="正在写入 EF_PHY...\n写入成功，回读确认:\n正在重启设备让配置生效...",
                )
            ],
        )
        screen, _ = self.make_screen(app)
        screen.preset_zero()
        self.assertEqual(len(app.confirm_calls), 1)
        confirm = app.confirm_calls[0]
        self.assertEqual(confirm["title"], "确认应用预设 zero")
        self.assertIsNone(confirm["require_text"])
        message = confirm["message"]
        for keyword in ("RP2040-Zero", "ws2812", "16", "GRB", "15", "30 秒", "自动重启", "BOOTSEL"):
            self.assertIn(keyword, message)
        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(run["argv"], [FAKE_SCRIPT, "preset", "zero"])
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], True)
        self.assertIsNone(run["stdin_data"])
        self.assertIn("BOOTSEL", run["warning"])
        # 写入后提示重启/按键确认
        self.assertEqual(len(app.pushed), 1)
        text = app.pushed[0].text
        self.assertIn("自动重启", text)
        self.assertIn("BOOTSEL / BOOT 键", text)
        self.assertIn("正在重启设备", text)
        self.assertIn("已应用预设 zero", app.notification_text())
        self.assertIn("自动重启", app.notification_text())
        self.assertEqual(app.statuses[-1], "EF_PHY 预设 zero 已应用")

    def test_preset_zero_confirm_cancel_does_not_run(self):
        app = self.make_app(confirms=[False], runs=[CommandResult(returncode=0)])
        screen, _ = self.make_screen(app)
        screen.preset_zero()
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消应用预设 zero", app.notification_text())
        self.assertIn("未写入", app.notification_text())
        self.assertEqual(app.pushed, [])

    def test_preset_zero_missing_script_does_not_confirm_or_run(self):
        app = self.make_app(
            errors={PHY_SCRIPT: "未找到脚本 picokey-phy"},
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.preset_zero()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("未找到 picokey-phy 脚本", app.notification_text())

    def test_preset_zero_failure_chinese_no_crash(self):
        app = self.make_app(
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1,
                    stderr="未发现 PC/SC 读卡器。请确认 pcscd 正在运行。",
                )
            ],
        )
        screen, _ = self.make_screen(app)
        screen.preset_zero()
        text = app.notification_text()
        self.assertIn("应用预设 zero 失败", text)
        self.assertIn("退出码 1", text)
        self.assertNotIn("读卡器", text)
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(len(app.pushed), 1)
        self.assertIn("应用预设 zero 失败", app.pushed[0].text)
        self.assertIn("读卡器", app.pushed[0].text)

    def test_preset_zero_timeout_hint_bootsel(self):
        app = self.make_app(
            confirms=[True],
            runs=[CommandResult(returncode=124, error="命令超时（timeout）")],
        )
        screen, _ = self.make_screen(app)
        screen.preset_zero()
        text = app.notification_text()
        self.assertIn("超时", text)
        self.assertIn("退出码 124", text)
        self.assertNotIn("BOOTSEL", text)
        self.assertIn("BOOTSEL", app.pushed[0].text)


# ---------------------------------------------------------------------------
# set
# ---------------------------------------------------------------------------
class SetPhyTests(PhyScreenTestBase):
    def test_set_all_fields_argv_and_confirm_summary(self):
        app = self.make_app(
            prompts=[
                {
                    "led-driver": "ws2812",
                    "led-gpio": "16",
                    "led-order": "GRB",
                    "brightness": "15",
                    "button-timeout": "30",
                    "dry-run": False,
                    "no-reboot": False,
                }
            ],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout="写入成功，回读确认:")],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()

        self.assertEqual(len(app.form_calls), 1)
        self.assertEqual(app.form_calls[0]["title"], "修改 EF_PHY 配置")
        fields = app.form_calls[0]["fields"]
        self.assertEqual(
            [f.name for f in fields],
            [
                "led-driver",
                "led-gpio",
                "led-order",
                "brightness",
                "button-timeout",
                "dry-run",
                "no-reboot",
            ],
        )

        self.assertEqual(len(app.confirm_calls), 1)
        confirm = app.confirm_calls[0]
        self.assertEqual(confirm["title"], "确认修改 EF_PHY")
        self.assertIsNone(confirm["require_text"])
        message = confirm["message"]
        for keyword in (
            "LED 驱动：ws2812",
            "LED GPIO：16",
            "LED 颜色顺序：GRB",
            "亮度：15",
            "按键确认超时：30 秒",
            "dry-run：否",
            "写入后不重启（no-reboot）：否",
            "命令摘要：",
            "自动重启",
            "BOOTSEL",
            "是否确认执行",
        ):
            self.assertIn(keyword, message)

        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(
            run["argv"],
            [
                FAKE_SCRIPT,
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
            ],
        )
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], True)
        self.assertIsNone(run["stdin_data"])
        self.assertIn("BOOTSEL", run["warning"])
        self.assertEqual(len(app.pushed), 1)
        result_text = app.pushed[0].text
        self.assertIn("写入成功，回读确认", result_text)
        self.assertIn("自动重启", result_text)
        self.assertIn("BOOTSEL / BOOT 键", result_text)
        self.assertIn("EF_PHY 配置已写入", app.notification_text())
        self.assertEqual(app.statuses[-1], "EF_PHY 配置已修改")

    def test_set_only_filled_fields_are_passed(self):
        app = self.make_app(
            prompts=[
                {
                    "led-driver": "pico",
                    "led-gpio": "",
                    "led-order": "   ",
                    "brightness": "7",
                    "button-timeout": None,
                    "dry-run": False,
                    "no-reboot": False,
                }
            ],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout="ok")],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(len(app.run_calls), 1)
        argv = app.run_calls[0]["argv"]
        self.assertEqual(argv, [FAKE_SCRIPT, "set", "--led-driver", "pico", "--brightness", "7"])
        for absent in ("--led-gpio", "--led-order", "--button-timeout", "--no-reboot", "--dry-run"):
            self.assertNotIn(absent, argv)
        message = app.confirm_calls[0]["message"]
        self.assertIn("LED 驱动：pico", message)
        self.assertIn("亮度：7", message)
        self.assertNotIn("LED GPIO：", message)
        self.assertNotIn("LED 颜色顺序：", message)
        self.assertNotIn("按键确认超时：", message)

    def test_set_boundary_values_accepted(self):
        cases = [
            ({"led-gpio": 0, "brightness": 0, "button-timeout": 0}, ["--led-gpio", "0", "--brightness", "0", "--button-timeout", "0"]),
            ({"led-gpio": 29, "brightness": 15, "button-timeout": 255}, ["--led-gpio", "29", "--brightness", "15", "--button-timeout", "255"]),
        ]
        for form, expected_argv_tail in cases:
            with self.subTest(form=form):
                app = self.make_app(
                    prompts=[form],
                    confirms=[True],
                    runs=[CommandResult(returncode=0)],
                )
                screen, _ = self.make_screen(app)
                screen.set_phy()
                self.assertEqual(app.run_calls[0]["argv"], [FAKE_SCRIPT, "set", *expected_argv_tail])

    def test_set_form_cancel_does_not_confirm_or_run(self):
        app = self.make_app(prompts=[None], confirms=[True], runs=[CommandResult(returncode=0)])
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(len(app.form_calls), 1)
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消修改 EF_PHY", app.notification_text())

    def test_set_empty_fields_no_confirm_no_run(self):
        app = self.make_app(
            prompts=[
                {
                    "led-driver": "",
                    "led-gpio": "",
                    "led-order": "",
                    "brightness": "",
                    "button-timeout": "",
                    "dry-run": False,
                    "no-reboot": False,
                }
            ],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("参数校验失败", text)
        self.assertIn("未填写任何需要修改的字段", text)
        self.assertIn("未执行", text)
        self.assertIn("仅 dry-run", text)
        self.assertEqual(app.notifications[-1][1], "error")
        self.assertIn("未填写任何需要修改的字段", screen.last_error)

    def test_set_no_reboot_only_without_fields_is_rejected(self):
        app = self.make_app(
            prompts=[{"no-reboot": True}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("未填写任何需要修改的字段", app.notification_text())

    def test_set_dry_run_only_without_fields_is_allowed(self):
        app = self.make_app(
            prompts=[{"dry-run": True}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout="dry-run 新 EF_PHY")],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.run_calls[0]["argv"], [FAKE_SCRIPT, "set", "--dry-run"])
        self.assertIn("dry-run 完成：未写入设备", app.pushed[0].text)

    def test_set_range_validation_errors_chinese_no_confirm_no_run(self):
        cases = [
            ({"led-driver": "bad"}, "只能"),
            ({"led-driver": True}, "只能"),
            ({"led-order": "XYZ"}, "只能"),
            ({"led-order": True}, "只能"),
            ({"led-gpio": "-1"}, "0-29"),
            ({"led-gpio": "30"}, "0-29"),
            ({"led-gpio": "abc"}, "整数"),
            ({"led-gpio": True}, "整数"),
            ({"brightness": "-1"}, "0-15"),
            ({"brightness": "16"}, "0-15"),
            ({"brightness": "x"}, "整数"),
            ({"button-timeout": "-1"}, "0-255"),
            ({"button-timeout": "256"}, "0-255"),
            ({"button-timeout": "1.5"}, "整数"),
        ]
        for form, expected in cases:
            with self.subTest(form=form):
                app = self.make_app(
                    prompts=[form],
                    confirms=[True],
                    runs=[CommandResult(returncode=0)],
                )
                screen, _ = self.make_screen(app)
                screen.set_phy()
                self.assertEqual(app.confirm_calls, [])
                self.assertEqual(app.run_calls, [])
                text = app.notification_text()
                self.assertIn("参数校验失败", text)
                self.assertIn(expected, text)
                self.assertEqual(app.notifications[-1][1], "error")

    def test_set_underscore_keys_also_accepted(self):
        app = self.make_app(
            prompts=[
                {
                    "led_driver": "pimoroni",
                    "led_gpio": "5",
                    "led_order": "RGB",
                    "button_timeout": "10",
                    "dry_run": False,
                    "no_reboot": False,
                }
            ],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(
            app.run_calls[0]["argv"],
            [
                FAKE_SCRIPT,
                "set",
                "--led-driver",
                "pimoroni",
                "--led-gpio",
                "5",
                "--led-order",
                "RGB",
                "--button-timeout",
                "10",
            ],
        )

    def test_set_dry_run_flag_and_messages(self):
        app = self.make_app(
            prompts=[{"brightness": "5", "dry-run": True}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout="dry-run 新 EF_PHY (18 字节): 00")],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(app.run_calls[0]["argv"], [FAKE_SCRIPT, "set", "--brightness", "5", "--dry-run"])
        self.assertNotIn("--no-reboot", app.run_calls[0]["argv"])
        message = app.confirm_calls[0]["message"]
        self.assertIn("dry-run：是（仅打印，不写入）", message)
        self.assertIn("不会写入设备", message)
        self.assertNotIn("设备会自动重启", message)
        self.assertIsNone(app.run_calls[0]["warning"])
        result_text = app.pushed[0].text
        self.assertIn("dry-run 完成：未写入设备", result_text)
        self.assertNotIn("设备会自动重启", result_text)
        self.assertIn("dry-run", app.notification_text())
        self.assertEqual(app.statuses[-1], "EF_PHY dry-run 完成")

    def test_set_no_reboot_flag_and_messages(self):
        app = self.make_app(
            prompts=[{"brightness": "5", "no-reboot": True}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout="已写入（未重启）")],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(app.run_calls[0]["argv"], [FAKE_SCRIPT, "set", "--brightness", "5", "--no-reboot"])
        self.assertNotIn("--dry-run", app.run_calls[0]["argv"])
        self.assertIn("BOOTSEL", app.run_calls[0]["warning"])
        message = app.confirm_calls[0]["message"]
        self.assertIn("写入后不重启（no-reboot）：是", message)
        self.assertIn("不会自动重启", message)
        self.assertIn("重新插拔", message)
        result_text = app.pushed[0].text
        self.assertIn("未自动重启", result_text)
        self.assertIn("重新插拔", result_text)
        self.assertIn("EF_PHY 配置已写入", app.notification_text())

    def test_set_dry_run_and_no_reboot_both_passed(self):
        app = self.make_app(
            prompts=[{"led-driver": "none", "dry-run": True, "no-reboot": True}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        argv = app.run_calls[0]["argv"]
        self.assertEqual(argv, [FAKE_SCRIPT, "set", "--led-driver", "none", "--no-reboot", "--dry-run"])
        message = app.confirm_calls[0]["message"]
        self.assertIn("dry-run：是", message)
        self.assertIn("no-reboot）：是", message)
        self.assertIn("dry-run 完成：未写入设备", app.pushed[0].text)

    def test_set_confirm_cancel_does_not_run(self):
        for form in (
            {"led-driver": "ws2812", "dry-run": False, "no-reboot": False},
            {"brightness": "3", "dry-run": True},
            {"brightness": "3", "no-reboot": True},
        ):
            with self.subTest(form=form):
                app = self.make_app(
                    prompts=[form],
                    confirms=[False],
                    runs=[CommandResult(returncode=0)],
                )
                screen, _ = self.make_screen(app)
                screen.set_phy()
                self.assertEqual(len(app.confirm_calls), 1)
                self.assertEqual(app.run_calls, [])
                self.assertIn("已取消修改 EF_PHY", app.notification_text())
                self.assertIn("未执行", app.notification_text())

    def test_set_missing_script_no_confirm_no_run(self):
        app = self.make_app(
            errors={PHY_SCRIPT: "未找到脚本 picokey-phy（测试缺失）"},
            prompts=[{"brightness": "8"}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("未找到 picokey-phy 脚本", text)
        self.assertNotIn("测试缺失", text)
        self.assertIn("测试缺失", screen.last_error)

    def test_set_argv_builder_valueerror_chinese_no_run(self):
        app = self.make_app(
            prompts=[{"brightness": "8"}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        with mock.patch(
            "picokey_tools.tui_screens_phy.phy_set_argv",
            side_effect=ValueError("构造失败"),
        ):
            screen.set_phy()
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("参数无效", text)
        self.assertNotIn("构造失败", text)
        self.assertIn("构造失败", screen.last_error)

    def test_set_failure_chinese_hints_and_no_auto_retry(self):
        app = self.make_app(
            prompts=[{"brightness": "8"}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1,
                    stderr="未发现 PC/SC 读卡器。请确认 pcscd 正在运行。",
                )
            ],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        text = app.notification_text()
        self.assertIn("修改 EF_PHY 失败", text)
        self.assertIn("退出码 1", text)
        self.assertNotIn("读卡器", text)
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(len(app.pushed), 1)
        detail = app.pushed[0].text
        self.assertIn("修改 EF_PHY 失败", detail)
        self.assertIn("读卡器", detail)
        self.assertIn("pcscd", detail)

    def test_set_timeout_hint_bootsel(self):
        app = self.make_app(
            prompts=[{"brightness": "8"}],
            confirms=[True],
            runs=[CommandResult(returncode=124, error="命令超时（timeout）")],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        text = app.notification_text()
        self.assertIn("超时", text)
        self.assertIn("退出码 124", text)
        self.assertNotIn("BOOTSEL", text)
        self.assertIn("BOOTSEL", app.pushed[0].text)
        self.assertEqual(len(app.run_calls), 1)

    def test_set_script_not_found_hint(self):
        app = self.make_app(
            prompts=[{"brightness": "8"}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=127,
                    stderr="bash: /fake/picokey-phy: No such file or directory",
                )
            ],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        text = app.notification_text()
        self.assertIn("修改 EF_PHY 失败", text)
        self.assertIn("退出码 127", text)
        self.assertNotIn("No such file", text)
        detail = app.pushed[0].text
        self.assertIn("未找到 picokey-phy 脚本", detail)
        self.assertIn("install.sh", detail)

    def test_set_prompt_form_and_confirm_exceptions_handled(self):
        app = self.make_app(prompts=[RuntimeError("form boom")])
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertIn("表单失败", app.notification_text())
        self.assertNotIn("form boom", app.notification_text())
        self.assertIn("form boom", screen.last_error)
        self.assertEqual(app.run_calls, [])

        app2 = self.make_app(
            prompts=[{"brightness": "8"}],
            confirms=[RuntimeError("confirm boom")],
        )
        screen2, _ = self.make_screen(app2)
        screen2.set_phy()
        self.assertIn("确认失败", app2.notification_text())
        self.assertNotIn("confirm boom", app2.notification_text())
        self.assertIn("confirm boom", screen2.last_error)
        self.assertEqual(app2.run_calls, [])


# ---------------------------------------------------------------------------
# bootsel
# ---------------------------------------------------------------------------
class BootselTests(PhyScreenTestBase):
    def test_bootsel_requires_text_and_interactive_mode(self):
        app = self.make_app(
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.bootsel()
        self.assertEqual(len(app.confirm_calls), 1)
        confirm = app.confirm_calls[0]
        self.assertEqual(confirm["require_text"], "BOOTSEL")
        message = confirm["message"]
        for keyword in ("BOOTSEL", "RPI-RP2", "按住", "回车", "重启", "交互式终端"):
            self.assertIn(keyword, message)
        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(run["argv"], [FAKE_SCRIPT, "bootsel"])
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], False)
        self.assertIsNone(run["stdin_data"])
        self.assertIn("BOOTSEL", run["warning"])
        self.assertIn("已执行 BOOTSEL 重启流程", app.notification_text())
        self.assertEqual(app.statuses[-1], "BOOTSEL 重启流程已结束")

    def test_bootsel_confirm_cancel_does_not_run(self):
        app = self.make_app(confirms=[False], runs=[CommandResult(returncode=0)])
        screen, _ = self.make_screen(app)
        screen.bootsel()
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.confirm_calls[0]["require_text"], "BOOTSEL")
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消进入 BOOTSEL 模式", app.notification_text())
        self.assertEqual(app.pushed, [])

    def test_bootsel_missing_script_no_confirm_no_run(self):
        app = self.make_app(
            errors={PHY_SCRIPT: "未找到脚本 picokey-phy"},
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.bootsel()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("未找到 picokey-phy 脚本", app.notification_text())

    def test_bootsel_failure_chinese_no_crash(self):
        app = self.make_app(
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1,
                    stderr="未发现 PC/SC 读卡器。请确认 pcscd 正在运行。",
                )
            ],
        )
        screen, _ = self.make_screen(app)
        screen.bootsel()
        text = app.notification_text()
        self.assertIn("进入 BOOTSEL 模式失败", text)
        self.assertIn("退出码 1", text)
        self.assertNotIn("读卡器", text)
        self.assertEqual(len(app.run_calls), 1)
        self.assertEqual(len(app.pushed), 1)
        self.assertIn("进入 BOOTSEL 模式失败", app.pushed[0].text)
        self.assertIn("读卡器", app.pushed[0].text)

    def test_bootsel_timeout_hint(self):
        app = self.make_app(
            confirms=[True],
            runs=[CommandResult(returncode=124, error="命令超时（timeout）")],
        )
        screen, _ = self.make_screen(app)
        screen.bootsel()
        text = app.notification_text()
        self.assertIn("超时", text)
        self.assertIn("退出码 124", text)
        self.assertNotIn("按键确认", text)
        detail = app.pushed[0].text
        self.assertIn("BOOTSEL", detail)
        self.assertIn("按键确认", detail)


# ---------------------------------------------------------------------------
# 异常 / 敏感信息不泄漏
# ---------------------------------------------------------------------------
class SafetyAndErrorTests(PhyScreenTestBase):
    def test_missing_confirm_or_form_or_run_capability_does_not_crash(self):
        class PartialApp:
            backend = FakeBackend(DEFAULT_SCRIPTS)
            notifications = []
            statuses = []

            def notify(self, text, level="info"):
                self.notifications.append((str(text), str(level)))

            def set_status(self, text):
                self.statuses.append(str(text))

        app = PartialApp()
        screen = build_screen(app)

        # 无 confirm 能力：preset 不执行并中文提示
        screen.preset_zero()
        self.assertTrue(any("确认失败" in text for text, _ in app.notifications))

        # 无 prompt_form 能力：表单不执行并中文提示
        screen.set_phy()
        self.assertTrue(any("表单不可用" in text for text, _ in app.notifications))

        # 无 run_external 能力：read 不崩溃并中文提示
        screen.read_phy()
        self.assertTrue(any("无法运行 picokey-phy" in text for text, _ in app.notifications))

    def test_run_external_missing_reported_chinese(self):
        app = self.make_app()
        screen, _ = self.make_screen(app)
        app.run_external = None
        screen.read_phy()
        self.assertIn("无法运行 picokey-phy", app.notification_text())

    def test_failure_notifications_redact_secret_like_values(self):
        secret = "SUPER-LEAK-TOKEN-9f8e7d"
        app = self.make_app(
            runs=[
                CommandResult(
                    returncode=1,
                    stderr=f"access code: {secret}",
                )
            ]
        )
        screen, _ = self.make_screen(app)
        screen.read_phy()
        # notify/status 属于内存日志：只记动作名+退出码，不得出现脚本内容/敏感值
        self.assertNotIn(secret, app.notification_text())
        self.assertNotIn("access code", app.notification_text())
        self.assertNotIn(secret, "\n".join(app.statuses))
        self.assertIn("读取 EF_PHY 失败", app.notification_text())
        self.assertIn("退出码 1", app.notification_text())
        self.assertEqual(app.notifications[-1][1], "error")
        # 详细输出仅存在屏幕临时文本/TextViewScreen，不持久化到日志
        self.assertEqual(len(app.pushed), 1)
        self.assertIn(secret, app.pushed[0].text)
        self.assertIn(secret, screen.last_error)

    def test_no_secret_fields_and_argv_has_no_sensitive_switches(self):
        for field in build_set_fields():
            self.assertNotEqual(field.kind, "secret")
        app = self.make_app(
            prompts=[{"led-driver": "pico", "led-gpio": "1"}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen, _ = self.make_screen(app)
        screen.set_phy()
        argv = app.run_calls[0]["argv"]
        for forbidden in ("--pin", "--access-code", "--secret", "--uri", "--new-code"):
            self.assertNotIn(forbidden, argv)
        self.assertIsNone(app.run_calls[0]["stdin_data"])
        # 屏幕不保留敏感属性
        for attr in vars(screen).values():
            self.assertNotIn("access code", str(attr).lower())
            self.assertNotIn("secret", str(attr).lower())

    def test_confirm_and_form_exceptions_are_caught(self):
        app = self.make_app(confirms=[RuntimeError("confirm exploded")])
        screen, _ = self.make_screen(app)
        screen.preset_zero()
        self.assertIn("确认失败", app.notification_text())
        self.assertNotIn("confirm exploded", app.notification_text())
        self.assertIn("confirm exploded", screen.last_error)
        self.assertEqual(app.run_calls, [])

        app2 = self.make_app(
            prompts=[RuntimeError("form exploded")],
        )
        screen2, _ = self.make_screen(app2)
        screen2.set_phy()
        self.assertIn("表单失败", app2.notification_text())
        self.assertNotIn("form exploded", app2.notification_text())
        self.assertIn("form exploded", screen2.last_error)
        self.assertEqual(app2.run_calls, [])

    def test_form_invalid_result_type_handled(self):
        app = self.make_app(prompts=[["not-a-mapping"]])
        screen, _ = self.make_screen(app)
        screen.set_phy()
        self.assertIn("表单结果无效", app.notification_text())
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])


if __name__ == "__main__":
    unittest.main()
