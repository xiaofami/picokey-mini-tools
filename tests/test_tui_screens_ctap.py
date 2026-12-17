"""T3 CTAP 屏幕（PIN / 配置 / 重置）离线单元测试。

所有设备操作均由 fake backend 模拟，不访问真实设备、不依赖 fido2/curses。
"""
from __future__ import annotations

import ast
import pathlib
import unittest

from picokey_tools.tui_backend import BackendError, FieldSpec
from picokey_tools.tui_screens_ctap import MENU_LABEL, CtapScreen, build_screen
from picokey_tools.tui_ui import Screen, TextViewScreen


class FakeWindow:
    def __init__(self, height=24, width=80):
        self.height = height
        self.width = width
        self.lines = []
        self.refreshed = 0

    def getmaxyx(self):
        return (self.height, self.width)

    def erase(self):
        self.lines = []

    def addstr(self, y, x, text, attr=None):
        if y < 0 or y >= self.height or x < 0 or x >= self.width:
            raise ValueError("out of bounds")
        self.lines.append((y, x, str(text)))

    def refresh(self):
        self.refreshed += 1

    def text(self):
        return "\n".join(text for _y, _x, text in sorted(self.lines))


class FakeApp:
    def __init__(self, backend=None):
        self.backend = backend
        self.prompt_results = []
        self.confirm_results = []
        self.prompt_calls = []
        self.confirm_calls = []
        self.notices = []
        self.statuses = []
        self.status = ""
        self.pushed = []
        self.stack = []
        self.quit_called = 0
        self.pop_called = 0
        self.last_notice = None

    def prompt_form(self, title, fields):
        self.prompt_calls.append(
            {
                "title": title,
                "fields": [
                    {
                        "name": f.name,
                        "label": f.label,
                        "kind": f.kind,
                        "default": f.default,
                        "choices": f.choices,
                        "help": f.help,
                    }
                    for f in fields
                ],
            }
        )
        if not self.prompt_results:
            return None
        result = self.prompt_results.pop(0)
        if callable(result):
            return result(title, fields)
        return result

    def confirm(self, title, message, *, require_text=None):
        self.confirm_calls.append(
            {"title": title, "message": message, "require_text": require_text}
        )
        if not self.confirm_results:
            return False
        return bool(self.confirm_results.pop(0))

    def notify(self, text, level="info"):
        self.notices.append((level, str(text)))

    def set_status(self, text):
        self.status = str(text)
        self.statuses.append(str(text))

    def push(self, screen):
        self.pushed.append(screen)
        self.stack.append(screen)
        return screen

    def pop(self):
        self.pop_called += 1
        if self.stack:
            return self.stack.pop()
        return None

    def quit(self):
        self.quit_called += 1

    def size(self):
        return (24, 80)


class FakeCtapBackend:
    def __init__(self):
        self.calls = []
        self.pin_retries_result = (3, 5)
        self.pin_retries_exc = None
        self.config_result = {
            "options": {"clientPin": True, "rk": True},
            "min_pin_length": 4,
            "max_pin_length": 63,
        }
        self.config_exc = None
        self.set_pin_exc = None
        self.change_pin_exc = None
        self.toggle_exc = None
        self.min_length_exc = None
        self.reset_exc = None

    def pin_retries(self):
        self.calls.append(("pin_retries",))
        if self.pin_retries_exc is not None:
            raise self.pin_retries_exc
        return self.pin_retries_result

    def config_show(self):
        self.calls.append(("config_show",))
        if self.config_exc is not None:
            raise self.config_exc
        return self.config_result

    def set_pin(self, pin):
        self.calls.append(("set_pin", pin))
        if self.set_pin_exc is not None:
            raise self.set_pin_exc

    def change_pin(self, old, new):
        self.calls.append(("change_pin", old, new))
        if self.change_pin_exc is not None:
            raise self.change_pin_exc

    def toggle_always_uv(self, pin):
        self.calls.append(("toggle_always_uv", pin))
        if self.toggle_exc is not None:
            raise self.toggle_exc

    def set_min_pin_length(self, pin, length, *, force_change=False, complexity=False):
        self.calls.append(
            (
                "set_min_pin_length",
                pin,
                length,
                {"force_change": force_change, "complexity": complexity},
            )
        )
        if self.min_length_exc is not None:
            raise self.min_length_exc

    def reset(self):
        self.calls.append(("reset",))
        if self.reset_exc is not None:
            raise self.reset_exc


def all_notice_text(app):
    return "\n".join(text for _level, text in app.notices)


class ModuleContractTests(unittest.TestCase):
    def test_menu_label_and_build_screen(self):
        self.assertEqual(MENU_LABEL, "PIN / 配置 / 重置")
        app = FakeApp(FakeCtapBackend())
        screen = build_screen(app)
        self.assertIsInstance(screen, Screen)
        self.assertIsInstance(screen, CtapScreen)
        labels = [item["label"] for item in screen.items]
        self.assertTrue(any("PIN 重试" in label for label in labels))
        self.assertTrue(any("首次设置 PIN" in label for label in labels))
        self.assertTrue(any("修改 PIN" in label for label in labels))
        self.assertTrue(any("config show" in label for label in labels))
        self.assertTrue(any("alwaysUv" in label for label in labels))
        self.assertTrue(any("最小 PIN 长度" in label for label in labels))
        self.assertTrue(any("重置" in label for label in labels))

    def test_module_top_level_imports_no_forbidden_modules(self):
        path = pathlib.Path(__file__).resolve().parent.parent / "src" / "picokey_tools" / "tui_screens_ctap.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        top_level = []
        for node in tree.body:
            if isinstance(node, ast.Import):
                top_level.extend(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level.append(node.module.split(".")[0])
        for forbidden in ("fido2", "curses", "smartcard"):
            self.assertNotIn(forbidden, top_level)

    def test_render_normal_and_small_window(self):
        app = FakeApp(FakeCtapBackend())
        screen = build_screen(app)
        win = FakeWindow(24, 80)
        screen.render(win)
        self.assertGreater(win.refreshed, 0)
        self.assertIn("PIN", win.text())
        small = FakeWindow(10, 30)
        screen.render(small)
        self.assertGreater(small.refreshed, 0)


class PinRetriesTests(unittest.TestCase):
    def test_pin_retries_success(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        screen.show_pin_retries()
        self.assertEqual(backend.calls, [("pin_retries",)])
        text = all_notice_text(app)
        self.assertIn("3", text)
        self.assertIn("5", text)

    def test_pin_retries_error_chinese_no_crash(self):
        backend = FakeCtapBackend()
        backend.pin_retries_exc = BackendError("设备尚未设置 PIN。", code="PIN_NOT_SET")
        app = FakeApp(backend)
        screen = build_screen(app)
        screen.show_pin_retries()
        text = all_notice_text(app)
        self.assertIn("PIN", text)
        self.assertIn("设备尚未设置 PIN", text)
        self.assertTrue(app.notices[-1][0] == "error")


class SetupPinTests(unittest.TestCase):
    def test_cancel_does_not_call_backend(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.prompt_results = [None]
        screen = build_screen(app)
        screen.setup_pin()
        self.assertEqual(backend.calls, [])
        self.assertEqual(len(app.prompt_calls), 1)
        fields = app.prompt_calls[0]["fields"]
        self.assertEqual([f["kind"] for f in fields], ["secret", "secret"])
        self.assertTrue(all(f["default"] is None for f in fields))

    def test_mismatch_and_length_validation(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        app.prompt_results = [{"pin": "123456", "confirm": "654321"}]
        screen.setup_pin()
        app.prompt_results = [{"pin": "123", "confirm": "123"}]
        screen.setup_pin()
        app.prompt_results = [{"pin": "1" * 64, "confirm": "1" * 64}]
        screen.setup_pin()
        self.assertEqual(backend.calls, [])
        text = all_notice_text(app)
        self.assertIn("不一致", text)
        self.assertIn("4-63", text)
        self.assertNotIn("123456", text)
        self.assertNotIn("654321", text)

    def test_success_pin_only_in_backend_call(self):
        pin = "s3cr3t-pin-123"
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.prompt_results = [{"pin": pin, "confirm": pin}]
        screen = build_screen(app)
        screen.setup_pin()
        self.assertEqual(backend.calls, [("set_pin", pin)])
        self.assertNotIn(pin, all_notice_text(app))
        self.assertNotIn(pin, "\n".join(app.statuses))
        self.assertNotIn(pin, repr(vars(screen)))
        for call in app.prompt_calls:
            for field in call["fields"]:
                self.assertNotIn(pin, str(field["default"] or ""))
        self.assertTrue(any("触摸" in s for s in app.statuses))

    def test_backend_error_redacts_pin(self):
        pin = "secret-pin-xyz"
        backend = FakeCtapBackend()
        backend.set_pin_exc = BackendError(f"设置失败 {pin} PIN_POLICY_VIOLATION")
        app = FakeApp(backend)
        app.prompt_results = [{"pin": pin, "confirm": pin}]
        screen = build_screen(app)
        screen.setup_pin()
        text = all_notice_text(app)
        self.assertIn("设置 PIN 失败", text)
        self.assertNotIn(pin, text)


class ChangePinTests(unittest.TestCase):
    def test_cancel_and_validation(self):
        old_pin = "old-pin-1234"
        new_pin = "new-pin-5678"
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        app.prompt_results = [None]
        screen.change_pin()
        app.prompt_results = [
            {"old_pin": old_pin, "new_pin": new_pin, "confirm_pin": "mismatch"}
        ]
        screen.change_pin()
        app.prompt_results = [
            {"old_pin": old_pin, "new_pin": old_pin, "confirm_pin": old_pin}
        ]
        screen.change_pin()
        app.prompt_results = [
            {"old_pin": old_pin, "new_pin": "123", "confirm_pin": "123"}
        ]
        screen.change_pin()
        self.assertEqual(backend.calls, [])
        fields = app.prompt_calls[0]["fields"]
        self.assertEqual([f["kind"] for f in fields], ["secret", "secret", "secret"])
        self.assertTrue(all(f["default"] is None for f in fields))
        text = all_notice_text(app)
        self.assertIn("不一致", text)
        self.assertIn("相同", text)
        self.assertIn("4-63", text)
        self.assertNotIn(old_pin, text)
        self.assertNotIn(new_pin, text)

    def test_success_and_no_leak(self):
        old_pin = "old-secret-999"
        new_pin = "new-secret-888"
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.prompt_results = [
            {"old_pin": old_pin, "new_pin": new_pin, "confirm_pin": new_pin}
        ]
        screen = build_screen(app)
        screen.change_pin()
        self.assertEqual(backend.calls, [("change_pin", old_pin, new_pin)])
        text = all_notice_text(app)
        self.assertNotIn(old_pin, text)
        self.assertNotIn(new_pin, text)
        self.assertNotIn(old_pin, repr(vars(screen)))
        self.assertNotIn(new_pin, repr(vars(screen)))
        self.assertTrue(any("触摸" in s for s in app.statuses))

    def test_backend_error_redacts_both_pins(self):
        old_pin = "old-secret-111"
        new_pin = "new-secret-222"
        backend = FakeCtapBackend()
        backend.change_pin_exc = BackendError(f"失败 {old_pin} {new_pin}")
        app = FakeApp(backend)
        app.prompt_results = [
            {"old_pin": old_pin, "new_pin": new_pin, "confirm_pin": new_pin}
        ]
        screen = build_screen(app)
        screen.change_pin()
        text = all_notice_text(app)
        self.assertIn("修改 PIN 失败", text)
        self.assertNotIn(old_pin, text)
        self.assertNotIn(new_pin, text)


class ConfigTests(unittest.TestCase):
    def test_config_show_success_pushes_text_view(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        screen.show_config()
        self.assertEqual(backend.calls, [("config_show",)])
        self.assertEqual(len(app.pushed), 1)
        view = app.pushed[0]
        self.assertIsInstance(view, TextViewScreen)
        self.assertIn("clientPin", view.text)
        self.assertIn("min_pin_length", view.text)
        win = FakeWindow(24, 80)
        view.render(win)
        self.assertIn("clientPin", win.text())

    def test_config_show_error_no_crash(self):
        backend = FakeCtapBackend()
        backend.config_exc = BackendError("设备不支持配置命令。")
        app = FakeApp(backend)
        screen = build_screen(app)
        screen.show_config()
        self.assertIn("读取配置失败", all_notice_text(app))
        self.assertEqual(app.pushed, [])


class ToggleAlwaysUvTests(unittest.TestCase):
    def test_confirm_false_does_not_prompt_or_call(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.confirm_results = [False]
        screen = build_screen(app)
        screen.toggle_always_uv()
        self.assertEqual(backend.calls, [])
        self.assertEqual(app.prompt_calls, [])
        self.assertEqual(len(app.confirm_calls), 1)

    def test_pin_cancel_does_not_call(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.confirm_results = [True]
        app.prompt_results = [None]
        screen = build_screen(app)
        screen.toggle_always_uv()
        self.assertEqual(backend.calls, [])
        fields = app.prompt_calls[0]["fields"]
        self.assertEqual(fields[0]["kind"], "secret")
        self.assertIsNone(fields[0]["default"])

    def test_success_and_error(self):
        pin = "alwaysuv-pin-1"
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.confirm_results = [True]
        app.prompt_results = [{"pin": pin}]
        screen = build_screen(app)
        screen.toggle_always_uv()
        self.assertEqual(backend.calls, [("toggle_always_uv", pin)])
        self.assertNotIn(pin, all_notice_text(app))
        self.assertTrue(any("触摸" in s for s in app.statuses))

        backend2 = FakeCtapBackend()
        backend2.toggle_exc = BackendError(f"失败 {pin}")
        app2 = FakeApp(backend2)
        app2.confirm_results = [True]
        app2.prompt_results = [{"pin": pin}]
        screen2 = build_screen(app2)
        screen2.toggle_always_uv()
        text = all_notice_text(app2)
        self.assertIn("切换 alwaysUv 失败", text)
        self.assertNotIn(pin, text)


class MinPinLengthTests(unittest.TestCase):
    def test_invalid_form_values_no_confirm_no_call(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        app.prompt_results = [None]
        screen.set_min_pin_length()
        app.prompt_results = [{"length": "abc", "force_change": False, "complexity": False}]
        screen.set_min_pin_length()
        app.prompt_results = [{"length": "3", "force_change": False, "complexity": False}]
        screen.set_min_pin_length()
        app.prompt_results = [{"length": "64", "force_change": False, "complexity": False}]
        screen.set_min_pin_length()
        self.assertEqual(backend.calls, [])
        self.assertEqual(app.confirm_calls, [])
        fields = app.prompt_calls[1]["fields"]
        self.assertEqual(fields[0]["kind"], "int")
        self.assertEqual(fields[1]["kind"], "bool")
        self.assertEqual(fields[2]["kind"], "bool")
        text = all_notice_text(app)
        self.assertIn("整数", text)
        self.assertIn("4-63", text)

    def test_confirm_false_and_pin_cancel_no_call(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        app.prompt_results = [{"length": "6", "force_change": True, "complexity": True}]
        app.confirm_results = [False]
        screen.set_min_pin_length()
        self.assertEqual(backend.calls, [])
        self.assertEqual(len(app.prompt_calls), 1)  # 仅一次表单，未弹 PIN
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertIn("force-change", app.confirm_calls[0]["message"])
        self.assertIn("复杂度", app.confirm_calls[0]["message"])

        app.prompt_results = [{"length": "6", "force_change": True, "complexity": True}]
        app.confirm_results = [True]
        screen.set_min_pin_length()
        self.assertEqual(backend.calls, [])
        # 第二次操作弹出了 PIN 表单并被取消
        self.assertEqual(len(app.prompt_calls), 3)
        self.assertEqual(app.prompt_calls[-1]["fields"][0]["kind"], "secret")
        self.assertIsNone(app.prompt_calls[-1]["fields"][0]["default"])

    def test_success_pin_not_leaked(self):
        pin = "minlen-pin-777"
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.prompt_results = [
            {"length": "8", "force_change": True, "complexity": False},
            {"pin": pin},
        ]
        app.confirm_results = [True]
        screen = build_screen(app)
        screen.set_min_pin_length()
        self.assertEqual(
            backend.calls,
            [
                (
                    "set_min_pin_length",
                    pin,
                    8,
                    {"force_change": True, "complexity": False},
                )
            ],
        )
        self.assertNotIn(pin, all_notice_text(app))
        self.assertNotIn(pin, "\n".join(app.statuses))
        self.assertNotIn(pin, repr(vars(screen)))
        self.assertTrue(any("触摸" in s for s in app.statuses))

    def test_backend_error_redacts_pin(self):
        pin = "minlen-pin-err"
        backend = FakeCtapBackend()
        backend.min_length_exc = BackendError(f"失败 {pin}")
        app = FakeApp(backend)
        app.prompt_results = [
            {"length": "8", "force_change": False, "complexity": False},
            {"pin": pin},
        ]
        app.confirm_results = [True]
        screen = build_screen(app)
        screen.set_min_pin_length()
        text = all_notice_text(app)
        self.assertIn("设置最小 PIN 长度失败", text)
        self.assertNotIn(pin, text)


class ResetTests(unittest.TestCase):
    def test_requires_reset_text_and_cancel_does_not_call(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.confirm_results = [False]
        screen = build_screen(app)
        screen.reset_device()
        self.assertEqual(backend.calls, [])
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.confirm_calls[0]["require_text"], "RESET")
        self.assertIn("RESET", app.confirm_calls[0]["message"])
        self.assertIn("触摸", app.confirm_calls[0]["message"])
        self.assertIn("取消", all_notice_text(app))

    def test_success_hints_touch_and_calls_reset_once(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend)
        app.confirm_results = [True]
        screen = build_screen(app)
        screen.reset_device()
        self.assertEqual(backend.calls, [("reset",)])
        self.assertTrue(any("触摸" in s for s in app.statuses))
        text = all_notice_text(app)
        self.assertIn("触摸", text)
        self.assertIn("已重置", text)

    def test_reset_error_no_crash(self):
        backend = FakeCtapBackend()
        backend.reset_exc = BackendError("重置超时：可能未触摸设备。")
        app = FakeApp(backend)
        app.confirm_results = [True]
        screen = build_screen(app)
        screen.reset_device()
        self.assertIn("重置设备失败", all_notice_text(app))


if __name__ == "__main__":
    unittest.main()
