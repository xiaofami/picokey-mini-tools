"""T3 Passkey 屏幕离线单元测试。

所有设备操作均由 fake backend 模拟，不访问真实设备、不依赖 fido2/curses。
"""
from __future__ import annotations

import ast
import pathlib
import unittest

from picokey_tools.tui_backend import BackendError
from picokey_tools.tui_screens_passkey import MENU_LABEL, PasskeyScreen, build_screen
from picokey_tools.tui_ui import Screen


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
        self.stack = []
        self.quit_called = 0
        self.pop_called = 0
        self.last_notice = None
        self.size_value = (24, 80)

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
        return self.size_value


class FakePasskeyBackend:
    def __init__(self, creds=None):
        self.creds = creds if creds is not None else make_creds()
        self.list_calls = []
        self.delete_calls = []
        self.list_exc = None
        self.delete_exc = None

    def list_creds(self, pin, rp=None):
        self.list_calls.append((pin, rp))
        if self.list_exc is not None:
            raise self.list_exc
        return self.creds

    def delete_cred(self, pin, rp_id, cred_id_hex):
        self.delete_calls.append((pin, rp_id, cred_id_hex))
        if self.delete_exc is not None:
            raise self.delete_exc


def make_creds():
    return [
        {
            "rp_id": "example.com",
            "rp_name": "Example",
            "credentials": [
                {
                    "index": 1,
                    "user_name": "alice",
                    "display_name": "Alice Wang",
                    "user_id_hex": "01",
                    "cred_id_hex": "aabbccddeeff00112233445566778899",
                    "cred_protect": 2,
                    "has_large_blob_key": True,
                    "third_party_payment": False,
                },
                {
                    "index": 2,
                    "user_name": "bob",
                    "display_name": "Bob Li",
                    "user_id_hex": "02",
                    "cred_id_hex": "11223344556677889900aabbccddeeff",
                    "cred_protect": None,
                    "has_large_blob_key": False,
                    "third_party_payment": None,
                },
            ],
        },
        {
            "rp_id": "github.com",
            "rp_name": "GitHub",
            "credentials": [
                {
                    "index": 1,
                    "user_name": "carol",
                    "display_name": "Carol GitHub",
                    "user_id_hex": "03",
                    "cred_id_hex": "deadbeefcafebabe0000111122223333",
                    "cred_protect": 1,
                    "has_large_blob_key": False,
                    "third_party_payment": True,
                }
            ],
        },
        {
            "rp_id": "forum.example.org",
            "rp_name": "Example Forum",
            "credentials": [
                {
                    "index": 1,
                    "user_name": "dave",
                    "display_name": "Dave",
                    "user_id_hex": "04",
                    "cred_id_hex": "ffeeddccbbaa99887766554433221100",
                    "cred_protect": 3,
                    "has_large_blob_key": True,
                    "third_party_payment": False,
                }
            ],
        },
    ]


def all_notice_text(app):
    return "\n".join(text for _level, text in app.notices)


class ModuleContractTests(unittest.TestCase):
    def test_menu_label_and_build_screen(self):
        self.assertEqual(MENU_LABEL, "Passkey")
        app = FakeApp(FakePasskeyBackend())
        screen = build_screen(app)
        self.assertIsInstance(screen, Screen)
        self.assertIsInstance(screen, PasskeyScreen)

    def test_module_top_level_imports_no_forbidden_modules(self):
        path = pathlib.Path(__file__).resolve().parent.parent / "src" / "picokey_tools" / "tui_screens_passkey.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        top_level = []
        for node in tree.body:
            if isinstance(node, ast.Import):
                top_level.extend(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level.append(node.module.split(".")[0])
        for forbidden in ("fido2", "curses", "smartcard"):
            self.assertNotIn(forbidden, top_level)

    def test_render_initial_and_small_window(self):
        app = FakeApp(FakePasskeyBackend())
        screen = build_screen(app)
        win = FakeWindow(24, 80)
        screen.render(win)
        self.assertGreater(win.refreshed, 0)
        self.assertIn("尚未加载", win.text())
        small = FakeWindow(10, 30)
        screen.render(small)
        self.assertGreater(small.refreshed, 0)


class LoadTests(unittest.TestCase):
    def test_cancel_and_empty_pin_do_not_call_backend(self):
        backend = FakePasskeyBackend()
        app = FakeApp(backend)
        app.prompt_results = [None, {"pin": ""}]
        screen = build_screen(app)
        self.assertFalse(screen.reload())
        self.assertFalse(screen.reload())
        self.assertEqual(backend.list_calls, [])
        self.assertEqual(app.prompt_calls[0]["fields"][0]["kind"], "secret")
        self.assertIsNone(app.prompt_calls[0]["fields"][0]["default"])
        text = all_notice_text(app)
        self.assertIn("取消", text)
        self.assertIn("不能为空", text)

    def test_load_success_flattens_and_pin_only_in_backend_call(self):
        pin = "passkey-pin-1234"
        backend = FakePasskeyBackend()
        app = FakeApp(backend)
        app.prompt_results = [{"pin": pin}]
        screen = build_screen(app)
        self.assertTrue(screen.reload())
        self.assertEqual(backend.list_calls, [(pin, None)])
        self.assertEqual(len(screen.all_entries), 4)
        self.assertEqual(len(screen.entries), 4)
        self.assertNotIn(pin, all_notice_text(app))
        self.assertNotIn(pin, "\n".join(app.statuses))
        self.assertNotIn(pin, repr(vars(screen)))
        for call in app.prompt_calls:
            for field in call["fields"]:
                self.assertNotIn(pin, str(field["default"] or ""))
        lines = "\n".join(screen.build_lines())
        self.assertIn("example.com", lines)
        self.assertIn("alice", lines)
        self.assertIn("credProtect", lines)
        self.assertIn("largeBlob", lines)
        self.assertIn("thirdParty", lines)

    def test_reload_passes_rp_when_given(self):
        pin = "rp-pin-9999"
        backend = FakePasskeyBackend()
        app = FakeApp(backend)
        app.prompt_results = [{"pin": pin}]
        screen = build_screen(app)
        screen.reload(rp="example.com")
        self.assertEqual(backend.list_calls, [(pin, "example.com")])

    def test_empty_credentials_chinese_message(self):
        backend = FakePasskeyBackend(creds=[])
        app = FakeApp(backend)
        app.prompt_results = [{"pin": "123456"}]
        screen = build_screen(app)
        self.assertTrue(screen.reload())
        self.assertEqual(screen.entries, [])
        self.assertIn("未找到 resident passkey", all_notice_text(app))
        self.assertIn("没有 resident passkey", "\n".join(screen.build_lines()))
        win = FakeWindow(24, 80)
        screen.render(win)
        self.assertGreater(win.refreshed, 0)

    def test_pin_error_and_no_device_error_no_leak(self):
        pin = "wrong-pin-0000"
        backend = FakePasskeyBackend()
        backend.list_exc = BackendError(f"PIN 错误 {pin} PIN_INVALID", code="PIN_INVALID")
        app = FakeApp(backend)
        app.prompt_results = [{"pin": pin}]
        screen = build_screen(app)
        self.assertFalse(screen.reload())
        text = all_notice_text(app)
        self.assertIn("读取 Passkey 列表失败", text)
        self.assertIn("PIN", text)
        self.assertNotIn(pin, text)
        self.assertTrue(screen.error)
        self.assertNotIn(pin, screen.error)

        backend2 = FakePasskeyBackend()
        backend2.list_exc = BackendError("未检测到 FIDO 设备（请检查插入或 hidraw 权限）。")
        app2 = FakeApp(backend2)
        app2.prompt_results = [{"pin": "123456"}]
        screen2 = build_screen(app2)
        self.assertFalse(screen2.reload())
        self.assertIn("未检测到 FIDO 设备", all_notice_text(app2))

        backend3 = FakePasskeyBackend()
        backend3.list_exc = BackendError("设备中没有找到凭据。", code="NO_CREDENTIALS")
        app3 = FakeApp(backend3)
        app3.prompt_results = [{"pin": "123456"}]
        screen3 = build_screen(app3)
        self.assertFalse(screen3.reload())
        self.assertIn("没有找到凭据", all_notice_text(app3))


class FilterAndScrollTests(unittest.TestCase):
    def _loaded_screen(self, creds=None):
        backend = FakePasskeyBackend(creds=creds)
        app = FakeApp(backend)
        app.prompt_results = [{"pin": "123456"}]
        screen = build_screen(app)
        screen.reload()
        return app, backend, screen

    def test_memory_filters_by_search_and_rp_without_backend_calls(self):
        _app, backend, screen = self._loaded_screen()
        calls_before = len(backend.list_calls)
        screen.set_search("alice")
        self.assertEqual([e["user_name"] for e in screen.entries], ["alice"])
        screen.set_search("CAROL")
        self.assertEqual([e["user_name"] for e in screen.entries], ["carol"])
        screen.set_search("github")
        self.assertEqual([e["user_name"] for e in screen.entries], ["carol"])
        screen.set_search("Alice Wang")
        self.assertEqual([e["user_name"] for e in screen.entries], ["alice"])
        screen.set_search("")
        self.assertEqual(len(screen.entries), 4)

        screen.set_rp_filter("example")
        self.assertEqual(
            sorted(e["user_name"] for e in screen.entries),
            ["alice", "bob", "dave"],
        )
        screen.set_search("bob")
        self.assertEqual([e["user_name"] for e in screen.entries], ["bob"])
        screen.clear_filters()
        self.assertEqual(len(screen.entries), 4)
        self.assertEqual(len(backend.list_calls), calls_before)

    def test_handle_key_filter_prompts(self):
        app, backend, screen = self._loaded_screen()
        app.prompt_results = [{"query": "carol"}]
        screen.handle_key("/")
        self.assertEqual([e["user_name"] for e in screen.entries], ["carol"])
        app.prompt_results = [{"query": "github"}]
        screen.handle_key("p")
        self.assertEqual([e["user_name"] for e in screen.entries], ["carol"])
        # 取消提示不改变当前过滤
        app.prompt_results = [None]
        screen.handle_key("p")
        self.assertEqual(screen.rp_filter, "github")
        screen.handle_key("c")
        self.assertEqual(screen.entries, screen.all_entries)
        self.assertEqual(len(backend.list_calls), 1)

    def test_scroll_boundaries_and_render(self):
        many = []
        for i in range(30):
            many.append(
                {
                    "rp_id": f"rp{i}.example",
                    "rp_name": f"RP {i}",
                    "credentials": [
                        {
                            "index": 1,
                            "user_name": f"user{i}",
                            "display_name": f"User {i}",
                            "user_id_hex": f"{i:02x}",
                            "cred_id_hex": f"{i:032x}",
                            "cred_protect": None,
                            "has_large_blob_key": False,
                            "third_party_payment": None,
                        }
                    ],
                }
            )
        app, _backend, screen = self._loaded_screen(creds=many)
        app.size_value = (10, 80)
        self.assertEqual(screen.selected, 0)
        screen.handle_key("up")
        self.assertEqual(screen.selected, 0)
        screen.handle_key("down")
        self.assertEqual(screen.selected, 1)
        screen.handle_key("end")
        self.assertEqual(screen.selected, 29)
        screen.handle_key("down")
        self.assertEqual(screen.selected, 29)
        screen.handle_key("pagedown")
        self.assertEqual(screen.selected, 29)
        screen.handle_key("pageup")
        self.assertLess(screen.selected, 29)
        screen.handle_key("home")
        self.assertEqual(screen.selected, 0)
        self.assertEqual(screen._scroll, 0)

        screen.handle_key("end")
        win = FakeWindow(18, 80)
        screen.render(win)
        self.assertGreater(win.refreshed, 0)
        self.assertGreaterEqual(screen._scroll, 0)
        self.assertLessEqual(screen._scroll, 29)
        self.assertIn("user29", win.text())

        # 小窗口不崩溃
        small = FakeWindow(8, 20)
        screen.render(small)
        self.assertGreater(small.refreshed, 0)

        # 过滤后选中项/滚动夹紧
        screen.set_search("user5")
        self.assertLess(screen.selected, len(screen.entries))
        self.assertEqual(screen.selected, 0)


class DeleteTests(unittest.TestCase):
    def _loaded_screen(self):
        backend = FakePasskeyBackend()
        app = FakeApp(backend)
        app.prompt_results = [{"pin": "123456"}]
        screen = build_screen(app)
        screen.reload()
        return app, backend, screen

    def test_delete_no_selection_does_nothing(self):
        backend = FakePasskeyBackend(creds=[])
        app = FakeApp(backend)
        app.prompt_results = [{"pin": "123456"}]
        screen = build_screen(app)
        screen.reload()
        screen.delete_selected()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(backend.delete_calls, [])

    def test_delete_confirm_cancel_does_not_prompt_pin_or_call(self):
        app, backend, screen = self._loaded_screen()
        app.confirm_results = [False]
        screen.delete_selected()
        self.assertEqual(len(app.confirm_calls), 1)
        message = app.confirm_calls[0]["message"]
        self.assertIn("example.com", message)
        self.assertIn("alice", message)
        self.assertIn("aabbccddeeff", message)
        self.assertIn("cred_id", message)
        self.assertEqual(backend.delete_calls, [])
        # 只有加载时的 1 次 PIN 表单，删除未再弹 PIN
        self.assertEqual(len(app.prompt_calls), 1)

    def test_delete_pin_cancel_does_not_call(self):
        app, backend, screen = self._loaded_screen()
        app.confirm_results = [True]
        app.prompt_results = [None]
        screen.delete_selected()
        self.assertEqual(backend.delete_calls, [])
        self.assertEqual(len(app.prompt_calls), 2)
        self.assertEqual(app.prompt_calls[-1]["fields"][0]["kind"], "secret")
        self.assertIsNone(app.prompt_calls[-1]["fields"][0]["default"])

    def test_delete_success_removes_entry_and_no_pin_leak(self):
        pin = "delete-pin-5678"
        app, backend, screen = self._loaded_screen()
        target = screen.current_entry()
        self.assertEqual(target["user_name"], "alice")
        app.confirm_results = [True]
        app.prompt_results = [{"pin": pin}]
        screen.delete_selected()
        self.assertEqual(
            backend.delete_calls,
            [(pin, "example.com", "aabbccddeeff00112233445566778899")],
        )
        self.assertEqual(len(screen.all_entries), 3)
        self.assertEqual(len(screen.entries), 3)
        self.assertNotIn(pin, all_notice_text(app))
        self.assertNotIn(pin, "\n".join(app.statuses))
        self.assertNotIn(pin, repr(vars(screen)))
        self.assertIn("已删除 Passkey", all_notice_text(app))
        self.assertTrue(any("触摸" in s for s in app.statuses))

    def test_delete_error_keeps_entry_and_redacts_pin(self):
        pin = "delete-pin-err"
        app, backend, screen = self._loaded_screen()
        backend.delete_exc = BackendError(f"删除失败 {pin} PIN_INVALID")
        app.confirm_results = [True]
        app.prompt_results = [{"pin": pin}]
        screen.delete_selected()
        self.assertEqual(len(screen.all_entries), 4)
        text = all_notice_text(app)
        self.assertIn("删除 Passkey 失败", text)
        self.assertNotIn(pin, text)

    def test_delete_missing_rp_or_cred_does_not_call(self):
        app, backend, screen = self._loaded_screen()
        screen.entries = [{"rp_id": "", "cred_id_hex": ""}]
        screen.all_entries = list(screen.entries)
        screen.selected = 0
        screen.delete_selected()
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(backend.delete_calls, [])

    def test_key_d_triggers_delete_flow(self):
        app, backend, screen = self._loaded_screen()
        app.confirm_results = [True]
        app.prompt_results = [{"pin": "123456"}]
        screen.handle_key("d")
        self.assertEqual(len(backend.delete_calls), 1)


class NavigationTests(unittest.TestCase):
    def test_q_requests_back(self):
        backend = FakePasskeyBackend()
        app = FakeApp(backend)
        screen = build_screen(app)
        app.stack = [screen]
        screen.handle_key("q")
        self.assertEqual(app.quit_called, 1)
        screen.handle_key("\x1b")
        self.assertEqual(app.quit_called, 2)


if __name__ == "__main__":
    unittest.main()
