"""T8: picokey-tui 集成、终端冒烟与安全回归测试。

全部用例离线运行：不访问真实设备/真实备份/网络，不启动真实设备脚本；
仅终端冒烟用例使用本地 pty 启动 ``python -m picokey_tools.tui_app``，
环境缺少 curses/pty 或终端能力不足时只跳过该用例。
"""
from __future__ import annotations

import fcntl
import importlib
import json
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import tomllib
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from picokey_tools import tui_app, tui_ui
from picokey_tools.tui_backend import BackendError, CommandResult
from picokey_tools.tui_screens_ctap import MENU_LABEL as CTAP_LABEL
from picokey_tools.tui_screens_ctap import build_screen as build_ctap_screen
from picokey_tools.tui_screens_flash import build_screen as build_flash_screen
from picokey_tools.tui_screens_oath import build_screen as build_oath_screen
from picokey_tools.tui_screens_offline import build_screen as build_offline_screen
from picokey_tools.tui_screens_passkey import build_screen as build_passkey_screen
from picokey_tools.tui_screens_phy import build_screen as build_phy_screen
from picokey_tools.tui_ui import App, LogEntry, Screen

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")

# 测试用敏感标记：仅出现在内存/标准输入/后端调用参数中，不应进入通知、
# 表单默认值、渲染文本或日志。
TEST_PIN = "48291357"
ALT_PIN = "73910582"
ACCESS_CODE = "AC-INT-SECRET-884422"
OATH_SECRET = "JBSWY3DPEHPK3PXPINT"
OTP_CODE = "654321"

INFO_TEXT = (
    "OATH 应用版本: 5.7\n"
    "设备名: TESTCARD\n"
    "Access code 保护: 是\n"
    "OATH 账户数量: 1\n"
)
ACCOUNT_JSON = json.dumps(
    [{"name": "GitHub:alice", "type": "TOTP", "algo": "SHA1"}],
    ensure_ascii=False,
)
PHY_SAMPLE_OUTPUT = (
    "EF_PHY 原始数据 (4 字节): 000412091209\n"
    "  [0x00] len=4 hex=12091209\n"
    "    VID:PID = 1209:0001\n"
)


def ok(stdout: str = "") -> CommandResult:
    return CommandResult(returncode=0, stdout=stdout, stderr="")


class FakeWindow:
    """最小假 curses 窗口：记录写入文本，不访问真实终端。"""

    def __init__(self, height: int = 30, width: int = 100) -> None:
        self.height = height
        self.width = width
        self.cells: list[tuple[int, int, str]] = []
        self.refreshed = 0

    def getmaxyx(self):
        return (self.height, self.width)

    def erase(self):
        self.cells = []

    def addstr(self, y, x, text, attr=None):
        if y < 0 or y >= self.height or x < 0 or x >= self.width:
            return
        self.cells.append((y, x, str(text)))

    def refresh(self):
        self.refreshed += 1

    def text(self) -> str:
        return "\n".join(text for _y, _x, text in sorted(self.cells))


class FakeCurses:
    """可注入 sys.modules 的 fake curses 模块，记录终端挂起/恢复调用。"""

    error = RuntimeError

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

    def __init__(self) -> None:
        self.calls: list[object] = []
        self.pairs: dict[int, tuple[int, int]] = {}

    def has_colors(self):
        return True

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

    def count(self, name: str) -> int:
        return sum(1 for item in self.calls if item == name)

    def index(self, name: str) -> int:
        return self.calls.index(name)


class FakeApp:
    """轻量 fake App：记录 notify/表单/确认/外部命令，不访问真实终端。"""

    def __init__(self, backend=None) -> None:
        self.backend = backend
        self.forms: list[object] = []
        self.confirms: list[bool] = []
        self.external_results: list[object] = []
        self.form_calls: list[dict] = []
        self.confirm_calls: list[dict] = []
        self.external_calls: list[dict] = []
        self.notices: list[tuple[str, str]] = []
        self.status = ""
        self.statuses: list[str] = []
        self.last_notice = None
        self.pushed: list[object] = []
        self.stack: list[object] = []
        self.quit_called = 0
        self.pop_called = 0
        self.size_value = (30, 100)
        self.now = 1000.0
        self.clock = lambda: self.now

    @staticmethod
    def _describe_field(field) -> dict:
        return {
            "name": getattr(field, "name", ""),
            "label": getattr(field, "label", ""),
            "kind": getattr(field, "kind", ""),
            "default": getattr(field, "default", None),
            "choices": getattr(field, "choices", None),
            "help": getattr(field, "help", ""),
        }

    def prompt_form(self, title, fields):
        described = [self._describe_field(f) for f in fields]
        self.form_calls.append({"title": str(title), "fields": described})
        if not self.forms:
            return None
        item = self.forms.pop(0)
        if callable(item):
            return item(title, fields)
        return item

    def confirm(self, title, message, *, require_text=None):
        self.confirm_calls.append(
            {
                "title": str(title),
                "message": str(message),
                "require_text": require_text,
            }
        )
        if not self.confirms:
            return False
        return bool(self.confirms.pop(0))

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
                "argv": [str(a) for a in argv],
                "stdin_data": stdin_data,
                "interactive": bool(interactive),
                "capture": bool(capture),
                "warning": warning,
                "kwargs": dict(kwargs),
            }
        )
        if not self.external_results:
            return ok("")
        item = self.external_results.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(argv, stdin_data)
        return item

    def notify(self, text, level="info"):
        self.notices.append((str(level), str(text)))
        self.last_notice = SimpleNamespace(text=str(text))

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
        return self.size_value


class DummyScriptBackend:
    """只提供脚本定位接口的 fake backend（不接触真实设备/文件系统）。"""

    def __init__(self) -> None:
        self.require_calls: list[str] = []
        self.find_calls: list[str] = []

    def require_script(self, name: str) -> str:
        self.require_calls.append(name)
        return f"/fake/bin/{name}"

    def find_script(self, name: str):
        self.find_calls.append(name)
        return f"/fake/bin/{name}", None


def _render_text(screen) -> str:
    """渲染屏幕的 build_lines 与一次 fake 窗口输出。"""
    parts: list[str] = []
    builder = getattr(screen, "build_lines", None)
    if callable(builder):
        try:
            parts.append("\n".join(str(x) for x in builder()))
        except Exception as exc:  # pragma: no cover - 测试诊断
            parts.append(f"<build_lines error: {exc}>")
    win = FakeWindow()
    renderer = getattr(screen, "render", None)
    if callable(renderer):
        try:
            renderer(win)
            parts.append(win.text())
        except Exception as exc:  # pragma: no cover - 测试诊断
            parts.append(f"<render error: {exc}>")
    return "\n".join(parts)


def _ui_text(app: FakeApp, screens=()) -> str:
    """汇总所有可能被用户看到的文本（不含外部命令 argv/stdin 数据）。"""
    parts: list[str] = []
    for _level, text in app.notices:
        parts.append(text)
    parts.append(app.status)
    parts.extend(app.statuses)
    for call in app.form_calls:
        parts.append(str(call.get("title", "")))
        for field in call.get("fields", []):
            parts.append(
                " ".join(
                    [
                        str(field.get("name", "")),
                        str(field.get("label", "")),
                        str(field.get("kind", "")),
                        repr(field.get("default")),
                        repr(field.get("choices")),
                        str(field.get("help", "")),
                    ]
                )
            )
    for call in app.confirm_calls:
        parts.append(str(call.get("title", "")))
        parts.append(str(call.get("message", "")))
        parts.append(str(call.get("require_text", "")))
    for call in app.external_calls:
        parts.append(" ".join(call.get("argv", [])))
        parts.append(str(call.get("warning", "")))
    for screen in list(screens) + list(app.pushed):
        if screen is not None:
            parts.append(_render_text(screen))
    return "\n".join(parts)


class ScreenModuleStub(Screen):
    """装配测试用的最小 Screen 桩。"""

    def __init__(self, app=None, title="桩屏幕") -> None:
        super().__init__(app, title)

    def build_lines(self):
        return ["桩屏幕正文"]

    def render(self, win):
        self.draw_frame(win, self.build_lines())


# ---------------------------------------------------------------------------
# 1) 装配测试
# ---------------------------------------------------------------------------
class AssemblyTests(unittest.TestCase):
    def test_all_screen_modules_load_and_build_screen(self):
        self.assertEqual(
            tui_app.SCREEN_MODULES,
            (
                ("tui_screens_ctap", "PIN / 配置 / 重置"),
                ("tui_screens_passkey", "Passkey"),
                ("tui_screens_oath", "OATH / TOTP / HOTP"),
                ("tui_screens_phy", "EF_PHY / LED"),
                ("tui_screens_flash", "备份 / 恢复 / 刷固件"),
                ("tui_screens_offline", "离线工具 / 安全审计"),
            ),
        )
        app = FakeApp(backend=DummyScriptBackend())
        for module_name, expected_label in tui_app.SCREEN_MODULES:
            with self.subTest(module=module_name):
                module = importlib.import_module(
                    f"picokey_tools.{module_name}"
                )
                label = getattr(module, "MENU_LABEL", None)
                self.assertIsInstance(label, str)
                self.assertTrue(label.strip())
                self.assertEqual(label, expected_label)
                builder = getattr(module, "build_screen", None)
                self.assertTrue(callable(builder))
                screen = builder(app)
                self.assertIsInstance(screen, Screen)
                self.assertTrue(
                    callable(getattr(screen, "render", None))
                    and callable(getattr(screen, "handle_key", None))
                )

    def test_build_main_menu_real_modules_order_and_items(self):
        app = FakeApp(backend=DummyScriptBackend())
        menu = tui_app.build_main_menu(app)
        labels = [item["label"] for item in menu.items]
        expected = (
            ["仪表盘"]
            + [label for _name, label in tui_app.SCREEN_MODULES]
            + ["操作日志", "帮助 / 关于", "退出"]
        )
        self.assertEqual(labels, expected)
        for item in menu.items:
            self.assertTrue(item["enabled"], item)
            self.assertTrue(callable(item["action"]), item)
        self.assertIn("Pico Key", menu.title)
        # 每个功能菜单项动作可推送对应屏幕（不执行设备操作）
        for idx in range(1, 1 + len(tui_app.SCREEN_MODULES)):
            menu.selected = idx
            before = len(app.stack)
            self.assertTrue(menu.activate())
            self.assertEqual(len(app.stack), before + 1)
            self.assertIsInstance(app.stack[-1], Screen)
        # 退出项调用 quit
        quit_idx = labels.index("退出")
        menu.selected = quit_idx
        menu.activate()
        self.assertEqual(app.quit_called, 1)

    def test_missing_modules_degrade_with_explicit_fake_import(self):
        orig_import = importlib.import_module

        def fake_import(name, package=None):
            simple = name.rsplit(".", 1)[-1]
            if simple.startswith("tui_screens_"):
                raise ModuleNotFoundError(name)
            return orig_import(name, package)

        app = FakeApp(backend=DummyScriptBackend())
        with mock.patch.object(
            tui_app.importlib, "import_module", side_effect=fake_import
        ):
            menu = tui_app.build_main_menu(app)
        labels = [item["label"] for item in menu.items]
        expected = ["仪表盘"] + [
            f"模块未加载（{label}）" for _name, label in tui_app.SCREEN_MODULES
        ] + ["操作日志", "帮助 / 关于", "退出"]
        self.assertEqual(labels, expected)
        for item in menu.items:
            if str(item["label"]).startswith("模块未加载"):
                self.assertFalse(item["enabled"])
                self.assertIsNone(item["action"])
        # 降级项不可激活，不崩溃
        menu.selected = 1
        self.assertFalse(menu.activate())

    def test_module_build_failure_degrades_without_crashing(self):
        orig_import = importlib.import_module

        def fake_import(name, package=None):
            simple = name.rsplit(".", 1)[-1]
            if simple == "tui_screens_passkey":
                mod = types.ModuleType(simple)
                mod.MENU_LABEL = "Passkey"

                def broken_build(app):
                    raise RuntimeError("构建失败 boom")

                mod.build_screen = broken_build
                return mod
            if simple.startswith("tui_screens_"):
                raise ModuleNotFoundError(name)
            return orig_import(name, package)

        app = FakeApp(backend=DummyScriptBackend())
        with mock.patch.object(
            tui_app.importlib, "import_module", side_effect=fake_import
        ):
            menu = tui_app.build_main_menu(app)
        labels = [item["label"] for item in menu.items]
        self.assertIn("模块未加载（Passkey）", labels)
        item = next(
            i for i in menu.items if i["label"] == "模块未加载（Passkey）"
        )
        self.assertFalse(item["enabled"])
        self.assertIsNone(item["action"])
        self.assertIn("构建失败", item["description"])


# ---------------------------------------------------------------------------
# 2) 非 TTY / 入口子进程 / pyproject
# ---------------------------------------------------------------------------
class EntryPointTests(unittest.TestCase):
    TIMEOUT = 10

    def _env(self) -> dict:
        env = dict(os.environ)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = SRC + (os.pathsep + existing if existing else "")
        env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        return env

    def run_module(self, args, *, stdout=subprocess.PIPE, timeout=None):
        return subprocess.run(
            [sys.executable, "-m", "picokey_tools.tui_app"] + list(args),
            cwd=str(ROOT),
            env=self._env(),
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout if timeout is not None else self.TIMEOUT,
        )

    def test_non_tty_exits_2_with_terminal_hint(self):
        # 等价于：PYTHONPATH=src python3 -m picokey_tools.tui_app </dev/null >/dev/null
        proc = self.run_module([], stdout=subprocess.DEVNULL)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("终端", proc.stderr)
        self.assertIn("TTY", proc.stderr)

    def test_help_exits_0_and_mentions_picokey_tui(self):
        proc = self.run_module(["--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("picokey-tui", proc.stdout)
        self.assertIn("需要交互式终端", proc.stdout)

    def test_pyproject_console_script_entry(self):
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        scripts = data["project"]["scripts"]
        self.assertEqual(
            scripts.get("picokey-tui"), "picokey_tools.tui_app:main"
        )


# ---------------------------------------------------------------------------
# 3) 终端 pty 冒烟
# ---------------------------------------------------------------------------
class PtySmokeTests(unittest.TestCase):
    def test_pty_start_menu_and_quit(self):
        try:
            import curses  # noqa: F401
        except Exception as exc:  # pragma: no cover - 环境相关
            self.skipTest(f"环境缺少 curses：{exc}")
        if not hasattr(pty, "openpty"):
            self.skipTest("环境缺少 pty.openpty")

        master = slave = None
        proc = None
        try:
            try:
                master, slave = pty.openpty()
            except OSError as exc:  # pragma: no cover - 环境相关
                self.skipTest(f"无法创建 pty：{exc}")
            try:
                fcntl.ioctl(
                    slave,
                    termios.TIOCSWINSZ,
                    struct.pack("HHHH", 30, 100, 0, 0),
                )
            except OSError:
                pass
            env = dict(os.environ)
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = SRC + (os.pathsep + existing if existing else "")
            env["TERM"] = "xterm"
            env.setdefault("LANG", "C.UTF-8")
            env.setdefault("LC_ALL", "C.UTF-8")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.Popen(
                [sys.executable, "-m", "picokey_tools.tui_app"],
                cwd=str(ROOT),
                env=env,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                start_new_session=True,
            )
            os.close(slave)
            slave = None
            os.set_blocking(master, False)

            buffer = b""
            sent = False
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                ready, _w, _x = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        chunk = b""
                    if chunk:
                        buffer += chunk
                        text = buffer.decode("utf-8", "replace")
                        if "Pico Key" in text or "仪表盘" in text:
                            os.write(master, b"q")
                            sent = True
                            break
                if proc.poll() is not None:
                    break
            if not sent:
                if proc.poll() is not None:
                    output = buffer.decode("utf-8", "replace")
                    self.fail(
                        f"TUI 在主菜单出现前退出（rc={proc.returncode}）：{output[-2000:]}"
                    )
                # 环境终端能力不足：清理后仅跳过这一个用例
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
                proc = None
                self.skipTest(
                    "当前终端/pty 环境未能渲染主菜单（可能缺少 TERM/xterm 能力）"
                )

            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
                self.fail("发送 q 后 TUI 未在 10s 内退出")
            # 尽量读取退出前的剩余输出用于诊断
            try:
                while True:
                    ready, _w, _x = select.select([master], [], [], 0.05)
                    if not ready:
                        break
                    chunk = os.read(master, 4096)
                    if not chunk:
                        break
                    buffer += chunk
            except OSError:
                pass
            self.assertEqual(
                rc,
                0,
                "退出码非 0；输出尾部：\n"
                + buffer.decode("utf-8", "replace")[-2000:],
            )
        finally:
            if slave is not None:
                try:
                    os.close(slave)
                except OSError:
                    pass
            if master is not None:
                try:
                    os.close(master)
                except OSError:
                    pass
            if proc is not None and proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# 4) 安全回归：fake backend 驱动各屏幕典型敏感操作
# ---------------------------------------------------------------------------
class FakeCtapBackend:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.set_pin_exc: Exception | None = None

    def set_pin(self, pin: str) -> None:
        self.calls.append(("set_pin", pin))
        if self.set_pin_exc is not None:
            raise self.set_pin_exc

    def change_pin(self, old: str, new: str) -> None:
        self.calls.append(("change_pin", old, new))

    def pin_retries(self):
        return (3, None)


class FakePasskeyBackend:
    def __init__(self) -> None:
        self.creds = [
            {
                "rp_id": "example.com",
                "rp_name": "Example",
                "credentials": [
                    {
                        "index": 1,
                        "user_name": "alice",
                        "display_name": "Alice",
                        "user_id_hex": "01",
                        "cred_id_hex": "aabbccddeeff00112233445566778899",
                        "cred_protect": 2,
                        "has_large_blob_key": True,
                        "third_party_payment": False,
                    }
                ],
            }
        ]
        self.list_calls: list[tuple] = []
        self.delete_calls: list[tuple] = []
        self.list_exc: Exception | None = None

    def list_creds(self, pin, rp=None):
        self.list_calls.append((pin, rp))
        if self.list_exc is not None:
            raise self.list_exc
        return self.creds

    def delete_cred(self, pin, rp_id, cred_id_hex):
        self.delete_calls.append((pin, rp_id, cred_id_hex))


class FakePhyBackend:
    def require_script(self, name: str) -> str:
        return f"/fake/bin/{name}"

    def find_script(self, name: str):
        return f"/fake/bin/{name}", None


class SafetyRegressionTests(unittest.TestCase):
    def assertSecretsAbsent(
        self, text: str, secrets, *, label: str = "UI 文本"
    ) -> None:
        for secret in secrets:
            self.assertNotIn(secret, text, f"{label} 泄漏敏感值 {secret!r}")

    def test_ctap_screen_sensitive_operations_do_not_leak_pin(self):
        backend = FakeCtapBackend()
        app = FakeApp(backend=backend)
        app.forms = [
            {"pin": TEST_PIN, "confirm": TEST_PIN},
            {"old_pin": TEST_PIN, "new_pin": ALT_PIN, "confirm_pin": ALT_PIN},
        ]
        screen = build_ctap_screen(app)
        self.assertEqual(screen.title, CTAP_LABEL)
        with mock.patch("builtins.open", side_effect=AssertionError("no file writes")):
            screen.setup_pin()
            screen.change_pin()
        self.assertIn(("set_pin", TEST_PIN), backend.calls)
        self.assertIn(("change_pin", TEST_PIN, ALT_PIN), backend.calls)
        self.assertSecretsAbsent(
            _ui_text(app, [screen]), [TEST_PIN, ALT_PIN], label="CTAP UI"
        )

        # 后端错误回显 PIN 时，通知中必须脱敏
        backend2 = FakeCtapBackend()
        backend2.set_pin_exc = BackendError(f"设置失败，PIN {TEST_PIN} 被拒绝")
        app2 = FakeApp(backend=backend2)
        app2.forms = [{"pin": TEST_PIN, "confirm": TEST_PIN}]
        screen2 = build_ctap_screen(app2)
        screen2.setup_pin()
        self.assertTrue(any("设置 PIN 失败" in t for _l, t in app2.notices))
        self.assertSecretsAbsent(
            _ui_text(app2, [screen2]), [TEST_PIN], label="CTAP 错误 UI"
        )

    def test_passkey_screen_sensitive_operations_do_not_leak_pin(self):
        backend = FakePasskeyBackend()
        app = FakeApp(backend=backend)
        app.forms = [{"pin": TEST_PIN}, {"pin": TEST_PIN}]
        app.confirms = [True]
        screen = build_passkey_screen(app)
        with mock.patch("builtins.open", side_effect=AssertionError("no file writes")):
            self.assertTrue(screen.reload())
            screen.delete_selected()
        self.assertEqual(backend.list_calls[0][0], TEST_PIN)
        self.assertEqual(backend.delete_calls[0][0], TEST_PIN)
        self.assertSecretsAbsent(
            _ui_text(app, [screen]), [TEST_PIN], label="Passkey UI"
        )

        # 错误消息包含 PIN 时也必须脱敏
        backend2 = FakePasskeyBackend()
        backend2.list_exc = RuntimeError(f"PIN {TEST_PIN} 校验失败")
        app2 = FakeApp(backend=backend2)
        app2.forms = [{"pin": TEST_PIN}]
        screen2 = build_passkey_screen(app2)
        self.assertFalse(screen2.reload())
        self.assertSecretsAbsent(
            _ui_text(app2, [screen2]), [TEST_PIN], label="Passkey 错误 UI"
        )

    def test_oath_screen_access_code_secret_and_code_not_leaked(self):
        backend = DummyScriptBackend()
        app = FakeApp(backend=backend)
        app.forms = [
            {"access_code": ACCESS_CODE},
            {
                "name": "GitHub:alice",
                "secret": OATH_SECRET,
                "uri": "",
                "issuer": "",
                "type": "totp",
                "algo": "SHA1",
                "digits": "6",
                "counter": "0",
                "touch": False,
                "hex_secret": False,
            },
        ]
        screen = build_oath_screen(app)
        with mock.patch("builtins.open", side_effect=AssertionError("no file writes")):
            app.external_results.extend([ok(INFO_TEXT), ok(ACCOUNT_JSON)])
            self.assertTrue(screen.set_access_code_form())
            app.external_results.extend(
                [ok("已添加\n"), ok(INFO_TEXT), ok(ACCOUNT_JSON)]
            )
            self.assertTrue(screen.add_account())
            app.external_results.append(
                ok(f"GitHub:alice: {OTP_CODE}  [TOTP]  (剩余 30s)\n")
            )
            self.assertTrue(screen.generate_code())

        # 敏感值必须经 stdin 传递，不出现在 argv
        for call in app.external_calls:
            joined = " ".join(call["argv"])
            self.assertNotIn(ACCESS_CODE, joined)
            self.assertNotIn(OATH_SECRET, joined)
            self.assertNotIn(OTP_CODE, joined)
            self.assertNotIn("--access-code", call["argv"])
            self.assertNotIn("--secret", call["argv"])
        add_call = next(
            c for c in app.external_calls if "add" in c["argv"]
        )
        self.assertEqual(add_call["stdin_data"], f"{ACCESS_CODE}\n{OATH_SECRET}\n")
        self.assertIn("--access-code-stdin", add_call["argv"])
        self.assertIn("--secret-stdin", add_call["argv"])

        # notify / 表单默认值 / 确认框 / 外部 argv 不含 access code、secret、OTP
        ui_without_screen_render = _ui_text(app, [])
        self.assertSecretsAbsent(
            ui_without_screen_render,
            [ACCESS_CODE, OATH_SECRET, OTP_CODE, TEST_PIN],
            label="OATH UI（通知/表单/确认/argv）",
        )
        # OATH 屏幕正文按设计显示当前验证码，但绝不显示 access code/secret
        active_render = _render_text(screen)
        self.assertIn(OTP_CODE, active_render)
        self.assertSecretsAbsent(
            active_render, [ACCESS_CODE, OATH_SECRET, TEST_PIN], label="OATH 渲染"
        )
        # 离开屏幕后会话内 access code/验证码清空
        screen.on_leave()
        cleared_render = _render_text(screen)
        self.assertSecretsAbsent(
            cleared_render,
            [ACCESS_CODE, OATH_SECRET, OTP_CODE, TEST_PIN],
            label="OATH 离开后渲染",
        )

    def test_phy_flash_offline_typical_actions_no_secret_leak_or_file_write(self):
        # ---- PHY：修改 EF_PHY（表单默认值不含任何隐藏敏感值） ----
        phy_app = FakeApp(backend=FakePhyBackend())
        phy_app.forms = [
            {
                "led-driver": "",
                "led-gpio": "",
                "led-order": "",
                "brightness": "7",
                "button-timeout": "",
                "dry-run": True,
                "no-reboot": True,
            }
        ]
        phy_app.confirms = [True]
        phy_app.external_results = [ok(PHY_SAMPLE_OUTPUT)]
        phy_screen = build_phy_screen(phy_app)
        with mock.patch("builtins.open", side_effect=AssertionError("no file writes")):
            phy_screen.set_phy()
        self.assertEqual(len(phy_app.external_calls), 1)
        self.assertTrue(phy_app.external_calls[0]["capture"])
        for field in phy_app.form_calls[0]["fields"]:
            self.assertNotIn(TEST_PIN, repr(field.get("default")))
            self.assertNotIn(OATH_SECRET, repr(field.get("default")))
        self.assertSecretsAbsent(
            _ui_text(phy_app, [phy_screen]),
            [TEST_PIN, ACCESS_CODE, OATH_SECRET, OTP_CODE],
            label="PHY UI",
        )
        # 脚本输出包含标记文本时，通知（日志）不包含 stdout 原文
        secret_output_app = FakeApp(backend=FakePhyBackend())
        secret_output_app.forms = [
            {
                "led-driver": "",
                "led-gpio": "16",
                "led-order": "",
                "brightness": "",
                "button-timeout": "",
                "dry-run": True,
                "no-reboot": False,
            }
        ]
        secret_output_app.confirms = [True]
        secret_output_app.external_results = [
            ok(f"raw-output {OATH_SECRET} {TEST_PIN}")
        ]
        secret_phy_screen = build_phy_screen(secret_output_app)
        secret_phy_screen.set_phy()
        notices_text = "\n".join(t for _l, t in secret_output_app.notices)
        self.assertNotIn(OATH_SECRET, notices_text)
        self.assertNotIn(TEST_PIN, notices_text)

        # ---- Flash：BOOTSEL 备份成功摘要不记录敏感输出 ----
        with tempfile.TemporaryDirectory() as tmp:
            flash_app = FakeApp(backend=FakePhyBackend())
            flash_app.forms = [
                {"output": str(Path(tmp) / "backup.uf2"), "stay_bootsel": False}
            ]
            flash_app.confirms = [True]
            flash_app.external_results = [
                ok(f"backup stdout {OATH_SECRET} {TEST_PIN}")
            ]
            flash_screen = build_flash_screen(flash_app, base_dir=tmp)
            with mock.patch(
                "builtins.open", side_effect=AssertionError("no file writes")
            ):
                self.assertTrue(flash_screen.start_backup_wizard())
        self.assertEqual(len(flash_app.external_calls), 1)
        self.assertTrue(flash_app.external_calls[0]["interactive"])
        self.assertFalse(flash_app.external_calls[0]["capture"])
        self.assertSecretsAbsent(
            _ui_text(flash_app, [flash_screen]),
            [TEST_PIN, ACCESS_CODE, OATH_SECRET, OTP_CODE],
            label="Flash UI",
        )

        # ---- Offline：提取凭据为交互式且不捕获/记录敏感输出 ----
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / "backup.bin"
            backup.write_bytes(b"\x00" * 16)
            output = Path(tmp) / "creds.json"
            offline_app = FakeApp(backend=DummyScriptBackend())
            offline_app.forms = [
                {"backup": str(backup), "output": str(output), "json": True}
            ]
            offline_app.confirms = [True]
            offline_app.external_results = [
                ok(f"extract stdout {OATH_SECRET} {TEST_PIN}")
            ]
            offline_screen = build_offline_screen(offline_app)
            with mock.patch(
                "builtins.open", side_effect=AssertionError("no file writes")
            ):
                offline_screen.action_extract_credentials()
        self.assertEqual(len(offline_app.external_calls), 1)
        call = offline_app.external_calls[0]
        self.assertTrue(call["interactive"])
        self.assertFalse(call["capture"])
        self.assertIn("-o", call["argv"])
        self.assertIn(str(output), call["argv"])
        for forbidden in (
            "--pin-env",
            "--source-pin-env",
            "--target-pin-env",
            "--oath-code-env",
        ):
            self.assertNotIn(forbidden, call["argv"])
        self.assertSecretsAbsent(
            _ui_text(offline_app, [offline_screen]),
            [TEST_PIN, ACCESS_CODE, OATH_SECRET, OTP_CODE],
            label="Offline UI",
        )

    def test_log_ring_bounded_no_file_writes_and_redaction(self):
        app = App(use_color=False)
        with mock.patch(
            "builtins.open", side_effect=AssertionError("no file writes")
        ):
            for idx in range(260):
                app.notify(f"动作 {idx} 完成")
            app.notify(
                f"PIN: {TEST_PIN} 与 access code: {ACCESS_CODE} 不应记录"
            )
        self.assertEqual(len(app.logs), 200)
        self.assertEqual(app.logs.maxlen, 200)
        self.assertEqual(app.logs[0].text, "动作 61 完成")
        last = app.logs[-1].text
        self.assertNotIn(TEST_PIN, last)
        self.assertNotIn(ACCESS_CODE, last)
        self.assertNotIn("\n", last)
        self.assertTrue(all(isinstance(e, LogEntry) for e in app.logs))


# ---------------------------------------------------------------------------
# 5) run_external 终端挂起/恢复钩子配对（fake curses 注入 sys.modules）
# ---------------------------------------------------------------------------
class _FailingRunnerBackend:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc
        self.calls: list[dict] = []

    def run_command(self, argv, *, stdin_data=None, capture=True):
        self.calls.append(
            {
                "argv": list(argv),
                "stdin_data": stdin_data,
                "capture": bool(capture),
            }
        )
        raise self.exc


class _TinyScreen(Screen):
    title = "终端钩子测试"

    def build_lines(self):
        return ["终端钩子测试屏幕"]

    def render(self, win):
        self.draw_frame(win, self.build_lines())


class TerminalHookTests(unittest.TestCase):
    def _assert_hooks_paired(self, fake: FakeCurses, win: FakeWindow, app: App):
        self.assertEqual(fake.count("def_prog_mode"), 1)
        self.assertEqual(fake.count("endwin"), 1)
        self.assertEqual(fake.count("reset_prog_mode"), 1)
        self.assertLess(fake.index("def_prog_mode"), fake.index("endwin"))
        self.assertLess(fake.index("endwin"), fake.index("reset_prog_mode"))
        self.assertFalse(app._suspended)
        self.assertGreaterEqual(win.refreshed, 1)

    def test_exception_restores_terminal_and_redraws(self):
        fake = FakeCurses()
        win = FakeWindow()
        backend = _FailingRunnerBackend(
            RuntimeError(f"boom PIN: {TEST_PIN} stdin-secret={OATH_SECRET}")
        )
        waited: list[bool] = []
        with mock.patch.dict(sys.modules, {"curses": fake}):
            app = App(
                backend,
                win,
                use_color=False,
                wait_enter=lambda: waited.append(True),
            )
            app.stack = [_TinyScreen(app)]
            result = app.run_external(
                ["picokey-flash-backup", "out.uf2"],
                stdin_data=f"IN-{OATH_SECRET}\n",
                interactive=True,
                capture=False,
            )
        self.assertEqual(result.returncode, -1)
        self.assertIsNotNone(result.error)
        self.assertNotIn(TEST_PIN, result.error or "")
        self.assertEqual(len(waited), 1)
        self._assert_hooks_paired(fake, win, app)
        log_text = "\n".join(entry.text for entry in app.logs)
        self.assertNotIn(OATH_SECRET, log_text)
        self.assertNotIn(TEST_PIN, log_text)
        self.assertIn("退出码 -1", log_text)

    def test_keyboard_interrupt_restores_terminal_then_reraises(self):
        fake = FakeCurses()
        win = FakeWindow()
        backend = _FailingRunnerBackend(KeyboardInterrupt())
        waited: list[bool] = []
        with mock.patch.dict(sys.modules, {"curses": fake}):
            app = App(
                backend,
                win,
                use_color=False,
                wait_enter=lambda: waited.append(True),
            )
            app.stack = [_TinyScreen(app)]
            with self.assertRaises(KeyboardInterrupt):
                app.run_external(
                    ["picokey-oath", "info"],
                    stdin_data=f"{ACCESS_CODE}\n",
                    interactive=True,
                    capture=False,
                )
        self.assertEqual(waited, [])
        self._assert_hooks_paired(fake, win, app)
        log_text = "\n".join(entry.text for entry in app.logs)
        self.assertNotIn(ACCESS_CODE, log_text)
        self.assertIn("已中断", log_text)


if __name__ == "__main__":
    unittest.main()
