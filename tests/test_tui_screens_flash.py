"""T6: 备份 / 恢复 / 刷固件屏幕离线单元测试。

所有用例只使用临时目录中的占位文件和 fake App/backend，不访问真实设备、
/media、真实备份或网络，也不调用真实备份/恢复/刷机脚本。
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from picokey_tools.tui_backend import CommandResult, FieldSpec
from picokey_tools.tui_screens_flash import (
    BACKUP_SCRIPT,
    BOOTSEL_STEPS,
    FIRMWARE_SCRIPT,
    MANUAL_CHOICE,
    MENU_LABEL,
    RESTORE_SCRIPT,
    Candidate,
    FlashScreen,
    build_screen,
    format_candidate_line,
    format_mtime,
    format_size,
    scan_backup_candidates,
    scan_firmware_candidates,
    scan_restore_candidates,
    validate_backup_output,
    validate_uf2_path,
)
from picokey_tools.tui_ui import Screen

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")

SECRET_PAYLOAD = "SECRET-BACKUP-PAYLOAD-DO-NOT-LOG-9f8e7d"
OUTPUT_SECRET = "SECRET-SCRIPT-OUTPUT-SHOULD-NOT-BE-LOGGED"


# ---------------------------------------------------------------------------
# fake App / backend / window
# ---------------------------------------------------------------------------
class FakeBackend:
    def __init__(self, scripts=None, errors=None):
        self.scripts = dict(scripts or {})
        self.errors = dict(errors or {})
        self.find_calls = []

    def find_script(self, name):
        self.find_calls.append(name)
        if name in self.errors:
            return None, self.errors[name]
        if name in self.scripts:
            return self.scripts[name], None
        return None, f"未找到脚本 {name}"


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
        self.pop_calls = 0
        self.quit_calls = 0
        # 模拟屏幕在主菜单之上（非根屏幕），q/Esc 应返回上级。
        self.stack = [object(), object()]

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

    def pop(self):
        self.pop_calls += 1

    def quit(self):
        self.quit_calls += 1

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
        return "\n".join(parts)


DEFAULT_SCRIPTS = {
    BACKUP_SCRIPT: "/fake/scripts/picokey-flash-backup",
    RESTORE_SCRIPT: "/fake/scripts/picokey-flash-restore",
    FIRMWARE_SCRIPT: "/fake/scripts/flash-firmware.sh",
}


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


# ---------------------------------------------------------------------------
# 基础 fixture
# ---------------------------------------------------------------------------
class FlashScreenTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.base = self.root / "work"
        self.out = self.base / "out"
        self.out.mkdir(parents=True)

        self.cwd_uf2 = self.base / "backup.uf2"
        self.cwd_uf2.write_bytes(SECRET_PAYLOAD.encode("utf-8"))
        self.cwd_bin = self.base / "backup.bin"
        self.cwd_bin.write_bytes(SECRET_PAYLOAD.encode("utf-8"))
        self.cwd_txt = self.base / "notes.txt"
        self.cwd_txt.write_text("not-a-candidate", encoding="utf-8")

        self.out_uf2 = self.out / "firmware.uf2"
        self.out_uf2.write_bytes(b"UF2-PLACEHOLDER" * 4)
        self.out_bin = self.out / "out.bin"
        self.out_bin.write_bytes(b"OUT-BIN")
        self.out_txt = self.out / "readme.txt"
        self.out_txt.write_text("ignore", encoding="utf-8")

        self.nested = self.out / "nested"
        self.nested.mkdir()
        self.nested_uf2 = self.nested / "nested.uf2"
        self.nested_uf2.write_bytes(b"NESTED")

        self.sibling_uf2 = self.root / "outside.uf2"
        self.sibling_uf2.write_bytes(b"OUTSIDE")

        # 固定 mtime 以便排序/格式化断言（不依赖当前时间）
        os.utime(self.cwd_uf2, (1000, 1000))
        os.utime(self.cwd_bin, (1500, 1500))
        os.utime(self.out_bin, (2000, 2000))
        os.utime(self.out_uf2, (3000, 3000))

    def tearDown(self):
        self._tmp.cleanup()

    def make_app(
        self,
        *,
        scripts=None,
        errors=None,
        prompts=None,
        confirms=None,
        runs=None,
        run_side_effect=None,
    ):
        backend = FakeBackend(
            DEFAULT_SCRIPTS if scripts is None else scripts,
            errors or {},
        )
        app = FakeApp(backend)
        app.prompt_results = list(prompts or [])
        app.confirm_results = list(confirms or [])
        app.run_results = list(runs or [])
        app.run_side_effect = run_side_effect
        return app

    def make_screen(self, app):
        screen = FlashScreen(app, base_dir=self.base)
        screen.on_enter()
        return screen


# ---------------------------------------------------------------------------
# 扫描 / 格式化 / 路径校验
# ---------------------------------------------------------------------------
class CandidateScanTests(FlashScreenTestBase):
    def test_restore_candidates_scan_cwd_and_out_only(self):
        items = scan_restore_candidates(self.base)
        paths = [item.path for item in items]
        self.assertIn(self.cwd_uf2, paths)
        self.assertIn(self.out_uf2, paths)
        # 过滤：.bin/.txt/嵌套目录/外部目录不在恢复候选中
        self.assertNotIn(self.cwd_bin, paths)
        self.assertNotIn(self.out_bin, paths)
        self.assertNotIn(self.nested_uf2, paths)
        self.assertNotIn(self.sibling_uf2, paths)
        # 不递归：nested 目录被忽略
        self.assertFalse(any("nested" in str(p) for p in paths))
        # 按 mtime 降序（out_uf2=3000 > cwd_uf2=1000）
        self.assertEqual(paths[0], self.out_uf2)
        by_path = {item.path: item for item in items}
        self.assertEqual(by_path[self.cwd_uf2].size, self.cwd_uf2.stat().st_size)
        self.assertAlmostEqual(by_path[self.cwd_uf2].mtime, 1000.0)
        self.assertEqual(by_path[self.cwd_uf2].location, "当前目录")
        self.assertEqual(by_path[self.out_uf2].location, "out/")

    def test_firmware_candidates_only_out_uf2(self):
        items = scan_firmware_candidates(self.base)
        paths = [item.path for item in items]
        self.assertEqual(paths, [self.out_uf2])
        self.assertNotIn(self.cwd_uf2, paths)
        self.assertNotIn(self.out_bin, paths)
        self.assertNotIn(self.nested_uf2, paths)

    def test_backup_candidates_include_uf2_and_bin(self):
        items = scan_backup_candidates(self.base)
        paths = [item.path for item in items]
        self.assertIn(self.cwd_uf2, paths)
        self.assertIn(self.out_uf2, paths)
        self.assertIn(self.cwd_bin, paths)
        self.assertIn(self.out_bin, paths)
        self.assertNotIn(self.cwd_txt, paths)
        self.assertNotIn(self.out_txt, paths)
        self.assertNotIn(self.nested_uf2, paths)
        self.assertNotIn(self.sibling_uf2, paths)
        # 排序：最新 mtime 优先
        self.assertEqual(paths[0], self.out_uf2)

    def test_scan_handles_missing_directories(self):
        empty = self.root / "no-such-dir"
        self.assertEqual(scan_restore_candidates(empty), [])
        self.assertEqual(scan_firmware_candidates(empty), [])
        self.assertEqual(scan_backup_candidates(empty), [])

    def test_format_helpers(self):
        self.assertEqual(format_size(0), "0 B")
        self.assertEqual(format_size(1023), "1023 B")
        self.assertEqual(format_size(2048), "2.0 KiB")
        self.assertEqual(format_size(3 * 1024 * 1024), "3.0 MiB")
        self.assertEqual(format_size("bad"), "?")
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(1000))
        self.assertEqual(format_mtime(1000), stamp)
        self.assertEqual(format_mtime("bad"), "?")
        candidate = Candidate(self.cwd_uf2, 123, 1000, "当前目录")
        line = format_candidate_line(candidate)
        self.assertIn(str(self.cwd_uf2), line)
        self.assertIn("123 B", line)
        self.assertIn(stamp, line)


class PathValidationTests(FlashScreenTestBase):
    def test_validate_uf2_path_accepts_valid_file(self):
        path, error = validate_uf2_path(str(self.cwd_uf2))
        self.assertEqual(path, self.cwd_uf2)
        self.assertEqual(error, "")
        # 相对路径按 base_dir 解析
        path2, error2 = validate_uf2_path("backup.uf2", base_dir=self.base)
        self.assertEqual(path2, self.cwd_uf2)
        self.assertEqual(error2, "")

    def test_validate_uf2_path_rejects_invalid(self):
        for raw in ("", "   ", None):
            path, error = validate_uf2_path(raw, base_dir=self.base)
            self.assertIsNone(path)
            self.assertIn(".uf2", error)
        path, error = validate_uf2_path("missing.uf2", base_dir=self.base)
        self.assertIsNone(path)
        self.assertIn("不存在", error)
        path, error = validate_uf2_path(str(self.cwd_bin), base_dir=self.base)
        self.assertIsNone(path)
        self.assertIn("只接受 .uf2", error)
        path, error = validate_uf2_path("notes.txt", base_dir=self.base)
        self.assertIsNone(path)
        self.assertIn("只接受 .uf2", error)
        dir_uf2 = self.base / "dir.uf2"
        dir_uf2.mkdir()
        path, error = validate_uf2_path(str(dir_uf2), base_dir=self.base)
        self.assertIsNone(path)
        self.assertIn("不是普通文件", error)

    def test_validate_backup_output(self):
        path, exists, error = validate_backup_output("", base_dir=self.base)
        self.assertIsNone(path)
        self.assertFalse(exists)
        self.assertEqual(error, "")
        path, exists, error = validate_backup_output(str(self.cwd_uf2), base_dir=self.base)
        self.assertEqual(path, self.cwd_uf2)
        self.assertTrue(exists)
        self.assertEqual(error, "")
        path, exists, error = validate_backup_output(str(self.base / "new.uf2"), base_dir=self.base)
        self.assertEqual(path, self.base / "new.uf2")
        self.assertFalse(exists)
        self.assertEqual(error, "")
        path, exists, error = validate_backup_output(str(self.out), base_dir=self.base)
        self.assertIsNone(path)
        self.assertIn("目录", error)
        path, exists, error = validate_backup_output(
            str(self.base / "missing-dir" / "new.uf2"), base_dir=self.base
        )
        self.assertIsNone(path)
        self.assertIn("输出目录不存在", error)


# ---------------------------------------------------------------------------
# 模块/屏幕协议
# ---------------------------------------------------------------------------
class ScreenProtocolTests(FlashScreenTestBase):
    def test_exports_build_screen_and_render_candidates(self):
        self.assertEqual(MENU_LABEL, "备份 / 恢复 / 刷固件")
        app = self.make_app()
        screen = build_screen(app, base_dir=self.base)
        self.assertIsInstance(screen, Screen)
        self.assertEqual(screen.title, MENU_LABEL)
        self.assertEqual(app.pop_calls, 0)
        screen.on_enter()
        self.assertTrue(app.statuses)
        lines = screen.build_lines()
        joined = "\n".join(lines)
        self.assertIn("BOOTSEL 备份", joined)
        self.assertIn("从备份恢复", joined)
        self.assertIn("刷固件", joined)
        # 候选列表显示路径 + 大小 + mtime（恢复与固件）
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(3000))
        self.assertIn(str(self.out_uf2), joined)
        self.assertIn(stamp, joined)
        self.assertIn(format_size(self.out_uf2.stat().st_size), joined)
        self.assertIn("固件候选", joined)
        self.assertNotIn(str(self.cwd_bin), joined.split("固件候选")[1].split("备份产物候选")[0])

        win = FakeWindow()
        screen.render(win)
        self.assertEqual(win.erased, 1)
        self.assertGreaterEqual(win.refreshed, 1)
        rendered = win.text()
        self.assertIn("BOOTSEL 备份", rendered)
        self.assertIn("firmware.uf2", rendered)

    def test_build_screen_defaults_to_cwd_and_small_window_render(self):
        app = self.make_app()
        screen = build_screen(app)
        self.assertIsInstance(screen, Screen)
        screen.on_enter()
        self.assertIsInstance(screen.build_lines(), list)
        small = FakeWindow(height=10, width=40)
        screen.render(small)  # 最小尺寸提示路径也不崩溃

    def test_render_with_long_candidates_scrolls_without_crash(self):
        for idx in range(8):
            path = self.base / f"extra-{idx}.uf2"
            path.write_bytes(b"x")
            os.utime(path, (4000 + idx, 4000 + idx))
        app = self.make_app()
        screen = self.make_screen(app)
        win = FakeWindow()
        for _ in range(len(screen.ITEMS) + 1):
            screen.render(win)
            screen.handle_key("down")
        self.assertIn("BOOTSEL 备份", "\n".join(screen.build_lines()))
        self.assertIn("extra-7.uf2", "\n".join(screen.build_lines()))
        self.assertIn("还有", "\n".join(screen.build_lines()))

    def test_top_level_import_does_not_import_curses_fido2_smartcard(self):
        code = (
            "import sys\n"
            "sys.modules['curses'] = None\n"
            "sys.modules['fido2'] = None\n"
            "sys.modules['smartcard'] = None\n"
            "from picokey_tools.tui_screens_flash import MENU_LABEL, build_screen\n"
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
        self.assertIn("备份 / 恢复 / 刷固件", proc.stdout)


# ---------------------------------------------------------------------------
# 备份向导
# ---------------------------------------------------------------------------
class BackupWizardTests(FlashScreenTestBase):
    def test_backup_success_manual_output_stay_bootsel(self):
        new_output = self.base / "new-backup.uf2"

        def create_output(_argv):
            new_output.write_bytes(SECRET_PAYLOAD.encode("utf-8"))

        app = self.make_app(
            prompts=[{"output": str(new_output), "stay_bootsel": True}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout=OUTPUT_SECRET, stderr=OUTPUT_SECRET)],
            run_side_effect=create_output,
        )
        screen = self.make_screen(app)
        ok = screen.start_backup_wizard()
        self.assertTrue(ok)

        self.assertEqual(len(app.form_calls), 1)
        fields = app.form_calls[0]["fields"]
        self.assertEqual([f.name for f in fields], ["output", "stay_bootsel"])
        self.assertEqual(fields[0].kind, "text")
        self.assertEqual(fields[1].kind, "bool")
        self.assertIs(fields[1].default, False)

        self.assertEqual(len(app.confirm_calls), 1)
        confirm = app.confirm_calls[0]
        self.assertEqual(confirm["require_text"], "BACKUP")
        self.assertIn("BOOTSEL", confirm["message"])
        self.assertIn("按住", confirm["message"])
        self.assertIn("RPI-RP2", confirm["message"])
        for step in BOOTSEL_STEPS:
            self.assertIn(step, confirm["message"])
        self.assertIn(str(new_output), confirm["message"])

        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(
            run["argv"],
            [DEFAULT_SCRIPTS[BACKUP_SCRIPT], "--stay-bootsel", str(new_output)],
        )
        self.assertNotIn("-y", run["argv"])
        self.assertNotIn("--yes", run["argv"])
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], False)
        self.assertIsNone(run["stdin_data"])
        self.assertIsNone(run["warning"])

        text = app.notification_text()
        self.assertIn("备份完成", text)
        self.assertIn(str(new_output), text)
        self.assertIn("退出码 0", text)
        self.assertIn("敏感", text)
        # 不捕获/不记录脚本输出与文件内容
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())
        self.assertNotIn(SECRET_PAYLOAD, app.all_ui_text())
        # 成功后刷新候选列表，新输出文件出现在候选中
        self.assertIn(new_output, [c.path for c in screen.restore_candidates])
        self.assertIn(new_output, [c.path for c in screen.backup_candidates])
        self.assertIn("备份完成", "".join(app.statuses))

    def test_backup_success_auto_named_output(self):
        app = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout=OUTPUT_SECRET)],
        )
        screen = self.make_screen(app)
        self.assertTrue(screen.start_backup_wizard())
        run = app.run_calls[0]
        self.assertEqual(run["argv"], [DEFAULT_SCRIPTS[BACKUP_SCRIPT]])
        self.assertNotIn("--stay-bootsel", run["argv"])
        self.assertIn("自动命名", app.confirm_calls[0]["message"])
        self.assertIn("自动命名", app.notification_text())
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], False)
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())

    def test_backup_form_cancel_does_not_call_external(self):
        app = self.make_app(prompts=[None], confirms=[True])
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消备份", app.notification_text())

    def test_backup_strong_confirm_cancel_does_not_call_external(self):
        app = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[False],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.confirm_calls[0]["require_text"], "BACKUP")
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消备份", app.notification_text())

    def test_backup_existing_output_requires_overwrite_confirm(self):
        original = self.cwd_uf2.read_bytes()
        # 覆盖确认被取消：不调用外部命令，文件内容保持不变
        app = self.make_app(
            prompts=[{"output": str(self.cwd_uf2), "stay_bootsel": False}],
            confirms=[False],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertIn("覆盖确认", app.confirm_calls[0]["title"])
        self.assertIn("已存在", app.confirm_calls[0]["message"])
        self.assertIsNone(app.confirm_calls[0]["require_text"])
        self.assertEqual(app.run_calls, [])
        self.assertEqual(self.cwd_uf2.read_bytes(), original)
        self.assertIn("未覆盖", app.notification_text())
        self.assertNotIn(SECRET_PAYLOAD, app.notification_text())

        # 覆盖确认通过但强确认取消：仍不调用
        app2 = self.make_app(
            prompts=[{"output": str(self.cwd_uf2), "stay_bootsel": False}],
            confirms=[True, False],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_backup_wizard())
        self.assertEqual(len(app2.confirm_calls), 2)
        self.assertEqual(app2.confirm_calls[1]["require_text"], "BACKUP")
        self.assertEqual(app2.run_calls, [])
        self.assertEqual(self.cwd_uf2.read_bytes(), original)

        # 两次确认都通过：正常调用
        app3 = self.make_app(
            prompts=[{"output": str(self.cwd_uf2), "stay_bootsel": False}],
            confirms=[True, True],
            runs=[CommandResult(returncode=0, stdout=OUTPUT_SECRET)],
        )
        screen3 = self.make_screen(app3)
        self.assertTrue(screen3.start_backup_wizard())
        self.assertEqual(len(app3.run_calls), 1)
        self.assertEqual(
            app3.run_calls[0]["argv"],
            [DEFAULT_SCRIPTS[BACKUP_SCRIPT], str(self.cwd_uf2)],
        )
        self.assertNotIn(OUTPUT_SECRET, app3.all_ui_text())
        self.assertNotIn(SECRET_PAYLOAD, app3.all_ui_text())

    def test_backup_invalid_output_path_displayed_in_chinese(self):
        app = self.make_app(
            prompts=[{"output": str(self.out), "stay_bootsel": False}],
            confirms=[True],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("目录", app.notification_text())

        app2 = self.make_app(
            prompts=[
                {
                    "output": str(self.base / "missing-dir" / "x.uf2"),
                    "stay_bootsel": False,
                }
            ],
            confirms=[True],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_backup_wizard())
        self.assertIn("输出目录不存在", app2.notification_text())
        self.assertEqual(app2.confirm_calls, [])
        self.assertEqual(app2.run_calls, [])

    def test_backup_missing_script_shows_chinese_and_does_not_run(self):
        app = self.make_app(
            errors={BACKUP_SCRIPT: "未找到脚本 picokey-flash-backup（测试缺失）"},
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        self.assertIn(BACKUP_SCRIPT, app.backend.find_calls)
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("无法执行备份", text)
        self.assertIn(BACKUP_SCRIPT, text)
        self.assertIn("未找到", text)

    def test_backup_failure_missing_picotool_and_generic_and_cancel(self):
        app = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1,
                    error="未找到 picotool，请先运行 ./scripts/install-picotool.sh",
                    stdout=OUTPUT_SECRET,
                )
            ],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        text = app.notification_text()
        self.assertIn("picotool", text)
        self.assertIn("install-picotool.sh", text)
        self.assertIn("备份失败", text)
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())

        # stderr 中带 picotool 也给出中文提示
        app2 = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=127,
                    stderr="bash: picotool: command not found",
                    stdout=OUTPUT_SECRET,
                )
            ],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_backup_wizard())
        self.assertIn("picotool", app2.notification_text())
        self.assertNotIn(OUTPUT_SECRET, app2.all_ui_text())

        # Ctrl-C / 脚本退出 130 显示取消
        app3 = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[True],
            runs=[CommandResult(returncode=130, stderr="KeyboardInterrupt")],
        )
        screen3 = self.make_screen(app3)
        self.assertFalse(screen3.start_backup_wizard())
        self.assertIn("取消", app3.notification_text())
        self.assertIn("130", app3.notification_text())

        # 普通失败：中文提示 + 退出码
        app4 = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[True],
            runs=[CommandResult(returncode=1, stdout=OUTPUT_SECRET)],
        )
        screen4 = self.make_screen(app4)
        self.assertFalse(screen4.start_backup_wizard())
        text4 = app4.notification_text()
        self.assertIn("备份失败", text4)
        self.assertIn("退出码 1", text4)
        self.assertIn("BOOTSEL", text4)
        self.assertNotIn(OUTPUT_SECRET, app4.all_ui_text())


# ---------------------------------------------------------------------------
# 恢复向导
# ---------------------------------------------------------------------------
class RestoreWizardTests(FlashScreenTestBase):
    def test_restore_candidate_selection_success_no_minus_y(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout=OUTPUT_SECRET, stderr="")],
        )
        screen = self.make_screen(app)
        self.assertTrue(screen.start_restore_wizard())

        fields = app.form_calls[0]["fields"]
        by_name = {f.name: f for f in fields}
        self.assertIn("candidate", by_name)
        self.assertIn("path", by_name)
        self.assertEqual(by_name["candidate"].kind, "choice")
        self.assertIn(str(self.cwd_uf2), by_name["candidate"].choices)
        self.assertIn(str(self.out_uf2), by_name["candidate"].choices)
        self.assertNotIn(str(self.cwd_bin), by_name["candidate"].choices)
        self.assertIn(MANUAL_CHOICE, by_name["candidate"].choices)
        self.assertEqual(by_name["path"].kind, "text")

        self.assertEqual(len(app.confirm_calls), 1)
        confirm = app.confirm_calls[0]
        self.assertEqual(confirm["require_text"], "RESTORE")
        message = confirm["message"]
        for keyword in ("整片", "覆盖", "固件", "PIN", "passkey", "OATH", "RESTORE", "BOOTSEL"):
            self.assertIn(keyword, message)
        self.assertNotIn("SECRET", message)

        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(run["argv"], [DEFAULT_SCRIPTS[RESTORE_SCRIPT], str(self.cwd_uf2)])
        self.assertNotIn("-y", run["argv"])
        self.assertNotIn("--yes", run["argv"])
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], False)
        self.assertIsNone(run["stdin_data"])

        text = app.notification_text()
        self.assertIn("恢复完成", text)
        self.assertIn("重启", text)
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())
        self.assertNotIn(SECRET_PAYLOAD, app.all_ui_text())

    def test_restore_manual_path_and_manual_choice(self):
        app = self.make_app(
            prompts=[{"candidate": MANUAL_CHOICE, "path": str(self.out_uf2)}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertTrue(screen.start_restore_wizard())
        self.assertEqual(
            app.run_calls[0]["argv"],
            [DEFAULT_SCRIPTS[RESTORE_SCRIPT], str(self.out_uf2)],
        )

        # 同时提供候选和手动路径时手动路径优先
        app2 = self.make_app(
            prompts=[{"candidate": str(self.out_uf2), "path": str(self.cwd_uf2)}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen2 = self.make_screen(app2)
        self.assertTrue(screen2.start_restore_wizard())
        self.assertEqual(
            app2.run_calls[0]["argv"],
            [DEFAULT_SCRIPTS[RESTORE_SCRIPT], str(self.cwd_uf2)],
        )

    def test_restore_form_cancel(self):
        app = self.make_app(prompts=[None], confirms=[True])
        screen = self.make_screen(app)
        self.assertFalse(screen.start_restore_wizard())
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消恢复", app.notification_text())

    def test_restore_strong_confirm_cancel_does_not_run(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[False],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_restore_wizard())
        self.assertEqual(len(app.confirm_calls), 1)
        self.assertEqual(app.confirm_calls[0]["require_text"], "RESTORE")
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消恢复", app.notification_text())

    def test_restore_path_validation_before_confirm(self):
        cases = [
            ({"candidate": MANUAL_CHOICE, "path": "  "}, "请输入"),
            ({"candidate": MANUAL_CHOICE, "path": "missing.uf2"}, "不存在"),
            ({"candidate": "", "path": str(self.cwd_bin)}, "只接受 .uf2"),
            ({"candidate": "", "path": str(self.base / "notes.txt")}, "只接受 .uf2"),
        ]
        dir_uf2 = self.base / "dir.uf2"
        dir_uf2.mkdir()
        cases.append(({"candidate": "", "path": str(dir_uf2)}, "不是普通文件"))
        for prompt_values, expected in cases:
            with self.subTest(prompt_values=prompt_values):
                app = self.make_app(
                    prompts=[prompt_values], confirms=[True], runs=[CommandResult(returncode=0)]
                )
                screen = self.make_screen(app)
                self.assertFalse(screen.start_restore_wizard())
                self.assertEqual(app.confirm_calls, [])
                self.assertEqual(app.run_calls, [])
                self.assertIn(expected, app.notification_text())

    def test_restore_missing_script_shows_chinese_and_does_not_run(self):
        app = self.make_app(
            errors={RESTORE_SCRIPT: "未找到脚本 picokey-flash-restore（测试缺失）"},
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_restore_wizard())
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("无法执行恢复", text)
        self.assertIn(RESTORE_SCRIPT, text)
        self.assertIn("未找到", text)

    def test_restore_failures_chinese_without_sensitive_output(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1,
                    stderr="未找到 picotool，请先运行 ./scripts/install-picotool.sh",
                    stdout=OUTPUT_SECRET,
                )
            ],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_restore_wizard())
        text = app.notification_text()
        self.assertIn("恢复失败", text)
        self.assertIn("picotool", text)
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())
        self.assertNotIn(SECRET_PAYLOAD, app.all_ui_text())

        # 脚本 RESTORE 未确认退出
        app2 = self.make_app(
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1, stderr="已取消。", stdout=OUTPUT_SECRET
                )
            ],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_restore_wizard())
        text2 = app2.notification_text()
        self.assertIn("取消", text2)
        self.assertNotIn(OUTPUT_SECRET, app2.all_ui_text())

        # 通用失败
        app3 = self.make_app(
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=2, stdout=OUTPUT_SECRET)],
        )
        screen3 = self.make_screen(app3)
        self.assertFalse(screen3.start_restore_wizard())
        self.assertIn("恢复失败", app3.notification_text())
        self.assertIn("退出码 2", app3.notification_text())
        self.assertNotIn(OUTPUT_SECRET, app3.all_ui_text())

    def test_restore_does_not_read_backup_contents(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.cwd_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("不应读取备份内容")), \
                mock.patch.object(Path, "read_text", side_effect=AssertionError("不应读取备份内容")), \
                mock.patch.object(Path, "open", side_effect=AssertionError("不应打开备份文件")):
            self.assertTrue(screen.start_restore_wizard())
        self.assertNotIn(SECRET_PAYLOAD, app.all_ui_text())


# ---------------------------------------------------------------------------
# 刷固件向导
# ---------------------------------------------------------------------------
class FirmwareWizardTests(FlashScreenTestBase):
    def test_firmware_candidates_only_out_and_success(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.out_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=0, stdout=OUTPUT_SECRET)],
        )
        screen = self.make_screen(app)
        self.assertTrue(screen.start_firmware_wizard())

        fields = app.form_calls[0]["fields"]
        by_name = {f.name: f for f in fields}
        self.assertIn("candidate", by_name)
        self.assertIn("path", by_name)
        choices = by_name["candidate"].choices
        self.assertIn(str(self.out_uf2), choices)
        self.assertIn(MANUAL_CHOICE, choices)
        self.assertNotIn(str(self.cwd_uf2), choices)
        self.assertNotIn(str(self.cwd_bin), choices)

        self.assertEqual(len(app.confirm_calls), 1)
        confirm = app.confirm_calls[0]
        message = confirm["message"]
        for keyword in ("替换", "固件", "数据", "备份", "BOOTSEL", "RPI-RP2"):
            self.assertIn(keyword, message)
        self.assertNotIn("SECRET", message)

        self.assertEqual(len(app.run_calls), 1)
        run = app.run_calls[0]
        self.assertEqual(run["argv"], [DEFAULT_SCRIPTS[FIRMWARE_SCRIPT], str(self.out_uf2)])
        self.assertNotIn("-y", run["argv"])
        self.assertIs(run["interactive"], True)
        self.assertIs(run["capture"], False)
        self.assertIsNone(run["stdin_data"])

        text = app.notification_text()
        self.assertIn("固件", text)
        self.assertIn("结束", text)
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())
        self.assertNotIn(SECRET_PAYLOAD, app.all_ui_text())

    def test_firmware_manual_path_when_no_candidates(self):
        empty = self.root / "empty"
        empty.mkdir()
        manual = empty / "manual.uf2"
        manual.write_bytes(b"MANUAL-FW")
        app = self.make_app(
            prompts=[{"path": str(manual)}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = FlashScreen(app, base_dir=empty)
        screen.on_enter()
        self.assertEqual(screen.firmware_candidates, [])
        self.assertTrue(screen.start_firmware_wizard())
        fields = app.form_calls[0]["fields"]
        self.assertEqual([f.name for f in fields], ["path"])
        self.assertEqual(
            app.run_calls[0]["argv"],
            [DEFAULT_SCRIPTS[FIRMWARE_SCRIPT], str(manual)],
        )

    def test_firmware_manual_path_overrides_candidate(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.out_uf2), "path": str(self.cwd_uf2)}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertTrue(screen.start_firmware_wizard())
        self.assertEqual(
            app.run_calls[0]["argv"],
            [DEFAULT_SCRIPTS[FIRMWARE_SCRIPT], str(self.cwd_uf2)],
        )

    def test_firmware_cancel_paths(self):
        # 表单取消
        app = self.make_app(prompts=[None], confirms=[True])
        screen = self.make_screen(app)
        self.assertFalse(screen.start_firmware_wizard())
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("已取消刷固件", app.notification_text())

        # 确认取消
        app2 = self.make_app(
            prompts=[{"candidate": str(self.out_uf2), "path": ""}],
            confirms=[False],
            runs=[CommandResult(returncode=0)],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_firmware_wizard())
        self.assertEqual(len(app2.confirm_calls), 1)
        self.assertEqual(app2.run_calls, [])
        self.assertIn("已取消刷固件", app2.notification_text())

    def test_firmware_invalid_paths_before_confirm(self):
        app = self.make_app(
            prompts=[{"candidate": MANUAL_CHOICE, "path": str(self.cwd_bin)}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_firmware_wizard())
        self.assertEqual(app.confirm_calls, [])
        self.assertEqual(app.run_calls, [])
        self.assertIn("只接受 .uf2", app.notification_text())

        app2 = self.make_app(
            prompts=[{"candidate": MANUAL_CHOICE, "path": "nope.uf2"}],
            confirms=[True],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_firmware_wizard())
        self.assertIn("不存在", app2.notification_text())
        self.assertEqual(app2.confirm_calls, [])
        self.assertEqual(app2.run_calls, [])

    def test_firmware_missing_script_shows_install_hint(self):
        app = self.make_app(
            errors={FIRMWARE_SCRIPT: "未找到脚本 flash-firmware.sh（测试缺失）"},
            prompts=[{"candidate": str(self.out_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=0)],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_firmware_wizard())
        self.assertEqual(app.run_calls, [])
        text = app.notification_text()
        self.assertIn("无法刷固件", text)
        self.assertIn(FIRMWARE_SCRIPT, text)
        self.assertIn("install.sh", text)

    def test_firmware_failure_chinese_without_output(self):
        app = self.make_app(
            prompts=[{"candidate": str(self.out_uf2), "path": ""}],
            confirms=[True],
            runs=[
                CommandResult(
                    returncode=1,
                    stderr="cp: cannot create regular file: Permission denied",
                    stdout=OUTPUT_SECRET,
                )
            ],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_firmware_wizard())
        text = app.notification_text()
        self.assertIn("刷固件失败", text)
        self.assertIn("退出码 1", text)
        self.assertIn("BOOTSEL", text)
        self.assertNotIn(OUTPUT_SECRET, app.all_ui_text())
        self.assertNotIn(SECRET_PAYLOAD, app.all_ui_text())

        app2 = self.make_app(
            prompts=[{"candidate": str(self.out_uf2), "path": ""}],
            confirms=[True],
            runs=[CommandResult(returncode=130, stderr="KeyboardInterrupt")],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_firmware_wizard())
        self.assertIn("取消", app2.notification_text())


# ---------------------------------------------------------------------------
# 按键与刷新
# ---------------------------------------------------------------------------
class ScreenKeyTests(FlashScreenTestBase):
    def test_enter_dispatches_all_three_wizards(self):
        app = self.make_app(prompts=[None, None, None])
        screen = self.make_screen(app)
        # 默认选中 BOOTSEL 备份
        screen.handle_key("enter")
        self.assertIn("备份", app.form_calls[-1]["title"])
        # 下一个：从备份恢复
        screen.handle_key("down")
        screen.handle_key("enter")
        self.assertIn("恢复", app.form_calls[-1]["title"])
        # 下一个：刷固件
        screen.handle_key("down")
        screen.handle_key("enter")
        self.assertIn("固件", app.form_calls[-1]["title"])
        self.assertEqual(len(app.form_calls), 3)
        self.assertEqual(app.run_calls, [])

    def test_arrow_wrap_and_refresh_key_rescans_candidates(self):
        app = self.make_app()
        screen = self.make_screen(app)
        self.assertEqual(len(screen.restore_candidates), 2)
        new_file = self.base / "new.uf2"
        new_file.write_bytes(b"NEW")
        os.utime(new_file, (5000, 5000))
        screen.handle_key("r")
        self.assertIn(new_file, [c.path for c in screen.restore_candidates])
        self.assertIn("已刷新候选文件", app.notification_text())
        self.assertIn("new.uf2", "\n".join(screen.build_lines()))

        # 上下键循环选择
        screen.selected = 0
        screen.handle_key("up")
        self.assertEqual(screen.selected, len(screen.ITEMS) - 1)
        screen.handle_key("down")
        self.assertEqual(screen.selected, 0)
        screen.handle_key("end")
        self.assertEqual(screen.selected, len(screen.ITEMS) - 1)
        screen.handle_key("home")
        self.assertEqual(screen.selected, 0)

    def test_q_esc_pop_and_ctrl_c_raises(self):
        app = self.make_app()
        screen = self.make_screen(app)
        screen.handle_key("q")
        self.assertEqual(app.pop_calls, 1)
        screen.handle_key("esc")
        self.assertEqual(app.pop_calls, 2)
        with self.assertRaises(KeyboardInterrupt):
            screen.handle_key("\x03")

    def test_confirm_or_form_exception_is_reported_chinese(self):
        app = self.make_app(
            prompts=[RuntimeError("boom")],
        )
        screen = self.make_screen(app)
        self.assertFalse(screen.start_backup_wizard())
        self.assertIn("打开表单失败", app.notification_text())
        self.assertEqual(app.run_calls, [])

        app2 = self.make_app(
            prompts=[{"output": "", "stay_bootsel": False}],
            confirms=[RuntimeError("boom")],
        )
        screen2 = self.make_screen(app2)
        self.assertFalse(screen2.start_backup_wizard())
        self.assertIn("确认对话框失败", app2.notification_text())
        self.assertEqual(app2.run_calls, [])


if __name__ == "__main__":
    unittest.main()
