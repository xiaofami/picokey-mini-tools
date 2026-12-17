"""T4: BOOTSEL 手动等待逻辑的离线脚本测试。

仅使用标准库 unittest/tempfile/subprocess/pathlib，通过临时目录与前置 fake
命令（picotool/sleep/cp/mountpoint/sync/picokey-phy）覆盖：
- 设备未处于 BOOTSEL 时的提示、轮询、检测成功与后续操作顺序；
- 设备已在 BOOTSEL 时的快速路径；
- 恢复确认顺序与 --reboot 兼容提示；
- flash-firmware.sh 显式/自动挂载点等待与错误路径。

测试不访问真实 USB 设备、真实备份、root、真实 /media 或网络；所有子进程
均设置超时，临时目录在测试结束时清理。
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKUP_SCRIPT = ROOT / "scripts" / "picokey-flash-backup"
RESTORE_SCRIPT = ROOT / "scripts" / "picokey-flash-restore"
FLASH_FIRMWARE_SCRIPT = ROOT / "scripts" / "flash-firmware.sh"
BASH = shutil.which("bash")
TIMEOUT = 10
POLL_INTERVAL = "0.01"

UF2_PAYLOAD = bytes((i * 7) % 256 for i in range(256))


def make_uf2(addr=0x10000000, payload=UF2_PAYLOAD):
    """生成一个 512 字节的最小合法 UF2 块，可被备份脚本内的解析器读取。"""
    header = struct.pack(
        "<8I",
        0x0A324655,
        0x9E5D5157,
        0x00002000,
        addr,
        len(payload),
        0,
        1,
        0xE48BFF56,
    )
    block = header + payload + bytes(512 - 32 - len(payload))
    if len(block) != 512:
        raise ValueError("UF2 块长度必须为 512 字节")
    return block


PICOTOOL_TEMPLATE = r'''#!@PYTHON@
import json
import os
import struct
import sys
from pathlib import Path

EVENT_LOG = Path(@EVENT_LOG@)
STATE_DIR = Path(@STATE_DIR@)


def log(kind, **fields):
    record = {"tool": "picotool", "kind": kind}
    record.update(fields)
    with EVENT_LOG.open("a", encoding="utf-8") as fh:
        print(json.dumps(record, sort_keys=True), file=fh)


args = sys.argv[1:]
kind = args[0] if args else ""
try:
    fail_count = int(os.environ.get("FAKE_PICOTOOL_INFO_FAIL_COUNT", "0"))
except ValueError:
    fail_count = 0

if kind == "info":
    counter = STATE_DIR / "picotool_info_count"
    attempt = int(counter.read_text(encoding="utf-8")) if counter.exists() else 0
    attempt += 1
    counter.write_text(str(attempt), encoding="utf-8")
    ok = attempt > fail_count
    log("info", args=args, attempt=attempt, ok=ok)
    sys.exit(0 if ok else 1)
if kind == "save":
    out = args[-1]
    payload = bytes((i * 7) % 256 for i in range(256))
    header = struct.pack(
        "<8I",
        0x0A324655,
        0x9E5D5157,
        0x00002000,
        0x10000000,
        len(payload),
        0,
        1,
        0xE48BFF56,
    )
    Path(out).write_bytes(header + payload + bytes(512 - 32 - len(payload)))
    log("save", args=args)
    sys.exit(0)
if kind in ("load", "reboot"):
    log(kind, args=args)
    sys.exit(0)
log("other", args=args)
sys.exit(0)
'''

SLEEP_TEMPLATE = r'''#!@PYTHON@
import json
import os
import sys
from pathlib import Path

EVENT_LOG = Path(@EVENT_LOG@)
STATE_DIR = Path(@STATE_DIR@)


def log(kind, **fields):
    record = {"tool": "sleep", "kind": kind}
    record.update(fields)
    with EVENT_LOG.open("a", encoding="utf-8") as fh:
        print(json.dumps(record, sort_keys=True), file=fh)


args = sys.argv[1:]
counter = STATE_DIR / "sleep_count"
count = int(counter.read_text(encoding="utf-8")) if counter.exists() else 0
count += 1
counter.write_text(str(count), encoding="utf-8")
log("sleep", args=args, count=count)

mkdir_path = os.environ.get("FAKE_SLEEP_MKDIR", "")
if mkdir_path:
    try:
        after = int(os.environ.get("FAKE_SLEEP_MKDIR_AFTER", "1"))
    except ValueError:
        after = 1
    if count == after:
        target = Path(mkdir_path)
        target.mkdir(parents=True, exist_ok=True)
        log("mkdir", path=str(target), count=count)
sys.exit(0)
'''

CP_TEMPLATE = r'''#!@PYTHON@
import json
import subprocess
import sys
from pathlib import Path

EVENT_LOG = Path(@EVENT_LOG@)
REAL_CP = @REAL_CP@

record = {"tool": "cp", "kind": "cp", "args": sys.argv[1:]}
with EVENT_LOG.open("a", encoding="utf-8") as fh:
    print(json.dumps(record, sort_keys=True), file=fh)
result = subprocess.run([REAL_CP] + sys.argv[1:])
sys.exit(result.returncode)
'''

SIMPLE_FAKE_TEMPLATE = r'''#!@PYTHON@
import json
import sys
from pathlib import Path

EVENT_LOG = Path(@EVENT_LOG@)
TOOL = @TOOL@
EXIT_CODE = @EXIT_CODE@
MESSAGE = @MESSAGE@

record = {"tool": TOOL, "kind": TOOL, "args": sys.argv[1:]}
with EVENT_LOG.open("a", encoding="utf-8") as fh:
    print(json.dumps(record, sort_keys=True), file=fh)
if MESSAGE:
    sys.stderr.write(MESSAGE + chr(10))
sys.exit(EXIT_CODE)
'''


def _render(template, **values):
    text = template
    for key, value in values.items():
        text = text.replace("@%s@" % key, value)
    return text


@unittest.skipUnless(BASH, "需要 bash 才能测试 shell 脚本")
class BootselScriptsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="picokey-bootsel-")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.fakebin = self.tmpdir / "fakebin"
        self.fakebin.mkdir()
        self.state_dir = self.tmpdir / "state"
        self.state_dir.mkdir()
        self.cwd = self.tmpdir / "work"
        self.cwd.mkdir()
        self.event_log = self.tmpdir / "events.jsonl"
        self.system_path = os.environ.get("PATH", "")
        real_cp = shutil.which("cp", path=self.system_path)
        self.assertIsNotNone(real_cp, "测试需要系统 cp")
        self._install_fakes(real_cp)
        self.backup = self.tmpdir / "backup.uf2"
        self.backup.write_bytes(make_uf2())
        self.firmware = self.tmpdir / "firmware.uf2"
        self.firmware.write_bytes(make_uf2())

    def _write_fake(self, name, content):
        path = self.fakebin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _install_fakes(self, real_cp):
        common = {
            "PYTHON": sys.executable,
            "EVENT_LOG": repr(str(self.event_log)),
            "STATE_DIR": repr(str(self.state_dir)),
        }
        self._write_fake("picotool", _render(PICOTOOL_TEMPLATE, **common))
        self._write_fake("sleep", _render(SLEEP_TEMPLATE, **common))
        cp_values = dict(common)
        cp_values["REAL_CP"] = repr(real_cp)
        self._write_fake("cp", _render(CP_TEMPLATE, **cp_values))
        common_simple = {
            "PYTHON": sys.executable,
            "EVENT_LOG": repr(str(self.event_log)),
        }
        self._write_fake(
            "mountpoint",
            _render(
                SIMPLE_FAKE_TEMPLATE,
                TOOL=repr("mountpoint"),
                EXIT_CODE="1",
                MESSAGE=repr(""),
                **common_simple
            ),
        )
        self._write_fake(
            "sync",
            _render(
                SIMPLE_FAKE_TEMPLATE,
                TOOL=repr("sync"),
                EXIT_CODE="0",
                MESSAGE=repr(""),
                **common_simple
            ),
        )
        self._write_fake(
            "picokey-phy",
            _render(
                SIMPLE_FAKE_TEMPLATE,
                TOOL=repr("picokey-phy"),
                EXIT_CODE="1",
                MESSAGE=repr("picokey-phy 不应被调用"),
                **common_simple
            ),
        )

    def _run(self, argv, env=None, stdin=None):
        child_env = os.environ.copy()
        for key in (
            "PICOKEY_RPI_RP2_MOUNT",
            "PICOKEY_BOOTSEL_POLL_INTERVAL",
            "FAKE_PICOTOOL_INFO_FAIL_COUNT",
            "FAKE_SLEEP_MKDIR",
            "FAKE_SLEEP_MKDIR_AFTER",
        ):
            child_env.pop(key, None)
        child_env["PATH"] = str(self.fakebin) + os.pathsep + self.system_path
        child_env["PICOKEY_BOOTSEL_POLL_INTERVAL"] = POLL_INTERVAL
        if env:
            child_env.update(env)
        kwargs = {
            "cwd": str(self.cwd),
            "env": child_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": TIMEOUT,
        }
        if stdin is None:
            kwargs["stdin"] = subprocess.DEVNULL
        else:
            kwargs["input"] = stdin
        return subprocess.run(argv, **kwargs)

    def _events(self, tool=None, kind=None):
        if not self.event_log.exists():
            return []
        records = []
        for line in self.event_log.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            if tool is not None and record.get("tool") != tool:
                continue
            if kind is not None and record.get("kind") != kind:
                continue
            records.append(record)
        return records

    def _event_index(self, events, **fields):
        for index, event in enumerate(events):
            if all(event.get(key) == value for key, value in fields.items()):
                return index
        self.fail("未找到事件 %r；实际事件: %r" % (fields, events))

    def _assert_wait_hint(self, stderr):
        self.assertIn("未检测到处于 BOOTSEL 模式的 RP 设备。", stderr)
        self.assertIn("请手动进入 BOOTSEL 模式：", stderr)
        self.assertIn("拔下设备", stderr)
        self.assertIn("按住 BOOTSEL/BOOT", stderr)
        self.assertIn("插上 USB", stderr)
        self.assertIn("RPI-RP2", stderr)
        self.assertIn("等待进入 BOOTSEL 模式", stderr)
        self.assertIn("按 Ctrl-C 取消", stderr)
        self.assertIn("已检测到 BOOTSEL 设备，继续执行...", stderr)

    def _assert_no_wait_prompt(self, stderr):
        self.assertNotIn("未检测到处于 BOOTSEL 模式的 RP 设备。", stderr)
        self.assertNotIn("请手动进入 BOOTSEL 模式：", stderr)
        self.assertNotIn("等待进入 BOOTSEL 模式", stderr)
        self.assertNotIn("按 Ctrl-C 取消", stderr)

    def test_backup_waits_for_manual_bootsel_with_reboot_compat(self):
        result = self._run(
            [BASH, str(BACKUP_SCRIPT), "--reboot", "out.uf2"],
            env={"FAKE_PICOTOOL_INFO_FAIL_COUNT": "3"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_wait_hint(result.stderr)
        self.assertIn("提示: --reboot 仅为兼容保留", result.stderr)

        events = self._events()
        info_events = [e for e in events if e.get("tool") == "picotool" and e.get("kind") == "info"]
        self.assertGreaterEqual(len(info_events), 2)
        self.assertGreaterEqual(sum(1 for e in info_events if not e.get("ok")), 2)
        self.assertTrue(info_events[-1]["ok"])

        sleep_events = [
            e for e in events if e.get("tool") == "sleep" and e.get("kind") == "sleep"
        ]
        self.assertGreaterEqual(len(sleep_events), 2)
        self.assertEqual(
            [e["args"] for e in sleep_events],
            [[POLL_INTERVAL]] * len(sleep_events),
        )

        info_ok_idx = self._event_index(events, tool="picotool", kind="info", ok=True)
        save_idx = self._event_index(events, tool="picotool", kind="save")
        self.assertLess(info_ok_idx, save_idx)
        self.assertEqual(events[save_idx]["args"], ["save", "-a", "-v", "out.uf2"])
        reboot_idx = self._event_index(events, tool="picotool", kind="reboot")
        self.assertLess(save_idx, reboot_idx)
        self.assertEqual(self._events("picokey-phy"), [])

        for suffix in (".uf2", ".bin", ".sha256"):
            path = self.cwd / ("out" + suffix)
            self.assertTrue(path.is_file(), "缺少输出文件 %s" % path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.cwd / "out.bin").read_bytes(), UF2_PAYLOAD)
        self.assertIn("base=0x10000000", result.stdout)

    def test_backup_already_in_bootsel_does_not_wait(self):
        result = self._run(
            [BASH, str(BACKUP_SCRIPT), "--stay-bootsel", "already.uf2"]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_no_wait_prompt(result.stderr)

        events = self._events()
        info_events = [e for e in events if e.get("tool") == "picotool" and e.get("kind") == "info"]
        self.assertEqual(len(info_events), 1)
        self.assertTrue(info_events[0]["ok"])
        self.assertEqual(self._events("sleep"), [])
        info_idx = self._event_index(events, tool="picotool", kind="info", ok=True)
        save_idx = self._event_index(events, tool="picotool", kind="save")
        self.assertLess(info_idx, save_idx)
        self.assertEqual(self._events("picotool", "reboot"), [])
        self.assertEqual(self._events("picokey-phy"), [])
        self.assertTrue((self.cwd / "already.uf2").is_file())

    def test_restore_waits_then_loads_with_yes(self):
        result = self._run(
            [BASH, str(RESTORE_SCRIPT), "-y", str(self.backup)],
            env={"FAKE_PICOTOOL_INFO_FAIL_COUNT": "3"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_wait_hint(result.stderr)

        events = self._events()
        info_events = [e for e in events if e.get("tool") == "picotool" and e.get("kind") == "info"]
        self.assertGreaterEqual(sum(1 for e in info_events if not e.get("ok")), 2)
        self.assertTrue(info_events[-1]["ok"])
        sleep_events = [
            e for e in events if e.get("tool") == "sleep" and e.get("kind") == "sleep"
        ]
        self.assertGreaterEqual(len(sleep_events), 2)
        info_ok_idx = self._event_index(events, tool="picotool", kind="info", ok=True)
        load_idx = self._event_index(events, tool="picotool", kind="load")
        self.assertLess(info_ok_idx, load_idx)
        self.assertEqual(
            events[load_idx]["args"],
            ["load", "-v", "-x", str(self.backup)],
        )
        self.assertEqual(self._events("picokey-phy"), [])

    def test_restore_wrong_confirmation_exits_before_waiting(self):
        result = self._run(
            [BASH, str(RESTORE_SCRIPT), str(self.backup)],
            env={"FAKE_PICOTOOL_INFO_FAIL_COUNT": "2"},
            stdin="WRONG\n",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("已取消。", result.stderr)
        self._assert_no_wait_prompt(result.stderr)
        self.assertEqual(self._events(), [])

    def test_restore_confirmation_then_waits_and_loads(self):
        result = self._run(
            [BASH, str(RESTORE_SCRIPT), str(self.backup)],
            env={"FAKE_PICOTOOL_INFO_FAIL_COUNT": "3"},
            stdin="RESTORE\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_wait_hint(result.stderr)

        events = self._events()
        info_events = [e for e in events if e.get("tool") == "picotool" and e.get("kind") == "info"]
        self.assertGreaterEqual(sum(1 for e in info_events if not e.get("ok")), 2)
        sleep_events = [
            e for e in events if e.get("tool") == "sleep" and e.get("kind") == "sleep"
        ]
        self.assertGreaterEqual(len(sleep_events), 2)
        info_ok_idx = self._event_index(events, tool="picotool", kind="info", ok=True)
        load_idx = self._event_index(events, tool="picotool", kind="load")
        self.assertLess(info_ok_idx, load_idx)
        self.assertEqual(
            events[load_idx]["args"],
            ["load", "-v", "-x", str(self.backup)],
        )
        self.assertEqual(self._events("picokey-phy"), [])

    def test_restore_already_in_bootsel_loads_without_waiting(self):
        result = self._run([BASH, str(RESTORE_SCRIPT), "-y", str(self.backup)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_no_wait_prompt(result.stderr)

        events = self._events()
        info_events = [e for e in events if e.get("tool") == "picotool" and e.get("kind") == "info"]
        self.assertEqual(len(info_events), 1)
        self.assertTrue(info_events[0]["ok"])
        self.assertEqual(self._events("sleep"), [])
        info_idx = self._event_index(events, tool="picotool", kind="info", ok=True)
        load_idx = self._event_index(events, tool="picotool", kind="load")
        self.assertLess(info_idx, load_idx)
        self.assertEqual(
            events[load_idx]["args"],
            ["load", "-v", "-x", str(self.backup)],
        )
        self.assertEqual(self._events("picokey-phy"), [])

    def test_flash_explicit_mount_absent_waits_until_created(self):
        mnt = self.tmpdir / "explicit-mnt"
        self.assertFalse(mnt.exists())
        result = self._run(
            [BASH, str(FLASH_FIRMWARE_SCRIPT), str(self.firmware), str(mnt)],
            env={
                "FAKE_SLEEP_MKDIR": str(mnt),
                "FAKE_SLEEP_MKDIR_AFTER": "2",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_wait_hint(result.stderr)

        events = self._events()
        sleep_indices = [
            i
            for i, e in enumerate(events)
            if e.get("tool") == "sleep" and e.get("kind") == "sleep"
        ]
        cp_indices = [i for i, e in enumerate(events) if e.get("tool") == "cp"]
        self.assertEqual(len(sleep_indices), 2)
        self.assertEqual(len(cp_indices), 1)
        self.assertLess(sleep_indices[-1], cp_indices[0])
        cp_event = events[cp_indices[0]]
        self.assertEqual(cp_event["args"][0], str(self.firmware))
        self.assertEqual(os.path.normpath(cp_event["args"][1]), str(mnt))
        copied = mnt / self.firmware.name
        self.assertTrue(copied.is_file())
        self.assertEqual(copied.read_bytes(), self.firmware.read_bytes())
        self.assertTrue(self._events("sync"))
        self.assertTrue(self._events("mountpoint"))
        self.assertEqual(self._events("picokey-phy"), [])
        self.assertIn("设备已卸载并重启。", result.stdout)

    def test_flash_explicit_mount_existing_writes_without_waiting(self):
        mnt = self.tmpdir / "existing-mnt"
        mnt.mkdir()
        result = self._run(
            [BASH, str(FLASH_FIRMWARE_SCRIPT), str(self.firmware), str(mnt)]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_no_wait_prompt(result.stderr)

        events = self._events()
        self.assertEqual([e for e in events if e.get("tool") == "sleep"], [])
        cp_events = self._events("cp")
        self.assertEqual(len(cp_events), 1)
        self.assertEqual(os.path.normpath(cp_events[0]["args"][1]), str(mnt))
        self.assertTrue((mnt / self.firmware.name).is_file())
        self.assertTrue(self._events("mountpoint"))
        self.assertIn("设备已卸载并重启。", result.stdout)

    def test_flash_auto_probe_env_mount_absent_waits_until_created(self):
        mnt = self.tmpdir / "auto-mnt"
        self.assertFalse(mnt.exists())
        result = self._run(
            [BASH, str(FLASH_FIRMWARE_SCRIPT), str(self.firmware)],
            env={
                "PICOKEY_RPI_RP2_MOUNT": str(mnt),
                "FAKE_SLEEP_MKDIR": str(mnt),
                "FAKE_SLEEP_MKDIR_AFTER": "2",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self._assert_wait_hint(result.stderr)

        events = self._events()
        sleep_indices = [
            i
            for i, e in enumerate(events)
            if e.get("tool") == "sleep" and e.get("kind") == "sleep"
        ]
        cp_indices = [i for i, e in enumerate(events) if e.get("tool") == "cp"]
        self.assertEqual(len(sleep_indices), 2)
        self.assertEqual(len(cp_indices), 1)
        self.assertLess(sleep_indices[-1], cp_indices[0])
        self.assertEqual(
            os.path.normpath(events[cp_indices[0]]["args"][1]), str(mnt)
        )
        copied = mnt / self.firmware.name
        self.assertTrue(copied.is_file())
        self.assertEqual(copied.read_bytes(), self.firmware.read_bytes())
        self.assertEqual(self._events("picokey-phy"), [])

    def test_help_texts_document_reboot_compat_and_manual_bootsel(self):
        backup_help = self._run([BASH, str(BACKUP_SCRIPT), "--help"])
        self.assertEqual(backup_help.returncode, 0, backup_help.stderr)
        for text in ("--reboot", "兼容", "手动", "BOOTSEL"):
            self.assertIn(text, backup_help.stdout)

        restore_help = self._run([BASH, str(RESTORE_SCRIPT), "--help"])
        self.assertEqual(restore_help.returncode, 0, restore_help.stderr)
        for text in ("--reboot", "兼容", "手动", "BOOTSEL"):
            self.assertIn(text, restore_help.stdout)

        self.assertEqual(self._events(), [])

    def test_flash_firmware_input_errors_do_not_wait(self):
        no_arg = self._run([BASH, str(FLASH_FIRMWARE_SCRIPT)])
        self.assertEqual(no_arg.returncode, 1)
        self.assertIn("用法", no_arg.stderr)
        self._assert_no_wait_prompt(no_arg.stderr)
        self.assertEqual(self._events(), [])

        missing = self._run(
            [BASH, str(FLASH_FIRMWARE_SCRIPT), str(self.tmpdir / "missing.uf2")]
        )
        self.assertEqual(missing.returncode, 1)
        self.assertIn("找不到固件文件", missing.stderr)
        self._assert_no_wait_prompt(missing.stderr)
        self.assertEqual(self._events(), [])


if __name__ == "__main__":
    unittest.main()
