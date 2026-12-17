"""T3: picokey-pin-audit 离线 CLI 测试（纯合成 fixture）。

仅使用标准库与 ``tests/synth.py`` 的固定非真实 UID、合成镜像构造器；
测试侧用 ``hashlib``/``hmac`` 独立计算 PIN verifier，不引用 import_kit，
不访问真实备份/设备/网络。C 工具在临时目录编译，找不到编译器或编译失败
时全部用例跳过。
"""
from __future__ import annotations

import atexit
import hashlib
import hmac
import os
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

try:  # unittest discover -s tests
    from synth import TEST_SERIAL_HASH, TEST_UID, make_flash_image
except ImportError:  # pragma: no cover
    from tests.synth import TEST_SERIAL_HASH, TEST_UID, make_flash_image

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "tools" / "picokey-pin-audit.c"
CFLAGS = ["-O3", "-std=c11", "-pthread", "-Wall", "-Wextra", "-Werror"]
COMMAND_TIMEOUT = 30
BENCH_TIMEOUT = 120
BENCH_PIN = "9999999"
PHY_MARKER_OFFSET = 0x100000
BENCH_TOTAL = 10 ** 7

# ---------------------------------------------------------------------------
# 模块级编译辅助：临时目录、atexit 清理、失败则全部 skip。
# ---------------------------------------------------------------------------

_WORKDIR: tempfile.TemporaryDirectory | None = None
BINARY: Path | None = None
BUILD_SKIP_REASON: str | None = None


def _find_compiler() -> str | None:
    path_env = os.environ.get("PATH", "")
    for name in ("cc", "gcc"):
        for directory in path_env.split(os.pathsep):
            if not directory:
                continue
            candidate = Path(directory) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def _init_binary() -> None:
    global _WORKDIR, BINARY, BUILD_SKIP_REASON
    compiler = _find_compiler()
    if compiler is None:
        BUILD_SKIP_REASON = "no C compiler (cc/gcc) found in PATH"
        return
    if not SOURCE.is_file():
        BUILD_SKIP_REASON = "tools/picokey-pin-audit.c not found"
        return

    _WORKDIR = tempfile.TemporaryDirectory(
        prefix="picokey-pin-audit-test-", ignore_cleanup_errors=True
    )
    atexit.register(_WORKDIR.cleanup)
    binary = Path(_WORKDIR.name) / "picokey-pin-audit"
    cmd = [compiler, *CFLAGS, str(SOURCE), "-o", str(binary)]
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        BUILD_SKIP_REASON = f"failed to run C compiler: {type(exc).__name__}"
        return
    if cp.returncode != 0:
        lines = (cp.stderr or cp.stdout or "").strip().splitlines()
        first = lines[0][:200] if lines else "no compiler output"
        BUILD_SKIP_REASON = f"C compilation failed (rc={cp.returncode}): {first}"
        return
    if not binary.is_file() or not os.access(binary, os.X_OK):
        BUILD_SKIP_REASON = "compiled test binary missing or not executable"
        return
    BINARY = binary


_init_binary()

# ---------------------------------------------------------------------------
# 独立参考实现（仅标准库 hashlib/hmac/struct/zlib）。
# ---------------------------------------------------------------------------


def _hkdf_sha256(
    ikm: bytes, salt: bytes, info: bytes, length: int = 32
) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(
            prk, block + info + bytes([counter]), hashlib.sha256
        ).digest()
        out += block
        counter += 1
    return out[:length]


def _pin_verifier(pin: str, serial_hash: bytes = TEST_SERIAL_HASH) -> bytes:
    pin16 = hashlib.sha256(pin.encode("ascii")).digest()[:16]
    kbase = _hkdf_sha256(serial_hash, b"NO-OTP", b"DEVICE/ROOT\x00", 32)
    kver = hmac.new(kbase, pin16, hashlib.sha256).digest()
    return _hkdf_sha256(kver, serial_hash, b"PIN/VERIFY", 32)


def _ef_pin_payload(
    pin: str, *, retries: int = 8, version: int = 1
) -> bytes:
    verifier = _pin_verifier(pin)
    return bytes([retries & 0x7F, len(pin), version]) + verifier


def _build_marker(
    *,
    magic: bytes = b"SYEKOCIP",
    uid: bytes = TEST_UID,
    version: int = 1,
    flags: int = 0,
    corrupt_crc: bool = False,
) -> bytes:
    if len(magic) != 8:
        raise ValueError("magic 必须为 8 字节")
    prefix = magic + struct.pack("<HH8s", version, flags, bytes(uid))
    crc = zlib.crc32(prefix) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xFFFFFFFF
    return prefix + struct.pack("<I", crc)


def _sensitive_hex_values(
    verifier: bytes | None = None, payload: bytes | None = None
) -> list[tuple[str, str]]:
    values = [
        ("UID", TEST_UID.hex()),
        ("serial_hash", TEST_SERIAL_HASH.hex()),
    ]
    if verifier is not None:
        values.append(("verifier", verifier.hex()))
    if payload is not None:
        values.append(("payload", payload.hex()))
    return values


def _parse_progress_line(line: str) -> dict | None:
    prefix = "progress: "
    if not line.startswith(prefix) or not line.endswith("s"):
        return None
    rest = line[len(prefix) :]
    try:
        counts, rest = rest.split(" (", 1)
        pct_text, rest = rest.split("%) rate: ", 1)
        rate_text, rest = rest.split(" pins/s elapsed: ", 1)
        elapsed_text, rest = rest.split("s eta: ", 1)
        eta_text = rest[:-1]
        done_text, total_text = counts.split("/", 1)
        return {
            "done": int(done_text),
            "total": int(total_text),
            "pct": float(pct_text),
            "rate": float(rate_text),
            "elapsed": float(elapsed_text),
            "eta": float(eta_text),
        }
    except (ValueError, IndexError):
        return None


def _parse_done_line(line: str) -> dict | None:
    if not line.startswith("done: ") or not line.endswith("s"):
        return None
    rest = line[len("done: ") :]
    try:
        if " candidates, found, " in rest:
            counts_text, elapsed_text = rest.split(
                " candidates, found, ", 1
            )
            return {
                "found": True,
                "candidates": int(counts_text),
                "elapsed": float(elapsed_text[:-1]),
            }
        if " candidates, not found, " in rest:
            counts_text, elapsed_text = rest.split(
                " candidates, not found, ", 1
            )
            done_text, total_text = counts_text.split("/", 1)
            return {
                "found": False,
                "done": int(done_text),
                "total": int(total_text),
                "elapsed": float(elapsed_text[:-1]),
            }
    except (ValueError, IndexError):
        return None
    return None


def _parse_audit_stderr(
    stderr: str,
) -> tuple[list[dict], dict | None, list[str]]:
    progress: list[dict] = []
    done: dict | None = None
    other: list[str] = []
    for raw in stderr.splitlines():
        line = raw.strip()
        if not line:
            continue
        parsed = _parse_progress_line(line)
        if parsed is not None:
            progress.append(parsed)
            continue
        parsed_done = _parse_done_line(line)
        if parsed_done is not None and done is None:
            done = parsed_done
            continue
        other.append(line)
    return progress, done, other


def _write_image(
    directory: str, image: bytes, name: str = "synthetic.bin"
) -> Path:
    path = Path(directory) / name
    path.write_bytes(image)
    return path


@unittest.skipUnless(
    BINARY is not None,
    BUILD_SKIP_REASON or "compiler unavailable",
)
class PinAuditTests(unittest.TestCase):
    maxDiff = None

    def _run(
        self,
        *args: object,
        cwd: str | None = None,
        timeout: int = COMMAND_TIMEOUT,
    ) -> subprocess.CompletedProcess:
        assert BINARY is not None
        command = [str(BINARY), *(str(arg) for arg in args)]
        return subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
        )

    def _assert_no_sensitive(
        self,
        text: str,
        *,
        verifier: bytes | None = None,
        payload: bytes | None = None,
    ) -> None:
        lowered = text.lower()
        for label, hex_value in _sensitive_hex_values(verifier, payload):
            self.assertNotIn(
                hex_value.lower(),
                lowered,
                f"output leaked {label} hex",
            )

    def _assert_error_image(
        self,
        image: bytes,
        *,
        verifier: bytes | None = None,
        payload: bytes | None = None,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pin-audit-err-") as tmp:
            path = _write_image(tmp, image)
            cp = self._run(path, "--quiet")
            self.assertEqual(cp.returncode, 1, (cp.returncode, cp.stderr))
            self.assertEqual(cp.stdout, "")
            self.assertNotEqual(cp.stderr.strip(), "")
            self._assert_no_sensitive(
                cp.stderr, verifier=verifier, payload=payload
            )

    # -- 1. 找到含前导零合成 PIN ------------------------------------------

    def test_found_leading_zero_pin_quiet_output(self) -> None:
        for pin in ("0123", "0007"):
            with self.subTest(pin=pin):
                payload = _ef_pin_payload(pin)
                image = make_flash_image(
                    [
                        (0x4242, b"decoy"),
                        (0x1080, payload),
                        (0x1081, b"other"),
                    ]
                )
                with tempfile.TemporaryDirectory(
                    prefix="pin-audit-found-"
                ) as tmp:
                    path = _write_image(tmp, image)
                    cp = self._run(path, "--quiet")
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertEqual(cp.stdout, f"FOUND PIN: {pin}\n")
                self.assertEqual(cp.stderr, "")
                verifier = payload[3:35]
                self._assert_no_sensitive(
                    cp.stdout, verifier=verifier, payload=payload
                )
                self._assert_no_sensitive(
                    cp.stderr, verifier=verifier, payload=payload
                )

    def test_found_non_quiet_stderr_summary(self) -> None:
        pin = "0123"
        payload = _ef_pin_payload(pin)
        image = make_flash_image([(0x1080, payload)])
        with tempfile.TemporaryDirectory(prefix="pin-audit-summary-") as tmp:
            path = _write_image(tmp, image)
            cp = self._run(path)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(cp.stdout, f"FOUND PIN: {pin}\n")
        progress, done, other = _parse_audit_stderr(cp.stderr)
        self.assertEqual(other, [])
        self.assertIsNotNone(done)
        self.assertTrue(done["found"])
        self.assertGreater(done["candidates"], 0)
        for line in progress:
            self.assertGreaterEqual(line["done"], 0)
        self._assert_no_sensitive(
            cp.stdout + cp.stderr,
            verifier=payload[3:35],
            payload=payload,
        )

    # -- 2. 耗尽 ------------------------------------------------------------

    def test_exhausted_range_exits_2_quiet(self) -> None:
        pin = "0007"
        payload = _ef_pin_payload(pin)
        image = make_flash_image(
            [(0x9999, b"decoy"), (0x1080, payload), (0x1081, b"other")]
        )
        with tempfile.TemporaryDirectory(prefix="pin-audit-miss-") as tmp:
            path = _write_image(tmp, image)
            cp = self._run(
                path, "--quiet", "--start", "8", "--end", "99"
            )
        self.assertEqual(cp.returncode, 2, cp.stderr)
        self.assertEqual(cp.stdout, "")
        self.assertEqual(cp.stderr, "")
        self._assert_no_sensitive(
            cp.stdout + cp.stderr,
            verifier=payload[3:35],
            payload=payload,
        )

    # -- 3. 区间与线程 -------------------------------------------------------

    def test_range_includes_pin_boundaries(self) -> None:
        pin = "0123"
        payload = _ef_pin_payload(pin)
        image = make_flash_image([(0x1080, payload)])
        with tempfile.TemporaryDirectory(prefix="pin-audit-range-") as tmp:
            path = _write_image(tmp, image)
            for start, end in (
                ("123", "123"),
                ("100", "123"),
                ("123", "200"),
            ):
                with self.subTest(start=start, end=end):
                    cp = self._run(
                        path,
                        "--quiet",
                        "--start",
                        start,
                        "--end",
                        end,
                    )
                    self.assertEqual(cp.returncode, 0, cp.stderr)
                    self.assertEqual(cp.stdout, f"FOUND PIN: {pin}\n")
                    self.assertEqual(cp.stderr, "")
            for start, end in (("0", "122"), ("124", "9999")):
                with self.subTest(start=start, end=end):
                    cp = self._run(
                        path,
                        "--quiet",
                        "--start",
                        start,
                        "--end",
                        end,
                    )
                    self.assertEqual(cp.returncode, 2, cp.stderr)
                    self.assertEqual(cp.stdout, "")
                    self.assertEqual(cp.stderr, "")

    def test_threads_one_and_four_consistent(self) -> None:
        pin = "0123"
        payload = _ef_pin_payload(pin)
        image = make_flash_image([(0x1080, payload)])
        with tempfile.TemporaryDirectory(prefix="pin-audit-thread-") as tmp:
            path = _write_image(tmp, image)
            for start, end in (("100", "150"), ("120", "130")):
                with self.subTest(start=start, end=end):
                    outputs = []
                    for threads in ("1", "4"):
                        cp = self._run(
                            path,
                            "--quiet",
                            "--threads",
                            threads,
                            "--start",
                            start,
                            "--end",
                            end,
                        )
                        self.assertEqual(cp.returncode, 0, cp.stderr)
                        self.assertEqual(cp.stdout, f"FOUND PIN: {pin}\n")
                        self.assertEqual(cp.stderr, "")
                        outputs.append(cp.stdout)
                    self.assertEqual(outputs[0], outputs[1])

    def test_invalid_ranges_exit_1(self) -> None:
        pin = "0123"
        payload = _ef_pin_payload(pin)
        image = make_flash_image([(0x1080, payload)])
        bad_args = [
            ["--start", "9", "--end", "3"],
            ["--start", "10000", "--end", "10000"],
            ["--end", "10000"],
            ["--start", "10000"],
            ["--start", "abc"],
            ["--end", "12x"],
            ["--start", ""],
            ["--start", "-1"],
            ["--end", "-5"],
            ["--start", "18446744073709551616"],
            ["--start"],
        ]
        with tempfile.TemporaryDirectory(prefix="pin-audit-badrange-") as tmp:
            path = _write_image(tmp, image)
            for extra in bad_args:
                with self.subTest(args=extra):
                    cp = self._run(path, *extra)
                    self.assertEqual(
                        cp.returncode, 1, (extra, cp.stderr)
                    )
                    self.assertEqual(cp.stdout, "")
                    self.assertNotEqual(cp.stderr.strip(), "")
                    self._assert_no_sensitive(
                        cp.stderr,
                        verifier=payload[3:35],
                        payload=payload,
                    )

    # -- 4. 错误镜像 ---------------------------------------------------------

    def test_bad_image_sizes_and_empty(self) -> None:
        payload = _ef_pin_payload("0123")
        valid = make_flash_image([(0x1080, payload)])
        verifier = payload[3:35]
        cases = {
            "empty": b"",
            "tiny": b"\x00" * 1024,
            "short": valid[:-1],
            "long": valid + b"\x00",
        }
        for label, image in cases.items():
            with self.subTest(case=label):
                self._assert_error_image(
                    image, verifier=verifier, payload=payload
                )

    def test_invalid_marker_magic_crc_and_version(self) -> None:
        payload = _ef_pin_payload("0123")
        verifier = payload[3:35]
        records = [(0x1080, payload)]
        bad_markers = {
            "bad_magic": _build_marker(magic=b"BADMAGIC"),
            "corrupt_crc": _build_marker(corrupt_crc=True),
            "bad_version": _build_marker(version=2),
        }
        for label, marker in bad_markers.items():
            with self.subTest(case=label):
                image = make_flash_image(records, phymarker=marker)
                self._assert_error_image(
                    image, verifier=verifier, payload=payload
                )
        # marker=False 时镜像内 phy marker 保持 0xff 填充。
        with self.subTest(case="missing_marker"):
            image = make_flash_image(records, marker=False)
            marker_slice = image[
                PHY_MARKER_OFFSET : PHY_MARKER_OFFSET + 24
            ]
            self.assertEqual(marker_slice, b"\xff" * 24)
            self._assert_error_image(
                image, verifier=verifier, payload=payload
            )

    def test_missing_ef_pin_exits_1(self) -> None:
        image = make_flash_image(
            [(0x9999, b"decoy"), (0x1081, b"other")]
        )
        self._assert_error_image(image)

    def test_legacy_34_byte_ef_pin_exits_1(self) -> None:
        verifier = _pin_verifier("0123")
        legacy_payload = bytes([8, 4, 1]) + verifier[:31]
        self.assertEqual(len(legacy_payload), 34)
        image = make_flash_image([(0x1080, legacy_payload)])
        self._assert_error_image(
            image, verifier=verifier, payload=legacy_payload
        )

    def test_ef_pin_format_version_not_one_exits_1(self) -> None:
        verifier = _pin_verifier("0123")
        for version in (0, 2):
            with self.subTest(version=version):
                payload = _ef_pin_payload("0123", version=version)
                self.assertEqual(len(payload), 35)
                image = make_flash_image([(0x1080, payload)])
                self._assert_error_image(
                    image, verifier=verifier, payload=payload
                )

    def test_ef_pin_pin_length_out_of_range_exits_1(self) -> None:
        verifier = _pin_verifier("0123")
        for pin_length in (0, 19):
            with self.subTest(pin_length=pin_length):
                payload = bytes([8, pin_length, 1]) + verifier
                self.assertEqual(len(payload), 35)
                image = make_flash_image([(0x1080, payload)])
                self._assert_error_image(
                    image, verifier=verifier, payload=payload
                )

    # -- 5. 只读 -------------------------------------------------------------

    def test_read_only_image_and_cwd_unchanged(self) -> None:
        pin = "0123"
        payload = _ef_pin_payload(pin)
        image = make_flash_image([(0x1080, payload)])
        with tempfile.TemporaryDirectory(prefix="pin-audit-ro-") as tmp:
            path = _write_image(tmp, image, name="backup.bin")
            before_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            before_stat = path.stat()
            cp = self._run("backup.bin", "--quiet", cwd=tmp)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(cp.stdout, f"FOUND PIN: {pin}\n")
            self.assertEqual(cp.stderr, "")
            after_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            after_stat = path.stat()
            self.assertEqual(before_hash, after_hash)
            self.assertEqual(
                before_stat.st_mtime_ns, after_stat.st_mtime_ns
            )
            entries = sorted(entry.name for entry in Path(tmp).iterdir())
            self.assertEqual(entries, ["backup.bin"])

    # -- 6. help / version ---------------------------------------------------

    def test_help(self) -> None:
        cp = self._run("--help")
        self.assertEqual(cp.returncode, 0)
        self.assertEqual(cp.stderr, "")
        self.assertIn("Usage:", cp.stdout)
        for option in (
            "--threads",
            "--start",
            "--end",
            "--quiet",
            "--help",
            "--version",
        ):
            self.assertIn(option, cp.stdout)

    def test_version(self) -> None:
        cp = self._run("--version")
        self.assertEqual(cp.returncode, 0)
        self.assertEqual(cp.stderr, "")
        lines = cp.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0], "picokey-pin-audit 0.1.0")
        self.assertIn(lines[1], ("sha256: sha-ni", "sha256: scalar"))

    # -- 7. 可选 7 位合成基准 ------------------------------------------------

    def test_synthetic_seven_digit_benchmark(self) -> None:
        if os.environ.get("PICOKEY_PIN_AUDIT_BENCH") != "1":
            self.skipTest(
                "set PICOKEY_PIN_AUDIT_BENCH=1 to run synthetic 7-digit benchmark"
            )
        payload = _ef_pin_payload(BENCH_PIN)
        image = make_flash_image(
            [(0x4242, b"decoy"), (0x1080, payload)]
        )
        results = []
        with tempfile.TemporaryDirectory(prefix="pin-audit-bench-") as tmp:
            path = _write_image(tmp, image)
            for label, extra in (
                ("default", ()),
                ("threads=1", ("--threads", "1")),
            ):
                with self.subTest(mode=label):
                    cp = self._run(
                        path, *extra, timeout=BENCH_TIMEOUT
                    )
                    self.assertEqual(cp.returncode, 0, cp.stderr)
                    self.assertEqual(
                        cp.stdout, f"FOUND PIN: {BENCH_PIN}\n"
                    )
                    self._assert_no_sensitive(
                        cp.stdout + cp.stderr,
                        verifier=payload[3:35],
                        payload=payload,
                    )
                    progress, done, other = _parse_audit_stderr(
                        cp.stderr
                    )
                    self.assertEqual(
                        other, [], f"unexpected stderr lines: {other!r}"
                    )
                    self.assertIsNotNone(done, cp.stderr)
                    self.assertTrue(done["found"])
                    self.assertGreater(done["candidates"], 0)
                    self.assertLessEqual(done["candidates"], BENCH_TOTAL)
                    self.assertGreater(done["elapsed"], 0.0)
                    for line in progress:
                        self.assertEqual(line["total"], BENCH_TOTAL)
                        self.assertGreaterEqual(line["done"], 0)
                        self.assertLessEqual(
                            line["done"], BENCH_TOTAL
                        )
                        self.assertGreaterEqual(line["rate"], 0.0)
                        self.assertGreaterEqual(
                            line["elapsed"], 0.0
                        )
                        self.assertGreaterEqual(line["eta"], 0.0)
                    if done["elapsed"] >= 0.6:
                        self.assertGreaterEqual(
                            len(progress),
                            1,
                            "expected at least one progress line",
                        )
                    elapsed = done["elapsed"]
                    rate = BENCH_TOTAL / elapsed
                    results.append(
                        (label, elapsed, rate, done["candidates"])
                    )
        for label, elapsed, rate, candidates in results:
            print(
                f"BENCH synthetic 7-digit PIN ({label}): "
                f"elapsed={elapsed:.2f}s rate={rate:.1f} pins/s "
                f"verified={candidates}"
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
