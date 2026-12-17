"""picokey-tui 纯逻辑后端（无 curses、无顶层 fido2/smartcard 导入）。

本模块提供：
- 数据结构与 ``BackendError`` / ``CommandResult``；
- 命令构建与输出解析纯函数（OATH/PHY/BOOTSEL/离线工具/PIN 审计）；
- 脚本定位、PC/SC 探测、PIN 审计探测；
- CTAP 操作适配（fido2 仅在方法内延迟导入，测试可注入 fake）。

安全约定：
- PIN、OATH access code、secret、otpauth URI、新 access code 只通过内存参数
  或子进程 stdin 传递，绝不拼入 argv 或环境变量；
- 错误消息使用中文并经 ``redact_text`` 脱敏，不包含 PIN/secret 原文；
- 所有子进程均使用 argv 列表、``shell=False``。
"""
from __future__ import annotations

import dataclasses
import hashlib
import importlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "ALG_NAMES",
    "Backend",
    "BackendError",
    "CommandResult",
    "DeviceInfo",
    "DeviceStatus",
    "FieldSpec",
    "PcscStatus",
    "PinAuditStatus",
    "ScriptAvailability",
    "ScriptStatus",
    "backup_argv",
    "command_summary",
    "extract_argv",
    "find_script",
    "firmware_argv",
    "import_argv",
    "oath_add_argv",
    "oath_add_stdin",
    "oath_clear_code_argv",
    "oath_clear_code_stdin",
    "oath_code_argv",
    "oath_code_stdin",
    "oath_delete_argv",
    "oath_delete_stdin",
    "oath_info_argv",
    "oath_info_stdin",
    "oath_list_argv",
    "oath_list_stdin",
    "oath_rename_argv",
    "oath_rename_stdin",
    "oath_reset_argv",
    "oath_reset_stdin",
    "oath_set_code_argv",
    "oath_set_code_stdin",
    "parse_oath_code_lines",
    "parse_oath_info",
    "parse_oath_list_json",
    "parse_phy_read",
    "parse_pin_audit_version",
    "phy_bootsel_argv",
    "phy_preset_argv",
    "phy_preset_zero_argv",
    "phy_read_argv",
    "phy_set_argv",
    "pin_audit_argv",
    "redact_text",
    "restore_argv",
]

ALG_NAMES = {
    -7: "ES256 (P-256)",
    -8: "EdDSA (Ed25519)",
    -35: "ES384 (P-384)",
    -36: "ES512 (P-521)",
    -37: "PS256",
    -257: "RS256",
}

_OATH_SCRIPTS = {
    "picokey-oath",
    "picokey-phy",
    "picokey-flash-backup",
    "picokey-flash-restore",
    "flash-firmware.sh",
}

_PHY_DRIVERS = ("pico", "pimoroni", "ws2812", "none")
_PHY_ORDERS = ("RGB", "RBG", "GRB", "GBR", "BRG", "BGR")

_DEFAULT_TIMEOUT = 30.0
_MAX_OUTPUT_CHARS = 8000
_PCSC_PROBE_TIMEOUT = 3.0
_PIN_AUDIT_VERSION_TIMEOUT = 5.0

_PCSC_PROBE_CODE = """\
import sys
try:
    from smartcard.System import readers
except Exception:
    print("PSCARD_MISSING", file=sys.stderr)
    sys.exit(3)
try:
    rs = readers()
except Exception as exc:
    print("PCSC_ERROR:" + str(exc), file=sys.stderr)
    sys.exit(4)
for r in rs:
    print("READER:" + str(r))
print("COUNT:" + str(len(rs)))
"""


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------
class BackendError(Exception):
    """后端统一错误（消息为中文、已脱敏）。"""

    def __init__(self, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code

    def __str__(self) -> str:  # pragma: no cover - 简单转发
        return self.message


@dataclass
class CommandResult:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.error


@dataclass
class DeviceStatus:
    ok: bool = False
    error: str = ""
    product: str = ""
    path: str = ""
    vid_pid: str = ""
    firmware: str = ""
    aaguid: str = ""
    versions: Tuple[str, ...] = ()
    extensions: Tuple[str, ...] = ()
    options: Dict[str, Any] = field(default_factory=dict)
    pin_set: bool = False
    pin_retries: Optional[int] = None
    power_cycle_state: Optional[int] = None
    min_pin_length: Optional[int] = None
    max_pin_length: Optional[int] = None
    device_count: int = 0
    algorithms: Tuple[Any, ...] = ()


@dataclass
class DeviceInfo:
    product: str = ""
    path: str = ""
    vid_pid: str = ""
    firmware: str = ""
    aaguid: str = ""
    versions: Tuple[str, ...] = ()
    extensions: Tuple[str, ...] = ()
    options: Dict[str, Any] = field(default_factory=dict)
    pin_set: bool = False
    pin_retries: Optional[int] = None
    power_cycle_state: Optional[int] = None
    min_pin_length: Optional[int] = None
    max_pin_length: Optional[int] = None
    device_count: int = 0
    algorithms: Tuple[Any, ...] = ()
    max_msg_size: Optional[int] = None
    max_creds_in_list: Optional[int] = None
    max_cred_id_length: Optional[int] = None
    max_large_blob: Optional[int] = None
    force_pin_change: bool = False
    pin_complexity_policy: Optional[bool] = None
    pin_complexity_policy_url: Optional[str] = None
    authenticator_config_commands: Tuple[Any, ...] = ()


@dataclass
class PcscStatus:
    ok: bool = False
    readers: Tuple[str, ...] = ()
    error: str = ""
    has_pyscard: bool = False


@dataclass
class ScriptStatus:
    available: bool = False
    path: Optional[str] = None
    error: Optional[str] = None


ScriptAvailability = ScriptStatus


@dataclass
class PinAuditStatus:
    ok: bool = False
    version: str = ""
    backend: str = "unknown"
    error: str = ""


@dataclass
class FieldSpec:
    name: str
    label: str
    kind: str = "text"
    default: Any = None
    choices: Optional[Sequence[str]] = None
    help: str = ""
    show_default: bool = False


# ---------------------------------------------------------------------------
# 脱敏 / 输出清理 / 摘要
# ---------------------------------------------------------------------------
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_REDACT_PATTERNS = (
    # PICOKEY_OATH_CODE=xxx / PICOKEY_OATH_CODE: xxx
    (re.compile(r"(?i)(PICOKEY_OATH_CODE(?![\w-])\s*[=:]\s*)(\S+)"), r"\1***"),
    # --access-code xxx / --new-code xxx / --pin-env xxx ...
    # 标志名后用 (?![\w-]) 加边界，避免把 --access-code-stdin 误替换成
    # --access-code***；只匹配后面真正跟值的旧式不安全参数。
    (
        re.compile(
            r"(?i)(--(?:access-code|new-code|pin-env|source-pin-env|"
            r"target-pin-env|oath-code-env)(?![\w-])\s*=?\s*)(\S+)"
        ),
        r"\1***",
    ),
    # otpauth URI secret 参数
    (re.compile(r"(?i)([?&]secret=)([^&\s]+)"), r"\1***"),
    # PIN: xxxx / access code: xxxx / secret=xxxx
    (
        re.compile(
            r"(?i)((?:found\s+pin|access[\s_-]?code|new[\s_-]?code|"
            r"pin|password|secret)\s*[:=]\s*)([^\s&]+)"
        ),
        r"\1***",
    ),
)


def redact_text(text: Any, secrets: Iterable[Any] = ()) -> str:
    """替换显式 secrets 与常见敏感模式，用于错误/摘要输出。"""
    if text is None:
        return ""
    out = text if isinstance(text, str) else str(text)
    explicit = []
    for secret in secrets or ():
        if secret is None:
            continue
        value = secret if isinstance(secret, str) else str(secret)
        if value:
            explicit.append(value)
    # 长 secret 优先替换，避免短 secret 先破坏长 secret。
    for value in sorted(set(explicit), key=len, reverse=True):
        out = out.replace(value, "***")
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def clean_text(text: Any, *, max_length: int = _MAX_OUTPUT_CHARS) -> str:
    """清理终端控制字符/ANSI 序列并截断过长输出。"""
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        out = bytes(text).decode("utf-8", "replace")
    else:
        out = str(text)
    out = out.replace("\r\n", "\n").replace("\r", "\n")
    out = _ANSI_RE.sub("", out)
    out = _CTRL_RE.sub("", out)
    if max_length and len(out) > max_length:
        out = out[:max_length] + "\n…（已截断）"
    return out


def command_summary(argv: Sequence[Any], secrets: Iterable[Any] = ()) -> str:
    """生成可写入内存日志的命令摘要（自动脱敏）。"""
    parts = []
    for item in argv or ():
        if isinstance(item, (bytes, bytearray)):
            parts.append(bytes(item).decode("utf-8", "replace"))
        else:
            parts.append(str(item))
    joined = " ".join(shlex.quote(p) for p in parts)
    return redact_text(clean_text(joined, max_length=500), secrets)


# ---------------------------------------------------------------------------
# 命令构建纯函数
# ---------------------------------------------------------------------------
def _script_prefix(
    script: str, reader: Optional[str], access_code: Any, *, use_access_code: bool
) -> List[str]:
    """构建 OATH 脚本全局参数前缀。

    access_code 为 None 表示调用方未提供 access code（不启用
    ``--access-code-stdin``，对应 stdin 也不输出第一行）；显式传入字符串
    （包括空字符串 ``""``）时才启用 ``--access-code-stdin`` 并在 stdin 第一行
    写入该值。这样未设置 access code 的调用不会让脚本消费额外 stdin 行。
    """
    argv = [str(script)]
    if reader:
        argv.extend(["--reader", str(reader)])
    if use_access_code and access_code is not None:
        argv.append("--access-code-stdin")
    return argv


def _oath_stdin(access_code: Any = None, *extra: Optional[str]) -> Optional[str]:
    # 固定行序：access code（仅当显式提供、非 None）在最前，随后是
    # secret/URI/new-code 等附加行。
    lines: List[str] = []
    if access_code is not None:
        lines.append(str(access_code))
    for item in extra:
        if item is not None:
            lines.append(str(item))
    if not lines:
        return None
    return "\n".join(lines) + "\n"


def oath_info_argv(
    script: str = "picokey-oath",
    *,
    reader: Optional[str] = None,
    access_code: Any = None,
) -> List[str]:
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.append("info")
    return argv


def oath_info_stdin(access_code: Any = None) -> Optional[str]:
    return _oath_stdin(access_code)


def oath_list_argv(
    script: str = "picokey-oath",
    *,
    reader: Optional[str] = None,
    access_code: Any = None,
    json_output: bool = True,
) -> List[str]:
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.append("list")
    if json_output:
        argv.append("--json")
    return argv


def oath_list_stdin(access_code: Any = None) -> Optional[str]:
    return _oath_stdin(access_code)


def oath_code_argv(
    script: str = "picokey-oath",
    *,
    name: Optional[str] = None,
    reader: Optional[str] = None,
    access_code: Any = None,
    period: Optional[float] = None,
    at: Optional[float] = None,
) -> List[str]:
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.append("code")
    if name:
        argv.append(str(name))
    if period is not None:
        argv.extend(["--period", str(period)])
    if at is not None:
        argv.extend(["--at", str(at)])
    return argv


def oath_code_stdin(access_code: Any = None) -> Optional[str]:
    return _oath_stdin(access_code)


def oath_add_argv(
    script: str = "picokey-oath",
    *,
    name: Optional[str] = None,
    reader: Optional[str] = None,
    access_code: Any = None,
    issuer: Optional[str] = None,
    otp_type: Optional[str] = None,
    algo: Optional[str] = None,
    digits: Optional[int] = None,
    counter: Optional[int] = None,
    touch: bool = False,
    hex_secret: bool = False,
    use_uri: bool = False,
) -> List[str]:
    """构建 ``oath add`` argv；secret/URI 仅通过 stdin 传递。"""
    if not use_uri and not name:
        raise ValueError("添加 OATH 账户需要 name（或使用 URI 模式）")
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.append("add")
    if use_uri:
        argv.append("--uri-stdin")
    else:
        argv.append(str(name))
        argv.append("--secret-stdin")
    if issuer:
        argv.extend(["--issuer", str(issuer)])
    if otp_type:
        if otp_type not in ("totp", "hotp"):
            raise ValueError("type 只能是 totp 或 hotp")
        argv.extend(["--type", otp_type])
    if algo:
        if algo not in ("SHA1", "SHA256", "SHA512"):
            raise ValueError("algo 只能是 SHA1、SHA256 或 SHA512")
        argv.extend(["--algo", algo])
    if digits is not None:
        if digits not in (6, 8):
            raise ValueError("digits 只支持 6 或 8")
        argv.extend(["--digits", str(digits)])
    if counter is not None:
        try:
            counter_int = int(counter)
        except (TypeError, ValueError) as exc:
            raise ValueError("counter 必须是整数") from exc
        if counter_int < 0:
            raise ValueError("counter 必须是非负整数")
        argv.extend(["--counter", str(counter_int)])
    if touch:
        argv.append("--touch")
    if hex_secret:
        argv.append("--hex")
    return argv


def oath_add_stdin(
    access_code: Any = None,
    *,
    secret: Optional[str] = None,
    uri: Optional[str] = None,
) -> Optional[str]:
    """构建 ``oath add`` 的 stdin 数据（access code 行在前，secret/URI 在后）。

    secret 与 uri 必须且只能提供一个；两者都为 None 时抛 ``BackendError``，
    避免 argv 已带 ``--secret-stdin``/``--uri-stdin`` 却没有 stdin 数据，
    导致脚本等待读取终端造成阻塞。空字符串会作为空行传给脚本，由脚本做
    参数/secret 校验。
    """
    if secret is not None and uri is not None:
        raise ValueError("secret 与 otpauth URI 不能同时提供")
    if secret is None and uri is None:
        raise BackendError("添加 OATH 账户必须提供 secret 或 otpauth URI（stdin 数据不能为空）。")
    return _oath_stdin(access_code, secret, uri)


def oath_delete_argv(
    script: str = "picokey-oath",
    name: str = "",
    *,
    reader: Optional[str] = None,
    access_code: Any = None,
    yes: bool = False,
) -> List[str]:
    if not name:
        raise ValueError("删除 OATH 账户需要名称")
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.extend(["delete", str(name)])
    if yes:
        argv.append("-y")
    return argv


def oath_delete_stdin(access_code: Any = None) -> Optional[str]:
    return _oath_stdin(access_code)


def oath_rename_argv(
    script: str = "picokey-oath",
    old: str = "",
    new: str = "",
    *,
    reader: Optional[str] = None,
    access_code: Any = None,
) -> List[str]:
    if not old or not new:
        raise ValueError("重命名 OATH 账户需要原名称和新名称")
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.extend(["rename", str(old), str(new)])
    return argv


def oath_rename_stdin(access_code: Any = None) -> Optional[str]:
    return _oath_stdin(access_code)


def oath_reset_argv(
    script: str = "picokey-oath",
    *,
    reader: Optional[str] = None,
    yes: bool = False,
) -> List[str]:
    # reset 在脚本中不校验 access code，不需要 --access-code-stdin。
    argv = [str(script)]
    if reader:
        argv.extend(["--reader", str(reader)])
    argv.append("reset")
    if yes:
        argv.append("-y")
    return argv


def oath_reset_stdin() -> Optional[str]:
    return None


def oath_set_code_argv(
    script: str = "picokey-oath",
    *,
    reader: Optional[str] = None,
    algo: Optional[str] = None,
) -> List[str]:
    """构建 ``set-code`` argv：旧的 access code 与新的 code 都走 stdin。"""
    argv = [str(script)]
    if reader:
        argv.extend(["--reader", str(reader)])
    argv.extend(["--access-code-stdin", "set-code", "--new-code-stdin"])
    if algo:
        if algo not in ("SHA1", "SHA256", "SHA512"):
            raise ValueError("algo 只能是 SHA1、SHA256 或 SHA512")
        argv.extend(["--algo", algo])
    return argv


def oath_set_code_stdin(access_code: Any = None, new_code: Optional[str] = None) -> str:
    if new_code is None or str(new_code) == "":
        raise ValueError("新 access code 不能为空")
    old_line = "" if access_code is None else str(access_code)
    return old_line + "\n" + str(new_code) + "\n"


def oath_clear_code_argv(
    script: str = "picokey-oath",
    *,
    reader: Optional[str] = None,
    access_code: Any = None,
) -> List[str]:
    argv = _script_prefix(script, reader, access_code, use_access_code=True)
    argv.append("clear-code")
    return argv


def oath_clear_code_stdin(access_code: Any = None) -> Optional[str]:
    if access_code is None:
        return None
    return str(access_code) + "\n"


# ------------------------------- PHY ---------------------------------------
def _phy_prefix(script: str, reader: Optional[str]) -> List[str]:
    argv = [str(script)]
    if reader:
        argv.extend(["--reader", str(reader)])
    return argv


def phy_read_argv(
    script: str = "picokey-phy", *, reader: Optional[str] = None
) -> List[str]:
    return _phy_prefix(script, reader) + ["read"]


def phy_set_argv(
    script: str = "picokey-phy",
    *,
    reader: Optional[str] = None,
    led_driver: Optional[str] = None,
    led_gpio: Optional[int] = None,
    led_order: Optional[str] = None,
    brightness: Optional[int] = None,
    button_timeout: Optional[int] = None,
    no_reboot: bool = False,
    dry_run: bool = False,
) -> List[str]:
    argv = _phy_prefix(script, reader) + ["set"]
    if led_driver is not None:
        if led_driver not in _PHY_DRIVERS:
            raise ValueError("led-driver 只能是 " + "/".join(_PHY_DRIVERS))
        argv.extend(["--led-driver", str(led_driver)])
    if led_gpio is not None:
        if isinstance(led_gpio, bool) or not isinstance(led_gpio, int):
            raise ValueError("led-gpio 必须是整数")
        if not (0 <= led_gpio <= 29):
            raise ValueError("led-gpio 必须在 0-29 之间")
        argv.extend(["--led-gpio", str(led_gpio)])
    if led_order is not None:
        if led_order not in _PHY_ORDERS:
            raise ValueError("led-order 只能是 " + "/".join(_PHY_ORDERS))
        argv.extend(["--led-order", str(led_order)])
    if brightness is not None:
        if isinstance(brightness, bool) or not isinstance(brightness, int):
            raise ValueError("brightness 必须是整数")
        if not (0 <= brightness <= 15):
            raise ValueError("brightness 必须在 0-15 之间")
        argv.extend(["--brightness", str(brightness)])
    if button_timeout is not None:
        if isinstance(button_timeout, bool) or not isinstance(button_timeout, int):
            raise ValueError("button-timeout 必须是整数")
        if not (0 <= button_timeout <= 255):
            raise ValueError("button-timeout 必须在 0-255 之间")
        argv.extend(["--button-timeout", str(button_timeout)])
    if no_reboot:
        argv.append("--no-reboot")
    if dry_run:
        argv.append("--dry-run")
    return argv


def phy_preset_argv(
    script: str = "picokey-phy",
    preset: str = "zero",
    *,
    reader: Optional[str] = None,
    no_reboot: bool = False,
    dry_run: bool = False,
) -> List[str]:
    if preset != "zero":
        raise ValueError("当前只支持 preset zero")
    argv = _phy_prefix(script, reader) + ["preset", "zero"]
    if no_reboot:
        argv.append("--no-reboot")
    if dry_run:
        argv.append("--dry-run")
    return argv


def phy_preset_zero_argv(
    script: str = "picokey-phy",
    *,
    reader: Optional[str] = None,
    no_reboot: bool = False,
    dry_run: bool = False,
) -> List[str]:
    return phy_preset_argv(
        script, "zero", reader=reader, no_reboot=no_reboot, dry_run=dry_run
    )


def phy_bootsel_argv(
    script: str = "picokey-phy", *, reader: Optional[str] = None
) -> List[str]:
    return _phy_prefix(script, reader) + ["bootsel"]


# ----------------------------- BOOTSEL / 刷机 -------------------------------
def backup_argv(
    script: str = "picokey-flash-backup",
    output: Optional[str] = None,
    *,
    stay_bootsel: bool = False,
) -> List[str]:
    argv = [str(script)]
    if stay_bootsel:
        argv.append("--stay-bootsel")
    if output is not None:
        if not str(output):
            raise ValueError("输出路径不能为空")
        argv.append(str(output))
    return argv


def restore_argv(script: str = "picokey-flash-restore", backup: str = "") -> List[str]:
    if not backup:
        raise ValueError("恢复需要备份文件路径")
    # 绝不传 -y/--yes，保留脚本自身的 RESTORE 文字确认。
    return [str(script), str(backup)]


def firmware_argv(
    script: str = "flash-firmware.sh",
    firmware: str = "",
    mount: Optional[str] = None,
) -> List[str]:
    if not firmware:
        raise ValueError("刷固件需要 UF2 文件路径")
    argv = [str(script), str(firmware)]
    if mount:
        argv.append(str(mount))
    return argv


# ------------------------------- 离线工具 -----------------------------------
def _python_prefix(python: Optional[str], module: str) -> List[str]:
    exe = python or sys.executable
    return [str(exe), "-m", module]


def extract_argv(
    backup: str = "",
    *,
    structure_only: bool = False,
    output: Optional[str] = None,
    json_output: bool = False,
    python: Optional[str] = None,
    module: str = "picokey_tools.flash_extract",
) -> List[str]:
    if not backup:
        raise ValueError("flash-extract 需要备份文件路径")
    argv = _python_prefix(python, module)
    argv.append(str(backup))
    if json_output:
        argv.append("--json")
    if output is not None:
        if not str(output):
            raise ValueError("输出路径不能为空")
        argv.extend(["-o", str(output)])
    if structure_only:
        argv.append("--structure-only")
    return argv


def import_argv(
    *,
    from_backup: Optional[str] = None,
    from_json: Optional[str] = None,
    target_backup: str = "",
    output: str = "",
    uf2: Optional[str] = None,
    only: str = "all",
    dry_run: bool = False,
    python: Optional[str] = None,
    module: str = "picokey_tools.credential_import",
) -> List[str]:
    if bool(from_backup) == bool(from_json):
        raise ValueError("必须且只能提供 --from-backup 或 --from-json 之一")
    if not target_backup:
        raise ValueError("credential-import 需要 target backup 路径")
    if not output:
        raise ValueError("credential-import 需要输出 patched.bin 路径")
    if only not in ("all", "resident", "oath"):
        raise ValueError("only 只能是 all、resident 或 oath")
    argv = _python_prefix(python, module)
    if from_backup:
        argv.extend(["--from-backup", str(from_backup)])
    else:
        argv.extend(["--from-json", str(from_json)])
    argv.extend(["--target-backup", str(target_backup)])
    argv.extend(["-o", str(output)])
    if uf2:
        argv.extend(["--uf2", str(uf2)])
    argv.extend(["--only", str(only)])
    if dry_run:
        argv.append("--dry-run")
    return argv


def pin_audit_argv(
    binary: str = "picokey-pin-audit",
    backup: str = "",
    *,
    threads: Optional[int] = None,
    start: Optional[int] = None,
    end: Optional[int] = None,
    quiet: bool = False,
) -> List[str]:
    if not binary:
        raise ValueError("缺少 picokey-pin-audit 可执行文件路径")
    if not backup:
        raise ValueError("PIN 审计需要备份文件路径")
    argv = [str(binary)]
    if threads is not None:
        if isinstance(threads, bool) or not isinstance(threads, int):
            raise ValueError("threads 必须是整数")
        if not (1 <= threads <= 256):
            raise ValueError("threads 必须在 1-256 之间")
        argv.extend(["--threads", str(threads)])
    if start is not None:
        if isinstance(start, bool) or not isinstance(start, int) or start < 0:
            raise ValueError("start 必须是非负整数")
    if end is not None:
        if isinstance(end, bool) or not isinstance(end, int) or end < 0:
            raise ValueError("end 必须是非负整数")
    if start is not None and end is not None and start > end:
        raise ValueError("start 不能大于 end")
    if start is not None:
        argv.extend(["--start", str(start)])
    if end is not None:
        argv.extend(["--end", str(end)])
    if quiet:
        argv.append("--quiet")
    argv.append(str(backup))
    return argv


# ---------------------------------------------------------------------------
# 输出解析纯函数
# ---------------------------------------------------------------------------
def parse_oath_info(text: str) -> Dict[str, Any]:
    """解析 ``picokey-oath info`` 输出；缺失字段保留 None/空值，不抛异常。"""
    result: Dict[str, Any] = {
        "version": None,
        "card_name": "",
        "device_name": "",
        "access_code_protected": None,
        "has_access_code": None,
        "account_count": None,
        "raw": text if isinstance(text, str) else str(text or ""),
    }
    if not isinstance(text, str):
        return result
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^OATH\s*应用版本\s*[:：]\s*(.+)$", line)
        if m:
            result["version"] = m.group(1).strip()
            continue
        m = re.match(r"^设备名\s*[:：]\s*(.*)$", line)
        if m:
            result["card_name"] = m.group(1).strip()
            result["device_name"] = result["card_name"]
            continue
        m = re.match(r"^Access\s+code\s*保护\s*[:：]\s*(.*)$", line, re.I)
        if m:
            value = m.group(1).strip().lower()
            protected = value in ("是", "yes", "true", "1") or "是" in value
            result["access_code_protected"] = protected
            result["has_access_code"] = protected
            continue
        m = re.match(r"^OATH\s*账户数量\s*[:：]\s*(.*)$", line)
        if m:
            try:
                result["account_count"] = int(m.group(1).strip())
            except ValueError:
                result["account_count"] = None
            continue
    return result


def parse_oath_list_json(text: str) -> List[Dict[str, Any]]:
    """解析 ``picokey-oath list --json``；畸形输入抛 ``BackendError``。"""
    raw = text if isinstance(text, str) else ""
    try:
        data = json.loads(raw)
    except Exception as exc:  # noqa: BLE001
        raise BackendError("OATH 账户列表 JSON 解析失败。") from exc
    if not isinstance(data, list):
        raise BackendError("OATH 账户列表 JSON 格式无效：顶层应为数组。")
    result: List[Dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            raise BackendError("OATH 账户列表 JSON 格式无效：条目应为对象。")
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise BackendError("OATH 账户列表 JSON 格式无效：缺少账户名称。")
        entry = dict(item)
        entry["name"] = name
        raw_type = item.get("type")
        if raw_type is None:
            entry["type"] = ""
        elif isinstance(raw_type, str):
            entry["type"] = raw_type.upper()
        else:
            raise BackendError("OATH 账户列表 JSON 格式无效：type 必须为字符串。")
        raw_algo = item.get("algo")
        if raw_algo is None:
            entry["algo"] = ""
        elif isinstance(raw_algo, str):
            entry["algo"] = raw_algo
        else:
            raise BackendError("OATH 账户列表 JSON 格式无效：algo 必须为字符串。")
        result.append(entry)
    return result


_OATH_CODE_RE = re.compile(
    r"^(?P<name>.+?):\s+(?P<code>[0-9A-Za-z_-]+)\s+"
    r"\[(?P<type>TOTP|HOTP)\](?:\s+\(剩余\s*(?P<remaining>\d+)s\))?\s*$"
)


def parse_oath_code_lines(text: str) -> List[Dict[str, Any]]:
    """解析 ``picokey-oath code`` 输出行；无法匹配的行会被忽略。"""
    entries: List[Dict[str, Any]] = []
    if not isinstance(text, str):
        return entries
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _OATH_CODE_RE.match(line)
        if not m:
            continue
        remaining = m.group("remaining")
        entries.append(
            {
                "name": m.group("name"),
                "code": m.group("code"),
                "type": m.group("type"),
                "remaining": int(remaining) if remaining is not None else None,
                "raw": line,
            }
        )
    return entries


def parse_phy_read(text: str) -> Dict[str, Any]:
    """解析 ``picokey-phy read`` 的 describe 输出；畸形输入保留 raw。"""
    raw = text if isinstance(text, str) else str(text or "")
    result: Dict[str, Any] = {
        "raw": raw,
        "raw_length": None,
        "raw_hex": None,
        "vid_pid": None,
        "led_gpio": None,
        "brightness": None,
        "button_timeout": None,
        "button_timeout_disabled": None,
        "led_driver": None,
        "led_order": None,
        "opts_hex": None,
        "opts_names": [],
        "usb_product": None,
        "enabled_usb_interfaces": None,
        "enabled_usb_interface_names": [],
        "items": {},
    }
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^EF_PHY\s*原始数据\s*\((\d+)\s*字节\)\s*[:：]\s*([0-9a-fA-F]*)$", line)
        if m:
            result["raw_length"] = int(m.group(1))
            result["raw_hex"] = m.group(2)
            continue
        m = re.match(r"^\[([^\]]+)\]\s+len=(\d+)\s+hex=([0-9a-fA-F]*)$", line)
        if m:
            result["items"][m.group(1)] = {
                "len": int(m.group(2)),
                "hex": m.group(3),
            }
            continue
        m = re.match(r"^VID:PID\s*=\s*([0-9a-fA-F]{4}:[0-9a-fA-F]{4})$", line, re.I)
        if m:
            result["vid_pid"] = m.group(1).lower()
            continue
        m = re.match(r"^LED\s+GPIO\s*=\s*(-?\d+)$", line, re.I)
        if m:
            result["led_gpio"] = int(m.group(1))
            continue
        m = re.match(r"^LED\s+brightness\s*=\s*(-?\d+)$", line, re.I)
        if m:
            result["brightness"] = int(m.group(1))
            continue
        m = re.match(
            r"^LED\s+driver\s*=\s*([^,\s]+)(?:,\s*order\s*=\s*(\S+))?$", line, re.I
        )
        if m:
            result["led_driver"] = m.group(1)
            result["led_order"] = m.group(2)
            continue
        m = re.match(r"^opts\s*=\s*(0x[0-9a-fA-F]+)\s*\(([^)]*)\)$", line, re.I)
        if m:
            result["opts_hex"] = m.group(1)
            names = [x.strip() for x in m.group(2).split(",") if x.strip()]
            result["opts_names"] = names
            continue
        m = re.match(
            r"^user\s+presence\s+button\s+timeout\s*=\s*(-?\d+)s(\s*\(disabled\))?$",
            line,
            re.I,
        )
        if m:
            result["button_timeout"] = int(m.group(1))
            result["button_timeout_disabled"] = bool(m.group(2))
            continue
        m = re.match(
            r"^enabled\s+USB\s+interfaces\s*=\s*(0x[0-9a-fA-F]+)\s*\(([^)]*)\)$",
            line,
            re.I,
        )
        if m:
            result["enabled_usb_interfaces"] = m.group(1)
            result["enabled_usb_interface_names"] = [
                x.strip() for x in m.group(2).split(",") if x.strip()
            ]
            continue
        m = re.match(r"^USB\s+product\s*=\s*(.*)$", line, re.I)
        if m:
            result["usb_product"] = m.group(1).strip()
            continue
    return result


def parse_pin_audit_version(text: str) -> Dict[str, Any]:
    """解析 ``picokey-pin-audit --version`` 输出。"""
    raw = text if isinstance(text, str) else ""
    version: Optional[str] = None
    backend = "unknown"
    m = re.search(r"picokey-pin-audit\s+([^\s]+)", raw)
    if m:
        version = m.group(1).strip()
    else:
        m = re.search(r"(?i)version\s*[:=]?\s*([0-9][^\s]*)", raw)
        if m:
            version = m.group(1).strip()
    m = re.search(r"(?i)sha256\s*[:=]\s*(sha-ni|scalar)\b", raw)
    if m:
        backend = m.group(1).lower()
    else:
        m = re.search(r"(?i)\b(sha-ni|scalar)\b", raw)
        if m:
            backend = m.group(1).lower()
    return {"version": version, "backend": backend}


# ---------------------------------------------------------------------------
# 脚本定位
# ---------------------------------------------------------------------------
def _default_repo_scripts_dir() -> Path:
    # src/picokey_tools/tui_backend.py -> <repo>/scripts
    return Path(__file__).resolve().parent.parent.parent / "scripts"


def find_script(
    name: str,
    *,
    env: Optional[Mapping[str, str]] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
    repo_scripts_dir: Optional[Path] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """按 PICOKEY_TUI_SCRIPTS_DIR → 仓库 scripts/ → PATH 定位脚本。

    返回 ``(path, error)``；找到时 error 为 ``None``，缺失时 path 为 ``None``
    且 error 为中文原因。
    """
    environ = env if env is not None else os.environ
    which_fn = which or shutil.which
    missing_places: List[str] = []

    env_dir = environ.get("PICOKEY_TUI_SCRIPTS_DIR")
    if env_dir:
        try:
            candidate = Path(env_dir) / name
            if candidate.is_file():
                return str(candidate), None
            missing_places.append(f"PICOKEY_TUI_SCRIPTS_DIR={env_dir}")
        except (OSError, ValueError) as exc:
            missing_places.append(
                f"PICOKEY_TUI_SCRIPTS_DIR={env_dir}（无法访问：{exc}）"
            )

    repo_dir = repo_scripts_dir if repo_scripts_dir is not None else _default_repo_scripts_dir()
    try:
        candidate = Path(repo_dir) / name
        if candidate.is_file():
            return str(candidate), None
        missing_places.append(f"仓库 scripts/（{repo_dir}）")
    except (OSError, ValueError) as exc:
        missing_places.append(f"仓库 scripts/（{repo_dir}，无法访问：{exc}）")

    try:
        found = which_fn(name)
    except Exception:  # noqa: BLE001
        found = None
    if found:
        return str(found), None
    missing_places.append("PATH")

    reason = f"未找到脚本 {name}（已检查 " + "、".join(missing_places) + "）"
    return None, reason


# ---------------------------------------------------------------------------
# CTAP/fido2 辅助
# ---------------------------------------------------------------------------
def _format_firmware(value: Any) -> str:
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return f"{value >> 8}.{value & 0xFF}.0 (raw=0x{value:04x})"
    if value is None:
        return ""
    return str(value)


def _decode_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if value is None:
        return ""
    return str(value)


def _format_aaguid(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if value is None:
        return ""
    return str(value)


def _safe_get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _extract_info(ctap: Any) -> Any:
    info = getattr(ctap, "info", None)
    if info is None and hasattr(ctap, "get_info"):
        tokens = []
        try:
            info = ctap.get_info(*tokens)
        except TypeError:
            info = ctap.get_info()
    if info is None:
        raise BackendError("无法从设备读取 CTAP 信息。")
    return info


def _result_attr(result_enum: Any, name: str, default: Any = None) -> Any:
    if result_enum is None:
        return default
    if isinstance(result_enum, Mapping):
        return result_enum.get(name, default)
    return getattr(result_enum, name, default)


def _cred_id_bytes(cred: Any, cm_cls: Any) -> bytes:
    r_enum = getattr(cm_cls, "RESULT", None)
    cid_key = _result_attr(r_enum, "CREDENTIAL_ID", "credentialId")
    if isinstance(cred, Mapping):
        cid = cred.get(cid_key)
    else:
        cid = getattr(cred, str(cid_key), None)
    if isinstance(cid, Mapping):
        cid = cid.get("id", b"")
    return bytes(cid or b"")


def _ctap_error_name(exc: Exception) -> Optional[str]:
    code = getattr(exc, "code", None)
    if code is not None:
        name = getattr(code, "name", None)
        if name:
            return str(name)
        if isinstance(code, str):
            return code
    # 某些 fake/真实异常把错误码放在消息开头，如 "PIN_INVALID: ..."
    text = str(exc)
    m = re.search(r"\b([A-Z][A-Z0-9_]{2,})\b", text)
    if m and "ERR" in m.group(1) or (m and m.group(1) in _KNOWN_CTAP_CODES):
        return m.group(1)
    return None


_KNOWN_CTAP_CODES = {
    "PIN_INVALID",
    "PIN_AUTH_INVALID",
    "PIN_BLOCKED",
    "PIN_AUTH_BLOCKED",
    "PIN_NOT_SET",
    "PIN_POLICY_VIOLATION",
    "NO_CREDENTIALS",
    "INVALID_OPTION",
    "UNSUPPORTED_OPTION",
    "NOT_ALLOWED",
    "OPERATION_DENIED",
    "TIMEOUT",
    "USER_ACTION_TIMEOUT",
    "KEEPALIVE_CANCEL",
    "OPERATION_TIMEOUT",
    "INVALID_PARAMETER",
    "INVALID_LENGTH",
    "INVALID_CBOR",
    "CBOR_UNEXPECTED_TYPE",
    "REQUEST_TOO_LARGE",
    "KEY_STORE_FULL",
    "PIN_REQUIRED",
    "UV_BLOCKED",
    "UV_INVALID",
    "PIN_POLICY_VIOLATION",
}

_CTAP_ERROR_MESSAGES = {
    "PIN_INVALID": "PIN 错误：请检查 PIN 是否正确（注意剩余重试次数，请勿连续试错）。",
    "PIN_AUTH_INVALID": "PIN 验证失败：请检查 PIN 是否正确（注意剩余重试次数，请勿连续试错）。",
    "PIN_BLOCKED": "PIN 已锁定：需要重新插拔设备或按设备策略恢复。",
    "PIN_AUTH_BLOCKED": "PIN/UV 验证已锁定：需要重新插拔设备或按设备策略恢复。",
    "PIN_NOT_SET": "设备尚未设置 PIN，无法进行该操作。",
    "PIN_POLICY_VIOLATION": "PIN 不满足设备策略要求（长度或复杂度）。",
    "NO_CREDENTIALS": "设备中没有找到凭据。",
    "INVALID_OPTION": "设备不支持该选项或配置命令。",
    "UNSUPPORTED_OPTION": "设备不支持该选项或配置命令。",
    "NOT_ALLOWED": "设备拒绝了该操作（可能需要触摸设备或条件不满足）。",
    "OPERATION_DENIED": "设备拒绝了该操作（可能需要触摸设备或条件不满足）。",
    "TIMEOUT": "操作超时或已取消（可能需要在设备上触摸确认）。",
    "USER_ACTION_TIMEOUT": "操作超时或已取消（可能需要在设备上触摸确认）。",
    "CTAP2_ERR_USER_ACTION_TIMEOUT": "操作超时或已取消（可能需要在设备上触摸确认）。",
    "KEEPALIVE_CANCEL": "操作已取消。",
    "OPERATION_TIMEOUT": "操作超时（可能需要在设备上触摸确认）。",
    "INVALID_PARAMETER": "参数无效或设备不接受该参数。",
    "INVALID_LENGTH": "参数长度无效。",
    "INVALID_CBOR": "请求数据格式无效。",
    "CBOR_UNEXPECTED_TYPE": "请求数据类型无效。",
    "REQUEST_TOO_LARGE": "请求数据过大，设备无法处理。",
    "KEY_STORE_FULL": "设备凭据存储已满。",
    "PIN_REQUIRED": "该操作需要先验证 PIN。",
    "UV_BLOCKED": "UV 验证已锁定，请稍后再试或重新插拔设备。",
    "UV_INVALID": "UV 验证失败。",
}


def _is_connection_failure(exc: Exception, f2: Any) -> bool:
    cf = _safe_get(f2, "ConnectionFailure") if f2 is not None else None
    try:
        if isinstance(cf, type) and isinstance(exc, cf):
            return True
    except TypeError:
        pass
    cls_name = type(exc).__name__
    if "ConnectionFailure" in cls_name:
        return True
    if "DeviceNotFound" in cls_name or "HIDError" in cls_name:
        return True
    return False


# ---------------------------------------------------------------------------
# Backend
# ---------------------------------------------------------------------------
class Backend:
    """TUI 使用的纯逻辑后端。"""

    def __init__(
        self,
        runner: Optional[Callable[..., Any]] = None,
        which: Optional[Callable[[str], Optional[str]]] = None,
        device_factory: Optional[Callable[[], Any]] = None,
        oath_script: Optional[str] = None,
        phy_script: Optional[str] = None,
        backup_script: Optional[str] = None,
        restore_script: Optional[str] = None,
        firmware_script: Optional[str] = None,
        pin_audit_path: Optional[str] = None,
        fido2: Any = None,
        system_python: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        repo_scripts_dir: Optional[str] = None,
    ) -> None:
        self._runner = runner
        self._which = which or shutil.which
        self._device_factory = device_factory
        self._fido2_injected = fido2
        self._fido2_cache: Any = None
        self._system_python_override = system_python
        self._env = dict(env) if env is not None else None
        self._repo_scripts_dir = (
            Path(repo_scripts_dir) if repo_scripts_dir is not None else None
        )
        self._script_overrides: Dict[str, Optional[str]] = {
            "picokey-oath": oath_script,
            "picokey-phy": phy_script,
            "picokey-flash-backup": backup_script,
            "picokey-flash-restore": restore_script,
            "flash-firmware.sh": firmware_script,
            "picokey-pin-audit": pin_audit_path,
        }

    # ------------------------------ 通用辅助 ------------------------------
    def _environ(self) -> Mapping[str, str]:
        return self._env if self._env is not None else os.environ

    def _system_python(self) -> str:
        if self._system_python_override:
            return self._system_python_override
        found = None
        try:
            found = self._which("python3")
        except Exception:  # noqa: BLE001
            found = None
        return found or "/usr/bin/python3"

    def find_script(self, name: str) -> Tuple[Optional[str], Optional[str]]:
        override = self._script_overrides.get(name)
        if override is not None:
            if override:
                try:
                    if Path(str(override)).is_file():
                        return str(override), None
                except (OSError, ValueError) as exc:
                    return None, f"无法检查指定的脚本 {override}：{exc}"
            return None, f"指定的脚本不存在: {override}"
        if name == "picokey-pin-audit":
            return self._find_pin_audit_binary()
        try:
            return find_script(
                name,
                env=self._environ(),
                which=self._which,
                repo_scripts_dir=self._repo_scripts_dir,
            )
        except Exception as exc:  # noqa: BLE001
            return None, f"定位脚本 {name} 失败：{redact_text(clean_text(exc, max_length=200))}"

    def _find_pin_audit_binary(self) -> Tuple[Optional[str], Optional[str]]:
        override = self._script_overrides.get("picokey-pin-audit")
        if override is not None:
            if override:
                try:
                    if Path(str(override)).is_file():
                        return str(override), None
                except (OSError, ValueError) as exc:
                    return None, f"无法检查指定的 picokey-pin-audit {override}：{exc}"
            return None, f"指定的 picokey-pin-audit 不存在: {override}"
        try:
            found = self._which("picokey-pin-audit")
        except Exception:  # noqa: BLE001
            found = None
        if found:
            return str(found), None
        repo = self._repo_scripts_dir or _default_repo_scripts_dir()
        access_issues: List[str] = []
        try:
            candidates = [Path(repo).parent / "out" / "picokey-pin-audit"]
        except (OSError, ValueError) as exc:
            candidates = []
            access_issues.append(f"无法构造仓库 out/ 路径：{exc}")
        for candidate in candidates:
            try:
                if candidate.is_file():
                    return str(candidate), None
            except (OSError, ValueError) as exc:
                access_issues.append(f"无法访问 {candidate}：{exc}")
        reason = (
            "未找到 picokey-pin-audit（可运行 ./scripts/build-pin-audit.sh 或 "
            "./scripts/install.sh 构建安装）"
        )
        if access_issues:
            reason += "；" + "；".join(access_issues)
        return None, reason

    def require_script(self, name: str) -> str:
        try:
            path, error = self.find_script(name)
        except Exception as exc:  # noqa: BLE001
            raise BackendError(
                f"定位脚本 {name} 失败：{redact_text(clean_text(exc, max_length=200))}"
            ) from exc
        if not path:
            raise BackendError(error or f"未找到脚本 {name}")
        return path

    # ------------------------------ 子进程 --------------------------------
    def run_command(
        self,
        argv: Sequence[Any],
        *,
        stdin_data: Optional[str] = None,
        timeout: Optional[float] = None,
        capture: bool = True,
        env_extra: Optional[Mapping[str, str]] = None,
    ) -> CommandResult:
        """运行子进程（argv 列表、shell=False）；所有异常转为 CommandResult。"""
        if isinstance(argv, (str, bytes, bytearray)):
            return CommandResult(
                returncode=-1,
                error="内部错误：子进程命令必须以 argv 列表传入，不能直接传字符串/字节串。",
            )
        if argv is None or isinstance(argv, Mapping):
            return CommandResult(
                returncode=-1,
                error="内部错误：子进程命令 argv 必须是字符串列表（不能为 None 或映射）。",
            )
        try:
            raw_items = list(argv)
        except TypeError:
            return CommandResult(
                returncode=-1,
                error="内部错误：子进程命令 argv 必须是字符串列表（不可迭代）。",
            )
        argv_list: List[str] = []
        for index, item in enumerate(raw_items):
            if isinstance(item, str):
                argv_list.append(item)
            elif isinstance(item, (bytes, bytearray)):
                try:
                    argv_list.append(os.fsdecode(bytes(item)))
                except (TypeError, ValueError, UnicodeError) as exc:
                    return CommandResult(
                        returncode=-1,
                        error=f"内部错误：argv 第 {index} 个元素无法转换：{redact_text(clean_text(exc, max_length=200))}",
                    )
            elif isinstance(item, os.PathLike):
                try:
                    argv_list.append(os.fsdecode(os.fspath(item)))
                except (TypeError, ValueError, UnicodeError) as exc:
                    return CommandResult(
                        returncode=-1,
                        error=f"内部错误：argv 第 {index} 个元素无法转换：{redact_text(clean_text(exc, max_length=200))}",
                    )
            else:
                return CommandResult(
                    returncode=-1,
                    error=(
                        f"内部错误：argv 第 {index} 个元素非法（{type(item).__name__}），"
                        "必须是字符串或路径。"
                    ),
                )
        if not argv_list:
            return CommandResult(returncode=-1, error="内部错误：子进程命令为空。")

        env = dict(self._environ())
        # 禁止把 OATH access code 通过环境变量传给子进程。
        env.pop("PICOKEY_OATH_CODE", None)
        if env_extra:
            for key, value in env_extra.items():
                env[str(key)] = str(value)

        if self._runner is not None:
            try:
                raw = self._runner(
                    argv_list,
                    stdin_data=stdin_data,
                    timeout=timeout,
                    capture=capture,
                    env=env,
                )
            except subprocess.TimeoutExpired:
                return CommandResult(
                    returncode=124,
                    error=f"命令执行超时（{timeout} 秒）。",
                )
            except FileNotFoundError:
                return CommandResult(
                    returncode=127,
                    error=f"找不到命令或脚本: {argv_list[0]}",
                )
            except PermissionError:
                return CommandResult(
                    returncode=126,
                    error=f"没有执行权限: {argv_list[0]}",
                )
            except (OSError, UnicodeDecodeError) as exc:
                return CommandResult(
                    returncode=-1,
                    error=f"无法执行命令: {redact_text(clean_text(exc, max_length=300))}",
                )
            except Exception as exc:  # noqa: BLE001
                return CommandResult(
                    returncode=-1,
                    error=f"命令执行失败: {redact_text(clean_text(exc, max_length=300))}",
                )
            return self._normalize_result(raw, timeout=timeout)

        try:
            input_bytes = (
                stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data
            )
            proc = subprocess.run(
                argv_list,
                shell=False,
                input=input_bytes,
                stdout=subprocess.PIPE if capture else None,
                stderr=subprocess.PIPE if capture else None,
                timeout=timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                returncode=124,
                error=f"命令执行超时（{timeout} 秒）。",
            )
        except FileNotFoundError:
            return CommandResult(returncode=127, error=f"找不到命令或脚本: {argv_list[0]}")
        except PermissionError:
            return CommandResult(returncode=126, error=f"没有执行权限: {argv_list[0]}")
        except UnicodeDecodeError:
            return CommandResult(returncode=-1, error="命令输出解码失败。")
        except OSError as exc:
            return CommandResult(
                returncode=-1,
                error=f"无法执行命令: {redact_text(clean_text(exc, max_length=300))}",
            )
        except Exception as exc:  # noqa: BLE001
            return CommandResult(
                returncode=-1,
                error=f"命令执行失败: {redact_text(clean_text(exc, max_length=300))}",
            )
        return self._normalize_result(proc, timeout=timeout)

    def _normalize_result(self, raw: Any, *, timeout: Optional[float] = None) -> CommandResult:
        if isinstance(raw, CommandResult):
            rc = int(raw.returncode)
            stdout = clean_text(raw.stdout)
            stderr = clean_text(raw.stderr)
            error = raw.error
            if error is not None:
                error = redact_text(clean_text(error))
            if rc != 0 and not error:
                error = self._nonzero_error(rc, stderr)
            return CommandResult(
                returncode=rc, stdout=stdout, stderr=stderr, error=error
            )
        # subprocess.CompletedProcess 或类似对象
        try:
            rc = int(getattr(raw, "returncode", -1))
            stdout_raw = getattr(raw, "stdout", "") or ""
            stderr_raw = getattr(raw, "stderr", "") or ""
        except Exception as exc:  # noqa: BLE001
            return CommandResult(
                returncode=-1,
                error=f"子进程返回结果无效: {redact_text(clean_text(exc, max_length=200))}",
            )
        try:
            stdout = clean_text(stdout_raw)
            stderr = clean_text(stderr_raw)
        except UnicodeDecodeError:
            stdout = clean_text(
                bytes(stdout_raw) if isinstance(stdout_raw, (bytes, bytearray)) else "",
            )
            stderr = clean_text(
                bytes(stderr_raw) if isinstance(stderr_raw, (bytes, bytearray)) else "",
            )
        error = self._nonzero_error(rc, stderr) if rc != 0 else None
        return CommandResult(returncode=rc, stdout=stdout, stderr=stderr, error=error)

    @staticmethod
    def _nonzero_error(returncode: int, stderr: str) -> str:
        detail = ""
        if stderr:
            for line in stderr.splitlines():
                stripped = line.strip()
                if stripped:
                    detail = stripped
                    break
        detail = redact_text(clean_text(detail, max_length=300))
        if detail:
            return f"命令退出码 {returncode}: {detail}"
        return f"命令退出码 {returncode}"

    # ------------------------------ 探测 ----------------------------------
    def _script_status(
        self, name: str, *, required: bool = True
    ) -> ScriptStatus:
        path, error = self.find_script(name)
        if path:
            return ScriptStatus(available=True, path=path, error=None)
        return ScriptStatus(available=False, path=None, error=error)

    def probe_scripts(self) -> Dict[str, ScriptStatus]:
        result: Dict[str, ScriptStatus] = {}
        for name in (
            "picokey-oath",
            "picokey-phy",
            "picokey-flash-backup",
            "picokey-flash-restore",
            "flash-firmware.sh",
            "picokey-pin-audit",
        ):
            # 每项独立隔离，任一定位异常只影响该项状态。
            try:
                result[name] = self._script_status(name)
            except Exception as exc:  # noqa: BLE001
                result[name] = ScriptStatus(
                    available=False,
                    path=None,
                    error=(
                        f"定位脚本 {name} 失败："
                        f"{redact_text(clean_text(exc, max_length=200))}"
                    ),
                )
        # 内置 Python 离线工具：通过当前解释器 -m 运行，不依赖 PATH。
        py = sys.executable or "python3"
        result["flash-extract"] = ScriptStatus(
            available=True,
            path=f"{py} -m picokey_tools.flash_extract",
            error=None,
        )
        result["credential-import"] = ScriptStatus(
            available=True,
            path=f"{py} -m picokey_tools.credential_import",
            error=None,
        )
        return result

    def probe_pcsc(self) -> PcscStatus:
        python = self._system_python()
        try:
            result = self.run_command(
                [python, "-c", _PCSC_PROBE_CODE],
                timeout=_PCSC_PROBE_TIMEOUT,
                capture=True,
            )
        except Exception as exc:  # noqa: BLE001
            return PcscStatus(
                ok=False,
                readers=(),
                error=f"PC/SC 探测失败: {redact_text(clean_text(exc, max_length=300))}",
                has_pyscard=False,
            )
        if result.error and result.returncode == 124:
            return PcscStatus(
                ok=False,
                readers=(),
                error="PC/SC 探测超时（可能 pcscd 无响应或系统 python3 卡住）。",
                has_pyscard=False,
            )
        if result.returncode == 3 or "PSCARD_MISSING" in result.stderr or (
            "No module named 'smartcard'" in result.stderr
        ):
            return PcscStatus(
                ok=False,
                readers=(),
                error="系统缺少 python3-pyscard，请运行: sudo apt-get install -y python3-pyscard",
                has_pyscard=False,
            )
        if result.returncode == 4 or "PCSC_ERROR:" in result.stderr:
            detail = ""
            m = re.search(r"PCSC_ERROR:(.*)", result.stderr)
            if m:
                detail = m.group(1).strip()
            if not detail and result.stderr:
                detail = result.stderr.splitlines()[-1].strip()
            detail = redact_text(clean_text(detail, max_length=200))
            return PcscStatus(
                ok=False,
                readers=(),
                error="PC/SC 服务不可用（请确认 pcscd 正在运行）"
                + (f": {detail}" if detail else "。"),
                has_pyscard=True,
            )
        if result.returncode != 0:
            detail = redact_text(clean_text(result.stderr or result.error or "", max_length=200))
            return PcscStatus(
                ok=False,
                readers=(),
                error=f"无法运行系统 python3 探测 PC/SC"
                + (f": {detail}" if detail else f"（退出码 {result.returncode}）"),
                has_pyscard=False,
            )
        readers: List[str] = []
        for line in result.stdout.splitlines():
            if line.startswith("READER:"):
                readers.append(line[len("READER:") :].strip())
        has_pyscard = True
        if not readers:
            return PcscStatus(
                ok=False,
                readers=(),
                error="未发现 PC/SC 读卡器（请检查设备连接、pcscd 与 libccid）。",
                has_pyscard=has_pyscard,
            )
        return PcscStatus(
            ok=True,
            readers=tuple(readers),
            error="",
            has_pyscard=has_pyscard,
        )

    def probe_pin_audit(self) -> PinAuditStatus:
        try:
            binary, error = self.find_script("picokey-pin-audit")
        except Exception as exc:  # noqa: BLE001
            return PinAuditStatus(
                ok=False,
                version="",
                backend="unknown",
                error=(
                    "定位 picokey-pin-audit 失败："
                    f"{redact_text(clean_text(exc, max_length=200))}"
                ),
            )
        if not binary:
            return PinAuditStatus(
                ok=False, version="", backend="unknown", error=error or "未找到 picokey-pin-audit"
            )
        try:
            result = self.run_command(
                [binary, "--version"],
                timeout=_PIN_AUDIT_VERSION_TIMEOUT,
                capture=True,
            )
        except Exception as exc:  # noqa: BLE001
            return PinAuditStatus(
                ok=False,
                version="",
                backend="unknown",
                error=f"无法运行 picokey-pin-audit: {redact_text(clean_text(exc, max_length=300))}",
            )
        if result.error or result.returncode != 0:
            detail = redact_text(
                clean_text(result.error or result.stderr or "", max_length=300)
            )
            return PinAuditStatus(
                ok=False,
                version="",
                backend="unknown",
                error="无法运行 picokey-pin-audit --version"
                + (f": {detail}" if detail else f"（退出码 {result.returncode}）"),
            )
        parsed = parse_pin_audit_version(result.stdout)
        version = parsed.get("version") or ""
        backend = parsed.get("backend") or "unknown"
        if not version or backend == "unknown":
            return PinAuditStatus(
                ok=False,
                version=version,
                backend=backend,
                error="无法解析 picokey-pin-audit 版本/后端输出。",
            )
        return PinAuditStatus(ok=True, version=version, backend=backend, error="")

    # --------------------------- fido2 / CTAP ------------------------------
    def _load_fido2(self) -> Any:
        if self._fido2_injected is not None:
            return self._fido2_injected
        if self._fido2_cache is not None:
            return self._fido2_cache
        try:
            ctap_mod = importlib.import_module("fido2.ctap")
            hid_mod = importlib.import_module("fido2.hid")
            ctap2_mod = importlib.import_module("fido2.ctap2")
            config_mod = importlib.import_module("fido2.ctap2.config")
            credman_mod = importlib.import_module("fido2.ctap2.credman")
            pin_mod = importlib.import_module("fido2.ctap2.pin")
            webauthn_mod = importlib.import_module("fido2.webauthn")
            f2 = types.SimpleNamespace(
                CtapError=ctap_mod.CtapError,
                Ctap2=ctap2_mod.Ctap2,
                Config=config_mod.Config,
                CredentialManagement=credman_mod.CredentialManagement,
                ClientPin=pin_mod.ClientPin,
                ConnectionFailure=hid_mod.ConnectionFailure,
                CtapHidDevice=hid_mod.CtapHidDevice,
                PublicKeyCredentialDescriptor=webauthn_mod.PublicKeyCredentialDescriptor,
            )
        except ImportError as exc:
            raise BackendError(
                "缺少 fido2 依赖，无法操作 FIDO 设备。请安装 picokey-tools 的依赖（fido2）。"
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise BackendError(
                f"加载 fido2 失败: {redact_text(clean_text(exc, max_length=200))}"
            ) from exc
        self._fido2_cache = f2
        return f2

    def _open_ctap(self) -> Tuple[List[Any], Any, Any]:
        f2 = self._load_fido2()
        if self._device_factory is not None:
            result = self._device_factory()
            if result is None:
                raise BackendError(
                    "未检测到 FIDO 设备（请检查设备是否插入、hidraw 权限或重新插拔）。"
                )
            if isinstance(result, tuple):
                if len(result) == 3:
                    devices, dev, ctap = result
                    devices = (
                        list(devices)
                        if isinstance(devices, (list, tuple))
                        else ([devices] if devices is not None else [])
                    )
                    if not devices or dev is None or ctap is None:
                        raise BackendError(
                            "未检测到 FIDO 设备（请检查设备是否插入、hidraw 权限或重新插拔）。"
                        )
                    return devices, dev, ctap
                if len(result) == 2:
                    first, second = result
                    if isinstance(first, (list, tuple)):
                        devices = list(first)
                        if not devices:
                            raise BackendError(
                                "未检测到 FIDO 设备（请检查设备是否插入、hidraw 权限或重新插拔）。"
                            )
                        dev = devices[0]
                        ctap = second
                        return devices, dev, ctap
                    # (dev, ctap)
                    return [first], first, second
            if isinstance(result, list):
                devices = list(result)
                if not devices:
                    raise BackendError(
                        "未检测到 FIDO 设备（请检查设备是否插入、hidraw 权限或重新插拔）。"
                    )
                dev = devices[0]
                ctap = f2.Ctap2(dev)
                return devices, dev, ctap
            # 单个 ctap 对象或单个设备
            if hasattr(result, "info") or hasattr(result, "reset"):
                dev = getattr(result, "device", None)
                return ([dev] if dev is not None else [result]), dev, result
            dev = result
            ctap = f2.Ctap2(dev)
            return [dev], dev, ctap

        try:
            devices = list(f2.CtapHidDevice.list_devices())
        except BackendError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, f2=f2) from exc
        if not devices:
            raise BackendError(
                "未检测到 FIDO 设备（请检查设备是否插入、hidraw 权限或重新插拔）。"
            )
        dev = devices[0]
        try:
            ctap = f2.Ctap2(dev)
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, f2=f2) from exc
        return devices, dev, ctap

    @staticmethod
    def _descriptor_fields(dev: Any) -> Tuple[str, str, str]:
        desc = getattr(dev, "descriptor", None)
        product = (
            getattr(desc, "product_name", None)
            or getattr(dev, "product_name", None)
            or getattr(dev, "product", None)
            or ""
        )
        path_value = getattr(desc, "path", None)
        if path_value is None:
            path_value = getattr(dev, "path", "")
        path = _decode_text(path_value)
        vid = getattr(desc, "vid", None)
        pid = getattr(desc, "pid", None)
        if vid is None:
            vid = getattr(dev, "vid", None)
        if pid is None:
            pid = getattr(dev, "pid", None)
        if isinstance(vid, int) and isinstance(pid, int):
            vid_pid = f"{vid:04x}:{pid:04x}"
        else:
            vid_pid = str(getattr(desc, "vid_pid", "") or getattr(dev, "vid_pid", "") or "")
        return str(product), path, vid_pid

    def _collect_info(
        self, devices: Sequence[Any], dev: Any, ctap: Any, f2: Any
    ) -> DeviceInfo:
        info = _extract_info(ctap)
        options_raw = _safe_get(info, "options", {}) or {}
        options = dict(options_raw) if isinstance(options_raw, Mapping) else {}
        pin_set = bool(options.get("clientPin"))
        retries: Optional[int] = None
        power_cycle: Optional[int] = None
        if pin_set and f2 is not None:
            client_pin_cls = _safe_get(f2, "ClientPin")
            if client_pin_cls is not None:
                try:
                    r = client_pin_cls(ctap).get_pin_retries()
                    if isinstance(r, (tuple, list)):
                        if len(r) >= 1:
                            retries = int(r[0]) if r[0] is not None else None
                        if len(r) >= 2 and r[1] is not None:
                            power_cycle = int(r[1])
                    elif r is not None:
                        retries = int(r)
                except Exception:  # noqa: BLE001
                    pass
        product, path, vid_pid = self._descriptor_fields(dev)
        versions_raw = _safe_get(info, "versions", []) or []
        extensions_raw = _safe_get(info, "extensions", []) or []
        algorithms_raw = _safe_get(info, "algorithms", []) or []
        if isinstance(algorithms_raw, Mapping):
            algorithms_raw = list(algorithms_raw.values())
        min_len = _safe_get(info, "min_pin_length")
        max_len = _safe_get(info, "max_pin_length")
        return DeviceInfo(
            product=product,
            path=path,
            vid_pid=vid_pid,
            firmware=_format_firmware(_safe_get(info, "firmware_version")),
            aaguid=_format_aaguid(_safe_get(info, "aaguid")),
            versions=tuple(str(v) for v in versions_raw),
            extensions=tuple(str(v) for v in extensions_raw),
            options=options,
            pin_set=pin_set,
            pin_retries=retries,
            power_cycle_state=power_cycle,
            min_pin_length=int(min_len) if isinstance(min_len, int) else None,
            max_pin_length=int(max_len) if isinstance(max_len, int) else None,
            device_count=len(devices),
            algorithms=tuple(algorithms_raw),
            max_msg_size=_safe_get(info, "max_msg_size"),
            max_creds_in_list=_safe_get(info, "max_creds_in_list"),
            max_cred_id_length=_safe_get(info, "max_cred_id_length"),
            max_large_blob=_safe_get(info, "max_large_blob"),
            force_pin_change=bool(_safe_get(info, "force_pin_change", False)),
            pin_complexity_policy=_safe_get(info, "pin_complexity_policy"),
            pin_complexity_policy_url=_safe_get(info, "pin_complexity_policy_url"),
            authenticator_config_commands=tuple(
                _safe_get(info, "authenticator_config_commands", []) or []
            ),
        )

    def _map_exception(
        self,
        exc: Exception,
        *,
        secrets: Iterable[Any] = (),
        f2: Any = None,
    ) -> BackendError:
        secret_list = list(secrets or ())

        def _safe_error(message: str, *, code: Optional[str] = None) -> BackendError:
            # 所有分支统一走带显式 secrets 的脱敏，避免任何异常文本泄露 PIN/secret。
            return BackendError(redact_text(message, secret_list), code=code)

        if isinstance(exc, BackendError):
            message = redact_text(exc.message, secret_list)
            if message != exc.message:
                return BackendError(message, code=exc.code)
            return exc
        if f2 is None:
            try:
                f2 = self._load_fido2()
            except Exception:  # noqa: BLE001
                f2 = None
        if _is_connection_failure(exc, f2):
            return _safe_error(
                "与设备通信失败：可能另一个工具正占用设备，或需要重新插拔一次。",
                code="ConnectionFailure",
            )
        ctap_cls = _safe_get(f2, "CtapError") if f2 is not None else None
        is_ctap = False
        if isinstance(ctap_cls, type):
            try:
                is_ctap = isinstance(exc, ctap_cls)
            except TypeError:
                is_ctap = False
        if not is_ctap and hasattr(exc, "code"):
            is_ctap = True
        name = _ctap_error_name(exc) if is_ctap else None
        if name:
            if name in _CTAP_ERROR_MESSAGES:
                return _safe_error(_CTAP_ERROR_MESSAGES[name], code=name)
            # 未知错误码路径同样脱敏（错误码本身也可能混入异常文本/敏感串）。
            return _safe_error(f"CTAP 错误 {name}：设备操作失败。", code=name)
        if is_ctap:
            return _safe_error("CTAP 设备操作失败。", code="CTAP_ERROR")
        # 普通异常：脱敏后附在中文提示中，绝不包含 PIN/secret。
        detail = redact_text(clean_text(exc, max_length=200), secret_list)
        if detail:
            return _safe_error(f"操作失败：{detail}")
        return _safe_error(f"操作失败（{type(exc).__name__}）。")

    def device_info(self) -> DeviceInfo:
        try:
            devices, dev, ctap = self._open_ctap()
            f2 = self._load_fido2()
            return self._collect_info(devices, dev, ctap, f2)
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc) from exc

    def probe_device(self) -> DeviceStatus:
        try:
            devices, dev, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = self._collect_info(devices, dev, ctap, f2)
        except Exception as exc:  # noqa: BLE001
            err = self._map_exception(exc)
            return DeviceStatus(ok=False, error=err.message, device_count=0)
        return DeviceStatus(
            ok=True,
            error="",
            product=info.product,
            path=info.path,
            vid_pid=info.vid_pid,
            firmware=info.firmware,
            aaguid=info.aaguid,
            versions=info.versions,
            extensions=info.extensions,
            options=dict(info.options),
            pin_set=info.pin_set,
            pin_retries=info.pin_retries,
            power_cycle_state=info.power_cycle_state,
            min_pin_length=info.min_pin_length,
            max_pin_length=info.max_pin_length,
            device_count=info.device_count,
            algorithms=info.algorithms,
        )

    def pin_retries(self) -> Tuple[int, Optional[int]]:
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            cp = f2.ClientPin(ctap)
            r = cp.get_pin_retries()
            retries: Any = r
            power_cycle: Any = None
            if isinstance(r, (tuple, list)):
                retries = r[0] if len(r) >= 1 else 0
                power_cycle = r[1] if len(r) >= 2 else None
            return int(retries), (int(power_cycle) if power_cycle is not None else None)
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc) from exc

    @staticmethod
    def _pin_limits(info: Any) -> Tuple[int, int]:
        min_len = _safe_get(info, "min_pin_length")
        max_len = _safe_get(info, "max_pin_length")
        if not isinstance(min_len, int) or isinstance(min_len, bool) or min_len <= 0:
            min_len = 4
        if not isinstance(max_len, int) or isinstance(max_len, bool) or max_len <= 0:
            max_len = 63
        return int(min_len), int(max_len)

    @staticmethod
    def _check_pin_value(pin: Any, *, label: str = "PIN") -> str:
        if not isinstance(pin, str):
            raise BackendError(f"{label} 必须是字符串。")
        if pin == "":
            raise BackendError(f"{label} 不能为空。")
        return pin

    def _check_new_pin_length(self, pin: Any, info: Any) -> str:
        pin = self._check_pin_value(pin)
        min_len, max_len = self._pin_limits(info)
        if not (min_len <= len(pin) <= max_len):
            raise BackendError(f"PIN 长度需要在 {min_len}-{max_len} 之间。")
        return pin

    def set_pin(self, pin: str) -> None:
        self._check_pin_value(pin)
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            if bool(options.get("clientPin")):
                raise BackendError("PIN 已经设置过了，请使用修改 PIN 功能。")
            self._check_new_pin_length(pin, info)
            f2.ClientPin(ctap).set_pin(pin)
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, secrets=[pin]) from exc

    def change_pin(self, old: str, new: str) -> None:
        self._check_pin_value(old, label="当前 PIN")
        self._check_pin_value(new, label="新 PIN")
        if old == new:
            raise BackendError("新旧 PIN 相同，无需修改。")
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            if not bool(options.get("clientPin")):
                raise BackendError("还没有设置 PIN，请先设置 PIN。")
            self._check_new_pin_length(new, info)
            f2.ClientPin(ctap).change_pin(old, new)
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, secrets=[old, new]) from exc

    def list_creds(self, pin: str, rp: Optional[str] = None) -> List[Dict[str, Any]]:
        self._check_pin_value(pin)
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            if not bool(options.get("clientPin")):
                raise BackendError("设备尚未设置 PIN，无法进行凭据管理。")
            ClientPin = f2.ClientPin
            cp = ClientPin(ctap)
            permissions = _safe_get(getattr(ClientPin, "PERMISSION", None), "CREDENTIAL_MGMT", 0x04)
            token = cp.get_pin_token(pin, permissions=permissions)
            protocol = getattr(cp, "protocol", None)
            CredentialManagement = f2.CredentialManagement
            credman = CredentialManagement(ctap, protocol, token)
            r_enum = getattr(CredentialManagement, "RESULT", None)
            rp_key = _result_attr(r_enum, "RP", "rp")
            rp_name_key = "name"
            rp_hash_key = _result_attr(r_enum, "RP_ID_HASH", "rpIdHash")
            user_key = _result_attr(r_enum, "USER", "user")
            total_rps_key = _result_attr(r_enum, "TOTAL_RPS", "totalRPs")
            cred_protect_key = _result_attr(r_enum, "CRED_PROTECT", "credProtect")
            large_blob_key = _result_attr(r_enum, "LARGE_BLOB_KEY", "largeBlobKey")
            third_party_key = _result_attr(
                r_enum, "THIRD_PARTY_PAYMENT", "thirdPartyPayment"
            )

            CtapError = _safe_get(f2, "CtapError")
            try:
                first = credman.enumerate_rps_begin()
            except Exception as exc:  # noqa: BLE001
                if _ctap_error_name(exc) == "NO_CREDENTIALS":
                    return []
                raise
            total_rps = 1
            try:
                total_rps = int(first.get(total_rps_key, 1) or 1)
            except Exception:  # noqa: BLE001
                total_rps = 1
            rps = [first]
            for _ in range(1, max(total_rps, 1)):
                try:
                    rps.append(credman.enumerate_rps_next())
                except Exception as exc:  # noqa: BLE001
                    if CtapError is not None and isinstance(exc, CtapError):
                        break
                    break
            output: List[Dict[str, Any]] = []
            for rp_entry in rps:
                rp_obj = _safe_get(rp_entry, rp_key, None) or {}
                if not isinstance(rp_obj, Mapping):
                    rp_obj = {}
                rp_id = _decode_text(rp_obj.get("id", b""))
                rp_name = _decode_text(rp_obj.get(rp_name_key, ""))
                if rp and rp_id != rp:
                    continue
                rp_hash = _safe_get(rp_entry, rp_hash_key, None)
                if rp_hash is None:
                    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
                item: Dict[str, Any] = {
                    "rp_id": rp_id,
                    "rp_name": rp_name,
                    "credentials": [],
                }
                try:
                    creds = credman.enumerate_creds(rp_hash)
                except Exception as exc:  # noqa: BLE001
                    name = _ctap_error_name(exc)
                    if name:
                        item["error"] = name
                    creds = []
                for idx, cred in enumerate(creds or [], 1):
                    user = _safe_get(cred, user_key, None) or {}
                    if not isinstance(user, Mapping):
                        user = {}
                    user_id = user.get("id", b"")
                    user_name = _decode_text(user.get("name", ""))
                    display_name = _decode_text(user.get("displayName", ""))
                    cid = _cred_id_bytes(cred, CredentialManagement)
                    cred_protect = _safe_get(cred, cred_protect_key, None)
                    large_blob = _safe_get(cred, large_blob_key, None)
                    third_party = _safe_get(cred, third_party_key, None)
                    if isinstance(user_id, (bytes, bytearray)):
                        user_id_hex = bytes(user_id).hex()
                    else:
                        user_id_hex = str(user_id)
                    item["credentials"].append(
                        {
                            "index": idx,
                            "user_name": user_name,
                            "display_name": display_name,
                            "user_id_hex": user_id_hex,
                            "cred_id_hex": cid.hex(),
                            "cred_protect": cred_protect,
                            "has_large_blob_key": bool(large_blob),
                            "third_party_payment": third_party,
                        }
                    )
                output.append(item)
            return output
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, secrets=[pin]) from exc

    def delete_cred(self, pin: str, rp_id: str, cred_id_hex: str) -> None:
        self._check_pin_value(pin)
        if not isinstance(rp_id, str) or not rp_id:
            raise BackendError("RP ID 不能为空。")
        if not isinstance(cred_id_hex, str) or not cred_id_hex.strip():
            raise BackendError("凭据 ID 必须是十六进制字符串。")
        try:
            cred_id = bytes.fromhex(cred_id_hex.strip())
        except ValueError as exc:
            raise BackendError("凭据 ID 必须是十六进制字符串。") from exc
        if not cred_id:
            raise BackendError("凭据 ID 不能为空。")
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            if not bool(options.get("clientPin")):
                raise BackendError("设备尚未设置 PIN，无法进行凭据管理。")
            ClientPin = f2.ClientPin
            cp = ClientPin(ctap)
            permissions = _safe_get(getattr(ClientPin, "PERMISSION", None), "CREDENTIAL_MGMT", 0x04)
            token = cp.get_pin_token(pin, permissions=permissions)
            protocol = getattr(cp, "protocol", None)
            CredentialManagement = f2.CredentialManagement
            credman = CredentialManagement(ctap, protocol, token)
            descriptor_cls = f2.PublicKeyCredentialDescriptor
            if hasattr(descriptor_cls, "from_dict"):
                desc = descriptor_cls.from_dict(
                    {"type": "public-key", "id": cred_id}
                )
            else:
                desc = descriptor_cls("public-key", cred_id)
            credman.delete_cred(desc)
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, secrets=[pin]) from exc

    def toggle_always_uv(self, pin: str) -> None:
        self._check_pin_value(pin)
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            if not bool(options.get("clientPin")):
                raise BackendError("设备尚未设置 PIN，无法修改配置。")
            ClientPin = f2.ClientPin
            cp = ClientPin(ctap)
            permissions = _safe_get(
                getattr(ClientPin, "PERMISSION", None), "AUTHENTICATOR_CFG", 0x20
            )
            token = cp.get_pin_token(pin, permissions=permissions)
            f2.Config(ctap, getattr(cp, "protocol", None), token).toggle_always_uv()
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, secrets=[pin]) from exc

    def set_min_pin_length(
        self,
        pin: str,
        length: int,
        *,
        force_change: bool = False,
        complexity: bool = False,
    ) -> None:
        self._check_pin_value(pin)
        if isinstance(length, bool) or not isinstance(length, int):
            raise BackendError("最小 PIN 长度必须是整数。")
        if not (4 <= length <= 63):
            raise BackendError("最小 PIN 长度必须在 4-63 之间。")
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            if not bool(options.get("clientPin")):
                raise BackendError("设备尚未设置 PIN，无法修改配置。")
            ClientPin = f2.ClientPin
            cp = ClientPin(ctap)
            permissions = _safe_get(
                getattr(ClientPin, "PERMISSION", None), "AUTHENTICATOR_CFG", 0x20
            )
            token = cp.get_pin_token(pin, permissions=permissions)
            f2.Config(ctap, getattr(cp, "protocol", None), token).set_min_pin_length(
                min_pin_length=length,
                force_change_pin=bool(force_change),
                pin_complexity_policy=bool(complexity),
            )
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc, secrets=[pin]) from exc

    def reset(self) -> None:
        try:
            _, _, ctap = self._open_ctap()
            ctap.reset()
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc) from exc

    def config_show(self) -> Dict[str, Any]:
        try:
            _, _, ctap = self._open_ctap()
            f2 = self._load_fido2()
            info = _extract_info(ctap)
            options = _safe_get(info, "options", {}) or {}
            options_dict = dict(options) if isinstance(options, Mapping) else {}
            algorithms_raw = _safe_get(info, "algorithms", []) or []
            if isinstance(algorithms_raw, Mapping):
                algorithms_raw = list(algorithms_raw.values())
            result: Dict[str, Any] = dict(options_dict)
            result.update(
                {
                    "options": options_dict,
                    "min_pin_length": _safe_get(info, "min_pin_length"),
                    "max_pin_length": _safe_get(info, "max_pin_length"),
                    "force_pin_change": _safe_get(info, "force_pin_change"),
                    "pin_complexity_policy": _safe_get(info, "pin_complexity_policy"),
                    "pin_complexity_policy_url": _safe_get(
                        info, "pin_complexity_policy_url"
                    ),
                    "authenticator_config_commands": list(
                        _safe_get(info, "authenticator_config_commands", []) or []
                    ),
                    "versions": [str(v) for v in (_safe_get(info, "versions", []) or [])],
                    "extensions": [
                        str(v) for v in (_safe_get(info, "extensions", []) or [])
                    ],
                    "algorithms": list(algorithms_raw),
                    "firmware": _format_firmware(_safe_get(info, "firmware_version")),
                    "aaguid": _format_aaguid(_safe_get(info, "aaguid")),
                }
            )
            return result
        except Exception as exc:  # noqa: BLE001
            raise self._map_exception(exc) from exc
