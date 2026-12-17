"""picokey-tui OATH / TOTP / HOTP 屏幕。

模块顶层不导入 ``curses``/``fido2``/``smartcard``；所有设备操作都通过
``app.backend`` 定位脚本/构建命令，再经 ``app.run_external`` 执行。敏感值
（access code、secret、otpauth URI、新 access code）只通过子进程 ``stdin``
传递，绝不拼入 argv/环境变量，也不写入日志/通知/错误消息；内存 access code
只保存在本屏幕会话对象中，离开屏幕或清除时丢弃。
"""
from __future__ import annotations

import math
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .tui_backend import (
    BackendError,
    CommandResult,
    FieldSpec,
    clean_text,
    oath_add_argv,
    oath_add_stdin,
    oath_clear_code_argv,
    oath_clear_code_stdin,
    oath_code_argv,
    oath_code_stdin,
    oath_delete_argv,
    oath_delete_stdin,
    oath_info_argv,
    oath_info_stdin,
    oath_list_argv,
    oath_list_stdin,
    oath_rename_argv,
    oath_rename_stdin,
    oath_reset_argv,
    oath_reset_stdin,
    oath_set_code_argv,
    oath_set_code_stdin,
    parse_oath_code_lines,
    parse_oath_info,
    parse_oath_list_json,
    redact_text,
)
from .tui_ui import Screen, TuiError, layout_for

MENU_LABEL = "OATH / TOTP / HOTP"
DEFAULT_PERIOD = 30
MIN_PERIOD = 1
MAX_PERIOD = 86400

__all__ = [
    "DEFAULT_PERIOD",
    "MENU_LABEL",
    "OathScreen",
    "add_form_fields",
    "build_screen",
    "describe_oath_error",
]


# ---------------------------------------------------------------------------
# 通用辅助
# ---------------------------------------------------------------------------
def _sanitize_line(value: Any, secrets: Iterable[Any] = (), max_length: int = 300) -> str:
    """清理控制字符、脱敏并压成单行文本。"""
    try:
        text = redact_text(clean_text(value, max_length=max_length), secrets)
    except Exception:  # noqa: BLE001
        try:
            text = "" if value is None else str(value)
        except Exception:  # noqa: BLE001
            text = type(value).__name__
    text = text.replace("\r", " ").replace("\n", " ").strip()
    if len(text) > max_length:
        text = text[:max_length] + "…"
    return text


def _bool_cn(value: Any) -> str:
    if value is True:
        return "是"
    if value is False:
        return "否"
    return "未知"


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if value is None:
        return False
    return str(value).strip().lower() in ("1", "true", "yes", "y", "是", "on")


def _parse_int(value: Any, default: Optional[int] = None) -> Tuple[Optional[int], str]:
    if value is None:
        if default is None:
            return None, "必须是整数"
        return default, ""
    text = str(value).strip()
    if text == "":
        if default is None:
            return None, "必须是整数"
        return default, ""
    try:
        return int(text, 10), ""
    except Exception:  # noqa: BLE001
        return None, "必须是整数"


def describe_oath_error(raw: Any, *, secrets: Iterable[Any] = ()) -> str:
    """把 picokey-oath/子进程错误转成中文提示（脱敏、不抛异常）。"""
    flat = _sanitize_line(raw, secrets, max_length=400)
    if not flat:
        return "未知错误（可重试）"
    low = flat.lower()
    if (
        "未发现 pc/sc 读卡器" in low
        or "未发现读卡器" in low
        or "no readers" in low
        or "no pc/sc readers" in low
    ):
        return (
            "未发现 PC/SC 读卡器：请检查设备连接、pcscd 与 libccid"
            "（可运行 sudo ./scripts/setup-ccid.sh）"
        )
    if (
        "python3-pyscard" in low
        or "no module named 'smartcard'" in low
        or "缺少 pyscard" in low
        or ("smartcard" in low and "module" in low)
    ):
        return "缺少 python3-pyscard：请运行 sudo apt-get install -y python3-pyscard"
    if (
        "security_status_not_satisfied" in low
        or "6982" in low
        or "access code 不能为空" in flat
        or "access code 校验结果不匹配" in flat
        or "access code 校验" in flat
        or "access code 错误" in flat
        or ("access code" in low and ("invalid" in low or "错误" in flat or "需要" in flat))
    ):
        return "access code 错误或需要 access code 验证：请按 a 设置内存 access code 后重试"
    if "conditions_not_satisfied" in low or "6985" in low or "条件不满足" in flat:
        return "设备条件不满足（可能需要触摸设备/按键确认，或该操作当前不允许）"
    if "timeout" in low or "超时" in flat or "触摸" in flat or "touch" in low:
        return "操作超时或需要触摸设备确认（请在设备上触摸/按键后重试）"
    if "data_invalid" in low or "6984" in low or "找不到账户" in flat:
        return "账户不存在或参数无效（可按 r 刷新列表后重试）"
    if "没有找到" in flat and ("oath" in low or "账户" in flat):
        return "没有找到 OATH/TOTP 账户（可按 r 刷新或修改过滤条件）"
    if "file_full" in low or "6a84" in low:
        return "OATH 存储已满，无法添加更多账户"
    if "ins_not_supported" in low or "6d00" in low:
        return "设备不支持该 OATH 操作"
    if "wrong_length" in low or "6700" in low:
        return "请求数据长度无效"
    if (
        "未找到脚本" in flat
        or "脚本不存在" in flat
        or ("picokey-oath" in low and ("未找到" in flat or "找不到" in flat))
    ):
        return flat
    return flat


def add_form_fields() -> List[FieldSpec]:
    """返回 add 表单字段定义（secret/URI 为隐藏输入，仅走 stdin）。"""
    return [
        FieldSpec(
            "name",
            "账户名称",
            kind="text",
            default=None,
            help="使用 secret 时必填；URI 模式由 URI 中的 label 决定。",
        ),
        FieldSpec(
            "secret",
            "Secret（Base32 或 hex）",
            kind="secret",
            default=None,
            help="隐藏输入，仅通过 --secret-stdin 经 stdin 传入；与 otpauth URI 二选一。",
        ),
        FieldSpec(
            "uri",
            "otpauth URI",
            kind="secret",
            default=None,
            help="隐藏输入，仅通过 --uri-stdin 经 stdin 传入；与 secret 二选一，需以 otpauth:// 开头。",
        ),
        FieldSpec(
            "issuer",
            "Issuer（可选）",
            kind="text",
            default=None,
            help="给账户名添加 issuer 前缀（URI 模式下作为默认 issuer）。",
        ),
        FieldSpec(
            "type",
            "类型",
            kind="choice",
            default="totp",
            choices=["totp", "hotp"],
            help="TOTP 或 HOTP（默认 totp）。",
        ),
        FieldSpec(
            "algo",
            "算法",
            kind="choice",
            default="SHA1",
            choices=["SHA1", "SHA256", "SHA512"],
            help="HMAC 算法（默认 SHA1）。",
        ),
        FieldSpec(
            "digits",
            "位数",
            kind="choice",
            default="6",
            choices=["6", "8"],
            help="验证码位数（6 或 8；URI 模式由 URI 决定）。",
        ),
        FieldSpec(
            "counter",
            "HOTP 计数器",
            kind="int",
            default="0",
            help="HOTP 初始计数器（非负整数；TOTP 忽略）。",
        ),
        FieldSpec(
            "touch",
            "生成时要求 touch / 按键确认",
            kind="bool",
            default=False,
            help="启用后生成验证码时可能需要在设备上触摸确认。",
        ),
        FieldSpec(
            "hex_secret",
            "secret 为十六进制（--hex）",
            kind="bool",
            default=False,
            help="仅 secret 模式有效；启用后按十六进制解析 secret。",
        ),
    ]


# ---------------------------------------------------------------------------
# 屏幕
# ---------------------------------------------------------------------------
class OathScreen(Screen):
    """OATH 应用信息、账户列表、验证码与管理操作屏幕。"""

    title = MENU_LABEL
    footer = (
        "↑↓ 选择  Enter 生成验证码  a 设置 access code  c 清除  / 过滤  "
        "r 刷新  n 添加  d 删除  e 重命名  q 返回"
    )

    def __init__(self, app: Any = None, *, clock: Any = None) -> None:
        super().__init__(app, MENU_LABEL)
        self.access_code: Optional[str] = None
        self.info: Dict[str, Any] = {}
        self.accounts: List[Dict[str, Any]] = []
        self.info_error = ""
        self.list_error = ""
        self.error = ""
        self.filter_text = ""
        self.selected = 0
        self._scroll = 0
        self.period: int = DEFAULT_PERIOD
        self.active_code: Optional[Dict[str, Any]] = None
        self.known_digits: Dict[str, int] = {}
        self.touch_names: set = set()
        self._refreshing = False
        self._clock_override = clock

    # ------------------------------------------------------------------ 辅助
    def _now(self) -> float:
        clock = self._clock_override
        if clock is None and self.app is not None:
            clock = getattr(self.app, "clock", None)
            if clock is None:
                clock = getattr(self.app, "_clock", None)
        if callable(clock):
            try:
                return float(clock())
            except Exception:  # noqa: BLE001
                pass
        elif isinstance(clock, (int, float)):
            return float(clock)
        return time.monotonic()

    def _secrets(self, extra: Iterable[Any] = ()) -> List[str]:
        out: List[str] = []
        if self.access_code:
            out.append(str(self.access_code))
        for item in extra or ():
            if item:
                out.append(str(item))
        return out

    def _code_arg(self) -> str:
        # 始终显式传字符串（无 code 传空串 ""），启用 --access-code-stdin
        # 并发送空行，避免脚本在 access code 保护设备上回退 getpass。
        return "" if self.access_code is None else str(self.access_code)

    def _notify(self, text: Any, level: str = "info") -> None:
        cleaned = _sanitize_line(text, self._secrets(), max_length=300)
        super()._notify(cleaned, level)

    def _set_status(self, text: Any) -> None:
        super()._set_status(_sanitize_line(text, self._secrets(), max_length=200))

    def _fail(self, message: Any, level: str = "error", *, notify: bool = True) -> None:
        cleaned = _sanitize_line(message, self._secrets(), max_length=300) or "操作失败"
        self.error = cleaned
        if notify:
            self._notify(cleaned, level)

    def _resolve_script(self) -> Tuple[Optional[str], str]:
        backend = self.backend
        fn = getattr(backend, "require_script", None) if backend is not None else None
        if not callable(fn):
            return "picokey-oath", ""
        try:
            path = fn("picokey-oath")
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = _sanitize_line(exc, self._secrets(), max_length=300)
            return None, describe_oath_error(detail, secrets=self._secrets())
        if not path:
            return None, describe_oath_error("未找到脚本 picokey-oath", secrets=self._secrets())
        return str(path), ""

    @staticmethod
    def _coerce_result(raw: Any) -> CommandResult:
        if isinstance(raw, CommandResult):
            return raw
        if raw is None:
            return CommandResult(returncode=-1, error="外部命令没有返回结果。")
        if isinstance(raw, dict):
            try:
                rc = int(raw.get("returncode", -1))
            except Exception:  # noqa: BLE001
                rc = -1
            return CommandResult(
                returncode=rc,
                stdout=str(raw.get("stdout", "") or ""),
                stderr=str(raw.get("stderr", "") or ""),
                error=raw.get("error"),
            )
        try:
            rc = int(getattr(raw, "returncode", -1))
        except Exception:  # noqa: BLE001
            rc = -1
        return CommandResult(
            returncode=rc,
            stdout=str(getattr(raw, "stdout", "") or ""),
            stderr=str(getattr(raw, "stderr", "") or ""),
            error=getattr(raw, "error", None),
        )

    def _run_external(
        self,
        argv: List[str],
        stdin_data: Optional[str] = None,
        *,
        secrets: Iterable[Any] = (),
    ) -> CommandResult:
        app = self.app
        fn = getattr(app, "run_external", None) if app is not None else None
        try:
            if callable(fn):
                raw = fn(argv, stdin_data=stdin_data, interactive=True, capture=True)
            else:
                backend = self.backend
                run = getattr(backend, "run_command", None) if backend is not None else None
                if not callable(run):
                    raise TuiError("应用不支持运行外部命令。")
                raw = run(argv, stdin_data=stdin_data, capture=True)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = _sanitize_line(exc, self._secrets(secrets), max_length=300)
            return CommandResult(returncode=-1, error=f"命令执行失败：{detail}")
        return self._coerce_result(raw)

    @staticmethod
    def _result_ok(result: Any) -> bool:
        if result is None:
            return False
        ok_attr = getattr(result, "ok", None)
        if isinstance(ok_attr, bool):
            return ok_attr
        try:
            rc = int(getattr(result, "returncode", -1))
        except Exception:  # noqa: BLE001
            rc = -1
        return rc == 0 and not getattr(result, "error", None)

    def _result_error_text(self, result: Any, secrets: Iterable[Any] = ()) -> str:
        all_secrets = self._secrets(secrets)
        stderr = str(getattr(result, "stderr", "") or "")
        stdout = str(getattr(result, "stdout", "") or "")
        error = getattr(result, "error", None)
        lines: List[str] = []
        for raw_line in stderr.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("使用读卡器:"):
                continue
            lines.append(line)
        keywords = (
            "错误",
            "error",
            "未找到",
            "缺少",
            "security",
            "conditions",
            "access code",
            "sw=",
            "找不到",
            "超时",
            "失败",
        )
        for line in lines:
            low = line.lower()
            if any(k in low for k in keywords):
                return _sanitize_line(line, all_secrets, max_length=400)
        if lines:
            return _sanitize_line(lines[0], all_secrets, max_length=400)
        if error:
            return _sanitize_line(error, all_secrets, max_length=400)
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if line:
                return _sanitize_line(line, all_secrets, max_length=400)
        rc = getattr(result, "returncode", None)
        return f"退出码 {rc}" if rc is not None else "执行失败"

    def _describe_result(self, result: Any, secrets: Iterable[Any] = ()) -> str:
        return describe_oath_error(
            self._result_error_text(result, secrets), secrets=self._secrets(secrets)
        )

    # ------------------------------------------------------------------ 数据
    def filtered_accounts(self) -> List[Dict[str, Any]]:
        if not self.filter_text:
            return list(self.accounts)
        needle = self.filter_text.casefold()
        return [
            account
            for account in self.accounts
            if needle in str(account.get("name", "")).casefold()
        ]

    def _clamp_selected(self) -> None:
        items = self.filtered_accounts()
        if not items:
            self.selected = 0
            return
        self.selected = max(0, min(int(self.selected), len(items) - 1))

    def selected_account(self) -> Optional[Dict[str, Any]]:
        items = self.filtered_accounts()
        if not items:
            self.selected = 0
            return None
        self._clamp_selected()
        return items[self.selected]

    def _select(self, index: int) -> None:
        items = self.filtered_accounts()
        if not items:
            self.selected = 0
            return
        new_index = max(0, min(int(index), len(items) - 1))
        if new_index != self.selected:
            self.active_code = None
        self.selected = new_index

    def _move_selection(self, delta: int) -> None:
        items = self.filtered_accounts()
        if not items:
            self.selected = 0
            return
        self._select(self.selected + int(delta))

    def set_filter(self, text: Any) -> None:
        self.filter_text = "" if text is None else str(text).strip()
        self.selected = 0
        self._scroll = 0
        self.active_code = None
        self.error = ""
        count = len(self.filtered_accounts())
        self._notify(f"过滤已更新（{count} 个匹配账户）", "info")

    def clear_access_code(self, *, notify: bool = True) -> None:
        self.access_code = None
        self.active_code = None
        if notify:
            self._notify("内存 access code 已清除", "info")

    def set_access_code(self, value: Any) -> None:
        text = "" if value is None else str(value)
        self.access_code = text if text else None
        self.active_code = None

    def _clear_session_secrets(self) -> None:
        self.access_code = None
        self.active_code = None
        self.known_digits.clear()
        self.touch_names.clear()
        self._refreshing = False

    # ------------------------------------------------------------------ 刷新
    def refresh(self) -> bool:
        """加载 info 与 list --json；失败保留中文原因，可按 r 重试。"""
        self.error = ""
        self.info_error = ""
        self.list_error = ""
        self.active_code = None
        script, script_err = self._resolve_script()
        if not script:
            self.info = {}
            self.accounts = []
            self.info_error = script_err or "未找到脚本 picokey-oath"
            self.error = f"应用信息加载失败：{self.info_error}（按 r 重试）"
            self._notify(f"OATH 信息加载失败：{self.info_error}", "error")
            return False
        code_arg = self._code_arg()
        secrets = self._secrets()
        try:
            info_argv = oath_info_argv(script=script, access_code=code_arg)
            info_stdin = oath_info_stdin(code_arg)
            info_result = self._run_external(info_argv, info_stdin, secrets=secrets)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self.info = {}
            self.accounts = []
            self.info_error = detail
            self.error = f"应用信息加载失败：{detail}（按 r 重试）"
            self._notify(f"OATH 信息加载失败：{detail}", "error")
            return False
        if not self._result_ok(info_result):
            detail = self._describe_result(info_result, secrets)
            self.info = {}
            self.accounts = []
            self.info_error = detail
            self.error = f"应用信息加载失败：{detail}（按 r 重试）"
            self._notify(f"OATH 信息加载失败：{detail}", "error")
            return False
        try:
            self.info = parse_oath_info(getattr(info_result, "stdout", "") or "")
        except Exception:  # noqa: BLE001
            self.info = {}

        try:
            list_argv = oath_list_argv(script=script, access_code=code_arg, json_output=True)
            list_stdin = oath_list_stdin(code_arg)
            list_result = self._run_external(list_argv, list_stdin, secrets=secrets)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self.accounts = []
            self.list_error = detail
            self.error = f"账户列表加载失败：{detail}（按 r 重试）"
            self._notify(f"OATH 列表加载失败：{detail}", "error")
            self._clamp_selected()
            return False
        if not self._result_ok(list_result):
            detail = self._describe_result(list_result, secrets)
            self.accounts = []
            self.list_error = detail
            self.error = f"账户列表加载失败：{detail}（按 r 重试）"
            self._notify(f"OATH 列表加载失败：{detail}", "error")
            self._clamp_selected()
            return False
        try:
            entries = parse_oath_list_json(getattr(list_result, "stdout", "") or "")
        except BackendError as exc:
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self.accounts = []
            self.list_error = detail
            self.error = f"账户列表解析失败：{detail}（按 r 重试）"
            self._notify(f"OATH 列表解析失败：{detail}", "error")
            self._clamp_selected()
            return False
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self.accounts = []
            self.list_error = detail
            self.error = f"账户列表解析失败：{detail}（按 r 重试）"
            self._notify(f"OATH 列表解析失败：{detail}", "error")
            self._clamp_selected()
            return False
        self.accounts = list(entries)
        self._clamp_selected()
        self._notify(
            f"OATH 信息与账户列表已刷新（{len(self.accounts)} 个账户）", "info"
        )
        return True

    # ------------------------------------------------------------------ 验证码
    def remaining_now(self) -> Optional[int]:
        state = self.active_code
        if not state or str(state.get("type")) != "TOTP":
            return None
        deadline = state.get("deadline")
        if deadline is None:
            return None
        try:
            return max(0, int(math.ceil(float(deadline) - self._now())))
        except Exception:  # noqa: BLE001
            return None

    def _auto_refresh_failed(self, account_name: str, detail: str) -> None:
        message = _sanitize_line(detail, self._secrets(), max_length=300) or "未知错误"
        self.error = f"TOTP 验证码自动刷新失败：{message}（按 Enter 手动重试）"
        state = self.active_code
        if state is not None and str(state.get("name", "")) == str(account_name):
            state["auto_failed"] = True
            state["error"] = message
        self._notify(self.error, "warn")

    def generate_code(self, name: Optional[str] = None, *, auto: bool = False) -> bool:
        """生成验证码；TOTP 可自动刷新，HOTP 仅手动调用一次。"""
        account: Optional[Dict[str, Any]] = None
        if name is None:
            account = self.selected_account()
        else:
            target = str(name)
            for item in self.accounts:
                if str(item.get("name", "")) == target:
                    account = item
                    break
        if account is None:
            if not auto:
                self._fail("请先选择一个账户。", level="warn")
            return False
        acct_name = str(account.get("name", ""))
        otp_type = str(account.get("type") or "TOTP").strip().upper()
        if otp_type not in ("TOTP", "HOTP"):
            otp_type = "TOTP"
        period = self.period
        script, script_err = self._resolve_script()
        if not script:
            if auto:
                self._auto_refresh_failed(acct_name, script_err)
            else:
                self._fail(f"生成验证码失败：{script_err}")
            return False
        code_arg = self._code_arg()
        secrets = self._secrets()
        try:
            argv = oath_code_argv(
                script,
                name=acct_name,
                access_code=code_arg,
                period=(period if otp_type == "TOTP" else None),
            )
            stdin_data = oath_code_stdin(code_arg)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            if auto:
                self._auto_refresh_failed(acct_name, detail)
            else:
                self._fail(f"生成验证码失败：{detail}")
            return False
        self._set_status(
            f"正在生成 {otp_type} 验证码；如账户启用了 touch/按键确认，可能需触摸设备…"
        )
        result = self._run_external(argv, stdin_data, secrets=secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, secrets)
            if auto:
                self._auto_refresh_failed(acct_name, detail)
            else:
                self._fail(f"生成验证码失败：{detail}")
            return False
        stdout = str(getattr(result, "stdout", "") or "")
        entries = parse_oath_code_lines(stdout)
        if not entries:
            if "没有找到" in stdout:
                detail = "没有找到该 OATH/TOTP 账户"
            else:
                detail = "无法解析验证码输出"
            if auto:
                self._auto_refresh_failed(acct_name, detail)
            else:
                self._fail(f"生成验证码失败：{detail}")
            return False
        chosen = None
        for entry in entries:
            if str(entry.get("name", "")) == acct_name:
                chosen = entry
                break
        if chosen is None:
            chosen = entries[0]
        code = str(chosen.get("code", ""))
        entry_type = str(chosen.get("type") or otp_type).strip().upper()
        entry_name = str(chosen.get("name") or acct_name)
        remaining = chosen.get("remaining")
        now = self._now()
        deadline: Optional[float] = None
        if entry_type == "TOTP":
            rem_int: Optional[int] = None
            try:
                rem_int = int(remaining) if remaining is not None else None
            except Exception:  # noqa: BLE001
                rem_int = None
            if rem_int is None or rem_int <= 0:
                try:
                    rem_int = int(period)
                except Exception:  # noqa: BLE001
                    rem_int = DEFAULT_PERIOD
            if rem_int <= 0:
                rem_int = DEFAULT_PERIOD
            remaining = rem_int
            deadline = now + rem_int
        else:
            remaining = None
            deadline = None
        self.active_code = {
            "name": entry_name,
            "code": code,
            "type": entry_type,
            "remaining": remaining,
            "deadline": deadline,
            "period": period,
            "auto_failed": False,
            "error": "",
        }
        self.known_digits[entry_name] = len(code)
        self.error = ""
        if entry_type == "TOTP":
            self._set_status(
                "TOTP 验证码已生成（本地倒计时）；如账户启用了 touch，可能需触摸设备"
            )
        else:
            self._set_status(
                "HOTP 验证码已生成（每次生成推进计数器，不自动刷新）；"
                "如账户启用了 touch，可能需触摸设备"
            )
        if not auto:
            self._notify(
                f"已生成 {entry_type} 验证码（账户 {entry_name}）；验证码不写入日志",
                "info",
            )
        return True

    def on_tick(self) -> None:
        state = self.active_code
        if not state or str(state.get("type")) != "TOTP":
            return
        if state.get("auto_failed") or self._refreshing:
            return
        deadline = state.get("deadline")
        if deadline is None:
            return
        try:
            now = self._now()
        except Exception:  # noqa: BLE001
            return
        if now < float(deadline):
            return
        name = str(state.get("name") or "")
        if not name:
            return
        self._refreshing = True
        try:
            self.generate_code(name=name, auto=True)
        finally:
            self._refreshing = False

    # ------------------------------------------------------------------ 表单
    def set_access_code_form(self) -> bool:
        prompt = getattr(self.app, "prompt_form", None) if self.app is not None else None
        if not callable(prompt):
            self._fail("应用不支持表单输入，无法设置 access code。")
            return False
        fields = [
            FieldSpec(
                "access_code",
                "OATH access code（留空则清除内存值）",
                kind="secret",
                default=None,
                help="隐藏输入；仅保存在本屏幕会话内存，通过 stdin 传给脚本，不写入日志/磁盘。",
            )
        ]
        try:
            values = prompt("设置内存 OATH access code", fields)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"设置内存 access code 失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if values is None:
            self._notify("已取消。", "info")
            return False
        try:
            raw_value = values.get("access_code", "")
        except Exception:  # noqa: BLE001
            raw_value = ""
        value = "" if raw_value is None else str(raw_value)
        if value:
            self.access_code = value
            self.active_code = None
            self._notify("内存 access code 已更新（仅保存在本屏幕会话）", "info")
        else:
            self.access_code = None
            self.active_code = None
            self._notify("内存 access code 已清除", "info")
        self.refresh()
        return True

    def prompt_filter(self) -> bool:
        prompt = getattr(self.app, "prompt_form", None) if self.app is not None else None
        if not callable(prompt):
            self._fail("应用不支持表单输入，无法过滤账户。")
            return False
        fields = [
            FieldSpec(
                "filter",
                "名称包含（留空清除过滤）",
                kind="text",
                default=self.filter_text,
                help="按账户名称搜索过滤；不区分大小写。",
            )
        ]
        try:
            values = prompt("按名称过滤账户", fields)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"过滤失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if values is None:
            self._notify("已取消。", "info")
            return False
        try:
            text = values.get("filter", "")
        except Exception:  # noqa: BLE001
            text = ""
        self.set_filter(text)
        return True

    def set_period_form(self) -> bool:
        prompt = getattr(self.app, "prompt_form", None) if self.app is not None else None
        if not callable(prompt):
            self._fail("应用不支持表单输入，无法设置 TOTP 周期。")
            return False
        fields = [
            FieldSpec(
                "period",
                "TOTP 周期（秒）",
                kind="int",
                default=str(self.period),
                help=f"默认 {DEFAULT_PERIOD} 秒；范围 {MIN_PERIOD}-{MAX_PERIOD}；仅用于 TOTP 的 --period。",
            )
        ]
        try:
            values = prompt("设置 TOTP 周期", fields)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"设置 TOTP 周期失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if values is None:
            self._notify("已取消。", "info")
            return False
        try:
            raw_period = values.get("period", "")
        except Exception:  # noqa: BLE001
            raw_period = ""
        period, err = _parse_int(raw_period, default=None)
        if err or period is None:
            self._fail("设置 TOTP 周期失败：周期必须是整数。")
            return False
        if period < MIN_PERIOD or period > MAX_PERIOD:
            self._fail(
                f"设置 TOTP 周期失败：周期必须在 {MIN_PERIOD}-{MAX_PERIOD} 秒之间。"
            )
            return False
        self.period = period
        self.active_code = None
        self.error = ""
        self._notify(f"TOTP 周期已设置为 {period} 秒", "info")
        return True

    def add_account(self) -> bool:
        prompt = getattr(self.app, "prompt_form", None) if self.app is not None else None
        if not callable(prompt):
            self._fail("应用不支持表单输入，无法添加账户。")
            return False
        try:
            values = prompt("添加 OATH 账户", add_form_fields())
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"添加账户失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if values is None:
            self._notify("已取消。", "info")
            return False
        if not isinstance(values, dict):
            self._fail("添加账户失败：表单返回值无效。")
            return False
        name = str(values.get("name", "") or "").strip()
        raw_secret = values.get("secret", "")
        secret = "" if raw_secret is None else str(raw_secret)
        uri = str(values.get("uri", "") or "").strip()
        issuer = str(values.get("issuer", "") or "").strip()
        otp_type = str(values.get("type", "totp") or "totp").strip().lower()
        algo = str(values.get("algo", "SHA1") or "SHA1").strip().upper()
        digits_raw = values.get("digits", "6")
        counter_raw = values.get("counter", "0")
        touch = _to_bool(values.get("touch", False))
        hex_secret = _to_bool(values.get("hex_secret", False))

        has_secret = bool(secret.strip())
        has_uri = bool(uri)
        if has_secret and has_uri:
            self._fail("添加账户失败：secret 与 otpauth URI 只能填写一个。")
            return False
        if not has_secret and not has_uri:
            self._fail("添加账户失败：必须填写 secret 或 otpauth URI 之一。")
            return False
        use_uri = has_uri
        if use_uri:
            if not uri.lower().startswith("otpauth://"):
                self._fail("添加账户失败：otpauth URI 必须以 otpauth:// 开头。")
                return False
        elif not name:
            self._fail("添加账户失败：使用 secret 添加时必须填写账户名称。")
            return False
        if otp_type not in ("totp", "hotp"):
            self._fail("添加账户失败：类型只能是 totp 或 hotp。")
            return False
        if algo not in ("SHA1", "SHA256", "SHA512"):
            self._fail("添加账户失败：算法只能是 SHA1、SHA256 或 SHA512。")
            return False
        digits, digits_err = _parse_int(digits_raw, default=None)
        if digits_err or digits not in (6, 8):
            self._fail("添加账户失败：digits 只支持 6 或 8。")
            return False
        counter, counter_err = _parse_int(counter_raw, default=0)
        if counter_err or counter is None or counter < 0:
            self._fail("添加账户失败：counter 必须是非负整数。")
            return False

        script, script_err = self._resolve_script()
        if not script:
            self._fail(f"添加账户失败：{script_err}")
            return False
        code_arg = self._code_arg()
        local_secrets = self._secrets([secret, uri])
        try:
            if use_uri:
                argv = oath_add_argv(
                    script,
                    access_code=code_arg,
                    issuer=issuer or None,
                    touch=touch,
                    use_uri=True,
                )
                stdin_data = oath_add_stdin(code_arg, uri=uri)
            else:
                argv = oath_add_argv(
                    script,
                    name=name,
                    access_code=code_arg,
                    issuer=issuer or None,
                    otp_type=otp_type,
                    algo=algo,
                    digits=digits,
                    counter=(counter if otp_type == "hotp" else None),
                    touch=touch,
                    hex_secret=hex_secret,
                    use_uri=False,
                )
                stdin_data = oath_add_stdin(code_arg, secret=secret)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, local_secrets, max_length=300), secrets=local_secrets
            )
            self._fail(f"添加账户失败：{detail}")
            return False
        self._set_status("正在添加 OATH 账户；如账户启用 touch，生成验证码时可能需触摸设备…")
        result = self._run_external(argv, stdin_data, secrets=local_secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, local_secrets)
            self._fail(f"添加账户失败：{detail}")
            return False
        if use_uri:
            display_name = name or "URI 账户"
            if name and touch:
                self.touch_names.add(name)
        else:
            display_name = name
            if touch:
                self.touch_names.add(name)
                if issuer and ":" not in name:
                    self.touch_names.add(f"{issuer}:{name}")
        self.error = ""
        self._notify(f"已添加/更新 OATH 账户：{display_name}（正在刷新列表）", "info")
        self.refresh()
        return True

    def delete_selected(self) -> bool:
        account = self.selected_account()
        if account is None:
            self._fail("请先选择一个账户。", level="warn")
            return False
        name = str(account.get("name", ""))
        confirm = getattr(self.app, "confirm", None) if self.app is not None else None
        if not callable(confirm):
            self._fail("应用不支持确认对话框，无法删除账户。")
            return False
        try:
            ok = bool(
                confirm(
                    "删除 OATH 账户",
                    f"确定删除 OATH 账户“{name}”吗？此操作不可撤销。",
                )
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"删除账户失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if not ok:
            self._notify("已取消删除。", "info")
            return False
        script, script_err = self._resolve_script()
        if not script:
            self._fail(f"删除账户失败：{script_err}")
            return False
        code_arg = self._code_arg()
        secrets = self._secrets()
        try:
            argv = oath_delete_argv(script, name, access_code=code_arg, yes=True)
            stdin_data = oath_delete_stdin(code_arg)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self._fail(f"删除账户失败：{detail}")
            return False
        result = self._run_external(argv, stdin_data, secrets=secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, secrets)
            self._fail(f"删除账户失败：{detail}")
            return False
        self.known_digits.pop(name, None)
        self.touch_names.discard(name)
        self.active_code = None
        self.error = ""
        self._notify(f"已删除 OATH 账户：{name}（正在刷新列表）", "info")
        self.refresh()
        return True

    def rename_selected(self) -> bool:
        account = self.selected_account()
        if account is None:
            self._fail("请先选择一个账户。", level="warn")
            return False
        old_name = str(account.get("name", ""))
        prompt = getattr(self.app, "prompt_form", None) if self.app is not None else None
        if not callable(prompt):
            self._fail("应用不支持表单输入，无法重命名账户。")
            return False
        fields = [
            FieldSpec(
                "new_name",
                "新名称",
                kind="text",
                default=old_name,
                help="输入新的账户名称（不能为空，且不能与原名称相同）。",
            )
        ]
        try:
            values = prompt("重命名 OATH 账户", fields)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"重命名账户失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if values is None:
            self._notify("已取消。", "info")
            return False
        try:
            raw_new = values.get("new_name", "")
        except Exception:  # noqa: BLE001
            raw_new = ""
        new_name = str(raw_new or "").strip()
        if not new_name:
            self._fail("重命名账户失败：新名称不能为空。")
            return False
        if new_name == old_name:
            self._fail("重命名账户失败：新名称与原名称相同。", level="warn")
            return False
        script, script_err = self._resolve_script()
        if not script:
            self._fail(f"重命名账户失败：{script_err}")
            return False
        code_arg = self._code_arg()
        secrets = self._secrets()
        try:
            argv = oath_rename_argv(script, old_name, new_name, access_code=code_arg)
            stdin_data = oath_rename_stdin(code_arg)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self._fail(f"重命名账户失败：{detail}")
            return False
        result = self._run_external(argv, stdin_data, secrets=secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, secrets)
            self._fail(f"重命名账户失败：{detail}")
            return False
        if old_name in self.known_digits:
            self.known_digits[new_name] = self.known_digits.pop(old_name)
        if old_name in self.touch_names:
            self.touch_names.discard(old_name)
            self.touch_names.add(new_name)
        self.active_code = None
        self.error = ""
        self._notify(f"已重命名 OATH 账户：{old_name} -> {new_name}（正在刷新列表）", "info")
        self.refresh()
        return True

    def reset_device(self) -> bool:
        confirm = getattr(self.app, "confirm", None) if self.app is not None else None
        if not callable(confirm):
            self._fail("应用不支持确认对话框，无法重置 OATH 应用。")
            return False
        try:
            ok = bool(
                confirm(
                    "重置 OATH 应用",
                    "警告：将清空设备上所有 OATH 账户和 access code，且不可恢复。"
                    "请输入 RESET 强确认。",
                    require_text="RESET",
                )
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"重置 OATH 应用失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if not ok:
            self._notify("已取消重置。", "info")
            return False
        script, script_err = self._resolve_script()
        if not script:
            self._fail(f"重置 OATH 应用失败：{script_err}")
            return False
        secrets = self._secrets()
        try:
            argv = oath_reset_argv(script, yes=True)
            stdin_data = oath_reset_stdin()
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self._fail(f"重置 OATH 应用失败：{detail}")
            return False
        self._set_status("正在清空 OATH 应用；如设备要求确认，可能需触摸设备…")
        result = self._run_external(argv, stdin_data, secrets=secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, secrets)
            self._fail(f"重置 OATH 应用失败：{detail}")
            return False
        self.access_code = None
        self.active_code = None
        self.known_digits.clear()
        self.touch_names.clear()
        self.error = ""
        self._notify("OATH 应用已清空（内存 access code 已清除；正在刷新）", "info")
        self.refresh()
        return True

    def set_code_remote(self) -> bool:
        prompt = getattr(self.app, "prompt_form", None) if self.app is not None else None
        if not callable(prompt):
            self._fail("应用不支持表单输入，无法设置设备 access code。")
            return False
        try:
            first = prompt(
                "设置 OATH access code（1/2）",
                [
                    FieldSpec(
                        "new_code",
                        "新的 OATH access code",
                        kind="secret",
                        default=None,
                        help="隐藏输入；通过 --new-code-stdin 经 stdin 传入，不进入 argv/日志。",
                    )
                ],
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"设置 access code 失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if first is None:
            self._notify("已取消。", "info")
            return False
        try:
            raw_new = first.get("new_code", "")
        except Exception:  # noqa: BLE001
            raw_new = ""
        new_code = "" if raw_new is None else str(raw_new)
        if not new_code:
            self._fail("设置 access code 失败：新 access code 不能为空。")
            return False
        try:
            second = prompt(
                "再次输入新的 OATH access code（2/2）",
                [
                    FieldSpec(
                        "new_code_confirm",
                        "再次输入新的 OATH access code",
                        kind="secret",
                        default=None,
                        help="隐藏输入；两次输入必须一致。",
                    )
                ],
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"设置 access code 失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if second is None:
            self._notify("已取消。", "info")
            return False
        try:
            raw_confirm = second.get("new_code_confirm", "")
        except Exception:  # noqa: BLE001
            raw_confirm = ""
        confirm_code = "" if raw_confirm is None else str(raw_confirm)
        if new_code != confirm_code:
            self._fail("设置 access code 失败：两次输入的新 access code 不一致。")
            return False
        old_code = self.access_code if self.access_code else None
        local_secrets = self._secrets([new_code, confirm_code])
        script, script_err = self._resolve_script()
        if not script:
            self._fail(f"设置 access code 失败：{script_err}")
            return False
        try:
            stdin_data = oath_set_code_stdin(old_code, new_code)
            argv = oath_set_code_argv(script)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, local_secrets, max_length=300), secrets=local_secrets
            )
            self._fail(f"设置 access code 失败：{detail}")
            return False
        self._set_status("正在设置 OATH access code；如设备要求确认，可能需触摸设备…")
        result = self._run_external(argv, stdin_data, secrets=local_secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, local_secrets)
            self._fail(f"设置 access code 失败：{detail}")
            return False
        self.access_code = new_code
        self.active_code = None
        self.error = ""
        self._notify("OATH access code 已设置（内存 access code 已更新；正在刷新）", "info")
        self.refresh()
        return True

    def clear_code_remote(self) -> bool:
        confirm = getattr(self.app, "confirm", None) if self.app is not None else None
        if not callable(confirm):
            self._fail("应用不支持确认对话框，无法清除设备 access code。")
            return False
        try:
            ok = bool(
                confirm(
                    "清除 OATH access code",
                    "确定清除设备上的 OATH access code 吗？清除后访问 OATH 账户将不再需要 access code。",
                )
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(f"清除 access code 失败：{_sanitize_line(exc, self._secrets(), 300)}")
            return False
        if not ok:
            self._notify("已取消清除。", "info")
            return False
        script, script_err = self._resolve_script()
        if not script:
            self._fail(f"清除 access code 失败：{script_err}")
            return False
        code_arg = self._code_arg()
        secrets = self._secrets()
        try:
            argv = oath_clear_code_argv(script, access_code=code_arg)
            stdin_data = oath_clear_code_stdin(code_arg)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            detail = describe_oath_error(
                _sanitize_line(exc, secrets, max_length=300), secrets=secrets
            )
            self._fail(f"清除 access code 失败：{detail}")
            return False
        self._set_status("正在清除 OATH access code；如设备要求确认，可能需触摸设备…")
        result = self._run_external(argv, stdin_data, secrets=secrets)
        if not self._result_ok(result):
            detail = self._describe_result(result, secrets)
            self._fail(f"清除 access code 失败：{detail}")
            return False
        self.access_code = None
        self.active_code = None
        self.error = ""
        self._notify("OATH access code 已清除（内存 access code 已清空；正在刷新）", "info")
        self.refresh()
        return True

    # ------------------------------------------------------------------ 渲染
    def _code_lines(self) -> List[str]:
        state = self.active_code
        if not state:
            return []
        lines = ["验证码（仅本屏幕显示；不写入日志、不保存到磁盘）："]
        entry_type = str(state.get("type") or "TOTP")
        name = str(state.get("name") or "")
        code = str(state.get("code") or "")
        if entry_type == "TOTP":
            remaining = self.remaining_now()
            lines.append(f"  {name}: {code}  [TOTP]  (剩余 {remaining}s)")
            lines.append("  本地倒计时每约 200ms 刷新；到期自动重新调用 code（复用内存 access code）。")
        else:
            lines.append(f"  {name}: {code}  [HOTP]")
            lines.append("  提示：HOTP 每次生成都会推进设备上的计数器；不会自动刷新。")
        if state.get("error"):
            lines.append(f"  刷新失败：{state.get('error')}（按 Enter 手动重试）")
        return lines

    def _build_view(self) -> Tuple[List[str], Optional[int]]:
        lines: List[str] = []
        info_error_line = ""
        if self.info_error:
            info_error_line = f"应用信息加载失败：{self.info_error}（按 r 重试）"
            lines.append(info_error_line)
        else:
            info = self.info or {}
            version = info.get("version") or "未知"
            device_name = info.get("device_name") or info.get("card_name") or "未知"
            protected = _bool_cn(info.get("access_code_protected"))
            count = info.get("account_count")
            if count is None:
                count = len(self.accounts)
            lines.append(f"OATH 应用版本：{version}    设备名：{device_name}")
            lines.append(f"Access code 保护：{protected}    账户数量：{count}")
        lines.append(
            "内存 access code："
            + ("已设置（仅本屏幕会话，不显示）" if self.access_code else "未设置（按 a 设置；按 c 清除）")
        )
        if self.filter_text:
            lines.append(f"过滤：{self.filter_text}（按 / 修改，留空清除）")
        else:
            lines.append("过滤：无（按 / 按名称搜索）")
        lines.append("")
        lines.append("账户列表（名称 / 类型 / 算法 / 位数）：")
        items = self.filtered_accounts()
        selected_index: Optional[int] = None
        list_error_line = (
            f"账户列表加载失败：{self.list_error}（按 r 重试）" if self.list_error else ""
        )
        if not items:
            if list_error_line:
                lines.append(list_error_line)
            else:
                lines.append("  没有找到 OATH/TOTP 账户（按 n 添加，按 r 刷新）")
        else:
            self._clamp_selected()
            for idx, account in enumerate(items):
                selected = idx == self.selected
                if selected:
                    selected_index = len(lines)
                lines.append(self._account_line(account, selected))
            if list_error_line:
                lines.append(list_error_line)
        if self.active_code:
            lines.append("")
            lines.extend(self._code_lines())
        if self.error and self.error != info_error_line and self.error != list_error_line:
            lines.append("")
            lines.append(f"错误：{self.error}")
        lines.append("")
        lines.append(
            "快捷键：↑↓/PgUp/PgDn 选择  Enter 生成验证码  a 设置内存 access code  "
            "c 清除内存 access code  / 过滤  r 刷新  p TOTP 周期  n 添加  d 删除  "
            "e 重命名  t 重置（RESET）  s set-code  x clear-code  q 返回"
        )
        return lines, selected_index

    def _account_line(self, account: Dict[str, Any], selected: bool) -> str:
        name = str(account.get("name", ""))
        otp_type = str(account.get("type") or "未知")
        algo = str(account.get("algo") or "未知")
        digits = self.known_digits.get(name)
        if digits:
            digits_text = f"位数：{digits}"
        else:
            digits_text = "位数：未知（生成后确定）"
        touch = "  [touch]" if name in self.touch_names else ""
        prefix = "> " if selected else "  "
        return f"{prefix}{name}  [{otp_type}]  {algo}  {digits_text}{touch}"

    def build_lines(self) -> List[str]:
        return self._build_view()[0]

    def render(self, win: Any) -> None:
        try:
            size = win.getmaxyx()
            h, w = int(size[0]), int(size[1])
        except Exception:  # noqa: BLE001
            h, w = 24, 80
        layout = layout_for(h, w)
        if layout.too_small:
            self.draw_frame(win, [], title=self.title)
            return
        lines, selected_index = self._build_view()
        body_h = max(1, layout.body_height)
        if selected_index is not None:
            if selected_index < self._scroll:
                self._scroll = selected_index
            elif selected_index >= self._scroll + body_h:
                self._scroll = selected_index - body_h + 1
        max_scroll = max(0, len(lines) - body_h)
        self._scroll = max(0, min(self._scroll, max_scroll))
        visible = lines[self._scroll : self._scroll + body_h]
        selected_visible: Optional[int] = None
        if (
            selected_index is not None
            and self._scroll <= selected_index < self._scroll + body_h
        ):
            selected_visible = selected_index - self._scroll
        self.draw_frame(
            win,
            visible,
            title=self.title,
            selected_line=selected_visible,
            error=self.error or "",
        )

    def on_resize(self, height: Optional[int] = None, width: Optional[int] = None) -> None:
        if self.app is not None:
            try:
                h, _w = self.app.size()
                max_scroll = max(0, len(self.build_lines()) - max(1, int(h) - 2))
                self._scroll = max(0, min(self._scroll, max_scroll))
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------ 生命周期
    def on_enter(self) -> None:
        self.refresh()

    def on_leave(self) -> None:
        self._clear_session_secrets()
        self.info = {}
        self.accounts = []
        self.info_error = ""
        self.list_error = ""
        self.error = ""
        self.filter_text = ""
        self.selected = 0
        self._scroll = 0

    # ------------------------------------------------------------------ 按键
    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k in ("q", "Q", "esc"):
            self._clear_session_secrets()
            self.request_back()
            return
        if k in ("up", "k"):
            self._move_selection(-1)
            return
        if k in ("down", "j"):
            self._move_selection(1)
            return
        if k == "pageup":
            self._move_selection(-10)
            return
        if k == "pagedown":
            self._move_selection(10)
            return
        if k == "home":
            self._select(0)
            return
        if k == "end":
            items = self.filtered_accounts()
            if items:
                self._select(len(items) - 1)
            return
        if k == "enter":
            self.generate_code()
            return
        low = k.lower() if isinstance(k, str) else k
        if low == "a":
            self.set_access_code_form()
        elif low == "c":
            self.clear_access_code()
        elif low == "r":
            self.refresh()
        elif low == "/":
            self.prompt_filter()
        elif low == "p":
            self.set_period_form()
        elif low == "n":
            self.add_account()
        elif low == "d":
            self.delete_selected()
        elif low == "e":
            self.rename_selected()
        elif low == "t":
            self.reset_device()
        elif low == "s":
            self.set_code_remote()
        elif low == "x":
            self.clear_code_remote()


def build_screen(app: Any) -> Screen:
    """构建 OATH / TOTP / HOTP 屏幕。"""
    return OathScreen(app)
