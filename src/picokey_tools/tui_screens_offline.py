"""T7: 离线工具 / 安全审计屏幕。

提供三个离线工具入口（全部显式触发、显式确认，不自动运行）：
- Flash ``.bin`` 结构查看（``--structure-only``，可捕获显示非敏感摘要）；
- Flash 凭据提取（``-o`` 0600，PIN 在终端隐藏输入，输出含私钥/secret）；
- 跨设备凭据迁移（``credential_import``，输出 patched.bin/uf2，不自动恢复）；
- PIN 离线审计（``picokey-pin-audit``，只读离线，PIN 输出仅显示在终端）。

安全约定：
- 模块顶层不导入 ``fido2``/``curses``/``smartcard``；
- 提取/迁移/审计一律 ``run_external(interactive=True, capture=False)``，不捕获、
  不记录其 stdout/stderr（可能含敏感内容），日志仅记录退出码与非敏感路径摘要；
- 不传 ``--pin-env``/``--source-pin-env``/``--target-pin-env``/``--oath-code-env``/
  ``-y``/``--access-code``/``--new-code`` 等参数；
- 所有路径作为独立 argv 元素传入，并做存在性/扩展名/输出覆盖校验。
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from .tui_backend import (
    BackendError,
    clean_text,
    extract_argv,
    find_script,
    import_argv,
    pin_audit_argv,
    redact_text,
)
from .tui_ui import FieldSpec, MenuScreen, TextViewScreen, TuiError

__all__ = [
    "MENU_LABEL",
    "OfflineToolsScreen",
    "OfflineValidationError",
    "build_screen",
    "list_backup_candidates",
    "describe_extract_exit",
    "describe_import_exit",
    "describe_pin_audit_exit",
    "parse_optional_int",
    "validate_input_file",
    "validate_output_path",
]

MENU_LABEL = "离线工具 / 安全审计"

MAX_CANDIDATES = 6

FORBIDDEN_ARG_TOKENS = (
    "--pin-env",
    "--source-pin-env",
    "--target-pin-env",
    "--oath-code-env",
    "--access-code",
    "--new-code",
    "-y",
    "--yes",
)

_EXTRACT_EXIT_HINTS = {
    0: "成功",
    1: "参数/文件格式错误或无法读写",
    2: "PIN 验证失败（PIN 错误）",
    3: "未发现可导出的凭据",
    4: "容器/密文损坏或解密校验失败",
    124: "命令执行超时",
    126: "没有执行权限",
    127: "找不到命令或解释器",
    130: "已中断（Ctrl-C 取消）",
}

_IMPORT_EXIT_HINTS = {
    0: "成功",
    1: "参数/IO/文件格式错误、源与目标为同一设备或输出路径错误",
    2: "源或目标 FIDO PIN 校验失败",
    3: "源无凭据或所选 --only 无可迁移项",
    4: "容器/密文/目标镜像损坏或写盘前自检失败",
    5: "OATH access code 校验失败或目标存在 EF_OTP_PIN",
    124: "命令执行超时",
    126: "没有执行权限",
    127: "找不到命令或解释器",
    130: "已中断（Ctrl-C 取消）",
}

_PIN_AUDIT_EXIT_HINTS = {
    0: "已找到 PIN（PIN 仅显示在终端，未写入日志/文件）",
    1: "审计出错（请检查备份文件、参数或运行环境）",
    2: "未找到 PIN（已穷举搜索范围）",
    124: "命令执行超时",
    126: "没有执行权限",
    127: "找不到命令或可执行文件",
    130: "已中断（Ctrl-C 取消）",
}


class OfflineValidationError(ValueError):
    """路径/参数校验失败（消息为中文，不含敏感值）。"""


# ---------------------------------------------------------------------------
# 文字/错误清理
# ---------------------------------------------------------------------------
def _safe_text(value: Any, max_length: int = 300) -> str:
    if value is None:
        return ""
    if isinstance(value, BackendError):
        raw = value.message
    else:
        raw = str(value)
    cleaned = clean_text(raw, max_length=max_length)
    cleaned = redact_text(cleaned)
    return cleaned.replace("\r", " ").replace("\n", " ").strip()


# ---------------------------------------------------------------------------
# 候选文件扫描（仅当前目录与 out/，不扫描其他位置）
# ---------------------------------------------------------------------------
def list_backup_candidates(
    directory: Optional[Any] = None,
    *,
    suffix: str = ".bin",
    limit: int = MAX_CANDIDATES,
) -> List[str]:
    """列出当前目录与 out/ 中指定扩展名的候选文件（只检查文件名）。"""
    try:
        base = Path(directory) if directory is not None else Path.cwd()
    except Exception:  # noqa: BLE001
        return []
    found: List[str] = []
    for sub in ("", "out"):
        folder = base / sub if sub else base
        try:
            if not folder.is_dir():
                continue
            entries = sorted(folder.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        except Exception:  # noqa: BLE001
            continue
        for entry in entries:
            try:
                if entry.is_file() and entry.suffix.lower() == suffix.lower():
                    found.append(str(entry))
            except OSError:
                continue
            if limit > 0 and len(found) >= limit:
                return found
    return found


def _candidates_help(suffix: str = ".bin", directory: Optional[Any] = None) -> str:
    try:
        items = list_backup_candidates(directory, suffix=suffix)
    except Exception:  # noqa: BLE001
        items = []
    if not items:
        return "当前目录/out/ 未发现候选文件，请手动输入路径"
    shown = "、".join(items[:4])
    if len(items) > 4:
        shown += "…"
    return f"候选（当前目录/out/）: {shown}；也可手动输入路径"


def _source_candidates_help() -> str:
    try:
        bins = list_backup_candidates(suffix=".bin", limit=3)
        jsons = list_backup_candidates(suffix=".json", limit=3)
    except Exception:  # noqa: BLE001
        bins, jsons = [], []
    parts: List[str] = []
    if bins:
        parts.append(".bin 候选: " + "、".join(bins))
    if jsons:
        parts.append(".json 候选: " + "、".join(jsons))
    if not parts:
        return "当前目录/out/ 未发现 .bin/.json 候选，请手动输入路径"
    return "；".join(parts) + "；也可手动输入完整路径"


# ---------------------------------------------------------------------------
# 路径/参数校验
# ---------------------------------------------------------------------------
def _expand_path_text(raw: Any) -> str:
    if raw is None:
        return ""
    text = str(raw).strip()
    if not text:
        return ""
    try:
        return os.path.expanduser(text)
    except Exception:  # noqa: BLE001
        return text


def _same_path(a: str, b: str) -> bool:
    try:
        if os.path.exists(a) and os.path.exists(b):
            return os.path.samefile(a, b)
    except OSError:
        pass
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except OSError:
        return os.path.abspath(a) == os.path.abspath(b)


def validate_input_file(
    path: Any,
    *,
    suffix: Optional[str] = None,
    label: str = "文件",
) -> str:
    """校验输入文件非空、扩展名正确且存在且为普通文件。"""
    text = _expand_path_text(path)
    if not text:
        raise OfflineValidationError(f"{label}不能为空。")
    if suffix is not None:
        try:
            actual_suffix = Path(text).suffix.lower()
        except Exception:  # noqa: BLE001
            actual_suffix = ""
        if actual_suffix != suffix.lower():
            raise OfflineValidationError(f"{label}扩展名必须为 {suffix}: {text}")
    try:
        candidate = Path(text)
        if not candidate.exists():
            raise OfflineValidationError(f"{label}不存在: {text}")
        if not candidate.is_file():
            raise OfflineValidationError(f"{label}不是普通文件: {text}")
    except OfflineValidationError:
        raise
    except OSError as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise OfflineValidationError(f"无法检查{label} {text}: {reason}") from None
    return text


def validate_output_path(
    path: Any,
    *,
    label: str = "输出文件",
    suffix: Optional[str] = None,
    inputs: Iterable[str] = (),
) -> Tuple[str, bool]:
    """校验输出路径并返回 ``(规范化路径, 是否已存在)``。

    - 非空、扩展名（可选）、父目录存在、不是目录/符号链接；
    - 不得与任何输入文件指向同一路径（防止覆盖备份）。
    """
    text = _expand_path_text(path)
    if not text:
        raise OfflineValidationError(f"{label}不能为空。")
    if suffix is not None:
        try:
            actual_suffix = Path(text).suffix.lower()
        except Exception:  # noqa: BLE001
            actual_suffix = ""
        if actual_suffix != suffix.lower():
            raise OfflineValidationError(f"{label}扩展名必须为 {suffix}: {text}")
    exists = False
    try:
        st = os.lstat(text)
        exists = True
    except FileNotFoundError:
        st = None
    except OSError as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise OfflineValidationError(f"无法检查{label} {text}: {reason}") from None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise OfflineValidationError(f"拒绝写入符号链接{label}: {text}")
        if stat.S_ISDIR(st.st_mode):
            raise OfflineValidationError(f"{label}路径是目录: {text}")
    parent = Path(text).parent
    try:
        if not parent.exists():
            raise OfflineValidationError(f"{label}的父目录不存在: {parent}")
        if not parent.is_dir():
            raise OfflineValidationError(f"{label}的父路径不是目录: {parent}")
    except OfflineValidationError:
        raise
    except OSError as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise OfflineValidationError(
            f"无法检查{label}的父目录 {parent}: {reason}"
        ) from None
    for item in inputs:
        if item and _same_path(text, str(item)):
            raise OfflineValidationError(f"{label}不能与输入文件相同: {text}")
    return text, exists


def parse_optional_int(
    raw: Any,
    *,
    label: str,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> Optional[int]:
    """解析可选整数（空值/None 返回 None），并做范围校验。"""
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise OfflineValidationError(f"{label}必须是整数。")
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip()
        if text == "":
            return None
        try:
            value = int(text, 10)
        except (TypeError, ValueError):
            raise OfflineValidationError(f"{label}必须是整数。") from None
    if min_value is not None and max_value is not None:
        if not (min_value <= value <= max_value):
            raise OfflineValidationError(
                f"{label}必须在 {min_value}-{max_value} 之间。"
            )
    elif min_value is not None and value < min_value:
        if min_value == 0:
            raise OfflineValidationError(f"{label}必须是非负整数。")
        raise OfflineValidationError(f"{label}必须不小于 {min_value}。")
    elif max_value is not None and value > max_value:
        raise OfflineValidationError(f"{label}必须不大于 {max_value}。")
    return value


# ---------------------------------------------------------------------------
# 退出码中文解释
# ---------------------------------------------------------------------------
def describe_extract_exit(returncode: int) -> str:
    return _EXTRACT_EXIT_HINTS.get(int(returncode), "未知错误")


def describe_import_exit(returncode: int) -> str:
    return _IMPORT_EXIT_HINTS.get(int(returncode), "未知错误")


def describe_pin_audit_exit(returncode: int) -> str:
    return _PIN_AUDIT_EXIT_HINTS.get(int(returncode), "未知退出码")


# ---------------------------------------------------------------------------
# 表单/结果辅助
# ---------------------------------------------------------------------------
def _form_text(values: Mapping[str, Any], key: str, default: str = "") -> str:
    raw = values.get(key, default)
    if raw is None:
        return ""
    return str(raw).strip()


def _form_bool(values: Mapping[str, Any], key: str, default: bool = False) -> bool:
    raw = values.get(key, default)
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return False
    if isinstance(raw, (int, float)):
        return bool(raw)
    return str(raw).strip().lower() in ("1", "true", "yes", "y", "是", "on")


def _result_returncode(result: Any) -> int:
    try:
        return int(getattr(result, "returncode", -1))
    except Exception:  # noqa: BLE001
        return -1


def _result_error(result: Any) -> str:
    if result is None:
        return ""
    try:
        error = getattr(result, "error", None)
    except Exception:  # noqa: BLE001
        return ""
    if not error:
        return ""
    return _safe_text(error, max_length=240)


def _backend_helper(app: Any, name: str, fallback: Any) -> Any:
    backend = getattr(app, "backend", None) if app is not None else None
    fn = getattr(backend, name, None) if backend is not None else None
    if callable(fn):
        return fn
    return fallback


def _append_detail(message: str, detail: str) -> str:
    if not detail or detail in message:
        return message
    return f"{message}；{detail}"


# ---------------------------------------------------------------------------
# 屏幕
# ---------------------------------------------------------------------------
class OfflineToolsScreen(MenuScreen):
    """离线工具 / 安全审计菜单屏幕。"""

    title = MENU_LABEL
    footer = "↑↓ 选择  Enter 打开  q/Esc 返回  Ctrl-C 退出"

    def __init__(self, app: Any = None) -> None:
        super().__init__(app, MENU_LABEL)
        self.pin_audit_status: Any = None
        self.pin_audit_probe_error = ""
        self.add_item(
            {
                "label": "Flash 结构查看（--structure-only，只读、不含 secret/私钥）",
                "action": self.action_extract_structure,
                "description": (
                    "只读解析 .bin 结构/容器概要，不需要 PIN，结果可安全显示。"
                ),
            }
        )
        self.add_item(
            {
                "label": "Flash 提取凭据（输出含私钥/secret；PIN 在终端隐藏输入）",
                "action": self.action_extract_credentials,
                "description": (
                    "必须指定 -o 输出路径（强制 0600）；交互运行，输出不进入 TUI 日志。"
                ),
            }
        )
        self.add_item(
            {
                "label": "跨设备凭据迁移（备份/JSON → patched.bin / uf2）",
                "action": self.action_import,
                "description": (
                    "仅可恢复到制作 target 备份的同一块新设备；不自动执行恢复。"
                ),
            }
        )
        self.add_item(
            {
                "label": "PIN 离线审计（仅限自有/已授权备份）",
                "action": self.action_pin_audit,
                "description": (
                    "只读离线审计；找到的 PIN 仅显示在终端，不写入 TUI 日志。"
                ),
            }
        )
        self._audit_item_index = len(self.items)
        self.add_item(
            {
                "label": "PIN 审计后端状态（按 Enter 刷新）",
                "action": self.action_probe_pin_audit,
                "description": (
                    "调用后端 probe_pin_audit() 显示 picokey-pin-audit 版本与 sha256 后端。"
                ),
            }
        )

    # -- 屏幕生命周期 --
    def on_enter(self) -> None:
        self.refresh_pin_audit_status(notify=False)

    # -- 后端探测摘要 --
    def refresh_pin_audit_status(self, *, notify: bool = False) -> str:
        backend = getattr(self.app, "backend", None) if self.app is not None else None
        probe = getattr(backend, "probe_pin_audit", None) if backend is not None else None
        self.pin_audit_status = None
        self.pin_audit_probe_error = ""
        if not callable(probe):
            self.pin_audit_probe_error = "后端不支持 PIN 审计探测（probe_pin_audit 不可用）。"
        else:
            try:
                self.pin_audit_status = probe()
            except KeyboardInterrupt:
                raise
            except Exception as exc:  # noqa: BLE001
                self.pin_audit_probe_error = (
                    _safe_text(exc, max_length=240) or "PIN 审计后端探测失败。"
                )
        summary = self.pin_audit_summary()
        try:
            item = self.items[self._audit_item_index]
            item["label"] = f"PIN 审计后端: {summary}（按 Enter 刷新）"
        except Exception:  # noqa: BLE001
            pass
        if notify:
            if self._pin_audit_ok():
                self._notify(f"PIN 审计后端：{summary}", "info")
            else:
                self._notify(f"PIN 审计后端不可用：{summary}", "error")
        return summary

    def _pin_audit_ok(self) -> bool:
        status = self.pin_audit_status
        if status is None:
            return False
        try:
            return bool(getattr(status, "ok", False))
        except Exception:  # noqa: BLE001
            return False

    def pin_audit_summary(self) -> str:
        status = self.pin_audit_status
        if status is None:
            return self.pin_audit_probe_error or "未探测"
        if self._pin_audit_ok():
            version = _safe_text(getattr(status, "version", "") or "未知", max_length=80)
            backend = _safe_text(
                getattr(status, "backend", "") or "unknown", max_length=40
            )
            return f"picokey-pin-audit {version}（sha256: {backend}）"
        error = _safe_text(getattr(status, "error", "") or "", max_length=200)
        return error or self.pin_audit_probe_error or "不可用"

    def action_probe_pin_audit(self) -> None:
        try:
            self.refresh_pin_audit_status(notify=True)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify(
                "PIN 审计后端探测失败：" + (_safe_text(exc) or "未知错误"), "error"
            )

    # -- 通用调用辅助 --
    def _app_method(self, name: str) -> Any:
        app = self.app
        fn = getattr(app, name, None) if app is not None else None
        if not callable(fn):
            raise TuiError(f"应用不支持 {name} 操作。")
        return fn

    def _prompt_form(
        self, title: str, fields: List[FieldSpec]
    ) -> Optional[Dict[str, Any]]:
        fn = self._app_method("prompt_form")
        result = fn(title, fields)
        if result is None:
            self._notify("已取消。", "info")
            return None
        if not isinstance(result, Mapping):
            self._notify("表单返回格式无效。", "error")
            return None
        return dict(result)

    def _confirm(self, title: str, message: str) -> bool:
        fn = self._app_method("confirm")
        return bool(fn(title, message))

    def _run_external(
        self, argv: List[str], *, interactive: bool, capture: bool
    ) -> Any:
        fn = self._app_method("run_external")
        return fn(argv, interactive=interactive, capture=capture)

    def _show_text(self, title: str, text: str) -> None:
        cleaned = redact_text(clean_text(text, max_length=200000))
        push = getattr(self.app, "push", None) if self.app is not None else None
        if callable(push):
            try:
                push(TextViewScreen(self.app, title=title, text=cleaned))
                return
            except Exception:  # noqa: BLE001
                pass
        first = ""
        for line in cleaned.splitlines():
            if line.strip():
                first = line.strip()
                break
        self._notify(f"{title}：{first[:120] or '（无输出）'}", "info")

    def _guard(self, action_label: str, func: Any) -> None:
        try:
            func()
        except KeyboardInterrupt:
            raise
        except OfflineValidationError as exc:
            self._notify(_safe_text(exc, max_length=300), "error")
        except Exception as exc:  # noqa: BLE001
            detail = _safe_text(exc, max_length=240) or type(exc).__name__
            self._notify(f"{action_label}失败：{detail}", "error")

    # -- 1) Flash 结构查看 --
    def action_extract_structure(self) -> None:
        self._guard("Flash 结构查看", self._do_extract_structure)

    def _do_extract_structure(self) -> None:
        fields = [
            FieldSpec(
                name="backup",
                label="备份 .bin 路径",
                kind="text",
                help=_candidates_help(".bin"),
            ),
            FieldSpec(
                name="json",
                label="以 JSON 输出结构摘要",
                kind="bool",
                default=False,
            ),
        ]
        values = self._prompt_form("Flash 结构查看（只读，不读取 secret）", fields)
        if values is None:
            return
        backup = validate_input_file(
            _form_text(values, "backup"), suffix=".bin", label="备份文件"
        )
        json_output = _form_bool(values, "json", False)
        builder = _backend_helper(self.app, "extract_argv", extract_argv)
        try:
            argv = builder(backup, structure_only=True, json_output=json_output)
        except ValueError as exc:
            raise OfflineValidationError(
                "构建 Flash 结构查看命令失败：" + str(exc)
            ) from None
        result = self._run_external(argv, interactive=False, capture=True)
        if result is None:
            self._notify("Flash 结构查看失败：没有返回结果。", "error")
            return
        rc = _result_returncode(result)
        error = _result_error(result)
        if rc != 0 or error:
            message = f"Flash 结构查看失败（退出码 {rc}）：{describe_extract_exit(rc)}"
            self._notify(_append_detail(message, error), "error")
            return
        try:
            raw_output = getattr(result, "stdout", "") or ""
        except Exception:  # noqa: BLE001
            raw_output = ""
        text = redact_text(clean_text(raw_output))
        if not text.strip():
            text = "（工具未返回结构概要输出）"
        self._show_text("Flash 结构概要（非敏感）", text)
        self._notify("Flash 结构查看完成（退出码 0，不含 secret/私钥）。", "info")

    # -- 2) Flash 凭据提取 --
    def action_extract_credentials(self) -> None:
        self._guard("Flash 凭据提取", self._do_extract_credentials)

    def _do_extract_credentials(self) -> None:
        fields = [
            FieldSpec(
                name="backup",
                label="备份 .bin 路径",
                kind="text",
                help=_candidates_help(".bin"),
            ),
            FieldSpec(
                name="output",
                label="输出文件 -o 路径（必填，强制 0600）",
                kind="text",
                help="输出包含私钥/TOTP secret，请使用可信离线位置",
            ),
            FieldSpec(
                name="json",
                label="以 JSON 输出",
                kind="bool",
                default=False,
            ),
        ]
        values = self._prompt_form("Flash 提取凭据（输出含私钥/secret）", fields)
        if values is None:
            return
        backup = validate_input_file(
            _form_text(values, "backup"), suffix=".bin", label="备份文件"
        )
        output, output_exists = validate_output_path(
            _form_text(values, "output"),
            label="输出文件",
            inputs=(backup,),
        )
        json_output = _form_bool(values, "json", False)
        builder = _backend_helper(self.app, "extract_argv", extract_argv)
        try:
            argv = builder(
                backup,
                structure_only=False,
                output=output,
                json_output=json_output,
            )
        except ValueError as exc:
            raise OfflineValidationError(
                "构建 Flash 凭据提取命令失败：" + str(exc)
            ) from None
        warning = "\n".join(
            [
                "高敏感操作警告（Flash 凭据提取）：",
                f"- 备份文件: {backup}",
                f"- 输出文件: {output}",
                "- FIDO PIN 将在接下来的终端界面中隐藏输入（不回显、不进入 argv/环境变量/日志）；",
                "- 输出文件包含私钥/TOTP/HOTP secret 等敏感信息，工具会强制 0600，请仅保存在离线可信介质；",
                "- 运行期间 TUI 不会捕获或记录命令输出。",
            ]
        )
        if not self._confirm("确认提取 Flash 凭据", warning):
            self._notify("已取消 Flash 凭据提取。", "info")
            return
        if output_exists:
            if not self._confirm(
                "输出文件已存在",
                f"输出文件已存在：{output}\n继续将覆盖该文件（仍为 0600），是否继续？",
            ):
                self._notify("已取消 Flash 凭据提取（未覆盖已有输出）。", "info")
                return
        result = self._run_external(argv, interactive=True, capture=False)
        if result is None:
            self._notify("Flash 凭据提取失败：没有返回结果。", "error")
            return
        rc = _result_returncode(result)
        error = _result_error(result)
        if rc == 0 and not error:
            self._notify(
                f"Flash 凭据提取命令已结束（退出码 0）；输出文件: {output}"
                "（请确认权限 0600，内含敏感凭据，仅限离线妥善保管）。",
                "warn",
            )
            return
        message = f"Flash 凭据提取失败（退出码 {rc}）：{describe_extract_exit(rc)}"
        self._notify(_append_detail(message, error), "error")

    # -- 3) 跨设备凭据迁移 --
    def action_import(self) -> None:
        self._guard("跨设备凭据迁移", self._do_import)

    def _do_import(self) -> None:
        fields = [
            FieldSpec(
                name="source_type",
                label="源类型",
                kind="choice",
                choices=("from-backup", "from-json"),
                default="from-backup",
                help="from-backup: 旧设备整片备份 .bin；from-json: flash-extract 导出的 JSON",
            ),
            FieldSpec(
                name="source_path",
                label="源 .bin 或 .json 路径",
                kind="text",
                help=_source_candidates_help(),
            ),
            FieldSpec(
                name="target_backup",
                label="目标新设备备份 .bin 路径",
                kind="text",
                help=_candidates_help(".bin"),
            ),
            FieldSpec(
                name="only",
                label="迁移范围 --only",
                kind="choice",
                choices=("all", "resident", "oath"),
                default="all",
            ),
            FieldSpec(
                name="output",
                label="输出 patched.bin 路径（必填）",
                kind="text",
            ),
            FieldSpec(
                name="uf2",
                label="可选输出 patched.uf2 路径（留空不生成）",
                kind="text",
            ),
            FieldSpec(
                name="dry_run",
                label="仅校验/自检（--dry-run，不写输出）",
                kind="bool",
                default=False,
            ),
        ]
        values = self._prompt_form("跨设备凭据迁移（输出敏感，不自动恢复）", fields)
        if values is None:
            return
        source_raw_type = _form_text(values, "source_type", "from-backup").lower()
        if source_raw_type in ("from-backup", "backup", "--from-backup", "bin"):
            source_kind = "backup"
        elif source_raw_type in ("from-json", "json", "--from-json"):
            source_kind = "json"
        else:
            raise OfflineValidationError("源类型只能是 from-backup 或 from-json。")
        source_input = _form_text(values, "source_path")
        if source_kind == "backup":
            source_path = validate_input_file(
                source_input, suffix=".bin", label="源设备备份文件"
            )
            from_backup: Optional[str] = source_path
            from_json: Optional[str] = None
        else:
            source_path = validate_input_file(
                source_input, suffix=".json", label="源凭据 JSON 文件"
            )
            from_backup = None
            from_json = source_path
        target_backup = validate_input_file(
            _form_text(values, "target_backup"),
            suffix=".bin",
            label="目标设备备份文件",
        )
        if from_backup and _same_path(from_backup, target_backup):
            raise OfflineValidationError("源设备备份与目标设备备份不能是同一个文件。")
        only = _form_text(values, "only", "all").lower() or "all"
        if only not in ("all", "resident", "oath"):
            raise OfflineValidationError("--only 只能是 all、resident 或 oath。")
        output, output_exists = validate_output_path(
            _form_text(values, "output"),
            label="输出 patched.bin",
            suffix=".bin",
            inputs=tuple(p for p in (from_backup, from_json, target_backup) if p),
        )
        uf2_raw = _form_text(values, "uf2")
        uf2: Optional[str] = None
        uf2_exists = False
        if uf2_raw:
            uf2, uf2_exists = validate_output_path(
                uf2_raw,
                label="输出 patched.uf2",
                suffix=".uf2",
                inputs=tuple(
                    p
                    for p in (from_backup, from_json, target_backup, output)
                    if p
                ),
            )
        dry_run = _form_bool(values, "dry_run", False)
        builder = _backend_helper(self.app, "import_argv", import_argv)
        try:
            argv = builder(
                from_backup=from_backup,
                from_json=from_json,
                target_backup=target_backup,
                output=output,
                uf2=uf2,
                only=only,
                dry_run=dry_run,
            )
        except ValueError as exc:
            raise OfflineValidationError(
                "构建跨设备迁移命令失败：" + str(exc)
            ) from None
        mode_text = (
            "（--dry-run：只做校验与自检，不写入输出文件）" if dry_run else ""
        )
        warning_lines = [
            "强警告（跨设备凭据迁移）：",
            f"- 源: {source_path}"
            f"（{'旧设备备份' if source_kind == 'backup' else '凭据 JSON'}）",
            f"- 目标备份: {target_backup}",
            f"- 输出 patched.bin: {output}"
            + (f"；输出 patched.uf2: {uf2}" if uf2 else ""),
            f"- 迁移范围 --only: {only}{mode_text}",
            "- 仅可将结果恢复到制作目标备份的【同一块新设备】；",
            "- 输出敏感文件（含私钥/TOTP secret/凭据数据）强制 0600，请离线妥善保管；",
            "- 运行中会在终端隐藏提示输入旧设备 FIDO PIN、目标设备 FIDO PIN，"
            "可能还有目标 OATH access code（不进入 argv/环境变量/日志）；",
            "- 本操作不会自动执行 picokey-flash-restore；迁移后请自行确认再恢复。",
            "- TUI 不捕获、不记录命令输出。",
        ]
        if not self._confirm("确认跨设备凭据迁移", "\n".join(warning_lines)):
            self._notify("已取消跨设备凭据迁移。", "info")
            return
        if not dry_run:
            for label, path, exists in (
                ("patched.bin", output, output_exists),
                ("patched.uf2", uf2, uf2_exists),
            ):
                if exists and path:
                    if not self._confirm(
                        "输出文件已存在",
                        f"{label} 已存在：{path}\n继续将覆盖该文件（0600），是否继续？",
                    ):
                        self._notify(
                            f"已取消跨设备凭据迁移（未覆盖 {label}）。", "info"
                        )
                        return
        result = self._run_external(argv, interactive=True, capture=False)
        if result is None:
            self._notify("跨设备凭据迁移失败：没有返回结果。", "error")
            return
        rc = _result_returncode(result)
        error = _result_error(result)
        if rc == 0 and not error:
            if dry_run:
                message = (
                    "跨设备凭据迁移自检完成（退出码 0；--dry-run 未写入输出文件）。"
                )
                self._notify(message, "info")
            else:
                message = f"跨设备凭据迁移完成（退出码 0）；输出: {output}（0600）"
                if uf2:
                    message += f"，{uf2}（0600）"
                message += (
                    "；未自动执行恢复，请自行确认后使用 picokey-flash-restore。"
                )
                self._notify(message, "warn")
            return
        message = f"跨设备凭据迁移失败（退出码 {rc}）：{describe_import_exit(rc)}"
        self._notify(_append_detail(message, error), "error")

    # -- 4) PIN 离线审计 --
    def action_pin_audit(self) -> None:
        self._guard("PIN 离线审计", self._do_pin_audit)

    def _resolve_pin_audit_binary(self) -> Tuple[Optional[str], str]:
        backend = getattr(self.app, "backend", None) if self.app is not None else None
        if backend is not None:
            require = getattr(backend, "require_script", None)
            if callable(require):
                try:
                    path = require("picokey-pin-audit")
                    if path:
                        return str(path), ""
                    return (
                        None,
                        "未找到 picokey-pin-audit（可运行 ./scripts/build-pin-audit.sh "
                        "或 ./scripts/install.sh）。",
                    )
                except KeyboardInterrupt:
                    raise
                except Exception as exc:  # noqa: BLE001
                    return None, _safe_text(exc, max_length=240) or (
                        "未找到 picokey-pin-audit。"
                    )
            find = getattr(backend, "find_script", None)
            if callable(find):
                try:
                    result = find("picokey-pin-audit")
                except KeyboardInterrupt:
                    raise
                except Exception as exc:  # noqa: BLE001
                    return None, _safe_text(exc, max_length=240) or (
                        "定位 picokey-pin-audit 失败。"
                    )
                if isinstance(result, tuple) and len(result) >= 2:
                    path, error = result[0], result[1]
                    if path:
                        return str(path), ""
                    return None, _safe_text(error, max_length=240) or (
                        "未找到 picokey-pin-audit。"
                    )
        try:
            path, error = find_script("picokey-pin-audit")
        except Exception as exc:  # noqa: BLE001
            return None, _safe_text(exc, max_length=240) or (
                "定位 picokey-pin-audit 失败。"
            )
        if path:
            return str(path), ""
        return None, _safe_text(error, max_length=240) or (
            "未找到 picokey-pin-audit。"
        )

    def _do_pin_audit(self) -> None:
        summary = self.refresh_pin_audit_status(notify=False)
        if not self._pin_audit_ok():
            self._notify(f"PIN 审计不可用：{summary or 'PIN 审计后端不可用。'}", "error")
            return
        self._notify(f"PIN 审计后端：{summary}", "info")
        fields = [
            FieldSpec(
                name="backup",
                label="备份 .bin 路径（仅限自有/已授权）",
                kind="text",
                help="不预填路径；请输入自有或已获得明确授权的备份文件",
            ),
            FieldSpec(
                name="threads",
                label="线程数 --threads（可选，1-256）",
                kind="text",
                help="留空则使用程序默认值",
            ),
            FieldSpec(
                name="start",
                label="起始编号 --start（可选，非负整数）",
                kind="text",
                help="留空则不传 --start",
            ),
            FieldSpec(
                name="end",
                label="结束编号 --end（可选，非负整数）",
                kind="text",
                help="留空则不传 --end；需不小于 --start",
            ),
        ]
        values = self._prompt_form("PIN 离线审计（仅限自有/已授权备份）", fields)
        if values is None:
            return
        backup = validate_input_file(
            _form_text(values, "backup"), suffix=".bin", label="备份文件"
        )
        threads = parse_optional_int(
            values.get("threads"), label="线程数", min_value=1, max_value=256
        )
        start = parse_optional_int(values.get("start"), label="起始编号", min_value=0)
        end = parse_optional_int(values.get("end"), label="结束编号", min_value=0)
        if start is not None and end is not None and start > end:
            raise OfflineValidationError(
                "起始编号（--start）不能大于结束编号（--end）。"
            )
        binary, find_error = self._resolve_pin_audit_binary()
        if not binary:
            raise OfflineValidationError(
                find_error or "未找到 picokey-pin-audit 可执行文件。"
            )
        builder = _backend_helper(self.app, "pin_audit_argv", pin_audit_argv)
        try:
            argv = builder(binary, backup, threads=threads, start=start, end=end)
        except ValueError as exc:
            raise OfflineValidationError(
                "构建 PIN 审计命令失败：" + str(exc)
            ) from None
        param_parts: List[str] = []
        if threads is not None:
            param_parts.append(f"--threads {threads}")
        if start is not None:
            param_parts.append(f"--start {start}")
        if end is not None:
            param_parts.append(f"--end {end}")
        param_text = "、".join(param_parts) if param_parts else "使用默认搜索范围/线程数"
        warning = "\n".join(
            [
                "强警告（PIN 离线审计）：",
                f"- 后端: {summary}",
                f"- 备份文件: {backup}",
                f"- 参数: {param_text}",
                "- 仅限对您自有或已获得明确授权的备份执行 PIN 审计；",
                "- 找到的 PIN 会以明文输出到终端（属敏感信息），TUI 不会捕获或写入日志/文件；",
                "- 工具只读备份文件，不连接设备、不写入备份；请勿对他人备份使用；",
                "- 审计为交互式终端进程，可能长时间占用 CPU（Ctrl-C 可中断，退出码 130）。",
            ]
        )
        if not self._confirm("确认执行 PIN 离线审计", warning):
            self._notify("已取消 PIN 离线审计。", "info")
            return
        result = self._run_external(argv, interactive=True, capture=False)
        if result is None:
            self._notify("PIN 离线审计失败：没有返回结果。", "error")
            return
        rc = _result_returncode(result)
        error = _result_error(result)
        if rc in (0, 2, 130):
            hint = describe_pin_audit_exit(rc)
            level = "warn" if rc in (0, 130) else "info"
            self._notify(f"PIN 离线审计：{hint}（退出码 {rc}）。", level)
            return
        message = f"PIN 离线审计失败（退出码 {rc}）：{describe_pin_audit_exit(rc)}"
        self._notify(_append_detail(message, error), "error")


def build_screen(app: Any) -> OfflineToolsScreen:
    """构建离线工具 / 安全审计屏幕。"""
    return OfflineToolsScreen(app)
