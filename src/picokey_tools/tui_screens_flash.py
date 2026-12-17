"""备份 / 恢复 / 刷固件屏幕。

三个向导全部需要用户显式触发并确认，外部脚本一律通过
``app.run_external(interactive=True, capture=False)`` 在交互终端中运行：
- ``picokey-flash-backup``：手动进入 BOOTSEL 后导出整片 Flash；
- ``picokey-flash-restore``：不传 ``-y``，让脚本自身再次要求输入 ``RESTORE``；
- ``flash-firmware.sh``：手动进入 BOOTSEL 后写入 UF2 固件。

本模块不在顶层导入 ``curses``/``fido2``/``smartcard``；不读取备份文件内容、
不捕获/记录脚本的敏感输出、不扫描当前目录与 ``out/`` 之外的目录、也不自动
执行任何设备操作。
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .tui_backend import (
    CommandResult,
    FieldSpec,
    backup_argv,
    clean_text,
    firmware_argv,
    redact_text,
    restore_argv,
)
from .tui_ui import Screen, layout_for

__all__ = [
    "BOOTSEL_STEPS",
    "Candidate",
    "FlashScreen",
    "MANUAL_CHOICE",
    "MENU_LABEL",
    "build_screen",
    "format_candidate_line",
    "format_mtime",
    "format_size",
    "scan_backup_candidates",
    "scan_firmware_candidates",
    "scan_restore_candidates",
    "validate_backup_output",
    "validate_uf2_path",
]

MENU_LABEL = "备份 / 恢复 / 刷固件"

BACKUP_SCRIPT = "picokey-flash-backup"
RESTORE_SCRIPT = "picokey-flash-restore"
FIRMWARE_SCRIPT = "flash-firmware.sh"

MANUAL_CHOICE = "（手动输入路径）"

BOOTSEL_STEPS: Tuple[str, ...] = (
    "手动进入 BOOTSEL 步骤：",
    "  1. 拔下设备",
    "  2. 按住 BOOTSEL/BOOT 键",
    "  3. 插上 USB",
    "  4. 出现 RPI-RP2 后松开按键",
    "脚本会自动等待检测到设备（按 Ctrl-C 取消）。",
)

_BACKUP_SUFFIXES = (".uf2", ".bin")
_RESTORE_SUFFIXES = (".uf2",)
_FIRMWARE_SUFFIXES = (".uf2",)

_MAX_PREVIEW = 4


# ---------------------------------------------------------------------------
# 候选文件扫描 / 显示（只扫描当前目录与 out/，不读取文件内容）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Candidate:
    path: Path
    size: int
    mtime: float
    location: str = ""

    @property
    def display(self) -> str:
        return str(self.path)

    @property
    def name(self) -> str:
        return self.path.name


def format_size(size: Any) -> str:
    try:
        value = int(size)
    except (TypeError, ValueError):
        return "?"
    if value < 0:
        return "?"
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KiB"
    if value < 1024 * 1024 * 1024:
        return f"{value / (1024 * 1024):.1f} MiB"
    return f"{value / (1024 * 1024 * 1024):.1f} GiB"


def format_mtime(mtime: Any) -> str:
    try:
        value = float(mtime)
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(value))
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def format_candidate_line(candidate: Candidate) -> str:
    return (
        f"{candidate.path}  {format_size(candidate.size)}  "
        f"{format_mtime(candidate.mtime)}"
    )


def _scan_directory(
    directory: Path,
    suffixes: Sequence[str],
    location: str,
) -> List[Candidate]:
    result: List[Candidate] = []
    try:
        entries = list(directory.iterdir())
    except OSError:
        return result
    for entry in entries:
        try:
            if not entry.is_file():
                continue
            if entry.suffix.lower() not in suffixes:
                continue
            stat_result = entry.stat()
        except OSError:
            continue
        result.append(
            Candidate(
                path=entry,
                size=int(stat_result.st_size),
                mtime=float(stat_result.st_mtime),
                location=location,
            )
        )
    return result


def _base_dir(base_dir: Optional[Any]) -> Path:
    if base_dir is None:
        return Path.cwd()
    return Path(base_dir)


def _scan_both(
    base_dir: Optional[Any],
    suffixes: Sequence[str],
) -> List[Candidate]:
    base = _base_dir(base_dir)
    items: List[Candidate] = []
    items.extend(_scan_directory(base, suffixes, "当前目录"))
    items.extend(_scan_directory(base / "out", suffixes, "out/"))
    items.sort(key=lambda c: (-c.mtime, str(c.path)))
    return items


def scan_restore_candidates(base_dir: Optional[Any] = None) -> List[Candidate]:
    """扫描当前目录与 out/ 下的 .uf2 候选（不递归、不读取内容）。"""
    return _scan_both(base_dir, _RESTORE_SUFFIXES)


def scan_firmware_candidates(base_dir: Optional[Any] = None) -> List[Candidate]:
    """仅扫描 out/*.uf2 固件候选（不递归、不读取内容）。"""
    base = _base_dir(base_dir)
    items = _scan_directory(base / "out", _FIRMWARE_SUFFIXES, "out/")
    items.sort(key=lambda c: (-c.mtime, str(c.path)))
    return items


def scan_backup_candidates(base_dir: Optional[Any] = None) -> List[Candidate]:
    """扫描当前目录与 out/ 下的 .uf2/.bin 备份产物候选。"""
    return _scan_both(base_dir, _BACKUP_SUFFIXES)


# ---------------------------------------------------------------------------
# 路径校验（只做存在性/扩展名/类型检查，绝不读取文件内容）
# ---------------------------------------------------------------------------
def _as_base_path(raw: Any, base_dir: Optional[Any]) -> Path:
    path = Path(str(raw))
    if base_dir is not None and not path.is_absolute():
        path = _base_dir(base_dir) / path
    return path


def validate_uf2_path(
    raw: Any, base_dir: Optional[Any] = None
) -> Tuple[Optional[Path], str]:
    """校验 UF2 路径：非空、``.uf2`` 扩展名、存在且为普通文件。"""
    text = "" if raw is None else str(raw).strip()
    if not text:
        return None, "请输入 .uf2 文件路径（或从候选中选择）。"
    path = _as_base_path(text, base_dir)
    if path.suffix.lower() != ".uf2":
        return None, f"只接受 .uf2 文件：{text}"
    try:
        exists = path.exists()
        is_file = path.is_file() if exists else False
    except OSError as exc:
        return None, f"无法访问文件 {text}：{redact_text(clean_text(exc, max_length=200))}"
    if not exists:
        return None, f"文件不存在：{text}"
    if not is_file:
        return None, f"不是普通文件：{text}"
    return path, ""


def validate_backup_output(
    raw: Any, base_dir: Optional[Any] = None
) -> Tuple[Optional[Path], bool, str]:
    """校验备份输出路径。

    返回 ``(path, exists, error)``；输入为空表示由脚本自动命名，返回
    ``(None, False, "")``。输出路径不要求存在，但若指向目录或父目录不存在
    则报错；已存在的文件返回 exists=True 供调用方二次确认覆盖。
    """
    text = "" if raw is None else str(raw).strip()
    if not text:
        return None, False, ""
    path = _as_base_path(text, base_dir)
    try:
        exists = path.exists() or path.is_symlink()
        is_dir = path.is_dir()
        parent = path.parent
        parent_ok = parent.is_dir()
    except OSError as exc:
        return None, False, f"无法检查输出路径 {text}：{redact_text(clean_text(exc, max_length=200))}"
    if is_dir:
        return None, False, f"输出路径是目录，请指定文件路径：{text}"
    if not parent_ok:
        return None, False, f"输出目录不存在：{text}"
    return path, bool(exists), ""


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "y", "on", "是")


def _safe_detail(exc: Any, max_length: int = 200) -> str:
    try:
        text = redact_text(clean_text(exc, max_length=max_length))
    except Exception:
        text = exc.__class__.__name__
    return text.replace("\r", " ").replace("\n", " ").strip() or "未知错误"


class FlashScreen(Screen):
    """备份 / 恢复 / 刷固件主屏幕（三个向导入口 + 候选文件列表）。"""

    title = MENU_LABEL
    footer = "↑↓ 选择  Enter 打开  r 刷新候选  q/Esc 返回  Ctrl-C 退出"

    ITEMS: Tuple[Tuple[str, str, str], ...] = (
        (
            "backup",
            "BOOTSEL 备份",
            "导出整片 Flash（含 PIN/passkey/OATH）到 .uf2/.bin/.sha256；需手动进入 BOOTSEL。",
        ),
        (
            "restore",
            "从备份恢复",
            "整片覆盖设备 Flash（固件/PIN/passkey/OATH）；TUI 强确认后脚本还会要求输入 RESTORE。",
        ),
        (
            "firmware",
            "刷固件",
            "把 out/*.uf2 固件写入设备；会替换固件并可能影响数据，建议先备份。",
        ),
        (
            "refresh",
            "刷新候选文件",
            "重新扫描当前目录与 out/ 下的候选文件（不读取内容、不扫描其他目录）。",
        ),
    )

    def __init__(self, app: Any = None, base_dir: Optional[Any] = None) -> None:
        super().__init__(app, MENU_LABEL)
        self.base_dir = Path(base_dir) if base_dir is not None else None
        self.selected = 0
        self.restore_candidates: List[Candidate] = []
        self.firmware_candidates: List[Candidate] = []
        self.backup_candidates: List[Candidate] = []
        self.last_error = ""
        self.last_message = ""
        self._selected_line = 0
        self._candidate_choice_map: Dict[str, str] = {}

    # -- 屏幕协议 --
    def on_enter(self) -> None:
        self.refresh_candidates()
        self._set_status("备份/恢复/刷固件：不会自动执行任何设备操作，请选择向导。")

    def on_tick(self) -> None:
        pass

    def on_resize(self, height: Optional[int] = None, width: Optional[int] = None) -> None:
        pass

    def _current_base(self) -> Path:
        if self.base_dir is not None:
            return self.base_dir
        return Path.cwd()

    def refresh_candidates(self) -> None:
        base = self._current_base()
        self.restore_candidates = scan_restore_candidates(base)
        self.firmware_candidates = scan_firmware_candidates(base)
        self.backup_candidates = scan_backup_candidates(base)

    def refresh(self) -> None:
        """刷新候选文件列表（别名）。"""
        self.refresh_candidates()

    # -- 界面输出辅助 --
    def _set_error(self, text: Any) -> None:
        message = str(text)
        self.last_error = message
        self.last_message = ""
        self._notify(message, "error")

    def _set_success(self, text: Any) -> None:
        message = str(text)
        self.last_message = message
        self.last_error = ""
        self._notify(message, "success")

    def _prompt_form(self, title: str, fields: Sequence[FieldSpec]) -> Optional[Dict[str, Any]]:
        prompt = getattr(self.app, "prompt_form", None)
        if not callable(prompt):
            self._set_error("当前界面不支持表单输入，无法继续。")
            return None
        try:
            values = prompt(title, list(fields))
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._set_error(f"打开表单失败：{_safe_detail(exc)}")
            return None
        if values is None:
            return None
        if isinstance(values, dict):
            return values
        try:
            return dict(values)
        except Exception:  # noqa: BLE001
            self._set_error("表单返回数据格式无效。")
            return None

    def _confirm(
        self,
        title: str,
        message: str,
        *,
        require_text: Optional[str] = None,
    ) -> bool:
        confirm = getattr(self.app, "confirm", None)
        if not callable(confirm):
            self._set_error("当前界面不支持确认对话框。")
            return False
        try:
            if require_text is None:
                return bool(confirm(title, message))
            return bool(confirm(title, message, require_text=require_text))
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._set_error(f"确认对话框失败：{_safe_detail(exc)}")
            return False

    def _run_external(self, argv: Sequence[str]) -> Optional[CommandResult]:
        run = getattr(self.app, "run_external", None)
        if not callable(run):
            self._set_error("当前界面不支持运行外部命令，无法执行。")
            return None
        try:
            return run(list(argv), interactive=True, capture=False)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._set_error(f"运行外部命令失败：{_safe_detail(exc)}")
            return None

    def _find_script(self, name: str) -> Tuple[Optional[str], str]:
        backend = getattr(self.app, "backend", None)
        if backend is None:
            return None, f"后端不可用，无法定位脚本 {name}。"
        finder = getattr(backend, "find_script", None)
        if callable(finder):
            try:
                found = finder(name)
            except Exception as exc:  # noqa: BLE001
                return None, f"定位脚本 {name} 失败：{_safe_detail(exc)}"
            if isinstance(found, tuple) and len(found) >= 2:
                path, error = found[0], found[1]
            else:
                path = getattr(found, "path", None)
                error = getattr(found, "error", None)
            if path:
                return str(path), ""
            message = str(error) if error else f"未找到脚本 {name}"
            if name not in message:
                message = f"{message}（脚本 {name}）"
            return None, message
        require = getattr(backend, "require_script", None)
        if callable(require):
            try:
                path = require(name)
            except Exception as exc:  # noqa: BLE001
                message = _safe_detail(exc, max_length=300)
                if name not in message:
                    message = f"{message}（脚本 {name}）"
                return None, message
            if path:
                return str(path), ""
        return None, f"未找到脚本 {name}（后端不支持脚本定位）。"

    def _require_script(self, name: str) -> Tuple[Optional[str], str]:
        path, error = self._find_script(name)
        if path:
            return path, ""
        message = error or f"未找到脚本 {name}"
        if name == FIRMWARE_SCRIPT:
            hint = "可运行 ./scripts/install.sh 安装 flash-firmware.sh，或确认仓库 scripts/flash-firmware.sh 存在"
            if hint not in message and "install.sh" not in message:
                message = f"{message}；{hint}"
        return None, message

    @staticmethod
    def _result_succeeded(result: Any) -> bool:
        if result is None:
            return False
        if getattr(result, "error", None):
            return False
        try:
            return int(getattr(result, "returncode", -1)) == 0
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _result_returncode(result: Any) -> int:
        try:
            return int(getattr(result, "returncode", -1))
        except (TypeError, ValueError):
            return -1

    def _failure_text(self, action: str, result: Any) -> str:
        rc = self._result_returncode(result)
        # 只检查 error/stderr 中的关键词；绝不把 stdout/stderr 原文写入日志。
        raw_parts: List[str] = []
        for attr in ("error", "stderr"):
            value = getattr(result, attr, None)
            if isinstance(value, (bytes, bytearray)):
                raw_parts.append(bytes(value).decode("utf-8", "replace"))
            elif value:
                raw_parts.append(str(value))
        raw = "\n".join(raw_parts)
        low = raw.lower()
        if rc in (130, -2) or "keyboardinterrupt" in low or "已取消" in raw or "中断" in raw:
            if action == "恢复" and "restore" in low:
                return f"恢复已取消（脚本未收到 RESTORE 确认，退出码 {rc}）。"
            return f"{action}已取消或中断（退出码 {rc}）。"
        if "picotool" in low:
            return (
                f"{action}失败：未找到 picotool 或 picotool 执行失败，"
                f"请先运行 ./scripts/install-picotool.sh（退出码 {rc}）。"
            )
        hints = {
            "备份": "请查看终端提示，确认已手动进入 BOOTSEL 模式；若缺少 picotool 请运行 ./scripts/install-picotool.sh。",
            "恢复": "请查看终端提示，确认已输入 RESTORE 并手动进入 BOOTSEL 模式。",
            "刷固件": "请查看终端提示，确认已手动进入 BOOTSEL 模式且 RPI-RP2 挂载点可写。",
        }
        hint = hints.get(action, "请查看终端提示。")
        return f"{action}失败（退出码 {rc}）。{hint}"

    # -- UF2 表单 --
    def _prompt_uf2_form(
        self,
        title: str,
        candidates: Sequence[Candidate],
        *,
        candidate_label: str,
        candidate_help: str,
        path_help: str,
    ) -> Optional[Dict[str, Any]]:
        fields: List[FieldSpec] = []
        self._candidate_choice_map = {}
        if candidates:
            choices: List[str] = []
            for candidate in candidates:
                label = candidate.display
                choices.append(label)
                self._candidate_choice_map[label] = candidate.display
            choices.append(MANUAL_CHOICE)
            fields.append(
                FieldSpec(
                    name="candidate",
                    label=candidate_label,
                    kind="choice",
                    default=choices[0],
                    choices=choices,
                    help=candidate_help,
                )
            )
        fields.append(
            FieldSpec(
                name="path",
                label="手动输入 .uf2 路径",
                kind="text",
                default="",
                help=path_help,
            )
        )
        return self._prompt_form(title, fields)

    def _resolve_uf2_form(self, values: Dict[str, Any]) -> Tuple[Optional[str], str]:
        path_text = str(values.get("path") or "").strip()
        if path_text:
            return path_text, ""
        candidate = values.get("candidate")
        candidate_text = "" if candidate is None else str(candidate).strip()
        if candidate_text and candidate_text != MANUAL_CHOICE:
            mapped = self._candidate_choice_map.get(candidate_text, candidate_text)
            return mapped, ""
        return None, "请输入 .uf2 路径，或从候选中选择一个（不要选择“手动输入路径”后留空）。"

    # -- 向导 1：BOOTSEL 备份 --
    def start_backup_wizard(self) -> bool:
        """BOOTSEL 备份向导；真正执行了外部命令返回 True。"""
        self.last_error = ""
        fields = [
            FieldSpec(
                name="output",
                label="输出路径（可空=脚本自动命名）",
                kind="text",
                default="",
                help="留空则由脚本自动命名 picokey-flash-YYYYmmdd-HHMMSS.uf2；路径作为独立参数传给脚本。",
            ),
            FieldSpec(
                name="stay_bootsel",
                label="完成后保持 BOOTSEL 模式",
                kind="bool",
                default=False,
                help="不勾选时脚本备份完成后会自动重启设备回正常固件。",
            ),
        ]
        values = self._prompt_form("BOOTSEL 备份", fields)
        if values is None:
            self._notify("已取消备份。", "info")
            return False
        output_raw = str(values.get("output") or "").strip()
        stay_bootsel = _as_bool(values.get("stay_bootsel", False))
        if output_raw:
            _output_path, exists, error = validate_backup_output(
                output_raw, base_dir=self._current_base()
            )
            if error:
                self._set_error(error)
                return False
            output_display = output_raw
        else:
            exists = False
            output_display = "（由脚本自动命名）"
        if exists:
            if not self._confirm(
                "覆盖确认",
                f"输出文件已存在：{output_display}\n"
                "继续将覆盖该文件（以及同名 .bin/.sha256 文件）。是否继续？",
            ):
                self._notify("已取消备份（未覆盖已有文件）。", "info")
                return False
        message = "\n".join(
            [
                "即将备份整片 Flash（备份包含 PIN/passkey/OATH 等敏感数据，请妥善保管）。",
                f"输出：{output_display}",
                "完成后：" + ("保持 BOOTSEL 模式" if stay_bootsel else "脚本会自动重启回正常固件"),
                "",
                *BOOTSEL_STEPS,
                "",
                "确认后界面会挂起并把终端交给脚本（可手动进入 BOOTSEL，或按 Ctrl-C 取消）。",
                "输入 BACKUP 确认继续。",
            ]
        )
        if not self._confirm("确认 BOOTSEL 备份", message, require_text="BACKUP"):
            self._notify("已取消备份。", "info")
            return False
        script, error = self._require_script(BACKUP_SCRIPT)
        if not script:
            self._set_error(f"无法执行备份：{error}")
            return False
        try:
            argv = backup_argv(script, output_raw or None, stay_bootsel=stay_bootsel)
        except Exception as exc:  # noqa: BLE001
            self._set_error(f"构建备份命令失败：{_safe_detail(exc)}")
            return False
        result = self._run_external(argv)
        if result is None:
            return False
        if self._result_succeeded(result):
            self._set_success(
                f"备份完成（退出码 0），输出：{output_display}。"
                "备份包含 PIN/passkey/OATH 等敏感数据，请妥善保管。"
            )
            self.refresh_candidates()
            self._set_status("备份完成；候选文件已刷新。")
            return True
        self._set_error(self._failure_text("备份", result))
        return False

    # -- 向导 2：恢复 --
    def start_restore_wizard(self) -> bool:
        """从备份恢复向导（强确认 + 不传 -y）；执行了外部命令返回 True。"""
        self.last_error = ""
        self.refresh_candidates()
        values = self._prompt_uf2_form(
            "从备份恢复",
            self.restore_candidates,
            candidate_label="候选备份 .uf2（当前目录与 out/）",
            candidate_help="候选来自当前目录与 out/；仅显示文件路径，不读取备份内容。",
            path_help="可填写任意 .uf2 路径；填写时优先使用手动路径。",
        )
        if values is None:
            self._notify("已取消恢复。", "info")
            return False
        raw_path, error = self._resolve_uf2_form(values)
        if error:
            self._set_error(error)
            return False
        target, error = validate_uf2_path(raw_path, base_dir=self._current_base())
        if error:
            self._set_error(error)
            return False
        display = str(target)
        message = "\n".join(
            [
                "警告：恢复会用备份整片覆盖设备 Flash：",
                "  - 当前固件、PIN、passkey、OATH/OTP 都会被替换为备份中的内容；",
                "  - 需要手动进入 BOOTSEL 模式（脚本会自动等待检测到设备）；",
                "  - TUI 不会传 -y，脚本随后还会要求输入 RESTORE 再次确认。",
                f"备份文件：{display}",
                "",
                *BOOTSEL_STEPS,
                "",
                "输入 RESTORE 确认继续；按 Esc 取消。",
            ]
        )
        if not self._confirm("确认恢复（整片覆盖）", message, require_text="RESTORE"):
            self._notify("已取消恢复。", "info")
            return False
        script, error = self._require_script(RESTORE_SCRIPT)
        if not script:
            self._set_error(f"无法执行恢复：{error}")
            return False
        try:
            argv = restore_argv(script, display)
        except Exception as exc:  # noqa: BLE001
            self._set_error(f"构建恢复命令失败：{_safe_detail(exc)}")
            return False
        if "-y" in argv or "--yes" in argv:  # 防御：绝不跳过脚本自身确认
            self._set_error("内部错误：恢复命令不能包含 -y/--yes。")
            return False
        result = self._run_external(argv)
        if result is None:
            return False
        if self._result_succeeded(result):
            self._set_success("恢复完成，设备正在重启；请等待设备重新启动并重新连接。")
            self.refresh_candidates()
            self._set_status("恢复完成；设备正在重启。")
            return True
        self._set_error(self._failure_text("恢复", result))
        return False

    # -- 向导 3：刷固件 --
    def start_firmware_wizard(self) -> bool:
        """刷固件向导（警告替换固件/影响数据）；执行了外部命令返回 True。"""
        self.last_error = ""
        self.refresh_candidates()
        values = self._prompt_uf2_form(
            "刷固件",
            self.firmware_candidates,
            candidate_label="候选固件 out/*.uf2",
            candidate_help="候选仅来自 out/*.uf2；仅显示文件路径，不读取固件内容。",
            path_help="可填写任意 .uf2 路径；填写时优先使用手动路径。",
        )
        if values is None:
            self._notify("已取消刷固件。", "info")
            return False
        raw_path, error = self._resolve_uf2_form(values)
        if error:
            self._set_error(error)
            return False
        target, error = validate_uf2_path(raw_path, base_dir=self._current_base())
        if error:
            self._set_error(error)
            return False
        display = str(target)
        message = "\n".join(
            [
                "警告：刷固件会替换设备固件，并可能清空或影响设备数据（PIN/passkey/OATH/配置）。",
                "强烈建议先执行“BOOTSEL 备份”保存整片 Flash。",
                f"固件文件：{display}",
                "",
                *BOOTSEL_STEPS,
                "",
                "确认继续刷入固件？",
            ]
        )
        if not self._confirm("确认刷固件", message):
            self._notify("已取消刷固件。", "info")
            return False
        script, error = self._require_script(FIRMWARE_SCRIPT)
        if not script:
            self._set_error(f"无法刷固件：{error}")
            return False
        try:
            argv = firmware_argv(script, display)
        except Exception as exc:  # noqa: BLE001
            self._set_error(f"构建刷固件命令失败：{_safe_detail(exc)}")
            return False
        result = self._run_external(argv)
        if result is None:
            return False
        if self._result_succeeded(result):
            self._set_success(
                "固件写入流程已结束；如设备未自动重启，请重新插拔或手动重启设备。"
            )
            self._set_status("固件写入流程完成。")
            return True
        self._set_error(self._failure_text("刷固件", result))
        return False

    # -- 渲染 --
    def _append_preview(
        self,
        lines: List[str],
        candidates: Sequence[Candidate],
        limit: int = _MAX_PREVIEW,
    ) -> None:
        if not candidates:
            lines.append("  （无）")
            return
        for candidate in candidates[:limit]:
            lines.append("  " + format_candidate_line(candidate))
        if len(candidates) > limit:
            lines.append(f"  … 还有 {len(candidates) - limit} 个（按 r 刷新）")

    def build_lines(self) -> List[str]:
        lines: List[str] = [
            "所有设备操作都需显式确认；界面不会自动执行备份/恢复/刷机，也不读取备份内容。",
            "",
        ]
        self._selected_line = 0
        for idx, (_key, label, description) in enumerate(self.ITEMS):
            prefix = "> " if idx == self.selected else "  "
            if idx == self.selected:
                self._selected_line = len(lines)
            lines.append(prefix + label)
            if idx == self.selected:
                lines.append("    " + description)
        lines.append("")
        lines.append("恢复候选（当前目录与 out/ 的 .uf2）：")
        self._append_preview(lines, self.restore_candidates)
        lines.append("")
        lines.append("固件候选（out/*.uf2）：")
        self._append_preview(lines, self.firmware_candidates)
        lines.append("")
        lines.append("备份产物候选（当前目录与 out/ 的 .uf2/.bin）：")
        self._append_preview(lines, self.backup_candidates, limit=2)
        if self.last_message:
            lines.append("")
            lines.append("最近结果：" + self.last_message)
        return lines

    def render(self, win: Any) -> None:
        try:
            height, width = win.getmaxyx()
            layout = layout_for(int(height), int(width))
            body_h = max(1, layout.body_height)
        except Exception:
            body_h = 20
        lines = self.build_lines()
        if self._selected_line < self._scroll:
            self._scroll = self._selected_line
        elif self._selected_line >= self._scroll + body_h:
            self._scroll = self._selected_line - body_h + 1
        max_scroll = max(0, len(lines) - body_h)
        self._scroll = max(0, min(self._scroll, max_scroll))
        visible = lines[self._scroll : self._scroll + body_h]
        selected_visible: Optional[int] = None
        if self._scroll <= self._selected_line < self._scroll + body_h:
            selected_visible = self._selected_line - self._scroll
        self.draw_frame(
            win,
            visible,
            title=self.title,
            error=self.last_error or None,
            selected_line=selected_visible,
        )

    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k in ("q", "Q", "esc"):
            self.request_back()
            return
        if k in ("up", "k"):
            self.selected = (self.selected - 1) % len(self.ITEMS)
            self.last_error = ""
            return
        if k in ("down", "j"):
            self.selected = (self.selected + 1) % len(self.ITEMS)
            self.last_error = ""
            return
        if k == "home":
            self.selected = 0
            return
        if k == "end":
            self.selected = len(self.ITEMS) - 1
            return
        if k in ("r", "R"):
            self.refresh_candidates()
            self._notify(
                f"已刷新候选文件：恢复 {len(self.restore_candidates)} 个 .uf2，"
                f"固件 {len(self.firmware_candidates)} 个 .uf2。",
                "info",
            )
            return
        if k == "enter":
            action = self.ITEMS[self.selected][0]
            if action == "backup":
                self.start_backup_wizard()
            elif action == "restore":
                self.start_restore_wizard()
            elif action == "firmware":
                self.start_firmware_wizard()
            elif action == "refresh":
                self.refresh_candidates()
                self._notify(
                    f"已刷新候选文件：恢复 {len(self.restore_candidates)} 个 .uf2，"
                    f"固件 {len(self.firmware_candidates)} 个 .uf2。",
                    "info",
                )


def build_screen(app: Any, *, base_dir: Optional[Any] = None) -> Screen:
    """构建备份 / 恢复 / 刷固件屏幕（供主菜单装配）。"""
    return FlashScreen(app, base_dir=base_dir)
