"""picokey-tui curses UI 框架（curses 延迟导入/可注入 fake）。

本模块顶层不导入 ``curses``，也不导入 ``fido2``/``smartcard``；所有 curses
访问都通过延迟导入或可注入模块对象完成，因此 ``--help``、非 TTY 报错与逻辑
单元测试在缺少 curses 的环境中也可以运行。

公开契约（供屏幕模块使用）：
- ``FieldSpec``、``Screen``、``MenuScreen``、``FormScreen``、``ConfirmDialog``、
  ``TextViewScreen``、``App``、``TuiError``、``DashboardScreen``；
- 布局/文字辅助：``Layout``、``layout_for``、``display_width``、
  ``safe_truncate``、``wrap_text``、``init_colors``、``key_name``；
- ``App`` 方法：``push``/``pop``/``replace``/``notify``/``set_status``/
  ``confirm``/``prompt_form``/``run_external``/``redraw``。
"""
from __future__ import annotations

import importlib
import sys
import time
import unicodedata
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from .tui_backend import (
    CommandResult,
    FieldSpec,
    clean_text,
    command_summary,
    oath_info_argv,
    oath_list_argv,
    parse_oath_info,
    parse_oath_list_json,
    redact_text,
)

__all__ = [
    "App",
    "ConfirmDialog",
    "DashboardScreen",
    "FieldSpec",
    "FormScreen",
    "Layout",
    "LogEntry",
    "MAX_LOG_ENTRIES",
    "MIN_HEIGHT",
    "MIN_WIDTH",
    "MenuScreen",
    "Screen",
    "TICK_INTERVAL",
    "TextViewScreen",
    "TuiError",
    "addstr_safe",
    "display_width",
    "format_dashboard",
    "init_colors",
    "key_name",
    "layout_for",
    "safe_truncate",
    "wrap_text",
]

MAX_LOG_ENTRIES = 200
TICK_INTERVAL = 0.2
MIN_WIDTH = 60
MIN_HEIGHT = 16

VALID_FIELD_KINDS = ("text", "secret", "choice", "bool", "int")


class TuiError(Exception):
    """UI 层统一异常（消息为中文）。"""


# ---------------------------------------------------------------------------
# 文字宽度、安全截断、换行与布局辅助（中文/宽字符安全）
# ---------------------------------------------------------------------------
def char_width(ch: str) -> int:
    """返回单个字符在终端中的显示宽度（宽字符=2，组合/控制=0）。"""
    if not ch:
        return 0
    if unicodedata.combining(ch):
        return 0
    category = unicodedata.category(ch)
    if category in ("Mn", "Me", "Cf", "Cc"):
        return 0
    eaw = unicodedata.east_asian_width(ch)
    if eaw in ("W", "F"):
        return 2
    return 1


def display_width(text: Any) -> int:
    if text is None:
        return 0
    total = 0
    for ch in str(text):
        total += char_width(ch)
    return total


def _clean_display_text(text: Any) -> str:
    if text is None:
        return ""
    raw = str(text).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return "".join(ch for ch in raw if unicodedata.category(ch) != "Cc")


def safe_truncate(text: Any, width: int, ellipsis: str = "…") -> str:
    """按终端显示宽度安全截断，保证宽字符不会越过边界。"""
    try:
        width = int(width)
    except Exception:
        return ""
    if width <= 0:
        return ""
    line = _clean_display_text(text)
    if display_width(line) <= width:
        return line
    ell = "" if ellipsis is None else _clean_display_text(ellipsis)
    ell_width = display_width(ell)
    if ell and ell_width >= width:
        ell = ""
        ell_width = 0
    limit = width - ell_width
    out: List[str] = []
    used = 0
    for ch in line:
        w = char_width(ch)
        if used + w > limit:
            break
        out.append(ch)
        used += w
    return "".join(out) + ell


def wrap_text(text: Any, width: int) -> List[str]:
    """按显示宽度逐字符换行（保留空行）。"""
    try:
        width = int(width)
    except Exception:
        width = 1
    if width <= 0:
        width = 1
    raw = "" if text is None else str(text)
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    result: List[str] = []
    for raw_line in raw.split("\n"):
        if raw_line == "":
            result.append("")
            continue
        cur: List[str] = []
        used = 0
        for ch in raw_line:
            if unicodedata.category(ch) == "Cc":
                continue
            w = char_width(ch)
            if used + w > width and cur:
                result.append("".join(cur))
                cur = []
                used = 0
            cur.append(ch)
            used += w
        if cur:
            result.append("".join(cur))
    return result or [""]


@dataclass
class Layout:
    height: int
    width: int
    too_small: bool
    title_row: int
    body_top: int
    body_height: int
    status_row: int
    message: str = ""


def layout_for(height: int, width: int) -> Layout:
    """计算标题行/正文区/状态栏位置，并给出最小尺寸提示。"""
    try:
        h = int(height)
    except Exception:
        h = 0
    try:
        w = int(width)
    except Exception:
        w = 0
    too_small = h < MIN_HEIGHT or w < MIN_WIDTH
    message = ""
    if too_small:
        message = (
            f"终端尺寸过小：当前 {w}x{h}，至少需要 {MIN_WIDTH}x{MIN_HEIGHT}。"
            "请调整窗口大小（仍可按 q 或 Ctrl-C 退出）。"
        )
    return Layout(
        height=h,
        width=w,
        too_small=too_small,
        title_row=0,
        body_top=1,
        body_height=max(0, h - 2),
        status_row=max(0, h - 1),
        message=message,
    )


def _win_size(win: Any) -> Tuple[int, int]:
    try:
        if win is None:
            raise ValueError("no window")
        size = win.getmaxyx()
        return int(size[0]), int(size[1])
    except Exception:
        return 24, 80


def _safe_call(obj: Any, method: str, *args: Any, **kwargs: Any) -> bool:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return False
    try:
        fn(*args, **kwargs)
        return True
    except Exception:
        return False


def addstr_safe(win: Any, y: int, x: int, text: Any, attr: Optional[int] = None) -> None:
    """安全向窗口写入一行文本（越界/错误不抛出）。"""
    if win is None:
        return
    h, w = _win_size(win)
    try:
        y = int(y)
        x = int(x)
    except Exception:
        return
    if y < 0 or y >= h or x < 0 or x >= w:
        return
    line = safe_truncate(text, w - x)
    if not line:
        return
    addstr = getattr(win, "addstr", None)
    if not callable(addstr):
        return
    try:
        if attr:
            addstr(y, x, line, attr)
        else:
            addstr(y, x, line)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# curses 延迟导入 / 颜色 / 按键规范化
# ---------------------------------------------------------------------------
def _load_curses_optional() -> Any:
    try:
        return importlib.import_module("curses")
    except Exception:
        return None


_COLOR_ROLES = {
    "title": 1,
    "status": 2,
    "error": 3,
    "warn": 4,
    "success": 5,
    "selected": 6,
}


def init_colors(curses_mod: Any, use_color: bool) -> bool:
    """初始化颜色对；不支持颜色或出错时回退为无颜色。"""
    if not use_color or curses_mod is None:
        return False
    try:
        has_colors = getattr(curses_mod, "has_colors", None)
        if not callable(has_colors) or not has_colors():
            return False
        start_color = getattr(curses_mod, "start_color", None)
        if callable(start_color):
            start_color()
        use_default = getattr(curses_mod, "use_default_colors", None)
        if callable(use_default):
            try:
                use_default()
            except Exception:
                pass
        init_pair = getattr(curses_mod, "init_pair", None)
        if callable(init_pair):
            black = getattr(curses_mod, "COLOR_BLACK", 0)
            red = getattr(curses_mod, "COLOR_RED", 1)
            green = getattr(curses_mod, "COLOR_GREEN", 2)
            yellow = getattr(curses_mod, "COLOR_YELLOW", 3)
            blue = getattr(curses_mod, "COLOR_BLUE", 4)
            cyan = getattr(curses_mod, "COLOR_CYAN", 6)
            white = getattr(curses_mod, "COLOR_WHITE", 7)
            pairs = {
                _COLOR_ROLES["title"]: (black, cyan),
                _COLOR_ROLES["status"]: (black, white),
                _COLOR_ROLES["error"]: (white, red),
                _COLOR_ROLES["warn"]: (black, yellow),
                _COLOR_ROLES["success"]: (black, green),
                _COLOR_ROLES["selected"]: (black, blue),
            }
            for idx, (fg, bg) in pairs.items():
                try:
                    init_pair(idx, fg, bg)
                except Exception:
                    pass
        return True
    except Exception:
        return False


_STR_KEY_ALIASES = {
    "enter": "enter",
    "return": "enter",
    "esc": "esc",
    "escape": "esc",
    "tab": "tab",
    "backspace": "backspace",
    "delete": "delete",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
    "home": "home",
    "end": "end",
    "pageup": "pageup",
    "pagedown": "pagedown",
    "ctrl_c": "ctrl_c",
    "resize": "resize",
    "space": "space",
}

_CURSES_KEY_NAMES = (
    ("KEY_UP", "up"),
    ("KEY_DOWN", "down"),
    ("KEY_LEFT", "left"),
    ("KEY_RIGHT", "right"),
    ("KEY_BACKSPACE", "backspace"),
    ("KEY_DC", "delete"),
    ("KEY_HOME", "home"),
    ("KEY_END", "end"),
    ("KEY_PPAGE", "pageup"),
    ("KEY_NPAGE", "pagedown"),
    ("KEY_ENTER", "enter"),
    ("KEY_RESIZE", "resize"),
)

_FALLBACK_KEY_CODES = {
    258: "down",
    259: "up",
    260: "left",
    261: "right",
    262: "home",
    263: "backspace",
    330: "delete",
    338: "pagedown",
    339: "pageup",
    360: "end",
    410: "resize",
}


def key_name(key: Any, curses_mod: Any = None) -> Any:
    """将 ``get_wch``/``getch`` 返回值规范化为名称或单字符。"""
    if key is None:
        return None
    if isinstance(key, str):
        if key == "\x03":
            return "ctrl_c"
        if key in ("\n", "\r"):
            return "enter"
        if key == "\x1b":
            return "esc"
        if key in ("\x7f", "\b"):
            return "backspace"
        if key == "\t":
            return "tab"
        if key == " ":
            return "space"
        if len(key) > 1 and key.lower() in _STR_KEY_ALIASES:
            return _STR_KEY_ALIASES[key.lower()]
        return key
    if isinstance(key, int):
        if key == 3:
            return "ctrl_c"
        if key in (10, 13):
            return "enter"
        if key == 27:
            return "esc"
        if key in (8, 127):
            return "backspace"
        if key == 9:
            return "tab"
        mod = curses_mod if curses_mod is not None else _load_curses_optional()
        if mod is not None:
            for attr_name, name in _CURSES_KEY_NAMES:
                try:
                    if getattr(mod, attr_name, None) == key:
                        return name
                except Exception:
                    continue
        return _FALLBACK_KEY_CODES.get(key, key)
    return key


# ---------------------------------------------------------------------------
# 内存日志
# ---------------------------------------------------------------------------
@dataclass
class LogEntry:
    timestamp: str
    level: str
    text: str

    @property
    def time(self) -> str:
        return self.timestamp

    def format(self) -> str:
        return f"[{self.timestamp}] {self.level}: {self.text}"

    def __str__(self) -> str:
        return self.format()


# ---------------------------------------------------------------------------
# 屏幕基类
# ---------------------------------------------------------------------------
class Screen:
    """屏幕基类；子类实现 ``render(win)``/``handle_key(key)`` 并按需覆盖钩子。"""

    title = "屏幕"
    footer = ""

    def __init__(self, app: Any = None, title: Optional[str] = None) -> None:
        if title is not None:
            self.title = str(title)
        self.app = app
        self._entered = False
        self._scroll = 0

    # -- 常用便捷属性/方法 --
    @property
    def backend(self) -> Any:
        return getattr(self.app, "backend", None)

    def key_name(self, key: Any) -> Any:
        app = self.app
        mod = None
        if app is not None:
            mod = getattr(app, "curses_module", None)
            if mod is None:
                mod = getattr(app, "_curses_mod", None)
        return key_name(key, mod)

    def _notify(self, text: Any, level: str = "info") -> None:
        fn = getattr(self.app, "notify", None)
        if callable(fn):
            try:
                fn(str(text), level)
            except Exception:
                pass

    def _set_status(self, text: Any) -> None:
        fn = getattr(self.app, "set_status", None)
        if callable(fn):
            try:
                fn(str(text))
            except Exception:
                pass

    def request_back(self) -> None:
        app = self.app
        if app is None:
            return
        stack = getattr(app, "stack", None)
        try:
            is_root = stack is None or len(stack) <= 1
            if is_root and callable(getattr(app, "quit", None)):
                app.quit()
                return
            pop = getattr(app, "pop", None)
            if callable(pop):
                pop()
                return
            if callable(getattr(app, "quit", None)):
                app.quit()
        except Exception:
            pass

    # -- 屏幕协议钩子 --
    def on_enter(self) -> None:
        pass

    def on_leave(self) -> None:
        pass

    def build_lines(self) -> List[str]:
        return []

    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k in ("ctrl_c",):
            raise KeyboardInterrupt
        if k in ("q", "Q", "esc"):
            self.request_back()

    def on_tick(self) -> None:
        pass

    def on_resize(self, height: Optional[int] = None, width: Optional[int] = None) -> None:
        pass

    def _role_attr(self, role: str) -> int:
        app = self.app
        fn = getattr(app, "attr", None) if app is not None else None
        if callable(fn):
            try:
                value = fn(role)
                return int(value or 0)
            except Exception:
                return 0
        return 0

    def draw_frame(
        self,
        win: Any,
        body_lines: Optional[Sequence[Any]] = None,
        *,
        title: Optional[str] = None,
        error: Optional[str] = None,
        footer: Optional[str] = None,
        selected_line: Optional[int] = None,
    ) -> None:
        """绘制标题、正文、错误行与底部状态栏（含最小尺寸提示）。"""
        h, w = _win_size(win)
        _safe_call(win, "erase")
        layout = layout_for(h, w)
        title_text = title if title is not None else (self.title or "")
        if layout.too_small:
            addstr_safe(win, 0, 0, title_text, self._role_attr("title"))
            for idx, line in enumerate(wrap_text(layout.message, max(1, w))):
                if 1 + idx >= max(1, h - 1):
                    break
                addstr_safe(win, 1 + idx, 0, line)
            addstr_safe(
                win,
                layout.status_row,
                0,
                "按 q 或 Ctrl-C 退出",
                self._role_attr("status"),
            )
            _safe_call(win, "refresh")
            return

        addstr_safe(
            win,
            layout.title_row,
            0,
            " " + safe_truncate(title_text, max(0, w - 1)),
            self._role_attr("title"),
        )
        lines = list(body_lines or [])
        selected_attr = self._role_attr("selected")
        for idx in range(min(layout.body_height, len(lines))):
            attr = selected_attr if (selected_line is not None and idx == selected_line) else None
            addstr_safe(win, layout.body_top + idx, 0, lines[idx], attr)
        if error:
            addstr_safe(
                win,
                max(layout.body_top, h - 2),
                0,
                "错误: " + str(error),
                self._role_attr("error"),
            )

        app = self.app
        status_parts: List[str] = []
        if app is not None:
            try:
                status_value = str(getattr(app, "status", "") or "")
            except Exception:
                status_value = ""
            if status_value:
                status_parts.append(status_value)
            try:
                notice = getattr(app, "last_notice", None)
                if notice is not None:
                    notice_text = getattr(notice, "text", notice)
                    if notice_text:
                        status_parts.append(str(notice_text))
            except Exception:
                pass
        footer_text = footer if footer is not None else (self.footer or "")
        if footer_text:
            status_parts.append(str(footer_text))
        if not status_parts:
            status_parts.append("q/Esc 返回  Ctrl-C 退出")
        addstr_safe(
            win,
            layout.status_row,
            0,
            " | ".join(status_parts),
            self._role_attr("status"),
        )
        _safe_call(win, "refresh")

    def render(self, win: Any) -> None:
        self.draw_frame(win, self.build_lines())


# ---------------------------------------------------------------------------
# 菜单屏幕
# ---------------------------------------------------------------------------
class MenuScreen(Screen):
    title = "菜单"
    footer = "↑↓ 选择  Enter 打开  q/Esc 返回  Ctrl-C 退出"

    def __init__(
        self,
        app: Any = None,
        title: Optional[str] = None,
        items: Optional[Sequence[Any]] = None,
        footer: Optional[str] = None,
    ) -> None:
        super().__init__(app, title)
        if footer is not None:
            self.footer = str(footer)
        self.items: List[Dict[str, Any]] = []
        self.selected = 0
        for item in items or ():
            self.add_item(item)

    @staticmethod
    def _normalize_item(item: Any) -> Dict[str, Any]:
        if isinstance(item, Mapping):
            return {
                "label": str(item.get("label", "")),
                "action": item.get("action"),
                "description": str(item.get("description", "") or ""),
                "enabled": bool(item.get("enabled", True)),
            }
        if isinstance(item, (tuple, list)):
            label = str(item[0]) if len(item) > 0 else ""
            action = item[1] if len(item) > 1 else None
            description = str(item[2]) if len(item) > 2 else ""
            enabled = bool(item[3]) if len(item) > 3 else True
            return {
                "label": label,
                "action": action,
                "description": description,
                "enabled": enabled,
            }
        return {"label": str(item), "action": None, "description": "", "enabled": True}

    def add_item(
        self,
        item: Any,
        action: Any = None,
        description: str = "",
        enabled: bool = True,
    ) -> None:
        if isinstance(item, str) and (action is not None or description or not enabled):
            entry = {
                "label": item,
                "action": action,
                "description": str(description or ""),
                "enabled": bool(enabled),
            }
        else:
            entry = self._normalize_item(item)
        self.items.append(entry)
        self._clamp_selected()

    def _clamp_selected(self) -> None:
        if not self.items:
            self.selected = 0
        elif self.selected < 0:
            self.selected = 0
        elif self.selected >= len(self.items):
            self.selected = len(self.items) - 1

    def current_item(self) -> Optional[Dict[str, Any]]:
        if not self.items:
            return None
        self._clamp_selected()
        return self.items[self.selected]

    def activate(self) -> bool:
        item = self.current_item()
        if item is None:
            return False
        if not item.get("enabled", True):
            return False
        action = item.get("action")
        if callable(action):
            action()
            return True
        return False

    def build_lines(self) -> List[str]:
        lines: List[str] = []
        for idx, item in enumerate(self.items):
            prefix = "> " if idx == self.selected else "  "
            lines.append(prefix + str(item.get("label", "")))
        current = self.current_item()
        if current and current.get("description"):
            lines.append("")
            lines.append("  " + str(current["description"]))
        return lines

    def render(self, win: Any) -> None:
        h, w = _win_size(win)
        layout = layout_for(h, w)
        if layout.too_small:
            self.draw_frame(win, [], title=self.title)
            return
        body_h = max(1, layout.body_height)
        current = self.current_item()
        desc_lines = 0
        if current and current.get("description"):
            desc_lines = min(2, body_h - 1)
        item_capacity = max(1, body_h - desc_lines)
        if self.items:
            if self.selected < self._scroll:
                self._scroll = self.selected
            elif self.selected >= self._scroll + item_capacity:
                self._scroll = self.selected - item_capacity + 1
        max_scroll = max(0, len(self.items) - item_capacity)
        self._scroll = max(0, min(self._scroll, max_scroll))
        lines: List[str] = []
        selected_visible: Optional[int] = None
        for offset in range(min(item_capacity, len(self.items) - self._scroll)):
            idx = self._scroll + offset
            item = self.items[idx]
            prefix = "> " if idx == self.selected else "  "
            if idx == self.selected:
                selected_visible = offset
            lines.append(prefix + str(item.get("label", "")))
        if current and current.get("description") and desc_lines > 0:
            lines.append("")
            lines.append("  " + str(current["description"]))
        self.draw_frame(win, lines, title=self.title, selected_line=selected_visible)

    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if not self.items:
            if k in ("q", "Q", "esc"):
                self.request_back()
            return
        if k in ("up", "k"):
            self.selected = (self.selected - 1) % len(self.items)
            self._clamp_selected()
            return
        if k in ("down", "j"):
            self.selected = (self.selected + 1) % len(self.items)
            self._clamp_selected()
            return
        if k == "home":
            self.selected = 0
            return
        if k == "end":
            self.selected = len(self.items) - 1
            return
        if k == "enter":
            self.activate()
            return
        if k in ("q", "Q", "esc"):
            self.request_back()


# ---------------------------------------------------------------------------
# 表单屏幕
# ---------------------------------------------------------------------------
class FormScreen(Screen):
    title = "表单"
    footer = "Tab/↑↓ 切换字段  Enter 提交  Esc 取消"

    def __init__(
        self,
        app: Any = None,
        title: str = "表单",
        fields: Optional[Sequence[Any]] = None,
    ) -> None:
        super().__init__(app, title or "表单")
        self.fields: List[FieldSpec] = []
        for field in fields or ():
            self.fields.append(self._coerce_field(field))
        self.raw_values: List[Any] = [self._initial_value(spec) for spec in self.fields]
        self.current = 0
        self.error = ""
        self.finished = False
        self.cancelled = True
        self.result: Optional[Dict[str, Any]] = None

    @staticmethod
    def _coerce_field(field: Any) -> FieldSpec:
        if isinstance(field, FieldSpec):
            spec = field
        elif isinstance(field, Mapping):
            spec = FieldSpec(
                name=str(field.get("name", "")),
                label=str(field.get("label", field.get("name", ""))),
                kind=str(field.get("kind", "text")),
                default=field.get("default"),
                choices=field.get("choices"),
                help=str(field.get("help", "") or ""),
                show_default=bool(field.get("show_default", False)),
            )
        else:
            raise TuiError("表单字段必须是 FieldSpec 或映射。")
        if not spec.name:
            raise TuiError("表单字段缺少 name。")
        kind = str(spec.kind or "text").lower()
        if kind not in VALID_FIELD_KINDS:
            raise TuiError(f"未知表单字段类型: {spec.kind}")
        if kind == "choice" and not spec.choices:
            raise TuiError(f"choice 字段 {spec.name} 必须提供 choices。")
        if spec.kind != kind:
            spec = FieldSpec(
                name=spec.name,
                label=spec.label,
                kind=kind,
                default=spec.default,
                choices=spec.choices,
                help=spec.help,
                show_default=spec.show_default,
            )
        return spec

    @staticmethod
    def _initial_value(spec: FieldSpec) -> Any:
        kind = str(spec.kind).lower()
        if kind == "secret":
            return ""
        if kind == "bool":
            return bool(spec.default) if spec.default is not None else False
        if kind == "choice":
            choices = list(spec.choices or [])
            if spec.default is not None and str(spec.default) in choices:
                return str(spec.default)
            return choices[0] if choices else ""
        if spec.default is None:
            return ""
        return str(spec.default)

    @staticmethod
    def display_value(spec: FieldSpec, raw: Any) -> str:
        kind = str(spec.kind).lower()
        if kind == "secret":
            text = "" if raw is None else str(raw)
            return "*" * len(text)
        if kind == "bool":
            return "是" if bool(raw) else "否"
        return "" if raw is None else str(raw)

    def clear_secrets(self) -> None:
        for idx, spec in enumerate(self.fields):
            if str(spec.kind).lower() == "secret":
                self.raw_values[idx] = ""

    @property
    def current_spec(self) -> Optional[FieldSpec]:
        if not self.fields:
            return None
        if self.current < 0:
            self.current = 0
        elif self.current >= len(self.fields):
            self.current = len(self.fields) - 1
        return self.fields[self.current]

    def build_lines(self) -> List[str]:
        lines: List[str] = []
        for idx, spec in enumerate(self.fields):
            marker = ">" if idx == self.current else " "
            shown = self.display_value(spec, self.raw_values[idx])
            lines.append(f"{marker} {spec.label}: {shown}")
            if spec.help and idx == self.current:
                lines.append(f"    {spec.help}")
        if not self.fields:
            lines.append("（无字段，按 Enter 提交）")
        if self.error:
            lines.append("")
            lines.append("错误: " + self.error)
        return lines

    def render(self, win: Any) -> None:
        h, w = _win_size(win)
        layout = layout_for(h, w)
        if layout.too_small:
            self.draw_frame(win, [], title=self.title)
            return
        body_h = max(1, layout.body_height)
        lines = self.build_lines()
        if len(lines) > body_h:
            focus = self.current * 2
            shown_focus = min(focus, max(0, len(lines) - 1))
            if shown_focus < self._scroll:
                self._scroll = shown_focus
            elif shown_focus >= self._scroll + body_h:
                self._scroll = shown_focus - body_h + 1
            max_scroll = len(lines) - body_h
            self._scroll = max(0, min(self._scroll, max_scroll))
        else:
            self._scroll = 0
        visible = lines[self._scroll : self._scroll + body_h]
        self.draw_frame(win, visible, title=self.title)

    def _next_field(self, delta: int) -> None:
        if not self.fields:
            return
        self.current = (self.current + delta) % len(self.fields)
        self.error = ""

    def _cycle_choice(self, delta: int) -> None:
        spec = self.current_spec
        if spec is None:
            return
        choices = list(spec.choices or [])
        if not choices:
            return
        raw = str(self.raw_values[self.current])
        try:
            idx = choices.index(raw)
        except ValueError:
            idx = 0 if delta >= 0 else -1
        self.raw_values[self.current] = choices[(idx + delta) % len(choices)]
        self.error = ""

    def _toggle_bool(self, value: Optional[bool] = None) -> None:
        spec = self.current_spec
        if spec is None:
            return
        if value is None:
            value = not bool(self.raw_values[self.current])
        self.raw_values[self.current] = bool(value)
        self.error = ""

    def _append_char(self, ch: str) -> None:
        spec = self.current_spec
        if spec is None:
            return
        kind = str(spec.kind).lower()
        if kind not in ("text", "secret", "int"):
            return
        self.raw_values[self.current] = str(self.raw_values[self.current] or "") + ch
        self.error = ""

    def _backspace(self) -> None:
        spec = self.current_spec
        if spec is None:
            return
        kind = str(spec.kind).lower()
        if kind not in ("text", "secret", "int"):
            return
        raw = str(self.raw_values[self.current] or "")
        self.raw_values[self.current] = raw[:-1]
        self.error = ""

    def validate(self) -> Tuple[Optional[Dict[str, Any]], str]:
        values: Dict[str, Any] = {}
        for spec, raw in zip(self.fields, self.raw_values):
            kind = str(spec.kind).lower()
            if kind == "secret":
                values[spec.name] = "" if raw is None else str(raw)
                continue
            if kind == "bool":
                if isinstance(raw, bool):
                    values[spec.name] = raw
                else:
                    text = str(raw).strip().lower()
                    if text in ("1", "true", "yes", "y", "是", "on"):
                        values[spec.name] = True
                    elif text in ("0", "false", "no", "n", "否", "off", ""):
                        values[spec.name] = False
                    else:
                        return None, f"“{spec.label}”必须是 是/否。"
                continue
            if kind == "int":
                text = str(raw).strip()
                if text == "":
                    return None, f"“{spec.label}”必须是整数。"
                try:
                    values[spec.name] = int(text, 10)
                except Exception:
                    return None, f"“{spec.label}”必须是整数。"
                continue
            if kind == "choice":
                text = str(raw)
                choices = [str(c) for c in (spec.choices or ())]
                if text not in choices:
                    return None, f"“{spec.label}”必须是以下选项之一：{', '.join(choices)}。"
                values[spec.name] = text
                continue
            if kind == "text":
                values[spec.name] = str(raw).strip() if raw is not None else ""
                continue
            return None, f"未知字段类型：{spec.kind}"
        return values, ""

    def submit(self) -> bool:
        values, error = self.validate()
        if error:
            # 错误信息只含字段标签/类型说明，绝不拼接 secret 原始值。
            self.error = error
            self.finished = False
            self.cancelled = True
            self.result = None
            return False
        self.error = ""
        self.result = values
        self.cancelled = False
        self.finished = True
        return True

    def cancel(self) -> None:
        self.error = ""
        self.result = None
        self.cancelled = True
        self.finished = True

    def handle_key(self, key: Any) -> None:
        if self.finished:
            return
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k == "esc":
            self.cancel()
            return
        if k in ("tab", "down"):
            self._next_field(1)
            return
        if k == "up":
            self._next_field(-1)
            return
        if k == "enter":
            self.submit()
            return
        if k == "backspace":
            self._backspace()
            return
        spec = self.current_spec
        kind = str(spec.kind).lower() if spec is not None else "text"
        if k in ("left", "right"):
            if kind == "choice":
                self._cycle_choice(-1 if k == "left" else 1)
            elif kind == "bool":
                self._toggle_bool(k == "right")
            return
        if k == "space":
            if kind == "bool":
                self._toggle_bool()
            elif kind == "choice":
                self._cycle_choice(1)
            else:
                self._append_char(" ")
            return
        if isinstance(k, str) and len(k) == 1 and k.isprintable():
            if kind in ("text", "secret", "int"):
                self._append_char(k)
            elif k in ("q", "Q"):
                # 非文本输入字段（bool/choice）按 q 取消表单，不弹栈，
                # 避免模态循环继续把后续按键路由给已隐藏的表单。
                self.cancel()
            return


# ---------------------------------------------------------------------------
# 确认对话框（支持 require_text 强确认）
# ---------------------------------------------------------------------------
class ConfirmDialog(Screen):
    title = "确认"
    footer = "y 确认  n/Esc 取消"

    def __init__(
        self,
        app: Any = None,
        title: str = "确认",
        message: str = "",
        *,
        require_text: Optional[str] = None,
    ) -> None:
        super().__init__(app, title or "确认")
        self.message = "" if message is None else str(message)
        self.require_text = require_text
        self.input = ""
        self.error = ""
        self.result = False
        self.cancelled = False
        self.finished = False
        if require_text is not None:
            self.footer = f"输入 {require_text} 后按 Enter 确认  Esc 取消"

    def build_lines(self) -> List[str]:
        lines: List[str] = []
        for raw_line in self.message.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            lines.append(raw_line)
        lines.append("")
        if self.require_text is None:
            lines.append("按 y 确认，按 n 或 Esc 取消。")
        else:
            lines.append(f"请输入 “{self.require_text}” 后按回车确认，Esc 取消：")
            lines.append("> " + self.input)
        if self.error:
            lines.append("")
            lines.append("错误: " + self.error)
        return lines

    def render(self, win: Any) -> None:
        h, w = _win_size(win)
        layout = layout_for(h, w)
        if layout.too_small:
            self.draw_frame(win, [], title=self.title)
            return
        body_h = max(1, layout.body_height)
        lines = self.build_lines()
        max_scroll = max(0, len(lines) - body_h)
        self._scroll = max(0, min(self._scroll, max_scroll))
        self.draw_frame(
            win,
            lines[self._scroll : self._scroll + body_h],
            title=self.title,
        )

    def _cancel(self) -> None:
        self.result = False
        self.cancelled = True
        self.finished = True
        self.error = ""

    def _confirm(self) -> None:
        self.result = True
        self.cancelled = False
        self.finished = True
        self.error = ""

    def handle_key(self, key: Any) -> None:
        if self.finished:
            return
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k == "esc":
            self._cancel()
            return
        if self.require_text is None:
            if k in ("y", "Y"):
                self._confirm()
            elif k in ("n", "N", "q", "Q"):
                self._cancel()
            return
        if k == "enter":
            if self.input == self.require_text:
                self._confirm()
            else:
                self.error = f"输入不匹配，请输入 “{self.require_text}” 后按回车确认。"
            return
        if k == "backspace":
            self.input = self.input[:-1]
            self.error = ""
            return
        if k == "space":
            self.input += " "
            self.error = ""
            return
        if isinstance(k, str) and len(k) == 1 and k.isprintable():
            self.input += k
            self.error = ""


# ---------------------------------------------------------------------------
# 文本/日志查看屏幕
# ---------------------------------------------------------------------------
class TextViewScreen(Screen):
    title = "文本"
    footer = "↑↓/PgUp/PgDn 滚动  q/Esc 返回"

    def __init__(
        self,
        app: Any = None,
        title: str = "文本",
        text: str = "",
        footer: Optional[str] = None,
    ) -> None:
        super().__init__(app, title or "文本")
        if footer is not None:
            self.footer = str(footer)
        self.text = ""
        self._lines: List[str] = [""]
        self.set_text(text)

    def set_text(self, text: Any) -> None:
        self.text = "" if text is None else str(text)
        normalized = self.text.replace("\r\n", "\n").replace("\r", "\n")
        self._lines = normalized.split("\n") if normalized else [""]
        self._scroll = 0

    def build_lines(self) -> List[str]:
        return list(self._lines)

    def _page_size(self) -> int:
        app = self.app
        get_size = getattr(app, "size", None) if app is not None else None
        if callable(get_size):
            try:
                h, _w = get_size()
                return max(1, int(h) - 2)
            except Exception:
                pass
        return 20

    def render(self, win: Any) -> None:
        h, w = _win_size(win)
        layout = layout_for(h, w)
        if layout.too_small:
            self.draw_frame(win, [], title=self.title)
            return
        body_h = max(1, layout.body_height)
        max_scroll = max(0, len(self._lines) - body_h)
        self._scroll = max(0, min(self._scroll, max_scroll))
        visible = self._lines[self._scroll : self._scroll + body_h]
        self.draw_frame(win, visible, title=self.title)

    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k in ("q", "Q", "esc"):
            self.request_back()
            return
        if k in ("up", "k"):
            self._scroll = max(0, self._scroll - 1)
        elif k in ("down", "j"):
            self._scroll += 1
        elif k == "pageup":
            self._scroll = max(0, self._scroll - self._page_size())
        elif k == "pagedown":
            self._scroll += self._page_size()
        elif k == "home":
            self._scroll = 0
        elif k == "end":
            self._scroll = max(0, len(self._lines) - 1)


# ---------------------------------------------------------------------------
# App：curses 主循环、模式对话框、外部命令挂起/恢复、内存日志
# ---------------------------------------------------------------------------
class App:
    """TUI 应用上下文（供屏幕模块通过 ``app`` 调用）。"""

    def __init__(
        self,
        backend: Any = None,
        stdscr: Any = None,
        *,
        use_color: bool = True,
        curses_module: Any = None,
        tick_interval: float = TICK_INTERVAL,
        clock: Optional[Callable[[], float]] = None,
        wait_enter: Optional[Callable[[], None]] = None,
    ) -> None:
        self.backend = backend
        self.stdscr = stdscr
        self.use_color = bool(use_color)
        self.curses_module = curses_module
        self._curses_mod = curses_module
        try:
            interval = float(tick_interval)
        except Exception:
            interval = TICK_INTERVAL
        self.tick_interval = interval if interval > 0 else TICK_INTERVAL
        self._clock = clock or time.monotonic
        self.stack: List[Screen] = []
        self.logs: Deque[LogEntry] = deque(maxlen=MAX_LOG_ENTRIES)
        self.status = ""
        self.last_notice: Optional[LogEntry] = None
        self._dirty = True
        self._suspended = False
        self._quit = False
        self._colors_ready = False
        self._draw_error = ""
        self.wait_enter = wait_enter or self._default_wait_enter

    # -- 基础工具 --
    def _get_curses(self) -> Any:
        mod = self.curses_module
        if mod is not None:
            return mod
        return _load_curses_optional()

    @staticmethod
    def _sanitize(text: Any, max_length: int = 300) -> str:
        cleaned = clean_text(text, max_length=max_length)
        cleaned = redact_text(cleaned)
        return cleaned.replace("\r", " ").replace("\n", " ").strip()

    def init_colors(self) -> bool:
        self._colors_ready = init_colors(self._get_curses(), self.use_color)
        self.use_color = bool(self._colors_ready and self.use_color)
        return self.use_color

    def attr(self, role: str) -> int:
        mod = self._get_curses()
        reverse = int(getattr(mod, "A_REVERSE", 0) or 0) if mod is not None else 0
        if role == "selected":
            base = 0
            if self.use_color and mod is not None:
                try:
                    base = int(mod.color_pair(_COLOR_ROLES["selected"]) or 0)
                except Exception:
                    base = 0
            return base | reverse
        if not self.use_color or mod is None:
            return 0
        idx = _COLOR_ROLES.get(role)
        if idx is None:
            return 0
        try:
            return int(mod.color_pair(idx) or 0)
        except Exception:
            return 0

    def size(self) -> Tuple[int, int]:
        return _win_size(self.stdscr)

    # -- 日志与状态 --
    def notify(self, text: Any, level: str = "info") -> None:
        cleaned = self._sanitize(text, max_length=300)
        entry = LogEntry(
            timestamp=time.strftime("%H:%M:%S"),
            level=str(level or "info"),
            text=cleaned,
        )
        self.logs.append(entry)
        self.last_notice = entry
        self._dirty = True

    def set_status(self, text: Any) -> None:
        self.status = self._sanitize(text, max_length=200)
        self._dirty = True

    # -- 屏幕栈 --
    @staticmethod
    def _call_enter(screen: Any) -> None:
        fn = getattr(screen, "on_enter", None)
        if callable(fn):
            fn()

    @staticmethod
    def _call_leave(screen: Any) -> None:
        fn = getattr(screen, "on_leave", None)
        if callable(fn):
            try:
                fn()
            except Exception:
                pass
        try:
            setattr(screen, "_entered", False)
        except Exception:
            pass

    def push(self, screen: Any) -> Any:
        if screen is None:
            raise TuiError("不能压入空屏幕。")
        if getattr(screen, "app", None) is None:
            try:
                screen.app = self
            except Exception:
                pass
        self.stack.append(screen)
        entered = bool(getattr(screen, "_entered", False))
        if not entered:
            try:
                setattr(screen, "_entered", True)
            except Exception:
                pass
            try:
                self._call_enter(screen)
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                self.notify(
                    f"屏幕初始化失败：{self._sanitize(exc, max_length=200)}", "error"
                )
        self._dirty = True
        return screen

    def pop(self) -> Any:
        if not self.stack:
            return None
        screen = self.stack.pop()
        self._call_leave(screen)
        if not self.stack:
            self._quit = True
        self._dirty = True
        return screen

    def replace(self, screen: Any) -> Any:
        if screen is None:
            raise TuiError("不能用空屏幕替换。")
        if getattr(screen, "app", None) is None:
            try:
                screen.app = self
            except Exception:
                pass
        if self.stack:
            old = self.stack[-1]
            self._call_leave(old)
            self.stack[-1] = screen
        else:
            self.stack.append(screen)
        try:
            setattr(screen, "_entered", True)
        except Exception:
            pass
        try:
            self._call_enter(screen)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            self.notify(
                f"屏幕初始化失败：{self._sanitize(exc, max_length=200)}", "error"
            )
        self._dirty = True
        return screen

    def quit(self) -> None:
        self._quit = True
        self._dirty = True

    def _remove_modal(self, screen: Any) -> bool:
        removed = False
        if self.stack and self.stack[-1] is screen:
            self.stack.pop()
            removed = True
        else:
            for idx in range(len(self.stack) - 1, -1, -1):
                if self.stack[idx] is screen:
                    del self.stack[idx]
                    removed = True
                    break
        if removed:
            self._call_leave(screen)
        return removed

    def _cancel_removed_modal(self, screen: Any) -> None:
        try:
            if hasattr(screen, "cancelled"):
                screen.cancelled = True
            if hasattr(screen, "result"):
                screen.result = None
            if hasattr(screen, "finished"):
                screen.finished = True
        except Exception:
            pass

    def close(self) -> None:
        while self.stack:
            screen = self.stack.pop()
            self._call_leave(screen)
        self._dirty = True

    # -- 绘制 --
    def _draw(self) -> None:
        if self.stdscr is None or self._suspended:
            return
        win = self.stdscr
        try:
            _safe_call(win, "erase")
            screen = self.stack[-1] if self.stack else None
            if screen is not None:
                render_fn = getattr(screen, "render", None)
                if callable(render_fn):
                    render_fn(win)
                else:
                    addstr_safe(win, 0, 0, str(getattr(screen, "title", "屏幕")))
            _safe_call(win, "refresh")
            self._draw_error = ""
        except Exception as exc:
            self._draw_error = self._sanitize(exc, max_length=200)
            try:
                _safe_call(win, "erase")
                addstr_safe(win, 0, 0, "界面渲染错误：" + self._draw_error)
                _safe_call(win, "refresh")
            except Exception:
                pass
        finally:
            self._dirty = False

    def redraw(self) -> None:
        self._dirty = True
        if self.stdscr is not None and not self._suspended:
            self._draw()

    # -- 按键/计时/尺寸 --
    def _poll_key(self) -> Tuple[str, Any]:
        stdscr = self.stdscr
        if stdscr is None:
            raise TuiError("没有可用的终端窗口。")
        try:
            timeout_fn = getattr(stdscr, "timeout", None)
            if callable(timeout_fn):
                timeout_fn(int(round(self.tick_interval * 1000)))
        except Exception:
            pass
        get_wch = getattr(stdscr, "get_wch", None)
        if callable(get_wch):
            try:
                key = get_wch()
                if key is None:
                    return "timeout", None
                return "key", key
            except KeyboardInterrupt:
                raise
            except Exception:
                return "timeout", None
        getch = getattr(stdscr, "getch", None)
        if callable(getch):
            try:
                key = getch()
                if key is None or key == -1:
                    return "timeout", None
                return "key", key
            except KeyboardInterrupt:
                raise
            except Exception:
                return "timeout", None
        raise TuiError("终端窗口不支持按键读取。")

    def _current_screen(self) -> Any:
        return self.stack[-1] if self.stack else None

    def _tick_current(self) -> None:
        screen = self._current_screen()
        if screen is None:
            return
        fn = getattr(screen, "on_tick", None)
        if callable(fn):
            try:
                fn()
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                self.notify(
                    f"界面刷新失败：{self._sanitize(exc, max_length=200)}", "error"
                )
        self._dirty = True

    def handle_resize(self) -> None:
        h, w = self.size()
        screen = self._current_screen()
        if screen is not None:
            fn = getattr(screen, "on_resize", None)
            if callable(fn):
                try:
                    fn()
                except TypeError:
                    try:
                        fn(h, w)
                    except Exception:
                        pass
                except KeyboardInterrupt:
                    raise
                except Exception:
                    pass
        mod = self._get_curses()
        clearok = getattr(mod, "clearok", None) if mod is not None else None
        if callable(clearok) and self.stdscr is not None:
            try:
                clearok(self.stdscr, True)
            except Exception:
                pass
        self._dirty = True

    def _invoke_key(self, screen: Any, key: Any) -> None:
        fn = getattr(screen, "handle_key", None)
        if not callable(fn):
            return
        try:
            fn(key)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            self.notify(
                f"操作失败：{self._sanitize(exc, max_length=200)}", "error"
            )
        finally:
            self._dirty = True

    def run(self, root_screen: Any = None) -> int:
        if root_screen is not None:
            self.push(root_screen)
        if self.stdscr is None:
            raise TuiError("没有可用的终端窗口。")
        self._quit = False
        self._dirty = True
        last_tick = self._clock()
        try:
            while self.stack and not self._quit:
                if self._dirty:
                    self._draw()
                kind, key = self._poll_key()
                if kind == "timeout":
                    self._tick_current()
                    last_tick = self._clock()
                    continue
                kname = key_name(key, self._get_curses())
                if kname == "ctrl_c":
                    raise KeyboardInterrupt
                if kname == "resize":
                    self.handle_resize()
                    continue
                now = self._clock()
                if now - last_tick >= self.tick_interval:
                    self._tick_current()
                    last_tick = now
                screen = self._current_screen()
                if screen is not None:
                    self._invoke_key(screen, key)
        finally:
            self.close()
        return 0

    # -- 模式对话框 --
    def _run_modal(self, screen: Any) -> None:
        if self.stdscr is None:
            raise TuiError("没有可用的终端窗口。")
        if getattr(screen, "app", None) is None:
            try:
                screen.app = self
            except Exception:
                pass
        self.stack.append(screen)
        try:
            setattr(screen, "_entered", True)
        except Exception:
            pass
        try:
            self._call_enter(screen)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            self.notify(
                f"对话框初始化失败：{self._sanitize(exc, max_length=200)}", "error"
            )
        try:
            while True:
                if self._quit:
                    break
                if bool(getattr(screen, "finished", False)):
                    break
                if not self.stack or self.stack[-1] is not screen:
                    # 模态屏幕已被 pop/replace/移除：立即取消并结束循环，
                    # 避免隐藏表单继续接收后续按键（例如 Enter 静默提交）。
                    self._cancel_removed_modal(screen)
                    break
                self._draw()
                kind, key = self._poll_key()
                if kind == "timeout":
                    self._tick_current()
                    continue
                kname = key_name(key, self._get_curses())
                if kname == "ctrl_c":
                    raise KeyboardInterrupt
                if kname == "resize":
                    self.handle_resize()
                    continue
                self._invoke_key(screen, key)
        finally:
            self._remove_modal(screen)
            self._dirty = True
            if self.stack and self.stdscr is not None and not self._suspended:
                self._draw()

    def prompt_form(self, title: str, fields: Sequence[Any]) -> Optional[Dict[str, Any]]:
        """显示模态表单，返回字段值字典；取消返回 None。"""
        screen = FormScreen(self, title=title or "表单", fields=fields)
        self._run_modal(screen)
        if screen.finished and not screen.cancelled:
            result = screen.result
        else:
            result = None
        # 对话框对象不再保留明文输入/结果引用。
        screen.clear_secrets()
        screen.result = None
        return result

    def confirm(
        self,
        title: str,
        message: str,
        *,
        require_text: Optional[str] = None,
    ) -> bool:
        dialog = ConfirmDialog(
            self, title=title or "确认", message=message, require_text=require_text
        )
        self._run_modal(dialog)
        if not bool(getattr(dialog, "finished", False)):
            return False
        return bool(dialog.result) and not bool(dialog.cancelled)

    # -- 外部命令：终端挂起/恢复 --
    def _suspend_terminal(self) -> None:
        if self.stdscr is None or self._suspended:
            return
        mod = self._get_curses()
        if mod is not None:
            def_prog_mode = getattr(mod, "def_prog_mode", None)
            if callable(def_prog_mode):
                try:
                    def_prog_mode()
                except Exception:
                    pass
            curs_set = getattr(mod, "curs_set", None)
            if callable(curs_set):
                try:
                    curs_set(1)
                except Exception:
                    pass
            endwin = getattr(mod, "endwin", None)
            if callable(endwin):
                try:
                    endwin()
                except Exception:
                    pass
        self._suspended = True

    def _resume_terminal(self) -> None:
        if not self._suspended:
            return
        self._suspended = False
        mod = self._get_curses()
        if self.stdscr is None:
            return
        if mod is not None:
            reset_prog_mode = getattr(mod, "reset_prog_mode", None)
            if callable(reset_prog_mode):
                try:
                    reset_prog_mode()
                except Exception:
                    pass
            curs_set = getattr(mod, "curs_set", None)
            if callable(curs_set):
                try:
                    curs_set(0)
                except Exception:
                    pass
            clearok = getattr(mod, "clearok", None)
            if callable(clearok):
                try:
                    clearok(self.stdscr, True)
                except Exception:
                    pass
            flushinp = getattr(mod, "flushinp", None)
            if callable(flushinp):
                try:
                    flushinp()
                except Exception:
                    pass
        try:
            self.redraw()
        except Exception:
            pass

    def _default_wait_enter(self) -> None:
        if self.stdscr is None:
            return
        stdin = sys.stdin
        try:
            if stdin is None or not hasattr(stdin, "isatty") or not stdin.isatty():
                return
        except Exception:
            return
        try:
            sys.stdout.write("\n按回车返回 picokey-tui...\n")
            sys.stdout.flush()
        except Exception:
            pass
        try:
            stdin.readline()
        except EOFError:
            return

    @staticmethod
    def _coerce_result(raw: Any) -> CommandResult:
        if isinstance(raw, CommandResult):
            return raw
        if raw is None:
            return CommandResult(returncode=-1, error="外部命令没有返回结果。")
        try:
            rc = int(getattr(raw, "returncode", -1))
        except Exception:
            rc = -1
        stdout = getattr(raw, "stdout", "") or ""
        stderr = getattr(raw, "stderr", "") or ""
        error = getattr(raw, "error", None)
        return CommandResult(
            returncode=rc,
            stdout=clean_text(stdout),
            stderr=clean_text(stderr),
            error=redact_text(clean_text(error)) if error is not None else None,
        )

    def run_external(
        self,
        argv: Sequence[Any],
        *,
        stdin_data: Optional[str] = None,
        interactive: bool = True,
        capture: bool = False,
        warning: Optional[str] = None,
    ) -> CommandResult:
        """挂起 curses 运行外部命令，结束后恢复终端并重绘。

        - ``interactive=True`` 且 ``capture=False`` 时子进程继承终端，返回前等待
          用户按回车（仅在真实 TTY 上）。
        - 不记录 ``stdin_data``、stdout/stderr 内容到日志；只记录脱敏后的命令
          摘要与退出码。
        - 异常转换为 ``CommandResult``；``KeyboardInterrupt`` 会先恢复终端并
          重绘再向上抛出，由入口返回 130。
        """
        if warning:
            self.notify(self._sanitize(warning, max_length=200), "warn")
        try:
            summary = command_summary(argv)
        except Exception:
            summary = self._sanitize(" ".join(str(a) for a in (argv or ())), 200)
        result: Optional[CommandResult] = None
        interrupted = False
        self._suspend_terminal()
        try:
            try:
                backend = self.backend
                runner = getattr(backend, "run_command", None) if backend is not None else None
                if not callable(runner):
                    raise TuiError("后端不可用或不支持运行外部命令。")
                raw = runner(
                    list(argv),
                    stdin_data=stdin_data,
                    capture=bool(capture),
                )
                result = self._coerce_result(raw)
            except KeyboardInterrupt:
                interrupted = True
                raise
            except Exception as exc:
                message = self._sanitize(exc, max_length=300)
                result = CommandResult(
                    returncode=-1, error=f"命令执行失败：{message}"
                )
            if interactive and not capture:
                wait = self.wait_enter
                if callable(wait):
                    try:
                        wait()
                    except KeyboardInterrupt:
                        interrupted = True
                        raise
            return result
        finally:
            self._resume_terminal()
            if result is not None:
                level = "info" if result.returncode == 0 and not result.error else "error"
                self.notify(f"{summary} → 退出码 {result.returncode}", level)
            elif interrupted:
                self.notify(f"{summary} → 已中断", "warn")


# ---------------------------------------------------------------------------
# 仪表盘
# ---------------------------------------------------------------------------
_SCRIPT_DISPLAY_ORDER = (
    "picokey-oath",
    "picokey-phy",
    "picokey-flash-backup",
    "picokey-flash-restore",
    "flash-firmware.sh",
    "picokey-pin-audit",
    "flash-extract",
    "credential-import",
)

_NO_DEVICE_TEXT = "未检测到 FIDO 设备（请检查插入或 hidraw 权限）"


def _fmt_bool_cn(value: Any) -> str:
    if value is True:
        return "是"
    if value is False:
        return "否"
    return "未知"


def _status_available(status: Any) -> bool:
    if isinstance(status, Mapping):
        return bool(status.get("available", False))
    value = getattr(status, "available", None)
    return bool(value)


def _status_path(status: Any) -> str:
    if isinstance(status, Mapping):
        value = status.get("path")
    else:
        value = getattr(status, "path", None)
    return str(value) if value else ""


def _status_error(status: Any) -> str:
    if isinstance(status, Mapping):
        value = status.get("error")
    else:
        value = getattr(status, "error", None)
    return str(value) if value else ""


def _sanitize_line(value: Any, max_length: int = 300) -> str:
    cleaned = clean_text(value, max_length=max_length)
    return redact_text(cleaned).replace("\r", " ").replace("\n", " ").strip()


def format_dashboard(
    device: Any = None,
    pcsc: Any = None,
    scripts: Any = None,
    pin_audit: Any = None,
    oath_summary: Optional[str] = None,
    errors: Optional[Mapping[str, Any]] = None,
) -> List[str]:
    """把探测结果格式化为仪表盘文本行（不包含任何敏感值）。"""
    errors = errors or {}
    lines: List[str] = []

    # 1) FIDO 设备
    if errors.get("device"):
        lines.append(f"FIDO 设备：探测异常：{_sanitize_line(errors['device'])}")
    elif device is None:
        lines.append(f"FIDO 设备：{_NO_DEVICE_TEXT}")
    elif not bool(getattr(device, "ok", False)):
        lines.append(f"FIDO 设备：{_NO_DEVICE_TEXT}")
        detail = _sanitize_line(getattr(device, "error", "") or "")
        if detail:
            lines.append(f"  原因：{detail}")
    else:
        product = _sanitize_line(getattr(device, "product", "") or "未知")
        path = _sanitize_line(getattr(device, "path", "") or "")
        vid_pid = _sanitize_line(getattr(device, "vid_pid", "") or "")
        lines.append(
            "FIDO 设备：已检测到"
            + f" {product}"
            + (f"（VID:PID {vid_pid}）" if vid_pid else "")
            + (f" @ {path}" if path else "")
        )
        firmware = _sanitize_line(getattr(device, "firmware", "") or "未知")
        aaguid = _sanitize_line(getattr(device, "aaguid", "") or "未知")
        lines.append(f"  固件版本：{firmware}     AAGUID：{aaguid}")
        versions = tuple(getattr(device, "versions", ()) or ())
        extensions = tuple(getattr(device, "extensions", ()) or ())
        versions_text = ", ".join(str(v) for v in versions) if versions else "无"
        ext_text = ", ".join(str(v) for v in extensions) if extensions else "无"
        lines.append(f"  支持版本：{versions_text}     扩展：{ext_text}")
        pin_set = bool(getattr(device, "pin_set", False))
        retries = getattr(device, "pin_retries", None)
        pin_text = "已设置" if pin_set else "未设置"
        if retries is not None:
            pin_text += f"，剩余尝试次数 {retries}"
        lines.append(f"  PIN 状态：{pin_text}")
        min_len = getattr(device, "min_pin_length", None)
        max_len = getattr(device, "max_pin_length", None)
        if min_len is not None or max_len is not None:
            lines.append(
                "  PIN 长度限制："
                + str(min_len if min_len is not None else "?")
                + " - "
                + str(max_len if max_len is not None else "?")
            )
        options = getattr(device, "options", None) or {}
        if isinstance(options, Mapping) and options:
            opt_text = ", ".join(f"{k}={v}" for k, v in sorted(options.items()))
            lines.append(f"  CTAP 选项：{_sanitize_line(opt_text)}")
        count = getattr(device, "device_count", 0) or 0
        try:
            count_int = int(count)
        except Exception:
            count_int = 0
        if count_int > 1:
            lines.append(
                f"  提示：检测到 {count_int} 个 FIDO 设备，默认使用第一个。"
            )

    # 2) PC/SC
    if errors.get("pcsc"):
        lines.append(f"PC/SC：探测异常：{_sanitize_line(errors['pcsc'])}")
    elif pcsc is None:
        lines.append("PC/SC：未探测")
    elif bool(getattr(pcsc, "ok", False)):
        readers = tuple(getattr(pcsc, "readers", ()) or ())
        reader_text = "、".join(str(r) for r in readers) if readers else "无"
        lines.append(f"PC/SC：可用（读卡器：{_sanitize_line(reader_text)}）")
    else:
        detail = _sanitize_line(getattr(pcsc, "error", "") or "不可用")
        lines.append(f"PC/SC：{detail}")

    # 3) 脚本与离线工具
    if errors.get("scripts"):
        lines.append(f"脚本与离线工具：探测异常：{_sanitize_line(errors['scripts'])}")
    elif isinstance(scripts, Mapping):
        lines.append("脚本与离线工具：")
        ordered: List[str] = [name for name in _SCRIPT_DISPLAY_ORDER if name in scripts]
        ordered.extend(sorted(name for name in scripts.keys() if name not in ordered))
        for name in ordered:
            status = scripts.get(name)
            if _status_available(status):
                path = _status_path(status)
                suffix = f"  {path}" if path else ""
                lines.append(f"  [可用] {name}{_sanitize_line(suffix, max_length=200)}")
            else:
                err = _sanitize_line(_status_error(status) or "不可用", max_length=200)
                lines.append(f"  [缺失] {name} — {err}")
    elif scripts is None:
        lines.append("脚本与离线工具：未探测")
    else:
        lines.append("脚本与离线工具：探测结果格式无效")

    # 4) PIN 审计后端
    if errors.get("pin_audit"):
        lines.append(
            f"PIN 审计后端：探测异常：{_sanitize_line(errors['pin_audit'])}"
        )
    elif pin_audit is None:
        lines.append("PIN 审计后端：未探测")
    elif bool(getattr(pin_audit, "ok", False)):
        version = _sanitize_line(getattr(pin_audit, "version", "") or "未知")
        backend = _sanitize_line(getattr(pin_audit, "backend", "") or "unknown")
        lines.append(f"PIN 审计后端：picokey-pin-audit {version}（sha256: {backend}）")
    else:
        detail = _sanitize_line(getattr(pin_audit, "error", "") or "不可用")
        lines.append(f"PIN 审计后端：{detail}")

    # 5) OATH 摘要（只有按 o 才会刷新）
    if oath_summary:
        lines.append(f"OATH 摘要：{_sanitize_line(oath_summary)}")
    else:
        lines.append("OATH 摘要：未加载（按 o 显式刷新 OATH 摘要）")

    lines.append(
        "提示：仪表盘不会自动执行备份/审计/写操作；只有按 o 才会读取 OATH 摘要。"
    )
    return lines


class DashboardScreen(Screen):
    """设备/PCSC/脚本/审计后端状态概览屏幕。"""

    title = "仪表盘"
    footer = "↑↓ 滚动  r 刷新  o 刷新 OATH 摘要  q 退出  Ctrl-C 退出"

    def __init__(self, app: Any = None) -> None:
        super().__init__(app, "仪表盘")
        self._device: Any = None
        self._pcsc: Any = None
        self._scripts: Any = None
        self._pin_audit: Any = None
        self._probe_errors: Dict[str, str] = {}
        self.oath_summary = ""

    def _probe(self, key: str, method_name: str) -> Any:
        backend = self.backend
        try:
            fn = getattr(backend, method_name, None) if backend is not None else None
            if not callable(fn):
                raise TuiError(f"后端不支持 {method_name}")
            result = fn()
            self._probe_errors.pop(key, None)
            return result
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            self._probe_errors[key] = _sanitize_line(exc) or "未知错误"
            return None

    def refresh(self) -> None:
        self._device = self._probe("device", "probe_device")
        self._pcsc = self._probe("pcsc", "probe_pcsc")
        self._scripts = self._probe("scripts", "probe_scripts")
        self._pin_audit = self._probe("pin_audit", "probe_pin_audit")

    def on_enter(self) -> None:
        self.refresh()

    def build_lines(self) -> List[str]:
        return format_dashboard(
            self._device,
            self._pcsc,
            self._scripts,
            self._pin_audit,
            self.oath_summary,
            self._probe_errors,
        )

    def render(self, win: Any) -> None:
        h, w = _win_size(win)
        layout = layout_for(h, w)
        if layout.too_small:
            self.draw_frame(win, [], title=self.title)
            return
        body_h = max(1, layout.body_height)
        lines = self.build_lines()
        max_scroll = max(0, len(lines) - body_h)
        self._scroll = max(0, min(self._scroll, max_scroll))
        visible = lines[self._scroll : self._scroll + body_h]
        self.draw_frame(win, visible, title=self.title)

    @staticmethod
    def _result_ok(result: Any) -> bool:
        ok = getattr(result, "ok", None)
        if isinstance(ok, bool):
            return ok
        if callable(ok):
            try:
                return bool(ok())
            except Exception:
                pass
        try:
            rc = int(getattr(result, "returncode", 1))
        except Exception:
            rc = 1
        return rc == 0 and not getattr(result, "error", None)

    @classmethod
    def _result_reason(cls, result: Any) -> str:
        error = getattr(result, "error", None)
        if error:
            return _sanitize_line(error, max_length=200) or "执行失败"
        stderr = getattr(result, "stderr", "") or ""
        if stderr:
            for line in str(stderr).splitlines():
                stripped = _sanitize_line(line, max_length=200)
                if stripped:
                    return stripped
        rc = getattr(result, "returncode", None)
        if rc is not None:
            return f"退出码 {rc}"
        return "执行失败"

    def _run_oath_external(self, argv: Sequence[str]) -> Any:
        app = self.app
        fn = getattr(app, "run_external", None) if app is not None else None
        if not callable(fn):
            raise TuiError("应用不支持运行外部命令")
        return fn(argv, interactive=True, capture=True)

    def refresh_oath(self) -> str:
        """显式按 o 后运行 ``picokey-oath info`` / ``list --json`` 并解析摘要。"""
        backend = self.backend
        try:
            require = getattr(backend, "require_script", None) if backend is not None else None
            script = require("picokey-oath") if callable(require) else "picokey-oath"
            if not script:
                script = "picokey-oath"
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            reason = _sanitize_line(exc, max_length=200) or "找不到 picokey-oath"
            self.oath_summary = f"刷新失败：{reason}"
            self._notify("OATH 摘要刷新失败", "warn")
            return self.oath_summary
        try:
            info_result = self._run_oath_external(oath_info_argv(script=script))
            if not self._result_ok(info_result):
                reason = self._result_reason(info_result)
                self.oath_summary = f"刷新失败：{reason}"
                self._notify("OATH 摘要刷新失败", "warn")
                return self.oath_summary
            info = parse_oath_info(getattr(info_result, "stdout", "") or "")
            version = info.get("version") or "未知"
            device_name = info.get("device_name") or info.get("card_name") or "未知"
            protected = _fmt_bool_cn(info.get("access_code_protected"))
            list_result = self._run_oath_external(
                oath_list_argv(script=script, json_output=True)
            )
            if not self._result_ok(list_result):
                reason = self._result_reason(list_result)
                self.oath_summary = (
                    f"版本 {version}，设备 {device_name}，Access code 保护：{protected}；"
                    f"列表刷新失败：{reason}"
                )
                self._notify("OATH 摘要刷新失败", "warn")
                return self.oath_summary
            entries = parse_oath_list_json(getattr(list_result, "stdout", "") or "")
            self.oath_summary = (
                f"版本 {version}，设备 {device_name}，"
                f"Access code 保护：{protected}，账户 {len(entries)} 个"
            )
            self._notify("OATH 摘要已刷新", "info")
            return self.oath_summary
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            reason = _sanitize_line(exc, max_length=200) or "未知错误"
            self.oath_summary = f"刷新失败：{reason}"
            self._notify("OATH 摘要刷新失败", "warn")
            return self.oath_summary

    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k in ("q", "Q"):
            # 任务卡要求仪表盘按 q 直接退出应用（即使是从主菜单 push 进入）。
            quit_fn = getattr(self.app, "quit", None) if self.app is not None else None
            if callable(quit_fn):
                quit_fn()
            else:
                pop_fn = getattr(self.app, "pop", None) if self.app is not None else None
                if callable(pop_fn):
                    pop_fn()
            return
        if k == "esc":
            self.request_back()
            return
        if k in ("r", "R"):
            self.refresh()
            self._notify("仪表盘已刷新", "info")
            return
        if k in ("o", "O"):
            self.refresh_oath()
            return
        if k in ("up", "k"):
            self._scroll = max(0, self._scroll - 1)
            return
        if k in ("down", "j"):
            self._scroll += 3 if k == "j" else 1
            return
        if k == "pageup":
            self._scroll = max(0, self._scroll - 10)
            return
        if k == "pagedown":
            self._scroll += 10
            return
        if k == "home":
            self._scroll = 0
            return
        if k == "end":
            self._scroll = max(0, len(self.build_lines()) - 1)
            return

    def on_resize(self, height: Optional[int] = None, width: Optional[int] = None) -> None:
        if self.app is not None:
            try:
                h, _w = self.app.size()
                max_scroll = max(0, len(self.build_lines()) - max(1, int(h) - 2))
                self._scroll = max(0, min(self._scroll, max_scroll))
            except Exception:
                pass
