"""picokey-tui Passkey 屏幕：列出、过滤、滚动与删除 resident passkey。

模块顶层不导入 ``curses``/``fido2``/``smartcard``；PIN 只通过
``app.prompt_form`` 的 ``secret`` 字段临时收集并直接传给 ``app.backend``，
不缓存到屏幕对象、不写入 ``notify``/日志/属性。
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from .tui_backend import FieldSpec, clean_text, redact_text
from .tui_ui import Screen, layout_for

MENU_LABEL = "Passkey"

__all__ = ["MENU_LABEL", "PasskeyScreen", "build_screen"]


class PasskeyScreen(Screen):
    """resident passkey 列表/过滤/删除屏幕。"""

    title = "Passkey"
    footer = (
        "↑↓/PgUp/PgDn 滚动  Enter/r 输入 PIN 加载  / 搜索  p 按 RP 过滤  "
        "c 清除过滤  d 删除  q/Esc 返回"
    )

    def __init__(self, app: Any = None) -> None:
        super().__init__(app, self.title)
        self.all_entries: List[Dict[str, Any]] = []
        self.entries: List[Dict[str, Any]] = []
        self.selected = 0
        self.search_query = ""
        self.rp_filter = ""
        self.error = ""
        self.loaded = False

    # ------------------------------------------------------------------ 辅助
    def _notify(self, text: Any, level: str = "info") -> None:
        super()._notify(text, level)

    @staticmethod
    def _error_text(exc: Any, secrets: Iterable[Any] = ()) -> str:
        try:
            text = redact_text(clean_text(exc, max_length=300), secrets)
        except Exception:  # noqa: BLE001
            try:
                text = str(exc)
            except Exception:  # noqa: BLE001
                text = type(exc).__name__
        text = text.replace("\r", " ").replace("\n", " ").strip()
        if not text:
            text = "未知错误"
        return text

    def _notify_error(self, prefix: str, exc: Any, secrets: Iterable[Any] = ()) -> None:
        detail = self._error_text(exc, secrets)
        self._notify(f"{prefix}：{detail}", "error")

    @staticmethod
    def _entry_key(entry: Dict[str, Any]) -> str:
        return f"{entry.get('rp_id', '')}|{entry.get('cred_id_hex', '')}"

    @classmethod
    def _flatten(cls, data: Any) -> List[Dict[str, Any]]:
        """把 ``backend.list_creds`` 的分组结构展开为逐凭据列表。"""
        entries: List[Dict[str, Any]] = []
        if not isinstance(data, (list, tuple)):
            return entries
        for group in data:
            if not isinstance(group, dict):
                continue
            rp_id = group.get("rp_id", "") or ""
            rp_name = group.get("rp_name", "") or ""
            creds = group.get("credentials")
            if isinstance(creds, (list, tuple)):
                for cred in creds:
                    if not isinstance(cred, dict):
                        continue
                    entry = dict(cred)
                    entry["rp_id"] = rp_id
                    entry["rp_name"] = rp_name
                    entries.append(entry)
            elif group.get("cred_id_hex") is not None:
                entries.append(dict(group))
        return entries

    def apply_filters(self) -> None:
        query = self.search_query.strip().lower()
        rp_filter = self.rp_filter.strip().lower()
        filtered: List[Dict[str, Any]] = []
        for entry in self.all_entries:
            if rp_filter:
                rp_id = str(entry.get("rp_id", "") or "").lower()
                rp_name = str(entry.get("rp_name", "") or "").lower()
                if rp_filter not in rp_id and rp_filter not in rp_name:
                    continue
            if query:
                haystack = " ".join(
                    [
                        str(entry.get("rp_id", "") or ""),
                        str(entry.get("rp_name", "") or ""),
                        str(entry.get("user_name", "") or ""),
                        str(entry.get("display_name", "") or ""),
                    ]
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(entry)
        self.entries = filtered
        if not self.entries:
            self.selected = 0
            self._scroll = 0
        else:
            self.selected = max(0, min(self.selected, len(self.entries) - 1))
            self._scroll = max(0, min(self._scroll, len(self.entries) - 1))

    def set_search(self, text: Any) -> None:
        self.search_query = "" if text is None else str(text)
        self.apply_filters()

    def set_rp_filter(self, text: Any) -> None:
        self.rp_filter = "" if text is None else str(text)
        self.apply_filters()

    def clear_filters(self) -> None:
        self.search_query = ""
        self.rp_filter = ""
        self.apply_filters()

    def current_entry(self) -> Optional[Dict[str, Any]]:
        if not self.entries:
            return None
        if self.selected < 0:
            self.selected = 0
        elif self.selected >= len(self.entries):
            self.selected = len(self.entries) - 1
        return self.entries[self.selected]

    def _prompt_pin(self) -> Optional[str]:
        app = self.app
        prompt = getattr(app, "prompt_form", None)
        if not callable(prompt):
            self._notify("应用不支持表单输入，无法输入 PIN。", "error")
            return None
        fields = [
            FieldSpec(
                "pin",
                "FIDO PIN",
                kind="secret",
                default=None,
                help="隐藏输入，仅用于本次操作，不会保存或写入日志。",
            )
        ]
        values = prompt("Passkey：输入 PIN", fields)
        if values is None:
            self._notify("已取消。", "info")
            return None
        try:
            pin = values.get("pin", "")
        except Exception:  # noqa: BLE001
            pin = ""
        pin = "" if pin is None else str(pin)
        if pin == "":
            self._notify("PIN 不能为空。", "error")
            return None
        return pin

    # ------------------------------------------------------------------ 加载
    def reload(self, *, rp: Optional[str] = None) -> bool:
        pin = self._prompt_pin()
        if pin is None:
            return False
        backend = self.backend
        try:
            fn = getattr(backend, "list_creds", None)
            if not callable(fn):
                self.error = "后端不支持列出 Passkey 凭据。"
                self._notify(self.error, "error")
                return False
            self._set_status("正在读取 resident passkey…可能需要触摸设备确认")
            if rp:
                data = fn(pin, rp)
            else:
                data = fn(pin)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self.error = self._error_text(exc, secrets=[pin])
            self._notify_error("读取 Passkey 列表失败", exc, secrets=[pin])
            return False
        finally:
            self._set_status("")
        self.error = ""
        self.all_entries = self._flatten(data)
        self.loaded = True
        self.selected = 0
        self._scroll = 0
        self.apply_filters()
        if not self.all_entries:
            self._notify("未找到 resident passkey（设备中没有可管理的凭据）。", "info")
        else:
            self._notify(
                f"已加载 {len(self.all_entries)} 个 resident passkey。",
                "success",
            )
        return True

    # ------------------------------------------------------------------ 删除
    @staticmethod
    def _display_name(entry: Dict[str, Any]) -> str:
        user_name = str(entry.get("user_name", "") or "")
        display_name = str(entry.get("display_name", "") or "")
        if user_name and display_name and user_name != display_name:
            return f"{user_name}（{display_name}）"
        return user_name or display_name or "（无用户名）"

    @staticmethod
    def _cred_prefix(entry: Dict[str, Any], length: int = 12) -> str:
        cred_id = str(entry.get("cred_id_hex", "") or "")
        if not cred_id:
            return "（无）"
        if len(cred_id) <= length:
            return cred_id
        return cred_id[:length] + "…"

    def delete_selected(self) -> None:
        entry = self.current_entry()
        if entry is None:
            self._notify("没有可删除的 Passkey 凭据。", "warn")
            return
        rp_id = str(entry.get("rp_id", "") or "")
        rp_name = str(entry.get("rp_name", "") or "")
        cred_id_hex = str(entry.get("cred_id_hex", "") or "")
        if not rp_id or not cred_id_hex:
            self._notify("该凭据缺少 RP ID 或 cred_id，无法删除。", "error")
            return
        app = self.app
        confirm = getattr(app, "confirm", None)
        if not callable(confirm):
            self._notify("应用不支持确认对话框。", "error")
            return
        rp_text = rp_id + (f"（{rp_name}）" if rp_name and rp_name != rp_id else "")
        message = (
            "警告：删除后无法恢复。\n"
            f"RP：{rp_text}\n"
            f"用户：{self._display_name(entry)}\n"
            f"cred_id 前缀：{self._cred_prefix(entry)}\n"
            "确认删除该 Passkey 凭据？"
        )
        if not confirm("删除 Passkey", message):
            self._notify("已取消删除。", "info")
            return
        pin = self._prompt_pin()
        if pin is None:
            return
        backend = self.backend
        try:
            fn = getattr(backend, "delete_cred", None)
            if not callable(fn):
                self._notify("后端不支持删除 Passkey 凭据。", "error")
                return
            self._set_status("正在删除 Passkey…可能需要触摸设备确认")
            fn(pin, rp_id, cred_id_hex)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("删除 Passkey 失败", exc, secrets=[pin])
            return
        finally:
            self._set_status("")
        target_key = self._entry_key(entry)
        self.all_entries = [
            item for item in self.all_entries if self._entry_key(item) != target_key
        ]
        self.apply_filters()
        self._notify(
            f"已删除 Passkey：RP={rp_id}，用户={self._display_name(entry)}。",
            "success",
        )

    # ------------------------------------------------------------------ 渲染
    def build_lines(self) -> List[str]:
        lines: List[str] = []
        lines.append(
            f"搜索：{self.search_query or '（无）'}    "
            f"RP 过滤：{self.rp_filter or '（无）'}    "
            f"显示 {len(self.entries)} / 共 {len(self.all_entries)} 条"
        )
        if not self.loaded:
            lines.append("")
            lines.append("尚未加载。按 Enter 或 r 输入 PIN 加载 resident passkey。")
            return lines
        if not self.entries:
            lines.append("")
            if self.all_entries:
                lines.append("没有符合当前搜索/过滤条件的 passkey（按 c 清除过滤）。")
            else:
                lines.append("没有 resident passkey。")
            return lines
        lines.append("")
        for idx, entry in enumerate(self.entries):
            marker = "> " if idx == self.selected else "  "
            rp_id = str(entry.get("rp_id", "") or "（无 RP）")
            rp_name = str(entry.get("rp_name", "") or "")
            rp_text = rp_id + (f"（{rp_name}）" if rp_name and rp_name != rp_id else "")
            user_text = self._display_name(entry)
            cred_text = self._cred_prefix(entry)
            cred_protect = entry.get("cred_protect", None)
            large_blob = bool(entry.get("has_large_blob_key", False))
            third_party = entry.get("third_party_payment", None)
            third_text = "未知" if third_party is None else ("是" if third_party else "否")
            lines.append(
                f"{marker}RP={rp_text} | 用户={user_text} | "
                f"cred_id={cred_text} | credProtect={cred_protect if cred_protect is not None else '-'} | "
                f"largeBlob={'是' if large_blob else '否'} | thirdParty={third_text}"
            )
        return lines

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
        body_h = max(1, layout.body_height)
        lines = self.build_lines()
        # 计算列表头部行数：标题信息行 + 空行 = 2 行。
        list_start = 2
        list_count = len(self.entries)
        if list_count:
            if self.selected < self._scroll:
                self._scroll = self.selected
            capacity = max(1, body_h - list_start)
            if self.selected >= self._scroll + capacity:
                self._scroll = self.selected - capacity + 1
            max_scroll = max(0, list_count - capacity)
            self._scroll = max(0, min(self._scroll, max_scroll))
        else:
            self._scroll = 0
        visible = lines[self._scroll + list_start if self._scroll and list_count else 0 :]
        if list_count and self._scroll:
            header = lines[:list_start]
            visible = header + lines[list_start + self._scroll :]
        visible = visible[:body_h]
        selected_visible: Optional[int] = None
        if list_count:
            offset = self.selected - self._scroll
            if 0 <= offset < len(visible) - list_start:
                selected_visible = offset + list_start
        self.draw_frame(
            win,
            visible,
            title=self.title,
            error=self.error or None,
            selected_line=selected_visible,
        )

    # ------------------------------------------------------------------ 按键
    def _page_size(self) -> int:
        app = self.app
        get_size = getattr(app, "size", None)
        if callable(get_size):
            try:
                h, _w = get_size()
                return max(1, int(h) - 4)
            except Exception:  # noqa: BLE001
                pass
        return 16

    def _prompt_text(self, title: str, label: str, current: str) -> Optional[str]:
        app = self.app
        prompt = getattr(app, "prompt_form", None)
        if not callable(prompt):
            self._notify("应用不支持表单输入。", "error")
            return None
        values = prompt(
            title,
            [FieldSpec("query", label, kind="text", default=current)],
        )
        if values is None:
            return None
        try:
            value = values.get("query", "")
        except Exception:  # noqa: BLE001
            value = ""
        return "" if value is None else str(value)

    def handle_key(self, key: Any) -> None:
        k = self.key_name(key)
        if k == "ctrl_c":
            raise KeyboardInterrupt
        if k in ("q", "Q", "esc"):
            self.request_back()
            return
        if k in ("up", "k"):
            if self.entries:
                self.selected = max(0, self.selected - 1)
            return
        if k in ("down", "j"):
            if self.entries:
                self.selected = min(len(self.entries) - 1, self.selected + 1)
            return
        if k == "pageup":
            if self.entries:
                self.selected = max(0, self.selected - self._page_size())
            return
        if k == "pagedown":
            if self.entries:
                self.selected = min(
                    len(self.entries) - 1, self.selected + self._page_size()
                )
            return
        if k == "home":
            self.selected = 0
            self._scroll = 0
            return
        if k == "end":
            if self.entries:
                self.selected = len(self.entries) - 1
            return
        if k in ("enter", "r", "R", "l", "L"):
            self.reload()
            return
        if k in ("/", "s", "S"):
            value = self._prompt_text(
                "搜索 Passkey",
                "搜索关键字（RP/用户名/显示名，留空清除）",
                self.search_query,
            )
            if value is not None:
                self.set_search(value)
            return
        if k in ("p", "P"):
            value = self._prompt_text(
                "按 RP 过滤",
                "RP ID / 名称过滤（留空清除）",
                self.rp_filter,
            )
            if value is not None:
                self.set_rp_filter(value)
            return
        if k in ("c", "C"):
            self.clear_filters()
            self._notify("已清除搜索/RP 过滤。", "info")
            return
        if k in ("d", "D"):
            self.delete_selected()
            return

    def on_enter(self) -> None:
        self._set_status("按 Enter 或 r 输入 PIN 加载 Passkey；PIN 不会保存")

    def on_leave(self) -> None:
        self._set_status("")


def build_screen(app: Any) -> Screen:
    return PasskeyScreen(app)
