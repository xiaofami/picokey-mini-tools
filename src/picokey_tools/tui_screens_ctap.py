"""picokey-tui CTAP 屏幕：PIN / 配置 / 重置。

模块顶层不导入 ``curses``/``fido2``/``smartcard``；所有设备操作都通过
``app.backend`` 完成，PIN 只经 ``app.prompt_form`` 的 ``secret`` 字段收集，
不写入 ``notify``、日志、属性或任何持久化位置。
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from .tui_backend import FieldSpec, clean_text, redact_text
from .tui_ui import MenuScreen, Screen, TextViewScreen

MENU_LABEL = "PIN / 配置 / 重置"

__all__ = ["MENU_LABEL", "CtapScreen", "build_screen"]

PIN_MIN_LENGTH = 4
PIN_MAX_LENGTH = 63


class CtapScreen(MenuScreen):
    """PIN / 配置 / 重置菜单屏幕。"""

    title = "PIN / 配置 / 重置"
    footer = "↑↓ 选择  Enter 执行  q/Esc 返回  Ctrl-C 退出"

    def __init__(self, app: Any = None) -> None:
        super().__init__(
            app=app,
            title=self.title,
            items=[
                {
                    "label": "查看 PIN 重试次数",
                    "action": self.show_pin_retries,
                    "description": "读取设备当前 PIN 剩余重试次数（只读）。",
                    "enabled": True,
                },
                {
                    "label": "首次设置 PIN",
                    "action": self.setup_pin,
                    "description": "两次隐藏输入新 PIN 并校验长度；操作时可能需要触摸设备。",
                    "enabled": True,
                },
                {
                    "label": "修改 PIN",
                    "action": self.change_pin,
                    "description": "输入当前 PIN、新 PIN 与确认；隐藏输入，不记录。",
                    "enabled": True,
                },
                {
                    "label": "查看配置（config show）",
                    "action": self.show_config,
                    "description": "读取并显示设备 CTAP 配置信息（只读）。",
                    "enabled": True,
                },
                {
                    "label": "切换 alwaysUv",
                    "action": self.toggle_always_uv,
                    "description": "确认并输入 PIN 后切换 alwaysUv 配置。",
                    "enabled": True,
                },
                {
                    "label": "设置最小 PIN 长度",
                    "action": self.set_min_pin_length,
                    "description": "设置最小 PIN 长度，可选强制修改与复杂度策略；需确认 + PIN。",
                    "enabled": True,
                },
                {
                    "label": "重置设备（恢复出厂）",
                    "action": self.reset_device,
                    "description": "危险操作：需输入 RESET 强确认；会清空 PIN、Passkey 等数据。",
                    "enabled": True,
                },
            ],
            footer=self.footer,
        )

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

    def _touch_hint(self) -> None:
        self._set_status("操作进行中：可能需要触摸或按住设备按钮确认…")

    def _clear_status(self, text: str = "") -> None:
        self._set_status(text)

    def _prompt_pin(self, title: str, label: str = "FIDO PIN") -> Optional[str]:
        app = self.app
        prompt = getattr(app, "prompt_form", None)
        if not callable(prompt):
            self._notify("应用不支持表单输入，无法输入 PIN。", "error")
            return None
        fields = [
            FieldSpec(
                "pin",
                label,
                kind="secret",
                default=None,
                help="隐藏输入，不会显示或写入日志。",
            )
        ]
        values = prompt(title, fields)
        if values is None:
            self._notify("已取消。", "info")
            return None
        try:
            pin = values.get("pin", "")
        except Exception:  # noqa: BLE001
            pin = ""
        if not isinstance(pin, str):
            pin = "" if pin is None else str(pin)
        if pin == "":
            self._notify("PIN 不能为空。", "error")
            return None
        return pin

    @staticmethod
    def _validate_new_pin(pin: str, confirm: str) -> Optional[str]:
        if not pin:
            return "PIN 不能为空。"
        if pin != confirm:
            return "两次输入的 PIN 不一致。"
        if not (PIN_MIN_LENGTH <= len(pin) <= PIN_MAX_LENGTH):
            return f"PIN 长度需要在 {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} 之间。"
        return None

    # ------------------------------------------------------------------ 操作
    def show_pin_retries(self) -> None:
        backend = self.backend
        try:
            fn = getattr(backend, "pin_retries", None)
            if not callable(fn):
                self._notify("后端不支持读取 PIN 重试次数。", "error")
                return
            result = fn()
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("读取 PIN 重试次数失败", exc)
            return
        retries: Any = result
        power_cycle: Any = None
        if isinstance(result, (tuple, list)):
            retries = result[0] if len(result) >= 1 else None
            power_cycle = result[1] if len(result) >= 2 else None
        message = f"PIN 剩余重试次数：{retries if retries is not None else '未知'}"
        if power_cycle is not None:
            message += f"（power_cycle_state={power_cycle}）"
        self._notify(message, "info")

    def setup_pin(self) -> None:
        app = self.app
        prompt = getattr(app, "prompt_form", None)
        if not callable(prompt):
            self._notify("应用不支持表单输入，无法设置 PIN。", "error")
            return
        fields = [
            FieldSpec(
                "pin",
                "新 PIN",
                kind="secret",
                default=None,
                help="隐藏输入，不会显示或写入日志。",
            ),
            FieldSpec(
                "confirm",
                "确认 PIN",
                kind="secret",
                default=None,
                help="再次输入相同 PIN。",
            ),
        ]
        values = prompt("首次设置 PIN", fields)
        if values is None:
            self._notify("已取消。", "info")
            return
        pin = values.get("pin", "")
        confirm = values.get("confirm", "")
        pin = "" if pin is None else str(pin)
        confirm = "" if confirm is None else str(confirm)
        error = self._validate_new_pin(pin, confirm)
        if error:
            self._notify(error, "error")
            return
        backend = self.backend
        try:
            fn = getattr(backend, "set_pin", None)
            if not callable(fn):
                self._notify("后端不支持设置 PIN。", "error")
                return
            self._touch_hint()
            fn(pin)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("设置 PIN 失败", exc, secrets=[pin])
            return
        finally:
            self._clear_status()
        self._notify("PIN 设置成功。", "success")

    def change_pin(self) -> None:
        app = self.app
        prompt = getattr(app, "prompt_form", None)
        if not callable(prompt):
            self._notify("应用不支持表单输入，无法修改 PIN。", "error")
            return
        fields = [
            FieldSpec(
                "old_pin",
                "当前 PIN",
                kind="secret",
                default=None,
                help="隐藏输入，不会显示或写入日志。",
            ),
            FieldSpec(
                "new_pin",
                "新 PIN",
                kind="secret",
                default=None,
                help="隐藏输入，不会显示或写入日志。",
            ),
            FieldSpec(
                "confirm_pin",
                "确认新 PIN",
                kind="secret",
                default=None,
                help="再次输入新 PIN。",
            ),
        ]
        values = prompt("修改 PIN", fields)
        if values is None:
            self._notify("已取消。", "info")
            return
        old_pin = values.get("old_pin", "")
        new_pin = values.get("new_pin", "")
        confirm_pin = values.get("confirm_pin", "")
        old_pin = "" if old_pin is None else str(old_pin)
        new_pin = "" if new_pin is None else str(new_pin)
        confirm_pin = "" if confirm_pin is None else str(confirm_pin)
        if not old_pin:
            self._notify("当前 PIN 不能为空。", "error")
            return
        if not new_pin:
            self._notify("新 PIN 不能为空。", "error")
            return
        if new_pin != confirm_pin:
            self._notify("两次输入的新 PIN 不一致。", "error")
            return
        if new_pin == old_pin:
            self._notify("新旧 PIN 相同，无需修改。", "error")
            return
        if not (PIN_MIN_LENGTH <= len(new_pin) <= PIN_MAX_LENGTH):
            self._notify(
                f"新 PIN 长度需要在 {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} 之间。",
                "error",
            )
            return
        backend = self.backend
        try:
            fn = getattr(backend, "change_pin", None)
            if not callable(fn):
                self._notify("后端不支持修改 PIN。", "error")
                return
            self._touch_hint()
            fn(old_pin, new_pin)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("修改 PIN 失败", exc, secrets=[old_pin, new_pin])
            return
        finally:
            self._clear_status()
        self._notify("PIN 修改成功。", "success")

    @staticmethod
    def _format_value(value: Any) -> str:
        if isinstance(value, bool):
            return "是" if value else "否"
        if value is None:
            return "未知"
        if isinstance(value, (list, tuple)):
            return ", ".join(str(v) for v in value) if value else "无"
        if isinstance(value, dict):
            if not value:
                return "无"
            return ", ".join(f"{k}={v}" for k, v in sorted(value.items(), key=lambda kv: str(kv[0])))
        return str(value)

    def _format_config(self, data: Any) -> str:
        lines: List[str] = ["设备配置（config show）：", ""]
        if not isinstance(data, dict):
            lines.append(f"配置数据格式异常：{data!r}")
            return "\n".join(lines)
        options = data.get("options")
        for key in sorted(data.keys(), key=lambda k: str(k)):
            value = data.get(key)
            if key == "options" and isinstance(value, dict):
                lines.append("选项（options）：")
                if value:
                    for opt_key in sorted(value.keys(), key=lambda k: str(k)):
                        lines.append(f"  - {opt_key}: {self._format_value(value.get(opt_key))}")
                else:
                    lines.append("  （无）")
                continue
            lines.append(f"{key}: {self._format_value(value)}")
        if len(lines) == 2:
            lines.append("（设备未返回配置项）")
        return "\n".join(lines)

    def show_config(self) -> None:
        backend = self.backend
        try:
            fn = getattr(backend, "config_show", None)
            if not callable(fn):
                self._notify("后端不支持读取配置。", "error")
                return
            data = fn()
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("读取配置失败", exc)
            return
        text = self._format_config(data)
        push = getattr(self.app, "push", None)
        if callable(push):
            try:
                push(TextViewScreen(self.app, title="设备配置（config show）", text=text))
                self._notify("已读取设备配置。", "info")
                return
            except Exception:  # noqa: BLE001
                pass
        # 无 push 能力时退化为摘要通知（只显示首行/简短内容）。
        summary = "；".join(line for line in text.splitlines()[1:] if line.strip())
        self._notify(f"设备配置：{summary or '无'}", "info")

    def toggle_always_uv(self) -> None:
        app = self.app
        confirm = getattr(app, "confirm", None)
        if not callable(confirm):
            self._notify("应用不支持确认对话框。", "error")
            return
        ok = confirm(
            "切换 alwaysUv",
            "将切换设备的 alwaysUv 配置。\n"
            "操作时可能需要触摸设备确认；需要输入当前 FIDO PIN。\n"
            "确认继续？",
        )
        if not ok:
            self._notify("已取消切换 alwaysUv。", "info")
            return
        pin = self._prompt_pin("切换 alwaysUv：输入 PIN")
        if pin is None:
            return
        backend = self.backend
        try:
            fn = getattr(backend, "toggle_always_uv", None)
            if not callable(fn):
                self._notify("后端不支持切换 alwaysUv。", "error")
                return
            self._touch_hint()
            fn(pin)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("切换 alwaysUv 失败", exc, secrets=[pin])
            return
        finally:
            self._clear_status()
        self._notify("已切换 alwaysUv 配置。", "success")

    def set_min_pin_length(self) -> None:
        app = self.app
        prompt = getattr(app, "prompt_form", None)
        if not callable(prompt):
            self._notify("应用不支持表单输入。", "error")
            return
        fields = [
            FieldSpec(
                "length",
                "最小 PIN 长度（4-63）",
                kind="int",
                default="4",
                help="请输入 4 到 63 之间的整数。",
                show_default=True,
            ),
            FieldSpec(
                "force_change",
                "要求下次修改 PIN（force-change）",
                kind="bool",
                default=False,
            ),
            FieldSpec(
                "complexity",
                "启用 PIN 复杂度策略（complexity）",
                kind="bool",
                default=False,
            ),
        ]
        values = prompt("设置最小 PIN 长度", fields)
        if values is None:
            self._notify("已取消。", "info")
            return
        raw_length = values.get("length", "")
        try:
            if isinstance(raw_length, bool):
                raise ValueError("bool")
            length = int(str(raw_length).strip(), 10)
        except Exception:  # noqa: BLE001
            self._notify("最小 PIN 长度必须是整数。", "error")
            return
        if not (PIN_MIN_LENGTH <= length <= PIN_MAX_LENGTH):
            self._notify(
                f"最小 PIN 长度必须在 {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} 之间。",
                "error",
            )
            return
        force_change = bool(values.get("force_change", False))
        complexity = bool(values.get("complexity", False))
        confirm = getattr(app, "confirm", None)
        if not callable(confirm):
            self._notify("应用不支持确认对话框。", "error")
            return
        ok = confirm(
            "设置最小 PIN 长度",
            "即将设置设备最小 PIN 长度：\n"
            f"  最小长度：{length}\n"
            f"  force-change（强制修改 PIN）：{'是' if force_change else '否'}\n"
            f"  PIN 复杂度策略：{'是' if complexity else '否'}\n"
            "操作时可能需要触摸设备确认；需要输入当前 FIDO PIN。\n"
            "确认继续？",
        )
        if not ok:
            self._notify("已取消设置最小 PIN 长度。", "info")
            return
        pin = self._prompt_pin("设置最小 PIN 长度：输入 PIN")
        if pin is None:
            return
        backend = self.backend
        try:
            fn = getattr(backend, "set_min_pin_length", None)
            if not callable(fn):
                self._notify("后端不支持设置最小 PIN 长度。", "error")
                return
            self._touch_hint()
            fn(pin, length, force_change=force_change, complexity=complexity)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("设置最小 PIN 长度失败", exc, secrets=[pin])
            return
        finally:
            self._clear_status()
        self._notify(f"已设置最小 PIN 长度为 {length}。", "success")

    def reset_device(self) -> None:
        app = self.app
        confirm = getattr(app, "confirm", None)
        if not callable(confirm):
            self._notify("应用不支持确认对话框。", "error")
            return
        ok = confirm(
            "重置设备（恢复出厂）",
            "警告：此操作会清空设备上的 PIN、resident Passkey、OATH 等全部数据，"
            "且无法撤销。\n"
            "执行时请持续触摸或按住设备按钮，直到操作完成。\n"
            "如确认重置，请输入 RESET 后按回车。",
            require_text="RESET",
        )
        if not ok:
            self._notify("已取消重置（未输入 RESET 或取消确认）。", "info")
            return
        backend = self.backend
        try:
            fn = getattr(backend, "reset", None)
            if not callable(fn):
                self._notify("后端不支持重置设备。", "error")
                return
            self._touch_hint()
            self._notify("正在重置设备：请持续触摸或按住设备按钮，直到操作完成。", "warn")
            fn()
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._notify_error("重置设备失败", exc)
            return
        finally:
            self._clear_status()
        self._notify("设备已重置（恢复出厂设置）。", "success")


def build_screen(app: Any) -> Screen:
    return CtapScreen(app)
