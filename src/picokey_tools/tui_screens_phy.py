"""EF_PHY / LED 管理屏幕。

通过 ``picokey-phy`` 系统脚本读取/修改 Pico FIDO 的 EF_PHY 物理配置
（LED 驱动/引脚/顺序/亮度/按键确认超时）以及进入 BOOTSEL 模式。
本模块不直接访问 PC/SC 或设备，也不重新实现 APDU/TLV：所有设备操作都经
``app.backend`` 定位脚本、通过 ``tui_backend.phy_*_argv`` 构建 argv，再交给
``app.run_external`` 执行。所有写入与重启操作都必须先由用户确认。

set 表单使用可留空的文本字段（``default=""``），以便在真实 curses
``FormScreen`` 中只填写需要修改的项：

- ``led-driver`` / ``led-order`` 在提交时严格校验选项列表；
- ``led-gpio`` / ``brightness`` / ``button-timeout`` 在提交时严格校验整数范围；
- 空字符串/仅空白表示不修改，不会出现在传给 ``picokey-phy set`` 的 argv 中；
- 至少填写一个配置字段才会执行写入；全部为空时给出中文错误且不执行写入；
- 唯一的例外是仅勾选 ``dry-run``：此时允许不填任何配置字段（仅为演示/调试），
  但仍需确认且不会写入设备；
- 命令失败的完整 stdout/stderr 仅显示在临时 TextViewScreen 中，不写入
  ``notify`` 内存日志；日志只记录动作名、退出码/中文摘要。
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .tui_backend import (
    clean_text,
    command_summary,
    parse_phy_read,
    phy_bootsel_argv,
    phy_preset_zero_argv,
    phy_read_argv,
    phy_set_argv,
    redact_text,
)
from .tui_ui import FieldSpec, MenuScreen, TextViewScreen

__all__ = [
    "MENU_LABEL",
    "PHY_SCRIPT",
    "PhyScreen",
    "build_screen",
    "build_set_fields",
    "format_phy_read",
]

MENU_LABEL = "EF_PHY / LED"
PHY_SCRIPT = "picokey-phy"

LED_DRIVERS = ("pico", "pimoroni", "ws2812", "none")
LED_ORDERS = ("RGB", "RBG", "GRB", "GBR", "BRG", "BGR")

_REBOOT_HINT = (
    "提示：设备会自动重启；如启用按键确认请按 BOOTSEL / BOOT 键。"
)


# ---------------------------------------------------------------------------
# 纯逻辑辅助：表单字段、输出解析显示、错误提示
# ---------------------------------------------------------------------------
def build_set_fields() -> List[FieldSpec]:
    """构建 ``picokey-phy set`` 表单字段。

    所有配置字段均为 ``kind="text", default=""``，空值表示不修改；这样在真实
    ``FormScreen`` 中可直接提交空值，且默认不会自动带上任何选项/整数。
    选项与数值范围在 :meth:`PhyScreen.set_phy` 中严格校验。
    """
    return [
        FieldSpec(
            name="led-driver",
            label="LED 驱动",
            kind="text",
            default="",
            help="可选 pico / pimoroni / ws2812 / none；留空表示不修改。",
        ),
        FieldSpec(
            name="led-gpio",
            label="LED GPIO（0-29）",
            kind="text",
            default="",
            help="LED 数据引脚，整数范围 0-29；留空表示不修改。",
        ),
        FieldSpec(
            name="led-order",
            label="LED 颜色顺序",
            kind="text",
            default="",
            help="可选 RGB / RBG / GRB / GBR / BRG / BGR；留空表示不修改。",
        ),
        FieldSpec(
            name="brightness",
            label="亮度（0-15）",
            kind="text",
            default="",
            help="LED 亮度，整数范围 0-15；留空表示不修改。",
        ),
        FieldSpec(
            name="button-timeout",
            label="按键确认超时秒数（0-255）",
            kind="text",
            default="",
            help="整数范围 0-255，0 表示禁用按键确认；留空表示不修改。",
        ),
        FieldSpec(
            name="dry-run",
            label="仅 dry-run（只打印，不写入）",
            kind="bool",
            default=False,
        ),
        FieldSpec(
            name="no-reboot",
            label="写入后不自动重启（no-reboot）",
            kind="bool",
            default=False,
        ),
    ]


def _safe_text(value: Any, max_length: int = 400) -> str:
    return redact_text(clean_text(value, max_length=max_length)).strip()


def _has_parsed_fields(parsed: Mapping[str, Any]) -> bool:
    if parsed.get("raw_length") is not None or parsed.get("raw_hex"):
        return True
    for key in (
        "vid_pid",
        "led_gpio",
        "brightness",
        "button_timeout",
        "led_driver",
        "led_order",
        "opts_hex",
        "usb_product",
        "enabled_usb_interfaces",
    ):
        if parsed.get(key) is not None:
            return True
    items = parsed.get("items")
    if isinstance(items, Mapping) and items:
        return True
    return False


def format_phy_read(text: Any) -> Tuple[str, bool]:
    """把 ``picokey-phy read`` 输出格式化为可显示文本。

    返回 ``(display_text, parsed_ok)``；无法识别任何字段时回退显示原始输出。
    """
    raw = clean_text(text if text is not None else "")
    try:
        parsed = parse_phy_read(raw)
    except Exception:  # noqa: BLE001 - 解析器异常时也必须能显示原文
        parsed = None
    if not isinstance(parsed, Mapping):
        parsed = {}

    if not _has_parsed_fields(parsed):
        fallback = raw.strip()
        if not fallback:
            fallback = "（脚本没有输出可显示的内容）"
        return "未能解析 EF_PHY 字段，以下为原始输出：\n" + fallback, False

    lines: List[str] = []
    raw_length = parsed.get("raw_length")
    raw_hex = parsed.get("raw_hex")
    if raw_length is not None or raw_hex:
        length_text = f"{raw_length} 字节" if raw_length is not None else "长度未知"
        if raw_hex:
            lines.append(f"原始数据（{length_text}）：{raw_hex}")
        else:
            lines.append(f"原始数据：{length_text}")
    if parsed.get("vid_pid"):
        lines.append(f"VID:PID：{parsed['vid_pid']}")
    if parsed.get("usb_product") is not None:
        lines.append(f"USB 产品名：{parsed['usb_product']}")
    if parsed.get("led_driver") is not None:
        lines.append(f"LED 驱动：{parsed['led_driver']}")
    if parsed.get("led_order") is not None:
        lines.append(f"LED 颜色顺序：{parsed['led_order']}")
    if parsed.get("led_gpio") is not None:
        lines.append(f"LED GPIO：{parsed['led_gpio']}")
    if parsed.get("brightness") is not None:
        lines.append(f"LED 亮度：{parsed['brightness']}")
    if parsed.get("button_timeout") is not None:
        timeout = parsed.get("button_timeout")
        disabled = bool(parsed.get("button_timeout_disabled"))
        suffix = "（已禁用）" if disabled or timeout == 0 else ""
        lines.append(f"按键确认超时：{timeout} 秒{suffix}")
    if parsed.get("opts_hex"):
        names = [str(x) for x in parsed.get("opts_names") or ()]
        suffix = f"（{', '.join(names)}）" if names else ""
        lines.append(f"OPTS：{parsed['opts_hex']}{suffix}")
    if parsed.get("enabled_usb_interfaces"):
        names = [
            str(x) for x in parsed.get("enabled_usb_interface_names") or ()
        ]
        suffix = f"（{', '.join(names)}）" if names else ""
        lines.append(f"启用的 USB 接口：{parsed['enabled_usb_interfaces']}{suffix}")
    items = parsed.get("items")
    if isinstance(items, Mapping) and items:
        lines.append("TLV 字段：")
        for tag, item in items.items():
            if isinstance(item, Mapping):
                lines.append(
                    f"  [{tag}] len={item.get('len')} hex={item.get('hex')}"
                )
            else:
                lines.append(f"  [{tag}] {item}")
    raw_clean = raw.strip()
    if raw_clean:
        lines.append("")
        lines.append("原始输出：")
        lines.extend(raw_clean.splitlines())
    return "\n".join(lines), True


def _error_hints(text: str, returncode: int) -> List[str]:
    raw = text or ""
    lower = raw.lower()
    hints: List[str] = []

    def add(message: str) -> None:
        if message not in hints:
            hints.append(message)

    if "smartcard" in lower or "pyscard" in lower:
        add("缺少系统 python3-pyscard：请运行 sudo apt-get install -y python3-pyscard。")
    if (
        "未发现 pc/sc 读卡器" in raw
        or "未找到读卡器" in raw
        or "no reader" in lower
        or ("pc/sc" in lower and "读卡器" in raw)
    ):
        add("请确认读卡器已连接、pcscd 正在运行，并已按需运行 scripts/setup-ccid.sh。")
    if (
        "未找到脚本" in raw
        or "找不到命令" in raw
        or "no such file" in lower
    ):
        add(
            "未找到 picokey-phy 脚本：请运行 ./scripts/install.sh，"
            "或确认仓库 scripts/picokey-phy 可执行。"
        )
    if (
        returncode == 124
        or "超时" in raw
        or "timeout" in lower
        or "timed out" in lower
    ):
        add("操作超时：若设备启用了按键确认，请在设备上按一下 BOOTSEL / BOOT 键后重试。")
    elif "按键确认" in raw:
        add("如设备启用了按键确认，请在写入时按一下设备上的 BOOTSEL / BOOT 键。")
    return hints


def _coerce_result(result: Any) -> Tuple[int, str, str, str]:
    """从 CommandResult/映射/普通对象提取 (rc, stdout, stderr, error)。"""
    if isinstance(result, Mapping):
        rc_raw = result.get("returncode", -1)
        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")
        error = result.get("error")
    else:
        rc_raw = getattr(result, "returncode", -1)
        stdout = getattr(result, "stdout", "")
        stderr = getattr(result, "stderr", "")
        error = getattr(result, "error", None)
    try:
        rc = int(rc_raw)
    except Exception:  # noqa: BLE001
        rc = -1
    return (
        rc,
        clean_text("" if stdout is None else stdout),
        clean_text("" if stderr is None else stderr),
        "" if error is None else clean_text(str(error)),
    )


def _result_output_text(result: Any) -> str:
    _rc, stdout, stderr, error = _coerce_result(result)
    parts: List[str] = []
    if stdout.strip():
        parts.append(stdout.strip())
    if stderr.strip():
        parts.append("stderr:\n" + stderr.strip())
    if error.strip():
        parts.append("错误：\n" + error.strip())
    if not parts:
        return "（脚本没有输出任何内容）"
    return "\n".join(parts)


def _result_failure_detail(result: Any) -> str:
    rc, stdout, stderr, error = _coerce_result(result)
    if error.strip():
        base = error.strip()
    elif stderr.strip():
        base = stderr.strip()
    elif stdout.strip():
        base = stdout.strip()
    else:
        base = f"命令退出码 {rc}"
    parts = [base]
    if stderr.strip() and stderr.strip() not in base:
        parts.append("脚本 stderr：\n" + stderr.strip())
    if stdout.strip() and stdout.strip() not in base:
        parts.append("脚本输出：\n" + stdout.strip())
    hints = _error_hints(base + "\n" + stderr + "\n" + stdout, rc)
    if hints:
        parts.append("排查提示：\n" + "\n".join(f"- {hint}" for hint in hints))
    return "\n\n".join(parts)


def _optional_choice(value: Any, label: str, allowed: Sequence[str]) -> Tuple[Optional[str], Optional[str]]:
    if value is None:
        return None, None
    if isinstance(value, bool):
        return None, f"“{label}”只能是以下选项之一：{', '.join(allowed)}。"
    text = str(value).strip()
    if text == "":
        return None, None
    if text not in allowed:
        return None, f"“{label}”只能是以下选项之一：{', '.join(allowed)}。"
    return text, None


def _optional_int(
    value: Any, label: str, minimum: int, maximum: int
) -> Tuple[Optional[int], Optional[str]]:
    if value is None:
        return None, None
    if isinstance(value, bool):
        return None, f"“{label}”必须是整数。"
    if isinstance(value, int):
        number = value
    else:
        text = str(value).strip()
        if text == "":
            return None, None
        try:
            number = int(text, 10)
        except Exception:  # noqa: BLE001
            return None, f"“{label}”必须是整数。"
    if not (minimum <= number <= maximum):
        return None, f"“{label}”必须在 {minimum}-{maximum} 之间。"
    return number, None


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    return text in ("1", "true", "yes", "y", "是", "on")


def _pick(values: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in values:
            return values[key]
    return None


# ---------------------------------------------------------------------------
# 屏幕
# ---------------------------------------------------------------------------
class PhyScreen(MenuScreen):
    title = MENU_LABEL
    footer = "↑↓ 选择  Enter 执行  q/Esc 返回  Ctrl-C 退出"

    def __init__(self, app: Any = None) -> None:
        super().__init__(app, title=MENU_LABEL)
        self.last_output = ""
        self.last_error = ""
        self.last_parsed: Optional[Dict[str, Any]] = None
        self.add_item(
            {
                "label": "读取当前 EF_PHY 配置（read，只读）",
                "action": self.read_phy,
                "description": "调用 picokey-phy read；解析显示的 LED 驱动/引脚/亮度/按键超时等，解析失败则显示原文。",
                "enabled": True,
            }
        )
        self.add_item(
            {
                "label": "应用预设 zero（RP2040-Zero）",
                "action": self.preset_zero,
                "description": "WS2812 驱动、GPIO 16、GRB、亮度 15、按键确认 30 秒；确认后写入并自动重启。",
                "enabled": True,
            }
        )
        self.add_item(
            {
                "label": "修改 EF_PHY 配置（set）",
                "action": self.set_phy,
                "description": "表单填写驱动/GPIO/颜色顺序/亮度/按键超时/dry-run/no-reboot；只传非空字段，执行前确认。",
                "enabled": True,
            }
        )
        self.add_item(
            {
                "label": "重启进入 BOOTSEL 模式（bootsel）",
                "action": self.bootsel,
                "description": "强确认后在终端运行 picokey-phy bootsel；按终端提示按住 BOOTSEL/BOOT 后按回车。",
                "enabled": True,
            }
        )

    def on_enter(self) -> None:
        self._set_status(
            "EF_PHY / LED：读取不会写入；预设/修改/bootsel 均需确认后才执行。"
        )

    # -- 通用辅助 --
    def _notify_text(self, text: Any, level: str = "info", max_length: int = 280) -> None:
        cleaned = _safe_text(text, max_length=max_length)
        notify = getattr(self.app, "notify", None)
        if callable(notify):
            try:
                notify(cleaned, level)
            except Exception:  # noqa: BLE001
                pass

    def _fail_notify(
        self,
        title: str,
        detail: Any = "",
        *,
        notify_summary: Optional[Any] = None,
    ) -> None:
        """记录错误详情到屏幕状态，但 notify 只写中文摘要/动作名。

        ``detail`` 可能包含异常/后端原因或较长的上下文，仅保存在
        ``last_error`` 中；若调用方需要把简短的中文校验原因显示在日志里，
        通过 ``notify_summary`` 显式传入，禁止把脚本 stdout/stderr 传入。
        """
        detail_text = _safe_text(detail, max_length=400)
        text = f"{title}：{detail_text}" if detail_text else str(title)
        self.last_error = text
        if notify_summary is None:
            summary = str(title)
        else:
            summary_text = _safe_text(notify_summary, max_length=180)
            summary = f"{title}：{summary_text}" if summary_text else str(title)
        self._notify_text(summary, "error")
        self._set_status(summary)

    def _show_text(self, title: str, text: str) -> None:
        self.last_output = text
        app = self.app
        push = getattr(app, "push", None)
        if callable(push):
            try:
                push(TextViewScreen(app, title=title, text=text))
                return
            except Exception:  # noqa: BLE001
                pass
        # 没有可压入的 TextView 时也不能把详细输出写进 notify 日志。
        self._notify_text(f"{title}（详细内容未写入日志）", "info")

    def _show_command_failure(self, title: str, result: Any) -> None:
        rc, _stdout, stderr, error = _coerce_result(result)
        detail = _result_failure_detail(result)
        text = f"{title}\n\n{detail}"
        self.last_error = text
        self.last_output = text
        # notify 仅记录动作名 + 退出码/中文摘要；完整 stdout/stderr 只进
        # 临时 TextViewScreen / last_output，不写入内存日志 ring。
        probe = f"{error}\n{stderr}\n{_stdout}"
        timed_out = rc == 124 or "超时" in probe or "timeout" in probe.lower()
        if rc != -1 and rc is not None:
            summary = f"{title}（退出码 {rc}）"
        else:
            summary = f"{title}（命令未正常完成）"
        if timed_out:
            summary += "：操作超时，请按提示重试。"
        self._notify_text(summary, "error")
        self._set_status(f"{title}（详见错误输出）")
        self._show_text("EF_PHY 操作失败", text)

    def _resolve_script(self) -> Optional[str]:
        app = self.app
        backend = getattr(app, "backend", None)
        if backend is None:
            self._fail_notify(
                "无法定位 picokey-phy 脚本",
                "后端不可用（缺少 app.backend），请确认 TUI 已正确初始化。",
            )
            return None
        require = getattr(backend, "require_script", None)
        if callable(require):
            try:
                path = require(PHY_SCRIPT)
            except KeyboardInterrupt:
                raise
            except Exception as exc:  # noqa: BLE001
                self._fail_notify(
                    "无法定位 picokey-phy 脚本", _safe_text(exc, max_length=300)
                )
                return None
            if path:
                return str(path)
            self._fail_notify(
                "未找到 picokey-phy 脚本",
                "请运行 ./scripts/install.sh 或确认仓库 scripts/picokey-phy 可执行。",
            )
            return None
        find = getattr(backend, "find_script", None)
        if callable(find):
            try:
                found = find(PHY_SCRIPT)
            except KeyboardInterrupt:
                raise
            except Exception as exc:  # noqa: BLE001
                self._fail_notify(
                    "无法定位 picokey-phy 脚本", _safe_text(exc, max_length=300)
                )
                return None
            if isinstance(found, (tuple, list)) and found:
                if found[0]:
                    return str(found[0])
                reason = found[1] if len(found) > 1 and found[1] else ""
                self._fail_notify(
                    "未找到 picokey-phy 脚本",
                    str(reason)
                    or "请运行 ./scripts/install.sh 或确认仓库 scripts/picokey-phy 可执行。",
                )
                return None
            if isinstance(found, str) and found:
                return found
            self._fail_notify(
                "未找到 picokey-phy 脚本",
                "请运行 ./scripts/install.sh 或确认仓库 scripts/picokey-phy 可执行。",
            )
            return None
        # 没有脚本定位接口的测试后端：交给 run_command 报“找不到命令”。
        return PHY_SCRIPT

    def _confirm(
        self, title: str, message: str, *, require_text: Optional[str] = None
    ) -> bool:
        fn = getattr(self.app, "confirm", None)
        if not callable(fn):
            self._fail_notify("确认失败", "当前应用不支持确认对话框，已取消操作。")
            return False
        try:
            if require_text is not None:
                return bool(fn(title, message, require_text=require_text))
            return bool(fn(title, message))
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail_notify("确认失败", _safe_text(exc, max_length=300))
            return False

    def _prompt_form(self, title: str, fields: Sequence[Any]) -> Optional[Mapping[str, Any]]:
        fn = getattr(self.app, "prompt_form", None)
        if not callable(fn):
            self._fail_notify("表单不可用", "当前应用不支持表单输入，已取消操作。")
            return None
        try:
            values = fn(title, fields)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail_notify("表单失败", _safe_text(exc, max_length=300))
            return None
        if values is None:
            return None
        if not isinstance(values, Mapping):
            self._fail_notify("表单结果无效", "表单未返回有效的字段字典，已取消操作。")
            return None
        return values

    def _run_phy(
        self, argv: Sequence[str], *, capture: bool, warning: Optional[str] = None
    ) -> Any:
        run = getattr(self.app, "run_external", None)
        if not callable(run):
            self._fail_notify("无法运行 picokey-phy", "当前应用不支持运行外部命令。")
            return None
        try:
            return run(
                list(argv),
                stdin_data=None,
                interactive=True,
                capture=bool(capture),
                warning=warning,
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail_notify("执行 picokey-phy 失败", _safe_text(exc, max_length=300))
            return None

    # -- 操作：read --
    def read_phy(self) -> None:
        script = self._resolve_script()
        if script is None:
            return
        argv = phy_read_argv(script)
        result = self._run_phy(argv, capture=True)
        if result is None:
            return
        rc, _stdout, _stderr, error = _coerce_result(result)
        if rc != 0 or error.strip():
            self._show_command_failure("读取 EF_PHY 失败", result)
            return
        _text = _result_output_text(result)
        display_text, parsed_ok = format_phy_read(_text)
        try:
            self.last_parsed = parse_phy_read(_text)
        except Exception:  # noqa: BLE001
            self.last_parsed = None
        self._show_text("EF_PHY 读取结果", display_text)
        if parsed_ok:
            self._notify_text("已读取 EF_PHY 配置。", "info")
        else:
            self._notify_text(
                "已读取 EF_PHY 输出（未能解析字段，已显示原始文本）。", "warn"
            )
        self._set_status("EF_PHY 读取完成")

    # -- 操作：preset zero --
    def preset_zero(self) -> None:
        script = self._resolve_script()
        if script is None:
            return
        message = "\n".join(
            [
                "即将应用 RP2040-Zero 预设到设备的 EF_PHY：",
                "- LED 驱动：ws2812",
                "- LED GPIO：16",
                "- LED 颜色顺序：GRB",
                "- 亮度：15",
                "- 按键确认超时：30 秒",
                "",
                "这会写入设备配置；写入后设备会自动重启。",
                "如设备启用了按键确认，请在写入时按一下 BOOTSEL / BOOT 键。",
                "",
                "是否确认执行 preset zero？",
            ]
        )
        if not self._confirm("确认应用预设 zero", message):
            self._notify_text("已取消应用预设 zero，未写入设备。", "info")
            return
        argv = phy_preset_zero_argv(script)
        result = self._run_phy(
            argv,
            capture=True,
            warning="正在应用 EF_PHY 预设 zero；如启用按键确认请按 BOOTSEL / BOOT 键。",
        )
        if result is None:
            return
        rc, _stdout, _stderr, error = _coerce_result(result)
        if rc != 0 or error.strip():
            self._show_command_failure("应用预设 zero 失败", result)
            return
        output = _result_output_text(result)
        display_text = "\n\n".join([output, _REBOOT_HINT])
        self._show_text("预设 zero 执行结果", display_text)
        self._notify_text("已应用预设 zero；设备会自动重启。", "info")
        self._set_status("EF_PHY 预设 zero 已应用")

    # -- 操作：set --
    def set_phy(self) -> None:
        fields = build_set_fields()
        values = self._prompt_form("修改 EF_PHY 配置", fields)
        if values is None:
            self._notify_text("已取消修改 EF_PHY。", "info")
            return
        try:
            driver, err = _optional_choice(
                _pick(values, "led-driver", "led_driver"), "LED 驱动", LED_DRIVERS
            )
            if err:
                self._fail_notify("参数校验失败", err, notify_summary=err)
                return
            gpio, err = _optional_int(
                _pick(values, "led-gpio", "led_gpio"), "LED GPIO", 0, 29
            )
            if err:
                self._fail_notify("参数校验失败", err, notify_summary=err)
                return
            order, err = _optional_choice(
                _pick(values, "led-order", "led_order"), "LED 颜色顺序", LED_ORDERS
            )
            if err:
                self._fail_notify("参数校验失败", err, notify_summary=err)
                return
            brightness, err = _optional_int(
                _pick(values, "brightness"), "亮度", 0, 15
            )
            if err:
                self._fail_notify("参数校验失败", err, notify_summary=err)
                return
            timeout, err = _optional_int(
                _pick(values, "button-timeout", "button_timeout"),
                "按键确认超时",
                0,
                255,
            )
            if err:
                self._fail_notify("参数校验失败", err, notify_summary=err)
                return
            dry_run = _coerce_bool(_pick(values, "dry-run", "dry_run"))
            no_reboot = _coerce_bool(_pick(values, "no-reboot", "no_reboot"))
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail_notify("参数校验失败", _safe_text(exc, max_length=300))
            return

        has_config_field = any(
            value is not None
            for value in (driver, gpio, order, brightness, timeout)
        )
        if not has_config_field and not dry_run:
            message = (
                "未填写任何需要修改的字段，未执行任何写入。"
                "请至少填写 led-driver / led-gpio / led-order / brightness / "
                "button-timeout 之一（仅 dry-run 时可不填字段）。"
            )
            self._fail_notify(
                "参数校验失败", message, notify_summary=message
            )
            return

        script = self._resolve_script()
        if script is None:
            return
        try:
            argv = phy_set_argv(
                script,
                led_driver=driver,
                led_gpio=gpio,
                led_order=order,
                brightness=brightness,
                button_timeout=timeout,
                no_reboot=no_reboot,
                dry_run=dry_run,
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail_notify(
                "参数无效",
                _safe_text(exc, max_length=300),
                notify_summary="命令参数校验失败。",
            )
            return

        summary_lines: List[str] = []
        if driver is not None:
            summary_lines.append(f"LED 驱动：{driver}")
        if gpio is not None:
            summary_lines.append(f"LED GPIO：{gpio}")
        if order is not None:
            summary_lines.append(f"LED 颜色顺序：{order}")
        if brightness is not None:
            summary_lines.append(f"亮度：{brightness}")
        if timeout is not None:
            summary_lines.append(f"按键确认超时：{timeout} 秒")
        summary_lines.append(f"dry-run：{'是（仅打印，不写入）' if dry_run else '否'}")
        summary_lines.append(f"写入后不重启（no-reboot）：{'是' if no_reboot else '否'}")
        if dry_run:
            tail = "当前为 dry-run：只打印将要写入的数据，不会写入设备。"
        elif no_reboot:
            tail = "写入后不会自动重启；需要重新插拔设备后 LED/按键配置才会生效。"
        else:
            tail = (
                "写入后设备会自动重启；如启用按键确认请按 BOOTSEL / BOOT 键。"
            )
        message = "\n".join(
            [
                "即将修改 EF_PHY 配置：",
                *[f"- {line}" for line in summary_lines],
                "",
                f"命令摘要：{command_summary(argv)}",
                "",
                tail,
                "",
                "是否确认执行？",
            ]
        )
        if not self._confirm("确认修改 EF_PHY", message):
            self._notify_text("已取消修改 EF_PHY，未执行。", "info")
            return
        warning = None
        if not dry_run:
            warning = (
                "正在写入 EF_PHY；如设备启用了按键确认，请按 BOOTSEL / BOOT 键。"
            )
        result = self._run_phy(argv, capture=True, warning=warning)
        if result is None:
            return
        rc, _stdout, _stderr, error = _coerce_result(result)
        if rc != 0 or error.strip():
            self._show_command_failure("修改 EF_PHY 失败", result)
            return
        output = _result_output_text(result)
        if dry_run:
            hint = "dry-run 完成：未写入设备。"
        elif no_reboot:
            hint = "已写入但未自动重启；需要重新插拔设备后配置才会生效。"
        else:
            hint = _REBOOT_HINT
        display_text = "\n\n".join([output, hint])
        self._show_text("EF_PHY 修改结果", display_text)
        if dry_run:
            self._notify_text("EF_PHY dry-run 完成（未写入设备）。", "info")
            self._set_status("EF_PHY dry-run 完成")
        else:
            self._notify_text("EF_PHY 配置已写入。", "info")
            self._set_status("EF_PHY 配置已修改")

    # -- 操作：bootsel --
    def bootsel(self) -> None:
        script = self._resolve_script()
        if script is None:
            return
        message = "\n".join(
            [
                "即将重启设备进入 BOOTSEL（RPI-RP2）模式。",
                "脚本会在终端中提示操作；请先按住设备上的 BOOTSEL/BOOT 按键，",
                "再按回车继续（需要交互式终端，退出后会返回本界面）。",
                "",
                "此操作会使设备重启，请确认已保存工作并了解风险。",
                "请输入 BOOTSEL 后按回车确认，按 Esc 取消。",
            ]
        )
        if not self._confirm(
            "确认重启进入 BOOTSEL 模式", message, require_text="BOOTSEL"
        ):
            self._notify_text("已取消进入 BOOTSEL 模式。", "info")
            return
        argv = phy_bootsel_argv(script)
        result = self._run_phy(
            argv,
            capture=False,
            warning="正在运行 picokey-phy bootsel：请按终端提示按住 BOOTSEL/BOOT 后按回车。",
        )
        if result is None:
            return
        rc, _stdout, _stderr, error = _coerce_result(result)
        if rc != 0 or error.strip():
            self._show_command_failure("进入 BOOTSEL 模式失败", result)
            return
        self._notify_text(
            "已执行 BOOTSEL 重启流程；若未出现 RPI-RP2，请断电后按住 BOOTSEL 再上电重试。",
            "info",
        )
        self._set_status("BOOTSEL 重启流程已结束")


def build_screen(app: Any) -> PhyScreen:
    """由 TUI 主菜单调用的屏幕工厂。"""
    return PhyScreen(app)
