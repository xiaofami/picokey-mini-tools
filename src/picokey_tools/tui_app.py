"""picokey-tui 入口与主菜单装配。

模块顶层只导入标准库；``curses``、``tui_backend``/``tui_ui`` 以及各功能屏幕
模块全部延迟导入，保证 ``--help``/``--version`` 与非 TTY 报错路径不触碰
curses/fido2，也不访问真实设备。
"""
from __future__ import annotations

import argparse
import importlib
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__

__all__ = ["main"]


def __getattr__(name: str) -> Any:
    """按需暴露仪表盘屏幕类，避免入口模块顶层导入 UI/curses。"""
    if name == "DashboardScreen":
        from .tui_ui import DashboardScreen

        return DashboardScreen
    raise AttributeError(name)

# (模块名, 缺失时显示的固定中文名称)
SCREEN_MODULES: Tuple[Tuple[str, str], ...] = (
    ("tui_screens_ctap", "PIN / 配置 / 重置"),
    ("tui_screens_passkey", "Passkey"),
    ("tui_screens_oath", "OATH / TOTP / HOTP"),
    ("tui_screens_phy", "EF_PHY / LED"),
    ("tui_screens_flash", "备份 / 恢复 / 刷固件"),
    ("tui_screens_offline", "离线工具 / 安全审计"),
)

MISSING_MODULE_LABEL = "模块未加载（{name}）"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="picokey-tui",
        description=(
            "picokey-tui：Pico Key / FIDO2 / OATH / EF_PHY / 备份与离线工具的中文终端管理界面。"
            "需要交互式终端（TTY）。"
        ),
        epilog=(
            "常用按键：方向键/Enter 选择，q/Esc 返回或退出，r 刷新，o 仪表盘刷新 OATH 摘要，"
            "Ctrl-C 退出。所有敏感输入均在界面内隐藏输入，日志仅保存在内存中。"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="禁用终端颜色（仅使用单色/反显回退）。",
    )
    return parser


def _is_tty(stream: Any) -> bool:
    try:
        isatty = getattr(stream, "isatty", None)
        if not callable(isatty):
            return False
        return bool(isatty())
    except Exception:
        return False


def _safe_error_text(exc: Any, max_length: int = 300) -> str:
    try:
        from .tui_backend import clean_text, redact_text

        text = redact_text(clean_text(exc, max_length=max_length))
    except Exception:
        try:
            text = str(exc)
        except Exception:
            text = exc.__class__.__name__
    text = text.replace("\r", " ").replace("\n", " ").strip()
    if len(text) > max_length:
        text = text[:max_length] + "…"
    return text or "未知错误"


def _load_module_screen(
    app: Any, module_name: str, fallback_label: str
) -> Tuple[Optional[Any], str, Optional[str]]:
    """导入单个屏幕模块并调用 ``build_screen(app)``。

    返回 ``(screen, label, error)``；失败时 screen 为 None、label 为应显示的
    名称、error 为简短中文原因。
    """
    label = fallback_label
    try:
        package = __package__ or "picokey_tools"
        module = importlib.import_module(f"{package}.{module_name}")
        module_label = getattr(module, "MENU_LABEL", None)
        if module_label:
            label = str(module_label)
        builder = getattr(module, "build_screen", None)
        if not callable(builder):
            raise RuntimeError("缺少 build_screen")
        screen = builder(app)
        if screen is None:
            raise RuntimeError("build_screen 返回空屏幕")
        return screen, label, None
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        return None, label, _safe_error_text(exc, max_length=200)


def _format_logs(app: Any) -> str:
    header = "最近操作日志（仅内存 ring buffer，最多 200 条；不写日志文件，不保存到磁盘）："
    logs = getattr(app, "logs", None)
    entries: List[str] = []
    if logs is not None:
        try:
            for entry in logs:
                if hasattr(entry, "format") and callable(entry.format):
                    entries.append(str(entry.format()))
                else:
                    entries.append(str(entry))
        except Exception:
            entries = []
    if not entries:
        return header + "\n\n暂无日志。"
    return header + "\n\n" + "\n".join(entries)


def _help_text() -> str:
    return "\n".join(
        [
            f"picokey-tui {__version__} — Pico Key 终端管理工具",
            "",
            "启动方式：",
            "  picokey-tui              启动终端管理界面（需要交互式 TTY）",
            "  picokey-tui --help       显示帮助",
            "  picokey-tui --version    显示版本",
            "  picokey-tui --no-color   禁用颜色（单色/反显回退）",
            "",
            "主菜单：",
            "  仪表盘：查看 FIDO 设备、固件、PIN 状态、PC/SC 读卡器、脚本可用性与",
            "          PIN 审计后端；r 刷新，o 显式刷新 OATH 摘要，q 退出。",
            "  PIN / 配置 / 重置、Passkey、OATH / TOTP / HOTP、EF_PHY / LED、",
            "  备份 / 恢复 / 刷固件、离线工具 / 安全审计（按已安装模块显示）。",
            "  操作日志：查看本次运行的内存日志（最多 200 条）。",
            "  帮助 / 关于：显示本说明。",
            "  退出：退出 picokey-tui。",
            "",
            "通用按键：",
            "  方向键 / Tab：选择或切换字段；Enter：确认/打开/提交。",
            "  Esc：取消表单/确认框或返回；q：返回上级/退出；Ctrl-C：退出（终端自动恢复）。",
            "  表单中 secret 字段仅显示掩码，不回显；确认框可要求输入指定文本（如 RESET）。",
            "  交互式外部命令执行时会暂时挂起界面，结束后按回车返回并重绘界面。",
            "",
            "安全说明：",
            "  - PIN、OATH access code/secret/URI 只通过隐藏输入框或 stdin 传入，不进入 argv/环境变量。",
            "  - OATH 验证码、PIN、secret、备份/审计敏感输出不会写入日志；日志只保存在内存中。",
            "  - 仪表盘不会自动执行备份、审计、提取、刷机、恢复或任何写操作；所有敏感/写操作均需显式触发并确认。",
            "  - 离线工具仅限对自有或已获授权的备份使用；输出文件请妥善保管（工具会强制 0600）。",
        ]
    )


def _quit_app(app: Any) -> None:
    fn = getattr(app, "quit", None)
    if callable(fn):
        fn()
        return
    pop = getattr(app, "pop", None)
    if callable(pop):
        pop()


def build_main_menu(app: Any) -> Any:
    """按固定顺序装配主菜单：仪表盘、功能模块、日志、帮助、退出。"""
    from .tui_ui import DashboardScreen, MenuScreen, TextViewScreen

    items: List[Dict[str, Any]] = []

    def _open_dashboard() -> None:
        app.push(DashboardScreen(app))

    items.append(
        {
            "label": "仪表盘",
            "action": _open_dashboard,
            "description": "FIDO 设备/固件/PIN 状态、PC/SC、脚本与 PIN 审计后端概览；不会自动执行敏感操作。",
            "enabled": True,
        }
    )

    for module_name, fallback_label in SCREEN_MODULES:
        screen, label, error = _load_module_screen(app, module_name, fallback_label)
        if screen is None:
            items.append(
                {
                    "label": MISSING_MODULE_LABEL.format(name=label or fallback_label),
                    "action": None,
                    "description": f"模块缺失或加载失败：{error or '未知原因'}",
                    "enabled": False,
                }
            )
        else:
            def _open(screen_obj: Any = screen) -> None:
                app.push(screen_obj)

            items.append(
                {
                    "label": label,
                    "action": _open,
                    "description": "打开该功能屏幕。",
                    "enabled": True,
                }
            )

    def _open_logs() -> None:
        app.push(TextViewScreen(app, title="操作日志", text=_format_logs(app)))

    def _open_help() -> None:
        app.push(TextViewScreen(app, title="帮助 / 关于", text=_help_text()))

    items.append(
        {
            "label": "操作日志",
            "action": _open_logs,
            "description": "查看本次运行的最近操作日志（仅内存，最多 200 条）。",
            "enabled": True,
        }
    )
    items.append(
        {
            "label": "帮助 / 关于",
            "action": _open_help,
            "description": "按键说明、安全说明与版本信息。",
            "enabled": True,
        }
    )
    items.append(
        {
            "label": "退出",
            "action": lambda: _quit_app(app),
            "description": "退出 picokey-tui（敏感值不会保存，日志不落盘）。",
            "enabled": True,
        }
    )

    return MenuScreen(
        app=app,
        title="Pico Key 管理（picokey-tui）",
        items=items,
        footer="↑↓ 选择  Enter 打开  q 退出  Ctrl-C 退出",
    )


def _parse_args(argv: Optional[Sequence[str]]) -> Tuple[Optional[argparse.Namespace], int]:
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return None, code
        return None, 0 if code is None else 1
    return args, 0


def _run_tui(no_color: bool = False) -> int:
    # 延迟导入 curses：只有 TTY 检查通过后才会走到这里。
    try:
        import curses
    except Exception as exc:
        print(f"错误: 无法加载 curses 终端库：{_safe_error_text(exc)}", file=sys.stderr)
        return 1

    try:
        from . import tui_backend, tui_ui
    except Exception as exc:
        print(f"错误: 无法加载 TUI 模块：{_safe_error_text(exc)}", file=sys.stderr)
        return 1

    stdscr = None
    app = None
    backend = None
    exit_code = 0
    error_msg: Optional[str] = None
    try:
        stdscr = curses.initscr()
        for action, args in (
            ("noecho", ()),
            ("cbreak", ()),
        ):
            fn = getattr(curses, action, None)
            if callable(fn):
                try:
                    fn(*args)
                except Exception:
                    pass
        keypad = getattr(stdscr, "keypad", None)
        if callable(keypad):
            try:
                keypad(True)
            except Exception:
                pass
        curs_set = getattr(curses, "curs_set", None)
        if callable(curs_set):
            try:
                curs_set(0)
            except Exception:
                pass
        try:
            backend = tui_backend.Backend()
            app = tui_ui.App(
                backend,
                stdscr,
                use_color=not no_color,
                curses_module=curses,
            )
            app.init_colors()
            root = build_main_menu(app)
            app.push(root)
            app.run()
            exit_code = 0
        except KeyboardInterrupt:
            exit_code = 130
        except Exception as exc:
            exit_code = 1
            error_msg = f"错误: picokey-tui 运行失败：{_safe_error_text(exc)}"
    except KeyboardInterrupt:
        exit_code = 130
    except Exception as exc:
        exit_code = 1
        error_msg = f"错误: picokey-tui 初始化失败：{_safe_error_text(exc)}"
    finally:
        if app is not None:
            try:
                if getattr(app, "_suspended", False):
                    resume = getattr(app, "_resume_terminal", None)
                    if callable(resume):
                        resume()
            except Exception:
                pass
            try:
                app.close()
            except Exception:
                pass
        if stdscr is not None:
            for action in ("nocbreak", "echo"):
                fn = getattr(curses, action, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass
            keypad = getattr(stdscr, "keypad", None)
            if callable(keypad):
                try:
                    keypad(False)
                except Exception:
                    pass
            curs_set = getattr(curses, "curs_set", None)
            if callable(curs_set):
                try:
                    curs_set(1)
                except Exception:
                    pass
            endwin = getattr(curses, "endwin", None)
            if callable(endwin):
                try:
                    endwin()
                except Exception:
                    pass
    if error_msg:
        print(error_msg, file=sys.stderr)
    return exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    """picokey-tui 命令行入口，返回进程退出码。"""
    args, parse_code = _parse_args(argv)
    if args is None:
        return parse_code
    if not _is_tty(sys.stdin) or not _is_tty(sys.stdout):
        print(
            "错误: picokey-tui 需要交互式终端（TTY），请在终端中运行。",
            file=sys.stderr,
        )
        return 2
    return _run_tui(no_color=bool(getattr(args, "no_color", False)))


if __name__ == "__main__":  # pragma: no cover - 入口
    raise SystemExit(main())
