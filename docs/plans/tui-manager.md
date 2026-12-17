# picokey-tui 终端管理工具

## 目标

新增 `picokey-tui`：在当前 Linux 桌面终端中用 Python 标准库 `curses` 提供一个中文、全功能的 Pico Key 管理界面，覆盖：

1. **仪表盘/设备概览**：FIDO 设备信息（固件、AAGUID、CTAP 能力、PIN 状态/重试、策略）、PC/SC 读卡器探测、系统脚本与离线工具可用性、`picokey-pin-audit` 版本/后端（`sha-ni`/`scalar`）；各项探测互相隔离，异常清晰显示、不崩溃；无设备时也能正常启动。
2. **PIN / 配置 / 重置**：查看重试、首次设置 PIN、修改 PIN、`config show`、切换 `alwaysUv`、设置最小 PIN 长度（含 `force-change` / 复杂度选项）、强确认重置。
3. **Passkey**：列出 resident passkey（按 RP/用户名查看/过滤/搜索）、查看元数据、确认后删除；PIN 隐藏输入。
4. **OATH/TOTP/HOTP**：`info`、`list`、生成验证码（TOTP 倒计时自动刷新、HOTP 手动生成并提示计数器推进、touch 提示）、`add`（Base32/hex/otpauth URI、issuer、type、algo、digits、counter、touch）、`delete`、`rename`、`reset`、access code 设置/清除；避免敏感值进入 argv/日志。
5. **EF_PHY / LED**：`read`、`preset zero`、`set`（driver/gpio/order/brightness/button-timeout、dry-run、no-reboot）、`bootsel`；写入后重启/按键确认提示。
6. **备份/恢复/刷固件**：`picokey-flash-backup`、`picokey-flash-restore`、`scripts/flash-firmware.sh` 向导式入口，复用现有“手动进入 BOOTSEL + 自动等待”流程；交互时挂起 curses，把终端交还给子进程，返回后恢复重绘；列出候选文件/输入路径、覆盖确认、敏感输出处理。
7. **离线工具/安全审计**：`picokey-flash-extract`（含 `--structure-only` 与 `-o` 0600 输出）、`picokey-credential-import`（备份/JSON → patched bin/uf2）、`picokey-pin-audit`（路径/线程/区间，PIN 敏感警告）；不自动对真实备份运行任何破坏性或敏感操作。
8. **日志/状态**：底部状态栏 + 最近操作日志（仅内存，非敏感摘要），不写日志文件、不持久化敏感值。

## 非目标

- 不做 Web GUI / 桌面 Qt / 跨平台（Windows/macOS）支持。
- 不修改既有 `picokey` CLI 的功能与输出（允许为 `picokey-oath` 增加向后兼容的安全 stdin 参数，见方案）。
- 不引入新的运行时依赖：TUI 只用标准库 `curses` + 既有 `fido2`/`cryptography`；`picokey-oath`/`picokey-phy`/系统脚本继续依赖系统 `python3-pyscard`。
- 不改变现有脚本的 BOOTSEL 等待、确认顺序、备份/恢复产物格式与权限。
- 不自动执行设备操作、真实备份解析、PIN 审计、刷机或恢复；所有有副作用/敏感操作都必须由用户在 TUI 中显式触发并确认。
- 不改 CI 配置（现有 `tests.yml` 不安装 `fido2`，因此 TUI 模块与测试必须能在无 `fido2` 环境下导入/测试核心逻辑）。
- 不设计无关重构、不升级依赖、不修改 `src/picokey_tools/cli.py`。

## 现状与约束

- 仓库：`picokey-mini-tools`，当前分支 `main`，`git status --short -b` 为 `## main...origin/main`，最近提交 `69da899 docs: note EF_PIN exposes PIN length`。工作区存在无关未跟踪文件 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`（以及被 `.gitignore` 忽略的 `out/`），**不得纳入本次提交**。
- 技术栈：Python >= 3.11，`pyproject.toml`（hatchling）依赖 `fido2==2.3.0`、`cryptography>=41`；console scripts 现有 `picokey`、`picokey-flash-extract`、`picokey-credential-import`。
- 测试：`unittest` 离线测试，`tests/` 下使用合成 fixture（`tests/synth.py`、`container_kit.py` 等），CI 命令为
  `PYTHONPATH=src uv run --no-project --python <3.11|3.12> --with 'cryptography>=41' python -m unittest discover -s tests -v`，
  不依赖设备、真实备份或网络；现有测试不 import `fido2`（CI 的临时环境未安装 fido2）。
- `src/picokey_tools/cli.py`：`info`、`pin retries/set/change`、`creds list/delete`、`config show/always-uv/min-pin-length`、`reset`，使用 `fido2` HID/CTAP2，PIN 用 `getpass`；错误映射 `CtapError`/`ConnectionFailure` 中文提示。TUI 不复用其打印型 `cmd_*`，而是用新 backend 直接调用 fido2 API（保持 CLI 不变）。
- `scripts/picokey-oath`：系统 `python3` + `pyscard`，支持 `--reader`、`--access-code`（不推荐）、`PICOKEY_OATH_CODE`、getpass；子命令 `info/list/add/code/delete/rename/reset/set-code/clear-code`，`list --json` 只含 `name/type/algo`（不含 digits），`code` 输出 `name: code [TOTP] (剩余 Ns)`，`add` 的 secret/URI 目前只能走位置参数/`--uri`（会进 argv），`set-code --new-code` 也会进 argv；`add/code/delete/rename/reset/set-code/clear-code` 都会调用 `ensure_validated`，设备有 access code 时需验证。
- `scripts/picokey-phy`：系统 `python3` + `pyscard`，`--reader`，子命令 `read/set/preset zero/bootsel`；`set` 选项 `--led-driver {pico,pimoroni,ws2812,none}`、`--led-gpio 0-29`、`--led-order {RGB,RBG,GRB,GBR,BRG,BGR}`、`--brightness 0-15`、`--button-timeout 0-255`、`--no-reboot`、`--dry-run`；输出为中文文本（`describe`）；写入时可能需要设备按键确认；`bootsel` 需用户按回车。
- `scripts/picokey-flash-backup`：`[--stay-bootsel] [output.uf2]`，需 `picotool`，未在 BOOTSEL 时提示手动进入并无限轮询（`PICOKEY_BOOTSEL_POLL_INTERVAL`，默认 0.5s），生成 `.uf2/.bin/.sha256`（0600）；默认 `picotool reboot`。
- `scripts/picokey-flash-restore`：`[-y] backup.uf2`，先校验文件/工具，再要求输入 `RESTORE`（除非 `-y`），再等待 BOOTSEL，最后 `picotool load -v -x`。
- `scripts/flash-firmware.sh <firmware.uf2> [RPI-RP2 挂载点]`：自动探测或 `PICOKEY_RPI_RP2_MOUNT`，同样提示并无限轮询；`cp` + `sync` + 等卸载。`scripts/install.sh` **目前未安装** 该脚本到 `~/.local/bin`（只装 `picokey-phy/picokey-oath/picokey-flash-backup/picokey-flash-restore`）。
- 离线 Python CLI：
  - `python -m picokey_tools.flash_extract BACKUP.bin [--json] [-o FILE] [--pin-env VAR] [--structure-only] [--device-uid-hex HEX]`；PIN 隐藏输入，`-o` 强制 0600，拒绝符号链接。
  - `python -m picokey_tools.credential_import (--from-backup OLD.bin | --from-json CREDS.json) --target-backup NEW.bin -o PATCHED.bin [--uf2 PATCHED.uf2] [--only all|resident|oath] [--dry-run] [--source-pin-env/--target-pin-env/--oath-code-env]`；PIN/access code 默认 getpass。
  - `flash_extract.py` / `credential_import.py` / `container_build.py` / `flash_patch.py` / `oath_extract.py` / `credential_source.py` 提供可复用 Python API；TUI 只需调用前两个 CLI（经 `sys.executable -m`）即可，不必复制其复杂逻辑。
- `tools/picokey-pin-audit.c` → `scripts/build-pin-audit.sh` → `out/picokey-pin-audit`（`install.sh` 安装到 `~/.local/bin/picokey-pin-audit`）：参数 `[--threads 1..256] [--start N] [--end N] [--quiet] [--help] [--version] BACKUP.bin`；`--version` 输出 `picokey-pin-audit 0.1.0` 与 `sha256: sha-ni|scalar`；stdout 只输出找到的 PIN（敏感），退出码 0 找到 / 1 错误 / 2 未找到 / 130 中断。
- TUI 作为 uv tool console script 安装进 venv，venv 里通常**没有**系统 `pyscard`；因此 OATH/PHY/BOOTSEL 脚本必须通过子进程调用系统脚本（定位顺序见方案），不能在 TUI 进程直接 `import smartcard`。系统脚本路径需在 `install.sh` 中安装到 `~/.local/bin` 或从仓库 `scripts/` 运行。
- 现有仓库没有 `AGENTS.md`。

## 方案

### 总体架构与文件边界

采用“纯逻辑后端 + curses UI 框架 + 每类功能独立屏幕模块”的分层，屏幕文件互不重叠，便于并行：

- `src/picokey_tools/tui_backend.py`：无 curses、无顶层 `fido2`/`curses` 导入的纯逻辑层。
  - 数据结构：`DeviceStatus`、`PcscStatus`、`ScriptAvailability`、`PinAuditStatus`、`CommandResult`、`BackendError`、`FieldSpec`（或放在 `tui_ui` 由双方约定；见接口契约）。
  - **安全规则**：敏感参数（PIN、access code、OATH secret/URI、新 access code）只能作为内存参数或子进程 `stdin` 数据，禁止拼入 `argv`、禁止写入 TUI 日志/错误消息；CTAP 错误消息经过脱敏，不含 PIN 原文；子进程一律 `subprocess.run(list, shell=False)`。
  - 子进程 helper：`run_command(argv, *, stdin_data=None, timeout=None, capture=True, env_extra=None)`；支持测试注入 runner；输出清理控制字符/截断，脱敏辅助 `redact_text(text, secrets=())`。
  - 脚本定位：`find_script(name)` 顺序：环境变量 `PICOKEY_TUI_SCRIPTS_DIR` 指定目录 → 源码仓库 `scripts/`（若包位于仓库内）→ `shutil.which(name)`；返回路径或缺失原因。`flash-firmware.sh` 名称保持 `flash-firmware.sh`（安装到 `~/.local/bin/flash-firmware.sh`）。`picokey-pin-audit` 定位：`shutil.which("picokey-pin-audit")` → 仓库 `out/picokey-pin-audit`。内置 Python 离线工具用 `[sys.executable, "-m", "picokey_tools.flash_extract", ...]` / `...credential_import ...`，不依赖 PATH。
  - 探测：`probe_device()`（通过注入的 CTAP 工厂调用 fido2；不可用时返回错误中文）；`probe_pcsc()`（用系统 `python3` 子进程执行 `import smartcard; from smartcard.System import readers; print(...)`，超时短，失败说明缺少 `python3-pyscard`/无读卡器/无法运行系统 python3）；`probe_scripts()`；`probe_pin_audit()`（解析 `--version` 得到版本与 `sha-ni|scalar`）。
  - CTAP 操作（直接调用 `fido2`，方法内延迟导入；测试可注入 fake ctap/fido2）：`get_info()`、`get_pin_retries()`、`set_pin(pin)`、`change_pin(old,new)`、`list_creds(pin, rp=None)`、`delete_cred(pin, rp_id, cred_id_hex)`、`config_always_uv(pin)`、`config_min_pin_length(pin,length,force_change,complexity)`、`reset()`。参数校验（PIN 长度、hex 等）在后端做；错误统一转成中文 `BackendError`，映射 `PIN_INVALID`/`PIN_AUTH_INVALID`/`PIN_BLOCKED`/`PIN_AUTH_BLOCKED`/`PIN_NOT_SET`/`PIN_POLICY_VIOLATION`/`NO_CREDENTIALS`/`ConnectionFailure`。
  - 命令构建纯函数（返回值均为 argv 列表，不含敏感值）：
    - OATH：`build_oath_info/list/code/delete/rename/reset/set_code/clear_code/add` 等；敏感值通过 `stdin_data` 与 `--access-code-stdin`/`--secret-stdin`/`--uri-stdin`/`--new-code-stdin` 传递（见下方安全契约）；不传 `--access-code`、不设置 `PICOKEY_OATH_CODE`。
    - PHY：`read`、`set`（按表单非 None 字段传参）、`preset zero`、`bootsel`。
    - BOOTSEL：`flash-backup`（`--stay-bootsel` 可选、输出路径可选）、`flash-restore`（不传 `-y`，保留脚本 RESTORE 确认）、`flash-firmware.sh`（UF2 路径）。
    - 离线：`flash-extract`（`--structure-only` 或 `-o` 文件，可选 `--json`；不传 `--pin-env`）；`credential-import`（`--from-backup/--from-json`、`--target-backup`、`-o`、`--uf2` 可选、`--only`、`--dry-run`；不传 `*-pin-env`/`--oath-code-env`）；`pin-audit`（`--threads`/`--start`/`--end` 可选，备份路径）。
  - 输出解析：`parse_oath_info(text)`、`parse_oath_list_json(text)`、`parse_oath_code_lines(text)`、`parse_phy_read(text)`（可退化显示原文）、`parse_pin_audit_version(text)`。

- `src/picokey_tools/tui_ui.py`：curses 通用框架（`curses` 延迟导入；模块顶层 import 不失败）。
  - `Menu`/`MenuScreen`、`FormScreen`、`ConfirmDialog`、`TextViewScreen`、滚动列表、状态栏、日志 ring buffer（最多 200 条，仅内存）、中文文字/宽字符安全截断、颜色（`--no-color`/不支持颜色时回退）、最小终端尺寸检查（小于约 60×16 时显示可读提示但 `q`/Ctrl-C 仍可退出）、resize 重绘、自动 tick（约 200ms）供 TOTP 倒计时。
  - `App`（供屏幕模块使用）契约（计划固定，执行者不得擅自改名）：
    - 属性：`backend`（`tui_backend.Backend` 实例）、`use_color`、`stdscr`（仅 curses 运行时有）。
    - 方法：`push(screen)`、`pop()`、`replace(screen)`、`notify(text, level="info")`（只接受非敏感摘要；内部最多 200 条）、`set_status(text)`、`confirm(title, message, *, require_text=None) -> bool`、`prompt_form(title, fields) -> dict[str, object] | None`（`fields` 为 `FieldSpec(name,label,kind="text"|"secret"|"choice"|"bool"|"int", default=None, choices=None, help="", show_default=False)`；`secret` 字段使用掩码字符且不回显、不进日志）、`run_external(argv, *, stdin_data=None, interactive=True, capture=False, warning=None) -> CommandResult`、`redraw()`。
    - `run_external` 安全契约：进入前 `curses.def_prog_mode()`/`endwin()` 恢复终端；`interactive=True` 时子进程继承 stdin/stdout/stderr（用于 getpass/BOOTSEL 提示/回车确认）；`capture=True` 时仅捕获输出到当前屏幕（若输出可能含秘密，调用方必须用 `interactive=True, capture=False`）；退出/异常/KeyboardInterrupt 后执行“按回车返回”或直接恢复 curses 并 `redraw()`；终端异常时确保 `endwin` 在 `finally` 中执行；不把 `stdin_data` 写入日志或显示。
    - 屏幕协议：每个屏幕类实现 `title`、`MENU_LABEL`（模块级）、`on_enter()`、`render(win)`、`handle_key(key)`、`on_tick()`、`on_resize()`（可选默认实现）。`key` 支持 `get_wch()` 返回的 `str` 或 curses 常量 int；统一 `q` 返回上级（在表单/确认框中 `Esc` 取消、`Ctrl-C` 退出应用）。
  - `Screen` 基类/工具函数放在 `tui_ui.py`，各功能模块只依赖此公开接口。

- `src/picokey_tools/tui_app.py`：入口与装配。
  - `main(argv=None) -> int`：argparse 支持 `--help`、`--version`、`--no-color`；**先处理 `--help`/`--version`（不要求 TTY、不导入 curses/fido2）**；若 `sys.stdin.isatty()` 或 `sys.stdout.isatty()` 任一为假，向 stderr 输出中文错误（如“错误: picokey-tui 需要交互式终端（TTY），请在终端中运行。”）并返回 2，不打开 curses；延迟 `import curses`，失败时输出清晰提示并返回 1。
  - 主菜单装配：固定顺序导入并调用各屏幕模块（若模块缺失/导入失败则显示“模块未加载（<名称>）”但不崩溃）：`tui_screens_ctap`（PIN/配置/重置）、`tui_screens_passkey`、`tui_screens_oath`、`tui_screens_phy`、`tui_screens_flash`、`tui_screens_offline`；每个模块提供 `MENU_LABEL` 与 `build_screen(app)`。仪表盘由 `tui_app.py` 自己实现（或 `tui_ui` 的 `DashboardScreen`）。
  - 仪表盘：分别调用 `backend.probe_device()`、`probe_pcsc()`、`probe_scripts()`、`probe_pin_audit()`，每项独立 try/except，显示正常/异常文本；无 FIDO 设备显示“未检测到 FIDO 设备（请检查插入或 hidraw 权限）”，不抛异常；`r` 刷新、`q` 退出；提供 `o` 显式刷新 OATH 摘要（交互运行 `picokey-oath info`/`list --json` 并解析；若设备有 access code 则由脚本在挂起终端中提示；失败只显示原因，不崩溃）。仪表盘绝不自动运行备份/审计/刷机/写操作。
  - 入口 `pyproject.toml`：新增 console script `picokey-tui = "picokey_tools.tui_app:main"`；不改 dependencies。

### 安全契约（关键取舍）

1. **PIN（CTAP）**：TUI 通过自身隐藏输入框（`secret` 字段，掩码、不回显、不写日志、不落盘、不进命令行）收集 PIN，直接传给本进程内 `fido2` API。优先于“挂起终端让 CLI getpass”，因为可保持 TUI 流程、避免子进程/argv/env 风险。PIN 只在调用期间存在；错误消息不拼接 PIN。UI 不记住 PIN，切换屏幕/操作结束后丢弃。
2. **OATH access code 与 secret**：当前 `picokey-oath` 的 `add NAME SECRET`、`--uri`、`set-code --new-code` 会把敏感值放进 argv，`PICOKEY_OATH_CODE` 环境变量在同用户下可被 `/proc` 读取。方案是给 `scripts/picokey-oath` **向后兼容**增加 stdin 输入参数：
   - 全局 `--access-code-stdin`：从 stdin **第一行**读取 access code（无论当前操作是否需要验证，启用即消费第一行；空行表示空），替代 `--access-code`/`PICOKEY_OATH_CODE`/getpass；不传该参数时行为与现在完全一致。`--access-code` 与 `--access-code-stdin` 同时出现时报参数错误（避免歧义）。
   - `add`：`--secret-stdin`（从 stdin 下一行读 secret）、`--uri-stdin`（从 stdin 下一行读完整 otpauth URI），与现有位置参数/`--uri` 互斥（参数错误时退出非 0）；secret/URI 不打印。
   - `set-code`：`--new-code-stdin`（从 stdin 下一行读新 code，一次输入；TUI 在表单中做两次隐藏输入确认；空值报错）。`clear-code` 仅需可选 `--access-code-stdin`。
   - 固定 stdin 顺序：若使用 `--access-code-stdin` 先读一行 access code；随后 `--secret-stdin`/`--uri-stdin`/`--new-code-stdin` 读下一行（`set-code` 需要旧 code 时也遵循此顺序；无需旧码时第一行可为空行）。脚本只在内存中使用这些值，不写日志/文件、不回显。
   - TUI 通过子进程 `stdin` 管道传值（`subprocess.run(..., input=...)`），**不使用 argv、不使用环境变量**；屏幕内的 access code 输入框内容只保留在 OATH 屏幕会话内存中（供 TOTP 刷新复用，离开屏幕/程序即清空），并在 UI 中提供“清除 access code”操作。文档明确说明该内存缓存与 stdin 传递的安全边界。
3. **交互式命令（PHY/bootsel/BOOTSEL/备份/恢复/刷机/离线提取/迁移/审计）**：一律走 `app.run_external(interactive=True)`：先 `endwin()`，让子进程继承终端（脚本自己 getpass、提示按回车、BOOTSEL 无限等待、输出 PIN 审计结果），结束后恢复 curses 重绘。TUI 不捕获/不记录这些命令的敏感 stdout/stderr，只记录“动作名 + 退出码 + 用户输入的非敏感路径/输出路径”摘要；不传 `--pin-env`/`--source-pin-env`/`--target-pin-env`/`--oath-code-env`/`-y`。`flash_extract --structure-only` 不敏感，可捕获显示。
4. **日志**：仅内存 ring buffer；每条只记录时间（可用本地时间）、动作标签、成功/失败、退出码、非敏感参数（RP ID、账户名、文件路径等，路径可显示但不读取内容）；禁止记录 PIN、access code、OATH secret/URI、keydev、凭据私钥、TOTP/HOTP 验证码、pin-audit 输出、备份/提取文件内容、设备 UID。日志不落盘；退出不保存。
5. **文件路径**：所有路径以单独 argv 元素传给 `subprocess`，不使用 shell；表单校验文件存在/扩展名，恢复只接受 `.uf2`；输出文件存在时二次确认；不自动覆盖。离线输出文件依赖现有工具强制 0600，TUI 额外提醒用户妥善保管。
6. **无设备/缺依赖**：`Backend` 与方法不抛未捕获异常到 curses 主循环；所有 `BackendError`/`OSError`/`CtapError`/`TimeoutExpired` 转成界面提示，保留界面可操作（可重试/返回）。

### 关键取舍

- **为什么不像 `picokey` CLI 那样直接复用 `cmd_*`**：`cmd_*` 直接 `print`/`getpass` 并 `SystemExit`，不适合 curses 渲染与状态管理；新增 `tui_backend` 直接调用 fido2 API，保持 `cli.py` 不变，降低回归风险。
- **为什么 OATH/PHY 走子进程而不是在 TUI venv 直接 `import smartcard`**：uv tool venv 不保证有系统 `pyscard`；现有脚本已处理 CCID/PCSC/access code/设备 APDU，复用系统脚本可避免复制协议实现。代价是 TUI 需解析文本/JSON 输出并管理交互（已用 stdin 安全通道和 `run_external` 解决）。
- **为什么给 `picokey-oath` 增加 stdin 参数**：这是避免 OATH secret/access code 出现在 argv 与环境变量的最小改动；默认参数行为不变，现有用户/脚本不受影响。若不接受修改该脚本，则 OATH `add`/`set-code` 只能退化为“挂起终端由用户直接运行脚本”（TUI 不收集 secret），但 TOTP 自动刷新体验会变差。
- **为什么不在 `tui_app` 顶层导入 `curses`/`fido2`**：CI 测试环境不安装 `fido2`，且需保证 `--help`、非 TTY 报错、后端单测可在无这些模块/无 TTY 环境运行。
- **为什么故障隔离在探测层**：PC/SC、pyscard、picotool、C 编译器、设备权限任一缺失都不应阻止 TUI 启动或显示其他可用功能。

## 接口契约（供各任务卡遵守）

`tui_backend.py` 暴露（名称固定）：

- `class Backend:` 构造可接受注入项（测试用）：`runner=None`、`which=None`、`device_factory=None`、`oath_script=None` 等；默认使用真实实现。`Backend` 的公开方法：
  - `probe_device() -> DeviceStatus`（字段至少：`ok: bool`、`error: str`、`product: str`、`path: str`、`vid_pid: str`、`firmware: str`、`aaguid: str`、`versions: tuple[str,...]`、`extensions: tuple[str,...]`、`options: dict`、`pin_set: bool`、`pin_retries: int|None`、`power_cycle_state: int|None`、`min_pin_length: int|None`、`max_pin_length: int|None`、`device_count: int`、`algorithms: tuple`）
  - `probe_pcsc() -> PcscStatus`（`ok`、`readers: tuple[str,...]`、`error`、`has_pyscard: bool`）
  - `probe_scripts() -> dict[str, ScriptStatus]`（键至少：`picokey-oath`、`picokey-phy`、`picokey-flash-backup`、`picokey-flash-restore`、`flash-firmware.sh`、`picokey-pin-audit`、`flash-extract`、`credential-import`；字段 `available: bool`、`path: str|None`、`error: str|None`）
  - `probe_pin_audit() -> PinAuditStatus`（`ok`、`version`、`backend`（`sha-ni`/`scalar`/未知）、`error`）
  - `run_command(argv, *, stdin_data: str|None=None, timeout: float|None=None, capture: bool=True, env_extra: dict|None=None) -> CommandResult`（`returncode: int`、`stdout: str`、`stderr: str`、`error: str|None`；超时/无法执行转为 `error` 或 `BackendError`，不抛未捕获异常）
  - CTAP：`device_info() -> DeviceInfo`、`pin_retries() -> tuple[int, int|None]`、`set_pin(pin: str) -> None`、`change_pin(old: str, new: str) -> None`、`list_creds(pin: str, rp: str|None=None)`、`delete_cred(pin: str, rp_id: str, cred_id_hex: str) -> None`、`toggle_always_uv(pin: str) -> None`、`set_min_pin_length(pin: str, length: int, *, force_change: bool=False, complexity: bool=False) -> None`、`reset() -> None`、`config_show() -> dict`。失败统一抛 `BackendError(message)`，消息不含敏感值。
  - 命令构建/解析纯函数：`oath_*_argv(...)`、`oath_*_stdin(...)`、`phy_*_argv(...)`、`backup_argv(...)`、`restore_argv(...)`、`firmware_argv(...)`、`extract_argv(...)`、`import_argv(...)`、`pin_audit_argv(...)`、`parse_oath_info`、`parse_oath_list_json`、`parse_oath_code_lines`、`parse_phy_read`、`parse_pin_audit_version`。
- `tui_ui.py` 暴露 `FieldSpec`、`Screen`、`MenuScreen`、`FormScreen`、`ConfirmDialog`、`TextViewScreen`、`App`、`TuiError`、`safe_truncate`/布局辅助；屏幕模块从 `picokey_tools.tui_ui` 导入这些符号。
- 屏幕模块契约：模块级 `MENU_LABEL: str`；`build_screen(app) -> Screen`；模块顶层不导入 `curses`/`fido2`/`smartcard`；所有设备/脚本调用只经 `app.backend` 和 `app.run_external`/`app.prompt_form`/`app.confirm`/`app.notify`。

## 任务卡

### T0 `picokey-oath` 增加向后兼容的安全 stdin 输入

- 依赖：无
- 文件：`scripts/picokey-oath`、`tests/test_oath_stdin.py`
- 内容：
  - 增加全局参数 `--access-code-stdin`（与 `--access-code` 互斥；解析后/首次需要时按固定顺序从 stdin 第一行读取，空行表示空值；设置后优先于 `PICOKEY_OATH_CODE`/getpass；不打印值）。
  - `add` 增加 `--secret-stdin` 与 `--uri-stdin`（均只从 stdin 读取下一行；与 `--uri`/位置 `secret` 互斥，缺名称等参数仍按现有规则报错；错误信息不得包含 stdin 读到的 secret/URI）。
  - `set-code` 增加 `--new-code-stdin`（从 stdin 读取下一行作为新 code；仍校验非空；不打印；不再要求二次 getpass 确认，由调用方负责确认）；`clear-code`/其他需要验证的命令支持 `--access-code-stdin`。
  - 明确并实现 stdin 行序：先 access-code 行（若启用 `--access-code-stdin`），后 secret/URI/new-code 行；不启用新参数时脚本行为与输出保持原样。`--access-code` 仍保留但 TUI 不使用。
  - 保持 shebang、可执行权限与 `python3` 系统模块依赖；不引入新第三方包。
- 验收：`PYTHONPATH=src python3 -m unittest tests.test_oath_stdin -v` 全部通过；`python3 -c "import ast,pathlib; ast.parse(pathlib.Path('scripts/picokey-oath').read_text(encoding='utf-8'))"` 退出码 0；`test -x scripts/picokey-oath` 退出码 0。
- 边界：不要改 `scripts/picokey-phy`、`scripts/picokey-flash-*`、`src/picokey_tools/` 下文件、`install.sh` 或文档；不要改变现有非 stdin 路径的参数名/输出/退出码；不要连接真实读卡器/设备。
- 测试要点（`tests/test_oath_stdin.py`）：用 `importlib.machinery.SourceFileLoader` 加载无 `.py` 后缀脚本，测试前把 fake `smartcard`/`smartcard.System` 注入 `sys.modules`（`readers()` 返回空或 fake reader），用 `io.StringIO` 替换 `sys.stdin`/`sys.stdout`/`sys.stderr`，`unittest.mock.patch` 拦截 `open_connection`/`exchange`/`ensure_validated` 等，验证参数互斥、固定行序、secret 不出现在 `sys.argv`/输出/错误、旧参数路径不读 stdin、`set-code` 新码不出现在 argv/输出。不得访问真实设备或网络。

### T1 新增 `tui_backend.py`（命令构建、脚本定位、探测、CTAP 适配、脱敏）

- 依赖：无（T0 的 stdin 参数契约已在方案中固定；实现命令构建时按此契约即可）
- 文件：`src/picokey_tools/tui_backend.py`、`tests/test_tui_backend.py`
- 内容：
  - 按“接口契约”实现数据结构、`Backend`、命令构建/输出解析纯函数、脚本定位、探测、CTAP 方法、`CommandResult`/`BackendError`、脱敏与日志摘要辅助。
  - 模块顶层不得 `import fido2`、`import curses`、`import smartcard`；fido2 仅在真实 CTAP 调用内延迟导入（测试可通过注入 factory 或 fake 模块覆盖）。
  - `Backend.probe_pcsc()` 通过可注入 runner 调用系统 `python3 -c` 探针（宽限短超时，失败不抛异常）；`probe_pin_audit()` 解析 `--version` 的 `sha256: sha-ni`/`scalar`；`probe_scripts()` 区分仓库/安装路径与缺失原因；所有探测/命令错误消息中文化。
  - 命令构建：OATH 所有子命令的 argv 禁止包含 access code/secret/URI/new code；生成对应 `stdin_data`（固定行序）；`--access-code-stdin` 仅在需要时启用；`oath add --secret-stdin`/`--uri-stdin` 传名称等；PHY/BOOTSEL/flash-extract/credential-import/pin-audit 按方案生成 argv，禁止 `--pin-env`/`*-pin-env`/`--oath-code-env`/`-y`/`--access-code`/`--new-code`；路径作为独立参数。
  - 脱敏：`redact_text` 替换显式 secrets 与常见模式（不能把 PIN/secret 写入日志）；`CommandResult` 不主动打印；`run_command` 处理缺失脚本、超时、非零退出、Unicode 解码错误，不抛未捕获异常。
  - CTAP 方法参数校验（PIN 长度 min/max 可用供应商信息；hex cred_id 校验；min-pin-length 合理范围 4-63 之类按设备/CTAP 约束），错误映射中文且不泄露 PIN；`list_creds` 返回与 cli.py 类似的结构化 RP/凭据元数据；`config_show` 返回选项字典。
- 验收：
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_backend -v` 全部通过；
  - `PYTHONPATH=src python3 -c "from picokey_tools import tui_backend; print('ok')"` 输出 `ok` 且退出码 0（证明无 fido2 也可导入）；
  - `PYTHONPATH=src python3 -c "from picokey_tools.tui_backend import oath_add_argv, oath_add_stdin; ..."` 最小自检可用（由单测覆盖）。
- 边界：不要改 `cli.py`、`flash_extract.py`、`credential_import.py`、脚本、`pyproject.toml` 或文档；不要新增依赖；不要执行真实设备操作/真实备份；不要在模块导入时访问设备/文件系统之外的外部命令。
- 测试要点：fake runner 记录 argv/env/stdin 并返回预设输出；断言所有含 secret/PIN/access code 的构建结果不出现于 argv/env；断言 stdin 行序；fake `--version` 输出解析 `sha-ni`/`scalar`；fake pcsc 探针输出/失败；fake ctap/fido2（延迟导入注入）验证 PIN 不出现在 `BackendError` 字符串、错误码映射、无设备/连接失败、多设备计数；不依赖 fido2 安装。

### T2 curses UI 框架、`tui_app` 入口与仪表盘

- 依赖：T1
- 文件：`src/picokey_tools/tui_ui.py`、`src/picokey_tools/tui_app.py`、`pyproject.toml`、`tests/test_tui_app.py`
- 内容：
  - `tui_ui.py`：实现方案中的 `App`/`Screen`/`MenuScreen`/`FormScreen`/`ConfirmDialog`/`TextViewScreen`/`FieldSpec`/`TuiError`、日志 ring、状态栏、中文/宽字符安全截断、颜色与非颜色回退、最小尺寸提示、resize、`on_tick`（约 200ms）、隐藏输入（`secret` 不显示字符、仅掩码）、`prompt_form`（文本/选项/布尔/整数/秘密、校验错误回显不泄漏秘密）、`confirm`（支持 `require_text` 强确认）、`run_external`（`endwin`/保存恢复终端、`interactive`/`capture`、异常与 Ctrl-C 后必恢复、按回车返回、重绘）、`notify` 不写文件。
  - `tui_app.py`：`main(argv=None)` 按方案先解析 `--help`/`--version`/`--no-color`，再检查 TTY（非 TTY 返回 2 并中文报错）；延迟导入 curses（失败返回 1 并提示）；curses 初始化/退出/`KeyboardInterrupt` 处理（返回 130）；主菜单固定顺序装配（`ctap`、`passkey`、`oath`、`phy`、`flash`、`offline`；缺失模块显示未加载，不崩溃）；主菜单含仪表盘、日志、帮助/关于、退出；仪表盘按方案实现设备/PCSC/脚本/审计后端探测、独立异常显示、`r` 刷新、`o` 显式 OATH 摘要刷新、`q` 退出；仪表盘默认启动不运行敏感/写命令。
  - `pyproject.toml`：仅新增 `picokey-tui = "picokey_tools.tui_app:main"` console script；依赖不变。
  - 模块顶层不得要求 `fido2`/`curses` 导入成功（`tui_ui` 延迟导入 curses 或提供可注入 fake；`tui_app --help`/非 TTY 路径不得触碰 curses/fido2）。
- 验收：
  - `PYTHONPATH=src python3 -m picokey_tools.tui_app --help` 退出码 0 且输出包含 `picokey-tui`；
  - `PYTHONPATH=src python3 -m picokey_tools.tui_app </dev/null >/dev/null` 退出码 2 且 stderr 包含“终端”（非 TTY 报错，不启动 curses）；
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_app -v` 全部通过；
  - `PYTHONPATH=src python3 -c "import tomllib,pathlib; d=tomllib.loads(pathlib.Path('pyproject.toml').read_text()); assert d['project']['scripts']['picokey-tui']=='picokey_tools.tui_app:main'"` 退出码 0。
- 边界：不要创建/修改任何 `tui_screens_*.py`（后续卡实现）；不要改 `tui_backend.py`、其他源码、文档或脚本；不要引入依赖；不要自动连接/写入真实设备。
- 测试要点（`tests/test_tui_app.py`）：用 fake `App`/fake screen 测布局/截断/最小尺寸/表单校验/确认文本/日志 ring 上限/脱敏摘要不泄漏；用 fake curses 模块（注入 sys.modules）或直接调用屏幕逻辑测菜单渲染不崩溃、缺模块时的降级、resize/tick 调用；用 fake backend 测仪表盘各探测项成功/失败/无设备/多设备显示与 `r`/`q`；`--help` 与非 TTY 子进程测试（`timeout=10`）；检查 `pyproject` 入口。若环境无 `curses` 或无法测试 curses 函数，则对相应内部函数做 fake 模块注入，禁止 skip 全部用例（非 TTY/help/入口/逻辑必须跑）。

### T3 CTAP 屏幕（PIN / 配置 / 重置）与 Passkey 屏幕

- 依赖：T1、T2
- 文件：`src/picokey_tools/tui_screens_ctap.py`、`src/picokey_tools/tui_screens_passkey.py`、`tests/test_tui_screens_ctap.py`、`tests/test_tui_screens_passkey.py`
- 内容：
  - `tui_screens_ctap.py`（`MENU_LABEL = "PIN / 配置 / 重置"`，`build_screen(app)`）：PIN 重试查看、首次设置（两次隐藏输入 + 长度校验）、修改 PIN（旧/新/确认隐藏输入，不记录/不回显）、`config show`、切换 `alwaysUv`（确认 + PIN）、设置最小 PIN 长度（整数表单 + force-change/complexity 布尔 + 确认 + PIN）、重置（要求输入 `RESET` 强确认 + 提示持续触摸/按住设备按钮 + 不传 `-y` 语义、无确认不可执行）；操作前/中在状态栏提示可能需要触摸设备；PIN 输入只经 `prompt_form` 的 `secret` 字段，不写入 `notify` 或任何属性。
  - `tui_screens_passkey.py`（`MENU_LABEL = "Passkey"`，`build_screen(app)`）：PIN 隐藏输入后列出 resident passkey；按 RP 过滤与用户名/显示名搜索/过滤（内存过滤，不重复请求设备）；显示 RP、用户名/displayName、cred_id 元数据、credProtect/largeBlob/thirdParty 等；长列表滚动；支持重新加载；删除时强确认（显示 RP/用户/cred_id 前缀），再输入 PIN 执行删除；无凭据/`NO_CREDENTIALS`/PIN 错误/无设备均显示中文错误不崩溃；PIN 不缓存/不写日志。
  - 两模块均使用 `tui_ui` 公共组件与 `app.backend`，不直接执行真实 CTAP；顶层不导入 fido2/curses。
- 验收：
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_screens_ctap tests.test_tui_screens_passkey -v` 全部通过；
  - `PYTHONPATH=src python3 -c "from picokey_tools.tui_screens_ctap import MENU_LABEL, build_screen; from picokey_tools.tui_screens_passkey import MENU_LABEL, build_screen; print(MENU_LABEL)"` 退出码 0。
- 边界：不要改 `tui_ui.py`/`tui_app.py`/`tui_backend.py`/其他屏幕/文档；不要改 `cli.py`；不要访问真实设备；不要在测试中打印/断言 PIN 进入日志；不要做与 PIN/Passkey 无关的重构。
- 测试要点：构造 fake `App`（`prompt_form` 返回预设字典、记录 `notify` 文本、`confirm` 预设结果）与 fake backend（记录调用参数、模拟成功/CtapError/无设备/空列表）；验证 PIN 只出现在传给 backend 的参数、从不出现在 `notify`/表单默认值/错误；验证取消/确认失败不调用后端；删除前确认；过滤逻辑；长列表滚动边界；重置必须 `RESET`。

### T4 OATH/TOTP/HOTP 屏幕

- 依赖：T0、T1、T2
- 文件：`src/picokey_tools/tui_screens_oath.py`、`tests/test_tui_screens_oath.py`
- 内容：
  - `MENU_LABEL = "OATH / TOTP / HOTP"`，`build_screen(app)`：进入时允许设置/更新内存中的 access code（隐藏输入，可留空；只存屏幕会话对象，提供“清除 access code”项；离开屏幕/程序时清空）；加载 `info` 与 `list --json`（通过 `app.run_external`/backend 捕获，`--access-code-stdin` + stdin 传入；失败提示原因并可重试）。
  - 显示应用信息与账户列表（名称/类型/算法；**已知限制**：现有脚本 `list --json` 不返回 digits，UI 显示“位数：生成时确定/未知”，生成验证码后显示实际位数，不伪造）。支持按名称搜索/过滤。
  - 生成验证码：TOTP 显示 code 与本地倒计时（解析 `剩余 Ns`，约 200ms tick 刷新，到期自动重新调用 `code` 并复用内存 access code；`--period` 可选表单字段默认 30；`--touch` 账户在状态栏提示“可能需触摸设备”）；HOTP 仅手动触发（提示每次会推进计数器），生成时显示 `[HOTP]`，不自动循环请求；生成结果不写日志、不持久化，切换/离开清空显示。
  - add 表单：名称、secret 或 otpauth URI（隐藏输入，走 stdin 的 `--secret-stdin`/`--uri-stdin`）、issuer、type（totp/hotp）、algo、digits（6/8）、counter、touch；表单校验与错误显示；不把 secret/URI 放入 argv/日志/错误。delete/rename/reset（RESET 强确认）/set-code（旧 access code 内存值 + 新码两次隐藏确认，`--access-code-stdin` + `--new-code-stdin`，成功后更新/清空内存 access code 逻辑；若当前无旧码则第一行空行）/clear-code；所有操作后刷新列表/info。
  - 无读卡器、无 pyscard、脚本缺失、access code 错误、`SECURITY_STATUS_NOT_SATISFIED`、touch 超时/条件不满足等错误中文化显示，不崩溃。
- 验收：
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_screens_oath -v` 全部通过；
  - `PYTHONPATH=src python3 -c "from picokey_tools.tui_screens_oath import MENU_LABEL, build_screen; print(MENU_LABEL)"` 退出码 0。
- 边界：不要改 `scripts/picokey-oath`（T0 已改）、`tui_ui.py`/`tui_app.py`/`tui_backend.py`/其他屏幕/文档；不要使用 `--access-code`/`--new-code`/`PICOKEY_OATH_CODE`/位置 secret 参数；不要连接真实读卡器；不要写日志到文件；不要将 access code/secret/验证码写入 `notify`/测试输出。
- 测试要点：fake `app.run_external` 按 argv/stdin 返回预设 stdout/stderr/exit（info 文本、list JSON、code 行、错误）；断言 argv 与 env 不含 access code/secret；stdin 行序正确；TOTP 倒计时刷新逻辑（注入 now/clock，到期触发一次新 code 调用）；HOTP 不自动触发；add 表单字段映射与互斥；set-code/clear-code；错误分支；列表解析与过滤；内存 access code 清除；touch 提示文案。

### T5 EF_PHY / LED 屏幕

- 依赖：T1、T2
- 文件：`src/picokey_tools/tui_screens_phy.py`、`tests/test_tui_screens_phy.py`
- 内容：
  - `MENU_LABEL = "EF_PHY / LED"`，`build_screen(app)`：read（调用 `picokey-phy read`，捕获输出并显示解析后的字段/原始文本；解析失败回退原文）；preset zero（确认后调用 `picokey-phy preset zero`，提示写入后自动重启/按键确认）；set 表单：`led-driver`（choice：pico/pimoroni/ws2812/none）、`led-gpio`（int 0-29）、`led-order`（choice）、`brightness`（int 0-15）、`button-timeout`（int 0-255）、`dry-run`、`no-reboot`；只传用户填写的字段；执行前确认参数摘要；执行后显示脚本输出/重启提示；bootsel（强确认 + `app.run_external(interactive=True)` 运行 `picokey-phy bootsel`，让脚本的“按住 BOOTSEL 后按回车”在终端工作，完成后恢复 TUI）；无 pyscard/无读卡器/脚本缺失/PIN?（PHY 无 PIN）/按键确认超时等错误显示。
  - 写入后提示“设备会自动重启；如启用按键确认请按 BOOTSEL / BOOT 键”，不自动执行其他操作。
- 验收：
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_screens_phy -v` 全部通过；
  - `PYTHONPATH=src python3 -c "from picokey_tools.tui_screens_phy import MENU_LABEL, build_screen; print(MENU_LABEL)"` 退出码 0。
- 边界：不要改 `scripts/picokey-phy`、backend/UI 框架/其他屏幕/文档；不要访问真实读卡器或设备；不要重新实现 APDU/TLV（复用脚本）；不要自动重启/写入。
- 测试要点：fake `app.run_external` 记录 argv/stdin 并返回 `describe` 输出/错误；断言 read/set/preset/bootsel 的 argv 正确、范围校验（gpio/brightness/timeout）、空字段不传参、dry-run/no-reboot 传递、bootsel 使用交互模式、确认取消不执行、错误文本显示、解析器对典型输出与畸形输出的行为。

### T6 备份 / 恢复 / 刷固件屏幕

- 依赖：T1、T2
- 文件：`src/picokey_tools/tui_screens_flash.py`、`tests/test_tui_screens_flash.py`
- 内容：
  - `MENU_LABEL = "备份 / 恢复 / 刷固件"`，`build_screen(app)`：三个向导：
    1. **BOOTSEL 备份**：表单输出路径（可空=脚本自动命名；路径已存在需确认覆盖）、`stay-bootsel` 布尔；提示手动进入 BOOTSEL 步骤（可在界面显示摘要）；确认后 `app.run_external(interactive=True)` 运行 `picokey-flash-backup`（不捕获敏感输出）；完成后日志记退出码与非敏感输出路径/提示；成功后刷新候选文件列表；失败（缺 picotool/用户取消）显示中文。
    2. **恢复**：列出候选 `.uf2`（扫描当前目录与 `out/`，显示大小/mtime；也允许输入路径）、强确认（警告整片覆盖固件/PIN/passkey/OATH；不传 `-y`，由脚本再要求 `RESTORE`）；文件存在/扩展名校验；`app.run_external(interactive=True)` 运行 `picokey-flash-restore <uf2>`；成功后提示设备重启。
    3. **刷固件**：列出 `out/*.uf2` 候选或输入 UF2 路径；警告刷机会替换固件并清空/影响数据（先备份）；确认后交互运行 `flash-firmware.sh <uf2>`（定位缺失提示）；完成后显示结果。
  - 所有运行都走交互终端让 BOOTSEL 无限等待/提示和脚本确认正常工作；TUI 不把备份内容/敏感输出记入日志；不自动执行恢复/刷机；不读取备份内容。
- 验收：
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_screens_flash -v` 全部通过；
  - `PYTHONPATH=src python3 -c "from picokey_tools.tui_screens_flash import MENU_LABEL, build_screen; print(MENU_LABEL)"` 退出码 0。
- 边界：不要改 `scripts/picokey-flash-backup`、`scripts/picokey-flash-restore`、`scripts/flash-firmware.sh`、backend/UI 框架/其他屏幕/文档；不要运行真实备份/恢复/刷机；不要扫描 `~` 全盘或读取备份文件内容；不要在测试中触碰 /media 或真实设备。
- 测试要点：在临时目录创建候选文件（空占位 `.uf2/.bin`）测试列表/过滤/路径校验/已存在覆盖确认；fake `app.run_external` 记录 argv 与模式（interactive=True），断言不传 `-y`、不捕获敏感输出、不把文件内容放日志；取消确认不调用；缺脚本/失败/缺 picotool 错误显示；不依赖真实设备。

### T7 离线工具 / 安全审计屏幕

- 依赖：T1、T2
- 文件：`src/picokey_tools/tui_screens_offline.py`、`tests/test_tui_screens_offline.py`
- 内容：
  - `MENU_LABEL = "离线工具 / 安全审计"`，`build_screen(app)`：
    - **Flash 结构查看/提取**：输入 `.bin` 路径（扫描当前目录/`out/` 候选或手输）；模式：`structure-only`（`app.run_external(capture=True)` 显示非敏感结构概要）或“提取凭据”（要求输入 `-o` 输出路径或允许 `--json -o`；提示 PIN 将在终端隐藏输入、输出含私钥/secret；用 `app.run_external(interactive=True, capture=False)` 运行 `python -m picokey_tools.flash_extract BACKUP.bin [-o FILE] [--json]`，不传 `--pin-env`，不捕获/不记录输出，仅日志记退出码与输出路径，提示 0600）。
    - **跨设备迁移**：表单源（`--from-backup old.bin` 或 `--from-json creds.json`）、target backup `.bin`、`--only all|resident|oath`、输出 `patched.bin`（必填）、可选 `patched.uf2`、`--dry-run` 布尔；强提示“仅恢复到制作 target 备份的同一块新设备；输出敏感文件 0600；需旧 PIN/目标 PIN/access code”；确认后交互运行 `python -m picokey_tools.credential_import ...`（不传 `--source-pin-env`/`--target-pin-env`/`--oath-code-env`，不捕获/不记录输出）；不自动执行 `picokey-flash-restore`。
    - **PIN 审计**：输入 `.bin` 路径、可选 threads（1-256）、start/end（非负整数，start<=end）；先显示 `backend.probe_pin_audit()`（版本/后端）；强警告“仅限自有/已授权备份；输出 PIN 属敏感信息；不连接设备/不写备份”；确认后 `app.run_external(interactive=True, capture=False)` 运行 `picokey-pin-audit [--threads N] [--start N] [--end N] BACKUP.bin`，不捕获/不写日志 PIN/输出，仅记录退出码（0 找到/2 未找到/130 中断等中文解释）；不预填真实备份路径、不自动运行。
  - 所有路径校验（存在性、扩展名）；敏感输出不进入 TUI 日志/文件；错误中文化（脚本缺失、文件格式、PIN 错误、pyscard/picotool 缺失等）。
- 验收：
  - `PYTHONPATH=src python3 -m unittest tests.test_tui_screens_offline -v` 全部通过；
  - `PYTHONPATH=src python3 -c "from picokey_tools.tui_screens_offline import MENU_LABEL, build_screen; print(MENU_LABEL)"` 退出码 0。
- 边界：不要改 `flash_extract.py`、`credential_import.py`、`tools/picokey-pin-audit.c`、backend/UI 框架/其他屏幕/文档；不要对真实备份运行提取/迁移/审计；不要在测试中生成真实凭据或写真实 PIN；不要传 `--pin-env`/`*-pin-env`/`--oath-code-env`；不要自动执行恢复。
- 测试要点：fake `app.run_external` 记录 argv/mode/capture；断言 structure-only 可 capture、提取/迁移/审计为 interactive=True 且 capture=False；断言不传 env 明文参数、路径作为独立 argv、输出路径保留、参数校验（threads 范围、start/end 非负、start<=end、文件不存在）；取消不调用；敏感 PIN/secret 不出现在通知/日志/测试输出；pin-audit 退出码 0/2/130 的提示映射；不依赖真实二进制/设备（脚本路径用 fake）。

### T8 集成/终端冒烟测试与显示回归

- 依赖：T2、T3、T4、T5、T6、T7
- 文件：`tests/test_tui_integration.py`
- 内容：
  - 装配测试：`tui_app` 能加载所有现有屏幕模块（`ctap/passkey/oath/phy/flash/offline`）且每个模块 `MENU_LABEL`/`build_screen(fake_app)` 不崩溃；缺失模块模拟时降级不崩溃；菜单顺序与主菜单项存在。
  - 非 TTY/入口测试：子进程 `python -m picokey_tools.tui_app`（stdin `/dev/null`）退出码 2 且 stderr 含终端提示；`--help` 退出码 0；`pyproject` console script 映射存在。
  - 终端冒烟（可选但尽量做）：若 `curses` 可用且 `pty.openpty()` 可用，在临时 pty 设置 `TERM=xterm` 启动 `picokey-tui`（或 `python -m picokey_tools.tui_app`），等待输出出现主菜单/仪表盘后发送 `q`，断言在超时（如 10s）内退出且退出码 0；不依赖真实设备；若环境缺少 curses/pty 或终端能力不足则 `skipTest` 并说明原因（但非 TTY/help/装配测试不可 skip）。
  - 安全回归：用 fake backend 驱动各屏幕的典型敏感操作，断言 `notify` 记录、表单默认值、渲染文本不含测试 PIN/access code/secret/验证码；断言日志列表有上限、不写任何文件；断言 `run_external` 在异常/键盘中断后调用恢复钩子（fake 终端可验证 `endwin` 配对/重绘）。（若 `run_external` 的 curses 恢复用 fake curses 模块注入测试。）
  - 不修改生产源码；所有子进程设置超时；不访问真实设备/真实备份/网络。
- 验收：`PYTHONPATH=src python3 -m unittest tests.test_tui_integration -v` 全部通过（允许 pty 冒烟在环境不支持时 skip，但其余用例必须通过）；`PYTHONPATH=src python3 -m picokey_tools.tui_app --help` 退出码 0。
- 边界：不要修改 `tui_*.py`、屏幕模块、脚本、文档；不要写死真实路径/用户名/PIN；不要把真实的 pyscard/设备调用放进测试。

### T9 文档与安装提示

- 依赖：T0–T7 的功能契约（可与实现并行，但验收以最终契约为准；在 T8 前合并不阻塞）
- 文件：`docs/TUI.md`、`README.md`、`scripts/install.sh`
- 内容：
  - 新增 `docs/TUI.md`：启动方式（`picokey-tui`、`picokey-tui --help`、`--no-color`）、菜单功能全表、快捷键（`q` 返回/退出、方向键/Enter、`Esc` 取消、`r` 刷新、`o` 仪表盘刷新 OATH、`Ctrl-C` 退出等实际实现为准，文档与 T2/T3–T7 对齐）、PIN/access code/secret/敏感输出的安全说明（隐藏输入、内存缓存与 stdin 传递、不写日志/不落盘、PIN 不进入 argv/env、交互终端提示）、无设备/无 pcscd/无 pyscard/无 picotool/无 picokey-pin-audit/无 C 编译器时的提示与排查、与现有 CLI/脚本的关系（TUI 不替代 CLI；脚本需重新 `install.sh` 更新 `picokey-oath` 新 stdin 参数）、离线工具使用前必须确认自有/已授权备份、限制（仅 Linux 终端/UTF-8/curses；终端尺寸/颜色/宽字符/SSH/WSL 可能差异；OATH list 不含 digits；TUI venv 不直接使用 pyscard；多 FIDO 设备默认使用第一个）。
  - 更新 `README.md`：工具列表加入 `picokey-tui`，快速开始/命令示例（`./scripts/install.sh` 后 `picokey-tui`、`picokey-tui --help`），安全说明提及 TUI 敏感输入处理与日志不落盘，文档索引加入 `docs/TUI.md`。
  - 更新 `scripts/install.sh`：安装提示文案加入 `picokey-tui` 启动/帮助示例；把 `scripts/flash-firmware.sh` 安装为 `~/.local/bin/flash-firmware.sh`（`install -m 0755`），使 TUI 从任何目录可定位刷固件脚本（保留原有四个脚本与其余流程不变）；不改变 apt/uv/picotool/pin-audit 安装逻辑。
- 验收：
  - `test -f docs/TUI.md && grep -n 'picokey-tui' docs/TUI.md README.md scripts/install.sh` 每处至少匹配；
  - `bash -n scripts/install.sh` 退出码 0；
  - `grep -n 'PICOKEY_OATH_CODE\|--access-code\|--pin-env' docs/TUI.md` 若出现须为“禁止/风险/对比说明”语境（人工检查项仅作补充；主要验收命令为前两条 + 完整测试在 T10）。
- 边界：不要改源码/其他文档；不要写真实路径、用户名、PIN、secret、设备 UID；不要把未实现的功能写进文档（以 T1–T8 契约为准）；不要改 `install.sh` 的依赖安装流程或 `picokey-pin-audit` 构建逻辑。

### T10 全量回归、敏感检查、提交、推送与本地重装

- 依赖：T0–T9
- 文件：仅允许暂存/提交本次相关路径：`docs/plans/tui-manager.md`、`src/picokey_tools/tui_backend.py`、`src/picokey_tools/tui_ui.py`、`src/picokey_tools/tui_app.py`、`src/picokey_tools/tui_screens_ctap.py`、`src/picokey_tools/tui_screens_passkey.py`、`src/picokey_tools/tui_screens_oath.py`、`src/picokey_tools/tui_screens_phy.py`、`src/picokey_tools/tui_screens_flash.py`、`src/picokey_tools/tui_screens_offline.py`、`scripts/picokey-oath`、`scripts/install.sh`、`pyproject.toml`、`docs/TUI.md`、`README.md`、`tests/test_oath_stdin.py`、`tests/test_tui_backend.py`、`tests/test_tui_app.py`、`tests/test_tui_screens_ctap.py`、`tests/test_tui_screens_passkey.py`、`tests/test_tui_screens_oath.py`、`tests/test_tui_screens_phy.py`、`tests/test_tui_screens_flash.py`、`tests/test_tui_screens_offline.py`、`tests/test_tui_integration.py`（以实际新增文件为准；仅修复验证失败时才改动这些文件内容）
- 内容：
  1. 运行全部 TUI 相关测试与非 TUI 回归：`PYTHONPATH=src python3 -m unittest tests.test_oath_stdin tests.test_tui_backend tests.test_tui_app tests.test_tui_screens_ctap tests.test_tui_screens_passkey tests.test_tui_screens_oath tests.test_tui_screens_phy tests.test_tui_screens_flash tests.test_tui_screens_offline tests.test_tui_integration -v`；再跑全量 `PYTHONPATH=src python3 -m unittest discover -s tests -v`（优先按 CI 等价命令 `PYTHONPATH=src uv run --no-project --python 3.11 --with 'cryptography>=41' python -m unittest discover -s tests -v`；确认无 fido2 环境下也通过）。
  2. 检查 `--help`/非 TTY/导入：`python -m picokey_tools.tui_app --help`、非 TTY 退出码 2、各模块 import 自检；`bash -n scripts/install.sh scripts/picokey-flash-backup scripts/picokey-flash-restore scripts/flash-firmware.sh`；确认 `scripts/picokey-oath` 可执行位未变。
  3. 敏感检查：审查 `git diff --cached` 与新增文件，确认无真实 PIN/access code/secret/私钥/真实设备 UID/真实用户 home 路径（测试 fixture 使用明显 fake 值）；确认日志相关代码不落盘、不记录敏感值；确认未暂存无关文件 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`、`out/` 及任何 `.bin/.uf2/.sha256`。
  4. 提交：确认位于 `main` 分支并记录 `PARENT=$(git rev-parse HEAD)`；显式 `git add` 上述白名单路径（禁止 `git add -A`）；`git commit -m "Add picokey-tui terminal manager"`。
  5. 推送：先 `git fetch origin` 并确认 `git rev-parse origin/main` 等于 `$PARENT`；`git push origin main` 非 force；若 push 受限按仓库既有方式非 force 更新 `refs/heads/main` 且先再次确认远端未推进，不覆盖他人提交。
  6. 本地重装：`PICOKEY_SKIP_APT=1 PICOKEY_SKIP_PICOTOOL=1 ./scripts/install.sh`（若 `uv tool install` 网络失败，记录原因并至少用 `install -m 0755 scripts/picokey-oath ~/.local/bin/picokey-oath`、`install -m 0755 scripts/flash-firmware.sh ~/.local/bin/flash-firmware.sh` 作为等价补装；同时确认 uv tool 已含 `picokey-tui`，否则记录修复方式）；验收 `~/.local/bin/picokey-tui --help` 或 `picokey-tui --help` 退出 0、`~/.local/bin/picokey-oath --help | grep -q -- '--secret-stdin'`、`~/.local/bin/flash-firmware.sh` 存在且可执行；不运行真实设备操作。
- 验收：上述全量测试全部通过；`git status --short` 无本次相关未提交改动；`git log -1 --oneline` 为新提交且 `git rev-parse origin/main` 等于该提交；安装检查命令退出码 0；无关未跟踪文件未被提交。
- 边界：不要提交无关文件；不要 force push/改写远端历史；不要运行任何真实设备/真实备份/审计/刷机命令；不要改 CI 配置；不要升级依赖。

## 测试策略

- **单元（离线、默认必须跑）**：T1 backend 的命令构建/stdin 行序/脱敏/脚本定位/探测解析/fake CTAP 错误映射；T0 脚本 stdin 参数解析与顺序（fake smartcard、mock stdin/stdout）；T2 UI 逻辑（fake screen/curses 模块注入）的表单/确认/日志上限/最小尺寸/截断/入口非 TTY/`--help`/pyproject 入口；T3–T7 各屏幕用 fake `App`/fake backend 验证菜单、表单、确认、命令构造与错误分支，不访问真实设备/备份。
- **集成（离线）**：T8 装配所有屏幕模块、缺模块降级、安全回归（敏感值不进日志/显示）、可选的 pty 启动后 `q` 退出冒烟（无 curses/pty 时仅该用例 skip，其余必须跑）。
- **非 TTY/无设备边界**：入口子进程 `stdin=/dev/null` 必须返回 2 且中文提示；`--help` 不依赖 TTY/curses/fido2；无 FIDO 设备/无 PCSC/缺脚本时仪表盘显示错误而不崩溃（fake 覆盖；真实工艺可选手工启动验证）。
- **手工验证（不替代自动化验收）**：在有设备的 Linux 桌面手工启动 `picokey-tui`，检查中文显示/方向键/终端 resize/小终端提示、真实 PIN 隐藏输入、OATH 验证码（access code/触摸）、PHY 写入重启提示、BOOTSEL 向导（先备份再恢复路径可选）、`Ctrl-C` 退出后终端恢复（`reset` 不需要执行）；离线工具仅用合成备份手工检查敏感警告（不要对真实备份自动运行）。
- **CI 兼容**：测试不得依赖仓库外的系统脚本、C 编译器、`fido2` 安装、`pyscard`、设备或网络；需要外部脚本时用 fake 脚本/注入 runner；测试用 `tempfile` 清理临时文件；子进程均设超时。

## 风险

1. **curses/终端兼容性**：UTF-8 中文宽字符、小终端、resize、颜色、`get_wch` 按键、SSH/WSL 终端差异可能导致显示/输入异常。缓解：最小尺寸提示、宽字符截断辅助、颜色回退、resize 重绘、延迟导入 curses 并清晰报错；pty 冒烟可跳过但逻辑单测覆盖。
2. **CI 无 `fido2`/无 `pyscard`**：CI 临时环境只装 `cryptography`。若 TUI 模块顶层导入 `fido2` 或系统脚本被直接测试依赖，会导入失败。缓解：延迟导入 + 注入 fake；T0 测试 fake `smartcard`；必要时在 CI 的 `--with` 中加依赖属于修改 CI，本计划非目标，因此必须靠延迟导入解决。
3. **敏感数据泄漏**：OATH secret/access code 若走 argv/env、TUI 捕获错误输出、日志记录或屏幕缓存不当会泄漏；`picokey-oath` 新 stdin 参数若行序/互斥实现错误会影响旧用户或传错值。缓解：T0 独立测试固定契约、T1 纯函数断言 argv/env 不含秘密、T2 `secret` 字段与日志脱敏、T4 仅内存缓存并明示风险、T7 敏感命令不捕获输出、T8 安全回归。
4. **修改 `scripts/picokey-oath` 的向后兼容**：新增参数不能改变现有命令输出/退出码；如果用户本机 `~/.local/bin/picokey-oath` 仍是旧版，TUI 通过 stdin 参数会失败。缓解：保留旧路径行为、文档与错误提示要求重新运行 `install.sh`、T10 重装并验证 `--secret-stdin`；backend 脚本定位优先仓库 `scripts/`。
5. **交互式命令与 curses 抢终端**：BOOTSEL 无限等待、脚本 getpass、按回车确认需要真实终端；`run_external` 若忘记 `endwin`/恢复会导致终端乱码或输入失效。缓解：统一由 `App.run_external` 处理 `endwin`/恢复/异常/KeyboardInterrupt，`finally` 保证恢复；T6/T7 只通过该入口；手工验证终端恢复。
6. **真实设备无法自动化**：fido2 CTAP/PCSC/BOOTSEL 行为无法在 CI 验证；fake 可能与真实固件略有差异。缓解：保留 CLI 作为后备（文档说明），错误信息中文化且不崩溃，关键流程在文档列出手工验证清单；不在自动化测试中触碰真实设备。
7. **TUI venv 与系统环境差异**：uv tool venv 无 `pyscard`，系统 `python3` 可能与 venv 不同；`picokey-pin-audit` 未编译/不在 PATH；`picotool` 缺失；`flash-firmware.sh` 未安装。缓解：backend 探测分别报告可用性与修复提示；`install.sh` 安装 `flash-firmware.sh`；文档列出各依赖缺失时的表现与安装命令；脚本定位回退仓库路径与 `PICOKEY_TUI_SCRIPTS_DIR`。
8. **任务卡并行接口漂移**：T2 与 T3–T7 依赖 `App`/`Screen`/backend 接口，若接口名不统一会导致合并冲突。缓解：方案固定公开名称与屏幕模块契约；T2 先行；各屏幕卡文件互不重叠；T8 做装配与安全回归；只允许在各自文件实现，不改框架文件。
9. **本地重装网络/uv 风险**：`install.sh` 的 `uv tool install --force` 可能访问网络失败。按现有计划模式记录原因并做等价脚本补装，不阻塞提交。
10. **OATH 列表位数限制**：设备 `picokey-oath list` 不返回 digits；文档与 UI 如实说明，不能伪造。若用户要求列表明确显示位数，需要额外修改固件协议/脚本或本地缓存（不在本计划范围，列为澄清项）。

## 回滚

- 代码回滚：对本次提交执行 `git revert <commit>` 并推送非 force；所有新增 TUI 文件可整体删除，不影响既有 CLI/脚本（`scripts/picokey-oath` 的 stdin 参数为向后兼容增量，回滚该文件到父提交即可恢复旧行为；`pyproject.toml` 删除 `picokey-tui` 入口即可）。
- 本地安装回滚：重新运行旧版 `install.sh` 或覆盖 `~/.local/bin/picokey-oath`、`~/.local/bin/flash-firmware.sh`；`picokey-tui` 从 uv tool 卸载（`uv tool uninstall picokey-tools` 后按旧版重装，或重新 `uv tool install --force` 旧提交）。
- 运行期无数据迁移、无持久化敏感数据、无备份格式变化；回滚不涉及设备写操作。测试用 fake fixture 全部在 `tests/`，无真实凭据。

## 需要用户澄清/确认（默认按方案假设执行）

1. 是否接受为 `scripts/picokey-oath` 增加向后兼容的 `--access-code-stdin`/`--secret-stdin`/`--uri-stdin`/`--new-code-stdin` 参数？若不接受，OATH `add`/`set-code` 需退化为“挂起终端由用户直接运行原脚本”（不走 TUI 表单收集 secret），TOTP 自动刷新也需每次交互。
2. 是否接受 `scripts/install.sh` 额外安装 `scripts/flash-firmware.sh` 到 `~/.local/bin/flash-firmware.sh`（供 TUI 从任意目录定位刷固件向导）？若不允许，TUI 只在仓库 `scripts/` 或 `PICOKEY_TUI_SCRIPTS_DIR`/PATH 找到时启用该功能。
3. 多个 FIDO 设备同时连接时，计划沿用现有 CLI 行为默认使用第一个并在仪表盘提示数量；是否需要 TUI 设备选择列表？（默认不增加，作为后续扩展。）
4. 当前方案 OATH 屏幕在内存中缓存 access code（仅屏幕会话，供 TOTP 自动刷新，离开即清空）；若要求每次操作都重新输入，可改为每次交互式运行脚本，但 TOTP 实时刷新会频繁提示输入。
