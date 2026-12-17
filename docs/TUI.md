# picokey-tui 终端管理工具

`picokey-tui` 是运行在当前 Linux 桌面终端里的中文 curses 管理界面，覆盖 FIDO 设备概览、PIN/配置/重置、Passkey、OATH/TOTP/HOTP、EF_PHY/LED、备份/恢复/刷固件以及离线工具/安全审计。

> TUI 是现有 CLI/脚本的补充界面，**不替代** `picokey`、`picokey-phy`、`picokey-oath`、`picokey-flash-*` 等命令行工具。仅支持当前 Linux 终端（依赖 UTF-8 与标准库 `curses`），不支持 Web GUI/桌面 Qt，也不支持 Windows/macOS。

## 启动方式

先安装（同时会更新系统脚本并把 `flash-firmware.sh` 安装到 `~/.local/bin/flash-firmware.sh`），并确认 `~/.local/bin` 在 `PATH` 中：

```bash
./scripts/install.sh
```

然后启动：

```bash
picokey-tui                 # 启动终端管理界面（需要交互式 TTY）
picokey-tui --help          # 查看帮助（不需要 TTY，不加载 curses/fido2）
picokey-tui --version       # 查看版本
picokey-tui --no-color      # 禁用颜色，使用单色/反显回退
```

启动要求与限制：

- 需要交互式终端（TTY）：`stdin` 或 `stdout` 任一不是 TTY 时，向 stderr 输出中文错误并直接退出，退出码为 `2`，不会打开 curses。
- `--help` / `--version` 不要求 TTY，也不会导入 `curses` 或访问设备；缺少 curses 时启动会给出中文错误并返回非 0。
- 仅面向当前 Linux 桌面终端；需要 UTF-8 与 `curses`。SSH/WSL 终端、颜色能力、宽字符或字体差异可能导致显示不同，可尝试 `--no-color` 或调整终端编码/尺寸。
- 终端窗口过小（约小于 60×16）时会显示可读提示，此时仍可按 `q` 或 `Ctrl-C` 退出；调整窗口大小后会自动重绘。
- 界面自动刷新周期约 200ms，用于 TOTP 倒计时等；TUI 日志只保存在内存中，不写任何日志文件。
- 多个 FIDO 设备同时连接时，沿用现有行为默认使用第一个设备，仪表盘会显示检测到的设备数量。

## 主菜单与功能

主菜单固定顺序：**仪表盘**、`PIN / 配置 / 重置`、`Passkey`、`OATH / TOTP / HOTP`、`EF_PHY / LED`、`备份 / 恢复 / 刷固件`、`离线工具 / 安全审计`、`操作日志`、`帮助 / 关于`、`退出`。某个功能模块缺失或加载失败时，主菜单会显示“模块未加载（名称）”并标明原因，界面不崩溃。

### 仪表盘 / 设备概览

进入时分别探测并显示（各项探测互相隔离，任一项失败只显示中文原因，不崩溃；无设备时也能正常启动）：

- **FIDO 设备**：产品名、VID:PID、路径、固件版本、AAGUID、支持版本、扩展、PIN 状态与剩余重试次数、最小/最大 PIN 长度、CTAP 选项；多个设备时提示数量并默认使用第一个。无设备时显示“未检测到 FIDO 设备（请检查插入或 hidraw 权限）”。
- **PC/SC**：系统读卡器探测结果；无 pcscd/无读卡器/缺 `python3-pyscard` 时显示对应原因。
- **脚本与离线工具**：`picokey-oath`、`picokey-phy`、`picokey-flash-backup`、`picokey-flash-restore`、`flash-firmware.sh`、`picokey-pin-audit` 的可用性/路径，以及内置 `flash-extract`、`credential-import`（通过当前解释器 `-m` 运行）。
- **PIN 审计后端**：`picokey-pin-audit` 版本与哈希后端（`sha-ni` 或 `scalar`）。
- **OATH 摘要**：默认显示“未加载”，只有按 `o` 才会显式运行 `picokey-oath info` 与 `list --json` 并显示版本/设备/access code 保护/账户数量；若设备需要 access code，由挂起后的脚本在终端提示输入；失败只显示原因，不崩溃。

仪表盘不会自动执行备份、审计、提取、刷机、恢复或任何写操作。

### PIN / 配置 / 重置

- 查看 PIN 重试次数（只读，含 power_cycle_state 时显示）。
- 首次设置 PIN：两次隐藏输入新 PIN，校验长度（4–63）；操作时可能需要触摸/按键确认设备。
- 修改 PIN：输入当前 PIN、新 PIN 与确认；PIN 均隐藏输入且不记录。
- 查看配置（`config show`）：在文本屏幕查看设备配置。
- 切换 `alwaysUv`：确认并输入 PIN 后切换。
- 设置最小 PIN 长度：填写长度，可选 `force-change`（强制修改 PIN）与 PIN 复杂度策略 `complexity`，确认并输入 PIN 后提交。
- 重置设备（恢复出厂）：危险操作，需输入 `RESET` 强确认；会清空 PIN、Passkey 等数据。

### Passkey

- Enter 或 `r`：隐藏输入 PIN 后加载 resident passkey（可能需要触摸设备确认）。
- `↑↓`/`k`/`j`、`PgUp`/`PgDn`、`Home`/`End` 滚动与选择。
- `/` 搜索（匹配 RP ID/RP 名称/用户名/显示名）；`p` 按 RP 过滤；`c` 清除搜索与过滤。
- 列表显示 RP、用户名、cred_id 前缀、credProtect、largeBlob、thirdParty 等元数据；密钥材料不显示。
- `d` 删除当前凭据：先显示 RP/用户/cred_id 前缀并确认，再隐藏输入 PIN；删除后无法恢复。
- PIN 只在本次操作中收集并直接传给 CTAP，不缓存、不写日志。

### OATH / TOTP / HOTP

进入屏幕时自动运行 `picokey-oath info` 与 `list --json`（失败保留中文原因，可按 `r` 重试）。快捷键：`↑↓`/`k`/`j`、`PgUp`/`PgDn`、`Home`/`End` 选择，`Enter` 生成验证码，`a` 设置内存 access code，`c` 清除内存 access code，`/` 按名称过滤，`r` 刷新，`p` 设置 TOTP 周期，`n` 添加，`d` 删除，`e` 重命名，`t` 重置，`s` set-code，`x` clear-code，`q`/`Esc` 返回。

- `info`：显示 OATH 应用版本、设备名、access code 保护状态等。
- `list`：显示账户名称、TOTP/HOTP、算法、位数状态与 `[touch]` 标记。`[touch]` 标记仅表示已知/当前会话通过 `add`/`rename` 记录的 touch 账户（`picokey-oath list --json` 不返回 touch 信息，已有账户不会自动显示该标记）。**注意：`picokey-oath list --json` 只返回 `name/type/algo`，不包含 digits**，所以列表中的位数显示为“未知（生成后确定）”；生成验证码后按实际长度更新位数标记。
- 生成验证码：按 `Enter` 对选中账户生成。TOTP 会显示本地倒计时并在到期后自动刷新（`period` 默认 30 秒，可设为 1–86400 秒）；HOTP 只手动生成、不自动刷新，每次生成会推进设备上的计数器（UI 会提示）。账户启用了 touch 时会提示可能需要触摸设备。验证码只显示在屏幕，不写入日志。
- 添加账户：表单支持账户名、secret（Base32/hex）或 `otpauth://` URI 二选一、issuer、类型（totp/hotp）、算法（SHA1/SHA256/SHA512）、位数（6/8）、HOTP 初始计数器、touch、secret 是否为十六进制。secret 与 URI 均为隐藏输入。
- 删除（`d`）：TUI 确认后调用脚本删除并刷新列表。
- 重命名（`e`）：输入新名称后调用脚本重命名。
- 重置（`t`）：需输入 `RESET` 强确认，清空所有 OATH 账户和 access code，并清除内存 access code/缓存。
- `set-code`（`s`）：隐藏输入并二次确认新的 access code，通过 stdin 传给脚本；成功后更新内存中的 access code。
- `clear-code`（`x`）：确认后清除设备上的 access code，并清空内存 access code。
- access code 内存缓存：按 `a` 或 `set-code` 后保存在**当前屏幕会话的内存**中，供 `info`/`list`/`code`/增删改等操作通过 stdin 传给脚本；不会写入磁盘/日志/环境变量。按 `c`、离开 OATH 屏幕、或执行清除/重置后会丢弃缓存；界面只显示“已设置/未设置”，不回显具体值。

### EF_PHY / LED

- 读取当前 EF_PHY 配置（`read`，只读）：解析显示 LED 驱动/GPIO/颜色顺序/亮度/按键确认超时等；无法解析字段时回退显示原始中文输出。
- 应用预设 zero（RP2040-Zero）：确认后写入 WS2812、GPIO 16、GRB、亮度 15、按键确认 30 秒；写入后设备自动重启，如启用按键确认请按 BOOTSEL/BOOT 键。
- 修改 EF_PHY 配置（`set`）：表单字段为 LED 驱动、LED GPIO（0–29）、颜色顺序、亮度（0–15）、按键确认超时（0–255，0 表示禁用）、`dry-run`、`no-reboot`。**可留空部分字段**：留空表示不修改、不会出现在命令参数中；至少填写一个配置字段才会写入（仅勾选 `dry-run` 时允许不填字段）。`dry-run` 只打印不写入；`no-reboot` 写入后不自动重启（需重新插拔使配置生效）；写入前会确认，写入时如设备启用按键确认请按 BOOTSEL/BOOT 键。
- 重启进入 BOOTSEL（`bootsel`）：需输入 `BOOTSEL` 强确认；随后挂起界面运行 `picokey-phy bootsel`，按终端提示按住 BOOTSEL/BOOT 后按回车。

### 备份 / 恢复 / 刷固件

所有向导只扫描当前目录与 `out/` 下的候选文件（仅显示路径/大小/修改时间，不读取文件内容），也允许手动输入路径；候选列表可按 `r` 刷新。全部操作都要显式确认，执行时挂起 curses 并把终端交给脚本，以便手动进入 BOOTSEL、无限等待检测和脚本自身确认正常工作。

- **BOOTSEL 备份**：可选择输出路径（留空由脚本自动命名为 `picokey-flash-YYYYmmdd-HHMMSS.uf2`）、完成后是否保持 BOOTSEL 模式；输出已存在时在 TUI 内先做覆盖确认；随后需输入 `BACKUP` 强确认。提示手动进入 BOOTSEL 步骤（拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开）并自动等待。备份包含 PIN/passkey/OATH 等敏感数据，请妥善保管。成功后刷新候选项。
- **从备份恢复**：从当前目录与 `out/` 的 `.uf2` 候选选择或手动输入路径；警告会整片覆盖固件/PIN/passkey/OATH；需输入 `RESTORE` 强确认。TUI **不传 `-y`/`--yes`**，脚本随后还会要求再次输入 `RESTORE` 确认。完成后提示设备重启并重新连接。
- **刷固件**：从 `out/*.uf2` 候选选择或手动输入 UF2 路径；警告会替换固件并可能清空/影响设备数据（强烈建议先做 BOOTSEL 备份）；确认后交互运行 `flash-firmware.sh <uf2>`（同样提示手动进入 BOOTSEL 并自动等待）。脚本定位顺序见下文“与现有 CLI/脚本的关系”。

### 离线工具 / 安全审计

- **Flash 结构查看（`--structure-only`）**：输入 `.bin` 路径，可选 JSON 输出；只读解析结构/容器概要，不需要 PIN，结果可显示在文本屏幕。
- **Flash 提取凭据**：输入 `.bin` 路径与必填输出路径 `-o`（可选 JSON）；强警告输出含私钥/TOTP/HOTP secret，工具强制 0600 并拒绝符号链接；确认后交互运行 `python -m picokey_tools.flash_extract BACKUP.bin -o FILE [--json]`，FIDO PIN 在终端隐藏输入；输出文件已存在时先确认覆盖。TUI 不捕获、不记录该命令的 stdout/stderr。
- **跨设备凭据迁移**：选择源类型（`from-backup` 旧设备 `.bin` 或 `from-json` 凭据 JSON）、源路径、目标新设备备份 `.bin`、迁移范围 `--only all|resident|oath`、输出 `patched.bin`（必填）、可选 `patched.uf2`、以及 `--dry-run` 自检。强警告：只能恢复到制作目标备份的**同一块新设备**；输出敏感文件 0600；需要旧设备 PIN/目标设备 PIN（以及可能的目标 OATH access code），均在交互终端提示输入；不自动执行 `picokey-flash-restore`；不捕获、不记录命令输出；覆盖已有输出前会再次确认。
- **PIN 离线审计**：仅限**自有或已获得明确授权**的备份。菜单中显示 `picokey-pin-audit` 后端版本/哈希后端，可按 Enter 刷新该状态。表单输入 `.bin` 路径（不预填任何真实路径）、可选 `--threads`（1–256）、`--start`（非负整数）、`--end`（非负整数，且不小于 `--start`）。确认前强警告：找到的 PIN 会以明文输出到终端、属敏感信息；工具只读备份、不连接设备、不写备份；可长时间占用 CPU，`Ctrl-C` 可中断。确认后交互运行 `picokey-pin-audit ...`，TUI 不捕获/不写日志其输出，只按退出码给出中文提示：`0` 已找到 PIN、`2` 未找到 PIN、`130` 已中断、`1` 出错等。

## 快捷键

| 场景 | 按键 | 作用 |
|---|---|---|
| 全局 | `Ctrl-C` | 退出应用（恢复终端，入口退出码通常为 130） |
| 主菜单/菜单屏幕 | `↑`/`↓` 或 `k`/`j`、`Home`/`End` | 选择菜单项 |
| 主菜单/菜单屏幕 | `Enter` | 打开/执行选中项 |
| 主菜单 | `q`/`Esc` | 退出应用（根屏幕） |
| 菜单/功能屏幕 | `q`/`Esc` | 返回上一级；在根菜单退出 |
| 仪表盘 | `q` | 直接退出应用 |
| 仪表盘 | `Esc` | 返回主菜单 |
| 仪表盘 | `r` | 刷新设备/PC/SC/脚本/PIN 审计探测 |
| 仪表盘 | `o` | 显式刷新 OATH 摘要（运行 `picokey-oath info` 与 `list --json`） |
| 仪表盘/文本视图 | `↑`/`↓` 或 `k`/`j`、`PgUp`/`PgDn`、`Home`/`End` | 滚动内容 |
| 文本视图/操作日志 | `q`/`Esc` | 返回 |
| 表单 | `Tab`/`↑`/`↓` | 切换字段（`↑` 反向） |
| 表单 | `←`/`→` 或 `空格`（choice/bool） | 切换选项/布尔值 |
| 表单 | `Enter` | 提交表单 |
| 表单 | `Esc` | 取消表单 |
| 表单 | `Backspace` | 删除输入字符 |
| 确认框（普通） | `y` 确认，`n`/`q`/`Esc` 取消 | 普通确认（如删除、写入） |
| 确认框（强确认） | 输入指定文本（如 `RESET`/`BACKUP`/`RESTORE`/`BOOTSEL`）后按 `Enter`，`Esc` 取消 | 强确认危险/敏感操作 |
| Passkey | `Enter`/`r` 加载；`/` 搜索；`p` 按 RP 过滤；`c` 清除过滤；`d` 删除 | Passkey 管理 |
| OATH | `Enter` 生成；`a`/`c` 设置/清除内存 access code；`/` 过滤；`r` 刷新；`p` 周期；`n` 添加；`d` 删除；`e` 重命名；`t` 重置；`s` set-code；`x` clear-code | OATH 管理 |
| 备份/恢复/刷固件 | `r` | 刷新候选文件列表 |
| 离线工具 | `Enter`（PIN 审计后端项） | 刷新 PIN 审计后端状态 |

说明：

- 表单中的 `secret` 字段只显示掩码、不回显，不会出现在日志、历史或错误消息中。
- 外部命令执行前会挂起 curses 并把终端交给子命令，结束后恢复/重绘界面。两类的结束行为不同：交互式且 `capture=False` 的命令（如 PHY `bootsel`、备份/恢复/刷固件、离线提取/迁移/审计）结束后会提示“按回车返回 picokey-tui...”，等待回车后再恢复；OATH/PHY 常规操作使用 `interactive=True, capture=True`（捕获输出用于界面解析/显示），挂起终端后在子命令结束时自动恢复重绘，不等待回车。子命令被 `Ctrl-C` 中断时也会保证恢复终端。
- 日志只保存在内存 ring buffer（最多 200 条），**不写日志文件、不落盘**，退出即丢失。日志只记录脱敏后的操作摘要、命令摘要与退出码，**不记录 PIN、OATH access code、secret、keydev、验证码（TOTP/HOTP code）或 PIN 审计输出**，也不保存敏感命令的 stdout/stderr。

## 安全说明

- **PIN / 离线敏感输入**：PIN 通过界面隐藏 `secret` 字段收集并在内存中直接传给 CTAP（`fido2` API）；离线提取/迁移/审计等命令会挂起 TUI，并由子脚本在终端中通过 `getpass` 隐藏输入 PIN/access code。上述敏感值都不进入 `argv`、不设置/读取 PIN 环境变量、不写入日志/属性/文件，错误消息也会脱敏，不回显 PIN 原文。
- **OATH access code / secret / URI / 新 code**：只经子进程 **stdin 管道**传给更新后的 `picokey-oath` 的 `--access-code-stdin`、`--secret-stdin`、`--uri-stdin`、`--new-code-stdin` 参数；这些值只出现在内存会话中，离开 OATH 屏幕、清除或重置后丢弃。TUI **禁止**把敏感值放入命令行参数或环境变量：不使用会把值暴露在进程列表/历史中的旧 `--access-code` 参数，也不使用旧环境变量 `PICOKEY_OATH_CODE`（这些旧用法仅作为不推荐/风险对比，TUI 不采用）。TUI 也不向命令传递 `--pin-env`、`--source-pin-env`、`--target-pin-env`、`--oath-code-env` 等明文环境变量参数；TUI 不会用 `-y`/`--yes` 跳过自身确认，恢复命令也不传 `-y`/`--yes`（由脚本再次要求 `RESTORE` 确认）。OATH 的删除/清空在 TUI 自身确认（重置需输入 `RESET`）之后才调用脚本执行，不存在跳过 TUI 确认的入口。
- **交互终端**：OATH/PHY/备份/恢复/刷固件/离线提取、迁移、审计以及 BOOTSEL 等待、脚本 getpass 提示等命令都会先挂起 curses、把终端交给子脚本，结束后恢复/重绘。其中交互式且 `capture=False` 的命令（如 PHY `bootsel`、备份/恢复/刷固件、离线提取/迁移/审计）在子脚本结束后会等待按回车返回；OATH/PHY 常规操作使用 `interactive=True, capture=True`，挂起终端后自动恢复重绘，不等待回车。终端恢复逻辑放在 `finally` 中，异常或 `Ctrl-C` 后也会执行。
- **敏感输出**：Flash 凭据提取、跨设备迁移、PIN 离线审计以交互方式运行且**不捕获输出、不记录 stdout/stderr**；TUI 日志仅记录退出码与非敏感路径/摘要。验证码、PIN、secret、keydev 与 PIN 审计输出不会出现在日志或界面通知中。
- **文件输出权限**：提取/迁移输出文件强制 `0600` 并拒绝符号链接（沿用现有 `picokey-flash-extract` / `picokey-credential-import` 行为）；备份产物同样按现有脚本权限规则生成。请把备份/导出文件保存在可信离线介质，**不要公开分享**其中的私钥、TOTP secret、PIN 或设备备份。
- **使用范围**：离线提取、迁移和 PIN 审计仅限对**自有或已获得明确授权**的备份使用；TUI 不会自动对任何备份运行这些操作，也不会自动执行恢复/刷机/写设备；所有敏感与写操作都必须由你在界面中显式触发并确认。
- 不记录日志文件：TUI 不写任何日志/配置文件，退出后内存日志和 OATH 内存 access code 均不保留。

## 依赖与排查

| 现象 | 原因/排查 |
|---|---|
| 仪表盘显示“未检测到 FIDO 设备（请检查插入或 hidraw 权限）” | 设备未插入、hidraw 权限不足或被其他进程占用。检查 USB 连接、`lsusb`、hidraw 设备权限（udev 规则），重新插拔后再按 `r`；也可先用 `picokey info` 验证。无设备时 TUI 仍可正常启动和查看其他状态。 |
| 检测到多个 FIDO 设备 | 默认使用第一个；仪表盘会显示设备数量。需要操作其他设备时请只保留一个连接。建议避免依赖多设备自动选择。 |
| PC/SC 显示“未发现 PC/SC 读卡器”或“PC/SC 服务不可用” | 检查设备连接、`pcscd` 是否运行、是否执行过 `sudo ./scripts/setup-ccid.sh`，以及 `libccid` 是否已安装（`sudo apt-get install -y libccid`）。 |
| PC/SC 显示“系统缺少 python3-pyscard” | 安装系统依赖：`sudo apt-get install -y python3-pyscard`（或重新运行 `./scripts/install.sh`）。TUI 自己的 uv tool 虚拟环境**不直接 import pyscard**，PC/SC 探测与 OATH/PHY 脚本由系统 `python3` 子进程执行，因此系统包仍需可导入。 |
| 缺少 `libccid` | `sudo apt-get install -y libccid` 后运行 `sudo ./scripts/setup-ccid.sh` 并重启 `pcscd`/重新插拔设备。 |
| 缺少 `picotool` / 备份恢复报 picotool 错误 | 运行 `./scripts/install-picotool.sh`（或重新运行 `./scripts/install.sh`，除非设置了 `PICOKEY_SKIP_PICOTOOL=1`）。 |
| 缺少 `picokey-pin-audit` / 安装时提示未找到 C 编译器 | 安装机缺少 `cc`/`gcc` 时 `install.sh` 会跳过构建。安装 C 编译器后运行 `./scripts/build-pin-audit.sh` 或重新运行 `./scripts/install.sh`，确认 `picokey-pin-audit --help` 可用。TUI 优先从 `PATH` 或仓库 `out/picokey-pin-audit` 定位。 |
| OATH 命令报未知参数（如不接受 `--secret-stdin` / `--access-code-stdin`） | 本机 `~/.local/bin/picokey-oath` 仍是旧版本。TUI 需要更新后的脚本（新增 `--access-code-stdin`、`--secret-stdin`、`--uri-stdin`、`--new-code-stdin` 等 stdin 参数）；请重新运行 `./scripts/install.sh` 更新脚本，并用 `picokey-oath --help` 确认新参数存在。 |
| 刷固件提示找不到 `flash-firmware.sh` | 重新运行 `./scripts/install.sh` 将 `scripts/flash-firmware.sh` 安装为 `~/.local/bin/flash-firmware.sh`。TUI 定位顺序为 `PICOKEY_TUI_SCRIPTS_DIR` 指定目录 → 源码仓库 `scripts/` → `PATH`；也可设置 `PICOKEY_TUI_SCRIPTS_DIR` 指向含该脚本的目录。 |
| 缺少 `fido2` | `fido2==2.3.0` 由 `./scripts/install.sh` 通过 uv tool 随 `picokey-tui`/`picokey` 安装；请通过 uv tool 安装而不是手动复制 `picokey-tui` 脚本。 |
| OATH 列表位数显示“未知（生成后确定）” | 设备/脚本的 `list --json` 不返回 digits，只有 `name/type/algo`；TUI 不能伪造位数，首次生成验证码后才会按实际长度显示。 |
| 终端显示乱码/颜色异常/窗口过小 | 确认终端为 UTF-8 且支持 `curses`；使用 `picokey-tui --no-color` 关闭颜色；窗口过小时会显示提示但仍可按 `q`/`Ctrl-C` 退出；SSH/WSL 终端可能存在宽字符或颜色差异。 |
| 非 TTY 启动直接退出 2 | 这是预期行为：`picokey-tui` 只能在交互式终端中运行；请直接在桌面终端启动，不要在管道/重定向/无 TTY 环境下运行。 |

## 与现有 CLI/脚本的关系

- TUI **不替代**现有命令行工具与脚本：`picokey`、`picokey-phy`、`picokey-oath`、`picokey-flash-backup`、`picokey-flash-restore`、`flash-firmware.sh`、`picokey-flash-extract`、`picokey-credential-import`、`picokey-pin-audit` 仍可单独使用；脚本的 BOOTSEL 等待、确认顺序、备份/恢复产物格式与权限、apt/uv 安装逻辑保持不变。
- TUI 不修改既有 CLI 的功能与输出；`picokey-oath` 仅增加了向后兼容的 stdin 参数用于避免敏感值进入 argv。
- **安装/更新**：`picokey-tui` 由 `uv tool install` 通过 `pyproject.toml` 的 console script 提供，随 `./scripts/install.sh` 一起安装；同时 `install.sh` 会把 `picokey-phy`、`picokey-oath`、`picokey-flash-backup`、`picokey-flash-restore`、`flash-firmware.sh` 安装到 `~/.local/bin`，并构建/安装 `picokey-pin-audit`。从旧版本升级后请重新运行 `./scripts/install.sh`，以更新 `picokey-oath`（新的 stdin 参数）和 `flash-firmware.sh`。
- **脚本定位**：OATH/PHY/备份/恢复/刷固件脚本按 `PICOKEY_TUI_SCRIPTS_DIR` → 仓库 `scripts/` → `PATH` 查找（先找到可用者）；`picokey-pin-audit` 按 `PATH` → 仓库 `out/picokey-pin-audit` 查找；内置离线工具用当前 Python 解释器 `-m picokey_tools.flash_extract` / `-m picokey_tools.credential_import`，不依赖 `PATH`。
- **环境差异**：TUI 的 uv tool 虚拟环境通常没有系统 `pyscard`，因此 TUI 不在进程内直接 `import smartcard`，而是用系统 `python3` 子进程运行系统脚本/探测；请确保系统侧 `python3-pyscard`、`pcscd`、`libccid` 可用。
- **不改变系统配置**：TUI 不会自动修改 udev/CCID 配置、不自动安装依赖，也不会自动执行备份/恢复/刷机/审计。
