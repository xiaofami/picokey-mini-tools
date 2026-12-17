# BOOTSEL 命令等待优化

## 目标

让所有需要设备处于 BOOTSEL 模式的入口（`picokey-flash-backup`、`picokey-flash-restore`、`scripts/flash-firmware.sh`）统一改为：

1. 先完成参数、文件与工具可用性校验；
2. 若设备已在 BOOTSEL 模式（备份/恢复：`picotool info` 成功；刷固件：找到 `RPI-RP2` 挂载点），直接继续，不打印等待提示；
3. 否则打印清晰的中文手动进入 BOOTSEL 步骤，然后循环检测，检测到后打印已检测到并自动继续原操作；
4. 彻底移除 `picokey-phy bootsel` 自动重启进入 BOOTSEL 的逻辑。

备份/恢复的旧 `--reboot` 参数仅做兼容保留（接受、打印简短提示、不触发任何自动重启），并更新 usage。恢复的确认顺序调整为先校验文件与 `picotool`、再询问 `RESTORE` 确认、再等待 BOOTSEL、最后写入。

## 非目标

- 不修改 `picokey-phy`、`picokey-oath`、Python 包 `src/picokey_tools` 的功能。
- 不改变备份文件格式、`.uf2/.bin/.sha256` 产物、默认权限、`picotool save/load` 参数。
- 不改变备份完成后默认 `picotool reboot` 回正常模式、`--stay-bootsel` 保持 BOOTSEL 的行为。
- 不改变 `flash-firmware.sh` 写入后的 `cp`/`sync`/等待卸载逻辑与超时次数（40 × 0.25s）。
- 不引入新依赖、不改 CI、不改技术栈、不做无关重构。
- 不新增公共共享 shell 库：`scripts/install.sh` 目前逐个复制脚本到 `~/.local/bin`，共享文件会带来安装遗漏风险，因此等待逻辑在三个脚本内各自实现（简短函数）。

## 现状与约束

- 仓库为 `picokey-mini-tools`，当前分支 `main`，最近提交 `b94feee Hide device UID from credential import summary`，工作区存在无关未跟踪文件 `docs/plans/guangmao-reverse-report.md` 与 `docs/reports/`（不得纳入本次提交）。
- 脚本均为 `#!/usr/bin/env bash` + `set -euo pipefail`，无外部 bash 库。
- 相关文件现状：
  - `scripts/picokey-flash-backup`：`--reboot` 在 `picokey info` 失败时调用 `picokey-phy bootsel`，循环 40 次后报错退出；备份后默认 `picotool reboot`。
  - `scripts/picokey-flash-restore`：同样 `--reboot` 自动重启；先检测 BOOTSEL 再询问 `RESTORE` 确认；`picotool load -v -x` 写入。
  - `scripts/flash-firmware.sh`：扫描固定候选路径或使用传入 MNT，找不到直接报错；`cp` → `sync` → 轮询 `mountpoint` 卸载。
  - `scripts/install.sh` 提示里有 `picokey-flash-backup --reboot`。
  - 文档 `README.md`、`docs/BACKUP.md`、`docs/BUILD.md`、`docs/CREDENTIAL-IMPORT.md` 描述旧流程。
- 测试为 `unittest`，位于 `tests/`，CI（`.github/workflows/tests.yml`）运行 `python -m unittest discover -s tests -v`，不依赖设备与真实备份。
- 当前没有 `AGENTS.md`。

## 方案

### 统一等待契约（三个脚本共同遵守）

- 轮询间隔环境变量：`PICOKEY_BOOTSEL_POLL_INTERVAL`，默认 `0.5`（秒）。实现为字面量 `sleep "${PICOKEY_BOOTSEL_POLL_INTERVAL:-0.5}"`，方便测试通过 fake `sleep` 记录并加速。
- **不引入超时**：无限轮询直到检测到设备或用户 `Ctrl-C`。原因：手动插拔时间不确定，固定超时会导致用户手势稍慢就失败；`Ctrl-C` 即可退出，且提示中明确告知。测试通过 fake 命令让设备在有限次轮询后出现，不会挂起。
- 所有提示、等待和检测成功消息输出到 **stderr**；实际备份/恢复/写入结果输出到 stdout（保持原脚本 stdout 产物不变）。
- 不在 BOOTSEL 时，首次等待前一次性输出到 stderr（测试断言下列关键子串）：
  - `未检测到处于 BOOTSEL 模式的 RP 设备。`
  - `请手动进入 BOOTSEL 模式：`
  - 步骤：`拔下设备`、`按住 BOOTSEL/BOOT`、`插上 USB`、`出现 RPI-RP2 后松开`
  - `等待进入 BOOTSEL 模式` 与 `按 Ctrl-C 取消`
- 每次轮询静默检测（不逐次刷屏）；检测到后输出一次：`已检测到 BOOTSEL 设备，继续执行...` 到 stderr。
- `--reboot`（仅备份/恢复）：继续接受参数，打印一次到 stderr：`提示: --reboot 仅为兼容保留，不再自动重启进入 BOOTSEL；请按提示手动进入。`；不调用 `picokey-phy`，不检查其是否存在。usage 更新为兼容/已弃用说明。
- 不提前执行任何写操作：备份的 `picotool save`、恢复的 `picotool load`、刷固件的 `cp` 都必须在检测到设备之后。

### 各脚本行为

#### `scripts/picokey-flash-backup`

顺序：解析参数（`--reboot` 兼容、`--stay-bootsel`、`-h/--help`、未知参数报错）→ 检查 `picotool` 存在 → 若 `picotool info` 成功直接继续；否则提示并循环检测 → 计算输出文件名（保持在检测成功之后，时间戳反映实际备份时间）→ 原有 `picotool save -a -v`、UF2→BIN 转换、`chmod 600`、`sha256sum`、完成提示 → `--stay-bootsel` 不为 1 时仍执行 `picotool reboot >/dev/null 2>&1 || true`。

#### `scripts/picokey-flash-restore`

顺序：解析参数（`--reboot` 兼容、`-y/--yes`、`-h/--help`）→ 校验备份文件存在 → 检查 `picotool` 存在 → 若 `YES != 1` 先询问 `RESTORE` 确认（取消则退出 1，且**不再**出现 BOOTSEL 提示或写入）→ 若 `picotool info` 成功直接继续；否则提示并循环检测 → 原有 `picotool load -v -x` 与完成提示。

#### `scripts/flash-firmware.sh`

- 先校验用法与 UF2 文件存在（失败立即报错，不等待）。
- 确定挂载点策略：
  - 显式传入 MNT 参数：若目录存在直接写入；否则提示手动进入 BOOTSEL 并循环等待 `[ -d "$MNT" ]`（适用于用户指定路径稍后出现；路径写错时由用户 `Ctrl-C` 取消，脚本注释与提示中说明）。
  - 未传入 MNT：自动探测。若设置环境变量 `PICOKEY_RPI_RP2_MOUNT`（非空），优先且仅将其作为候选路径（自定义挂载点/离线测试用）；否则保持原有候选顺序 `/media/${SUDO_USER:-$USER}/RPI-RP2`、`/run/media/.../RPI-RP2`、`/media/*/RPI-RP2`、`/run/media/*/RPI-RP2`。每轮重新扫描；第一轮未找到时打印与备份/恢复相同风格的手动提示与等待提示，之后按间隔轮询直到找到。
  - 检测到挂载点时输出 `已检测到 BOOTSEL 设备，继续执行...`（stderr）。
- 检测到后保持原逻辑：`cp "$UF2" "$MNT/"`、`sync`、等待 `mountpoint -q "$MNT"` 失败（40 × 0.25s）与结束消息不变。

### 任务卡

#### T1 改造 `picokey-flash-backup` 等待逻辑

- 依赖：无
- 文件：`scripts/picokey-flash-backup`
- 内容：按“统一等待契约”和“`picokey-flash-backup` 行为”实现手动进入 BOOTSEL 提示、无超时轮询、`PICOKEY_BOOTSEL_POLL_INTERVAL`（默认 0.5）、检测成功消息；移除 `picokey-phy bootsel` 与 40 次上限逻辑；`--reboot` 保留兼容并打印提示，不改最终 `picotool reboot` 与 `--stay-bootsel`；更新 usage/help。保持文件可执行权限与 `set -euo pipefail`。
- 验收：`bash -n scripts/picokey-flash-backup && scripts/picokey-flash-backup --help | grep -q -- '--reboot' && scripts/picokey-flash-backup --help | grep -q '手动'`，预期退出码 0；再执行 `! grep -q 'picokey-phy bootsel' scripts/picokey-flash-backup`，预期退出码 0。
- 边界：不要改 `scripts/picokey-flash-restore`、`scripts/flash-firmware.sh`、测试与文档；不要改备份产物格式/权限；不要引入共享库。

#### T2 改造 `picokey-flash-restore` 顺序与等待逻辑

- 依赖：无
- 文件：`scripts/picokey-flash-restore`
- 内容：按“统一等待契约”和“`picokey-flash-restore` 行为”实现；确认顺序改为文件校验 → `picotool` 可用性 → `RESTORE` 确认（除非 `-y/--yes`）→ 若已在 BOOTSEL 直接写入，否则提示并轮询等待 → `picotool load -v -x`；移除 `picokey-phy bootsel` 与 40 次上限；`--reboot` 保留兼容并打印提示；更新 usage/help。
- 验收：`bash -n scripts/picokey-flash-restore && scripts/picokey-flash-restore --help | grep -q -- '--reboot' && scripts/picokey-flash-restore --help | grep -q '手动'`，预期退出码 0；再执行 `! grep -q 'picokey-phy bootsel' scripts/picokey-flash-restore`，预期退出码 0。
- 边界：不要改备份脚本、刷固件脚本、测试与文档；保持 `-y/--yes` 语义和 `picotool load -v -x` 参数不变。

#### T3 改造 `flash-firmware.sh` 等待挂载点

- 依赖：无
- 文件：`scripts/flash-firmware.sh`
- 内容：按“`flash-firmware.sh`”行为实现显式 MNT 等待、自动探测轮询、`PICOKEY_RPI_RP2_MOUNT` 候选覆盖（仅未传 MNT 时生效）、统一提示与 `PICOKEY_BOOTSEL_POLL_INTERVAL`（默认 0.5，三个脚本名称一致）；保留 UF2 参数校验、`cp`/`sync`/40×0.25s 等待卸载逻辑；更新文件头注释/用法说明。
- 验收：先 `bash -n scripts/flash-firmware.sh`；再用临时目录自检（不依赖真实设备/真实挂载点）：
  `d=$(mktemp -d); : > "$d/fw.uf2"; mkdir -p "$d/bin"; printf '#!/bin/sh\nexit 1\n' > "$d/bin/mountpoint"; chmod +x "$d/bin/mountpoint"; (sleep 0.05; mkdir -p "$d/mnt") & PATH="$d/bin:$PATH" PICOKEY_RPI_RP2_MOUNT="$d/mnt" PICOKEY_BOOTSEL_POLL_INTERVAL=0.01 scripts/flash-firmware.sh "$d/fw.uf2"; rc=$?; wait; ok=0; [ "$rc" -eq 0 ] && [ -f "$d/mnt/fw.uf2" ] && ok=1; rm -rf "$d"; [ "$ok" -eq 1 ]`
  预期退出码 0（脚本延迟检测到临时挂载点后完成 cp 并打印提示）。
- 边界：不要改备份/恢复脚本、测试与文档；不要改卸载等待的 40×0.25s 语义；不要依赖 root 或真实 `/media`。

#### T4 新增离线 unittest `tests/test_bootsel_scripts.py`

- 依赖：T1、T2、T3
- 文件：`tests/test_bootsel_scripts.py`
- 内容：仅用 `unittest`、`tempfile`、`subprocess`、临时 `PATH` 前置 fake 命令（fake `picotool` 记录调用日志并按计数返回 `info` 成功/失败，`save` 生成最小合法 UF2 块，`load`/`reboot` 记录日志；fake `sleep` 记录调用不真实睡眠；fake `cp` 记录后转调真实 `cp`；fake `mountpoint` 返回 1；fake `picokey-phy` 若被调用则写日志使断言失败），每个子进程设置超时（如 10s）防回归挂死。用例至少覆盖：
  1. 备份未在 BOOTSEL（带 `--reboot`）：stderr 出现手动步骤/等待/`已检测到`，fake `sleep` 调用次数 ≥2、`picotool info` 多次失败后才成功，`picotool save` 日志位于检测成功之后；fake `picokey-phy` 未被调用；输出 `.uf2/.bin/.sha256` 生成于临时当前目录。
  2. 备份已在 BOOTSEL：不出现 `请手动进入`/等待提示，`sleep` 未被调用，立即 `save`。
  3. 恢复未在 BOOTSEL 且 `-y`：轮询后 `picotool load -v -x` 在检测成功之后；fake `picokey-phy` 未被调用。
  4. 恢复交互确认顺序：不传 `-y` 且非 BOOTSEL、stdin 输入错误确认时退出 1，且不出现等待提示、不调用 `load`；输入 `RESTORE` 时才提示等待并写入。
  5. 恢复已在 BOOTSEL：直接 `load`，无等待。
  6. 刷固件显式 MNT 初始不存在：先提示等待，后台/延迟创建目录后检测到并 `cp`（fake `cp` 日志在等待之后），文件落到临时目录；已在时直接写入无等待。
  7. 刷固件自动探测（通过 `PICOKEY_RPI_RP2_MOUNT` 指向临时路径延迟出现）：轮询后写入。
  8. 帮助文本包含新的 `--reboot` 兼容说明与手动 BOOTSEL 提示。
  测试不得访问真实 USB 设备、真实备份、root、真实 `/media`，不依赖网络；所有临时文件在 `tearDown` 清理。若环境没有 `bash` 则 `skipUnless` 跳过。
- 验收：`PYTHONPATH=src python3 -m unittest tests.test_bootsel_scripts -v`，预期全部通过（0 failures/errors）；随后 `bash -n scripts/picokey-flash-backup scripts/picokey-flash-restore scripts/flash-firmware.sh`，预期退出码 0。
- 边界：不要修改任何脚本或文档；不要写死仓库外的路径或真实用户名；不要调用真实 `sleep` 等待较长时间。

#### T5 更新文档与安装提示

- 依赖：无（只依赖本计划中的最终行为契约）
- 文件：`README.md`、`docs/BACKUP.md`、`docs/BUILD.md`、`docs/CREDENTIAL-IMPORT.md`、`scripts/install.sh`
- 内容：统一描述为“运行命令后按提示手动进入 BOOTSEL（拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 RPI-RP2 后松开），程序自动检测并继续”，设备已在 BOOTSEL 时直接执行；删除/替代 `--reboot` 作为自动重启方式的描述（可注明仅为兼容保留）；`README.md` 刷写固件示例说明无需先手动进入；`docs/BACKUP.md` 合并原方式 A/B 为统一流程并保留“先备份再升级”的建议流程与同类限制说明；`docs/BUILD.md` 改“执行脚本后按提示进入 BOOTSEL”；`docs/CREDENTIAL-IMPORT.md` 恢复步骤改为运行 `picokey-flash-restore` 后按提示手动进入 BOOTSEL；`scripts/install.sh` 提示示例从 `picokey-flash-backup --reboot` 改为 `picokey-flash-backup` 并补充手动进入提示。不要写入真实设备路径、PIN、secret。
- 验收：`bash -n scripts/install.sh`；`! grep -nE -- '--reboot' README.md docs/BACKUP.md docs/BUILD.md docs/CREDENTIAL-IMPORT.md scripts/install.sh` 预期退出码 0（若保留兼容说明须避免出现字面量 `--reboot`；如确需说明，改为“旧自动重启参数”措辞）；`grep -n '手动进入 BOOTSEL' README.md docs/BACKUP.md docs/BUILD.md docs/CREDENTIAL-IMPORT.md scripts/install.sh` 每个文件至少一处匹配。预期退出码 0。
- 边界：不要改任何脚本逻辑（`scripts/install.sh` 只改完成提示文案）；不要改与本需求无关章节；不要写真实路径/PIN/secret/token。

#### T6 全量验证、提交并重装本地脚本

- 依赖：T1、T2、T3、T4、T5
- 文件：仅允许提交/暂存 `scripts/picokey-flash-backup`、`scripts/picokey-flash-restore`、`scripts/flash-firmware.sh`、`scripts/install.sh`、`tests/test_bootsel_scripts.py`、`README.md`、`docs/BACKUP.md`、`docs/BUILD.md`、`docs/CREDENTIAL-IMPORT.md`、`docs/plans/bootsel-wait.md`（不修改这些文件内容，除非修复验证失败）
- 内容：
  1. 运行 `bash -n scripts/picokey-flash-backup scripts/picokey-flash-restore scripts/flash-firmware.sh scripts/install.sh`；
  2. 运行 `PYTHONPATH=src python3 -m unittest tests.test_bootsel_scripts -v` 与全量离线测试（优先按 CI 等价命令 `PYTHONPATH=src uv run --no-project --python 3.11 --with 'cryptography>=41' python -m unittest discover -s tests -v`；若本机无 `uv` 则用已装依赖的 `PYTHONPATH=src python3 -m unittest discover -s tests -v`）；
  3. 敏感检查：`git diff --cached` 与计划中列出的文件不含真实路径（如 `/home/<user>/`）、PIN、secret、私钥、真实设备 UID 测试值；确认未暂存无关未跟踪文件 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`；检查 `scripts/*` 可执行位（`git diff --cached --summary` 无意外权限变更）；
  4. 确认在 `main` 分支，记录父提交 `PARENT=$(git rev-parse HEAD)`；显式 `git add` 上述路径（不 `git add -A`），`git commit -m "Wait for manual BOOTSEL entry in flash scripts"`；
  5. 推送：先 `git fetch origin` 并确认 `git rev-parse origin/main` 等于 `$PARENT`，再 `git push origin main` 非 force；若 push 受限/被拒，则按仓库既有 `gh` Git Data API 方式以非 force（`force: false`）更新 `refs/heads/main`，更新前再次确认远端 `main` 仍等于 `$PARENT`，不覆盖他人提交；
  6. 重装本地脚本：`PICOKEY_SKIP_APT=1 PICOKEY_SKIP_PICOTOOL=1 ./scripts/install.sh`（如 `uv tool install` 网络失败，记录失败原因并使用 `install -m 0755 scripts/picokey-flash-backup scripts/picokey-flash-restore ~/.local/bin/` 作为等价补装），随后 `cmp scripts/picokey-flash-backup ~/.local/bin/picokey-flash-backup && cmp scripts/picokey-flash-restore ~/.local/bin/picokey-flash-restore && ~/.local/bin/picokey-flash-backup --help | grep -q '手动' && ~/.local/bin/picokey-flash-restore --help | grep -q '手动'`。
- 验收：`bash -n scripts/picokey-flash-backup scripts/picokey-flash-restore scripts/flash-firmware.sh scripts/install.sh` 退出码 0；`PYTHONPATH=src python3 -m unittest tests.test_bootsel_scripts -v` 全部通过；全量测试通过；`git status --short` 中无本次相关未提交改动且 `git log -1 --oneline` 为新提交、`git rev-parse origin/main` 等于该提交；`cmp scripts/picokey-flash-backup ~/.local/bin/picokey-flash-backup && cmp scripts/picokey-flash-restore ~/.local/bin/picokey-flash-restore && ~/.local/bin/picokey-flash-backup --help | grep -q '手动' && ~/.local/bin/picokey-flash-restore --help | grep -q '手动'` 退出码 0。
- 边界：不要提交无关文件；不要 force push/改写远端历史；不要运行任何会操作真实设备的命令（不调用真实 `picotool save/load`、不实际刷固件）；不要改 CI 配置。

## 测试策略

- **单元/集成（离线）**：`tests/test_bootsel_scripts.py` 通过 fake PATH 与临时目录覆盖三个脚本的“未检测→提示→多次轮询→检测→执行”顺序、已在 BOOTSEL 快速路径、`--reboot` 兼容且不触碰 `picokey-phy`、恢复确认顺序、显式/自动挂载点等待。fake `sleep` 使测试毫秒级完成，子进程超时避免回归挂死。
- **静态检查**：所有修改过的 shell 脚本执行 `bash -n`；usage/help 断言新文案；文档 grep 确认无旧 `--reboot` 自动重启描述。
- **全量回归**：按 CI 等价命令执行 `unittest discover -s tests -v`，确保不影响现有 Python 工具测试。
- **手工验证（不替代自动化验收）**：在真实设备上可选执行一次备份/恢复/刷固件，观察手动插拔提示与自动继续；本次自动化验收不依赖真实设备。

## 风险

1. **无限等待**：设备不进入 BOOTSEL 或显式 MNT 路径写错时会一直轮询，需要用户 `Ctrl-C`。缓解：提示中明确 `按 Ctrl-C 取消`，不影响已检测路径。
2. **HEREDOC/引号与 `set -euo pipefail`**：轮询函数中 `picotool info` 失败需放在 `if !` / `while !` 条件中避免 `set -e` 提前退出；`grep` 测试与脚本路径需正确引用。
3. **fake PATH 测试污染**：fake `python3`/`cp` 等若覆盖不全会导致备份 UF2 解析失败；测试应只覆盖必要命令并保留系统 PATH 其余部分，且使用临时 cwd 避免污染仓库。
4. **提交范围风险**：工作区已有无关未跟踪文件，必须显式 `git add` 指定路径；push 前须确认远端 `main` 未被推进。
5. **恢复行为变化**：未连接设备时现在会先要求输入 `RESTORE` 再等待，符合需求但交互顺序与旧版不同；文档与帮助需同步说明。
6. **本地重装风险**：`scripts/install.sh` 会运行 `uv tool install` 并可能访问网络；失败时按计划回退仅覆盖两个脚本并记录。

## 回滚

- 代码回滚：对本次提交执行 `git revert <commit>` 并推送非 force；三个脚本可单独从父提交 `b94feee` 恢复，互不依赖。
- 本地安装回滚：重新执行 `install -m 0755` 从旧版本脚本覆盖 `~/.local/bin/picokey-flash-backup` 与 `~/.local/bin/picokey-flash-restore`。
- 文档改动可随同一 revert 回退，无数据迁移或持久化格式变化，无备份兼容性风险。
