# 离线 PIN 审计演示（`picokey-pin-audit`）

`picokey-pin-audit` 用于在**自己的** Pico FIDO 8.2 / RP2040 整片 Flash 备份镜像上**本地、只读、离线**演示与审计纯数字 PIN 的强度（本文与合成基准以 7 位纯数字 PIN 为例）：

- 不连接设备、不写回 Flash、不修改或恢复备份、不重置 PIN、不访问网络、不创建任何输出文件。
- 输入为 2 MiB 整片 Flash 备份 `.bin`（`.uf2` 需先还原为 `.bin` 或使用备份时同时生成的 `.bin`）。
- stdout 找到结果 `FOUND PIN: <PIN>` 本身属于**敏感信息**：不要分享、不要留存日志/截图、不要提交到仓库。

> ⚠️ **仅限授权场景**：只应对自己的备份（或合成的测试 fixture）使用。用于他人设备备份属于未授权攻击行为。

## 原理与风险

RP2040 平台上的 Pico FIDO 8.2 在离线威胁模型下保护很弱：

- **无 OTP / 硬件密钥保护**：RP2040 没有 OTP 或芯片内不可读密钥，设备根密钥 `kbase` 完全由 phy marker 中公开的 8 字节 UID 派生：
  `serial_hash = SHA256(uid)`，`kbase = HKDF-SHA256(salt="NO-OTP", ikm=serial_hash, info="DEVICE/ROOT\x00", len=32)`。
- **PIN KDF 不是慢 KDF**：`EF_PIN` 只保存 `pin_length` 与 32 字节 verifier，验证公式为
  `pin16 = SHA256(PIN)[:16]`、`kver = HMAC-SHA256(kbase, pin16)`、`verifier = HKDF-SHA256(salt=serial_hash, ikm=kver, info="PIN/VERIFY", len=32)`。
  仅 SHA-256 + HMAC + HKDF，**没有 Argon2/PBKDF2/bcrypt 之类的迭代慢哈希**；每个候选 PIN 约需 9 次 SHA-256 压缩块，可被多核、SIMD 及 x86 SHA-NI 指令大幅加速。
- **PIN 长度不是秘密，备份镜像本身直接暴露它**：35 字节新格式 `EF_PIN` 布局为 `[0]=retries|flags`、`[1]=pin_length`、`[2]=1`、`[3:35]=verifier`；持有镜像者可立即从 `EF_PIN[1]` 读出 PIN 长度，无需猜测或遍历其他长度。因此候选空间可直接确定为 `C^pin_length`（纯数字 `C=10`），例如 7 位纯数字就是确定性的 `10^7`（1000 万）候选，而不是“长度未知的更大空间”。`picokey-pin-audit` 会自动读取该字段，无需用户传入 PIN 长度。
- **7 位纯数字空间很小（示例）**：7 位只是本次合成基准/用户示例；固件本身允许更长的 PIN（可用 `picokey info` 查看设备 `maxPINLength`；上游 Pico FIDO 8.2 源码中 `MAX_PIN_LENGTH` 为 63，具体以设备/固件为准）。7 位纯数字空间仅 `10^7`（1000 万），熵约 `23.25 bit`，对拿到备份的人来说，穷举这样的空间从亚秒级（多核 SHA-NI）到数十秒级（纯标量单线程）即可完成（见下方合成基准）。
- **拿到备份即可离线无速率限制攻击**：`.bin`/`.uf2` 备份，或 `picokey-flash-extract --json` 导出的 JSON（含 UID/`serial_hash` 等设备信息），一旦泄露，攻击者即可离线验证/爆破 PIN，不受设备 PIN 重试次数与锁定限制。
- **旧备份不会自动失效**：修改设备 PIN 只影响设备当前状态，**不会**让之前拍摄的旧备份、旧导出或旧副本中的 verifier 失效；持有旧备份的人仍可离线求出当时的 PIN（以及用该 PIN 解开备份中的凭据）。
- **OATH/TOTP 不依赖 PIN**：在 RP2040 上，OATH/TOTP/HOTP 的密钥派生只需要公开 UID（`serial_hash`）与 `kbase`，不依赖 FIDO PIN（详见 [FLASH-EXTRACT.md](FLASH-EXTRACT.md) 的“离线原理”）。也就是说即使 PIN 很强，备份泄露本身仍会暴露 OATH secret；PIN 强度只是其中一层。
- **格式支持**：本工具只支持 35 字节新格式 `EF_PIN`（`[0]=retries|flags`、`[1]=pin_length`、`[2]=1`、`[3:35]=verifier`）；遇到 34 字节 legacy 格式、版本非 1、`pin_length` 越界等情况会明确报错并退出 `1`，不做 legacy 爆破。

## 用法与退出码

```bash
picokey-pin-audit [--threads N] [--start N] [--end N] [--quiet] BACKUP.bin
```

| 选项 | 说明 |
|---|---|
| `--threads N` | 工作线程数，范围 `1..256`，默认在线 CPU 数 |
| `--start N` / `--end N` | 十进制索引闭区间 `[start, end]`，按 `pin_length` 定宽前导零解释；默认 `0 .. 10^pin_length - 1`，用于区间验证与续跑 |
| `--quiet` | 关闭 stderr 进度与完成摘要（错误仍输出 stderr，找到结果仍写 stdout） |
| `--help` | 显示帮助并退出 `0` |
| `--version` | 显示 `picokey-pin-audit 0.1.0` 与实际 SHA-256 后端：`sha256: sha-ni` 或 `sha256: scalar` |

输出与退出码：

| 退出码 | 含义 |
|---|---|
| `0` | 找到匹配 PIN；stdout 仅输出一行 `FOUND PIN: <定宽 PIN>`（**敏感信息**） |
| `1` | 参数/用法/镜像格式/IO 错误（含 legacy 34 字节 `EF_PIN`、非法 `pin_length`、marker/CRC 错误等） |
| `2` | 指定区间耗尽仍未找到 |
| `130` | 用户按 Ctrl-C 中断（默认信号终止，shell 记为 `130`） |

错误信息不会输出 UID、`serial_hash`、verifier、payload 或 PIN。

## 安装与构建

```bash
# 常规安装：存在 C 编译器（cc / $CC）时，install.sh 会构建并安装到 ~/.local/bin/picokey-pin-audit
./scripts/install.sh

# 独立构建（默认输出到 out/picokey-pin-audit，可指定输出路径）
./scripts/build-pin-audit.sh
./scripts/build-pin-audit.sh /tmp/picokey-pin-audit

# 查看帮助与后端
picokey-pin-audit --help
picokey-pin-audit --version
```

`scripts/install.sh` 在没有 `cc` 或构建失败时只打印警告并继续，不影响其余工具安装。独立构建脚本无外部依赖，仅需 C11 编译器（`cc -O3 -std=c11 -pthread`）。

## 合成 7 位基准性能

以下数据**仅来自合成 fixture**（测试用非真实 UID 与固定的合成 7 位 PIN，完整遍历 `10^7` 全部候选空间），**不代表真实设备、真实备份或真实 PIN**；不同 CPU/编译器/线程数差异可能很大：

- 环境：Linux x86_64、Hygon C86-3G、16 逻辑线程（8 核 16 线程）、CPU 支持 `sha_ni`、GCC 9/10（系统 `cc`）。
- 数据来源：SHA-NI 默认线程与 `--threads 1` 两行来自 `tests/test_pin_audit.py` 的合成基准用例（`PICOKEY_PIN_AUDIT_BENCH=1`，默认跳过，不进入 CI）；标量默认线程与标量单线程两行是额外用 `-DPIN_AUDIT_DISABLE_SHANI` 构建、在相同合成 7 位 fixture 上手工实测所得，**不属于**该自动基准用例。计数速率按 `10^7 / 耗时` 计。

| SHA-256 后端 | 线程数 | 遍历完 `10^7` 耗时 | 速率（计数法） |
|---|---|---|---|
| SHA-NI（默认构建） | 默认线程（16） | 约 `0.50s` | 约 `2000 万 pins/s` |
| SHA-NI（默认构建） | `--threads 1` | 约 `6.76s` | 约 `148 万 pins/s` |
| 标量（`-DPIN_AUDIT_DISABLE_SHANI` 或无 `sha_ni`） | 默认线程（16） | 约 `3.67s` | 约 `272 万 pins/s` |
| 标量（`-DPIN_AUDIT_DISABLE_SHANI` 或无 `sha_ni`） | `--threads 1` | 约 `31.1s` | 约 `32 万 pins/s` |

说明：

- 上述仅为合成 fixture 的实测结果，不代表真实设备、真实备份或真实 PIN，也不含真实 PIN/UID/备份路径；不同机器/编译器差异很大。
- 工具对每个线程连续区间分片，按 `pin_length` 定宽前导零生成候选；进度默认每约 0.5 秒输出速率与 ETA 到 stderr，`--quiet` 可关闭。

## 真实自有备份实测（授权自测）

以下数据来自用户在自己本地对**自有 2 MiB 真实备份**的授权自测；为保护隐私，本文**不记录、不包含**真实 PIN、真实 UID、`serial_hash`、verifier、真实备份文件名或路径。

- 环境：Linux x86_64、Hygon C86-3G（与上方合成基准同机）、默认线程数。
- 目标：备份中的 **7 位纯数字 PIN**。
- 结果：本地运行 `picokey-pin-audit`，约 **0.05 秒**找到 PIN；工具全程只读，**未修改**备份镜像。
- 与合成全空间基准约 `0.50s` **不矛盾**：合成基准遍历完整 `10^7` 空间，而真实命中位置可能更早；多线程在任一工作线程找到匹配后即提前停止，因此实际耗时取决于命中位置、线程分片、CPU 是否支持 SHA-NI 以及系统调度。`0.05s` 这一结果说明，**7 位纯数字 PIN 在离线镜像下几乎即时可破**。

## 局限

1. **仅支持纯数字 PIN（0–9）**：不支持字母、大小写、符号、Unicode 或 mask/charset 枚举；若 PIN 含非数字字符，纯数字空间耗尽后退出 `2` **不代表 PIN 安全**。
2. **长度自动读取但不跨长度尝试**：PIN 长度由镜像中的 `EF_PIN[1]`（`pin_length`，`1..18`）直接暴露，**不是秘密**，无需用户传入；`picokey-pin-audit` 自动读取该字段，候选按该长度的定宽前导零格式生成。工具不会尝试其他长度，因为长度已知，而不是遗漏了其他长度的枚举。
3. **仅支持特定镜像格式**：只支持 Pico FIDO 8.2 RP2040 2 MiB 整片 Flash 的 35 字节新格式 `EF_PIN`；不支持 34 字节 legacy、其他固件/布局，也不支持 `.uf2` 直接输入（需使用 `.bin`）。
4. **仅本地只读离线**：不连接设备、不写回、不恢复、不修改备份、不访问网络、不创建输出文件；不读取 passkey/OATH secret，只输出 PIN。
5. **性能依赖硬件与命中位置**：受 CPU 是否支持 SHA-NI、线程数与命中位置影响；`--threads 1` 或标量回退明显更慢；多线程命中后提前停止，按“完整空间/耗时”折算的计数速率仅为估算。
6. **强/非纯数字 PIN 不适用**：对未知字符类型或极长非纯数字强 PIN，本工具不适用或搜索空间不可行；但备份泄露带来的 OATH/TOTP 风险、以及旧备份不因修改 PIN 而失效等原理风险仍然存在。

| PIN 类型（示例长度） | 候选空间量级 | 说明 |
|---|---|---|
| 7 位纯数字 | `10^7`（约 `23.25 bit`） | 本工具可覆盖，离线几乎即时可破（见上） |
| 字母+数字/符号混合（同长度） | 显著更大（如 7 位 62 字符集约 `3.5×10^12`） | 本工具不覆盖，本工具对此类 PIN 不适用 |

## 安全处置建议

- **使用强 PIN**：在固件允许范围内使用足够长且随机的非纯数字口令式 PIN（示例中的 7 位纯数字仅约 `23.25 bit` 熵，无法抵御离线爆破）；可用 `picokey info` 查看设备允许的 `maxPINLength` 等策略。
- **保护备份文件**：加密保管 `.bin`/`.uf2` 备份以及导出的 `.json`/文本凭据，限制访问权限（目录权限与介质加密），不要放在公开网盘、共享目录或会同步的路径。
- **怀疑泄露时立即处置**：对设备恢复出厂并重置 PIN，重新注册所有 passkey（resident credentials）、重新绑定 TOTP/HOTP 账户，同时**清理所有旧备份与旧导出**（旧备份不会因设备改 PIN 自动失效）。
- **不要公开敏感数据**：不要在 issue、聊天、日志、截图或 Git 提交中附带备份、导出 JSON、提取输出、PIN、UID 或 `serial_hash`；`.gitignore` 已忽略 `*.bin`、`*.uf2`、`*.sha256`，提交前仍请检查 `git status`。
- **高安全需求换平台**：如果依赖 PIN 或凭证防物理提取，考虑带 OTP / 硬件密钥保护的 RP2350 或 ESP32-S3 机型，而不是 RP2040。
