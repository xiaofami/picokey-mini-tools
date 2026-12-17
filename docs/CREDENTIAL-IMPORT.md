# 跨 RP2040 设备迁移凭据（`picokey-credential-import`）

`picokey-credential-import` 用于在 **旧 Pico FIDO 8.2 RP2040 物理损坏** 后，把旧设备上的 resident passkey 与 OATH/TOTP/HOTP 账户迁移到 **另一块刷了相同 Pico FIDO 8.2.0 固件的新 RP2040** 上。

它不依赖设备在线，也不依赖 PicoKeys Vault：工具离线读取旧凭据源，把新设备**自己**的整片 Flash 备份副本打补丁，追加 imported resident 凭据与 OATH 容器，输出 `patched.bin`（以及可选的 `patched.uf2`），再由你把补丁镜像恢复回**同一块新设备**。

> 整片恢复只能在**同一块板子**上保证有效：Pico FIDO 的密钥派生（`kbase`/`keydev`）绑定本机 UID。**不能把旧设备的 `.uf2` 直接刷到新板**，也不要复用旧 `keydev`。

## 适用场景与前置条件

- 旧设备：Pico FIDO 8.2 RP2040，物理损坏但此前留有整片 Flash 备份 `.bin` 或 `picokey-flash-extract` 导出的 JSON。
- 新设备：RP2040 已刷入**相同版本 Pico FIDO 8.2.0**，UID 与旧设备不同。
- **新设备必须先设置 FIDO PIN**（`picokey pin set`），并用 `picokey-flash-backup` 制作一份**整片 Flash 备份**（记为 `target.bin`，运行在 BOOTSEL 模式）。
  - 目标备份必须已经包含 `EF_PIN` 与 `EF_KEY_DEV`，否则工具会提示先设置 PIN 并重新备份。
  - 建议在导入前完成新设备上其它初始化操作；导入完成后不要再基于旧备份继续改动新设备，否则会丢失/回滚后续变更。

## 两种凭据源

工具要求且仅接受一种源（互斥）：

1. **`--from-json creds.json`**
   - 来自 `picokey-flash-extract <旧备份.bin> --json -o creds.json` 导出的 JSON（schema `picokey-flash-extract/1`）。
   - 注意：JSON 仅用于提取凭据，**不包含可用于整片恢复的 PIN/keydev**（详情见 [FLASH-EXTRACT.md](FLASH-EXTRACT.md)）。
2. **`--from-backup old.bin`**
   - 旧设备整片 Flash 备份 `.bin`（只读，不会被修改）。
   - 需要旧设备 FIDO PIN：默认隐藏输入（getpass），或通过 `--source-pin-env VAR` 从显式指定的环境变量读取。

无论哪种源，**目标一侧都需要新设备自己的 `--target-backup NEW.bin` 和新设备 FIDO PIN**。

## 完整示例

假设旧设备备份为 `old.bin`，新设备自己的整片备份为 `target.bin`：

```bash
# 源为旧备份：交互隐藏输入旧 PIN 与新 PIN，输出 patched.bin 与 patched.uf2
picokey-credential-import \
  --from-backup old.bin \
  --target-backup target.bin \
  -o patched.bin \
  --uf2 patched.uf2

# 源为先前导出的 JSON
picokey-credential-import \
  --from-json creds.json \
  --target-backup target.bin \
  -o patched.bin --uf2 patched.uf2

# 先演练：完成加载、生成与写盘前自检，打印安全摘要，不写入输出
picokey-credential-import \
  --from-backup old.bin --target-backup target.bin \
  -o patched.bin --dry-run

# 只迁移 resident passkey 或只迁移 OATH
picokey-credential-import --from-json creds.json --target-backup target.bin \
  -o patched.bin --only resident
picokey-credential-import --from-json creds.json --target-backup target.bin \
  -o patched.bin --only oath --uf2 patched.uf2
```

### 选项速览

| 选项 | 说明 |
|---|---|
| `--from-json CREDS.json` | 源凭据 JSON（`picokey-flash-extract/1`），与 `--from-backup` 互斥 |
| `--from-backup OLD.bin` | 旧设备整片 Flash 备份（2 MiB，只读） |
| `--source-pin-env VAR` | 仅用于 `--from-backup`：旧设备 FIDO PIN 的环境变量名 |
| `--target-backup NEW.bin` | 必填：新设备自己的整片 Flash 备份（2 MiB，只读） |
| `--target-pin-env VAR` | 新设备 FIDO PIN 的环境变量名 |
| `--oath-code-env VAR` | 目标已设置 OATH access code 时，读取 code 的环境变量名 |
| `--only {all,resident,oath}` | 仅迁移指定类型，默认 `all` |
| `-o, --output PATCHED.bin` | 必填：输出补丁镜像，强制 `0600` 且拒绝符号链接 |
| `--uf2 PATCHED.uf2` | 可选：同时输出同内容的 RP2040 UF2，强制 `0600` 且拒绝符号链接 |
| `--dry-run` | 完成全部校验与写盘前自检并打印摘要，不写文件 |

### PIN 与 access code 的输入

- 默认交互式隐藏输入（getpass）：
  - `--from-backup`：`旧设备 FIDO PIN: `
  - 目标：`新设备 FIDO PIN: `
  - 目标存在 OATH access code 且导入 OATH 时：`新设备 OATH access code: `
- 工具**不接受** PIN/secret/access code 的命令行明文参数，避免进入 shell 历史；默认也不会自动读取任何固定名字的环境变量。
- 自动化场景可显式用 `--source-pin-env VAR`、`--target-pin-env VAR`、`--oath-code-env VAR`（注意：环境变量可能被同用户其它进程读取，用完请及时清除，不要把 PIN 写进脚本/仓库）。

## 恢复步骤

1. **核对**：确认 `patched.bin`/`patched.uf2` 是由**目标设备自己的 `target.bin`** 生成的，并且新设备自备份后没有其它重要变更。若不确定，重新对新设备做一次备份并重跑导入。
2. **写回同一块新设备**：

   ```bash
   picokey-flash-restore patched.uf2
   ```

   运行后按提示**手动进入 BOOTSEL**（拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 `RPI-RP2` 后松开），程序自动检测并继续；设备已在 BOOTSEL 模式时直接写入。必须写回**制作 `target.bin` 的那一块新设备**，不要刷到第三块板或旧设备。
3. **重启后验证**：
   ```bash
   picokey info
   picokey creds list
   picokey-oath list
   picokey-oath code
   ```
   用真实网站/服务做一次 passkey 登录验证；HOTP 账户可用 `picokey-oath code <名称>` 观察计数器是否推进。
4. **保留原始 target 备份**：把导入前的 `target.bin`/`target.uf2`（以及校验值）保存在安全位置，若恢复后出现异常，可用 `picokey-flash-restore` 写回原始目标备份，完全回到导入前状态。验证无误后，按需安全删除 `patched.*` 与临时导出 JSON。

## 行为与限制

- **不修改新设备 PIN、已有凭据、已有 OATH**：工具在目标镜像副本上只向 data 池链尾追加新记录，不覆盖既有记录；`EF_PIN`、`EF_KEY_DEV`、phy marker 与目标 UID 保持不变。写盘前会用现有只读解析器自检：原有凭据与新增凭据均可解出且匹配，自检失败不会写出输出文件。
- **不能刷旧 `.uf2`，不能复用旧 keydev**：`kbase`/`keydev` 由设备 UID 与 PIN 派生，旧镜像与新板不匹配；覆盖新 keydev 会破坏新设备已有数据，因此本工具始终使用目标自己的 keydev 重新封装。
- **旧原生凭据转 imported**：旧备份中的原生 resident 凭据会以 imported 凭据容器写入新设备，`credential_id`、私钥、RP ID、用户信息及 `credProtect`/`credBlob`/`thirdPartyPayment`/`use_sign_count`/创建时间等元数据保留，登录仍可使用相同 credential id/私钥。
- **`hmac-secret` / `largeBlobKey`**：这些扩展的派生密钥与设备 `keydev` 绑定，迁移到新设备后派生值会变化；工具只保留启用标志并打印警告，依赖它们的功能可能需要重新注册或重新同步。
- **largeBlob 本体不迁移**：largeBlob 数据内容不会随凭据迁移。
- **不支持曲线**：仅支持 EC 曲线 ES256/P-256、ES384/P-384、ES512/P-521、ES256K/P-256K1；EdDSA/Ed25519 及其它非支持曲线会被明确拒绝，不会猜测。
- **OATH 规则**：
  - 只接受 `period=30`（固件不存储周期）。
  - 与目标已有账户**同名**的 OATH 账户默认**跳过**并在摘要中列出，不覆盖已有账户。
  - 目标存在 `EF_OTP_PIN` 时离线导入直接拒绝（不绕过），请改用在线 `picokey-oath` 或先清除 OTP PIN。
  - 目标已设置 OATH access code 时，需要提供 access code 并在本地离线校验，缺失或错误会被拒绝（`--only resident` 时不需要）。
- **源/目标 UID 相同会被拒绝**：工具用于不同设备间的迁移，若检测到源与目标 `serial_uid` 相同会报错，避免误把旧镜像当目标。
- **退出码**：`0` 成功；`1` 参数/IO/格式/符号链接/空间/同 UID 等；`2` 源或目标 FIDO PIN 校验失败；`3` 源无凭据（或所选 `--only` 无可迁移项）；`4` 容器/密文/目标镜像损坏或写盘前自检失败；`5` OATH access code 校验失败或目标存在 `EF_OTP_PIN`；`130` Ctrl-C 取消。
- **`--dry-run`**：完成加载、生成与写盘前自检并打印摘要，但不创建/覆盖任何输出文件，返回 `0`（校验失败仍按上述错误码返回）。

## 既有在线替代方案

- **OATH/TOTP/HOTP**：已有在线工具 `picokey-oath add`（支持 Base32 与 `otpauth://` URI）可直接向设备添加账户。OATH PUT 本身不需要触摸确认（若账户设置了 touch，是在生成验证码 `CALCULATE` 时才要求按一下）；若设备设置了 OATH access code，会自动提示输入并校验。没有安装条件或不想改整片镜像时，可优先用它逐个添加 OATH 账户：

  ```bash
  picokey-oath add 'Issuer:Account' <BASE32_SECRET>
  picokey-oath add --uri 'otpauth://totp/Issuer:Account?secret=<BASE32_SECRET>'
  ```

- **PicoKeys Vault vendor 在线导入（未采用）**：Pico FIDO 8.2 固件另有基于 Vault 的 vendor 导入接口，但要求目标设备已完成 Vault enrollment 且与源共享同一 `kvault`（含证书/HPKE 流程与 PIN/UV 权限），且只导入 resident passkey、**不包含 OATH**。普通损坏恢复场景通常没有 enrollment 数据，因此本工具未采用该方式，而选择全离线的镜像追加方案。

## 安全注意事项

- `*.bin`、`*.uf2`、`*.sha256`、导出的 JSON 以及 `patched.bin`/`patched.uf2` 都包含敏感数据（私钥、TOTP secret、设备密钥包装等）：请以 `0600` 权限离线保管，**不要提交到版本库**（仓库 `.gitignore` 已忽略 `*.bin`、`*.uf2`、`*.sha256`），提交前用 `git status` 确认。
- 输出文件权限强制为 `0600`，并拒绝写入符号链接（不跟随、不覆盖链接目标）；失败时不会留下半成品或覆盖已有输出。
- 不要把 PIN、OATH secret/access code、私钥、完整 UID 打印/复制到聊天、日志或公开 issue；工具的错误信息与摘要不包含这些敏感值。敏感临时文件使用后请安全删除。
