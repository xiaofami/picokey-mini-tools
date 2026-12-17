# 离线解析 Flash 备份凭据（`picokey-flash-extract`）

`picokey-flash-extract` 用于**离线、只读**解析 RP2040 整片 Flash 备份 `.bin`（Pico FIDO 8.2，2 MiB），在验证 PIN 后导出：

- resident passkey：RP ID、用户信息、credential id、算法/曲线、公钥、私钥（原生凭据为确定性派生标量，导入凭据为容器内原始私钥）、`credProtect`、`credBlob`、`hmac-secret`、`largeBlobKey`、`thirdPartyPayment` 等；
- OATH / TOTP / HOTP：账户名、类型、算法、位数、secret（Base32/hex）、周期/计数器、`touch_required`、`otpauth://` URI。

工具不会修改输入备份文件，也不会连接设备或访问网络。

> 导出的 JSON（schema `picokey-flash-extract/1`）可以直接作为 `picokey-credential-import --from-json creds.json` 的源，用于把旧设备的 resident passkey 与 OATH 账户迁移到另一块新 RP2040（详见 [CREDENTIAL-IMPORT.md](CREDENTIAL-IMPORT.md)）。
> 注意：JSON **仅用于提取凭据**，不包含可用于整片恢复的 PIN 或 keydev，不能拿它整片恢复设备。整片恢复仍需原始 `.bin`/`.uf2` 备份。

## 用法

`scripts/install.sh` 或 `uv tool install` 安装 `picokey` 时会自动安装 `picokey-flash-extract` 命令：

```bash
# 交互式输入 FIDO PIN，人类可读输出（包含私钥/TOTP secret）
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin

# 输出 JSON（schema: picokey-flash-extract/1）
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --json

# 写入 0600 权限文件，stdout 不重复输出
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin -o backup-credentials.txt

# 不需要 PIN：只查看 Flash/phy marker/容器/OATH 结构概要，不输出 secret/私钥
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --structure-only
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --structure-only --json

# phy marker 缺失或损坏时，显式提供 8 字节设备 UID（16 位十六进制）
picokey-flash-extract backup.bin --device-uid-hex <16位十六进制UID>
```

命令行选项：

| 选项 | 说明 |
|---|---|
| `BACKUP.bin` | 必填，RP2040 2 MiB 整片 Flash 备份 `.bin`；只读，不会被修改 |
| `--json` | 以 JSON 输出；与 `-o` 可同时使用 |
| `-o, --output FILE` | 将输出写入 `FILE`，权限强制为 `0600`，不向 stdout 重复输出；拒绝写入符号链接（不跟随、不修改链接目标） |
| `--pin-env VAR` | 从显式指定的环境变量 `VAR` 读取 FIDO PIN；不会自动读取任何默认 PIN 变量；会在 stderr 打印不含 PIN 值的提示 |
| `--structure-only` | 不提示 PIN，仅输出结构摘要，不输出 secret/私钥 |
| `--device-uid-hex HEX` | 用给定的 8 字节 UID 覆盖缺失/损坏的 phy marker，并重算 `serial_hash` |
| `--version` | 显示版本 |

### `--pin-env` 风险提示

默认通过 `getpass.getpass("FIDO PIN: ")` 隐藏输入 PIN。只有显式指定 `--pin-env VAR` 时才从环境变量读取：

```bash
# 仅建议在受控脚本/自动化环境中使用；注意环境变量可能被同用户其他进程读取
picokey-flash-extract backup.bin --pin-env MY_FIDO_PIN
```

- 不要使用常见固定名称作为 PIN 变量并长期留在 shell/服务环境中。
- 不要把 PIN 写在命令行参数、shell 历史或仓库文件里（本工具不提供 `--pin` 参数）。
- 使用 `--pin-env` 时，工具在 stderr 输出安全提示，但**不会打印 PIN 值**。

## 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 成功 |
| `1` | 参数错误、IO 错误（含 `-o/--output` 目标为符号链接）、顶层格式错误（如 phy marker 无效、缺少 `EF_PIN`/`EF_KEY_DEV`） |
| `2` | 仅表示 PIN 校验失败（`EF_PIN` verifier 不匹配，即 PIN 错误）；在 `verify_pin` 成功之后不再返回 `2` |
| `3` | 未发现任何可导出的凭据（没有 resident passkey，也没有 OATH 账户） |
| `4` | 其余凭据/容器失败：PIN 校验通过后 `EF_KEY_DEV` 的格式/解密/校验失败（含 `EF_KEY_DEV` GCM 解密或完整性校验失败、设备密钥不匹配），以及 resident/OATH 容器密文损坏、容器结构/解密/完整性校验失败；此时 PIN 本身已确认正确，不会误报为 PIN 错误 |
| `130` | 用户按 Ctrl-C 取消 |

说明：`flash_crypto.derive_keydev` 对“错误 PIN”与“密文损坏”都可能抛出 `InvalidPinError`，但 CLI 只在 `verify_pin` 阶段把它映射为退出码 `2`；`verify_pin` 成功后再出现 `InvalidPinError` 或其它 `FlashCryptoError` 统一映射为 `4`。

错误信息只包含结构信息（槽位、FID、object_type、长度等），不包含 PIN、keydev、私钥、OATH secret 或密文原文。

## JSON schema

正常提取输出的顶层结构：

```json
{
  "schema": "picokey-flash-extract/1",
  "device": {
    "serial_uid": "<16位hex>",
    "serial_hash": "<64位hex>",
    "pin_retries": 8,
    "keydev_format": "0x03"
  },
  "resident_credentials": [],
  "oath_accounts": [],
  "warnings": []
}
```

### `device`

| 字段 | 说明 |
|---|---|
| `serial_uid` | 8 字节设备序列号 UID（hex） |
| `serial_hash` | `SHA256(serial_uid)`（hex），用于密钥派生与容器校验 |
| `pin_retries` | 备份中 `EF_PIN` 记录的 PIN 剩余重试次数 |
| `keydev_format` | `EF_KEY_DEV` 载荷格式，如 `0x03`（V2）、`0x02`（V1）、`0x01`、`raw32` 或 `unsupported(...)` |

### `resident_credentials[]`

每个 resident passkey 至少包含以下字段（无法得到或不适用的值可能为 `null`）：

| 字段 | 说明 |
|---|---|
| `slot` | resident 容器槽位 |
| `rp_id` / `rp_id_hash` | RP ID 及其 SHA-256（hex） |
| `user_id_hex` / `user_name` / `user_display_name` | 用户标识与显示信息 |
| `credential_id_hex` / `credential_id_b64url` | credential id 的 hex 与 base64url 表示 |
| `resident_id_hex` | resident id（hex） |
| `alg` / `alg_name` | COSE 算法编号与名称（如 `-7` / `ES256`） |
| `curve` / `curve_name` | 曲线编号与名称（如 `1` / `P-256`） |
| `public_key_cose_hex` | 缓存的 COSE 公钥 CBOR（hex，存在时） |
| `private_key_hex` | 私钥标量（原生）或原始私钥（导入）的 hex |
| `private_key_pem` | 可构造时的 PKCS#8 PEM |
| `private_key_encoding` | `scalar`（原生凭据，按 keydev/key_seed 确定性派生）或 `raw`（导入凭据，容器内原始字节） |
| `cred_protect` | credProtect 策略值 |
| `cred_blob_hex` | credBlob（hex，存在时） |
| `hmac_secret` / `hmac_secret_key_hex` | 是否启用 hmac-secret 及派生的 hmac-secret 密钥（启用时） |
| `large_blob_key_enabled` / `large_blob_key_hex` | 是否启用 largeBlobKey 及派生密钥（启用时） |
| `third_party_payment` | thirdPartyPayment 标志 |
| `use_sign_count` | use_sign_count 标志 |
| `imported` | 是否为导入凭据 |
| `status` / `status_name` | 状态编号与名称：`0=active`、`1=expired`、`2=revoked` |
| `properties` / `expiration` | 元数据 properties 位与过期时间 |
| `board_creation` / `rtc_creation` / `opts_rk` | 创建时间与 `opts.rk`（存在时） |
| `public_key_kty` / `public_key_alg` / `public_key_crv` / `public_key_x_hex` / `public_key_y_hex` | 从 COSE 公钥尽力解析出的字段（存在时） |

### `oath_accounts[]`

| 字段 | 说明 |
|---|---|
| `name` | 账户名（可能包含 `Issuer:Account` 形式） |
| `type` | `TOTP` 或 `HOTP` |
| `algorithm` | `SHA1` / `SHA256` / `SHA512` |
| `digits` | 验证码位数（6/8 等） |
| `secret_base32` / `secret_hex` | OATH secret 的 Base32（大写无 padding）与 hex |
| `period` | TOTP 周期（秒，通常为 30）；HOTP 为 `null` |
| `counter` | HOTP 计数器；TOTP 为 `null` |
| `touch_required` | 是否要求按键确认 |
| `uri` | 生成的 `otpauth://totp/...` 或 `otpauth://hotp/...` URI |

### `--structure-only`

`--structure-only --json` 输出另一套只读结构摘要 schema：`picokey-flash-extract/structure/1`，包含 `device`、`phymarker`、`pin`、`keydev`、`flash`、`resident_containers`、`oath`、`warnings`。该模式不读取 PIN，不包含任何 secret、私钥或可解密密文，可用于确认备份完整性和固件格式。

## 支持固件与格式

- 目标：**Pico FIDO 8.2 / RP2040 / 2 MiB 整片 Flash**（XIP base `0x10000000`，镜像恰好 2 MiB）。
- Flash 文件系统：按链表遍历 data/rom 池记录，支持扩展长度记录、重复 FID 处理与损坏链诊断。
- phy marker：位于 Flash offset `0x100000`（`PICOKEYS` magic、版本、flags、8 字节 UID、CRC-32）；CRC 校验失败时可搜索文件内唯一 `PICOKEYS` 兜底；仍失败时可用 `--device-uid-hex` 覆盖。
- PIN/keydev：支持 35 字节新格式 `EF_PIN` 与 34 字节旧格式（旧格式校验需要设备 UID）；`EF_KEY_DEV` 支持 `0x01`/`0x02`/`0x03` 包装格式。
- Resident passkey：PKF1 marker + PKOC manifest（含 HMAC 校验、双槽 generation 选择、按源码顺序回退 legacy 根）/PKOR record（HMAC 或 AES-256-GCM）；原生 CTAP credential envelope（ChaCha20-Poly1305）与导入凭据。
  - 双槽 generation 选择以有效 manifest 中 generation 最高者为 current：仅当 current manifest **包含**该对象 descriptor 但 record 缺失/unseal 失败时，才回退到旧的有效 manifest 中同样包含该对象 descriptor 的候选；若 current manifest **缺少**该对象，则直接失败（resident 返回缺失对象/提取失败，OATH 抛出缺失对象错误），不会跨 generation 混合拼装对象。
- OATH：旧式 TLV 记录（secure/明文 key）与 v8.2 PKO1 OATH 容器。
- 对未知固件布局、未知对象类型、不支持曲线或不支持的 `EF_PIN` 格式，工具会明确报错/跳过并在 `warnings` 中提示，而不是猜测输出。

## 离线原理

1. **设备身份 → kbase**：从 phy marker 读取 8 字节 UID，计算 `serial_hash = SHA256(uid)`。RP2040 没有 OTP 密钥，因此：
   `kbase = HKDF-SHA256(salt=b"NO-OTP", ikm=serial_hash, info=b"DEVICE/ROOT\x00", len=32)`。
   固件调用 `mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)`，长度 12 包含字符串字面量结尾的 NUL（`\x00`），因此 info 实际为 12 字节 `b"DEVICE/ROOT\x00"`，结尾的 NUL 不可省略。
2. **PIN → session_pin → keydev**：
   `pin16 = SHA256(PIN)[:16]`，`kver = HMAC-SHA256(kbase, pin16)`；`EF_PIN` 中的 verifier 通过常量时间比较校验 PIN（verifier 不匹配即 PIN 校验失败，返回退出码 2）。
   会话密钥 `session_pin = HKDF-SHA256(salt=serial_hash, ikm=kver, info=b"PIN/TOKEN", len=32)`。
   `EF_KEY_DEV` 先按格式用 `session_pin` 做 AES-GCM 加/解包，再用 `kbase` 做 AES-256-CBC（无 padding，iv=`serial_hash`）得到 32 字节设备密钥 `keydev`。PIN 已通过校验后，`EF_KEY_DEV` 的解包/解密/校验失败（密文损坏、设备密钥不匹配等）返回退出码 `4`，而不是 `2`。
3. **PKO 容器 → 凭据**：resident/OATH 容器的根密钥由 `keydev`（及公开根）派生；PKOC manifest 用 HMAC 校验，PKOR record 按 protection 类型做 HMAC 或 AES-256-GCM 校验/解密。resident 的 `CREDENTIAL` 对象再用由 `keydev` 派生的 ChaCha20-Poly1305 密钥解开 CBOR 元数据；原生凭据私钥按 `keydev` + `key_seed` 确定性派生，导入凭据直接读取容器中的原始私钥。
4. **OATH 与 FIDO PIN 解耦**：`oath_key = HKDF-SHA256(salt=serial_hash, ikm=kbase, info=b"OATH/KEYS", len=32)`。OATH/TOTP/HOTP 记录只需要 `serial_hash` 与 `kbase`，不需要 FIDO PIN；secure key 用 OATH 专用密钥解密后再解析类型/算法/位数/secret。

> 说明：虽然 OATH 派生不依赖 FIDO PIN，但正常提取命令仍要求先通过 PIN 验证以解出 keydev（校验备份与设备身份一致）；`--structure-only` 完全不需要 PIN。如只关心 OATH，且确认 PIN 未知/丢失，目前 CLI 不提供仅提取 OATH 的独立开关。

## 安全注意事项

- 备份 `.bin`/`.uf2` 与提取输出都包含敏感凭据：**不要提交到公开仓库**；`.gitignore` 已忽略 `*.bin`、`*.uf2`、`*.sha256`（备份校验文件），仍请在提交前用 `git status` 确认。
- 使用 `-o/--output` 时文件权限强制为 `0600`，并拒绝写入符号链接（通过 `lstat` 检查与 `O_NOFOLLOW` 打开，不跟随、不创建、不截断、不修改链接目标，返回非零退出码）；屏幕输出请避免被截屏/录屏/日志记录。提取完成后请将输出保存在可信离线介质，或在使用后安全删除。
- 工具只读备份文件，不会写回 Flash、不会恢复/修改设备、不会重置 PIN。本提取工具本身不做暴力破解；同仓库的 `picokey-pin-audit` 可在自有备份上离线审计数字 PIN 强度，详见 [PIN-AUDIT.md](PIN-AUDIT.md)。请注意 RP2040 的 PIN 校验仅用 SHA-256/HMAC/HKDF（非慢 KDF），7 位纯数字仅约 `23.25 bit` 熵，备份 `.bin`/`.uf2` 或导出 JSON 一旦泄露即可被离线无速率限制爆破，且旧备份不会因设备修改 PIN 自动失效；请加密保管备份并在怀疑泄露时重置设备、重新注册凭据并清理旧备份。
- 解析完全离线：不需要拆机、不需要连接设备，也不访问网络。
- phy marker 中的设备 UID 与 `--device-uid-hex` 不属于 PIN，但能用于关联设备；请勿在公开 issue/日志中附带完整 UID 或提取输出。错误信息不会打印 PIN、secret、私钥或密文。

## 限制

- **没有 PIN 只能看结构**：`--structure-only` 不会解密 keydev，也不会输出 secret/私钥；工具不能绕过 PIN、不能恢复 PIN，也不能对备份做任何写入。
- **仅支持已确认格式**：Pico FIDO 8.2 / RP2040 2 MiB 之外的固件或布局可能直接报错（退出码 `1` 或 `4`）；旧格式仅做尽力识别与兼容，不承诺完整导出。
- **phy marker 依赖**：旧备份/损坏镜像若缺少有效 phy marker，需要提供原设备的 8 字节 UID（`--device-uid-hex`）；UID 错误会导致 PIN/解密失败。
- **容器损坏不猜测**：容器 manifest/record 校验失败、密文篡改、未知对象类型都会报错（退出码 `4`），不会输出可疑凭据。
- **私钥语义**：原生凭据私钥由 `keydev` 与 `key_seed` 确定性派生，与设备备份状态绑定；导入凭据为容器内原始私钥（`private_key_encoding=raw`）。`private_key_pem` 只在对应 EC 曲线可构造时给出；不支持的曲线/密钥类型会报错或留空。
- **只读提取**：不会推进设备端 HOTP 计数器，也不会同步设备的 PIN 重试计数；提取结果仅代表备份拍摄时的状态。
