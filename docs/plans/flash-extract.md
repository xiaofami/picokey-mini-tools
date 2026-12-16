# 离线解析 Pico FIDO 8.2 Flash 备份凭据

## 目标

新增离线工具 `picokey-flash-extract`：

- 输入 RP2040 整片 Flash `.bin`（2 MiB，XIP base `0x10000000`），不修改输入文件。
- 解析 Pico Keys 自定义 Flash 文件系统、phy marker、TLV、PKO 对象容器、CTAP credential envelope。
- PIN 通过本地隐藏输入（`getpass`）或显式指定的环境变量读取，绝不写死、绝不打印到日志/错误信息。
- 验证 PIN 后解密 keydev、resident passkey 容器和凭据，输出：
  - resident passkeys：`rp_id`、`user_id/name/displayName`、`credential_id`、`resident_id`、算法/曲线、公钥（COSE）、可导出的私钥/派生标量、`credProtect`、`largeBlobKey`、`hmac-secret`、`thirdPartyPayment` 等；
  - OATH/TOTP/HOTP：账户名、类型、算法、位数、secret（Base32/hex）、HOTP counter、`touch_required`、`otpauth://` URI；
  - 人类可读输出、`--json` 输出、`--output FILE`（新建/截断为 `0600`）。
- 错误 PIN、无凭据、容器损坏时给出明确且不含 PIN 的错误。
- 加入可离线执行的单元测试与可选的本地真实备份结构测试（真实 `.bin` 不入库）。
- 更新 README、docs、`scripts/install.sh`、`.gitignore`，最终提交并推送 `origin main`。

## 非目标

- 不实现修改设备、写回 Flash、恢复备份、重置 PIN、暴力破解 PIN。
- 不修改真实备份文件、不提交任何真实备份/凭据/PIN/密钥。
- 不改变现有 `picokey`/`picokey-oath`/`picokey-phy`/备份恢复命令行为。
- 不支持 Pico FIDO 8.2 之外固件的完整解密；旧格式仅做明确报错或尽力识别结构，不承诺导出。
- 不在仓库内提交上游源码或大段复制上游实现；上游源码只作只读参考。
- 不升级 `fido2`，不引入除 `cryptography`（fido2 已间接依赖）之外的新运行时库。

## 现状与约束

### 项目现状

- 技术栈：Python >= 3.11，`hatchling` 构建，包位于 `src/picokey_tools/`，现有 console script 仅 `picokey`。
- 现有 `pyproject.toml` 依赖 `fido2==2.3.0`，尚未显式声明 `cryptography`；无测试目录/测试配置；无 `pytest` 依赖，建议使用标准库 `unittest`。
- 现有 CLI 风格（`src/picokey_tools/cli.py`）：`argparse`、中文提示、`die(msg, code=1)`、`getpass.getpass`、`json.dumps(..., ensure_ascii=False, indent=2)`。
- `scripts/install.sh` 用 `uv tool install --python 3.12 --force "$ROOT"` 安装 `picokey`；console script 会随 `pyproject.toml` 自动安装，无需手动复制到 `~/.local/bin`。
- `.gitignore` 已忽略 `*.bin`、`*.uf2`、`*.log`，但未忽略 `*.sha256`；备份的 `.sha256` 有被误提交风险。
- 本机已有真实 2 MiB 备份 `.bin`/`.uf2`（通过环境变量 `PICOKEY_FLASH_TEST_BIN` 指向，不要在仓库/计划/文档中写入真实路径）。

### 上游源码参考（只读）

已存在：

- `/tmp/opencode/sdk-src/src/crypto_utils.c` / `crypto_utils.h`
- `/tmp/opencode/sdk-src/src/fs/flash.c`、`file.c`、`file.h`、`flash.h`、`low_flash.c`
- `/tmp/opencode/sdk-src/src/fs/object_container.c`、`object_container_store.c`、`object_crypto_provider.c`、`object_policy.c`
- `/tmp/opencode/sdk-src/src/serial.c`、`serial.h`、`rescue.c`
- `/tmp/opencode/sdk-src/src/tlv.c`、`tlv.h`
- `/tmp/opencode/fido.c`、`credential_82.c`、`resident_container_82.c`、`cbor_client_pin.c`、`oath.c`、`cbor_cred_mgmt_82.c`

**注意：当前 `/tmp/opencode` 缺少部分头文件/源码**（`credential.h`、`fido.h`、`files.h`、`object_provider.c`、`object_authorization.c`、`oath_container.c` 等），且 `/tmp/opencode/pico-fido-v8.2` 当前并不存在。T2/T3/T4 开始前必须先只读补齐：

```bash
gh api repos/polhenarejos/pico-fido/tarball/v8.2 > /tmp/opencode/pico-fido-v8.2.tar.gz && \
mkdir -p /tmp/opencode/pico-fido-v8.2 && \
tar -xzf /tmp/opencode/pico-fido-v8.2.tar.gz -C /tmp/opencode/pico-fido-v8.2 --strip-components=1
```

补齐后必须确认 `credential.h`、`fido.h`、`files.h`、`object_provider.c`、`oath_container.c` 等文件在 `/tmp/opencode/pico-fido-v8.2` 下存在（例如用 `find /tmp/opencode/pico-fido-v8.2 -name credential.h -o -name fido.h -o -name files.h -o -name object_provider.c -o -name oath_container.c`）；若不存在或获取失败，立即报告阻塞，不得猜测常量/派生顺序。这些文件只用于读取常量/派生顺序，不要复制进仓库。

### 已确认的 Flash 文件系统结构

来自 `flash.c`、`file.c`、`low_flash.c`：

- XIP base `0x10000000`，2 MiB 时 `end_flash=0x10200000`。
- `FLASH_DATA_HEADER_SIZE = sizeof(uintptr_t)+sizeof(uint32_t) = 8`（32 位目标）。
- `end_rom_pool = end_flash - 8 - 4 = 0x101ffff4`；
- `start_rom_pool = end_rom_pool - 4*0x1000 = 0x101fbff4`；
- `end_data_pool = start_rom_pool - 8 = 0x101fbfec`；
- `start_data_pool = base + len/2 = 0x10100000`（RP2040）。
- 区域哨兵指针：读取 `end_data_pool` / `end_rom_pool` 处的 `uintptr_t`（LE u32），沿 `next` 遍历；不要写死记录地址。
- 每条记录头（除扩展长度）：
  - `next_ptr` LE u32 @+0
  - `prev_ptr` LE u32 @+4
  - `fid` LE u16 @+8
  - `len` LE u16 @+10；若 `len == 0xffff`，紧接 LE u32 扩展长度 `@+12`，payload 从 `@+16` 开始；否则 payload 从 `@+12` 开始。
- 校验：`fid` 非 0/0xffff；地址处于对应池范围；`next` 单调向低地址或 0；`prev` 指向更高地址或哨兵；长度不越界；链中防环。
- 重复 FID：固件写入时旧记录会被清除，但备份可能残留；按链表从哨兵开始 traverse，同一 FID 优先保留先遇到（最新）的记录；同时保留全部记录用于诊断。
- 兜底扫描：若哨兵链为空/损坏，可在 data/rom 池范围内扫描满足头校验且 `next/prev` 一致的记录；兜底结果只用于提示和尽可能恢复，不得覆盖有效链表。

### phy marker 与设备序列号（离线关键）

来自 `low_flash.c` `phymarker_write()`：

- 位置：`0x10100000`（即文件 offset `0x100000`）。
- packed little-endian 结构：`magic:u64 == 0x5049434F4B455953`（字节 `b"PICOKEYS"`）、`version:u16`、`flags:u16`、`uid:u8[8]`、`crc32:u32`。
- `uid` 就是 `pico_serial.id`；`pico_serial_hash = SHA256(uid)`。
- `crc32` 用 `crypto_utils.c` 的 `crc32c()`，其多项式 `0xedb88320`、初值/异或取反是标准 CRC-32（等价 Python `zlib.crc32(prefix20) & 0xffffffff`）；解析时校验并在失败时警告/报错。
- 支持在文件内搜索 `b"PICOKEYS"` 兜底定位（唯一命中时使用）；允许 CLI 用 `--device-uid-hex` 覆盖缺失/损坏的 marker。
- RP2040 的 `otp_key_1` 为 `NULL`（`otp/otp_rp2040.c`），因此 `derive_kbase` 始终走 NO-OTP 分支。

### PIN、keydev、KDF（来自 `crypto_utils.c`、`cbor_client_pin.c`、`fido.c`）

所有 HKDF 均为 HKDF-SHA256；`HMAC` 为 HMAC-SHA256；`mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len, info, info_len, okm, okm_len)`。

- `pico_serial_hash = SHA256(pico_serial.id)`（8 字节 uid）。
- `derive_kbase(serial_hash) = HKDF(salt=b"NO-OTP", ikm=serial_hash, info=b"DEVICE/ROOT", len=32)`。
- PIN 输入转字节（UTF-8）；`pin16 = SHA256(pin_bytes)[:16]`。
- `derive_kver(pin16, kbase) = HMAC-SHA256(key=kbase, msg=pin16)`。
- `pin_derive_verifier = HKDF(salt=serial_hash, ikm=kver, info=b"PIN/VERIFY", len=32)`。
- `pin_derive_session = HKDF(salt=serial_hash, ikm=kver, info=b"PIN/TOKEN", len=32)`。
- EF_PIN payload：
  - 新格式 35 字节：`[0] = retries | flags`、`[1] = pin_codepoint_len`、`[2] = 0x01`、`[3:35] = pin_derive_verifier`。
  - 旧格式 34 字节：`[0]=retries|flags`、`[1]=pin_len`、`[2:34] = double_hash_pin(pin16)`（T2 可实现或至少明确拒绝/提示旧格式）。
- PIN 校验只做常量时间比较（`hmac.compare_digest`），错误时抛 `InvalidPinError`，异常文本不得包含 PIN；不改写备份。
- `pin_derive_kenc(pin_token) = HKDF(salt=serial_hash, ikm=pin_token, info=b"PIN/ENC", len=32)`（V1）。
- `pin_derive_kenc2(key) = HKDF(salt=serial_hash, ikm=kbase || key, info=b"PIN/ENC2", len=32)`（V2）。
- `encrypt/decrypt_with_aad`：AES-256-GCM，`nonce = input[:12]`，`ct = input[12:-16]`，`tag = input[-16:]`，AAD = `pico_serial_hash`，密文布局 `[nonce(12)|ciphertext|tag(16)]`。
- EF_KEY_DEV（备份中长度 61、首字节 `0x03`）：
  1. `fmt = payload[0]`，`body = payload[1:]`（60 字节）。
  2. `fmt == 0x03`：`version=2`；`fmt == 0x02`：`version=1`；`fmt == 0x01`：无 PIN 包装，`body` 为 32 字节 AES-CBC 密文。
  3. 对 `0x02/0x03`：`tmp = AES-GCM-decrypt(key=session_pin, body, version)` 得到 32 字节（仍为 CBC 密文）。
  4. 对 `0x01/0x02/0x03` 的 32 字节结果做 AES-256-CBC 解密：`key = kbase`, `iv = serial_hash`，无 padding（恰好 32 字节），得到最终 keydev 明文 32 字节。
  5. 格式 32 字节且 OTP 不存在时直接使用；格式 33 字节为 `0x01+32`。
  6. 解密/校验失败统一报“设备密钥解密失败/ PIN 错误或数据损坏”，不暴露中间值。
- 注意 `check_keydev_encrypted` 升级路径（0x01→0x03）包装的是已 CBC 加密的 32 字节 body，和上面顺序一致；不要多做/少做一次 CBC。

### resident passkey 容器（来自 `resident_container_82.c`、`credential_82.c`、SDK object_container）

- 容器文件标识：EF_CRED+slot 文件为 8 字节 marker：`b"PKF1" + version(1) + slot(1) + 0x00 + 0x00`。
- 清单文件：FID 前缀 `0xd1|slot`（slot 0）/`0xd2|slot`（slot 1），payload 以 `PKOC` 开头。
- 记录文件：由 manifest descriptor 的 `record_id` 直接给出 FID（`resident_layout_record_fid` 返回 `*fid = record_id`），payload 以 `PKOR` 开头。不要只按固定地址或固定 FID 表扫描，应以 record 链表 + manifest 交叉定位。
- 清单结构（PKOC，全部大端）：
  - 32 字节 header：`magic[4]="PKOC"`, `version[4]=1`, `header_size[5]=32`, `flags u16@6`, `namespace_id u16@8`, `container_kind u16@10`, `container_id u32@12`, `generation u32@16`, `previous_generation u32@20`, `object_count u16@24`, `descriptor_size u8@26=36`, `reserved@27=0`, `extension_size u16@28`, `total_size u16@30`。
  - 紧接 `object_count` 个 36 字节 descriptor：
    `object_type u16`, `object_tag u16`, `generation u32`, `logical_size u32`, `record_id u64`, `stored_size u32`, `policy_id u16`, `key_domain u8`, `protection u8`, `flags u16`, `extension_offset u16`, `extension_size u16`, `transaction_group u16`。
  - 末尾 16 字节 manifest HMAC tag；总长必须等于 `total_size`。
- 记录结构（PKOR，全部大端）：
  - 40 字节 header：`magic="PKOR"`, `version[4]=1`, `protection[5]`, `header_size u16@6=40`, `record_id u64@8`, `stored_size u32@16`, `logical_size u32@20`, `generation u32@24`, `nonce[12]@28 = record_id u64 BE || generation u32 BE`。
  - 紧接 `stored_size` 字节 stored payload；末尾 16 字节 tag。
- 容器加解密（SDK `object_crypto_provider.c`）：
  - manifest key：`HKDF-SHA256(salt=empty, ikm=public_root, info=u16be(namespace_id) || b"PKOC/manifest/v1", len=32)`；manifest tag = `HMAC-SHA256(key, manifest[:-16])[:16]`。
  - record domain key：`HKDF-SHA256(salt=empty, ikm=root_for_protection, info=u16be(namespace_id) || key_domain(1) || b"PKOC/domain/v1", len=32)`。
  - record key：`HKDF-SHA256(salt=empty, ikm=domain_key, info=b"PKOC/object/v1" || aad_55, len=32)`。
  - AAD 55 字节：`b"PKOR"` + `0x01` + `u16be(namespace_id)` + `u16be(container_kind)` + `u32be(container_id)` + `u16be(object_type)` + `u16be(object_tag)` + `u32be(generation)` + `u32be(logical_size)` + `u16be(policy_id)` + `policy_hash[16]` + `key_domain(1)` + `protection(1)` + `u16be(flags)` + `u64be(record_id)`。
  - `protection == 1`（AUTHENTICATED_PUBLIC）：`plaintext = stored`，tag = `HMAC-SHA256(key, aad || nonce || stored)[:16]`。
  - `protection in (2, 3)`：AES-256-GCM，key=record key，nonce=12 字节 header nonce，AAD=55 字节，tag=16 字节，密文=stored。
  - `policy_id == 0x0200`（resident internal policy）的 policy hash：`SHA256(bytes([1,1,0x1f,0xff,0,0,4,0x60,0,0,0,0,0,1,0,0]))[:16]`（从 `resident_container_82.c` 的 `resident_internal_policy` 原文计算；实现前再与源码核对）。
  - 根密钥来源（`load_root` / `load_public_root`、primary/legacy 变体）在缺失的 `object_provider.c` 中：T3 必须先读取该文件并按其派生实现；不得无依据硬编码。`resolve_fido_roots` 应显式返回 `(public_root, secret_root, legacy_...)`，主 provider 失败时按源码顺序回退 legacy，并以 manifest HMAC / record tag 校验确认。
- resident 对象类型（从 `resident_container.h`/源码确认枚举数值，按 `resident_container_82.c` 创建顺序应为：`RP_ID_HASH`, `CLIENT_ID`, `CREDENTIAL`, `PUBLIC_KEY`, `METADATA`, `PRIVATE_KEY`, `STATE`）：
  - `RP_ID_HASH`: 32 字节；
  - `CLIENT_ID`: 原生凭据为 `credential_resident_record`（`cred_idr` + `CRED_RESIDENT_SILENT_VERSION` + silent tag，至少包含 `CRED_RESIDENT_LEN` 字节）；导入凭据为用户提供的 resident id；
  - `CREDENTIAL`: 原生为 CTAP credential envelope（经 keydev + ChaCha20-Poly1305 封装）；导入为 credential id；
  - `PUBLIC_KEY`: COSE key CBOR；`PRIVATE_KEY`（仅导入）: 原始私钥字节；
  - `METADATA`/`STATE`: 6 字节 `status, properties, expiration u32 BE`；导入凭据的 `METADATA` 还包含完整 CBOR 元数据（字段 1..13，见 `credential_parse_metadata`）。
- CTAP credential envelope（`credential_82.c`）：
  - 前缀常量 `CRED_PROTO*`、`CRED_PROTO_LEN`、`CRED_IV_LEN=12`、`CRED_TAG_LEN=16`、`CRED_SILENT_TAG_LEN`、`CRED_ENVELOPE_OVERHEAD`、`CRED_RESIDENT_LEN` 等必须从上游 `credential.h` 读取核对。
  - keydev 派生 ChaCha key：`k = HMAC-SHA256(keydev, b"SLIP-0022")` → `k = HMAC-SHA256(k, proto_prefix)` → `k = HMAC-SHA256(k, b"Encryption key")`（`proto_prefix` 是 envelope 的前 `CRED_PROTO_LEN` 字节）。
  - 根据 magic 判断协议版本（2.1/2.2/2.5 等）；对 2.2/2.5 tag 在末尾 silent tag 之前；AAD = `rp_id_hash`（32 字节）；nonce = envelope 中 IV；用 ChaCha20-Poly1305 解密得到 CBOR map。
  - CBOR map 字段：`1 rpId`、`2 rpIdHash`、`3 userId`、`4 userName`、`5 userDisplayName`、`6 board_creation`、`7 extensions{credBlob, credProtect, hmac-secret, largeBlobKey, thirdPartyPayment}`、`8 use_sign_count`、`9 alg`、`10 curve`、`0x0b opts{rk}`、`0x0c rtc_creation`、`0x0d residentId`（metadata 导入路径）；缺省 `alg=-7`（ES256）、`curve=1`（P-256）。
  - 原生凭据私钥派生：`key_seed` = `resident_id`（若稳定密钥版本 2.6）否则 credential envelope；`fido_load_key` 逻辑：
    - 取 `key_seed[:KEY_PATH_LEN]`，第一 word 覆盖为 `0x80000000 | 10022`（本机小端）；
    - 其余 word 逐个 `| 0x80000000`（按 32 位 LE 读写）；
    - `state = keydev || 35*0x00`；对每个 word 做 `state = HKDF-SHA512(salt=word_bytes, ikm=state[:32], info=state[32:64], len=67)`（`KEY_PATH_ENTRIES`/`KEY_PATH_LEN` 从 `fido.h` 核对）；
    - `scalar = state[:ceil(bits/8)]`（非 8 倍数位宽曲线按源码右移处理），按大端解释为 EC 私钥；用 `cryptography` 计算公钥并输出 PKCS8 PEM。
  - `largeBlobKey`：`HMAC-SHA256` 链 `keydev → "SLIP-0022" → cred_proto_prefix → "largeBlobKey" → full cred envelope`；`hmac-secret` key 类似（SHA512、`"hmac-secret"`、full cred envelope），由 T2 提供函数按需派生。
  - 导入凭据（容器 metadata properties 含 IMPORTED）：直接读取 `METADATA` CBOR 与 `PRIVATE_KEY` 原始私钥，输出 `imported=true`。

### OATH（来自 `oath.c`）

- OATH 密钥与 FIDO PIN 无关：`oath_key = HKDF-SHA256(salt=serial_hash, ikm=kbase, info=b"OATH/KEYS", len=32)`。
- 旧式凭据文件：TLV 包含 `TAG_NAME=0x71`、`TAG_KEY=0x73`、`TAG_PROPERTY=0x78`（`0x02`=touch）、`TAG_IMF=0x7a`（HOTP 计数器 8 字节）；`TAG_KEY` 若以 `b"OATH\x01"` 开头，后面是 `[nonce 12|ct|tag 16]`，使用 V2 的 `decrypt_with_aad(oath_key, blob[5:], version=2)` 解密（AAD=`serial_hash`）；不是 secure magic 则视为明文 key。
- key 明文格式：`key[0]` 高 4 位 `0x10=HOTP`/`0x20=TOTP`，低 4 位 `1=SHA1`/`2=SHA256`/`3=SHA512`；`key[1]=digits`；`key[2:]` 为 raw secret。
- v8.2 OATH 新容器：`oath_container.c` 同样基于 PKO 对象容器，T4 必须先读取 `oath_container.c`/`oath_container.h` 确认 manifest FID/policy/root，复用 T3 的通用 manifest/record 解析，不要把 legacy TLV 假设套在容器文件上。
- 输出 secret 同时给 Base32 与 hex；HOTP 输出 `counter`；构造 `otpauth://totp/...` / `otpauth://hotp/...` URI（对 label/issuer 做 URL 编码，含 `secret`、`issuer`（如名称含 `Issuer:Account` 可解析）、`algorithm`、`digits`、TOTP `period=30` / HOTP `counter`）。

### 输出/CLI 约定

新增 console script：`picokey-flash-extract = "picokey_tools.flash_extract:main"`，并在 `pyproject.toml` 的 `dependencies` 中增加 `cryptography>=41`（保留 `fido2==2.3.0`）。

```
picokey-flash-extract BACKUP.bin [--json] [-o/--output FILE] [--pin-env VAR] [--structure-only] [--device-uid-hex HEX]
```

- 默认交互式 `getpass.getpass("FIDO PIN: ")`；仅当 `--pin-env VAR` 明确给出时从环境变量读取，并在 stderr 打印安全提示（不打印值）；禁止自动读取默认 PIN 环境变量。
- `--structure-only`：不提示 PIN，仅解析 Flash 结构、phy marker、PIN 重试次数、keydev 格式、容器 marker/manifest 概要、OATH 记录概要，不输出 secret/私钥。
- `--output FILE`：输出写到文件，权限强制 `0600`（若文件已存在先 chmod 再写或原子替换并保持 0600）；stdout 不重复输出内容。
- 退出码：`0` 成功；`1` 参数/IO/顶层格式错误；`2` PIN 错误或 PIN 校验失败；`3` 未发现任何可导出凭据；`4` 容器/密文损坏或解密校验失败；`130` Ctrl-C 取消。
- 错误信息不得包含 PIN、keydev、私钥、secret、密文原文；容器错误只含 slot/fid/object_type 等结构信息。
- 人类可读输出开头提示“本输出包含私钥/TOTP secret，请仅保存在可信离线介质”；JSON schema 顶层字段：
  `schema="picokey-flash-extract/1"`, `device{serial_uid,serial_hash,pin_retries,keydev_format}`, `resident_credentials[]`, `oath_accounts[]`, `warnings[]`。
  resident 项至少含：`slot`、`rp_id`、`rp_id_hash`、`user_id_hex`、`user_name`、`user_display_name`、`credential_id_hex`、`credential_id_b64url`、`resident_id_hex`、`alg`、`alg_name`、`curve`、`curve_name`、`public_key_cose_hex`、`private_key_hex`、`private_key_pem`（可派生时）、`private_key_encoding`、`cred_protect`、`cred_blob_hex`、`hmac_secret`、`large_blob_key_hex`、`third_party_payment`、`use_sign_count`、`imported`、`status`。
  OATH 项至少含：`name`、`type`、`algorithm`、`digits`、`secret_base32`、`secret_hex`、`digits`、`period`、`counter`、`touch_required`、`uri`。
- 测试用合成 fixture 的 PIN 可用 `"123456"`（合成值），真实 PIN 永不入库；所有测试专用环境变量使用 `PICOKEY_FLASH_TEST_*`。

### 测试运行约定

仓库无 pytest 依赖，统一用 `unittest` + uv 临时环境（不生成/修改项目 lock 文件）：

```bash
PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
uv run --no-project --python 3.12 --with 'cryptography>=41' \
  python -m unittest discover -s tests -p 'test_xxx.py' -v
```

`tests/__init__.py` 由 T1 创建；`tests/` 下模块可 `from synth import ...`（`unittest discover -s tests` 会把 `tests/` 加入 `sys.path`）。

## 方案与取舍

采用独立子模块而非继续堆进 `cli.py`：

- `flashfs.py`：纯结构解析（无密码学），便于用真实备份做非敏感结构测试。
- `flash_crypto.py`：所有 KDF/加解密/派生纯函数；根密钥、PIN、keydev 通过参数传入，避免全局状态，便于单元测试与内存清理。
- `containers.py`：PKOC/PKOR 容器、resident 凭据组装、私钥/公钥/派生材料；与 OATH 解耦。
- `oath_extract.py`：OATH legacy + v8.2 容器。
- `flash_extract.py`：CLI、PIN 采集、输出格式与错误码。

关键取舍：

1. **不依赖真实 PIN 做自动化测试**：所有密码学路径用合成 keydev/容器/envelope fixture + 固定向量测试；真实 `.bin` 仅做 `PICOKEY_FLASH_TEST_BIN` 可选结构断言，不打印 payload/secret。
2. **不使用第三方 CBOR 库**：只解析 CTAP 元数据的简单 CBOR map（整数/文本/字节/布尔/数组/浮点不需要），写一个严格的小型 decoder 到 `containers.py`，避免新增依赖。若遇到不支持类型明确报 `ContainerFormatError`。
3. **根密钥不猜测**：SDK 层容器算法已确认，应用层 `load_root` 在缺失的 `object_provider.c` 中，必须读源码实现；若无法拿到源码，不得把真实备份解密标记为可用，只能保留结构解析并报明确错误。
4. **私钥导出**：原生凭据按固件确定性派生算法导出标量/PKCS8；导入凭据直接导出容器中的原始私钥字节。两者在 JSON 用 `private_key_encoding` 区分（`scalar`/`raw`/`pem` 等），避免用户误用。
5. **不提交真实备份/上游源码**：`.gitignore` 增加 `*.sha256`；README/docs 用占位路径，不写本机绝对路径。

## 任务卡

### T1 Flash 文件系统、phy marker、TLV 与合成镜像构建器

- 依赖：无
- 文件：`src/picokey_tools/flashfs.py`、`tests/__init__.py`、`tests/synth.py`、`tests/test_flashfs.py`
- 内容：
  - 实现 `FlashFormatError`；`FlashRecord(addr, next_ptr, prev_ptr, fid, payload)`；`PhyMarker(uid, serial_hash, version, flags, crc_ok, addr)`。
  - `parse_phymarker(data: bytes, base=0x10000000)`：读 offset `0x100000` 的 `PICOKEYS` 结构，校验标准 CRC-32；失败时在文件内搜索唯一 `b"PICOKEYS"` 兜底；返回 `uid`、`serial_hash=SHA256(uid)`。
  - `FlashImage(data, base=0x10000000)`：按 `flash.c` 公式计算 `end_flash/end_rom_pool/start_rom_pool/end_data_pool/start_data_pool`；从两个哨兵遍历链表（含扩展长度 `0xffff`、边界/prev/next/cycle 校验）；实现 `get_file(fid)->bytes|None`、`get_record(fid)`、`all_records`、`structure()`（不含 payload 内容）；实现兜底 orphan 扫描但不得覆盖有效链；重复 FID 优先链中先遇到记录。
  - `parse_tlv(data)->list[(tag, value)]` 严格按 `tlv.c`（1/2 字节 tag、`<0x80`/`0x81`/`0x82` 长度、截断报错、末尾单字节零长 tag 兼容）。
  - `tests/synth.py` 导出稳定 API：`TEST_UID`、`TEST_SERIAL_HASH`、`build_phymarker(uid=TEST_UID)`、`make_flash_image(records, persistent_records=None, uid=TEST_UID, size=2*1024*1024)`；记录头按上述格式生成，链从哨兵指向头记录，支持 legacy/extended 长度，正确写哨兵指针和 0xff 填充。T2–T5 依赖该 API，不要随任务随意改名。
  - 测试：合成镜像正常解析、乱序/扩展长度、损坏链报错/兜底、重复 FID、TLV 各长度形式、phymarker CRC 错误；`@unittest.skipUnless(os.environ.get("PICOKEY_FLASH_TEST_BIN"), ...)` 的真实备份结构测试：文件为 2 MiB、phymarker 有效、能通过链表找到 `EF_PIN`(35 字节)、`EF_KEY_DEV`(61 字节且 payload[0]==0x03)、至少一个以 `PKOC` 开头的清单和 `PKOR` 记录，**只断言结构/长度/长度前缀/FID，不打印任何 payload 内容**。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_flashfs.py' -v
  ```
  预期 `OK`（默认 synthetic 测试通过，真实备份测试 skip 或通过）。
  可选本地结构验证（不提交、不打印 payload）：
  ```bash
  PICOKEY_FLASH_TEST_BIN="$HOME"/picokey-flash-*.bin \
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_flashfs.py' -v
  ```
  预期 `OK` 且所有测试运行（无 skip 失败）。
- 边界：不要实现密码学；不要读取真实备份的 payload 做断言/日志；不要修改 `pyproject.toml`/`cli.py`；`FlashImage` 不得修改输入 bytes。

### T2 密码学原语：PIN/keydev、KDF、OATH 解密、凭据派生

- 依赖：T1
- 文件：`src/picokey_tools/flash_crypto.py`、`tests/test_flash_crypto.py`
- 内容：
  - 先按“上游源码参考”用 `gh api` 补齐只读 pico-fido v8.2 源码，并确认 `credential.h`、`fido.h`、`files.h`、`object_provider.c`、`oath_container.c` 存在；若缺失立即报告阻塞，不得猜测。核对 `credential.h`/`fido.h` 中 `CRED_PROTO*`、`CRED_PROTO_LEN`、`CRED_IV_LEN`、`CRED_TAG_LEN`、`CRED_SILENT_TAG_LEN`、`CRED_ENVELOPE_OVERHEAD`、`CRED_CIPHERTEXT_OFFSET`、`CRED_RESIDENT_LEN`、`CRED_RESIDENT_SILENT_VERSION`、`KEY_PATH_ENTRIES`、`KEY_PATH_LEN`、`FIDO2_CURVE_*`/算法常量；把确认的来源/常量写入模块 docstring，不猜测。
  - 实现并导出：
    - `derive_kbase(serial_hash)`；
    - `pin_digest16(pin: str|bytes)`；
    - `PinInfo`、`verify_pin(ef_pin_payload, pin, serial_hash)`（支持 35 字节新格式，34 字节旧格式可报 `UnsupportedPinFormat` 或实现 `double_hash_pin`；常量时间比较；错误抛 `InvalidPinError` 且 no PIN in message）；
    - `derive_pin16_session(pin16, serial_hash)` / `derive_session_pin(pin, serial_hash)`；
    - `derive_keydev(ef_keydev_payload, session_pin, serial_hash)`（0x01/0x02/0x03、GCM V1/V2 + AES-CBC(kbase, serial_hash)，输出 32 字节）；
    - `decrypt_with_aad`/`encrypt_with_aad` 等内部/公开辅助（AES-GCM，AAD=serial_hash）；
    - `derive_oath_key(serial_hash)`、`decrypt_oath_key(blob, serial_hash)`（`b"OATH\x01"+GCM` 或明文）；
    - `credential_chacha_key(keydev, proto_prefix)`、`decrypt_credential_envelope(blob, keydev, rp_id_hash)`（ChaCha20-Poly1305，按 magic 处理 2.1/2.2/2.5/silent tag 规则，返回明文 CBOR bytes 及解析所需的元信息如 `credential_id`/proto/是否 resident）；
    - `derive_resident_id(cred_envelope, pico_serial_id)`、`derive_large_blob_key(key_seed, keydev)`、`derive_hmac_secret_key(key_seed, keydev)`、`derive_private_key(keydev, key_seed, curve, key_seed_is_stable)`（按 `fido_load_key`/`derive_key` 公式，返回标量 bytes、PKCS8 PEM（可派生曲线）、公钥坐标/未压缩点；不支持的曲线明确报错）。
  - 测试（用合成固定向量，不依赖真实备份或 PIN）：
    - 固定 `TEST_UID`、合成 PIN `"123456"`：已知 `kbase`/verifier/session pin/expected hex 常量（或独立公式 fixture）与 `verify_pin` 真/假；
    - 合成 0x03 keydev（用固定 session/keydev 由独立 helper 加密）能解出固定 keydev；错误 PIN 抛 `InvalidPinError` 且异常/捕获字符串中不含 PIN；篡改 tag 抛错；覆盖 0x01/0x02；
    - 合成 OATH secure key 解密出预期 key 字节；明文 key 原样返回；篡改报错；
    - 合成 credential envelope 解密出预期 CBOR；固定 keydev/key_seed 的私钥派生结果固定向量（至少 ES256/P-256；如源码支持 Ed25519/P-384 再加）；largeBlobKey/hmac key 固定向量；
    - 固定 HKDF/GCM/ChaCha 组合至少一组硬编码 known-answer hex，防止实现与测试同源循环。
  - 清理：公开函数不要打印任何中间值；尽量对临时 bytearray 清零。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_flash_crypto.py' -v
  ```
  预期 `OK`。
- 边界：不要实现容器解析/CLI；不要改 T1 文件；不要把真实备份/真实 PIN 写入测试或常量；`cryptography` 只用公开 API。

### T3 PKO 容器与 resident passkey 解密

- 依赖：T2
- 文件：`src/picokey_tools/containers.py`、`tests/container_kit.py`、`tests/test_containers.py`
- 内容：
  - 先确认 `/tmp/opencode/pico-fido-v8.2` 中 `credential.h`、`fido.h`、`files.h`、`object_provider.c`、`oath_container.c` 均存在（按“上游源码参考”用 `gh api` 补齐；缺失则报告阻塞、不得猜测），再读取 `object_provider.c`（及 `resident_container_82.c` 头文件）确认：
    - `fido_object_manifest_authenticator()`、`fido_object_record_protector()` 及 legacy 变体的 `load_root`/`load_public_root` 如何从 `kbase`/`keydev`/设备状态等派生根密钥；把 `resolve_fido_roots(serial_hash, keydev=None)` 实现为显式函数（可返回多组候选，先 primary 后 legacy；`keydev` 为 None 时仍能计算 public roots 当源码允许）。
    - `FIDO_OBJECT_NAMESPACE`、`FIDO_RESIDENT_CONTAINER_KIND`、`FIDO_RESIDENT_POLICY_ID`、对象类型枚举数值/`IMPORTED`/`BUTTON_*`/状态常量；与现有 `/tmp/opencode/resident_container_82.c` 对照。
  - 实现容器通用层（大端解析，严格边界/长度检查）：
    - `Manifest`、`ObjectDescriptor`、`RecordInfo` dataclass；
    - `parse_manifest(raw, root=None, verify=False)`：校验 magic/version/header_size/descriptor_size/total_size/descriptor 排序与扩展边界；`verify=True` 时校验 HMAC（root=public root）；
    - `build_record_aad(manifest, descriptor, policy_hash)`（55 字节）、`resident_policy_hash()`（从 `resident_internal_policy` 计算 SHA256 前 16 字节，并核对源码）、`parse_record(raw, manifest, descriptor)` 校验 header 与 descriptor 一致；
    - `unseal_record(raw, manifest, descriptor, roots, policy_hash)`：`protection==1` 做 HMAC 校验并返回 stored；`protection 2/3` 做 AES-256-GCM 解密校验；错误抛 `ContainerIntegrityError`（含 slot/fid/object_type，不含密文）；
    - `unseal_manifest(raw, public_root)` 包装解析+校验；
    - `list_resident_containers(flash)`：找到 marker 文件（`PKF1`、8 字节、slot 校验）与 PKOC 清单/PKOR 记录概要（**structure-only 不要求 PIN，不输出 secret**）；
    - `extract_resident_credentials(flash, serial_hash, keydev)`：对每个 slot 选有效 manifest（两个 manifest slot 取有效 generation 较新者，primary 失败回退 legacy 与源码一致），解出对象：
      - `STATE`/`METADATA` 6 字节状态（filter 状态或标记 expired/revoked；至少输出 status/properties）、`RP_ID_HASH`、`CLIENT_ID`/resident id、`CREDENTIAL`；
      - 原生凭据：调用 T2 `decrypt_credential_envelope` + 小型 CBOR decoder（支持 uint/negint/text/bytes/bool/数组/map/indefinite map）解析字段 1..13；默认 alg/curve；缓存的 `PUBLIC_KEY` COSE CBOR 原样输出并尽量解码出 kty/alg/crv/x/y；用 T2 派生私钥、largeBlobKey/hmac key（仅当对应扩展开启时输出，或输出明确字段）；
      - 导入凭据（properties IMPORTED）：解 `METADATA` CBOR + `PRIVATE_KEY` 原始字节，`credential` 作为 credential id；
      - 输出数据类 `ResidentCredential`（字段与 CLI JSON schema 对应，含 `slot`、`rp_id`、`rp_id_hash`、`user_*`、`credential_id_hex`、`credential_id_b64url`、`resident_id_hex`、`alg/curve`、`public_key_cose_hex`、`private_key_hex/pem/encoding`、扩展字段、`status`、`imported`）。
  - `tests/container_kit.py`：提供可复用构造器：`build_pkoc_manifest(...)`、`build_pkor_record(...)`、`build_resident_container(...)`（用任意测试 root，不需要真实固件根），供 T4/T5 测试使用；T4/T5 只调用不修改它。
  - 测试：测试容器解析（manifest HMAC 正确/错误、记录保护 1/2 正确/错误、AAD 字段绑定、generation 选槽、legacy 回退）、原生凭据（合成 credential envelope/CBOR，验证字段解析、公开密钥/私钥派生、largeBlobKey、错误 PIN/tag 报错）、导入凭据、structure-only 不泄露 secret；`@unittest.skipUnless(PICOKEY_FLASH_TEST_BIN)` 真实备份结构测试：存在 PKF1 marker 与 PKOC/PKOR 记录、descriptor 类型包含 1..7（只输出结构计数，不解密、不打印 payload）；若无法确认真实 root 也不影响该结构测试。
  - 内存敏感值清零；错误不打印 secrets。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_containers.py' -v
  ```
  预期 `OK`。
  可选结构集成：
  ```bash
  PICOKEY_FLASH_TEST_BIN="$HOME"/picokey-flash-*.bin \
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_containers.py' -v
  ```
  预期 `OK`。
- 边界：不要修改 `flash_crypto.py`/`flashfs.py`（可导入使用）；不要硬编码真实备份中的 FID/地址；不要把根密钥猜测写死在代码而不核对 `object_provider.c`；不要实现 CLI/OATH。

### T4 OATH / TOTP / HOTP 提取

- 依赖：T3（复用 `containers.py` 通用 manifest/record 解析），同时依赖 T2 的 `flash_crypto` OATH 函数
- 文件：`src/picokey_tools/oath_extract.py`、`tests/test_oath_extract.py`
- 内容：
  - 先确认 `/tmp/opencode/pico-fido-v8.2` 中 `credential.h`、`fido.h`、`files.h`、`object_provider.c`、`oath_container.c` 均存在（按“上游源码参考”用 `gh api` 补齐；缺失则报告阻塞、不得猜测），再读取 `oath.c` 与 `oath_container.c`/`oath_container.h`/`files.h`，核对 `EF_OATH_CRED`、`EF_OATH_CODE`、`EF_OTP_PIN`、OATH 容器 manifest FID/policy/namespace/root、对象类型常量（metadata/credential）。
  - 旧式 TLV 记录：扫描 FID 范围 `[EF_OATH_CRED, EF_OATH_CRED+255]` 的动态记录（非 PKF 容器 marker）：解析 `TAG_NAME(0x71)`、`TAG_KEY(0x73)`、`TAG_PROPERTY(0x78)`、`TAG_IMF(0x7a)`；用 T2 `decrypt_oath_key` 解密 key；解码 `key[0]` 类型/算法、`key[1]` 位数、`key[2:]` secret；构造 `OathAccount` dataclass（含 `name`、`type`、`algorithm`、`digits`、`secret`、`period`、`counter`、`touch_required`、`uri`）。
  - v8.2 新式 OATH 容器：按 `oath_container.c` 的 FID 布局扫描 marker/manifest/record；复用 T3 的 `parse_manifest`/`unseal_record`/根解析（若与 resident root 不同则按源码实现并传入）；读取元数据对象与凭据对象，解密 `TAG_KEY` 后输出同样 `OathAccount`。
  - 正确生成 `otpauth://` URI：label/issuer 做 `urllib.parse.quote`，issuer 从 `名称` 中的 `Issuer:Account` 拆分（可选，若没有 issuer 则省略），参数 `secret`（Base32 无 padding 或标准 Base32 大写，与现有 `picokey-oath` 接受格式一致）、`algorithm=SHA1|SHA256|SHA512`、`digits`、TOTP `period=30`、HOTP `counter=<n>`；Base32 生成用 `base64.b32encode(secret).decode().rstrip("=")`。
  - `extract_oath(flash, serial_hash)` 返回 `list[OathAccount]`；找不到 OATH 记录返回 `[]`；无法识别/损坏的 TLV 报 `OathRecordError`（带 FID，不含 secret）。
  - 测试：合成旧式 TLV（secure key/明文 key、TOTP/HOTP 各算法/位数/touch/counter/Issuer:Account 名称）断言字段与 URI；合成 OATH 容器（若源码确认格式则构造）断言解析；损坏/截断报错；空 OATH 返回 `[]`；可选 `PICOKEY_FLASH_TEST_BIN` 真实备份测试断言 OATH 为空或仅报告计数（不打印 secret）。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_oath_extract.py' -v
  ```
  预期 `OK`。
- 边界：不要修改 `containers.py`/`flash_crypto.py`/`flashfs.py`；不要把 FIDO PIN 用于 OATH 解密（OATH 只用 kbase）；不要输出明文 secret 到日志；未确认的 OATH 容器布局不得猜测，按源码实现或明确报错。

### T5 CLI、输出格式、打包入口

- 依赖：T1、T2、T3、T4
- 文件：`src/picokey_tools/flash_extract.py`、`pyproject.toml`、`tests/test_flash_extract_cli.py`
- 内容：
  - `pyproject.toml`：`dependencies` 增加 `cryptography>=41`；`[project.scripts]` 增加 `picokey-flash-extract = "picokey_tools.flash_extract:main"`；不要删除/改动现有 `picokey` 入口、版本/构建方式。
  - `flash_extract.py`：
    - `build_parser()`/`main(argv=None)`；位置参数 `bin_file`；选项 `--json`、`-o/--output`、`--pin-env`、`--structure-only`、`--device-uid-hex`；`--version` 可选。
    - 读取 `.bin`（只读，不修改）：`FlashImage` -> `phymarker`（若 `--device-uid-hex` 提供则覆盖 uid 并重算 serial_hash；若 marker 无效则报清晰错误，除非覆盖）；检查 `EF_PIN`/`EF_KEY_DEV` 存在性；`--structure-only` 输出结构摘要并退出 0（不提示 PIN、不含任何 secret/私钥）。
    - 正常路径：从 `--pin-env VAR`（显式指定）或 `getpass.getpass("FIDO PIN: ")` 取 PIN；`--pin-env` 值缺失报错；从环境变量读取时在 stderr 输出一次安全提示（不含 PIN）。`verify_pin` -> PIN 错误转 `InvalidPinError`，退出码 2；`derive_session_pin`/`derive_keydev` -> 解密 keydev；调用 `extract_resident_credentials`、`extract_oath`；若两者都为空则 stderr 明确“未发现可导出的凭据”，退出码 3；容器/密文错误退出码 4；其他格式/IO 错误退出码 1。
    - 输出：人类可读（分节、中文标签、标出敏感提示、每条凭据列出所有字段；长度/base64url 格式化）；`--json` 输出固定 schema（`json.dumps(ensure_ascii=False, indent=2)`，bytes 用 hex/base64url 字符串）；`--output` 写入权限 0600 的文件（使用 `os.open(..., 0o600)` 或 `chmod` 强制；不向 stdout 再输出）；异常捕获在 `main()` 中转换退出码，绝不 `print` PIN 或异常对象中的敏感输入；不要写日志文件。
    - 注意 `--json` 与 `-o` 可同时使用（JSON 写文件）；人类可读时 secret/private key 直接输出（用户要求），但错误信息/警告不包含。
  - 测试（`tests/test_flash_extract_cli.py`）：
    - 用 `tests/synth.py` + `tests/container_kit.py` 构造完整合成备份（含 PIN、keydev、resident 容器、OATH 记录；真实 root 用测试自定 root 或 monkeypatch `resolve_fido_roots`，不得依赖用户 PIN）；通过 `subprocess` 或直接调用 `main` 测试：
      - `--help` 成功且含 `picokey-flash-extract` 和选项；
      - `--json` 输出可解析、schema/字段正确、包含合成 rp_id/user/secret/URIs；
      - 错误 PIN：退出码 2，stdout/stderr 不含 PIN 字符串（用独特合成 PIN 检查 `not in`）；
      - 无凭据：退出码 3 且有明确消息；
      - 损坏容器：退出码 4 且有时不泄露密文；
      - `--output` 文件存在且 `stat.S_IMODE == 0o600`；`--structure-only` 不调用 getpass/不含 secret；
      - `--device-uid-hex` 可解析无 marker/覆盖测试（如构造坏 marker 的合成镜像）；
      - 控制台入口在 wheel metadata 中（若用 `uv build` 或直接断言 pyproject 解析）。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_flash_extract_cli.py' -v
  UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
  uv run --no-project --python 3.12 --with "$PWD" picokey-flash-extract --help
  ```
  预期单元测试 `OK`；`--help` 退出 0 并显示 `BACKUP`/`--json`/`--output`/`--pin-env`/`--structure-only` 等。另验证 `pyproject.toml` 含新 entry point（可用 `python -c`/`grep`）。
- 边界：不要改 `cli.py`、`flashfs.py`、`flash_crypto.py`、`containers.py`、`oath_extract.py`；不要把 PIN 放入命令行参数（禁止 `--pin`）或日志；不要改变现有命令行为。

### T6 文档、安装脚本提示与敏感文件忽略

- 依赖：T5
- 文件：`docs/FLASH-EXTRACT.md`、`docs/BACKUP.md`、`README.md`、`scripts/install.sh`、`.gitignore`
- 内容：
  - 新增 `docs/FLASH-EXTRACT.md`：用法（`picokey-flash-extract backup.bin`、`--json`、`-o`、`--structure-only`、`--pin-env` 风险提示）、退出码、JSON schema 字段说明、支持固件/格式（Pico FIDO 8.2 / RP2040 2 MiB）、离线原理（phy marker uid → serial_hash → kbase；PIN → session_pin → keydev；容器→凭据；OATH 不依赖 FIDO PIN）、安全注意事项（备份/输出含凭据，权限 600，不要提交 `*.bin/*.uf2/*.sha256`；不需要拆机/连设备网络；工具不修改备份）、限制（没有 PIN 只能 `--structure-only` 看结构；容器损坏/未知固件报错；不能恢复 PIN）。
  - 更新 `docs/BACKUP.md` 的“从原始镜像提取凭据？”段落：链接 `FLASH-EXTRACT.md`，给出一条示例命令，说明 Pico FIDO 8.2 的 PIN 加密 keydev 与 `--structure-only`；示例不写本机绝对路径。
  - 更新 `README.md`：功能列表加 `picokey-flash-extract`；快速开始/备份章节加安装后用法示例；硬件参考链接加 `docs/FLASH-EXTRACT.md`。
  - 更新 `scripts/install.sh`：说明 `picokey-flash-extract` 随 `uv tool install` 自动安装（无需复制脚本）；在最终 `cat` 提示中加 `picokey-flash-extract --help`（或示例）；不新增 apt 依赖、不复制不存在的脚本。
  - `.gitignore`：新增 `*.sha256`（现有 `*.bin`/`*.uf2` 已忽略）；不要使用会误忽略 `scripts/picokey-flash-backup` 的宽泛模式。
- 验收：
  ```bash
  bash -n scripts/install.sh
  grep -q 'picokey-flash-extract' README.md
  grep -q 'picokey-flash-extract' scripts/install.sh
  grep -q 'FLASH-EXTRACT.md' docs/BACKUP.md
  test -f docs/FLASH-EXTRACT.md
  git check-ignore -q foo.bin && git check-ignore -q foo.uf2 && git check-ignore -q foo.sha256
  ```
  预期全部退出 0；`git diff --check` 无输出。
- 边界：不要改源码/测试；不要在 docs/README 写入真实备份路径、真实 PIN、真实密钥/secret 或私密账户名；不要提交二进制备份。

### T7 全量回归、敏感信息检查与提交推送

- 依赖：T6
- 文件：无源码改动；允许 `git add`/`git commit`/`git push`（把 `docs/plans/flash-extract.md` 与上述改动一起提交）
- 内容：
  - 运行全部离线测试（`unittest discover -s tests -v`）；有本地真实备份时额外设置 `PICOKEY_FLASH_TEST_BIN` 运行结构测试（只读，不打印 payload）。
  - 检查工作区只含预期文件、无 `*.bin`/`*.uf2`/`*.sha256` 被跟踪；检查变更中不含真实备份路径/PIN/secret/私钥（用 `git diff --cached` 和人工关键词检查）。
  - 确认在 `main` 分支、remote 为 `origin`；提交并推送 `origin main`。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -v
  git diff --check
  ! git ls-files | grep -E '\.(bin|uf2|sha256)$' | grep -q .
  ! grep -RInE 'PICOKEY_FLASH_PIN=|/home/pico/picokey-flash' src tests docs README.md scripts/install.sh pyproject.toml
  git status --short
  git log -1 --oneline
  git push origin main
  git status --short
  ```
  预期：测试 `OK`；`git diff --check` 无输出；无被跟踪备份文件；敏感路径/PIN 检查无命中；提交后 `git status --short` 为空；push 成功（输出 `main -> main`）。
- 边界：不要 amend/force push 他人提交；不要提交任何真实备份/凭据文件；若 push 失败，保留本地提交并报告远端错误，不要改写历史。

## 测试策略

- 单元测试（默认运行，不依赖设备/真实备份/PIN）：Flash 记录解析、phy marker、TLV、KDF/keydev/PIN 错误、OATH 解密、PKO 容器解析与校验、CBOR 凭据解码、私钥/派生材料固定向量、CLI 退出码/输出/文件权限。
- 合成 fixture：`tests/synth.py` 生成合法 Flash 链；`tests/container_kit.py` 生成 PKOC/PKOR/resident 凭据/OATH 容器；所有合成密钥/UID/PIN 固定且非真实。
- 集成测试：仅当设置 `PICOKEY_FLASH_TEST_BIN` 时，只读扫描真实备份结构并断言非敏感结构事实（不输出 payload/secret）；不依赖用户 PIN，不提交备份。
- 手工验证（执行者本地，最终用户使用）：`picokey-flash-extract --structure-only ~/backup.bin` 无 PIN 可看结构；交互输入正确/错误 PIN 观察退出码/输出；`--output` 后 `stat -c %a` 为 `600`；检查输出内容与设备端 `picokey creds list`/`picokey-oath list` 可见元数据一致（不把敏感结果保存到仓库）。

## 风险

1. **缺失上游应用层源码（最高风险）**：`/tmp/opencode` 当前缺 `object_provider.c`、`credential.h` 等，导致容器根密钥和 `CRED_PROTO*` 常量不能猜。T2/T3/T4 必须先按“上游源码参考”用 `gh api` 获取 `pico-fido v8.2` 源码并确认 `credential.h`、`fido.h`、`files.h`、`object_provider.c`、`oath_container.c` 存在后核对；若无法获取，不得伪造“真实备份可解密”的结果，应停在可验证的结构解析并明确报告阻塞。
2. **离线派生依赖 phy marker**：`pico_serial.id` 存在 `0x10100000` 的 phymarker 中；若旧备份/损坏镜像没有该 marker，密钥派生无法完成。提供 `--device-uid-hex` 手工覆盖并文档说明如何从原设备/备份中获取（不要泄露到公开仓库）。
3. **Pico FIDO 8.2 版本差异**：8.2 中 PKO 容器/对象类型/字段可能随小版本/构建选项变化；解析必须严格校验并在未知/损坏时明确报错，而不是输出错误凭据。
4. **错误信息泄露**：异常处理/日志/测试断言避免打印 PIN、keydev、私钥、OATH secret；错误仅含槽位/FID/长度等结构信息。
5. **私钥导出语义**：原生凭据私钥是确定性派生（需 keydev + key_seed），导入凭据是容器内 raw private key；输出需标明 `private_key_encoding`，文档说明私钥可直接导入使用但应与设备状态绑定。
6. **测试环境依赖**：unittest 通过 uv 临时环境运行，需要 `cryptography` 可解析（镜像/缓存）；验收命令使用 `--no-project` 避免生成 `uv.lock`。
7. **OATH 容器格式**：现有备份 OATH 为空，新式 OATH 容器测试覆盖依赖 `oath_container.c`；若上游无对应源码/容器未启用，必须保留 legacy 覆盖并明确报错，不得猜测输出。

## 回滚

- 代码回滚：`git revert <最终提交 SHA>`（无数据库/无持久化 schema 变更，无迁移）。
- 用户侧：删除生成的输出文件（含 `0600` 凭据导出文件）；卸载/重装 uv tool 旧版本即可恢复原 CLI，不影响备份文件。
- 测试产物仅在系统临时目录/被 `.gitignore` 忽略的路径；不修改真实备份。
