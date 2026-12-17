# 跨 RP2040 设备迁移 resident passkey 与 OATH/TOTP

## 目标

原 Pico FIDO 8.2 RP2040 物理损坏后，在另一块运行相同 Pico FIDO 8.2.0 固件的新 RP2040 上恢复：

- resident passkey（含旧备份中的原生凭据与已导入凭据，统一转成新设备上的 imported 凭据容器）；
- OATH/TOTP/HOTP 账户（名称、类型、算法、位数、secret、周期/计数器、touch_required）。

输入源：

- 旧设备离线整片备份 `.bin` + 旧 FIDO PIN（隐藏交互输入或显式 `--source-pin-env`）；
- 或此前导出的 `picokey-flash-extract/1` JSON。

目标写入采用**离线修改新设备自己的整片 Flash 备份，再恢复到同一块新设备**（输出 0600 的 `.bin` 与可选 `.uf2`），不修改新设备 PIN，不覆盖新设备已有 passkey/OATH，不依赖固件在线导入接口或新设备已加入 PicoKeys Vault。

## 非目标

- 不把旧设备整片 `.uf2`/`.bin` 刷到新设备并宣称可用（UID 不同导致 `kbase`/`keydev` 派生不匹配）。
- 不实现 Pico Vault vendor 在线导入（`CTAPHID_VENDOR_FIRST+1` / `CTAP_VENDOR_VAULT`），不实现 Vault enrollment，不修改固件。
- 不实现新的在线 USB/CTAP 写入命令；已有 `picokey-oath add` 保留为 OATH 在线替代方案，本次不改造它。
- 不恢复新设备未设置 PIN 的场景（要求新设备已设置 PIN 并做整片备份；否则先设置 PIN、备份再导入）。
- 不修改旧设备备份文件、不提交任何真实备份/PIN/secret/私钥、不引入新的运行时依赖。
- 不支持 EdDSA/Ed25519 等非 EC 曲线导入（v1 仅支持 ES256/P-256、ES384/P-384、ES512/P-521、ES256K/P-256K1），遇到时明确报错，不猜测。
- 不迁移 largeBlob 数据本体；hmac-secret/largeBlobKey 的派生值会因新设备 `keydev` 不同而变化，仅保留启用标志并在输出警告。

## 现状与约束

### 本仓库现状

- 技术栈：Python >= 3.11，`hatchling`，源码 `src/picokey_tools/`，依赖 `fido2==2.3.0`、`cryptography>=41`；CLI 入口目前只有 `picokey` 与 `picokey-flash-extract`。
- 离线测试统一用标准库 `unittest` + `uv run --no-project` 临时环境（只装 `cryptography>=41`）；CI `.github/workflows/tests.yml` 在 Python 3.11/3.12 运行 `unittest discover -s tests -v`，不依赖真实设备/备份。
- `src/picokey_tools/flash_extract.py`：只读提取 CLI，输出 schema `picokey-flash-extract/1`；已实现 PIN 隐藏输入/`--pin-env`、`-o` 0600 且拒绝符号链接、退出码 0/1/2/3/4/130、错误不泄露敏感值。字段覆盖导入所需全部信息：
  - resident：`rp_id`、`rp_id_hash`、`user_id_hex`、`user_name`、`user_display_name`、`credential_id_hex`、`resident_id_hex`、`alg`/`curve`、`public_key_cose_hex`、`private_key_hex`/`private_key_encoding`、`cred_protect`、`cred_blob_hex`、`hmac_secret`/`large_blob_key_enabled`、`third_party_payment`、`use_sign_count`、`imported`、`status`/`expiration`、`board_creation`、`rtc_creation`、`opts_rk`；缺省字段可为 `null`。
  - OATH：`name`、`type`、`algorithm`、`digits`、`secret_base32`/`secret_hex`、`period`、`counter`、`touch_required`、`uri`。
- `src/picokey_tools/containers.py`：已有 PKOC/PKOR 解析、AAD 构造、unseal、resident 凭据解析与私钥派生、`resolve_fido_roots`（public root=`kbase`，secret root=`keydev`），但**只有只读解析与校验，没有构建 manifest/record 的函数**。
- `src/picokey_tools/oath_extract.py`：已有 OATH legacy TLV 与 v8.2 `PKO1` 容器解析、OATH policy/namespace/FID 布局常量，但**只有只读解析，没有容器写入**。
- `src/picokey_tools/flashfs.py`：已有严格只读解析（data/rom 池链表、扩展长度、phy marker、TLV），没有写回/追加记录函数。
- `scripts/picokey-oath`：**已经支持在线添加 OATH/TOTP/HOTP**（`add`、`add --uri`、`--type/--algo/--digits/--counter/--touch/--hex`，以及 list/code/delete/rename/reset/set-code/clear-code），通过 PC/SC CCID 向 OATH AID `a0 00 00 05 27 21 01` 发送 `INS_PUT=0x01`，使用 `TAG_NAME/TAG_KEY/TAG_PROPERTY/TAG_IMF`；有 OATH access code 时会自动 `VALIDATE`；当前 APDU 数据限制 255 字节。它在 `scripts/install.sh` 中复制到 `~/.local/bin`，不是 `pyproject.toml` 的 console script。`picokey` CLI 只有 passkey 列表/删除/PIN/config，没有导入。
- 现有 `docs/BACKUP.md` 已说明整片恢复只保证同板有效；`scripts/picokey-flash-backup` 生成 `.uf2`+`.bin`，`scripts/picokey-flash-restore` 仅接受 `.uf2`。

### 上游固件能力核对（pico-fido v8.2，pico-keys-sdk `50699e53...`）

1. **resident 在线导入（Pico Vault vendor 命令）**：
   - `credential_import`（`src/fido/credential.c`）校验 metadata 中 `rpId`/`rpIdHash`/`residentId`（必须 42 字节且 `credential_is_resident` 为真，即偏移 4 为 `f1 d0 02 03/06`）、`alg`/`curve` 匹配，私钥可构造公钥，然后调用 `resident_container_create_imported`。
   - 它由 `src/fido/fido_vault.c` 的 `vault_import_blob()` 调用；入口是 CTAP HID vendor CBOR 命令：`CTAPHID_VENDOR_FIRST+1` 载荷首字节 `0x05`（`CTAP_VENDOR_VAULT`），CBOR map `{1: vendorCmd, 2: params, 3: pinUvAuthProtocol, 4: pinUvAuthParam}`；子命令 `0x01 status`、`0x02 enroll begin`、`0x03 enroll finish`、`0x04 export`、`0x05 import`、`0x06 unenroll`。除 status 外要求 PIN/UV token 且权限含 `ACFG`（`pinUvAuth` 为 HMAC over `32×0xff || 0x0d || subcmd || cbor(params)`，test_080 验证无 PIN 会被拒绝）。
   - 导入/导出的 blob 为 `PKV1`，用 Vault 密钥 `kvault` 派生多层 AEAD 密钥加密；`kvault` 由设备 `keydev` 包装存储（`vault_load_key -> load_keydev -> picokeys_vault_get_kvault`）。`vault_import_blob` 先校验 blob 中 `vault_id=SHA256("PicoKeys Vault ID v1" || kvault)` 与目标设备一致，因此目标设备必须已完成 Vault enrollment 且持相同 `kvault`；enrollment 需要 X448 证书/私钥与设备公钥的 HPKE 流程。该接口**只导入 resident passkey，不包含 OATH**。
   - 结论：存在在线导入命令，但依赖目标已加入同一 PicoKeys Vault、需要 PIN/UV ACFG 与固件 vendor HID 调用；对普通损坏恢复场景不可假设有 enrollment 文件/证书。列为非目标/后续。
2. **离线 imported 容器格式（`resident_container_create_imported`，`resident_container.c`）**：
   - marker `PKF1`（FID `EF_CRED+slot`，8 字节）+ manifest slot 0（FID `0xD100|slot`，`PKOC`，generation 1 / previous 0，7 个对象，namespace `0x0002`，kind `0x0001`，container_id=slot）。
   - 对象与属性：`RP_ID_HASH`(1，32B，protection=1，flags=0)、`CLIENT_ID`(2，42B resident_id，protection=1，flags=0)、`CREDENTIAL`(3，credential_id 原始字节，protection=2，flags=`MUTABLE|NON_EXPORTABLE=0x06`)、`PUBLIC_KEY`(4，COSE 公钥 CBOR，protection=1，flags=0)、`METADATA`(5，CBOR map 字段 1..13，protection=1，flags=`MUTABLE=0x02`)、`PRIVATE_KEY`(6，原始私钥字节，protection=2，flags=`0x06`)、`STATE`(7，6 字节 `[status, properties, expiration u32be]`，properties=`IMPORTED=0x01`，protection=1，flags=`MUTABLE=0x02`)。
   - 根密钥：manifest 与 protection=1 用目标设备 `kbase=HKDF(serial_hash)`；protection=2 用目标设备 `keydev`；记录 nonce 12 字节固定为 `record_id(u64be)||generation(u32be)`（既有 `parse_record` 校验该绑定）。
   - 必须用**新设备自己的 keydev/PIN**：旧 keydev 由旧 UID/kbase 与旧 PIN 包装，且新设备已有凭据绑定新 keydev；覆盖新 keydev 会破坏新设备已有 passkey。旧原生凭据的确定性私钥从旧备份解出后作为 raw private key 写入 imported 容器；旧已导入凭据的 raw 私钥同样写入。
3. **OATH v8.2 与离线容器**：
   - `src/fido/oath.c`：OATH 应用 `cmd_put` 仅要求 `validated`（若设置了 `EF_OATH_CODE` 则需先 `INS_VALIDATE` 通过 HMAC 挑战；有 `EF_OTP_PIN` 也需验证），**PUT 本身不要求触摸/按键确认**；`PROP_TOUCH(0x02)` 只在 `CALCULATE` 时触发 `check_user_presence()`。按名称匹配已有账户则覆盖，否则分配 `EF_OATH_CRED+slot`（0..254，255 为 `EF_OATH_CODE`）。
   - `oath_container.c`：`PKO1` marker + manifest（FID `0xB000|slot`，namespace `0x0003`，kind `0x0002`，policy `0x0201`，root/所有 protection 均为 `kbase`），credential 对象（type 1，protection=2 AEAD，flags=`MUTABLE|NON_EXPORTABLE|TRANSACTION_GROUP=0x16`，transaction_group=1）与 metadata 对象（type 2，protection=1，flags=`MUTABLE|TRANSACTION_GROUP=0x12`，transaction_group=1）。
   - credential 载荷为 TLV：`0x71 NAME` + `0x73 KEY(type|alg, digits, secret)` + 可选 `0x78 PROPERTY(0x02 touch)` + HOTP 的 `0x7a IMF(8 字节大端 counter)`；metadata 载荷为 `0x71 NAME` + `0x73 KEY(type|alg, digits)`（无 secret）+ 可选 `0x78 PROPERTY`。容器内 credential 的 KEY 为明文（整条记录由 AEAD 保护），提取逻辑本就兼容。
   - `EF_OATH_CODE` 存的是 `OATH\x01` + AES-GCM 包装的 `[algo_id]+access_code`，可用 `flash_crypto.decrypt_oath_key(ef_code, serial_hash)` 离线校验 access code，从而不绕过保护；`EF_OTP_PIN` 存在时离线写入难以校验，v1 直接拒绝并提示改用在线 `picokey-oath` 或先清除。

## 方案

### 总体路线（推荐）

采用**全离线单镜像导入**：

1. `picokey-credential-import` 读取源（旧 `.bin` + PIN 或 JSON），生成规范化输入并严格校验；
2. 读取新设备自己的整片 `.bin` 备份，校验 phy marker/`EF_PIN`/`EF_KEY_DEV`，用隐藏输入或显式环境变量读取新设备 PIN，校验 PIN 并派生目标 `kbase`/`keydev`；
3. 在原镜像副本上向 data 池链尾追加新记录（不覆盖任何已有记录）：
   - resident：为每个源凭据分配空 slot，按 `resident_container_create_imported` 格式写入 marker/manifest/7 个 record（使用目标 `kbase`/`keydev`）；
   - OATH：为每个源账户分配空 slot，按 `oath_container_create` 格式写入 marker/manifest/credential/metadata record（使用目标 `kbase`）；若目标存在 OATH access code 则先离线校验，存在 `EF_OTP_PIN` 则拒绝；
   - 参数符合 `STATE`/metadata 字段；保留现有新设备 PIN、keydev、已有凭据/OATH 字节不变；
4. 写回前用现有只读解析器对新镜像自检：`extract_resident_credentials` 与 `extract_oath` 能解出原有 + 新增凭据且内容匹配；`EF_PIN`/`EF_KEY_DEV` 不变；
5. 输出 0600、拒绝符号链接的 `patched.bin`，可选输出同内容 `patched.uf2`（RP2040 family ID `0xe48bff56`），由用户用既有 `picokey-flash-restore patched.uf2` 写回**同一块新设备**。

### 关键取舍

- **为什么不做 Vault 在线导入**：需要目标已 enrollment 且与源共享 `kvault`，涉及 X448 证书/HPKE vendor HID 协议与 PIN UV 权限，且不覆盖 OATH；实现与验证成本高、普通恢复场景没有 enrollment 数据。离线镜像修改仅依赖公开的 Flash 容器格式，全部可离线单测。
- **为什么 OATH 也走离线镜像**：固件已有容器格式与根密钥规则（只用 `kbase`，不依赖 FIDO PIN），复用同一套镜像追加逻辑即可一次恢复；已有 `picokey-oath add` 在线方式作为可选替代，不在本次改动。
- **为什么要求目标整片 `.bin`**：仅给 UID 无法保留新设备已有数据/PIN、无法可靠分配空 slot/记录空间、无法生成可恢复镜像。完整目标备份同时提供目标 UID、PIN verifier、keydev、现有记录布局。
- **为什么不能复用旧 keydev / 刷旧镜像**：RP2040 的 `kbase` 由本机 8 字节 UID 派生，旧镜像 PIN/keydev 包装与旧 UID 绑定；新设备已有凭据绑定新 keydev，覆盖会破坏新设备数据。
- **为什么新加独立构建模块**：不修改已验证的只读解析代码（`containers.py`/`oath_extract.py`/`flashfs.py`），新增 `container_build.py`/`flash_patch.py` 与镜像追加器；构建结果直接用现有解析器校验，形成交叉验证。
- **不向 stdout 输出 secret/PIN/keydev**：CLI 只打印计数、RP 名/账户名（与现有工具一致可接受）与警告；不提供任何 `--pin`/`--secret` 命令行参数；JSON 输入仅从文件读取；输出文件统一 0600 + `lstat`/`O_NOFOLLOW` 拒绝符号链接。
- **兼容性限制明确化**：resident 作为 imported 凭据后，登录断言可继续使用相同 credential_id/私钥；`credProtect`/`credBlob`/`thirdPartyPayment`/`use_sign_count`/创建时间等从 metadata 保留；`hmac-secret`/`largeBlobKey` 因由新 keydev 派生而变化，只保留启用标志并警告；OATH period 固件不存储，仅接受 30。

## 任务卡

### T1 源凭据加载与规范化校验

- 依赖：无（可与 T2 并行）
- 文件：`src/picokey_tools/credential_source.py`、`tests/import_kit.py`、`tests/test_credential_source.py`
- 内容：
  - 新建 `credential_source.py`，不引入 `fido2`/`pyscard`。定义 `SourceCredential`、`SourceOathAccount`（secret 字段 `repr=False`）、`SourceBundle`、`CredentialSourceError`（消息不含 PIN/secret/私钥/keydev）。
  - `load_source_json(path)`：严格校验 `schema == "picokey-flash-extract/1"`；校验必填字段/十六进制/Base32；`secret_base32` 与 `secret_hex` 同时存在时必须一致；OATH 仅接受 `period == 30`、`digits in (6,8)`、`algorithm in SHA1/SHA256/SHA512`、`type in TOTP/HOTP`、HOTP 需 0<=counter<2^64；resident 不支持曲线/算法组合要报错；校验 `rp_id_hash == SHA256(rp_id)`（存在时）；`resident_id_hex` 须为 42 字节且满足 `flash_crypto.credential_is_resident`（旧 JSON 缺失/无效时仅在源 `device.serial_uid` 与 `credential_id_hex` 可推导时按既有 `derive_resident_id` 回退，否则报错）；`private_key_hex` 必须存在且可按 alg/curve 构造密钥并匹配 `public_key_cose_hex`（存在时检查 kty/alg/crv/x/y）；`private_key_encoding` 接受 `scalar`/`raw` 并统一保存为 raw 私钥字节；支持曲线仅 P-256/P-384/P-521/P-256K1，其余明确拒绝；检测源内重名 OATH 账户并报错；检测重复 credential_id 并报错。
  - `load_source_backup(path, pin_acquire)`：只读加载旧 `.bin`，使用 `flashfs.parse_phymarker`/`FlashImage` + `flash_crypto.verify_pin`/`derive_session_pin`/`derive_keydev` + `containers.extract_resident_credentials` + `oath_extract.extract_oath`，转换成同一 `SourceBundle`；不修改输入；不打印 secret/PIN；提供小工具函数 `derive_target_keydev(image_bytes, pin, ...)` 复用于 CLI（校验 phy marker、`EF_PIN`、`EF_KEY_DEV`，失败区分 PIN 错误 vs 损坏）。
  - `tests/import_kit.py`：提供稳定合成 fixture API（旧设备有 PIN/keydev/一个原生 resident 凭据/一个已导入凭据/OATH TOTP+HOTP；新目标设备有不同 UID/PIN/keydev/已有凭据/OATH 账户），只使用固定合成值，不依赖真实备份。
  - 测试：JSON 正常/缺字段/错误 schema/Base32-hex 不一致/曲线不支持/重复名；从合成旧备份 + PIN 提取与 JSON 等价；错误 PIN 异常不含 PIN；错误/篡改 keydev；不修改输入；`repr`/异常字符串不含 secret/私钥。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_credential_source.py' -v
  ```
  预期 `OK`。
- 边界：不要改现有 `flash_extract.py`/`containers.py`/`oath_extract.py`/`flashfs.py`；不要把真实备份/PIN/secret 写入测试；不要实现镜像构建或 CLI。

### T2 容器构建器、Flash 链追加器与 UF2 输出

- 依赖：无（可与 T1 并行）
- 文件：`src/picokey_tools/container_build.py`、`src/picokey_tools/flash_patch.py`、`tests/test_container_build.py`
- 内容：
  - `container_build.py`：严格 CBOR 编码器（int/bytes/str/bool/None/list/dict）；`build_pkoc_manifest(objects, root, namespace_id, container_kind, container_id, generation=1, previous_generation=0, flags=0)`（descriptor 按 `(object_type, object_tag)` 排序，大端字段、HMAC-SHA256 截 16 字节）；`build_pkor_record(plaintext, manifest_info, descriptor, policy_hash, root)`（40 字节 PKOR 头，nonce 固定 `record_id_be64||generation_be32`，protection=1 HMAC，protection=2/3 AES-256-GCM，AAD 55 字节与 `containers.build_record_aad` 完全一致）；TLV 编码函数 `encode_tlv(tag, value)`。导出常量引用 `containers`/`oath_extract`，不得复制/修改解析逻辑。
  - `flash_patch.py`：`append_records(image_bytes, records: Sequence[tuple[int, bytes]]) -> bytes`：输入只读不修改；校验 `FlashImage` 无 `chain_errors`；拒绝空/重复/已存在 FID（含 `all_records` 中任何 FID）；在 data 池链尾下方按合法 next/prev 链追加（池为空时更新哨兵），保持地址单调/边界/扩展长度规则；空间不足报错；返回完整新镜像并保留所有原字节与 phy marker。`encode_uf2(image_bytes, family_id=0xe48bff56, payload_size=256) -> bytes` 按标准 UF2 生成 512 字节块，地址从 `0x10000000` 起；提供 `decode_uf2(data)` 小辅助（或测试独立解析）验证往返。
  - 测试：构造合成镜像验证 append 后旧记录字节与顺序不变、新 FID 可读、`FlashImage` 链校验通过、重复 FID/链损坏/空间不足报错；容器构建后用现有 `containers.parse_manifest(verify=True)`、`parse_record`、`unseal_record` 验证 protection=1/2、错误 root/tag 拒绝、AAD 字段绑定；UF2 往返与 512 字节块/地址/块号校验。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_container_build.py' -v
  ```
  预期 `OK`。
- 边界：不要修改 `containers.py`/`oath_extract.py`/`flashfs.py`/`flash_extract.py`；不要实现 resident/OATH 业务格式或 CLI；不要在错误信息打印 payload/密钥。

### T3 Resident imported 凭据容器与目标写入

- 依赖：T1、T2
- 文件：`src/picokey_tools/import_resident.py`、`tests/test_resident_import.py`
- 内容：
  - 实现 `plan_resident_import(image_bytes, target_serial_hash, target_keydev, credentials) -> (records, warnings)` 与 `apply_resident_import(...) -> (patched_bytes, imported_credentials)`：
    - 选择空 resident slot：slot 0..255 中 `EF_CRED+slot` 及该 slot 的 manifest/record FID 均不存在（扫描 `FlashImage.all_records`）；空间不足/无空 slot 报错。
    - 每个凭据生成：marker `PKF1` + version 1 + slot + `00 00`（FID `EF_CRED+slot`）；manifest slot 0（FID `0xD100|slot`，generation=1、previous=0，namespace `0x0002`、kind `0x0001`、container_id=slot）含 7 个对象；使用 `containers.resident_record_fid(slot,0,type)` 的 FID；descriptor 的 protection/flags 严格按 `resident_container_create_imported`（见方案/现状：1:0、2:0、3:2/0x06、4:0、5:1/0x02、6:2/0x06、7:1/0x02），policy_id=`0x0200`，key_domain=0，generation=1。
    - 对象内容：RP_ID_HASH=32 字节 `rp_id_hash`；CLIENT_ID=42 字节 `resident_id`；CREDENTIAL=credential_id 原字节；PUBLIC_KEY=COSE EC2 CBOR（kty=2、alg、crv、x、y 由私钥公钥固定宽度字节生成，并与源字段一致）；METADATA=CBOR map（字段 1 rpId、2 rpIdHash、3 userId、4 userName、5 userDisplayName、6 board_creation、7 extensions{credProtect,credBlob,hmac-secret,largeBlobKey,thirdPartyPayment}、8 use_sign_count、9/10 非默认 alg/curve、11 opts.rk（存在时）、12 rtc_creation（存在时）、13 residentId）；PRIVATE_KEY=规范化 raw 私钥字节（左补零到曲线标量长度）；STATE=6 字节 `[status, 0x01, expiration_be32]`（properties=IMPORTED）。
    - 根使用 `kbase=flash_crypto.derive_kbase(target_serial_hash)`（manifest + protection=1）与 `target_keydev`（protection=2）；不得使用源 UID/keydev。
    - 若源凭据启用 `hmac_secret` 或 `large_blob_key_enabled`，追加警告说明新设备派生值会变化；仍保留扩展标志。处理 `status`/`expiration`、`credProtect`、`credBlob`、`thirdPartyPayment`、`use_sign_count`、`board_creation`、`rtc_creation`、`opts_rk`。
    - 通过 `flash_patch.append_records` 追加；返回导入后的凭据摘要（slot、rp_id、credential_id 等，不含私钥）。
  - 测试（使用 `tests/import_kit.py` 合成目标/bundle）：新增原生与已导入凭据各一（覆盖 ES256：credProtect/credBlob/hmac/largeBlob/thirdPartyPayment/use_sign_count/user 字段）；patched 镜像 `FlashImage` 可解析、原目标 UID/phy marker/PIN/keydev/已有记录字节不变；用 `containers.extract_resident_credentials(FlashImage(patched), target_serial_hash, target_keydev)` 能提取原有 + 新增，新增的 `imported=True`、`private_key_encoding=raw`、`private_key_hex`/`public_key_cose_hex`/`rp_id`/`user_*`/扩展字段与源一致；使用旧 keydev 或旧 serial_hash 无法解开新记录；源 resident_id 无效/无空 slot/空间不足报错且不含私钥；hmac/largeBlob 产生 warning。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_resident_import.py' -v
  ```
  预期 `OK`。
- 边界：不要改 T1/T2 文件；不要实现 OATH/CLI；不要打印或返回私钥到进度日志；不得覆盖已有 slot/记录。

### T4 OATH 容器写入、access code 校验与冲突处理

- 依赖：T1、T2
- 文件：`src/picokey_tools/import_oath.py`、`tests/test_oath_import.py`
- 内容：
  - 实现 `plan_oath_import(image_bytes, target_serial_hash, accounts, oath_access_code=None) -> (records, imported_names, skipped_names, warnings)` 与 `apply_oath_import(...) -> patched bytes`：
    - 检查目标 `EF_OTP_PIN`（`0x10A0`）：若存在则拒绝（抛出清晰错误，提示使用在线 `picokey-oath` 或先清除 OTP PIN），不绕过。
    - 检查目标 `EF_OATH_CODE`（`0xBAFF`）：存在则要求提供 access code 并用 `flash_crypto.decrypt_oath_key(ef_code_payload, target_serial_hash)` 解出 `[algo]+code`，常量时间比较；缺失/错误拒绝且错误不含 code；不存在则无需 code。
    - 用 `oath_extract.extract_oath(FlashImage(image), target_serial_hash)` 读取目标现有账户名；同名源账户默认跳过并报告（不修改/不覆盖已有 OATH slot）；源自身重名在 T1 已拒绝；空 slot 选 0..254 且 marker/manifest/record FID 均不存在。
    - 每个账户生成 `PKO1` marker（FID `EF_OATH_CRED+slot`）+ manifest slot 0（FID `0xB000|slot`，namespace 3、kind 2、container_id=slot、generation=1/prev=0、policy `0x0201`）含 credential(type=1, protection=2, flags=0x16, transaction_group=1) 与 metadata(type=2, protection=1, flags=0x12, transaction_group=1)，record FID 按 `oath_extract.oath_record_fid(slot,0,type)`；所有根=`kbase`；policy_hash=`oath_extract.OATH_POLICY_HASH`。
    - credential 载荷 TLV：NAME + KEY(`(0x20 TOTP/0x10 HOTP)|alg_id`, digits, secret) + touch 时 PROPERTY(0x02) + HOTP 时 IMF(8 字节大端 counter)；metadata 载荷 TLV：NAME + KEY(type_byte, digits) + touch 时 PROPERTY(0x02)。校验 period==30。
    - 通过 `flash_patch.append_records` 追加；不修改目标已有 OATH 数据。
  - 测试（`tests/import_kit.py` 合成目标）：TOTP/HOTP、SHA1/SHA256/SHA512、6/8 位、touch、HOTP counter==0 与非 0；patched 后 `extract_oath` 结果与源账户（name/type/algorithm/digits/secret/period/counter/touch/uri）一致且目标原有账户仍可提取；无 access code 时不要求；有 access code 时无/错 code 拒绝、正确 code 成功且异常不含 code/secret；`EF_OTP_PIN` 存在拒绝；同名跳过且原账户字节不变；无空 slot/空间不足报错。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_oath_import.py' -v
  ```
  预期 `OK`。
- 边界：不要改 T1/T2 文件；不要实现 resident/CLI；不要修改 `scripts/picokey-oath`；不要在错误/日志输出 secret/code。

### T5 CLI 集成、输出安全与打包入口

- 依赖：T1、T3、T4（T2 间接）
- 文件：`src/picokey_tools/credential_import.py`、`pyproject.toml`、`tests/test_credential_import_cli.py`
- 内容：
  - `pyproject.toml` 的 `[project.scripts]` 增加 `picokey-credential-import = "picokey_tools.credential_import:main"`；不改依赖/版本/构建方式。
  - `credential_import.py`：`build_parser()`/`main(argv=None)`、`if __name__ == "__main__"`；参数：
    - 源：互斥 `--from-json CREDS.json` / `--from-backup OLD.bin`；`--source-pin-env VAR`（仅 backup 源，默认 getpass `旧设备 FIDO PIN: `，不自动读默认环境变量）；
    - 目标：`--target-backup NEW.bin` 必填；`--target-pin-env VAR`（默认 getpass `新设备 FIDO PIN: `）；`--oath-code-env VAR`（目标有 OATH access code 时默认 getpass `新设备 OATH access code: `）；`--only {all,resident,oath}` 默认 `all`；`--output/-o PATCHED.bin` 必填；`--uf2 PATCHED.uf2` 可选；`--dry-run`；`--version`。
    - 流程：加载源（T1）→ 若源与目标 `serial_uid` 相同则报错拒绝（提示本工具用于不同设备迁移，避免误把旧镜像当目标；不做 `--allow-same-uid`）；加载目标镜像，校验 2 MiB 格式/phy marker CRC/`EF_PIN`/`EF_KEY_DEV`，读取目标 PIN 并 `verify_pin`/`derive_session_pin`/`derive_keydev`；按 `--only` 调 T3/T4 生成新镜像；写盘前自检：`EF_PIN`/`EF_KEY_DEV` 字节不变、原记录不变、`extract_resident_credentials` 与 `extract_oath` 能提取原有+新增且匹配（失败抛错误码 4 且不写输出）；`--dry-run` 完成校验并打印摘要后退出 0 不写文件；输出用 `lstat` 拒绝符号链接 + `os.open(..., O_NOFOLLOW, 0o600)` 强制权限，stdout 不输出二进制/secret/PIN/keydev；`--uf2` 用 `flash_patch.encode_uf2` 同样 0600/拒绝符号链接。
    - 退出码：`0` 成功；`1` 参数/IO/格式/符号链接/空间/冲突等；`2` 源或目标 FIDO PIN 校验失败；`3` 源无凭据；`4` 容器/密文/目标镜像损坏或自检失败；`5` OATH access code 校验失败或目标存在 `EF_OTP_PIN`；`130` Ctrl-C。`ArgumentParser` 参数错误映射为 `1`（不与 PIN 失败混淆）。错误信息只含结构/计数，不含 PIN/secret/私钥/keydev/code。
    - `--help` 输出清晰中文说明（含“输出含敏感数据，请 0600 保管；仅恢复到制作 target backup 的同一块新设备”）。
  - 测试：用 `tests/import_kit.py` 完整合成流程：
    - `--from-json` 与 `--from-backup`（`--source-pin-env`/`--target-pin-env` 合成变量）分别生成 `.bin` 与 `.uf2`；UF2 解码等于 `.bin`；输出文件权限 0600；`-o`/`--uf2` 指向符号链接（存在/悬空）拒绝且目标不修改；
    - patched 镜像用 `FlashImage`、`extract_resident_credentials`、`extract_oath` 验证原有+新增；目标 PIN 仍有效；原 `EF_PIN`/`EF_KEY_DEV` 字节相同；`--only resident/oath` 只写对应类型；
    - 错误源 PIN/目标 PIN 返回 2 且 stdout/stderr 不含 PIN；无凭据返回 3；篡改目标容器/错误 keydev 返回 4；OATH 错 code/缺 code 返回 5 且不含 code/secret；`--dry-run` 不创建输出且返回 0；`--help` 退出 0 含关键选项；不泄露合成 secret/私钥/PIN（用独特合成字符串 `not in` 断言 stdout+stderr）；`pyproject.toml` 含 entry point。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_credential_import_cli.py' -v
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m picokey_tools.credential_import --help
  grep -q 'picokey-credential-import = "picokey_tools.credential_import:main"' pyproject.toml
  ```
  预期单测 `OK`；`--help` 退出 0 并显示新命令/选项；`grep` 退出 0。
- 边界：不要改 T1/T3/T4/T2 模块；不要在命令行接受 PIN/secret/code 值参数；不要把 PIN/secret/私钥写日志；不要修改现有 `picokey`/`picokey-oath` 行为。

### T6 文档、安装提示与兼容性说明

- 依赖：T5
- 文件：`docs/CREDENTIAL-IMPORT.md`、`README.md`、`docs/BACKUP.md`、`docs/FLASH-EXTRACT.md`、`scripts/install.sh`
- 内容：
  - 新增 `docs/CREDENTIAL-IMPORT.md`：适用场景（旧 RP2040 损坏、新 RP2040 刷相同 Pico FIDO 8.2.0）；前置（新设备先设置 PIN 并用 `picokey-flash-backup` 备份整片 Flash）；两条源路径（`--from-json` 与 `--from-backup`）；完整示例命令（含 `-o patched.bin --uf2 patched.uf2`、环境变量 PIN 风险提示）；恢复步骤（核对 patched 镜像来自目标设备备份，用 `picokey-flash-restore patched.uf2` 写回**同一块新设备**，重启后 `picokey creds list` 和 `picokey-oath list/code` 验证）；说明不会改新设备 PIN/已有凭据/OATH；说明为何不能刷旧 `.uf2`、不能复用旧 keydev；说明旧原生凭据转 imported 后私钥/credential_id/元数据保留、`hmac-secret`/`largeBlobKey` 派生值变化、largeBlob 本体不迁移、EdDSA 不支持、OATH 周期 30、同名账户跳过、`EF_OTP_PIN` 拒绝；说明 OATH 现有在线替代 `picokey-oath add`（PUT 无需触摸，access code 需验证）；说明 Vault vendor 在线导入为什么未采用（需 enrollment/同 kvault、仅 passkey、无 OATH）；安全注意（备份/patched 输出含敏感数据，0600、拒绝符号链接、不要提交 `*.bin/*.uf2/*.sha256`、不要泄露 PIN/secret）。
  - 更新 `README.md`：功能列表与备份章节加 `picokey-credential-import` 和文档链接；不写真实路径/PIN/secret。
  - 更新 `docs/BACKUP.md`：在“只能同板恢复”说明处加“跨板迁移凭据请使用 `picokey-credential-import` 修改新设备自己的备份后再恢复”，链接到新文档。
  - 更新 `docs/FLASH-EXTRACT.md`：提示导出 JSON 可用于 `picokey-credential-import --from-json`；强调 JSON 仅用于提取凭据，不含可用于整片恢复的 PIN/keydev。
  - 更新 `scripts/install.sh` 结束提示：加入 `picokey-credential-import --help`；说明它随 uv tool 自动安装，无需额外复制脚本；不改 apt 依赖。
  - 文档不出现真实备份路径、真实 PIN、真实密钥/secret/账户名。
- 验收：
  ```bash
  test -f docs/CREDENTIAL-IMPORT.md
  grep -q 'picokey-credential-import' README.md scripts/install.sh docs/BACKUP.md
  grep -q 'from-json' docs/CREDENTIAL-IMPORT.md
  grep -q 'from-backup' docs/CREDENTIAL-IMPORT.md
  grep -q 'picokey-flash-restore' docs/CREDENTIAL-IMPORT.md
  grep -q '同名' docs/CREDENTIAL-IMPORT.md
  bash -n scripts/install.sh
  ! grep -RInE 'PICOKEY_FLASH_PIN=|/home/pico/picokey-flash' README.md docs/CREDENTIAL-IMPORT.md docs/BACKUP.md docs/FLASH-EXTRACT.md scripts/install.sh
  git diff --check
  ```
  预期全部退出 0，`git diff --check` 无输出。
- 边界：不要改源码/测试/CI/pyproject；不要写真实敏感信息；不要提交任何二进制备份。

### T7 全量回归、敏感检查与提交发布

- 依赖：T6
- 文件：无源码改动；显式暂存并提交本计划与 T1–T6 文件；允许 `git add`/`git commit`/`git push`（若 `git push` 被拒，按既有流程用已登录 `gh` Git Data API 非 force 发布）
- 内容：
  - 运行全部离线测试（不设置真实备份/设备环境变量）。
  - 检查工作区无 `*.bin`/`*.uf2`/`*.sha256` 被跟踪，无 `__pycache__` 被加入；变更中无条件包含真实备份路径/PIN/secret/私钥/真实 keydev（用 `git diff --cached` 检查）。
  - 显式暂存：`docs/plans/credential-import.md`、`src/picokey_tools/credential_source.py`、`src/picokey_tools/container_build.py`、`src/picokey_tools/flash_patch.py`、`src/picokey_tools/import_resident.py`、`src/picokey_tools/import_oath.py`、`src/picokey_tools/credential_import.py`、`tests/import_kit.py`、`tests/test_credential_source.py`、`tests/test_container_build.py`、`tests/test_resident_import.py`、`tests/test_oath_import.py`、`tests/test_credential_import_cli.py`、`pyproject.toml`、`README.md`、`docs/CREDENTIAL-IMPORT.md`、`docs/BACKUP.md`、`docs/FLASH-EXTRACT.md`、`scripts/install.sh`；不要 `git add -A`/`git add .`，不要提交工作区既有的无关未跟踪 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`。
  - 提交（不 amend/不 force push），然后推送 `origin main`；若推送受限，先确认远端 main 等于本地 parent，再上传 blob/建 tree/commit/非 force 更新 ref，验证远端 tree 与本地一致。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -v
  git diff --check
  ! git ls-files | grep -E '\.(bin|uf2|sha256)$' | grep -q .
  ! grep -RInE 'PICOKEY_FLASH_PIN=|PICOKEY_SOURCE_PIN=|/home/pico/picokey-flash' src tests docs/CREDENTIAL-IMPORT.md docs/BACKUP.md docs/FLASH-EXTRACT.md README.md scripts/install.sh pyproject.toml
  git status --short
  git show --stat --oneline HEAD
  # 发布后验证（二者之一成功）：
  git rev-parse HEAD
  git ls-remote origin refs/heads/main
  gh api repos/xiaofami/picokey-mini-tools/git/ref/heads/main --jq .object.sha
  ```
  预期：全部测试 `OK`；`git diff --check` 无输出；无被跟踪备份文件；敏感检查无命中；提交只含预期文件；远端 `origin main` 与本地提交一致或 tree 等价。
- 边界：不要提交真实备份/凭据/secret；不要提交无关未跟踪文件；不要 amend/force push；push 失败时保留本地提交并报告远端错误。

## 测试策略

- **单元测试（默认/CI）**：全部基于 `tests/import_kit.py` 合成 fixture，不依赖真实设备、真实备份、网络或 pyscard。T1 覆盖 JSON/旧备份源一致性与校验；T2 覆盖 CBOR/PKOC/PKOR 构建、Flash 链追加与 UF2；T3 覆盖 imported resident 容器与目标 keydev/保留已有数据；T4 覆盖 OATH TOTP/HOTP 容器、access code/OTP PIN 与冲突；T5 覆盖 CLI 双源、`--only`、退出码、0600/符号链接、敏感信息不泄露、`--dry-run` 与打包入口。
- **交叉验证**：构建结果必须用现有只读解析器（`containers.extract_resident_credentials`、`oath_extract.extract_oath`、`FlashImage`）解密校验，防止生产构建与解析同源自洽；测试侧 `tests/import_kit.py` 与 `tests/container_kit.py`/`synth.py` 独立构造 fixture。
- **真实设备手工验证（非唯一验收，记录在文档）**：在真实新 RP2040 上先 `picokey pin set` 并 `picokey-flash-backup`，用合成或测试凭据跑导入、`picokey-flash-restore patched.uf2`，重启后 `picokey creds list`/`picokey-oath list`、`picokey-oath code`（HOTP 验证 counter）、用真实 RP 登录验证 passkey 断言；保留原始目标备份便于回滚；不把真实 secret/PIN 写入日志/仓库。
- **CI 兼容**：`.github/workflows/tests.yml` 现有命令会自动发现新测试；不设置任何真实环境变量，测试全部离线通过 Python 3.11/3.12。

## 风险

1. **容器/记录格式偏差（最高风险）**：核心是 `build_pkoc_manifest`/`build_pkor_record` 与固件 `object_container` 的字段、flags、protection、nonce、policy hash 完全一致；若偏差，恢复后设备可能无法读取或忽略容器。缓解：严格对照 T2/T3/T4 列出的上游源码常量；用现有解析器双检；真实设备手工验证；单元测试覆盖 protection=1/2、错误 root/tag。
2. **全镜像写回覆盖目标后续变化**：`patched.bin/uf2` 基于目标某时刻备份，恢复会回滚该时刻之后的任何新数据/PIN 修改。文档强调用最新备份并在恢复前不要继续在新设备上新增凭据；保留原目标备份。
3. **Flash 池链追加/空间**：追加器必须保持 next/prev/地址单调且不覆盖已有记录；空间不足应提前报错。测试覆盖空池、扩展长度边界、损坏链拒绝；实际镜像可能碎片化，需要空闲地址区间检查。
4. **hmac-secret/largeBlobKey/largeBlob 兼容性**：新 keydev 导致派生密钥变化，依赖这些扩展的网站可能需要重新注册/迁移；largeBlob 本体不迁移；EdDSA/其他曲线不支持。文档与 CLI 警告明确，不虚报完整迁移。
5. **目标 OATH 语义**：OATH access code 必须离线校验（不得绕过）；`EF_OTP_PIN` 直接拒绝；同名账户默认跳过避免覆盖；OATH period 仅 30；长名称/secret 可能超出单条记录或 TLV 限制需明确报错。
6. **敏感信息泄露**：源 JSON/旧备份/PIN/keydev/私钥/secret 都在内存；不得打印到 stdout/stderr/异常/日志；输出 0600 且拒绝符号链接（沿用 P2-3）；CLI 不提供 PIN/secret/code 命令参数；测试用合成字符串断言不出现。
7. **测试覆盖边界**：无真实设备/真实备份时只能验证离线镜像格式与解析一致性，不能验证固件启动后完整 CTAP/OATH 行为；这是已知边界，真实设备手工步骤写入文档但不替代自动验收。
8. **目标设备不匹配**：若把 patched 镜像刷到 UID 不同的另一块板，会导致 `kbase`/`keydev` 不匹配并破坏其状态；CLI 拒绝源/目标 UID 相同（避免误用旧镜像），文档强调只能恢复到制作 `--target-backup` 的同一块设备。

## 回滚

- 代码回滚：`git revert <最终提交 SHA>`；无数据库/持久化 schema 变更，无新依赖。
- 用户侧：保留导入前的目标 `.bin`/`.uf2`，若恢复后异常，用 `picokey-flash-restore` 写回原始目标备份即可完全回到导入前状态；删除 `patched.bin`/`patched.uf2`/导出 JSON 等敏感临时文件。
- 旧设备备份与既有 `picokey-flash-extract` 行为不受影响；本工具不修改旧备份，也不修改新设备原始备份文件。
