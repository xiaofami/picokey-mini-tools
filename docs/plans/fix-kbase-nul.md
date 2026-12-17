# 修复 derive_kbase 的 HKDF info 缺少结尾 NUL

## 目标

让 `picokey_tools.flash_crypto.derive_kbase` 与 Pico FIDO v8.2 固件
`pico-keys-sdk` `src/crypto_utils.c` 的 `mbedtls_hkdf` 调用完全一致：

- 固件传入字面量 `"DEVICE/ROOT"`（11 字符）与长度 `12`，实际 info 为
  `b"DEVICE/ROOT\x00"`（12 字节，包含结尾 NUL）；
- 修正后 `verify_pin`、`derive_keydev`、PIN verifier/session、OATH 密钥、
  容器与 `picokey-flash-extract` 全链路重新与真实备份及固件一致；
- 用独立参考实现重算测试向量并增加回归断言，避免再次被改回无 NUL 版本；
- 更新 `docs/FLASH-EXTRACT.md` 的离线公式说明；
- 全量测试、真实备份只读结构测试通过后提交、发布到 `origin main`，并重装
  `uv tool` 使本机 `~/.local/bin/picokey-flash-extract` 使用修复版本。

## 非目标

- 不修改其他 HKDF info/salt 常量：固件对其余字符串传入的长度均等于字符串
  字符数（不含 NUL），当前实现与之一致。
- 不修改 `containers.py` 的 `PKOC/manifest/v1`、`PKOC/domain/v1`、
  `PKOC/object/v1`（固件使用 `sizeof(label)-1`，不含 NUL）。
- 不修改容器格式、PKO 布局、AES-GCM/CBC、ChaCha20、EC 派生公式。
- 不修改 `tests/test_containers.py`、`tests/test_flashfs.py`、
  `tests/test_flash_extract_cli.py`（它们使用动态 `fc.derive_kbase` 或
  与 kbase 无关的固定值）。
- 不更新历史计划 `docs/plans/flash-extract.md` 中的旧公式。
- 不新增依赖、不迁移数据、不改 CI、不改安装脚本或 `README.md`（README 无
  该公式）。
- 不提交真实备份（`*.bin`）、`docs/plans/guangmao-reverse-report.md`、
  `docs/reports/`，不在仓库文档中写入真实 PIN、真实绝对备份路径或 secret。
- 不在自动化测试中输入真实 PIN；真实凭据提取由用户本地交互验证。

## 现状与约束

- 仓库：`picokey-mini-tools`，当前 `HEAD` 为
  `1747180c0cfd522abfd4969b1eba45045ad00da3`，Python >= 3.11，测试运行在
  Python 3.12，`cryptography>=41`。
- 故障点：`src/picokey_tools/flash_crypto.py` 中
  `_HKDF_INFO_DEVICE_ROOT = b"DEVICE/ROOT"`（11 字节），`derive_kbase` 以它
  作为 info；固件实际 info 为 12 字节 `"DEVICE/ROOT" + NUL`。因此
  `kbase` 及所有下游值（`kver`、`PIN/VERIFY`、`PIN/TOKEN`、`PIN/ENC`、
  `PIN/ENC2`、`OATH/KEYS`、`EF_KEY_DEV`、容器根密钥）均与真实设备不一致，
  表现为用户 PIN 正确、`picokey creds list` 正常，但 `verify_pin` 与
  `derive_keydev` 失败。
- 已审计其余常量：`PIN/VERIFY`(10)、`PIN/TOKEN`(9)、`PIN/ENC`(7)、
  `PIN/ENC2`(8)、`OATH/KEYS`(9)、`SLIP-0022`(9)、`Encryption key`(14)、
  `hmac-secret`(11)、`largeBlobKey`(12)、`resident`(8) 均无长度含 NUL
  问题；容器标签使用 `sizeof(label)-1`。本次只需修正 `DEVICE/ROOT`。
- 受影响测试：
  - `tests/test_flash_crypto.py`：硬编码向量 `KBASE_HEX`、`VERIFIER_HEX`、
    `SESSION_PIN_HEX`、`OATH_KEY_HEX`、`EF_PIN_HEX`、`CBC_CT_HEX`、
    `KEYDEV_V2_HEX`、`KEYDEV_V1_HEX`、`KEYDEV_F1_HEX`、
    `OATH_SECURE_HEX` 依赖旧 kbase；`_ref_kenc2`、
    `test_fixed_uid_and_reference_constants` 也直接写死 `b"DEVICE/ROOT"`。
    其余常量（`PIN16`、旧格式 `DOUBLE_HASH_PIN_HEX`、`ENV25/ENV21`、
    `RESIDENT_ID`、`LBK/HMAC`、`PRIV_VECTORS` 等）只依赖固定
    PIN/UID/KEYDEV/seed，不随 kbase 改变。
  - `tests/test_oath_extract.py`：`KBASE` 与注释使用 `b"DEVICE/ROOT"`；
    改用显式 12 字节后，由 `KBASE` 构造的 OATH 容器 fixture 自动一致，
    `test_derive_constants_are_independent` 会交叉校验
    `fc.derive_kbase`。
- 真实备份相关测试只做 `--structure-only`/结构断言，不读取 PIN；分别由
  `PICOKEY_FLASH_TEST_BIN` 控制，未设置时自动跳过。

## 方案

1. 在 `flash_crypto.py` 把 `_HKDF_INFO_DEVICE_ROOT` 改为
   `b"DEVICE/ROOT\x00"`，并在常量注释及 `derive_kbase` docstring 中说明：
   固件 `mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)` 的长度包含字面量结尾
   NUL，故是 12 字节而非 11 字节，禁止去掉 `\x00`。不改变函数签名与调用方。
2. 测试侧不复制被测模块的常量值作为唯一依据，而是在测试中显式定义
   `b"DEVICE/ROOT\x00"` 并继续使用测试自有的独立 HKDF/HMAC/AES 参考实现，
   按固件公式重算所有受影响硬编码向量：
   - 先由新 info 得 `kbase`，再得 `kver`、verifier、session、OATH key；
   - 用新 `kbase` 做 AES-256-CBC（无 padding，iv=`serial_hash[:16]`）加密
     固定 `KEYDEV` 得到新 `CBC_CT_HEX`；`KEYDEV_F1_HEX = "01" + CBC_CT`；
   - 用固定 nonce 与新 `session`/`kbase` 按 V1(`PIN/ENC`) 与
     V2(`PIN/ENC2`, ikm=`kbase||session`) 重算 `KEYDEV_V1/V2`；
   - 用固定 nonce 与新 OATH key、`kbase` 重算 `OATH_SECURE`；
   - 不得通过“跑当前实现再抄输出”来更新向量（避免同源循环）。
3. 增加回归断言：`_HKDF_INFO_DEVICE_ROOT == b"DEVICE/ROOT\x00"`、长度为
   12、以 `\x00` 结尾；`derive_kbase` 与独立 RFC 5869 实现（显式带 NUL）
   一致且与旧的无 NUL 结果不同。
4. 更新 `docs/FLASH-EXTRACT.md` 中 kbase 公式为
   `info=b"DEVICE/ROOT\x00"`，注明固件 `"DEVICE/ROOT"` 字面量长度 12
   包含结尾 NUL，避免后续读者误删。
5. 执行全量离线测试、两份真实备份只读结构测试与敏感信息检查后，按白名单
   提交；通过已登录 `gh` 的 GitHub Git Data API 非强制发布到 `origin main`
   （发布前确认远端 main 仍为父提交，绝不覆盖远端新提交）；重装本机
   `uv tool` 并校验安装环境常量与 CLI 可用。

## 任务卡

### T1 修正 DEVICE/ROOT info 并重算/加固测试

- 依赖：无
- 文件：`src/picokey_tools/flash_crypto.py`、
  `tests/test_flash_crypto.py`、`tests/test_oath_extract.py`
- 内容：
  - `flash_crypto.py`：`_HKDF_INFO_DEVICE_ROOT = b"DEVICE/ROOT\x00"`；在
    常量处与 `derive_kbase` docstring 注明固件传入长度 12 包含结尾 NUL
    （`mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)`），不可去掉 `\x00`。
  - `tests/test_flash_crypto.py`：定义显式 12 字节测试常量（如
    `DEVICE_ROOT_INFO = b"DEVICE/ROOT\x00"`），替换 `_ref_kenc2` 与
    `test_fixed_uid_and_reference_constants` 中的旧 `b"DEVICE/ROOT"`；
    用测试自有独立 HKDF/HMAC/AES 参考实现按固件公式重算并更新
    `KBASE_HEX`、`VERIFIER_HEX`、`SESSION_PIN_HEX`、`OATH_KEY_HEX`、
    `EF_PIN_HEX`、`CBC_CT_HEX`、`KEYDEV_V2_HEX`、`KEYDEV_V1_HEX`、
    `KEYDEV_F1_HEX`、`OATH_SECURE_HEX`；保持 `KEYDEV_HEX`、
    `OATH_PLAIN_HEX`、`PIN16_HEX`、容器/派生向量不变。新增回归断言：
    模块常量等于 `b"DEVICE/ROOT\x00"`、`len == 12` 且末尾为 `\x00`；
    `derive_kbase` 等于独立参考实现（显式 NUL）且不等于旧无 NUL 结果。
  - `tests/test_oath_extract.py`：`KBASE = _hkdf_sha256(SERIAL_HASH,
    b"NO-OTP", b"DEVICE/ROOT\x00", 32)`，更新注释；确保
    `test_derive_constants_are_independent` 交叉校验通过。
  - 不修改其他测试文件，不改动任何函数签名或非 DEVICE/ROOT 常量。
- 验收：
  ```bash
  PYTHONPATH=src UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest tests.test_flash_crypto tests.test_oath_extract -v
  ```
  预期：全部 `OK`。
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' python -c "
  import hashlib, hmac
  from picokey_tools import flash_crypto as fc
  sh = hashlib.sha256(bytes.fromhex('0102030405060708')).digest()
  prk = hmac.new(b'NO-OTP', sh, hashlib.sha256).digest()
  t_new = hmac.new(prk, b'DEVICE/ROOT\x00' + b'\x01', hashlib.sha256).digest()
  t_old = hmac.new(prk, b'DEVICE/ROOT' + b'\x01', hashlib.sha256).digest()
  assert fc._HKDF_INFO_DEVICE_ROOT == b'DEVICE/ROOT\x00'
  assert len(fc._HKDF_INFO_DEVICE_ROOT) == 12
  assert fc.derive_kbase(sh) == t_new and fc.derive_kbase(sh) != t_old
  "
  ```
  预期：退出码 0，无输出。
  ```bash
  grep -Fq '_HKDF_INFO_DEVICE_ROOT = b"DEVICE/ROOT\x00"' src/picokey_tools/flash_crypto.py
  ! grep -RIn 'b"DEVICE/ROOT",' tests/test_flash_crypto.py tests/test_oath_extract.py
  git diff --check -- src/picokey_tools/flash_crypto.py tests/test_flash_crypto.py tests/test_oath_extract.py
  ```
  预期：均退出 0，无输出。
- 边界：不要改 `PIN/VERIFY`、`OATH/KEYS` 等其他 HKDF 常量；不要修改
  `containers.py`/`flash_extract.py`/`oath_extract.py`；不要为了通过测试而
  用被测函数生成硬编码向量；不要打印或写入真实 PIN/secret/备份。

### T2 更新离线原理文档

- 依赖：无
- 文件：`docs/FLASH-EXTRACT.md`
- 内容：将“设备身份 → kbase”公式更新为
  `kbase = HKDF-SHA256(salt=b"NO-OTP", ikm=serial_hash, info=b"DEVICE/ROOT\x00", len=32)`，
  并说明固件调用 `mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)`，长度 12
  包含字面量结尾 NUL（`\x00`）。检查同一文档没有其他旧的无 NUL 公式。
  不写真实 PIN、真实备份路径、secret、设备 UID，不改历史计划文件，不改
  `README.md`（无该公式）。
- 验收：
  ```bash
  grep -Fq 'info=b"DEVICE/ROOT\x00"' docs/FLASH-EXTRACT.md
  grep -Fq '12' docs/FLASH-EXTRACT.md && grep -Eq 'NUL|\\x00' docs/FLASH-EXTRACT.md
  ! grep -Fq 'info=b"DEVICE/ROOT",' docs/FLASH-EXTRACT.md
  ! grep -nE '/home/|PICOKEY_FLASH_PIN=|BEGIN [A-Z ]*PRIVATE KEY' docs/FLASH-EXTRACT.md
  git diff --check -- docs/FLASH-EXTRACT.md
  ```
  预期：均退出 0；输出中仅命中 NUL/12 相关说明，无敏感内容。
- 边界：不要改其他文档、脚本或源码；不要在文档中写入真实备份文件名以外的
  本机绝对路径或任何凭据。

### T3 全量验证、敏感检查与提交

- 依赖：T1、T2
- 文件：无（仅运行验证与 git 操作；不修改工作树；提交白名单为
  `src/picokey_tools/flash_crypto.py`、`tests/test_flash_crypto.py`、
  `tests/test_oath_extract.py`、`docs/FLASH-EXTRACT.md`、
  `docs/plans/fix-kbase-nul.md`）
- 内容：
  - 先确认工作树改动仅限白名单，且未跟踪的
    `docs/plans/guangmao-reverse-report.md`、`docs/reports/` 未被加入暂存区。
  - 不设置 `PICOKEY_FLASH_TEST_BIN` 跑完整离线测试（真实备份用例应跳过）。
  - 分别用两份真实备份（`$HOME/picokey-flash-20261216-145429.bin` 与
    `$HOME/picokey-flash-20261217-091643.bin`）设置
    `PICOKEY_FLASH_TEST_BIN` 跑完整测试；测试仅做只读结构断言，不输入
    PIN、不输出 payload/secret。若任一备份特定结构断言失败，记录失败项，
    不得削弱测试或提交真实备份。
  - 执行 `git diff --check`、敏感信息与备份文件检查。
  - 显式 `git add` 上述 5 个白名单文件后提交（不 amend）；记录新提交 SHA 与
    父提交 SHA，确认父提交为 `1747180c0cfd522abfd4969b1eba45045ad00da3`。
- 验收：
  ```bash
  env -u PICOKEY_FLASH_TEST_BIN PYTHONPATH=src \
    UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -v
  ```
  预期：全部 `OK`，真实备份用例 skipped。
  ```bash
  for b in "$HOME/picokey-flash-20261216-145429.bin" "$HOME/picokey-flash-20261217-091643.bin"; do
    test -f "$b"
    PICOKEY_FLASH_TEST_BIN="$b" PYTHONPATH=src \
      UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
      uv run --no-project --python 3.12 --with 'cryptography>=41' \
      python -m unittest discover -s tests -v
  done
  ```
  预期：两份备份各跑一次均全部 `OK`，4 个 `RealBackup*` 用例实际执行通过。
  ```bash
  git diff --check
  ! grep -RInE 'PICOKEY_FLASH_PIN=|/home/[[:alnum:]_-]+/picokey-flash' \
      src tests README.md scripts/install.sh pyproject.toml \
      docs/FLASH-EXTRACT.md docs/BACKUP.md
  ! grep -RInE 'picokey-flash-20[0-9]{6}-[0-9]{6}' \
      src tests README.md scripts/install.sh pyproject.toml \
      docs/FLASH-EXTRACT.md docs/BACKUP.md
  ! git ls-files '*.bin' '*.uf2' '*.sha256'
  ```
  预期：均退出 0。
  ```bash
  git add src/picokey_tools/flash_crypto.py tests/test_flash_crypto.py \
    tests/test_oath_extract.py docs/FLASH-EXTRACT.md docs/plans/fix-kbase-nul.md
  test "$(git diff --cached --name-only | sort)" = "$(printf '%s\n' \
    docs/FLASH-EXTRACT.md docs/plans/fix-kbase-nul.md \
    src/picokey_tools/flash_crypto.py tests/test_flash_crypto.py \
    tests/test_oath_extract.py | sort)"
  git commit -m "fix(flash-extract): match firmware DEVICE/ROOT HKDF info NUL"
  test "$(git rev-parse HEAD^)" = "1747180c0cfd522abfd4969b1eba45045ad00da3"
  git show --stat --oneline HEAD
  ```
  预期：提交成功、父提交正确，提交只包含白名单 5 个文件；未跟踪的无关
  `docs/plans/guangmao-reverse-report.md`、`docs/reports/` 仍未提交。
- 边界：不要 `git add -A`/`git add .`；不要 amend；不要提交任何 `.bin`、
  `docs/plans/guangmao-reverse-report.md`、`docs/reports/`；不要在命令或
  输出中打印 PIN；不要修改测试来迁就失败。

### T4 发布到 origin main 并重装 uv tool

- 依赖：T3
- 文件：无（仅远端发布与本地 `uv tool` 重装；不修改仓库文件）
- 内容：
  - 发布前校验：`HEAD` 父提交与远端 `main` 当前 SHA 均必须为
    `1747180c0cfd522abfd4969b1eba45045ad00da3`；若远端已前进，立即停止，
    绝不覆盖远端新提交。
  - 因 `git push` 可能被工具层拒绝，使用已登录 `gh` 的 GitHub Git Data API
    等价发布到 `origin main`：对本次提交的 5 个文件逐个
    `POST repos/<slug>/git/blobs` 创建 blob；以父提交 tree 为 `base_tree`
    `POST repos/<slug>/git/trees`；`POST repos/<slug>/git/commits` 创建
    tree 为上述 tree、`parents=[父提交SHA]`、消息与 T3 提交一致的 commit；
    `PATCH repos/<slug>/git/refs/heads/main` 更新 ref 且 `force=false`。
    `<slug>` 从 `git remote get-url origin` 解析（应为
    `xiaofami/picokey-mini-tools`）。
  - 发布后通过 `gh api` 校验远端 main SHA 等于本地 `HEAD`、远端 commit
    tree SHA 等于本地 `HEAD^{tree}`；如可 fetch，再校验 `origin/main` 等于
    `HEAD`。
  - 重装本机 uv tool 使 `~/.local/bin/picokey-flash-extract` 使用修复版本：
    `UV_DEFAULT_INDEX=... uv tool install --python 3.12 --force "$PWD"`。
    校验安装环境模块常量等于 `b"DEVICE/ROOT\x00"` 且长度为 12；用安装后的
    CLI 对两份真实备份执行 `--structure-only --json`，确认 schema 正常。
  - 真实 PIN 提取由用户在本地交互验证（修复后运行
    `picokey-flash-extract <backup>` 或 `diag_pin.py`；`diag_pin.py` 使用已
    安装包，重装后即可验证）。助手不获取或输入 PIN，不把提取结果写入仓库。
- 验收：
  ```bash
  test "$(git rev-parse HEAD^)" = "1747180c0cfd522abfd4969b1eba45045ad00da3"
  SLUG=$(git remote get-url origin | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##')
  test "$(gh api "repos/$SLUG/git/ref/heads/main" --jq .object.sha)" = "$(git rev-parse HEAD^)"
  ```
  发布前预期：退出码 0；不满足则停止。
  ```bash
  test "$(gh api "repos/$SLUG/git/ref/heads/main" --jq .object.sha)" = "$(git rev-parse HEAD)"
  test "$(gh api "repos/$SLUG/git/commits/$(git rev-parse HEAD)" --jq .tree.sha)" = "$(git rev-parse HEAD^{tree})"
  ```
  发布后预期：退出码 0。
  ```bash
  UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv tool install --python 3.12 --force "$PWD"
  ENV_PY=$(head -1 "$HOME/.local/bin/picokey-flash-extract" | sed 's/^#!//')
  "$ENV_PY" -c "from picokey_tools.flash_crypto import _HKDF_INFO_DEVICE_ROOT as i; assert i == b'DEVICE/ROOT\x00' and len(i) == 12"
  for b in "$HOME/picokey-flash-20261216-145429.bin" "$HOME/picokey-flash-20261217-091643.bin"; do
    "$HOME/.local/bin/picokey-flash-extract" --structure-only --json "$b" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["schema"]=="picokey-flash-extract/structure/1"'
  done
  ```
  预期：均退出码 0，无报错；仅使用只读 `--structure-only`，不输入 PIN。
- 边界：不要 `git push --force`；不要用 API 覆盖远端已变化的 `main`；不要
  重装/提交真实备份；不要替用户输入 PIN 或记录 PIN；不要修改仓库文件。

## 测试策略

- 单元：T1 针对 `test_flash_crypto.py` 与 `test_oath_extract.py`，用测试侧
  独立 RFC 5869 HKDF/HMAC/AES 参考实现重算固定向量，并断言新常量 12 字节
  含 NUL、与旧无 NUL 结果不同；覆盖 kbase/verifier/session/OATH/keydev
  V1/V2/format 0x01/secure OATH 全链路。
- 集成：T3 全量 `unittest discover -s tests -v`，不设置
  `PICOKEY_FLASH_TEST_BIN` 时真实备份用例自动跳过；设置两份真实备份环境变量
  时只做只读结构测试（不涉及 PIN/secret 输出）。T4 用安装后的 CLI 对两份
  备份跑 `--structure-only --json`。
- 手工验证（用户本地，不作为唯一验收）：重装后用户交互运行
  `picokey-flash-extract` 或 `diag_pin.py` 输入正确 PIN，确认 `verify_pin`
  通过、`derive_keydev` 成功并导出 resident/OATH；错误 PIN 应退出码 2。
  不要把 PIN 或导出内容写入仓库/shell 历史。

## 风险

- **测试向量同源循环**：若直接用修复后的实现输出更新硬编码常量，会掩盖
  其他错误；必须用测试内独立参考实现按固件公式重算，并保留独立交叉断言。
- **真实备份结构差异**：两份备份的凭据数量/容器类型可能不同；若新增备份的
  结构断言失败，应报告具体失败项而非削弱测试；不得把备份加入仓库。
- **远端并发更新**：发布前必须确认远端 main 仍等于父提交，并使用
  `force=false`；若远端前进，停止并人工合并，不覆盖。
- **uv tool 重装路径**：若 `~/.local/bin/picokey-flash-extract` shebang 非
  直接 python 路径，需用 `uv tool dir` 定位环境解释器校验常量；重装失败时
  旧版本仍可用，不影响备份文件。
- **历史文档残留**：`docs/plans/flash-extract.md` 保留旧公式（历史计划），
  不作为现行文档；现行文档 `docs/FLASH-EXTRACT.md` 已更新。
- **敏感信息**：提交前检查防止把真实备份路径/文件名/PIN/私钥带入仓库；
  真实备份测试仅设置 `PICOKEY_FLASH_TEST_BIN` 且只输出结构。

## 回滚

- 代码/文档回滚：对发布后的修复提交创建新的 revert 提交（不要 force-push
  或改写远端历史），恢复 `_HKDF_INFO_DEVICE_ROOT = b"DEVICE/ROOT"` 与对应
  测试向量/文档；重新 `uv tool install --python 3.12 --force "$PWD"` 安装
  回滚版本。
- 备份文件从未被修改；回滚工具版本不影响备份内容。
- 若仅需排查，可保留修复提交并在临时工作树/独立环境中对比旧值，不修改
  用户真实备份与 PIN。
