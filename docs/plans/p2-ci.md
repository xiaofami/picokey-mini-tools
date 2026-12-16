# 修复 Flash 提取 P2 问题并新增离线 CI 测试工作流

## 目标

续做 `docs/plans/flash-extract.md` 报告中建议的可选改进：

1. **P2-1 退出码语义修正**：`picokey-flash-extract` 在 `verify_pin` 已成功、但 `EF_KEY_DEV` 密文损坏/解密校验失败（`derive_keydev` 抛出 `InvalidPinError` 或其它 `FlashCryptoError`）时，不再返回退出码 `2`（PIN 错误），而是返回 `4`（密文/容器损坏或解密校验失败）。PIN 校验本身失败仍返回 `2`。同步更新测试与 `docs/FLASH-EXTRACT.md` 退出码说明。
2. **P2-2 禁止跨 generation 混合对象**：resident（`containers.py`）与 OATH（`oath_extract.py`）读取容器对象时，仅当 current（较新 generation）manifest 中**存在**该对象 descriptor 但读取/unseal 失败时，才回退到旧的有效 manifest；若 current manifest **缺少**该对象，则直接返回 `None`/抛出缺失对象错误，不得使用旧 generation 中的同名对象。更新 T3/T4 相关测试。
3. **P2-3 拒绝输出到符号链接**：`-o/--output` 写入时使用 `O_NOFOLLOW` 或等价 `lstat` 检查，拒绝写入符号链接（不创建、不截断、不修改链接目标），返回非零退出码并补测试。
4. **新增 GitHub Actions 离线测试工作流** `.github/workflows/tests.yml`：在 `push`/`pull_request`/`workflow_dispatch` 时用 `ubuntu-latest` + `uv` + Python 3.11/3.12 + `cryptography>=41` 运行全部离线单元测试，不依赖真实备份/设备，不提交真实备份，启用 uv 缓存。
5. **更新文档并发布**：更新 `README.md` 与 `docs/FLASH-EXTRACT.md`，完成全量回归、敏感信息检查，提交并发布到 `origin main`（`git push` 被工具层拒绝时使用已登录 `gh` 的 GitHub Git Data API 等价发布）。

## 非目标

- 不改变 `flash_crypto.py` 的异常类型/接口（保留 T2 既有 `InvalidPinError` / `CryptoError` 行为和测试）。
- 不做无关重构、不升级依赖、不修改技术栈、不改 `pyproject.toml`、不引入新运行时依赖。
- 不修改现有 `.github/workflows/build-firmware.yml`。
- 不实现新的提取功能、不支持新的固件格式、不改变 JSON schema。
- 不提交工作区现有无关未跟踪文件：`docs/plans/guangmao-reverse-report.md`、`docs/reports/`；不提交任何真实 `.bin`/`.uf2`/`.sha256`/PIN/密钥/凭据。
- 不改写/强推已有提交，不 `amend` 历史提交。

## 现状与约束

- 仓库当前在 `main` 分支，HEAD 为 `8db740e11721e02bc41dc51a0a64a365308ebb20`（`Add offline Flash credential extractor`），`origin` 为 `https://github.com/xiaofami/picokey-mini-tools.git`，git 用户名/邮箱已配置。
- 项目：Python >= 3.11，`hatchling` 构建，包位于 `src/picokey_tools/`；依赖 `fido2==2.3.0`、`cryptography>=41`。无 pytest/lock 文件，统一使用标准库 `unittest` + `uv run --no-project` 临时环境。
- 现有离线测试命令约定：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -v
  ```
  真实备份测试由 `PICOKEY_FLASH_TEST_BIN` 控制，未设置时自动 skip，CI 不会依赖真实备份。
- 现有工作流只有 `.github/workflows/build-firmware.yml`，尚无测试工作流。
- 现有 `.gitignore` 已忽略 `.venv/`、`out/`、`__pycache__/`、`*.pyc`、`*.uf2`、`*.bin`、`*.sha256`、`*.log`。
- 相关源码现状：
  - `src/picokey_tools/flash_crypto.py`：`InvalidPinError` 继承 `FlashCryptoError`；`verify_pin` 校验失败和 `derive_keydev` 中 PIN 包装 GCM 解密/校验失败都会抛 `InvalidPinError`（`derive_keydev` 损坏密文也走此异常）。T2 测试 `tests/test_flash_crypto.py` 已断言这些异常类型，不能改其语义。
  - `src/picokey_tools/flash_extract.py`：
    - `_extract_credentials` 中 `verify_pin` 的 `InvalidPinError` 映射 `EXIT_BAD_PIN(2)`；随后 `derive_keydev` 的 `InvalidPinError` 也错误映射为 `EXIT_BAD_PIN(2)`（约 483–489 行）；resident/OATH 提取处的 `InvalidPinError` 也映射为 `EXIT_BAD_PIN(2)`（约 493–502 行）。
    - `_write_output` 使用 `os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)`，未禁止符号链接（约 638–667 行）。
  - `src/picokey_tools/containers.py`：`_extract_slot_credential` 内部 `read_object` 遍历按 generation 降序排列的 `valid_manifests`；当前 manifest 中 `manifest.find(object_type, 0)` 返回 `None` 时 `continue`，会继续读旧 manifest（约 1529–1564 行），导致跨 generation 混合对象。
  - `src/picokey_tools/oath_extract.py`：`_read_oath_object` 同样在 current manifest 缺少对象时 `continue` 到旧 manifest（约 520–566 行）。
  - 现有相关测试：`tests/test_containers.py` 的 `ResidentExtractionTests`（`test_generation_selects_newer_manifest_slot`、`test_equal_generation_manifests_rejected`、`test_legacy_provider_root_fallback` 等）；`tests/test_oath_extract.py` 的 `OathContainerTests`（`test_newer_manifest_generation_selected`、`test_corrupt_newer_manifest_falls_back_to_older_valid`、`test_same_generation_two_manifests_rejected` 等）；`tests/test_flash_extract_cli.py` 的 `ErrorCodeTests` / `OutputFileAndStructureTests`。
  - 文档：`docs/FLASH-EXTRACT.md` 的“退出码”表与“离线原理”“安全注意事项”；`README.md` 的 GitHub Actions / 离线提取说明。
- 环境约束：`git push` 可能被工具权限层拒绝；`gh` 已登录。工作区存在无关未跟踪文件 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`，禁止加入提交。

## 方案

### 关键取舍

1. **P2-1 只改 CLI 错误映射，不改 `flash_crypto` 异常类型**：`flash_crypto.derive_keydev` 在“错误 PIN”与“密文损坏”都可能抛 `InvalidPinError`，但调用方在 `verify_pin` 成功后已经确认 PIN 正确，因此此时任何 keydev 解密失败都应归类为退出码 `4`。保持 `flash_crypto.py` 不变可确保 T2 的异常类型/固定向量测试不回归。
2. **P2-2 明确 current 语义**：以 `valid_manifests[0]`（按 generation 降序的第一个有效 manifest）为 current。若 current `find()` 未找到对象 descriptor，resident 直接返回 `None`、OATH 直接抛出缺失对象错误；只有 current 找到 descriptor 但 record 缺失/越界/unseal 失败时，才遍历其余旧的有效 manifest 中同样包含该 descriptor 的候选。这样不会把旧 generation 的对象混入新 generation 的容器。
3. **P2-3 原子拒绝符号链接**：在 `_write_output` 打开前先用 `os.lstat` 检查路径若存在且 `stat.S_ISLNK` 则直接报错；同时 `os.open` 标志在平台提供 `os.O_NOFOLLOW` 时追加该标志，消除 TOCTOU 窗口（无 `O_NOFOLLOW` 的平台依赖前面的 lstat 检查）。退出码沿用 IO 错误 `1`。
4. **CI 复用现有测试约定**：工作流不安装项目完整依赖（离线测试不需要 `fido2`），直接用 `uv run --no-project --python <ver> --with 'cryptography>=41'` 并按 `PYTHONPATH=src` 运行 `unittest discover -s tests -v`；矩阵 `3.11`/`3.12`，`fail-fast: false`，缓存 `~/.cache/uv`（key 基于 OS/Python/pyproject）。
5. **文档与实现分卡**：源码卡不碰 docs/README，文档卡统一更新，避免并行写冲突；最终发布卡只做验证与提交发布，且显式 `git add` 白名单文件，避免误提交无关未跟踪文件。

## 任务卡

### T1 修复 P2-1 退出码映射与 P2-3 输出符号链接拒绝

- 依赖：无
- 文件：`src/picokey_tools/flash_extract.py`、`tests/test_flash_extract_cli.py`
- 内容：
  - `_extract_credentials`：保留 `verify_pin` 阶段的 `InvalidPinError` → `EXIT_BAD_PIN(2)`（PIN 验证失败）；`verify_pin` 成功之后，`derive_keydev` 抛出的 `InvalidPinError` 以及 `FlashCryptoError` 统一映射为 `EXIT_CORRUPT(4)`（消息只含结构/原因，不含 PIN、keydev、密文）。同时将 `extract_resident_credentials` / `extract_oath` 中 `fc.InvalidPinError` 的兜底映射从 `2` 改为 `4`（因为此时 PIN 已通过，失败只能归为凭据/密文/设备密钥不匹配）。错误文案不要使用“PIN 错误”误导；保持 `main()` 不打印异常对象和敏感值。
  - `_write_output`：在 `os.open` 前用 `os.lstat` 检查目标路径，若存在且为符号链接则抛出 `CliError`（退出码 `EXIT_ERROR=1`，清晰中文/英文原因均可，不泄露内容）；`os.open` 的 flags 增加 `getattr(os, "O_NOFOLLOW", 0)`；保持已有 `0600` 强制权限、`O_TRUNC` 行为与 stdout 不重复输出。若 `O_NOFOLLOW` 不可用，lstat 检查仍生效。
  - `tests/test_flash_extract_cli.py` 新增测试：
    1. 正确 PIN + 篡改 `EF_KEY_DEV`（GCM tag 或密文中字节）的合成备份：调用 `main(["--json", "--pin-env", PIN_ENV, path])` 返回退出码 `4`，stdout 为空，stderr 不含 `CORRECT_PIN`、原始/篡改密文 hex、keydev hex、secret/私钥值；同时保留现有错误 PIN 返回 `2` 的测试通过。
    2. `-o` 指向符号链接（链接到已存在目标文件）：返回退出码 `1`，stdout 为空，目标文件内容未被修改，符号链接仍存在；可再覆盖 dangling symlink 场景（目标不存在）。
  - 不改 `flash_crypto.py`；不改变其它退出码与 JSON schema。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_flash_extract_cli.py' -v
  git diff --check
  ```
  预期 `OK`（含新增退出码 4 与符号链接测试），`git diff --check` 无输出。
- 边界：不要改 `flash_crypto.py`、`containers.py`、`oath_extract.py`、文档；不要修改/新增真实备份文件；不要放宽 `--output` 的 `0600` 权限。

### T2 修复 P2-2 resident 跨 generation 对象回退

- 依赖：无
- 文件：`src/picokey_tools/containers.py`、`tests/test_containers.py`
- 内容：
  - 修改 `_extract_slot_credential` 内 `read_object(object_type)` 逻辑：`valid_manifests` 已按 generation 降序排列，取 `current_manifest = valid_manifests[0]`；若 `current_manifest.find(object_type, 0)` 为 `None`，立即返回 `None`（不再向旧 manifest 查找）；若 current 存在 descriptor，则先尝试 current（检查 `record_id <= 0xFFFF`、record 存在、`unseal_record` 成功），仅当 current 读取/unseal 失败时，再尝试其余旧的有效 manifest 中包含同一 `object_type` descriptor 的候选；全部失败时保留并抛出最后一次错误（错误消息含 slot/fid/object_type，不含密文/密钥）。
  - 不要改变 `_select_resident_manifest_state` 的 legacy provider 根回退顺序、manifest HMAC 校验、同 generation 拒绝逻辑。
  - `tests/test_containers.py` 新增测试（可复用 `build_resident_container` 与 `_combine_bundles`）：
    1. 较新 generation manifest（如 generation=2, manifest_slot=1）**缺少**某个对象（例如 `OBJECT_CREDENTIAL` 或 `OBJECT_RP_ID_HASH`），较旧 generation manifest（generation=1）完整：断言 `extract_resident_credentials` 抛出 `ContainerIntegrityError`（不会用旧对象拼出凭据），错误消息不泄露 envelope/keydev/明文。
    2. 较新 generation manifest 包含对象 descriptor，但其对应 record 被篡改导致 unseal 失败；较旧 generation manifest 完整有效：断言回退到旧 manifest 成功并得到旧 `rp_id`（验证“仅 unseal 失败可回退”）。
  - 检查并更新 T3 原有相关测试（`test_generation_selects_newer_manifest_slot`、`test_equal_generation_manifests_rejected`、`test_legacy_provider_root_fallback` 等）确保全部继续通过；如测试构造辅助代码需要可复用的对象子集构造方式，可在本文件内新增局部 helper，不改 `tests/container_kit.py` 的公共行为。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_containers.py' -v
  git diff --check
  ```
  预期 `OK`（含新增跨 generation 缺失对象/回退测试），`git diff --check` 无输出。
- 边界：不要改 `tests/container_kit.py`（除非仅添加不破坏既有接口的可选能力；优先不改）；不要改 `flash_extract.py`、`oath_extract.py`、文档；不要改变 legacy provider 根回退语义。

### T3 修复 P2-2 OATH 跨 generation 对象回退

- 依赖：无
- 文件：`src/picokey_tools/oath_extract.py`、`tests/test_oath_extract.py`
- 内容：
  - 修改 `_read_oath_object`：`valid_manifests` 已按 generation 降序排列；取 current（`valid_manifests[0]`）；若 current `find(object_type, 0)` 为 `None`，立即抛出 `OathRecordError`，消息明确当前 manifest 缺少该对象（含 `slot`、`object_type`，不含 secret/key/密文），不得回退旧 manifest；若 current 存在 descriptor 但 record 缺失/`unseal_record` 失败，才尝试其余旧的有效 manifest 中包含该对象 descriptor 的候选；全部失败时按原格式抛出包含 slot/fid/object_type 的错误。
  - 保持 `_load_oath_manifests` 对损坏 manifest 在加载阶段丢弃并回退旧有效 manifest 的既有行为（`test_corrupt_newer_manifest_falls_back_to_older_valid` 应继续通过），以及同 generation 拒绝、descriptor 布局校验、OATH 根密钥/解密逻辑不变。
  - `tests/test_oath_extract.py` 新增测试：
    1. 较新 generation manifest 缺少 `METADATA` 或 `CREDENTIAL` 对象，较旧 generation manifest 完整：断言 `extract_oath` 抛出 `OathRecordError`（含 slot、缺失 object_type），不会回退旧对象成功；错误消息不含 secret 值。可在测试文件内扩展 `_build_oath_container` 增加可选 `omit_objects` 参数或手工用 `build_pkoc_manifest`/`build_pkor_record` 构造。
    2. 较新 generation manifest 保留对象 descriptor，但其对应 record 被篡改导致 unseal 失败，较旧 generation manifest 完整有效：断言仅在 current unseal 失败后成功回退到旧 manifest 并返回旧账户。
  - 检查并更新 T4 原有相关测试（`test_newer_manifest_generation_selected`、`test_corrupt_newer_manifest_falls_back_to_older_valid`、`test_same_generation_two_manifests_rejected`、`test_corrupt_container_record_rejected_without_leaking`、`test_missing_metadata_or_credential_object_rejected` 等）确保全部通过。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -p 'test_oath_extract.py' -v
  git diff --check
  ```
  预期 `OK`（含新增 OATH 跨 generation 缺失对象拒绝与 unseal 失败回退测试），`git diff --check` 无输出。
- 边界：不要改 `containers.py`、`flash_crypto.py`、`flash_extract.py`、docs；不要改变 OATH legacy TLV 行为；不要打印/泄露 secret。

### T4 新增 GitHub Actions 离线测试工作流

- 依赖：无
- 文件：`.github/workflows/tests.yml`
- 内容：
  - 新建工作流，名称如 `Tests`；触发条件：`push`、`pull_request`、`workflow_dispatch`（不限制分支）；顶层权限 `contents: read`。
  - job 在 `ubuntu-latest` 上运行，使用矩阵 `python-version: ["3.11", "3.12"]`，`fail-fast: false`。
  - 步骤：`actions/checkout@v4`；`astral-sh/setup-uv@v5`（开启缓存，如 `enable-cache: true`，缓存依赖 glob 指向 `pyproject.toml`，并安装指定 Python 版本）；运行全部离线单元测试：
    `PYTHONPATH=src uv run --no-project --python ${{ matrix.python-version }} --with 'cryptography>=41' python -m unittest discover -s tests -v`。
  - 不设置 `PICOKEY_FLASH_TEST_BIN`，不读取真实备份/设备；不提交任何真实备份；不修改现有 `.github/workflows/build-firmware.yml`。
- 验收：
  ```bash
  test -f .github/workflows/tests.yml
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'pyyaml>=6' \
    python -c "import yaml; d=yaml.safe_load(open('.github/workflows/tests.yml', encoding='utf-8')); assert 'on' in d or True; s=open('.github/workflows/tests.yml', encoding='utf-8').read(); assert 'push' in s and 'pull_request' in s and 'workflow_dispatch' in s and 'ubuntu-latest' in s and '3.11' in s and '3.12' in s and 'cryptography>=41' in s and 'unittest discover -s tests' in s and 'PICOKEY_FLASH_TEST_BIN' not in s; assert yaml is not None"
  git diff --check
  ```
  预期命令退出 0，YAML 可解析且关键字段齐全，`git diff --check` 无输出。
  注：`on` 在 PyYAML 1.1 中可能被解析为布尔键，因此脚本用文本断言触发器和关键内容，不依赖 `d['on']`。
- 边界：不要改 `build-firmware.yml`；不要向工作流添加真实备份路径、PIN、secret 或设备依赖；不要新增项目 lock 文件。

### T5 更新 README 与 FLASH-EXTRACT 文档

- 依赖：T1、T2、T3、T4
- 文件：`README.md`、`docs/FLASH-EXTRACT.md`
- 内容：
  - `docs/FLASH-EXTRACT.md`：
    - 更新“退出码”表及说明：`2` 仅表示 PIN 校验失败（`EF_PIN` verifier 不匹配）；`4` 表示已通过 PIN 校验后，`EF_KEY_DEV`/凭据/OATH 容器的密文损坏、密钥不匹配、容器/解密/完整性校验失败（明确包含 `EF_KEY_DEV` GCM 解密/校验失败，不再误报为 PIN 错误）。同步检查“离线原理”中 PIN 错误返回退出码 `2` 的表述，说明 keydev 解密失败为 `4`。
    - 安全注意事项补充 `-o/--output` 拒绝符号链接（不会跟随/覆盖链接目标）。
    - “支持固件与格式” resident/OATH 容器说明补充：双槽 generation 选择仅允许“current manifest 有该对象但 unseal 失败”时回退旧 manifest，不会跨 generation 混合对象。
  - `README.md`：
    - 在 GitHub Actions 相关章节或功能列表中补充 `.github/workflows/tests.yml` 离线单元测试工作流说明（push/PR/手动触发，Python 3.11/3.12，uv + cryptography，不依赖真实备份/设备）。
    - 离线提取安全说明补充 `--output` 拒绝符号链接（可简短一句）。
  - 不要在文档写入真实备份路径、真实 PIN、密钥、secret 或账户名。
- 验收：
  ```bash
  grep -q 'tests.yml' README.md
  grep -q '符号链接' docs/FLASH-EXTRACT.md
  grep -q '退出码' docs/FLASH-EXTRACT.md
  grep -q 'EF_KEY_DEV' docs/FLASH-EXTRACT.md
  ! grep -RInE 'PICOKEY_FLASH_PIN=|/home/pico/picokey-flash' README.md docs/FLASH-EXTRACT.md
  git diff --check
  ```
  预期全部退出 0，`git diff --check` 无输出。
- 边界：不要改源码/测试/工作流；不要写真实敏感信息；不要改动与本需求无关的文档章节。

### T6 全量回归、敏感检查、提交并发布到 origin main

- 依赖：T1、T2、T3、T4、T5
- 文件：无源码改动；允许提交 `docs/plans/p2-ci.md` 与 T1–T5 涉及文件；允许 `git add`/`git commit`/`git push` 或 `gh api`
- 内容：
  - 运行全部离线测试（不设置 `PICOKEY_FLASH_TEST_BIN`，真实备份测试应 skip），确认全绿。
  - 敏感信息检查：确认暂存区只包含预期文件，不包含 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`、任何 `*.bin`/`*.uf2`/`*.sha256`、真实备份路径/PIN/secret/私钥；检查无 `__pycache__` 等被误加。
  - 显式暂存文件：`src/picokey_tools/flash_extract.py`、`src/picokey_tools/containers.py`、`src/picokey_tools/oath_extract.py`、`tests/test_flash_extract_cli.py`、`tests/test_containers.py`、`tests/test_oath_extract.py`、`.github/workflows/tests.yml`、`README.md`、`docs/FLASH-EXTRACT.md`、`docs/plans/p2-ci.md`；不要使用 `git add -A`/`git add .`。
  - 提交（不要 amend），例如提交信息 `Fix flash extract P2 issues and add offline CI tests`。
  - 发布：先尝试 `git push origin main`。若 `git push` 被工具权限层拒绝或失败，使用已登录的 `gh` 的 GitHub Git Data API 等价发布本地提交：
    1. 记录本地 `HEAD` 的 tree、parent、author/committer（含日期）、提交信息；先 `gh api repos/xiaofami/picokey-mini-tools/git/ref/heads/main --jq .object.sha` 确认远端 main 仍等于本次提交的 parent（若不是则停止，不覆盖远端新提交）。
    2. 通过 `gh api` 为该提交修改/新增的文件上传 blobs，基于远端 parent tree 创建新 tree（保证模式/路径一致）；再用 `git/commits` 以相同 parent、tree、author/committer 元数据与 message 创建 commit（若 SHA 与本地 HEAD 一致最好）；最后用 `PATCH repos/xiaofami/picokey-mini-tools/git/refs/heads/main` 更新 ref，`force: false`。
    3. 发布后用 `gh api` 或 `git fetch origin main` 验证远端 main 指向的 tree 与本地 `HEAD^{tree}` 一致（或 SHA 相同），并报告远端 SHA。
  - 不要 `push --force`、不要改写/丢弃历史；不要提交无关未跟踪文件；完成后确认 `git status --short` 只剩预期无关未跟踪项（`docs/plans/guangmao-reverse-report.md`、`docs/reports/`）且不在本次提交中。
- 验收：
  ```bash
  PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -v
  git diff --check
  ! git ls-files | grep -E '\.(bin|uf2|sha256)$' | grep -q .
  ! grep -RInE 'PICOKEY_FLASH_PIN=|/home/pico/picokey-flash' src tests docs/FLASH-EXTRACT.md README.md .github/workflows/tests.yml
  git status --short
  git show --stat --oneline HEAD
  # 发布校验（二者之一成功即可）：
  git rev-parse HEAD
  git ls-remote origin refs/heads/main
  gh api repos/xiaofami/picokey-mini-tools/git/ref/heads/main --jq .object.sha
  ```
  预期：单元测试 `OK`（真实备份测试 skip）；`git diff --check` 无输出；无被跟踪备份文件；敏感路径/PIN 检查无命中；`git show --stat` 只包含预期文件；远端 `origin main` ref 指向本地提交或与其 tree 等价（`git diff origin/main HEAD` 为空）；无关未跟踪文件未被提交。
- 边界：不要提交真实备份/凭据；不要提交 `docs/plans/guangmao-reverse-report.md`、`docs/reports/`；不要 amend/force push；发布失败时保留本地提交并报告远端错误。

## 测试策略

- **单元测试**：全部离线，不依赖设备/真实备份/真实 PIN。T1 覆盖退出码 2 vs 4 与符号链接输出拒绝；T2/T3 覆盖跨 generation 缺失对象拒绝、unseal 失败回退旧 manifest、既有 generation 选择/同 generation 拒绝/legacy 根回退；既有 T2 `test_flash_crypto.py` 保持不变验证异常接口未破坏。
- **集成/全量回归**：`unittest discover -s tests -v` 在 Python 3.11 与 3.12（CI）及本地 Python 3.12 运行，真实备份测试无 `PICOKEY_FLASH_TEST_BIN` 自动跳过。
- **CI 验证**：`.github/workflows/tests.yml` YAML 结构检查 + 触发 push 后由 GitHub Actions 实跑（本环境仅做静态结构校验和本地等价命令运行）。
- **手工验证**：执行者可在临时目录用合成或手工符号链接验证 `-o` 拒绝行为；文档中示例不写真实路径/密钥。

## 风险

1. **P2-2 语义细节**：current manifest 缺少对象时直接失败可能导致“本应可读的新 generation 增量 manifest”失败；这是按上游 `file_object_container_read` 语义和需求要求修正，需确保测试同时覆盖“缺失对象失败”和“descriptor 存在但 unseal 失败回退”，避免过度回退或完全不回退。OATH 加载阶段对损坏 manifest 的回退与读取阶段缺失对象语义要区分清楚。
2. **错误映射回归**：`InvalidPinError` 同时用于 PIN 失败与 keydev 解密失败，必须只在 `verify_pin` 成功后改映射为 `4`，不能改 `flash_crypto` 或把 `verify_pin` 错误也变成 `4`；测试需明确断言错误 PIN 仍为 `2`。
3. **符号链接/TOCTOU**：`O_NOFOLLOW` 平台可用性不同；保留 lstat 检查 + 条件 `O_NOFOLLOW`，测试在 Linux 环境验证目标不被修改。
4. **CI 依赖/缓存**：测试仅需 `cryptography>=41`，不要误引入 `fido2` 或真实备份；`uv` 缓存 key 需包含 `pyproject.toml`/Python 版本，避免跨版本污染。工作流 YAML 的 `on` 键不要用旧版 PyYAML 布尔语义误判。
5. **发布受限**：`git push` 可能被工具权限拒绝；使用 `gh api` Git Data API 发布时需避免覆盖远端新提交（先校验远端 head == parent，`force:false`），且确保暂存区未混入无关未跟踪文件（`docs/plans/guangmao-reverse-report.md`、`docs/reports/`）。
6. **敏感信息**：测试/文档中不得出现真实备份路径、真实 PIN、真实 keydev/secret；新增测试只使用合成 fixture。

## 回滚

- 代码回滚：`git revert <本次提交 SHA>`（无数据库迁移、无持久化格式/schema 变更）；或恢复 `flash_extract.py`、`containers.py`、`oath_extract.py` 到 `8db740e` 并移除 `.github/workflows/tests.yml` 与文档更新。
- 用户侧：如需撤销工作流，只需删除 `.github/workflows/tests.yml`；已生成的符号链接/输出文件不受代码回滚影响（工具本身只读备份，不会写回设备/备份）。
- 发布侧：若远端发布后发现异常，可通过 `git revert` 后正常推送新提交，不强推/不改写历史。
