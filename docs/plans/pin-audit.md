# 离线 PIN 暴力破解演示/审计工具（picokey-pin-audit）

## 目标

新增一个**仅本地、只读、离线**的 C11 命令行工具 `picokey-pin-audit`，用于在用户**自己的** Pico FIDO 8.2 RP2040 备份镜像上演示/审计 7 位纯数字 PIN 的离线暴力破解速度：

- 输入 RP2040 2 MiB 整片 Flash 备份 `.bin`，只读打开；不修改备份、不连接设备、不访问网络、不写任何输出文件。
- 从 phy marker 读取 8 字节 UID，计算 `serial_hash=SHA256(uid)`，并校验 magic/版本/CRC32。
- 遍历 data 池记录链表找到 `EF_PIN`（FID=0x1080），仅支持 35 字节新格式：
  `[0]=retries|flags`、`[1]=pin_length`、`[2]=1`、`[3:35]=verifier`。
- 自动按 `pin_length`（1..18）搜索 `10^pin_length`，按定宽前导零十进制格式化候选 PIN；支持 `--threads`、`--start`/`--end`、`--quiet`、`--help`、`--version`。
- 内嵌紧凑 SHA-256 / HMAC-SHA256 / HKDF-SHA256，**零外部依赖**；pthread 多线程按区间分片；C11 atomics 做进度/停止标志。
- 预计算固定 key 的 HMAC ipad/opad midstate，减少每候选压缩次数；在 x86_64 且运行时支持 `sha_ni` 时启用 SHA-NI 加速，否则回退纯标量实现。
- 找到后 stdout 仅输出一行 `FOUND PIN: <定宽数字>` 并退出 `0`；耗尽退出 `2`；参数/格式/IO 错误退出 `1`；Ctrl-C 默认退出 `130`。
- `scripts/install.sh` 在存在 `cc` 时编译并安装到 `~/.local/bin/picokey-pin-audit`；提供独立构建脚本 `scripts/build-pin-audit.sh`。
- 新增完全离线、使用合成 fixture 的 `tests/test_pin_audit.py`；新增 `docs/PIN-AUDIT.md`，更新 `README.md`、`docs/FLASH-EXTRACT.md` 与安装提示。
- 最终全量测试、敏感检查、显式提交并**非 force** 发布到 `origin main`，重装本机二进制并验证 `--help`。

## 非目标

- 不连接设备、不写回 Flash、不修改/恢复备份、不重置 PIN、不访问网络。
- 不读取或输出备份中的 passkey/OATH/secret；工具只输出找到的 PIN（本身为敏感信息）。
- 不实现 34 字节 legacy `EF_PIN` 暴力破解；遇到时明确报错退出 `1`，可作为后续需求。
- 不修改现有 `picokey-flash-extract` 的 Python 解析/提取逻辑与退出码语义；只在文档中补充安全警示链接。
- 不新增 Python/C 第三方依赖、不改 `pyproject.toml` 运行时依赖、不升级依赖、不改 CI 工作流。
- 不在仓库、测试、文档、日志或提交中写入任何真实 PIN、真实 UID、真实备份路径/文件名、secret 或私钥；**不运行本工具针对用户真实备份**，真实速度验证由用户本地执行。
- 不在自动化测试中做完整 7 位遍历；7 位基准仅在显式环境变量 `PICOKEY_PIN_AUDIT_BENCH=1` 时运行，默认跳过。

## 现状与约束

### 只读确认的仓库/环境状态

- 仓库：`/home/pico/picokey-mini-tools`，git 分支 `main`，`main...origin/main` 同步；当前 `HEAD` 为
  `f146bdfe2a87c71864e603ca2744a48153f02dcd`（`Wait for manual BOOTSEL entry in flash scripts`）。
- 工作树已有未跟踪文件：`docs/plans/guangmao-reverse-report.md`、`docs/reports/`；**不得提交**，也不得纳入本次白名单。
- 技术栈：Python >= 3.11，`hatchling`，测试使用标准库 `unittest`；离线测试命令：
  `PYTHONPATH=src uv run --no-project --python 3.12 --with 'cryptography>=41' python -m unittest discover -s tests -v`。
- 仓库无 `AGENTS.md`；`README.md` 为文档入口；`.gitignore` 已忽略 `*.bin`、`*.uf2`、`*.sha256`、`out/`。
- 本机构建环境（只读确认）：Linux x86_64，CPU 为 Hygon C86-3G，16 个逻辑处理器（8 核 16 线程），`/proc/cpuinfo` flags 含 `sha_ni`；`/usr/bin/cc` 存在（系统为 GCC alternatives，另有 `gcc-9`/`gcc-10`，未发现 `clang`）。计划中测试均按“无 `cc` 则 skip”处理，不依赖固定编译器路径。
- 当前没有第三方依赖的 C 工具；本工具为单文件 C11 + pthread + 可选 SHA-NI intrinsics。

### 已确认的格式与密码学公式（实现必须严格一致）

- phy marker：文件 offset `0x100000`，24 字节 `<QHH8sI`：
  - bytes `0:8` 小端字节为 `b"SYEKOCIP"`（uint64 数值 `0x5049434f4b455953`）；
  - bytes `8:10` version LE u16，必须为 `1`；
  - bytes `10:12` flags LE u16；
  - bytes `12:20` UID 8 字节；
  - bytes `20:24` CRC32 LE u32，为前 20 字节的标准 CRC-32（等价 Python `zlib.crc32(prefix20) & 0xffffffff`）。
- `serial_hash = SHA256(uid)`。
- `EF_PIN` 在 data 池链表；2 MiB 布局（XIP base `0x10000000`）：
  - `end_flash=0x10200000`、`end_rom_pool=0x101ffff4`、`start_rom_pool=0x101fbff4`、
    `end_data_pool=0x101fbfec`（文件 offset `0x1fbfec` 处 8 字节哨兵：next LE u32 + 0）、
    `start_data_pool=0x10100000`（文件 offset `0x100000`）；
  - 记录头 12 字节：`next` LE u32、`prev` LE u32、`fid` LE u16、`len16` LE u16；
    `len16==0xffff` 时紧接 `len32` LE u32，payload 从 `+16` 开始，否则从 `+12` 开始；
  - 指针为物理地址，文件 offset = `ptr - 0x10000000`；需做范围/链长校验并防环；按链表从最新到旧取第一个 `fid==0x1080` 的记录。
- `EF_PIN` payload：只接受 35 字节，`payload[2]==1`，`pin_length=payload[1]` 必须在 `1..18`；`verifier=payload[3:35]`。34 字节或其他长度、版本字节非 1、长度越界均报错退出 `1`。
- PIN 公式（**注意 `DEVICE/ROOT` 的 12 字节 info 包含结尾 NUL**）：
  - `pin16 = SHA256(PIN_bytes)[:16]`（PIN 为定宽 ASCII 数字，**不附带 NUL**）；
  - `kbase = HKDF-SHA256(salt=b"NO-OTP", ikm=serial_hash, info=b"DEVICE/ROOT\x00" (12 字节), len=32)`；
  - `kver = HMAC-SHA256(kbase, pin16)`；
  - `verifier = HKDF-SHA256(salt=serial_hash, ikm=kver, info=b"PIN/VERIFY" (10 字节), len=32)`，len=32 即单个 HMAC 展开块 `T1=HMAC(PRK, info||0x01)`。
- 合成 fixture 可复用 `tests/synth.py` 的 `TEST_UID=0102030405060708`、`make_flash_image`；测试中 verifier 用测试侧独立 Python `hashlib`/`hmac` 参考实现计算，避免与 C 实现同源循环；不得使用 `tests/import_kit.py` 或真实设备值。

### 性能设计要点

- 每候选需要 SHA-256 压缩块：PIN 摘要 1 块；`HMAC(kbase,pin16)` 用预计算 kbase ipad/opad midstate 后 2 块；HKDF extract `HMAC(serial_hash,kver)` 用预计算 serial_hash midstate 后 2 块；HKDF expand `HMAC(PRK, PIN/VERIFY||0x01)` 4 块；合计约 9 块/候选。
- 标量 SHA-256 压缩函数与可选 SHA-NI 压缩函数共用上层 HMAC/HKDF 逻辑；`HMAC`/SHA-256 内部需支持从预计算 midstate 继续并正确累计总长度（含已消耗的 64 字节块）。
- 运行时探测：x86_64 下用编译器 CPU 特性检测（如 `__builtin_cpu_supports("sha")` 且检查 `ssse3`/`sse4.1`），对 SHA-NI 函数用 target attribute，避免在无 SHA-NI 的 CPU 上执行非法指令；非 x86 或编译期 `-DPIN_AUDIT_DISABLE_SHANI` 强制标量。
- 线程：每线程连续区间分片；每线程维护本地候选计数，按批次原子汇总到全局进度；每约 256 个候选检查一次 `_Atomic stop`；找到时仅胜出线程写入 found 索引并 release 置 stop，join 后由主线程打印；主线程每约 0.5 秒向 stderr 打印进度/速率/ETA。
- 候选生成使用定宽数字 odometer 自增（避免每候选整数除法的格式化开销）；仅在找到时格式化输出。

## 方案

### 工具接口

- 用法：`picokey-pin-audit [OPTIONS] BACKUP.bin`
- 选项：
  - `--threads N`：工作线程数，默认在线 CPU 数（`sysconf(_SC_NPROCESSORS_ONLN)`），校验范围 `1..256`；若搜索区间候选数少于线程数可按区间自然缩减。
  - `--start N`、`--end N`：十进制无符号整数，闭区间 `[start,end]`，按 `pin_length` 定宽前导零解释；默认 `0 .. 10^pin_length-1`；需校验 `start<=end` 且不超过上界，溢出/非法退出 `1`。用于区间测试与续跑。
  - `--quiet`：关闭 stderr 进度与完成摘要（错误仍输出 stderr；找到结果仍写 stdout）。
  - `--help`：输出用法、选项、退出码，退出 `0`。
  - `--version`：输出两行：第一行 `picokey-pin-audit 0.1.0`，第二行 `sha256: sha-ni` 或 `sha256: scalar`，退出 `0`。
- 输出与退出码：
  - 找到：stdout 只输出 `FOUND PIN: <定宽PIN>\n` 并 flush；退出 `0`；不向 stdout/stderr 输出 UID、serial_hash、verifier、payload 或备份路径细节。
  - 耗尽未找到：stdout 为空；退出 `2`。
  - 参数/用法/镜像格式/IO/编译不支持等错误：stderr 输出不含敏感值的错误信息；退出 `1`。
  - Ctrl-C：不自定义信号处理，默认信号终止（shell 记为 `130`）。
- 只读与错误边界：
  - 使用 `open(path, O_RDONLY | O_CLOEXEC)`；检查为普通文件且大小严格等于 `2*1024*1024`；读取/映射只读，绝不使用写模式；不创建任何文件。
  - 解析失败（marker 缺失/CRC 错/版本非 1、大小不对、data 链越界/循环、缺少 `EF_PIN`、legacy 34 字节、格式版本非 1、`pin_length` 非 `1..18`）均给出明确错误并退出 `1`。

### 任务拆分与并行

- 单文件 C 实现分两卡串行：T1 标量核心 + 解析 + 线程/CLI；T2 增加可选 SHA-NI 加速与一致性验收。
- 测试与构建脚本在 T2 之后可并行：{T3, T4}。
- 文档 T5 依赖 T3/T4；最终发布 T6 依赖 T5。
- 不建议使用外部 C 库（OpenSSL 等）以免引入运行时依赖和构建探测复杂度；内嵌 SHA-256 实现可由独立固定向量与 Python 参考实现双重校验。

### 任务卡

#### T1 实现 picokey-pin-audit 标量核心、解析与 CLI

- 依赖：无
- 文件：`tools/picokey-pin-audit.c`
- 内容：
  - 单文件 C11（文件顶部定义 `_POSIX_C_SOURCE 200809L`），实现：SHA-256（支持 midstate 续算）、HMAC-SHA256（含 ipad/opad midstate 预计算）、HKDF-SHA256（len=32 单块展开）、标准 CRC-32。
  - 常量严格为 `NO-OTP`、`DEVICE/ROOT\x00`（12 字节，显式 NUL）、`PIN/VERIFY`；不得误写为 11 字节或无 NUL。
  - 只读打开/校验 2 MiB 镜像：校验 offset `0x100000` marker 的 magic `SYEKOCIP`、version=1、CRC32；解析 UID 得到 `serial_hash` 与 `kbase`；沿 data 池哨兵链表查找 `EF_PIN=0x1080`，支持 legacy/扩展长度记录头，防越界/防环；解析 35 字节新格式，校验 `payload[2]==1`、`pin_length` 1..18；非 35 字节/legacy/非法长度明确报错退出 1。
  - 实现 CLI 参数解析（`--threads`、`--start`、`--end`、`--quiet`、`--help`、`--version`、位置参数 `BACKUP.bin`；未知参数/缺少参数退出 1），固定版本 `0.1.0`；`--version` 第二行输出 `sha256: scalar`。
  - 实现 pthread 多线程区间分片、C11 atomics 停止/进度、定宽前导零十进制候选生成、常量时间比较 verifier、stderr 每约 0.5 秒进度/速率/ETA、`--quiet`、找到/耗尽/错误退出码与 `FOUND PIN:` 输出格式。
  - 不实现 SHA-NI（留给 T2）；保留清晰的 SHA-256 压缩函数接口便于 T2 替换/分派。
  - 错误信息不得包含 PIN、UID、serial_hash、verifier 或 payload 十六进制。
- 验收：
  ```bash
  cc -O3 -std=c11 -pthread -Wall -Wextra -Werror \
    tools/picokey-pin-audit.c -o /tmp/picokey-pin-audit-t1
  test -x /tmp/picokey-pin-audit-t1
  /tmp/picokey-pin-audit-t1 --help >/tmp/picokey-pin-audit-help.txt
  grep -q -- '--threads' /tmp/picokey-pin-audit-help.txt
  grep -q -- '--start' /tmp/picokey-pin-audit-help.txt
  /tmp/picokey-pin-audit-t1 --version | grep -qx 'sha256: scalar'
  PYTHONPATH=. python3 - <<'PY'
  import hashlib, hmac, os, subprocess, tempfile
  from tests.synth import TEST_UID, TEST_SERIAL_HASH, make_flash_image
  def hkdf(ikm, salt, info, n=32):
      prk = hmac.new(salt, ikm, hashlib.sha256).digest()
      out, t, i = b"", b"", 1
      while len(out) < n:
          t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
          out += t; i += 1
      return out[:n]
  def verifier(pin, sh):
      p16 = hashlib.sha256(pin.encode()).digest()[:16]
      kb = hkdf(sh, b"NO-OTP", b"DEVICE/ROOT\x00")
      kv = hmac.new(kb, p16, hashlib.sha256).digest()
      return hkdf(kv, sh, b"PIN/VERIFY")
  pin = "007"
  sh = hashlib.sha256(TEST_UID).digest()
  assert sh == TEST_SERIAL_HASH
  payload = bytes([8, len(pin), 1]) + verifier(pin, sh)
  img = make_flash_image([(0x9999, b"decoy"), (0x1080, payload), (0x1081, b"other")])
  with tempfile.TemporaryDirectory() as d:
      path = os.path.join(d, "synthetic.bin")
      with open(path, "wb") as f: f.write(img)
      before = hashlib.sha256(open(path, "rb").read()).hexdigest()
      cp = subprocess.run(["/tmp/picokey-pin-audit-t1", path, "--quiet"], capture_output=True, text=True, timeout=30)
      after = hashlib.sha256(open(path, "rb").read()).hexdigest()
      assert before == after
      assert cp.returncode == 0, (cp.returncode, cp.stderr)
      assert cp.stdout == f"FOUND PIN: {pin}\n", repr(cp.stdout)
      assert cp.stderr == "", repr(cp.stderr)
      miss = subprocess.run(["/tmp/picokey-pin-audit-t1", path, "--quiet", "--start", "8", "--end", "99"], capture_output=True, text=True, timeout=30)
      assert miss.returncode == 2 and miss.stdout == "", (miss.returncode, miss.stdout, miss.stderr)
      bad = subprocess.run(["/tmp/picokey-pin-audit-t1", path, "--start", "9", "--end", "3"], capture_output=True, text=True, timeout=30)
      assert bad.returncode == 1
  print("T1 OK")
  PY
  ```
  预期：编译无警告；帮助含选项；`--version` 第二行为 `sha256: scalar`；合成 `007` 找到且退出 0、stdout 仅 `FOUND PIN: 007`、stderr 为空；区间耗尽退出 2；非法区间退出 1；镜像 SHA-256 前后一致。
- 边界：不要实现 SHA-NI（T2）；不要修改其他文件；不要读取/写入任何真实备份路径；不要把 PIN/UID/verifier 打进错误或进度日志。

#### T2 增加可选 SHA-NI 加速并交叉验证

- 依赖：T1
- 文件：`tools/picokey-pin-audit.c`
- 内容：
  - 增加 SHA-256 压缩函数的 SHA-NI 实现（x86_64 + 支持 `<immintrin.h>` 时，用 target attribute 限定 `sha,sse4.1,ssse3`），运行时探测 CPU 支持后启用；非 x86 或探测失败回退标量。
  - 支持编译期 `-DPIN_AUDIT_DISABLE_SHANI` 强制标量；`--version` 第二行反映实际后端（`sha256: sha-ni` 或 `sha256: scalar`）。
  - 保持算法常量、midstate 逻辑、CLI 输出/退出码与 T1 完全一致；确保 SHA-NI 实现正确处理字节序与大端/小端消息调度，且无未使用函数/类型警告（非 x86 下也不产生 `-Werror` 失败）。
  - 若 SHA-NI 在当前编译器（GCC 9/10）或运行时无法稳定通过一致性验证，则保留运行时探测失败即标量回退，并在代码注释说明；不得牺牲标量路径正确性。
- 验收：
  ```bash
  cc -O3 -std=c11 -pthread -Wall -Wextra -Werror \
    tools/picokey-pin-audit.c -o /tmp/picokey-pin-audit-shani
  cc -O3 -std=c11 -pthread -Wall -Wextra -Werror -DPIN_AUDIT_DISABLE_SHANI \
    tools/picokey-pin-audit.c -o /tmp/picokey-pin-audit-scalar
  /tmp/picokey-pin-audit-scalar --version | grep -qx 'sha256: scalar'
  /tmp/picokey-pin-audit-shani --version | grep -qE '^sha256: (sha-ni|scalar)$'
  PYTHONPATH=. python3 - <<'PY'
  import hashlib, hmac, os, subprocess, tempfile
  from tests.synth import TEST_UID, TEST_SERIAL_HASH, make_flash_image
  def hkdf(ikm, salt, info, n=32):
      prk = hmac.new(salt, ikm, hashlib.sha256).digest()
      out, t, i = b"", b"", 1
      while len(out) < n:
          t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
          out += t; i += 1
      return out[:n]
  def verifier(pin, sh):
      p16 = hashlib.sha256(pin.encode()).digest()[:16]
      kb = hkdf(sh, b"NO-OTP", b"DEVICE/ROOT\x00")
      kv = hmac.new(kb, p16, hashlib.sha256).digest()
      return hkdf(kv, sh, b"PIN/VERIFY")
  pin = "0123"
  sh = hashlib.sha256(TEST_UID).digest(); assert sh == TEST_SERIAL_HASH
  payload = bytes([8, len(pin), 1]) + verifier(pin, sh)
  img = make_flash_image([(0x1080, payload)])
  with tempfile.TemporaryDirectory() as d:
      path = os.path.join(d, "synthetic.bin")
      open(path, "wb").write(img)
      outs = []
      for b in ["/tmp/picokey-pin-audit-shani", "/tmp/picokey-pin-audit-scalar"]:
          cp = subprocess.run([b, path, "--quiet", "--threads", "4", "--start", "100", "--end", "150"], capture_output=True, text=True, timeout=30)
          assert cp.returncode == 0 and cp.stdout == f"FOUND PIN: {pin}\n" and cp.stderr == "", (b, cp.returncode, cp.stdout, cp.stderr)
          outs.append(cp.stdout)
      assert outs[0] == outs[1]
  print("T2 OK")
  PY
  ```
  预期：两种编译均无警告；`DISABLE_SHANI` 明确 scalar；正常构建在本机显示 `sha256: sha-ni`（或安全回退 scalar）；两后端均找到 `0123` 且输出一致。
- 边界：不要修改 CLI 语义或输出格式；不要引入运行时外部库；不要削弱标量回退；不要改动其他文件。

#### T3 新增离线 unittest（合成 fixture）

- 依赖：T2
- 文件：`tests/test_pin_audit.py`
- 内容：
  - 模块级编译辅助：查找 `cc`（可 fallback `gcc`），编译 `tools/picokey-pin-audit.c` 到临时目录（`tempfile.TemporaryDirectory`/`atexit` 清理，禁止输出到仓库）；若找不到编译器或编译失败则所有用例通过 `unittest.skipUnless`/`skipTest` 跳过，并在 skip 原因中说明（不打印编译输出中的敏感信息，本项目无敏感值）。
  - 测试侧独立参考实现（仅标准库 `hashlib`/`hmac`/`struct`/`zlib`）构造合成 35 字节 `EF_PIN` 与 2 MiB 镜像：固定非真实 UID 使用 `tests/synth.py` 的 `TEST_UID`（`0102030405060708`），固定合成 PIN 如 `"0123"`（含前导零）、`"0007"` 等；不引用 `tests/import_kit.py`、不使用真实 PIN/UID/备份路径；可加入 decoy 记录验证链表遍历。
  - 覆盖断言：
    1. 找到含前导零的合成 PIN：退出 0，stdout 精确为 `FOUND PIN: <pin>\n`，`--quiet` 时 stderr 为空；stdout/stderr 不含 UID/serial_hash/verifier/payload 十六进制或额外字段。
    2. 耗尽（`--start`/`--end` 排除 PIN）退出 2，stdout 为空；尽管理论上不输出敏感内容。
    3. 区间包含 PIN 时 `--start`/`--end` 生效；`--threads 1` 与 `--threads 4` 结果一致；非法区间（start>end、越界、非数字、负数）退出 1。
    4. 错误镜像：错误文件大小（非 2 MiB）、空文件、magic 错误、CRC 错误、缺少 `EF_PIN`、legacy 34 字节 `EF_PIN`、新格式版本字节非 1、`pin_length=0`、`pin_length=19`，均退出 1，stderr 非空且不含 verifier/UID 十六进制。
    5. 只读：记录运行前后镜像 bytes SHA-256 与 `st_mtime_ns` 不变；运行目录内不产生新文件（在独立临时目录仅放镜像）。
    6. `--help`、`--version` 退出 0 且包含关键选项/版本行。
    7. 可选 7 位基准测试 `test_synthetic_seven_digit_benchmark`：仅当环境变量 `PICOKEY_PIN_AUDIT_BENCH=1` 时执行，否则 `skipTest`；构造合成 7 位 PIN（如 `"9999999"` 或固定合成值），运行默认线程与 `--threads 1`（用于对比），断言找到、退出 0、stderr 进度格式正常，打印耗时与速率（纯合成数据，不输出真实信息）。CI 默认不执行该项，耗时受控。
  - 不修改现有测试文件；不新增依赖。
- 验收：
  ```bash
  env -u PICOKEY_PIN_AUDIT_BENCH PYTHONPATH=src \
    UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest tests.test_pin_audit -v
  cc -O3 -std=c11 -pthread -Wall -Wextra -Werror \
    tools/picokey-pin-audit.c -o /tmp/picokey-pin-audit-t3
  git diff --check -- tests/test_pin_audit.py
  ```
  预期：全部用例实际执行通过（本机有 `cc`，不应被 skip；如环境确实无编译器才允许 skip），可选 7 位基准显示 skipped；编译无警告；`git diff --check` 无输出。
- 边界：不要在测试中写真实 PIN/UID/备份路径；不要访问网络/设备；不要把测试二进制或镜像写入仓库；不要降低断言以迁就失败。

#### T4 安装脚本与独立构建脚本

- 依赖：T2
- 文件：`scripts/install.sh`、`scripts/build-pin-audit.sh`
- 内容：
  - 新增 `scripts/build-pin-audit.sh`（bash，`set -euo pipefail`）：默认输出到 `$ROOT/out/picokey-pin-audit`（`out/` 已在 `.gitignore`），可接受第一个参数作为输出路径；`CC=${CC:-cc}`；使用 `-O3 -std=c11 -pthread -Wall -Wextra` 编译 `tools/picokey-pin-audit.c`；若找不到编译器或编译失败返回非零并给出简短提示；设置可执行位。
  - 修改 `scripts/install.sh`：在安装其余脚本后增加步骤——若 `command -v cc`（或 `${CC:-cc}` 可执行）存在，调用 `scripts/build-pin-audit.sh` 构建到 `$ROOT/out/picokey-pin-audit` 并用 `install -m 0755` 安装到 `$HOME/.local/bin/picokey-pin-audit`；无 `cc` 或构建失败时打印警告并继续（不破坏既有安装流程）。在末尾安装完成提示中增加 `picokey-pin-audit --help` 与离线审计警示说明（不含任何真实敏感值）。
  - 不改变原有 `uv tool install`、`picokey-phy/oath/flash` 安装行为；不新增依赖；不修改 CI。
- 验收：
  ```bash
  bash -n scripts/install.sh scripts/build-pin-audit.sh
  test -x scripts/build-pin-audit.sh
  tmp=$(mktemp -d)
  scripts/build-pin-audit.sh "$tmp/picokey-pin-audit"
  "$tmp/picokey-pin-audit" --version | head -1 | grep -q '^picokey-pin-audit '
  "$tmp/picokey-pin-audit" --help | grep -q -- '--threads'
  grep -Fq 'build-pin-audit.sh' scripts/install.sh
  grep -Fq 'picokey-pin-audit' scripts/install.sh
  grep -Fq '.local/bin/picokey-pin-audit' scripts/install.sh
  git diff --check -- scripts/install.sh scripts/build-pin-audit.sh
  ```
  预期：`bash -n` 无输出退出 0；构建脚本可执行并能产出可运行二进制；`install.sh` 含构建/安装/提示逻辑；diff 检查通过。
- 边界：不要执行会修改系统 `apt` 的操作；不要在本卡运行完整 `install.sh`（最终 T6 再做本机重装）；不要修改 `pyproject.toml` 或安装其他文件。

#### T5 文档与安全警示链接

- 依赖：T3、T4
- 文件：`docs/PIN-AUDIT.md`、`README.md`、`docs/FLASH-EXTRACT.md`
- 内容：
  - 新增 `docs/PIN-AUDIT.md`，至少包含：
    - 定位：仅限自有备份的本地离线安全审计/演示；不连接设备、不写入备份、不访问网络。
    - 风险原理：RP2040 无 OTP/硬件密钥保护、固件 KDF 仅 SHA-256/HMAC/HKDF（相对慢 KDF 极快）、7 位纯数字 PIN 熵约 `23.25 bit`（`10^7` 空间）、备份 `.bin`/`.uf2` 或导出 JSON 泄露即可离线验证/爆破；旧备份不会因设备修改 PIN 自动失效。
    - 用法与输出/退出码：`picokey-pin-audit [--threads N] [--start N] [--end N] [--quiet] BACKUP.bin`；`FOUND PIN:` 输出为敏感信息；退出码 `0/1/2/130`；只支持 35 字节新格式 `EF_PIN`，legacy 明确报错。
    - 安装/构建：`scripts/install.sh`（存在 `cc` 时安装至 `~/.local/bin/picokey-pin-audit`）与 `scripts/build-pin-audit.sh`。
    - 实测性能表：仅使用**合成** 7 位 PIN fixture、在明确注明机器环境（如 Linux x86_64、16 逻辑线程、`sha_ni` 支持情况）下测得，列出不同线程数（例如默认线程与 `--threads 1`）的速率 `pins/s` 与总耗时/ETA 说明；注明不是用户真实备份、不含真实 PIN/UID/备份路径。数据来自 T3 的 `PICOKEY_PIN_AUDIT_BENCH=1` 运行结果。
    - 安全处置建议：使用足够长/随机且非纯数字的 PIN（在固件支持范围内）；备份加密保管、限制访问；怀疑泄露时重置设备并重新注册 passkey/TOTP，同时清理旧备份；不要公开备份/导出/日志。
  - 更新 `README.md`：功能列表新增 `picokey-pin-audit` 一条；快速开始/安全章节补充 RP2040 离线备份 PIN 保护不足、仅限自有备份授权审计的警示，并链接 `docs/PIN-AUDIT.md`；如需要更新离线测试说明中“有 `cc` 时会编译 C 工具测试，否则跳过”的描述（保持与 CI 实际一致）。
  - 更新 `docs/FLASH-EXTRACT.md` 安全注意事项：将“不会尝试暴力破解 PIN”改为“本提取工具本身不做暴力破解；同仓库的 `picokey-pin-audit` 可在自有备份上离线审计 7 位数字 PIN 强度，详见 `docs/PIN-AUDIT.md`”，并强调旧备份泄露风险。
  - 所有文档均不得写真实 PIN、真实 UID、真实备份路径/带时间戳的真实备份文件名、secret/私钥。
- 验收：
  ```bash
  test -f docs/PIN-AUDIT.md
  grep -Fq 'docs/PIN-AUDIT.md' README.md
  grep -Fq 'PIN-AUDIT.md' docs/FLASH-EXTRACT.md
  grep -Fq '23' docs/PIN-AUDIT.md
  grep -Fq '10^7' docs/PIN-AUDIT.md
  grep -Eq 'pins/s|PIN/s' docs/PIN-AUDIT.md
  grep -Fq 'picokey-pin-audit --help' scripts/install.sh
  ! grep -RInE '/home/|PICOKEY_FLASH_PIN=|picokey-flash-20[0-9]{6}-[0-9]{6}|BEGIN [A-Z ]*PRIVATE KEY' \
      docs/PIN-AUDIT.md README.md docs/FLASH-EXTRACT.md scripts/install.sh scripts/build-pin-audit.sh \
      tools/picokey-pin-audit.c tests/test_pin_audit.py
  git diff --check -- README.md docs/FLASH-EXTRACT.md docs/PIN-AUDIT.md scripts/install.sh
  PICOKEY_PIN_AUDIT_BENCH=1 PYTHONPATH=src \
    UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest tests.test_pin_audit -v
  ```
  预期：文档存在且含关键数字/性能表/安全建议；README 与 FLASH-EXTRACT 链接正确；敏感正则无命中；benchmark 在合成 7 位 fixture 上通过（超时建议控制在 120 秒内）并产出性能数据与文档记录一致。
- 边界：不要在文档中写真实备份文件名/路径/PIN/UID/secret；不要修改历史计划文件；不要修改源码逻辑；不要运行真实备份。

#### T6 全量验证、显式提交、非 force 发布、本机重装

- 依赖：T5
- 文件：无（仅验证、git 提交/发布、本机安装；提交白名单：`tools/picokey-pin-audit.c`、`tests/test_pin_audit.py`、`scripts/build-pin-audit.sh`、`scripts/install.sh`、`docs/PIN-AUDIT.md`、`README.md`、`docs/FLASH-EXTRACT.md`、`docs/plans/pin-audit.md`）
- 内容：
  - 确认工作树改动仅限白名单；未跟踪的 `docs/plans/guangmao-reverse-report.md`、`docs/reports/` 不得加入暂存区；不得提交任何 `.bin`/`.uf2`/`.sha256`/测试临时二进制。
  - 不设置任何真实备份环境变量（保持 `PICOKEY_FLASH_TEST_BIN` 未设置、`PICOKEY_PIN_AUDIT_BENCH` 未设置），运行全量离线测试。
  - 编译告警检查（`-Wall -Wextra -Werror`）、`bash -n`、合成 7 位 benchmark（可选，仅合成）与敏感信息检查；验证工具仅用 `--help`/`--version`，绝不运行针对用户真实备份。
  - 显式 `git add` 白名单 8 个文件（含计划文件）后提交（不 amend），记录新提交 SHA 与父提交 SHA（父提交应为 `f146bdfe2a87c71864e603ca2744a48153f02dcd`）。
  - 发布到 `origin main`：先校验远端 `main` SHA 等于本地 `HEAD^`（父提交）；因 `git push` 可能受限，使用已登录 `gh` 的 GitHub Git Data API 等价发布：逐个 `POST repos/<slug>/git/blobs`、以父提交 tree 为 `base_tree` 创建 tree、创建父为 `HEAD^` 的 commit、`PATCH repos/<slug>/git/refs/heads/main` 且 `force=false`；`<slug>` 从 `git remote get-url origin` 解析，绝不 force/覆盖远端新提交。
  - 发布后校验远端 `main` SHA 等于本地 `HEAD`、远端 commit tree 等于本地 `HEAD^{tree}`。
  - 重装本机 `~/.local/bin/picokey-pin-audit`：运行 `PICOKEY_SKIP_APT=1 PICOKEY_SKIP_PICOTOOL=1 UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" ./scripts/install.sh`（若完整安装因环境限制失败，至少用 `scripts/build-pin-audit.sh "$HOME/.local/bin/picokey-pin-audit"` 重装二进制并说明原因），确认 `~/.local/bin/picokey-pin-audit --help` 与 `--version` 正常。
  - 真实备份测试留给用户本地执行；助手不获取真实 PIN，不针对真实备份运行。
- 验收：
  ```bash
  env -u PICOKEY_FLASH_TEST_BIN -u PICOKEY_PIN_AUDIT_BENCH PYTHONPATH=src \
    UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    uv run --no-project --python 3.12 --with 'cryptography>=41' \
    python -m unittest discover -s tests -v
  ```
  预期：全部 `OK`，真实备份/7 位基准用例 skipped。
  ```bash
  cc -O3 -std=c11 -pthread -Wall -Wextra -Werror tools/picokey-pin-audit.c -o /tmp/picokey-pin-audit-final
  bash -n scripts/install.sh scripts/build-pin-audit.sh
  git diff --check
  ! grep -RInE '/home/|PICOKEY_FLASH_PIN=|picokey-flash-20[0-9]{6}-[0-9]{6}|BEGIN [A-Z ]*PRIVATE KEY' \
      tools tests/test_pin_audit.py scripts/build-pin-audit.sh scripts/install.sh \
      docs/PIN-AUDIT.md docs/plans/pin-audit.md README.md docs/FLASH-EXTRACT.md
  ! git ls-files '*.bin' '*.uf2' '*.sha256'
  ```
  预期：编译无警告；`bash -n` 与敏感/备份检查均退出 0。
  ```bash
  git add tools/picokey-pin-audit.c tests/test_pin_audit.py scripts/build-pin-audit.sh \
    scripts/install.sh docs/PIN-AUDIT.md README.md docs/FLASH-EXTRACT.md docs/plans/pin-audit.md
  test "$(git diff --cached --name-only | sort)" = "$(printf '%s\n' \
    docs/FLASH-EXTRACT.md docs/PIN-AUDIT.md docs/plans/pin-audit.md README.md \
    scripts/build-pin-audit.sh scripts/install.sh tests/test_pin_audit.py \
    tools/picokey-pin-audit.c | sort)"
  git commit -m "feat: add offline PIN audit demo for backup security warning"
  test "$(git rev-parse HEAD^)" = "f146bdfe2a87c71864e603ca2744a48153f02dcd"
  git show --stat --oneline HEAD
  ```
  预期：提交成功，父提交正确，只包含白名单 8 个文件；未跟踪的 `docs/plans/guangmao-reverse-report.md`、`docs/reports/` 仍未提交。
  ```bash
  SLUG=$(git remote get-url origin | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##')
  test "$(gh api "repos/$SLUG/git/ref/heads/main" --jq .object.sha)" = "$(git rev-parse HEAD^)"
  # 以上通过后再用 gh Git Data API force=false 发布
  test "$(gh api "repos/$SLUG/git/ref/heads/main" --jq .object.sha)" = "$(git rev-parse HEAD)"
  test "$(gh api "repos/$SLUG/git/commits/$(git rev-parse HEAD)" --jq .tree.sha)" = "$(git rev-parse HEAD^{tree})"
  ```
  预期：发布前远端 main 等于父提交；发布后远端 main 与本地 HEAD 一致，远端正 tree 与本地 `HEAD^{tree}` 一致。
  ```bash
  PICOKEY_SKIP_APT=1 PICOKEY_SKIP_PICOTOOL=1 \
    UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}" \
    ./scripts/install.sh
  test -x "$HOME/.local/bin/picokey-pin-audit"
  "$HOME/.local/bin/picokey-pin-audit" --help >/dev/null
  "$HOME/.local/bin/picokey-pin-audit" --version
  ```
  预期：安装成功，本机命令可执行，`--help` 退出 0，`--version` 正常输出。
- 边界：不要 `git add -A`/`git add .`；不要 amend；不要 force push 或覆盖远端已前进的 `main`；不要提交未跟踪的无关计划/报告或任何备份/二进制；不要运行工具针对真实备份；不要在命令输出/日志中打印真实 PIN/UID/secret。

## 测试策略

- **单元**（T3）：`tests/test_pin_audit.py` 独立参考实现构造合成 Flash（含前导零 PIN），覆盖找到、耗尽、区间/线程、帮助/版本、错误镜像/缺失 EF_PIN/legacy/非法长度与格式、只读 hash/mtime/目录不新增文件、输出无额外敏感字段；编译失败或无编译器时 skip。T1/T2 各含最小行为自检与编译告警检查。
- **加密交叉验证**：测试侧 Python `hashlib/hmac` 独立计算 `kbase`、`kver`、`verifier`，显式 `DEVICE/ROOT\x00` 12 字节；与 C 实现结果通过找到合成 PIN 间接断言；T2 额外比较 SHA-NI 与标量构建输出一致。
- **集成/性能**：默认 CI 仅跑 4 位合成 fixture（快速）；7 位合成基准通过 `PICOKEY_PIN_AUDIT_BENCH=1` 显式启用，不进入默认 CI；文档表格记录本机合成实测速率/耗时，不声称真实设备/真实备份结果。
- **构建**：`cc -O3 -std=c11 -pthread -Wall -Wextra -Werror`；`bash -n`；`scripts/build-pin-audit.sh` 输出到临时路径验证；安装脚本仅做语法/构建脚本验证，T6 再实际重装本机。
- **手工验证（用户本地，不作为唯一验收）**：用户在自己的真实备份上本地运行 `~/.local/bin/picokey-pin-audit <backup.bin>`（可选 `--threads`/`--quiet`），输出 PIN 属敏感信息，不要留存日志/截图/公开分享；助手不执行该步骤。

## 风险

- **密码学常量/字节序错误**：`DEVICE/ROOT\x00` 为 12 字节含 NUL、`PIN/VERIFY` 10 字节、PIN 不加 NUL、HKDF len=32 仅单块 T1；通过测试侧独立 Python 参考实现与合成 fixture 交叉验证；错误会使找到失败。
- **SHA-NI 正确性与可移植性**：不同 CPU/编译器可能不支持或 intrinsics 语义出错；必须运行时探测 + 标量回退 + `PIN_AUDIT_DISABLE_SHANI` 交叉验证；在无 SHA-NI/非 x86 环境不得崩溃或 `-Werror` 失败；若无法确保一致性，保留标量实现即可满足性能预期（7 位约 9×10^7 个压缩块，多线程标量仍可在可接受时间完成）。
- **性能不达预期/进度原子开销**：每候选无锁/批量原子更新，避免全局原子竞争；基准仅在合成 7 位 fixture 测量；CI 不跑 7 位避免超时。
- **敏感信息泄露**：工具 stdout 的 PIN、错误日志、测试 fixture、文档、计划、提交均不得包含真实 PIN/UID/备份路径/secret；固定使用 `tests/synth.py` 的非真实 UID 与合成 PIN；不运行真实备份；提交前跑敏感正则与备份文件检查。
- **镜像格式差异**：工具严格校验 2 MiB、marker offset `0x100000`/magic/版本/CRC、data 池链；真实备份若 marker 损坏或使用旧格式会退出 1，不猜测/不改写；legacy 34 字节明确不支持。
- **范围/溢出**：`pin_length` 限制 1..18，`10^18` 在 `uint64_t` 范围；`--start`/`--end` 严格解析并检查上界；区间闭区间语义写入帮助与文档。
- **发布冲突**：用 gh Data API 非 force 发布，发布前必须校验远端 `main` 等于本次父提交；若远端已前进则停止并人工处理；绝不覆盖远端新提交。
- **install.sh 回归**：编译失败/无 `cc` 时仅警告继续，不中断原有 uv tool/脚本安装；`bash -n` 与独立构建脚本验收；T6 实际重装验证 `--help`。

## 回滚

- 代码/文档：对本次提交创建新的 revert 提交（禁止 force-push/改写远端历史），移除工具、测试、构建/安装改动及文档警示链接；重新安装旧的 `uv tool`（如需要）并删除 `~/.local/bin/picokey-pin-audit`。
- 备份安全：本工具全程只读，回滚不影响任何备份文件或设备状态；备份哈希在测试中验证前后一致。
- 若发布后发现敏感信息误入（理论上不应发生）：立即停止分发、按仓库历史清理流程处理并提醒用户轮换/重置受影响的 PIN/凭据（注意旧备份不会因设备改 PIN 自动失效）。
- 若仅需排查性能，可保留提交并在临时目录用 `scripts/build-pin-audit.sh` 构建测试，不修改仓库与真实备份。
