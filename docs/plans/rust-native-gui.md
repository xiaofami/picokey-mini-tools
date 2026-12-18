# 原生 Rust GUI 全功能重写（替代 picokey-tui）

## 目标

- 用**纯 Rust 原生桌面 GUI** 替代难用的 `picokey-tui`，覆盖当前 Python 工具/TUI 的**全部能力**，达到商业软件级的界面、交互与响应速度。
- **目标机不依赖 Python / uv / Python 运行时**；GUI 全程 Rust，仅允许调用系统 `picotool` 外部二进制做 BOOTSEL 备份/恢复/刷固件（picotool 非 Python）。
- 单机可执行文件 + 跨平台（Linux/macOS/Windows）可构建；中文优先、深浅主题、仪表盘/侧边栏工作区、表格/表单/进度/通知、布局自适应。
- 保持与现有数据格式、KDF 常量和行为语义完全一致，避免同类 bug 重现。

## 非目标

- 不重写 Pico FIDO 固件，不改上游协议，不改现有 Python 工具的源码与发布方式（作为功能参考并存，不删不弃）。
- 不引入 Web GUI / Electron / Qt / Python 绑定；不通过 Python/uv 执行任何业务逻辑。
- 不提交真实备份 `.bin`/`.uf2`/`.sha256`、真实 PIN、secret、设备 UID 到仓库；不把敏感信息放入 argv、日志或持久化配置。
- 不在 CI/无设备环境验证真实硬件交互；真实设备操作由用户本地手工确认。
- 不做无关重构、不升级现有 Python 依赖、不改变现有 JSON schema 语义（只做兼容读取）。

## 现状与约束

### 环境检查摘要（只读调研结论）

| 项目 | 结果 | 影响 |
|---|---|---|
| rustc / cargo | `rustc 1.100.0`、`cargo 1.100.0`，装在 `~/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/`；`~/.cargo/bin` 有 rustup 软链但**不在 PATH** | 全部验收命令前置 `export PATH="$HOME/.cargo/bin:$PATH"`；仅装 `x86_64-unknown-linux-gnu` target |
| crate 缓存 | `~/.cargo/registry` 有 294 个 crate，含 sha2/hmac/hkdf/aes/aes-gcm/cbc/chacha20/poly1305/p256/p384/elliptic-curve/ecdsa/curve25519-dalek/x25519-dalek/serde/serde_json/tokio/thiserror/zeroize/qrcode/hex/base64/url/flate2/crc32fast 等 | 密码学核心可完全离线构建 |
| 缺失的 crate 缓存 | **无** eframe/egui/epaint/hidapi/pcsc/cbor(ciborium)/directories/image/winit/glow | GUI 与设备 I/O crate 需联网拉取；网络可用（见下） |
| 网络 | `curl https://index.crates.io/config.json` → `200`；`cargo search` 可用 | 主方案可 `cargo fetch` 联网拉依赖；离线兜底见风险 |
| 系统库 | `pkg-config libpcsclite` → **missing**；`/usr/include/PCSC` 无；`/usr/include/libudev.h`、`/usr/include/hidapi` 无 | `pcsc`/`hidapi` crate 在本机原生编译会缺头文件，需 T0 决策（装 dev 包或 feature-gate + fake 后端），CI 用 ubuntu `apt install` |
| 磁盘 | `/home` 117G 可用 | 足够放 GUI 依赖树与 target |
| 仓库 | `main` @ `a95183725029db7fb501d8b9e6ca583d59b06548`，与 origin/main 同步；工作区仅两个无关未跟踪文件 `docs/plans/guangmao-reverse-report.md`、`docs/reports/` | 提交时必须显式白名单，`git add -A` 会误带无关文件 |

### GUI 框架选择：**egui / eframe**

- 理由：跨平台、纯 Rust immediate-mode 渲染、无系统 GUI 工具链（不依赖 Qt/GTK/Cocoa SDK）、编译型单二进制、现代精美界面生态（主题、表格、图表、 dock 面板成熟）、社区活跃、易做 headless 单测。与“目标机无 Python”完全契合。
- 取舍：不用 iced（渲染/生态与组件丰富度不如 egui 的 mature widgets）、不用 Qt/GTK 绑定（引入 C++ 工具链与授权/打包复杂度）、不用 WebView/Electron（体积大、非原生）。
- 离线兜底：网络不可用时，先 `cargo vendor` 已缓存 crate；eframe/egui 依赖树必须一次性联网 fetch 后 vendoring 到仓库 `vendor/` 并提交配置（`.cargo/config.toml`）。若连 vendoring 也不可得，退回“已缓存 crate + 自绘 winit/glow 最小 GUI”成本极高，仅作最后手段并需重新评估范围。

### 关键 crate 与用途

| 用途 | crate（新增区分） | 备注 |
|---|---|---|
| GUI | `eframe`, `egui`, `epaint`（**新增**） | 需联网拉取；含 winit/glow 传递依赖 |
| CTAP2 HID | `hidapi`（**新增**，系统 libudev/hidapi）或纯 Rust `hidraw` 后端 | Linux 缺头，feature-gate 隔离 |
| CCID/PCSC | `pcsc` + `pcsc-sys`（**新增**，系统 libpcsclite） | OATH/PHY rescue；本机缺头 |
| KDF/摘要 | `sha2`, `hmac`, `hkdf`, `digest`（已缓存） | SHA-NI 由 `cpufeatures` 自动启用 |
| 对称加密 | `aes`, `aes-gcm`, `cbc`, `cipher`, `chacha20`, `chacha20poly1305`, `poly1305`, `ghash`（多数已缓存） | 容器 GCM/CBC、ChaCha20-Poly1305 |
| 公钥/曲线 | `elliptic-curve`, `p256`, `p384`, `ecdsa`, `sec1`（已缓存） | COSE 公钥、PEM |
| 序列化 | `serde`, `serde_json`（已缓存）；`ciborium` 或 `serde_cbor`（**新增**） | CTAP CBOR + JSON schema；CBOR 也可先手写最小实现避免新依赖 |
| 异步/线程 | `tokio`（已缓存）或 `std::thread` | 设备 I/O、TOTP 倒计时、PIN 审计多线程 |
| 工具 | `directories`（**新增**）, `qrcode`, `hex`, `base32`/`data-encoding`, `zeroize`, `thiserror`/`anyhow`, `crc32fast`, `flate2`（多数已缓存） | 配置路径、二维码、secret 编解码、敏感清零、错误处理 |

### Linux 系统依赖（写入文档）

- Debian/Ubuntu：`sudo apt install libpcsclite-dev pcscd libudev-dev libhidapi-dev`（hidapi 走 libudev 或 libusb 二选一）。
- 运行期：`pcscd` 服务 + `libccid` 并配置 `2e8a:10fe`（沿用 `scripts/setup-ccid.sh` 的语义）；hidraw 设备权限（plugdev/udev 规则）。
- macOS/Windows：用系统框架（IOKit/WinUSB、WinSCard），无需上述 apt 包；`picotool` 需单独安装。

### 数据格式兼容（必须保持）

- 备份：读取现有 `.bin`（RP2040 整片 2 MiB，XIP base `0x10000000`）、`.uf2`、`.sha256`；输出强制 `0600`、拒绝符号链接（`lstat` + `O_NOFOLLOW`）。
- JSON：`picokey-flash-extract/1`（凭据迁移源）与 `picokey-flash-extract/structure/1`（只读结构摘要）字段语义兼容（可选兼容，优先只读）。
- KDF 常量（**避免 fix-kbase-nul bug**）：
  - `kbase = HKDF-SHA256(salt=b"NO-OTP", ikm=SHA256(uid), info=b"DEVICE/ROOT\x00", len=32)`，**info 必须 12 字节含结尾 NUL**，不可写成 11 字节 `b"DEVICE/ROOT"`。
  - 其余常量按字符长度不含 NUL：`PIN/VERIFY`、`PIN/TOKEN`、`PIN/ENC`、`PIN/ENC2`、`OATH/KEYS`、`SLIP-0022`、`Encryption key`、`hmac-secret`、`largeBlobKey`、`resident`。
  - `EF_PIN` 35/34 字节格式、重试掩码 `0x7F`/power cycle `0x80`；`EF_KEY_DEV` `0x01`(CBC)/`0x02`(GCM V1)/`0x03`(GCM V2)/raw32；容器标签用 `sizeof(label)-1`。
- Flash 结构：phy marker（`PICOKEYS` magic、UID、CRC-32，位于 offset `0x100000`）、FID 链表 + 扩展长度头、PKF1/PKO1/PKOC/PKOR 双 generation manifest（HMAC/AES-GCM）、CREDENTIAL ChaCha20-Poly1305、OATH TLV 与 v8.2 PKO1 容器、OATH 密钥与 FIDO PIN 解耦。
- 行为语义：保留现有退出码/状态映射（0/1/2/3/4/130）与中文错误文案；HOTP 只手动推进、TOTP 到期自动刷新；危险操作强确认文本 `RESET`/`BACKUP`/`RESTORE`/`BOOTSEL`。

### Workspace / crate 划分（命令层与 GUI 层分离）

```
Cargo.toml                    # workspace 根，统一 workspace.dependencies
crates/core-crypto/           # 常量、KDF、加密原语、敏感类型、清零、基准
crates/core-flash/            # Flash FS、phy marker、EF_PIN/KEY_DEV、容器、离线提取/导入所需只读解析
crates/core-ctap/             # CTAP2 HID：trait Device + 真实实现 + FakeDevice
crates/core-oath/             # OATH/TOTP/HOTP over PCSC：trait CcidCard + 真实实现 + FakeCard
crates/core-phy/              # EF_PHY TLV read/set/preset/bootsel（trait 隔离）
crates/core-backup/           # 备份/恢复/刷固件（picotool 外部进程）、UF2 生成、离线提取/导入、JSON 兼容
crates/app-gui/               # eframe GUI：主题、仪表盘、工作区、状态机；只依赖 core-*，不依赖 Python
```

- **trait + fake backend**：所有设备访问经 `Device`/`CcidCard`/`PhyBackend`/`PicotoolRunner` trait，GUI 与 core 单测注入 fake，无真实设备可跑。
- **命令层 → GUI 层单向依赖**：core 不引用 egui；GUI 不直接碰协议字节，只调 core 的领域 API 并订阅进度/通知。
- 所有验收命令统一前置：`export PATH="$HOME/.cargo/bin:$PATH"`；用 `cargo` 时若 rustup 软链异常，改用 `$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo`。

## 方案

1. **先立骨架与依赖决策（T0）**：建 workspace 与全部 crate 骨架/Cargo.toml，写核心常量与 Rust 端合成 Flash fixture（等价 `tests/synth.py`），用 `cargo fetch` 一次性验证 eframe/hidapi/pcsc/cbor 可拉取并生成 `Cargo.lock`；本机系统库缺失时通过 feature（如 `device-hid`/`device-pcsc` 默认关闭或动态加载）让 core 测试不依赖系统头，GUI 在具备系统库的机器上启用真实后端。
2. **core 先行、GUI 后接（T1→T3）**：密码学/Flash/容器 → 设备协议 → 备份与离线工具，每步都有从 Python 固定向量移植的 Rust 单测与合成 fixture，保证行为一致。
3. **GUI 分层（T4→T5）**：先主题/仪表盘/组件/通知框架，再用 core 的 trait/fake 注入接全部工作区（CTAP、OATH、PHY、备份/恢复/刷机、离线工具/审计、日志/帮助），TOTP 倒计时用注入时钟 + 后台线程刷新，危险操作统一强确认弹窗。
4. **性能/安全/跨平台（T6）**：SHA-NI 由 sha2/cpufeatures 自动启用；PIN 审计用 `std::thread` 分块（可选 `rayon`）；敏感类型用 `zeroize`、日志过滤、输出 0600、拒绝符号链接单测；`clippy -D warnings`、`fmt --check`、跨平台 `cargo check`。
5. **分发与验证（T7→T8）**：CI + 安装脚本 + 文档，最后全量回归、敏感检查、显式白名单提交与按规则的发布。

## 任务卡

### T0 workspace 骨架、依赖决策、常量与合成 fixture

- 依赖：无
- 文件：`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`.cargo/config.toml`（如需 vendoring）、`crates/*/Cargo.toml`（core-crypto/core-flash/core-ctap/core-oath/core-phy/core-backup/app-gui 七个骨架）、`crates/core-crypto/src/lib.rs`（常量模块）、`crates/core-flash/src/{constants.rs,testing.rs,lib.rs}`
- 内容：
  - 建 workspace，`[workspace.dependencies]` 统一版本；core 依赖缓存内 crate，app-gui/core-ctap/core-oath 声明 eframe/egui/hidapi/pcsc/ciborium/directories 等新增依赖。
  - 定义常量：`DEVICE_ROOT_INFO = b"DEVICE/ROOT\x00"`（**长度 12、以 NUL 结尾**）、`NO-OTP`、PIN/OATH/容器 info/salt、重试掩码、FID/phy marker 常量。
  - Rust 合成 fixture：`TEST_UID=0102030405060708`、`build_phymarker(uid, corrupt_crc)`、2 MiB `make_flash_image(records, uid)`（FID 链表、扩展长度、CRC），供后续 T1/T3 复用。
  - 系统库决策：hidapi/pcsc 用 feature 隔离并提供 fake 实现；本机 `cargo fetch` 验证全部新增依赖可拉取，失败则落地 vendoring 方案并记录。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"
  cd /home/pico/picokey-mini-tools
  cargo test -p core-crypto -p core-flash --lib
  cargo fetch
  cargo metadata --no-deps --format-version 1 >/dev/null
  ```
  预期：常量测试（长度 12/末尾 NUL/与无 NUL 结果不同）与 fixture 测试（marker CRC、镜像 2 MiB、链表布局）全过；`cargo fetch` 成功拉到 eframe/egui/hidapi/pcsc/ciborium。
  ```bash
  grep -Fq 'DEVICE/ROOT\x00' crates/core-crypto/src/lib.rs && ! grep -Fq 'b"DEVICE/ROOT"' crates/core-crypto/src/lib.rs
  ```
  预期：退出 0。
- 边界：不实现任何协议/业务；不改现有 Python 文件；不提交真实备份；不将无关未跟踪文件纳入任何暂存。

### T1 core-crypto + core-flash：密码学、Flash 文件系统与容器

- 依赖：T0
- 文件：`crates/core-crypto/src/{kdf.rs,container.rs,secret.rs,error.rs,lib.rs}`、`crates/core-flash/src/{fs.rs,phymarker.rs,ef.rs,kdev.rs,credential.rs,oath.rs,lib.rs}`、`crates/core-flash/tests/vectors.rs`
- 内容：
  - kdf：`derive_kbase`、`pin16`、`kver`、`verify_pin`（常量时间比较）、`session_pin`、`kenc`/`kenc2`、`oath_key`、`derive_keydev`（0x01/0x02/0x03/raw32）、`credential_chacha_key`、`derive_large_blob_key`、`derive_hmac_secret_key`、`ef_key` 派生；敏感中间值用 `zeroize`。
  - container：PKOC/PKOR manifest 双 generation 选择、HMAC/AES-GCM 校验、对象类型解析，损坏/缺失对象明确报错不猜测。
  - flash：phy marker 解析（CRC 失败搜索 `PICOKEYS` 兜底、UID 覆盖）、FID 链表遍历（扩展长度/重复 FID/断链诊断）、EF_PIN/EF_KEY_DEV 读取、resident/OATH 容器解密为领域结构。
  - 测试向量从 `tests/test_flash_crypto.py`、`tests/test_oath_extract.py`、`tests/test_containers.py`、`tests/test_flashfs.py` 移植为 Rust 固定断言（含 NUL 12 字节的 kbase），覆盖 kbase/verifier/session/oath/keydev V1/V2/0x01、容器与 resident/OATH 解密。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo test -p core-crypto -p core-flash
  ```
  预期：全部通过；固定向量断言与 Python 参考一致；错误 PIN/损坏密文分别可区分。
- 边界：不连设备、不做写操作、不引入真实备份/PIN；不改常量定义（来自 T0）。

### T2 core-ctap / core-oath / core-phy：设备协议核心

- 依赖：T0、T1
- 文件：`crates/core-ctap/Cargo.toml`、`crates/core-ctap/src/{lib.rs,device.rs,transport_hid.rs,fake.rs}`、`crates/core-oath/Cargo.toml`、`crates/core-oath/src/{lib.rs,card.rs,transport_pcsc.rs,fake.rs,otp.rs}`、`crates/core-phy/Cargo.toml`、`crates/core-phy/src/{lib.rs,tlv.rs,fake.rs}` 及各 crate `tests/`
- 内容：
  - CTAP2 HID：`Device` trait + 真实 HID 后端（feature-gated）+ `FakeDevice`；设备信息/固件/AAGUID/选项/能力、PIN set/change/retries、resident passkey list/search/delete、authenticator config（alwaysUv/minPinLength）、reset（强确认 + 触摸提示）；CBOR 编解码兼容 CTAP2.3。
  - OATH over CCID/PCSC：`CcidCard` trait + 真实 PCSC 后端 + `FakeCard`；info/list/add(Base32/hex/otpauth URI)/delete/rename/code、TOTP 倒计时刷新、HOTP 计数器推进、reset、access code set/clear；TOTP/HOTP 按 RFC 6238/4226 测试向量。
  - PHY：`PhyBackend` trait + rescue CCID 实现 + fake；read/set/preset zero/bootsel、TLV 字段校验、写入后重启/按键确认提示。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo test -p core-ctap -p core-oath -p core-phy
  ```
  预期：fake backend 全功能单测通过；无设备/无 PCSC 系统库也能跑（真实后端默认不参与测试）。
- 边界：不接真实设备、不写系统库安装逻辑（属 T7 文档/CI）；GUI 不涉及。

### T3 core-backup：备份/恢复/刷固件与离线工具核心

- 依赖：T0、T1
- 文件：`crates/core-backup/Cargo.toml`、`crates/core-backup/src/{lib.rs,picotool.rs,uf2.rs,export.rs,extract.rs,import.rs,json_schema.rs,secure_io.rs}`、`crates/core-backup/tests/`
- 内容：
  - `PicotoolRunner` trait（可注入 fake 可执行文件验证参数拼装）：BOOTSEL 手动进入 + 自动检测等待、`picotool` dump/load、刷固件；**不调用 Python**。
  - 备份导出：`.bin`（picotool dump）、`.uf2`（纯 Rust 按 512B 块 + magic 转换，避免依赖 picotool 生成）、`.sha256`（sha2），输出 `0600`、拒绝符号链接。
  - 离线只读解析：结构查看（无需 PIN）、PIN 校验后提取 resident/OATH 为领域结构、JSON `picokey-flash-extract/1` 与 `structure/1` 兼容读写、跨设备导入（patch 到目标备份生成 patched.bin/.uf2）。
  - PIN 离线审计核心：7 位数字空间枚举，`std::thread` 分块（可选 rayon），sha2 SHA-NI 自动启用；仅对自有备份、不回写、不联网。
  - `secure_io`：敏感输入不进 argv/日志、输出 0600、`O_NOFOLLOW` 拒绝符号链接。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo test -p core-backup
  ```
  预期：合成 fixture 上备份/提取/导入/JSON 往返测试通过；fake picotool 参数断言通过；0600 与拒绝符号链接单测通过。
- 边界：不实际调用 picotool 刷机、不用真实备份、不输入真实 PIN；不依赖 Python。

### T4 app-gui：eframe 框架、主题、仪表盘与基础组件

- 依赖：T0
- 文件：`crates/app-gui/Cargo.toml`、`crates/app-gui/src/{main.rs,app.rs,theme.rs,dashboard.rs,widgets.rs,notifications.rs}`、`crates/app-gui/tests/theme.rs`
- 内容：
  - eframe 应用入口、窗口/图标/自适应布局、侧边栏 + 工作区路由、深浅主题切换与中文优先字体、统一的表格/表单/进度/通知/模态组件。
  - 仪表盘：用 trait 注入的探测结果展示设备/PCSC/工具/审计后端/OATH 摘要；无设备也能启动，各探测失败只显示中文原因不崩溃。
  - 视图模型与布局逻辑做成可单测的纯函数，便于无显示器环境验证；snapshot（如 `egui_kittest`）作为可选增强，需新增依赖时评估网络。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo build -p app-gui
  cargo test -p app-gui --lib
  ```
  预期：编译成功；主题/布局/路由纯函数测试通过；`--help` 类无显示器路径可用（GUI 启动需桌面环境，仅手工验证）。
- 边界：不接入设备业务（属 T5）；不引入 Python；不改 core crate。

### T5 app-gui 工作区接入（全功能落地）

- 依赖：T1、T2、T3、T4
- 文件：`crates/app-gui/src/workspaces/{mod.rs,ctap.rs,oath.rs,phy.rs,backup.rs,offline.rs,log.rs,help.rs}`、`crates/app-gui/src/state.rs`、`crates/app-gui/tests/workspaces.rs`
- 内容：
  - 工作区按 TUI 主菜单映射：仪表盘、PIN/配置/重置、Passkey、OATH/TOTP/HOTP、EF_PHY/LED、备份/恢复/刷固件、离线工具/安全审计、操作日志、帮助/关于。
  - 每个工作区用 core trait/fake 注入：PIN set/change/retries、config、reset（强确认 + 触摸提示）、resident 列表/搜索/删除；OATH 增删改/code/access code/TOTP 倒计时自动刷新/HOTP 计数器推进；PHY read/set/preset/bootsel；备份/恢复/刷机向导（BOOTSEL 提示、进度条、自动等待检测）；离线结构查看/提取/迁移/PIN 审计（强警告与强确认）。
  - 安全交互：PIN/secret/access code 只走 GUI 隐藏输入与内存态，不进 argv/日志/持久化；日志内存环形缓存；危险操作文本确认；输出 0600、拒绝符号链接由 core 保证。
  - 状态机/命令分发与 UI 解耦，后台任务用线程/异步通道，验证码/进度实时刷新不阻塞 UI。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo test -p app-gui
  cargo build --workspace
  ```
  预期：各工作区用 fake backend 的行为测试通过（含 TOTP 注入时钟、HOTP 自增、强确认状态机、敏感输入不落日志）；整个 workspace 可构建。
- 边界：不写新协议（用 T1–T3 API）；不改 core 文件；不接真实设备。

### T6 性能、安全与跨平台构建

- 依赖：T1、T2、T3、T5
- 文件：`crates/core-crypto/src/perf.rs`（可选基准）、`crates/app-gui/src/security.rs`、`crates/app-gui/src/clock.rs`、`crates/app-gui/tests/security.rs`
- 内容：
  - 性能：确认 sha2/cpufeatures 在 x86_64 启用 SHA-NI；PIN 审计分块多线程与进度回调；可选 `criterion`/简单基准（不默认跑长基准）。
  - 安全加固：敏感类型 `zeroize`；日志过滤 PIN/secret/keydev/验证码/access code/审计结果；输出 0600 与拒绝符号链接回归测试；面板不回显 secret。
  - 跨平台：`cargo check --target <triple>`（本机仅 Linux 目标可验，macOS/Windows 在 CI 矩阵验证）；feature 开关确保无系统库时 core/GUI 测试可编译。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```
  预期：fmt/clippy 零告警；全 workspace 测试通过；安全测试断言日志中不含敏感样例值。
- 边界：不升级依赖大版本、不改技术栈；跨平台失败记录为已知风险而非阻塞本机交付。

### T7 CI、安装脚本与文档（含新增 CI）

- 依赖：T0、T6（CI 最终态依赖全量测试）
- 文件：`.github/workflows/rust-ci.yml`（**新增 CI，单独成卡**）、`scripts/install-native.sh`、`docs/GUI.md`、`docs/BUILD-NATIVE.md`、`README.md`
- 内容：
  - CI：ubuntu 矩阵安装 `libpcsclite-dev pcscd libudev-dev libhidapi-dev`，跑 `cargo fmt --check`、`cargo clippy -D warnings`、`cargo test --workspace`、`cargo build --release`；macOS/Windows 跑 `cargo check`。
  - 安装脚本：构建/安装单二进制（`cargo install --path crates/app-gui` 或复制 release 产物），打印系统依赖与 udev/PCSC 配置提示；不安装 Python/uv。
  - 文档：原生 GUI 使用手册（工作区/快捷键/权限/安全/BOOTSEL 流程）、构建与安装（含 vendoring/离线与系统库说明）、与旧 Python 工具的关系与迁移说明；README 增补入口。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  cargo test --workspace
  bash -n scripts/install-native.sh
  git diff --check
  ```
  预期：全绿；安装脚本语法正确；文档无敏感信息/真实备份路径。
- 边界：不改现有 Python CI/workflows 语义；不提交真实备份或凭据；CI 配置变更在风险中已标注。

### T8 全量回归、敏感检查与提交/发布

- 依赖：T7
- 文件：无（仅验证与 git 操作；提交白名单为 T0–T7 全部新文件）
- 内容：
  - 确认工作树改动仅限白名单；未跟踪的 `docs/plans/guangmao-reverse-report.md`、`docs/reports/` 未被暂存。
  - 跑全量离线测试、fmt/clippy、release 构建、敏感信息与备份文件检查；无真实设备/备份依赖。
  - 显式 `git add` 白名单文件后提交（不 amend）；发布前确认远端 main 仍为父提交，`force=false`，不覆盖远端新提交（沿用本仓库既有发布规则）。
- 验收：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"; cd /home/pico/picokey-mini-tools
  env -u PICOKEY_FLASH_TEST_BIN cargo test --workspace
  cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings
  cargo build --release -p app-gui
  git diff --check
  ! git ls-files '*.bin' '*.uf2' '*.sha256'
  ! grep -RInE 'PICOKEY_FLASH_PIN=|/home/[^ ]+/picokey-flash|BEGIN [A-Z ]*PRIVATE KEY' crates docs/GUI.md docs/BUILD-NATIVE.md scripts/install-native.sh
  ```
  预期：均退出 0，无敏感内容；无备份文件被跟踪。
  ```bash
  git add Cargo.toml Cargo.lock rust-toolchain.toml crates .github/workflows/rust-ci.yml \
    scripts/install-native.sh docs/GUI.md docs/BUILD-NATIVE.md README.md docs/plans/rust-native-gui.md
  git diff --cached --name-only
  ```
  预期：暂存区仅白名单文件，不含两个无关未跟踪文件；提交与发布前按仓库既有规则复核父提交。
- 边界：不要 `git add -A`/`git add .`；不 amend；不 force-push；不提交真实备份/凭据；不替用户输入 PIN。

## 依赖与并行组

- **主链（串行）**：T0 → T1 → {T2, T3} → T5 → T6 → T7 → T8；T4 依赖 T0，可与 T1/T2/T3 并行，但 T5 需等 T4 与 T1–T3 全部完成。
- **并行组 A**：T1（core-crypto/flash）与 T4（GUI 框架）可并行（文件集合不重叠）。
- **并行组 B**：T2（CTAP/OATH/PHY）与 T3（备份/离线）在 T1 完成后可并行（文件集合不重叠）。
- **共享/串行点**：`Cargo.toml`/`Cargo.lock`/`rust-toolchain.toml` 由 T0 独占；`crates/app-gui/src/state.rs` 由 T5 独占；T6/T7/T8 为收尾串行。

## 测试策略

- **单元**：core-crypto 固定向量（kbase 含 NUL、verifier/session/oath/keydev V1/V2/0x01、容器 manifest/record）、core-flash 合成镜像解析、core-ctap/oath/phy 的 fake backend 行为、core-backup 合成 fixture 的备份/提取/导入/JSON 往返与 0600/拒符号链接；TOTP/HOTP 用 RFC 向量。
- **集成**：`cargo test --workspace`；GUI 工作区用 fake backend + 注入时钟跑端到端状态机；fake `PicotoolRunner` 断言命令拼装（不实际刷机）。
- **GUI headless/snapshot**：优先对视图模型/布局/主题做纯函数单测；snapshot 用 `egui_kittest`（可选，需评估依赖）或跳过并注明。
- **敏感信息检查**：日志 capture 单测断言不含 PIN/secret/keydev/验证码/access code/审计输出；`git diff --check` + grep 检查仓库无真实备份路径/凭据；无真实设备与真实备份依赖。
- **静态**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`；跨平台 `cargo check` 在 CI 矩阵。
- **手工（用户本地，非唯一验收）**：插设备验证 CTAP/OATH/PHY、BOOTSEL 备份/恢复、真实 PIN 提取与跨设备迁移；助手不输入/记录 PIN。

## 风险

- **crate 网络/离线**：eframe/egui/hidapi/pcsc/cbor 未缓存，依赖联网；网络波动会导致 `cargo fetch` 失败 → T0 立即 vendoring 已解析依赖树并提交 `.cargo/config.toml`；完全离线且无 vendoring 时 GUI 方案需重评。
- **系统库缺失**：本机 PCSC/hidapi/libudev 头文件缺失，真实后端本机无法编译 → feature-gate + fake backend 保证 core/GUI 测试可跑；真实后端在 CI/用户机器启用；文档列明 apt 依赖。
- **协议复杂度与兼容性**：CTAP2.3 CBOR、PKOC/PKOR 双 generation、ChaCha20-Poly1305、OATH TLV 细节多 → 严格移植现有 Python 固定向量与格式说明，禁止“跑实现抄输出”生成测试向量；`DEVICE/ROOT\x00` 12 字节必须显式断言，避免同类 bug 重现。
- **GUI 精美度与工作量**：商业级界面成本高 → 优先复用 egui 成熟组件与主题系统，工作区按 TUI 菜单逐块落地（T4/T5 分离），不追求一次性像素级复刻。
- **SHA-NI 与可移植性**：sha2/cpufeatures 自动启用 SHA-NI，但需保留标量回退；跨平台 CI 验证标量路径；“高性能”以合成基准衡量，不承诺具体倍数。
- **跨平台构建**：本机仅 Linux target，macOS/Windows 靠 CI； hidapi/pcsc 各平台后端差异大 → feature 隔离 + CI 矩阵，失败记录为已知风险。
- **真实设备无法 CI 验证**：所有硬件交互仅 fake 单测 + 用户本地手工确认；计划不声明“已验证真实设备”。
- **与旧工具行为/格式一致**：Rust 重写须与 Python 工具输出/退出码/JSON schema 一致 → 以现有测试向量与文档为契约；JSON 兼容优先只读，写入需双向对拍。
- **CI 变更与新增依赖**：T0 新增依赖、T7 新增 CI 已单独成卡；系统库安装步骤会影响 CI 时长与稳定性，需在 CI 中缓存 cargo 依赖。

## 回滚

- 新增内容全部集中在 `Cargo.toml`/`Cargo.lock`/`crates/`/`.github/workflows/rust-ci.yml`/`scripts/install-native.sh`/`docs/GUI.md`/`docs/BUILD-NATIVE.md`/`docs/plans/rust-native-gui.md` 与 README 增补段；回滚即删除这些新文件/回退 README，不影响现有 Python 工具、TUI、脚本、备份文件与 CI（Python tests.yml）原有语义。
- 若已提交并发布，按仓库规则新建 revert 提交（不 force-push、不改写远端历史）；旧 Python 工具仍可通过 `uv tool install` 正常使用。
- 用户真实备份 `.bin`/`.uf2` 与 PIN 自始至终未被读写或改动，回滚不涉及它们。
