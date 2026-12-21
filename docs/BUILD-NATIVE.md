# 原生 Rust GUI 构建与安装

本文说明如何构建、测试和安装 `picokey-gui`（原生 Rust 桌面 GUI）。目标是**目标机不需要 Python / uv / Python 运行时**；唯一的可选外部二进制是 `picotool`（BOOTSEL 备份、恢复与刷机）。

## 1. 前置条件

| 平台 | 需求 |
|---|---|
| 全部 | Rust stable 工具链（`rustup`，见 `rust-toolchain.toml`）、`cargo` |
| Linux | `build-essential`、`pkg-config`；启用真实后端时另需 `libpcsclite-dev`、`pcscd`、`libudev-dev`、`libhidapi-dev`、`libccid` |
| macOS | Xcode Command Line Tools（`xcode-select --install`） |
| Windows | MSVC 工具链 + Visual Studio Build Tools（“使用 C++ 的桌面开发”） |
| 可选 | `picotool`（BOOTSEL 备份/恢复/刷机，见 `scripts/install-picotool.sh`） |

确认工具链：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rustc --version
cargo --version
```

`rust-toolchain.toml` 固定 `stable` 通道与 `minimal` profile；首次进入仓库目录时 `rustup` 会自动补齐。

## 2. Linux 系统库

Debian / Ubuntu / 银河麒麟等：

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config \
  libpcsclite-dev pcscd libudev-dev libhidapi-dev libccid
```

说明：

- **`app-gui` 默认启用 `hardware` feature**（真机后端），因此 Linux 上默认构建 GUI 就需要 `libpcsclite-dev`、`libudev-dev`、`libhidapi-dev`；运行期还需要 `pcscd` 与 `libccid`。
- 只想要纯软件版（无系统库 / 无设备）时用 `--no-default-features` 构建，例如 `cargo build --release -p app-gui --no-default-features`。
- 启用 `device-hid` 时需要 `libudev-dev` + `libhidapi-dev`（或 hidapi 的 libusb 后端）。
- 启用 `device-pcsc` 时需要 `libpcsclite-dev`，运行期需要 `pcscd` 与 `libccid`。
- 其他发行版请安装对应的 pcsc-lite / hidapi / udev 开发包（包名以发行版为准）。
- 运行期权限配置（hidraw udev 规则、PC/SC、BOOTSEL）见 [GUI.md](GUI.md#权限与系统配置)。

## 3. 国内 crates 镜像

仓库根目录的 `.cargo/config.toml` 是**本地开发配置**（不在 CI 中使用），默认用 rsproxy 的 sparse 镜像：

```toml
[source.crates-io]
replace-with = "rsproxy-sparse"

[source.rsproxy-sparse]
registry = "sparse+https://rsproxy.cn/index/"
```

注释中还提供了清华 / 中科大 sparse 镜像作为备选。镜像只影响下载，不会写入 `Cargo.lock`。CI 不提交该文件，而是使用 crates.io 的 sparse 协议：

```yaml
env:
  CARGO_REGISTRIES_CRATES_IO_PROTOCOL: sparse
```

验证依赖可拉取：

```bash
cargo fetch
```

## 4. 离线构建与 vendoring

依赖树完整缓存后，可离线构建：

```bash
cargo fetch --locked
cargo build --offline --release -p app-gui
```

若需要在无网络或新机器上构建，可把依赖 vendor 到本地（`vendor/` 体积很大，按需使用，不建议提交）：

```bash
cargo vendor vendor
```

然后在**本地** `.cargo/config.toml` 中加入：

```toml
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
```

之后使用 `cargo build --offline`。CI 不使用 vendoring，直接通过 sparse 协议拉取 crates.io。

## 5. 构建、测试与运行

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 静态检查
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 单元 / 集成测试（不需要真实设备）
cargo test --workspace

# 无系统库的机器：只测纯软件版
cargo test --workspace --no-default-features
cargo test -p app-gui --features hardware

# 构建 release 单二进制（默认含真实硬件后端）
cargo build --release -p app-gui
# 纯软件版（不连接设备，--demo 效果）
cargo build --release -p app-gui --no-default-features

# 运行（需要桌面环境；--help 不需要）
./target/release/picokey-gui --help
./target/release/picokey-gui
./target/release/picokey-gui --demo   # 强制演示模式
```

Workspace 由七个 crate 组成：`core-crypto`、`core-flash`、`core-ctap`、`core-oath`、`core-phy`、`core-backup` 与 `app-gui`；GUI 只依赖 core crate，不依赖 Python。

## 6. 安装

推荐使用安装脚本（构建 release 并把单二进制装到 cargo 的 bin 目录）：

```bash
./scripts/install-native.sh
```

或手动：

```bash
cargo install --path crates/app-gui --locked --force
# 默认安装到 ~/.cargo/bin/picokey-gui；可用 CARGO_INSTALL_ROOT 覆盖
```

确认 `~/.cargo/bin`（或自定义安装目录）在 `PATH` 中：

```bash
command -v picokey-gui
picokey-gui --version
```

安装脚本只安装 Rust 二进制，不安装 Python / uv，并会打印系统依赖与 udev / PCSC 配置提示。

## 7. Feature 开关

`app-gui` 默认启用 `hardware`，即默认构建就包含真实硬件后端：

| Feature | 所属 crate | 依赖 | 用途 |
|---|---|---|---|
| `hardware`（默认） | `app-gui` | 下列三个 core feature | GUI 启动时接线真实 CTAP/OATH/PHY 后端 |
| `device-hid` | `core-ctap` | `hidapi`（系统 libudev/hidapi） | 真实 CTAP2 HID 传输 |
| `device-pcsc` | `core-oath` | `pcsc`（libpcsclite） | 真实 CCID/PC/SC OATH 卡 |
| `device-pcsc` | `core-phy` | `pcsc`（libpcsclite） | rescue CCID 读写 EF_PHY |

没有系统头文件的机器（或 CI 的 macOS/Windows runner）用 `--no-default-features` 构建纯软件版：

```bash
cargo check -p app-gui --no-default-features
cargo build --release -p app-gui --no-default-features
```

也可以分别检查 core crate（需要已安装对应系统库）：

```bash
cargo check -p core-ctap --features device-hid
cargo check -p core-oath --features device-pcsc
cargo check -p core-phy --features device-pcsc
```

> GUI 启动时每个真实后端独立尝试：失败只回退对应项，并在仪表盘显示中文原因；`--demo` 可强制全部演示模式。

## 8. 跨平台

- **Linux**：主要开发与 CI 验证平台，完整执行 fmt / clippy / test / release 构建（含默认 `hardware` feature）。
- **macOS**：CI 执行 `cargo check --workspace --no-default-features`（runner 无 hidapi/libpcsclite 系统库）；使用系统 IOKit。
- **Windows**：CI 执行 `cargo check --workspace --no-default-features`；需要 MSVC 工具链。
- 真实设备交互（CTAP/OATH/PHY/BOOTSEL）无法在 CI 中验证，必须由用户在本地手工确认；本仓库不声称已完成真实设备验证。

## 9. CI

`.github/workflows/rust-ci.yml`（Rust CI，`rust-ci`）在 `ubuntu-latest` / `macos-latest` / `windows-latest` 矩阵上运行：

- **Linux**：`apt-get install libpcsclite-dev pcscd libudev-dev libhidapi-dev`，然后运行
  `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
  `cargo test --workspace`、`cargo build --release -p app-gui`。
- **macOS / Windows**：`cargo check --workspace --no-default-features`（无硬件系统库；真实后端只在 Linux 验证）。

CI 使用 `actions/checkout@v4`、`dtolnay/rust-toolchain@stable` 与 `Swatinem/rust-cache@v2`，设置
`CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse`，不引用任何本机路径或本机 `.cargo/config.toml`。

## 10. 常见错误

| 错误 | 原因 / 处理 |
|---|---|
| `Package pcsc was not found` / `libpcsclite` 缺失 | `sudo apt-get install libpcsclite-dev` |
| `hidapi` / `libudev` 头文件缺失 | `sudo apt-get install libudev-dev libhidapi-dev` |
| `linker cc not found` / 缺少 `crt` 对象 | `sudo apt-get install build-essential` |
| crates.io 超时 / 下载失败 | 使用 rsproxy 等镜像，或先 `cargo fetch` 后 `--offline` |
| `link.exe not found`（Windows） | 安装 Visual Studio Build Tools 的 C++ 桌面开发组件 |
| `the lock file needs to be updated` | `Cargo.lock` 与 `Cargo.toml` 不一致：先 `cargo update` 或去掉 `--locked` |
| `error: no matching package named ...` | 镜像索引未同步或依赖版本被撤回：换回 crates.io sparse 后重试 |
| 启动无窗口 / `failed to initialize display` | 无桌面会话：改用 `--help`；在桌面环境中运行 |
| 中文显示为方块 | 安装 Noto Sans CJK 等中文字体 |
| `OpenGL` / `EGL` 初始化失败 | 更新显卡驱动，或切换 X11 / Wayland 会话 |
| BOOTSEL 设备等待超时 | 按提示重新插拔并按住 BOOTSEL；确认出现 `RPI-RP2` |
| 备份/恢复提示找不到 picotool | 安装 `picotool` 并确保在 `PATH` 中 |
