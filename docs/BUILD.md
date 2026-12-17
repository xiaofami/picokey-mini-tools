# 固件编译与刷写

## 1. 安装构建依赖

Ubuntu / 银河麒麟 V10 可安装：

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake git pkg-config \
  gcc-arm-none-eabi libnewlib-arm-none-eabi libstdc++-arm-none-eabi-newlib
```

CMake 配置阶段还会通过 git 自动拉取 mbedTLS、tinycbor 等依赖，需要能访问 GitHub。

## 2. 编译 Pico FIDO

在项目根目录执行：

```bash
./scripts/build-firmware.sh
```

默认行为：

- 克隆 `pico-fido` 标签 `v8.2` 到 `.build/pico-fido`
- 克隆 `pico-sdk` 标签 `2.3.1` 到 `.build/pico-sdk`
- 目标板型：`pico`（RP2040）
- 输出：`out/pico_fido_pico-8.2.uf2`

可用环境变量覆盖：

```bash
FIDO_TAG=v8.2 \
PICO_BOARD=pico \
PICO_SDK_TAG=2.3.1 \
VIDPID=Yubikey5 \
FORCE_BUTTON_WAIT=1 \
./scripts/build-firmware.sh
```

其他变量：

- `USB_VID` / `USB_PID`：自定义 VID/PID
- `SECURE_BOOT_PKEY`：RP2350 安全启动密钥路径（RP2040 不需要）
- `ENABLE_EDDSA=1`：启用 EdDSA 构建
- `PICO_SDK_PATH`：使用已下载的 Pico SDK
- `FIDO_URL` / `PICO_SDK_URL`：替换 git 源（方便使用镜像）
- `WORK_DIR` / `OUT_DIR`：构建与输出目录

## 3. 刷写固件

执行命令后按提示**手动进入 BOOTSEL**（拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 `RPI-RP2` 后松开），程序自动检测并继续；设备已在 BOOTSEL 模式时直接执行：

```bash
./scripts/flash-firmware.sh out/pico_fido_pico-8.2.uf2
```

也可以按同样步骤手动复制 UF2 到 `RPI-RP2` 盘。

## 4. 需要清空旧数据时

如果需要彻底清除旧凭据/PIN/配置，先刷入 `universal_flash_nuke.uf2`：

- 项目：<https://github.com/polhenarejos/pico-universal-flash-nuke>
- 流程：BOOTSEL 模式 → 写入 `universal_flash_nuke.uf2` → 设备清空后重新出现 `RPI-RP2` → 再写入 Pico FIDO 固件。

警告：清空会删除所有 passkey、PIN、OATH/OTP 和配置，请先确认可以重新注册/恢复。
