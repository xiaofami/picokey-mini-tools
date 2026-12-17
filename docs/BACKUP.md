# 整片 Flash 备份与恢复（RP2040 无安全保护特性）

RP2040 没有 RP2350/ESP32-S3 的安全启动和 OTP 密钥保护，处于 BOOTSEL 模式时可以通过 PICOBOOT 直接读出整片 Flash。这可以用来在升级固件前做**整机快照备份**：

- 备份内容：boot2、Pico FIDO 固件、EF_PHY 配置、PIN、resident passkey、OATH/TOTP、OTP 插槽等全部 Flash 数据
- 恢复后：设备回到备份时的完整状态（包括旧固件）
- 备份文件包含敏感数据：请设置 `600` 权限并离线妥善保存，不要提交到公开仓库

## 安装 picotool

```bash
./scripts/install-picotool.sh
```

优先使用官方预编译包；如果系统 glibc 较旧（比如银河麒麟 V10），会自动改为从源码编译（需要 `libusb-1.0-0-dev`）。

## 备份

运行命令后按提示**手动进入 BOOTSEL**（拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 `RPI-RP2` 后松开），程序自动检测并继续；如果设备已经在 BOOTSEL 模式，则直接执行，无需再次插拔：

```bash
picokey-flash-backup
```

默认生成：

- `picokey-flash-YYYYmmdd-HHMMSS.uf2`：可恢复的 UF2 整片镜像
- `picokey-flash-YYYYmmdd-HHMMSS.bin`：原始 Flash 二进制（便于检查/提取）
- `picokey-flash-YYYYmmdd-HHMMSS.sha256`：校验值

## 恢复

运行恢复命令后会先校验备份文件与 `picotool`，再确认 `RESTORE`（`-y/--yes` 可跳过确认），然后按提示**手动进入 BOOTSEL**（拔下设备 → 按住 BOOTSEL/BOOT → 插上 USB → 出现 `RPI-RP2` 后松开），程序自动检测并继续；如果设备已在 BOOTSEL 模式则直接写入：

```bash
picokey-flash-restore picokey-flash-YYYYmmdd-HHMMSS.uf2
```

确认后会调用 `picotool load -v -x` 写入整片 Flash 并重启。

> 注意：整片恢复会把固件也恢复到备份时的版本。如果升级后只是想退回旧状态，这个方式最稳妥。
> 恢复只能在**同一块板子**上保证有效（Pico FIDO 的密钥派生与设备/存储绑定）；不要期望把备份恢复到另一块 RP2040 上就能直接使用。
> 如果需要**跨板迁移凭据**（旧设备损坏后在新 RP2040 上恢复 resident passkey 与 OATH/TOTP/HOTP），请使用 `picokey-credential-import` 修改**新设备自己的备份**（生成 `patched.uf2`）后再恢复到同一块新设备，不要直接刷旧设备的 `.uf2`。详细步骤与限制见 [CREDENTIAL-IMPORT.md](CREDENTIAL-IMPORT.md)。

## 升级前建议流程

1. 先做一次 `picokey-flash-backup`（按提示手动进入 BOOTSEL，程序自动检测并继续）
2. 检查备份文件大小与 sha256
3. 再执行 `scripts/build-firmware.sh` 或刷写新固件
4. 如果升级后发现凭据丢失/异常，运行 `picokey-flash-restore` 并按提示手动进入 BOOTSEL，自动检测后整片恢复到同一块设备

## 从原始镜像提取凭据？

`.bin` 是整片 Flash 的原始数据，可用离线工具 `picokey-flash-extract` 只读解析（不会修改备份）：

```bash
# 不需要 PIN：仅查看 Flash/容器/OATH 结构概要，不输出 secret/私钥
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin --structure-only

# 验证 PIN 后提取 resident passkey 与 OATH/TOTP/HOTP
picokey-flash-extract picokey-flash-YYYYmmdd-HHMMSS.bin -o backup-credentials.txt
```

在 Pico FIDO 8.2 中，`EF_KEY_DEV` 由设备 UID 与 PIN 加密保护，keydev 再用于解密 resident passkey 容器；OATH/OTP 密钥则绑定设备序列号（与 FIDO PIN 无关）。没有 PIN 时只能用 `--structure-only` 看结构；输入 PIN（默认隐藏输入，或显式 `--pin-env VAR`）后可导出凭据。输出包含私钥/TOTP secret，请使用 `600` 权限文件并妥善离线保存。详细用法、退出码与 JSON schema 见 [FLASH-EXTRACT.md](FLASH-EXTRACT.md)。

导出的 JSON 可通过 `picokey-credential-import --from-json` 用于跨设备迁移；而恢复整片 Flash 需要旧 `.bin` 与 PIN/keydev，JSON 不能用于整片恢复。
