# LED 与 EF_PHY 物理配置说明

Pico FIDO 8.x 把 LED 引脚、LED 驱动类型、按键确认超时等硬件相关参数保存在设备的 `EF_PHY` 文件里。没有经过 commissioning 的通用固件默认是：

- LED 驱动：普通单色 LED（`pico`）
- LED 引脚：GPIO25（标准 Raspberry Pi Pico 板载 LED）
- 按键确认超时：未启用（`up_btn_present = false`）

所以如果把通用 `pico` 固件刷到 LED 接在其他 GPIO 或使用 WS2812 RGB 灯的 Waveshare RP2040-Zero 等板子上，功能正常但灯不会按预期显示。

## 读取/修改

`picokey-phy` 通过 CCID 的 rescue applet 读写 `EF_PHY`：

```bash
picokey-phy read
picokey-phy set --led-driver ws2812 --led-gpio 16 --led-order GRB --brightness 15 --button-timeout 30
```

或直接应用 RP2040-Zero 板预设（WS2812 / GPIO16 / GRB / 亮度 15 / 按键 30 秒）：

```bash
picokey-phy preset zero
```

修改后设备会自动重启使配置生效。写入 `EF_PHY` 时如果设备已经启用了按键确认，固件会要求按一下 BOOTSEL / BOOT 键。

## EF_PHY TLV 字段

| Tag | 名称 | 值 |
|---|---|---|
| `0x00` | VIDPID | 4 字节，big-endian VID + PID |
| `0x04` | LED_GPIO | 1 字节 GPIO 编号 |
| `0x05` | LED_BTNESS | 1 字节，亮度 0-15 |
| `0x06` | OPTS | 2 字节，bit0 WCID, bit1 DIMM, bit2 DISABLE_POWER_RESET, bit3 LED_STEADY, bit4 VAULT |
| `0x08` | UP_BTN | 1 字节，按键确认超时秒数；0 表示禁用确认等待 |
| `0x09` | USB_PRODUCT | 自定义 USB Product 字符串 |
| `0x0A` | ENABLED_CURVES | 4 字节曲线掩码 |
| `0x0B` | ENABLED_USB_ITF | 1 字节 USB 接口掩码 |
| `0x0C` | LED_DRIVER | `[driver]` 或 `[driver, order]` |

LED 驱动值：

| 值 | 名称 | 说明 |
|---|---|---|
| `1` | `pico` | 普通单色 LED，靠 `progress >= 0.5` 控制亮灭 |
| `2` | `pimoroni` | Pimoroni Tiny 系列 LED |
| `3` | `ws2812` | WS2812 / NeoPixel 单总线 RGB LED |
| `0xFF` | `none` | 不使用 LED |

WS2812 色彩顺序：`RGB=0, RBG=1, GRB=2, GBR=3, BRG=4, BGR=5`，常见 WS2812B 为 `GRB`。

## LED 状态模式

| 模式 | 颜色 | 亮/灭时间 | 含义 |
|---|---|---|---|
| `MODE_NOT_MOUNTED` | 红 | 500ms / 500ms | 刚上电尚未被主机 FIDO/CCID 会话访问（“未挂载”）；主机访问后转绿/蓝 |
| `MODE_MOUNTED` | 绿 | 500ms / 500ms | 已挂载、空闲待命 |
| `MODE_PROCESSING` | 绿 | 50ms / 50ms | 正在处理命令 |
| `MODE_BUTTON` | 黄 | 1000ms / 100ms | 等待按键确认（到达 `UP_BTN` 超时或按键后恢复） |
| `MODE_SUSPENDED` | 蓝 | 1000ms / 2000ms | 会话挂起 / `card_exit()` 或 CCID `POWER_OFF` |

注意：绿灯到蓝灯没有固件内置倒计时。蓝灯由 HID 侧新的 `CTAPHID_INIT`、CCID 的 `POWER_OFF` 或会话退出等主机事件触发。

## Rescue CCID 接口

`picokey-phy` 使用以下 APDU：

- SELECT AID: `00 A4 04 00 08 A0 58 3F C1 9B 7E 4F 21`
- READ PHY: `80 1E 01 00 00`
- WRITE PHY: `80 1C 01 00 <len> <tlv...>`
- REBOOT: `80 1F 00 00`（P1=0 正常重启，P1=1 进 BOOTSEL）

由于设备默认 VID/PID 是 `2e8a:10fe`，需要先用 `scripts/setup-ccid.sh` 把它加入系统 `libccid` 的 `Info.plist` 并重启 `pcscd`。
