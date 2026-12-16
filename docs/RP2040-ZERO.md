# Waveshare RP2040-Zero 硬件参考

本项目的 `picokey-phy preset zero` 对应 Waveshare **RP2040-Zero**（及兼容的迷你 RP2040 板）：

| 项目 | 参数 |
|---|---|
| MCU | RP2040，双核 Cortex-M0+，最高 133MHz |
| Flash | 2MB（部分兼容版本 4/16MB） |
| USB | Type-C |
| 板载 RGB 灯 | WS2812B，数据引脚 **GPIO16** |
| 按键 | BOOT / RESET |
| 尺寸 | 18.00 × 23.50 mm |
| 引出 GPIO | 29 个（20 个排针，其余焊盘） |

Pico FIDO 8.x 通用 `pico` 固件默认按 GPIO25 单色 LED 驱动，所以在 RP2040-Zero 上需要写入 EF_PHY 配置：

```bash
picokey-phy preset zero
```

配置内容：`LED driver = ws2812`、`LED GPIO = 16`、`order = GRB`、`brightness = 15`、`button timeout = 30s`。

## 产品信息图

![RP2040-Zero 板子外观](images/rp2040-zero-board.jpg)

### 资源简介

![RP2040-Zero 资源简介](images/rp2040-zero-overview.jpg)

### 引脚定义

![RP2040-Zero 引脚定义](images/rp2040-zero-pinout.jpg)

### 产品特性

![RP2040-Zero 产品特性](images/rp2040-zero-features.jpg)

### 尺寸

![RP2040-Zero 尺寸](images/rp2040-zero-dimensions.jpg)

### 排针版本

![RP2040-Zero 带排针/不带排针](images/rp2040-zero-variants.jpg)

### 资料链接

![RP2040-Zero 资料链接](images/rp2040-zero-resource-link.jpg)
