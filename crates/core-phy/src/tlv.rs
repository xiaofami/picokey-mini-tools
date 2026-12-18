//! EF_PHY TLV 编解码与字段校验。
//!
//! 逐字段对齐 Python 参考 `scripts/picokey-phy`：
//!
//! - TLV 为 `tag(1) | length(1) | value(length)`，长度上限 255；
//! - 解析时重复 tag 覆盖第一个位置（后出现的值生效）；
//! - 字段语义：VID/PID、LED GPIO、LED 亮度、opts 位、按键超时、USB 产品名、
//!   启用的曲线/USB 接口、LED 驱动与色彩顺序。
//!
//! 本模块只处理内存中的数据，不接触真实设备。

use std::fmt;

use thiserror::Error;

// ---------------------------------------------------------------------------
// tag 与取值常量（与固件 / Python 参考一致）
// ---------------------------------------------------------------------------

pub const TAG_VID_PID: u8 = 0x00;
pub const TAG_LED_GPIO: u8 = 0x04;
pub const TAG_LED_BRIGHTNESS: u8 = 0x05;
pub const TAG_OPTS: u8 = 0x06;
pub const TAG_UP_BUTTON: u8 = 0x08;
pub const TAG_USB_PRODUCT: u8 = 0x09;
pub const TAG_ENABLED_CURVES: u8 = 0x0A;
pub const TAG_ENABLED_USB_ITF: u8 = 0x0B;
pub const TAG_LED_DRIVER: u8 = 0x0C;

/// 单个 TLV 字段的最大长度（长度字段为单字节）。
pub const MAX_FIELD_LEN: usize = 255;
/// LED GPIO 允许的最大引脚号。
pub const MAX_LED_GPIO: u8 = 29;
/// LED 亮度上限（4 位）。
pub const MAX_BRIGHTNESS: u8 = 15;
/// 按键确认超时的默认值（秒）。
pub const DEFAULT_BUTTON_TIMEOUT: u8 = 30;

// ---------------------------------------------------------------------------
// 错误
// ---------------------------------------------------------------------------

/// EF_PHY TLV 解析/校验错误。
///
/// 错误文本只包含 tag、长度等结构信息，不包含字段值的完整内容。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhyError {
    #[error("EF_PHY TLV 数据长度无效")]
    TruncatedHeader,
    #[error("EF_PHY TLV 字段长度超出范围")]
    ValueOutOfRange,
    #[error("EF_PHY 字段过长（最大 {MAX_FIELD_LEN} 字节）")]
    FieldTooLong,
    #[error("EF_PHY 数据不能为空")]
    Empty,
    #[error("EF_PHY 字段 0x{tag:02X} 无效: {reason}")]
    InvalidField { tag: u8, reason: String },
    #[error("APDU 通信失败: {0}")]
    Transport(String),
    #[error("APDU 状态码 0x{0:04X}（{1}）")]
    Status(u16, &'static str),
    #[error("设备重启失败: {0}")]
    Reboot(String),
}

pub type Result<T> = std::result::Result<T, PhyError>;

fn invalid(tag: u8, reason: impl Into<String>) -> PhyError {
    PhyError::InvalidField {
        tag,
        reason: reason.into(),
    }
}

// ---------------------------------------------------------------------------
// TLV
// ---------------------------------------------------------------------------

/// EF_PHY 的 TLV 集合。
///
/// 保持 Python 参考的语义：重复 tag 覆盖第一个位置的值，顺序不变。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PhyTlv {
    entries: Vec<(u8, Vec<u8>)>,
}

impl PhyTlv {
    pub fn new() -> Self {
        Self::default()
    }

    /// 解析 TLV；与 `scripts/picokey-phy` 的 `parse_tlv` 行为一致。
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut entries: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut i = 0usize;
        while i < data.len() {
            if i + 2 > data.len() {
                return Err(PhyError::TruncatedHeader);
            }
            let tag = data[i];
            let len = data[i + 1] as usize;
            i += 2;
            if i + len > data.len() {
                return Err(PhyError::ValueOutOfRange);
            }
            let value = data[i..i + len].to_vec();
            i += len;
            if let Some(slot) = entries.iter_mut().find(|(t, _)| *t == tag) {
                slot.1 = value;
            } else {
                entries.push((tag, value));
            }
        }
        Ok(Self { entries })
    }

    /// 编码为 TLV；任何字段超过 255 字节时报错。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (tag, value) in &self.entries {
            if value.len() > MAX_FIELD_LEN {
                return Err(PhyError::FieldTooLong);
            }
            out.push(*tag);
            out.push(value.len() as u8);
            out.extend_from_slice(value);
        }
        Ok(out)
    }

    pub fn get(&self, tag: u8) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| v.as_slice())
    }

    /// 覆盖已有 tag（保持位置）或追加新 tag。
    pub fn set(&mut self, tag: u8, value: Vec<u8>) {
        if let Some(slot) = self.entries.iter_mut().find(|(t, _)| *t == tag) {
            slot.1 = value;
        } else {
            self.entries.push((tag, value));
        }
    }

    pub fn remove(&mut self, tag: u8) -> Option<Vec<u8>> {
        let index = self.entries.iter().position(|(t, _)| *t == tag)?;
        Some(self.entries.remove(index).1)
    }

    pub fn entries(&self) -> &[(u8, Vec<u8>)] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 逐字段校验（长度与取值范围）。
    pub fn validate(&self) -> Result<()> {
        if self.entries.is_empty() {
            return Err(PhyError::Empty);
        }
        for (tag, value) in &self.entries {
            validate_field(*tag, value)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 字段取值
// ---------------------------------------------------------------------------

/// LED 驱动类型（`TAG_LED_DRIVER` 第一个字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedDriver {
    /// Pico 板载 LED。
    Pico,
    /// Pimoroni 板载 LED。
    Pimoroni,
    /// WS2812 可编程灯带。
    Ws2812,
    /// 无 LED。
    None,
}

impl LedDriver {
    pub const fn id(self) -> u8 {
        match self {
            Self::Pico => 1,
            Self::Pimoroni => 2,
            Self::Ws2812 => 3,
            Self::None => 0xFF,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Pico => "pico",
            Self::Pimoroni => "pimoroni",
            Self::Ws2812 => "ws2812",
            Self::None => "none",
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Pico),
            2 => Some(Self::Pimoroni),
            3 => Some(Self::Ws2812),
            0xFF => Some(Self::None),
            _ => None,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "pico" => Some(Self::Pico),
            "pimoroni" => Some(Self::Pimoroni),
            "ws2812" => Some(Self::Ws2812),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub const ALL: [Self; 4] = [Self::Pico, Self::Pimoroni, Self::Ws2812, Self::None];
}

/// RGB 色彩顺序（`TAG_LED_DRIVER` 第二个字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorOrder {
    Rgb,
    Rbg,
    Grb,
    Gbr,
    Brg,
    Bgr,
}

impl ColorOrder {
    pub const fn id(self) -> u8 {
        match self {
            Self::Rgb => 0,
            Self::Rbg => 1,
            Self::Grb => 2,
            Self::Gbr => 3,
            Self::Brg => 4,
            Self::Bgr => 5,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Rgb => "RGB",
            Self::Rbg => "RBG",
            Self::Grb => "GRB",
            Self::Gbr => "GBR",
            Self::Brg => "BRG",
            Self::Bgr => "BGR",
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Rgb),
            1 => Some(Self::Rbg),
            2 => Some(Self::Grb),
            3 => Some(Self::Gbr),
            4 => Some(Self::Brg),
            5 => Some(Self::Bgr),
            _ => None,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "RGB" => Some(Self::Rgb),
            "RBG" => Some(Self::Rbg),
            "GRB" => Some(Self::Grb),
            "GBR" => Some(Self::Gbr),
            "BRG" => Some(Self::Brg),
            "BGR" => Some(Self::Bgr),
            _ => None,
        }
    }

    pub const ALL: [Self; 6] = [
        Self::Rgb,
        Self::Rbg,
        Self::Grb,
        Self::Gbr,
        Self::Brg,
        Self::Bgr,
    ];
}

/// `TAG_OPTS` 的位定义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Opts(pub u16);

impl Opts {
    pub const WCID: u16 = 0x0001;
    pub const DIMM: u16 = 0x0002;
    pub const DISABLE_POWER_RESET: u16 = 0x0004;
    pub const LED_STEADY: u16 = 0x0008;
    pub const VAULT: u16 = 0x0010;
    pub const KNOWN_MASK: u16 = 0x001F;

    pub const fn contains(self, bit: u16) -> bool {
        self.0 & bit != 0
    }

    pub fn names(self) -> Vec<&'static str> {
        [
            (Self::WCID, "WCID"),
            (Self::DIMM, "DIMM"),
            (Self::DISABLE_POWER_RESET, "DISABLE_POWER_RESET"),
            (Self::LED_STEADY, "LED_STEADY"),
            (Self::VAULT, "VAULT"),
        ]
        .iter()
        .filter(|(bit, _)| self.contains(*bit))
        .map(|(_, name)| *name)
        .collect()
    }

    /// 未知位：固件可能新增，这里只报告不拒绝。
    pub const fn unknown_bits(self) -> u16 {
        self.0 & !Self::KNOWN_MASK
    }
}

/// `TAG_ENABLED_USB_ITF` 的位定义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UsbInterfaces(pub u8);

impl UsbInterfaces {
    pub const CCID: u8 = 0x01;
    pub const WCID: u8 = 0x02;
    pub const HID: u8 = 0x04;
    pub const KEYBOARD: u8 = 0x08;
    pub const LWIP: u8 = 0x10;
    pub const KNOWN_MASK: u8 = 0x1F;

    pub const fn contains(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    pub fn names(self) -> Vec<&'static str> {
        [
            (Self::CCID, "CCID"),
            (Self::WCID, "WCID"),
            (Self::HID, "HID"),
            (Self::KEYBOARD, "KEYBOARD"),
            (Self::LWIP, "LWIP"),
        ]
        .iter()
        .filter(|(bit, _)| self.contains(*bit))
        .map(|(_, name)| *name)
        .collect()
    }

    pub const fn unknown_bits(self) -> u8 {
        self.0 & !Self::KNOWN_MASK
    }
}

/// LED 配置（驱动 + 可选色彩顺序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedConfig {
    pub driver: LedDriver,
    pub order: Option<ColorOrder>,
}

impl LedConfig {
    /// 从 `TAG_LED_DRIVER` 原始值解析；未知驱动返回 `None`。
    pub fn from_value(value: &[u8]) -> Option<Self> {
        let driver = LedDriver::from_id(*value.first()?)?;
        let order = value.get(1).and_then(|v| ColorOrder::from_id(*v));
        Some(Self { driver, order })
    }

    pub fn encode(self) -> Vec<u8> {
        match self.order {
            Some(order) => vec![self.driver.id(), order.id()],
            None => vec![self.driver.id()],
        }
    }
}

// ---------------------------------------------------------------------------
// 字段校验
// ---------------------------------------------------------------------------

/// 校验单个 TLV 字段。未知 tag 只受“长度 ≤ 255”约束（编码时检查）。
pub fn validate_field(tag: u8, value: &[u8]) -> Result<()> {
    match tag {
        TAG_VID_PID => {
            if value.len() != 4 {
                return Err(invalid(tag, "VID:PID 必须为 4 字节"));
            }
        }
        TAG_LED_GPIO => {
            let [gpio] = value else {
                return Err(invalid(tag, "LED GPIO 必须为 1 字节"));
            };
            if *gpio > MAX_LED_GPIO {
                return Err(invalid(
                    tag,
                    format!("LED GPIO 必须在 0-{MAX_LED_GPIO} 之间"),
                ));
            }
        }
        TAG_LED_BRIGHTNESS => {
            let [brightness] = value else {
                return Err(invalid(tag, "LED 亮度必须为 1 字节"));
            };
            if *brightness > MAX_BRIGHTNESS {
                return Err(invalid(
                    tag,
                    format!("LED 亮度必须在 0-{MAX_BRIGHTNESS} 之间"),
                ));
            }
        }
        TAG_OPTS => {
            if value.len() != 2 {
                return Err(invalid(tag, "opts 必须为 2 字节"));
            }
        }
        TAG_UP_BUTTON => {
            if value.len() != 1 {
                return Err(invalid(tag, "按键超时必须为 1 字节"));
            }
        }
        TAG_USB_PRODUCT => {
            if value.len() > MAX_FIELD_LEN {
                return Err(invalid(tag, "USB 产品名过长"));
            }
        }
        TAG_ENABLED_CURVES => {
            if value.is_empty() {
                return Err(invalid(tag, "启用的曲线不能为空"));
            }
        }
        TAG_ENABLED_USB_ITF => {
            if value.is_empty() {
                return Err(invalid(tag, "启用的 USB 接口不能为空"));
            }
        }
        TAG_LED_DRIVER => {
            if value.is_empty() || value.len() > 2 {
                return Err(invalid(tag, "LED 驱动必须为 1-2 字节"));
            }
            if LedDriver::from_id(value[0]).is_none() {
                return Err(invalid(tag, format!("未知 LED 驱动 0x{:02X}", value[0])));
            }
            if let Some(order) = value.get(1) {
                if ColorOrder::from_id(*order).is_none() {
                    return Err(invalid(tag, format!("未知色彩顺序 0x{order:02X}")));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 人类可读描述
// ---------------------------------------------------------------------------

/// 单个字段的描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhyField {
    pub tag: u8,
    pub name: &'static str,
    pub value: Vec<u8>,
    /// 人类可读的额外说明（不包含 secret；EF_PHY 本身无 secret）。
    pub detail: Option<String>,
}

impl fmt::Display for PhyField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] len={} hex={}",
            self.name,
            self.value.len(),
            hex::encode(&self.value)
        )?;
        if let Some(detail) = &self.detail {
            write!(f, "\n    {detail}")?;
        }
        Ok(())
    }
}

/// EF_PHY 的整体描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhyDescription {
    pub raw: Vec<u8>,
    pub fields: Vec<PhyField>,
}

impl PhyDescription {
    pub fn field(&self, tag: u8) -> Option<&PhyField> {
        self.fields.iter().find(|f| f.tag == tag)
    }

    pub fn led_config(&self) -> Option<LedConfig> {
        LedConfig::from_value(&self.field(TAG_LED_DRIVER)?.value)
    }

    pub fn opts(&self) -> Option<Opts> {
        let v = &self.field(TAG_OPTS)?.value;
        let arr: [u8; 2] = v.as_slice().try_into().ok()?;
        Some(Opts(u16::from_be_bytes(arr)))
    }

    pub fn usb_interfaces(&self) -> Option<UsbInterfaces> {
        self.field(TAG_ENABLED_USB_ITF)
            .and_then(|f| f.value.first().copied())
            .map(UsbInterfaces)
    }

    pub fn button_timeout(&self) -> Option<u8> {
        self.field(TAG_UP_BUTTON)
            .and_then(|f| f.value.first().copied())
    }

    pub fn product_name(&self) -> Option<String> {
        let value = &self.field(TAG_USB_PRODUCT)?.value;
        let trimmed: Vec<u8> = value.iter().copied().take_while(|b| *b != 0).collect();
        Some(String::from_utf8_lossy(&trimmed).into_owned())
    }
}

/// 把 TLV 解析为结构化描述；解析失败时返回错误（与 Python `describe` 一致）。
pub fn describe(data: &[u8]) -> Result<PhyDescription> {
    let tlv = PhyTlv::parse(data)?;
    let mut fields = Vec::with_capacity(tlv.len());
    for (tag, value) in tlv.entries() {
        let name = tag_name(*tag);
        let detail = describe_field(*tag, value);
        fields.push(PhyField {
            tag: *tag,
            name,
            value: value.clone(),
            detail,
        });
    }
    Ok(PhyDescription {
        raw: data.to_vec(),
        fields,
    })
}

fn tag_name(tag: u8) -> &'static str {
    match tag {
        TAG_VID_PID => "VIDPID",
        TAG_LED_GPIO => "LED_GPIO",
        TAG_LED_BRIGHTNESS => "LED_BTNESS",
        TAG_OPTS => "OPTS",
        TAG_UP_BUTTON => "UP_BTN",
        TAG_USB_PRODUCT => "USB_PRODUCT",
        TAG_ENABLED_CURVES => "ENABLED_CURVES",
        TAG_ENABLED_USB_ITF => "ENABLED_USB_ITF",
        TAG_LED_DRIVER => "LED_DRIVER",
        _ => "未知字段",
    }
}

fn describe_field(tag: u8, value: &[u8]) -> Option<String> {
    match tag {
        TAG_VID_PID if value.len() == 4 => {
            let vid = u16::from_be_bytes([value[0], value[1]]);
            let pid = u16::from_be_bytes([value[2], value[3]]);
            Some(format!("VID:PID = {vid:04x}:{pid:04x}"))
        }
        TAG_LED_GPIO if !value.is_empty() => Some(format!("LED GPIO = {}", value[0])),
        TAG_LED_BRIGHTNESS if !value.is_empty() => Some(format!("LED brightness = {}", value[0])),
        TAG_OPTS if value.len() == 2 => {
            let opts = Opts(u16::from_be_bytes([value[0], value[1]]));
            let names = opts.names();
            let mut text = format!(
                "opts = 0x{:04X} ({})",
                opts.0,
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                }
            );
            if opts.unknown_bits() != 0 {
                text.push_str(&format!("，未知位=0x{:04X}", opts.unknown_bits()));
            }
            Some(text)
        }
        TAG_UP_BUTTON if !value.is_empty() => {
            let timeout = value[0];
            Some(if timeout == 0 {
                "user presence button timeout = 0s (disabled)".to_string()
            } else {
                format!("user presence button timeout = {timeout}s")
            })
        }
        TAG_LED_DRIVER if !value.is_empty() => {
            let driver = LedDriver::from_id(value[0])
                .map(|d| d.name().to_string())
                .unwrap_or_else(|| format!("0x{:02X}", value[0]));
            let order = value
                .get(1)
                .map(|v| {
                    ColorOrder::from_id(*v)
                        .map(|o| o.name().to_string())
                        .unwrap_or_else(|| format!("0x{v:02X}"))
                })
                .unwrap_or_else(|| "default(GRB)".to_string());
            Some(format!("LED driver = {driver}, order = {order}"))
        }
        TAG_ENABLED_USB_ITF if !value.is_empty() => {
            let itf = UsbInterfaces(value[0]);
            let names = itf.names();
            let mut text = format!(
                "enabled USB interfaces = 0x{:02X} ({})",
                itf.0,
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                }
            );
            if itf.unknown_bits() != 0 {
                text.push_str(&format!("，未知位=0x{:02X}", itf.unknown_bits()));
            }
            Some(text)
        }
        TAG_USB_PRODUCT => {
            let trimmed: Vec<u8> = value.iter().copied().take_while(|b| *b != 0).collect();
            Some(format!(
                "USB product = {}",
                String::from_utf8_lossy(&trimmed)
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 配置更新（对齐 picokey-phy apply_updates 的语义）
// ---------------------------------------------------------------------------

/// 一次要应用的字段修改；`None` 表示保持不变。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PhyUpdates {
    pub led_driver: Option<LedDriver>,
    pub led_gpio: Option<u8>,
    pub led_order: Option<ColorOrder>,
    pub brightness: Option<u8>,
    pub button_timeout: Option<u8>,
}

impl PhyUpdates {
    pub fn is_empty(&self) -> bool {
        self.led_driver.is_none()
            && self.led_gpio.is_none()
            && self.led_order.is_none()
            && self.brightness.is_none()
            && self.button_timeout.is_none()
    }

    /// RP2040-Zero 预设：WS2812 GPIO16 GRB 亮度 15、按键 30 秒。
    pub fn preset_zero() -> Self {
        Self {
            led_driver: Some(LedDriver::Ws2812),
            led_gpio: Some(16),
            led_order: Some(ColorOrder::Grb),
            brightness: Some(MAX_BRIGHTNESS),
            button_timeout: Some(DEFAULT_BUTTON_TIMEOUT),
        }
    }

    /// 在已有 TLV 上应用修改并返回新 TLV（不写入设备）。
    ///
    /// 与 Python 参考一致：指定 `led_driver` 时，色彩顺序优先取本次指定值，
    /// 否则沿用已有值，最后回退 GRB；只指定 `led_order` 时沿用已有驱动，
    /// 没有则回退 WS2812。
    pub fn apply(&self, current: &PhyTlv) -> Result<PhyTlv> {
        let mut tlv = current.clone();
        if let Some(driver) = self.led_driver {
            let order = self
                .led_order
                .or_else(|| {
                    tlv.get(TAG_LED_DRIVER)
                        .and_then(|v| v.get(1))
                        .and_then(|v| ColorOrder::from_id(*v))
                })
                .unwrap_or(ColorOrder::Grb);
            tlv.set(TAG_LED_DRIVER, vec![driver.id(), order.id()]);
        } else if let Some(order) = self.led_order {
            let driver = tlv
                .get(TAG_LED_DRIVER)
                .and_then(|v| v.first())
                .copied()
                .unwrap_or(LedDriver::Ws2812.id());
            tlv.set(TAG_LED_DRIVER, vec![driver, order.id()]);
        }
        if let Some(gpio) = self.led_gpio {
            tlv.set(TAG_LED_GPIO, vec![gpio]);
        }
        if let Some(brightness) = self.brightness {
            tlv.set(TAG_LED_BRIGHTNESS, vec![brightness]);
        }
        if let Some(timeout) = self.button_timeout {
            tlv.set(TAG_UP_BUTTON, vec![timeout]);
        }
        tlv.validate()?;
        Ok(tlv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode_roundtrip() {
        let raw = [TAG_LED_GPIO, 1, 16, TAG_LED_BRIGHTNESS, 1, 15];
        let tlv = PhyTlv::parse(&raw).unwrap();
        assert_eq!(tlv.get(TAG_LED_GPIO), Some(&[16u8][..]));
        assert_eq!(tlv.get(TAG_LED_BRIGHTNESS), Some(&[15u8][..]));
        assert_eq!(tlv.encode().unwrap(), raw);
    }

    #[test]
    fn duplicate_tag_overwrites_in_place() {
        let raw = [
            TAG_LED_GPIO,
            1,
            1,
            TAG_LED_BRIGHTNESS,
            1,
            2,
            TAG_LED_GPIO,
            1,
            9,
        ];
        let tlv = PhyTlv::parse(&raw).unwrap();
        assert_eq!(tlv.entries().len(), 2);
        assert_eq!(tlv.entries()[0], (TAG_LED_GPIO, vec![9]));
        assert_eq!(tlv.entries()[1], (TAG_LED_BRIGHTNESS, vec![2]));
    }

    #[test]
    fn parse_rejects_truncation() {
        assert_eq!(
            PhyTlv::parse(&[TAG_LED_GPIO]).unwrap_err(),
            PhyError::TruncatedHeader
        );
        assert_eq!(
            PhyTlv::parse(&[TAG_LED_GPIO, 2, 1]).unwrap_err(),
            PhyError::ValueOutOfRange
        );
    }

    #[test]
    fn encode_rejects_too_long_field() {
        let mut tlv = PhyTlv::new();
        tlv.set(TAG_USB_PRODUCT, vec![b'A'; 256]);
        assert_eq!(tlv.encode().unwrap_err(), PhyError::FieldTooLong);
    }

    #[test]
    fn field_validation_ranges() {
        assert!(validate_field(TAG_LED_GPIO, &[29]).is_ok());
        assert!(validate_field(TAG_LED_GPIO, &[30]).is_err());
        assert!(validate_field(TAG_LED_BRIGHTNESS, &[15]).is_ok());
        assert!(validate_field(TAG_LED_BRIGHTNESS, &[16]).is_err());
        assert!(validate_field(TAG_LED_DRIVER, &[3, 2]).is_ok());
        assert!(validate_field(TAG_LED_DRIVER, &[9]).is_err());
        assert!(validate_field(TAG_LED_DRIVER, &[3, 9]).is_err());
        assert!(validate_field(TAG_OPTS, &[0, 1]).is_ok());
        assert!(validate_field(TAG_OPTS, &[1]).is_err());
    }

    #[test]
    fn describe_matches_python_semantics() {
        let raw = [
            TAG_VID_PID,
            4,
            0x2e,
            0x8a,
            0x10,
            0xfe,
            TAG_OPTS,
            2,
            0x00,
            0x10,
            TAG_UP_BUTTON,
            1,
            0,
        ];
        let desc = describe(&raw).unwrap();
        assert_eq!(
            desc.field(TAG_VID_PID).unwrap().detail.as_deref(),
            Some("VID:PID = 2e8a:10fe")
        );
        assert_eq!(desc.opts().unwrap().0, 0x0010);
        assert!(desc.opts().unwrap().contains(Opts::VAULT));
        assert_eq!(desc.button_timeout(), Some(0));
    }

    #[test]
    fn apply_updates_keeps_existing_order_and_defaults() {
        let mut current = PhyTlv::new();
        current.set(
            TAG_LED_DRIVER,
            vec![LedDriver::Pico.id(), ColorOrder::Bgr.id()],
        );
        current.set(TAG_LED_GPIO, vec![5]);

        // 只改驱动：沿用已有 order。
        let updates = PhyUpdates {
            led_driver: Some(LedDriver::Ws2812),
            ..Default::default()
        };
        let next = updates.apply(&current).unwrap();
        assert_eq!(next.get(TAG_LED_DRIVER), Some(&[3u8, 5][..]));
        assert_eq!(next.get(TAG_LED_GPIO), Some(&[5u8][..]));

        // 只改 order：沿用已有驱动。
        let updates = PhyUpdates {
            led_order: Some(ColorOrder::Rgb),
            ..Default::default()
        };
        let next = updates.apply(&current).unwrap();
        assert_eq!(next.get(TAG_LED_DRIVER), Some(&[1u8, 0][..]));

        // 没有已有驱动时回退 WS2812。
        let empty = PhyTlv::new();
        let next = PhyUpdates {
            led_order: Some(ColorOrder::Gbr),
            ..Default::default()
        }
        .apply(&empty)
        .unwrap();
        assert_eq!(next.get(TAG_LED_DRIVER), Some(&[3u8, 3][..]));
    }

    #[test]
    fn preset_zero_matches_python() {
        let tlv = PhyUpdates::preset_zero().apply(&PhyTlv::new()).unwrap();
        assert_eq!(tlv.get(TAG_LED_DRIVER), Some(&[3u8, 2][..]));
        assert_eq!(tlv.get(TAG_LED_GPIO), Some(&[16u8][..]));
        assert_eq!(tlv.get(TAG_LED_BRIGHTNESS), Some(&[15u8][..]));
        assert_eq!(tlv.get(TAG_UP_BUTTON), Some(&[30u8][..]));
    }

    #[test]
    fn validate_rejects_empty_and_bad_fields() {
        assert_eq!(PhyTlv::new().validate().unwrap_err(), PhyError::Empty);
        let mut tlv = PhyTlv::new();
        tlv.set(TAG_LED_BRIGHTNESS, vec![16]);
        assert!(tlv.validate().is_err());
    }
}
