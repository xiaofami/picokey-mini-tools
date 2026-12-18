//! `core-ctap`：CTAP2.3 设备协议核心。
//!
//! - [`Device`]：GUI 使用的领域接口（设备信息、PIN、resident passkey、配置、reset）；
//! - [`Ctap2Client`]：在任意 [`Transport`] 上实现的 CTAP2 高层协议；
//! - [`FakeDevice`]：无需硬件的内存实现；
//! - `HidTransport`：feature `device-hid` 启用的真实 HID 后端。
//!
//! 默认 feature 不启用真实硬件后端，因此无需系统 hidapi/libudev 头文件即可测试。
//! PIN 只存在于内存中的 `Zeroizing` 缓冲，不进入 argv、日志或错误文本。

pub mod device;
pub mod fake;
#[cfg(feature = "device-hid")]
pub mod transport_hid;

pub use device::{
    check_confirmation, client_pin, config_cmd, cred_mgmt, hid, min_pin_param, permission, status,
    status_message, AuthenticatorInfo, CoseAlgorithm, CoseKey, CredentialMetadata, Ctap2Client,
    Device, DeviceDescriptor, MinPinLengthUpdate, PinRetries, RelyingParty, ResidentCredential,
    ResidentRp, Transport, UserInfo,
};
pub use fake::{sample_resident, FakeCall, FakeDevice};
#[cfg(feature = "device-hid")]
pub use transport_hid::{HidCapabilities, HidTransport};

/// 危险操作 reset 的强确认文本（与 Python 参考一致）。
pub const RESET_CONFIRM_TEXT: &str = "RESET";
/// reset 前展示的警告。
pub const RESET_PROMPT: &str =
    "!!! 此操作会清空所有 passkey、PIN 和配置 !!! 输入 RESET 确认，之后请在设备上触摸按钮。";
/// 需要触摸设备时的提示。
pub const TOUCH_PROMPT: &str = "请在设备上触摸按钮确认（可能需要持续按住直到完成）...";
/// 触摸超时/取消时的提示。
pub const TOUCH_TIMEOUT_HINT: &str = "操作超时或已取消（可能需要在设备上触摸确认）。";

use thiserror::Error;

/// CTAP2/HID 错误。
///
/// 文本只包含状态码、结构信息与中文说明，不包含 PIN、token 或凭据内容。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CtapError {
    #[error("CTAP 错误 0x{0:02X}（{1}）")]
    Status(u8, &'static str),
    #[error("{0}")]
    Cbor(String),
    #[error("与设备通信失败: {0}")]
    Transport(String),
    #[error("未检测到 FIDO 设备。请确认设备已插好，并检查 hidraw 访问权限。")]
    NoDevice,
    #[error("需要强确认：请输入 {0} 确认")]
    ConfirmationRequired(&'static str),
    #[error("操作已取消")]
    Cancelled,
    #[error("{}", TOUCH_TIMEOUT_HINT)]
    Timeout,
    #[error("PIN 长度无效：需要在 {min}-{max} 之间")]
    PinLength { min: usize, max: usize },
    #[error("设备尚未设置 PIN")]
    PinNotSet,
    #[error("PIN 已经设置过了，请使用修改 PIN 功能")]
    PinAlreadySet,
    #[error("参数无效: {0}")]
    InvalidParameter(&'static str),
    #[error("长度无效: {0}")]
    InvalidLength(&'static str),
    #[error("设备/后端不支持: {0}")]
    Unsupported(&'static str),
}

/// 便捷结果类型。
pub type Result<T> = std::result::Result<T, CtapError>;
