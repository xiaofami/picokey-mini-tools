//! `core-oath`：OATH / TOTP / HOTP over CCID/PCSC。
//!
//! - [`card::CcidCard`]：APDU 传输抽象（真实 PC/SC 或 fake）；
//! - [`card::OathCard`]：YKOATH 高层协议（info/list/add/delete/rename/code、
//!   access code、reset）；
//! - [`otp`]：RFC 4226/6238 计算、Base32/hex/otpauth URI 解析；
//! - [`fake::FakeCard`]：无需读卡器的内存实现。
//!
//! 真实 PCSC 后端由 feature `device-pcsc` 控制，默认关闭（本机无 libpcsclite 头文件）。
//! access code / secret 只在内存中传递，不进入 argv、日志或错误文本。

pub mod card;
pub mod fake;
pub mod otp;
pub mod qr;
#[cfg(feature = "device-pcsc")]
pub mod transport_pcsc;

pub use card::{
    ApduResponse, CcidCard, OathCard, OathCode, OathCredential, OathCredentialSpec, OathInfo,
    DEFAULT_PERIOD, PERIOD_HINT,
};
pub use fake::FakeCard;
pub use otp::{
    decode_base32, decode_secret, hmac, hotp, parse_otpauth_uri, remaining_seconds, sha1, totp,
    totp_step, OathAlgorithm, OathKind, OtpAuthUri,
};
pub use qr::decode_otpauth_from_image;

/// 危险操作 reset 的强确认文本（与 Python 参考一致）。
pub const RESET_CONFIRM_TEXT: &str = "RESET";
/// reset 操作提示。
pub const RESET_PROMPT: &str =
    "确认清空所有 OATH 账户和 access code? 此操作不可撤销，请输入 RESET 确认。";

use thiserror::Error;

/// OATH 协议/传输错误。
///
/// 错误文本只包含 SW、长度、tag 等结构信息，不包含 secret 或 access code。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OathError {
    #[error("secret 无效（Base32/十六进制格式错误或为空）")]
    InvalidSecret,
    #[error("验证码位数无效: {0}（只支持 6 或 8）")]
    InvalidDigits(u8),
    #[error("OATH 数据格式无效: {0}")]
    Format(String),
    #[error("APDU 通信失败: {0}")]
    Transport(String),
    #[error("APDU 状态错误: {0} (SW={1:04X})")]
    Status(String, u16),
    #[error("找不到账户: {0}")]
    NotFound(String),
    #[error("需要先验证 access code")]
    AccessCodeRequired,
    #[error("access code 错误")]
    AccessCodeInvalid,
    #[error("需要强确认：请输入 {0} 确认")]
    ConfirmationRequired(&'static str),
    #[error("操作已取消")]
    Cancelled,
    #[error("二维码解析失败: {0}")]
    QrCode(String),
    #[error("不支持的算法: {0}")]
    UnsupportedAlgorithm(u8),
}

pub type Result<T> = std::result::Result<T, OathError>;
