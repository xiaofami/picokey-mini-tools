//! 分层错误类型。
//!
//! 所有错误文本都只包含长度、字段位置等结构信息，**绝不包含** PIN、密钥、
//! 明文或密文字节，避免异常信息成为敏感数据泄漏通道。

use thiserror::Error;

/// 密码学原语错误（KDF / PIN / GCM / CBC / 凭据解密）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// PIN 校验失败，或 PIN 会话密钥无法解开 PIN 包装的 keydev。
    #[error("PIN 验证失败")]
    InvalidPin,
    /// 不支持的 `EF_PIN` 格式。
    #[error("不支持的 EF_PIN 格式")]
    UnsupportedPinFormat,
    /// 不支持的椭圆曲线。
    #[error("不支持的椭圆曲线")]
    UnsupportedCurve,
    /// 不支持的 PIN KDF / 凭据协议版本。
    #[error("不支持的 KDF 或协议版本")]
    UnsupportedVersion,
    /// 输入长度不符合要求（只包含长度信息，不含内容）。
    #[error("长度无效: {0}")]
    Length(&'static str),
    /// 结构/字段格式错误。
    #[error("密码学格式错误: {0}")]
    Format(String),
    /// 解密、HMAC/AEAD 校验失败（PIN 错误或数据损坏）。
    #[error("解密或校验失败: {0}")]
    Integrity(String),
}

impl CryptoError {
    /// 是否为错误 PIN（与“密文损坏”区分，供上层映射不同错误文案）。
    pub fn is_invalid_pin(&self) -> bool {
        matches!(self, Self::InvalidPin)
    }

    /// 是否为完整性/损坏类错误。
    pub fn is_integrity(&self) -> bool {
        matches!(self, Self::Integrity(_))
    }
}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// 对象容器错误（PKOC manifest / PKOR record）。
///
/// 分为「格式」与「完整性」两层：前者对应结构/字段非法，后者对应 HMAC/AEAD
/// 校验失败或解密失败，便于上层区分“容器损坏”与“根密钥不匹配”。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContainerError {
    #[error("容器格式错误: {0}")]
    Format(String),
    #[error("容器完整性校验失败: {0}")]
    Integrity(String),
}

impl ContainerError {
    pub fn is_integrity(&self) -> bool {
        matches!(self, Self::Integrity(_))
    }
}

pub type ContainerResult<T> = Result<T, ContainerError>;
