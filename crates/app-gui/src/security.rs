//! 安全策略：敏感值清零、日志脱敏、安全输出与“不回显”约定。
//!
//! - 敏感输入由 [`SensitiveBuffer`]（本模块）或 [`crate::state::SecretInput`]
//!   持有，均为 `zeroize`：Drop/覆盖时清零，`Debug`/`Display` 永不输出内容；
//! - [`redact_for_log`] 在 [`crate::notifications::sanitize_message`] 之上，
//!   对 PIN/secret/keydev/验证码/access code/审计结果做统一兜底脱敏；
//! - [`write_secure_output`] 委托 core-backup：输出强制 `0600`、拒绝符号链接；
//! - [`masked`] 供面板默认掩码显示：任何敏感值都不直接回显。

use std::fmt;
use std::path::Path;

use core_backup::secure_io::{self, SecureIoError};
use zeroize::Zeroizing;

/// 统一脱敏占位。
pub const REDACTED: &str = "[已脱敏]";

/// 日志中需要脱敏的敏感字段关键词（小写匹配；中文关键词原样匹配）。
const SENSITIVE_WORDS: &[&str] = &[
    "pin",
    "secret",
    "keydev",
    "kdev",
    "access code",
    "access_code",
    "accesscode",
    "验证码",
    "动态码",
    "密码",
    "候选",
    "审计结果",
    "otp",
    "totp",
    "hotp",
];

/// Drop 时清零的敏感字符串；`Debug`/`Display` 永远不输出内容。
///
/// 与 [`crate::state::SecretInput`] 的区别：本类型不携带 UI 可见性状态，
/// 适合在任务线程、审计结果等非 UI 场景中短期持有明文。
#[derive(Default)]
pub struct SensitiveBuffer(Zeroizing<String>);

impl SensitiveBuffer {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// 读取明文用于 KDF/协议调用；调用方不得记录返回值。
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 覆盖值；旧值由 `Zeroizing` 在赋值时清零。
    pub fn set(&mut self, value: impl Into<String>) {
        self.0 = Zeroizing::new(value.into());
    }

    /// 清空并清零。
    pub fn clear(&mut self) {
        self.0 = Zeroizing::new(String::new());
    }

    /// 掩码显示（只暴露长度）。
    pub fn masked(&self) -> String {
        masked(&self.0)
    }
}

impl fmt::Debug for SensitiveBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensitiveBuffer")
            .field("value", &"<已隐藏>")
            .field("len", &self.0.len())
            .finish()
    }
}

impl fmt::Display for SensitiveBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<已隐藏>")
    }
}

/// 面板/日志默认显示：按字符数掩码，不泄漏任何内容。
pub fn masked(value: &str) -> String {
    "•".repeat(value.chars().count())
}

/// 对一行日志做脱敏：先走通知模块的 `key=value` 规则，再兜底中文/裸值形式。
pub fn redact_for_log(message: &str) -> String {
    message
        .lines()
        .map(|line| redact_line(&crate::notifications::sanitize_message(line)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_line(line: &str) -> String {
    let Some(end) = first_sensitive_word_end(line) else {
        return line.to_owned();
    };
    let (head, tail) = line.split_at(end);
    format!("{head}{}", mask_first_value(tail))
}

/// 第一个敏感关键词的结束字节位置（`to_ascii_lowercase` 不改变字节长度）。
fn first_sensitive_word_end(line: &str) -> Option<usize> {
    let lower = line.to_ascii_lowercase();
    SENSITIVE_WORDS
        .iter()
        .filter_map(|word| lower.find(word).map(|start| start + word.len()))
        .min()
}

/// 把关键词之后的第一个“值 token”（长度 ≥ 4）替换为 [`REDACTED`]。
fn mask_first_value(tail: &str) -> String {
    let mut out = String::with_capacity(tail.len());
    let mut index = 0;
    let mut masked = false;
    while index < tail.len() {
        let ch = tail[index..].chars().next().expect("索引位于字符边界");
        if !masked && ch.is_ascii_alphanumeric() {
            let start = index;
            let mut end = index + ch.len_utf8();
            while end < tail.len() {
                let next = tail.as_bytes()[end];
                if next.is_ascii_alphanumeric() || matches!(next, b'+' | b'/' | b'=' | b'_' | b'-')
                {
                    end += 1;
                } else {
                    break;
                }
            }
            let token = &tail[start..end];
            if token.len() >= 4 {
                out.push_str(REDACTED);
                masked = true;
            } else {
                out.push_str(token);
            }
            index = end;
            continue;
        }
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

/// 写出敏感输出：权限 `0600`、拒绝符号链接/目录（委托 core-backup 的 `secure_io`）。
pub fn write_secure_output(path: &Path, data: &[u8]) -> Result<(), SecureIoError> {
    secure_io::write_secure(path, data)
}

/// 把已有文件权限收紧到 `0600`（例如外部工具刚写出的备份）。
pub fn enforce_secure_permissions(path: &Path) -> Result<(), SecureIoError> {
    secure_io::enforce_0600(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "918273";
    const SECRET: &str = "JBSWY3DPEHPK3PXP";
    const KEYDEV: &str = "00112233445566778899aabbccddeeff";
    const CODE: &str = "654321";
    const ACCESS_CODE: &str = "s3cr3t";
    const AUDIT: &str = "482915";

    fn samples() -> [&'static str; 6] {
        [PIN, SECRET, KEYDEV, CODE, ACCESS_CODE, AUDIT]
    }

    fn assert_no_samples(text: &str) {
        for sample in samples() {
            assert!(!text.contains(sample), "泄漏样例值 {sample}: {text}");
        }
    }

    #[test]
    fn redacts_every_sensitive_category() {
        let messages = [
            format!("PIN={PIN}"),
            format!("secret {SECRET}"),
            format!("keydev={KEYDEV}"),
            format!("TOTP 验证码 {CODE}"),
            format!("access code {ACCESS_CODE}"),
            format!("审计结果：候选 PIN {AUDIT}（尝试 1000 次）"),
        ];
        for message in messages {
            let out = redact_for_log(&message);
            assert!(out.contains("已脱敏"), "未脱敏: {message} -> {out}");
            assert_no_samples(&out);
        }
    }

    #[test]
    fn keeps_ordinary_text() {
        let message = "设备已连接：PicoKey，记录 42 条";
        assert_eq!(redact_for_log(message), message);
    }

    #[test]
    fn multiline_redacts_only_sensitive_lines() {
        let input = format!("设备已连接\n验证码 {CODE}\n普通文本=ok");
        let out = redact_for_log(&input);
        assert!(out.contains("设备已连接"));
        assert!(out.contains("普通文本=ok"));
        assert_no_samples(&out);
    }

    #[test]
    fn sensitive_buffer_hides_and_clears() {
        let mut buffer = SensitiveBuffer::new(PIN);
        assert!(!format!("{buffer:?}").contains(PIN));
        assert!(!format!("{buffer}").contains(PIN));
        assert_eq!(buffer.expose(), PIN);
        assert_eq!(buffer.masked().chars().count(), PIN.chars().count());
        buffer.set(SECRET);
        assert_eq!(buffer.expose(), SECRET);
        buffer.clear();
        assert!(buffer.is_empty());
        assert_eq!(buffer.masked(), "");
    }

    #[test]
    fn masked_keeps_only_length() {
        assert_eq!(masked("1234"), "••••");
        assert_eq!(masked("口令abc"), "•••••");
        assert_eq!(masked(""), "");
    }
}
