//! 敏感值与常量时间比较工具。
//!
//! 不实现 Display/Debug 泄露敏感内容；中间密钥应使用 `zeroize::Zeroizing`。

use zeroize::Zeroizing;

/// 常量时间字节比较（长度不同也会走完比较，不提前返回）。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        // 仍做一次空循环形状外的固定工作；长度本身通常不是秘密。
        let mut diff: u8 = 1;
        let max = a.len().max(b.len());
        for i in 0..max {
            let av = a.get(i).copied().unwrap_or(0);
            let bv = b.get(i).copied().unwrap_or(0);
            diff |= av ^ bv;
        }
        // 强制使用 diff，避免被优化掉。
        return diff == 0 && a.len() == b.len();
    }
    let mut diff: u8 = 0;
    for (av, bv) in a.iter().zip(b.iter()) {
        diff |= av ^ bv;
    }
    diff == 0
}

/// 32 字节敏感材料，Drop 时清零。
pub type Secret32 = Zeroizing<[u8; 32]>;

/// 任意长度敏感材料，Drop 时清零。
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// 从 EF_PIN payload 解析出的非敏感元信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinInfo {
    pub retries: u8,
    pub power_cycle_locked: bool,
    pub pin_length: u8,
    pub legacy: bool,
    pub format_version: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_basic() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }
}
