use std::collections::VecDeque;

/// 通知级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyLevel {
    Info,
    Success,
    Warn,
    Error,
}

impl NotifyLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "信息",
            Self::Success => "成功",
            Self::Warn => "警告",
            Self::Error => "错误",
        }
    }
}

/// 一条通知记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub level: NotifyLevel,
    pub message: String,
}

/// 固定上限的通知 ring buffer。
#[derive(Debug, Clone)]
pub struct NotificationRing {
    items: VecDeque<Notification>,
    capacity: usize,
}

impl NotificationRing {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            items: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, level: NotifyLevel, message: impl Into<String>) {
        let message = sanitize_message(&message.into());
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(Notification { level, message });
    }

    pub fn items(&self) -> impl DoubleEndedIterator<Item = &Notification> {
        self.items.iter()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn latest(&self) -> Option<&Notification> {
        self.items.back()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }
}

impl Default for NotificationRing {
    fn default() -> Self {
        Self::new(200)
    }
}

/// 日志 ring（仅内存）。与通知分离，便于“操作日志”页面展示。
pub type LogRing = NotificationRing;

/// 需要脱敏的敏感键名/片段（小写匹配）。
const SENSITIVE_MARKERS: &[&str] = &[
    "pin",
    "secret",
    "access_code",
    "accesscode",
    "password",
    "passwd",
    "keydev",
    "kdev",
    "seed",
    "mnemonic",
    "private_key",
    "privatekey",
    "totp",
    "hotp",
    "otp",
    "credential",
];

/// 判断文本是否命中敏感标记。
pub fn contains_sensitive_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SENSITIVE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// 对可能包含敏感值的消息做脱敏。
///
/// 规则：
/// - 命中敏感标记时，不保留原文值，只保留“[已脱敏]”占位；
/// - 对 `key=value` / `key: value` 形式做值掩码；
/// - 纯消息不命中时原样返回。
pub fn sanitize_message(message: &str) -> String {
    if !contains_sensitive_marker(message) {
        return message.to_owned();
    }
    // 逐行处理，尽量保留结构但掩码敏感值。
    message
        .lines()
        .map(sanitize_line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn sanitize_line(line: &str) -> String {
    // 不含敏感标记的行原样保留（多行消息中只有部分行敏感）。
    if !contains_sensitive_marker(line) {
        return line.to_owned();
    }

    // 先确定 key 前缀：首个 `=`/`:`/`：` 或空白之前的部分。
    // 只按 key 判定敏感性，避免 base64/URL 值中的 `=` 被当成新的分隔符而泄漏前缀。
    let key_end = line
        .find(|c: char| matches!(c, '=' | ':' | '：') || c.is_whitespace())
        .unwrap_or(line.len());
    let key = &line[..key_end];
    if !contains_sensitive_marker(key) {
        // key 本身不敏感但整行含敏感词：无法安全拆分，整体脱敏（不保留原文）。
        return "[已脱敏：消息包含敏感字段]".to_owned();
    }

    let rest = &line[key_end..];
    let sep_len: usize = rest
        .chars()
        .take_while(|c| matches!(c, '=' | ':' | '：'))
        .map(char::len_utf8)
        .sum();
    let (sep, after_sep) = rest.split_at(sep_len);
    // 保留分隔符后的空白，输出更易读。
    let leading: String = after_sep
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect();
    format!("{key}{sep}{leading}[已脱敏]")
}

/// 便于调用方在记录前显式脱敏（与 push 内部脱敏双保险）。
pub fn redact_sensitive_value(_value: &str) -> &'static str {
    "[已脱敏]"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_keeps_capacity() {
        let mut ring = NotificationRing::new(3);
        ring.push(NotifyLevel::Info, "a");
        ring.push(NotifyLevel::Info, "b");
        ring.push(NotifyLevel::Info, "c");
        ring.push(NotifyLevel::Info, "d");
        let msgs: Vec<_> = ring.items().map(|n| n.message.as_str()).collect();
        assert_eq!(msgs, vec!["b", "c", "d"]);
        assert_eq!(ring.len(), 3);
    }

    #[test]
    fn ring_zero_capacity_becomes_one() {
        let mut ring = NotificationRing::new(0);
        ring.push(NotifyLevel::Info, "only");
        ring.push(NotifyLevel::Info, "new");
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.latest().unwrap().message, "new");
    }

    #[test]
    fn sanitize_masks_sensitive_kv() {
        let out = sanitize_message("PIN=123456");
        assert_eq!(out, "PIN=[已脱敏]");
        assert!(!out.contains("123456"));
    }

    #[test]
    fn sanitize_masks_sensitive_colon() {
        let out = sanitize_message("access_code: abcdef");
        assert_eq!(out, "access_code: [已脱敏]");
        assert!(!out.contains("abcdef"));
    }

    #[test]
    fn sanitize_masks_base64_value_without_prefix_leak() {
        // base64 尾巴的 `==` 不能被当成新的分隔符，导致前缀泄漏。
        let out = sanitize_message("access_code: dGVzdA==");
        assert_eq!(out, "access_code: [已脱敏]");
        assert!(!out.contains("dGVzdA"));
    }

    #[test]
    fn sanitize_masks_value_containing_equals() {
        let out = sanitize_message("secret: abc=def");
        assert_eq!(out, "secret: [已脱敏]");
        assert!(!out.contains("abc"));
        assert!(!out.contains("def"));
    }

    #[test]
    fn sanitize_multiline_only_redacts_sensitive_lines() {
        let input = "设备已连接\nPIN=123456\naccess_code: dGVzdA==\n普通文本=ok";
        let out = sanitize_message(input);
        assert_eq!(
            out,
            "设备已连接\nPIN=[已脱敏]\naccess_code: [已脱敏]\n普通文本=ok"
        );
        assert!(!out.contains("123456"));
        assert!(!out.contains("dGVzdA"));
    }

    #[test]
    fn sanitize_keeps_normal_message() {
        let msg = "设备已连接：PicoKey";
        assert_eq!(sanitize_message(msg), msg);
    }

    #[test]
    fn sanitize_hides_unstructured_sensitive() {
        let out = sanitize_message("user typed secret in dialog");
        assert!(!out.contains("typed secret in dialog"));
        assert!(out.contains("已脱敏"));
    }

    #[test]
    fn push_also_sanitizes() {
        let mut ring = NotificationRing::new(10);
        ring.push(NotifyLevel::Warn, "PIN=000000");
        let msg = &ring.latest().unwrap().message;
        assert!(!msg.contains("000000"));
        assert!(msg.contains("已脱敏"));
    }

    #[test]
    fn redact_sensitive_value_is_fixed() {
        assert_eq!(redact_sensitive_value("anything"), "[已脱敏]");
    }
}
