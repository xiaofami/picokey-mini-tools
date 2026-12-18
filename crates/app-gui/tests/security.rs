//! T6 安全回归测试：日志脱敏、敏感值隐藏/清零、安全输出（0600、拒绝符号链接）。
//!
//! 只使用合成样例值与临时目录，不接触真实设备、备份或 PIN。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use app_gui::notifications::{NotificationRing, NotifyLevel};
use app_gui::security::{self, SensitiveBuffer};
use app_gui::state::SecretInput;
use app_gui::workspaces::oath::CodeView;
use app_gui::workspaces::offline::AuditOutcome;
use core_oath::OathKind;
use zeroize::Zeroizing;

const PIN: &str = "918273";
const SECRET: &str = "JBSWY3DPEHPK3PXP";
const KEYDEV: &str = "00112233445566778899aabbccddeeff";
const CODE: &str = "654321";
const ACCESS_CODE: &str = "s3cr3t";
const AUDIT_RESULT: &str = "482915";

const SAMPLES: [&str; 6] = [PIN, SECRET, KEYDEV, CODE, ACCESS_CODE, AUDIT_RESULT];

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("app-gui-security-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_no_samples(text: &str) {
    for sample in SAMPLES {
        assert!(!text.contains(sample), "泄漏样例值 {sample}: {text}");
    }
}

// ---------------------------------------------------------------------------
// 日志脱敏
// ---------------------------------------------------------------------------

#[test]
fn log_messages_never_contain_sensitive_values() {
    let messages = [
        format!("PIN={PIN}"),
        format!("secret: {SECRET}"),
        format!("keydev={KEYDEV}"),
        format!("TOTP 验证码 {CODE}"),
        format!("access code {ACCESS_CODE}"),
        format!("审计结果：候选 PIN {AUDIT_RESULT}（尝试 1000 次）"),
    ];
    let mut ring = NotificationRing::new(64);
    for message in &messages {
        let redacted = security::redact_for_log(message);
        assert!(
            redacted.contains("已脱敏"),
            "未脱敏: {message} -> {redacted}"
        );
        ring.push(NotifyLevel::Warn, redacted);
    }
    for item in ring.items() {
        assert_no_samples(&item.message);
    }
}

#[test]
fn notification_ring_sanitizes_direct_pushes() {
    let mut ring = NotificationRing::new(16);
    ring.push(NotifyLevel::Warn, format!("PIN={PIN}"));
    ring.push(NotifyLevel::Warn, format!("secret {SECRET}"));
    ring.push(NotifyLevel::Warn, format!("keydev={KEYDEV}"));
    ring.push(NotifyLevel::Warn, format!("TOTP {CODE}"));
    ring.push(NotifyLevel::Warn, format!("候选 PIN {AUDIT_RESULT}"));
    for item in ring.items() {
        assert_no_samples(&item.message);
    }
}

#[test]
fn ordinary_log_text_is_preserved() {
    let message = "设备已连接：PicoKey，读取 42 条记录";
    assert_eq!(security::redact_for_log(message), message);
    assert_eq!(security::redact_for_log(""), "");
}

// ---------------------------------------------------------------------------
// 面板不回显 + 敏感类型清零
// ---------------------------------------------------------------------------

#[test]
fn panels_do_not_echo_secrets_by_default() {
    let pin = SecretInput::new(PIN);
    assert!(!format!("{pin:?}").contains(PIN));
    assert!(!pin.masked().contains(PIN));

    let code = CodeView {
        name: "rfc".to_owned(),
        code: Zeroizing::new(CODE.to_owned()),
        kind: OathKind::Totp,
        remaining: Some(30),
        counter: None,
    };
    assert!(!format!("{code:?}").contains(CODE));
    assert!(!code.masked().contains(CODE));

    let outcome = AuditOutcome {
        found: Some(SecretInput::new(AUDIT_RESULT)),
        tried: 10,
        elapsed_ms: 1,
    };
    assert!(!format!("{outcome:?}").contains(AUDIT_RESULT));
}

#[test]
fn sensitive_buffer_hides_and_zeroizes_on_clear() {
    let mut buffer = SensitiveBuffer::new(PIN);
    assert!(!format!("{buffer:?}").contains(PIN));
    assert!(!format!("{buffer}").contains(PIN));
    assert_eq!(buffer.expose(), PIN);

    buffer.clear();
    assert!(buffer.is_empty());
    assert_eq!(buffer.expose(), "");
}

// ---------------------------------------------------------------------------
// 安全输出：0600 + 拒绝符号链接
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn secure_output_is_0600_and_rejects_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("output");
    let path = dir.join("out.bin");
    security::write_secure_output(&path, b"secret-data").unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "敏感输出必须是 0600");

    let target = dir.join("target.bin");
    fs::write(&target, b"keep").unwrap();
    let link = dir.join("link.bin");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let error = security::write_secure_output(&link, b"data").unwrap_err();
    assert!(matches!(
        error,
        core_backup::secure_io::SecureIoError::Symlink(_)
    ));
    assert_eq!(fs::read(&target).unwrap(), b"keep", "不得跟随符号链接写入");

    let _ = fs::remove_dir_all(dir);
}

#[cfg(not(unix))]
#[test]
fn secure_output_writes_file() {
    let dir = temp_dir("output");
    let path = dir.join("out.bin");
    security::write_secure_output(&path, b"secret-data").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"secret-data");
    let _ = fs::remove_dir_all(dir);
}
