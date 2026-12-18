//! T3 集成测试：离线 PIN 审计核心。
//!
//! 全部使用合成 EF_PIN（固定非真实 PIN），验证小空间枚举、范围限制、
//! legacy 格式与参数校验；不接触真实备份或 PIN。

mod common;

use common::base_image;
use core_backup::audit::{audit_pin, audit_pin_with_progress, AuditError, AuditOptions};
use core_backup::BackupError;
use core_crypto::kdf;
use core_flash::constants::PHY_MARKER_OFFSET;
use core_flash::ef::EF_PIN_FID;
use core_flash::testing::{build_phymarker, make_flash_image, FlashRecord, TEST_UID};

fn options(threads: usize, start: u64, end: Option<u64>) -> AuditOptions {
    AuditOptions {
        threads,
        start,
        end,
    }
}

#[test]
fn finds_pin_in_small_space() {
    let image = base_image("123");
    let result = audit_pin(&image, &options(4, 0, Some(999))).unwrap();
    assert_eq!(result.found.as_deref(), Some("123"));
}

#[test]
fn single_thread_also_finds_pin() {
    let image = base_image("123");
    let result = audit_pin(&image, &options(1, 0, Some(999))).unwrap();
    assert_eq!(result.found.as_deref(), Some("123"));
}

#[test]
fn reports_not_found_and_full_tried_count() {
    let image = base_image("123");
    let result = audit_pin(&image, &options(2, 0, Some(100))).unwrap();
    assert_eq!(result.found, None);
    // 未找到时所有线程完整跑完，tried 等于区间大小 0..=100。
    assert_eq!(result.tried, 101);
}

#[test]
fn respects_start_and_end_range() {
    let image = base_image("123");
    let exact = audit_pin(&image, &options(1, 123, Some(123))).unwrap();
    assert_eq!(exact.found.as_deref(), Some("123"));

    let below = audit_pin(&image, &options(1, 0, Some(122))).unwrap();
    assert_eq!(below.found, None);
    assert_eq!(below.tried, 123);

    let above = audit_pin(&image, &options(2, 124, Some(999))).unwrap();
    assert_eq!(above.found, None);
}

#[test]
fn progress_callback_reports_1024_chunks() {
    let image = base_image("1234");
    let calls = std::sync::Mutex::new(Vec::new());
    let result = audit_pin_with_progress(
        &image,
        &options(2, 0, Some(9999)),
        Some(&|done| calls.lock().unwrap().push(done)),
    )
    .unwrap();
    assert_eq!(result.found.as_deref(), Some("1234"));
    let calls = calls.into_inner().unwrap();
    assert!(!calls.is_empty(), "应至少报告一次进度");
    assert!(calls.iter().all(|done| done % 1024 == 0));
}

#[test]
fn legacy_pin_payload_uses_double_hash() {
    let pin = "042";
    let pin16 = kdf::pin_digest16(pin.as_bytes());
    let mut payload = vec![0x05u8, pin.len() as u8];
    payload.extend_from_slice(&kdf::double_hash_pin(&pin16, &TEST_UID));
    assert_eq!(payload.len(), 34);
    let image = make_flash_image(&[FlashRecord::new(EF_PIN_FID as u32, payload)], &TEST_UID);

    let result = audit_pin(&image, &options(2, 0, Some(999))).unwrap();
    // 结果补零到 PIN 长度。
    assert_eq!(result.found.as_deref(), Some("042"));
}

#[test]
fn rejects_invalid_options() {
    let image = base_image("123");

    let error = audit_pin(&image, &options(0, 0, None)).unwrap_err();
    assert!(matches!(
        error,
        BackupError::Audit(AuditError::InvalidThreads(0))
    ));

    let error = audit_pin(&image, &options(1, 5, Some(4))).unwrap_err();
    assert!(matches!(
        error,
        BackupError::Audit(AuditError::InvalidRange { start: 5, end: 4 })
    ));

    // 3 位 PIN 空间为 1000，end=1000 越界。
    let error = audit_pin(&image, &options(1, 0, Some(1000))).unwrap_err();
    assert!(matches!(
        error,
        BackupError::Audit(AuditError::RangeOutOfSpace(3))
    ));
}

#[test]
fn rejects_corrupt_phy_marker() {
    let mut image = base_image("123");
    let corrupt = build_phymarker(&TEST_UID, true);
    image[PHY_MARKER_OFFSET..PHY_MARKER_OFFSET + corrupt.len()].copy_from_slice(&corrupt);

    let error = audit_pin(&image, &options(1, 0, Some(999))).unwrap_err();
    assert!(matches!(error, BackupError::Audit(AuditError::MarkerCrc)));
}

#[test]
fn wrong_pin_verifier_yields_no_match() {
    // verifier 由 PIN "999" 生成，但审计区间只覆盖 0..=100。
    let image = base_image("999");
    let result = audit_pin(&image, &options(1, 0, Some(100))).unwrap();
    assert_eq!(result.found, None);
}
