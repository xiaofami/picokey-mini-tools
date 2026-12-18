//! T3 集成测试：结构摘要（无需 PIN）、PIN 校验、resident/OATH 提取与
//! 跨设备导入 roundtrip（源提取 JSON → 目标备份 patch → patched 镜像可再解析）。
//!
//! 全部使用 T0 合成镜像与固定的非真实 PIN/UID，不接触真实设备、备份或 PIN。

mod common;

use common::{
    base_image, base_image_for_uid, serial_hash, source_document, temp_dir, OTHER_UID, SOURCE_UID,
    TEST_PIN,
};
use core_backup::extract::{
    extract_credentials, extract_to_json_file, structure_summary, structure_to_json_file,
};
use core_backup::import::{
    import_credentials, write_patched_outputs, ImportOnly, ImportOptions, SourceBundle,
};
use core_backup::json_schema::{ExtractDocument, StructureDocument};
use core_backup::BackupError;
use core_flash::constants::PHY_MARKER_OFFSET;
use core_flash::testing::{build_phymarker, TEST_UID};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn imported_outcome() -> core_backup::import::ImportOutcome {
    let source = SourceBundle::from_json(&source_document(true)).unwrap();
    import_credentials(
        &source,
        &base_image(TEST_PIN),
        TEST_PIN.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap()
}

#[test]
fn structure_summary_reports_layout_without_pin() {
    let image = base_image(TEST_PIN);
    let document = structure_summary(&image, None).unwrap();
    assert_eq!(document.schema, core_backup::json_schema::STRUCTURE_SCHEMA);
    assert_eq!(
        document.device.serial_uid.as_deref(),
        Some("0102030405060708")
    );
    let expected_hash = hex::encode(serial_hash());
    assert_eq!(
        document.device.serial_hash.as_deref(),
        Some(expected_hash.as_str())
    );

    assert!(document.pin.present);
    assert_eq!(document.pin.length, Some(35));
    assert_eq!(document.pin.retries, Some(5));
    assert_eq!(document.pin.power_cycle_locked, Some(false));
    assert_eq!(document.pin.legacy, Some(false));
    assert_eq!(document.pin.format_version, Some(1));

    assert!(document.keydev.present);
    assert_eq!(document.keydev.format.as_deref(), Some("raw32"));

    let marker = document.phymarker.as_ref().expect("phymarker 应存在");
    assert!(marker.crc_ok);
    assert_eq!(marker.addr, "0x10100000");

    assert_eq!(document.flash.record_count, 2);
    assert!(document.flash.chain_errors.is_empty());
    assert!(document.resident_containers.is_empty());
    assert_eq!(document.oath.container_markers, 0);

    // 结构摘要不产生任何凭据字段（只读、无需 PIN）。
    assert!(document.warnings.is_empty());
}

#[test]
fn structure_summary_uid_override_handles_bad_marker_crc() {
    let mut image = base_image(TEST_PIN);
    let corrupt = build_phymarker(&TEST_UID, true);
    image[PHY_MARKER_OFFSET..PHY_MARKER_OFFSET + corrupt.len()].copy_from_slice(&corrupt);

    let error = structure_summary(&image, None).unwrap_err();
    assert!(matches!(error, BackupError::Integrity(_)));

    let document = structure_summary(&image, Some(OTHER_UID)).unwrap();
    let expected = hex::encode(OTHER_UID);
    assert_eq!(
        document.device.serial_uid.as_deref(),
        Some(expected.as_str())
    );
    assert!(document.phymarker.is_none());
    assert!(!document.warnings.is_empty());
}

#[test]
fn extract_requires_correct_pin_and_reports_no_credentials() {
    let image = base_image(TEST_PIN);

    let error = extract_credentials(&image, b"000000", None).unwrap_err();
    assert!(matches!(error, BackupError::InvalidPin));

    // PIN 正确但没有 resident/OATH 凭据：不返回空文档而是明确报错。
    let error = extract_credentials(&image, TEST_PIN.as_bytes(), None).unwrap_err();
    assert!(matches!(error, BackupError::NoCredentials));

    // 显式 UID 覆盖会改变 PIN verifier 的 salt，因此同样被拒绝。
    let error = extract_credentials(&image, TEST_PIN.as_bytes(), Some(OTHER_UID)).unwrap_err();
    assert!(matches!(error, BackupError::InvalidPin));
}

#[test]
fn import_roundtrip_rebuilds_credentials_for_target_uid() {
    let source = SourceBundle::from_json(&source_document(true)).unwrap();
    let target = base_image(TEST_PIN);
    let outcome = import_credentials(
        &source,
        &target,
        TEST_PIN.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap();

    assert_eq!(outcome.patched.len(), target.len());
    assert_ne!(outcome.patched, target);
    assert_eq!(outcome.resident.len(), 1);
    assert_eq!(outcome.resident[0].rp_id, "example.com");
    assert_eq!(outcome.resident[0].credential_id_hex, "deadbeefcafe");
    assert_eq!(outcome.oath_imported, ["alice@example.com"]);
    assert!(outcome.oath_skipped.is_empty());

    // patched 镜像用目标设备 PIN 可再次完整解析。
    let extracted = extract_credentials(&outcome.patched, TEST_PIN.as_bytes(), None).unwrap();
    assert_eq!(extracted.resident().len(), 1);
    assert_eq!(extracted.oath().len(), 1);

    let resident = &extracted.resident()[0];
    assert_eq!(resident.rp_id, "example.com");
    assert_eq!(resident.credential_id_hex, "deadbeefcafe");
    assert_eq!(resident.resident_id_hex, hex::encode(common::resident_id()));
    let expected_key = "11".repeat(32);
    assert_eq!(
        resident.private_key_hex.as_deref(),
        Some(expected_key.as_str())
    );
    assert_eq!(resident.alg, -7);
    assert_eq!(resident.curve, 1);
    assert_eq!(resident.private_key_encoding.as_deref(), Some("raw"));

    let oath = &extracted.oath()[0];
    assert_eq!(oath.name, "alice@example.com");
    assert_eq!(oath.account_type, "TOTP");
    assert_eq!(oath.algorithm, "SHA1");
    assert_eq!(
        oath.secret_hex.as_deref(),
        Some(hex::encode(b"hello-oath-secret").as_str())
    );
    assert_eq!(oath.period, Some(30));

    // 提取结果的身份来自目标 phy marker，而不是源 JSON 的 UID。
    let device = extracted.document.device.as_ref().unwrap();
    assert_eq!(device.serial_uid.as_deref(), Some("0102030405060708"));

    // 错误 PIN / 错误 UID 覆盖在 patched 镜像上同样被拒绝。
    assert!(matches!(
        extract_credentials(&outcome.patched, b"000000", None),
        Err(BackupError::InvalidPin)
    ));
    assert!(matches!(
        extract_credentials(&outcome.patched, TEST_PIN.as_bytes(), Some(OTHER_UID)),
        Err(BackupError::InvalidPin)
    ));

    // 结构摘要不需要 PIN；UID 覆盖只影响身份展示。
    let structure = structure_summary(&outcome.patched, None).unwrap();
    assert_eq!(
        structure.device.serial_uid.as_deref(),
        Some("0102030405060708")
    );
    assert_eq!(structure.resident_containers.len(), 1);
    assert!(structure.resident_containers[0].marker_valid);
    assert_eq!(structure.oath.container_markers, 1);
    let overridden = structure_summary(&outcome.patched, Some(OTHER_UID)).unwrap();
    let expected = hex::encode(OTHER_UID);
    assert_eq!(
        overridden.device.serial_uid.as_deref(),
        Some(expected.as_str())
    );
}

#[test]
fn roundtrip_from_actually_extracted_source_json() {
    const SOURCE_PIN: &str = "654321";

    // 1. 在源设备（SOURCE_UID）合成镜像上重建凭据，得到真实的提取 JSON。
    let mut seed_document = source_document(true);
    seed_document.device = None;
    let seed = SourceBundle::from_json(&seed_document).unwrap();
    let source_image = base_image_for_uid(SOURCE_UID, SOURCE_PIN);
    let patched_source = import_credentials(
        &seed,
        &source_image,
        SOURCE_PIN.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap();
    let source_json = extract_credentials(&patched_source.patched, SOURCE_PIN.as_bytes(), None)
        .unwrap()
        .document;
    let source_uid_hex = hex::encode(SOURCE_UID);
    assert_eq!(
        source_json.device.as_ref().unwrap().serial_uid.as_deref(),
        Some(source_uid_hex.as_str())
    );

    // 2. 源提取 JSON → 目标备份 patch（不同 UID 的设备间迁移）。
    let target_image = base_image(TEST_PIN);
    let outcome = import_credentials(
        &SourceBundle::from_json(&source_json).unwrap(),
        &target_image,
        TEST_PIN.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap();

    // 3. patched 目标镜像可再解析，身份与凭据都落在目标设备上。
    let extracted = extract_credentials(&outcome.patched, TEST_PIN.as_bytes(), None).unwrap();
    assert_eq!(
        extracted
            .document
            .device
            .as_ref()
            .unwrap()
            .serial_uid
            .as_deref(),
        Some("0102030405060708")
    );
    assert_eq!(extracted.resident().len(), 1);
    assert_eq!(extracted.oath().len(), 1);
    assert_eq!(extracted.resident()[0].rp_id, "example.com");
    assert_eq!(extracted.oath()[0].name, "alice@example.com");
}

#[test]
fn import_rejects_source_and_target_with_same_uid() {
    let mut document = source_document(false);
    let device = document.device.as_mut().unwrap();
    device.serial_uid = Some(hex::encode(TEST_UID));
    device.serial_hash = Some(hex::encode(serial_hash()));
    let source = SourceBundle::from_json(&document).unwrap();

    let error = import_credentials(
        &source,
        &base_image(TEST_PIN),
        TEST_PIN.as_bytes(),
        &ImportOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(error, BackupError::Format(_)));
}

#[test]
fn import_only_filters_resident_or_oath() {
    let source = SourceBundle::from_json(&source_document(true)).unwrap();
    let target = base_image(TEST_PIN);

    let resident_only = import_credentials(
        &source,
        &target,
        TEST_PIN.as_bytes(),
        &ImportOptions {
            only: ImportOnly::Resident,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(resident_only.resident.len(), 1);
    assert!(resident_only.oath_imported.is_empty());

    let oath_only = import_credentials(
        &source,
        &target,
        TEST_PIN.as_bytes(),
        &ImportOptions {
            only: ImportOnly::Oath,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert!(oath_only.resident.is_empty());
    assert_eq!(oath_only.oath_imported, ["alice@example.com"]);
}

#[test]
fn import_oath_reports_access_required_when_otp_pin_exists() {
    use core_flash::testing::FlashRecord;
    let target = common::image_with_records(
        TEST_PIN,
        vec![FlashRecord::new(
            core_backup::import::EF_OTP_PIN as u32,
            vec![0u8; 16],
        )],
    );
    let source = SourceBundle::from_json(&source_document(true)).unwrap();
    let error = import_credentials(
        &source,
        &target,
        TEST_PIN.as_bytes(),
        &ImportOptions {
            only: ImportOnly::Oath,
            ..ImportOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(error, BackupError::OathAccess));
}

#[test]
fn patched_outputs_are_0600_and_uf2_roundtrips() {
    let outcome = imported_outcome();
    let dir = temp_dir("patched");
    let bin = dir.join("patched.bin");
    let uf2_path = dir.join("patched.uf2");
    write_patched_outputs(&outcome, &bin, Some(&uf2_path)).unwrap();

    let bin_bytes = std::fs::read(&bin).unwrap();
    assert_eq!(bin_bytes, outcome.patched);
    let uf2_bytes = std::fs::read(&uf2_path).unwrap();
    assert_eq!(
        core_backup::uf2::decode(&uf2_bytes).unwrap(),
        outcome.patched
    );

    #[cfg(unix)]
    for path in [&bin, &uf2_path] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} 权限应为 0600", path.display());
    }

    // bin 与 uf2 指向同一路径属于调用错误。
    let error = write_patched_outputs(&outcome, &bin, Some(&bin)).unwrap_err();
    assert!(matches!(error, BackupError::Format(_)));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn json_roundtrip_files_are_secure_and_readable() {
    let outcome = imported_outcome();
    let dir = temp_dir("json");

    let extract_path = dir.join("extract.json");
    let extract_doc =
        extract_to_json_file(&outcome.patched, TEST_PIN.as_bytes(), None, &extract_path).unwrap();
    assert_eq!(ExtractDocument::read(&extract_path).unwrap(), extract_doc);
    assert_eq!(extract_doc.resident_credentials.len(), 1);
    assert_eq!(extract_doc.oath_accounts.len(), 1);

    let structure_path = dir.join("structure.json");
    let structure_doc = structure_to_json_file(&outcome.patched, None, &structure_path).unwrap();
    assert_eq!(
        StructureDocument::read(&structure_path).unwrap(),
        structure_doc
    );

    #[cfg(unix)]
    for path in [&extract_path, &structure_path] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} 权限应为 0600", path.display());
    }

    let _ = std::fs::remove_dir_all(dir);
}
