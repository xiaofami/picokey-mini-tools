//! 集成测试共享 fixture：只用 T0 合成镜像与 T1 API，不含真实设备/备份/PIN。

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use core_backup::json_schema::{CredentialJson, DeviceJson, ExtractDocument, OathAccountJson};
use core_crypto::kdf;
use core_flash::ef::{EF_KEY_DEV_FID, EF_PIN_FID};
use core_flash::testing::{make_flash_image, FlashRecord, TEST_UID};

pub const TEST_PIN: &str = "123456";
pub const TEST_KEYDEV: [u8; 32] = [0x5Au8; 32];
pub const SOURCE_UID: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
pub const OTHER_UID: [u8; 8] = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("core-backup-it-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

pub fn serial_hash() -> [u8; 32] {
    kdf::sha256(&TEST_UID)
}

pub fn ef_pin_payload(pin: &str, pin_length: Option<u8>) -> Vec<u8> {
    ef_pin_payload_for_uid(&TEST_UID, pin, pin_length)
}

pub fn ef_pin_payload_for_uid(uid: &[u8; 8], pin: &str, pin_length: Option<u8>) -> Vec<u8> {
    let pin16 = kdf::pin_digest16(pin.as_bytes());
    let verifier = kdf::pin_derive_verifier(&pin16, &kdf::sha256(uid)).unwrap();
    let mut payload = vec![0x05u8, pin_length.unwrap_or(pin.len() as u8), 1];
    payload.extend_from_slice(&verifier);
    payload
}

pub fn ef_keydev_payload() -> Vec<u8> {
    TEST_KEYDEV.to_vec()
}

/// 2 MiB 合成镜像：EF_PIN（指定 PIN 的 verifier）+ raw32 EF_KEY_DEV。
pub fn base_image(pin: &str) -> Vec<u8> {
    base_image_for_uid(TEST_UID, pin)
}

/// 指定 UID 的 2 MiB 合成镜像（PIN verifier 与 UID 匹配）。
pub fn base_image_for_uid(uid: [u8; 8], pin: &str) -> Vec<u8> {
    make_flash_image(
        &[
            FlashRecord::new(EF_PIN_FID as u32, ef_pin_payload_for_uid(&uid, pin, None)),
            FlashRecord::new(EF_KEY_DEV_FID as u32, ef_keydev_payload()),
        ],
        &uid,
    )
}

/// 在既有镜像上追加记录（用于容器测试）。
pub fn image_with_records(pin: &str, records: Vec<FlashRecord>) -> Vec<u8> {
    let mut all = vec![
        FlashRecord::new(EF_PIN_FID as u32, ef_pin_payload(pin, None)),
        FlashRecord::new(EF_KEY_DEV_FID as u32, ef_keydev_payload()),
    ];
    all.extend(records);
    make_flash_image(&all, &TEST_UID)
}

pub fn resident_id() -> Vec<u8> {
    let mut raw = vec![0x11u8; 42];
    raw[4..8].copy_from_slice(&[0xF1, 0xD0, 0x02, 0x26]);
    raw
}

pub fn cose_public_key_hex() -> String {
    let value = ciborium::value::Value::Map(vec![
        (
            ciborium::value::Value::Integer(1i64.into()),
            ciborium::value::Value::Integer(2i64.into()),
        ),
        (
            ciborium::value::Value::Integer(3i64.into()),
            ciborium::value::Value::Integer((-7i64).into()),
        ),
        (
            ciborium::value::Value::Integer((-1i64).into()),
            ciborium::value::Value::Integer(1i64.into()),
        ),
        (
            ciborium::value::Value::Integer((-2i64).into()),
            ciborium::value::Value::Bytes(vec![0x01; 32]),
        ),
        (
            ciborium::value::Value::Integer((-3i64).into()),
            ciborium::value::Value::Bytes(vec![0x02; 32]),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&value, &mut out).unwrap();
    hex::encode(out)
}

pub fn sample_credential() -> CredentialJson {
    let rp_id = "example.com";
    CredentialJson {
        slot: 0,
        rp_id: rp_id.into(),
        rp_id_hash: Some(hex::encode(kdf::sha256(rp_id.as_bytes()))),
        user_id_hex: "01020304".into(),
        user_name: "alice".into(),
        user_display_name: "Alice".into(),
        credential_id_hex: "deadbeefcafe".into(),
        resident_id_hex: hex::encode(resident_id()),
        alg: -7,
        curve: 1,
        private_key_hex: Some("11".repeat(32)),
        public_key_cose_hex: Some(cose_public_key_hex()),
        imported: true,
        status: 0,
        ..CredentialJson::default()
    }
}

pub fn sample_oath_account(name: &str) -> OathAccountJson {
    OathAccountJson {
        name: name.into(),
        account_type: "TOTP".into(),
        algorithm: "SHA1".into(),
        digits: 6,
        secret_hex: Some(hex::encode(b"hello-oath-secret")),
        period: Some(30),
        touch_required: Some(false),
        ..OathAccountJson::default()
    }
}

/// 构造 `picokey-flash-extract/1` 源文档（源 UID 与目标合成 UID 不同）。
pub fn source_document(with_oath: bool) -> ExtractDocument {
    ExtractDocument {
        device: Some(DeviceJson {
            serial_uid: Some(hex::encode(SOURCE_UID)),
            serial_hash: Some(hex::encode(kdf::sha256(&SOURCE_UID))),
            pin_retries: Some(8),
            keydev_format: Some("raw32".into()),
            ..DeviceJson::default()
        }),
        resident_credentials: vec![sample_credential()],
        oath_accounts: if with_oath {
            vec![sample_oath_account("alice@example.com")]
        } else {
            Vec::new()
        },
        warnings: vec!["source-warning".into()],
        ..ExtractDocument::default()
    }
}
