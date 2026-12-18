//! core-oath 集成测试：FakeCard 全流程、RFC 向量、倒计时与敏感信息。

use core_oath::{
    hotp, parse_otpauth_uri, remaining_seconds, totp, FakeCard, OathAlgorithm, OathCard, OathCode,
    OathCredentialSpec, OathError, OathKind,
};

/// RFC 4226/6238 使用的 SHA-1 测试 secret。
const SECRET: &[u8] = b"12345678901234567890";

fn totp_spec(name: &str) -> OathCredentialSpec {
    OathCredentialSpec {
        name: name.into(),
        secret: zeroize::Zeroizing::new(SECRET.to_vec()),
        kind: OathKind::Totp,
        algorithm: OathAlgorithm::Sha1,
        digits: 6,
        counter: 0,
        touch: false,
    }
}

#[test]
fn rfc_vectors_through_public_api() {
    // RFC 4226 HOTP
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, code) in expected.iter().enumerate() {
        assert_eq!(
            hotp(SECRET, counter as u64, 6, OathAlgorithm::Sha1).unwrap(),
            *code
        );
    }
    // RFC 6238 TOTP（8 位）
    assert_eq!(
        totp(SECRET, 59, 30, 8, OathAlgorithm::Sha1).unwrap(),
        "94287082"
    );
    assert_eq!(remaining_seconds(59, 30), 1);
    assert_eq!(remaining_seconds(60, 30), 30);
}

#[test]
fn add_from_base32_hex_and_uri() {
    let mut card = OathCard::new(FakeCard::new());
    card.connect().unwrap();

    card.add(
        &OathCredentialSpec::from_secret_text(
            "base32",
            "JBSWY3DPEHPK3PXP",
            false,
            OathKind::Totp,
            OathAlgorithm::Sha1,
            6,
            0,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    card.add(
        &OathCredentialSpec::from_secret_text(
            "hex",
            "31323334353637383930",
            true,
            OathKind::Hotp,
            OathAlgorithm::Sha256,
            8,
            7,
            true,
        )
        .unwrap(),
    )
    .unwrap();
    card.add_from_uri(
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        None,
    )
    .unwrap();

    let list = card.list().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].name, "base32");
    assert_eq!(list[0].kind, OathKind::Totp);
    assert_eq!(list[0].algorithm, Some(OathAlgorithm::Sha1));
    assert_eq!(list[1].name, "hex");
    assert_eq!(list[1].kind, OathKind::Hotp);
    assert_eq!(list[1].algorithm, Some(OathAlgorithm::Sha256));
    assert_eq!(list[2].name, "Example:alice");
}

#[test]
fn totp_countdown_refreshes_with_injected_time() {
    let mut card = OathCard::new(FakeCard::new());
    card.connect().unwrap();
    card.add(&totp_spec("rfc")).unwrap();

    let at_30 = card.code_at("rfc", 30, 30).unwrap();
    let at_59 = card.code_at("rfc", 30, 59).unwrap();
    let at_60 = card.code_at("rfc", 30, 60).unwrap();
    // 同一时间步内验证码一致，剩余秒数递减。
    assert_eq!(at_30.code, at_59.code);
    assert_eq!(at_30.remaining, Some(30));
    assert_eq!(at_59.remaining, Some(1));
    // 进入下一个时间步后验证码刷新。
    assert_ne!(at_59.code, at_60.code);
    assert_eq!(at_60.remaining, Some(30));
}

#[test]
fn hotp_counter_advances_on_each_calculate() {
    let mut card = OathCard::new(FakeCard::new());
    card.connect().unwrap();
    card.add(&OathCredentialSpec {
        name: "hotp".into(),
        secret: zeroize::Zeroizing::new(SECRET.to_vec()),
        kind: OathKind::Hotp,
        algorithm: OathAlgorithm::Sha1,
        digits: 6,
        counter: 0,
        touch: false,
    })
    .unwrap();

    let first = card.code_at("hotp", 30, 0).unwrap();
    let second = card.code_at("hotp", 30, 0).unwrap();
    assert_eq!(&*first.code, "755224");
    assert_eq!(first.counter, Some(1));
    assert_eq!(&*second.code, "287082");
    assert_eq!(second.counter, Some(2));
    assert_eq!(card.card().counter_of("hotp"), Some(2));
}

#[test]
fn access_code_set_clear_and_unlock() {
    let mut card = OathCard::new(FakeCard::with_access_code("hunter2"));
    let info = card.connect().unwrap();
    assert!(info.access_code_protected());
    assert!(!card.is_unlocked());
    assert!(matches!(card.list(), Err(OathError::AccessCodeRequired)));
    assert!(matches!(
        card.unlock("wrong"),
        Err(OathError::AccessCodeInvalid)
    ));
    card.unlock("hunter2").unwrap();
    assert!(card.is_unlocked());
    card.add(&totp_spec("protected")).unwrap();
    assert_eq!(card.list().unwrap().len(), 1);

    card.set_access_code("new-code", OathAlgorithm::Sha256)
        .unwrap();
    card.clear_access_code().unwrap();
    assert!(card.card().access_code().is_none());
}

#[test]
fn rename_delete_and_reset() {
    let mut card = OathCard::new(FakeCard::new());
    card.connect().unwrap();
    card.add(&totp_spec("old")).unwrap();
    card.rename("old", "new").unwrap();
    assert_eq!(card.list().unwrap()[0].name, "new");
    assert!(matches!(
        card.delete("missing"),
        Err(OathError::NotFound(_))
    ));
    card.delete("new").unwrap();
    assert!(card.list().unwrap().is_empty());

    card.add(&totp_spec("x")).unwrap();
    assert!(matches!(
        card.reset("reset"),
        Err(OathError::ConfirmationRequired("RESET"))
    ));
    card.reset("RESET").unwrap();
    assert!(card.list().unwrap().is_empty());
}

#[test]
fn chunked_apdu_responses_are_reassembled() {
    let mut fake = FakeCard::new();
    for name in ["a", "b", "c", "d"] {
        fake.add_totp(name, SECRET, OathAlgorithm::Sha1, 6);
    }
    fake.set_chunk_size(Some(3));
    let mut card = OathCard::new(fake);
    card.connect().unwrap();
    assert_eq!(card.list().unwrap().len(), 4);
}

#[test]
fn debug_output_never_contains_secrets_or_codes() {
    let spec = OathCredentialSpec::from_secret_text(
        "GitHub",
        "JBSWY3DPEHPK3PXP",
        false,
        OathKind::Totp,
        OathAlgorithm::Sha1,
        6,
        0,
        false,
    )
    .unwrap();
    let debug = format!("{spec:?}");
    assert!(!debug.contains("JBSWY3DP"));

    let mut card = OathCard::new(FakeCard::with_access_code("hunter2"));
    card.connect().unwrap();
    card.unlock("hunter2").unwrap();
    card.add(&spec).unwrap();
    let code: OathCode = card.code_at("GitHub", 30, 59).unwrap();
    let debug = format!("{code:?}");
    assert!(!debug.contains(&*code.code));
    let debug = format!("{card:?}");
    assert!(!debug.contains("hunter2"));
}

#[test]
fn apdu_log_records_no_payload_bytes() {
    let mut card = OathCard::new(FakeCard::new());
    card.connect().unwrap();
    card.add(&totp_spec("x")).unwrap();
    let log = format!("{:?}", card.card().apdu_log());
    assert!(!log.contains("1234567890"));
    // PUT 只记录长度。
    assert!(card
        .card()
        .apdu_log()
        .iter()
        .any(|a| a.ins == 0x01 && a.data_len > 0));
}

#[test]
fn otpauth_uri_roundtrip_fields() {
    let parsed = parse_otpauth_uri(
        "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=42&digits=8&algorithm=SHA512",
    )
    .unwrap();
    assert_eq!(parsed.kind, OathKind::Hotp);
    assert_eq!(parsed.counter, 42);
    assert_eq!(parsed.digits, 8);
    assert_eq!(parsed.algorithm, OathAlgorithm::Sha512);
    assert_eq!(parsed.account_name(), "Example:alice");
}

#[test]
fn error_messages_are_chinese_and_hide_secret() {
    let err = OathCredentialSpec::from_secret_text(
        "x",
        "not-valid-base32!",
        false,
        OathKind::Totp,
        OathAlgorithm::Sha1,
        6,
        0,
        false,
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("secret"));
    assert!(!text.contains("not-valid-base32"));

    let err = parse_otpauth_uri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7").unwrap_err();
    assert!(!err.to_string().contains("JBSWY3DP"));
}
