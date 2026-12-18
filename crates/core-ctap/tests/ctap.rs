//! core-ctap 集成测试：全部基于 FakeDevice / 静态 Transport，不接触真实设备。

use ciborium::value::Value;
use core_ctap::{
    config_cmd, cred_mgmt, sample_resident, status, AuthenticatorInfo, CoseAlgorithm, Ctap2Client,
    CtapError, Device, FakeCall, FakeDevice, MinPinLengthUpdate, Transport,
};

#[test]
fn fake_device_full_flow() {
    let mut device = FakeDevice::new()
        .with_resident(sample_resident("github.com", "alice", &[1, 2, 3]))
        .with_resident(sample_resident("example.com", "carol", &[7, 8, 9]));

    // 设备信息
    let info = device.info().unwrap();
    assert!(!info.pin_set());
    assert!(info.supports("credMgmt"));
    assert!(info.supports("authnrCfg"));
    assert!(info.supports("rk"));
    assert_eq!(info.aaguid_hex().len(), 32);
    assert_eq!(info.firmware_string(), "8.2.0 (raw=0x0802)");
    assert_eq!(info.max_pin_length(), 63);

    // PIN 未设置时凭据管理不可用
    assert!(matches!(
        device.credential_metadata("1234"),
        Err(CtapError::PinNotSet)
    ));

    // PIN set / change / retries
    device.pin_set("1234").unwrap();
    assert!(device.info().unwrap().pin_set());
    assert!(matches!(
        device.pin_set("5678"),
        Err(CtapError::PinAlreadySet)
    ));
    assert!(matches!(
        device.pin_change("0000", "5678"),
        Err(CtapError::Status(status::PIN_INVALID, _))
    ));
    assert_eq!(device.pin_retries().unwrap().retries, 7);
    device.pin_change("1234", "5678").unwrap();
    assert_eq!(device.pin_retries().unwrap().retries, 8);

    // resident 列表 / 搜索 / 删除
    let all = device.resident_credentials("5678", None).unwrap();
    assert_eq!(all.len(), 2);
    let filtered = device
        .resident_credentials("5678", Some("github.com"))
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].rp.id, "github.com");
    assert_eq!(filtered[0].credentials.len(), 1);
    let metadata = device.credential_metadata("5678").unwrap();
    assert_eq!(metadata.existing_count, Some(2));
    assert_eq!(metadata.remaining_count, Some(30));
    device
        .delete_resident_credential("5678", "github.com", &[1, 2, 3])
        .unwrap();
    assert_eq!(device.resident_count(), 1);

    // authenticatorConfig
    assert!(!device.always_uv());
    device.toggle_always_uv("5678").unwrap();
    assert!(device.always_uv());
    device
        .set_min_pin_length(
            "5678",
            MinPinLengthUpdate {
                min_pin_length: 8,
                force_change_pin: true,
                pin_complexity_policy: true,
            },
        )
        .unwrap();
    assert_eq!(device.min_pin_length_value(), 8);

    // reset 强确认
    assert!(matches!(
        device.reset("reset"),
        Err(CtapError::ConfirmationRequired("RESET"))
    ));
    device.reset("RESET").unwrap();
    assert!(!device.pin_is_set());
    assert!(!device.always_uv());
    assert_eq!(device.reset_count(), 1);
    assert_eq!(device.resident_count(), 0);

    // 调用日志只含非敏感参数
    assert!(device.calls().contains(&FakeCall::Reset));
    assert!(device.calls().contains(&FakeCall::ToggleAlwaysUv));
    assert!(device.calls().iter().any(|call| matches!(
        call,
        FakeCall::ResidentCredentials { rp_filter: Some(rp) } if rp == "github.com"
    )));
}

#[test]
fn fake_device_pin_policy() {
    let mut device = FakeDevice::new();
    assert!(matches!(
        device.pin_set("123"),
        Err(CtapError::PinLength { min: 4, max: 63 })
    ));
    assert!(matches!(
        device.pin_change("1234", "5678"),
        Err(CtapError::PinNotSet)
    ));
    device.pin_set("1234").unwrap();
    assert!(matches!(
        device.pin_change("1234", &"9".repeat(64)),
        Err(CtapError::PinLength { .. })
    ));
    assert!(matches!(
        device.pin_change("1234", "1234"),
        Err(CtapError::InvalidParameter(_))
    ));
    // 修改最小 PIN 长度后，新 PIN 必须满足新策略
    device
        .set_min_pin_length(
            "1234",
            MinPinLengthUpdate {
                min_pin_length: 8,
                force_change_pin: false,
                pin_complexity_policy: false,
            },
        )
        .unwrap();
    assert!(matches!(
        device.pin_change("1234", "5678"),
        Err(CtapError::PinLength { min: 8, max: 63 })
    ));
    device.pin_change("1234", "56789012").unwrap();
}

#[test]
fn fake_device_locks_after_retries() {
    let mut device = FakeDevice::with_pin("1234").with_retries(1);
    assert!(device.pin_change("bad", "5678").is_err());
    let retries = device.pin_retries().unwrap();
    assert_eq!(retries.retries, 0);
    assert_eq!(retries.power_cycle_state, Some(1));
    assert!(matches!(
        device.pin_change("1234", "5678"),
        Err(CtapError::Status(status::PIN_BLOCKED, _))
    ));
}

#[test]
fn fake_device_capacity_metadata() {
    let mut device = FakeDevice::new()
        .with_max_resident(2)
        .with_resident(sample_resident("a.example", "a", &[1]))
        .with_resident(sample_resident("b.example", "b", &[2]));
    device.pin_set("1234").unwrap();
    let metadata = device.credential_metadata("1234").unwrap();
    assert_eq!(metadata.existing_count, Some(2));
    assert_eq!(metadata.remaining_count, Some(0));
    assert_eq!(
        device.info().unwrap().remaining_discoverable_credentials,
        Some(0)
    );
}

#[test]
fn secrets_never_leak_to_debug_or_errors() {
    const PIN: &str = "s3cret-pin";
    let mut device = FakeDevice::with_pin(PIN);
    let debug = format!("{device:?}");
    assert!(!debug.contains(PIN));
    assert!(debug.contains("已隐藏"));

    let err = device.pin_change("wrong-pin", "another-pin").unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(!text.contains("wrong-pin"));
    assert!(!text.contains("another-pin"));
    assert!(!text.contains(PIN));
}

#[test]
fn public_constants_and_helpers() {
    assert_eq!(core_ctap::RESET_CONFIRM_TEXT, "RESET");
    assert!(core_ctap::RESET_PROMPT.contains("RESET"));
    assert!(!core_ctap::TOUCH_PROMPT.is_empty());
    assert_eq!(status::PIN_INVALID, 0x31);
    assert_eq!(status::PIN_BLOCKED, 0x32);
    assert_eq!(cred_mgmt::GET_METADATA, 0x01);
    assert_eq!(cred_mgmt::DELETE_CREDENTIAL, 0x06);
    assert_eq!(config_cmd::TOGGLE_ALWAYS_UV, 0x02);
    assert_eq!(config_cmd::SET_MIN_PIN_LENGTH, 0x03);
    assert_eq!(
        CoseAlgorithm {
            alg: -7,
            key_type: "public-key".into()
        }
        .name(),
        "ES256 (P-256)"
    );
    let descriptor = FakeDevice::new().descriptor().unwrap();
    assert_eq!(descriptor.vid_pid(), "2e8a:10fe");
    assert!(descriptor.path.starts_with("fake://"));
    let info = AuthenticatorInfo::default();
    assert_eq!(info.max_pin_length(), 63);
    assert_eq!(info.min_pin_length(), 4);
    assert!(!info.pin_set());
}

#[test]
fn ctap2_client_over_static_transport() {
    struct StaticTransport {
        response: Vec<u8>,
    }

    impl Transport for StaticTransport {
        fn send(&mut self, _command: u8, _request: &[u8]) -> core_ctap::Result<Vec<u8>> {
            Ok(self.response.clone())
        }
    }

    let info = core_ctap::device::cbor_map(vec![
        (
            1,
            Value::Array(vec![
                Value::Text("FIDO_2_0".into()),
                Value::Text("CTAP2_1".into()),
            ]),
        ),
        (3, Value::Bytes(vec![0x11; 16])),
        (
            4,
            Value::Map(vec![(Value::Text("clientPin".into()), Value::Bool(true))]),
        ),
        (6, Value::Array(vec![Value::Integer(2.into())])),
        (13, Value::Integer(6.into())),
    ]);
    let mut response = vec![status::OK];
    response.extend_from_slice(&core_ctap::device::cbor_encode(&info).unwrap());

    let mut client = Ctap2Client::new(StaticTransport { response });
    let parsed = client.info().unwrap();
    assert!(parsed.pin_set());
    assert_eq!(parsed.min_pin_length(), 6);
    assert_eq!(parsed.aaguid, [0x11; 16]);
    assert_eq!(parsed.pin_uv_auth_protocol().unwrap(), 2);
    assert_eq!(parsed.versions.len(), 2);

    // 状态字节非 0 时应映射为 Status 错误。
    let mut client = Ctap2Client::new(StaticTransport {
        response: vec![status::PIN_AUTH_INVALID],
    });
    assert!(matches!(
        client.info(),
        Err(CtapError::Status(status::PIN_AUTH_INVALID, _))
    ));
}
