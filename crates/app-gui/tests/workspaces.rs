//! T5 工作区行为测试：全部使用 core 的 fake backend 与合成镜像，
//! 不接触真实设备、真实备份或真实 PIN。

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_gui::notifications::NotifyLevel;
use app_gui::state::{FixedClock, TaskUpdate};
use app_gui::workspaces::backup::{BackupMode, BackupWorkspace, WizardStep};
use app_gui::workspaces::ctap::{
    build_export_csv, build_export_json, group_by_rp, write_export, CtapWorkspace, ExportFormat,
    PasskeyView, ResidentRow, RpTreeState, EXPORT_CSV_HEADER, EXPORT_SCHEMA,
};
use app_gui::workspaces::oath::OathWorkspace;
use app_gui::workspaces::offline::{ExtractView, OfflineWorkspace};
use app_gui::workspaces::phy::PhyWorkspace;
use core_backup::extract::{extract_credentials, ExtractedBundle};
use core_backup::json_schema::{CredentialJson, ExtractDocument, OathAccountJson};
use core_backup::picotool::{BootselDevice, BootselWait, PicotoolError, PicotoolRunner};
use core_crypto::kdf;
use core_ctap::{sample_resident, Device, FakeDevice};
use core_flash::ef::{EF_KEY_DEV_FID, EF_PIN_FID};
use core_flash::testing::{make_flash_image, FlashRecord, TEST_UID};
use core_oath::card::{OathCard, INS_CALCULATE};
use core_oath::fake::FakeCard;
use core_oath::OathKind;
use core_phy::tlv::{PhyTlv, TAG_LED_BRIGHTNESS};
use core_phy::FakePhyBackend;
use zeroize::Zeroizing;

const PIN: &str = "123456";
const SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("app-gui-ws-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// 2 MiB 合成镜像：EF_PIN（指定 PIN 的 verifier）+ raw32 EF_KEY_DEV。
fn base_image(pin: &str) -> Vec<u8> {
    let pin16 = kdf::pin_digest16(pin.as_bytes());
    let verifier = kdf::pin_derive_verifier(&pin16, &kdf::sha256(&TEST_UID)).unwrap();
    let mut ef_pin = vec![0x05u8, pin.len() as u8, 1];
    ef_pin.extend_from_slice(&verifier);
    make_flash_image(
        &[
            FlashRecord::new(EF_PIN_FID as u32, ef_pin),
            FlashRecord::new(EF_KEY_DEV_FID as u32, vec![0x5Au8; 32]),
        ],
        &TEST_UID,
    )
}

/// 可注入的 picotool：可指定前 N 次探测失败，并记录命令（不含数据）。
struct FakePicotool {
    image: Vec<u8>,
    probes: RefCell<Vec<Result<(), PicotoolError>>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakePicotool {
    fn new(image: Vec<u8>) -> Self {
        Self {
            image,
            probes: RefCell::new(Vec::new()),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_probe_failures(mut self, count: usize) -> Self {
        for _ in 0..count {
            self.probes
                .get_mut()
                .push(Err(PicotoolError::DeviceNotDetected));
        }
        self
    }

    fn calls_handle(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.calls)
    }
}

impl PicotoolRunner for FakePicotool {
    fn probe(&self) -> Result<BootselDevice, PicotoolError> {
        let mut probes = self.probes.borrow_mut();
        let next = if probes.is_empty() {
            Ok(())
        } else {
            probes.remove(0)
        };
        next.map(|()| BootselDevice {
            description: "fake BOOTSEL".into(),
        })
    }

    fn dump_bin(&self, output: &Path) -> Result<(), PicotoolError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("dump {}", output.display()));
        std::fs::write(output, &self.image).unwrap();
        Ok(())
    }

    fn load_image(&self, input: &Path) -> Result<(), PicotoolError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("load {}", input.display()));
        Ok(())
    }

    fn flash_firmware(&self, firmware: &Path) -> Result<(), PicotoolError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("flash {}", firmware.display()));
        Ok(())
    }

    fn reboot(&self) -> Result<(), PicotoolError> {
        self.calls.lock().unwrap().push("reboot".into());
        Ok(())
    }
}

fn zero_wait(attempts: u32) -> BootselWait {
    BootselWait {
        poll_interval: Duration::ZERO,
        max_attempts: Some(attempts),
    }
}

// ---------------------------------------------------------------------------
// CTAP
// ---------------------------------------------------------------------------

#[test]
fn ctap_pin_set_change_and_config() {
    let mut device = FakeDevice::new();
    let mut ws = CtapWorkspace::default();

    ws.new_pin.set("1234");
    ws.confirm_pin.set("1234");
    ws.set_pin(&mut device).unwrap();
    assert!(device.pin_is_set());
    assert!(ws.new_pin.is_empty());
    assert!(ws.confirm_pin.is_empty());
    assert_eq!(ws.status, "PIN 已设置", "刷新信息不得覆盖成功反馈");
    assert!(!ws.status.contains("1234"));
    assert!(!format!("{ws:?}").contains("1234"));

    ws.pin.set("1234");
    ws.new_pin.set("5678");
    ws.confirm_pin.set("0000");
    assert!(ws.change_pin(&mut device).is_err());

    ws.confirm_pin.set("5678");
    ws.change_pin(&mut device).unwrap();
    assert_eq!(device.pin_retries().unwrap().retries, 8);
    assert_eq!(ws.status, "PIN 已修改");

    ws.min_pin_length = 8;
    ws.pin.set("5678");
    ws.apply_config(&mut device).unwrap();
    assert_eq!(device.min_pin_length_value(), 8);
    assert_eq!(ws.status, "配置已写入");

    ws.pin.set("5678");
    ws.toggle_always_uv(&mut device).unwrap();
    assert!(device.always_uv());
    assert_eq!(ws.status, "alwaysUv 已切换");
}

#[test]
fn ctap_reset_requires_exact_text_and_touch_prompt() {
    let mut device = FakeDevice::with_pin("1234");
    let mut ws = CtapWorkspace::default();

    ws.request_reset();
    assert!(!ws.handle_confirm(&mut device));
    assert_eq!(device.reset_count(), 0);

    *ws.confirm.input_mut() = "reset".into();
    assert!(!ws.handle_confirm(&mut device));
    assert_eq!(device.reset_count(), 0);

    *ws.confirm.input_mut() = "RESET".into();
    assert!(ws.handle_confirm(&mut device));
    assert_eq!(device.reset_count(), 1);
    assert!(!device.pin_is_set());
    assert!(ws.status.contains("触摸"));
}

#[test]
fn ctap_delete_keeps_pending_when_pin_missing() {
    let mut device =
        FakeDevice::new().with_resident(sample_resident("github.com", "alice", &[1, 2, 3]));
    device.pin_set("1234").unwrap();
    let mut ws = CtapWorkspace::default();

    ws.request_delete("github.com", vec![1, 2, 3]);
    *ws.confirm.input_mut() = "DELETE".into();
    assert!(ws.handle_confirm(&mut device));
    assert!(ws.pending_delete.is_some(), "缺少 PIN 时不得消费待删除项");
    assert_eq!(device.resident_count(), 1);
    assert!(ws.status.contains("PIN"));

    // 补输 PIN 并重新发起确认后可正常删除。
    ws.pin.set("1234");
    ws.request_delete("github.com", vec![1, 2, 3]);
    *ws.confirm.input_mut() = "DELETE".into();
    assert!(ws.handle_confirm(&mut device));
    assert_eq!(device.resident_count(), 0);
}

#[test]
fn ctap_resident_list_search_delete() {
    let mut device = FakeDevice::new()
        .with_resident(sample_resident("github.com", "alice", &[1, 2, 3]))
        .with_resident(sample_resident("github.com", "bob", &[4, 5, 6]))
        .with_resident(sample_resident("example.com", "carol", &[7, 8, 9]));
    device.pin_set("1234").unwrap();

    let mut ws = CtapWorkspace::default();
    ws.pin.set("1234");
    ws.rp_filter = "github.com".into();
    ws.load_resident(&mut device).unwrap();
    assert_eq!(ws.resident.len(), 2);
    assert!(ws.resident.iter().all(|row| row.rp_id == "github.com"));
    assert!(ws.pin.is_empty());

    ws.pin.set("1234");
    ws.request_delete("github.com", vec![1, 2, 3]);
    *ws.confirm.input_mut() = "DELETE".into();
    assert!(ws.handle_confirm(&mut device));
    assert_eq!(device.resident_count(), 2);
    assert_eq!(ws.resident.len(), 1);
}

#[test]
fn ctap_resident_row_exposes_full_metadata() {
    let mut credential =
        sample_resident("github.com", "alice", &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
    credential.rp.name = Some("GitHub".into());
    credential.user.id = vec![0x01, 0x02, 0xff];
    credential.user.display_name = Some("Alice A.".into());
    credential.cred_protect = Some(3);
    credential.has_large_blob_key = true;
    credential.third_party_payment = Some(true);

    let mut device = FakeDevice::new().with_resident(credential);
    device.pin_set("1234").unwrap();

    let mut ws = CtapWorkspace::default();
    ws.pin.set("1234");
    ws.load_resident(&mut device).unwrap();

    let row = &ws.resident[0];
    assert_eq!(row.rp_id, "github.com");
    assert_eq!(row.rp_name.as_deref(), Some("GitHub"));
    assert_eq!(row.rp_id_hash_hex, hex::encode(kdf::sha256(b"github.com")));
    assert_eq!(row.user_name.as_deref(), Some("alice"));
    assert_eq!(row.user_display_name.as_deref(), Some("Alice A."));
    assert_eq!(row.user_id_hex, "0102ff");
    assert_eq!(row.credential_id_hex, "deadbeef0102");
    assert_eq!(row.cred_protect, Some(3));
    assert_eq!(row.cred_protect_label(), "userVerificationRequired");
    assert_eq!(row.cred_protect_display(), "3（userVerificationRequired）");
    assert!(row.has_large_blob_key);
    assert_eq!(row.large_blob_key_label(), "有");
    assert_eq!(row.third_party_payment, Some(true));
    assert_eq!(row.third_party_payment_label(), "是");
    assert_eq!(row.user_label(), "alice（Alice A.）");
    assert_eq!(row.short_id(), "deadbeef0102");
}

#[test]
fn ctap_resident_row_labels_and_short_id() {
    let long_id: Vec<u8> = (0..20).collect();
    let mut credential = sample_resident("example.com", "bob", &long_id);
    credential.cred_protect = None;
    credential.third_party_payment = Some(false);

    let mut device = FakeDevice::new().with_resident(credential);
    device.pin_set("1234").unwrap();

    let mut ws = CtapWorkspace::default();
    ws.pin.set("1234");
    ws.load_resident(&mut device).unwrap();
    let row = &mut ws.resident[0];

    assert_eq!(row.short_id(), format!("{}…", &row.credential_id_hex[..16]));
    assert_eq!(row.cred_protect_display(), "未设置");
    assert_eq!(row.third_party_payment_label(), "否");
    assert_eq!(row.large_blob_key_label(), "无");
    assert_eq!(row.user_label(), "bob");

    row.cred_protect = Some(1);
    assert_eq!(row.cred_protect_label(), "userVerificationOptional");
    row.cred_protect = Some(2);
    assert_eq!(
        row.cred_protect_label(),
        "userVerificationOptionalWithCredentialIDList"
    );
    row.cred_protect = Some(9);
    assert_eq!(row.cred_protect_label(), "未知取值");
    row.cred_protect = None;
    assert_eq!(row.cred_protect_label(), "未设置");

    row.user_name = None;
    row.user_display_name = Some("Bobby".into());
    assert_eq!(row.user_label(), "Bobby");
    row.user_display_name = None;
    assert_eq!(row.user_label(), "-");
}

#[test]
fn ctap_selection_and_copy_state_machine() {
    let mut device = FakeDevice::new()
        .with_resident(sample_resident("github.com", "alice", &[1, 2, 3]))
        .with_resident(sample_resident("example.com", "bob", &[4, 5, 6]));
    device.pin_set("1234").unwrap();

    let mut ws = CtapWorkspace::default();
    ws.pin.set("1234");
    ws.load_resident(&mut device).unwrap();
    assert_eq!(ws.selected, None);
    assert!(!ws.copied_selected());

    ws.select_row(Some(0));
    assert_eq!(ws.selected, Some(0));
    assert!(ws.selected_row().is_some());
    let copied = ws.copy_selected_credential_id().unwrap();
    assert_eq!(copied, ws.resident[0].credential_id_hex.as_str());
    assert!(ws.copied_selected());

    ws.select_row(Some(1));
    assert!(!ws.copied_selected(), "切换选中行后应清除“已复制”提示");
    assert_eq!(ws.selected, Some(1));

    ws.select_row(Some(99));
    assert_eq!(ws.selected, None, "越界索引视为取消选择");

    ws.select_row(Some(0));
    ws.clear_selection();
    assert_eq!(ws.selected, None);
    assert!(!ws.copied_selected());

    // 重新加载列表会重置选中与复制提示。
    ws.select_row(Some(0));
    ws.copy_selected_credential_id();
    ws.pin.set("1234");
    ws.load_resident(&mut device).unwrap();
    assert_eq!(ws.selected, None);
    assert!(!ws.copied_selected());

    // 删除成功后同样重置选中状态。
    ws.select_row(Some(0));
    ws.pin.set("1234");
    ws.request_delete("github.com", vec![1, 2, 3]);
    *ws.confirm.input_mut() = "DELETE".into();
    assert!(ws.handle_confirm(&mut device));
    assert_eq!(ws.selected, None);
    assert!(!ws.copied_selected());
}

// ---------------------------------------------------------------------------
// resident passkey：树形折叠 / 详情折叠 / 导出
// ---------------------------------------------------------------------------

/// 假 PIN：只应存在于内存输入中，绝不能进入任何导出内容。
const FAKE_PIN: &str = "918273";

fn export_row(rp_id: &str, rp_name: Option<&str>, user: &str, credential: &[u8]) -> ResidentRow {
    ResidentRow {
        rp_id: rp_id.to_owned(),
        rp_name: rp_name.map(str::to_owned),
        rp_id_hash_hex: hex::encode(kdf::sha256(rp_id.as_bytes())),
        user_name: Some(user.to_owned()),
        user_display_name: Some(format!("{user} 显示名")),
        user_id_hex: hex::encode(format!("user-{user}")),
        credential_id: credential.to_vec(),
        credential_id_hex: hex::encode(credential),
        cred_protect: Some(3),
        has_large_blob_key: true,
        third_party_payment: Some(false),
    }
}

/// 递归遍历导出 JSON，返回假 PIN 出现的次数：
/// - 任何层级的键名都不得包含 `pin`；
/// - 假 PIN 只允许作为白名单字段的值出现。
fn count_pin_in_allowed_fields(
    value: &serde_json::Value,
    path: &str,
    allowed: &std::collections::BTreeSet<&str>,
) -> usize {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(key, child)| {
                assert!(
                    !key.to_ascii_lowercase().contains("pin"),
                    "{path}.{key} 不得是 pin 字段"
                );
                count_pin_in_allowed_fields(child, &format!("{path}.{key}"), allowed)
            })
            .sum(),
        serde_json::Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                count_pin_in_allowed_fields(item, &format!("{path}[{index}]"), allowed)
            })
            .sum(),
        serde_json::Value::String(text) if text.contains(FAKE_PIN) => {
            let key = path.rsplit('.').next().unwrap_or(path);
            assert!(allowed.contains(key), "{path} 含假 PIN，但不是白名单字段");
            1
        }
        _ => 0,
    }
}

#[test]
fn ctap_tree_groups_and_fold_state_machine() {
    let rows = vec![
        export_row("github.com", Some("GitHub"), "alice", &[1, 2, 3]),
        export_row("github.com", Some("GitHub"), "bob", &[4, 5, 6]),
        export_row("example.com", None, "carol", &[7, 8, 9]),
    ];
    let groups = group_by_rp(&rows);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].rp_id, "example.com", "分组按 rp_id 排序");
    assert_eq!(groups[0].rows, vec![2]);
    assert_eq!(groups[1].rp_id, "github.com");
    assert_eq!(groups[1].rp_name.as_deref(), Some("GitHub"));
    assert_eq!(groups[1].rows, vec![0, 1]);

    let mut tree = RpTreeState::default();
    assert!(!tree.is_collapsed("github.com"), "默认全部展开");
    tree.toggle("github.com");
    assert!(tree.is_collapsed("github.com"));
    assert!(!tree.is_collapsed("example.com"));
    tree.toggle("github.com");
    assert!(!tree.is_collapsed("github.com"));

    tree.collapse_all(&rows);
    assert!(tree.is_collapsed("github.com"));
    assert!(tree.is_collapsed("example.com"));
    tree.expand_all();
    assert!(!tree.is_collapsed("github.com"));
    assert!(!tree.is_collapsed("example.com"));

    // 工作区默认树形视图，折叠操作走同一状态机。
    let mut ws = CtapWorkspace::default();
    assert_eq!(ws.view, PasskeyView::Tree);
    ws.resident = rows;
    ws.toggle_rp("github.com");
    assert!(ws.tree.is_collapsed("github.com"));
    ws.collapse_all_rps();
    assert!(ws.tree.is_collapsed("example.com"));
    ws.expand_all_rps();
    assert_eq!(ws.tree, RpTreeState::default());
}

#[test]
fn ctap_detail_collapses_and_reopens_on_new_selection() {
    let mut ws = CtapWorkspace {
        resident: vec![
            export_row("github.com", None, "alice", &[1]),
            export_row("example.com", None, "bob", &[2]),
        ],
        ..CtapWorkspace::default()
    };
    assert!(ws.detail_open, "详情默认展开");
    ws.toggle_detail();
    assert!(!ws.detail_open);

    ws.select_row(Some(0));
    assert!(ws.detail_open, "选中新行时自动展开详情");

    ws.toggle_detail();
    ws.select_row(Some(0));
    assert!(!ws.detail_open, "重复选中同一行不强制展开");

    ws.select_row(Some(1));
    assert!(ws.detail_open, "切换到另一行时再次展开");

    ws.select_row(None);
    assert_eq!(ws.selected, None);
}

#[test]
fn passkey_export_json_contains_only_metadata() {
    let rows = vec![
        export_row(
            "github.com",
            Some("GitHub"),
            "alice",
            &[0xde, 0xad, 0xbe, 0xef],
        ),
        export_row("example.com", None, "bob", &[0x01, 0x02]),
    ];
    // 假 PIN 只放在工作区内存里；导出是纯函数、不读取工作区状态。
    // 下面的断言是防御性的：rows 本身并不含 PIN，它主要防止将来把敏感字段塞进 ResidentRow。
    let mut ws = CtapWorkspace::default();
    ws.pin.set(FAKE_PIN);
    ws.resident = rows.clone();
    assert_eq!(ws.pin.value(), FAKE_PIN);

    let json = build_export_json(&rows);
    assert!(!json.contains(FAKE_PIN), "导出内容不得包含 PIN");
    assert!(!json.contains("\"pin\""), "导出内容不得包含 pin 字段");
    assert!(!json.contains("private_key"));
    assert!(!json.contains("\"secret\""));

    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(document["schema"], EXPORT_SCHEMA);
    assert_eq!(document["count"], 2);
    let credentials = document["credentials"].as_array().unwrap();
    assert_eq!(credentials.len(), 2);

    // 字段白名单：任何新增字段都必须先过安全评审。
    let allowed: std::collections::BTreeSet<&str> = [
        "rp_id",
        "rp_name",
        "rp_id_hash_hex",
        "user_name",
        "user_display_name",
        "user_id_hex",
        "credential_id_hex",
        "cred_protect",
        "cred_protect_label",
        "large_blob_key",
        "third_party_payment",
    ]
    .into_iter()
    .collect();
    for credential in credentials {
        let keys: std::collections::BTreeSet<&str> = credential
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, allowed, "JSON 字段必须严格等于白名单");
    }

    let first = &credentials[0];
    assert_eq!(first["rp_id"], "github.com");
    assert_eq!(first["rp_name"], "GitHub");
    assert_eq!(first["credential_id_hex"], "deadbeef");
    assert_eq!(first["cred_protect"], 3);
    assert_eq!(first["cred_protect_label"], "userVerificationRequired");
    assert_eq!(first["large_blob_key"], true);
    assert_eq!(first["third_party_payment"], false);
    assert!(credentials[1]["rp_name"].is_null());

    // 更强的不变量：元数据值本身“看起来像”敏感值（含假 PIN、公式前缀）时，
    // 导出后也只能作为白名单字段的值出现，绝不能变成独立的 pin 键。
    let mut suspicious = export_row(
        "evil.example",
        Some(&format!("=cmd|'/C calc'!A0 {FAKE_PIN}")),
        &format!("=user {FAKE_PIN}"),
        &[0x09],
    );
    suspicious.user_display_name = Some(format!("@display {FAKE_PIN}"));
    let json = build_export_json(std::slice::from_ref(&suspicious));
    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        document["credentials"][0].get("pin").is_none(),
        "不得存在单独的 pin 键"
    );
    assert_eq!(
        document["credentials"][0]["user_name"],
        format!("=user {FAKE_PIN}")
    );
    assert_eq!(
        count_pin_in_allowed_fields(&document, "$", &allowed),
        3,
        "假 PIN 只能作为 rp_name/user_name/user_display_name 的值出现"
    );
}

#[test]
fn passkey_export_csv_header_rows_and_escaping() {
    let rows = vec![
        export_row(
            "github.com",
            Some("Git, Hub \"Inc\""),
            "alice",
            &[0xde, 0xad, 0xbe, 0xef],
        ),
        export_row("example.com", None, "bob", &[0x01]),
    ];
    let csv = build_export_csv(&rows);
    // 防御性断言：rows 本身不含 PIN，真正的保证是下面的表头/字段白名单核对。
    assert!(!csv.contains(FAKE_PIN));
    assert!(
        !csv.to_ascii_lowercase().contains("pin"),
        "CSV 不得含 pin 字段"
    );

    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0], EXPORT_CSV_HEADER);
    // 独立于常量的白名单核对：新增列必须先过安全评审。
    assert_eq!(
        lines[0].split(',').collect::<Vec<_>>(),
        [
            "rp_id",
            "rp_name",
            "rp_id_hash_hex",
            "user_name",
            "user_display_name",
            "user_id_hex",
            "credential_id_hex",
            "cred_protect",
            "cred_protect_label",
            "large_blob_key",
            "third_party_payment",
        ]
    );
    assert!(
        lines[1].starts_with("github.com,\"Git, Hub \"\"Inc\"\"\","),
        "含逗号/引号的值必须转义：{}",
        lines[1]
    );
    assert!(lines[1].contains("deadbeef"));
    assert!(lines[1].contains("userVerificationRequired"));
    assert!(lines[1].ends_with(",true,false"));
    assert!(lines[2].starts_with("example.com,,"));
}

#[test]
fn passkey_export_csv_neutralizes_formula_injection() {
    let mut plain = export_row("github.com", Some("\rCR"), "alice", &[1]);
    plain.user_name = Some("-2+3".into());
    plain.user_display_name = Some("\tTAB".into());
    let rows = vec![
        plain,
        export_row("=evil.example", Some("+SUM(A1)"), "@cmd|'/C calc'!A0", &[2]),
        export_row("evil.example", Some("=cmd,\"quoted\""), "bob", &[3]),
    ];
    let csv = build_export_csv(&rows);

    // 每个可执行前缀都被 ' 中和；含逗号/引号的公式仍照常转义。
    for expected in [
        "'-2+3",
        "'\tTAB",
        "\"'\rCR\"",
        "'=evil.example",
        "'+SUM(A1)",
        "'@cmd|'/C calc'!A0",
        "\"'=cmd,\"\"quoted\"\"\"",
    ] {
        assert!(
            csv.contains(expected),
            "缺少中和后的字段 {expected:?}：\n{csv}"
        );
    }

    // 任何行或裸字段都不得以公式前缀开头。
    for line in csv.lines() {
        assert!(
            !matches!(
                line.chars().next(),
                Some('=' | '+' | '-' | '@' | '\t' | '\r')
            ),
            "行以公式前缀开头：{line:?}"
        );
        for segment in line.split(',') {
            assert!(
                !matches!(
                    segment.chars().next(),
                    Some('=' | '+' | '-' | '@' | '\t' | '\r')
                ),
                "字段未中和：{segment:?}"
            );
        }
    }
}

#[test]
fn ctap_reload_resets_stale_collapsed_rps() {
    let mut device = FakeDevice::new()
        .with_resident(sample_resident("github.com", "alice", &[1, 2, 3]))
        .with_resident(sample_resident("example.com", "bob", &[4, 5, 6]));
    device.pin_set("1234").unwrap();

    let mut ws = CtapWorkspace::default();
    ws.pin.set("1234");
    ws.load_resident(&mut device).unwrap();
    ws.collapse_all_rps();
    assert!(ws.tree.is_collapsed("github.com"));

    // 同一 RP 重新加载后应展开：折叠集合不能跨快照残留。
    ws.pin.set("1234");
    ws.load_resident(&mut device).unwrap();
    assert!(!ws.tree.is_collapsed("github.com"), "重新加载后应展开");
    assert_eq!(ws.tree, RpTreeState::default());

    // RP 从列表消失后，其折叠项也不得残留。
    ws.collapse_all_rps();
    ws.pin.set("1234");
    ws.rp_filter = "example.com".into();
    ws.load_resident(&mut device).unwrap();
    assert!(!ws.tree.is_collapsed("github.com"));
    assert!(!ws.tree.is_collapsed("example.com"));
}

#[cfg(unix)]
#[test]
fn passkey_export_file_is_0600_and_rejects_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("passkey-export");
    let path = dir.join("passkeys.json");
    write_export(&path, "{}").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "导出文件必须是 0600");

    // 已有文件被放宽权限后，再次导出仍强制 0600。
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    write_export(&path, "{\"schema\":\"x\"}").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "{\"schema\":\"x\"}"
    );

    // 符号链接：拒绝写入，目标保持不变。
    let target = dir.join("target.txt");
    std::fs::write(&target, "keep").unwrap();
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(write_export(&link, "evil").is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");

    // 目录同样拒绝。
    assert!(write_export(&dir, "x").is_err());
}

#[cfg(unix)]
#[test]
fn passkey_export_symlink_path_is_rejected_before_confirmation() {
    let dir = temp_dir("passkey-export-link");
    let target = dir.join("target.json");
    std::fs::write(&target, "keep").unwrap();
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut ws = CtapWorkspace {
        resident: vec![export_row("github.com", None, "alice", &[1])],
        export_path: link.display().to_string(),
        ..CtapWorkspace::default()
    };
    ws.request_export(ExportFormat::Json);
    assert!(ws.status.contains("符号链接"));
    assert!(!ws.confirm.is_pending(), "符号链接不得进入覆盖确认");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
}

#[test]
fn passkey_export_request_validates_and_confirms_overwrite() {
    let dir = temp_dir("passkey-export-confirm");
    let mut ws = CtapWorkspace::default();

    // 没有数据：直接报错，不写文件。
    ws.request_export(ExportFormat::Json);
    assert!(ws.status.contains("暂无"));

    ws.resident = vec![export_row(
        "github.com",
        Some("GitHub"),
        "alice",
        &[1, 2, 3],
    )];
    ws.request_export(ExportFormat::Json);
    assert!(ws.status.contains("路径"));

    // 不存在的路径：立即写出，无需确认。
    let path = dir.join("passkeys.json");
    ws.export_path = path.display().to_string();
    ws.request_export(ExportFormat::Json);
    assert!(path.is_file());
    assert!(!ws.confirm.is_pending());
    let json = std::fs::read_to_string(&path).unwrap();
    assert!(json.contains("\"schema\": \"picokey-passkeys/1\""));

    // 覆盖已有文件：先要求 EXPORT 二次确认，错误文本不得写入。
    ws.request_export(ExportFormat::Csv);
    assert!(ws.confirm.is_pending());
    assert!(ws.pending_export.is_some());
    assert!(ws.status.contains("EXPORT"));
    *ws.confirm.input_mut() = "export".into();
    assert!(!ws.handle_confirm(&mut FakeDevice::new()));
    assert!(ws.pending_export.is_some(), "确认失败时保留待导出项");
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("\"schema\": \"picokey-passkeys/1\""));

    *ws.confirm.input_mut() = "EXPORT".into();
    assert!(ws.handle_confirm(&mut FakeDevice::new()));
    assert!(ws.pending_export.is_none());
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .starts_with(EXPORT_CSV_HEADER));

    // 取消确认：清理待导出项，不再写入。
    ws.request_export(ExportFormat::Json);
    assert!(ws.confirm.is_pending());
    ws.confirm.cancel();
    ws.cancel_pending_export();
    assert!(ws.pending_export.is_none());
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .starts_with(EXPORT_CSV_HEADER),
        "取消后不得改写文件"
    );
}

// ---------------------------------------------------------------------------
// OATH
// ---------------------------------------------------------------------------

#[test]
fn oath_totp_auto_refresh_only_on_step_boundary() {
    let mut card = OathCard::new(FakeCard::new().with_time(59));
    let clock = FixedClock::new(59);
    let mut ws = OathWorkspace::default();
    ws.connect(&mut card).unwrap();

    ws.name = "rfc".into();
    ws.secret.set(SECRET_B32);
    ws.kind = OathKind::Totp;
    ws.add(&mut card).unwrap();
    ws.selected = Some("rfc".into());
    ws.generate_selected(&mut card, 59).unwrap();
    assert_eq!(ws.code.as_ref().unwrap().display_code(), "287082");

    let calc_count = |card: &OathCard<FakeCard>| {
        card.card()
            .apdu_log()
            .iter()
            .filter(|apdu| apdu.ins == INS_CALCULATE)
            .count()
    };
    assert_eq!(calc_count(&card), 1);

    ws.tick(&mut card, &clock);
    assert_eq!(calc_count(&card), 1, "同一时间步内不得重复计算");

    clock.set(60);
    ws.tick(&mut card, &clock);
    assert_eq!(calc_count(&card), 2, "跨时间步应自动刷新");
    assert_eq!(ws.code.as_ref().unwrap().remaining, Some(30));
    assert_eq!(ws.last_step, Some(2));
}

#[test]
fn oath_hotp_only_advances_manually() {
    let mut card = OathCard::new(FakeCard::new());
    let clock = FixedClock::new(1_000);
    let mut ws = OathWorkspace::default();
    ws.connect(&mut card).unwrap();

    ws.name = "hotp".into();
    ws.secret.set(SECRET_B32);
    ws.kind = OathKind::Hotp;
    ws.add(&mut card).unwrap();
    ws.selected = Some("hotp".into());
    ws.generate_selected(&mut card, 0).unwrap();
    assert_eq!(card.card().counter_of("hotp"), Some(1));

    ws.tick(&mut card, &clock);
    assert_eq!(
        card.card().counter_of("hotp"),
        Some(1),
        "tick 不得推进 HOTP"
    );

    ws.advance_hotp(&mut card, 0).unwrap();
    assert_eq!(card.card().counter_of("hotp"), Some(2));
}

#[test]
fn oath_access_code_unlock_and_reset() {
    let mut card = OathCard::new(FakeCard::with_access_code("s3cret"));
    let mut ws = OathWorkspace::default();
    ws.connect(&mut card).unwrap();
    assert!(ws.credentials.is_empty());

    ws.access_code.set("wrong");
    assert!(ws.unlock(&mut card).is_err());

    ws.access_code.set("s3cret");
    ws.unlock(&mut card).unwrap();
    assert!(ws.access_code.is_empty());
    assert!(!ws.status.contains("s3cret"));

    ws.name = "x".into();
    ws.secret.set(SECRET_B32);
    ws.kind = OathKind::Totp;
    ws.add(&mut card).unwrap();
    assert_eq!(card.card().credential_count(), 1);

    ws.request_reset();
    assert!(!ws.handle_confirm(&mut card));
    *ws.confirm.input_mut() = "RESET".into();
    assert!(ws.handle_confirm(&mut card));
    assert_eq!(card.card().credential_count(), 0);
}

#[test]
fn oath_code_debug_hides_otp() {
    let mut card = OathCard::new(FakeCard::new().with_time(59));
    let mut ws = OathWorkspace::default();
    ws.connect(&mut card).unwrap();
    ws.name = "rfc".into();
    ws.secret.set(SECRET_B32);
    ws.kind = OathKind::Totp;
    ws.add(&mut card).unwrap();
    ws.selected = Some("rfc".into());
    ws.generate_selected(&mut card, 59).unwrap();
    let code = ws.code.as_ref().unwrap().display_code().to_owned();
    let debug = format!("{:?}", ws.code);
    assert!(!debug.contains(&code));
    assert!(debug.contains("已隐藏"));
}

#[test]
fn oath_rename_and_delete_paths() {
    let mut card = OathCard::new(FakeCard::new());
    let mut ws = OathWorkspace::default();
    ws.connect(&mut card).unwrap();
    for name in ["a", "b"] {
        ws.name = name.into();
        ws.secret.set(SECRET_B32);
        ws.kind = OathKind::Totp;
        ws.add(&mut card).unwrap();
    }
    assert_eq!(card.card().credential_count(), 2);

    ws.rename_from = "a".into();
    ws.rename_to = "c".into();
    ws.rename(&mut card).unwrap();
    assert!(ws.credentials.iter().any(|c| c.name == "c"));

    ws.request_delete("c");
    assert!(!ws.handle_confirm(&mut card));
    *ws.confirm.input_mut() = "DELETE".into();
    assert!(ws.handle_confirm(&mut card));
    assert!(!ws.credentials.iter().any(|c| c.name == "c"));
    assert_eq!(card.card().credential_count(), 1);
}

// ---------------------------------------------------------------------------
// OATH 二维码导入
// ---------------------------------------------------------------------------

/// otpauth URI 里的测试 secret；任何提示文本都不得出现它。
const QR_SECRET: &str = "JBSWY3DPEHPK3PXP";

/// 用 qrcode 生成指定文本的 PNG（4 模块静区、6 倍放大），供二维码导入测试。
fn qr_png(text: &str) -> Vec<u8> {
    let code =
        qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).unwrap();
    let width = code.width();
    let colors = code.to_colors();
    let scale = 6u32;
    let quiet = 4u32;
    let size = (width as u32 + quiet * 2) * scale;
    let mut img = image::GrayImage::from_pixel(size, size, image::Luma([255]));
    for y in 0..width {
        for x in 0..width {
            if colors[y * width + x] == qrcode::Color::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = (quiet + x as u32) * scale + dx;
                        let py = (quiet + y as u32) * scale + dy;
                        img.put_pixel(px, py, image::Luma([0]));
                    }
                }
            }
        }
    }
    let mut out = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageLuma8(img)
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

#[test]
fn oath_qr_import_fills_uri_without_leaking_secret() {
    let uri = format!("otpauth://totp/GitHub:alice?secret={QR_SECRET}&issuer=GitHub&algorithm=SHA1&digits=6&period=30");
    let mut ws = OathWorkspace::default();
    assert!(ws.qr_image_path.is_empty(), "二维码路径默认应为空");

    ws.import_qr_bytes(&qr_png(&uri)).unwrap();
    assert_eq!(ws.uri, uri, "解码出的 URI 应原样写入表单");
    assert!(ws.qr_status.starts_with("已解析二维码"), "{}", ws.qr_status);
    assert!(ws.qr_status.contains("GitHub"), "{}", ws.qr_status);
    assert!(ws.qr_status.contains("alice"), "{}", ws.qr_status);
    assert!(
        !ws.qr_status.contains(QR_SECRET),
        "qr_status 不得包含 secret：{}",
        ws.qr_status
    );
}

#[test]
fn oath_qr_import_rejects_bad_image_and_keeps_uri() {
    let mut ws = OathWorkspace::default();
    ws.uri = format!("otpauth://totp/keep?secret={QR_SECRET}");
    let before = ws.uri.clone();

    let error = ws.import_qr_bytes(b"definitely not an image").unwrap_err();
    assert!(
        error.contains("图片") || error.contains("二维码"),
        "{error}"
    );
    assert_eq!(ws.uri, before, "失败时不得改动已填写的 URI");
    assert!(!ws.qr_status.is_empty(), "失败提示应写入 qr_status");
    assert!(!ws.qr_status.contains(QR_SECRET));
}

#[test]
fn oath_qr_import_rejects_non_otpauth_qr() {
    let mut ws = OathWorkspace::default();
    let error = ws
        .import_qr_bytes(&qr_png("https://example.com/not-otp"))
        .unwrap_err();
    assert!(error.contains("otpauth"), "{error}");
    assert!(ws.uri.is_empty(), "非 otpauth 二维码不得写入 URI");
    assert!(ws.qr_status.contains("otpauth"), "{}", ws.qr_status);
}

#[test]
fn oath_qr_path_validation_and_file_import() {
    let dir = temp_dir("oath-qr");
    let mut ws = OathWorkspace::default();

    // 空路径。
    let error = ws.import_qr_from_path("   ").unwrap_err();
    assert!(error.contains("路径"), "{error}");
    assert!(ws.qr_status.contains("路径"));

    // 目录不是普通文件。
    let error = ws
        .import_qr_from_path(&dir.display().to_string())
        .unwrap_err();
    assert!(error.starts_with("无法读取图片"), "{error}");
    assert!(ws.qr_status.starts_with("无法读取图片"));

    // 不存在的文件。
    let missing = dir.join("missing.png");
    let error = ws
        .import_qr_from_path(&missing.display().to_string())
        .unwrap_err();
    assert!(error.starts_with("无法读取图片"), "{error}");

    // 正常文件：导入成功。
    let uri = format!("otpauth://totp/Example:bob?secret={QR_SECRET}&issuer=Example");
    let path = dir.join("qr.png");
    std::fs::write(&path, qr_png(&uri)).unwrap();
    ws.import_qr_from_path(&path.display().to_string()).unwrap();
    assert_eq!(ws.uri, uri);
    assert!(ws.qr_status.starts_with("已解析二维码"));
    assert!(!ws.qr_status.contains(QR_SECRET));
}

#[test]
fn oath_qr_import_then_add_creates_account() {
    let mut card = OathCard::new(FakeCard::new());
    card.connect().unwrap();
    let mut ws = OathWorkspace::default();
    ws.connect(&mut card).unwrap();

    let uri = format!("otpauth://totp/GitHub:alice?secret={QR_SECRET}&issuer=GitHub");
    ws.import_qr_bytes(&qr_png(&uri)).unwrap();
    ws.add(&mut card).unwrap();

    assert!(ws.uri.is_empty(), "添加成功后 URI 应被清空");
    assert!(ws.qr_status.is_empty(), "添加成功后二维码提示应清除");
    assert!(ws.credentials.iter().any(|c| c.name.contains("alice")));
    assert_eq!(card.card().credential_count(), 1);
}

// ---------------------------------------------------------------------------
// PHY
// ---------------------------------------------------------------------------

#[test]
fn phy_read_apply_preset_and_bootsel() {
    let mut tlv = PhyTlv::new();
    tlv.set(TAG_LED_BRIGHTNESS, vec![15]);
    let mut backend = FakePhyBackend::new(tlv);
    let mut ws = PhyWorkspace::default();

    ws.read(&mut backend).unwrap();
    assert_eq!(ws.brightness, "15");

    ws.brightness = "3".into();
    ws.apply(&mut backend).unwrap();
    assert_eq!(backend.writes().len(), 1);
    assert_eq!(backend.reboots(), 1);

    ws.dry_run = true;
    ws.brightness = "7".into();
    ws.apply(&mut backend).unwrap();
    assert_eq!(backend.writes().len(), 1, "dry-run 不得写设备");

    ws.dry_run = false;
    ws.preset_zero(&mut backend).unwrap();
    assert_eq!(backend.writes().len(), 2);

    ws.request_bootsel();
    assert!(!ws.handle_confirm(&mut backend));
    assert_eq!(backend.bootsel_calls(), 0);
    *ws.confirm.input_mut() = "BOOTSEL".into();
    assert!(ws.handle_confirm(&mut backend));
    assert_eq!(backend.bootsel_calls(), 1);
    assert!(ws.status.contains("RPI-RP2") || ws.status.contains("BOOTSEL"));
}

// ---------------------------------------------------------------------------
// 备份 / 恢复 / 刷机
// ---------------------------------------------------------------------------

#[test]
fn backup_wizard_requires_text_waits_for_bootsel_and_exports() {
    let dir = temp_dir("backup");
    let image = base_image(PIN);
    let mut ws = BackupWorkspace {
        output_path: dir.join("backup.uf2").display().to_string(),
        wait: zero_wait(5),
        ..BackupWorkspace::default()
    };

    let runner = FakePicotool::new(image.clone()).with_probe_failures(1);
    let calls = runner.calls_handle();
    ws.request();
    assert!(ws.start_inline(runner).is_err(), "错误确认文本必须被拒绝");
    assert!(calls.lock().unwrap().is_empty());

    let runner = FakePicotool::new(image.clone()).with_probe_failures(1);
    let calls = runner.calls_handle();
    ws.request();
    *ws.confirm.input_mut() = "BACKUP".into();
    ws.start_inline(runner).unwrap();
    ws.poll();

    assert_eq!(ws.step, WizardStep::Done);
    assert!(ws.artifacts.is_some());
    assert!(
        ws.bootsel_hint.is_some(),
        "首次探测失败时应显示 BOOTSEL 提示"
    );
    assert!(dir.join("backup.bin").is_file());
    assert!(dir.join("backup.uf2").is_file());
    assert!(dir.join("backup.sha256").is_file());
    assert!(calls.lock().unwrap().iter().any(|c| c.starts_with("dump ")));
}

#[test]
fn backup_restore_requires_restore_text() {
    let dir = temp_dir("restore");
    let image_path = dir.join("backup.bin");
    std::fs::write(&image_path, base_image(PIN)).unwrap();

    let mut ws = BackupWorkspace {
        mode: BackupMode::Restore,
        input_path: image_path.display().to_string(),
        wait: zero_wait(2),
        ..BackupWorkspace::default()
    };

    let runner = FakePicotool::new(Vec::new());
    let calls = runner.calls_handle();
    ws.request();
    *ws.confirm.input_mut() = "BACKUP".into();
    assert!(ws.start_inline(runner).is_err(), "恢复不能用 BACKUP 文本");
    assert!(calls.lock().unwrap().is_empty());

    let runner = FakePicotool::new(Vec::new());
    let calls = runner.calls_handle();
    ws.request();
    *ws.confirm.input_mut() = "RESTORE".into();
    ws.start_inline(runner).unwrap();
    ws.poll();
    assert_eq!(ws.step, WizardStep::Done);
    assert!(calls.lock().unwrap().iter().any(|c| c.starts_with("load ")));
}

#[test]
fn backup_confirmation_texts_are_distinct() {
    assert_eq!(BackupMode::Backup.confirm_kind().required_text(), "BACKUP");
    assert_eq!(
        BackupMode::Restore.confirm_kind().required_text(),
        "RESTORE"
    );
    assert_eq!(
        BackupMode::FlashFirmware.confirm_kind().required_text(),
        "FLASH"
    );
}

#[test]
fn backup_phase_switches_to_running_after_bootsel_detection() {
    let mut ws = BackupWorkspace {
        step: WizardStep::WaitingBootsel,
        ..BackupWorkspace::default()
    };
    ws.handle_update(TaskUpdate::Message {
        level: NotifyLevel::Info,
        message: "已检测到 BOOTSEL 设备，开始导出备份…".into(),
    });
    assert_eq!(ws.step, WizardStep::Running);
    assert!(ws.bootsel_hint.is_some());

    ws.step = WizardStep::WaitingBootsel;
    ws.handle_update(TaskUpdate::Progress {
        label: "执行中".into(),
        fraction: Some(0.5),
    });
    assert_eq!(ws.step, WizardStep::Running);
}

#[test]
fn backup_flash_firmware_end_to_end() {
    let dir = temp_dir("flash");
    let firmware = dir.join("firmware.uf2");
    std::fs::write(&firmware, b"fake-uf2").unwrap();

    let runner = FakePicotool::new(Vec::new());
    let mut ws = BackupWorkspace {
        mode: BackupMode::FlashFirmware,
        firmware_path: firmware.display().to_string(),
        wait: zero_wait(2),
        ..BackupWorkspace::default()
    };
    ws.request();
    assert!(ws.start_inline(runner).is_err(), "空确认文本必须被拒绝");

    let runner = FakePicotool::new(Vec::new());
    let calls = runner.calls_handle();
    ws.request();
    *ws.confirm.input_mut() = "FLASH".into();
    ws.start_inline(runner).unwrap();
    ws.poll();
    assert_eq!(ws.step, WizardStep::Done);
    assert!(calls
        .lock()
        .unwrap()
        .iter()
        .any(|call| call.starts_with("flash ")));
}

// ---------------------------------------------------------------------------
// 离线工具 / 审计
// ---------------------------------------------------------------------------

#[test]
fn offline_structure_and_extract_do_not_leak_pin() {
    let image = base_image(PIN);
    let mut ws = OfflineWorkspace::default();
    ws.load_structure_bytes(&image).unwrap();
    let structure = ws.structure.as_ref().unwrap();
    assert!(structure.pin_present);
    assert_eq!(structure.pin_retries, Some(5));
    assert!(structure.keydev_format.is_some());
    assert_eq!(structure.uid.as_deref(), Some("0102030405060708"));

    ws.pin.set("000000");
    let error = ws.extract_bytes(&image).unwrap_err();
    assert!(!error.contains("000000"));

    ws.pin.set(PIN);
    let error = ws.extract_bytes(&image).unwrap_err();
    assert!(error.contains("未发现可导出的凭据"));
    assert!(!ws.status.contains(PIN));
}

#[test]
fn offline_audit_requires_confirmation_and_hides_result() {
    let image = base_image(PIN);
    let mut ws = OfflineWorkspace {
        audit_start: "123454".into(),
        audit_end: "123458".into(),
        audit_threads: 1,
        ..OfflineWorkspace::default()
    };

    assert!(ws.start_audit_inline(image.clone()).is_err());
    assert!(ws.audit.is_none());

    ws.request_audit();
    *ws.confirm.input_mut() = "AUDIT".into();
    ws.start_audit_inline(image).unwrap();
    ws.poll();

    let outcome = ws.audit.as_ref().expect("审计应完成");
    assert_eq!(outcome.found.as_ref().unwrap().value(), PIN);
    assert!(!format!("{outcome:?}").contains(PIN));
    assert!(!ws.status.contains(PIN));

    let display: Zeroizing<String> = ws.audit_found_display().expect("应有候选 PIN");
    assert_eq!(display.as_str(), "••••••");
    ws.audit_visible = true;
    let display: Zeroizing<String> = ws.audit_found_display().expect("应有候选 PIN");
    assert_eq!(display.as_str(), PIN);
    // 结束后进度与总量必须清空，下一帧不得再出现 100% 进度条。
    assert!(ws.audit_total.is_none());
    assert!(ws.progress.is_none());
    ws.poll();
    assert!(ws.progress.is_none(), "结束后不得再次生成进度条");
}

#[test]
fn offline_migration_builds_patched_backup_without_writing_device() {
    let dir = temp_dir("migrate");
    let target_path = dir.join("target.bin");
    std::fs::write(&target_path, base_image(PIN)).unwrap();

    let source = ExtractDocument {
        oath_accounts: vec![OathAccountJson {
            name: "alice@example.com".into(),
            account_type: "TOTP".into(),
            algorithm: "SHA1".into(),
            digits: 6,
            secret_base32: Some("JBSWY3DPEHPK3PXP".into()),
            ..OathAccountJson::default()
        }],
        ..ExtractDocument::default()
    };
    let source_path = dir.join("source.json");
    source.write_secure(&source_path).unwrap();

    let mut ws = OfflineWorkspace {
        source_json_path: source_path.display().to_string(),
        target_backup_path: target_path.display().to_string(),
        migration_output_dir: dir.join("out").display().to_string(),
        ..OfflineWorkspace::default()
    };
    ws.target_pin.set(PIN);
    ws.migrate().unwrap();

    let patched_path = dir.join("out/patched.bin");
    assert!(patched_path.is_file());
    assert!(dir.join("out/patched.uf2").is_file());
    let patched = std::fs::read(&patched_path).unwrap();
    let bundle = extract_credentials(&patched, PIN.as_bytes(), None).unwrap();
    assert_eq!(bundle.oath().len(), 1);
    assert_eq!(bundle.oath()[0].name, "alice@example.com");
    assert!(ws.target_pin.is_empty());
    assert!(!ws.status.contains(PIN));
}

#[test]
fn offline_migration_validates_inputs() {
    let mut ws = OfflineWorkspace::default();
    assert!(ws.migrate().is_err());
    ws.source_json_path = "/nonexistent/source.json".into();
    assert!(ws.migrate().is_err());
    ws.target_backup_path = "/nonexistent/target.bin".into();
    assert!(ws.migrate().is_err());
    ws.target_pin.set(PIN);
    assert!(ws.migrate().is_err());
}

#[test]
fn extract_view_keeps_only_metadata() {
    let bundle = ExtractedBundle {
        document: ExtractDocument {
            resident_credentials: vec![CredentialJson {
                slot: 3,
                rp_id: "example.com".into(),
                user_name: "alice".into(),
                alg_name: Some("ES256".into()),
                credential_id_hex: "deadbeefcafe".into(),
                private_key_hex: Some("super-secret-private".into()),
                hmac_secret_key_hex: Some("hmac-secret-value".into()),
                ..CredentialJson::default()
            }],
            oath_accounts: vec![OathAccountJson {
                name: "a@b".into(),
                account_type: "TOTP".into(),
                algorithm: "SHA1".into(),
                digits: 6,
                secret_base32: Some("JBSWY3DP".into()),
                ..OathAccountJson::default()
            }],
            ..ExtractDocument::default()
        },
    };
    let view = ExtractView::from_bundle(&bundle);
    assert_eq!(view.resident.len(), 1);
    let resident = view.resident.join(" ");
    assert!(resident.contains("example.com"));
    assert!(resident.contains("deadbeefcafe"));
    assert!(!resident.contains("super-secret-private"));
    assert!(!resident.contains("hmac-secret-value"));
    assert_eq!(view.oath.len(), 1);
    assert!(!view.oath.join(" ").contains("JBSWY3DP"));
}

#[test]
fn offline_uid_override_parsing() {
    let mut ws = OfflineWorkspace::default();
    assert_eq!(ws.parse_uid().unwrap(), None);
    ws.uid_override = "0102030405060708".into();
    assert_eq!(ws.parse_uid().unwrap(), Some(TEST_UID));
    ws.uid_override = "zz".into();
    assert!(ws.parse_uid().is_err());
    ws.uid_override = "0102".into();
    assert!(ws.parse_uid().is_err());
}

#[test]
fn backup_workspace_default_output_is_editable_path() {
    let ws = BackupWorkspace::default();
    // 下载目录存在与否取决于环境；无论是否探测到，路径都必须可由用户编辑。
    assert!(!ws.path_text().contains('\0'));
    assert_eq!(ws.wait.poll_interval, Duration::from_millis(500));
}

// ---------------------------------------------------------------------------
// 后端接线与降级
// ---------------------------------------------------------------------------

#[test]
fn demo_backends_are_all_fake_with_chinese_reasons() {
    let deps = app_gui::workspaces::WorkspaceDeps::demo();
    assert!(deps.demo);
    let rows = deps.backend_rows();
    assert!(!rows.is_empty(), "后端状态列表不能为空");
    for (name, status) in rows {
        assert!(!name.is_empty());
        assert!(!status.is_ok(), "演示后端不得显示为正常：{name}");
        assert!(!status.message().is_empty(), "回退原因不能为空：{name}");
    }
}

#[cfg(not(feature = "hardware"))]
#[test]
fn hardware_without_feature_falls_back_to_demo() {
    // 未启用 hardware feature：必须完全回退，绝不访问真实设备。
    let deps = app_gui::workspaces::WorkspaceDeps::hardware();
    assert!(deps.demo);
    assert!(deps.backends.iter().all(|backend| !backend.real));
}
