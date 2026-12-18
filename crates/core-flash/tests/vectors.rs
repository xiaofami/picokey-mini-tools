//! T1 固定向量测试。
//!
//! 期望值全部来自 Python 参考实现（`tests/test_flash_crypto.py`、
//! `tests/test_oath_extract.py`、`tests/test_containers.py`、`tests/test_flashfs.py`
//! 与 `src/picokey_tools/*`），fixture 字节由 Python 参考代码生成后以 hex 内嵌，
//! **不是**运行 Rust 实现抄出的输出。

use core_crypto::container::{
    self, FILE_OBJECT_AUTH_TAG_SIZE, FILE_OBJECT_DESCRIPTOR_SIZE,
    FILE_OBJECT_MANIFEST_FORMAT_VERSION, FILE_OBJECT_MANIFEST_HEADER_SIZE,
    FILE_OBJECT_PROTECTION_AEAD_SECRET, FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
    FILE_OBJECT_RECORD_AAD_SIZE, FILE_OBJECT_RECORD_FORMAT_VERSION, FILE_OBJECT_RECORD_HEADER_SIZE,
    FILE_OBJECT_RECORD_NONCE_SIZE, MANIFEST_LABEL,
};
use core_crypto::kdf;
use core_crypto::secret::PinInfo;
use core_flash::constants::{FID_RECORD_HEADER_SIZE, FLASH_BASE};
use core_flash::credential::{self, FidoRoots};
use core_flash::ef::{EF_KEY_DEV_FID, EF_PIN_FID};
use core_flash::fs::FlashImage;
use core_flash::testing::{make_flash_image, FlashRecord, TEST_UID};
use core_flash::{ef, kdev, oath, phymarker};
use zeroize::Zeroizing;

fn hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex32(s: &str) -> [u8; 32] {
    let v = hex(s);
    v.try_into().unwrap()
}
fn hex16(s: &str) -> [u8; 16] {
    let v = hex(s);
    v.try_into().unwrap()
}
fn hex8(s: &str) -> [u8; 8] {
    let v = hex(s);
    v.try_into().unwrap()
}

const PIN: &str = "123456";
const WRONG_PIN: &str = "738159";
const PIN16_HEX: &str = "8d969eef6ecad3c29a3a629280e686cf";
const KBASE_HEX: &str = "cfd347679035b76fd7e60a03f425ffdf96f35f24eeebffa74bcad7cbfba0ab8f";
const VERIFIER_HEX: &str = "29bbe2d6ecda8895492bfd4e822fd64269eb4db5ca0f1eec97875c22ba76943f";
const SESSION_PIN_HEX: &str = "1ccf489b25fd197e41ee820bbd204614f45d740bb6da5d5ada9104ec226ed6a6";
const OATH_KEY_HEX: &str = "a81590a9f6cfbb1740329030e642f5f7bba3a2b05f5b87dd4ff159d81bb6e22b";
const EF_PIN_HEX: &str = "08060129bbe2d6ecda8895492bfd4e822fd64269eb4db5ca0f1eec97875c22ba76943f";
const DOUBLE_HASH_PIN_HEX: &str =
    "9c32dbc7869db717509afa83fe44e83f1306b8438b991581d96cc84d9f63b9ae";
const KEYDEV_HEX: &str = "00112233445566778899aabbccddeeff0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const CBC_CT_HEX: &str = "7c4a0ce8876583f81c1f594bdc607fff1364df71878e85209112daaf8e061ba1";
const KEYDEV_V2_HEX: &str = "03a0a1a2a3a4a5a6a7a8a9aaab303a5020ee5e70094d555248c39dfeb1a3b3d5b17c608d93c3c22adaa182c1a44b4d1af86f46ec32b7cc48bdeb3e947c";
const KEYDEV_V1_HEX: &str = "02b0b1b2b3b4b5b6b7b8b9babb88167d2e57765b8d529c5eb7b46260afa76a7a0c894358294503c1a9bda34215c25e145d7b3ac2ad3395f0b04f049530";
const KEYDEV_F1_HEX: &str = "017c4a0ce8876583f81c1f594bdc607fff1364df71878e85209112daaf8e061ba1";

const OATH_PLAIN_HEX: &str = "20060102030405060708090a0b0c0d0e0f10111213";
const OATH_SECURE_HEX: &str = "4f415448010102030405060708090a0b0c1bc2881a36338e75aa419fb90db4250634b3f821cb72044e7e70dd0cf09d0cdd39b18ed0c2";
const CHACHA_KEY25_HEX: &str = "d3a71a08959514b91c59e453a60829f70c1749e3e5cd8020f637776c289f3caf";
const CHACHA_KEY21_HEX: &str = "37ac91fef5645a1c0d1b7e18d3a663e400171788bce332fe18412151d5f4c498";
const ENV25_HEX: &str = "f1d00205c0c1c2c3c4c5c6c7c8c9cacba46ad803f8c33721e3d888614dc043bf474068d66dfde8ec0b2f2ddf0907d0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
const RESIDENT_ID_HEX: &str =
    "c59a063cf1d002060000255fcef66ec3dc9c7cbc4bc778f27a0ba5c868354f334dfd843edbd585fc83d0";
const LBK_ENV25_HEX: &str = "e0ed0d925bd59c8bd6951447cf228a3b350f23a8f2ec9fefcf01f806227fea62";
const HMAC_ENV25_HEX: &str = "e483914e04e8d76279de42ef0e00461a562a545f9b4978954858ccf05c3f674ff2226df2fc7566ad239ef09cd1552cd0176a5f4be2c4ff58d5e5be2883effcce";
const LBK_RESIDENT_HEX: &str = "4f9f2aed89b5229d319c3399797bf212ff7059cbc0cc70870242974cc544bd28";
const HMAC_RESIDENT_HEX: &str = "98a1e00ec2edbfbaea56ab23d8c965ba2d3514f2a617c33bd66d16bdb8ffd29438db512fb6eb11bb4dc30ebcee5cf072de2d6cf1c15561d92f040f40fc340333";

// 固件 mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...) 长度包含结尾 NUL。
const DEVICE_ROOT_INFO: &[u8] = b"DEVICE/ROOT\x00";

fn serial_hash() -> [u8; 32] {
    core_crypto::kdf::sha256(&TEST_UID)
}

#[test]
fn fixed_uid_and_serial_hash() {
    assert_eq!(hex8("0102030405060708"), TEST_UID);
    assert_eq!(
        serial_hash(),
        hex32("66840dda154e8a113c31dd0ad32f7f3a366a80e8136979d8f5a101d3d29d6f72")
    );
}

#[test]
fn kbase_vector_and_nul_info() {
    assert_eq!(DEVICE_ROOT_INFO.len(), 12);
    assert_eq!(DEVICE_ROOT_INFO[11], 0);
    let kb = kdf::derive_kbase(&serial_hash()).unwrap();
    assert_eq!(&*kb, &hex32(KBASE_HEX));
}

#[test]
fn pin_digest_verifier_session_vectors() {
    let sh = serial_hash();
    let pin16 = kdf::pin_digest16(PIN.as_bytes());
    assert_eq!(pin16, hex16(PIN16_HEX));
    let verifier = kdf::pin_derive_verifier(&pin16, &sh).unwrap();
    assert_eq!(verifier, hex32(VERIFIER_HEX));
    let session = kdf::pin_derive_session(&pin16, &sh).unwrap();
    assert_eq!(&*session, &hex32(SESSION_PIN_HEX));
    let session2 = kdf::derive_session_pin(PIN.as_bytes(), &sh).unwrap();
    assert_eq!(&*session2, &hex32(SESSION_PIN_HEX));
}

#[test]
fn oath_key_vector() {
    let sh = serial_hash();
    let ok = kdf::derive_oath_key(&sh).unwrap();
    assert_eq!(&*ok, &hex32(OATH_KEY_HEX));
}

#[test]
fn keydev_vectors_v2_v1_cbc_raw() {
    let sh = serial_hash();
    let session = hex32(SESSION_PIN_HEX);

    let raw = hex(KEYDEV_HEX);
    let kd = kdf::derive_keydev(&raw, None, &sh).unwrap();
    assert_eq!(&*kd, &hex32(KEYDEV_HEX));

    let v1cbc = hex(KEYDEV_F1_HEX);
    assert_eq!(v1cbc[0], 0x01);
    assert_eq!(&v1cbc[1..], &hex(CBC_CT_HEX)[..]);
    let kd = kdf::derive_keydev(&v1cbc, None, &sh).unwrap();
    assert_eq!(&*kd, &hex32(KEYDEV_HEX));

    let v2 = hex(KEYDEV_V2_HEX);
    let kd = kdf::derive_keydev(&v2, Some(&session), &sh).unwrap();
    assert_eq!(&*kd, &hex32(KEYDEV_HEX));

    let v1 = hex(KEYDEV_V1_HEX);
    let kd = kdf::derive_keydev(&v1, Some(&session), &sh).unwrap();
    assert_eq!(&*kd, &hex32(KEYDEV_HEX));
}

#[test]
fn ef_pin_35_34_and_wrong_pin_classification() {
    let sh = serial_hash();
    // new format (35 bytes)
    let payload = hex(EF_PIN_HEX);
    assert_eq!(payload.len(), 35);
    let info = kdf::verify_pin(&payload, PIN.as_bytes(), &sh, None).unwrap();
    assert_eq!(
        info,
        PinInfo {
            retries: 8,
            power_cycle_locked: false,
            pin_length: 6,
            legacy: false,
            format_version: 1
        }
    );

    let err = kdf::verify_pin(&payload, WRONG_PIN.as_bytes(), &sh, None).unwrap_err();
    assert!(err.is_invalid_pin());
    let msg = err.to_string();
    assert!(!msg.contains(WRONG_PIN));
    assert!(!msg.contains(PIN));

    // legacy format (34 bytes)
    let legacy = {
        let mut v = vec![0x08u8, 0x06u8];
        v.extend_from_slice(&hex(DOUBLE_HASH_PIN_HEX));
        v
    };
    assert_eq!(legacy.len(), 34);
    let info = kdf::verify_pin(&legacy, PIN.as_bytes(), &sh, Some(&TEST_UID)).unwrap();
    assert!(info.legacy);
    assert_eq!(info.retries, 8);
    assert_eq!(info.pin_length, 6);

    let err = kdf::verify_pin(&legacy, WRONG_PIN.as_bytes(), &sh, Some(&TEST_UID)).unwrap_err();
    assert!(err.is_invalid_pin());
}

#[test]
fn wrong_pin_vs_corrupt_ciphertext_classification() {
    let sh = serial_hash();
    let session = hex32(SESSION_PIN_HEX);
    // wrong session pin for V2 should classify as InvalidPin
    let mut wrong_session = session;
    wrong_session[0] ^= 0xFF;
    let v2 = hex(KEYDEV_V2_HEX);
    let err = kdf::derive_keydev(&v2, Some(&wrong_session), &sh).unwrap_err();
    assert!(err.is_invalid_pin());

    // corrupted ciphertext/tag should also surface as InvalidPin for wrapped keydev path
    let mut corrupt = v2.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let err = kdf::derive_keydev(&corrupt, Some(&session), &sh).unwrap_err();
    assert!(err.is_invalid_pin());

    // malformed length is format/length, not invalid pin
    let err = kdf::derive_keydev(&[0u8; 31], None, &sh).unwrap_err();
    assert!(!err.is_invalid_pin());
}

// ---------------------------------------------------------------------------
// KDF：OATH secure key / ChaCha / largeBlobKey / hmac-secret（向量来自 test_flash_crypto.py）
// ---------------------------------------------------------------------------

#[test]
fn kdf_extra_fixed_vectors() {
    let sh = serial_hash();
    let keydev = hex32(KEYDEV_HEX);

    let secure = hex(OATH_SECURE_HEX);
    let plain = kdf::decrypt_oath_key(&secure, &sh).unwrap();
    assert_eq!(&*plain, &hex(OATH_PLAIN_HEX));
    // 非 secure 格式原样返回
    let plain2 = kdf::decrypt_oath_key(&hex(OATH_PLAIN_HEX), &sh).unwrap();
    assert_eq!(&*plain2, &hex(OATH_PLAIN_HEX));

    let ck25 = kdf::credential_chacha_key(&keydev, &[0xF1, 0xD0, 0x02, 0x05]).unwrap();
    assert_eq!(&*ck25, &hex32(CHACHA_KEY25_HEX));
    let ck21 = kdf::credential_chacha_key(&keydev, &[0xF1, 0xD0, 0x02, 0x01]).unwrap();
    assert_eq!(&*ck21, &hex32(CHACHA_KEY21_HEX));
    assert!(kdf::credential_chacha_key(&keydev, &[0xF1]).is_err());

    let env25 = hex(ENV25_HEX);
    let resident = hex(RESIDENT_ID_HEX);
    assert_eq!(
        &*kdf::derive_large_blob_key(&env25, &keydev).unwrap(),
        &hex32(LBK_ENV25_HEX)
    );
    assert_eq!(
        &*kdf::derive_hmac_secret_key(&env25, &keydev).unwrap(),
        &hex(HMAC_ENV25_HEX)[..]
    );
    assert_eq!(
        &*kdf::derive_large_blob_key(&resident, &keydev).unwrap(),
        &hex32(LBK_RESIDENT_HEX)
    );
    assert_eq!(
        &*kdf::derive_hmac_secret_key(&resident, &keydev).unwrap(),
        &hex(HMAC_RESIDENT_HEX)[..]
    );

    // 错误 PIN 与损坏密文分别可区分
    let mut bad = secure.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let err = kdf::decrypt_oath_key(&bad, &sh).unwrap_err();
    assert!(err.is_integrity());
    let err = kdf::decrypt_oath_key(&secure, &[0u8; 32]).unwrap_err();
    assert!(err.is_integrity());
}

#[test]
fn pin_payload_flags_and_unsupported_formats() {
    let mut payload = vec![0x85u8, 6, 1];
    payload.extend_from_slice(&[0u8; 32]);
    let info = kdf::parse_pin_payload(&payload).unwrap();
    assert_eq!(info.retries, 5);
    assert!(info.power_cycle_locked);
    assert_eq!(info.pin_length, 6);
    assert_eq!(info.format_version, 1);
    assert!(!info.legacy);

    // 新格式版本字节必须为 1
    let mut bad_version = payload.clone();
    bad_version[2] = 2;
    assert!(kdf::parse_pin_payload(&bad_version).is_err());
    // 长度不受支持
    assert!(kdf::parse_pin_payload(&[0u8; 33]).is_err());
    assert!(kdf::parse_pin_payload(&[0u8; 36]).is_err());
    // 旧格式不需要版本字节
    let legacy = kdf::parse_pin_payload(&[0x08u8, 6][..]).unwrap_err();
    assert!(!legacy.to_string().is_empty());
}

// ---------------------------------------------------------------------------
// 独立固定 fixture（由 Python 参考实现生成）
// ---------------------------------------------------------------------------

const CONTAINER_MANIFEST_HEX: &str = "504b4f4301200000000200010000000500000003000000020002240000000078000100000000000100000005000000000000123400000005020000010000000000000000000300000000000100000008000000000000123500000008020000020006000000000000bd8209483334ede51228847cabb5d081";
const CONTAINER_REC_PUB_HEX: &str = "504b4f5201010028000000000000123400000005000000050000000100000000000012340000000168656c6c6ffdf8b4e57e287a81aefedcb5bb8fb96d";
const CONTAINER_REC_SEC_HEX: &str = "504b4f52010200280000000000001235000000080000000800000001000000000000123500000001f5ea1fea40671c3989304b555c7ab20e71f5e1c491ce6f4b";
const CONTAINER_AAD_SEC_HEX: &str = "504b4f5201000200010000000500030000000000010000000802007fb1b99f07263baedd09ebab7029e5bf000200060000000000001235";

const RESIDENT_MANIFEST_HEX: &str = "504b4f430120000000020001000000070000000200000001000724000000012c000100000000000100000020000000000000d3070000002002000001000000000000000000020000000000010000002a000000000000d4070000002a020000010000000000000000000300000000000100000024000000000000d5070000002402000002000600000000000000040000000000010000004d000000000000d6070000004d020000010000000000000000000500000000000100000031000000000000db0700000031020000010002000000000000000600000000000100000021000000000000e00700000021020000020006000000000000000700000000000100000006000000000000e20700000006020000010002000000000000d0ccc4c69cde2dd5d6928b41936811b4";
const RESIDENT_REC_CF07_HEX: &str = "504b463101070000";
const RESIDENT_REC_D107_HEX: &str = "504b4f430120000000020001000000070000000200000001000724000000012c000100000000000100000020000000000000d3070000002002000001000000000000000000020000000000010000002a000000000000d4070000002a020000010000000000000000000300000000000100000024000000000000d5070000002402000002000600000000000000040000000000010000004d000000000000d6070000004d020000010000000000000000000500000000000100000031000000000000db0700000031020000010002000000000000000600000000000100000021000000000000e00700000021020000020006000000000000000700000000000100000006000000000000e20700000006020000010002000000000000d0ccc4c69cde2dd5d6928b41936811b4";
const RESIDENT_REC_D307_HEX: &str = "504b4f5201010028000000000000d307000000200000002000000001000000000000d30700000001a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947be60971d02b50b98bad60702eec52591";
const RESIDENT_REC_D407_HEX: &str = "504b4f5201010028000000000000d4070000002a0000002a00000001000000000000d407000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a77afcd9204157fa8ffeaa48b4fedfbdf";
const RESIDENT_REC_D507_HEX: &str = "504b4f5201020028000000000000d507000000240000002400000001000000000000d507000000013223ccbda0ddd8c1fafcb8f6b14570e02e3c97751ae660368be6d959df89d857d2a7b4b586afc034bf139bb70d96b970856fe39d";
const RESIDENT_REC_D607_HEX: &str = "504b4f5201010028000000000000d6070000004d0000004d00000001000000000000d60700000001a501020326200121582001010101010101010101010101010101010101010101010101010101010101012258200202020202020202020202020202020202020202020202020202020202020202e1ccb28d51f1f802052e7a425b805045";
const RESIDENT_REC_DB07_HEX: &str = "504b4f5201010028000000000000db07000000310000003100000001000000000000db0700000001a2016b6578616d706c652e636f6d025820aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaefb56fa68abec5a24be2c93345b9cf8b";
const RESIDENT_REC_E007_HEX: &str = "504b4f5201020028000000000000e007000000210000002100000001000000000000e007000000013870930b8e0826dabf127ffdd5c457a3039e269d0f2397bf87f35bdef13e7364f11994d878033011f44d2646ba007cc4ed";
const RESIDENT_REC_E207_HEX: &str = "504b4f5201010028000000000000e207000000060000000600000001000000000000e207000000010000000000008866c7e6ba822e9ab0c312b527806996";
const RESIDENT_PLAIN_0001_HEX: &str =
    "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947";
const RESIDENT_PLAIN_0002_HEX: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a";
const RESIDENT_PLAIN_0003_HEX: &str =
    "f1d00225202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const RESIDENT_PLAIN_0004_HEX: &str = "a501020326200121582001010101010101010101010101010101010101010101010101010101010101012258200202020202020202020202020202020202020202020202020202020202020202";
const RESIDENT_PLAIN_0005_HEX: &str = "a2016b6578616d706c652e636f6d025820aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RESIDENT_PLAIN_0006_HEX: &str =
    "001111111111111111111111111111111111111111111111111111111111111111";
const RESIDENT_PLAIN_0007_HEX: &str = "000000000000";

const OATH_MARKER_HEX: &str = "504b4f3101030000";
const OATH_MANIFEST_HEX: &str = "504b4f430120000000030002000000030000000500000004000224000000007800010000000000010000004e000000000000b4030000004e020100020016000000000001000200000000000100000017000000000000b50300000017020100010012000000000001c536b004b3dfd27d41e5dbbd3bd9565a";
const OATH_META_REC_HEX: &str = "504b4f5201010028000000000000b503000000170000001700000001000000000000b503000000017111616c696365406578616d706c652e636f6d730201025d5fd320aac1d4d73ac340a8c5c39e6b";
const OATH_CRED_REC_HEX: &str = "504b4f5201020028000000000000b4030000004e0000004e00000001000000000000b40300000001a9f41c7c617cea85e9fa703479b69f378a18289fbeca523ba2e6ecd052a93598be8637b18b6eca06f99266dedb9742cebb7b7612a4545fe491571a56815b44a7d3d946ad49f45272eb1a95844b41b049866e6ac7316982e2168a4d238c7c";
const OATH_LEGACY_CRED_HEX: &str = "71126c6567616379406578616d706c652e636f6d73161106a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b37801017a08000000000000002a";

const TEST_ROOT: [u8; 32] = [0xA1; 32];
const TEST_ROOT2: [u8; 32] = [0xB2; 32];
const RESIDENT_ROOT_M: [u8; 32] = [0x33; 32];
const RESIDENT_ROOT_S: [u8; 32] = [0x44; 32];

// ---------------------------------------------------------------------------
// PKOC / PKOR 容器（fixture 来自 container_kit.py）
// ---------------------------------------------------------------------------

#[test]
fn container_manifest_and_record_match_python_reference() {
    let manifest_raw = hex(CONTAINER_MANIFEST_HEX);
    let manifest = container::parse_manifest(&manifest_raw, Some(&TEST_ROOT), true).unwrap();
    assert_eq!(&manifest_raw[0..4], b"PKOC");
    assert_eq!(manifest_raw[4], FILE_OBJECT_MANIFEST_FORMAT_VERSION);
    assert_eq!(manifest_raw[5] as usize, FILE_OBJECT_MANIFEST_HEADER_SIZE);
    assert_eq!(manifest_raw[26] as usize, FILE_OBJECT_DESCRIPTOR_SIZE);
    assert_eq!(manifest.namespace_id, credential::FIDO_OBJECT_NAMESPACE);
    assert_eq!(
        manifest.container_kind,
        credential::FIDO_RESIDENT_CONTAINER_KIND
    );
    assert_eq!(manifest.container_id, 5);
    assert_eq!(manifest.generation, 3);
    assert_eq!(manifest.previous_generation, 2);
    assert_eq!(manifest.object_count, 2);
    assert_eq!(manifest.extension_offset as usize, 32 + 2 * 36);
    assert_eq!(manifest.extension_size, 0);
    assert_eq!(manifest.total_size as usize, manifest_raw.len());
    assert_eq!(MANIFEST_LABEL, b"PKOC/manifest/v1");

    let pub_desc = manifest.find(1, 0).unwrap().clone();
    assert_eq!(pub_desc.record_id, 0x1234);
    assert_eq!(pub_desc.generation, 1);
    assert_eq!(pub_desc.logical_size, 5);
    assert_eq!(pub_desc.stored_size, 5);
    assert_eq!(pub_desc.policy_id, credential::FIDO_RESIDENT_POLICY_ID);
    assert_eq!(
        pub_desc.protection,
        FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
    );
    let sec_desc = manifest.find(3, 0).unwrap().clone();
    assert_eq!(sec_desc.record_id, 0x1235);
    assert_eq!(sec_desc.logical_size, 8);
    assert_eq!(sec_desc.protection, FILE_OBJECT_PROTECTION_AEAD_SECRET);
    assert_eq!(sec_desc.flags, 6);

    // 55 字节 AAD 与 Python 参考逐字节一致（固定向量）。
    let policy = credential::resident_policy_hash();
    let aad = container::build_record_aad(&manifest, &sec_desc, &policy);
    assert_eq!(aad.len(), FILE_OBJECT_RECORD_AAD_SIZE);
    assert_eq!(&aad[..], &hex(CONTAINER_AAD_SEC_HEX)[..]);
    // 偏移语义（与 test_containers.py 的断言一致）。
    assert_eq!(&aad[0..4], b"PKOR");
    assert_eq!(aad[4], FILE_OBJECT_RECORD_FORMAT_VERSION);
    assert_eq!(u16::from_be_bytes([aad[5], aad[6]]), 2);
    assert_eq!(u16::from_be_bytes([aad[7], aad[8]]), 1);
    assert_eq!(u32::from_be_bytes([aad[9], aad[10], aad[11], aad[12]]), 5);
    assert_eq!(u16::from_be_bytes([aad[13], aad[14]]), 3);
    assert_eq!(u32::from_be_bytes([aad[17], aad[18], aad[19], aad[20]]), 1);
    assert_eq!(u32::from_be_bytes([aad[21], aad[22], aad[23], aad[24]]), 8);
    assert_eq!(u16::from_be_bytes([aad[25], aad[26]]), 0x0200);
    assert_eq!(&aad[27..43], &policy);
    assert_eq!(aad[43], 0);
    assert_eq!(aad[44], 2);
    assert_eq!(u16::from_be_bytes([aad[45], aad[46]]), 6);
    assert_eq!(u64::from_be_bytes(aad[47..55].try_into().unwrap()), 0x1235);

    // record header 绑定与解封
    let rec_pub = hex(CONTAINER_REC_PUB_HEX);
    let hdr = container::parse_record(&rec_pub, &pub_desc).unwrap();
    assert_eq!(hdr.record_id, 0x1234);
    assert_eq!(hdr.stored_size, 5);
    assert_eq!(hdr.logical_size, 5);
    assert_eq!(hdr.generation, 1);
    assert_eq!(hdr.protection, 1);
    assert_eq!(hdr.payload_offset, FILE_OBJECT_RECORD_HEADER_SIZE);
    assert_eq!(hdr.tag_offset, 45);
    assert_eq!(hdr.nonce.len(), FILE_OBJECT_RECORD_NONCE_SIZE);
    assert_eq!(hdr.nonce, [0, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 0, 1]);
    let tag_off = rec_pub.len() - FILE_OBJECT_AUTH_TAG_SIZE;
    assert_eq!(hdr.tag_offset, tag_off);

    let plain =
        container::unseal_record(&rec_pub, &TEST_ROOT, &manifest, &pub_desc, &policy).unwrap();
    assert_eq!(&*plain, b"hello");
    let rec_sec = hex(CONTAINER_REC_SEC_HEX);
    let plain =
        container::unseal_record(&rec_sec, &TEST_ROOT2, &manifest, &sec_desc, &policy).unwrap();
    assert_eq!(&*plain, b"secret!!");
}

#[test]
fn container_rejects_wrong_root_tampered_and_malformed() {
    let manifest_raw = hex(CONTAINER_MANIFEST_HEX);
    let manifest = container::parse_manifest(&manifest_raw, Some(&TEST_ROOT), true).unwrap();
    let pub_desc = manifest.find(1, 0).unwrap().clone();
    let policy = credential::resident_policy_hash();
    let rec_pub = hex(CONTAINER_REC_PUB_HEX);

    // manifest HMAC 使用错误根
    let err = container::parse_manifest(&manifest_raw, Some(&TEST_ROOT2), true).unwrap_err();
    assert!(err.is_integrity());
    // 不验签时可用
    assert!(container::parse_manifest(&manifest_raw, None, false).is_ok());

    // record 用错误根 / 被篡改 / descriptor 字段变化
    let err =
        container::unseal_record(&rec_pub, &TEST_ROOT2, &manifest, &pub_desc, &policy).unwrap_err();
    assert!(err.is_integrity());
    let mut tampered = rec_pub.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let err =
        container::unseal_record(&tampered, &TEST_ROOT, &manifest, &pub_desc, &policy).unwrap_err();
    assert!(err.is_integrity());
    let mut modified = pub_desc.clone();
    modified.object_type = 2;
    let err =
        container::unseal_record(&rec_pub, &TEST_ROOT, &manifest, &modified, &policy).unwrap_err();
    assert!(err.is_integrity());
    let mut modified_manifest = manifest.clone();
    modified_manifest.container_id = 6;
    let err =
        container::unseal_record(&rec_pub, &TEST_ROOT, &modified_manifest, &pub_desc, &policy)
            .unwrap_err();
    assert!(err.is_integrity());

    // 错误不包含明文/密文
    let err =
        container::unseal_record(&rec_pub, &TEST_ROOT2, &manifest, &pub_desc, &policy).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("hello"));
    assert!(!msg.contains(
        &hex(CONTAINER_REC_PUB_HEX)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));

    // manifest 结构错误
    assert!(container::parse_manifest(&manifest_raw[..40], None, false).is_err());
    let mut bad_magic = manifest_raw.clone();
    bad_magic[0] ^= 0xFF;
    assert!(container::parse_manifest(&bad_magic, None, false).is_err());
    let mut bad_total = manifest_raw.clone();
    bad_total[31] ^= 0x01;
    assert!(container::parse_manifest(&bad_total, None, false).is_err());
    // descriptor 顺序错误：交换两个 36 字节 descriptor
    let mut swapped = manifest_raw.clone();
    let d0 = 32..32 + 36;
    let d1 = 32 + 36..32 + 72;
    let first: Vec<u8> = swapped[d0.clone()].to_vec();
    let second: Vec<u8> = swapped[d1.clone()].to_vec();
    swapped[d0].copy_from_slice(&second);
    swapped[d1].copy_from_slice(&first);
    assert!(container::parse_manifest(&swapped, None, false).is_err());
    // record 长度不匹配
    assert!(container::parse_record(&rec_pub[..rec_pub.len() - 1], &pub_desc).is_err());
}

// ---------------------------------------------------------------------------
// Resident 容器（fixture 来自 build_resident_container）
// ---------------------------------------------------------------------------

fn resident_roots() -> FidoRoots {
    FidoRoots {
        manifest_root: Zeroizing::new(RESIDENT_ROOT_M),
        public_root: Zeroizing::new(RESIDENT_ROOT_M),
        secret_root: Zeroizing::new(RESIDENT_ROOT_S),
    }
}

#[test]
fn resident_slot_decrypts_python_fixture() {
    let records = vec![
        FlashRecord::new(0xCF07, hex(RESIDENT_REC_CF07_HEX)),
        FlashRecord::new(0xD107, hex(RESIDENT_REC_D107_HEX)),
        FlashRecord::new(0xD307, hex(RESIDENT_REC_D307_HEX)),
        FlashRecord::new(0xD407, hex(RESIDENT_REC_D407_HEX)),
        FlashRecord::new(0xD507, hex(RESIDENT_REC_D507_HEX)),
        FlashRecord::new(0xD607, hex(RESIDENT_REC_D607_HEX)),
        FlashRecord::new(0xDB07, hex(RESIDENT_REC_DB07_HEX)),
        FlashRecord::new(0xE007, hex(RESIDENT_REC_E007_HEX)),
        FlashRecord::new(0xE207, hex(RESIDENT_REC_E207_HEX)),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();
    let markers = credential::scan_markers(&image);
    assert_eq!(markers.len(), 1);
    assert_eq!(markers[0].slot, 7);
    assert_eq!(markers[0].fid, 0xCF07);

    let slot = credential::read_slot(&image, 7, &resident_roots()).unwrap();
    assert_eq!(slot.slot, 7);
    assert_eq!(slot.marker_fid, 0xCF07);
    assert_eq!(
        slot.manifest.namespace_id,
        credential::FIDO_OBJECT_NAMESPACE
    );
    assert_eq!(
        slot.manifest.container_kind,
        credential::FIDO_RESIDENT_CONTAINER_KIND
    );
    assert_eq!(slot.manifest.container_id, 7);
    assert_eq!(slot.manifest.generation, 2);
    assert_eq!(slot.manifest.object_count, 7);
    assert_eq!(slot.objects.len(), 7);

    let expected: [(u16, &str); 7] = [
        (credential::OBJ_RP_ID_HASH, RESIDENT_PLAIN_0001_HEX),
        (credential::OBJ_CLIENT_ID, RESIDENT_PLAIN_0002_HEX),
        (credential::OBJ_CREDENTIAL, RESIDENT_PLAIN_0003_HEX),
        (credential::OBJ_PUBLIC_KEY, RESIDENT_PLAIN_0004_HEX),
        (credential::OBJ_METADATA, RESIDENT_PLAIN_0005_HEX),
        (credential::OBJ_PRIVATE_KEY, RESIDENT_PLAIN_0006_HEX),
        (credential::OBJ_STATE, RESIDENT_PLAIN_0007_HEX),
    ];
    for (object_type, plain_hex) in expected {
        let obj = slot
            .objects
            .iter()
            .find(|o| o.object_type == object_type)
            .unwrap();
        assert_eq!(obj.plaintext, hex(plain_hex), "object_type={object_type}");
        assert_eq!(obj.logical_size as usize, obj.plaintext.len());
    }

    // manifest 序列化常量与 Python 参考一致（header 32 + 7*36 + tag 16）。
    let manifest_raw = hex(RESIDENT_MANIFEST_HEX);
    assert_eq!(manifest_raw.len(), 32 + 7 * 36 + 16);

    // 错误 secret root 无法解出 secret 对象
    let bad = FidoRoots {
        manifest_root: Zeroizing::new(RESIDENT_ROOT_M),
        public_root: Zeroizing::new(RESIDENT_ROOT_M),
        secret_root: Zeroizing::new([0x55; 32]),
    };
    assert!(credential::read_slot(&image, 7, &bad).is_err());

    // marker 无效
    let mut wrong = records.clone();
    wrong[0] = FlashRecord::new(0xCF07, vec![0u8; 8]);
    let image2 = FlashImage::parse(&make_flash_image(&wrong, &TEST_UID)).unwrap();
    assert!(credential::read_slot(&image2, 7, &resident_roots()).is_err());
}

// ---------------------------------------------------------------------------
// OATH（fixture 来自 oath_extract.py + container_kit.py）
// ---------------------------------------------------------------------------

#[test]
fn oath_mixed_legacy_and_container_python_fixture() {
    let records = vec![
        FlashRecord::new(0xBA00, hex(OATH_LEGACY_CRED_HEX)),
        FlashRecord::new(0xBA03, hex(OATH_MARKER_HEX)),
        FlashRecord::new(0xB103, hex(OATH_MANIFEST_HEX)),
        FlashRecord::new(0xB503, hex(OATH_META_REC_HEX)),
        FlashRecord::new(0xB403, hex(OATH_CRED_REC_HEX)),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();
    let accounts = oath::extract_accounts(&image, &serial_hash()).unwrap();
    assert_eq!(accounts.len(), 2);

    // slot 0：legacy TLV（明文 key）。
    let legacy = &accounts[0];
    assert_eq!(legacy.name, "legacy@example.com");
    assert_eq!(legacy.kind, "HOTP");
    assert_eq!(legacy.algorithm, "SHA1");
    assert_eq!(legacy.digits, 6);
    assert_eq!(
        legacy.secret,
        hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3")
    );
    assert_eq!(legacy.period, None);
    assert_eq!(legacy.counter, Some(42));
    assert!(!legacy.touch_required);

    // slot 3：PKO1 容器 + secure key（kbase 包装）。
    let secure = &accounts[1];
    assert_eq!(secure.name, "alice@example.com");
    assert_eq!(secure.kind, "TOTP");
    assert_eq!(secure.algorithm, "SHA256");
    assert_eq!(secure.digits, 8);
    assert_eq!(secure.secret, hex("0102030405060708090a0b0c0d0e0f10111213"));
    assert_eq!(secure.period, Some(30));
    assert_eq!(secure.counter, None);
    assert!(secure.touch_required);

    // marker 本身不应被当作 legacy 账户解析。
    assert!(oath::is_oath_marker(&hex(OATH_MARKER_HEX), 0xBA03));
    assert!(!oath::is_oath_marker(&hex(OATH_MARKER_HEX), 0xBA04));
}

#[test]
fn oath_wrong_serial_and_corrupt_record_rejected() {
    let records = vec![
        FlashRecord::new(0xBA03, hex(OATH_MARKER_HEX)),
        FlashRecord::new(0xB103, hex(OATH_MANIFEST_HEX)),
        FlashRecord::new(0xB503, hex(OATH_META_REC_HEX)),
        FlashRecord::new(0xB403, hex(OATH_CRED_REC_HEX)),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();

    let err = oath::extract_accounts(&image, &[0u8; 32]).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("0102030405060708090a0b0c0d0e0f10111213"));
    assert!(!msg.contains("alice"));

    let mut corrupt = records.clone();
    let last = corrupt[3].payload.len() - 1;
    corrupt[3].payload[last] ^= 0x01;
    let image2 = FlashImage::parse(&make_flash_image(&corrupt, &TEST_UID)).unwrap();
    assert!(oath::extract_accounts(&image2, &serial_hash()).is_err());

    // 无效 PKO1 marker（magic 正确但 slot 不匹配）应报错而不是当 legacy 解析。
    let mut invalid_marker = records.clone();
    invalid_marker[0] = FlashRecord::new(0xBA03, b"PKO1\x01\x04\x00\x00".to_vec());
    let image3 = FlashImage::parse(&make_flash_image(&invalid_marker, &TEST_UID)).unwrap();
    assert!(oath::extract_accounts(&image3, &serial_hash()).is_err());
}

// ---------------------------------------------------------------------------
// Flash FS（期望值来自 test_flashfs.py）
// ---------------------------------------------------------------------------

fn inject_rom_record(image: &mut [u8], fid: u32, payload: &[u8]) {
    let end_rom_pool = 0x101F_FFF4u32;
    let addr = end_rom_pool - (FID_RECORD_HEADER_SIZE + payload.len()) as u32;
    let off = (addr - FLASH_BASE) as usize;
    image[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
    image[off + 4..off + 8].copy_from_slice(&end_rom_pool.to_le_bytes());
    image[off + 8..off + 10].copy_from_slice(&(fid as u16).to_le_bytes());
    image[off + 10..off + 12].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    image[off + 12..off + 12 + payload.len()].copy_from_slice(payload);
    let sentinel_off = (end_rom_pool - FLASH_BASE) as usize;
    image[sentinel_off..sentinel_off + 4].copy_from_slice(&addr.to_le_bytes());
    image[sentinel_off + 4..sentinel_off + 8].copy_from_slice(&0u32.to_le_bytes());
}

#[test]
fn flashfs_bounds_and_record_links_match_python() {
    let payloads: Vec<(u32, Vec<u8>)> = vec![
        (0x1001, b"alpha".to_vec()),
        (0x1002, b"beta-payload".to_vec()),
        (0x1003, vec![b'x'; 200]),
    ];
    let records: Vec<FlashRecord> = payloads
        .iter()
        .map(|(fid, p)| FlashRecord::new(*fid, p.clone()))
        .collect();
    let mut raw = make_flash_image(&records, &TEST_UID);
    inject_rom_record(&mut raw, 0xE020, &[b'p'; 26]);
    let image = FlashImage::parse(&raw).unwrap();

    assert_eq!(image.end_flash, 0x1020_0000);
    assert_eq!(image.end_rom_pool, 0x101F_FFF4);
    assert_eq!(image.start_rom_pool, 0x101F_BFF4);
    assert_eq!(image.end_data_pool, 0x101F_BFEC);
    assert_eq!(image.start_data_pool, 0x1010_0000);

    for (fid, payload) in &payloads {
        assert_eq!(image.get_file(*fid as u16).unwrap(), payload.as_slice());
    }
    assert_eq!(image.get_file(0xE020).unwrap(), &[b'p'; 26][..]);
    assert!(image.get_file(0x1234).is_none());

    let fids: Vec<u16> = image.all_records().map(|r| r.fid).collect();
    assert_eq!(fids, vec![0xE020, 0x1001, 0x1002, 0x1003]);
    let rom = image.get_record(0xE020).unwrap();
    assert_eq!(rom.region, "rom");
    assert_eq!(rom.prev_ptr, image.end_rom_pool);
    assert_eq!(rom.next_ptr, 0);
    assert!(image.warnings.is_empty());

    let data_recs: Vec<_> = image.all_records().filter(|r| r.region == "data").collect();
    assert_eq!(data_recs[0].prev_ptr, image.end_data_pool);
    assert_eq!(data_recs[0].addr, image.end_data_pool - 12 - 5);
    for (i, rec) in data_recs.iter().enumerate() {
        assert_eq!(rec.fid, payloads[i].0 as u16);
        assert_eq!(
            rec.prev_ptr,
            if i == 0 {
                image.end_data_pool
            } else {
                data_recs[i - 1].addr
            }
        );
        let expected_next = if i + 1 < data_recs.len() {
            data_recs[i + 1].addr
        } else {
            0
        };
        assert_eq!(rec.next_ptr, expected_next);
        assert!(!rec.orphan);
        assert!(!rec.extended);
    }
}

#[test]
fn flashfs_forced_extended_and_duplicate_fid() {
    let big: Vec<u8> = (0..0xFFFF + 123).map(|i| (i & 0xFF) as u8).collect();
    let records = vec![
        FlashRecord::extended(0x2001, b"small-but-extended".to_vec()),
        FlashRecord::new(0x2002, b"legacy-short".to_vec()),
        FlashRecord::new(0x2003, big.clone()),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();
    assert!(image.get_record(0x2001).unwrap().extended);
    assert_eq!(image.get_file(0x2001).unwrap(), b"small-but-extended");
    assert!(!image.get_record(0x2002).unwrap().extended);
    assert!(image.get_record(0x2003).unwrap().extended);
    assert_eq!(image.get_file(0x2003).unwrap(), &big[..]);

    // 刚好低于扩展长度阈值：不扩展。
    let payload = vec![b'z'; 0xFFFE];
    let image = FlashImage::parse(&make_flash_image(
        &[FlashRecord::new(0x2100, payload.clone())],
        &TEST_UID,
    ))
    .unwrap();
    assert!(!image.get_record(0x2100).unwrap().extended);
    assert_eq!(image.get_record(0x2100).unwrap().payload.len(), 0xFFFE);
    assert_eq!(image.get_file(0x2100).unwrap(), &payload[..]);

    // 重复 FID：链表中靠前者优先。
    let records = vec![
        FlashRecord::new(0x3001, b"newest".to_vec()),
        FlashRecord::new(0x3002, b"other".to_vec()),
        FlashRecord::new(0x3001, b"older".to_vec()),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();
    assert_eq!(image.get_file(0x3001).unwrap(), b"newest");
    let same: Vec<&[u8]> = image
        .all_records()
        .filter(|r| r.fid == 0x3001)
        .map(|r| r.payload.as_slice())
        .collect();
    assert_eq!(same, vec![b"newest".as_slice(), b"older".as_slice()]);
}

#[test]
fn flashfs_persistent_region_priority() {
    let mut raw = make_flash_image(&[FlashRecord::new(0x4001, b"dynamic".to_vec())], &TEST_UID);
    inject_rom_record(&mut raw, 0x4001, b"persistent");
    let image = FlashImage::parse(&raw).unwrap();
    assert_eq!(image.get_file(0x4001).unwrap(), b"persistent");
    assert_eq!(image.all_records().count(), 2);
}

#[test]
fn flashfs_recovers_orphans_after_corrupt_sentinel() {
    let mut raw = make_flash_image(
        &[
            FlashRecord::new(0x6001, b"first".to_vec()),
            FlashRecord::new(0x6002, b"second".to_vec()),
        ],
        &TEST_UID,
    );
    let end_data_pool = 0x101F_BFECu32;
    raw[(end_data_pool - FLASH_BASE) as usize..(end_data_pool - FLASH_BASE) as usize + 4]
        .copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let image = FlashImage::parse(&raw).unwrap();
    assert!(image.chain_errors.contains_key("data"));
    assert!(!image.warnings.is_empty());
    assert_eq!(image.orphan_records().len(), 2);
    assert_eq!(image.get_file(0x6001).unwrap(), b"first");
    assert_eq!(image.get_file(0x6002).unwrap(), b"second");
    assert!(image.orphan_records().iter().all(|r| r.orphan));
    assert!(image.records().is_empty());
}

#[test]
fn flashfs_corrupt_chain_reports_warning_without_crash() {
    // 越界长度：记录在池末尾，available 只有 15 字节。
    let mut raw = make_flash_image(&[FlashRecord::new(0x6101, b"abc".to_vec())], &TEST_UID);
    let end_data_pool = 0x101F_BFECu32;
    let head = u32::from_le_bytes(
        raw[(end_data_pool - FLASH_BASE) as usize..(end_data_pool - FLASH_BASE) as usize + 4]
            .try_into()
            .unwrap(),
    );
    let off = (head - FLASH_BASE) as usize;
    raw[off + 10..off + 12].copy_from_slice(&0x00FFu16.to_le_bytes());
    let image = FlashImage::parse(&raw).unwrap();
    assert!(!image.warnings.is_empty());
    assert!(image.get_file(0x6101).is_none());
    assert!(image.orphan_records().is_empty());

    // next 指针自环/未向低地址。
    let mut raw = make_flash_image(&[FlashRecord::new(0x6201, b"abc".to_vec())], &TEST_UID);
    let head = u32::from_le_bytes(
        raw[(end_data_pool - FLASH_BASE) as usize..(end_data_pool - FLASH_BASE) as usize + 4]
            .try_into()
            .unwrap(),
    );
    let off = (head - FLASH_BASE) as usize;
    raw[off..off + 4].copy_from_slice(&head.to_le_bytes());
    let image = FlashImage::parse(&raw).unwrap();
    assert!(image.chain_errors.contains_key("data"));
    assert!(!image.warnings.is_empty());
}

#[test]
fn flashfs_invalid_small_image_rejected() {
    let err = FlashImage::parse(&[0xFFu8; 16]).unwrap_err();
    assert_eq!(err, core_flash::fs::FlashFsError::InvalidBounds(16));
    assert!(FlashImage::parse(&[]).is_err());
}

// ---------------------------------------------------------------------------
// phy marker（期望值来自 test_flashfs.py）
// ---------------------------------------------------------------------------

fn marker_with(uid: &[u8; 8], version: u16, flags: u16) -> [u8; 24] {
    let mut prefix = [0u8; 20];
    prefix[0..8].copy_from_slice(b"SYEKOCIP");
    prefix[8..10].copy_from_slice(&version.to_le_bytes());
    prefix[10..12].copy_from_slice(&flags.to_le_bytes());
    prefix[12..20].copy_from_slice(uid);
    let crc = crc32fast::hash(&prefix);
    let mut out = [0u8; 24];
    out[..20].copy_from_slice(&prefix);
    out[20..].copy_from_slice(&crc.to_le_bytes());
    out
}

#[test]
fn phymarker_fallback_crc_and_errors() {
    let mut img = make_flash_image(&[], &TEST_UID);
    let marker_off = 0x100000;
    img[marker_off..marker_off + 24].fill(0xFF);
    let alt_off = 0x1E0000;
    let alt = marker_with(&TEST_UID, 2, 0x00AA);
    img[alt_off..alt_off + 24].copy_from_slice(&alt);
    let m = phymarker::parse_phymarker(&img, FLASH_BASE).unwrap();
    assert_eq!(m.addr, FLASH_BASE + alt_off as u32);
    assert!(m.crc_ok);
    assert_eq!(m.flags, 0x00AA);
    assert_eq!(m.version, 2);
    assert_eq!(m.uid, TEST_UID);
    assert_eq!(m.serial_hash, serial_hash());

    // 两个有效候选：无法唯一确定。
    let second_off = 0x1E1000;
    img[second_off..second_off + 24].copy_from_slice(&alt);
    let err = phymarker::parse_phymarker(&img, FLASH_BASE).unwrap_err();
    assert_eq!(err, phymarker::PhyMarkerError::AmbiguousValid(2));

    // 默认位置 CRC 损坏：返回 crc_ok=false 的 marker。
    let img = make_flash_image(&[], &TEST_UID);
    let bad = core_flash::testing::build_phymarker(&TEST_UID, true);
    let mut img2 = img.clone();
    img2[marker_off..marker_off + 24].copy_from_slice(&bad);
    let m = phymarker::parse_phymarker(&img2, FLASH_BASE).unwrap();
    assert!(!m.crc_ok);
    assert_eq!(m.addr, FLASH_BASE + marker_off as u32);

    // 完全没有 marker。
    let empty = vec![0xFFu8; 2 * 1024 * 1024];
    let err = phymarker::parse_phymarker(&empty, FLASH_BASE).unwrap_err();
    assert_eq!(err, phymarker::PhyMarkerError::NotFound);

    // base 高于 marker 地址：不 panic（checked_sub）。
    assert!(phymarker::parse_phymarker(&img, FLASH_BASE + 0x200000).is_ok());
    assert!(phymarker::parse_phymarker(&[], FLASH_BASE).is_err());
}

// ---------------------------------------------------------------------------
// Resident id / credential envelope（向量来自 test_flash_crypto.py）
// ---------------------------------------------------------------------------

const RP_HASH_HEX: &str = "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947";
const CBOR_PLAIN_HEX: &str = "a1016b6578616d706c652e636f6d";
const ENV21_HEX: &str =
    "f1d00201c0c1c2c3c4c5c6c7c8c9cacb6c9808696558538a33b1a6c1655afe52c0570bc5af4729fdb6e3892ff729";

#[test]
fn resident_id_and_credential_envelope_vectors() {
    let keydev = hex32(KEYDEV_HEX);
    let rp_hash = hex32(RP_HASH_HEX);
    let env25 = hex(ENV25_HEX);

    // resident id：固定向量 + 结构断言。
    let rid = kdf::derive_resident_id(&env25, &TEST_UID).unwrap();
    assert_eq!(rid.len(), kdf::CRED_RESIDENT_LEN);
    assert_eq!(&rid[..], &hex(RESIDENT_ID_HEX)[..]);
    assert_eq!(&rid[4..8], &kdf::CRED_PROTO_26);
    assert_eq!(&rid[8..10], &[0, 0]);
    // envelope 太短报错。
    assert!(kdf::derive_resident_id(&[0u8; 3], &TEST_UID).is_err());

    // 2.5 envelope：带 silent tag。
    let env = kdf::decrypt_credential_envelope(&env25, &keydev, &rp_hash).unwrap();
    assert_eq!(env.proto_prefix, kdf::CRED_PROTO_25);
    assert_eq!(env.proto_version, 5);
    assert!(env.has_silent_tag);
    let expected_silent: [u8; 16] = env25[env25.len() - 16..].try_into().unwrap();
    assert_eq!(env.silent_tag, Some(expected_silent));
    assert_eq!(env.plaintext, hex(CBOR_PLAIN_HEX));

    // 2.1 envelope：无 silent tag，tag 在末尾。
    let env21 = hex(ENV21_HEX);
    let d21 = kdf::decrypt_credential_envelope(&env21, &keydev, &rp_hash).unwrap();
    assert_eq!(d21.proto_prefix, kdf::CRED_PROTO_21);
    assert_eq!(d21.proto_version, 1);
    assert!(!d21.has_silent_tag);
    assert_eq!(d21.silent_tag, None);
    assert_eq!(d21.plaintext, hex(CBOR_PLAIN_HEX));

    // 错误 AAD / 错误 key / 篡改 tag / 不支持的协议 / 长度不足。
    assert!(
        kdf::decrypt_credential_envelope(&env25, &keydev, &[0u8; 32])
            .unwrap_err()
            .is_integrity()
    );
    let wrong_key = hex32(SESSION_PIN_HEX);
    assert!(
        kdf::decrypt_credential_envelope(&env25, &wrong_key, &rp_hash)
            .unwrap_err()
            .is_integrity()
    );
    let mut tampered = env25.clone();
    // 最后一个 AEAD tag 字节（silent tag 不在 AEAD 保护范围内）。
    let tag_idx = tampered.len() - kdf::CRED_SILENT_TAG_LEN - 1;
    tampered[tag_idx] ^= 0x01;
    assert!(
        kdf::decrypt_credential_envelope(&tampered, &keydev, &rp_hash)
            .unwrap_err()
            .is_integrity()
    );
    let mut bad_proto = env25.clone();
    bad_proto[3] = 0x09;
    assert!(kdf::decrypt_credential_envelope(&bad_proto, &keydev, &rp_hash).is_err());
    assert!(kdf::decrypt_credential_envelope(&env25[..20], &keydev, &rp_hash).is_err());
}

// ---------------------------------------------------------------------------
// EF_PIN / EF_KEY_DEV 从合成镜像读取
// ---------------------------------------------------------------------------

#[test]
fn ef_and_keydev_read_from_synthetic_image() {
    let sh = serial_hash();
    let records = vec![
        FlashRecord::new(EF_PIN_FID as u32, hex(EF_PIN_HEX)),
        FlashRecord::new(EF_KEY_DEV_FID as u32, hex(KEYDEV_F1_HEX)),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();

    let ef_pin = ef::read_ef_pin(&image).unwrap();
    assert_eq!(ef_pin.fid, EF_PIN_FID);
    assert_eq!(ef_pin.info.retries, 8);
    assert_eq!(ef_pin.info.pin_length, 6);
    assert!(!ef_pin.info.legacy);
    assert_eq!(ef_pin.info.format_version, 1);

    let ef_kd = ef::read_ef_key_dev(&image).unwrap();
    assert_eq!(ef_kd.fid, EF_KEY_DEV_FID);
    assert_eq!(ef_kd.format, ef::EfKeyDevFormat::CbcV1);

    let kd = kdev::derive_keydev_from_image(&image, None, &sh).unwrap();
    assert_eq!(&*kd, &hex32(KEYDEV_HEX));
    let (kd2, info) = kdev::unlock_keydev_with_pin(&image, PIN.as_bytes(), &sh, None).unwrap();
    assert_eq!(&*kd2, &hex32(KEYDEV_HEX));
    assert_eq!(info.retries, 8);

    // GCM V2 需要 session pin。
    let records_v2 = vec![FlashRecord::new(EF_KEY_DEV_FID as u32, hex(KEYDEV_V2_HEX))];
    let image_v2 = FlashImage::parse(&make_flash_image(&records_v2, &TEST_UID)).unwrap();
    let session = hex32(SESSION_PIN_HEX);
    assert!(kdev::derive_keydev_from_image(&image_v2, None, &sh).is_err());
    let kd = kdev::derive_keydev_from_image(&image_v2, Some(&session), &sh).unwrap();
    assert_eq!(&*kd, &hex32(KEYDEV_HEX));

    // 缺失 EF 报错，而不是 panic。
    let empty = FlashImage::parse(&make_flash_image(&[], &TEST_UID)).unwrap();
    assert!(ef::read_ef_pin(&empty).is_err());
    assert!(ef::read_ef_key_dev(&empty).is_err());
}

// ---------------------------------------------------------------------------
// 双 manifest generation 回退（fixture 由 build_resident_container 生成）
// ---------------------------------------------------------------------------

const FALLBACK_REC_CF00_HEX: &str = "504b463101000000";
const FALLBACK_REC_D100_HEX: &str = "504b4f43012000000002000100000000000000010000000000052400000000e4000100000000000100000020000000000000d3000000002002000001000000000000000000020000000000010000002a000000000000d4000000002a02000001000000000000000000030000000000010000000e000000000000d5000000000e02000002000600000000000000040000000000010000000e000000000000d6000000000e020000010000000000000000000700000000000100000006000000000000e20000000006020000010002000000000000ecd4b57aa2be541db2ece4147fab924d";
const FALLBACK_REC_D200_HEX: &str = "504b4f43012000000002000100000000000000020000000100052400000000e4000100000000000100000020000000000000d7000000002002000001000000000000000000020000000000010000002a000000000000d8000000002a02000001000000000000000000030000000000010000000e000000000000d9000000000e02000002000600000000000000040000000000010000000e000000000000da000000000e020000010000000000000000000700000000000100000006000000000000e300000000060200000100020000000000000427bf267bec6e1bfdf856cd40b5291c";
const FALLBACK_REC_D300_HEX: &str = "504b4f5201010028000000000000d300000000200000002000000001000000000000d300000000013edf386ec6fb7b237c3a03793ca771edff1e852cd264051901b55d6dc19fffc3b97743e853182c41f60a69d13b1a7417";
const FALLBACK_REC_D400_HEX: &str = "504b4f5201010028000000000000d4000000002a0000002a00000001000000000000d4000000000101010101010101010101010101010101010101010101010101010101010101010101010101010101010172726eb54a602507c42979bc719468fa";
const FALLBACK_REC_D500_HEX: &str = "504b4f5201020028000000000000d5000000000e0000000e00000001000000000000d50000000001484ebde75fa8e03e432d927768a4e69f82927c1266654b090acf349ac483";
const FALLBACK_REC_D600_HEX: &str = "504b4f5201010028000000000000d6000000000e0000000e00000001000000000000d600000000016f6c642d7075626c69632d6b6579a24b823d918ebfdccd4937da8afcc36f";
const FALLBACK_REC_E200_HEX: &str = "504b4f5201010028000000000000e200000000060000000600000001000000000000e2000000000100000000000013d5f541644c988e72c7e935d803f8f0";
const FALLBACK_REC_D700_HEX: &str = "504b4f5201010028000000000000d700000000200000002000000001000000000000d70000000001ec63f6d534dea83c8c1beba257a98ac2420005f09c81c480fd311ec27b994dcec1be9ace8470a0be44e0aa15fc96fe5a";
const FALLBACK_REC_D800_HEX: &str = "504b4f5201010028000000000000d8000000002a0000002a00000001000000000000d800000000010202020202020202020202020202020202020202020202020202020202020202020202020202020202029b881d094a840084259d41f4ebe06e1c";
const FALLBACK_REC_D900_HEX: &str = "504b4f5201020028000000000000d9000000000e0000000e00000001000000000000d90000000001429ecec1a6abc9272f6e4a3eaa0a42ed4ba374abf971a6cba24d7bce4e79";
const FALLBACK_REC_DA00_HEX: &str = "504b4f5201010028000000000000da000000000e0000000e00000001000000000000da00000000016e65772d7075626c69632d6b65799f878b11482da16014b28dd0253855d5";
const FALLBACK_REC_E300_HEX: &str = "504b4f5201010028000000000000e300000000060000000600000001000000000000e300000000010000000000009de05ad15005fe543f36a8537ba1bd2b";
const FALLBACK_OLD_RP_HASH_HEX: &str =
    "3edf386ec6fb7b237c3a03793ca771edff1e852cd264051901b55d6dc19fffc3";
const FALLBACK_NEW_RP_HASH_HEX: &str =
    "ec63f6d534dea83c8c1beba257a98ac2420005f09c81c480fd311ec27b994dce";

#[test]
fn resident_newer_manifest_unseal_failure_falls_back_to_older() {
    let records = vec![
        FlashRecord::new(0xCF00, hex(FALLBACK_REC_CF00_HEX)),
        FlashRecord::new(0xD100, hex(FALLBACK_REC_D100_HEX)),
        FlashRecord::new(0xD200, hex(FALLBACK_REC_D200_HEX)),
        FlashRecord::new(0xD300, hex(FALLBACK_REC_D300_HEX)),
        FlashRecord::new(0xD400, hex(FALLBACK_REC_D400_HEX)),
        FlashRecord::new(0xD500, hex(FALLBACK_REC_D500_HEX)),
        FlashRecord::new(0xD600, hex(FALLBACK_REC_D600_HEX)),
        FlashRecord::new(0xE200, hex(FALLBACK_REC_E200_HEX)),
        FlashRecord::new(0xD700, hex(FALLBACK_REC_D700_HEX)),
        FlashRecord::new(0xD800, hex(FALLBACK_REC_D800_HEX)),
        FlashRecord::new(0xD900, hex(FALLBACK_REC_D900_HEX)),
        FlashRecord::new(0xDA00, hex(FALLBACK_REC_DA00_HEX)),
        FlashRecord::new(0xE300, hex(FALLBACK_REC_E300_HEX)),
    ];
    let image = FlashImage::parse(&make_flash_image(&records, &TEST_UID)).unwrap();
    let slot = credential::read_slot(&image, 0, &resident_roots()).unwrap();
    // 两代 manifest 都通过结构/验签，选中 generation 更高的 2。
    assert_eq!(slot.manifest.generation, 2);

    // generation 2 的 record tag 被篡改：解封失败后回退 generation 1 的旧值。
    let rp = slot
        .objects
        .iter()
        .find(|o| o.object_type == credential::OBJ_RP_ID_HASH)
        .unwrap();
    assert_eq!(rp.plaintext, hex(FALLBACK_OLD_RP_HASH_HEX));
    assert_ne!(rp.plaintext, hex(FALLBACK_NEW_RP_HASH_HEX));
    let client = slot
        .objects
        .iter()
        .find(|o| o.object_type == credential::OBJ_CLIENT_ID)
        .unwrap();
    assert_eq!(client.plaintext, vec![0x01u8; 42]);
}
