"""T2: 密码学原语（PIN/keydev、KDF、OATH 解密、凭据派生）测试。

所有 fixture 均为合成固定向量，不依赖真实备份、真实 PIN 或设备。
"""
from __future__ import annotations

import hashlib
import hmac
import unittest

try:  # unittest discover -s tests
    from synth import TEST_SERIAL_HASH, TEST_UID
except ImportError:  # pragma: no cover
    from tests.synth import TEST_SERIAL_HASH, TEST_UID

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from picokey_tools import flash_crypto as fc

# ---- 合成固定常量（全部为非真实的测试值） ----
PIN = "123456"
WRONG_PIN = "738159"
PIN16_HEX = "8d969eef6ecad3c29a3a629280e686cf"
# 固件 mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...) 的长度包含字面量结尾 NUL。
DEVICE_ROOT_INFO = b"DEVICE/ROOT\x00"
KBASE_HEX = "cfd347679035b76fd7e60a03f425ffdf96f35f24eeebffa74bcad7cbfba0ab8f"
VERIFIER_HEX = "29bbe2d6ecda8895492bfd4e822fd64269eb4db5ca0f1eec97875c22ba76943f"
SESSION_PIN_HEX = "1ccf489b25fd197e41ee820bbd204614f45d740bb6da5d5ada9104ec226ed6a6"
OATH_KEY_HEX = "a81590a9f6cfbb1740329030e642f5f7bba3a2b05f5b87dd4ff159d81bb6e22b"
EF_PIN_HEX = "08060129bbe2d6ecda8895492bfd4e822fd64269eb4db5ca0f1eec97875c22ba76943f"
DOUBLE_HASH_PIN_HEX = "9c32dbc7869db717509afa83fe44e83f1306b8438b991581d96cc84d9f63b9ae"
EF_PIN_LEGACY_HEX = "0806" + DOUBLE_HASH_PIN_HEX

KEYDEV_HEX = "00112233445566778899aabbccddeeff0f1e2d3c4b5a69788796a5b4c3d2e1f0"
CBC_CT_HEX = "7c4a0ce8876583f81c1f594bdc607fff1364df71878e85209112daaf8e061ba1"
KEYDEV_V2_HEX = (
    "03a0a1a2a3a4a5a6a7a8a9aaab"
    "303a5020ee5e70094d555248c39dfeb1a3b3d5b17c608d93c3c22adaa182c1a4"
    "4b4d1af86f46ec32b7cc48bdeb3e947c"
)
KEYDEV_V1_HEX = (
    "02b0b1b2b3b4b5b6b7b8b9babb"
    "88167d2e57765b8d529c5eb7b46260afa76a7a0c894358294503c1a9bda34215"
    "c25e145d7b3ac2ad3395f0b04f049530"
)
KEYDEV_F1_HEX = "01" + CBC_CT_HEX

OATH_PLAIN_HEX = "20060102030405060708090a0b0c0d0e0f10111213"
OATH_SECURE_HEX = (
    "4f415448010102030405060708090a0b0c"
    "1bc2881a36338e75aa419fb90db4250634b3f821cb72044e7e70dd0cf09d0cdd39b18ed0c2"
)

RP_HASH_HEX = "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947"
CBOR_PLAIN_HEX = "a1016b6578616d706c652e636f6d"
CHACHA_KEY25_HEX = "d3a71a08959514b91c59e453a60829f70c1749e3e5cd8020f637776c289f3caf"
CHACHA_KEY21_HEX = "37ac91fef5645a1c0d1b7e18d3a663e400171788bce332fe18412151d5f4c498"
ENV25_HEX = (
    "f1d00205c0c1c2c3c4c5c6c7c8c9cacb"
    "a46ad803f8c33721e3d888614dc043bf474068d66dfde8ec0b2f2ddf0907"
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
)
ENV21_HEX = (
    "f1d00201c0c1c2c3c4c5c6c7c8c9cacb"
    "6c9808696558538a33b1a6c1655afe52c0570bc5af4729fdb6e3892ff729"
)
RESIDENT_ID_HEX = (
    "c59a063cf1d002060000255fcef66ec3dc9c7cbc4bc778f27a0ba5c868354f334d"
    "fd843edbd585fc83d0"
)
LBK_ENV25_HEX = "e0ed0d925bd59c8bd6951447cf228a3b350f23a8f2ec9fefcf01f806227fea62"
HMAC_ENV25_HEX = (
    "e483914e04e8d76279de42ef0e00461a562a545f9b4978954858ccf05c3f674f"
    "f2226df2fc7566ad239ef09cd1552cd0176a5f4be2c4ff58d5e5be2883effcce"
)
LBK_RESIDENT_HEX = "4f9f2aed89b5229d319c3399797bf212ff7059cbc0cc70870242974cc544bd28"
HMAC_RESIDENT_HEX = (
    "98a1e00ec2edbfbaea56ab23d8c965ba2d3514f2a617c33bd66d16bdb8ffd294"
    "38db512fb6eb11bb4dc30ebcee5cf072de2d6cf1c15561d92f040f40fc340333"
)

PRIV_VECTORS = {
    fc.FIDO2_CURVE_P256: (
        "b7834fa61928c0d799ec0c29853d738cc1dee98d818f3585b0862c8bebb3ad34",
        "040c8217565c3612c2b677d0666baee3791519fa78806f4faa1a5530fec843a90d"
        "2362cefdc0f7825d10b787ecaa92f6d9424b3093180eee30a0c5ee08b90d6651",
    ),
    fc.FIDO2_CURVE_P384: (
        "b7834fa61928c0d799ec0c29853d738cc1dee98d818f3585b0862c8bebb3ad34"
        "bd0bb21eac6dc6475b7b5cfbe6dc1494",
        "0413be06b173f4c9775aa10e4a46a03a0a291e6e340c64ce00f31fef16eeee44448"
        "ffe663428e2028a0658a70525e8deeaca0204899bf27d864237020de6c72ef1fc8"
        "610af7e0ebfcd4d11a318410dab3e5700b5bc31fd8d12189cbe6aa64e430b",
    ),
    fc.FIDO2_CURVE_P521: (
        "01834fa61928c0d799ec0c29853d738cc1dee98d818f3585b0862c8bebb3ad34"
        "bd0bb21eac6dc6475b7b5cfbe6dc14949a6cf45286770b52855b0c1481ce47dd8c88",
        "040158c8ae0c28a4f8721b327283c189384eb034e79f3148321ea4287f3904df828"
        "24ae05e221d981e30198193d0991cb83ff93aa28b9a6abdc1fc7c085df80b2f2ad"
        "c005968f5656e06f9f7c886d616bf73c9c2225cbde12cb3488c1c3ab5f60a00f86"
        "47d6b6be779f1ee03703f673a23d035f9f999860a53df8e315285be0e63fb982fc5",
    ),
    fc.FIDO2_CURVE_P256K1: (
        "b7834fa61928c0d799ec0c29853d738cc1dee98d818f3585b0862c8bebb3ad34",
        "04c0b9b36a1d61fd401133b1d894a0e18d990eb8adc6fd5ed64fc22f0f4b94e6"
        "f3c41ab4906067e82e76abd4690cca62a4364f376e017c31130ff62328997c09e6",
    ),
}
# 若使用普通无内存重叠的 HKDF-SHA512（未复现上游 aliasing），P-521 标量尾字节不同。
P521_CLEAN_SCALAR_HEX = (
    "01834fa61928c0d799ec0c29853d738cc1dee98d818f3585b0862c8bebb3ad34"
    "bd0bb21eac6dc6475b7b5cfbe6dc14949a6cf45286770b52855b0c1481ce47dd9a27"
)

UID = TEST_UID
SERIAL_HASH = TEST_SERIAL_HASH
KEYDEV = bytes.fromhex(KEYDEV_HEX)
ENV25 = bytes.fromhex(ENV25_HEX)
RP_HASH = bytes.fromhex(RP_HASH_HEX)


def _ref_hkdf(ikm: bytes, salt: bytes | None, info: bytes, length: int, hashmod) -> bytes:
    """独立 RFC 5869 HKDF（不依赖被测模块与 cryptography 的 HKDF）。"""
    if salt is None:
        salt = b"\x00" * hashmod().digest_size
    prk = hmac.new(salt, ikm, hashmod).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashmod).digest()
        out += t
        counter += 1
    return out[:length]


def _ref_kenc2(key: bytes) -> bytes:
    kbase = _ref_hkdf(
        SERIAL_HASH, b"NO-OTP", DEVICE_ROOT_INFO, 32, hashlib.sha256
    )
    return _ref_hkdf(
        kbase + key, SERIAL_HASH, b"PIN/ENC2", 32, hashlib.sha256
    )


def _ref_hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def _ref_aes_cbc_encrypt_nopad(key: bytes, iv: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


class PinKdfTests(unittest.TestCase):
    def test_fixed_uid_and_reference_constants(self):
        self.assertEqual(UID.hex(), "0102030405060708")
        self.assertEqual(
            SERIAL_HASH.hex(),
            "66840dda154e8a113c31dd0ad32f7f3a366a80e8136979d8f5a101d3d29d6f72",
        )
        # 用独立 HKDF 参考实现复核硬编码向量，避免实现与测试同源循环。
        self.assertEqual(
            _ref_hkdf(
                SERIAL_HASH, b"NO-OTP", DEVICE_ROOT_INFO, 32, hashlib.sha256
            ).hex(),
            KBASE_HEX,
        )
        self.assertEqual(
            _ref_hkdf(
                hmac.new(bytes.fromhex(KBASE_HEX), bytes.fromhex(PIN16_HEX), hashlib.sha256).digest(),
                SERIAL_HASH,
                b"PIN/VERIFY",
                32,
                hashlib.sha256,
            ).hex(),
            VERIFIER_HEX,
        )
        self.assertEqual(
            _ref_hkdf(
                bytes.fromhex(KBASE_HEX),
                SERIAL_HASH,
                b"OATH/KEYS",
                32,
                hashlib.sha256,
            ).hex(),
            OATH_KEY_HEX,
        )
        kbase = bytes.fromhex(KBASE_HEX)
        pin16 = bytes.fromhex(PIN16_HEX)
        session_hex = _ref_hkdf(
            _ref_hmac_sha256(kbase, pin16),
            SERIAL_HASH,
            b"PIN/TOKEN",
            32,
            hashlib.sha256,
        ).hex()
        self.assertEqual(session_hex, SESSION_PIN_HEX)
        self.assertEqual(EF_PIN_HEX, "080601" + VERIFIER_HEX)
        cbc_ct = _ref_aes_cbc_encrypt_nopad(kbase, SERIAL_HASH[:16], KEYDEV)
        self.assertEqual(cbc_ct.hex(), CBC_CT_HEX)
        session = bytes.fromhex(SESSION_PIN_HEX)
        v2_nonce = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaab")
        v2_kenc = _ref_hkdf(
            kbase + session, SERIAL_HASH, b"PIN/ENC2", 32, hashlib.sha256
        )
        v2 = bytes([0x03]) + v2_nonce + AESGCM(v2_kenc).encrypt(
            v2_nonce, cbc_ct, SERIAL_HASH
        )
        self.assertEqual(v2.hex(), KEYDEV_V2_HEX)
        v1_nonce = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babb")
        v1_kenc = _ref_hkdf(
            session, SERIAL_HASH, b"PIN/ENC", 32, hashlib.sha256
        )
        v1 = bytes([0x02]) + v1_nonce + AESGCM(v1_kenc).encrypt(
            v1_nonce, cbc_ct, SERIAL_HASH
        )
        self.assertEqual(v1.hex(), KEYDEV_V1_HEX)
        oath_key = bytes.fromhex(OATH_KEY_HEX)
        oath_nonce = bytes.fromhex("0102030405060708090a0b0c")
        oath_kenc = _ref_hkdf(
            kbase + oath_key, SERIAL_HASH, b"PIN/ENC2", 32, hashlib.sha256
        )
        oath_secure = b"OATH\x01" + oath_nonce + AESGCM(oath_kenc).encrypt(
            oath_nonce, bytes.fromhex(OATH_PLAIN_HEX), SERIAL_HASH
        )
        self.assertEqual(oath_secure.hex(), OATH_SECURE_HEX)

    def test_device_root_info_includes_trailing_nul(self):
        self.assertEqual(fc._HKDF_INFO_DEVICE_ROOT, b"DEVICE/ROOT\x00")
        self.assertEqual(len(fc._HKDF_INFO_DEVICE_ROOT), 12)
        self.assertTrue(fc._HKDF_INFO_DEVICE_ROOT.endswith(b"\x00"))
        expected = _ref_hkdf(
            SERIAL_HASH, b"NO-OTP", DEVICE_ROOT_INFO, 32, hashlib.sha256
        )
        old_no_nul = _ref_hkdf(
            SERIAL_HASH,
            b"NO-OTP",
            DEVICE_ROOT_INFO[:-1],
            32,
            hashlib.sha256,
        )
        self.assertEqual(fc.derive_kbase(SERIAL_HASH), expected)
        self.assertNotEqual(fc.derive_kbase(SERIAL_HASH), old_no_nul)
        self.assertEqual(fc.derive_kbase(SERIAL_HASH).hex(), KBASE_HEX)

    def test_pin_digest_and_known_derivations(self):
        pin16 = fc.pin_digest16(PIN)
        self.assertEqual(pin16.hex(), PIN16_HEX)
        self.assertEqual(fc.pin_digest16(PIN.encode("utf-8")), pin16)
        self.assertEqual(fc.derive_kbase(SERIAL_HASH).hex(), KBASE_HEX)
        self.assertEqual(fc.pin_derive_verifier(pin16, SERIAL_HASH).hex(), VERIFIER_HEX)
        self.assertEqual(fc.pin_derive_session(pin16, SERIAL_HASH).hex(), SESSION_PIN_HEX)
        self.assertEqual(fc.derive_pin16_session(pin16, SERIAL_HASH).hex(), SESSION_PIN_HEX)
        self.assertEqual(fc.derive_session_pin(PIN, SERIAL_HASH).hex(), SESSION_PIN_HEX)
        self.assertEqual(fc.derive_oath_key(SERIAL_HASH).hex(), OATH_KEY_HEX)
        self.assertEqual(
            fc.pin_derive_kenc2(bytes.fromhex(SESSION_PIN_HEX), SERIAL_HASH),
            _ref_kenc2(bytes.fromhex(SESSION_PIN_HEX)),
        )

    def test_verify_pin_new_format(self):
        payload = bytes.fromhex(EF_PIN_HEX)
        self.assertEqual(len(payload), fc.PIN_DATA_LEN)
        info = fc.verify_pin(payload, PIN, SERIAL_HASH)
        self.assertEqual(info.retries, 8)
        self.assertEqual(info.pin_length, 6)
        self.assertFalse(info.legacy)
        self.assertEqual(info.format_version, 1)
        self.assertFalse(info.power_cycle_locked)
        parsed = fc.parse_pin_payload(payload)
        self.assertEqual(parsed, info)

    def test_verify_pin_wrong_pin_and_no_pin_in_message(self):
        payload = bytes.fromhex(EF_PIN_HEX)
        with self.assertRaises(fc.InvalidPinError) as ctx:
            fc.verify_pin(payload, WRONG_PIN, SERIAL_HASH)
        text = f"{ctx.exception!s} {ctx.exception!r}"
        self.assertNotIn(WRONG_PIN, text)
        self.assertNotIn(PIN, text)
        self.assertNotIn(SESSION_PIN_HEX, text)

    def test_pin_retry_flags_and_length_parsing(self):
        pin = "9999"
        p16 = fc.pin_digest16(pin)
        verifier = fc.pin_derive_verifier(p16, SERIAL_HASH)
        payload = bytes([0x80 | 3, 4, 0x01]) + verifier
        info = fc.verify_pin(payload, pin, SERIAL_HASH)
        self.assertEqual(info.retries, 3)
        self.assertTrue(info.power_cycle_locked)
        self.assertEqual(info.pin_length, 4)

    def test_legacy_pin_format_and_double_hash(self):
        legacy = bytes.fromhex(EF_PIN_LEGACY_HEX)
        self.assertEqual(len(legacy), fc.PIN_LEGACY_DATA_LEN)
        self.assertEqual(
            fc.double_hash_pin(fc.pin_digest16(PIN), UID).hex(),
            DOUBLE_HASH_PIN_HEX,
        )
        info = fc.verify_pin(legacy, PIN, SERIAL_HASH, serial_uid=UID)
        self.assertTrue(info.legacy)
        self.assertEqual(info.retries, 8)
        self.assertEqual(info.pin_length, 6)
        with self.assertRaises(fc.UnsupportedPinFormat):
            fc.verify_pin(legacy, PIN, SERIAL_HASH)
        with self.assertRaises(fc.InvalidPinError) as ctx:
            fc.verify_pin(legacy, WRONG_PIN, SERIAL_HASH, serial_uid=UID)
        self.assertNotIn(WRONG_PIN, str(ctx.exception))

    def test_unsupported_pin_payloads(self):
        with self.assertRaises(fc.UnsupportedPinFormat):
            fc.parse_pin_payload(b"\x08" * 10)
        with self.assertRaises(fc.UnsupportedPinFormat):
            fc.parse_pin_payload(bytes([8, 6, 0x02]) + b"\x00" * 32)
        with self.assertRaises(fc.UnsupportedPinFormat):
            fc.verify_pin(bytes([8, 6, 0x01]) + b"\x00" * 10, PIN, SERIAL_HASH)


class KeydevTests(unittest.TestCase):
    def _session(self, pin: str = PIN) -> bytes:
        return fc.derive_session_pin(pin, SERIAL_HASH)

    def test_encrypt_with_aad_known_answer_v1_v2(self):
        session = self._session()
        cbc_ct = bytes.fromhex(CBC_CT_HEX)
        v2 = fc.encrypt_with_aad(
            session,
            cbc_ct,
            fc.PIN_KDF_V2,
            SERIAL_HASH,
            nonce=bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaab"),
        )
        self.assertEqual(v2.hex(), KEYDEV_V2_HEX[2:])
        v1 = fc.encrypt_with_aad(
            session,
            cbc_ct,
            fc.PIN_KDF_V1,
            SERIAL_HASH,
            nonce=bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babb"),
        )
        self.assertEqual(v1.hex(), KEYDEV_V1_HEX[2:])
        self.assertEqual(
            fc.decrypt_with_aad(session, v2, fc.PIN_KDF_V2, SERIAL_HASH), cbc_ct
        )
        self.assertEqual(
            fc.decrypt_with_aad(session, v1, fc.PIN_KDF_V1, SERIAL_HASH), cbc_ct
        )

    def test_keydev_v2_decrypt_known_answer(self):
        payload = bytes.fromhex(KEYDEV_V2_HEX)
        self.assertEqual(len(payload), 61)
        self.assertEqual(payload[0], 0x03)
        got = fc.derive_keydev(payload, self._session(), SERIAL_HASH)
        self.assertEqual(got.hex(), KEYDEV_HEX)

    def test_keydev_v1_decrypt_known_answer(self):
        payload = bytes.fromhex(KEYDEV_V1_HEX)
        self.assertEqual(len(payload), 61)
        self.assertEqual(payload[0], 0x02)
        got = fc.derive_keydev(payload, self._session(), SERIAL_HASH)
        self.assertEqual(got.hex(), KEYDEV_HEX)

    def test_keydev_format1_and_raw32(self):
        got = fc.derive_keydev(bytes.fromhex(KEYDEV_F1_HEX), None, SERIAL_HASH)
        self.assertEqual(got.hex(), KEYDEV_HEX)
        # 64 位/无 OTP 路径：32 字节直接使用
        self.assertEqual(fc.derive_keydev(KEYDEV, None, SERIAL_HASH), KEYDEV)

    def test_keydev_wrong_pin_raises_invalid_pin_without_leaking(self):
        payload = bytes.fromhex(KEYDEV_V2_HEX)
        wrong_session = self._session(WRONG_PIN)
        with self.assertRaises(fc.InvalidPinError) as ctx:
            fc.derive_keydev(payload, wrong_session, SERIAL_HASH)
        text = f"{ctx.exception!s} {ctx.exception!r}"
        self.assertNotIn(WRONG_PIN, text)
        self.assertNotIn(PIN, text)
        self.assertNotIn(KEYDEV_HEX, text)
        self.assertNotIn(KEYDEV_V2_HEX[2:20], text)

    def test_keydev_tampered_tag_and_bad_formats(self):
        payload = bytearray(bytes.fromhex(KEYDEV_V2_HEX))
        payload[-1] ^= 0x01
        with self.assertRaises(fc.FlashCryptoError):
            fc.derive_keydev(bytes(payload), self._session(), SERIAL_HASH)
        with self.assertRaises(fc.FlashCryptoError):
            fc.derive_keydev(b"\x04" + b"\x00" * 60, self._session(), SERIAL_HASH)
        with self.assertRaises(fc.FlashCryptoError):
            fc.derive_keydev(b"\x01" * 10, None, SERIAL_HASH)
        with self.assertRaises(fc.FlashCryptoError):
            fc.derive_keydev(bytes.fromhex(KEYDEV_V2_HEX)[:33], self._session(), SERIAL_HASH)
        with self.assertRaises(fc.FlashCryptoError):
            fc.derive_keydev(bytes.fromhex(KEYDEV_V2_HEX), None, SERIAL_HASH)

    def test_decrypt_with_aad_rejects_short_and_tampered(self):
        session = self._session()
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_with_aad(session, b"\x00" * 27, fc.PIN_KDF_V2, SERIAL_HASH)
        sealed = bytes.fromhex(KEYDEV_V2_HEX[2:])
        tampered = bytearray(sealed)
        tampered[15] ^= 0x80
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_with_aad(session, bytes(tampered), fc.PIN_KDF_V2, SERIAL_HASH)
        with self.assertRaises(fc.CryptoError):
            fc.encrypt_with_aad(session, b"x", 99, SERIAL_HASH)
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_with_aad(session, sealed, 99, SERIAL_HASH)


class OathTests(unittest.TestCase):
    def test_decrypt_secure_key_known_answer(self):
        plain = fc.decrypt_oath_key(bytes.fromhex(OATH_SECURE_HEX), SERIAL_HASH)
        self.assertEqual(plain.hex(), OATH_PLAIN_HEX)
        # 用硬编码 nonce 独立复核 secure 密文前半段
        sealed = fc.encrypt_with_aad(
            bytes.fromhex(OATH_KEY_HEX),
            bytes.fromhex(OATH_PLAIN_HEX),
            fc.PIN_KDF_V2,
            SERIAL_HASH,
            nonce=bytes.fromhex("0102030405060708090a0b0c"),
        )
        self.assertEqual(sealed.hex(), OATH_SECURE_HEX[10:])

    def test_plain_key_returned_verbatim(self):
        raw = b"\x20\x06secret-bytes"
        self.assertFalse(fc.is_secure_oath_key(raw))
        self.assertEqual(fc.decrypt_oath_key(raw, SERIAL_HASH), raw)
        # 长度不足的伪 secure 标记也按明文返回（与固件 oath_key_is_secure 一致）
        short = b"OATH\x01" + b"\x00" * 10
        self.assertFalse(fc.is_secure_oath_key(short))
        self.assertEqual(fc.decrypt_oath_key(short, SERIAL_HASH), short)

    def test_tampered_secure_key_rejected(self):
        blob = bytearray(bytes.fromhex(OATH_SECURE_HEX))
        blob[-1] ^= 0x01
        with self.assertRaises(fc.CryptoError) as ctx:
            fc.decrypt_oath_key(bytes(blob), SERIAL_HASH)
        text = str(ctx.exception)
        self.assertNotIn(OATH_PLAIN_HEX, text)
        self.assertNotIn(OATH_PLAIN_HEX[:16], text)


class CredentialEnvelopeTests(unittest.TestCase):
    def test_chacha_key_known_answer(self):
        self.assertEqual(
            fc.credential_chacha_key(KEYDEV, fc.CRED_PROTO_25).hex(),
            CHACHA_KEY25_HEX,
        )
        self.assertEqual(
            fc.credential_chacha_key(KEYDEV, fc.CRED_PROTO_21).hex(),
            CHACHA_KEY21_HEX,
        )

    def test_decrypt_proto25_with_silent_tag(self):
        result = fc.decrypt_credential_envelope(
            bytes.fromhex(ENV25_HEX), KEYDEV, RP_HASH
        )
        self.assertEqual(result.plaintext.hex(), CBOR_PLAIN_HEX)
        self.assertEqual(result.credential_id.hex(), ENV25_HEX)
        self.assertEqual(result.proto_prefix, fc.CRED_PROTO_25)
        self.assertEqual(result.proto_version, 5)
        self.assertTrue(result.has_silent_tag)
        self.assertEqual(
            result.silent_tag.hex(), "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
        )
        self.assertFalse(result.is_resident)

    def test_decrypt_proto21_tag_at_end(self):
        result = fc.decrypt_credential_envelope(
            bytes.fromhex(ENV21_HEX), KEYDEV, RP_HASH
        )
        self.assertEqual(result.plaintext.hex(), CBOR_PLAIN_HEX)
        self.assertEqual(result.proto_prefix, fc.CRED_PROTO_21)
        self.assertEqual(result.proto_version, 1)
        self.assertFalse(result.has_silent_tag)
        self.assertIsNone(result.silent_tag)

    def test_envelope_wrong_aad_or_key_or_tamper(self):
        env25 = bytes.fromhex(ENV25_HEX)
        wrong_rp = bytes([RP_HASH[0] ^ 1]) + RP_HASH[1:]
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_credential_envelope(env25, KEYDEV, wrong_rp)
        wrong_keydev = bytes([KEYDEV[0] ^ 1]) + KEYDEV[1:]
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_credential_envelope(env25, wrong_keydev, RP_HASH)
        # 篡改 ciphertext 中一个字节
        tampered = bytearray(env25)
        tampered[20] ^= 0x40
        with self.assertRaises(fc.CryptoError) as ctx:
            fc.decrypt_credential_envelope(bytes(tampered), KEYDEV, RP_HASH)
        text = str(ctx.exception)
        self.assertNotIn(KEYDEV_HEX, text)
        self.assertNotIn(CBOR_PLAIN_HEX, text)
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_credential_envelope(env25[:40], KEYDEV, RP_HASH)
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_credential_envelope(b"\x00\x01\x02\x03" + b"\x00" * 60, KEYDEV, RP_HASH)
        with self.assertRaises(fc.CryptoError):
            fc.decrypt_credential_envelope(env25, KEYDEV, b"\x00" * 31)


class DerivationTests(unittest.TestCase):
    def test_resident_id_known_answer_and_helpers(self):
        rid = fc.derive_resident_id(ENV25, UID)
        self.assertEqual(rid.hex(), RESIDENT_ID_HEX)
        self.assertEqual(len(rid), fc.CRED_RESIDENT_LEN)
        self.assertEqual(rid[4:8], fc.CRED_PROTO_26)
        self.assertTrue(fc.credential_is_resident(rid))
        self.assertTrue(fc.credential_resident_id_uses_stable_keys(rid))
        legacy_rid = rid[:4] + fc.CRED_PROTO_23 + rid[8:]
        self.assertTrue(fc.credential_is_resident(legacy_rid))
        self.assertFalse(fc.credential_resident_id_uses_stable_keys(legacy_rid))
        self.assertFalse(fc.credential_is_resident(rid[:4] + fc.CRED_PROTO_25 + rid[8:]))
        self.assertFalse(fc.credential_is_resident(rid[:6]))
        self.assertFalse(fc.credential_resident_id_uses_stable_keys(rid[:41]))

    def test_large_blob_and_hmac_secret_keys(self):
        rid = bytes.fromhex(RESIDENT_ID_HEX)
        self.assertEqual(
            fc.derive_large_blob_key(ENV25, KEYDEV).hex(), LBK_ENV25_HEX
        )
        self.assertEqual(
            fc.derive_hmac_secret_key(ENV25, KEYDEV).hex(), HMAC_ENV25_HEX
        )
        self.assertEqual(
            len(fc.derive_hmac_secret_key(ENV25, KEYDEV)), 64
        )
        self.assertEqual(
            fc.derive_large_blob_key(rid, KEYDEV).hex(), LBK_RESIDENT_HEX
        )
        self.assertEqual(
            fc.derive_hmac_secret_key(rid, KEYDEV).hex(), HMAC_RESIDENT_HEX
        )

    def test_private_key_known_answers(self):
        for curve, (scalar_hex, uncompressed_hex) in PRIV_VECTORS.items():
            with self.subTest(curve=curve):
                derived = fc.derive_private_key(KEYDEV, ENV25, curve)
                self.assertEqual(derived.curve, curve)
                self.assertEqual(derived.scalar.hex(), scalar_hex)
                self.assertEqual(
                    derived.public_key_uncompressed.hex(), uncompressed_hex
                )
                self.assertTrue(derived.public_key_uncompressed.startswith(b"\x04"))
                self.assertEqual(
                    derived.public_key_uncompressed[1:],
                    derived.public_key_x + derived.public_key_y,
                )
                loaded = load_pem_private_key(
                    derived.private_key_pem.encode("ascii"), password=None
                )
                self.assertEqual(
                    loaded.private_numbers().private_value,
                    int.from_bytes(derived.scalar, "big"),
                )
                self.assertTrue(
                    derived.private_key_pem.startswith("-----BEGIN PRIVATE KEY-----")
                )
                # 公钥点可由输出坐标独立重算（避免只信任内部一致性）
                curve_obj = {
                    fc.FIDO2_CURVE_P256: ec.SECP256R1(),
                    fc.FIDO2_CURVE_P384: ec.SECP384R1(),
                    fc.FIDO2_CURVE_P521: ec.SECP521R1(),
                    fc.FIDO2_CURVE_P256K1: ec.SECP256K1(),
                }[curve]
                pub = ec.derive_private_key(
                    int.from_bytes(derived.scalar, "big"), curve_obj
                ).public_key()
                nums = pub.public_numbers()
                self.assertEqual(
                    nums.x,
                    int.from_bytes(derived.public_key_x, "big"),
                )
                self.assertEqual(
                    nums.y,
                    int.from_bytes(derived.public_key_y, "big"),
                )

    def test_p521_matches_firmware_alias_behaviour(self):
        derived = fc.derive_private_key(KEYDEV, ENV25, fc.FIDO2_CURVE_P521)
        self.assertEqual(len(derived.scalar), 66)
        self.assertEqual(derived.scalar.hex(), PRIV_VECTORS[fc.FIDO2_CURVE_P521][0])
        self.assertNotEqual(derived.scalar.hex(), P521_CLEAN_SCALAR_HEX)

    def test_stable_key_seed_flag_and_different_seed(self):
        rid = bytes.fromhex(RESIDENT_ID_HEX)
        stable = fc.derive_private_key(
            KEYDEV, rid, fc.FIDO2_CURVE_P256, key_seed_is_stable=True
        )
        self.assertTrue(stable.key_seed_is_stable)
        self.assertNotEqual(stable.scalar.hex(), PRIV_VECTORS[fc.FIDO2_CURVE_P256][0])
        # 稳定密钥公式与同一 seed 的非稳定标记一致（仅记录标记）
        again = fc.derive_private_key(KEYDEV, rid, fc.FIDO2_CURVE_P256, False)
        self.assertEqual(stable.scalar, again.scalar)
        self.assertEqual(stable.public_key_uncompressed, again.public_key_uncompressed)

    def test_unsupported_curve_and_bad_inputs(self):
        for curve in (
            fc.FIDO2_CURVE_X25519,
            fc.FIDO2_CURVE_ED25519,
            fc.FIDO2_CURVE_BP256R1,
            99,
        ):
            with self.assertRaises(fc.UnsupportedCurveError):
                fc.derive_private_key(KEYDEV, ENV25, curve)
        with self.assertRaises(fc.CryptoError):
            fc.derive_private_key(KEYDEV, ENV25[:31], fc.FIDO2_CURVE_P256)
        with self.assertRaises(fc.CryptoError):
            fc.derive_private_key(KEYDEV[:-1], ENV25, fc.FIDO2_CURVE_P256)
        with self.assertRaises(fc.CryptoError):
            fc.derive_private_key(KEYDEV, ENV25[:3], fc.FIDO2_CURVE_P256)
        with self.assertRaises(fc.CryptoError):
            fc.derive_large_blob_key(b"\x00\x01", KEYDEV)


if __name__ == "__main__":
    unittest.main()
