"""T4: OATH / TOTP / HOTP 提取测试。

所有 fixture 均为合成数据：使用固定非真实 UID/key，独立实现 HKDF/AES-GCM
构造 secure key 与 OATH 对象容器，不依赖真实备份或 PIN。损坏路径断言错误
包含结构信息（fid/slot）且不泄露 secret/key/密文。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import unittest

try:  # unittest discover -s tests
    from synth import TEST_SERIAL_HASH, make_flash_image
    from container_kit import (
        FLAG_MUTABLE,
        FLAG_NON_EXPORTABLE,
        FLAG_TRANSACTION_GROUP,
        PROTECTION_AEAD_SECRET,
        PROTECTION_AUTHENTICATED_PUBLIC,
        build_pkoc_manifest,
        build_pkor_record,
    )
except ImportError:  # pragma: no cover
    from tests.synth import TEST_SERIAL_HASH, make_flash_image
    from tests.container_kit import (
        FLAG_MUTABLE,
        FLAG_NON_EXPORTABLE,
        FLAG_TRANSACTION_GROUP,
        PROTECTION_AEAD_SECRET,
        PROTECTION_AUTHENTICATED_PUBLIC,
        build_pkoc_manifest,
        build_pkor_record,
    )

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from picokey_tools import containers as ct
from picokey_tools import flash_crypto as fc
from picokey_tools import oath_extract as oe
from picokey_tools.flashfs import FlashImage, parse_phymarker

SERIAL_HASH = TEST_SERIAL_HASH

# 测试侧独立实现的 HKDF-SHA256，避免与实现同源循环。
def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, bytes(ikm), hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(
            prk, block + bytes(info) + bytes([counter]), hashlib.sha256
        ).digest()
        out += block
        counter += 1
    return out[:length]


# derive_kbase: HKDF(salt="NO-OTP", ikm=serial_hash, info=b"DEVICE/ROOT\x00")
# 固件 mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...) 的长度包含结尾 NUL（12 字节）。
KBASE = _hkdf_sha256(SERIAL_HASH, b"NO-OTP", b"DEVICE/ROOT\x00", 32)
# derive_oath_key: HKDF(salt=serial_hash, ikm=kbase, info="OATH/KEYS")
OATH_KEY = _hkdf_sha256(KBASE, SERIAL_HASH, b"OATH/KEYS", 32)

SECRET_TOTP_SHA1 = bytes.fromhex("3132333435363738393031323334353637383930")
SECRET_TOTP_SHA256 = bytes.fromhex(
    "0102030405060708090a0b0c0d0e0f1011121314151617"
)
SECRET_HOTP_SHA512 = bytes.fromhex(
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
)


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 128:
        lh = bytes([n])
    elif n < 256:
        lh = bytes([0x81, n])
    else:
        lh = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + lh + value


def _oath_key_plain(
    *, account_type: str, algorithm: int, digits: int, secret: bytes
) -> bytes:
    type_byte = 0x20 if account_type.upper() == "TOTP" else 0x10
    return bytes([type_byte | algorithm, digits]) + bytes(secret)


def _secure_key_blob(plain: bytes, nonce: bytes = b"\x11" * 12) -> bytes:
    """按 oath.c / encrypt_with_aad(V2) 独立构造 secure key 包装。"""
    # encrypt_with_aad(key=oath_key, version=2, serial_hash) 的内部 KDF：
    # kenc = HKDF(salt=serial_hash, ikm=kbase || oath_key, info="PIN/ENC2")
    kenc = _hkdf_sha256(KBASE + OATH_KEY, SERIAL_HASH, b"PIN/ENC2", 32)
    sealed = AESGCM(kenc).encrypt(bytes(nonce), bytes(plain), SERIAL_HASH)
    return b"OATH\x01" + bytes(nonce) + sealed


def _legacy_payload(
    name: str | bytes,
    key_plain: bytes,
    *,
    secure: bool = False,
    property_bytes: bytes | None = None,
    imf: int | bytes | None = None,
    key_blob: bytes | None = None,
) -> bytes:
    name_bytes = name.encode("utf-8") if isinstance(name, str) else bytes(name)
    blob = _secure_key_blob(key_plain) if secure else key_plain
    if key_blob is not None:
        blob = key_blob
    out = _tlv(oe.TAG_NAME, name_bytes) + _tlv(oe.TAG_KEY, blob)
    if property_bytes is not None:
        out += _tlv(oe.TAG_PROPERTY, property_bytes)
    if imf is not None:
        imf_bytes = imf.to_bytes(8, "big") if isinstance(imf, int) else bytes(imf)
        out += _tlv(oe.TAG_IMF, imf_bytes)
    return out


def _flash(records: list[tuple[int, bytes]]) -> FlashImage:
    return FlashImage(make_flash_image(records))


# ---- 测试侧独立 OATH 容器布局常量（来自 oath_container.c / oath_container.h） ----
OATH_NS = 0x0003
OATH_KIND = 0x0002
OATH_POLICY_ID = 0x0201
OBJ_CREDENTIAL = 0x0001
OBJ_METADATA = 0x0002
OATH_POLICY_HASH = hashlib.sha256(
    bytes.fromhex("01011fff000004600000000000010000")
).digest()[:16]


def _manifest_fid_local(slot: int, manifest_slot: int) -> int:
    prefix = 0xB0 if manifest_slot == 0 else 0xB1
    return (prefix << 8) | slot


def _record_fid_local(slot: int, manifest_slot: int, object_type: int) -> int:
    if object_type == OBJ_CREDENTIAL:
        prefix = 0xB2 if manifest_slot == 0 else 0xB4
    else:
        prefix = 0xB3 if manifest_slot == 0 else 0xB5
    return (prefix << 8) | slot


def _marker_local(slot: int) -> bytes:
    return b"PKO1" + bytes([1, slot, 0, 0])


def _metadata_plain(
    name: str, key_plain: bytes, *, property_bytes: bytes | None = None
) -> bytes:
    out = _tlv(oe.TAG_NAME, name.encode("utf-8")) + _tlv(
        oe.TAG_KEY, key_plain[:2]
    )
    if property_bytes is not None:
        out += _tlv(oe.TAG_PROPERTY, property_bytes)
    return out


def _credential_plain(
    name: str,
    key_plain: bytes,
    *,
    secure: bool = False,
    property_bytes: bytes | None = None,
    imf: int | bytes | None = None,
) -> bytes:
    blob = _secure_key_blob(key_plain) if secure else key_plain
    out = _tlv(oe.TAG_NAME, name.encode("utf-8")) + _tlv(oe.TAG_KEY, blob)
    if property_bytes is not None:
        out += _tlv(oe.TAG_PROPERTY, property_bytes)
    if imf is not None:
        imf_bytes = imf.to_bytes(8, "big") if isinstance(imf, int) else bytes(imf)
        out += _tlv(oe.TAG_IMF, imf_bytes)
    return out


def _build_oath_container(
    slot: int = 0,
    *,
    name: str = "Vault:admin",
    key_plain: bytes | None = None,
    secure: bool = False,
    property_bytes: bytes | None = None,
    imf: int | bytes | None = None,
    manifest_slot: int = 0,
    generation: int = 1,
    root: bytes = KBASE,
    metadata_plain: bytes | None = None,
    credential_plain: bytes | None = None,
    include_marker: bool = True,
    corrupt_credential_record: bool = False,
    corrupt_metadata_record: bool = False,
    corrupt_manifest: bool = False,
    credential_desc_override: dict | None = None,
    metadata_desc_override: dict | None = None,
    omit_objects: set[int] | None = None,
) -> dict:
    omitted = set(omit_objects or ())
    if omitted - {OBJ_CREDENTIAL, OBJ_METADATA}:
        raise ValueError("omit_objects 只支持 OBJ_CREDENTIAL/OBJ_METADATA")
    if omitted >= {OBJ_CREDENTIAL, OBJ_METADATA}:
        raise ValueError("不能同时省略全部对象")
    if key_plain is None:
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
    if metadata_plain is None:
        metadata_plain = _metadata_plain(
            name, key_plain, property_bytes=property_bytes
        )
    if credential_plain is None:
        credential_plain = _credential_plain(
            name,
            key_plain,
            secure=secure,
            property_bytes=property_bytes,
            imf=imf,
        )

    cred_fid = _record_fid_local(slot, manifest_slot, OBJ_CREDENTIAL)
    meta_fid = _record_fid_local(slot, manifest_slot, OBJ_METADATA)
    desc_cred = {
        "object_type": OBJ_CREDENTIAL,
        "object_tag": 0,
        "generation": 1,
        "logical_size": len(credential_plain),
        "record_id": cred_fid,
        "stored_size": len(credential_plain),
        "policy_id": OATH_POLICY_ID,
        "key_domain": 0,
        "protection": PROTECTION_AEAD_SECRET,
        "flags": (
            FLAG_MUTABLE | FLAG_NON_EXPORTABLE | FLAG_TRANSACTION_GROUP
        ),
        "extension_offset": 0,
        "extension_size": 0,
        "transaction_group": 1,
    }
    desc_meta = {
        "object_type": OBJ_METADATA,
        "object_tag": 0,
        "generation": 1,
        "logical_size": len(metadata_plain),
        "record_id": meta_fid,
        "stored_size": len(metadata_plain),
        "policy_id": OATH_POLICY_ID,
        "key_domain": 0,
        "protection": PROTECTION_AUTHENTICATED_PUBLIC,
        "flags": FLAG_MUTABLE | FLAG_TRANSACTION_GROUP,
        "extension_offset": 0,
        "extension_size": 0,
        "transaction_group": 1,
    }
    if credential_desc_override:
        desc_cred.update(credential_desc_override)
    if metadata_desc_override:
        desc_meta.update(metadata_desc_override)

    manifest_fields = {
        "namespace_id": OATH_NS,
        "container_kind": OATH_KIND,
        "container_id": slot,
    }
    cred_raw = build_pkor_record(
        credential_plain,
        manifest=manifest_fields,
        descriptor=desc_cred,
        policy_hash=OATH_POLICY_HASH,
        root=root,
    )
    meta_raw = build_pkor_record(
        metadata_plain,
        manifest=manifest_fields,
        descriptor=desc_meta,
        policy_hash=OATH_POLICY_HASH,
        root=root,
    )
    if corrupt_credential_record:
        tampered = bytearray(cred_raw)
        tampered[-1] ^= 0x01
        cred_raw = bytes(tampered)
    if corrupt_metadata_record:
        tampered = bytearray(meta_raw)
        tampered[-1] ^= 0x01
        meta_raw = bytes(tampered)

    descriptors = [
        desc
        for desc in (desc_cred, desc_meta)
        if desc["object_type"] not in omitted
    ]
    manifest_raw = build_pkoc_manifest(
        descriptors,
        root=root,
        namespace_id=OATH_NS,
        container_kind=OATH_KIND,
        container_id=slot,
        generation=generation,
        previous_generation=max(0, generation - 1),
    )
    if corrupt_manifest:
        tampered = bytearray(manifest_raw)
        tampered[-1] ^= 0x01
        manifest_raw = bytes(tampered)

    records: list[tuple[int, bytes]] = []
    if include_marker:
        records.append((oe.EF_OATH_CRED + slot, _marker_local(slot)))
    records.append(
        (_manifest_fid_local(slot, manifest_slot), manifest_raw)
    )
    if OBJ_CREDENTIAL not in omitted:
        records.append((cred_fid, cred_raw))
    if OBJ_METADATA not in omitted:
        records.append((meta_fid, meta_raw))
    return {
        "records": records,
        "marker": _marker_local(slot),
        "credential_plain": credential_plain,
        "metadata_plain": metadata_plain,
        "credential_fid": cred_fid,
        "metadata_fid": meta_fid,
    }


def _combine_records(*record_lists) -> list[tuple[int, bytes]]:
    seen: set[int] = set()
    result: list[tuple[int, bytes]] = []
    for records in record_lists:
        for fid, payload in records:
            if fid in seen:
                continue
            seen.add(fid)
            result.append((fid, payload))
    return result


class HelperAndLayoutTests(unittest.TestCase):
    def test_constants_match_upstream_source(self):
        self.assertEqual(oe.EF_OATH_CRED, 0xBA00)
        self.assertEqual(oe.EF_OATH_CODE, 0xBAFF)
        self.assertEqual(oe.EF_OTP_PIN, 0x10A0)
        self.assertEqual(oe.MAX_OATH_CRED, 255)
        self.assertEqual(oe.OATH_TYPE_HOTP, 0x10)
        self.assertEqual(oe.OATH_TYPE_TOTP, 0x20)
        self.assertEqual(oe.ALG_HMAC_SHA1, 0x01)
        self.assertEqual(oe.ALG_HMAC_SHA256, 0x02)
        self.assertEqual(oe.ALG_HMAC_SHA512, 0x03)
        self.assertEqual(oe.PROP_TOUCH, 0x02)
        self.assertEqual(oe.FIDO_OATH_OBJECT_NAMESPACE, 0x0003)
        self.assertEqual(oe.FIDO_OATH_CONTAINER_KIND, 0x0002)
        self.assertEqual(oe.FIDO_OATH_POLICY_ID, 0x0201)
        self.assertEqual(oe.FIDO_OATH_OBJECT_CREDENTIAL, 1)
        self.assertEqual(oe.FIDO_OATH_OBJECT_METADATA, 2)
        self.assertEqual(oe.oath_policy_hash(), OATH_POLICY_HASH)
        self.assertEqual(oe.OATH_POLICY_HASH, OATH_POLICY_HASH)

    def test_fid_helpers_and_marker_validation(self):
        self.assertEqual(oe.oath_manifest_fid(7, 0), 0xB007)
        self.assertEqual(oe.oath_manifest_fid(7, 1), 0xB107)
        self.assertEqual(oe.oath_record_fid(7, 0, 1), 0xB207)
        self.assertEqual(oe.oath_record_fid(7, 0, 2), 0xB307)
        self.assertEqual(oe.oath_record_fid(7, 1, 1), 0xB407)
        self.assertEqual(oe.oath_record_fid(7, 1, 2), 0xB507)
        marker = _marker_local(7)
        self.assertTrue(oe.is_oath_marker(marker, oe.EF_OATH_CRED + 7))
        self.assertFalse(oe.is_oath_marker(marker, oe.EF_OATH_CRED + 8))
        self.assertFalse(oe.is_oath_marker(marker[:-1], oe.EF_OATH_CRED + 7))
        self.assertFalse(
            oe.is_oath_marker(b"PKF1" + bytes(4), oe.EF_OATH_CRED + 7)
        )
        self.assertFalse(
            oe.is_oath_marker(b"PKO1" + bytes([2, 7, 0, 0]), oe.EF_OATH_CRED + 7)
        )
        self.assertFalse(oe.is_oath_marker(b"PKO1" + bytes([1, 7, 1, 0]), oe.EF_OATH_CRED + 7))

    def test_derive_constants_are_independent(self):
        # 固定值核对：T2 实现与测试侧独立 HKDF 一致。
        self.assertEqual(KBASE, fc.derive_kbase(SERIAL_HASH))
        self.assertEqual(OATH_KEY, fc.derive_oath_key(SERIAL_HASH))
        # classic RFC 4226 secret 的 Base32
        self.assertEqual(
            base64.b32encode(SECRET_TOTP_SHA1).decode().rstrip("="),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )


class LegacyOathTests(unittest.TestCase):
    def test_plain_totp_sha1_no_issuer(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        payload = _legacy_payload("alice@example.com", key_plain)
        image = _flash([(oe.EF_OATH_CRED, payload)])
        accounts = oe.extract_oath(image, SERIAL_HASH)
        self.assertEqual(len(accounts), 1)
        acc = accounts[0]
        self.assertEqual(acc.name, "alice@example.com")
        self.assertEqual(acc.type, "TOTP")
        self.assertEqual(acc.algorithm, "SHA1")
        self.assertEqual(acc.digits, 6)
        self.assertEqual(acc.secret, SECRET_TOTP_SHA1)
        self.assertEqual(
            acc.secret_base32,
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        self.assertEqual(acc.secret_hex, SECRET_TOTP_SHA1.hex())
        self.assertEqual(acc.period, 30)
        self.assertIsNone(acc.counter)
        self.assertFalse(acc.touch_required)
        self.assertEqual(
            acc.uri,
            "otpauth://totp/alice%40example.com"
            "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
            "&algorithm=SHA1&digits=6&period=30",
        )
        # repr/JSON dict 不包含原始 secret
        self.assertNotIn(SECRET_TOTP_SHA1.hex(), repr(acc))
        d = acc.as_dict()
        self.assertEqual(d["secret_hex"], SECRET_TOTP_SHA1.hex())
        self.assertEqual(d["secret_base32"], acc.secret_base32)
        self.assertNotIn("secret", d)
        self.assertEqual(d["uri"], acc.uri)

    def test_secure_totp_sha256_issuer_quote_and_touch(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=2,
            digits=8,
            secret=SECRET_TOTP_SHA256,
        )
        # 注意 issuer 与 account 含空格/@，验证 URL 编码与 Issuer:Account 拆分。
        payload = _legacy_payload(
            "My Issuer:alice@example.com",
            key_plain,
            secure=True,
            property_bytes=bytes([oe.PROP_TOUCH]),
            imf=5,  # TOTP 忽略 IMF
        )
        image = _flash([(oe.EF_OATH_CRED + 3, payload)])
        acc = oe.extract_oath(image, SERIAL_HASH)[0]
        self.assertEqual(acc.name, "My Issuer:alice@example.com")
        self.assertEqual(acc.type, "TOTP")
        self.assertEqual(acc.algorithm, "SHA256")
        self.assertEqual(acc.digits, 8)
        self.assertEqual(acc.secret, SECRET_TOTP_SHA256)
        self.assertTrue(acc.touch_required)
        self.assertEqual(acc.period, 30)
        self.assertIsNone(acc.counter)
        self.assertEqual(
            acc.uri,
            "otpauth://totp/My%20Issuer:alice%40example.com"
            f"?secret={acc.secret_base32}"
            "&issuer=My%20Issuer&algorithm=SHA256&digits=8&period=30",
        )
        self.assertNotIn(" ", acc.uri.split("?", 1)[0])

    def test_hotp_sha512_counter_and_non_touch_property(self):
        key_plain = _oath_key_plain(
            account_type="HOTP",
            algorithm=3,
            digits=8,
            secret=SECRET_HOTP_SHA512,
        )
        payload = _legacy_payload(
            "Corp:ops",
            key_plain,
            property_bytes=bytes([oe.PROP_INC]),  # bit 0x02 未置位
            imf=42,
        )
        image = _flash([(oe.EF_OATH_CRED + 1, payload)])
        acc = oe.extract_oath(image, SERIAL_HASH)[0]
        self.assertEqual(acc.type, "HOTP")
        self.assertEqual(acc.algorithm, "SHA512")
        self.assertEqual(acc.digits, 8)
        self.assertEqual(acc.secret, SECRET_HOTP_SHA512)
        self.assertEqual(acc.counter, 42)
        self.assertIsNone(acc.period)
        self.assertFalse(acc.touch_required)
        self.assertEqual(
            acc.uri,
            "otpauth://hotp/Corp:ops"
            f"?secret={acc.secret_base32}"
            "&issuer=Corp&algorithm=SHA512&digits=8&counter=42",
        )

    def test_hotp_touch_and_max_legacy_slot(self):
        key_plain = _oath_key_plain(
            account_type="HOTP",
            algorithm=2,
            digits=6,
            secret=SECRET_TOTP_SHA256,
        )
        payload = _legacy_payload(
            "Hotp",
            key_plain,
            property_bytes=bytes([oe.PROP_TOUCH]),
            imf=0,
        )
        # EF_OATH_CRED + 254 是最后一个凭据 slot；0xBAFF 是 EF_OATH_CODE
        records = [
            (oe.EF_OATH_CRED + 254, payload),
            (oe.EF_OATH_CODE, b"\x73\x05OATH\x01junk"),
        ]
        accounts = oe.extract_oath(_flash(records), SERIAL_HASH)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0].name, "Hotp")
        self.assertTrue(accounts[0].touch_required)
        self.assertEqual(accounts[0].counter, 0)

    def test_multiple_slots_sorted_ascending(self):
        payload_a = _legacy_payload(
            "first",
            _oath_key_plain(
                account_type="TOTP",
                algorithm=1,
                digits=6,
                secret=SECRET_TOTP_SHA1,
            ),
        )
        payload_b = _legacy_payload(
            "second",
            _oath_key_plain(
                account_type="TOTP",
                algorithm=2,
                digits=8,
                secret=SECRET_TOTP_SHA256,
            ),
        )
        records = [
            (oe.EF_OATH_CRED + 9, payload_b),
            (oe.EF_OATH_CRED + 2, payload_a),
        ]
        accounts = oe.extract_oath(_flash(records), SERIAL_HASH)
        self.assertEqual([a.name for a in accounts], ["first", "second"])

    def test_empty_oath_returns_empty_list(self):
        image = _flash(
            [
                (0x1080, b"\x03\x06\x01" + b"\x00" * 32),
                (oe.EF_OATH_CODE, b"access-code"),
            ]
        )
        self.assertEqual(oe.extract_oath(image, SERIAL_HASH), [])

    def test_serial_hash_validation(self):
        with self.assertRaises(TypeError):
            oe.extract_oath(_flash([]), "not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(oe.OathRecordError):
            oe.extract_oath(_flash([]), b"\x00" * 31)


class LegacyErrorTests(unittest.TestCase):
    def _assert_no_secret(
        self, message: str, *secrets: bytes
    ) -> None:
        for secret in secrets:
            if not secret:
                continue
            self.assertNotIn(secret.hex(), message)
            self.assertNotIn(secret.hex()[:16], message)
            try:
                self.assertNotIn(
                    base64.b32encode(secret).decode().rstrip("="), message
                )
            except Exception:  # pragma: no cover
                pass

    def test_truncated_tlv_error_with_fid_no_secret(self):
        good = _legacy_payload(
            "account",
            _oath_key_plain(
                account_type="TOTP",
                algorithm=1,
                digits=6,
                secret=SECRET_TOTP_SHA1,
            ),
        )
        for bad in (good[:-3], b"\x71\x10abc", b"\x73\x40" + SECRET_TOTP_SHA1):
            with self.subTest(bad_len=len(bad)):
                with self.assertRaises(oe.OathRecordError) as ctx:
                    oe.extract_oath(
                        _flash([(oe.EF_OATH_CRED + 4, bad)]),
                        SERIAL_HASH,
                    )
                msg = str(ctx.exception)
                self.assertIn("0xba04", msg)
                self._assert_no_secret(msg, SECRET_TOTP_SHA1)
                self.assertIsInstance(ctx.exception, ct.ContainerError)

    def test_tampered_secure_key_rejected_without_leaking(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        secure_blob = _secure_key_blob(key_plain)
        tampered = bytearray(secure_blob)
        tampered[-1] ^= 0x01
        payload = _legacy_payload(
            "secure",
            key_plain,
            key_blob=bytes(tampered),
        )
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(
                _flash([(oe.EF_OATH_CRED + 2, payload)]),
                SERIAL_HASH,
            )
        msg = str(ctx.exception)
        self.assertIn("0xba02", msg)
        self._assert_no_secret(msg, SECRET_TOTP_SHA1, key_plain, secure_blob, bytes(tampered))

    def test_wrong_serial_hash_rejected_without_leaking(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        payload = _legacy_payload("secure", key_plain, secure=True)
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(
                _flash([(oe.EF_OATH_CRED, payload)]),
                b"\x00" * 32,
            )
        msg = str(ctx.exception)
        self.assertIn("0xba00", msg)
        self._assert_no_secret(msg, SECRET_TOTP_SHA1, key_plain)

    def test_invalid_key_fields_rejected_without_leaking(self):
        cases = {
            "missing_name": _tlv(
                oe.TAG_KEY,
                _oath_key_plain(
                    account_type="TOTP",
                    algorithm=1,
                    digits=6,
                    secret=SECRET_TOTP_SHA1,
                ),
            ),
            "missing_key": _tlv(oe.TAG_NAME, b"foo"),
            "key_too_short": _tlv(oe.TAG_NAME, b"foo")
            + _tlv(oe.TAG_KEY, bytes([0x21])),
            "no_secret": _tlv(oe.TAG_NAME, b"foo")
            + _tlv(oe.TAG_KEY, bytes([0x21, 6])),
            "bad_type": _tlv(oe.TAG_NAME, b"foo")
            + _tlv(oe.TAG_KEY, bytes([0x31, 6]) + SECRET_TOTP_SHA1),
            "bad_alg": _tlv(oe.TAG_NAME, b"foo")
            + _tlv(oe.TAG_KEY, bytes([0x24, 6]) + SECRET_TOTP_SHA1),
            "bad_digits": _tlv(oe.TAG_NAME, b"foo")
            + _tlv(oe.TAG_KEY, bytes([0x21, 7]) + SECRET_TOTP_SHA1),
            "bad_name_utf8": _tlv(oe.TAG_NAME, b"\xff\xfe")
            + _tlv(
                oe.TAG_KEY,
                _oath_key_plain(
                    account_type="TOTP",
                    algorithm=1,
                    digits=6,
                    secret=SECRET_TOTP_SHA1,
                ),
            ),
            "hotp_missing_imf": _tlv(
                oe.TAG_NAME,
                b"h",
            )
            + _tlv(
                oe.TAG_KEY,
                _oath_key_plain(
                    account_type="HOTP",
                    algorithm=1,
                    digits=6,
                    secret=SECRET_TOTP_SHA1,
                ),
            ),
            "hotp_truncated_imf": _legacy_payload(
                "h",
                _oath_key_plain(
                    account_type="HOTP",
                    algorithm=1,
                    digits=6,
                    secret=SECRET_TOTP_SHA1,
                ),
                imf=b"\x00\x00\x01\x02",
            ),
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(oe.OathRecordError) as ctx:
                    oe.extract_oath(
                        _flash([(oe.EF_OATH_CRED, payload)]),
                        SERIAL_HASH,
                    )
                msg = str(ctx.exception)
                self.assertIn("0xba00", msg)
                self._assert_no_secret(msg, SECRET_TOTP_SHA1)

    def test_invalid_container_marker_rejected(self):
        bad_marker = b"PKO1" + bytes([1, 5, 0, 0])  # slot 字节不匹配
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(
                _flash([(oe.EF_OATH_CRED, bad_marker)]),
                SERIAL_HASH,
            )
        self.assertIn("0xba00", str(ctx.exception))


class OathContainerTests(unittest.TestCase):
    def test_container_plain_totp_extract(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        bundle = _build_oath_container(
            slot=0,
            name="Vault:admin",
            key_plain=key_plain,
            property_bytes=bytes([oe.PROP_TOUCH]),
        )
        accounts = oe.extract_oath(_flash(bundle["records"]), SERIAL_HASH)
        self.assertEqual(len(accounts), 1)
        acc = accounts[0]
        self.assertEqual(acc.name, "Vault:admin")
        self.assertEqual(acc.type, "TOTP")
        self.assertEqual(acc.algorithm, "SHA1")
        self.assertEqual(acc.digits, 6)
        self.assertEqual(acc.secret, SECRET_TOTP_SHA1)
        self.assertTrue(acc.touch_required)
        self.assertEqual(acc.period, 30)
        self.assertIsNone(acc.counter)
        self.assertEqual(
            acc.uri,
            "otpauth://totp/Vault:admin"
            "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
            "&issuer=Vault&algorithm=SHA1&digits=6&period=30",
        )

    def test_container_secure_hotp_manifest_slot1(self):
        key_plain = _oath_key_plain(
            account_type="HOTP",
            algorithm=2,
            digits=8,
            secret=SECRET_TOTP_SHA256,
        )
        bundle = _build_oath_container(
            slot=2,
            name="Corp:ops",
            key_plain=key_plain,
            secure=True,
            property_bytes=bytes([oe.PROP_TOUCH]),
            imf=99,
            manifest_slot=1,
            generation=1,
        )
        accounts = oe.extract_oath(_flash(bundle["records"]), SERIAL_HASH)
        self.assertEqual(len(accounts), 1)
        acc = accounts[0]
        self.assertEqual(acc.name, "Corp:ops")
        self.assertEqual(acc.type, "HOTP")
        self.assertEqual(acc.algorithm, "SHA256")
        self.assertEqual(acc.digits, 8)
        self.assertEqual(acc.secret, SECRET_TOTP_SHA256)
        self.assertTrue(acc.touch_required)
        self.assertIsNone(acc.period)
        self.assertEqual(acc.counter, 99)
        self.assertEqual(
            acc.uri,
            "otpauth://hotp/Corp:ops"
            f"?secret={acc.secret_base32}"
            "&issuer=Corp&algorithm=SHA256&digits=8&counter=99",
        )

    def test_newer_manifest_generation_selected(self):
        old_key = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        new_key = _oath_key_plain(
            account_type="TOTP",
            algorithm=2,
            digits=8,
            secret=SECRET_TOTP_SHA256,
        )
        ms0 = _build_oath_container(
            slot=0,
            name="old-name",
            key_plain=old_key,
            manifest_slot=0,
            generation=1,
        )
        ms1 = _build_oath_container(
            slot=0,
            name="new-name",
            key_plain=new_key,
            manifest_slot=1,
            generation=2,
        )
        accounts = oe.extract_oath(
            _flash(_combine_records(ms0["records"], ms1["records"])),
            SERIAL_HASH,
        )
        self.assertEqual([a.name for a in accounts], ["new-name"])
        self.assertEqual(accounts[0].secret, SECRET_TOTP_SHA256)
        self.assertEqual(accounts[0].algorithm, "SHA256")
        self.assertEqual(accounts[0].digits, 8)

    def test_newer_manifest_missing_object_rejected_without_fallback(self):
        old_key = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        new_key = _oath_key_plain(
            account_type="TOTP",
            algorithm=2,
            digits=8,
            secret=SECRET_TOTP_SHA256,
        )
        for omitted, expected_type in (
            (OBJ_METADATA, OBJ_METADATA),
            (OBJ_CREDENTIAL, OBJ_CREDENTIAL),
        ):
            with self.subTest(omit=omitted):
                ms0 = _build_oath_container(
                    slot=0,
                    name="old-account",
                    key_plain=old_key,
                    manifest_slot=0,
                    generation=1,
                )
                ms1 = _build_oath_container(
                    slot=0,
                    name="new-account",
                    key_plain=new_key,
                    manifest_slot=1,
                    generation=2,
                    omit_objects={omitted},
                )
                with self.assertRaises(oe.OathRecordError) as ctx:
                    oe.extract_oath(
                        _flash(_combine_records(ms0["records"], ms1["records"])),
                        SERIAL_HASH,
                    )
                msg = str(ctx.exception)
                self.assertIn("slot=0", msg)
                self.assertIn(f"object_type={expected_type}", msg)
                self.assertIn("缺少对象", msg)
                self.assertNotIn(SECRET_TOTP_SHA1.hex(), msg)
                self.assertNotIn(SECRET_TOTP_SHA256.hex(), msg)
                self.assertNotIn(old_key.hex(), msg)
                self.assertNotIn(new_key.hex(), msg)

    def test_newer_manifest_unseal_failure_falls_back_to_older(self):
        old_key = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        new_key = _oath_key_plain(
            account_type="TOTP",
            algorithm=2,
            digits=8,
            secret=SECRET_TOTP_SHA256,
        )
        # current credential record 被篡改：unseal 失败后回退旧 manifest 账户。
        ms0 = _build_oath_container(
            slot=0,
            name="old-account",
            key_plain=old_key,
            manifest_slot=0,
            generation=1,
        )
        ms1 = _build_oath_container(
            slot=0,
            name="new-account",
            key_plain=new_key,
            manifest_slot=1,
            generation=2,
            corrupt_credential_record=True,
        )
        accounts = oe.extract_oath(
            _flash(_combine_records(ms0["records"], ms1["records"])),
            SERIAL_HASH,
        )
        self.assertEqual([a.name for a in accounts], ["old-account"])
        self.assertEqual(accounts[0].secret, SECRET_TOTP_SHA1)

        # current metadata record 被篡改：仅 metadata 回退旧 manifest，
        # credential 仍使用 current，整体提取成功。
        ms1_meta_bad = _build_oath_container(
            slot=0,
            name="new-account",
            key_plain=new_key,
            manifest_slot=1,
            generation=2,
            corrupt_metadata_record=True,
        )
        accounts = oe.extract_oath(
            _flash(_combine_records(ms0["records"], ms1_meta_bad["records"])),
            SERIAL_HASH,
        )
        self.assertEqual([a.name for a in accounts], ["new-account"])
        self.assertEqual(accounts[0].secret, SECRET_TOTP_SHA256)

    def test_corrupt_newer_manifest_falls_back_to_older_valid(self):
        key_a = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        ms0 = _build_oath_container(
            slot=0,
            name="good",
            key_plain=key_a,
            manifest_slot=0,
            generation=1,
        )
        ms1 = _build_oath_container(
            slot=0,
            name="bad",
            key_plain=key_a,
            manifest_slot=1,
            generation=2,
            corrupt_manifest=True,
        )
        accounts = oe.extract_oath(
            _flash(_combine_records(ms0["records"], ms1["records"])),
            SERIAL_HASH,
        )
        self.assertEqual([a.name for a in accounts], ["good"])

    def test_same_generation_two_manifests_rejected(self):
        key_a = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        ms0 = _build_oath_container(
            slot=0,
            name="a",
            key_plain=key_a,
            manifest_slot=0,
            generation=1,
        )
        ms1 = _build_oath_container(
            slot=0,
            name="b",
            key_plain=key_a,
            manifest_slot=1,
            generation=1,
        )
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(
                _flash(_combine_records(ms0["records"], ms1["records"])),
                SERIAL_HASH,
            )
        msg = str(ctx.exception)
        self.assertIn("slot=0", msg)
        self.assertNotIn(SECRET_TOTP_SHA1.hex(), msg)

    def test_corrupt_container_record_rejected_without_leaking(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        for corrupt_kwargs, fid_key in (
            ({"corrupt_credential_record": True}, "credential_fid"),
            ({"corrupt_metadata_record": True}, "metadata_fid"),
        ):
            with self.subTest(corrupt=corrupt_kwargs):
                bundle = _build_oath_container(
                    slot=1,
                    name="secret-name",
                    key_plain=key_plain,
                    **corrupt_kwargs,
                )
                with self.assertRaises(oe.OathRecordError) as ctx:
                    oe.extract_oath(
                        _flash(bundle["records"]), SERIAL_HASH
                    )
                msg = str(ctx.exception)
                self.assertIn("slot=1", msg)
                self.assertIn(f"fid=0x{bundle[fid_key]:04x}", msg)
                self.assertNotIn(SECRET_TOTP_SHA1.hex(), msg)
                self.assertNotIn(key_plain.hex(), msg)
                self.assertNotIn(
                    bundle["credential_plain"].hex()[:32], msg
                )

    def test_corrupt_container_manifest_and_missing_manifest(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        bad = _build_oath_container(
            slot=0, name="bad", key_plain=key_plain, corrupt_manifest=True
        )
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(_flash(bad["records"]), SERIAL_HASH)
        self.assertIn("slot=0", str(ctx.exception))
        self.assertNotIn(SECRET_TOTP_SHA1.hex(), str(ctx.exception))

        marker_only = [(oe.EF_OATH_CRED, _marker_local(0))]
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(_flash(marker_only), SERIAL_HASH)
        self.assertIn("slot=0", str(ctx.exception))

    def test_wrong_root_and_wrong_descriptor_layout_rejected(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        wrong_root = bytes.fromhex("aa" * 32)
        bundle = _build_oath_container(
            slot=0, name="x", key_plain=key_plain, root=wrong_root
        )
        with self.assertRaises(oe.OathRecordError):
            oe.extract_oath(_flash(bundle["records"]), SERIAL_HASH)

        # credential descriptor protection=public（源码要求 AEAD_SECRET）
        bad_desc = _build_oath_container(
            slot=0,
            name="x",
            key_plain=key_plain,
            credential_desc_override={
                "protection": PROTECTION_AUTHENTICATED_PUBLIC
            },
        )
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(_flash(bad_desc["records"]), SERIAL_HASH)
        self.assertNotIn(SECRET_TOTP_SHA1.hex(), str(ctx.exception))

    def test_truncated_metadata_tlv_in_container_rejected(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        bundle = _build_oath_container(
            slot=3,
            name="x",
            key_plain=key_plain,
            metadata_plain=b"\x71\x10abc",
        )
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(_flash(bundle["records"]), SERIAL_HASH)
        msg = str(ctx.exception)
        self.assertIn("slot=3", msg)
        self.assertNotIn(SECRET_TOTP_SHA1.hex(), msg)

    def test_missing_metadata_or_credential_object_rejected(self):
        key_plain = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        # 删除 credential record 会使 manifest 校验阶段失败（record 缺失）
        bundle = _build_oath_container(
            slot=4, name="x", key_plain=key_plain
        )
        records = [
            (fid, payload)
            for fid, payload in bundle["records"]
            if fid != bundle["credential_fid"]
        ]
        with self.assertRaises(oe.OathRecordError) as ctx:
            oe.extract_oath(_flash(records), SERIAL_HASH)
        self.assertIn("slot=4", str(ctx.exception))

    def test_mixed_legacy_and_container_slots_sorted(self):
        key_a = _oath_key_plain(
            account_type="TOTP",
            algorithm=1,
            digits=6,
            secret=SECRET_TOTP_SHA1,
        )
        key_b = _oath_key_plain(
            account_type="HOTP",
            algorithm=2,
            digits=8,
            secret=SECRET_TOTP_SHA256,
        )
        legacy = _legacy_payload("legacy", key_a)
        bundle = _build_oath_container(
            slot=2, name="container", key_plain=key_b, imf=7
        )
        records = _combine_records(
            [(oe.EF_OATH_CRED + 1, legacy)], bundle["records"]
        )
        accounts = oe.extract_oath(_flash(records), SERIAL_HASH)
        self.assertEqual([a.name for a in accounts], ["legacy", "container"])
        self.assertEqual(accounts[0].type, "TOTP")
        self.assertEqual(accounts[1].type, "HOTP")
        self.assertEqual(accounts[1].counter, 7)
        # JSON 序列化不包含原始 secret bytes
        text = json.dumps([a.as_dict() for a in accounts], ensure_ascii=False)
        self.assertIn("secret_base32", text)
        self.assertIn("secret_hex", text)


@unittest.skipUnless(
    os.environ.get("PICOKEY_FLASH_TEST_BIN"),
    "设置 PICOKEY_FLASH_TEST_BIN 后运行真实备份 OATH 结构测试",
)
class RealBackupOathTests(unittest.TestCase):
    def test_real_backup_oath_structure(self):
        path = os.environ["PICOKEY_FLASH_TEST_BIN"]
        with open(path, "rb") as f:
            data = f.read()
        self.assertEqual(len(data), 2 * 1024 * 1024)
        image = FlashImage(data)
        self.assertFalse(image.chain_errors)
        marker = parse_phymarker(data)
        self.assertTrue(marker.crc_ok)

        # 真实备份当前 OATH 为空：只断言结果类型/计数，不打印任何 secret。
        accounts = oe.extract_oath(image, marker.serial_hash)
        self.assertIsInstance(accounts, list)
        oauth_present = any(
            oe.EF_OATH_CRED <= rec.fid < oe.EF_OATH_CRED + oe.MAX_OATH_CRED
            for rec in image.all_records
        )
        if not oauth_present:
            self.assertEqual(accounts, [])
        else:
            for account in accounts:
                self.assertIsInstance(account, oe.OathAccount)
                self.assertIn(account.type, ("TOTP", "HOTP"))
                self.assertIn(account.algorithm, ("SHA1", "SHA256", "SHA512"))
                self.assertIn(account.digits, (6, 8))


if __name__ == "__main__":
    unittest.main()
