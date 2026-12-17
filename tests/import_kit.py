"""跨设备凭据导入测试用的合成 fixture（固定非真实值）。

本模块提供稳定的测试 API，不依赖真实设备、真实备份或网络：

- ``build_old_device()``：旧设备（不同 UID/PIN/keydev），包含
  一个原生 resident passkey（slot 0）、一个已导入 resident passkey（slot 1）
  以及 OATH TOTP + HOTP 账户；
- ``build_target_device()``：新目标设备（另一组 UID/PIN/keydev），包含
  已有 resident passkey 与已有 OATH 账户；
- 辅助函数 ``make_ef_pin_payload`` / ``make_ef_keydev_payload`` /
  ``make_ef_oath_code_payload`` 便于构造或篡改测试记录。

fixture 复用 ``tests/synth.py`` 与 ``tests/container_kit.py`` 独立构造
Flash 镜像和容器，不调用被测 ``credential_source`` 模块。
"""
from __future__ import annotations

import base64
import hashlib
import struct
import urllib.parse
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from picokey_tools import flash_crypto as fc

try:  # unittest discover -s tests
    from synth import (
        build_phymarker,
        make_flash_image,
    )
    from container_kit import (
        CRED_PROTO_25,
        CRED_PROTO_26,
        OBJECT_CLIENT_ID,
        OBJECT_CREDENTIAL,
        OBJECT_METADATA,
        OBJECT_PRIVATE_KEY,
        OBJECT_PUBLIC_KEY,
        OBJECT_RP_ID_HASH,
        OBJECT_STATE,
        build_credential_envelope,
        build_imported_metadata_map,
        build_native_metadata_map,
        build_resident_container,
        encode_cbor,
        resident_marker,
        resident_manifest_fid,
        resident_record_fid,
    )
except ImportError:  # pragma: no cover
    from tests.synth import (
        build_phymarker,
        make_flash_image,
    )
    from tests.container_kit import (
        CRED_PROTO_25,
        CRED_PROTO_26,
        OBJECT_CLIENT_ID,
        OBJECT_CREDENTIAL,
        OBJECT_METADATA,
        OBJECT_PRIVATE_KEY,
        OBJECT_PUBLIC_KEY,
        OBJECT_RP_ID_HASH,
        OBJECT_STATE,
        build_credential_envelope,
        build_imported_metadata_map,
        build_native_metadata_map,
        build_resident_container,
        encode_cbor,
        resident_marker,
        resident_manifest_fid,
        resident_record_fid,
    )

# ---- 固定合成设备参数（全部非真实值） ----
OLD_UID = bytes.fromhex("a1b2c3d4e5f60718")
OLD_SERIAL_HASH = hashlib.sha256(OLD_UID).digest()
OLD_PIN = "old-synth-pin-2468"
OLD_WRONG_PIN = "old-wrong-pin-0000"
OLD_KEYDEV = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)
OLD_KBASE = fc.derive_kbase(OLD_SERIAL_HASH)

TARGET_UID = bytes.fromhex("0f1e2d3c4b5a6978")
TARGET_SERIAL_HASH = hashlib.sha256(TARGET_UID).digest()
TARGET_PIN = "target-synth-pin-1357"
TARGET_WRONG_PIN = "target-wrong-pin-9999"
TARGET_KEYDEV = bytes.fromhex(
    "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
)
TARGET_KBASE = fc.derive_kbase(TARGET_SERIAL_HASH)

# ---- 固定 FID ----
EF_PIN = 0x1080
EF_KEY_DEV = 0xCC00
EF_OATH_CRED = 0xBA00
EF_OATH_CODE = 0xBAFF
EF_OTP_PIN = 0x10A0

# ---- OATH 常量（测试侧独立定义） ----
OATH_TYPE_TOTP = 0x20
OATH_TYPE_HOTP = 0x10
OATH_ALG_SHA1 = 0x01
OATH_ALG_SHA256 = 0x02
OATH_ALG_SHA512 = 0x03
OATH_PROP_TOUCH = 0x02
TAG_NAME = 0x71
TAG_KEY = 0x73
TAG_PROPERTY = 0x78
TAG_IMF = 0x7A

# ---- 合成凭据参数 ----
NATIVE_RP_ID = "old-native.synth.example"
IMPORTED_RP_ID = "old-imported.synth.example"
TARGET_RP_ID = "target-existing.synth.example"

OLD_NATIVE_CREDENTIAL_ID_ENVELOPE = None  # 由 envelope 生成

OLD_TOTP_NAME = "Old Synth TOTP:alice@synth.example"
OLD_TOTP_SECRET = bytes.fromhex("3132333435363738393031323334353637383930")
OLD_HOTP_NAME = "Old Synth HOTP:bob@synth.example"
OLD_HOTP_SECRET = bytes.fromhex("0a0b0c0d0e0f101112131415161718191a1b1c1d")
TARGET_OATH_NAME = "Target Existing OATH:carol@synth.example"
TARGET_OATH_SECRET = bytes.fromhex("202122232425262728292a2b2c2d2e2f30313233")

IMPORTED_CREDENTIAL_ID = bytes(range(0xD0, 0xF0))  # 32 字节
IMPORTED_RESIDENT_ID = (
    bytes.fromhex("a0a1a2a3")
    + CRED_PROTO_26
    + bytes(range(0x10, 0x10 + 34))
)  # 42 字节，偏移 4 为 2.6 协议标识
IMPORTED_PRIVATE_SCALAR = bytes.fromhex(
    "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"
)
IMPORTED_PRIVATE_RAW = IMPORTED_PRIVATE_SCALAR.lstrip(b"\x00") or b"\x00"
IMPORTED_BOARD_CREATION = 2222
IMPORTED_RTC_CREATION = 3333
IMPORTED_EXPIRATION = 1700000000

NATIVE_BOARD_CREATION = 1111
NATIVE_CRED_BLOB = b"old-native-cred-blob"
IMPORTED_CRED_BLOB = b"old-imported-cred-blob"

CURVE_SPECS = {
    "P-256": (1, -7, ec.SECP256R1(), 32),
    "P-384": (2, -35, ec.SECP384R1(), 48),
    "P-521": (3, -36, ec.SECP521R1(), 66),
    "P-256K1": (8, -47, ec.SECP256K1(), 32),
}


@dataclass(frozen=True)
class SyntheticDeviceFixture:
    """一组完整的合成设备 fixture（镜像 + 期望 JSON 字段）。"""

    name: str
    uid: bytes
    serial_hash: bytes
    pin: str
    wrong_pin: str
    keydev: bytes
    kbase: bytes
    image: bytes
    records: tuple[tuple[int, bytes], ...]
    resident_credentials: tuple[dict[str, Any], ...]
    oath_accounts: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...] = ()

    def json_payload(self) -> dict[str, Any]:
        """返回与 ``picokey-flash-extract/1`` 结构一致的 JSON 对象。"""
        return {
            "schema": "picokey-flash-extract/1",
            "device": {
                "serial_uid": self.uid.hex(),
                "serial_hash": self.serial_hash.hex(),
                "pin_retries": 8,
                "keydev_format": "0x03",
            },
            "resident_credentials": [dict(item) for item in self.resident_credentials],
            "oath_accounts": [dict(item) for item in self.oath_accounts],
            "warnings": list(self.warnings),
        }


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        lh = bytes([n])
    elif n < 0x100:
        lh = bytes([0x81, n])
    else:
        lh = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + lh + value


def make_ef_pin_payload(
    pin: str, serial_hash: bytes, *, retries: int = 8
) -> bytes:
    pin16 = fc.pin_digest16(pin)
    verifier = fc.pin_derive_verifier(pin16, serial_hash)
    return bytes([retries & 0x7F, len(pin.encode("utf-8")) & 0xFF, 0x01]) + verifier


def make_ef_keydev_payload(
    pin: str,
    keydev: bytes,
    serial_hash: bytes,
    *,
    kbase: Optional[bytes] = None,
) -> bytes:
    if len(keydev) != 32:
        raise ValueError("keydev 必须为 32 字节")
    kb = fc.derive_kbase(serial_hash) if kbase is None else bytes(kbase)
    session_pin = fc.derive_session_pin(pin, serial_hash)
    encryptor = Cipher(algorithms.AES(kb), modes.CBC(serial_hash[:16])).encryptor()
    cbc = encryptor.update(bytes(keydev)) + encryptor.finalize()
    sealed = fc.encrypt_with_aad(
        session_pin, cbc, fc.PIN_KDF_V2, serial_hash, nonce=b"\x00" * 12
    )
    payload = b"\x03" + sealed
    if len(payload) != 61:  # pragma: no cover
        raise AssertionError("EF_KEY_DEV payload 长度异常")
    return payload


def make_ef_oath_code_payload(
    access_code: str,
    serial_hash: bytes,
    *,
    algorithm_id: int = 1,
) -> bytes:
    """构造 ``OATH\\x01`` + AES-GCM V2 包装的 ``[algo_id] + code``。"""
    key = fc.derive_oath_key(serial_hash)
    plaintext = bytes([algorithm_id & 0xFF]) + access_code.encode("utf-8")
    sealed = fc.encrypt_with_aad(
        key, plaintext, fc.PIN_KDF_V2, serial_hash, nonce=b"\x00" * 12
    )
    return b"OATH\x01" + sealed


def _oath_type_byte(account_type: str, algorithm: str) -> int:
    type_bits = {
        "TOTP": OATH_TYPE_TOTP,
        "HOTP": OATH_TYPE_HOTP,
    }.get(account_type)
    if type_bits is None:
        raise ValueError("不支持的 OATH 类型")
    alg_bits = {
        "SHA1": OATH_ALG_SHA1,
        "SHA256": OATH_ALG_SHA256,
        "SHA512": OATH_ALG_SHA512,
    }.get(algorithm)
    if alg_bits is None:
        raise ValueError("不支持的 OATH 算法")
    return type_bits | alg_bits


def build_oath_tlv_payload(
    *,
    name: str,
    account_type: str,
    algorithm: str,
    digits: int,
    secret: bytes,
    counter: Optional[int] = None,
    touch_required: bool = False,
) -> bytes:
    """构造旧式 TLV OATH 凭据记录 payload。"""
    key_plain = bytes([_oath_type_byte(account_type, algorithm), int(digits)]) + bytes(
        secret
    )
    payload = _tlv(TAG_NAME, name.encode("utf-8")) + _tlv(TAG_KEY, key_plain)
    if touch_required:
        payload += _tlv(TAG_PROPERTY, bytes([OATH_PROP_TOUCH]))
    if account_type == "HOTP":
        if counter is None:
            raise ValueError("HOTP 需要 counter")
        payload += _tlv(TAG_IMF, int(counter).to_bytes(8, "big"))
    return payload


def build_otpauth_uri(
    *,
    name: str,
    account_type: str,
    algorithm: str,
    digits: int,
    secret: bytes,
    period: Optional[int],
    counter: Optional[int],
) -> str:
    if ":" in name:
        issuer_part, account_part = name.split(":", 1)
        if issuer_part:
            issuer: Optional[str] = issuer_part
            label_quoted = (
                urllib.parse.quote(issuer_part, safe="")
                + ":"
                + urllib.parse.quote(account_part, safe="")
            )
        else:
            issuer = None
            label_quoted = urllib.parse.quote(name, safe="")
    else:
        issuer = None
        label_quoted = urllib.parse.quote(name, safe="")

    secret_b32 = base64.b32encode(bytes(secret)).decode("ascii").rstrip("=")
    params: list[tuple[str, str]] = [("secret", secret_b32)]
    if issuer is not None:
        params.append(("issuer", issuer))
    params.append(("algorithm", algorithm))
    params.append(("digits", str(digits)))
    netloc = account_type.lower()
    if netloc == "hotp":
        params.append(("counter", str(0 if counter is None else counter)))
    else:
        params.append(("period", str(30 if period is None else period)))
    query = urllib.parse.urlencode(
        params, quote_via=urllib.parse.quote, safe=""
    )
    return f"otpauth://{netloc}/{label_quoted}?{query}"


def _cose_from_public_numbers(
    alg: int, curve: int, x: bytes, y: bytes
) -> bytes:
    return encode_cbor({1: 2, 3: alg, -1: curve, -2: bytes(x), -3: bytes(y)})


def _public_numbers_from_scalar(scalar_bytes: bytes, curve_name: str):
    curve_id, alg, crypto_curve, scalar_len = CURVE_SPECS[curve_name]
    if len(scalar_bytes) != scalar_len:
        raise ValueError("scalar 长度不匹配")
    scalar_int = int.from_bytes(scalar_bytes, "big")
    key = ec.derive_private_key(scalar_int, crypto_curve)
    nums = key.public_key().public_numbers()
    x = nums.x.to_bytes(scalar_len, "big")
    y = nums.y.to_bytes(scalar_len, "big")
    return curve_id, alg, key, x, y


def _scalar_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _build_native_resident(
    *,
    uid: bytes,
    serial_hash: bytes,
    keydev: bytes,
    kbase: bytes,
    slot: int,
    rp_id: str,
    user_id: bytes,
    user_name: str,
    user_display_name: str,
    cred_protect: int = 1,
    cred_blob: Optional[bytes] = None,
    hmac_secret: bool = False,
    large_blob_key: bool = False,
    third_party_payment: bool = False,
    use_sign_count: bool = False,
    board_creation: int = 0,
    opts_rk: Optional[bool] = True,
) -> tuple[Any, dict[str, Any]]:
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    meta_map = build_native_metadata_map(
        rp_id=rp_id,
        rp_id_hash=rp_hash,
        user_id=user_id,
        user_name=user_name,
        user_display_name=user_display_name,
        alg=-7,
        curve=1,
        cred_protect=cred_protect,
        cred_blob=cred_blob,
        hmac_secret=hmac_secret,
        large_blob_key=large_blob_key,
        third_party_payment=third_party_payment,
        use_sign_count=use_sign_count,
        board_creation=board_creation,
        opts_rk=opts_rk,
    )
    plaintext = encode_cbor(meta_map, indefinite_maps=True)
    envelope = build_credential_envelope(
        plaintext,
        keydev=keydev,
        rp_id_hash=rp_hash,
        proto=CRED_PROTO_25,
        iv=bytes.fromhex("1112131415161718191a1b1c"),
        silent_tag=bytes.fromhex("2122232425262728292a2b2c2d2e2f30"),
    )
    resident_id = fc.derive_resident_id(envelope, uid)
    derived = fc.derive_private_key(
        keydev, resident_id, 1, key_seed_is_stable=True
    )
    cose = _cose_from_public_numbers(
        -7, 1, derived.public_key_x, derived.public_key_y
    )
    state = bytes([0, 0]) + struct.pack(">I", 0)
    client_id = resident_id + bytes([1]) + b"\x00" * 16
    objects = {
        OBJECT_RP_ID_HASH: rp_hash,
        OBJECT_CLIENT_ID: client_id,
        OBJECT_CREDENTIAL: envelope,
        OBJECT_PUBLIC_KEY: cose,
        OBJECT_STATE: state,
    }
    bundle = build_resident_container(
        slot,
        manifest_root=kbase,
        public_root=kbase,
        secret_root=keydev,
        objects=objects,
        generation=1,
    )
    expected: dict[str, Any] = {
        "slot": slot,
        "rp_id": rp_id,
        "rp_id_hash": rp_hash.hex(),
        "user_id_hex": bytes(user_id).hex(),
        "user_name": user_name,
        "user_display_name": user_display_name,
        "credential_id_hex": envelope.hex(),
        "credential_id_b64url": base64.urlsafe_b64encode(envelope)
        .decode("ascii")
        .rstrip("="),
        "resident_id_hex": resident_id.hex(),
        "alg": -7,
        "alg_name": "ES256",
        "curve": 1,
        "curve_name": "P-256",
        "public_key_cose_hex": cose.hex(),
        "private_key_hex": derived.scalar.hex(),
        "private_key_pem": derived.private_key_pem,
        "private_key_encoding": "scalar",
        "cred_protect": cred_protect,
        "cred_blob_hex": None if cred_blob is None else bytes(cred_blob).hex(),
        "hmac_secret": bool(hmac_secret),
        "large_blob_key_hex": (
            fc.derive_large_blob_key(resident_id, keydev).hex()
            if large_blob_key
            else None
        ),
        "third_party_payment": bool(third_party_payment),
        "use_sign_count": bool(use_sign_count),
        "imported": False,
        "status": 0,
        "status_name": "active",
        "properties": 0,
        "expiration": 0,
        "board_creation": int(board_creation),
        "rtc_creation": None,
        "opts_rk": opts_rk,
        "hmac_secret_key_hex": (
            fc.derive_hmac_secret_key(resident_id, keydev).hex()
            if hmac_secret
            else None
        ),
        "large_blob_key_enabled": bool(large_blob_key),
        "public_key_kty": 2,
        "public_key_alg": -7,
        "public_key_crv": 1,
        "public_key_x_hex": derived.public_key_x.hex(),
        "public_key_y_hex": derived.public_key_y.hex(),
    }
    # 镜像中存储的 native metadata 由 envelope 决定；expected 与提取结果对齐。
    del plaintext, meta_map, state, client_id
    return bundle, expected


def _build_imported_resident(
    *,
    keydev: bytes,
    kbase: bytes,
    slot: int,
    rp_id: str,
    credential_id: bytes,
    resident_id: bytes,
    private_scalar: bytes,
    user_id: bytes,
    user_name: str,
    user_display_name: str,
    cred_protect: int = 1,
    cred_blob: Optional[bytes] = None,
    hmac_secret: bool = False,
    large_blob_key: bool = False,
    third_party_payment: bool = False,
    use_sign_count: bool = False,
    board_creation: int = 0,
    rtc_creation: Optional[int] = None,
    opts_rk: Optional[bool] = True,
    expiration: int = 0,
    status: int = 0,
) -> tuple[Any, dict[str, Any]]:
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    raw_private = bytes(private_scalar)
    curve_id, alg, key, x, y = _public_numbers_from_scalar(
        raw_private, "P-256"
    )
    # 容器中允许原始私钥短于标量长度（左补零后等价）。
    stored_private = raw_private.lstrip(b"\x00") or b"\x00"
    cose = _cose_from_public_numbers(alg, curve_id, x, y)
    metadata_cbor = encode_cbor(
        build_imported_metadata_map(
            rp_id=rp_id,
            rp_id_hash=rp_hash,
            resident_id=resident_id,
            user_id=user_id,
            user_name=user_name,
            user_display_name=user_display_name,
            alg=alg,
            curve=curve_id,
            cred_protect=cred_protect,
            cred_blob=cred_blob,
            hmac_secret=hmac_secret,
            large_blob_key=large_blob_key,
            third_party_payment=third_party_payment,
            use_sign_count=use_sign_count,
            board_creation=board_creation,
            rtc_creation=rtc_creation,
            opts_rk=opts_rk,
        ),
        indefinite_maps=True,
    )
    state = bytes([status & 0xFF, 0x01]) + struct.pack(">I", int(expiration))
    objects = {
        OBJECT_RP_ID_HASH: rp_hash,
        OBJECT_CLIENT_ID: bytes(resident_id),
        OBJECT_CREDENTIAL: bytes(credential_id),
        OBJECT_PUBLIC_KEY: cose,
        OBJECT_METADATA: metadata_cbor,
        OBJECT_PRIVATE_KEY: stored_private,
        OBJECT_STATE: state,
    }
    bundle = build_resident_container(
        slot,
        manifest_root=kbase,
        public_root=kbase,
        secret_root=keydev,
        objects=objects,
        generation=1,
    )
    key_seed = (
        bytes(resident_id)
        if fc.credential_resident_id_uses_stable_keys(bytes(resident_id))
        else bytes(credential_id)
    )
    expected: dict[str, Any] = {
        "slot": slot,
        "rp_id": rp_id,
        "rp_id_hash": rp_hash.hex(),
        "user_id_hex": bytes(user_id).hex(),
        "user_name": user_name,
        "user_display_name": user_display_name,
        "credential_id_hex": bytes(credential_id).hex(),
        "credential_id_b64url": base64.urlsafe_b64encode(bytes(credential_id))
        .decode("ascii")
        .rstrip("="),
        "resident_id_hex": bytes(resident_id).hex(),
        "alg": alg,
        "alg_name": "ES256",
        "curve": curve_id,
        "curve_name": "P-256",
        "public_key_cose_hex": cose.hex(),
        "private_key_hex": stored_private.hex(),
        "private_key_pem": _scalar_pem(key),
        "private_key_encoding": "raw",
        "cred_protect": cred_protect,
        "cred_blob_hex": None if cred_blob is None else bytes(cred_blob).hex(),
        "hmac_secret": bool(hmac_secret),
        "large_blob_key_hex": (
            fc.derive_large_blob_key(key_seed, keydev).hex()
            if large_blob_key
            else None
        ),
        "third_party_payment": bool(third_party_payment),
        "use_sign_count": bool(use_sign_count),
        "imported": True,
        "status": int(status),
        "status_name": "active" if status == 0 else "unknown",
        "properties": 0x01,
        "expiration": int(expiration),
        "board_creation": int(board_creation),
        "rtc_creation": rtc_creation,
        "opts_rk": opts_rk,
        "hmac_secret_key_hex": (
            fc.derive_hmac_secret_key(key_seed, keydev).hex()
            if hmac_secret
            else None
        ),
        "large_blob_key_enabled": bool(large_blob_key),
        "public_key_kty": 2,
        "public_key_alg": alg,
        "public_key_crv": curve_id,
        "public_key_x_hex": x.hex(),
        "public_key_y_hex": y.hex(),
    }
    del metadata_cbor, state
    return bundle, expected


def _oath_expected(
    *,
    name: str,
    account_type: str,
    algorithm: str,
    digits: int,
    secret: bytes,
    period: Optional[int],
    counter: Optional[int],
    touch_required: bool,
) -> dict[str, Any]:
    return {
        "name": name,
        "type": account_type,
        "algorithm": algorithm,
        "digits": digits,
        "secret_base32": base64.b32encode(bytes(secret))
        .decode("ascii")
        .rstrip("="),
        "secret_hex": bytes(secret).hex(),
        "period": period,
        "counter": counter,
        "touch_required": bool(touch_required),
        "uri": build_otpauth_uri(
            name=name,
            account_type=account_type,
            algorithm=algorithm,
            digits=digits,
            secret=secret,
            period=period,
            counter=counter,
        ),
    }


def build_old_device() -> SyntheticDeviceFixture:
    """构建旧设备合成 fixture（native+imported resident、TOTP+HOTP OATH）。"""
    native_bundle, native_expected = _build_native_resident(
        uid=OLD_UID,
        serial_hash=OLD_SERIAL_HASH,
        keydev=OLD_KEYDEV,
        kbase=OLD_KBASE,
        slot=0,
        rp_id=NATIVE_RP_ID,
        user_id=bytes.fromhex("0102030405060708"),
        user_name="old-native-user",
        user_display_name="Old Native User",
        cred_protect=2,
        cred_blob=NATIVE_CRED_BLOB,
        hmac_secret=True,
        large_blob_key=True,
        third_party_payment=False,
        use_sign_count=True,
        board_creation=NATIVE_BOARD_CREATION,
        opts_rk=True,
    )
    imported_bundle, imported_expected = _build_imported_resident(
        keydev=OLD_KEYDEV,
        kbase=OLD_KBASE,
        slot=1,
        rp_id=IMPORTED_RP_ID,
        credential_id=IMPORTED_CREDENTIAL_ID,
        resident_id=IMPORTED_RESIDENT_ID,
        private_scalar=IMPORTED_PRIVATE_SCALAR,
        user_id=bytes.fromhex("111213141516"),
        user_name="old-imported-user",
        user_display_name="Old Imported User",
        cred_protect=3,
        cred_blob=IMPORTED_CRED_BLOB,
        hmac_secret=False,
        large_blob_key=True,
        third_party_payment=True,
        use_sign_count=False,
        board_creation=IMPORTED_BOARD_CREATION,
        rtc_creation=IMPORTED_RTC_CREATION,
        opts_rk=False,
        expiration=IMPORTED_EXPIRATION,
        status=0,
    )

    totp_expected = _oath_expected(
        name=OLD_TOTP_NAME,
        account_type="TOTP",
        algorithm="SHA1",
        digits=6,
        secret=OLD_TOTP_SECRET,
        period=30,
        counter=None,
        touch_required=False,
    )
    hotp_expected = _oath_expected(
        name=OLD_HOTP_NAME,
        account_type="HOTP",
        algorithm="SHA256",
        digits=8,
        secret=OLD_HOTP_SECRET,
        period=None,
        counter=42,
        touch_required=True,
    )

    records: list[tuple[int, bytes]] = []
    records.extend(native_bundle.flash_records)
    records.extend(imported_bundle.flash_records)
    records.append((EF_PIN, make_ef_pin_payload(OLD_PIN, OLD_SERIAL_HASH)))
    records.append(
        (
            EF_KEY_DEV,
            make_ef_keydev_payload(
                OLD_PIN, OLD_KEYDEV, OLD_SERIAL_HASH, kbase=OLD_KBASE
            ),
        )
    )
    records.append(
        (
            EF_OATH_CRED + 0,
            build_oath_tlv_payload(
                name=OLD_TOTP_NAME,
                account_type="TOTP",
                algorithm="SHA1",
                digits=6,
                secret=OLD_TOTP_SECRET,
                touch_required=False,
            ),
        )
    )
    records.append(
        (
            EF_OATH_CRED + 1,
            build_oath_tlv_payload(
                name=OLD_HOTP_NAME,
                account_type="HOTP",
                algorithm="SHA256",
                digits=8,
                secret=OLD_HOTP_SECRET,
                counter=42,
                touch_required=True,
            ),
        )
    )
    image = make_flash_image(records, uid=OLD_UID)
    return SyntheticDeviceFixture(
        name="old-device",
        uid=OLD_UID,
        serial_hash=OLD_SERIAL_HASH,
        pin=OLD_PIN,
        wrong_pin=OLD_WRONG_PIN,
        keydev=OLD_KEYDEV,
        kbase=OLD_KBASE,
        image=image,
        records=tuple(records),
        resident_credentials=(native_expected, imported_expected),
        oath_accounts=(totp_expected, hotp_expected),
        warnings=(),
    )


def build_target_device(
    *,
    oath_access_code: Optional[str] = None,
    otp_pin_present: bool = False,
) -> SyntheticDeviceFixture:
    """构建新目标设备合成 fixture（已有 resident 与 OATH 账户）。"""
    bundle, expected = _build_native_resident(
        uid=TARGET_UID,
        serial_hash=TARGET_SERIAL_HASH,
        keydev=TARGET_KEYDEV,
        kbase=TARGET_KBASE,
        slot=0,
        rp_id=TARGET_RP_ID,
        user_id=bytes.fromhex("212223242526"),
        user_name="target-existing-user",
        user_display_name="Target Existing User",
        cred_protect=1,
        cred_blob=None,
        hmac_secret=False,
        large_blob_key=False,
        third_party_payment=False,
        use_sign_count=False,
        board_creation=4444,
        opts_rk=True,
    )
    oath_expected = _oath_expected(
        name=TARGET_OATH_NAME,
        account_type="TOTP",
        algorithm="SHA256",
        digits=6,
        secret=TARGET_OATH_SECRET,
        period=30,
        counter=None,
        touch_required=False,
    )
    records: list[tuple[int, bytes]] = []
    records.extend(bundle.flash_records)
    records.append(
        (EF_PIN, make_ef_pin_payload(TARGET_PIN, TARGET_SERIAL_HASH))
    )
    records.append(
        (
            EF_KEY_DEV,
            make_ef_keydev_payload(
                TARGET_PIN,
                TARGET_KEYDEV,
                TARGET_SERIAL_HASH,
                kbase=TARGET_KBASE,
            ),
        )
    )
    records.append(
        (
            EF_OATH_CRED + 0,
            build_oath_tlv_payload(
                name=TARGET_OATH_NAME,
                account_type="TOTP",
                algorithm="SHA256",
                digits=6,
                secret=TARGET_OATH_SECRET,
                touch_required=False,
            ),
        )
    )
    if oath_access_code is not None:
        records.append(
            (
                EF_OATH_CODE,
                make_ef_oath_code_payload(
                    oath_access_code, TARGET_SERIAL_HASH
                ),
            )
        )
    if otp_pin_present:
        records.append((EF_OTP_PIN, b"SYNTHETIC-OTP-PIN-FLAG"))
    image = make_flash_image(records, uid=TARGET_UID)
    return SyntheticDeviceFixture(
        name="target-device",
        uid=TARGET_UID,
        serial_hash=TARGET_SERIAL_HASH,
        pin=TARGET_PIN,
        wrong_pin=TARGET_WRONG_PIN,
        keydev=TARGET_KEYDEV,
        kbase=TARGET_KBASE,
        image=image,
        records=tuple(records),
        resident_credentials=(expected,),
        oath_accounts=(oath_expected,),
        warnings=(),
    )


__all__ = [
    "EF_PIN",
    "EF_KEY_DEV",
    "EF_OATH_CRED",
    "EF_OATH_CODE",
    "EF_OTP_PIN",
    "TAG_NAME",
    "TAG_KEY",
    "TAG_PROPERTY",
    "TAG_IMF",
    "OLD_UID",
    "OLD_SERIAL_HASH",
    "OLD_PIN",
    "OLD_WRONG_PIN",
    "OLD_KEYDEV",
    "OLD_KBASE",
    "TARGET_UID",
    "TARGET_SERIAL_HASH",
    "TARGET_PIN",
    "TARGET_WRONG_PIN",
    "TARGET_KEYDEV",
    "TARGET_KBASE",
    "NATIVE_RP_ID",
    "IMPORTED_RP_ID",
    "TARGET_RP_ID",
    "OLD_TOTP_NAME",
    "OLD_TOTP_SECRET",
    "OLD_HOTP_NAME",
    "OLD_HOTP_SECRET",
    "TARGET_OATH_NAME",
    "TARGET_OATH_SECRET",
    "IMPORTED_CREDENTIAL_ID",
    "IMPORTED_RESIDENT_ID",
    "IMPORTED_PRIVATE_SCALAR",
    "IMPORTED_PRIVATE_RAW",
    "IMPORTED_BOARD_CREATION",
    "IMPORTED_RTC_CREATION",
    "IMPORTED_EXPIRATION",
    "NATIVE_BOARD_CREATION",
    "NATIVE_CRED_BLOB",
    "IMPORTED_CRED_BLOB",
    "CURVE_SPECS",
    "SyntheticDeviceFixture",
    "build_old_device",
    "build_target_device",
    "make_ef_pin_payload",
    "make_ef_keydev_payload",
    "make_ef_oath_code_payload",
    "build_oath_tlv_payload",
    "build_otpauth_uri",
    "build_phymarker",
    "make_flash_image",
    "resident_marker",
    "resident_manifest_fid",
    "resident_record_fid",
]
