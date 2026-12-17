"""Pico FIDO 8.2 离线备份密码学原语。

本模块提供纯函数形式的 KDF、PIN 校验、keydev/OATH 解密以及凭据派生，
不依赖全局状态，不打印任何中间值。所有密钥/材料均由调用方显式传入。

上游常量与派生顺序核对来源（只读参考，Pico FIDO v8.2 / Pico Keys SDK）：

- ``pico-fido`` ``src/fido/credential.h``：

  - ``CRED_PROTO_LEN = 4``，``CRED_IV_LEN = 12``，``CRED_TAG_LEN = 16``，
    ``CRED_SILENT_TAG_LEN = 16``，``CRED_SILENT_HMAC_LEN = 32``；
  - ``CRED_CIPHERTEXT_OFFSET = 16``，
    ``CRED_ENVELOPE_OVERHEAD = 32``（proto+iv+tag），
    ``CRED_SILENT_ENVELOPE_OVERHEAD = 48``（再加 silent tag）；
  - 协议标识：``CRED_PROTO_21_S = f1 d0 02 01``、
    ``CRED_PROTO_22_S = f1 d0 02 02``、``CRED_PROTO_23_S = f1 d0 02 03``、
    ``CRED_PROTO_RP_S = f1 d0 02 04``、``CRED_PROTO_25_S = f1 d0 02 05``、
    ``CRED_PROTO_26_S = f1 d0 02 06``；固件默认 ``CRED_PROTO = CRED_PROTO_25_S``；
  - ``CRED_PROTO_RESIDENT = CRED_PROTO_26_S``，``CRED_PROTO_RESIDENT_LEN = 4``，
    ``CRED_RESIDENT_HEADER_LEN = 10``，``CRED_RESIDENT_LEN = 42``，
    ``CRED_RESIDENT_SILENT_VERSION = 1``，
    ``CRED_RESIDENT_SILENT_VERSION_OFFSET = 42``，
    ``CRED_RESIDENT_SILENT_TAG_OFFSET = 43``，
    ``CRED_RESIDENT_RECORD_LEN = 59``。

- ``pico-fido`` ``src/fido/fido.h``：

  - ``KEY_PATH_LEN = 32``，``KEY_PATH_ENTRIES = 8``，``RP_ID_HASH_LEN = 32``；
  - 曲线常量：``P256=1``、``P384=2``、``P521=3``、``X25519=4``、``X448=5``、
    ``ED25519=6``、``ED448=7``、``P256K1=8``、``BP256R1=9``、``BP384R1=10``、
    ``BP512R1=11``；
  - 算法常量：``ES256=-7``、``EdDSA=-8``、``ED25519=-19``、``ES384=-35``、
    ``ES512=-36``、``ES256K=-47`` 等；
  - ``PIN_RETRY_COUNT_MASK = 0x7f``，``PIN_RETRY_POWER_CYCLE = 0x80``。

- ``pico-keys-sdk`` ``src/crypto_utils.c`` / ``src/crypto_utils.h``：
  HKDF-SHA256、PIN verifier/session/kenc/kenc2、AES-256-GCM
  ``[nonce(12)|ciphertext|tag(16)]``（AAD=``serial_hash``）、AES-256-CBC
  keydev 解密（key=``kbase``，iv=``serial_hash[:16]``）、旧格式
  ``double_hash_pin``/``hash_multi``。

- ``pico-fido`` ``src/fido/fido.c``：``load_keydev``、``fido_load_key``、
  ``derive_key``（HKDF-SHA512，salt=每个 little-endian word，ikm=state[:32]，
  info=state[32:64]，输出 67 字节；上游 C 代码中 okm 与 info 内存重叠，
  本模块忠实复现该行为以保证 P-521 最后 3 字节一致）。

- ``pico-fido`` ``src/fido/credential_82.c``：ChaCha20-Poly1305 envelope、
  ``credential_derive_chacha_key``、``credential_derive_large_blob_key``、
  ``credential_derive_hmac_key``、``credential_derive_resident``。

- ``pico-fido`` ``src/fido/oath.c``：``oath_derive_key``、
  ``OATH\\x01`` + AES-GCM V2 的 secure key 布局。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from typing import Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

# ---- PIN / EF_PIN 常量（cbor_client_pin.c、fido.h） ----
PIN_LEGACY_DATA_LEN = 34
PIN_DATA_LEN = 35
MAX_PIN_RETRIES = 8
PIN_RETRY_COUNT_MASK = 0x7F
PIN_RETRY_POWER_CYCLE = 0x80

PIN_KDF_V1 = 1
PIN_KDF_V2 = 2

# ---- credential.h 常量 ----
CRED_PROTO_LEN = 4
CRED_IV_LEN = 12
CRED_TAG_LEN = 16
CRED_SILENT_HMAC_LEN = 32
CRED_SILENT_TAG_LEN = 16
CRED_CIPHERTEXT_OFFSET = CRED_PROTO_LEN + CRED_IV_LEN
CRED_ENVELOPE_OVERHEAD = CRED_CIPHERTEXT_OFFSET + CRED_TAG_LEN
CRED_SILENT_ENVELOPE_OVERHEAD = CRED_ENVELOPE_OVERHEAD + CRED_SILENT_TAG_LEN

CRED_PROTO_21 = b"\xf1\xd0\x02\x01"
CRED_PROTO_22 = b"\xf1\xd0\x02\x02"
CRED_PROTO_23 = b"\xf1\xd0\x02\x03"
CRED_PROTO_RP = b"\xf1\xd0\x02\x04"
CRED_PROTO_25 = b"\xf1\xd0\x02\x05"
CRED_PROTO_26 = b"\xf1\xd0\x02\x06"
CRED_PROTO = CRED_PROTO_25

CRED_PROTO_RESIDENT = CRED_PROTO_26
CRED_PROTO_RESIDENT_LEN = 4
CRED_RESIDENT_HEADER_LEN = CRED_PROTO_RESIDENT_LEN + 6
CRED_RESIDENT_LEN = CRED_RESIDENT_HEADER_LEN + 32
CRED_RESIDENT_SILENT_VERSION = 1
CRED_RESIDENT_SILENT_VERSION_OFFSET = CRED_RESIDENT_LEN
CRED_RESIDENT_SILENT_TAG_OFFSET = CRED_RESIDENT_SILENT_VERSION_OFFSET + 1
CRED_RESIDENT_RECORD_LEN = CRED_RESIDENT_SILENT_TAG_OFFSET + CRED_SILENT_TAG_LEN

# ---- fido.h 常量 ----
KEY_PATH_LEN = 32
KEY_PATH_ENTRIES = KEY_PATH_LEN // 4
RP_ID_HASH_LEN = 32
SHA256_DIGEST_LENGTH = 32

# ---- fido.h 曲线常量 ----
FIDO2_CURVE_P256 = 1
FIDO2_CURVE_P384 = 2
FIDO2_CURVE_P521 = 3
FIDO2_CURVE_X25519 = 4
FIDO2_CURVE_X448 = 5
FIDO2_CURVE_ED25519 = 6
FIDO2_CURVE_ED448 = 7
FIDO2_CURVE_P256K1 = 8
FIDO2_CURVE_BP256R1 = 9
FIDO2_CURVE_BP384R1 = 10
FIDO2_CURVE_BP512R1 = 11

# ---- fido.h 算法常量 ----
FIDO2_ALG_ES256 = -7
FIDO2_ALG_EDDSA = -8
FIDO2_ALG_ED25519 = -19
FIDO2_ALG_ES384 = -35
FIDO2_ALG_ES512 = -36
FIDO2_ALG_ES256K = -47
FIDO2_ALG_ED448 = -53
FIDO2_ALG_RS256 = -257

# ---- OATH 常量（oath.c） ----
OATH_SECURE_KEY_MAGIC = b"OATH"
OATH_SECURE_KEY_VERSION = 1
OATH_SECURE_KEY_OVERHEAD = len(OATH_SECURE_KEY_MAGIC) + 1 + 12 + 16  # 33

# 固件调用 mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)，长度 12 包含字面量结尾
# NUL，实际 info 为 12 字节 b"DEVICE/ROOT\x00"；不可去掉结尾 \x00。
_HKDF_INFO_DEVICE_ROOT = b"DEVICE/ROOT\x00"
_HKDF_SALT_NO_OTP = b"NO-OTP"
_HKDF_INFO_PIN_VERIFY = b"PIN/VERIFY"
_HKDF_INFO_PIN_TOKEN = b"PIN/TOKEN"
_HKDF_INFO_PIN_ENC = b"PIN/ENC"
_HKDF_INFO_PIN_ENC2 = b"PIN/ENC2"
_HKDF_INFO_OATH_KEYS = b"OATH/KEYS"

_SLIP22 = b"SLIP-0022"
_CHACHA_FINAL_INFO = b"Encryption key"
_LARGE_BLOB_INFO = b"largeBlobKey"
_HMAC_SECRET_INFO = b"hmac-secret"
_RESIDENT_INFO = b"resident"

_FIRST_KEY_PATH_WORD = 0x80000000 | 10022  # fido_load_key()


class FlashCryptoError(ValueError):
    """密码学原语错误基类（错误信息不包含 PIN / 密钥 / 密文）。"""


class CryptoError(FlashCryptoError):
    """通用解密、校验或格式错误。"""


class InvalidPinError(FlashCryptoError):
    """PIN 验证失败，或会话密钥无法解开 PIN 包装的 keydev。"""


class UnsupportedPinFormat(FlashCryptoError):
    """不支持的 EF_PIN 格式。"""


class UnsupportedCurveError(FlashCryptoError):
    """不支持的椭圆曲线。"""


@dataclass(frozen=True)
class PinInfo:
    """从 EF_PIN payload 解析出的非敏感元信息。"""

    retries: int
    power_cycle_locked: bool
    pin_length: int
    legacy: bool
    format_version: int


@dataclass(frozen=True)
class DecryptedCredentialEnvelope:
    """CTAP credential envelope 解密结果。

    - ``credential_id``：完整 envelope 原始字节；
    - ``plaintext``：解密后的 CBOR map 字节；
    - ``proto_prefix``：envelope 前 4 字节协议标识；
    - ``proto_version``：对应 ``cred_proto_t`` 枚举值（0x01/0x02/0x05）；
    - ``has_silent_tag``：2.2/2.5 格式包含末尾 16 字节 silent tag；
    - ``silent_tag``：silent tag（若存在）；
    - ``is_resident``：envelope 协议标识本身不代表 resident id；
      resident id 请使用 ``credential_is_resident`` / ``derive_resident_id``。
    """

    credential_id: bytes
    plaintext: bytes
    proto_prefix: bytes
    proto_version: int
    has_silent_tag: bool
    silent_tag: Optional[bytes]
    is_resident: bool = False


@dataclass(frozen=True)
class DerivedPrivateKey:
    """原生凭据确定性派生出的 EC 私钥材料。"""

    curve: int
    curve_name: str
    scalar: bytes
    private_key_pem: str
    public_key_uncompressed: bytes
    public_key_x: bytes
    public_key_y: bytes
    key_seed_is_stable: bool = False


def _to_bytes(data: Union[bytes, bytearray, memoryview], name: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} 必须是 bytes/bytearray/memoryview")


def _zero(buf: Union[bytearray, memoryview, None]) -> None:
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _require_len(data: bytes, expected: int, name: str) -> None:
    if len(data) != expected:
        raise CryptoError(f"{name} 长度必须为 {expected} 字节")


def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def _hmac_sha512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def _hkdf_sha256(ikm: bytes, salt: Optional[bytes], info: bytes, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None if salt is None else bytes(salt),
        info=bytes(info),
    ).derive(bytes(ikm))


# ---------------------------------------------------------------------------
# PIN / KDF
# ---------------------------------------------------------------------------
def derive_kbase(serial_hash: bytes) -> bytes:
    """``derive_kbase``：RP2040 无 OTP，HKDF(salt="NO-OTP", ikm=serial_hash, info=b"DEVICE/ROOT\\x00")。

    固件调用 ``mbedtls_hkdf(..., "DEVICE/ROOT", 12, ...)``，长度 12 包含
    字面量结尾 NUL，因此 info 是 12 字节而非 11 字节，禁止去掉 ``\\x00``。
    """
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    return _hkdf_sha256(sh, _HKDF_SALT_NO_OTP, _HKDF_INFO_DEVICE_ROOT, 32)


def pin_digest16(pin: Union[str, bytes, bytearray, memoryview]) -> bytes:
    """CTAP pinHash 的 16 字节前缀：SHA256(UTF-8(pin))[:16]。"""
    if isinstance(pin, str):
        raw = pin.encode("utf-8")
    elif isinstance(pin, (bytes, bytearray, memoryview)):
        raw = bytes(pin)
    else:
        raise TypeError("pin 必须是 str 或 bytes")
    return hashlib.sha256(raw).digest()[:16]


def derive_kver(pin16: bytes, kbase: bytes) -> bytes:
    """HMAC-SHA256(key=kbase, msg=pin16)。"""
    p = _to_bytes(pin16, "pin16")
    kb = _to_bytes(kbase, "kbase")
    _require_len(p, 16, "pin16")
    _require_len(kb, 32, "kbase")
    return _hmac_sha256(kb, p)


def pin_derive_verifier(pin16: bytes, serial_hash: bytes) -> bytes:
    """HKDF(salt=serial_hash, ikm=HMAC(kbase, pin16), info="PIN/VERIFY", len=32)。"""
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    p = _to_bytes(pin16, "pin16")
    _require_len(p, 16, "pin16")
    kbase = bytearray(derive_kbase(sh))
    try:
        kver = bytearray(derive_kver(p, bytes(kbase)))
    finally:
        _zero(kbase)
    try:
        return _hkdf_sha256(bytes(kver), sh, _HKDF_INFO_PIN_VERIFY, 32)
    finally:
        _zero(kver)


def pin_derive_session(pin16: bytes, serial_hash: bytes) -> bytes:
    """HKDF(salt=serial_hash, ikm=HMAC(kbase, pin16), info="PIN/TOKEN", len=32)。"""
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    p = _to_bytes(pin16, "pin16")
    _require_len(p, 16, "pin16")
    kbase = bytearray(derive_kbase(sh))
    try:
        kver = bytearray(derive_kver(p, bytes(kbase)))
    finally:
        _zero(kbase)
    try:
        return _hkdf_sha256(bytes(kver), sh, _HKDF_INFO_PIN_TOKEN, 32)
    finally:
        _zero(kver)


# 计划中使用的别名。
derive_pin16_session = pin_derive_session


def derive_session_pin(pin: Union[str, bytes, bytearray, memoryview], serial_hash: bytes) -> bytes:
    """从原始 PIN 直接派生 session_pin（即 PIN/TOKEN HKDF 输出）。"""
    return pin_derive_session(pin_digest16(pin), serial_hash)


def pin_derive_kenc(pin_token: bytes, serial_hash: bytes) -> bytes:
    """V1：HKDF(salt=serial_hash, ikm=pin_token, info="PIN/ENC", len=32)。"""
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    token = _to_bytes(pin_token, "pin_token")
    _require_len(token, 32, "pin_token")
    return _hkdf_sha256(token, sh, _HKDF_INFO_PIN_ENC, 32)


def pin_derive_kenc2(key: bytes, serial_hash: bytes) -> bytes:
    """V2：HKDF(salt=serial_hash, ikm=kbase || key, info="PIN/ENC2", len=32)。"""
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    k = _to_bytes(key, "key")
    _require_len(k, 32, "key")
    kbase = bytearray(derive_kbase(sh))
    try:
        ikm = bytes(kbase) + k
        return _hkdf_sha256(ikm, sh, _HKDF_INFO_PIN_ENC2, 32)
    finally:
        _zero(kbase)


def _hash_multi(data: bytes, serial_uid: bytes) -> bytes:
    """crypto_utils.c ``hash_multi``：SHA256(uid || data 重复/截断至 256 字节)。"""
    if not data:
        return b"\x00" * 32
    uid = _to_bytes(serial_uid, "serial_uid")
    _require_len(uid, 8, "serial_uid")
    h = hashlib.sha256()
    h.update(uid)
    remaining = 256
    while remaining > len(data):
        h.update(data)
        remaining -= len(data)
    if remaining > 0:
        h.update(data[:remaining])
    return h.digest()


def double_hash_pin(pin16: bytes, serial_uid: bytes) -> bytes:
    """旧格式 EF_PIN 的 ``double_hash_pin``（需要 8 字节设备 UID）。"""
    p = _to_bytes(pin16, "pin16")
    _require_len(p, 16, "pin16")
    uid = _to_bytes(serial_uid, "serial_uid")
    _require_len(uid, 8, "serial_uid")
    o1 = bytearray(_hash_multi(p, uid))
    for i in range(len(o1)):
        o1[i] ^= p[i % len(p)]
    return _hash_multi(bytes(o1), uid)


def parse_pin_payload(ef_pin_payload: bytes) -> PinInfo:
    """解析 EF_PIN payload（35 字节新格式或 34 字节旧格式）。"""
    payload = _to_bytes(ef_pin_payload, "ef_pin_payload")
    if len(payload) not in (PIN_LEGACY_DATA_LEN, PIN_DATA_LEN):
        raise UnsupportedPinFormat("EF_PIN 长度不受支持")
    flags = payload[0]
    retries = flags & PIN_RETRY_COUNT_MASK
    power_cycle_locked = bool(flags & PIN_RETRY_POWER_CYCLE)
    pin_length = payload[1]
    if len(payload) == PIN_LEGACY_DATA_LEN:
        return PinInfo(
            retries=retries,
            power_cycle_locked=power_cycle_locked,
            pin_length=pin_length,
            legacy=True,
            format_version=0,
        )
    format_version = payload[2]
    if format_version != 1:
        raise UnsupportedPinFormat("EF_PIN 新格式指示字节不受支持")
    return PinInfo(
        retries=retries,
        power_cycle_locked=power_cycle_locked,
        pin_length=pin_length,
        legacy=False,
        format_version=format_version,
    )


def verify_pin16(
    pin16: bytes,
    ef_pin_payload: bytes,
    serial_hash: bytes,
    *,
    serial_uid: Optional[bytes] = None,
) -> PinInfo:
    """用 16 字节 PIN digest 校验 EF_PIN payload；错误抛 ``InvalidPinError``。"""
    payload = _to_bytes(ef_pin_payload, "ef_pin_payload")
    info = parse_pin_payload(payload)
    p = _to_bytes(pin16, "pin16")
    _require_len(p, 16, "pin16")
    if info.legacy:
        if serial_uid is None:
            raise UnsupportedPinFormat(
                "旧格式 EF_PIN（34 字节）需要提供 8 字节设备 UID 才能校验"
            )
        expected = double_hash_pin(p, serial_uid)
        stored = payload[2:34]
    else:
        expected = pin_derive_verifier(p, serial_hash)
        stored = payload[3:35]
    if not hmac.compare_digest(expected, stored):
        raise InvalidPinError("PIN 验证失败")
    return info


def verify_pin(
    ef_pin_payload: bytes,
    pin: Union[str, bytes, bytearray, memoryview],
    serial_hash: bytes,
    *,
    serial_uid: Optional[bytes] = None,
) -> PinInfo:
    """校验 PIN；仅做常量时间比较，异常信息不含 PIN。"""
    return verify_pin16(
        pin_digest16(pin),
        ef_pin_payload,
        serial_hash,
        serial_uid=serial_uid,
    )


# ---------------------------------------------------------------------------
# AES-GCM with AAD / keydev
# ---------------------------------------------------------------------------
def _gcm_kenc(key: bytes, version: int, serial_hash: bytes) -> bytes:
    if version == PIN_KDF_V1:
        return pin_derive_kenc(key, serial_hash)
    if version == PIN_KDF_V2:
        return pin_derive_kenc2(key, serial_hash)
    raise CryptoError("不支持的 PIN KDF 版本")


def encrypt_with_aad(
    key: bytes,
    plaintext: bytes,
    version: int,
    serial_hash: bytes,
    *,
    nonce: Optional[bytes] = None,
) -> bytes:
    """AES-256-GCM 加密，输出 ``nonce(12) | ciphertext | tag(16)``，AAD=serial_hash。"""
    k = _to_bytes(key, "key")
    _require_len(k, 32, "key")
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    data = _to_bytes(plaintext, "plaintext")
    kenc = bytearray(_gcm_kenc(k, version, sh))
    try:
        if nonce is None:
            n = os.urandom(CRED_IV_LEN)
        else:
            n = _to_bytes(nonce, "nonce")
            _require_len(n, CRED_IV_LEN, "nonce")
        sealed = AESGCM(bytes(kenc)).encrypt(n, data, sh)
        return n + sealed
    finally:
        _zero(kenc)


def decrypt_with_aad(
    key: bytes,
    blob: bytes,
    version: int,
    serial_hash: bytes,
) -> bytes:
    """解密 ``nonce(12) | ciphertext | tag(16)``（AAD=serial_hash）。"""
    k = _to_bytes(key, "key")
    _require_len(k, 32, "key")
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    raw = _to_bytes(blob, "blob")
    if len(raw) < CRED_IV_LEN + CRED_TAG_LEN:
        raise CryptoError("密文长度不足")
    kenc = bytearray(_gcm_kenc(k, version, sh))
    try:
        nonce = raw[:CRED_IV_LEN]
        sealed = raw[CRED_IV_LEN:]
        try:
            return AESGCM(bytes(kenc)).decrypt(nonce, sealed, sh)
        except InvalidTag:
            raise CryptoError("AES-GCM 解密/校验失败（PIN 错误或数据损坏）") from None
    finally:
        _zero(kenc)


def _aes256_cbc_decrypt_nopad(key: bytes, iv: bytes, data: bytes) -> bytes:
    _require_len(key, 32, "key")
    _require_len(iv, 16, "iv")
    if len(data) % 16 != 0:
        raise CryptoError("AES-CBC 数据长度无效")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def derive_keydev(
    ef_keydev_payload: bytes,
    session_pin: Optional[bytes],
    serial_hash: bytes,
) -> bytes:
    """解密 EF_KEY_DEV payload，返回 32 字节 keydev。

    支持格式：

    - 32 字节：无 OTP（RP2040）时直接作为 keydev；
    - 33 字节：``0x01 + AES-CBC(kbase, iv=serial_hash[:16]) 密文``；
    - 61 字节：``0x02``（GCM V1）或 ``0x03``（GCM V2），先 AES-GCM 解出
      32 字节 CBC 密文，再做 AES-256-CBC(kbase, iv=serial_hash[:16]) 解密。

    PIN 包装的 GCM 校验失败统一抛 ``InvalidPinError``，不泄漏中间值。
    """
    payload = _to_bytes(ef_keydev_payload, "ef_keydev_payload")
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")

    if len(payload) == 32:
        # RP2040 的 otp_key_1 为 NULL，load_keydev 直接使用 32 字节内容。
        return payload
    if len(payload) not in (33, 61):
        raise CryptoError("设备密钥长度不受支持")

    fmt = payload[0]
    if fmt == 0x01:
        body = payload[1:33]
    elif fmt in (0x02, 0x03):
        if len(payload) != 61:
            raise CryptoError("设备密钥格式与长度不匹配")
        if session_pin is None:
            raise InvalidPinError("设备密钥需要 PIN 会话密钥")
        sp = _to_bytes(session_pin, "session_pin")
        _require_len(sp, 32, "session_pin")
        version = PIN_KDF_V2 if fmt == 0x03 else PIN_KDF_V1
        try:
            body = decrypt_with_aad(sp, payload[1:61], version, sh)
        except CryptoError:
            raise InvalidPinError("设备密钥解密失败：PIN 错误或数据损坏") from None
    else:
        raise CryptoError("设备密钥格式不受支持")

    if len(body) != 32:
        raise CryptoError("设备密钥明文长度无效")

    kbase = bytearray(derive_kbase(sh))
    try:
        return _aes256_cbc_decrypt_nopad(bytes(kbase), sh[:16], body)
    finally:
        _zero(kbase)


# ---------------------------------------------------------------------------
# OATH
# ---------------------------------------------------------------------------
def derive_oath_key(serial_hash: bytes) -> bytes:
    """HKDF(salt=serial_hash, ikm=kbase, info="OATH/KEYS", len=32)。"""
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    kbase = bytearray(derive_kbase(sh))
    try:
        return _hkdf_sha256(bytes(kbase), sh, _HKDF_INFO_OATH_KEYS, 32)
    finally:
        _zero(kbase)


def is_secure_oath_key(blob: bytes) -> bool:
    """判断是否为 ``OATH\\x01`` + AES-GCM 包装的 secure key。"""
    raw = _to_bytes(blob, "blob")
    return (
        len(raw) > OATH_SECURE_KEY_OVERHEAD
        and raw[: len(OATH_SECURE_KEY_MAGIC)] == OATH_SECURE_KEY_MAGIC
        and raw[len(OATH_SECURE_KEY_MAGIC)] == OATH_SECURE_KEY_VERSION
    )


def decrypt_oath_key(blob: bytes, serial_hash: bytes) -> bytes:
    """解密 OATH key：secure 格式用 V2 GCM（AAD=serial_hash），否则原样返回。"""
    raw = _to_bytes(blob, "blob")
    if not is_secure_oath_key(raw):
        return raw
    sh = _to_bytes(serial_hash, "serial_hash")
    _require_len(sh, SHA256_DIGEST_LENGTH, "serial_hash")
    key = bytearray(derive_oath_key(sh))
    try:
        try:
            return decrypt_with_aad(
                bytes(key),
                raw[len(OATH_SECURE_KEY_MAGIC) + 1 :],
                PIN_KDF_V2,
                sh,
            )
        except CryptoError:
            raise CryptoError("OATH 密钥解密失败或数据损坏") from None
    finally:
        _zero(key)


# ---------------------------------------------------------------------------
# Credential envelope / 派生材料
# ---------------------------------------------------------------------------
def credential_chacha_key(keydev: bytes, proto_prefix: bytes) -> bytes:
    """ChaCha20-Poly1305 envelope key：

    HMAC-SHA256 链：keydev -> "SLIP-0022" -> proto_prefix(4B) -> "Encryption key"。
    """
    kd = _to_bytes(keydev, "keydev")
    _require_len(kd, 32, "keydev")
    prefix = _to_bytes(proto_prefix, "proto_prefix")
    if len(prefix) < CRED_PROTO_LEN:
        raise CryptoError("proto_prefix 长度不足")
    k = _hmac_sha256(kd, _SLIP22)
    k = _hmac_sha256(k, prefix[:CRED_PROTO_LEN])
    k = _hmac_sha256(k, _CHACHA_FINAL_INFO)
    return k


def decrypt_credential_envelope(
    blob: bytes,
    keydev: bytes,
    rp_id_hash: bytes,
) -> DecryptedCredentialEnvelope:
    """解密 CTAP credential envelope（ChaCha20-Poly1305，AAD=rp_id_hash）。

    协议标识处理与 ``credential_verify`` 一致：

    - 2.1：``tag`` 位于末尾，``hdr_len = 32``；
    - 2.2 / 2.5：``tag`` 在末尾 16 字节 silent tag 之前，``hdr_len = 48``。
    """
    raw = _to_bytes(blob, "blob")
    kd = _to_bytes(keydev, "keydev")
    _require_len(kd, 32, "keydev")
    rp_hash = _to_bytes(rp_id_hash, "rp_id_hash")
    _require_len(rp_hash, RP_ID_HASH_LEN, "rp_id_hash")

    if len(raw) < CRED_ENVELOPE_OVERHEAD:
        raise CryptoError("凭据 envelope 长度不足")
    proto_prefix = raw[:CRED_PROTO_LEN]
    if proto_prefix == CRED_PROTO_21:
        proto_version = 1
        hdr_len = CRED_ENVELOPE_OVERHEAD
        has_silent_tag = False
    elif proto_prefix == CRED_PROTO_22:
        proto_version = 2
        hdr_len = CRED_SILENT_ENVELOPE_OVERHEAD
        has_silent_tag = True
    elif proto_prefix == CRED_PROTO_25:
        proto_version = 5
        hdr_len = CRED_SILENT_ENVELOPE_OVERHEAD
        has_silent_tag = True
    else:
        raise CryptoError("不支持的凭据 envelope 协议标识")

    if len(raw) < hdr_len:
        raise CryptoError("凭据 envelope 长度不足")
    iv = raw[CRED_PROTO_LEN:CRED_CIPHERTEXT_OFFSET]
    tag_offset = len(raw) - CRED_TAG_LEN - (CRED_SILENT_TAG_LEN if has_silent_tag else 0)
    ciphertext = raw[CRED_CIPHERTEXT_OFFSET:tag_offset]
    tag = raw[tag_offset : tag_offset + CRED_TAG_LEN]
    silent_tag = raw[-CRED_SILENT_TAG_LEN:] if has_silent_tag else None

    key = bytearray(credential_chacha_key(kd, proto_prefix))
    try:
        try:
            plaintext = ChaCha20Poly1305(bytes(key)).decrypt(
                iv, ciphertext + tag, rp_hash
            )
        except InvalidTag:
            raise CryptoError(
                "凭据 envelope 解密/校验失败（PIN 错误或数据损坏）"
            ) from None
    finally:
        _zero(key)

    return DecryptedCredentialEnvelope(
        credential_id=raw,
        plaintext=plaintext,
        proto_prefix=proto_prefix,
        proto_version=proto_version,
        has_silent_tag=has_silent_tag,
        silent_tag=silent_tag,
        is_resident=False,
    )


def credential_is_resident(resident_id: bytes) -> bool:
    """``credential_is_resident``：resident id 偏移 4 的协议标识为 2.3 或 2.6。"""
    raw = _to_bytes(resident_id, "resident_id")
    if len(raw) < 4 + CRED_PROTO_RESIDENT_LEN:
        return False
    return raw[4 : 4 + CRED_PROTO_RESIDENT_LEN] in (CRED_PROTO_23, CRED_PROTO_26)


def credential_resident_id_uses_stable_keys(resident_id: bytes) -> bool:
    """``credential_resident_id_uses_stable_keys``：42 字节且偏移 4 为 2.6。"""
    raw = _to_bytes(resident_id, "resident_id")
    return (
        len(raw) == CRED_RESIDENT_LEN
        and raw[4 : 4 + CRED_PROTO_RESIDENT_LEN] == CRED_PROTO_26
    )


def derive_resident_id(cred_envelope: bytes, pico_serial_id: bytes) -> bytes:
    """按 ``credential_derive_resident`` 生成 42 字节 resident id。

    忠实复现上游实现：初始 ``HMAC-SHA256(key=32*0x00, msg=uid)`` 写入输出前
    32 字节，随后在偏移 4 写入 ``2.6`` 协议标识与 2 个零字节；偏移 10..42
    作为链式 HMAC 的初始 key（即 H0[10:32] || 10 个零字节），依次做
    ``"SLIP-0022" -> envelope[:4] -> "resident" -> envelope``。
    """
    env = _to_bytes(cred_envelope, "cred_envelope")
    if len(env) < CRED_PROTO_LEN:
        raise CryptoError("cred_envelope 长度不足")
    uid = _to_bytes(pico_serial_id, "pico_serial_id")
    _require_len(uid, 8, "pico_serial_id")

    out = bytearray(CRED_RESIDENT_LEN)
    h0 = _hmac_sha256(b"\x00" * 32, uid)
    out[:32] = h0
    out[4 : 4 + CRED_PROTO_RESIDENT_LEN] = CRED_PROTO_RESIDENT
    out[4 + CRED_PROTO_RESIDENT_LEN] = 0
    out[4 + CRED_PROTO_RESIDENT_LEN + 1] = 0
    cred = bytes(out[CRED_RESIDENT_HEADER_LEN:CRED_RESIDENT_LEN])
    for msg in (_SLIP22, env[:CRED_PROTO_LEN], _RESIDENT_INFO, env):
        cred = _hmac_sha256(cred, msg)
    out[CRED_RESIDENT_HEADER_LEN:CRED_RESIDENT_LEN] = cred
    return bytes(out)


def derive_large_blob_key(key_seed: bytes, keydev: bytes) -> bytes:
    """largeBlobKey：HMAC-SHA256 链 keydev -> "SLIP-0022" -> seed[:4] -> "largeBlobKey" -> seed。"""
    seed = _to_bytes(key_seed, "key_seed")
    kd = _to_bytes(keydev, "keydev")
    _require_len(kd, 32, "keydev")
    if len(seed) < CRED_PROTO_LEN:
        raise CryptoError("key_seed 长度不足")
    k = _hmac_sha256(kd, _SLIP22)
    k = _hmac_sha256(k, seed[:CRED_PROTO_LEN])
    k = _hmac_sha256(k, _LARGE_BLOB_INFO)
    k = _hmac_sha256(k, seed)
    return k


def derive_hmac_secret_key(key_seed: bytes, keydev: bytes) -> bytes:
    """hmac-secret 密钥材料（64 字节）。

    按 ``credential_derive_hmac_key``：HMAC-SHA512 链，每步 key 取上一输出
    前 32 字节：keydev -> "SLIP-0022" -> seed[:4] -> "hmac-secret" -> seed。
    前 32 字节用于非 UV，后 32 字节用于 UV。
    """
    seed = _to_bytes(key_seed, "key_seed")
    kd = _to_bytes(keydev, "keydev")
    _require_len(kd, 32, "keydev")
    if len(seed) < CRED_PROTO_LEN:
        raise CryptoError("key_seed 长度不足")
    k = _hmac_sha512(kd, _SLIP22)
    k = _hmac_sha512(k[:32], seed[:CRED_PROTO_LEN])
    k = _hmac_sha512(k[:32], _HMAC_SECRET_INFO)
    k = _hmac_sha512(k[:32], seed)
    return k


# ---------------------------------------------------------------------------
# 原生凭据私钥派生（fido_load_key / derive_key）
# ---------------------------------------------------------------------------
def _hkdf_sha512_firmware(salt_word: bytes, state: bytes) -> bytes:
    """复现上游 ``mbedtls_hkdf`` 在 okm 与 info 内存重叠时的输出。

    ``mbedtls_hkdf_expand`` 写入第 1 个 64 字节块后会覆盖 ``okm[32:64]``，
    而该区域正是传入的 info；因此第 2 块（仅 3 字节被使用）使用被覆盖后的
    info（``T1[32:64]``）。P-256/P-384 只使用前 32/48 字节不受影响，
    P-521 使用前 66 字节，必须匹配上游行为。
    """
    if len(salt_word) != 4:
        raise CryptoError("HKDF salt word 长度必须为 4")
    if len(state) != 67:
        raise CryptoError("HKDF state 长度必须为 67")
    ikm = state[:32]
    info = state[32:64]
    prk = hmac.new(bytes(salt_word), ikm, hashlib.sha512).digest()
    t1 = hmac.new(prk, info + b"\x01", hashlib.sha512).digest()
    t2 = hmac.new(prk, t1 + t1[32:64] + b"\x02", hashlib.sha512).digest()
    return t1 + t2[:3]


_CURVE_SPECS = {
    FIDO2_CURVE_P256: ("P-256", ec.SECP256R1(), 256),
    FIDO2_CURVE_P384: ("P-384", ec.SECP384R1(), 384),
    FIDO2_CURVE_P521: ("P-521", ec.SECP521R1(), 521),
    FIDO2_CURVE_P256K1: ("P-256K1", ec.SECP256K1(), 256),
}


def derive_private_key(
    keydev: bytes,
    key_seed: bytes,
    curve: int,
    key_seed_is_stable: bool = False,
) -> DerivedPrivateKey:
    """按 ``fido_load_key`` / ``derive_key`` 确定性派生 EC 私钥。

    ``key_seed`` 由调用方选择：稳定密钥（2.6）为 resident id，否则为
    credential envelope；``key_seed_is_stable`` 只记录在返回结果中，公式相同。
    """
    kd = _to_bytes(keydev, "keydev")
    _require_len(kd, 32, "keydev")
    seed = _to_bytes(key_seed, "key_seed")
    if len(seed) < KEY_PATH_LEN:
        raise CryptoError("key_seed 长度不足 32 字节")
    spec = _CURVE_SPECS.get(int(curve))
    if spec is None:
        raise UnsupportedCurveError(f"不支持的曲线: {curve}")

    key_path = bytearray(seed[:KEY_PATH_LEN])
    struct.pack_into("<I", key_path, 0, _FIRST_KEY_PATH_WORD)
    for i in range(1, KEY_PATH_ENTRIES):
        off = i * 4
        part = struct.unpack_from("<I", key_path, off)[0] | 0x80000000
        struct.pack_into("<I", key_path, off, part)

    state = bytearray(kd + b"\x00" * (67 - 32))
    try:
        for i in range(KEY_PATH_ENTRIES):
            salt_word = bytes(key_path[i * 4 : i * 4 + 4])
            new_state = bytearray(_hkdf_sha512_firmware(salt_word, bytes(state)))
            _zero(state)
            state = new_state
    finally:
        _zero(key_path)

    curve_name, crypto_curve, bits = spec
    scalar_len = (bits + 7) // 8
    scalar = bytearray(state[:scalar_len])
    _zero(state)
    try:
        if bits % 8 != 0:
            scalar[0] >>= 8 - (bits % 8)
        scalar_bytes = bytes(scalar)
    finally:
        _zero(scalar)

    scalar_int = int.from_bytes(scalar_bytes, "big")
    if scalar_int <= 0:
        raise CryptoError("派生私钥无效")
    try:
        private_key = ec.derive_private_key(scalar_int, crypto_curve)
    except ValueError:
        raise CryptoError("派生私钥无效") from None

    public_numbers = private_key.public_key().public_numbers()
    field_len = (bits + 7) // 8
    x_bytes = public_numbers.x.to_bytes(field_len, "big")
    y_bytes = public_numbers.y.to_bytes(field_len, "big")
    uncompressed = b"\x04" + x_bytes + y_bytes
    pem = (
        private_key.private_bytes(
            Encoding.PEM,
            PrivateFormat.PKCS8,
            NoEncryption(),
        )
        .decode("ascii")
    )
    return DerivedPrivateKey(
        curve=int(curve),
        curve_name=curve_name,
        scalar=scalar_bytes,
        private_key_pem=pem,
        public_key_uncompressed=uncompressed,
        public_key_x=x_bytes,
        public_key_y=y_bytes,
        key_seed_is_stable=bool(key_seed_is_stable),
    )


__all__ = [
    # 异常
    "FlashCryptoError",
    "CryptoError",
    "InvalidPinError",
    "UnsupportedPinFormat",
    "UnsupportedCurveError",
    # 数据结构
    "PinInfo",
    "DecryptedCredentialEnvelope",
    "DerivedPrivateKey",
    # 常量
    "PIN_LEGACY_DATA_LEN",
    "PIN_DATA_LEN",
    "MAX_PIN_RETRIES",
    "PIN_RETRY_COUNT_MASK",
    "PIN_RETRY_POWER_CYCLE",
    "PIN_KDF_V1",
    "PIN_KDF_V2",
    "CRED_PROTO_LEN",
    "CRED_IV_LEN",
    "CRED_TAG_LEN",
    "CRED_SILENT_HMAC_LEN",
    "CRED_SILENT_TAG_LEN",
    "CRED_CIPHERTEXT_OFFSET",
    "CRED_ENVELOPE_OVERHEAD",
    "CRED_SILENT_ENVELOPE_OVERHEAD",
    "CRED_PROTO_21",
    "CRED_PROTO_22",
    "CRED_PROTO_23",
    "CRED_PROTO_RP",
    "CRED_PROTO_25",
    "CRED_PROTO_26",
    "CRED_PROTO",
    "CRED_PROTO_RESIDENT",
    "CRED_PROTO_RESIDENT_LEN",
    "CRED_RESIDENT_HEADER_LEN",
    "CRED_RESIDENT_LEN",
    "CRED_RESIDENT_SILENT_VERSION",
    "CRED_RESIDENT_SILENT_VERSION_OFFSET",
    "CRED_RESIDENT_SILENT_TAG_OFFSET",
    "CRED_RESIDENT_RECORD_LEN",
    "KEY_PATH_LEN",
    "KEY_PATH_ENTRIES",
    "RP_ID_HASH_LEN",
    "FIDO2_CURVE_P256",
    "FIDO2_CURVE_P384",
    "FIDO2_CURVE_P521",
    "FIDO2_CURVE_X25519",
    "FIDO2_CURVE_X448",
    "FIDO2_CURVE_ED25519",
    "FIDO2_CURVE_ED448",
    "FIDO2_CURVE_P256K1",
    "FIDO2_CURVE_BP256R1",
    "FIDO2_CURVE_BP384R1",
    "FIDO2_CURVE_BP512R1",
    "FIDO2_ALG_ES256",
    "FIDO2_ALG_EDDSA",
    "FIDO2_ALG_ED25519",
    "FIDO2_ALG_ES384",
    "FIDO2_ALG_ES512",
    "FIDO2_ALG_ES256K",
    "FIDO2_ALG_ED448",
    "FIDO2_ALG_RS256",
    "OATH_SECURE_KEY_MAGIC",
    "OATH_SECURE_KEY_VERSION",
    "OATH_SECURE_KEY_OVERHEAD",
    # 函数
    "derive_kbase",
    "pin_digest16",
    "derive_kver",
    "pin_derive_verifier",
    "pin_derive_session",
    "derive_pin16_session",
    "derive_session_pin",
    "pin_derive_kenc",
    "pin_derive_kenc2",
    "double_hash_pin",
    "parse_pin_payload",
    "verify_pin16",
    "verify_pin",
    "encrypt_with_aad",
    "decrypt_with_aad",
    "derive_keydev",
    "derive_oath_key",
    "is_secure_oath_key",
    "decrypt_oath_key",
    "credential_chacha_key",
    "decrypt_credential_envelope",
    "credential_is_resident",
    "credential_resident_id_uses_stable_keys",
    "derive_resident_id",
    "derive_large_blob_key",
    "derive_hmac_secret_key",
    "derive_private_key",
]
