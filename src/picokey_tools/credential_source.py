"""源凭据加载与规范化校验（跨设备迁移 T1）。

本模块负责把两种输入源规范化为同一套内存数据结构，供后续离线容器构建与
CLI 复用：

- ``load_source_json(path)``：读取 ``picokey-flash-extract/1`` JSON；
- ``load_source_backup(path, pin_acquire)``：只读解析旧设备整片 ``.bin``，
  校验 PIN 并解出 resident passkey 与 OATH 账户；
- ``derive_target_keydev(image_bytes, pin, ...)``：校验目标镜像的 phy marker、
  ``EF_PIN``、``EF_KEY_DEV`` 与 PIN，返回目标 ``uid``/``serial_hash``/``keydev``。

安全约定：

- 不引入 ``fido2``/``pyscard`` 依赖；
- ``SourceOathAccount.secret``、``SourceOathAccount.uri`` 与
  ``SourceCredential.private_key`` 均不进入 ``repr``；
- 所有异常消息只包含字段名/索引/结构分类，绝不包含 PIN、secret、私钥或
  keydev；
- 不修改任何输入文件或输入 bytes。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Union

from cryptography.hazmat.primitives.asymmetric import ec

from . import containers as ct
from . import flash_crypto as fc
from . import oath_extract as oe
from .flash_extract import EF_KEY_DEV, EF_PIN
from .flashfs import FlashFormatError, FlashImage, parse_phymarker

JSON_SCHEMA = "picokey-flash-extract/1"
FLASH_IMAGE_SIZE = 2 * 1024 * 1024

_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
_BASE32_RE = re.compile(r"^[A-Z2-7]+$")

# curve_id -> (curve_name, alg, cryptography curve, scalar length)
_SUPPORTED_CURVES: dict[int, tuple[str, int, ec.EllipticCurve, int]] = {
    fc.FIDO2_CURVE_P256: ("P-256", fc.FIDO2_ALG_ES256, ec.SECP256R1(), 32),
    fc.FIDO2_CURVE_P384: ("P-384", fc.FIDO2_ALG_ES384, ec.SECP384R1(), 48),
    fc.FIDO2_CURVE_P521: ("P-521", fc.FIDO2_ALG_ES512, ec.SECP521R1(), 66),
    fc.FIDO2_CURVE_P256K1: ("P-256K1", fc.FIDO2_ALG_ES256K, ec.SECP256K1(), 32),
}
_ALG_TO_CURVE: dict[int, int] = {
    fc.FIDO2_ALG_ES256: fc.FIDO2_CURVE_P256,
    fc.FIDO2_ALG_ES384: fc.FIDO2_CURVE_P384,
    fc.FIDO2_ALG_ES512: fc.FIDO2_CURVE_P521,
    fc.FIDO2_ALG_ES256K: fc.FIDO2_CURVE_P256K1,
}

_OATH_TYPES = ("TOTP", "HOTP")
_OATH_ALGORITHMS = ("SHA1", "SHA256", "SHA512")


class CredentialSourceError(Exception):
    """源凭据加载错误基类（消息不含任何敏感值）。"""


class CredentialSourceIOError(CredentialSourceError):
    """输入文件无法读取。"""


class CredentialSourceFormatError(CredentialSourceError):
    """JSON/字段/格式/参数校验失败。"""


class CredentialSourcePinError(CredentialSourceError):
    """FIDO PIN 验证失败。"""


class CredentialSourceIntegrityError(CredentialSourceError):
    """keydev 解密、容器/OATH 校验或镜像结构损坏。"""


@dataclass(frozen=True)
class SourceCredential:
    """规范化后的 resident passkey 源凭据。

    二进制字段统一存为 bytes；``private_key`` 已由 scalar/raw 规范化为曲线
    标量长度的大端 raw bytes，且不进入 ``repr``。
    """

    rp_id: str
    rp_id_hash: bytes
    credential_id: bytes
    resident_id: bytes
    alg: int
    curve: int
    private_key: bytes = field(repr=False)
    user_id: bytes = b""
    user_name: str = ""
    user_display_name: str = ""
    public_key_cose_hex: Optional[str] = None
    cred_protect: int = 0
    cred_blob: Optional[bytes] = None
    hmac_secret: bool = False
    large_blob_key_enabled: bool = False
    third_party_payment: bool = False
    use_sign_count: bool = False
    imported: bool = False
    status: int = 0
    expiration: int = 0
    properties: int = 0
    board_creation: int = 0
    rtc_creation: Optional[int] = None
    opts_rk: Optional[bool] = None

    @property
    def rp_id_hash_hex(self) -> str:
        return self.rp_id_hash.hex()

    @property
    def user_id_hex(self) -> str:
        return self.user_id.hex()

    @property
    def credential_id_hex(self) -> str:
        return self.credential_id.hex()

    @property
    def resident_id_hex(self) -> str:
        return self.resident_id.hex()

    @property
    def private_key_hex(self) -> str:
        return self.private_key.hex()

    @property
    def cred_blob_hex(self) -> Optional[str]:
        return None if self.cred_blob is None else self.cred_blob.hex()


@dataclass(frozen=True)
class SourceOathAccount:
    """规范化后的 OATH/TOTP/HOTP 源账户（secret/uri 不进入 repr）。"""

    name: str
    type: str
    algorithm: str
    digits: int
    secret: bytes = field(repr=False)
    period: Optional[int] = 30
    counter: Optional[int] = None
    touch_required: bool = False
    uri: str = field(default="", repr=False)

    @property
    def secret_base32(self) -> str:
        return base64.b32encode(self.secret).decode("ascii").rstrip("=")

    @property
    def secret_hex(self) -> str:
        return self.secret.hex()


@dataclass(frozen=True)
class SourceBundle:
    """一份规范化源（JSON 或旧备份）的完整内容。"""

    serial_uid: Optional[bytes]
    serial_hash: Optional[bytes]
    credentials: tuple[SourceCredential, ...]
    oath_accounts: tuple[SourceOathAccount, ...]
    warnings: tuple[str, ...] = ()

    @property
    def resident_credentials(self) -> tuple[SourceCredential, ...]:
        return self.credentials

    @property
    def has_credentials(self) -> bool:
        return bool(self.credentials or self.oath_accounts)


@dataclass(frozen=True)
class TargetDeviceKey:
    """目标设备校验结果；``keydev`` 不进入 ``repr``。"""

    uid: bytes
    serial_hash: bytes
    keydev: bytes = field(repr=False)

    def as_tuple(self) -> tuple[bytes, bytes, bytes]:
        return self.uid, self.serial_hash, self.keydev

    def __iter__(self):
        yield self.uid
        yield self.serial_hash
        yield self.keydev


# ---------------------------------------------------------------------------
# 基础解析辅助（错误消息只包含字段名/索引，不包含字段值）
# ---------------------------------------------------------------------------
def _decode_hex(
    value: Any, *, field_name: str, expected_len: Optional[int] = None
) -> bytes:
    if not isinstance(value, str):
        raise CredentialSourceFormatError(f"{field_name} 必须是十六进制字符串")
    if len(value) % 2 != 0 or _HEX_RE.fullmatch(value) is None:
        raise CredentialSourceFormatError(f"{field_name} 不是有效的十六进制字符串")
    raw = bytes.fromhex(value)
    if expected_len is not None and len(raw) != expected_len:
        raise CredentialSourceFormatError(
            f"{field_name} 长度必须为 {expected_len} 字节"
        )
    return raw


def _decode_base32(value: Any, *, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise CredentialSourceFormatError(f"{field_name} 必须是非空 Base32 字符串")
    upper = value.upper()
    stripped = upper.rstrip("=")
    if not stripped or "=" in stripped or _BASE32_RE.fullmatch(stripped) is None:
        raise CredentialSourceFormatError(f"{field_name} 不是有效的 Base32 字符串")
    padded = stripped + "=" * ((-len(stripped)) % 8)
    try:
        raw = base64.b32decode(padded, casefold=False)
    except (binascii.Error, ValueError):
        raise CredentialSourceFormatError(
            f"{field_name} 不是有效的 Base32 字符串"
        ) from None
    if not raw:
        raise CredentialSourceFormatError(f"{field_name} 解码结果为空")
    return raw


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_str(
    entry: dict[str, Any], key: str, context: str, *, nonempty: bool = False
) -> str:
    value = entry.get(key)
    if not isinstance(value, str):
        raise CredentialSourceFormatError(f"{context}.{key} 必须是字符串")
    if nonempty and not value:
        raise CredentialSourceFormatError(f"{context}.{key} 不能为空")
    return value


def _optional_str(
    entry: dict[str, Any], key: str, context: str, default: str = ""
) -> str:
    value = entry.get(key)
    if value is None:
        return default
    if not isinstance(value, str):
        raise CredentialSourceFormatError(f"{context}.{key} 必须是字符串")
    return value


def _require_int(entry: dict[str, Any], key: str, context: str) -> int:
    value = entry.get(key)
    if not _is_int(value):
        raise CredentialSourceFormatError(f"{context}.{key} 必须是整数")
    return int(value)


def _optional_bool(
    entry: dict[str, Any], key: str, context: str, default: bool
) -> bool:
    value = entry.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise CredentialSourceFormatError(f"{context}.{key} 必须是布尔值")
    return value


def _optional_uint(
    entry: dict[str, Any],
    key: str,
    context: str,
    default: int,
    *,
    max_value: int = 0xFFFFFFFF,
) -> int:
    value = entry.get(key)
    if value is None:
        return default
    if not _is_int(value):
        raise CredentialSourceFormatError(f"{context}.{key} 必须是整数")
    if value < 0 or value > max_value:
        raise CredentialSourceFormatError(
            f"{context}.{key} 超出范围 0..{max_value}"
        )
    return int(value)


def _canonical_otpauth_uri(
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

    secret_b32 = base64.b32encode(secret).decode("ascii").rstrip("=")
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


# ---------------------------------------------------------------------------
# 字段规范化
# ---------------------------------------------------------------------------
def _parse_credential_entry(
    entry: Any,
    index: int,
    *,
    serial_uid: Optional[bytes],
) -> SourceCredential:
    context = f"resident_credentials[{index}]"
    if not isinstance(entry, dict):
        raise CredentialSourceFormatError(f"{context} 必须是对象")

    rp_id = _require_str(entry, "rp_id", context, nonempty=True)
    raw_rp_hash = entry.get("rp_id_hash")
    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if raw_rp_hash is None:
        rp_id_hash = expected_rp_hash
    else:
        rp_id_hash = _decode_hex(
            raw_rp_hash,
            field_name=f"{context}.rp_id_hash",
            expected_len=32,
        )
        if rp_id_hash != expected_rp_hash:
            raise CredentialSourceFormatError(
                f"{context}.rp_id_hash 与 SHA256(rp_id) 不一致"
            )

    raw_user_id_hex = entry.get("user_id_hex")
    if raw_user_id_hex is None:
        user_id = b""
    else:
        user_id = _decode_hex(
            raw_user_id_hex, field_name=f"{context}.user_id_hex"
        )
    user_name = _optional_str(entry, "user_name", context, "")
    user_display_name = _optional_str(entry, "user_display_name", context, "")

    if "credential_id_hex" not in entry or entry.get("credential_id_hex") is None:
        raise CredentialSourceFormatError(
            f"{context} 缺少必填字段 credential_id_hex"
        )
    credential_id = _decode_hex(
        entry["credential_id_hex"], field_name=f"{context}.credential_id_hex"
    )
    if not credential_id:
        raise CredentialSourceFormatError(
            f"{context}.credential_id_hex 不能为空"
        )

    resident_id: Optional[bytes] = None
    raw_resident_id = entry.get("resident_id_hex")
    if raw_resident_id is not None:
        if not isinstance(raw_resident_id, str):
            raise CredentialSourceFormatError(
                f"{context}.resident_id_hex 必须是十六进制字符串"
            )
        try:
            candidate = _decode_hex(
                raw_resident_id,
                field_name=f"{context}.resident_id_hex",
                expected_len=fc.CRED_RESIDENT_LEN,
            )
        except CredentialSourceFormatError:
            candidate = None
        if candidate is not None and fc.credential_is_resident(candidate):
            resident_id = candidate
    if resident_id is None:
        derived_ok = False
        if serial_uid is not None and len(credential_id) >= fc.CRED_PROTO_LEN:
            try:
                derived = fc.derive_resident_id(credential_id, serial_uid)
            except (fc.FlashCryptoError, ValueError):
                derived = b""
            if (
                len(derived) == fc.CRED_RESIDENT_LEN
                and fc.credential_is_resident(derived)
            ):
                resident_id = derived
                derived_ok = True
        if not derived_ok or resident_id is None:
            raise CredentialSourceFormatError(
                f"{context}.resident_id_hex 缺失或无效，且无法从源设备 UID 推导"
            )

    alg = _require_int(entry, "alg", context)
    curve = _require_int(entry, "curve", context)
    if curve not in _SUPPORTED_CURVES:
        raise CredentialSourceFormatError(
            f"{context}.curve 不受支持（仅支持 P-256/P-384/P-521/P-256K1）"
        )
    if alg not in _ALG_TO_CURVE:
        raise CredentialSourceFormatError(
            f"{context}.alg 不受支持（不支持 EdDSA 等非 EC 曲线算法）"
        )
    if _ALG_TO_CURVE[alg] != curve:
        raise CredentialSourceFormatError(
            f"{context}.alg 与 curve 不匹配"
        )
    curve_name, expected_alg, crypto_curve, scalar_len = _SUPPORTED_CURVES[curve]
    if alg != expected_alg:  # pragma: no cover - 由上方映射保证
        raise CredentialSourceFormatError(f"{context}.alg 与 curve 不匹配")

    if "private_key_hex" not in entry or entry.get("private_key_hex") is None:
        raise CredentialSourceFormatError(
            f"{context} 缺少必填字段 private_key_hex"
        )
    private_key_raw = _decode_hex(
        entry["private_key_hex"], field_name=f"{context}.private_key_hex"
    )
    if not private_key_raw:
        raise CredentialSourceFormatError(
            f"{context}.private_key_hex 不能为空"
        )
    encoding = entry.get("private_key_encoding")
    if encoding is None:
        encoding = "raw"
    if not isinstance(encoding, str) or encoding not in ("scalar", "raw"):
        raise CredentialSourceFormatError(
            f"{context}.private_key_encoding 必须为 scalar 或 raw"
        )
    if len(private_key_raw) > scalar_len:
        raise CredentialSourceFormatError(
            f"{context}.private_key_hex 长度超过曲线标量长度"
        )
    private_key = private_key_raw.rjust(scalar_len, b"\x00")
    scalar_int = int.from_bytes(private_key, "big")
    if scalar_int <= 0:
        raise CredentialSourceFormatError(f"{context}.private_key_hex 无效")
    try:
        key_obj = ec.derive_private_key(scalar_int, crypto_curve)
    except (ValueError, TypeError):
        raise CredentialSourceFormatError(
            f"{context}.private_key_hex 无效（超出曲线范围）"
        ) from None
    public_numbers = key_obj.public_key().public_numbers()
    expected_x = public_numbers.x.to_bytes(scalar_len, "big")
    expected_y = public_numbers.y.to_bytes(scalar_len, "big")

    public_key_cose_hex: Optional[str] = None
    raw_cose_hex = entry.get("public_key_cose_hex")
    if raw_cose_hex is not None:
        cose_raw = _decode_hex(
            raw_cose_hex, field_name=f"{context}.public_key_cose_hex"
        )
        if not cose_raw:
            raise CredentialSourceFormatError(
                f"{context}.public_key_cose_hex 不能为空"
            )
        try:
            cose_obj = ct.decode_cbor(cose_raw)
        except ct.ContainerError:
            raise CredentialSourceFormatError(
                f"{context}.public_key_cose_hex 不是有效 CBOR"
            ) from None
        if not isinstance(cose_obj, dict):
            raise CredentialSourceFormatError(
                f"{context}.public_key_cose_hex 必须是 COSE key map"
            )
        if (
            not _is_int(cose_obj.get(1))
            or cose_obj.get(1) != 2
            or not _is_int(cose_obj.get(3))
            or cose_obj.get(3) != alg
            or not _is_int(cose_obj.get(-1))
            or cose_obj.get(-1) != curve
        ):
            raise CredentialSourceFormatError(
                f"{context}.public_key_cose_hex 的 kty/alg/crv 与凭据不一致"
            )
        x = cose_obj.get(-2)
        y = cose_obj.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            raise CredentialSourceFormatError(
                f"{context}.public_key_cose_hex 缺少公钥坐标 x/y"
            )
        if x != expected_x or y != expected_y:
            raise CredentialSourceFormatError(
                f"{context}.public_key_cose_hex 与 private_key 不匹配"
            )
        public_key_cose_hex = cose_raw.hex()

    imported = _optional_bool(entry, "imported", context, False)
    cred_protect = _optional_uint(
        entry, "cred_protect", context, 0, max_value=0xFF
    )
    raw_cred_blob_hex = entry.get("cred_blob_hex")
    if raw_cred_blob_hex is None:
        cred_blob: Optional[bytes] = None
    else:
        cred_blob = _decode_hex(
            raw_cred_blob_hex, field_name=f"{context}.cred_blob_hex"
        )
    hmac_secret = _optional_bool(entry, "hmac_secret", context, False)
    large_blob_key_enabled = _optional_bool(
        entry, "large_blob_key_enabled", context, False
    )
    third_party_payment = _optional_bool(
        entry, "third_party_payment", context, False
    )
    use_sign_count = _optional_bool(entry, "use_sign_count", context, False)
    status = _optional_uint(entry, "status", context, 0, max_value=2)
    expiration = _optional_uint(
        entry, "expiration", context, 0, max_value=0xFFFFFFFF
    )
    properties_default = 0x01 if imported else 0x00
    properties = _optional_uint(
        entry,
        "properties",
        context,
        properties_default,
        max_value=0xFF,
    )
    board_creation = _optional_uint(
        entry, "board_creation", context, 0, max_value=0xFFFFFFFF
    )
    raw_rtc = entry.get("rtc_creation")
    if raw_rtc is None:
        rtc_creation: Optional[int] = None
    else:
        if not _is_int(raw_rtc) or raw_rtc < 0 or raw_rtc > 0xFFFFFFFF:
            raise CredentialSourceFormatError(
                f"{context}.rtc_creation 超出范围 0..4294967295"
            )
        rtc_creation = int(raw_rtc)
    raw_opts_rk = entry.get("opts_rk")
    if raw_opts_rk is None:
        opts_rk: Optional[bool] = None
    elif isinstance(raw_opts_rk, bool):
        opts_rk = raw_opts_rk
    else:
        raise CredentialSourceFormatError(
            f"{context}.opts_rk 必须是布尔值或 null"
        )

    del curve_name
    return SourceCredential(
        rp_id=rp_id,
        rp_id_hash=rp_id_hash,
        credential_id=credential_id,
        resident_id=resident_id,
        alg=alg,
        curve=curve,
        private_key=private_key,
        user_id=user_id,
        user_name=user_name,
        user_display_name=user_display_name,
        public_key_cose_hex=public_key_cose_hex,
        cred_protect=cred_protect,
        cred_blob=cred_blob,
        hmac_secret=hmac_secret,
        large_blob_key_enabled=large_blob_key_enabled,
        third_party_payment=third_party_payment,
        use_sign_count=use_sign_count,
        imported=imported,
        status=status,
        expiration=expiration,
        properties=properties,
        board_creation=board_creation,
        rtc_creation=rtc_creation,
        opts_rk=opts_rk,
    )


def _parse_oath_entry(entry: Any, index: int) -> SourceOathAccount:
    context = f"oath_accounts[{index}]"
    if not isinstance(entry, dict):
        raise CredentialSourceFormatError(f"{context} 必须是对象")

    name = _require_str(entry, "name", context, nonempty=True)
    account_type = _require_str(entry, "type", context)
    if account_type not in _OATH_TYPES:
        raise CredentialSourceFormatError(
            f"{context}.type 不受支持（仅支持 TOTP/HOTP）"
        )
    algorithm = _require_str(entry, "algorithm", context)
    if algorithm not in _OATH_ALGORITHMS:
        raise CredentialSourceFormatError(
            f"{context}.algorithm 不受支持（仅支持 SHA1/SHA256/SHA512）"
        )
    digits = _require_int(entry, "digits", context)
    if digits not in (6, 8):
        raise CredentialSourceFormatError(
            f"{context}.digits 不受支持（仅支持 6 或 8）"
        )

    raw_secret_hex = entry.get("secret_hex")
    raw_secret_b32 = entry.get("secret_base32")
    secret_hex_bytes: Optional[bytes] = None
    secret_b32_bytes: Optional[bytes] = None
    if raw_secret_hex is not None:
        secret_hex_bytes = _decode_hex(
            raw_secret_hex, field_name=f"{context}.secret_hex"
        )
    if raw_secret_b32 is not None:
        secret_b32_bytes = _decode_base32(
            raw_secret_b32, field_name=f"{context}.secret_base32"
        )
    if secret_hex_bytes is None and secret_b32_bytes is None:
        raise CredentialSourceFormatError(
            f"{context} 缺少 secret_hex 或 secret_base32"
        )
    if (
        secret_hex_bytes is not None
        and secret_b32_bytes is not None
        and secret_hex_bytes != secret_b32_bytes
    ):
        raise CredentialSourceFormatError(
            f"{context}.secret_base32 与 secret_hex 不一致"
        )
    secret = (
        secret_hex_bytes
        if secret_hex_bytes is not None
        else secret_b32_bytes
    )
    assert secret is not None
    if not secret:
        raise CredentialSourceFormatError(f"{context}.secret 不能为空")

    if account_type == "TOTP":
        raw_period = entry.get("period", 30)
        if raw_period is None:
            period: Optional[int] = 30
        else:
            if not _is_int(raw_period):
                raise CredentialSourceFormatError(
                    f"{context}.period 必须是整数"
                )
            if raw_period != 30:
                raise CredentialSourceFormatError(
                    f"{context}.period 仅支持 30"
                )
            period = 30
        raw_counter = entry.get("counter")
        if raw_counter is not None:
            raise CredentialSourceFormatError(
                f"{context}.counter 仅 HOTP 允许"
            )
        counter: Optional[int] = None
    else:
        raw_period = entry.get("period")
        if raw_period is not None:
            if not _is_int(raw_period):
                raise CredentialSourceFormatError(
                    f"{context}.period 必须是整数或 null"
                )
            if raw_period != 30:
                raise CredentialSourceFormatError(
                    f"{context}.period 仅支持 30"
                )
        period = None
        raw_counter = entry.get("counter")
        if not _is_int(raw_counter):
            raise CredentialSourceFormatError(
                f"{context}.counter 必须是整数"
            )
        assert raw_counter is not None
        if raw_counter < 0 or raw_counter >= 2**64:
            raise CredentialSourceFormatError(
                f"{context}.counter 超出 uint64 范围"
            )
        counter = int(raw_counter)

    touch_required = _optional_bool(
        entry, "touch_required", context, False
    )
    raw_uri = entry.get("uri")
    if raw_uri is None or raw_uri == "":
        uri = _canonical_otpauth_uri(
            name=name,
            account_type=account_type,
            algorithm=algorithm,
            digits=digits,
            secret=secret,
            period=period,
            counter=counter,
        )
    elif isinstance(raw_uri, str):
        uri = raw_uri
    else:
        raise CredentialSourceFormatError(f"{context}.uri 必须是字符串")

    return SourceOathAccount(
        name=name,
        type=account_type,
        algorithm=algorithm,
        digits=digits,
        secret=secret,
        period=period,
        counter=counter,
        touch_required=touch_required,
        uri=uri,
    )


def _build_bundle(
    *,
    serial_uid: Optional[bytes],
    serial_hash: Optional[bytes],
    credential_entries: list[Any],
    oath_entries: list[Any],
    warnings: tuple[str, ...] = (),
) -> SourceBundle:
    credentials: list[SourceCredential] = []
    seen_credential_ids: set[bytes] = set()
    for idx, entry in enumerate(credential_entries):
        cred = _parse_credential_entry(entry, idx, serial_uid=serial_uid)
        if cred.credential_id in seen_credential_ids:
            raise CredentialSourceFormatError(
                f"resident_credentials[{idx}]: credential_id 重复"
            )
        seen_credential_ids.add(cred.credential_id)
        credentials.append(cred)

    accounts: list[SourceOathAccount] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(oath_entries):
        account = _parse_oath_entry(entry, idx)
        if account.name in seen_names:
            raise CredentialSourceFormatError(
                f"oath_accounts[{idx}]: OATH 账户名重复: {account.name}"
            )
        seen_names.add(account.name)
        accounts.append(account)

    return SourceBundle(
        serial_uid=serial_uid,
        serial_hash=serial_hash,
        credentials=tuple(credentials),
        oath_accounts=tuple(accounts),
        warnings=tuple(warnings),
    )


def _parse_device(data: dict[str, Any]) -> tuple[Optional[bytes], Optional[bytes]]:
    if "device" not in data or data.get("device") is None:
        return None, None
    device = data.get("device")
    if not isinstance(device, dict):
        raise CredentialSourceFormatError("device 必须是对象")
    raw_uid = device.get("serial_uid")
    raw_hash = device.get("serial_hash")
    uid: Optional[bytes] = None
    serial_hash: Optional[bytes] = None
    if raw_uid is not None:
        uid = _decode_hex(
            raw_uid, field_name="device.serial_uid", expected_len=8
        )
    if raw_hash is not None:
        serial_hash = _decode_hex(
            raw_hash, field_name="device.serial_hash", expected_len=32
        )
    if uid is not None:
        expected_hash = hashlib.sha256(uid).digest()
        if serial_hash is None:
            serial_hash = expected_hash
        elif serial_hash != expected_hash:
            raise CredentialSourceFormatError(
                "device.serial_hash 与 SHA256(serial_uid) 不一致"
            )
    return uid, serial_hash


def _parse_json_payload(data: Any) -> SourceBundle:
    if not isinstance(data, dict):
        raise CredentialSourceFormatError("源 JSON 顶层必须是对象")
    schema = data.get("schema")
    if schema != JSON_SCHEMA:
        raise CredentialSourceFormatError(
            f"源 JSON schema 必须为 {JSON_SCHEMA}"
        )
    serial_uid, serial_hash = _parse_device(data)
    for key in ("resident_credentials", "oath_accounts"):
        if key not in data:
            raise CredentialSourceFormatError(f"源 JSON 缺少必填字段: {key}")
        if not isinstance(data[key], list):
            raise CredentialSourceFormatError(f"源 JSON {key} 必须是数组")
    warnings_raw = data.get("warnings", [])
    if warnings_raw is None:
        warnings_raw = []
    if not isinstance(warnings_raw, list) or not all(
        isinstance(item, str) for item in warnings_raw
    ):
        raise CredentialSourceFormatError("源 JSON warnings 必须是字符串数组")
    return _build_bundle(
        serial_uid=serial_uid,
        serial_hash=serial_hash,
        credential_entries=list(data["resident_credentials"]),
        oath_entries=list(data["oath_accounts"]),
        warnings=tuple(warnings_raw),
    )


def load_source_json(path: Union[str, os.PathLike]) -> SourceBundle:
    """读取并严格校验 ``picokey-flash-extract/1`` JSON 文件。"""
    try:
        with open(os.fspath(path), "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CredentialSourceIOError(f"无法读取源 JSON 文件: {reason}") from None
    except UnicodeDecodeError:
        raise CredentialSourceFormatError("源 JSON 文件不是有效 UTF-8") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CredentialSourceFormatError(
            f"源 JSON 解析失败（第 {exc.lineno} 行第 {exc.colno} 列）"
        ) from None
    return _parse_json_payload(data)


# ---------------------------------------------------------------------------
# Flash 镜像 / PIN / keydev
# ---------------------------------------------------------------------------
def _as_image_bytes(image_bytes: Any) -> bytes:
    if isinstance(image_bytes, (bytes, bytearray, memoryview)):
        return bytes(image_bytes)
    raise CredentialSourceFormatError(
        "Flash 镜像必须是 bytes/bytearray/memoryview"
    )


def _parse_flash_image(
    raw: bytes, *, label: str
) -> tuple[bytes, bytes, FlashImage]:
    try:
        marker = parse_phymarker(raw)
    except FlashFormatError as exc:
        raise CredentialSourceFormatError(
            f"{label} phy marker 解析失败: {exc}"
        ) from None
    if not marker.crc_ok:
        raise CredentialSourceIntegrityError(f"{label} phy marker CRC 校验失败")
    try:
        flash = FlashImage(raw)
    except FlashFormatError as exc:
        raise CredentialSourceFormatError(
            f"{label} Flash 镜像格式错误: {exc}"
        ) from None
    if flash.chain_errors:
        details = "; ".join(
            f"{region}: {error}"
            for region, error in sorted(flash.chain_errors.items())
        )
        raise CredentialSourceIntegrityError(
            f"{label} Flash 池链表损坏: {details}"
        )
    return marker.uid, marker.serial_hash, flash


def _resolve_pin(pin_value: Any) -> Union[str, bytes, bytearray]:
    if not isinstance(pin_value, (str, bytes, bytearray, memoryview)):
        raise CredentialSourceFormatError("未提供有效的 FIDO PIN")
    if isinstance(pin_value, memoryview):
        return bytes(pin_value)
    if isinstance(pin_value, bytearray):
        return bytes(pin_value)
    return pin_value


def _acquire_pin(
    pin_acquire: Union[str, bytes, bytearray, Callable[[], Any]]
) -> Union[str, bytes, bytearray]:
    if callable(pin_acquire):
        return _resolve_pin(pin_acquire())
    return _resolve_pin(pin_acquire)


def _verify_and_derive_keydev(
    flash: FlashImage,
    uid: bytes,
    serial_hash: bytes,
    pin: Union[str, bytes, bytearray],
    *,
    context: str,
) -> bytes:
    ef_pin = flash.get_file(EF_PIN)
    if ef_pin is None:
        raise CredentialSourceFormatError(f"{context}: 缺少 EF_PIN")
    ef_keydev = flash.get_file(EF_KEY_DEV)
    if ef_keydev is None:
        raise CredentialSourceFormatError(f"{context}: 缺少 EF_KEY_DEV")
    try:
        fc.parse_pin_payload(ef_pin)
    except fc.UnsupportedPinFormat as exc:
        raise CredentialSourceFormatError(
            f"{context}: EF_PIN 格式不受支持: {exc}"
        ) from None
    try:
        fc.verify_pin(ef_pin, pin, serial_hash, serial_uid=uid)
    except fc.InvalidPinError:
        raise CredentialSourcePinError(
            f"{context} FIDO PIN 验证失败（PIN 错误）"
        ) from None
    except fc.UnsupportedPinFormat as exc:
        raise CredentialSourceFormatError(
            f"{context}: EF_PIN 格式不受支持: {exc}"
        ) from None
    except fc.FlashCryptoError as exc:
        raise CredentialSourceFormatError(
            f"{context}: PIN 校验失败: {exc}"
        ) from None

    session_pin = fc.derive_session_pin(pin, serial_hash)
    try:
        return fc.derive_keydev(ef_keydev, session_pin, serial_hash)
    except fc.InvalidPinError:
        # verify_pin 已通过；此处失败说明 keydev 密文损坏或校验失败。
        raise CredentialSourceIntegrityError(
            f"{context}: 设备密钥解密校验失败：密文损坏或数据不匹配"
        ) from None
    except fc.FlashCryptoError as exc:
        raise CredentialSourceIntegrityError(
            f"{context}: 设备密钥解密/格式错误: {exc}"
        ) from None


def load_source_backup(
    path: Union[str, os.PathLike],
    pin_acquire: Union[str, bytes, bytearray, Callable[[], Any]],
) -> SourceBundle:
    """只读加载旧设备整片 Flash 备份并规范化为 ``SourceBundle``。"""
    try:
        with open(os.fspath(path), "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CredentialSourceIOError(f"无法读取源备份文件: {reason}") from None

    uid, serial_hash, flash = _parse_flash_image(raw, label="源备份")
    pin = _acquire_pin(pin_acquire)
    try:
        keydev = _verify_and_derive_keydev(
            flash, uid, serial_hash, pin, context="源备份"
        )
    finally:
        pin = b""  # 不保留 PIN 引用

    try:
        resident_creds = ct.extract_resident_credentials(
            flash, serial_hash, keydev
        )
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise CredentialSourceIntegrityError(
            f"源 resident 容器解析/解密失败: {exc}"
        ) from None

    try:
        oath_accounts = oe.extract_oath(flash, serial_hash)
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise CredentialSourceIntegrityError(
            f"源 OATH 解析/解密失败: {exc}"
        ) from None

    resident_entries = [cred.as_dict() for cred in resident_creds]
    oath_entries = [account.as_dict() for account in oath_accounts]
    return _build_bundle(
        serial_uid=uid,
        serial_hash=serial_hash,
        credential_entries=resident_entries,
        oath_entries=oath_entries,
        warnings=tuple(flash.warnings),
    )


def derive_target_keydev(
    image_bytes: Any,
    pin: Any,
    *,
    label: str = "目标镜像",
) -> TargetDeviceKey:
    """校验目标镜像 phy marker/EF_PIN/EF_KEY_DEV 与 PIN 并派生 keydev。

    错误分类：PIN 错误抛 ``CredentialSourcePinError``；keydev 密文损坏或
    容器/镜像结构损坏抛 ``CredentialSourceIntegrityError``；缺少必要文件或
    格式无效抛 ``CredentialSourceFormatError``。异常不含 PIN/keydev。
    """
    raw = _as_image_bytes(image_bytes)
    uid, serial_hash, flash = _parse_flash_image(raw, label=label)
    if pin is None:
        raise CredentialSourceFormatError(f"{label}: 未提供有效的 FIDO PIN")
    pin_value = _resolve_pin(pin)
    try:
        keydev = _verify_and_derive_keydev(
            flash, uid, serial_hash, pin_value, context=label
        )
    finally:
        pin_value = b""
    return TargetDeviceKey(uid=uid, serial_hash=serial_hash, keydev=keydev)


__all__ = [
    "JSON_SCHEMA",
    "FLASH_IMAGE_SIZE",
    "EF_PIN",
    "EF_KEY_DEV",
    "CredentialSourceError",
    "CredentialSourceIOError",
    "CredentialSourceFormatError",
    "CredentialSourcePinError",
    "CredentialSourceIntegrityError",
    "SourceCredential",
    "SourceOathAccount",
    "SourceBundle",
    "TargetDeviceKey",
    "load_source_json",
    "load_source_backup",
    "derive_target_keydev",
]
