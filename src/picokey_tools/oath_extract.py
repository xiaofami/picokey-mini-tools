"""Pico FIDO 8.2 OATH / TOTP / HOTP 离线提取。

本模块支持两种 OATH 凭据存储：

- 旧式 TLV 记录：FID 位于 ``EF_OATH_CRED`` .. ``EF_OATH_CRED + 254``
  （``EF_OATH_CODE`` 位于 ``EF_OATH_CRED + 255``，不是凭据），TLV 包含
  ``TAG_NAME(0x71)``、``TAG_KEY(0x73)``、``TAG_PROPERTY(0x78)`` 与
  ``TAG_IMF(0x7a)``。``TAG_KEY`` 若为 ``b"OATH\\x01"`` 前缀的 secure
  包装则用 OATH 专用密钥解密（与 FIDO PIN 无关），否则按明文 key 处理。
- v8.2 OATH 对象容器：FID ``EF_OATH_CRED + slot`` 处为 8 字节 ``PKO1``
  marker，manifest 位于 ``0xb0|slot`` / ``0xb1|slot``，record 位于
  ``0xb2|slot``（credential）/ ``0xb3|slot``（metadata）或
  ``0xb4|slot`` / ``0xb5|slot``（第二 manifest slot）。

上游源码核对来源（只读参考，Pico FIDO v8.2）：

- ``src/fido/files.h``：``EF_OATH_CRED=0xBA00``、``EF_OATH_CODE=0xBAFF``、
  ``EF_OTP_PIN=0x10A0``。
- ``src/fido/oath.c``：``MAX_OATH_CRED=255``；``TAG_NAME=0x71``、
  ``TAG_KEY=0x73``、``TAG_PROPERTY=0x78``、``TAG_IMF=0x7a``；
  ``OATH_TYPE_HOTP=0x10``、``OATH_TYPE_TOTP=0x20``、``OATH_TYPE_MASK=0xf0``；
  算法低 4 位 ``1=SHA1/2=SHA256/3=SHA512``；``PROP_TOUCH=0x02``；
  secure key 为 ``b"OATH" + 0x01 + AES-GCM V2``；OATH 密钥由
  ``derive_kbase`` 后再 HKDF info ``b"OATH/KEYS"`` 得到。
- ``src/fido/oath_container.c`` / ``oath_container.h``：
  marker magic ``b"PKO1"``、版本 1、slot 字节、保留 0；manifest 前缀
  ``0xb0/0xb1``，credential 前缀 ``0xb2/0xb4``，metadata 前缀
  ``0xb3/0xb5``；``FIDO_OATH_CONTAINER_KIND=0x0002``、
  ``FIDO_OATH_POLICY_ID=0x0201``、对象类型 credential=1/metadata=2；
  credential protection=AEAD_SECRET(2)、flags=
  MUTABLE|NON_EXPORTABLE|TRANSACTION_GROUP、transaction_group=1；
  metadata protection=AUTHENTICATED_PUBLIC(1)、flags=
  MUTABLE|TRANSACTION_GROUP、transaction_group=1；internal policy 原文为
  ``01011fff000004600000000000010000``（SHA256 前 16 字节即 policy hash）。
- ``src/fido/object_provider.h`` / ``object_provider.c``：
  ``FIDO_OATH_OBJECT_NAMESPACE=0x0003``；OATH provider 的
  ``load_root`` 与 ``load_public_root`` 均为 ``derive_kbase``，因此 manifest
  与所有 record（protection 1/2/3）均使用 kbase 作为根密钥，无 legacy 回退。
- ``pico-keys-sdk`` ``src/fs/object_container_store.c``：
  manifest slot 先校验 HMAC、descriptor 布局与 record header，再取有效
  generation 较新者；两个有效 manifest generation 相同视为错误。

本模块只做只读解析；所有错误信息只包含 fid/slot/object_type 等结构信息，
绝不包含 PIN、OATH secret、明文 key、密文或中间密钥。
"""
from __future__ import annotations

import base64
import hashlib
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Optional

from . import containers as ct
from . import flash_crypto as fc
from .flashfs import FlashFormatError, parse_tlv

# ---- files.h / oath.c 静态常量 ----
EF_OATH_CRED = 0xBA00
EF_OATH_CODE = 0xBAFF
EF_OTP_PIN = 0x10A0
MAX_OATH_CRED = 255
OATH_CREDENTIAL_SLOT_COUNT = MAX_OATH_CRED  # 0xBA00..0xBAFE；0xBAFF 为 EF_OATH_CODE

TAG_NAME = 0x71
TAG_KEY = 0x73
TAG_PROPERTY = 0x78
TAG_IMF = 0x7A

OATH_TYPE_HOTP = 0x10
OATH_TYPE_TOTP = 0x20
OATH_TYPE_MASK = 0xF0

ALG_HMAC_SHA1 = 0x01
ALG_HMAC_SHA256 = 0x02
ALG_HMAC_SHA512 = 0x03
ALG_MASK = 0x0F

PROP_INC = 0x01
PROP_TOUCH = 0x02

_OATH_TYPE_NAMES = {
    OATH_TYPE_TOTP: "TOTP",
    OATH_TYPE_HOTP: "HOTP",
}
_OATH_ALGORITHM_NAMES = {
    ALG_HMAC_SHA1: "SHA1",
    ALG_HMAC_SHA256: "SHA256",
    ALG_HMAC_SHA512: "SHA512",
}
_TOTP_PERIOD = 30

# ---- oath_container.c / oath_container.h / object_provider.h 常量 ----
FIDO_OATH_OBJECT_NAMESPACE = 0x0003
FIDO_OATH_CONTAINER_KIND = 0x0002
FIDO_OATH_POLICY_ID = 0x0201
FIDO_OATH_OBJECT_CREDENTIAL = 0x0001
FIDO_OATH_OBJECT_METADATA = 0x0002

FIDO_OATH_CONTAINER_MARKER_MAGIC = b"PKO1"
FIDO_OATH_CONTAINER_MARKER_SIZE = 8
FIDO_OATH_CONTAINER_MARKER_VERSION = 1

FIDO_OATH_MANIFEST_SLOT_0_PREFIX = 0xB0
FIDO_OATH_MANIFEST_SLOT_1_PREFIX = 0xB1
FIDO_OATH_CREDENTIAL_SLOT_0_PREFIX = 0xB2
FIDO_OATH_METADATA_SLOT_0_PREFIX = 0xB3
FIDO_OATH_CREDENTIAL_SLOT_1_PREFIX = 0xB4
FIDO_OATH_METADATA_SLOT_1_PREFIX = 0xB5

# oath_container.c: oath_internal_policy（FILE_OBJECT_POLICY_FORMAT_VERSION=1）
OATH_INTERNAL_POLICY = bytes.fromhex("01011fff000004600000000000010000")
OATH_POLICY_HASH = hashlib.sha256(OATH_INTERNAL_POLICY).digest()[:16]

_OATH_CREDENTIAL_FLAGS = (
    ct.FILE_OBJECT_FLAG_MUTABLE
    | ct.FILE_OBJECT_FLAG_NON_EXPORTABLE
    | ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP
)
_OATH_METADATA_FLAGS = (
    ct.FILE_OBJECT_FLAG_MUTABLE | ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP
)
_OATH_TRANSACTION_GROUP = 1


class OathRecordError(ct.ContainerError):
    """OATH 记录/容器格式、布局、解密或校验错误。

    继承 ``ContainerError`` 便于上层统一映射容器损坏；错误消息只包含
    fid/slot/object_type 等结构信息，不包含任何 secret/key/密文。
    """


@dataclass(frozen=True)
class OathAccount:
    """离线解析出的 OATH 账户（secret 不进入 repr）。"""

    name: str
    type: str
    algorithm: str
    digits: int
    secret: bytes = field(repr=False)
    period: Optional[int] = _TOTP_PERIOD
    counter: Optional[int] = None
    touch_required: bool = False
    uri: str = ""

    @property
    def secret_base32(self) -> str:
        """标准 Base32（大写、无 padding），与 picokey-oath 接受格式一致。"""
        return base64.b32encode(self.secret).decode("ascii").rstrip("=")

    @property
    def secret_hex(self) -> str:
        return self.secret.hex()

    def as_dict(self) -> dict[str, Any]:
        """JSON 输出字段（不包含原始 secret bytes）。"""
        return {
            "name": self.name,
            "type": self.type,
            "algorithm": self.algorithm,
            "digits": self.digits,
            "secret_base32": self.secret_base32,
            "secret_hex": self.secret_hex,
            "period": self.period,
            "counter": self.counter,
            "touch_required": self.touch_required,
            "uri": self.uri,
        }


def oath_policy_hash() -> bytes:
    """OATH internal policy 0x0201 的 policy hash（SHA256 前 16 字节）。"""
    return OATH_POLICY_HASH


def oath_manifest_fid(slot: int, manifest_slot: int) -> int:
    """OATH manifest FID：slot 0 为 ``0xb0|slot``，slot 1 为 ``0xb1|slot``。"""
    if not 0 <= int(slot) <= 0xFF:
        raise OathRecordError("OATH slot 超出范围")
    if manifest_slot == 0:
        prefix = FIDO_OATH_MANIFEST_SLOT_0_PREFIX
    elif manifest_slot == 1:
        prefix = FIDO_OATH_MANIFEST_SLOT_1_PREFIX
    else:
        raise OathRecordError("OATH manifest_slot 必须为 0 或 1")
    return (prefix << 8) | int(slot)


def oath_record_fid(slot: int, manifest_slot: int, object_type: int) -> int:
    """OATH record FID（credential/metadata × manifest slot 0/1）。"""
    if not 0 <= int(slot) <= 0xFF:
        raise OathRecordError("OATH slot 超出范围")
    if manifest_slot not in (0, 1):
        raise OathRecordError("OATH manifest_slot 必须为 0 或 1")
    if object_type == FIDO_OATH_OBJECT_CREDENTIAL:
        prefix = (
            FIDO_OATH_CREDENTIAL_SLOT_0_PREFIX
            if manifest_slot == 0
            else FIDO_OATH_CREDENTIAL_SLOT_1_PREFIX
        )
    elif object_type == FIDO_OATH_OBJECT_METADATA:
        prefix = (
            FIDO_OATH_METADATA_SLOT_0_PREFIX
            if manifest_slot == 0
            else FIDO_OATH_METADATA_SLOT_1_PREFIX
        )
    else:
        raise OathRecordError("OATH object_type 不受支持")
    return (prefix << 8) | int(slot)


def is_oath_marker(payload: Any, fid: int) -> bool:
    """判断 payload 是否是指定 FID 的有效 ``PKO1`` OATH 容器 marker。"""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return False
    raw = bytes(payload)
    if len(raw) != FIDO_OATH_CONTAINER_MARKER_SIZE:
        return False
    if raw[0:4] != FIDO_OATH_CONTAINER_MARKER_MAGIC:
        return False
    if raw[4] != FIDO_OATH_CONTAINER_MARKER_VERSION:
        return False
    offset = int(fid) - EF_OATH_CRED
    if not 0 <= offset <= 0xFF:
        return False
    return raw[5] == (int(fid) & 0xFF) and raw[6] == 0 and raw[7] == 0


def _validate_serial_hash(serial_hash: Any) -> bytes:
    if not isinstance(serial_hash, (bytes, bytearray, memoryview)):
        raise TypeError("serial_hash 必须是 bytes/bytearray/memoryview")
    raw = bytes(serial_hash)
    if len(raw) != 32:
        raise OathRecordError("serial_hash 长度必须为 32 字节")
    return raw


def _first_tag(items: list[tuple[int, bytes]], tag: int) -> Optional[bytes]:
    for item_tag, value in items:
        if item_tag == tag:
            return value
    return None


def _decode_name(name_raw: bytes, context: str) -> str:
    try:
        return name_raw.decode("utf-8")
    except UnicodeDecodeError:
        raise OathRecordError(f"OATH 名称不是有效 UTF-8 ({context})") from None


def _build_otpauth_uri(
    name: str,
    account_type: str,
    algorithm: str,
    digits: int,
    secret: bytes,
    *,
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
        params.append(("period", str(_TOTP_PERIOD if period is None else period)))
    query = urllib.parse.urlencode(
        params, quote_via=urllib.parse.quote, safe=""
    )
    return f"otpauth://{netloc}/{label_quoted}?{query}"


def _account_from_parsed_credential(
    items: list[tuple[int, bytes]],
    serial_hash: bytes,
    *,
    context: str,
) -> OathAccount:
    name_raw = _first_tag(items, TAG_NAME)
    if name_raw is None:
        raise OathRecordError(f"OATH 记录缺少 NAME 标签 ({context})")
    key_raw = _first_tag(items, TAG_KEY)
    if key_raw is None:
        raise OathRecordError(f"OATH 记录缺少 KEY 标签 ({context})")
    name = _decode_name(name_raw, context)

    try:
        plain_key = fc.decrypt_oath_key(key_raw, serial_hash)
    except (fc.CryptoError, ValueError):
        raise OathRecordError(f"OATH 密钥解密/校验失败 ({context})") from None
    if not isinstance(plain_key, (bytes, bytearray)):
        raise OathRecordError(f"OATH key 数据类型无效 ({context})")
    plain_key = bytes(plain_key)
    if len(plain_key) < 3:
        raise OathRecordError(
            f"OATH key 长度不足 ({context}, len={len(plain_key)})"
        )

    type_byte = plain_key[0]
    type_nibble = type_byte & OATH_TYPE_MASK
    account_type = _OATH_TYPE_NAMES.get(type_nibble)
    if account_type is None:
        raise OathRecordError(f"OATH 类型不受支持 ({context})")
    algorithm = _OATH_ALGORITHM_NAMES.get(type_byte & ALG_MASK)
    if algorithm is None:
        raise OathRecordError(f"OATH 算法不受支持 ({context})")
    digits = plain_key[1]
    if digits not in (6, 8):
        raise OathRecordError(f"OATH digits 不受支持 ({context})")
    secret = plain_key[2:]
    if not secret:
        raise OathRecordError(f"OATH secret 为空 ({context})")

    property_raw = _first_tag(items, TAG_PROPERTY)
    touch_required = bool(
        property_raw and len(property_raw) > 0 and (property_raw[0] & PROP_TOUCH)
    )

    if account_type == "HOTP":
        imf_raw = _first_tag(items, TAG_IMF)
        if imf_raw is None or len(imf_raw) != 8:
            raise OathRecordError(f"OATH HOTP counter 无效或缺失 ({context})")
        counter: Optional[int] = int.from_bytes(imf_raw, "big")
        period: Optional[int] = None
    else:
        counter = None
        period = _TOTP_PERIOD

    uri = _build_otpauth_uri(
        name,
        account_type,
        algorithm,
        digits,
        secret,
        period=period,
        counter=counter,
    )
    return OathAccount(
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


def _parse_tlv_or_error(
    payload: bytes, *, context: str
) -> list[tuple[int, bytes]]:
    try:
        return parse_tlv(payload)
    except FlashFormatError as exc:
        raise OathRecordError(f"OATH TLV 无效 ({context}): {exc}") from None


def _parse_legacy_account(
    payload: bytes, serial_hash: bytes, *, fid: int
) -> OathAccount:
    context = f"fid=0x{fid:04x}"
    items = _parse_tlv_or_error(payload, context=context)
    return _account_from_parsed_credential(items, serial_hash, context=context)


def _validate_oath_descriptor(slot: int, desc: ct.ObjectDescriptor) -> None:
    if desc.object_type not in (
        FIDO_OATH_OBJECT_CREDENTIAL,
        FIDO_OATH_OBJECT_METADATA,
    ):
        raise OathRecordError(
            f"OATH descriptor object_type 无效 (slot={slot}, "
            f"object_type={desc.object_type})"
        )
    if desc.object_tag != 0:
        raise OathRecordError(
            f"OATH descriptor object_tag 非 0 (slot={slot}, "
            f"object_type={desc.object_type})"
        )
    if desc.policy_id != FIDO_OATH_POLICY_ID:
        raise OathRecordError(
            f"OATH descriptor policy_id 无效 (slot={slot}, "
            f"object_type={desc.object_type})"
        )
    if desc.key_domain != 0:
        raise OathRecordError(
            f"OATH descriptor key_domain 非 0 (slot={slot}, "
            f"object_type={desc.object_type})"
        )
    if desc.record_id > 0xFFFF:
        raise OathRecordError(
            f"OATH descriptor record_id 超出范围 (slot={slot}, "
            f"object_type={desc.object_type})"
        )
    record_fid = int(desc.record_id)
    expected_fids = {
        oath_record_fid(slot, 0, desc.object_type),
        oath_record_fid(slot, 1, desc.object_type),
    }
    if record_fid not in expected_fids:
        raise OathRecordError(
            f"OATH descriptor record_id 与布局不匹配 (slot={slot}, "
            f"object_type={desc.object_type}, fid=0x{record_fid:04x})"
        )
    if desc.object_type == FIDO_OATH_OBJECT_CREDENTIAL:
        if (
            desc.protection != ct.FILE_OBJECT_PROTECTION_AEAD_SECRET
            or desc.flags != _OATH_CREDENTIAL_FLAGS
            or desc.transaction_group != _OATH_TRANSACTION_GROUP
        ):
            raise OathRecordError(
                f"OATH credential descriptor protection/flags 无效 (slot={slot}, "
                f"object_type={desc.object_type})"
            )
    else:
        if (
            desc.protection != ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
            or desc.flags != _OATH_METADATA_FLAGS
            or desc.transaction_group != _OATH_TRANSACTION_GROUP
        ):
            raise OathRecordError(
                f"OATH metadata descriptor protection/flags 无效 (slot={slot}, "
                f"object_type={desc.object_type})"
            )


def _validate_oath_manifest_layout(manifest: ct.Manifest, slot: int) -> None:
    if manifest.namespace_id != FIDO_OATH_OBJECT_NAMESPACE:
        raise OathRecordError(
            f"OATH manifest namespace 不匹配 (slot={slot})"
        )
    if manifest.container_kind != FIDO_OATH_CONTAINER_KIND:
        raise OathRecordError(
            f"OATH manifest container_kind 不匹配 (slot={slot})"
        )
    if manifest.container_id != slot:
        raise OathRecordError(
            f"OATH manifest container_id 不匹配 (slot={slot})"
        )
    if manifest.object_count == 0:
        raise OathRecordError(f"OATH manifest 没有对象 (slot={slot})")
    for desc in manifest.objects:
        _validate_oath_descriptor(slot, desc)


def _load_oath_manifests(
    flash: Any, slot: int, kbase: bytes
) -> list[tuple[int, ct.Manifest]]:
    valid: list[tuple[int, ct.Manifest]] = []
    last_error: Optional[str] = None
    for manifest_slot in (0, 1):
        fid = oath_manifest_fid(slot, manifest_slot)
        raw = flash.get_file(fid)
        if raw is None:
            continue
        try:
            manifest = ct.parse_manifest(raw, root=kbase, verify=True)
            _validate_oath_manifest_layout(manifest, slot)
            for desc in manifest.objects:
                if desc.record_id > 0xFFFF:
                    raise ct.ContainerFormatError(
                        f"OATH record_id 超出范围 (slot={slot}, "
                        f"object_type={desc.object_type})"
                    )
                rec_raw = flash.get_file(int(desc.record_id))
                if rec_raw is None:
                    raise ct.ContainerFormatError(
                        f"OATH record 缺失 (slot={slot}, "
                        f"fid=0x{int(desc.record_id):04x}, "
                        f"object_type={desc.object_type})"
                    )
                ct.parse_record(rec_raw, manifest, desc)
        except ct.ContainerError as exc:
            last_error = str(exc)
            continue
        valid.append((manifest_slot, manifest))

    if not valid:
        message = f"OATH 容器缺少有效 manifest 或校验失败 (slot={slot})"
        if last_error:
            message += f": {last_error}"
        raise OathRecordError(message)
    if (
        len(valid) == 2
        and valid[0][1].generation == valid[1][1].generation
    ):
        raise OathRecordError(
            f"OATH 容器两个 manifest generation 相同 (slot={slot})"
        )
    valid.sort(key=lambda item: item[1].generation, reverse=True)
    return valid


def _read_oath_object(
    flash: Any,
    slot: int,
    object_type: int,
    valid_manifests: list[tuple[int, ct.Manifest]],
    root: ct.RootCandidate,
) -> bytes:
    # valid_manifests 已按 generation 降序排列，第一个即 current。
    # current manifest 缺少该对象 descriptor 时不得回退旧 generation。
    current_manifest = valid_manifests[0][1]
    current_desc = current_manifest.find(object_type, 0)
    if current_desc is None:
        raise OathRecordError(
            f"OATH 当前 manifest 缺少对象 (slot={slot}, "
            f"object_type={object_type})"
        )

    # 仅当 current 存在 descriptor 但 record 缺失/unseal 失败时，
    # 才尝试旧的有效 manifest 中包含同一 object_type descriptor 的候选。
    attempts: list[tuple[ct.Manifest, ct.ObjectDescriptor]] = [
        (current_manifest, current_desc)
    ]
    for _manifest_slot, manifest in valid_manifests[1:]:
        desc = manifest.find(object_type, 0)
        if desc is not None:
            attempts.append((manifest, desc))

    last_record_fid: Optional[int] = None
    last_error: Optional[str] = None
    for manifest, desc in attempts:
        record_fid = int(desc.record_id)
        last_record_fid = record_fid
        rec_raw = flash.get_file(record_fid)
        if rec_raw is None:
            last_error = (
                f"record 缺失 (slot={slot}, fid=0x{record_fid:04x}, "
                f"object_type={object_type})"
            )
            continue
        try:
            return ct.unseal_record(
                rec_raw, manifest, desc, root, OATH_POLICY_HASH
            )
        except ct.ContainerError as exc:
            last_error = str(exc)
            continue
    fid_part = (
        f", fid=0x{last_record_fid:04x}"
        if last_record_fid is not None
        else ""
    )
    message = (
        f"OATH 容器对象读取/解密失败 (slot={slot}{fid_part}, "
        f"object_type={object_type})"
    )
    if last_error:
        message += f": {last_error}"
    raise OathRecordError(message)


def _extract_container_account(
    flash: Any, slot: int, serial_hash: bytes, kbase: bytes
) -> OathAccount:
    valid_manifests = _load_oath_manifests(flash, slot, kbase)
    root = ct.RootCandidate(
        name="oath",
        namespace_id=FIDO_OATH_OBJECT_NAMESPACE,
        manifest_root=kbase,
        public_root=kbase,
        secret_root=kbase,
    )

    metadata_raw = _read_oath_object(
        flash,
        slot,
        FIDO_OATH_OBJECT_METADATA,
        valid_manifests,
        root,
    )
    metadata_items = _parse_tlv_or_error(
        metadata_raw, context=f"slot={slot} metadata"
    )
    if _first_tag(metadata_items, TAG_NAME) is None:
        raise OathRecordError(
            f"OATH metadata 缺少 NAME 标签 (slot={slot})"
        )
    metadata_key = _first_tag(metadata_items, TAG_KEY)
    if metadata_key is None or len(metadata_key) < 2:
        raise OathRecordError(
            f"OATH metadata KEY 无效 (slot={slot})"
        )

    credential_raw = _read_oath_object(
        flash,
        slot,
        FIDO_OATH_OBJECT_CREDENTIAL,
        valid_manifests,
        root,
    )
    credential_items = _parse_tlv_or_error(
        credential_raw, context=f"slot={slot} credential"
    )
    return _account_from_parsed_credential(
        credential_items,
        serial_hash,
        context=f"slot={slot}",
    )


def extract_oath(flash: Any, serial_hash: Any) -> list[OathAccount]:
    """提取全部 OATH/TOTP/HOTP 账户（按 slot/FID 升序）。

    找不到任何 OATH 记录时返回空列表。无法识别或损坏的记录/容器抛出
    ``OathRecordError``（消息包含 fid/slot 但不包含 secret）。
    """
    sh = _validate_serial_hash(serial_hash)
    kbase_buf = bytearray(fc.derive_kbase(sh))
    try:
        kbase = bytes(kbase_buf)
        accounts: list[OathAccount] = []
        for slot in range(OATH_CREDENTIAL_SLOT_COUNT):
            fid = EF_OATH_CRED + slot
            payload = flash.get_file(fid)
            if payload is None:
                continue
            if isinstance(payload, (bytearray, memoryview)):
                payload = bytes(payload)
            if not isinstance(payload, bytes):
                raise OathRecordError(
                    f"OATH 记录数据无效 (fid=0x{fid:04x})"
                )
            if is_oath_marker(payload, fid):
                accounts.append(
                    _extract_container_account(flash, slot, sh, kbase)
                )
                continue
            if payload[:4] == FIDO_OATH_CONTAINER_MARKER_MAGIC:
                raise OathRecordError(
                    f"OATH 容器 marker 无效 (fid=0x{fid:04x})"
                )
            accounts.append(_parse_legacy_account(payload, sh, fid=fid))
        return accounts
    finally:
        for i in range(len(kbase_buf)):
            kbase_buf[i] = 0


__all__ = [
    # 异常
    "OathRecordError",
    # 数据结构
    "OathAccount",
    # 常量
    "EF_OATH_CRED",
    "EF_OATH_CODE",
    "EF_OTP_PIN",
    "MAX_OATH_CRED",
    "TAG_NAME",
    "TAG_KEY",
    "TAG_PROPERTY",
    "TAG_IMF",
    "OATH_TYPE_HOTP",
    "OATH_TYPE_TOTP",
    "OATH_TYPE_MASK",
    "ALG_HMAC_SHA1",
    "ALG_HMAC_SHA256",
    "ALG_HMAC_SHA512",
    "ALG_MASK",
    "PROP_INC",
    "PROP_TOUCH",
    "FIDO_OATH_OBJECT_NAMESPACE",
    "FIDO_OATH_CONTAINER_KIND",
    "FIDO_OATH_POLICY_ID",
    "FIDO_OATH_OBJECT_CREDENTIAL",
    "FIDO_OATH_OBJECT_METADATA",
    "FIDO_OATH_CONTAINER_MARKER_MAGIC",
    "FIDO_OATH_CONTAINER_MARKER_SIZE",
    "FIDO_OATH_CONTAINER_MARKER_VERSION",
    "OATH_INTERNAL_POLICY",
    "OATH_POLICY_HASH",
    # 函数
    "oath_policy_hash",
    "oath_manifest_fid",
    "oath_record_fid",
    "is_oath_marker",
    "extract_oath",
]
