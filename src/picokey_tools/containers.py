"""Pico FIDO 8.2 PKO 对象容器与 resident passkey 离线解析。

本模块实现通用 PKOC manifest / PKOR record 容器层、resident 容器发现、
resident 凭据组装、导入凭据解析以及原生凭据的私钥/扩展派生。它只做只读
解析与密码学校验；所有错误信息只包含结构信息（slot/fid/object_type/长度），
绝不包含 PIN、keydev、私钥、明文 secret 或密文。

上游实现核对来源（只读参考，Pico FIDO v8.2 + Pico Keys SDK）：

- ``pico-fido`` ``src/fido/resident_container.h``（v8.2 标签，T3 开始时从
  上游公开仓库核对存在后读取）：
  ``FIDO_RESIDENT_CONTAINER_KIND=0x0001``，
  ``FIDO_RESIDENT_OBJECT_RP_ID_HASH=1`` 至 ``FIDO_RESIDENT_OBJECT_STATE=7``，
  ``FIDO_RESIDENT_METADATA_SIZE=6``，
  status ``ACTIVE=0/EXPIRED=1/REVOKED=2``，
  properties ``NATIVE=0x00/IMPORTED=0x01/BUTTON_TRUE=0x02/BUTTON_FALSE=0x04``。
- ``pico-fido`` ``src/fido/object_provider.h`` / ``object_provider.c``：
  - ``FIDO_OBJECT_NAMESPACE=0x0002``、``FIDO_OATH_OBJECT_NAMESPACE=0x0003``、
    ``FIDO_OTP_OBJECT_NAMESPACE=0x0004``；
  - primary FIDO provider：``load_root=load_keydev``，
    ``load_public_root=derive_kbase``；manifest 校验使用 public root
    （``load_root(public_root=true)`` 取 ``load_public_root`` = kbase），
    protection=1 记录使用 public root=kbase，protection=2/3 使用 secret
    root=keydev；
  - legacy FIDO provider：未设置 ``load_public_root``，所有 root（manifest、
    protection=1、2/3）均回退 ``load_root=load_keydev``；
  - OATH provider：namespace 3，``load_root=load_public_root=derive_kbase``。
- ``pico-fido`` ``src/fido/resident_container_82.c`` / 仓库 ``resident_container.c``：
  marker ``PKF1`` + version + slot + 0 + 0（8 字节，FID 为 EF_CRED+slot，
  ``EF_CRED=0xCF00`` 来自 ``files.h``）；manifest 前缀 ``0xd1``/``0xd2``；
  记录 FID 由 descriptor 的 ``record_id`` 直接给出，校验当前/legacy FID 布局；
  ``resident_internal_policy`` 原文为
  ``01 01 1f ff 00 00 04 60 00 00 00 00 00 01 00 00``，其 SHA256 前 16 字节
  即 policy hash。
- ``pico-keys-sdk`` ``src/fs/object_container.c`` / ``object_crypto_provider.c`` /
  ``object_policy.c``：
  - manifest 32 字节头、36 字节 descriptor、16 字节 HMAC tag；
  - manifest key = HKDF-SHA256(salt=空, ikm=root,
    info=u16be(namespace)||"PKOC/manifest/v1", len=32)，
    tag = HMAC-SHA256(key, manifest[:-16])[:16]；
  - record domain key = HKDF-SHA256(salt=空, ikm=root_for_protection,
    info=u16be(namespace)||key_domain(1)||"PKOC/domain/v1", len=32)；
  - record key = HKDF-SHA256(salt=空, ikm=domain_key,
    info="PKOC/object/v1"||aad(55), len=32)；
  - 55 字节 AAD 布局与 ``build_record_aad`` 一致；
  - protection=1：stored 即明文，tag = HMAC-SHA256(key, aad||nonce||stored)[:16]；
    protection=2/3：AES-256-GCM，nonce=12 字节 header nonce，tag=16；
  - 两 manifest slot 取有效 generation 较新者；相同 generation 视为损坏；
    primary 失败时按源码顺序回退 legacy。
- ``pico-fido`` ``src/fido/credential_82.c`` / ``cbor_cred_mgmt_82.c``：
  CBOR 凭据 map 字段 1..13；原生凭据私钥与 largeBlobKey/hmac-secret 的
  key_seed 选择规则（resident id 稳定密钥 2.6 用 resident id，否则 credential
  envelope），并复用 ``flash_crypto`` 的派生原语。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass, fields as dataclass_fields
from typing import Any, Iterable, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from . import flash_crypto as fc
from .flashfs import FlashImage

# ---- 来自 fido.h / files.h / object_provider.h 的静态常量 ----
EF_CRED = 0xCF00  # EF_CRED .. EF_CRED+0xFF，slot 0..255
FIDO_OBJECT_NAMESPACE = 0x0002
FIDO_OATH_OBJECT_NAMESPACE = 0x0003
FIDO_OTP_OBJECT_NAMESPACE = 0x0004

# ---- resident_container.h 常量 ----
FIDO_RESIDENT_CONTAINER_KIND = 0x0001
FIDO_RESIDENT_POLICY_ID = 0x0200
FIDO_RESIDENT_OBJECT_RP_ID_HASH = 0x0001
FIDO_RESIDENT_OBJECT_CLIENT_ID = 0x0002
FIDO_RESIDENT_OBJECT_CREDENTIAL = 0x0003
FIDO_RESIDENT_OBJECT_PUBLIC_KEY = 0x0004
FIDO_RESIDENT_OBJECT_METADATA = 0x0005
FIDO_RESIDENT_OBJECT_PRIVATE_KEY = 0x0006
FIDO_RESIDENT_OBJECT_STATE = 0x0007
FIDO_RESIDENT_METADATA_SIZE = 6

FIDO_RESIDENT_STATUS_ACTIVE = 0
FIDO_RESIDENT_STATUS_EXPIRED = 1
FIDO_RESIDENT_STATUS_REVOKED = 2
FIDO_RESIDENT_STATUS_NAMES = {
    FIDO_RESIDENT_STATUS_ACTIVE: "active",
    FIDO_RESIDENT_STATUS_EXPIRED: "expired",
    FIDO_RESIDENT_STATUS_REVOKED: "revoked",
}

FIDO_RESIDENT_PROPERTY_NATIVE = 0x00
FIDO_RESIDENT_PROPERTY_IMPORTED = 0x01
FIDO_RESIDENT_PROPERTY_BUTTON_TRUE = 0x02
FIDO_RESIDENT_PROPERTY_BUTTON_FALSE = 0x04
FIDO_RESIDENT_PROPERTY_BUTTON_MASK = (
    FIDO_RESIDENT_PROPERTY_BUTTON_TRUE | FIDO_RESIDENT_PROPERTY_BUTTON_FALSE
)

# ---- resident_container.c 布局常量 ----
FIDO_RESIDENT_CONTAINER_MARKER_MAGIC = b"PKF1"
FIDO_RESIDENT_CONTAINER_MARKER_SIZE = 8
FIDO_RESIDENT_CONTAINER_MARKER_VERSION = 1
RESIDENT_MANIFEST_SLOT_0_PREFIX = 0xD1
RESIDENT_MANIFEST_SLOT_1_PREFIX = 0xD2
RESIDENT_RECORD_SLOT_0_PREFIX = 0xD3
RESIDENT_RECORD_SLOT_1_PREFIX = 0xD7
RESIDENT_RECORD_PRIVATE_SLOT_0_PREFIX = 0xE0
RESIDENT_RECORD_PRIVATE_SLOT_1_PREFIX = 0xE1
RESIDENT_RECORD_STATE_SLOT_0_PREFIX = 0xE2
RESIDENT_RECORD_STATE_SLOT_1_PREFIX = 0xE3
RESIDENT_RECORD_METADATA_SLOT_0_PREFIX = 0xDB
RESIDENT_RECORD_METADATA_SLOT_1_PREFIX = 0xDC

# resident_internal_policy 原文（16 字节；格式版本 + 规则数 + 1 条 14 字节规则）
RESIDENT_INTERNAL_POLICY = bytes.fromhex("01011fff000004600000000000010000")

# ---- object_container.h 常量 ----
FILE_OBJECT_MANIFEST_FORMAT_VERSION = 1
FILE_OBJECT_MANIFEST_HEADER_SIZE = 32
FILE_OBJECT_DESCRIPTOR_SIZE = 36
FILE_OBJECT_MANIFEST_MAX_OBJECTS = 8
FILE_OBJECT_EXTENSION_HEADER_SIZE = 4
FILE_OBJECT_EXTENSION_FLAG_CRITICAL = 0x01

FILE_OBJECT_RECORD_FORMAT_VERSION = 1
FILE_OBJECT_RECORD_HEADER_SIZE = 40
FILE_OBJECT_RECORD_NONCE_SIZE = 12
FILE_OBJECT_RECORD_AAD_SIZE = 55
FILE_OBJECT_POLICY_HASH_SIZE = 16
FILE_OBJECT_AUTH_TAG_SIZE = 16

FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC = 1
FILE_OBJECT_PROTECTION_AEAD_SECRET = 2
FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL = 3

FILE_OBJECT_FLAG_INLINE = 0x0001
FILE_OBJECT_FLAG_MUTABLE = 0x0002
FILE_OBJECT_FLAG_NON_EXPORTABLE = 0x0004
FILE_OBJECT_FLAG_GENERIC_READABLE = 0x0008
FILE_OBJECT_FLAG_TRANSACTION_GROUP = 0x0010
FILE_OBJECT_FLAG_MONOTONIC = 0x0020
FILE_OBJECT_FLAG_MASK = 0x003F

MANIFEST_LABEL = b"PKOC/manifest/v1"
DOMAIN_LABEL = b"PKOC/domain/v1"
OBJECT_LABEL = b"PKOC/object/v1"


class ContainerError(ValueError):
    """容器相关错误基类（消息不含任何密钥/明文/密文）。"""


class ContainerFormatError(ContainerError):
    """容器结构、长度、CBOR 或字段格式错误。"""


class ContainerIntegrityError(ContainerError):
    """容器 HMAC / AEAD 校验或解密失败。"""


@dataclass(frozen=True)
class ObjectDescriptor:
    object_type: int
    object_tag: int = 0
    generation: int = 1
    logical_size: int = 0
    record_id: int = 0
    stored_size: int = 0
    policy_id: int = FIDO_RESIDENT_POLICY_ID
    key_domain: int = 0
    protection: int = FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
    flags: int = 0
    extension_offset: int = 0
    extension_size: int = 0
    transaction_group: int = 0

    def to_dict(self) -> dict[str, int]:
        return {f.name: getattr(self, f.name) for f in dataclass_fields(self)}


@dataclass(frozen=True)
class Manifest:
    flags: int = 0
    namespace_id: int = 0
    container_kind: int = 0
    container_id: int = 0
    generation: int = 0
    previous_generation: int = 0
    extension_offset: int = 0
    extension_size: int = 0
    total_size: int = 0
    object_count: int = 0
    objects: tuple[ObjectDescriptor, ...] = ()

    @property
    def has_object(self) -> bool:
        return self.object_count > 0

    def find(self, object_type: int, object_tag: int = 0) -> Optional[ObjectDescriptor]:
        for obj in self.objects:
            if obj.object_type == object_type and obj.object_tag == object_tag:
                return obj
        return None


@dataclass(frozen=True)
class RecordInfo:
    record_id: int
    stored_size: int
    logical_size: int
    generation: int
    protection: int
    payload_offset: int = FILE_OBJECT_RECORD_HEADER_SIZE
    tag_offset: int = 0
    nonce: bytes = b""


@dataclass(frozen=True)
class RootCandidate:
    """一组显式容器根密钥（manifest / protection=1 / protection=2,3）。"""

    name: str
    namespace_id: int
    manifest_root: Optional[bytes]
    public_root: Optional[bytes]
    secret_root: Optional[bytes]

    def root_for_protection(self, protection: int) -> Optional[bytes]:
        if protection == FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC:
            return self.public_root
        if protection in (
            FILE_OBJECT_PROTECTION_AEAD_SECRET,
            FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL,
        ):
            return self.secret_root
        return None


@dataclass(frozen=True)
class ResidentCredential:
    """离线解析出的 resident passkey（字段与 CLI JSON schema 对齐）。"""

    slot: int
    rp_id: str
    rp_id_hash: str
    user_id_hex: str
    user_name: str
    user_display_name: str
    credential_id_hex: str
    credential_id_b64url: str
    resident_id_hex: str
    alg: int
    alg_name: str
    curve: int
    curve_name: str
    public_key_cose_hex: Optional[str]
    private_key_hex: Optional[str]
    private_key_pem: Optional[str]
    private_key_encoding: str
    cred_protect: int
    cred_blob_hex: Optional[str]
    hmac_secret: bool
    large_blob_key_hex: Optional[str]
    third_party_payment: bool
    use_sign_count: bool
    imported: bool
    status: int
    status_name: str = "active"
    properties: int = 0
    expiration: int = 0
    board_creation: int = 0
    rtc_creation: Optional[int] = None
    opts_rk: Optional[bool] = None
    hmac_secret_key_hex: Optional[str] = None
    large_blob_key_enabled: bool = False
    public_key_kty: Optional[int] = None
    public_key_alg: Optional[int] = None
    public_key_crv: Optional[int] = None
    public_key_x_hex: Optional[str] = None
    public_key_y_hex: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in dataclass_fields(self)}


_ALG_NAMES = {
    -7: "ES256",
    -8: "EdDSA",
    -9: "ESP256",
    -19: "Ed25519",
    -25: "ECDH-ES+HKDF-256",
    -35: "ES384",
    -36: "ES512",
    -47: "ES256K",
    -51: "ESP384",
    -52: "ESP512",
    -53: "Ed448",
    -257: "RS256",
    -258: "RS384",
    -259: "RS512",
    -265: "ESB256",
    -267: "ESB384",
    -268: "ESB512",
}

_CURVE_NAMES = {
    fc.FIDO2_CURVE_P256: "P-256",
    fc.FIDO2_CURVE_P384: "P-384",
    fc.FIDO2_CURVE_P521: "P-521",
    fc.FIDO2_CURVE_X25519: "X25519",
    fc.FIDO2_CURVE_X448: "X448",
    fc.FIDO2_CURVE_ED25519: "Ed25519",
    fc.FIDO2_CURVE_ED448: "Ed448",
    fc.FIDO2_CURVE_P256K1: "P-256K1",
    fc.FIDO2_CURVE_BP256R1: "BP256R1",
    fc.FIDO2_CURVE_BP384R1: "BP384R1",
    fc.FIDO2_CURVE_BP512R1: "BP512R1",
}

_IMPORTED_EC_CURVES = {
    fc.FIDO2_CURVE_P256: (ec.SECP256R1(), 32),
    fc.FIDO2_CURVE_P384: (ec.SECP384R1(), 48),
    fc.FIDO2_CURVE_P521: (ec.SECP521R1(), 66),
    fc.FIDO2_CURVE_P256K1: (ec.SECP256K1(), 32),
}


def algorithm_name(alg: int) -> str:
    return _ALG_NAMES.get(alg, f"unknown({alg})")


def curve_name(curve: int) -> str:
    return _CURVE_NAMES.get(curve, f"unknown({curve})")


# ---------------------------------------------------------------------------
# 根密钥解析（严格对应 object_provider.c）
# ---------------------------------------------------------------------------
def _as_root_bytes(root: Any, name: str) -> bytes:
    if isinstance(root, (bytes, bytearray, memoryview)):
        raw = bytes(root)
    else:
        raise TypeError(f"{name} 必须是 bytes/bytearray/memoryview")
    if len(raw) != 32:
        raise ContainerFormatError(f"{name} 长度必须为 32 字节")
    return raw


def resolve_fido_roots(
    serial_hash: bytes,
    keydev: Optional[bytes] = None,
) -> tuple[RootCandidate, ...]:
    """按 ``object_provider.c`` 解析 FIDO 对象容器根候选（primary 在前）。

    ``derive_kbase(serial_hash)`` 为 public root（manifest 与 protection=1）。
    primary provider 的 secret root（protection=2/3）为 keydev；legacy provider
    没有 ``load_public_root``，其 manifest/public/secret 全部回退 keydev。
    当 ``keydev`` 为 ``None`` 时仍返回 primary（public 根可用，secret 为 None），
    以便无 PIN 结构解析只做 public 根校验。
    """
    sh = bytes(serial_hash)
    if len(sh) != 32:
        raise ContainerFormatError("serial_hash 长度必须为 32 字节")
    kbase = fc.derive_kbase(sh)
    kd: Optional[bytes]
    if keydev is None:
        kd = None
    else:
        kd = _as_root_bytes(keydev, "keydev")
    candidates = [
        RootCandidate(
            name="primary",
            namespace_id=FIDO_OBJECT_NAMESPACE,
            manifest_root=kbase,
            public_root=kbase,
            secret_root=kd,
        )
    ]
    if kd is not None:
        candidates.append(
            RootCandidate(
                name="legacy",
                namespace_id=FIDO_OBJECT_NAMESPACE,
                manifest_root=kd,
                public_root=kd,
                secret_root=kd,
            )
        )
    return tuple(candidates)


# ---------------------------------------------------------------------------
# 通用 PKOC manifest / PKOR record 容器层
# ---------------------------------------------------------------------------
def _hkdf_sha256_empty_salt(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=bytes(info),
    ).derive(bytes(ikm))


def _derive_manifest_key(namespace_id: int, root: bytes) -> bytes:
    info = struct.pack(">H", namespace_id) + MANIFEST_LABEL
    return _hkdf_sha256_empty_salt(root, info, 32)


def _derive_domain_key(namespace_id: int, key_domain: int, root: bytes) -> bytes:
    info = (
        struct.pack(">H", namespace_id)
        + bytes([key_domain & 0xFF])
        + DOMAIN_LABEL
    )
    return _hkdf_sha256_empty_salt(root, info, 32)


def _derive_record_key(
    namespace_id: int,
    key_domain: int,
    root: bytes,
    aad: bytes,
) -> bytes:
    domain_key = bytearray(_derive_domain_key(namespace_id, key_domain, root))
    try:
        object_info = OBJECT_LABEL + bytes(aad)
        return _hkdf_sha256_empty_salt(bytes(domain_key), object_info, 32)
    finally:
        for i in range(len(domain_key)):
            domain_key[i] = 0


def _validate_extensions_blob(data: bytes) -> None:
    offset = 0
    length = len(data)
    while offset < length:
        if length - offset < FILE_OBJECT_EXTENSION_HEADER_SIZE:
            raise ContainerFormatError("容器扩展头部截断")
        kind = data[offset]
        flags = data[offset + 1]
        value_size = struct.unpack_from(">H", data, offset + 2)[0]
        if kind == 0:
            raise ContainerFormatError("容器扩展 kind 不能为 0")
        if flags & ~FILE_OBJECT_EXTENSION_FLAG_CRITICAL:
            raise ContainerFormatError("容器扩展 flags 含未知位")
        if (flags & FILE_OBJECT_EXTENSION_FLAG_CRITICAL) != 0:
            # manifest_parse 在容器存储路径传入 extension_supported=NULL，
            # 任何 critical 扩展都不被支持。
            raise ContainerFormatError("容器包含不支持的 critical 扩展")
        if value_size > length - offset - FILE_OBJECT_EXTENSION_HEADER_SIZE:
            raise ContainerFormatError("容器扩展值长度越界")
        offset += FILE_OBJECT_EXTENSION_HEADER_SIZE + value_size
    if offset != length:
        raise ContainerFormatError("容器扩展长度不一致")


def _descriptor_core_valid(obj: ObjectDescriptor) -> bool:
    if obj.object_type == 0 or obj.object_type == 0xFFFF:
        return False
    if obj.generation == 0 or obj.record_id == 0:
        return False
    if obj.protection < FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC:
        return False
    if obj.protection > FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL:
        return False
    if obj.flags & ~FILE_OBJECT_FLAG_MASK:
        return False
    if obj.flags & FILE_OBJECT_FLAG_INLINE:
        return False
    grouped = bool(obj.flags & FILE_OBJECT_FLAG_TRANSACTION_GROUP)
    if grouped != (obj.transaction_group != 0):
        return False
    if (obj.extension_offset == 0) != (obj.extension_size == 0):
        return False
    return True


def _decode_descriptor(raw: bytes, offset: int) -> ObjectDescriptor:
    (
        object_type,
        object_tag,
        generation,
        logical_size,
        record_id,
        stored_size,
        policy_id,
        key_domain,
        protection,
        flags,
        extension_offset,
        extension_size,
        transaction_group,
    ) = struct.unpack_from(">HHIIQIHBBHHHH", raw, offset)
    return ObjectDescriptor(
        object_type=object_type,
        object_tag=object_tag,
        generation=generation,
        logical_size=logical_size,
        record_id=record_id,
        stored_size=stored_size,
        policy_id=policy_id,
        key_domain=key_domain,
        protection=protection,
        flags=flags,
        extension_offset=extension_offset,
        extension_size=extension_size,
        transaction_group=transaction_group,
    )


def parse_manifest(
    raw: bytes,
    root: Optional[bytes] = None,
    verify: bool = False,
) -> Manifest:
    """解析 PKOC manifest，严格校验边界、descriptor 排序与扩展范围。"""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError("manifest 必须是 bytes/bytearray/memoryview")
    data = bytes(raw)
    minimum = (
        FILE_OBJECT_MANIFEST_HEADER_SIZE + FILE_OBJECT_AUTH_TAG_SIZE
    )
    if len(data) < minimum:
        raise ContainerFormatError(
            f"manifest 长度不足: len={len(data)} min={minimum}"
        )
    if len(data) > 0xFFFF:
        raise ContainerFormatError("manifest 长度超过 uint16 上限")
    if data[0:4] != b"PKOC":
        raise ContainerFormatError("manifest magic 不是 PKOC")
    if data[4] != FILE_OBJECT_MANIFEST_FORMAT_VERSION:
        raise ContainerFormatError("manifest 版本不受支持")
    if data[5] != FILE_OBJECT_MANIFEST_HEADER_SIZE:
        raise ContainerFormatError("manifest header_size 无效")
    if data[26] != FILE_OBJECT_DESCRIPTOR_SIZE:
        raise ContainerFormatError("manifest descriptor_size 无效")
    if data[27] != 0:
        raise ContainerFormatError("manifest reserved 字段非 0")

    (
        flags,
        namespace_id,
        container_kind,
        container_id,
        generation,
        previous_generation,
        object_count,
        _descriptor_size,
        _reserved,
        extension_size,
        total_size,
    ) = struct.unpack_from(">HHHIIIHBBHH", data, 6)

    if object_count > FILE_OBJECT_MANIFEST_MAX_OBJECTS:
        raise ContainerFormatError(
            f"manifest object_count 过多: {object_count}"
        )
    if total_size != len(data):
        raise ContainerFormatError(
            f"manifest total_size 不匹配: total={total_size} len={len(data)}"
        )
    descriptor_bytes = object_count * FILE_OBJECT_DESCRIPTOR_SIZE
    extension_start = FILE_OBJECT_MANIFEST_HEADER_SIZE + descriptor_bytes
    extension_end = extension_start + extension_size
    expected_size = (
        extension_end + FILE_OBJECT_AUTH_TAG_SIZE
    )
    if expected_size != len(data):
        raise ContainerFormatError(
            f"manifest 长度布局不一致: expected={expected_size} len={len(data)}"
        )
    if generation == 0 or previous_generation >= generation:
        raise ContainerFormatError("manifest generation 无效")

    objects: list[ObjectDescriptor] = []
    for i in range(object_count):
        desc = _decode_descriptor(data, 32 + i * FILE_OBJECT_DESCRIPTOR_SIZE)
        if not _descriptor_core_valid(desc):
            raise ContainerFormatError(
                f"descriptor 无效: object_type={desc.object_type} index={i}"
            )
        if desc.extension_size > 0:
            if (
                desc.extension_offset < extension_start
                or desc.extension_offset > extension_end
                or desc.extension_size > extension_end - desc.extension_offset
            ):
                raise ContainerFormatError(
                    f"descriptor 扩展范围越界: object_type={desc.object_type}"
                )
        if i > 0:
            prev = objects[-1]
            if prev.object_type > desc.object_type or (
                prev.object_type == desc.object_type
                and prev.object_tag >= desc.object_tag
            ):
                raise ContainerFormatError("manifest descriptor 未按类型排序或重复")
        objects.append(desc)

    extensions = data[extension_start:extension_end]
    _validate_extensions_blob(extensions)
    for desc in objects:
        if desc.extension_size > 0:
            _validate_extensions_blob(
                data[
                    desc.extension_offset : desc.extension_offset
                    + desc.extension_size
                ]
            )

    if verify:
        if root is None:
            raise ContainerFormatError("校验 manifest 需要提供根密钥")
        root_bytes = _as_root_bytes(root, "root")
        key = bytearray(_derive_manifest_key(namespace_id, root_bytes))
        try:
            calculated = hmac.new(
                bytes(key), data[:-FILE_OBJECT_AUTH_TAG_SIZE], hashlib.sha256
            ).digest()[:FILE_OBJECT_AUTH_TAG_SIZE]
        finally:
            for i in range(len(key)):
                key[i] = 0
        stored_tag = data[-FILE_OBJECT_AUTH_TAG_SIZE:]
        if not hmac.compare_digest(calculated, stored_tag):
            raise ContainerIntegrityError(
                f"manifest HMAC 校验失败 (container_id={container_id}, generation={generation})"
            )

    return Manifest(
        flags=flags,
        namespace_id=namespace_id,
        container_kind=container_kind,
        container_id=container_id,
        generation=generation,
        previous_generation=previous_generation,
        extension_offset=extension_start,
        extension_size=extension_size,
        total_size=total_size,
        object_count=object_count,
        objects=tuple(objects),
    )


def unseal_manifest(raw: bytes, public_root: bytes) -> Manifest:
    """解析并校验 PKOC manifest HMAC（root=public root）。"""
    return parse_manifest(raw, root=public_root, verify=True)


def resident_policy_hash() -> bytes:
    """resident internal policy 0x0200 的 policy hash（SHA256 前 16 字节）。"""
    return hashlib.sha256(RESIDENT_INTERNAL_POLICY).digest()[:16]


def build_record_aad(
    manifest: Manifest,
    descriptor: ObjectDescriptor,
    policy_hash: bytes,
) -> bytes:
    """构造 55 字节 PKOR record AAD。"""
    if not isinstance(policy_hash, (bytes, bytearray, memoryview)):
        raise TypeError("policy_hash 必须是 bytes/bytearray/memoryview")
    ph = bytes(policy_hash)
    if len(ph) != FILE_OBJECT_POLICY_HASH_SIZE:
        raise ContainerFormatError("policy_hash 长度必须为 16 字节")
    try:
        aad = struct.pack(
            ">4sBHHIHHIIH16sBBHQ",
            b"PKOR",
            FILE_OBJECT_RECORD_FORMAT_VERSION,
            manifest.namespace_id,
            manifest.container_kind,
            manifest.container_id,
            descriptor.object_type,
            descriptor.object_tag,
            descriptor.generation,
            descriptor.logical_size,
            descriptor.policy_id,
            ph,
            descriptor.key_domain,
            descriptor.protection,
            descriptor.flags,
            descriptor.record_id,
        )
    except struct.error as exc:
        raise ContainerFormatError(f"record AAD 字段越界: {exc}") from None
    if len(aad) != FILE_OBJECT_RECORD_AAD_SIZE:
        raise ContainerFormatError("record AAD 长度不是 55 字节")
    return aad


def parse_record(
    raw: bytes,
    manifest: Manifest,
    descriptor: ObjectDescriptor,
) -> RecordInfo:
    """校验 PKOR record header 与 descriptor/manifest 绑定关系。"""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError("record 必须是 bytes/bytearray/memoryview")
    data = bytes(raw)
    if not _descriptor_core_valid(descriptor):
        raise ContainerFormatError(
            f"record descriptor 无效: object_type={descriptor.object_type}"
        )
    minimum = FILE_OBJECT_RECORD_HEADER_SIZE + FILE_OBJECT_AUTH_TAG_SIZE
    if len(data) < minimum:
        raise ContainerFormatError(
            f"record 长度不足: len={len(data)} min={minimum}"
        )
    expected = (
        FILE_OBJECT_RECORD_HEADER_SIZE
        + descriptor.stored_size
        + FILE_OBJECT_AUTH_TAG_SIZE
    )
    if len(data) != expected:
        raise ContainerFormatError(
            f"record 长度不匹配: expected={expected} len={len(data)}"
        )
    if data[0:4] != b"PKOR":
        raise ContainerFormatError("record magic 不是 PKOR")
    if data[4] != FILE_OBJECT_RECORD_FORMAT_VERSION:
        raise ContainerFormatError("record 版本不受支持")
    protection = data[5]
    header_size = struct.unpack_from(">H", data, 6)[0]
    record_id = struct.unpack_from(">Q", data, 8)[0]
    stored_size = struct.unpack_from(">I", data, 16)[0]
    logical_size = struct.unpack_from(">I", data, 20)[0]
    generation = struct.unpack_from(">I", data, 24)[0]
    nonce_record_id = struct.unpack_from(">Q", data, 28)[0]
    nonce_generation = struct.unpack_from(">I", data, 36)[0]
    if (
        protection != descriptor.protection
        or header_size != FILE_OBJECT_RECORD_HEADER_SIZE
        or record_id != descriptor.record_id
        or stored_size != descriptor.stored_size
        or logical_size != descriptor.logical_size
        or generation != descriptor.generation
        or nonce_record_id != record_id
        or nonce_generation != generation
    ):
        raise ContainerFormatError(
            f"record header 与 descriptor 不一致 (container_id={manifest.container_id}, "
            f"record_id={descriptor.record_id}, object_type={descriptor.object_type})"
        )
    return RecordInfo(
        record_id=record_id,
        stored_size=stored_size,
        logical_size=logical_size,
        generation=generation,
        protection=protection,
        payload_offset=FILE_OBJECT_RECORD_HEADER_SIZE,
        tag_offset=FILE_OBJECT_RECORD_HEADER_SIZE + stored_size,
        nonce=data[28:40],
    )


def _normalize_roots(roots: Any) -> list[RootCandidate]:
    if isinstance(roots, RootCandidate):
        return [roots]
    if isinstance(roots, (list, tuple)):
        result: list[RootCandidate] = []
        for item in roots:
            if not isinstance(item, RootCandidate):
                raise TypeError("roots 必须是 RootCandidate 或序列")
            result.append(item)
        return result
    raise TypeError("roots 必须是 RootCandidate 或序列")


def unseal_record(
    raw: bytes,
    manifest: Manifest,
    descriptor: ObjectDescriptor,
    roots: Any,
    policy_hash: bytes,
    *,
    nonce: Optional[bytes] = None,
) -> bytes:
    """校验/解密 PKOR record，返回明文字节。

    按 ``roots`` 顺序尝试候选根（primary 在前，必要时 legacy）。错误统一抛
    ``ContainerIntegrityError``，消息仅含 slot/fid/object_type，不含密文。
    """
    context = (
        f"slot={manifest.container_id} fid={descriptor.record_id} "
        f"object_type={descriptor.object_type}"
    )
    try:
        info = parse_record(raw, manifest, descriptor)
    except ContainerError as exc:
        raise ContainerIntegrityError(
            f"record 格式无效 ({context}): {exc}"
        ) from None
    if info.logical_size != info.stored_size:
        raise ContainerIntegrityError(
            f"record logical_size 与 stored_size 不一致 ({context})"
        )
    if not isinstance(policy_hash, (bytes, bytearray, memoryview)):
        raise TypeError("policy_hash 必须是 bytes/bytearray/memoryview")
    ph = bytes(policy_hash)
    if len(ph) != FILE_OBJECT_POLICY_HASH_SIZE:
        raise ContainerIntegrityError(f"policy_hash 长度无效 ({context})")
    aad = build_record_aad(manifest, descriptor, ph)
    data = bytes(raw)
    stored = data[info.payload_offset : info.tag_offset]
    tag = data[info.tag_offset : info.tag_offset + FILE_OBJECT_AUTH_TAG_SIZE]
    record_nonce = info.nonce if nonce is None else bytes(nonce)

    candidates = _normalize_roots(roots)
    for candidate in candidates:
        if candidate.namespace_id != manifest.namespace_id:
            continue
        root = candidate.root_for_protection(descriptor.protection)
        if root is None:
            continue
        root_bytes = bytes(root)
        if len(root_bytes) != 32:
            continue
        key = bytearray(
            _derive_record_key(
                manifest.namespace_id,
                descriptor.key_domain,
                root_bytes,
                aad,
            )
        )
        try:
            if descriptor.protection == FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC:
                calculated = hmac.new(
                    bytes(key), aad + record_nonce + stored, hashlib.sha256
                ).digest()[:FILE_OBJECT_AUTH_TAG_SIZE]
                if not hmac.compare_digest(calculated, tag):
                    continue
                return stored
            # AEAD_SECRET / FIRMWARE_INTERNAL：AES-256-GCM
            try:
                return AESGCM(bytes(key)).decrypt(record_nonce, stored + tag, aad)
            except InvalidTag:
                continue
        finally:
            for i in range(len(key)):
                key[i] = 0
    raise ContainerIntegrityError(
        f"record 校验/解密失败 ({context})"
    )


# ---------------------------------------------------------------------------
# 严格的小型 CBOR decoder（CTAP 元数据只需 uint/negint/text/bytes/bool/数组/map）
# ---------------------------------------------------------------------------
class _CborDecoder:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self._len = len(data)

    def _peek_break(self) -> bool:
        return self._pos < self._len and self._data[self._pos] == 0xFF

    def _read(self, count: int) -> bytes:
        if count < 0 or self._pos + count > self._len:
            raise ContainerFormatError("CBOR 数据截断")
        chunk = self._data[self._pos : self._pos + count]
        self._pos += count
        return chunk

    def _read_argument(self, ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 24:
            return self._read(1)[0]
        if ai == 25:
            return struct.unpack(">H", self._read(2))[0]
        if ai == 26:
            return struct.unpack(">I", self._read(4))[0]
        if ai == 27:
            return struct.unpack(">Q", self._read(8))[0]
        if ai == 31:
            raise ContainerFormatError("CBOR indefinite 长度位置无效")
        raise ContainerFormatError(f"CBOR 长度附加信息无效: {ai}")

    def _decode_item(self, depth: int) -> Any:
        if depth > 64:
            raise ContainerFormatError("CBOR 嵌套过深")
        initial = self._read(1)[0]
        major = initial >> 5
        ai = initial & 0x1F

        if major == 0:
            return self._read_argument(ai)
        if major == 1:
            return -1 - self._read_argument(ai)
        if major == 2:
            if ai == 31:
                raise ContainerFormatError("不支持 indefinite byte string")
            length = self._read_argument(ai)
            return self._read(length)
        if major == 3:
            if ai == 31:
                raise ContainerFormatError("不支持 indefinite text string")
            length = self._read_argument(ai)
            raw = self._read(length)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ContainerFormatError("CBOR text string 不是有效 UTF-8") from None
        if major == 4:
            items: list[Any] = []
            if ai == 31:
                while not self._peek_break():
                    if self._pos >= self._len:
                        raise ContainerFormatError("CBOR indefinite 数组缺少 break")
                    items.append(self._decode_item(depth + 1))
                self._read(1)  # break
            else:
                length = self._read_argument(ai)
                for _ in range(length):
                    items.append(self._decode_item(depth + 1))
            return items
        if major == 5:
            result: dict[Any, Any] = {}
            if ai == 31:
                while not self._peek_break():
                    if self._pos >= self._len:
                        raise ContainerFormatError("CBOR indefinite map 缺少 break")
                    key = self._decode_item(depth + 1)
                    value = self._decode_item(depth + 1)
                    self._insert_map(result, key, value)
                self._read(1)  # break
            else:
                length = self._read_argument(ai)
                for _ in range(length):
                    key = self._decode_item(depth + 1)
                    value = self._decode_item(depth + 1)
                    self._insert_map(result, key, value)
            return result
        if major == 6:
            raise ContainerFormatError("不支持 CBOR tag 类型")
        # major == 7: simple / float
        if ai == 20:
            return False
        if ai == 21:
            return True
        if ai == 22:
            return None
        if ai == 23:
            return None
        if ai == 31:
            raise ContainerFormatError("CBOR 出现意外的 break 标记")
        raise ContainerFormatError(f"不支持的 CBOR simple/float 类型: ai={ai}")

    @staticmethod
    def _insert_map(result: dict[Any, Any], key: Any, value: Any) -> None:
        try:
            if key in result:
                raise ContainerFormatError("CBOR map 含重复键")
            result[key] = value
        except TypeError:
            raise ContainerFormatError("CBOR map 键类型不可哈希") from None

    def decode(self) -> Any:
        value = self._decode_item(0)
        if self._pos != self._len:
            raise ContainerFormatError(
                f"CBOR 末尾存在多余字节 (offset={self._pos})"
            )
        return value


def decode_cbor(data: bytes) -> Any:
    """解码单个 CBOR 值；严格拒绝截断、重复 map 键、不支持类型与尾随字节。"""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("CBOR 数据必须是 bytes/bytearray/memoryview")
    return _CborDecoder(bytes(data)).decode()


def _is_uint(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_extensions_map(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContainerFormatError("CBOR extensions 不是 map")
    result: dict[str, Any] = {
        "credProtect": 0,
        "credBlob": None,
        "hmac-secret": False,
        "largeBlobKey": False,
        "thirdPartyPayment": False,
        "present": True,
    }
    for key, val in value.items():
        if not isinstance(key, str):
            raise ContainerFormatError("CBOR extensions 键不是文本")
        if key == "credProtect":
            if not _is_uint(val):
                raise ContainerFormatError("CBOR credProtect 类型无效")
            result["credProtect"] = val
        elif key == "credBlob":
            if not isinstance(val, bytes):
                raise ContainerFormatError("CBOR credBlob 类型无效")
            result["credBlob"] = val
        elif key in ("hmac-secret", "largeBlobKey", "thirdPartyPayment"):
            if not isinstance(val, bool):
                raise ContainerFormatError(f"CBOR {key} 类型无效")
            result[key] = val
        # 未知扩展键忽略（与固件跳过未知键行为一致）
    return result


def _parse_opts_map(value: Any) -> Optional[bool]:
    if not isinstance(value, dict):
        raise ContainerFormatError("CBOR opts 不是 map")
    rk: Optional[bool] = None
    for key, val in value.items():
        if not isinstance(key, str):
            raise ContainerFormatError("CBOR opts 键不是文本")
        if key == "rk":
            if not isinstance(val, bool):
                raise ContainerFormatError("CBOR opts.rk 类型无效")
            rk = val
    return rk


def parse_credential_metadata_cbor(
    data: bytes,
    *,
    source: str = "credential",
) -> dict[str, Any]:
    """解析凭据/导入元数据 CBOR map（字段 1..13），类型严格校验。"""
    obj = decode_cbor(data)
    if not isinstance(obj, dict):
        raise ContainerFormatError(f"{source} CBOR 顶层不是 map")
    for key in obj:
        if not isinstance(key, int) or isinstance(key, bool) or key < 0:
            raise ContainerFormatError(f"{source} CBOR map 键不是非负整数")

    result: dict[str, Any] = {
        "rp_id": "",
        "rp_id_present": False,
        "rp_id_hash": None,
        "user_id": b"",
        "user_name": "",
        "user_display_name": "",
        "board_creation": 0,
        "extensions": {
            "credProtect": 0,
            "credBlob": None,
            "hmac-secret": False,
            "largeBlobKey": False,
            "thirdPartyPayment": False,
            "present": False,
        },
        "use_sign_count": False,
        "alg": fc.FIDO2_ALG_ES256,
        "curve": fc.FIDO2_CURVE_P256,
        "opts_rk": None,
        "rtc_creation": None,
        "resident_id": None,
    }

    for key, val in obj.items():
        if key == 0x01:
            if not isinstance(val, str):
                raise ContainerFormatError("CBOR 字段 1 rpId 类型无效")
            result["rp_id"] = val
            result["rp_id_present"] = True
        elif key == 0x02:
            if not isinstance(val, bytes):
                raise ContainerFormatError("CBOR 字段 2 rpIdHash 类型无效")
            result["rp_id_hash"] = val
        elif key == 0x03:
            if not isinstance(val, bytes):
                raise ContainerFormatError("CBOR 字段 3 userId 类型无效")
            result["user_id"] = val
        elif key == 0x04:
            if not isinstance(val, str):
                raise ContainerFormatError("CBOR 字段 4 userName 类型无效")
            result["user_name"] = val
        elif key == 0x05:
            if not isinstance(val, str):
                raise ContainerFormatError("CBOR 字段 5 userDisplayName 类型无效")
            result["user_display_name"] = val
        elif key == 0x06:
            if not _is_uint(val):
                raise ContainerFormatError("CBOR 字段 6 board_creation 类型无效")
            result["board_creation"] = val
        elif key == 0x07:
            result["extensions"] = _parse_extensions_map(val)
        elif key == 0x08:
            if not isinstance(val, bool):
                raise ContainerFormatError("CBOR 字段 8 use_sign_count 类型无效")
            result["use_sign_count"] = val
        elif key == 0x09:
            if not _is_int(val):
                raise ContainerFormatError("CBOR 字段 9 alg 类型无效")
            result["alg"] = val
        elif key == 0x0A:
            if not _is_int(val):
                raise ContainerFormatError("CBOR 字段 10 curve 类型无效")
            result["curve"] = val
        elif key == 0x0B:
            result["opts_rk"] = _parse_opts_map(val)
        elif key == 0x0C:
            if not _is_uint(val):
                raise ContainerFormatError("CBOR 字段 12 rtc_creation 类型无效")
            result["rtc_creation"] = val
        elif key == 0x0D:
            if not isinstance(val, bytes):
                raise ContainerFormatError("CBOR 字段 13 residentId 类型无效")
            result["resident_id"] = val
        # 其他未知字段忽略（与固件 CBOR_ADVANCE 一致）
    return result


# ---------------------------------------------------------------------------
# Resident 容器布局与发现（structure-only 不要求 PIN）
# ---------------------------------------------------------------------------
def resident_manifest_fid(slot: int, manifest_slot: int) -> int:
    if not 0 <= slot <= 0xFF:
        raise ContainerFormatError("resident slot 超出范围")
    if manifest_slot == 0:
        prefix = RESIDENT_MANIFEST_SLOT_0_PREFIX
    elif manifest_slot == 1:
        prefix = RESIDENT_MANIFEST_SLOT_1_PREFIX
    else:
        raise ContainerFormatError("manifest_slot 必须为 0 或 1")
    return (prefix << 8) | slot


def resident_record_fid(slot: int, manifest_slot: int, object_type: int) -> int:
    if not 0 <= slot <= 0xFF:
        raise ContainerFormatError("resident slot 超出范围")
    if manifest_slot not in (0, 1):
        raise ContainerFormatError("manifest_slot 必须为 0 或 1")
    if object_type == FIDO_RESIDENT_OBJECT_METADATA:
        prefix = (
            RESIDENT_RECORD_METADATA_SLOT_0_PREFIX
            if manifest_slot == 0
            else RESIDENT_RECORD_METADATA_SLOT_1_PREFIX
        )
        return (prefix << 8) | slot
    if object_type == FIDO_RESIDENT_OBJECT_PRIVATE_KEY:
        prefix = (
            RESIDENT_RECORD_PRIVATE_SLOT_0_PREFIX
            if manifest_slot == 0
            else RESIDENT_RECORD_PRIVATE_SLOT_1_PREFIX
        )
        return (prefix << 8) | slot
    if object_type == FIDO_RESIDENT_OBJECT_STATE:
        prefix = (
            RESIDENT_RECORD_STATE_SLOT_0_PREFIX
            if manifest_slot == 0
            else RESIDENT_RECORD_STATE_SLOT_1_PREFIX
        )
        return (prefix << 8) | slot
    base = (
        RESIDENT_RECORD_SLOT_0_PREFIX
        if manifest_slot == 0
        else RESIDENT_RECORD_SLOT_1_PREFIX
    )
    return (((base + object_type - 1) & 0xFF) << 8) | slot


def resident_record_fid_legacy(slot: int, manifest_slot: int, object_type: int) -> int:
    if not 0 <= slot <= 0xFF:
        raise ContainerFormatError("resident slot 超出范围")
    if manifest_slot not in (0, 1):
        raise ContainerFormatError("manifest_slot 必须为 0 或 1")
    if object_type == FIDO_RESIDENT_OBJECT_METADATA:
        prefix = (
            RESIDENT_RECORD_METADATA_SLOT_0_PREFIX
            if manifest_slot == 0
            else RESIDENT_RECORD_METADATA_SLOT_1_PREFIX
        )
        return (prefix << 8) | slot
    base = (
        RESIDENT_RECORD_SLOT_0_PREFIX
        if manifest_slot == 0
        else RESIDENT_RECORD_SLOT_1_PREFIX
    )
    return (((base + object_type - 1) & 0xFF) << 8) | slot


def _resident_object_type_valid(object_type: int) -> bool:
    return (
        FIDO_RESIDENT_OBJECT_RP_ID_HASH
        <= object_type
        <= FIDO_RESIDENT_OBJECT_STATE
    )


def _resident_record_id_valid(slot: int, descriptor: ObjectDescriptor) -> bool:
    if not _resident_object_type_valid(descriptor.object_type):
        return False
    if descriptor.record_id > 0xFFFF:
        return False
    record_fid = int(descriptor.record_id)
    obj_type = descriptor.object_type
    if record_fid == resident_record_fid(slot, 0, obj_type) or record_fid == resident_record_fid(
        slot, 1, obj_type
    ):
        return True
    if obj_type in (
        FIDO_RESIDENT_OBJECT_PRIVATE_KEY,
        FIDO_RESIDENT_OBJECT_STATE,
    ):
        return record_fid == resident_record_fid_legacy(
            slot, 0, obj_type
        ) or record_fid == resident_record_fid_legacy(slot, 1, obj_type)
    return False


def _validate_resident_manifest_layout(manifest: Manifest, slot: int) -> None:
    if manifest.namespace_id != FIDO_OBJECT_NAMESPACE:
        raise ContainerFormatError(
            f"resident manifest namespace 不匹配 (slot={slot})"
        )
    if manifest.container_kind != FIDO_RESIDENT_CONTAINER_KIND:
        raise ContainerFormatError(
            f"resident manifest container_kind 不匹配 (slot={slot})"
        )
    if manifest.container_id != slot:
        raise ContainerFormatError(
            f"resident manifest container_id 不匹配 (slot={slot})"
        )
    if manifest.object_count == 0:
        raise ContainerFormatError(f"resident manifest 没有对象 (slot={slot})")
    for desc in manifest.objects:
        if desc.object_tag != 0:
            raise ContainerFormatError(
                f"resident manifest object_tag 非 0 (slot={slot}, object_type={desc.object_type})"
            )
        if not _resident_record_id_valid(slot, desc):
            raise ContainerFormatError(
                f"resident record_id 无效 (slot={slot}, object_type={desc.object_type})"
            )
        if desc.policy_id != FIDO_RESIDENT_POLICY_ID:
            raise ContainerFormatError(
                f"resident policy_id 无效 (slot={slot}, object_type={desc.object_type})"
            )
        if desc.key_domain != 0:
            raise ContainerFormatError(
                f"resident key_domain 无效 (slot={slot}, object_type={desc.object_type})"
            )


def is_resident_marker(payload: bytes, fid: int) -> bool:
    """判断 payload 是否是指定 FID 的有效 PKF1 container marker。"""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return False
    raw = bytes(payload)
    if len(raw) != FIDO_RESIDENT_CONTAINER_MARKER_SIZE:
        return False
    if raw[0:4] != FIDO_RESIDENT_CONTAINER_MARKER_MAGIC:
        return False
    if raw[4] != FIDO_RESIDENT_CONTAINER_MARKER_VERSION:
        return False
    if not 0 <= fid - EF_CRED <= 0xFF:
        return False
    if raw[5] != fid & 0xFF:
        return False
    if raw[6] != 0 or raw[7] != 0:
        return False
    return True


def find_resident_marker_slots(flash: FlashImage) -> list[int]:
    """扫描 EF_CRED..EF_CRED+0xFF，返回通过 marker 校验的 slot 列表。"""
    slots: list[int] = []
    for slot in range(256):
        fid = EF_CRED + slot
        payload = flash.get_file(fid)
        if payload is not None and is_resident_marker(payload, fid):
            slots.append(slot)
    return slots


def list_resident_containers(flash: FlashImage) -> list[dict[str, Any]]:
    """structure-only 扫描 resident 容器、manifest 与记录概要。

    不要求 PIN/根密钥，不校验 HMAC/AEAD，不读取 payload 内容到返回值。
    """
    summaries: list[dict[str, Any]] = []
    pkoc_count = sum(
        1 for rec in flash.all_records if rec.payload[:4] == b"PKOC"
    )
    pkor_count = sum(
        1 for rec in flash.all_records if rec.payload[:4] == b"PKOR"
    )
    for slot in find_resident_marker_slots(flash):
        marker_fid = EF_CRED + slot
        marker_raw = flash.get_file(marker_fid) or b""
        manifest_summaries: list[dict[str, Any]] = []
        for manifest_slot in (0, 1):
            fid = resident_manifest_fid(slot, manifest_slot)
            raw = flash.get_file(fid)
            entry: dict[str, Any] = {
                "manifest_slot": manifest_slot,
                "fid": fid,
                "present": raw is not None,
                "parsed": False,
                "layout_valid": False,
                "generation": None,
                "previous_generation": None,
                "namespace_id": None,
                "container_kind": None,
                "container_id": None,
                "object_count": None,
                "descriptors": [],
                "error": None,
            }
            if raw is not None:
                try:
                    manifest = parse_manifest(raw, verify=False)
                except ContainerError as exc:
                    entry["error"] = str(exc)
                else:
                    entry["parsed"] = True
                    entry["generation"] = manifest.generation
                    entry["previous_generation"] = manifest.previous_generation
                    entry["namespace_id"] = manifest.namespace_id
                    entry["container_kind"] = manifest.container_kind
                    entry["container_id"] = manifest.container_id
                    entry["object_count"] = manifest.object_count
                    for desc in manifest.objects:
                        rec_summary: dict[str, Any] = {
                            "object_type": desc.object_type,
                            "object_tag": desc.object_tag,
                            "generation": desc.generation,
                            "logical_size": desc.logical_size,
                            "stored_size": desc.stored_size,
                            "record_id": desc.record_id,
                            "policy_id": desc.policy_id,
                            "key_domain": desc.key_domain,
                            "protection": desc.protection,
                            "flags": desc.flags,
                            "record_present": False,
                            "record_length": None,
                            "record_header_ok": False,
                        }
                        if desc.record_id <= 0xFFFF:
                            record_raw = flash.get_file(desc.record_id)
                            if record_raw is not None:
                                rec_summary["record_present"] = True
                                rec_summary["record_length"] = len(record_raw)
                                try:
                                    parse_record(record_raw, manifest, desc)
                                except ContainerError:
                                    rec_summary["record_header_ok"] = False
                                else:
                                    rec_summary["record_header_ok"] = True
                        entry["descriptors"].append(rec_summary)
                    try:
                        _validate_resident_manifest_layout(manifest, slot)
                    except ContainerError as exc:
                        entry["error"] = str(exc)
                    else:
                        entry["layout_valid"] = True
            manifest_summaries.append(entry)
        summaries.append(
            {
                "slot": slot,
                "marker_fid": marker_fid,
                "marker_valid": is_resident_marker(marker_raw, marker_fid),
                "marker_version": marker_raw[4] if len(marker_raw) >= 5 else None,
                "manifests": manifest_summaries,
                "pkoc_record_count": pkoc_count,
                "pkor_record_count": pkor_count,
            }
        )
    return summaries


# ---------------------------------------------------------------------------
# Resident 凭据组装与解密
# ---------------------------------------------------------------------------
def _canonical_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode_cose_key_soft(cose_bytes: Optional[bytes]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "kty": None,
        "alg": None,
        "crv": None,
        "x_hex": None,
        "y_hex": None,
    }
    if not cose_bytes:
        return result
    try:
        decoded = decode_cbor(cose_bytes)
    except ContainerFormatError:
        return result
    if not isinstance(decoded, dict):
        return result
    kty = decoded.get(1)
    alg = decoded.get(3)
    crv = decoded.get(-1)
    x = decoded.get(-2)
    y = decoded.get(-3)
    if _is_int(kty):
        result["kty"] = kty
    if _is_int(alg):
        result["alg"] = alg
    if _is_int(crv):
        result["crv"] = crv
    if isinstance(x, bytes):
        result["x_hex"] = x.hex()
    if isinstance(y, bytes):
        result["y_hex"] = y.hex()
    return result


def _raw_private_key_pem(raw: bytes, curve: int) -> Optional[str]:
    spec = _IMPORTED_EC_CURVES.get(int(curve))
    if spec is None:
        return None
    crypto_curve, scalar_len = spec
    if len(raw) == 0 or len(raw) > scalar_len:
        return None
    try:
        scalar_int = int.from_bytes(raw, "big")
        if scalar_int <= 0:
            return None
        key = ec.derive_private_key(scalar_int, crypto_curve)
        return key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        ).decode("ascii")
    except (ValueError, TypeError):
        return None


def _select_resident_manifest_state(
    flash: FlashImage,
    slot: int,
    roots: Sequence[RootCandidate],
) -> tuple[RootCandidate, list[tuple[int, Manifest]]]:
    """按 object_container_store.c 顺序选择 manifest 校验通过的根与清单槽。"""
    manifest_storage_present = any(
        flash.get_file(resident_manifest_fid(slot, ms)) is not None
        for ms in (0, 1)
    )
    if not manifest_storage_present:
        return roots[0], []

    last_error: Optional[str] = None
    for candidate in roots:
        valid: list[tuple[int, Manifest]] = []
        for ms in (0, 1):
            fid = resident_manifest_fid(slot, ms)
            raw = flash.get_file(fid)
            if raw is None:
                continue
            try:
                manifest = parse_manifest(
                    raw, root=candidate.manifest_root, verify=True
                )
                _validate_resident_manifest_layout(manifest, slot)
                # parse_slot 阶段还会校验每个 descriptor 的 record header
                for desc in manifest.objects:
                    if desc.record_id > 0xFFFF:
                        raise ContainerFormatError(
                            f"resident record_id 超出范围 (slot={slot})"
                        )
                    rec_raw = flash.get_file(int(desc.record_id))
                    if rec_raw is None:
                        raise ContainerFormatError(
                            f"resident record 缺失 (slot={slot}, record_id={desc.record_id})"
                        )
                    parse_record(rec_raw, manifest, desc)
            except ContainerError as exc:
                last_error = str(exc)
                continue
            valid.append((ms, manifest))
        if not valid:
            continue
        if len(valid) == 2 and valid[0][1].generation == valid[1][1].generation:
            last_error = "两个 manifest slot generation 相同"
            continue
        valid.sort(key=lambda item: item[1].generation, reverse=True)
        return candidate, valid
    raise ContainerIntegrityError(
        f"resident 容器 manifest 校验失败 (slot={slot})"
        + (f": {last_error}" if last_error else "")
    )


def _extract_slot_credential(
    flash: FlashImage,
    slot: int,
    serial_hash: bytes,
    keydev: bytes,
    roots: Sequence[RootCandidate],
) -> Optional[ResidentCredential]:
    root_candidate, valid_manifests = _select_resident_manifest_state(
        flash, slot, roots
    )
    if not valid_manifests:
        return None

    policy_hash = resident_policy_hash()
    for ms, manifest in valid_manifests:
        for desc in manifest.objects:
            if desc.policy_id != FIDO_RESIDENT_POLICY_ID:
                raise ContainerFormatError(
                    f"resident object policy_id 不支持 (slot={slot}, "
                    f"object_type={desc.object_type})"
                )

    # 镜像 file_object_container_read：以 current（generation 最高的有效
    # manifest，即 valid_manifests[0]）为准。若 current 缺少目标对象 descriptor，
    # 直接返回 None，禁止跨 generation 回退到旧 manifest；仅当 current 存在该
    # descriptor 但 record 读取/unseal 失败时，才尝试其余旧有效 manifest 中包含
    # 同一 object_type descriptor 的候选。
    current_manifest = valid_manifests[0][1]

    def read_object(object_type: int) -> Optional[bytes]:
        current_desc = current_manifest.find(object_type, 0)
        if current_desc is None:
            return None
        candidates: list[tuple[Manifest, ObjectDescriptor]] = [
            (current_manifest, current_desc)
        ]
        for _ms, manifest in valid_manifests[1:]:
            desc = manifest.find(object_type, 0)
            if desc is not None:
                candidates.append((manifest, desc))
        last_error: Optional[ContainerError] = None
        for manifest, desc in candidates:
            if desc.record_id > 0xFFFF:
                last_error = ContainerIntegrityError(
                    f"record_id 超出范围 (slot={slot}, object_type={object_type})"
                )
                continue
            rec_raw = flash.get_file(int(desc.record_id))
            if rec_raw is None:
                last_error = ContainerIntegrityError(
                    f"记录缺失 (slot={slot}, fid={desc.record_id}, "
                    f"object_type={object_type})"
                )
                continue
            try:
                return unseal_record(
                    rec_raw,
                    manifest,
                    desc,
                    root_candidate,
                    policy_hash,
                )
            except ContainerError as exc:
                last_error = exc
                continue
        if last_error is None:
            last_error = ContainerIntegrityError(
                f"record 读取失败 (slot={slot}, object_type={object_type})"
            )
        raise last_error

    state_raw = read_object(FIDO_RESIDENT_OBJECT_STATE)
    if state_raw is not None:
        if len(state_raw) != FIDO_RESIDENT_METADATA_SIZE:
            raise ContainerIntegrityError(
                f"STATE 长度无效 (slot={slot}, object_type={FIDO_RESIDENT_OBJECT_STATE})"
            )
        status = state_raw[0]
        properties = state_raw[1]
        expiration = struct.unpack_from(">I", state_raw, 2)[0]
        if status > FIDO_RESIDENT_STATUS_REVOKED:
            raise ContainerIntegrityError(
                f"STATE 状态无效 (slot={slot}, status={status})"
            )
    else:
        status = FIDO_RESIDENT_STATUS_ACTIVE
        properties = FIDO_RESIDENT_PROPERTY_NATIVE
        expiration = 0

    rp_id_hash_raw = read_object(FIDO_RESIDENT_OBJECT_RP_ID_HASH)
    if rp_id_hash_raw is None or len(rp_id_hash_raw) != fc.RP_ID_HASH_LEN:
        raise ContainerIntegrityError(
            f"RP_ID_HASH 缺失或长度无效 (slot={slot}, "
            f"object_type={FIDO_RESIDENT_OBJECT_RP_ID_HASH})"
        )
    client_id_raw = read_object(FIDO_RESIDENT_OBJECT_CLIENT_ID)
    if client_id_raw is None or len(client_id_raw) < fc.CRED_RESIDENT_LEN:
        raise ContainerIntegrityError(
            f"CLIENT_ID 缺失或长度不足 (slot={slot}, "
            f"object_type={FIDO_RESIDENT_OBJECT_CLIENT_ID})"
        )
    credential_raw = read_object(FIDO_RESIDENT_OBJECT_CREDENTIAL)
    if credential_raw is None or len(credential_raw) == 0:
        raise ContainerIntegrityError(
            f"CREDENTIAL 对象缺失 (slot={slot}, "
            f"object_type={FIDO_RESIDENT_OBJECT_CREDENTIAL})"
        )
    public_key_raw = read_object(FIDO_RESIDENT_OBJECT_PUBLIC_KEY)
    public_key_cose = _decode_cose_key_soft(public_key_raw)

    resident_id = client_id_raw[: fc.CRED_RESIDENT_LEN]
    imported = bool(properties & FIDO_RESIDENT_PROPERTY_IMPORTED)
    key_seed_is_stable = fc.credential_resident_id_uses_stable_keys(resident_id)

    if imported:
        metadata_raw = read_object(FIDO_RESIDENT_OBJECT_METADATA)
        if metadata_raw is None:
            raise ContainerIntegrityError(
                f"METADATA 对象缺失 (slot={slot}, "
                f"object_type={FIDO_RESIDENT_OBJECT_METADATA})"
            )
        private_key_raw = read_object(FIDO_RESIDENT_OBJECT_PRIVATE_KEY)
        if private_key_raw is None or len(private_key_raw) == 0:
            raise ContainerIntegrityError(
                f"PRIVATE_KEY 对象缺失 (slot={slot}, "
                f"object_type={FIDO_RESIDENT_OBJECT_PRIVATE_KEY})"
            )
        meta = parse_credential_metadata_cbor(metadata_raw, source="metadata")
        credential_id = credential_raw
        private_key_hex = private_key_raw.hex()
        private_key_encoding = "raw"
        private_key_pem = _raw_private_key_pem(
            private_key_raw, int(meta["curve"])
        )
    else:
        try:
            decrypted = fc.decrypt_credential_envelope(
                credential_raw, keydev, rp_id_hash_raw
            )
            meta = parse_credential_metadata_cbor(
                decrypted.plaintext, source="credential"
            )
        except fc.CryptoError:
            raise ContainerIntegrityError(
                f"凭据 envelope 解密/校验失败 (slot={slot}, "
                f"object_type={FIDO_RESIDENT_OBJECT_CREDENTIAL})"
            ) from None
        credential_id = credential_raw
        key_seed = resident_id if key_seed_is_stable else credential_raw
        derived = fc.derive_private_key(
            keydev,
            key_seed,
            int(meta["curve"]),
            key_seed_is_stable=key_seed_is_stable,
        )
        private_key_hex = derived.scalar.hex()
        private_key_encoding = "scalar"
        private_key_pem = derived.private_key_pem

    # 扩展派生材料：key_seed 选择与凭据/派生私钥一致（2.6 resident id 或 credential）。
    key_seed = resident_id if key_seed_is_stable else credential_id
    extensions = meta["extensions"]
    cred_protect = int(extensions.get("credProtect", 0))
    cred_blob = extensions.get("credBlob")
    cred_blob_hex = cred_blob.hex() if isinstance(cred_blob, bytes) else None
    hmac_secret = bool(extensions.get("hmac-secret", False))
    large_blob_key_enabled = bool(extensions.get("largeBlobKey", False))
    third_party_payment = bool(extensions.get("thirdPartyPayment", False))

    hmac_secret_key_hex: Optional[str] = None
    if hmac_secret:
        hmac_secret_key_hex = fc.derive_hmac_secret_key(
            key_seed, keydev
        ).hex()
    large_blob_key_hex: Optional[str] = None
    if large_blob_key_enabled:
        large_blob_key_hex = fc.derive_large_blob_key(
            key_seed, keydev
        ).hex()

    rp_id_hash_hex = rp_id_hash_raw.hex()
    return ResidentCredential(
        slot=slot,
        rp_id=meta["rp_id"],
        rp_id_hash=rp_id_hash_hex,
        user_id_hex=meta["user_id"].hex(),
        user_name=meta["user_name"],
        user_display_name=meta["user_display_name"],
        credential_id_hex=credential_id.hex(),
        credential_id_b64url=_canonical_b64url(credential_id),
        resident_id_hex=resident_id.hex(),
        alg=int(meta["alg"]),
        alg_name=algorithm_name(int(meta["alg"])),
        curve=int(meta["curve"]),
        curve_name=curve_name(int(meta["curve"])),
        public_key_cose_hex=public_key_raw.hex() if public_key_raw is not None else None,
        private_key_hex=private_key_hex,
        private_key_pem=private_key_pem,
        private_key_encoding=private_key_encoding,
        cred_protect=cred_protect,
        cred_blob_hex=cred_blob_hex,
        hmac_secret=hmac_secret,
        large_blob_key_hex=large_blob_key_hex,
        third_party_payment=third_party_payment,
        use_sign_count=bool(meta["use_sign_count"]),
        imported=imported,
        status=status,
        status_name=FIDO_RESIDENT_STATUS_NAMES.get(status, "unknown"),
        properties=properties,
        expiration=expiration,
        board_creation=int(meta["board_creation"]),
        rtc_creation=meta["rtc_creation"],
        opts_rk=meta["opts_rk"],
        hmac_secret_key_hex=hmac_secret_key_hex,
        large_blob_key_enabled=large_blob_key_enabled,
        public_key_kty=public_key_cose["kty"],
        public_key_alg=public_key_cose["alg"],
        public_key_crv=public_key_cose["crv"],
        public_key_x_hex=public_key_cose["x_hex"],
        public_key_y_hex=public_key_cose["y_hex"],
    )


def extract_resident_credentials(
    flash: FlashImage,
    serial_hash: bytes,
    keydev: bytes,
    *,
    roots: Optional[Sequence[RootCandidate]] = None,
) -> list[ResidentCredential]:
    """解密并组装所有 resident passkey 凭据（按 slot 升序）。"""
    if not isinstance(serial_hash, (bytes, bytearray, memoryview)):
        raise TypeError("serial_hash 必须是 bytes")
    sh = bytes(serial_hash)
    if len(sh) != 32:
        raise ContainerFormatError("serial_hash 长度必须为 32 字节")
    kd = _as_root_bytes(keydev, "keydev")
    candidates = (
        tuple(roots) if roots is not None else resolve_fido_roots(sh, kd)
    )
    for candidate in candidates:
        if not isinstance(candidate, RootCandidate):
            raise TypeError("roots 必须是 RootCandidate 序列")
    results: list[ResidentCredential] = []
    for slot in find_resident_marker_slots(flash):
        credential = _extract_slot_credential(
            flash, slot, sh, kd, candidates
        )
        if credential is not None:
            results.append(credential)
    return results


__all__ = [
    # 异常
    "ContainerError",
    "ContainerFormatError",
    "ContainerIntegrityError",
    # 数据结构
    "ObjectDescriptor",
    "Manifest",
    "RecordInfo",
    "RootCandidate",
    "ResidentCredential",
    # 静态常量
    "EF_CRED",
    "FIDO_OBJECT_NAMESPACE",
    "FIDO_OATH_OBJECT_NAMESPACE",
    "FIDO_OTP_OBJECT_NAMESPACE",
    "FIDO_RESIDENT_CONTAINER_KIND",
    "FIDO_RESIDENT_POLICY_ID",
    "FIDO_RESIDENT_OBJECT_RP_ID_HASH",
    "FIDO_RESIDENT_OBJECT_CLIENT_ID",
    "FIDO_RESIDENT_OBJECT_CREDENTIAL",
    "FIDO_RESIDENT_OBJECT_PUBLIC_KEY",
    "FIDO_RESIDENT_OBJECT_METADATA",
    "FIDO_RESIDENT_OBJECT_PRIVATE_KEY",
    "FIDO_RESIDENT_OBJECT_STATE",
    "FIDO_RESIDENT_METADATA_SIZE",
    "FIDO_RESIDENT_STATUS_ACTIVE",
    "FIDO_RESIDENT_STATUS_EXPIRED",
    "FIDO_RESIDENT_STATUS_REVOKED",
    "FIDO_RESIDENT_PROPERTY_NATIVE",
    "FIDO_RESIDENT_PROPERTY_IMPORTED",
    "FIDO_RESIDENT_PROPERTY_BUTTON_TRUE",
    "FIDO_RESIDENT_PROPERTY_BUTTON_FALSE",
    "FIDO_RESIDENT_PROPERTY_BUTTON_MASK",
    "FILE_OBJECT_MANIFEST_HEADER_SIZE",
    "FILE_OBJECT_DESCRIPTOR_SIZE",
    "FILE_OBJECT_MANIFEST_MAX_OBJECTS",
    "FILE_OBJECT_RECORD_HEADER_SIZE",
    "FILE_OBJECT_RECORD_AAD_SIZE",
    "FILE_OBJECT_POLICY_HASH_SIZE",
    "FILE_OBJECT_AUTH_TAG_SIZE",
    "FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC",
    "FILE_OBJECT_PROTECTION_AEAD_SECRET",
    "FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL",
    "FILE_OBJECT_FLAG_INLINE",
    "FILE_OBJECT_FLAG_MUTABLE",
    "FILE_OBJECT_FLAG_NON_EXPORTABLE",
    "FILE_OBJECT_FLAG_GENERIC_READABLE",
    "FILE_OBJECT_FLAG_TRANSACTION_GROUP",
    "FILE_OBJECT_FLAG_MONOTONIC",
    "FILE_OBJECT_FLAG_MASK",
    "RESIDENT_INTERNAL_POLICY",
    # 函数
    "algorithm_name",
    "curve_name",
    "resolve_fido_roots",
    "parse_manifest",
    "unseal_manifest",
    "resident_policy_hash",
    "build_record_aad",
    "parse_record",
    "unseal_record",
    "decode_cbor",
    "parse_credential_metadata_cbor",
    "resident_manifest_fid",
    "resident_record_fid",
    "resident_record_fid_legacy",
    "is_resident_marker",
    "find_resident_marker_slots",
    "list_resident_containers",
    "extract_resident_credentials",
]
