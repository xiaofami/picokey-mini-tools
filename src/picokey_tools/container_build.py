"""Pico FIDO 8.2 PKO 对象容器构建器（PKOC manifest / PKOR record / CBOR / TLV）。

本模块只负责**构建**，与只读解析模块 ``containers.py`` 交叉验证：

- 严格 CBOR 编码器：支持 uint/negint（含 COSE 负整数 -1/-2/-3）、bytes、str、
  bool、None、列表与 map；只输出 definite 长度，拒绝不支持的 Python 类型。
- ``build_pkoc_manifest``：生成 PKOC manifest。字段、大端布局与解析端
  ``containers.parse_manifest`` 对应上游 ``pico-keys-sdk``
  ``src/fs/object_container.c`` / ``object_container.h``：
  - 32 字节头：magic ``PKOC``、格式版本 1、header_size 32，
    ``flags/namespace_id/container_kind/container_id/generation/
    previous_generation/object_count/descriptor_size(36)/reserved(0)/
    extension_size/total_size`` 全部大端；
  - 每个 descriptor 36 字节（大端 ``>HHIIQIHBBHHHH``），按
    ``(object_type, object_tag)`` 升序排列，最多 8 个对象；
  - 尾部 16 字节 HMAC-SHA256 截断 tag（``FILE_OBJECT_AUTH_TAG_SIZE=16``），
    密钥为 ``HKDF-SHA256(salt=空, ikm=root,
    info=u16be(namespace_id)||"PKOC/manifest/v1")``（复用 ``containers`` 派生）。
- ``build_pkor_record``：生成 40 字节 PKOR record 头 + 密文/明文 + 16 字节 tag：
  - 头部：magic ``PKOR``、version 1、protection、header_size 40、
    record_id(u64be)、stored_size/logical_size/generation(u32be)、
    nonce = ``record_id_be64||generation_be32``（12 字节，固定）；
  - 55 字节 AAD 完全复用 ``containers.build_record_aad``（与解析端一致）；
  - protection=1（AUTHENTICATED_PUBLIC）：stored 即明文，
    tag = HMAC-SHA256(key, aad||nonce||stored)[:16]；
  - protection=2（AEAD_SECRET）/3（FIRMWARE_INTERNAL）：AES-256-GCM，
    nonce=头部 12 字节，tag=16 字节；
  - 记录密钥复用 ``containers._derive_record_key``。
- ``encode_tlv``：与 SDK ``src/tlv.c: tlv_walk`` / ``flashfs.parse_tlv`` 兼容的
  TLV 编码（单/双字节 tag、长度 0x81/0x82 转义）。

错误信息只包含结构字段（长度、类型、索引等），绝不包含 payload/root/密钥。
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import asdict, is_dataclass
from typing import Any, Iterable, Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import containers as ct
from . import oath_extract as oe

# ---------------------------------------------------------------------------
# 常量：直接引用 containers / oath_extract，避免复制解析常量
# ---------------------------------------------------------------------------
EF_CRED = ct.EF_CRED
FIDO_OBJECT_NAMESPACE = ct.FIDO_OBJECT_NAMESPACE
FIDO_OATH_OBJECT_NAMESPACE = ct.FIDO_OATH_OBJECT_NAMESPACE
FIDO_OTP_OBJECT_NAMESPACE = ct.FIDO_OTP_OBJECT_NAMESPACE

FIDO_RESIDENT_CONTAINER_KIND = ct.FIDO_RESIDENT_CONTAINER_KIND
FIDO_RESIDENT_POLICY_ID = ct.FIDO_RESIDENT_POLICY_ID
FIDO_RESIDENT_CONTAINER_MARKER_MAGIC = ct.FIDO_RESIDENT_CONTAINER_MARKER_MAGIC
FIDO_RESIDENT_CONTAINER_MARKER_SIZE = ct.FIDO_RESIDENT_CONTAINER_MARKER_SIZE
FIDO_RESIDENT_CONTAINER_MARKER_VERSION = ct.FIDO_RESIDENT_CONTAINER_MARKER_VERSION

FILE_OBJECT_MANIFEST_FORMAT_VERSION = ct.FILE_OBJECT_MANIFEST_FORMAT_VERSION
FILE_OBJECT_MANIFEST_HEADER_SIZE = ct.FILE_OBJECT_MANIFEST_HEADER_SIZE
FILE_OBJECT_DESCRIPTOR_SIZE = ct.FILE_OBJECT_DESCRIPTOR_SIZE
FILE_OBJECT_MANIFEST_MAX_OBJECTS = ct.FILE_OBJECT_MANIFEST_MAX_OBJECTS
FILE_OBJECT_RECORD_FORMAT_VERSION = ct.FILE_OBJECT_RECORD_FORMAT_VERSION
FILE_OBJECT_RECORD_HEADER_SIZE = ct.FILE_OBJECT_RECORD_HEADER_SIZE
FILE_OBJECT_RECORD_NONCE_SIZE = ct.FILE_OBJECT_RECORD_NONCE_SIZE
FILE_OBJECT_RECORD_AAD_SIZE = ct.FILE_OBJECT_RECORD_AAD_SIZE
FILE_OBJECT_POLICY_HASH_SIZE = ct.FILE_OBJECT_POLICY_HASH_SIZE
FILE_OBJECT_AUTH_TAG_SIZE = ct.FILE_OBJECT_AUTH_TAG_SIZE

FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC = (
    ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
)
FILE_OBJECT_PROTECTION_AEAD_SECRET = ct.FILE_OBJECT_PROTECTION_AEAD_SECRET
FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL = (
    ct.FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL
)

FILE_OBJECT_FLAG_INLINE = ct.FILE_OBJECT_FLAG_INLINE
FILE_OBJECT_FLAG_MUTABLE = ct.FILE_OBJECT_FLAG_MUTABLE
FILE_OBJECT_FLAG_NON_EXPORTABLE = ct.FILE_OBJECT_FLAG_NON_EXPORTABLE
FILE_OBJECT_FLAG_GENERIC_READABLE = ct.FILE_OBJECT_FLAG_GENERIC_READABLE
FILE_OBJECT_FLAG_TRANSACTION_GROUP = ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP
FILE_OBJECT_FLAG_MONOTONIC = ct.FILE_OBJECT_FLAG_MONOTONIC
FILE_OBJECT_FLAG_MASK = ct.FILE_OBJECT_FLAG_MASK

MANIFEST_LABEL = ct.MANIFEST_LABEL
DOMAIN_LABEL = ct.DOMAIN_LABEL
OBJECT_LABEL = ct.OBJECT_LABEL

FIDO_OATH_CONTAINER_KIND = oe.FIDO_OATH_CONTAINER_KIND
FIDO_OATH_POLICY_ID = oe.FIDO_OATH_POLICY_ID
FIDO_OATH_OBJECT_CREDENTIAL = oe.FIDO_OATH_OBJECT_CREDENTIAL
FIDO_OATH_OBJECT_METADATA = oe.FIDO_OATH_OBJECT_METADATA
OATH_INTERNAL_POLICY = oe.OATH_INTERNAL_POLICY
OATH_POLICY_HASH = oe.OATH_POLICY_HASH

# ---------------------------------------------------------------------------
# 严格 CBOR 编码器（definite 长度）
# ---------------------------------------------------------------------------
_CBOR_UINT64_MAX = (1 << 64) - 1


def _encode_cbor_head(major: int, argument: int) -> bytes:
    """编码 CBOR major type + 参数（固定长度，不产生 indefinite 形式）。"""
    if argument < 0:
        raise ValueError("CBOR 参数不能为负")
    if argument < 24:
        return bytes([(major << 5) | argument])
    if argument <= 0xFF:
        return bytes([(major << 5) | 24, argument])
    if argument <= 0xFFFF:
        return bytes([(major << 5) | 25]) + struct.pack(">H", argument)
    if argument <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + struct.pack(">I", argument)
    if argument <= _CBOR_UINT64_MAX:
        return bytes([(major << 5) | 27]) + struct.pack(">Q", argument)
    raise ValueError("CBOR 整数超出 uint64 范围")


def encode_cbor(value: Any) -> bytes:
    """严格编码单个 CBOR 值（definite map/list，拒绝不支持类型）。

    支持：int（含负整数，映射到 major type 1，例如 COSE -1/-2/-3）、
    bytes/bytearray/memoryview、str、bool、None、list/tuple、dict。
    """
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _encode_cbor_head(0, value)
        return _encode_cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return _encode_cbor_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_cbor_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        parts = [_encode_cbor_head(4, len(value))]
        parts.extend(encode_cbor(item) for item in value)
        return b"".join(parts)
    if isinstance(value, dict):
        parts = [_encode_cbor_head(5, len(value))]
        for key, item in value.items():
            parts.append(encode_cbor(key))
            parts.append(encode_cbor(item))
        return b"".join(parts)
    raise TypeError(f"不支持的 CBOR 值类型: {type(value).__name__}")


# ---------------------------------------------------------------------------
# TLV 编码器（与 flashfs.parse_tlv 对应）
# ---------------------------------------------------------------------------
def encode_tlv(tag: int, value: bytes) -> bytes:
    """编码单个 TLV 项，布局与 ``tlv.c: tlv_walk`` / ``flashfs.parse_tlv`` 一致。

    - tag：0x00..0xFF 且低 5 位非 0x1F 时单字节；双字节 tag 的高字节低 5 位
      必须为 0x1F（即 ``(tag >> 8) & 0x1F == 0x1F``）。
    - length：<0x80 单字节；<=0xFF 用 0x81+u8；<=0xFFFF 用 0x82+u16be。
    """
    if isinstance(tag, bool) or not isinstance(tag, int):
        raise TypeError("TLV tag 必须是 int")
    if not 0 <= tag <= 0xFFFF:
        raise ValueError("TLV tag 超出 uint16 范围")
    if tag <= 0xFF:
        if (tag & 0x1F) == 0x1F:
            raise ValueError("单字节 TLV tag 低 5 位不能为 0x1F")
        tag_bytes = bytes([tag])
    else:
        high = (tag >> 8) & 0xFF
        low = tag & 0xFF
        if (high & 0x1F) != 0x1F:
            raise ValueError("双字节 TLV tag 高字节低 5 位必须为 0x1F")
        tag_bytes = bytes([high, low])

    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("TLV value 必须是 bytes/bytearray/memoryview")
    raw = bytes(value)
    length = len(raw)
    if length < 0x80:
        length_bytes = bytes([length])
    elif length <= 0xFF:
        length_bytes = bytes([0x81, length])
    elif length <= 0xFFFF:
        length_bytes = bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
    else:
        raise ValueError("TLV 值长度超过 uint16 上限")
    return tag_bytes + length_bytes + raw


# ---------------------------------------------------------------------------
# descriptor / manifest 字段规范化与校验
# ---------------------------------------------------------------------------
_DESCRIPTOR_FIELDS = (
    "object_type",
    "object_tag",
    "generation",
    "logical_size",
    "record_id",
    "stored_size",
    "policy_id",
    "key_domain",
    "protection",
    "flags",
    "extension_offset",
    "extension_size",
    "transaction_group",
)


def _spec_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, ct.ObjectDescriptor):
        return value.to_dict()
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "to_dict"):
        result = value.to_dict()
        if isinstance(result, Mapping):
            return dict(result)
    raise TypeError("descriptor 必须是 Mapping 或 ObjectDescriptor")


def _require_int(name: str, value: Any, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ct.ContainerFormatError(f"{name} 必须是整数")
    if not minimum <= value <= maximum:
        raise ct.ContainerFormatError(
            f"{name} 超出范围: value={value} range={minimum}..{maximum}"
        )
    return value


def _normalize_descriptor(value: Any) -> ct.ObjectDescriptor:
    if isinstance(value, ct.ObjectDescriptor):
        desc = value
    else:
        raw = _spec_mapping(value)
        kwargs: dict[str, Any] = {}
        for field_name in _DESCRIPTOR_FIELDS:
            if field_name in raw:
                kwargs[field_name] = raw[field_name]
        if "object_type" not in kwargs:
            raise ct.ContainerFormatError("descriptor 缺少 object_type")
        if "record_id" not in kwargs:
            raise ct.ContainerFormatError("descriptor 缺少 record_id")
        if "logical_size" in raw and "stored_size" not in raw:
            kwargs["stored_size"] = raw["logical_size"]
        if "stored_size" in raw and "logical_size" not in raw:
            kwargs["logical_size"] = raw["stored_size"]
        try:
            desc = ct.ObjectDescriptor(**kwargs)
        except TypeError as exc:
            raise ct.ContainerFormatError(
                f"descriptor 字段无效: {exc}"
            ) from None

    # 与 object_container.c / containers._descriptor_core_valid 对齐的基础约束，
    # 确保生成的 manifest/record 能被现有只读解析器严格接受。
    if desc.object_type == 0 or desc.object_type == 0xFFFF:
        raise ct.ContainerFormatError("descriptor object_type 无效")
    if desc.object_type > 0xFFFE:
        raise ct.ContainerFormatError("descriptor object_type 超出 uint16 范围")
    if not 0 <= desc.object_tag <= 0xFFFF:
        raise ct.ContainerFormatError("descriptor object_tag 超出 uint16 范围")
    if not 1 <= desc.generation <= 0xFFFFFFFF:
        raise ct.ContainerFormatError("descriptor generation 无效")
    if not 0 <= desc.logical_size <= 0xFFFFFFFF:
        raise ct.ContainerFormatError("descriptor logical_size 超出 uint32 范围")
    if not 0 <= desc.stored_size <= 0xFFFFFFFF:
        raise ct.ContainerFormatError("descriptor stored_size 超出 uint32 范围")
    if not 1 <= desc.record_id <= 0xFFFFFFFFFFFFFFFF:
        raise ct.ContainerFormatError("descriptor record_id 无效")
    if not 0 <= desc.policy_id <= 0xFFFF:
        raise ct.ContainerFormatError("descriptor policy_id 超出 uint16 范围")
    if not 0 <= desc.key_domain <= 0xFF:
        raise ct.ContainerFormatError("descriptor key_domain 超出 uint8 范围")
    if desc.protection not in (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
        ct.FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL,
    ):
        raise ct.ContainerFormatError("descriptor protection 无效")
    if desc.flags & ~ct.FILE_OBJECT_FLAG_MASK:
        raise ct.ContainerFormatError("descriptor flags 含未知位")
    if desc.flags & ct.FILE_OBJECT_FLAG_INLINE:
        # object_container.c 的存储路径不支持 inline 对象。
        raise ct.ContainerFormatError("descriptor 不支持 INLINE 标志")
    grouped = bool(desc.flags & ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP)
    if grouped != (desc.transaction_group != 0):
        raise ct.ContainerFormatError(
            "descriptor transaction_group 与 TRANSACTION_GROUP 标志不一致"
        )
    if not 0 <= desc.transaction_group <= 0xFFFF:
        raise ct.ContainerFormatError(
            "descriptor transaction_group 超出 uint16 范围"
        )
    if (desc.extension_offset == 0) != (desc.extension_size == 0):
        raise ct.ContainerFormatError("descriptor extension_offset/size 不一致")
    if desc.extension_offset != 0 or desc.extension_size != 0:
        # build_pkoc_manifest 不接受扩展区参数，避免生成悬空 extension 引用。
        raise ct.ContainerFormatError("descriptor 不支持扩展区")
    return desc


def _normalize_manifest_info(manifest_info: Any) -> ct.Manifest:
    if isinstance(manifest_info, ct.Manifest):
        return manifest_info
    if isinstance(manifest_info, (bytes, bytearray, memoryview)):
        return ct.parse_manifest(bytes(manifest_info), verify=False)
    if isinstance(manifest_info, Mapping):
        raw = dict(manifest_info)
    elif is_dataclass(manifest_info):
        raw = asdict(manifest_info)
    elif hasattr(manifest_info, "to_dict"):
        mapped = manifest_info.to_dict()
        if not isinstance(mapped, Mapping):
            raise TypeError("manifest_info.to_dict() 必须返回 Mapping")
        raw = dict(mapped)
    else:
        raw = {
            "namespace_id": getattr(manifest_info, "namespace_id"),
            "container_kind": getattr(manifest_info, "container_kind"),
            "container_id": getattr(manifest_info, "container_id"),
        }
    try:
        namespace_id = raw["namespace_id"]
        container_kind = raw["container_kind"]
        container_id = raw["container_id"]
    except KeyError as exc:
        raise ct.ContainerFormatError(
            f"manifest_info 缺少字段: {exc.args[0]}"
        ) from None
    return ct.Manifest(
        namespace_id=_require_int(
            "namespace_id", namespace_id, minimum=0, maximum=0xFFFF
        ),
        container_kind=_require_int(
            "container_kind", container_kind, minimum=0, maximum=0xFFFF
        ),
        container_id=_require_int(
            "container_id", container_id, minimum=0, maximum=0xFFFFFFFF
        ),
    )


def _pack_descriptor(desc: ct.ObjectDescriptor) -> bytes:
    try:
        return struct.pack(
            ">HHIIQIHBBHHHH",
            desc.object_type,
            desc.object_tag,
            desc.generation,
            desc.logical_size,
            desc.record_id,
            desc.stored_size,
            desc.policy_id,
            desc.key_domain,
            desc.protection,
            desc.flags,
            desc.extension_offset,
            desc.extension_size,
            desc.transaction_group,
        )
    except struct.error as exc:
        raise ct.ContainerFormatError(f"descriptor 字段无法编码: {exc}") from None


# ---------------------------------------------------------------------------
# PKOC manifest 构建
# ---------------------------------------------------------------------------
def build_pkoc_manifest(
    objects: Iterable[Any],
    root: bytes,
    namespace_id: int,
    container_kind: int,
    container_id: int,
    generation: int = 1,
    previous_generation: int = 0,
    flags: int = 0,
) -> bytes:
    """构建并签名 PKOC manifest（32 字节头 + N×36 descriptor + 16 tag）。

    descriptor 按 ``(object_type, object_tag)`` 升序排序；HMAC-SHA256 截断
    16 字节（对照 ``object_container.c: manifest_write``）。
    """
    root_bytes = ct._as_root_bytes(root, "root")
    namespace_val = _require_int(
        "namespace_id", namespace_id, minimum=0, maximum=0xFFFF
    )
    kind_val = _require_int(
        "container_kind", container_kind, minimum=0, maximum=0xFFFF
    )
    container_val = _require_int(
        "container_id", container_id, minimum=0, maximum=0xFFFFFFFF
    )
    generation_val = _require_int(
        "generation", generation, minimum=1, maximum=0xFFFFFFFF
    )
    previous_val = _require_int(
        "previous_generation",
        previous_generation,
        minimum=0,
        maximum=0xFFFFFFFF,
    )
    flags_val = _require_int("flags", flags, minimum=0, maximum=0xFFFF)
    if previous_val >= generation_val:
        # containers.parse_manifest 同样要求 previous_generation < generation。
        raise ct.ContainerFormatError(
            "manifest previous_generation 必须小于 generation"
        )

    descs = [_normalize_descriptor(obj) for obj in objects]
    if not descs:
        raise ct.ContainerFormatError("manifest 至少需要 1 个对象")
    if len(descs) > ct.FILE_OBJECT_MANIFEST_MAX_OBJECTS:
        raise ct.ContainerFormatError(
            f"manifest 对象数量超过上限: {len(descs)} > "
            f"{ct.FILE_OBJECT_MANIFEST_MAX_OBJECTS}"
        )
    descs.sort(key=lambda d: (d.object_type, d.object_tag))
    for index in range(1, len(descs)):
        prev_desc = descs[index - 1]
        cur_desc = descs[index]
        if (
            prev_desc.object_type == cur_desc.object_type
            and prev_desc.object_tag == cur_desc.object_tag
        ):
            raise ct.ContainerFormatError(
                "descriptor object_type/object_tag 重复"
            )

    descriptor_bytes = b"".join(_pack_descriptor(d) for d in descs)
    total_size = (
        ct.FILE_OBJECT_MANIFEST_HEADER_SIZE
        + len(descriptor_bytes)
        + ct.FILE_OBJECT_AUTH_TAG_SIZE
    )
    if total_size > 0xFFFF:
        raise ct.ContainerFormatError("manifest 总长度超过 uint16 上限")

    header = bytearray(ct.FILE_OBJECT_MANIFEST_HEADER_SIZE)
    header[0:4] = b"PKOC"
    header[4] = ct.FILE_OBJECT_MANIFEST_FORMAT_VERSION
    header[5] = ct.FILE_OBJECT_MANIFEST_HEADER_SIZE
    # >HHHIIIHBBHH：flags, namespace_id, container_kind, container_id,
    # generation, previous_generation, object_count, descriptor_size,
    # reserved(0), extension_size(0), total_size（全部大端）。
    struct.pack_into(
        ">HHHIIIHBBHH",
        header,
        6,
        flags_val,
        namespace_val,
        kind_val,
        container_val,
        generation_val,
        previous_val,
        len(descs),
        ct.FILE_OBJECT_DESCRIPTOR_SIZE,
        0,
        0,
        total_size,
    )
    body = bytes(header) + descriptor_bytes
    # manifest key = HKDF-SHA256(salt=空, ikm=root,
    #   info=u16be(namespace_id)||"PKOC/manifest/v1", len=32)（复用 containers）。
    key = bytearray(ct._derive_manifest_key(namespace_val, root_bytes))
    try:
        tag = hmac.new(bytes(key), body, hashlib.sha256).digest()[
            : ct.FILE_OBJECT_AUTH_TAG_SIZE
        ]
    finally:
        for i in range(len(key)):
            key[i] = 0
    return body + tag


# ---------------------------------------------------------------------------
# PKOR record 构建
# ---------------------------------------------------------------------------
def build_pkor_record(
    plaintext: bytes,
    manifest_info: Any,
    descriptor: Any,
    policy_hash: bytes,
    root: bytes,
) -> bytes:
    """构建并封装 PKOR record（40 字节头 + stored + 16 字节 tag）。

    ``manifest_info`` 可为 ``containers.Manifest``、manifest 原始字节、
    含 ``namespace_id/container_kind/container_id`` 的 mapping/dataclass；
    ``descriptor`` 为 ``containers.ObjectDescriptor`` 或 descriptor mapping。
    ``root`` 必须是对应 protection 的根（protection=1 用 public root，
    protection=2/3 用 secret root）。nonce 固定为
    ``record_id(u64be)||generation(u32be)``。
    """
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("plaintext 必须是 bytes/bytearray/memoryview")
    data = bytes(plaintext)
    root_bytes = ct._as_root_bytes(root, "root")
    manifest = _normalize_manifest_info(manifest_info)
    desc = _normalize_descriptor(descriptor)

    if len(data) != desc.logical_size or len(data) != desc.stored_size:
        raise ct.ContainerFormatError(
            f"plaintext 长度与 descriptor 不一致: len={len(data)} "
            f"logical={desc.logical_size} stored={desc.stored_size}"
        )

    protection = desc.protection
    if protection not in (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
        ct.FILE_OBJECT_PROTECTION_FIRMWARE_INTERNAL,
    ):
        raise ct.ContainerFormatError("record protection 无效")

    # 55 字节 AAD 完全复用解析端函数，保证字段绑定一致。
    aad = ct.build_record_aad(manifest, desc, policy_hash)
    if len(aad) != ct.FILE_OBJECT_RECORD_AAD_SIZE:
        raise ct.ContainerFormatError("record AAD 长度不是 55 字节")

    # classification=1 用 HMAC，2/3 用 AES-256-GCM；密钥派生复用 containers。
    key = bytearray(
        ct._derive_record_key(
            manifest.namespace_id,
            desc.key_domain,
            root_bytes,
            aad,
        )
    )
    nonce = struct.pack(">QI", desc.record_id, desc.generation)
    if len(nonce) != ct.FILE_OBJECT_RECORD_NONCE_SIZE:
        raise ct.ContainerFormatError("record nonce 长度不是 12 字节")
    try:
        if protection == ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC:
            stored = data
            tag = hmac.new(
                bytes(key), aad + nonce + stored, hashlib.sha256
            ).digest()[: ct.FILE_OBJECT_AUTH_TAG_SIZE]
        else:
            # object_crypto_provider.c：AES-256-GCM，nonce=12 字节头部 nonce，
            # tag=16 字节；cryptography 输出 ciphertext||tag。
            sealed = AESGCM(bytes(key)).encrypt(nonce, data, aad)
            stored = sealed[:-ct.FILE_OBJECT_AUTH_TAG_SIZE]
            tag = sealed[-ct.FILE_OBJECT_AUTH_TAG_SIZE :]
    finally:
        for i in range(len(key)):
            key[i] = 0

    header = bytearray(ct.FILE_OBJECT_RECORD_HEADER_SIZE)
    header[0:4] = b"PKOR"
    header[4] = ct.FILE_OBJECT_RECORD_FORMAT_VERSION
    header[5] = protection
    # 40 字节 PKOR 头：header_size(2), record_id(8), stored_size(4),
    # logical_size(4), generation(4), nonce_record_id(8), nonce_generation(4)，
    # 全部大端，与 containers.parse_record 的偏移完全一致。
    struct.pack_into(
        ">H",
        header,
        6,
        ct.FILE_OBJECT_RECORD_HEADER_SIZE,
    )
    struct.pack_into(">Q", header, 8, desc.record_id)
    struct.pack_into(">I", header, 16, desc.stored_size)
    struct.pack_into(">I", header, 20, desc.logical_size)
    struct.pack_into(">I", header, 24, desc.generation)
    struct.pack_into(">Q", header, 28, desc.record_id)
    struct.pack_into(">I", header, 36, desc.generation)
    return bytes(header) + stored + tag


__all__ = [
    # CBOR / TLV
    "encode_cbor",
    "encode_tlv",
    # 容器构建
    "build_pkoc_manifest",
    "build_pkor_record",
    # 常量（引用 containers / oath_extract）
    "EF_CRED",
    "FIDO_OBJECT_NAMESPACE",
    "FIDO_OATH_OBJECT_NAMESPACE",
    "FIDO_OTP_OBJECT_NAMESPACE",
    "FIDO_RESIDENT_CONTAINER_KIND",
    "FIDO_RESIDENT_POLICY_ID",
    "FIDO_RESIDENT_CONTAINER_MARKER_MAGIC",
    "FIDO_RESIDENT_CONTAINER_MARKER_SIZE",
    "FIDO_RESIDENT_CONTAINER_MARKER_VERSION",
    "FILE_OBJECT_MANIFEST_FORMAT_VERSION",
    "FILE_OBJECT_MANIFEST_HEADER_SIZE",
    "FILE_OBJECT_DESCRIPTOR_SIZE",
    "FILE_OBJECT_MANIFEST_MAX_OBJECTS",
    "FILE_OBJECT_RECORD_FORMAT_VERSION",
    "FILE_OBJECT_RECORD_HEADER_SIZE",
    "FILE_OBJECT_RECORD_NONCE_SIZE",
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
    "MANIFEST_LABEL",
    "DOMAIN_LABEL",
    "OBJECT_LABEL",
    "FIDO_OATH_CONTAINER_KIND",
    "FIDO_OATH_POLICY_ID",
    "FIDO_OATH_OBJECT_CREDENTIAL",
    "FIDO_OATH_OBJECT_METADATA",
    "OATH_INTERNAL_POLICY",
    "OATH_POLICY_HASH",
]
