"""合成 PKOC/PKOR 容器与 resident passkey fixture 构建器（T3/T4/T5 复用）。

设计目标：

- 使用任意测试根密钥构造合法容器，不依赖真实固件根密钥或真实备份；
- 密码学派生在测试侧独立实现（HMAC/HKDF/AESGCM/ChaCha20-Poly1305），
  与被测 ``picokey_tools.containers`` 分开，避免循环验证；
- 提供三个稳定入口：``build_pkoc_manifest``、``build_pkor_record``、
  ``build_resident_container``，以及辅助的 ``encode_cbor``、
  ``build_credential_envelope``、``resident_marker``。

T4/T5 只调用本模块，不修改它。
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, is_dataclass, asdict
from typing import Any, Iterable, Mapping, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# ---- 与上游头文件一致的常量（本地定义，测试侧独立） ----
EF_CRED = 0xCF00
FIDO_OBJECT_NAMESPACE = 0x0002
FIDO_RESIDENT_CONTAINER_KIND = 0x0001
FIDO_RESIDENT_POLICY_ID = 0x0200
FIDO_OATH_CONTAINER_KIND = 0x0002
FIDO_OATH_POLICY_ID = 0x0201

OBJECT_RP_ID_HASH = 0x0001
OBJECT_CLIENT_ID = 0x0002
OBJECT_CREDENTIAL = 0x0003
OBJECT_PUBLIC_KEY = 0x0004
OBJECT_METADATA = 0x0005
OBJECT_PRIVATE_KEY = 0x0006
OBJECT_STATE = 0x0007

RESIDENT_METADATA_SIZE = 6

MANIFEST_HEADER_SIZE = 32
DESCRIPTOR_SIZE = 36
RECORD_HEADER_SIZE = 40
AUTH_TAG_SIZE = 16
RECORD_AAD_SIZE = 55
MANIFEST_FORMAT_VERSION = 1
RECORD_FORMAT_VERSION = 1

PROTECTION_AUTHENTICATED_PUBLIC = 1
PROTECTION_AEAD_SECRET = 2
PROTECTION_FIRMWARE_INTERNAL = 3

FLAG_INLINE = 0x0001
FLAG_MUTABLE = 0x0002
FLAG_NON_EXPORTABLE = 0x0004
FLAG_GENERIC_READABLE = 0x0008
FLAG_TRANSACTION_GROUP = 0x0010
FLAG_MONOTONIC = 0x0020

CRED_PROTO_21 = b"\xf1\xd0\x02\x01"
CRED_PROTO_22 = b"\xf1\xd0\x02\x02"
CRED_PROTO_25 = b"\xf1\xd0\x02\x05"
CRED_PROTO_26 = b"\xf1\xd0\x02\x06"

CRED_PROTO_LEN = 4
CRED_IV_LEN = 12
CRED_TAG_LEN = 16
CRED_SILENT_TAG_LEN = 16
CRED_RESIDENT_LEN = 42
CRED_RESIDENT_SILENT_VERSION = 1
CRED_RESIDENT_RECORD_LEN = 59

RESIDENT_INTERNAL_POLICY_BYTES = bytes.fromhex(
    "01011fff000004600000000000010000"
)

_RESIDENT_RECORD_SLOT_0_PREFIX = 0xD3
_RESIDENT_RECORD_SLOT_1_PREFIX = 0xD7
_RESIDENT_RECORD_PRIVATE_SLOT_0_PREFIX = 0xE0
_RESIDENT_RECORD_PRIVATE_SLOT_1_PREFIX = 0xE1
_RESIDENT_RECORD_STATE_SLOT_0_PREFIX = 0xE2
_RESIDENT_RECORD_STATE_SLOT_1_PREFIX = 0xE3
_RESIDENT_RECORD_METADATA_SLOT_0_PREFIX = 0xDB
_RESIDENT_RECORD_METADATA_SLOT_1_PREFIX = 0xDC


# ---------------------------------------------------------------------------
# 独立密码学参考实现（HKDF-SHA256 / HMAC / AES-GCM / ChaCha20-Poly1305）
# ---------------------------------------------------------------------------
def _as_bytes(data: Any, name: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    else:
        raise TypeError(f"{name} 必须是 bytes/bytearray/memoryview")
    if len(raw) != 32:
        raise ValueError(f"{name} 长度必须为 32 字节")
    return raw


def _hkdf_sha256_empty_salt(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256，空 salt 按 32 个 0 字节处理。"""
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


def derive_manifest_key(namespace_id: int, root: bytes) -> bytes:
    root_bytes = _as_bytes(root, "root")
    info = struct.pack(">H", namespace_id) + b"PKOC/manifest/v1"
    return _hkdf_sha256_empty_salt(root_bytes, info, 32)


def derive_record_key(
    namespace_id: int,
    key_domain: int,
    root: bytes,
    aad: bytes,
) -> bytes:
    root_bytes = _as_bytes(root, "root")
    if len(aad) != RECORD_AAD_SIZE:
        raise ValueError("aad 长度必须为 55 字节")
    domain_info = (
        struct.pack(">H", namespace_id)
        + bytes([key_domain & 0xFF])
        + b"PKOC/domain/v1"
    )
    domain_key = _hkdf_sha256_empty_salt(root_bytes, domain_info, 32)
    object_info = b"PKOC/object/v1" + bytes(aad)
    return _hkdf_sha256_empty_salt(domain_key, object_info, 32)


def resident_policy_hash() -> bytes:
    return hashlib.sha256(RESIDENT_INTERNAL_POLICY_BYTES).digest()[:16]


def resident_manifest_fid(slot: int, manifest_slot: int) -> int:
    prefix = 0xD1 if manifest_slot == 0 else 0xD2
    return (prefix << 8) | (slot & 0xFF)


def resident_record_fid(slot: int, manifest_slot: int, object_type: int) -> int:
    if object_type == OBJECT_METADATA:
        prefix = (
            _RESIDENT_RECORD_METADATA_SLOT_0_PREFIX
            if manifest_slot == 0
            else _RESIDENT_RECORD_METADATA_SLOT_1_PREFIX
        )
        return (prefix << 8) | (slot & 0xFF)
    if object_type == OBJECT_PRIVATE_KEY:
        prefix = (
            _RESIDENT_RECORD_PRIVATE_SLOT_0_PREFIX
            if manifest_slot == 0
            else _RESIDENT_RECORD_PRIVATE_SLOT_1_PREFIX
        )
        return (prefix << 8) | (slot & 0xFF)
    if object_type == OBJECT_STATE:
        prefix = (
            _RESIDENT_RECORD_STATE_SLOT_0_PREFIX
            if manifest_slot == 0
            else _RESIDENT_RECORD_STATE_SLOT_1_PREFIX
        )
        return (prefix << 8) | (slot & 0xFF)
    base = (
        _RESIDENT_RECORD_SLOT_0_PREFIX
        if manifest_slot == 0
        else _RESIDENT_RECORD_SLOT_1_PREFIX
    )
    return (((base + object_type - 1) & 0xFF) << 8) | (slot & 0xFF)


def resident_marker(slot: int) -> bytes:
    if not 0 <= slot <= 0xFF:
        raise ValueError("slot 超出范围")
    return b"PKF1" + bytes([1, slot, 0, 0])


# ---------------------------------------------------------------------------
# 小型 CBOR 编码器（用于合成 credential metadata / COSE key）
# ---------------------------------------------------------------------------
def _encode_head(major: int, value: int) -> bytes:
    if value < 0:
        raise ValueError("CBOR head 数值不能为负")
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xFF:
        return bytes([(major << 5) | 24, value])
    if value <= 0xFFFF:
        return bytes([(major << 5) | 25]) + struct.pack(">H", value)
    if value <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + struct.pack(">I", value)
    if value <= 0xFFFFFFFFFFFFFFFF:
        return bytes([(major << 5) | 27]) + struct.pack(">Q", value)
    raise ValueError("CBOR 整数过大")


def encode_cbor(value: Any, *, indefinite_maps: bool = False) -> bytes:
    """编码测试所需 CBOR 子集：int/bytes/str/bool/None/list/dict。"""
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _encode_head(0, value)
        return _encode_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return _encode_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        parts = [_encode_head(4, len(value))]
        parts.extend(encode_cbor(v, indefinite_maps=indefinite_maps) for v in value)
        return b"".join(parts)
    if isinstance(value, dict):
        parts: list[bytes] = []
        if indefinite_maps:
            parts.append(b"\xbf")
        else:
            parts.append(_encode_head(5, len(value)))
        for key, val in value.items():
            parts.append(encode_cbor(key, indefinite_maps=indefinite_maps))
            parts.append(encode_cbor(val, indefinite_maps=indefinite_maps))
        if indefinite_maps:
            parts.append(b"\xff")
        return b"".join(parts)
    raise TypeError(f"不支持的 CBOR 值类型: {type(value).__name__}")


# ---------------------------------------------------------------------------
# 描述符 / manifest / record 构造
# ---------------------------------------------------------------------------
def _to_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "__dict__"):
        return dict(vars(value))
    raise TypeError("期望 Mapping 或 dataclass 对象")


def _normalize_descriptor(spec: Any, *, default_policy_id: int = FIDO_RESIDENT_POLICY_ID) -> dict[str, int]:
    raw = _to_mapping(spec)
    if "object_type" not in raw:
        raise ValueError("descriptor 缺少 object_type")
    if "record_id" not in raw:
        raise ValueError("descriptor 缺少 record_id")
    logical = raw.get("logical_size")
    stored = raw.get("stored_size")
    if logical is None and stored is None:
        logical = stored = 0
    elif logical is None:
        logical = stored
    elif stored is None:
        stored = logical
    data = {
        "object_type": int(raw["object_type"]),
        "object_tag": int(raw.get("object_tag", 0)),
        "generation": int(raw.get("generation", 1)),
        "logical_size": int(logical),
        "record_id": int(raw["record_id"]),
        "stored_size": int(stored),
        "policy_id": int(raw.get("policy_id", default_policy_id)),
        "key_domain": int(raw.get("key_domain", 0)),
        "protection": int(raw.get("protection", PROTECTION_AUTHENTICATED_PUBLIC)),
        "flags": int(raw.get("flags", 0)),
        "extension_offset": int(raw.get("extension_offset", 0)),
        "extension_size": int(raw.get("extension_size", 0)),
        "transaction_group": int(raw.get("transaction_group", 0)),
    }
    return data


def _pack_descriptor(desc: Mapping[str, int]) -> bytes:
    return struct.pack(
        ">HHIIQIHBBHHHH",
        desc["object_type"],
        desc["object_tag"],
        desc["generation"],
        desc["logical_size"],
        desc["record_id"],
        desc["stored_size"],
        desc["policy_id"],
        desc["key_domain"],
        desc["protection"],
        desc["flags"],
        desc["extension_offset"],
        desc["extension_size"],
        desc["transaction_group"],
    )


def build_pkoc_manifest(
    objects: Iterable[Any],
    *,
    root: bytes,
    namespace_id: int = FIDO_OBJECT_NAMESPACE,
    container_kind: int = FIDO_RESIDENT_CONTAINER_KIND,
    container_id: int = 0,
    generation: int = 1,
    previous_generation: Optional[int] = None,
    flags: int = 0,
    extensions: bytes = b"",
) -> bytes:
    """构造已签名的 PKOC manifest。

    ``objects`` 为 descriptor dict / ObjectDescriptor 的序列，至少含
    ``object_type`` 与 ``record_id``；``logical_size``/``stored_size`` 可互相
    缺省。描述符会按 (object_type, object_tag) 升序排列。
    """
    root_bytes = _as_bytes(root, "root")
    ext = bytes(extensions)
    if generation <= 0:
        raise ValueError("manifest generation 必须大于 0")
    if previous_generation is None:
        previous_generation = generation - 1
    if previous_generation >= generation:
        raise ValueError("previous_generation 必须小于 generation")
    descs = [_normalize_descriptor(obj) for obj in objects]
    if len(descs) > 8:
        raise ValueError("manifest 最多 8 个对象")
    descs.sort(key=lambda d: (d["object_type"], d["object_tag"]))
    for i in range(1, len(descs)):
        if (
            descs[i - 1]["object_type"] == descs[i]["object_type"]
            and descs[i - 1]["object_tag"] == descs[i]["object_tag"]
        ):
            raise ValueError("descriptor object_type/object_tag 重复")
    total_size = (
        MANIFEST_HEADER_SIZE
        + len(descs) * DESCRIPTOR_SIZE
        + len(ext)
        + AUTH_TAG_SIZE
    )
    if total_size > 0xFFFF:
        raise ValueError("manifest 超过 uint16 总长上限")
    header = bytearray(MANIFEST_HEADER_SIZE)
    header[0:4] = b"PKOC"
    header[4] = MANIFEST_FORMAT_VERSION
    header[5] = MANIFEST_HEADER_SIZE
    struct.pack_into(
        ">HHHIIIHBBHH",
        header,
        6,
        flags & 0xFFFF,
        namespace_id & 0xFFFF,
        container_kind & 0xFFFF,
        container_id & 0xFFFFFFFF,
        generation & 0xFFFFFFFF,
        previous_generation & 0xFFFFFFFF,
        len(descs),
        DESCRIPTOR_SIZE,
        0,
        len(ext),
        total_size,
    )
    body = bytes(header) + b"".join(_pack_descriptor(d) for d in descs) + ext
    key = derive_manifest_key(namespace_id, root_bytes)
    tag = hmac.new(key, body, hashlib.sha256).digest()[:AUTH_TAG_SIZE]
    return body + tag


def _build_record_aad(
    namespace_id: int,
    container_kind: int,
    container_id: int,
    desc: Mapping[str, int],
    policy_hash: bytes,
) -> bytes:
    ph = bytes(policy_hash)
    if len(ph) != 16:
        raise ValueError("policy_hash 长度必须为 16 字节")
    aad = struct.pack(
        ">4sBHHIHHIIH16sBBHQ",
        b"PKOR",
        RECORD_FORMAT_VERSION,
        namespace_id & 0xFFFF,
        container_kind & 0xFFFF,
        container_id & 0xFFFFFFFF,
        desc["object_type"] & 0xFFFF,
        desc["object_tag"] & 0xFFFF,
        desc["generation"] & 0xFFFFFFFF,
        desc["logical_size"] & 0xFFFFFFFF,
        desc["policy_id"] & 0xFFFF,
        ph,
        desc["key_domain"] & 0xFF,
        desc["protection"] & 0xFF,
        desc["flags"] & 0xFFFF,
        desc["record_id"] & 0xFFFFFFFFFFFFFFFF,
    )
    assert len(aad) == RECORD_AAD_SIZE
    return aad


def build_pkor_record(
    plaintext: bytes,
    *,
    manifest: Any,
    descriptor: Any,
    policy_hash: bytes,
    root: bytes,
    nonce: Optional[bytes] = None,
    default_policy_id: int = FIDO_RESIDENT_POLICY_ID,
) -> bytes:
    """构造已封装的 PKOR record。

    ``manifest`` 需提供 ``namespace_id``、``container_kind``、``container_id``；
    ``descriptor`` 为 descriptor dict / dataclass；``root`` 是该 protection 对应
    的根（protection=1 用 public root，protection=2/3 用 secret root）。
    """
    data = bytes(plaintext)
    root_bytes = _as_bytes(root, "root")
    manifest_map = _to_mapping(manifest)
    desc = _normalize_descriptor(descriptor, default_policy_id=default_policy_id)
    if len(data) != desc["logical_size"] or len(data) != desc["stored_size"]:
        raise ValueError("plaintext 长度必须等于 descriptor logical/stored_size")
    protection = desc["protection"]
    if protection not in (
        PROTECTION_AUTHENTICATED_PUBLIC,
        PROTECTION_AEAD_SECRET,
        PROTECTION_FIRMWARE_INTERNAL,
    ):
        raise ValueError("protection 无效")
    ns = int(manifest_map["namespace_id"])
    kind = int(manifest_map["container_kind"])
    cid = int(manifest_map["container_id"])
    record_id = desc["record_id"]
    generation = desc["generation"]
    if nonce is None:
        nonce_bytes = struct.pack(">QI", record_id, generation)
    else:
        nonce_bytes = bytes(nonce)
        if len(nonce_bytes) != 12:
            raise ValueError("nonce 长度必须为 12 字节")
    aad = _build_record_aad(ns, kind, cid, desc, policy_hash)
    key = derive_record_key(ns, desc["key_domain"], root_bytes, aad)
    header = bytearray(RECORD_HEADER_SIZE)
    header[0:4] = b"PKOR"
    header[4] = RECORD_FORMAT_VERSION
    header[5] = protection
    struct.pack_into(">H", header, 6, RECORD_HEADER_SIZE)
    struct.pack_into(">Q", header, 8, record_id)
    struct.pack_into(">I", header, 16, desc["stored_size"])
    struct.pack_into(">I", header, 20, desc["logical_size"])
    struct.pack_into(">I", header, 24, generation)
    struct.pack_into(">QI", header, 28, record_id, generation)
    if protection == PROTECTION_AUTHENTICATED_PUBLIC:
        stored = data
        tag = hmac.new(
            key, aad + nonce_bytes + stored, hashlib.sha256
        ).digest()[:AUTH_TAG_SIZE]
    else:
        sealed = AESGCM(key).encrypt(nonce_bytes, data, aad)
        stored = sealed[:-AUTH_TAG_SIZE]
        tag = sealed[-AUTH_TAG_SIZE:]
    return bytes(header) + stored + tag


# ---------------------------------------------------------------------------
# Resident 容器组装
# ---------------------------------------------------------------------------
@dataclass
class ResidentContainerBundle:
    slot: int
    marker_fid: int
    marker: bytes
    manifest_slot: int
    manifest_fid: int
    manifest: bytes
    manifest_fields: dict[str, Any]
    descriptors: tuple[dict[str, int], ...]
    record_payloads: dict[int, bytes]
    flash_records: list[tuple[int, bytes]]

    @property
    def records(self) -> list[tuple[int, bytes]]:
        return list(self.flash_records)


def _default_resident_protection(object_type: int) -> int:
    if object_type in (OBJECT_CREDENTIAL, OBJECT_PRIVATE_KEY):
        return PROTECTION_AEAD_SECRET
    return PROTECTION_AUTHENTICATED_PUBLIC


def _default_resident_flags(object_type: int) -> int:
    if object_type in (OBJECT_CREDENTIAL, OBJECT_PRIVATE_KEY):
        return FLAG_MUTABLE | FLAG_NON_EXPORTABLE
    if object_type in (OBJECT_METADATA, OBJECT_STATE):
        return FLAG_MUTABLE
    return 0


def build_resident_container(
    slot: int,
    *,
    root: Optional[bytes] = None,
    manifest_root: Optional[bytes] = None,
    public_root: Optional[bytes] = None,
    secret_root: Optional[bytes] = None,
    objects: Optional[Any] = None,
    manifest_slot: int = 0,
    generation: int = 1,
    previous_generation: Optional[int] = None,
    flags: int = 0,
    extensions: bytes = b"",
    policy_hash: Optional[bytes] = None,
    include_marker: bool = True,
) -> ResidentContainerBundle:
    """构造完整的 resident 容器（marker + manifest + records）。

    ``objects`` 形式：

    - ``Mapping[int, bytes]``：object_type -> 明文；
    - ``Mapping[int, Mapping]``：object_type -> {"data": bytes, ...descriptor 覆盖}；
    - 可迭代的 dict 序列：每项含 ``object_type`` 与 ``data``，可选 descriptor 字段。

    根密钥：通用 ``root`` 可作为未显式指定的 manifest/public/secret root 的默认
    值。正常 primary 容器通常传
    ``manifest_root=kbase, public_root=kbase, secret_root=keydev``；测试 legacy
    回退时可将三者都设为 keydev。
    """
    root_bytes: Optional[bytes] = None
    if root is not None:
        root_bytes = _as_bytes(root, "root")
    manifest_root_b = (
        _as_bytes(manifest_root, "manifest_root")
        if manifest_root is not None
        else root_bytes
    )
    public_root_b = (
        _as_bytes(public_root, "public_root")
        if public_root is not None
        else root_bytes
    )
    secret_root_b = (
        _as_bytes(secret_root, "secret_root")
        if secret_root is not None
        else root_bytes
    )
    if manifest_root_b is None or public_root_b is None or secret_root_b is None:
        raise ValueError("必须提供 root 或分别提供 manifest/public/secret root")
    if not 0 <= slot <= 0xFF:
        raise ValueError("slot 超出范围")
    if manifest_slot not in (0, 1):
        raise ValueError("manifest_slot 必须为 0 或 1")

    object_specs: list[tuple[int, bytes, dict[str, Any]]] = []
    if objects is None:
        raise ValueError("objects 不能为空")
    if isinstance(objects, Mapping):
        iterable = objects.items()
        for obj_type, spec in iterable:
            obj_type_i = int(obj_type)
            if isinstance(spec, Mapping):
                overrides = dict(spec)
                if "data" not in overrides:
                    raise ValueError(f"object_type={obj_type_i} 缺少 data")
                data = bytes(overrides.pop("data"))
            else:
                overrides = {}
                data = bytes(spec)
            object_specs.append((obj_type_i, data, overrides))
    else:
        for spec in objects:
            if not isinstance(spec, Mapping):
                raise TypeError("objects 序列元素必须为 Mapping")
            item = dict(spec)
            if "object_type" not in item or "data" not in item:
                raise ValueError("对象规格必须含 object_type 与 data")
            obj_type_i = int(item.pop("object_type"))
            data = bytes(item.pop("data"))
            object_specs.append((obj_type_i, data, item))
    if not object_specs:
        raise ValueError("objects 不能为空")

    policy = bytes(policy_hash) if policy_hash is not None else resident_policy_hash()
    manifest_fields = {
        "flags": flags,
        "namespace_id": FIDO_OBJECT_NAMESPACE,
        "container_kind": FIDO_RESIDENT_CONTAINER_KIND,
        "container_id": slot,
        "generation": generation,
        "previous_generation": (
            generation - 1 if previous_generation is None else previous_generation
        ),
        "extension_size": len(bytes(extensions)),
        "object_count": len(object_specs),
    }

    descriptors: list[dict[str, int]] = []
    record_entries: list[tuple[int, bytes]] = []
    record_payloads: dict[int, bytes] = {}
    for obj_type, data, overrides in object_specs:
        record_fid = int(
            overrides.get(
                "record_id", resident_record_fid(slot, manifest_slot, obj_type)
            )
        )
        if record_fid > 0xFFFF:
            raise ValueError("resident record_id 必须为 16 位 FID")
        desc = {
            "object_type": obj_type,
            "object_tag": int(overrides.get("object_tag", 0)),
            "generation": int(overrides.get("generation", 1)),
            "logical_size": int(overrides.get("logical_size", len(data))),
            "record_id": record_fid,
            "stored_size": int(overrides.get("stored_size", len(data))),
            "policy_id": int(overrides.get("policy_id", FIDO_RESIDENT_POLICY_ID)),
            "key_domain": int(overrides.get("key_domain", 0)),
            "protection": int(
                overrides.get(
                    "protection", _default_resident_protection(obj_type)
                )
            ),
            "flags": int(overrides.get("flags", _default_resident_flags(obj_type))),
            "extension_offset": int(overrides.get("extension_offset", 0)),
            "extension_size": int(overrides.get("extension_size", 0)),
            "transaction_group": int(overrides.get("transaction_group", 0)),
        }
        descriptors.append(desc)
        record_root = (
            public_root_b
            if desc["protection"] == PROTECTION_AUTHENTICATED_PUBLIC
            else secret_root_b
        )
        record_raw = build_pkor_record(
            data,
            manifest=manifest_fields,
            descriptor=desc,
            policy_hash=policy,
            root=record_root,
        )
        record_entries.append((record_fid, record_raw))
        record_payloads[record_fid] = record_raw

    manifest_raw = build_pkoc_manifest(
        descriptors,
        root=manifest_root_b,
        namespace_id=FIDO_OBJECT_NAMESPACE,
        container_kind=FIDO_RESIDENT_CONTAINER_KIND,
        container_id=slot,
        generation=generation,
        previous_generation=previous_generation,
        flags=flags,
        extensions=extensions,
    )
    manifest_fid = resident_manifest_fid(slot, manifest_slot)
    marker_raw = resident_marker(slot)
    marker_fid = EF_CRED + slot
    flash_records: list[tuple[int, bytes]] = []
    if include_marker:
        flash_records.append((marker_fid, marker_raw))
    flash_records.append((manifest_fid, manifest_raw))
    flash_records.extend(record_entries)
    manifest_fields = dict(manifest_fields)
    manifest_fields["extension_size"] = len(bytes(extensions))
    return ResidentContainerBundle(
        slot=slot,
        marker_fid=marker_fid,
        marker=marker_raw,
        manifest_slot=manifest_slot,
        manifest_fid=manifest_fid,
        manifest=manifest_raw,
        manifest_fields=manifest_fields,
        descriptors=tuple(descriptors),
        record_payloads=record_payloads,
        flash_records=flash_records,
    )


# ---------------------------------------------------------------------------
# 凭据 envelope 与 metadata 辅助
# ---------------------------------------------------------------------------
def build_native_metadata_map(
    *,
    rp_id: str,
    rp_id_hash: bytes,
    user_id: bytes = b"",
    user_name: str = "",
    user_display_name: str = "",
    alg: int = -7,
    curve: int = 1,
    cred_protect: int = 1,
    cred_blob: Optional[bytes] = None,
    hmac_secret: bool = False,
    large_blob_key: bool = False,
    third_party_payment: bool = False,
    use_sign_count: bool = False,
    board_creation: int = 0,
    opts_rk: Optional[bool] = True,
) -> dict[Any, Any]:
    """构造原生 credential CBOR 明文 map（字段 1..12）。"""
    extensions: dict[str, Any] = {}
    if cred_blob is not None:
        extensions["credBlob"] = bytes(cred_blob)
    if cred_protect:
        extensions["credProtect"] = cred_protect
    if hmac_secret:
        extensions["hmac-secret"] = True
    if large_blob_key:
        extensions["largeBlobKey"] = True
    if third_party_payment:
        extensions["thirdPartyPayment"] = True
    result: dict[Any, Any] = {
        0x01: rp_id,
        0x02: bytes(rp_id_hash),
        0x03: bytes(user_id),
        0x04: user_name,
        0x05: user_display_name,
        0x06: board_creation,
        0x07: extensions,
        0x08: bool(use_sign_count),
    }
    if alg != -7 or curve != 1:
        result[0x09] = alg
        result[0x0A] = curve
    if opts_rk is not None:
        result[0x0B] = {"rk": bool(opts_rk)}
    return result


def build_imported_metadata_map(
    *,
    rp_id: str,
    rp_id_hash: bytes,
    resident_id: bytes,
    user_id: bytes = b"",
    user_name: str = "",
    user_display_name: str = "",
    alg: int = -7,
    curve: int = 1,
    cred_protect: int = 1,
    cred_blob: Optional[bytes] = None,
    hmac_secret: bool = False,
    large_blob_key: bool = False,
    third_party_payment: bool = False,
    use_sign_count: bool = False,
    board_creation: int = 0,
    rtc_creation: Optional[int] = None,
    opts_rk: Optional[bool] = True,
) -> dict[Any, Any]:
    """构造导入凭据 metadata CBOR map（字段 1..13，含 rpIdHash/residentId）。"""
    result = build_native_metadata_map(
        rp_id=rp_id,
        rp_id_hash=rp_id_hash,
        user_id=user_id,
        user_name=user_name,
        user_display_name=user_display_name,
        alg=alg,
        curve=curve,
        cred_protect=cred_protect,
        cred_blob=cred_blob,
        hmac_secret=hmac_secret,
        large_blob_key=large_blob_key,
        third_party_payment=third_party_payment,
        use_sign_count=use_sign_count,
        board_creation=board_creation,
        opts_rk=opts_rk,
    )
    result[0x0D] = bytes(resident_id)
    if rtc_creation is not None:
        result[0x0C] = rtc_creation
    return result


def build_credential_envelope(
    plaintext_cbor: bytes,
    *,
    keydev: bytes,
    rp_id_hash: bytes,
    proto: bytes = CRED_PROTO_25,
    iv: bytes = b"\x00" * CRED_IV_LEN,
    silent_tag: Optional[bytes] = None,
) -> bytes:
    """构造 ChaCha20-Poly1305 CTAP credential envelope（2.1/2.2/2.5）。"""
    kd = _as_bytes(keydev, "keydev")
    rh = bytes(rp_id_hash)
    if len(rh) != 32:
        raise ValueError("rp_id_hash 长度必须为 32 字节")
    proto_b = bytes(proto)
    if proto_b not in (CRED_PROTO_21, CRED_PROTO_22, CRED_PROTO_25):
        raise ValueError("不支持的 envelope proto")
    iv_b = bytes(iv)
    if len(iv_b) != CRED_IV_LEN:
        raise ValueError("iv 长度必须为 12 字节")
    key = hmac.new(kd, b"SLIP-0022", hashlib.sha256).digest()
    key = hmac.new(key, proto_b[:CRED_PROTO_LEN], hashlib.sha256).digest()
    key = hmac.new(key, b"Encryption key", hashlib.sha256).digest()
    sealed = ChaCha20Poly1305(key).encrypt(iv_b, bytes(plaintext_cbor), rh)
    if proto_b == CRED_PROTO_21:
        return proto_b + iv_b + sealed
    st = b"\x00" * CRED_SILENT_TAG_LEN if silent_tag is None else bytes(silent_tag)
    if len(st) != CRED_SILENT_TAG_LEN:
        raise ValueError("silent_tag 长度必须为 16 字节")
    return proto_b + iv_b + sealed + st


__all__ = [
    "EF_CRED",
    "FIDO_OBJECT_NAMESPACE",
    "FIDO_RESIDENT_CONTAINER_KIND",
    "FIDO_RESIDENT_POLICY_ID",
    "FIDO_OATH_CONTAINER_KIND",
    "FIDO_OATH_POLICY_ID",
    "OBJECT_RP_ID_HASH",
    "OBJECT_CLIENT_ID",
    "OBJECT_CREDENTIAL",
    "OBJECT_PUBLIC_KEY",
    "OBJECT_METADATA",
    "OBJECT_PRIVATE_KEY",
    "OBJECT_STATE",
    "RESIDENT_METADATA_SIZE",
    "MANIFEST_HEADER_SIZE",
    "DESCRIPTOR_SIZE",
    "RECORD_HEADER_SIZE",
    "AUTH_TAG_SIZE",
    "RECORD_AAD_SIZE",
    "PROTECTION_AUTHENTICATED_PUBLIC",
    "PROTECTION_AEAD_SECRET",
    "PROTECTION_FIRMWARE_INTERNAL",
    "FLAG_MUTABLE",
    "FLAG_NON_EXPORTABLE",
    "FLAG_TRANSACTION_GROUP",
    "CRED_PROTO_21",
    "CRED_PROTO_22",
    "CRED_PROTO_25",
    "CRED_PROTO_26",
    "CRED_RESIDENT_LEN",
    "CRED_RESIDENT_RECORD_LEN",
    "RESIDENT_INTERNAL_POLICY_BYTES",
    "derive_manifest_key",
    "derive_record_key",
    "resident_policy_hash",
    "resident_manifest_fid",
    "resident_record_fid",
    "resident_marker",
    "encode_cbor",
    "build_pkoc_manifest",
    "build_pkor_record",
    "build_resident_container",
    "ResidentContainerBundle",
    "build_native_metadata_map",
    "build_imported_metadata_map",
    "build_credential_envelope",
]
