"""T3: Resident imported 凭据容器规划与目标镜像写入。

按 Pico FIDO 8.2 固件 ``resident_container_create_imported`` 布局，把源
resident passkey 转换为目标设备上的 **imported** 容器：

- 为每个凭据选择空 slot（0..255），检查 marker、两套 manifest FID 以及
  现代/legacy record FID 均不存在冲突；
- 生成 ``PKF1`` marker、slot 0 ``PKOC`` manifest（7 个对象）与 7 条
  ``PKOR`` record；
- manifest 与 protection=1 对象使用目标 ``kbase=derive_kbase(serial_hash)``；
  protection=2 对象使用目标 ``keydev``；绝不使用源设备 UID/keydev；
- 通过 ``flash_patch.append_records`` 追加到 data 池链尾，保留原有记录
  payload 与镜像其他字节。

返回值只包含 slot/rp_id/credential_id 等摘要，不包含私钥；警告与异常消息
也只包含结构、索引与计数，不包含私钥/secret/keydev。
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

from cryptography.hazmat.primitives.asymmetric import ec

from . import container_build as cb
from . import containers as ct
from . import flash_crypto as fc
from .flash_patch import append_records
from .flashfs import FlashFormatError, FlashImage

__all__ = [
    "ResidentImportError",
    "ImportedResidentCredential",
    "plan_resident_import",
    "apply_resident_import",
]

_MISSING = object()

# curve -> (alg, cryptography curve, scalar/coordinate fixed width)
_CURVE_SPECS: dict[int, tuple[int, ec.EllipticCurve, int]] = {
    fc.FIDO2_CURVE_P256: (fc.FIDO2_ALG_ES256, ec.SECP256R1(), 32),
    fc.FIDO2_CURVE_P384: (fc.FIDO2_ALG_ES384, ec.SECP384R1(), 48),
    fc.FIDO2_CURVE_P521: (fc.FIDO2_ALG_ES512, ec.SECP521R1(), 66),
    fc.FIDO2_CURVE_P256K1: (fc.FIDO2_ALG_ES256K, ec.SECP256K1(), 32),
}

# resident_container_create_imported：object_type -> (protection, flags)
_IMPORTED_OBJECT_LAYOUT: dict[int, tuple[int, int]] = {
    ct.FIDO_RESIDENT_OBJECT_RP_ID_HASH: (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        0,
    ),
    ct.FIDO_RESIDENT_OBJECT_CLIENT_ID: (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        0,
    ),
    ct.FIDO_RESIDENT_OBJECT_CREDENTIAL: (
        ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
        ct.FILE_OBJECT_FLAG_MUTABLE | ct.FILE_OBJECT_FLAG_NON_EXPORTABLE,
    ),
    ct.FIDO_RESIDENT_OBJECT_PUBLIC_KEY: (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        0,
    ),
    ct.FIDO_RESIDENT_OBJECT_METADATA: (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        ct.FILE_OBJECT_FLAG_MUTABLE,
    ),
    ct.FIDO_RESIDENT_OBJECT_PRIVATE_KEY: (
        ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
        ct.FILE_OBJECT_FLAG_MUTABLE | ct.FILE_OBJECT_FLAG_NON_EXPORTABLE,
    ),
    ct.FIDO_RESIDENT_OBJECT_STATE: (
        ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        ct.FILE_OBJECT_FLAG_MUTABLE,
    ),
}


class ResidentImportError(ValueError):
    """Resident 导入参数/格式/slot 分配错误（消息不含私钥/keydev/secret）。"""


@dataclass(frozen=True)
class ImportedResidentCredential:
    """导入成功后的 resident 凭据摘要（不含私钥）。"""

    slot: int
    rp_id: str
    rp_id_hash_hex: str
    credential_id_hex: str
    resident_id_hex: str
    alg: int
    curve: int
    imported: bool = True

    @property
    def rp_id_hash(self) -> bytes:
        return bytes.fromhex(self.rp_id_hash_hex)

    @property
    def credential_id(self) -> bytes:
        return bytes.fromhex(self.credential_id_hex)

    @property
    def resident_id(self) -> bytes:
        return bytes.fromhex(self.resident_id_hex)

    def as_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "rp_id": self.rp_id,
            "rp_id_hash_hex": self.rp_id_hash_hex,
            "credential_id_hex": self.credential_id_hex,
            "resident_id_hex": self.resident_id_hex,
            "alg": self.alg,
            "curve": self.curve,
            "imported": self.imported,
        }


# ---------------------------------------------------------------------------
# 源凭据字段读取与规范化（支持 SourceCredential / duck-type / mapping）
# ---------------------------------------------------------------------------
def _get(cred: Any, name: str, default: Any = _MISSING) -> Any:
    if isinstance(cred, Mapping):
        if name in cred:
            return cred[name]
    elif hasattr(cred, name):
        return getattr(cred, name)
    if default is _MISSING:
        raise ResidentImportError(f"凭据缺少必填字段: {name}")
    return default


def _as_bytes(value: Any, *, field: str, hex_allowed: bool = False) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if hex_allowed and isinstance(value, str):
        text = value.strip()
        if len(text) % 2 != 0:
            raise ResidentImportError(f"{field} 不是有效的十六进制字符串")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ResidentImportError(
                f"{field} 不是有效的十六进制字符串"
            ) from None
    raise ResidentImportError(f"{field} 必须是 bytes 类")


def _require_int(value: Any, *, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ResidentImportError(f"{field} 必须是整数")
    if not minimum <= value <= maximum:
        raise ResidentImportError(
            f"{field} 超出范围 {minimum}..{maximum}"
        )
    return value


def _require_bool(value: Any, *, field: str) -> bool:
    if not isinstance(value, bool):
        raise ResidentImportError(f"{field} 必须是布尔值")
    return value


def _require_str(value: Any, *, field: str, nonempty: bool = False) -> str:
    if not isinstance(value, str):
        raise ResidentImportError(f"{field} 必须是字符串")
    if nonempty and not value:
        raise ResidentImportError(f"{field} 不能为空")
    return value


def _optional_bytes(value: Any, *, field: str, hex_allowed: bool = False) -> Optional[bytes]:
    if value is None:
        return None
    return _as_bytes(value, field=field, hex_allowed=hex_allowed)


def _optional_bool(value: Any, *, field: str, default: bool = False) -> bool:
    if value is None:
        return default
    return _require_bool(value, field=field)


@dataclass(frozen=True)
class _CredentialData:
    rp_id: str
    rp_id_hash: bytes
    credential_id: bytes
    resident_id: bytes
    alg: int
    curve: int
    private_key: bytes
    public_key_cose: bytes
    user_id: bytes
    user_name: str
    user_display_name: str
    cred_protect: int
    cred_blob: Optional[bytes]
    hmac_secret: bool
    large_blob_key_enabled: bool
    third_party_payment: bool
    use_sign_count: bool
    status: int
    expiration: int
    board_creation: int
    rtc_creation: Optional[int]
    opts_rk: Optional[bool]


def _coerce_credential(cred: Any, index: int) -> _CredentialData:
    context = f"credentials[{index}]"
    if isinstance(cred, (str, bytes, bytearray, memoryview)):
        raise ResidentImportError(f"{context} 必须是凭据对象")

    rp_id = _require_str(
        _get(cred, "rp_id"), field=f"{context}.rp_id", nonempty=True
    )

    rp_id_hash_raw = _get(cred, "rp_id_hash", None)
    if rp_id_hash_raw is None:
        rp_id_hash_raw = _get(cred, "rp_id_hash_hex", None)
    if rp_id_hash_raw is None:
        raise ResidentImportError(f"{context} 缺少必填字段 rp_id_hash")
    rp_id_hash = _as_bytes(
        rp_id_hash_raw, field=f"{context}.rp_id_hash", hex_allowed=True
    )
    if len(rp_id_hash) != fc.RP_ID_HASH_LEN:
        raise ResidentImportError(
            f"{context}.rp_id_hash 长度必须为 {fc.RP_ID_HASH_LEN} 字节"
        )

    credential_id_raw = _get(cred, "credential_id", None)
    if credential_id_raw is None:
        credential_id_raw = _get(cred, "credential_id_hex")
    credential_id = _as_bytes(
        credential_id_raw,
        field=f"{context}.credential_id",
        hex_allowed=True,
    )
    if not credential_id:
        raise ResidentImportError(f"{context}.credential_id 不能为空")

    resident_id_raw = _get(cred, "resident_id", None)
    if resident_id_raw is None:
        resident_id_raw = _get(cred, "resident_id_hex")
    resident_id = _as_bytes(
        resident_id_raw,
        field=f"{context}.resident_id",
        hex_allowed=True,
    )
    if len(resident_id) != fc.CRED_RESIDENT_LEN or not fc.credential_is_resident(
        resident_id
    ):
        raise ResidentImportError(
            f"{context}.resident_id 无效（必须为 {fc.CRED_RESIDENT_LEN} 字节"
            "且偏移 4 满足 resident 协议标识）"
        )

    alg = _get(cred, "alg")
    curve = _get(cred, "curve")
    if isinstance(alg, bool) or not isinstance(alg, int):
        raise ResidentImportError(f"{context}.alg 必须是整数")
    if isinstance(curve, bool) or not isinstance(curve, int):
        raise ResidentImportError(f"{context}.curve 必须是整数")
    spec = _CURVE_SPECS.get(curve)
    if spec is None:
        raise ResidentImportError(
            f"{context}.curve 不受支持（仅支持 P-256/P-384/P-521/P-256K1）"
        )
    expected_alg, crypto_curve, scalar_len = spec
    if alg != expected_alg:
        raise ResidentImportError(f"{context}.alg 与 curve 不匹配")

    private_key_raw = _get(cred, "private_key", None)
    if private_key_raw is None:
        private_key_raw = _as_bytes(
            _get(cred, "private_key_hex"),
            field=f"{context}.private_key",
            hex_allowed=True,
        )
    else:
        private_key_raw = _as_bytes(
            private_key_raw, field=f"{context}.private_key"
        )
    if not private_key_raw:
        raise ResidentImportError(f"{context}.private_key 不能为空")
    if len(private_key_raw) > scalar_len:
        raise ResidentImportError(
            f"{context}.private_key 长度超过曲线标量长度"
        )
    # 规范化 raw 私钥：左补零到曲线标量固定长度。
    private_key = private_key_raw.rjust(scalar_len, b"\x00")
    scalar_int = int.from_bytes(private_key, "big")
    if scalar_int <= 0:
        raise ResidentImportError(f"{context}.private_key 无效")
    try:
        key_obj = ec.derive_private_key(scalar_int, crypto_curve)
    except (ValueError, TypeError):
        raise ResidentImportError(f"{context}.private_key 无效") from None
    public_numbers = key_obj.public_key().public_numbers()
    x = public_numbers.x.to_bytes(scalar_len, "big")
    y = public_numbers.y.to_bytes(scalar_len, "big")

    raw_cose = _get(cred, "public_key_cose_hex", None)
    if raw_cose is None:
        raw_cose = _get(cred, "public_key_cose", None)
    if raw_cose is not None:
        cose_raw = _as_bytes(
            raw_cose,
            field=f"{context}.public_key_cose",
            hex_allowed=True,
        )
        if not cose_raw:
            raise ResidentImportError(
                f"{context}.public_key_cose 不能为空"
            )
        try:
            cose_obj = ct.decode_cbor(cose_raw)
        except ct.ContainerError:
            raise ResidentImportError(
                f"{context}.public_key_cose 不是有效 CBOR"
            ) from None
        if not isinstance(cose_obj, dict):
            raise ResidentImportError(
                f"{context}.public_key_cose 必须是 COSE key map"
            )
        if (
            cose_obj.get(1) != 2
            or isinstance(cose_obj.get(1), bool)
            or cose_obj.get(3) != alg
            or isinstance(cose_obj.get(3), bool)
            or cose_obj.get(-1) != curve
            or isinstance(cose_obj.get(-1), bool)
            or cose_obj.get(-2) != x
            or cose_obj.get(-3) != y
        ):
            raise ResidentImportError(
                f"{context}.public_key_cose 与 private_key/alg/curve 不一致"
            )

    # 固定宽度公钥坐标 + 规范 COSE EC2 key（kty=2, alg, crv, x, y）。
    public_key_cose = cb.encode_cbor(
        {1: 2, 3: alg, -1: curve, -2: x, -3: y}
    )

    user_id_raw = _get(cred, "user_id", None)
    if user_id_raw is None:
        user_id_raw = _get(cred, "user_id_hex", b"")
    user_id = _as_bytes(
        user_id_raw, field=f"{context}.user_id", hex_allowed=True
    )
    user_name = _require_str(
        _get(cred, "user_name", ""), field=f"{context}.user_name"
    )
    user_display_name = _require_str(
        _get(cred, "user_display_name", ""),
        field=f"{context}.user_display_name",
    )

    cred_blob_raw = _get(cred, "cred_blob", None)
    if cred_blob_raw is None:
        cred_blob_raw = _get(cred, "cred_blob_hex", None)
    cred_blob = _optional_bytes(
        cred_blob_raw, field=f"{context}.cred_blob", hex_allowed=True
    )

    cred_protect = _require_int(
        _get(cred, "cred_protect", 0),
        field=f"{context}.cred_protect",
        minimum=0,
        maximum=0xFF,
    )
    hmac_secret = _optional_bool(
        _get(cred, "hmac_secret", False), field=f"{context}.hmac_secret"
    )
    large_blob_key_enabled = _optional_bool(
        _get(cred, "large_blob_key_enabled", False),
        field=f"{context}.large_blob_key_enabled",
    )
    third_party_payment = _optional_bool(
        _get(cred, "third_party_payment", False),
        field=f"{context}.third_party_payment",
    )
    use_sign_count = _optional_bool(
        _get(cred, "use_sign_count", False),
        field=f"{context}.use_sign_count",
    )

    status = _require_int(
        _get(cred, "status", 0),
        field=f"{context}.status",
        minimum=0,
        maximum=2,
    )
    expiration = _require_int(
        _get(cred, "expiration", 0),
        field=f"{context}.expiration",
        minimum=0,
        maximum=0xFFFFFFFF,
    )
    board_creation = _require_int(
        _get(cred, "board_creation", 0),
        field=f"{context}.board_creation",
        minimum=0,
        maximum=0xFFFFFFFF,
    )
    rtc_creation_raw = _get(cred, "rtc_creation", None)
    if rtc_creation_raw is None:
        rtc_creation: Optional[int] = None
    else:
        rtc_creation = _require_int(
            rtc_creation_raw,
            field=f"{context}.rtc_creation",
            minimum=0,
            maximum=0xFFFFFFFF,
        )
    opts_rk_raw = _get(cred, "opts_rk", None)
    if opts_rk_raw is None:
        opts_rk: Optional[bool] = None
    else:
        opts_rk = _require_bool(opts_rk_raw, field=f"{context}.opts_rk")

    return _CredentialData(
        rp_id=rp_id,
        rp_id_hash=rp_id_hash,
        credential_id=credential_id,
        resident_id=resident_id,
        alg=alg,
        curve=curve,
        private_key=private_key,
        public_key_cose=public_key_cose,
        user_id=user_id,
        user_name=user_name,
        user_display_name=user_display_name,
        cred_protect=cred_protect,
        cred_blob=cred_blob,
        hmac_secret=hmac_secret,
        large_blob_key_enabled=large_blob_key_enabled,
        third_party_payment=third_party_payment,
        use_sign_count=use_sign_count,
        status=status,
        expiration=expiration,
        board_creation=board_creation,
        rtc_creation=rtc_creation,
        opts_rk=opts_rk,
    )


# ---------------------------------------------------------------------------
# 对象载荷与容器构建
# ---------------------------------------------------------------------------
def _build_metadata_cbor(cred: _CredentialData) -> bytes:
    extensions: dict[str, Any] = {}
    if cred.cred_protect:
        extensions["credProtect"] = cred.cred_protect
    if cred.cred_blob is not None:
        extensions["credBlob"] = cred.cred_blob
    if cred.hmac_secret:
        extensions["hmac-secret"] = True
    if cred.large_blob_key_enabled:
        extensions["largeBlobKey"] = True
    if cred.third_party_payment:
        extensions["thirdPartyPayment"] = True

    meta: dict[int, Any] = {
        0x01: cred.rp_id,
        0x02: cred.rp_id_hash,
        0x03: cred.user_id,
        0x04: cred.user_name,
        0x05: cred.user_display_name,
        0x06: cred.board_creation,
        0x07: extensions,
        0x08: bool(cred.use_sign_count),
    }
    if (
        cred.alg != fc.FIDO2_ALG_ES256
        or cred.curve != fc.FIDO2_CURVE_P256
    ):
        meta[0x09] = cred.alg
        meta[0x0A] = cred.curve
    if cred.opts_rk is not None:
        meta[0x0B] = {"rk": bool(cred.opts_rk)}
    if cred.rtc_creation is not None:
        meta[0x0C] = cred.rtc_creation
    meta[0x0D] = cred.resident_id
    return cb.encode_cbor(meta)


def _build_objects(cred: _CredentialData) -> dict[int, bytes]:
    state = (
        bytes([cred.status, ct.FIDO_RESIDENT_PROPERTY_IMPORTED])
        + struct.pack(">I", cred.expiration)
    )
    return {
        ct.FIDO_RESIDENT_OBJECT_RP_ID_HASH: cred.rp_id_hash,
        ct.FIDO_RESIDENT_OBJECT_CLIENT_ID: cred.resident_id,
        ct.FIDO_RESIDENT_OBJECT_CREDENTIAL: cred.credential_id,
        ct.FIDO_RESIDENT_OBJECT_PUBLIC_KEY: cred.public_key_cose,
        ct.FIDO_RESIDENT_OBJECT_METADATA: _build_metadata_cbor(cred),
        ct.FIDO_RESIDENT_OBJECT_PRIVATE_KEY: cred.private_key,
        ct.FIDO_RESIDENT_OBJECT_STATE: state,
    }


def _build_credential_records(
    slot: int,
    kbase: bytes,
    keydev: bytes,
    cred: _CredentialData,
) -> tuple[list[tuple[int, bytes]], ImportedResidentCredential]:
    objects = _build_objects(cred)
    policy_hash = ct.resident_policy_hash()
    manifest_info = {
        "namespace_id": ct.FIDO_OBJECT_NAMESPACE,
        "container_kind": ct.FIDO_RESIDENT_CONTAINER_KIND,
        "container_id": slot,
    }

    descriptors: list[ct.ObjectDescriptor] = []
    payloads: dict[int, bytes] = {}
    for object_type in range(
        ct.FIDO_RESIDENT_OBJECT_RP_ID_HASH,
        ct.FIDO_RESIDENT_OBJECT_STATE + 1,
    ):
        payload = objects[object_type]
        protection, flags = _IMPORTED_OBJECT_LAYOUT[object_type]
        desc = ct.ObjectDescriptor(
            object_type=object_type,
            object_tag=0,
            generation=1,
            logical_size=len(payload),
            record_id=ct.resident_record_fid(slot, 0, object_type),
            stored_size=len(payload),
            policy_id=ct.FIDO_RESIDENT_POLICY_ID,
            key_domain=0,
            protection=protection,
            flags=flags,
        )
        descriptors.append(desc)
        payloads[object_type] = payload

    manifest = cb.build_pkoc_manifest(
        descriptors,
        root=kbase,
        namespace_id=ct.FIDO_OBJECT_NAMESPACE,
        container_kind=ct.FIDO_RESIDENT_CONTAINER_KIND,
        container_id=slot,
        generation=1,
        previous_generation=0,
        flags=0,
    )
    marker = (
        ct.FIDO_RESIDENT_CONTAINER_MARKER_MAGIC
        + bytes(
            [
                ct.FIDO_RESIDENT_CONTAINER_MARKER_VERSION,
                slot,
                0,
                0,
            ]
        )
    )
    records: list[tuple[int, bytes]] = [
        (ct.EF_CRED + slot, marker),
        (ct.resident_manifest_fid(slot, 0), manifest),
    ]
    for desc in descriptors:
        root = (
            kbase
            if desc.protection == ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC
            else keydev
        )
        record = cb.build_pkor_record(
            payloads[desc.object_type],
            manifest_info,
            desc,
            policy_hash,
            root,
        )
        records.append((desc.record_id, record))

    summary = ImportedResidentCredential(
        slot=slot,
        rp_id=cred.rp_id,
        rp_id_hash_hex=cred.rp_id_hash.hex(),
        credential_id_hex=cred.credential_id.hex(),
        resident_id_hex=cred.resident_id.hex(),
        alg=cred.alg,
        curve=cred.curve,
        imported=True,
    )
    return records, summary


# ---------------------------------------------------------------------------
# Slot 分配与记录规划
# ---------------------------------------------------------------------------
def _as_image_bytes(image_bytes: Any) -> bytes:
    if isinstance(image_bytes, (bytes, bytearray, memoryview)):
        return bytes(image_bytes)
    raise ResidentImportError("Flash 镜像必须是 bytes/bytearray/memoryview")


def _parse_image(raw: bytes) -> FlashImage:
    try:
        flash = FlashImage(raw)
    except FlashFormatError as exc:
        raise ResidentImportError(f"Flash 镜像格式错误: {exc}") from None
    if flash.chain_errors:
        detail = "; ".join(
            f"{region}: {message}"
            for region, message in sorted(flash.chain_errors.items())
        )
        raise ResidentImportError(f"Flash 池链表损坏: {detail}")
    return flash


def _slot_fids(slot: int) -> set[int]:
    fids = {
        ct.EF_CRED + slot,
        ct.resident_manifest_fid(slot, 0),
        ct.resident_manifest_fid(slot, 1),
    }
    for manifest_slot in (0, 1):
        for object_type in range(
            ct.FIDO_RESIDENT_OBJECT_RP_ID_HASH,
            ct.FIDO_RESIDENT_OBJECT_STATE + 1,
        ):
            fids.add(ct.resident_record_fid(slot, manifest_slot, object_type))
            fids.add(
                ct.resident_record_fid_legacy(
                    slot, manifest_slot, object_type
                )
            )
    return fids


def _allocate_slots(
    existing_fids: set[int], count: int
) -> list[int]:
    available = [
        slot
        for slot in range(256)
        if not any(fid in existing_fids for fid in _slot_fids(slot))
    ]
    if len(available) < count:
        raise ResidentImportError(
            f"无可用 resident slot：需要 {count} 个，仅剩 {len(available)} 个"
        )
    return available[:count]


def _plan(
    image_bytes: Any,
    target_serial_hash: Any,
    target_keydev: Any,
    credentials: Iterable[Any],
) -> tuple[
    list[tuple[int, bytes]],
    list[str],
    list[ImportedResidentCredential],
]:
    raw = _as_image_bytes(image_bytes)

    if not isinstance(target_serial_hash, (bytes, bytearray, memoryview)):
        raise ResidentImportError(
            "target_serial_hash 必须是 bytes/bytearray/memoryview"
        )
    serial_hash = bytes(target_serial_hash)
    if len(serial_hash) != 32:
        raise ResidentImportError("target_serial_hash 长度必须为 32 字节")
    if not isinstance(target_keydev, (bytes, bytearray, memoryview)):
        raise ResidentImportError(
            "target_keydev 必须是 bytes/bytearray/memoryview"
        )
    keydev = bytes(target_keydev)
    if len(keydev) != 32:
        raise ResidentImportError("target_keydev 长度必须为 32 字节")
    kbase = fc.derive_kbase(serial_hash)

    flash = _parse_image(raw)
    existing_fids = {rec.fid for rec in flash.all_records}

    if credentials is None or isinstance(
        credentials, (str, bytes, bytearray, memoryview)
    ):
        raise ResidentImportError("credentials 必须是凭据序列")
    try:
        credential_list = list(credentials)
    except TypeError:
        raise ResidentImportError("credentials 必须是凭据序列") from None

    normalized = [
        _coerce_credential(cred, index)
        for index, cred in enumerate(credential_list)
    ]
    if not normalized:
        return [], [], []

    slots = _allocate_slots(existing_fids, len(normalized))
    records: list[tuple[int, bytes]] = []
    warnings: list[str] = []
    summaries: list[ImportedResidentCredential] = []
    for slot, cred in zip(slots, normalized):
        slot_records, summary = _build_credential_records(
            slot, kbase, keydev, cred
        )
        records.extend(slot_records)
        summaries.append(summary)
        if cred.hmac_secret or cred.large_blob_key_enabled:
            names: list[str] = []
            if cred.hmac_secret:
                names.append("hmac-secret")
            if cred.large_blob_key_enabled:
                names.append("largeBlobKey")
            warnings.append(
                f"resident slot {slot} (rp_id={cred.rp_id}): "
                f"已保留 {'/'.join(names)} 扩展标志，但新设备 keydev "
                "派生值会变化"
            )
    return records, warnings, summaries


def plan_resident_import(
    image_bytes: Any,
    target_serial_hash: Any,
    target_keydev: Any,
    credentials: Sequence[Any],
) -> tuple[list[tuple[int, bytes]], list[str]]:
    """规划 imported resident 容器记录，不修改输入镜像。

    返回 ``(records, warnings)``；``records`` 为 ``(fid, payload)`` 列表，
    可直接交给 ``flash_patch.append_records``。无可用 slot 或源字段无效时
    抛 ``ResidentImportError``（消息不含私钥/keydev/secret）。
    """
    records, warnings, _summaries = _plan(
        image_bytes, target_serial_hash, target_keydev, credentials
    )
    return records, warnings


def apply_resident_import(
    image_bytes: Any,
    target_serial_hash: Any,
    target_keydev: Any,
    credentials: Sequence[Any],
) -> tuple[bytes, list[ImportedResidentCredential]]:
    """把 imported resident 容器追加到目标镜像并返回新镜像与摘要列表。

    - 使用 ``flash_patch.append_records`` 追加全部新记录；
    - 原有记录 payload、phy marker、目标 PIN/keydev 保持不变；
    - 空间不足/链损坏由 ``append_records`` 抛 ``FlashPatchError``；
    - 返回摘要仅含 slot/rp_id/credential_id 等，不含私钥。
    """
    raw = _as_image_bytes(image_bytes)
    records, _warnings, summaries = _plan(
        raw, target_serial_hash, target_keydev, credentials
    )
    if not records:
        return raw, []
    patched = append_records(raw, records)
    return patched, summaries
