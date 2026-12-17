"""Pico FIDO 8.2 OATH 容器写入、access code 校验与同名冲突处理（T4）。

本模块把规范化后的 OATH/TOTP/HOTP 源账户写入目标设备整片 Flash 备份
副本：

- 目标存在 ``EF_OTP_PIN`` (0x10A0) 时直接拒绝，不绕过 OTP PIN；
- 目标存在 ``EF_OATH_CODE`` (0xBAFF) 时要求提供 access code，用
  ``flash_crypto.decrypt_oath_key`` 离线解出 ``[algo_id]+code`` 并常量时间
  比较；缺失/错误拒绝，异常不包含 code/secret；
- 同名目标账户默认跳过并报告，不修改/覆盖目标已有 OATH 数据；
- 为每个新账户选择 0..254 中 7 个相关 FID 均不存在的空 slot，生成
  ``PKO1`` marker + manifest slot 0（namespace=3、kind=2、
  policy_id=0x0201、generation=1/previous=0）+ credential/metadata 两条
  PKOR record，全部根密钥使用目标设备 ``derive_kbase(serial_hash)``；
- 通过 ``flash_patch.append_records`` 一次性追加，输入只读不修改。

错误信息只包含结构字段（slot/fid/索引/计数），绝不包含 secret、access
code 或中间密钥。
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from . import container_build as cb
from . import containers as ct
from . import flash_crypto as fc
from . import flash_patch as fp
from . import oath_extract as oe
from .flashfs import FlashFormatError, FlashImage

EF_OATH_CRED = oe.EF_OATH_CRED
EF_OATH_CODE = oe.EF_OATH_CODE
EF_OTP_PIN = oe.EF_OTP_PIN
OATH_CREDENTIAL_SLOT_COUNT = oe.OATH_CREDENTIAL_SLOT_COUNT

# ---- 与 oath_container.c / oath_extract.py 对齐的常量 ----
OATH_TYPE_BYTES = {
    "TOTP": oe.OATH_TYPE_TOTP,
    "HOTP": oe.OATH_TYPE_HOTP,
}
OATH_ALGORITHM_IDS = {
    "SHA1": oe.ALG_HMAC_SHA1,
    "SHA256": oe.ALG_HMAC_SHA256,
    "SHA512": oe.ALG_HMAC_SHA512,
}

_OATH_CREDENTIAL_FLAGS = (
    ct.FILE_OBJECT_FLAG_MUTABLE
    | ct.FILE_OBJECT_FLAG_NON_EXPORTABLE
    | ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP
)  # 0x16
_OATH_METADATA_FLAGS = (
    ct.FILE_OBJECT_FLAG_MUTABLE | ct.FILE_OBJECT_FLAG_TRANSACTION_GROUP
)  # 0x12
_OATH_TRANSACTION_GROUP = 1

_MAX_TLV_VALUE_LEN = 0xFFFF
_MAX_SECRET_LEN = _MAX_TLV_VALUE_LEN - 2  # KEY = [type_byte, digits] + secret


class OathImportError(Exception):
    """OATH 导入错误基类（消息不含 secret/code）。"""


class OathImportFormatError(OathImportError):
    """账户字段、参数或目标镜像结构格式错误。"""


class OathImportIntegrityError(OathImportError):
    """目标镜像/容器/OATH access code 记录损坏或解密失败。"""


class OathImportAccessError(OathImportError):
    """目标存在 EF_OTP_PIN，或 OATH access code 缺失/校验失败。"""


class OathImportSpaceError(OathImportError):
    """无空 OATH slot 或 Flash data 池空间不足。"""


@dataclass(frozen=True)
class _OathAccountSpec:
    """校验并通过后的内部账户规格（secret 不进入 repr）。"""

    name: str
    name_bytes: bytes
    account_type: str
    algorithm: str
    digits: int
    secret: bytes = field(repr=False)
    counter: Optional[int] = None
    touch_required: bool = False

    @property
    def type_byte(self) -> int:
        return OATH_TYPE_BYTES[self.account_type] | OATH_ALGORITHM_IDS[
            self.algorithm
        ]


# ---------------------------------------------------------------------------
# 基础类型校验（错误消息只包含字段名/索引/结构信息）
# ---------------------------------------------------------------------------
def _as_image_bytes(image_bytes: Any) -> bytes:
    if isinstance(image_bytes, (bytes, bytearray, memoryview)):
        return bytes(image_bytes)
    raise OathImportFormatError(
        "Flash 镜像必须是 bytes/bytearray/memoryview"
    )


def _validate_serial_hash(serial_hash: Any) -> bytes:
    if not isinstance(serial_hash, (bytes, bytearray, memoryview)):
        raise OathImportFormatError(
            "target_serial_hash 必须是 bytes/bytearray/memoryview"
        )
    raw = bytes(serial_hash)
    if len(raw) != 32:
        raise OathImportFormatError("target_serial_hash 长度必须为 32 字节")
    return raw


def _parse_flash_image(raw: bytes) -> FlashImage:
    try:
        flash = FlashImage(raw)
    except FlashFormatError as exc:
        raise OathImportFormatError(f"目标 Flash 镜像格式错误: {exc}") from None
    if flash.chain_errors:
        details = "; ".join(
            f"{region}: {message}"
            for region, message in sorted(flash.chain_errors.items())
        )
        raise OathImportIntegrityError(f"目标 Flash 池链表损坏: {details}")
    return flash


def _require_field(account: Any, field_name: str, context: str) -> Any:
    if isinstance(account, Mapping):
        if field_name not in account:
            raise OathImportFormatError(f"{context}.{field_name} 缺失")
        return account[field_name]
    if not hasattr(account, field_name):
        raise OathImportFormatError(f"{context}.{field_name} 缺失")
    return getattr(account, field_name)


def _optional_field(account: Any, field_name: str, default: Any) -> Any:
    if isinstance(account, Mapping):
        return account.get(field_name, default)
    if hasattr(account, field_name):
        return getattr(account, field_name)
    return default


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_account(account: Any, index: int) -> _OathAccountSpec:
    context = f"accounts[{index}]"

    name = _require_field(account, "name", context)
    if not isinstance(name, str) or not name:
        raise OathImportFormatError(f"{context}.name 必须是非空字符串")
    try:
        name_bytes = name.encode("utf-8")
    except UnicodeEncodeError:
        raise OathImportFormatError(f"{context}.name 不是有效 UTF-8") from None
    if not name_bytes or len(name_bytes) > _MAX_TLV_VALUE_LEN:
        raise OathImportFormatError(f"{context}.name 长度超出 TLV 范围")

    account_type = _require_field(account, "type", context)
    if not isinstance(account_type, str) or account_type not in OATH_TYPE_BYTES:
        raise OathImportFormatError(
            f"{context}.type 不受支持（仅支持 TOTP/HOTP）"
        )

    algorithm = _require_field(account, "algorithm", context)
    if not isinstance(algorithm, str) or algorithm not in OATH_ALGORITHM_IDS:
        raise OathImportFormatError(
            f"{context}.algorithm 不受支持（仅支持 SHA1/SHA256/SHA512）"
        )

    digits = _require_field(account, "digits", context)
    if not _is_int(digits) or digits not in (6, 8):
        raise OathImportFormatError(
            f"{context}.digits 不受支持（仅支持 6 或 8）"
        )

    secret_raw = _require_field(account, "secret", context)
    if not isinstance(secret_raw, (bytes, bytearray, memoryview)):
        raise OathImportFormatError(f"{context}.secret 必须为 bytes")
    secret = bytes(secret_raw)
    if not secret:
        raise OathImportFormatError(f"{context}.secret 不能为空")
    if len(secret) > _MAX_SECRET_LEN:
        raise OathImportFormatError(f"{context}.secret 长度超出 TLV 范围")

    period_default = 30 if account_type == "TOTP" else None
    period = _optional_field(account, "period", period_default)
    if period is not None:
        if not _is_int(period):
            raise OathImportFormatError(
                f"{context}.period 必须是整数或 null"
            )
        if period != 30:
            raise OathImportFormatError(f"{context}.period 仅支持 30")
    if account_type == "TOTP" and period != 30:
        raise OathImportFormatError(f"{context}.period 仅支持 30")

    raw_counter = _optional_field(account, "counter", None)
    if account_type == "TOTP":
        if raw_counter is not None:
            raise OathImportFormatError(f"{context}.counter 仅 HOTP 允许")
        counter: Optional[int] = None
    else:
        if not _is_int(raw_counter):
            raise OathImportFormatError(f"{context}.counter 必须是整数")
        assert raw_counter is not None
        if raw_counter < 0 or raw_counter >= 2**64:
            raise OathImportFormatError(
                f"{context}.counter 超出 uint64 范围"
            )
        counter = int(raw_counter)

    touch_required = _optional_field(account, "touch_required", False)
    if not isinstance(touch_required, bool):
        raise OathImportFormatError(
            f"{context}.touch_required 必须是布尔值"
        )

    return _OathAccountSpec(
        name=name,
        name_bytes=name_bytes,
        account_type=account_type,
        algorithm=algorithm,
        digits=digits,
        secret=secret,
        counter=counter,
        touch_required=touch_required,
    )


# ---------------------------------------------------------------------------
# TLV 载荷 / 容器构建
# ---------------------------------------------------------------------------
def _credential_payload(spec: _OathAccountSpec) -> bytes:
    key_value = bytes([spec.type_byte, spec.digits]) + spec.secret
    parts = [
        cb.encode_tlv(oe.TAG_NAME, spec.name_bytes),
        cb.encode_tlv(oe.TAG_KEY, key_value),
    ]
    if spec.touch_required:
        parts.append(cb.encode_tlv(oe.TAG_PROPERTY, bytes([oe.PROP_TOUCH])))
    if spec.account_type == "HOTP":
        assert spec.counter is not None
        parts.append(
            cb.encode_tlv(oe.TAG_IMF, spec.counter.to_bytes(8, "big"))
        )
    return b"".join(parts)


def _metadata_payload(spec: _OathAccountSpec) -> bytes:
    key_value = bytes([spec.type_byte, spec.digits])
    parts = [
        cb.encode_tlv(oe.TAG_NAME, spec.name_bytes),
        cb.encode_tlv(oe.TAG_KEY, key_value),
    ]
    if spec.touch_required:
        parts.append(cb.encode_tlv(oe.TAG_PROPERTY, bytes([oe.PROP_TOUCH])))
    return b"".join(parts)


def _build_account_records(
    slot: int, spec: _OathAccountSpec, kbase: bytes
) -> list[tuple[int, bytes]]:
    marker_fid = oe.EF_OATH_CRED + slot
    marker = oe.FIDO_OATH_CONTAINER_MARKER_MAGIC + bytes(
        [oe.FIDO_OATH_CONTAINER_MARKER_VERSION, slot, 0, 0]
    )
    manifest_fid = oe.oath_manifest_fid(slot, 0)
    cred_fid = oe.oath_record_fid(
        slot, 0, oe.FIDO_OATH_OBJECT_CREDENTIAL
    )
    meta_fid = oe.oath_record_fid(slot, 0, oe.FIDO_OATH_OBJECT_METADATA)

    cred_plain = _credential_payload(spec)
    meta_plain = _metadata_payload(spec)

    cred_desc = ct.ObjectDescriptor(
        object_type=oe.FIDO_OATH_OBJECT_CREDENTIAL,
        object_tag=0,
        generation=1,
        logical_size=len(cred_plain),
        record_id=cred_fid,
        stored_size=len(cred_plain),
        policy_id=oe.FIDO_OATH_POLICY_ID,
        key_domain=0,
        protection=ct.FILE_OBJECT_PROTECTION_AEAD_SECRET,
        flags=_OATH_CREDENTIAL_FLAGS,
        transaction_group=_OATH_TRANSACTION_GROUP,
    )
    meta_desc = ct.ObjectDescriptor(
        object_type=oe.FIDO_OATH_OBJECT_METADATA,
        object_tag=0,
        generation=1,
        logical_size=len(meta_plain),
        record_id=meta_fid,
        stored_size=len(meta_plain),
        policy_id=oe.FIDO_OATH_POLICY_ID,
        key_domain=0,
        protection=ct.FILE_OBJECT_PROTECTION_AUTHENTICATED_PUBLIC,
        flags=_OATH_METADATA_FLAGS,
        transaction_group=_OATH_TRANSACTION_GROUP,
    )

    manifest_raw = cb.build_pkoc_manifest(
        [cred_desc, meta_desc],
        kbase,
        oe.FIDO_OATH_OBJECT_NAMESPACE,
        oe.FIDO_OATH_CONTAINER_KIND,
        slot,
        generation=1,
        previous_generation=0,
        flags=0,
    )
    cred_record = cb.build_pkor_record(
        cred_plain,
        manifest_raw,
        cred_desc,
        oe.OATH_POLICY_HASH,
        kbase,
    )
    meta_record = cb.build_pkor_record(
        meta_plain,
        manifest_raw,
        meta_desc,
        oe.OATH_POLICY_HASH,
        kbase,
    )
    return [
        (marker_fid, marker),
        (manifest_fid, manifest_raw),
        (cred_fid, cred_record),
        (meta_fid, meta_record),
    ]


def _slot_fids(slot: int) -> tuple[int, ...]:
    return (
        oe.EF_OATH_CRED + slot,
        oe.oath_manifest_fid(slot, 0),
        oe.oath_manifest_fid(slot, 1),
        oe.oath_record_fid(slot, 0, oe.FIDO_OATH_OBJECT_CREDENTIAL),
        oe.oath_record_fid(slot, 0, oe.FIDO_OATH_OBJECT_METADATA),
        oe.oath_record_fid(slot, 1, oe.FIDO_OATH_OBJECT_CREDENTIAL),
        oe.oath_record_fid(slot, 1, oe.FIDO_OATH_OBJECT_METADATA),
    )


def _select_free_slots(existing_fids: set[int], count: int) -> list[int]:
    if count <= 0:
        return []
    slots: list[int] = []
    for slot in range(OATH_CREDENTIAL_SLOT_COUNT):
        if all(fid not in existing_fids for fid in _slot_fids(slot)):
            slots.append(slot)
            if len(slots) == count:
                return slots
    raise OathImportSpaceError(
        f"没有足够的空 OATH slot（需要 {count} 个，可用 {len(slots)} 个）"
    )


# ---------------------------------------------------------------------------
# EF_OTP_PIN / EF_OATH_CODE 保护校验
# ---------------------------------------------------------------------------
def _provided_code_bytes(oath_access_code: Any) -> bytes:
    if isinstance(oath_access_code, str):
        try:
            raw = oath_access_code.encode("utf-8")
        except UnicodeEncodeError:
            raise OathImportFormatError(
                "oath_access_code 不是有效 UTF-8"
            ) from None
    elif isinstance(oath_access_code, (bytes, bytearray, memoryview)):
        raw = bytes(oath_access_code)
    else:
        raise OathImportFormatError(
            "oath_access_code 必须是字符串或 bytes"
        )
    if not raw:
        raise OathImportAccessError("OATH access code 不能为空")
    return raw


def _verify_target_oath_access(
    flash: FlashImage,
    serial_hash: bytes,
    oath_access_code: Any,
) -> None:
    if flash.get_file(oe.EF_OTP_PIN) is not None:
        raise OathImportAccessError(
            "目标存在 EF_OTP_PIN (0x10a0)，离线导入拒绝绕过 OTP PIN；"
            "请改用在线 picokey-oath 或先清除 OTP PIN"
        )

    ef_code = flash.get_file(oe.EF_OATH_CODE)
    if ef_code is None:
        return
    if oath_access_code is None:
        raise OathImportAccessError(
            "目标已设置 OATH access code，未提供 access code"
        )
    provided = _provided_code_bytes(oath_access_code)
    try:
        plain = fc.decrypt_oath_key(ef_code, serial_hash)
    except (fc.FlashCryptoError, ValueError):
        raise OathImportIntegrityError(
            "目标 OATH access code 密文解密/校验失败"
        ) from None
    if not isinstance(plain, (bytes, bytearray)) or len(plain) < 2:
        raise OathImportIntegrityError(
            "目标 OATH access code 记录格式无效"
        )
    plain = bytes(plain)
    if plain[0] not in (
        oe.ALG_HMAC_SHA1,
        oe.ALG_HMAC_SHA256,
        oe.ALG_HMAC_SHA512,
    ):
        raise OathImportIntegrityError(
            "目标 OATH access code 算法标识无效"
        )
    if not hmac.compare_digest(provided, plain[1:]):
        raise OathImportAccessError("OATH access code 校验失败")


# ---------------------------------------------------------------------------
# 公开 API
# ---------------------------------------------------------------------------
def plan_oath_import(
    image_bytes: Any,
    target_serial_hash: Any,
    accounts: Sequence[Any],
    oath_access_code: Optional[Any] = None,
) -> tuple[list[tuple[int, bytes]], list[str], list[str], list[str]]:
    """规划 OATH 导入，返回 ``(records, imported_names, skipped_names, warnings)``。

    - 不修改 ``image_bytes``；仅计算待追加记录。
    - 目标存在 ``EF_OTP_PIN`` 或 ``EF_OATH_CODE`` 要求验证 access code；
    - 与目标已有 OATH 账户同名的源账户跳过并报告（不覆盖）；
    - 无空 slot 时抛 ``OathImportSpaceError``；
    - 其余错误分别抛 ``OathImportFormatError`` / ``OathImportIntegrityError``
      / ``OathImportAccessError``，消息不含 secret/code。
    """
    raw = _as_image_bytes(image_bytes)
    serial_hash = _validate_serial_hash(target_serial_hash)
    flash = _parse_flash_image(raw)

    _verify_target_oath_access(flash, serial_hash, oath_access_code)

    try:
        existing_accounts = oe.extract_oath(flash, serial_hash)
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise OathImportIntegrityError(
            f"目标 OATH 账户解析/解密失败: {exc}"
        ) from None
    existing_names = {account.name for account in existing_accounts}

    if accounts is None:
        account_list: list[Any] = []
    elif isinstance(accounts, (str, bytes, bytearray, memoryview)):
        raise OathImportFormatError("accounts 必须是账户序列")
    else:
        try:
            account_list = list(accounts)
        except TypeError:
            raise OathImportFormatError("accounts 必须是账户序列") from None

    specs: list[_OathAccountSpec] = []
    seen_names: set[str] = set()
    for index, account in enumerate(account_list):
        spec = _normalize_account(account, index)
        if spec.name in seen_names:
            raise OathImportFormatError(
                f"accounts[{index}].name 在源账户中重复"
            )
        seen_names.add(spec.name)
        specs.append(spec)

    to_import: list[_OathAccountSpec] = []
    skipped_names: list[str] = []
    warnings: list[str] = []
    for spec in specs:
        if spec.name in existing_names:
            skipped_names.append(spec.name)
            warnings.append(f"目标已存在同名 OATH 账户，已跳过: {spec.name}")
        else:
            to_import.append(spec)

    if not to_import:
        return [], [], skipped_names, warnings

    existing_fids = {rec.fid for rec in flash.all_records}
    slots = _select_free_slots(existing_fids, len(to_import))
    kbase = fc.derive_kbase(serial_hash)

    records: list[tuple[int, bytes]] = []
    imported_names: list[str] = []
    for slot, spec in zip(slots, to_import):
        try:
            account_records = _build_account_records(slot, spec, kbase)
        except (ct.ContainerError, ValueError, TypeError) as exc:
            raise OathImportFormatError(
                f"构建 OATH 容器失败 (slot={slot}): {exc}"
            ) from None
        records.extend(account_records)
        imported_names.append(spec.name)
    return records, imported_names, skipped_names, warnings


def apply_oath_import(
    image_bytes: Any,
    target_serial_hash: Any,
    accounts: Sequence[Any],
    oath_access_code: Optional[Any] = None,
) -> bytes:
    """在目标镜像副本上追加 OATH 容器记录并返回新镜像 bytes。

    不修改调用方输入；无新增账户（或全部同名跳过）时原样返回输入镜像
    的字节副本，不改动链结构。
    """
    raw = _as_image_bytes(image_bytes)
    records, _imported, _skipped, _warnings = plan_oath_import(
        raw,
        target_serial_hash,
        accounts,
        oath_access_code=oath_access_code,
    )
    if not records:
        return raw
    try:
        return fp.append_records(raw, records)
    except fp.FlashPatchError as exc:
        raise OathImportSpaceError(f"追加 OATH 记录失败: {exc}") from None
    except TypeError as exc:
        raise OathImportFormatError(f"追加 OATH 记录失败: {exc}") from None


__all__ = [
    "EF_OATH_CRED",
    "EF_OATH_CODE",
    "EF_OTP_PIN",
    "OATH_CREDENTIAL_SLOT_COUNT",
    "OATH_TYPE_BYTES",
    "OATH_ALGORITHM_IDS",
    "OathImportError",
    "OathImportFormatError",
    "OathImportIntegrityError",
    "OathImportAccessError",
    "OathImportSpaceError",
    "plan_oath_import",
    "apply_oath_import",
]
