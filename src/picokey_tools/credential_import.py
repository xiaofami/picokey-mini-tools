"""Pico FIDO 8.2 跨设备凭据导入 CLI。

命令行入口 ``picokey-credential-import``：

- 源：``picokey-flash-extract/1`` JSON（``--from-json``）或旧设备整片
  Flash 备份 ``.bin`` + 旧 FIDO PIN（``--from-backup``）；
- 目标：新设备自己的整片 2 MiB Flash 备份 ``.bin`` + 新 FIDO PIN；
- 在目标镜像副本上追加 imported resident passkey 与 OATH/TOTP/HOTP 容器，
  保留目标设备原有 PIN、keydev、已用 slot 与全部既有记录；
- 写盘前用现有只读解析器自检（原记录 payload、EF_PIN/EF_KEY_DEV、
  原有与新增凭据均可解出且匹配）；
- 输出 ``patched.bin`` 与可选 ``patched.uf2`` 强制 0600 并拒绝符号链接，
  不向 stdout 输出二进制、PIN、secret、私钥、keydev 或 access code。

退出码：0 成功；1 参数/IO/格式/符号链接/空间/冲突/同 UID 等；2 源或目标
FIDO PIN 校验失败；3 源无凭据或所选 ``--only`` 无可迁移项；4 容器/密文/
目标镜像损坏或自检失败；5 OATH access code 校验失败或目标存在
``EF_OTP_PIN``；130 Ctrl-C。
"""
from __future__ import annotations

import argparse
import getpass
import os
import stat
import sys
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Optional, Sequence

from . import containers as ct
from . import credential_source as cs
from . import flash_crypto as fc
from . import flash_patch as fp
from . import import_oath as oi
from . import import_resident as ri
from . import oath_extract as oe
from .flash_extract import EF_KEY_DEV, EF_PIN
from .flashfs import FlashFormatError, FlashImage, parse_phymarker

SENSITIVE_NOTICE = (
    "输出文件包含敏感数据（私钥/TOTP secret/设备密钥包装），请以 0600 权限"
    "离线保管，不要提交到版本库或分享给他人。"
)
TARGET_NOTICE = (
    "仅可恢复到制作 --target-backup 的同一块新设备；请先在新设备上设置 "
    "FIDO PIN 并制作整片 Flash 备份。"
)

# 退出码约定（与 flash_extract 一致，并新增 OATH access 错误 5）
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_BAD_PIN = 2
EXIT_NO_CREDENTIALS = 3
EXIT_CORRUPT = 4
EXIT_OATH_ACCESS = 5
EXIT_CANCELLED = 130


class CliError(Exception):
    """带退出码的 CLI 错误（消息由本模块构造，不含敏感值）。"""

    def __init__(self, message: str, code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class _ArgumentParser(argparse.ArgumentParser):
    """让参数错误使用退出码 1（不要用 argparse 默认的 2，避免与 PIN 错误混淆）。

    同时禁用前缀缩写（``allow_abbrev=False``），避免把未定义的
    ``--target-pin``/``--source-pin``/``--oath-code`` 等参数前缀匹配到
    ``--*-env`` 选项；错误信息不回显无法识别参数的原始取值，防止用户误输入
    的 PIN/code 进入 stderr。
    """

    def __init__(self, *args, **kwargs) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        if message.startswith("unrecognized arguments:"):
            safe_message = (
                "存在无法识别或未定义的参数（请使用 --help 查看支持的选项）"
            )
        else:
            safe_message = message
        self.exit(EXIT_ERROR, f"{self.prog}: 错误: {safe_message}\n")


def _package_version() -> str:
    try:
        return version("picokey-tools")
    except PackageNotFoundError:
        return "0.1.0"


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        f"安全提示: {SENSITIVE_NOTICE} {TARGET_NOTICE}\n"
        "PIN 与 OATH access code 只能通过隐藏输入（getpass）或显式指定的"
        "环境变量提供，命令行不接受明文取值。"
    )
    parser = _ArgumentParser(
        prog="picokey-credential-import",
        description=(
            "跨 RP2040 设备迁移 resident passkey 与 OATH/TOTP/HOTP："
            "把旧设备源凭据离线写入新设备自己的整片 Flash 备份副本，"
            "生成 0600 的 patched.bin 与可选 patched.uf2。"
            "输出含敏感数据，请 0600 保管；仅恢复到制作 target backup 的"
            "同一块新设备；请先给新设备设置 PIN 并做整片备份。"
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"picokey-credential-import {_package_version()}",
    )

    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--from-json",
        metavar="CREDS.json",
        help=(
            "源凭据 JSON（schema picokey-flash-extract/1，来自 "
            "picokey-flash-extract 导出）"
        ),
    )
    source_group.add_argument(
        "--from-backup",
        metavar="OLD.bin",
        help=(
            "旧设备 RP2040 整片 Flash 备份（2 MiB，只读）；需配合旧 FIDO PIN"
            "（隐藏输入或 --source-pin-env）"
        ),
    )
    parser.add_argument(
        "--source-pin-env",
        metavar="VAR",
        help=(
            "仅用于 --from-backup：从环境变量 VAR 读取旧设备 FIDO PIN"
            "（不会自动读取默认环境变量；默认使用 getpass 提示）"
        ),
    )
    parser.add_argument(
        "--target-backup",
        metavar="NEW.bin",
        required=True,
        help=(
            "新设备自己的整片 Flash 备份（2 MiB，只读）；要求已设置 FIDO PIN；"
            "仅可恢复到制作此备份的同一块新设备"
        ),
    )
    parser.add_argument(
        "--target-pin-env",
        metavar="VAR",
        help=(
            "从环境变量 VAR 读取新设备 FIDO PIN"
            "（不会自动读取默认环境变量；默认使用 getpass 提示）"
        ),
    )
    parser.add_argument(
        "--oath-code-env",
        metavar="VAR",
        help=(
            "目标设备已设置 OATH access code 时，从环境变量 VAR 读取 code"
            "（默认使用 getpass 提示；仅在导入 OATH 且目标存在 EF_OATH_CODE 时使用）"
        ),
    )
    parser.add_argument(
        "--only",
        choices=("all", "resident", "oath"),
        default="all",
        help="仅迁移指定类型（默认 all：resident passkey 与 OATH 都迁移）",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATCHED.bin",
        required=True,
        help=(
            "输出 patched.bin 路径（强制 0600，拒绝符号链接；"
            "失败不覆盖已有输出文件）"
        ),
    )
    parser.add_argument(
        "--uf2",
        metavar="PATCHED.uf2",
        help=(
            "可选：同时输出内容一致的 RP2040 UF2（强制 0600，拒绝符号链接），"
            "供 picokey-flash-restore 写回同一块新设备"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="完成全部加载、生成与写盘前自检并打印安全摘要，但不写入输出文件",
    )
    return parser


# ---------------------------------------------------------------------------
# 安全提示与会话输入
# ---------------------------------------------------------------------------
def _read_env_secret(
    env_var: str, *, label: str
) -> Optional[str]:
    """读取显式环境变量；未设置/为空返回 None，并输出不含值的安全提示。"""
    value = os.environ.get(env_var)
    if value is None or value == "":
        return None
    print(
        f"提示: 正在从环境变量 {env_var} 读取{label}"
        "（请确保环境安全；值不会显示）。",
        file=sys.stderr,
    )
    return value


def _acquire_source_pin(env_var: Optional[str]) -> str:
    if env_var is not None:
        value = _read_env_secret(env_var, label="旧设备 FIDO PIN")
        if value is None:
            raise CliError(
                f"环境变量 {env_var} 未设置或为空（--source-pin-env 需要显式"
                "指定旧设备 FIDO PIN 环境变量）",
                EXIT_ERROR,
            )
        return value
    return getpass.getpass("旧设备 FIDO PIN: ")


def _acquire_target_pin(env_var: Optional[str]) -> str:
    if env_var is not None:
        value = _read_env_secret(env_var, label="新设备 FIDO PIN")
        if value is None:
            raise CliError(
                f"环境变量 {env_var} 未设置或为空（--target-pin-env 需要显式"
                "指定新设备 FIDO PIN 环境变量）",
                EXIT_ERROR,
            )
        return value
    return getpass.getpass("新设备 FIDO PIN: ")


def _acquire_oath_code(env_var: Optional[str]) -> str:
    if env_var is not None:
        value = _read_env_secret(env_var, label="新设备 OATH access code")
        if value is None:
            raise CliError(
                f"环境变量 {env_var} 未设置或为空，未提供 OATH access code",
                EXIT_OATH_ACCESS,
            )
        return value
    value = getpass.getpass("新设备 OATH access code: ")
    if not value:
        raise CliError("未提供 OATH access code", EXIT_OATH_ACCESS)
    return value


# ---------------------------------------------------------------------------
# 文件读取与目标镜像校验
# ---------------------------------------------------------------------------
def _read_file(path: str, *, label: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CliError(f"无法读取{label}: {reason}", EXIT_ERROR) from None


def _load_source(args: argparse.Namespace) -> tuple[cs.SourceBundle, str]:
    try:
        if args.from_json is not None:
            bundle = cs.load_source_json(args.from_json)
            return bundle, "JSON"
        bundle = cs.load_source_backup(
            args.from_backup,
            lambda: _acquire_source_pin(args.source_pin_env),
        )
        return bundle, "旧设备备份"
    except CliError:
        raise
    except cs.CredentialSourcePinError as exc:
        raise CliError(str(exc), EXIT_BAD_PIN) from None
    except cs.CredentialSourceIntegrityError as exc:
        raise CliError(str(exc), EXIT_CORRUPT) from None
    except (
        cs.CredentialSourceIOError,
        cs.CredentialSourceFormatError,
        cs.CredentialSourceError,
    ) as exc:
        raise CliError(str(exc), EXIT_ERROR) from None


def _inspect_target_image(raw: bytes) -> tuple[FlashImage, bytes]:
    """校验目标 2 MiB 格式、phy marker、EF_PIN/EF_KEY_DEV 与池链表。"""
    if len(raw) != cs.FLASH_IMAGE_SIZE:
        raise CliError(
            f"目标镜像大小必须为 2 MiB（{cs.FLASH_IMAGE_SIZE} 字节），"
            f"实际为 {len(raw)} 字节",
            EXIT_ERROR,
        )
    try:
        marker = parse_phymarker(raw)
    except FlashFormatError as exc:
        raise CliError(f"目标镜像 phy marker 解析失败: {exc}", EXIT_ERROR) from None
    if not marker.crc_ok:
        raise CliError("目标镜像 phy marker CRC 校验失败", EXIT_CORRUPT)
    try:
        flash = FlashImage(raw)
    except FlashFormatError as exc:
        raise CliError(f"目标镜像格式错误: {exc}", EXIT_ERROR) from None
    if flash.chain_errors:
        details = "; ".join(
            f"{region}: {error}"
            for region, error in sorted(flash.chain_errors.items())
        )
        raise CliError(f"目标镜像 Flash 池链表损坏: {details}", EXIT_CORRUPT)
    if flash.get_file(EF_PIN) is None:
        raise CliError("目标镜像缺少 EF_PIN（请先为新设备设置 PIN 并重新备份）", EXIT_ERROR)
    if flash.get_file(EF_KEY_DEV) is None:
        raise CliError("目标镜像缺少 EF_KEY_DEV（请确认目标备份完整）", EXIT_ERROR)
    return flash, marker.uid


def _derive_target(
    target_raw: bytes, args: argparse.Namespace
) -> cs.TargetDeviceKey:
    pin = _acquire_target_pin(args.target_pin_env)
    try:
        return cs.derive_target_keydev(target_raw, pin, label="目标镜像")
    except cs.CredentialSourcePinError as exc:
        raise CliError(str(exc), EXIT_BAD_PIN) from None
    except cs.CredentialSourceIntegrityError as exc:
        raise CliError(str(exc), EXIT_CORRUPT) from None
    except (
        cs.CredentialSourceFormatError,
        cs.CredentialSourceError,
    ) as exc:
        raise CliError(str(exc), EXIT_ERROR) from None
    finally:
        pin = ""  # 不保留 PIN 引用


# ---------------------------------------------------------------------------
# 目标原有凭据基线读取与 OATH access 预检
# ---------------------------------------------------------------------------
def _extract_baseline(
    flash: FlashImage,
    serial_hash: bytes,
    keydev: bytes,
) -> tuple[list[ct.ResidentCredential], list[oe.OathAccount]]:
    try:
        resident = ct.extract_resident_credentials(flash, serial_hash, keydev)
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise CliError(
            f"目标 resident 容器解析/解密失败: {exc}", EXIT_CORRUPT
        ) from None
    try:
        oath = oe.extract_oath(flash, serial_hash)
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise CliError(f"目标 OATH 解析/解密失败: {exc}", EXIT_CORRUPT) from None
    return resident, oath


def _prepare_oath_code(
    args: argparse.Namespace, target_flash: FlashImage
) -> Optional[str]:
    if target_flash.get_file(oi.EF_OTP_PIN) is not None:
        raise CliError(
            "目标存在 EF_OTP_PIN (0x10a0)，离线导入拒绝绕过 OTP PIN；"
            "请改用在线 picokey-oath 或先清除 OTP PIN",
            EXIT_OATH_ACCESS,
        )
    if target_flash.get_file(oi.EF_OATH_CODE) is None:
        return None
    return _acquire_oath_code(args.oath_code_env)


# ---------------------------------------------------------------------------
# 生成 patch 镜像
# ---------------------------------------------------------------------------
@dataclass
class _ImportOutcome:
    patched: bytes
    resident_summaries: list[ri.ImportedResidentCredential]
    oath_imported: list[str]
    oath_skipped: list[str]
    warnings: list[str]


def _generate_patched_image(
    *,
    target_raw: bytes,
    target_key: cs.TargetDeviceKey,
    bundle: cs.SourceBundle,
    selected_resident: Sequence[cs.SourceCredential],
    selected_oath: Sequence[cs.SourceOathAccount],
    oath_code: Optional[str],
) -> _ImportOutcome:
    patched = target_raw
    summaries: list[ri.ImportedResidentCredential] = []
    warnings: list[str] = list(bundle.warnings)

    if selected_resident:
        try:
            patched, summaries = ri.apply_resident_import(
                patched,
                target_key.serial_hash,
                target_key.keydev,
                selected_resident,
            )
        except ri.ResidentImportError as exc:
            raise CliError(str(exc), EXIT_ERROR) from None
        except fp.FlashPatchError as exc:
            raise CliError(f"追加 resident 记录失败: {exc}", EXIT_ERROR) from None
        # 与 T3 plan 警告保持一致（不重复规划/构建容器）。
        for summary, source in zip(summaries, selected_resident):
            if source.hmac_secret or source.large_blob_key_enabled:
                names: list[str] = []
                if source.hmac_secret:
                    names.append("hmac-secret")
                if source.large_blob_key_enabled:
                    names.append("largeBlobKey")
                warnings.append(
                    f"resident slot {summary.slot} "
                    f"(rp_id={source.rp_id}): "
                    f"已保留 {'/'.join(names)} 扩展标志，但新设备 keydev "
                    "派生值会变化"
                )

    imported_names: list[str] = []
    skipped_names: list[str] = []
    if selected_oath:
        try:
            records, imported_names, skipped_names, oath_warnings = (
                oi.plan_oath_import(
                    patched,
                    target_key.serial_hash,
                    selected_oath,
                    oath_access_code=oath_code,
                )
            )
        except oi.OathImportAccessError as exc:
            raise CliError(str(exc), EXIT_OATH_ACCESS) from None
        except oi.OathImportIntegrityError as exc:
            raise CliError(str(exc), EXIT_CORRUPT) from None
        except oi.OathImportSpaceError as exc:
            raise CliError(str(exc), EXIT_ERROR) from None
        except oi.OathImportFormatError as exc:
            raise CliError(str(exc), EXIT_ERROR) from None
        warnings.extend(oath_warnings)
        if records:
            try:
                patched = fp.append_records(patched, records)
            except fp.FlashPatchError as exc:
                raise CliError(f"追加 OATH 记录失败: {exc}", EXIT_ERROR) from None

    seen_warnings: set[str] = set()
    unique_warnings: list[str] = []
    for item in warnings:
        if item and item not in seen_warnings:
            seen_warnings.add(item)
            unique_warnings.append(str(item))

    return _ImportOutcome(
        patched=patched,
        resident_summaries=list(summaries),
        oath_imported=list(imported_names),
        oath_skipped=list(skipped_names),
        warnings=unique_warnings,
    )


# ---------------------------------------------------------------------------
# 写盘前自检（只用现有只读解析器交叉验证）
# ---------------------------------------------------------------------------
def _self_check_fail(detail: str) -> CliError:
    return CliError(f"写盘前自检失败: {detail}", EXIT_CORRUPT)


def _oath_fields(account: Any) -> tuple[Any, ...]:
    return (
        account.name,
        account.type,
        account.algorithm,
        int(account.digits),
        bytes(account.secret),
        account.period,
        account.counter,
        bool(account.touch_required),
    )


def _source_oath_fields(account: cs.SourceOathAccount) -> tuple[Any, ...]:
    return (
        account.name,
        account.type,
        account.algorithm,
        int(account.digits),
        bytes(account.secret),
        account.period,
        account.counter,
        bool(account.touch_required),
    )


def _verify_resident_credential(
    extracted: ct.ResidentCredential, source: cs.SourceCredential
) -> bool:
    return (
        extracted.imported is True
        and extracted.private_key_encoding == "raw"
        and extracted.rp_id == source.rp_id
        and extracted.rp_id_hash == source.rp_id_hash.hex()
        and extracted.credential_id_hex == source.credential_id.hex()
        and extracted.resident_id_hex == source.resident_id.hex()
        and int(extracted.alg) == int(source.alg)
        and int(extracted.curve) == int(source.curve)
        and extracted.private_key_hex == source.private_key.hex()
        and int(extracted.public_key_kty or 0) == 2
        and int(extracted.public_key_alg or 0) == int(source.alg)
        and int(extracted.public_key_crv or 0) == int(source.curve)
        and extracted.user_id_hex == source.user_id.hex()
        and extracted.user_name == source.user_name
        and extracted.user_display_name == source.user_display_name
        and int(extracted.cred_protect) == int(source.cred_protect)
        and extracted.cred_blob_hex == source.cred_blob_hex
        and bool(extracted.hmac_secret) == bool(source.hmac_secret)
        and bool(extracted.large_blob_key_enabled)
        == bool(source.large_blob_key_enabled)
        and bool(extracted.third_party_payment)
        == bool(source.third_party_payment)
        and bool(extracted.use_sign_count) == bool(source.use_sign_count)
        and int(extracted.status) == int(source.status)
        and int(extracted.expiration) == int(source.expiration)
        and int(extracted.board_creation) == int(source.board_creation)
        and extracted.rtc_creation == source.rtc_creation
        and extracted.opts_rk == source.opts_rk
    )


def _self_check(
    *,
    target_raw: bytes,
    outcome: _ImportOutcome,
    target_key: cs.TargetDeviceKey,
    baseline_resident: Sequence[ct.ResidentCredential],
    baseline_oath: Sequence[oe.OathAccount],
    selected_resident: Sequence[cs.SourceCredential],
    selected_oath: Sequence[cs.SourceOathAccount],
) -> None:
    patched = outcome.patched
    if len(patched) != len(target_raw) or len(patched) != cs.FLASH_IMAGE_SIZE:
        raise _self_check_fail("输出镜像大小与目标镜像不一致")

    try:
        original_flash = FlashImage(target_raw)
        new_flash = FlashImage(patched)
    except FlashFormatError:
        raise _self_check_fail("输出镜像格式无法解析") from None
    if new_flash.chain_errors:
        raise _self_check_fail("输出镜像 Flash 池链表校验失败")

    # 目标 PIN verifier 与 keydev 包装字节必须逐字节不变。
    for fid, label in ((EF_PIN, "EF_PIN"), (EF_KEY_DEV, "EF_KEY_DEV")):
        if new_flash.get_file(fid) != original_flash.get_file(fid):
            raise _self_check_fail(f"{label} 字节发生变化")

    # phy marker 所在扇区与目标 UID 必须保持。
    try:
        patched_marker = parse_phymarker(patched)
    except FlashFormatError:
        raise _self_check_fail("输出镜像 phy marker 无法解析") from None
    if not patched_marker.crc_ok or patched_marker.uid != target_key.uid:
        raise _self_check_fail("输出镜像 phy marker 与目标设备不一致")

    # 原有记录 payload 必须保持。
    new_records = {rec.fid: rec for rec in new_flash.all_records}
    for rec in original_flash.all_records:
        current = new_records.get(rec.fid)
        if current is None or current.payload != rec.payload:
            raise _self_check_fail(
                f"原有记录 payload 发生变化 (fid=0x{rec.fid:04x})"
            )

    # 用现有只读解析器交叉验证原有 + 新增凭据。
    try:
        new_resident = ct.extract_resident_credentials(
            new_flash, target_key.serial_hash, target_key.keydev
        )
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise _self_check_fail(f"无法用现有解析器读取 resident 容器: {exc}") from None
    try:
        new_oath = oe.extract_oath(new_flash, target_key.serial_hash)
    except (ct.ContainerError, fc.FlashCryptoError) as exc:
        raise _self_check_fail(f"无法用现有解析器读取 OATH 容器: {exc}") from None

    new_resident_by_slot = {cred.slot: cred for cred in new_resident}
    for base in baseline_resident:
        current = new_resident_by_slot.get(base.slot)
        if current is None or current.as_dict() != base.as_dict():
            raise _self_check_fail(
                f"目标原有 resident 凭据发生变化 (slot={base.slot})"
            )

    if len(outcome.resident_summaries) != len(selected_resident):
        raise _self_check_fail("新增 resident 凭据数量与源不一致")
    for summary, source in zip(outcome.resident_summaries, selected_resident):
        current = new_resident_by_slot.get(summary.slot)
        if current is None:
            raise _self_check_fail(
                f"新增 resident 凭据无法提取 (slot={summary.slot})"
            )
        if (
            current.slot != summary.slot
            or current.rp_id != summary.rp_id
            or current.credential_id_hex != summary.credential_id_hex
            or not _verify_resident_credential(current, source)
        ):
            raise _self_check_fail(
                f"新增 resident 凭据内容不匹配 (slot={summary.slot})"
            )

    new_oath_by_name = {account.name: account for account in new_oath}
    if len(new_oath_by_name) != len(new_oath):
        raise _self_check_fail("输出镜像存在重复 OATH 账户名")
    for base in baseline_oath:
        current = new_oath_by_name.get(base.name)
        if current is None or _oath_fields(current) != _oath_fields(base):
            raise _self_check_fail(f"目标原有 OATH 账户发生变化: {base.name}")
    if (
        len(new_oath)
        != len(baseline_oath) + len(outcome.oath_imported)
    ):
        raise _self_check_fail("输出镜像 OATH 账户数量与预期不一致")
    source_oath_by_name = {
        account.name: account for account in selected_oath
    }
    for name in outcome.oath_imported:
        current = new_oath_by_name.get(name)
        source = source_oath_by_name.get(name)
        if current is None or source is None:
            raise _self_check_fail(f"新增 OATH 账户无法提取: {name}")
        if _oath_fields(current) != _source_oath_fields(source):
            raise _self_check_fail(f"新增 OATH 账户内容不匹配: {name}")
    for name in outcome.oath_skipped:
        if name not in new_oath_by_name:
            raise _self_check_fail(f"被跳过的同名 OATH 账户缺失: {name}")


# ---------------------------------------------------------------------------
# 输出安全：路径校验、0600 临时文件与原子替换
# ---------------------------------------------------------------------------
def _same_path(a: str, b: str) -> bool:
    try:
        if os.path.exists(a) and os.path.exists(b):
            return os.path.samefile(a, b)
    except OSError:
        pass
    return os.path.realpath(a) == os.path.realpath(b)


def _check_output_path(
    path: str, *, label: str, protected: Sequence[str]
) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CliError(f"无法检查{label}路径: {reason}", EXIT_ERROR) from None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise CliError(f"拒绝写入符号链接{label}路径", EXIT_ERROR)
        if stat.S_ISDIR(st.st_mode):
            raise CliError(f"{label}路径是目录，无法写入", EXIT_ERROR)
    for item in protected:
        if _same_path(path, item):
            raise CliError(f"{label}路径不能与输入文件相同", EXIT_ERROR)


def _create_temp_file(parent: str, *, label: str) -> tuple[int, str]:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    for _ in range(128):
        name = f".picokey-cred-import-{os.urandom(8).hex()}.tmp"
        path = os.path.join(parent, name)
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise CliError(f"无法创建{label}临时文件: {reason}", EXIT_ERROR) from None
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        return fd, path
    raise CliError(f"无法创建{label}临时文件: 随机文件名冲突", EXIT_ERROR)


def _write_outputs(
    outputs: Sequence[tuple[str, bytes, str]],
) -> None:
    """先写同目录 0600 临时文件，全部成功后再原子替换目标。

    失败时清理临时文件，不留下半成品、不覆盖已有输出。
    """
    staged: list[tuple[str, str, str]] = []
    try:
        for path, data, label in outputs:
            parent = os.path.dirname(os.path.abspath(path)) or "."
            fd, tmp_path = _create_temp_file(parent, label=label)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError as exc:
                reason = exc.strerror or type(exc).__name__
                raise CliError(
                    f"写入{label}临时文件失败: {reason}", EXIT_ERROR
                ) from None
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            staged.append((tmp_path, path, label))

        # 替换前再次确认最终路径没有被替换成符号链接。
        for _tmp, path, label in staged:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                st = None
            except OSError as exc:
                reason = exc.strerror or type(exc).__name__
                raise CliError(
                    f"无法检查{label}路径: {reason}", EXIT_ERROR
                ) from None
            if st is not None and stat.S_ISLNK(st.st_mode):
                raise CliError(f"拒绝写入符号链接{label}路径", EXIT_ERROR)

        while staged:
            tmp_path, path, label = staged[0]
            try:
                os.replace(tmp_path, path)
            except OSError as exc:
                reason = exc.strerror or type(exc).__name__
                raise CliError(
                    f"写入{label}输出文件失败: {reason}", EXIT_ERROR
                ) from None
            staged.pop(0)
    finally:
        for tmp_path, _path, _label in staged:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 安全摘要输出
# ---------------------------------------------------------------------------
def _format_summary(
    *,
    args: argparse.Namespace,
    source_label: str,
    bundle: cs.SourceBundle,
    baseline_resident: Sequence[ct.ResidentCredential],
    baseline_oath: Sequence[oe.OathAccount],
    outcome: _ImportOutcome,
    target_uid: bytes,
) -> str:
    lines: list[str] = []
    lines.append("== 跨设备凭据导入摘要（不含 secret/私钥/PIN/keydev/code） ==")
    lines.append(f"源类型: {source_label}")
    lines.append(
        f"源凭据: resident={len(bundle.credentials)}，"
        f"OATH={len(bundle.oath_accounts)}"
    )
    lines.append(f"导入范围 (--only): {args.only}")
    lines.append(f"目标设备 UID: {target_uid.hex()}")
    lines.append(
        f"目标原有凭据: resident={len(baseline_resident)}，"
        f"OATH={len(baseline_oath)}"
    )
    lines.append("")
    lines.append(
        f"新增 imported resident 凭据: {len(outcome.resident_summaries)}"
    )
    for item in outcome.resident_summaries:
        lines.append(
            f"  - slot={item.slot} rp_id={item.rp_id} "
            f"alg={ct.algorithm_name(item.alg)} curve={ct.curve_name(item.curve)}"
        )
    lines.append(f"新增 OATH 账户: {len(outcome.oath_imported)}")
    for name in outcome.oath_imported:
        lines.append(f"  - {name}")
    lines.append(f"跳过同名 OATH 账户: {len(outcome.oath_skipped)}")
    for name in outcome.oath_skipped:
        lines.append(f"  - {name}")
    if outcome.warnings:
        lines.append("")
        lines.append("== 警告 ==")
        for item in outcome.warnings:
            lines.append(f"- {item}")
    lines.append("")
    if args.dry_run:
        lines.append("dry-run: 已完成全部校验与写盘前自检，未写入任何输出文件。")
    else:
        lines.append(f"输出 bin: {args.output}（0600）")
        if args.uf2:
            lines.append(f"输出 uf2: {args.uf2}（0600）")
    lines.append(SENSITIVE_NOTICE)
    lines.append(TARGET_NOTICE)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def _validate_args(args: argparse.Namespace) -> None:
    if args.from_json is not None and args.source_pin_env is not None:
        raise CliError(
            "--source-pin-env 仅能与 --from-backup 一起使用，不能与 --from-json 同用",
            EXIT_ERROR,
        )
    if args.uf2 is not None:
        if os.path.abspath(args.uf2) == os.path.abspath(args.output):
            raise CliError("--uf2 与 --output 不能指向同一文件", EXIT_ERROR)


def _run(args: argparse.Namespace) -> int:
    _validate_args(args)

    bundle, source_label = _load_source(args)

    selected_resident: list[cs.SourceCredential] = []
    selected_oath: list[cs.SourceOathAccount] = []
    if args.only in ("all", "resident"):
        selected_resident = list(bundle.credentials)
    if args.only in ("all", "oath"):
        selected_oath = list(bundle.oath_accounts)
    if not selected_resident and not selected_oath:
        raise CliError(
            "源中没有可迁移的凭据"
            f"（--only={args.only}：resident={len(bundle.credentials)}，"
            f"OATH={len(bundle.oath_accounts)}）",
            EXIT_NO_CREDENTIALS,
        )

    target_raw = _read_file(args.target_backup, label="目标备份文件")
    target_flash, target_uid = _inspect_target_image(target_raw)

    if bundle.serial_uid is not None and bundle.serial_uid == target_uid:
        raise CliError(
            "源与目标设备的 serial_uid 相同；本工具用于不同设备之间的凭据迁移，"
            "请确认 --target-backup 来自另一块新设备",
            EXIT_ERROR,
        )

    target_key = _derive_target(target_raw, args)
    baseline_resident, baseline_oath = _extract_baseline(
        target_flash, target_key.serial_hash, target_key.keydev
    )

    oath_code: Optional[str] = None
    if selected_oath:
        oath_code = _prepare_oath_code(args, target_flash)

    outcome = _generate_patched_image(
        target_raw=target_raw,
        target_key=target_key,
        bundle=bundle,
        selected_resident=selected_resident,
        selected_oath=selected_oath,
        oath_code=oath_code,
    )

    _self_check(
        target_raw=target_raw,
        outcome=outcome,
        target_key=target_key,
        baseline_resident=baseline_resident,
        baseline_oath=baseline_oath,
        selected_resident=selected_resident,
        selected_oath=selected_oath,
    )

    uf2_bytes: Optional[bytes] = None
    if args.uf2:
        try:
            uf2_bytes = fp.encode_uf2(outcome.patched)
            if fp.decode_uf2(uf2_bytes) != outcome.patched:
                raise _self_check_fail("UF2 与 patched.bin 字节校验不一致")
        except fp.FlashPatchError as exc:
            raise CliError(f"生成 UF2 失败: {exc}", EXIT_CORRUPT) from None

    summary = _format_summary(
        args=args,
        source_label=source_label,
        bundle=bundle,
        baseline_resident=baseline_resident,
        baseline_oath=baseline_oath,
        outcome=outcome,
        target_uid=target_uid,
    )

    if args.dry_run:
        sys.stdout.write(summary)
        return EXIT_OK

    protected_inputs = [args.target_backup]
    if args.from_json is not None:
        protected_inputs.append(args.from_json)
    if args.from_backup is not None:
        protected_inputs.append(args.from_backup)

    outputs: list[tuple[str, bytes, str]] = [
        (args.output, outcome.patched, "bin 输出")
    ]
    if args.uf2:
        assert uf2_bytes is not None
        outputs.append((args.uf2, uf2_bytes, "uf2 输出"))

    # 先检查所有输出路径（含符号链接/输入覆盖/互相冲突），再落盘。
    for index, (path, _data, label) in enumerate(outputs):
        protected = list(protected_inputs)
        for other_index, (other_path, _other_data, _other_label) in enumerate(
            outputs
        ):
            if other_index != index:
                protected.append(other_path)
        _check_output_path(path, label=label, protected=protected)

    _write_outputs(outputs)
    sys.stdout.write(summary)
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return EXIT_OK
        if isinstance(code, int):
            return code
        return EXIT_ERROR
    try:
        return _run(args)
    except CliError as exc:
        print(f"错误: {exc.message}", file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return EXIT_CANCELLED
    except Exception as exc:  # noqa: BLE001
        # 不打印异常对象内容，避免任何敏感输入进入 stderr。
        print(f"错误: 处理失败 ({type(exc).__name__})", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
