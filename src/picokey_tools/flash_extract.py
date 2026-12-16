"""Pico FIDO 8.2 离线 Flash 备份凭据提取 CLI。

命令行入口 ``picokey-flash-extract``：

- 只读解析 RP2040 2 MiB Flash ``.bin``，绝不修改输入文件；
- 校验 PIN 后解密 keydev、resident passkey 容器与 OATH/TOTP/HOTP；
- 支持人类可读中文输出、``--json`` 固定 schema 与 ``--output`` 0600 文件；
- ``--structure-only`` 无需 PIN，仅输出不含 secret/私钥的结构摘要；
- 错误信息/退出码严格区分参数与格式（1）、PIN（2）、无凭据（3）、
  容器/密文损坏（4）以及 Ctrl-C（130），且绝不打印 PIN 或异常中的敏感值。

FID 常量来源（只读参考上游 pico-fido v8.2 ``src/fido/files.h``）：
``EF_PIN=0x1080``、``EF_KEY_DEV=0xCC00``。
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import stat
import sys
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Optional, Sequence

from . import containers as ct
from . import flash_crypto as fc
from . import oath_extract as oe
from .flashfs import FlashFormatError, FlashImage, parse_phymarker

EF_PIN = 0x1080
EF_KEY_DEV = 0xCC00

JSON_SCHEMA = "picokey-flash-extract/1"
STRUCTURE_JSON_SCHEMA = "picokey-flash-extract/structure/1"

SENSITIVE_HEADER = (
    "警告: 本输出包含私钥/TOTP secret，请仅保存在可信离线介质。"
)

# 退出码约定
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_BAD_PIN = 2
EXIT_NO_CREDENTIALS = 3
EXIT_CORRUPT = 4
EXIT_CANCELLED = 130


class CliError(Exception):
    """带退出码的 CLI 错误（消息由本模块构造，不含敏感值）。"""

    def __init__(self, message: str, code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class _ArgumentParser(argparse.ArgumentParser):
    """让参数错误使用退出码 1（而不是 argparse 默认的 2，避免与 PIN 错误混淆）。"""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: 错误: {message}\n")


def _package_version() -> str:
    try:
        return version("picokey-tools")
    except PackageNotFoundError:
        return "0.1.0"


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="picokey-flash-extract",
        description=(
            "离线解析 Pico FIDO 8.2 / RP2040 2 MiB Flash 备份（.bin），"
            "提取 resident passkey 与 OATH/TOTP/HOTP 凭据。"
            "工具只读输入文件，不会修改备份；PIN 仅通过隐藏输入或显式环境变量提供。"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"picokey-flash-extract {_package_version()}",
    )
    parser.add_argument(
        "bin_file",
        metavar="BACKUP.bin",
        help="RP2040 整片 Flash 备份文件（2 MiB，只读，不会被修改）",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="以 JSON schema 输出（picokey-flash-extract/1）",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="将输出写入 FILE（权限强制 0600；不向 stdout 重复输出）",
    )
    parser.add_argument(
        "--pin-env",
        metavar="VAR",
        help=(
            "从指定环境变量 VAR 读取 FIDO PIN（不会自动读取默认环境变量；"
            "会在 stderr 输出安全提示，不打印 PIN 值）"
        ),
    )
    parser.add_argument(
        "--structure-only",
        action="store_true",
        help=(
            "只解析 Flash 结构、phy marker、PIN 重试次数、keydev 格式、"
            "容器/OATH 概要；不提示 PIN，不输出 secret/私钥"
        ),
    )
    parser.add_argument(
        "--device-uid-hex",
        metavar="HEX",
        help="覆盖缺失/损坏 phy marker 的 8 字节设备 UID（16 位十六进制）",
    )
    return parser


def _parse_device_uid_hex(value: str) -> bytes:
    text = value.strip()
    if text.startswith(("0x", "0X")):
        text = text[2:]
    try:
        uid = bytes.fromhex(text)
    except ValueError:
        raise CliError("--device-uid-hex 必须是十六进制字符串", EXIT_ERROR) from None
    if len(uid) != 8:
        raise CliError("--device-uid-hex 必须为 8 字节（16 位十六进制）", EXIT_ERROR)
    return uid


def _keydev_format_label(payload: Optional[bytes]) -> Optional[str]:
    if payload is None:
        return None
    if len(payload) == 32:
        return "raw32"
    if len(payload) == 33 and payload[0] == 0x01:
        return "0x01"
    if len(payload) == 61 and payload[0] in (0x02, 0x03):
        return f"0x{payload[0]:02x}"
    if payload:
        return f"unsupported(len={len(payload)},fmt=0x{payload[0]:02x})"
    return "empty"


def _load_image(path: str) -> tuple[bytes, FlashImage]:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CliError(f"无法读取备份文件: {reason}", EXIT_ERROR) from None
    try:
        image = FlashImage(data)
    except FlashFormatError as exc:
        raise CliError(f"Flash 镜像格式错误: {exc}", EXIT_ERROR) from None
    return data, image


def _resolve_device_identity(
    data: bytes, args: argparse.Namespace
) -> tuple[bytes, bytes, Optional[Any], list[str]]:
    warnings: list[str] = []
    if args.device_uid_hex is not None:
        uid = _parse_device_uid_hex(args.device_uid_hex)
        serial_hash = hashlib.sha256(uid).digest()
        warnings.append("已使用 --device-uid-hex 覆盖设备序列号 UID 并重算 serial_hash")
        return uid, serial_hash, None, warnings

    try:
        marker = parse_phymarker(data)
    except FlashFormatError as exc:
        raise CliError(
            f"无法解析 phy marker: {exc}；若确认设备 UID 可显式指定 --device-uid-hex",
            EXIT_ERROR,
        ) from None
    if not marker.crc_ok:
        raise CliError(
            "phy marker CRC 校验失败；若确认设备 UID 可显式指定 --device-uid-hex",
            EXIT_ERROR,
        )
    return marker.uid, marker.serial_hash, marker, warnings


def _oath_overview(flash: FlashImage) -> dict[str, Any]:
    """structure-only 的 OATH 记录概要（不解密、不读取任何 secret）。"""
    legacy_fids: list[int] = []
    container_fids: list[int] = []
    for slot in range(oe.OATH_CREDENTIAL_SLOT_COUNT):
        fid = oe.EF_OATH_CRED + slot
        payload = flash.get_file(fid)
        if payload is None:
            continue
        try:
            if oe.is_oath_marker(payload, fid):
                container_fids.append(fid)
            elif bytes(payload[:4]) == oe.FIDO_OATH_CONTAINER_MARKER_MAGIC:
                # marker 损坏：仅记录 FID，不输出 payload。
                container_fids.append(fid)
            else:
                legacy_fids.append(fid)
        except Exception:  # noqa: BLE001 - 结构摘要不应因单条异常失败
            legacy_fids.append(fid)
    return {
        "container_markers": len(container_fids),
        "legacy_records": len(legacy_fids),
        "container_fids": [f"0x{fid:04x}" for fid in container_fids],
        "legacy_fids": [f"0x{fid:04x}" for fid in legacy_fids],
    }


def _build_device_dict(
    uid: bytes,
    serial_hash: bytes,
    pin_retries: Optional[int],
    keydev_format: Optional[str],
) -> dict[str, Any]:
    return {
        "serial_uid": uid.hex(),
        "serial_hash": serial_hash.hex(),
        "pin_retries": pin_retries,
        "keydev_format": keydev_format,
    }


def _build_structure_summary(
    flash: FlashImage,
    uid: bytes,
    serial_hash: bytes,
    marker: Optional[Any],
    warnings: list[str],
) -> dict[str, Any]:
    ef_pin = flash.get_file(EF_PIN)
    ef_keydev = flash.get_file(EF_KEY_DEV)

    pin_summary: dict[str, Any] = {
        "present": ef_pin is not None,
        "length": None if ef_pin is None else len(ef_pin),
        "retries": None,
        "power_cycle_locked": None,
        "legacy": None,
        "format_version": None,
        "error": None,
    }
    if ef_pin is not None:
        try:
            pin_info = fc.parse_pin_payload(ef_pin)
        except fc.FlashCryptoError as exc:
            pin_summary["error"] = str(exc)
            warnings.append(f"EF_PIN 解析失败: {exc}")
        else:
            pin_summary.update(
                {
                    "retries": pin_info.retries,
                    "power_cycle_locked": pin_info.power_cycle_locked,
                    "legacy": pin_info.legacy,
                    "format_version": pin_info.format_version,
                }
            )
    else:
        warnings.append("备份中缺少 EF_PIN")

    keydev_summary: dict[str, Any] = {
        "present": ef_keydev is not None,
        "length": None if ef_keydev is None else len(ef_keydev),
        "format": _keydev_format_label(ef_keydev),
    }
    if ef_keydev is None:
        warnings.append("备份中缺少 EF_KEY_DEV")

    try:
        containers = ct.list_resident_containers(flash)
    except ct.ContainerError as exc:
        containers = []
        warnings.append(f"resident 容器概要解析失败: {exc}")

    oath_overview = _oath_overview(flash)
    flash_structure = flash.structure()
    # 合并 flash 自身 warnings（结构信息，不含 payload）
    for item in flash_structure.get("warnings", []):
        if item not in warnings:
            warnings.append(str(item))

    return {
        "schema": STRUCTURE_JSON_SCHEMA,
        "device": _build_device_dict(
            uid,
            serial_hash,
            pin_summary["retries"],
            keydev_summary["format"],
        ),
        "phymarker": (
            None
            if marker is None
            else {
                "addr": f"0x{marker.addr:08x}",
                "version": marker.version,
                "flags": marker.flags,
                "crc_ok": marker.crc_ok,
            }
        ),
        "pin": pin_summary,
        "keydev": keydev_summary,
        "flash": flash_structure,
        "resident_containers": containers,
        "oath": oath_overview,
        "warnings": warnings,
    }


def _format_structure_human(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("== Flash 结构摘要（不包含任何 secret/私钥） ==")
    device = summary["device"]
    lines.append(f"设备序列号 UID: {device['serial_uid']}")
    lines.append(f"设备序列哈希 (SHA256): {device['serial_hash']}")
    marker = summary.get("phymarker")
    if marker is None:
        lines.append("phy marker: 已由 --device-uid-hex 覆盖或未使用")
    else:
        lines.append(
            "phy marker: "
            f"addr={marker['addr']} version={marker['version']} "
            f"flags={marker['flags']} crc_ok={marker['crc_ok']}"
        )

    pin = summary["pin"]
    lines.append("")
    lines.append("== PIN / 设备密钥 ==")
    if pin["present"]:
        if pin["error"] is not None:
            lines.append(f"EF_PIN: 存在，但解析失败（{pin['error']}）")
        else:
            lines.append(
                f"EF_PIN: 存在（{pin['length']} 字节，"
                f"重试次数={pin['retries']}，"
                f"power_cycle_locked={pin['power_cycle_locked']}，"
                f"format_version={pin['format_version']}，"
                f"legacy={pin['legacy']}）"
            )
    else:
        lines.append("EF_PIN: 缺失")
    keydev = summary["keydev"]
    if keydev["present"]:
        lines.append(
            f"EF_KEY_DEV: 存在（{keydev['length']} 字节，格式={keydev['format']}）"
        )
    else:
        lines.append("EF_KEY_DEV: 缺失")

    flash = summary["flash"]
    lines.append("")
    lines.append("== Flash 文件系统 ==")
    lines.append(
        f"镜像大小: {flash['size']} 字节（base=0x{flash['base']:08x}）"
    )
    lines.append(
        "池范围: "
        f"data=[0x{flash['start_data_pool']:08x}, 0x{flash['end_data_pool']:08x}] "
        f"rom=[0x{flash['start_rom_pool']:08x}, 0x{flash['end_rom_pool']:08x}]"
    )
    lines.append(
        "哨兵指针: "
        f"rom=0x{flash['sentinel_rom_next']:08x} "
        f"data=0x{flash['sentinel_data_next']:08x}"
    )
    lines.append(f"记录总数: {flash['record_count']}")
    if flash.get("chain_errors"):
        for region, error in flash["chain_errors"].items():
            lines.append(f"链表错误 [{region}]: {error}")

    containers = summary["resident_containers"]
    lines.append("")
    lines.append(f"== Resident 容器概要（{len(containers)} 个 marker） ==")
    if not containers:
        lines.append("未发现 PKF1 resident 容器 marker")
    for item in containers:
        lines.append(
            f"slot={item['slot']} marker_fid=0x{item['marker_fid']:04x} "
            f"marker_valid={item['marker_valid']} "
            f"PKOC记录={item['pkoc_record_count']} PKOR记录={item['pkor_record_count']}"
        )
        for manifest in item["manifests"]:
            state = "存在" if manifest["present"] else "缺失"
            lines.append(
                f"  manifest_slot={manifest['manifest_slot']} "
                f"fid=0x{manifest['fid']:04x} {state} "
                f"parsed={manifest['parsed']} layout_valid={manifest['layout_valid']} "
                f"generation={manifest['generation']} "
                f"object_count={manifest['object_count']}"
            )
            if manifest.get("error"):
                lines.append(f"    error: {manifest['error']}")
            for desc in manifest["descriptors"]:
                lines.append(
                    "    descriptor: "
                    f"object_type={desc['object_type']} "
                    f"record_id=0x{desc['record_id']:04x} "
                    f"logical_size={desc['logical_size']} "
                    f"stored_size={desc['stored_size']} "
                    f"protection={desc['protection']} "
                    f"policy_id=0x{desc['policy_id']:04x} "
                    f"record_present={desc['record_present']} "
                    f"record_header_ok={desc['record_header_ok']}"
                )

    oath = summary["oath"]
    lines.append("")
    lines.append("== OATH 记录概要 ==")
    lines.append(f"旧式 TLV 记录数: {oath['legacy_records']}")
    lines.append(f"v8.2 容器 marker 数: {oath['container_markers']}")
    if oath["legacy_fids"]:
        lines.append("旧式记录 FID: " + ", ".join(oath["legacy_fids"]))
    if oath["container_fids"]:
        lines.append("容器 marker FID: " + ", ".join(oath["container_fids"]))

    warnings = summary.get("warnings") or []
    if warnings:
        lines.append("")
        lines.append("== 警告 ==")
        for item in warnings:
            lines.append(f"- {item}")
    return "\n".join(lines) + "\n"


def _acquire_pin(args: argparse.Namespace) -> str:
    if args.pin_env:
        value = os.environ.get(args.pin_env)
        if value is None or value == "":
            raise CliError(
                f"环境变量 {args.pin_env} 未设置或为空（--pin-env 需要显式指定 PIN 环境变量）",
                EXIT_ERROR,
            )
        print(
            f"提示: 正在从环境变量 {args.pin_env} 读取 FIDO PIN"
            "（请确保环境安全；PIN 值不会显示）。",
            file=sys.stderr,
        )
        return value
    return getpass.getpass("FIDO PIN: ")


def _extract_credentials(
    flash: FlashImage,
    serial_hash: bytes,
    uid: bytes,
    args: argparse.Namespace,
    warnings: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    ef_pin = flash.get_file(EF_PIN)
    if ef_pin is None:
        raise CliError("备份中缺少 EF_PIN，无法校验 PIN", EXIT_ERROR)
    ef_keydev = flash.get_file(EF_KEY_DEV)
    if ef_keydev is None:
        raise CliError("备份中缺少 EF_KEY_DEV，无法解密凭据", EXIT_ERROR)

    pin_info = None
    try:
        pin_info = fc.parse_pin_payload(ef_pin)
    except fc.UnsupportedPinFormat as exc:
        raise CliError(f"EF_PIN 格式不受支持: {exc}", EXIT_ERROR) from None

    pin = _acquire_pin(args)
    try:
        try:
            fc.verify_pin(ef_pin, pin, serial_hash, serial_uid=uid)
        except fc.InvalidPinError:
            raise CliError("PIN 验证失败（PIN 错误）", EXIT_BAD_PIN) from None
        except fc.UnsupportedPinFormat as exc:
            raise CliError(f"EF_PIN 格式不受支持: {exc}", EXIT_ERROR) from None
        except fc.FlashCryptoError as exc:
            raise CliError(f"PIN 校验失败: {exc}", EXIT_BAD_PIN) from None

        session_pin = fc.derive_session_pin(pin, serial_hash)
        try:
            keydev = fc.derive_keydev(ef_keydev, session_pin, serial_hash)
        except fc.InvalidPinError:
            # verify_pin 已通过，此处失败只能是密文损坏/校验失败。
            raise CliError(
                "设备密钥解密校验失败：密文损坏或数据不匹配", EXIT_CORRUPT
            ) from None
        except fc.FlashCryptoError as exc:
            raise CliError(f"设备密钥解密/格式错误: {exc}", EXIT_CORRUPT) from None
    finally:
        pin = ""  # 不保留 PIN 引用

    try:
        resident_creds = ct.extract_resident_credentials(
            flash, serial_hash, keydev
        )
    except fc.InvalidPinError:
        raise CliError(
            "凭据解密校验失败：密文损坏或设备密钥不匹配", EXIT_CORRUPT
        ) from None
    except ct.ContainerError as exc:
        raise CliError(f"容器解析/解密失败: {exc}", EXIT_CORRUPT) from None
    except fc.FlashCryptoError as exc:
        raise CliError(f"凭据解密/派生失败: {exc}", EXIT_CORRUPT) from None

    try:
        oath_accounts = oe.extract_oath(flash, serial_hash)
    except ct.ContainerError as exc:
        raise CliError(f"OATH 解析/解密失败: {exc}", EXIT_CORRUPT) from None
    except fc.FlashCryptoError as exc:
        raise CliError(f"OATH 解密失败: {exc}", EXIT_CORRUPT) from None

    device = _build_device_dict(
        uid,
        serial_hash,
        pin_info.retries if pin_info is not None else None,
        _keydev_format_label(ef_keydev),
    )
    resident_dicts = [cred.as_dict() for cred in resident_creds]
    oath_dicts = [account.as_dict() for account in oath_accounts]
    return resident_dicts, oath_dicts, device


_FIELD_LABELS = {
    "slot": "槽位 (slot)",
    "rp_id": "RP ID",
    "rp_id_hash": "RP ID 哈希",
    "user_id_hex": "user_id (hex)",
    "user_name": "用户名 (user_name)",
    "user_display_name": "显示名 (userDisplayName)",
    "credential_id_hex": "credential_id (hex)",
    "credential_id_b64url": "credential_id (base64url)",
    "resident_id_hex": "resident_id (hex)",
    "alg": "算法 (alg)",
    "alg_name": "算法名称 (alg_name)",
    "curve": "曲线 (curve)",
    "curve_name": "曲线名称 (curve_name)",
    "public_key_cose_hex": "公钥 COSE (hex)",
    "private_key_hex": "私钥标量/原始值 (hex)",
    "private_key_pem": "私钥 PKCS#8 PEM",
    "private_key_encoding": "私钥编码 (private_key_encoding)",
    "cred_protect": "credProtect",
    "cred_blob_hex": "credBlob (hex)",
    "hmac_secret": "hmac-secret 启用",
    "hmac_secret_key_hex": "hmac-secret 密钥 (hex)",
    "large_blob_key_hex": "largeBlobKey (hex)",
    "large_blob_key_enabled": "largeBlobKey 启用",
    "third_party_payment": "thirdPartyPayment",
    "use_sign_count": "使用签名计数 (use_sign_count)",
    "imported": "导入凭据 (imported)",
    "status": "状态 (status)",
    "status_name": "状态名称 (status_name)",
    "properties": "属性位 (properties)",
    "expiration": "过期时间 (expiration)",
    "board_creation": "创建时间 (board_creation)",
    "rtc_creation": "RTC 创建时间 (rtc_creation)",
    "opts_rk": "opts.rk",
    "public_key_kty": "公钥 kty",
    "public_key_alg": "公钥 alg",
    "public_key_crv": "公钥 crv",
    "public_key_x_hex": "公钥 x (hex)",
    "public_key_y_hex": "公钥 y (hex)",
    "name": "账户名 (name)",
    "type": "类型 (type)",
    "algorithm": "算法 (algorithm)",
    "digits": "位数 (digits)",
    "secret_base32": "secret (Base32)",
    "secret_hex": "secret (hex)",
    "period": "周期 (period)",
    "counter": "计数器 (counter)",
    "touch_required": "需要触摸 (touch_required)",
    "uri": "otpauth URI",
}


def _format_field_value(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "是" if value else "否"
    return str(value)


def _format_entries_human(
    header: str,
    entries: list[dict[str, Any]],
    *,
    prefix: str,
) -> list[str]:
    lines: list[str] = []
    lines.append("")
    lines.append(f"== {header}（{len(entries)}） ==")
    if not entries:
        lines.append("（无）")
        return lines
    for idx, entry in enumerate(entries, 1):
        first_value = entry.get("rp_id") or entry.get("name") or ""
        title = f"[{idx}] {prefix}"
        if first_value:
            title += f" {first_value}"
        lines.append(title)
        for key, value in entry.items():
            label = _FIELD_LABELS.get(key, key)
            rendered = _format_field_value(value)
            if "\n" in rendered:
                lines.append(f"  {label}:")
                for sub in rendered.splitlines():
                    lines.append(f"    {sub}")
            else:
                lines.append(f"  {label}: {rendered}")
    return lines


def _format_human(
    device: dict[str, Any],
    resident: list[dict[str, Any]],
    oath: list[dict[str, Any]],
    warnings: list[str],
) -> str:
    lines: list[str] = [SENSITIVE_HEADER, ""]
    lines.append("== 设备 ==")
    lines.append(f"设备序列号 UID: {device['serial_uid']}")
    lines.append(f"设备序列哈希 (SHA256): {device['serial_hash']}")
    lines.append(f"PIN 剩余重试次数: {_format_field_value(device['pin_retries'])}")
    lines.append(f"keydev 格式: {_format_field_value(device['keydev_format'])}")
    lines.extend(
        _format_entries_human("Resident passkeys", resident, prefix="passkey")
    )
    lines.extend(
        _format_entries_human("OATH / TOTP / HOTP", oath, prefix="账户")
    )
    if warnings:
        lines.append("")
        lines.append("== 警告 ==")
        for item in warnings:
            lines.append(f"- {item}")
    return "\n".join(lines) + "\n"


def _write_output(text: str, output_path: Optional[str]) -> None:
    if output_path is None:
        sys.stdout.write(text)
        return
    try:
        st = os.lstat(output_path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CliError(f"无法写入输出文件: {reason}", EXIT_ERROR) from None
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise CliError("拒绝写入符号链接输出路径", EXIT_ERROR)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(output_path, flags, 0o600)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CliError(f"无法写入输出文件: {reason}", EXIT_ERROR) from None
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise CliError(f"写入输出文件失败: {reason}", EXIT_ERROR) from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _run(args: argparse.Namespace) -> int:
    data, flash = _load_image(args.bin_file)
    uid, serial_hash, marker, warnings = _resolve_device_identity(data, args)

    if args.structure_only:
        summary = _build_structure_summary(
            flash, uid, serial_hash, marker, warnings
        )
        if args.json:
            text = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
        else:
            text = _format_structure_human(summary)
        _write_output(text, args.output)
        return EXIT_OK

    for item in flash.warnings:
        if item not in warnings:
            warnings.append(item)

    resident, oath, device = _extract_credentials(
        flash, serial_hash, uid, args, warnings
    )
    if not resident and not oath:
        raise CliError(
            "未发现可导出的凭据（没有 resident passkey，也没有 OATH 账户）",
            EXIT_NO_CREDENTIALS,
        )

    if args.json:
        payload = {
            "schema": JSON_SCHEMA,
            "device": device,
            "resident_credentials": resident,
            "oath_accounts": oath,
            "warnings": warnings,
        }
        text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    else:
        text = _format_human(device, resident, oath, warnings)
    _write_output(text, args.output)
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
