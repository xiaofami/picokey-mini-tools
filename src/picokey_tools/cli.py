"""Pico FIDO / CTAP2.3 passkey 管理小工具 (基于 python-fido2 2.x)"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import sys
from importlib.metadata import version

from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.config import Config
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin
from fido2.hid import ConnectionFailure, CtapHidDevice
from fido2.webauthn import PublicKeyCredentialDescriptor

ALG_NAMES = {
    -7: "ES256 (P-256)",
    -8: "EdDSA (Ed25519)",
    -35: "ES384 (P-384)",
    -36: "ES512 (P-521)",
    -37: "PS256",
    -257: "RS256",
}


def die(msg: str, code: int = 1) -> "None":
    print(f"错误: {msg}", file=sys.stderr)
    raise SystemExit(code)


def open_ctap():
    devices = list(CtapHidDevice.list_devices())
    if not devices:
        die("未检测到 FIDO 设备。请确认 Pico Key 已插好，并且当前用户有 hidraw 访问权限。")
    dev = devices[0]
    if len(devices) > 1:
        print(f"提示: 检测到 {len(devices)} 个 FIDO 设备，使用第一个: {dev.descriptor.path}")
    return dev, Ctap2(dev)


def fmt_version(info) -> str:
    fw = info.firmware_version
    return f"{fw >> 8}.{fw & 0xFF}.0 (raw=0x{fw:04x})"


def pin_is_set(info) -> bool:
    return bool(info.options.get("clientPin"))


def decode_text(value) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex()
    return str(value)


def cred_id_bytes(cred) -> bytes:
    cid = cred.get(CredentialManagement.RESULT.CREDENTIAL_ID)
    if isinstance(cid, dict):
        cid = cid.get("id", b"")
    return bytes(cid or b"")


def ask_pin(confirm: bool = False, prompt: str = "FIDO PIN: ") -> str:
    pin = getpass.getpass(prompt)
    if confirm:
        again = getpass.getpass("再次输入 FIDO PIN: ")
        if pin != again:
            die("两次输入的 PIN 不一致。")
    return pin


def make_pin_token(ctap: Ctap2, pin: str, permission):
    cp = ClientPin(ctap)
    token = cp.get_pin_token(pin, permissions=permission)
    return cp, token


def cmd_info(args) -> None:
    dev, ctap = open_ctap()
    info = ctap.info
    print(f"设备: {dev.descriptor.product_name}  [{dev.descriptor.path}]")
    print(f"VID:PID: {dev.descriptor.vid:04x}:{dev.descriptor.pid:04x}")
    print(f"固件版本: {fmt_version(info)}")
    print(f"AAGUID: {info.aaguid}")
    print(f"支持的版本: {', '.join(info.versions)}")
    print(f"扩展: {', '.join(info.extensions) or '无'}")
    print(f"PIN 已设置: {'是' if pin_is_set(info) else '否'}")
    if "clientPin" in info.options:
        try:
            retries, power_cycle = ClientPin(ctap).get_pin_retries()
            extra = f"（power_cycle_state={power_cycle}）" if power_cycle is not None else ""
            print(f"PIN 剩余重试次数: {retries} {extra}")
        except Exception as exc:  # noqa: BLE001
            print(f"PIN 重试次数读取失败: {exc}")
    print(f"PIN 长度限制: 最小 {info.min_pin_length}, 最大 {info.max_pin_length}")
    print(f"最大消息长度: {info.max_msg_size} 字节")
    print(f"max_creds_in_list: {info.max_creds_in_list}")
    print(f"max_cred_id_length: {info.max_cred_id_length}")
    print(f"large blob 最大值: {info.max_large_blob} 字节")
    print(f"force_pin_change: {info.force_pin_change}")
    print(f"PIN 复杂度策略: {info.pin_complexity_policy}")
    print("选项:")
    for key in sorted(info.options):
        print(f"  - {key}: {info.options[key]}")
    print("算法:")
    for alg in info.algorithms:
        num = alg.get("alg")
        name = ALG_NAMES.get(num, "未知")
        print(f"  - {num} ({name}), type={alg.get('type')}")
    if info.authenticator_config_commands:
        print("Authenticator Config 子命令: " + ", ".join(str(x) for x in info.authenticator_config_commands))


def cmd_pin_retries(args) -> None:
    _, ctap = open_ctap()
    cp = ClientPin(ctap)
    retries, power_cycle = cp.get_pin_retries()
    print(f"PIN 剩余重试次数: {retries}")
    if power_cycle is not None:
        print(f"power_cycle_state: {power_cycle}")
    try:
        uv_retries = cp.get_uv_retries()
        print(f"UV 剩余重试次数: {uv_retries}")
    except Exception:  # noqa: BLE001
        pass


def cmd_pin_set(args) -> None:
    _, ctap = open_ctap()
    info = ctap.info
    if pin_is_set(info):
        die("PIN 已经设置过了。请使用 `picokey pin change` 修改 PIN。")
    pin = ask_pin(confirm=True, prompt=f"设置新的 FIDO PIN（{info.min_pin_length}-{info.max_pin_length} 位）: ")
    if not (info.min_pin_length <= len(pin) <= info.max_pin_length):
        die(f"PIN 长度需要在 {info.min_pin_length}-{info.max_pin_length} 之间。")
    print("正在设置 PIN，如果设备指示灯闪烁/需要确认，请触摸设备按钮...")
    ClientPin(ctap).set_pin(pin)
    print("PIN 设置成功。")


def cmd_pin_change(args) -> None:
    _, ctap = open_ctap()
    info = ctap.info
    if not pin_is_set(info):
        die("还没有设置 PIN。请先使用 `picokey pin set`。")
    old_pin = ask_pin(confirm=False, prompt="当前 FIDO PIN: ")
    new_pin = ask_pin(confirm=True, prompt=f"新的 FIDO PIN（{info.min_pin_length}-{info.max_pin_length} 位）: ")
    if not (info.min_pin_length <= len(new_pin) <= info.max_pin_length):
        die(f"PIN 长度需要在 {info.min_pin_length}-{info.max_pin_length} 之间。")
    if old_pin == new_pin:
        die("新旧 PIN 相同，无需修改。")
    print("正在修改 PIN，如果设备需要确认，请触摸设备按钮...")
    ClientPin(ctap).change_pin(old_pin, new_pin)
    print("PIN 修改成功。")


def cmd_creds_list(args) -> None:
    _, ctap = open_ctap()
    info = ctap.info
    if not pin_is_set(info):
        die("设备尚未设置 PIN，无法进行凭据管理。请先 `picokey pin set`。")
    pin = ask_pin()
    print("正在验证 PIN 并读取 resident passkey 列表...")
    cp, token = make_pin_token(ctap, pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    credman = CredentialManagement(ctap, cp.protocol, token)
    try:
        meta = credman.get_metadata()
        existing = meta.get(CredentialManagement.RESULT.EXISTING_CRED_COUNT)
        remaining = meta.get(CredentialManagement.RESULT.MAX_REMAINING_COUNT)
        if existing is not None or remaining is not None:
            print(f"凭据数量: 已存 {existing}, 还可存 {remaining}")
    except Exception as exc:  # noqa: BLE001
        print(f"提示: 读取库存元数据失败（忽略）: {exc}")

    print("正在枚举 RP 列表...")
    try:
        first = credman.enumerate_rps_begin()
    except CtapError as exc:
        if getattr(exc.code, "name", "") == "NO_CREDENTIALS":
            print("设备里没有 resident passkey。")
            return
        raise
    total_rps = first.get(CredentialManagement.RESULT.TOTAL_RPS, 1)
    rps = [first]
    for i in range(1, total_rps):
        try:
            rps.append(credman.enumerate_rps_next())
        except CtapError as exc:
            print(f"警告: 枚举 RP 第 {i + 1}/{total_rps} 个失败: {getattr(exc.code, 'name', exc)} ({exc})")
            break
    print(f"发现 {len(rps)} 个 RP")
    output = []
    for rp_entry in rps:
        rp = rp_entry.get(CredentialManagement.RESULT.RP) or {}
        rp_id = decode_text(rp.get("id", b""))
        rp_name = decode_text(rp.get("name", "")) if rp.get("name") is not None else ""
        rp_hash = rp_entry.get(CredentialManagement.RESULT.RP_ID_HASH)
        if args.rp and rp_id != args.rp:
            continue
        if rp_hash is None:
            rp_hash = hashlib.sha256(rp_id.encode()).digest()
        item = {"rp_id": rp_id, "rp_name": rp_name, "credentials": []}
        print(f"\nRP: {rp_id}" + (f"  ({rp_name})" if rp_name and rp_name != rp_id else ""))
        try:
            creds = credman.enumerate_creds(rp_hash)
        except CtapError as exc:
            ename = getattr(exc.code, "name", str(exc))
            print(f"  读取该 RP 的凭据失败: {ename} ({exc})")
            print("  该 RP 的 passkey 记录可能无法被固件正常加载（例如版本迁移遗留记录）。")
            output.append(item)
            continue
        print(f"  凭据数: {len(creds)}")
        for idx, cred in enumerate(creds, 1):
            user = cred.get(CredentialManagement.RESULT.USER) or {}
            user_id = user.get("id", b"")
            user_name = decode_text(user.get("name", "")) if user.get("name") is not None else ""
            display_name = decode_text(user.get("displayName", "")) if user.get("displayName") is not None else ""
            cid = cred_id_bytes(cred)
            cred_protect = cred.get(CredentialManagement.RESULT.CRED_PROTECT)
            large_blob = cred.get(CredentialManagement.RESULT.LARGE_BLOB_KEY)
            third_party = cred.get(CredentialManagement.RESULT.THIRD_PARTY_PAYMENT)
            print(f"  [{idx}] user.name={user_name or '-'} displayName={display_name or '-'} userId={decode_text(user_id)}")
            print(f"      cred_id={cid.hex()}")
            if cred_protect is not None or large_blob is not None or third_party is not None:
                print(f"      credProtect={cred_protect} largeBlobKey={'有' if large_blob else '无'} thirdPartyPayment={third_party}")
            item["credentials"].append({
                "index": idx,
                "user_name": user_name,
                "display_name": display_name,
                "user_id_hex": bytes(user_id).hex() if isinstance(user_id, (bytes, bytearray)) else str(user_id),
                "cred_id_hex": cid.hex(),
                "cred_protect": cred_protect,
                "has_large_blob_key": bool(large_blob),
                "third_party_payment": third_party,
            })
        if not creds:
            print("  （这个 RP 没有可用 resident passkey）")
        output.append(item)
    if args.rp and not output:
        print(f"没有找到 RP: {args.rp}")
    if args.json:
        print(json.dumps(output, ensure_ascii=False, indent=2))


def cmd_creds_delete(args) -> None:
    try:
        cred_id = bytes.fromhex(args.cred_id)
    except ValueError:
        die("凭据 ID 必须是十六进制字符串。")
    if not cred_id:
        die("凭据 ID 不能为空。")
    if not args.yes:
        ans = input(f"确认删除 {args.rp_id} 的凭据 {args.cred_id[:24]}... ? 输入 yes 确认: ")
        if ans.strip().lower() != "yes":
            print("已取消。")
            return
    _, ctap = open_ctap()
    pin = ask_pin()
    print("正在验证 PIN 并删除凭据...")
    cp, token = make_pin_token(ctap, pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    credman = CredentialManagement(ctap, cp.protocol, token)
    desc = PublicKeyCredentialDescriptor.from_dict({"type": "public-key", "id": cred_id})
    credman.delete_cred(desc)
    print("凭据已删除。")


def cmd_config_show(args) -> None:
    _, ctap = open_ctap()
    info = ctap.info
    print("当前安全/策略配置（来自 getInfo）:")
    keys = [
        "alwaysUv", "makeCredUvNotRqd", "credMgmt", "perCredMgmtRO", "clientPin",
        "pinUvAuthToken", "largeBlobs", "authnrCfg", "setMinPINLength",
        "rk", "up", "uv", "plat", "credentialMgmtPreview",
    ]
    for key in keys:
        if key in info.options:
            print(f"  {key}: {info.options[key]}")
    print(f"  minPINLength: {info.min_pin_length}")
    print(f"  maxPINLength: {info.max_pin_length}")
    print(f"  forcePINChange: {info.force_pin_change}")
    print(f"  pinComplexityPolicy: {info.pin_complexity_policy}")
    print(f"  pinComplexityPolicyURL: {info.pin_complexity_policy_url}")
    print(f"  authenticatorConfigCommands: {info.authenticator_config_commands}")
    print("可切换项: alwaysUv（`picokey config always-uv`）")


def cmd_config_always_uv(args) -> None:
    if not args.yes:
        ans = input("切换 alwaysUv 会影响之后所有 passkey 验证是否强制 UV，确认? 输入 yes 确认: ")
        if ans.strip().lower() != "yes":
            print("已取消。")
            return
    _, ctap = open_ctap()
    pin = ask_pin()
    print("正在验证 PIN，如果设备需要确认请触摸按钮...")
    cp, token = make_pin_token(ctap, pin, ClientPin.PERMISSION.AUTHENTICATOR_CFG)
    Config(ctap, cp.protocol, token).toggle_always_uv()
    print("alwaysUv 已切换。请重新运行 `picokey config show` 查看新状态。")


def cmd_config_min_pin(args) -> None:
    if not args.yes:
        ans = input(f"确认把最小 PIN 长度设为 {args.length}? 输入 yes 确认: ")
        if ans.strip().lower() != "yes":
            print("已取消。")
            return
    _, ctap = open_ctap()
    pin = ask_pin()
    print("正在验证 PIN，如果设备需要确认请触摸按钮...")
    cp, token = make_pin_token(ctap, pin, ClientPin.PERMISSION.AUTHENTICATOR_CFG)
    Config(ctap, cp.protocol, token).set_min_pin_length(
        min_pin_length=args.length,
        force_change_pin=args.force_change,
        pin_complexity_policy=args.complexity,
    )
    print("最小 PIN 长度策略已更新。请重新运行 `picokey config show` 查看。")


def cmd_reset(args) -> None:
    if not args.yes:
        ans = input("!!! 此操作会清空所有 passkey、PIN 和配置 !!! 输入 RESET 确认: ")
        if ans.strip() != "RESET":
            print("已取消。")
            return
    _, ctap = open_ctap()
    print("正在重置设备，请持续触摸/按住设备按钮直到完成...")
    ctap.reset()
    print("设备已重置（所有凭据已清空）。")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="picokey",
        description="Pico FIDO / CTAP 2.3 passkey 管理工具（基于 python-fido2）",
    )
    parser.add_argument("--version", action="version", version=f"picokey (python-fido2 {version('fido2')})")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("info", help="查看设备信息、固件版本、支持的 CTAP 特性、PIN 状态")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("pin", help="PIN 管理")
    pin_sub = p.add_subparsers(dest="pin_command", required=True)
    p_retries = pin_sub.add_parser("retries", help="查看剩余 PIN/UV 重试次数")
    p_retries.set_defaults(func=cmd_pin_retries)
    p_set = pin_sub.add_parser("set", help="首次设置 PIN")
    p_set.set_defaults(func=cmd_pin_set)
    p_change = pin_sub.add_parser("change", help="修改 PIN")
    p_change.set_defaults(func=cmd_pin_change)

    p = sub.add_parser("creds", help="resident passkey 管理")
    creds_sub = p.add_subparsers(dest="creds_command", required=True)
    p_list = creds_sub.add_parser("list", help="列出 resident passkey（需要 PIN）")
    p_list.add_argument("--rp", help="只显示指定 RP ID，例如 example.com")
    p_list.add_argument("--json", action="store_true", help="额外输出 JSON 格式")
    p_list.set_defaults(func=cmd_creds_list)
    p_del = creds_sub.add_parser("delete", help="删除指定 resident passkey（需要 PIN）")
    p_del.add_argument("rp_id", help="RP ID，例如 example.com")
    p_del.add_argument("cred_id", help="cred_id，十六进制字符串（由 creds list 获取）")
    p_del.add_argument("-y", "--yes", action="store_true", help="跳过确认")
    p_del.set_defaults(func=cmd_creds_delete)

    p = sub.add_parser("config", help="Authenticator 配置")
    cfg_sub = p.add_subparsers(dest="config_command", required=True)
    p_cfg_show = cfg_sub.add_parser("show", help="查看当前策略配置")
    p_cfg_show.set_defaults(func=cmd_config_show)
    p_auv = cfg_sub.add_parser("always-uv", help="切换 alwaysUv 开关（需要 PIN）")
    p_auv.add_argument("-y", "--yes", action="store_true", help="跳过确认")
    p_auv.set_defaults(func=cmd_config_always_uv)
    p_min = cfg_sub.add_parser("min-pin-length", help="设置最小 PIN 长度（需要 PIN）")
    p_min.add_argument("length", type=int, help="新的最小 PIN 长度")
    p_min.add_argument("--force-change", action="store_true", help="强制下次使用前修改 PIN")
    p_min.add_argument("--complexity", action="store_true", help="启用 PIN 复杂度策略")
    p_min.add_argument("-y", "--yes", action="store_true", help="跳过确认")
    p_min.set_defaults(func=cmd_config_min_pin)

    p = sub.add_parser("reset", help="清空设备所有 passkey/PIN（危险，需要物理确认）")
    p.add_argument("-y", "--yes", action="store_true", help="跳过文字确认")
    p.set_defaults(func=cmd_reset)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except CtapError as exc:
        code = getattr(exc, "code", None)
        name = getattr(code, "name", str(code))
        hint = ""
        if name in ("PIN_INVALID", "PIN_AUTH_INVALID"):
            hint = "（PIN 错误，注意剩余重试次数，别连续试错）"
        elif name in ("PIN_BLOCKED", "PIN_AUTH_BLOCKED"):
            hint = "（PIN 已锁定，需要重新插拔或按策略恢复）"
        elif name == "NO_CREDENTIALS":
            hint = "（没有找到凭据）"
        die(f"CTAP 错误 {name}: {exc}{hint}")
    except ConnectionFailure as exc:
        die(f"与设备通信失败: {exc}。可能另一个工具正占用设备，或需要重新插拔一次。")
    except KeyboardInterrupt:
        print("\n已取消。")
        raise SystemExit(130)


if __name__ == "__main__":
    main()
