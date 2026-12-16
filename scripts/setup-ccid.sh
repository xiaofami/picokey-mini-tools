#!/usr/bin/env bash
# 把 Pico FIDO (2e8a:10fe) 加入 libccid 的 Info.plist，让 PC/SC 能看到它的 CCID/rescue 接口。
# 需要 root 权限运行。
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
    echo "请使用 sudo 运行: sudo $0" >&2
    exit 1
fi

PLIST=/etc/libccid_Info.plist
if [ ! -f "$PLIST" ]; then
    echo "未找到 $PLIST，请先安装 libccid / pcscd。" >&2
    exit 1
fi

if [ ! -f "${PLIST}.bak-picokey" ]; then
    cp -a "$PLIST" "${PLIST}.bak-picokey"
    echo "已备份原配置到 ${PLIST}.bak-picokey"
fi

python3 - <<'PY'
import plistlib
p = "/etc/libccid_Info.plist"
with open(p, "rb") as f:
    d = plistlib.load(f)
vid = "0x2E8A"
pid = "0x10FE"
name = "Pol Henarejos Pico Key"
if vid in d["ifdVendorID"]:
    print("libccid 配置中已存在 2e8a:10fe，跳过。")
else:
    d["ifdVendorID"].append(vid)
    d["ifdProductID"].append(pid)
    d["ifdFriendlyName"].append(name)
    with open(p, "wb") as f:
        plistlib.dump(d, f, sort_keys=False)
    print("已把 2e8a:10fe 加入 libccid Info.plist。")
PY

if command -v systemctl >/dev/null 2>&1; then
    systemctl restart pcscd 2>/dev/null || systemctl start pcscd 2>/dev/null || true
fi
if ! pgrep -x pcscd >/dev/null 2>&1; then
    pkill -x pcscd 2>/dev/null || true
    sleep 1
    /usr/sbin/pcscd --foreground --auto-exit >/dev/null 2>&1 &
fi
sleep 1
echo "完成。检查读卡器:"
python3 - <<'PY'
try:
    from smartcard.System import readers
    rs = [str(r) for r in readers()]
    if rs:
        for r in rs:
            print("  -", r)
    else:
        print("  (未发现读卡器，请确认 Pico Key 已插好且 pcscd 正在运行)")
except Exception as exc:
    print("  检查读卡器失败:", exc)
PY
