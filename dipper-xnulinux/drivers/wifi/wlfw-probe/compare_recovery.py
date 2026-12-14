# SPDX-License-Identifier: MIT
"""Compare the pinned public v14 and TeamWin images. No extraction or phone access."""
import argparse
from pathlib import Path
import re
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "dipper-twrp-input"))
import build_v14 as host
import inspect_recovery as recovery

ENABLED = ("WLAN", "CFG80211", "ICNSS", "QCA_CLD_WLAN", "WCNSS_MEM_PRE_ALLOC",
           "IPC_ROUTER", "MSM_IPC_ROUTER_GLINK_XPRT", "MSM_QMI_INTERFACE",
           "QMI_ENCDEC", "MSM_SUBSYSTEM_RESTART")
DISABLED = ("QRTR", "MAC80211", "CNSS2")
RE = re.compile(r"(^|/)(cnss-daemon|wpa_supplicant|hostapd|WCNSS_qcom_cfg\.ini|wlfw|qwlan|bdwlan|wlan_mac\.bin)([.]|$)", re.I)


def check(label, kernel, ramdisk):
    img, tail = recovery.inflate(kernel, 80_000_000)
    cfg = recovery.inflate(img.split(b"IKCFG_ST", 1)[1], 2_000_000)[0].decode()
    vals = dict(re.findall(r"^CONFIG_([A-Z0-9_]+)=(.*)$", cfg, re.M))
    if any(vals.get(k) != "y" for k in ENABLED) or any(vals.get(k) in ("y", "m") for k in DISABLED):
        raise ValueError("unexpected WLAN config: " + label)
    count = 0
    while tail:
        tree, tail = recovery.fdt(tail)
        if "dipper" not in recovery.string(tree[""].get("model", b"")).lower():
            continue
        path = "/soc/qcom,icnss@18800000"
        if not (path in tree and recovery.enabled(tree, path)
                and recovery.string(tree[path]["compatible"]) == "qcom,icnss"):
            raise ValueError("no matching enabled ICNSS on Dipper DT")
        count += 1
    if count != 12:
        raise ValueError("unexpected Dipper DT count")
    files = recovery.cpio(recovery.inflate(ramdisk, 100_000_000)[0])
    # Selected names only: this does not inspect mounted vendor or persist storage.
    found = sum(bool(RE.search(p)) for p in files)
    controls = sum(b"/dev/wlan " in raw for p, raw in files.items() if p.startswith("ueventd"))
    print(f"{label} configs={len(ENABLED)+len(DISABLED)} icnss_dt={count} "
          f"selected_ramdisk_helpers={found} wlan_ueventd_rulesets={controls}")
    if found or controls != int(label == "TeamWin"):
        raise ValueError("ramdisk does not match reference observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recovery_image", type=Path)
    args = parser.parse_args()
    p = args.recovery_image
    if p.name != recovery.NAME or p.is_symlink() or not p.is_file() or p.stat().st_size != recovery.SIZE:
        parser.error("need the official unmodified regular file " + recovery.NAME)
    raw = p.read_bytes()
    if recovery.sha(raw) != recovery.DIGEST:
        raise ValueError("unrecognized TeamWin SHA-256")
    ks, _, rs, _, _, _, _, page, _, _ = struct.unpack_from("<10I", raw, 8)
    offset = page + (ks+page-1)//page * page
    check("TeamWin", raw[page:page+ks], raw[offset:offset+rs])
    if not host.BASE.is_file() or host.BASE.resolve() != host.BASE:
        raise ValueError("need the local v14 public baseline")
    v14 = host.BASE.read_bytes()
    if host.sha(v14) != host.BASE_HASH:
        raise ValueError("unrecognized public host image")
    _, kernel, rd = host.split(v14)
    check("v14", kernel, rd)


if __name__ == "__main__":
    main()
