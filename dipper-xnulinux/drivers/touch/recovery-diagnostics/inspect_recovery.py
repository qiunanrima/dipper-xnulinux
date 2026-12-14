# SPDX-License-Identifier: MIT
"""Inspect ONLY the pinned TeamWin dipper recovery file, in memory, with no extraction."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import zlib

NAME = "twrp-3.7.0_9-0-dipper.img"
DIGEST = "81239b79c90ac4342195c80bd2e9132318583a9d6601203729f4c33921b52225"
SIZE = 45_355_008


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inflate(data, limit):
    z = zlib.decompressobj(31)
    raw = z.decompress(data, limit)
    if not z.eof:
        raise ValueError("incomplete or oversized gzip")
    return raw, z.unused_data


def cpio(raw):
    pos, files = 0, {}
    while pos < len(raw):
        if raw[pos:pos+6] not in (b"070701", b"070702"):
            raise ValueError("newc magic")
        fields = [int(raw[pos+6+j*8:pos+14+j*8], 16) for j in range(13)]
        pos += 110
        name = raw[pos:pos+fields[11]-1].decode()
        pos = (pos+fields[11]+3) & ~3
        if name == "TRAILER!!!":
            if any(raw[pos:]):
                raise ValueError("unexpected cpio tail")
            return files
        files[name] = raw[pos:pos+fields[6]]
        pos = (pos+fields[6]+3) & ~3
    raise ValueError("missing trailer")


def string(data):
    return data.rstrip(b"\0").replace(b"\0", b",").decode()


def fdt(data):
    magic, size, pos, names, _, _, _, _, nsize, span = struct.unpack_from(">10I", data)
    if magic != 0xd00dfeed or not 40 <= size <= len(data):
        raise ValueError("bad FDT")
    table = data[names:names+nsize]
    tree, stack = {}, []
    end = pos+span
    while pos < end:
        token, = struct.unpack_from(">I", data, pos)
        pos += 4
        if token == 1:
            nul = data.index(0, pos)
            stack.append(data[pos:nul].decode())
            pos = (nul+4) & ~3
            tree["/".join(stack)] = {}
        elif token == 2:
            stack.pop()
        elif token == 3:
            length, off = struct.unpack_from(">II", data, pos)
            pos += 8
            key = table[off:table.index(0, off)].decode()
            tree["/".join(stack)][key] = data[pos:pos+length]
            pos = (pos+length+3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            return tree, data[size:].lstrip(b"\0")
        else:
            raise ValueError("bad token")
    raise ValueError("missing FDT end")


def enabled(tree, node):
    while node:
        if string(tree[node].get("status", b"okay")) not in ("ok", "okay"):
            return False
        node = node.rsplit("/", 1)[0]
    return True


def analyze(blob, include_names=False):
    if len(blob) != SIZE or sha(blob) != DIGEST or blob[:8] != b"ANDROID!":
        raise ValueError("not the pinned TeamWin build")
    ks, _, rs, _, _, _, _, page, hv, _ = struct.unpack_from("<10I", blob, 8)
    kernel = blob[page:page+ks]
    offset = page + ((ks+page-1)//page)*page
    rd = blob[offset:offset+rs]
    arm, tail = inflate(kernel, 75_000_000)
    config, _ = inflate(arm.split(b"IKCFG_ST", 1)[1], 1_000_000)
    raw, unused = inflate(rd, 100_000_000)
    if any(unused):
        raise ValueError("unexpected ramdisk tail")
    files = cpio(raw)
    tags = ("INPUT_EVDEV", "INPUT_QPNP_POWER_ON", "TOUCHSCREEN_ST_FTS_V521",
            "TOUCHSCREEN_ATMEL_MXT", "KEYBOARD_GPIO", "SCSI_UFS_QCOM", "PHY_QCOM_UFS",
            "USB_DWC3_MSM", "USB_CONFIGFS_F_FS", "EXT4_FS", "DEVTMPFS", "MODULES")
    values = dict(re.findall(r"^CONFIG_([A-Z0-9_]+)=(.*)$", config.decode(), re.M))
    models, units, speeds, keycodes, fw = Counter(), Counter(), Counter(), Counter(), Counter()
    total = 0
    dt_hash = sha(tail)
    while tail:
        tree, tail = fdt(tail)
        total += 1
        model = string(tree[""].get("model", b""))
        if "dipper" not in model.lower():
            continue
        models[model] += 1
        for path, props in tree.items():
            if not enabled(tree, path):
                continue
            compat = string(props.get("compatible", b""))
            for item in ("st,fts", "atmel,mxt-ts", "gpio-keys", "qcom,qpnp-power-on",
                         "qcom,ufshc", "qcom,dwc-usb3-msm", "snps,dwc3", "qcom,ufs-phy-qmp-v3"):
                if compat == item or compat.startswith(item + ","):
                    units[item] += 1
            if "dwc3@" in path and "compatible" in props:
                speeds[string(props.get("maximum-speed", b"unspecified"))] += 1
            if "a98000" in path:
                for prop, value in props.items():
                    if "fw-name" in prop or "cfg-name" in prop:
                        fw[string(value)] += 1
            if any(part in path for part in ("gpio_keys", "gpio-keys", "qcom,power-on@")):
                for key in ("linux,code", "linux,key-code", "qcom,key-code"):
                    if len(props.get(key, b"")) == 4:
                        code = int.from_bytes(props[key], "big")
                        group = "EV_SW" if props.get("linux,input-type") == b"\0\0\0\5" else "EV_KEY"
                        keycodes[f"{group}:{code}"] += 1
    rc_files = ["init.rc", "ueventd.rc", "ueventd.qcom.rc", "init.recovery.usb.rc",
                "init.recovery.qcom.rc", "etc/recovery.fstab"]
    result = {
        "sha256": sha(blob), "bytes": len(blob), "page": page, "version": hv,
        "kernel": {"bytes": ks, "sha256": sha(kernel),
                   "git_blob": hashlib.sha1(b"blob %d\0" % ks + kernel).hexdigest(),
                   "release": re.search(rb"Linux version ([\w.~+-]+)", arm).group(1).decode(),
                   "ikconfig_sha256": sha(config),
                   "config": {tag: values.get(tag, "unset") for tag in tags}},
        "dtb": {"count": total, "dipper": models, "sha256": dt_hash,
                "active_compatibles": units, "usb_speed": speeds, "keycodes": keycodes,
                "touch_fw_names": fw},
        "ramdisk": {"sha256": sha(rd), "bytes": rs, "expanded": len(raw),
                    "entries": len(files),
                    "module_count": sum(bool(re.search(r"\.ko(?:\..*)?$", n)) for n in files),
                    "touch_payloads": sorted(p for p in files if p.rsplit("/", 1)[-1] in fw),
                    "input_blacklist_string": sorted(p for p, b in files.items() if b"hbtp_vm" in b),
                    "input_code_paths": sorted(p for p, b in files.items() if b"/dev/input" in b and b"ELF" in b[:4]),
                    "init_artifacts": [p for p in ("sbin/ueventd", "sbin/adbd", "sbin/recovery") if p in files],
                    "metadata": {p: sha(files[p]) for p in rc_files if p in files}},
    }
    if include_names:
        result["ramdisk"]["paths"] = sorted(files)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--list", action="store_true", help="include official ramdisk entry names")
    args = parser.parse_args()
    p = args.image
    if p.name != NAME or p.is_symlink() or not p.is_file() or p.stat().st_size != SIZE:
        parser.error("expected the regular, unmodified official " + NAME)
    print(json.dumps(analyze(p.read_bytes(), args.list), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
