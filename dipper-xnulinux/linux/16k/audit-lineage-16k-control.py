#!/usr/bin/env python3
"""Verify the exact 4 KiB probe seed, the 16 KiB Kconfig delta, and kernel header/DTBs."""
import argparse
import hashlib
import json
import re
import struct
import zlib
from pathlib import Path

SEED_CONFIG = "52fe59b91f15009e10ac9f2018aadaf6124ff442caa6b59b927e79e6addccd60"
SEED_IMAGE = "574172b1b871e6f2acf1c927d84aab700a3d0462c6499b514a23229e34224ea8"
EFFECTIVE_CONFIG_DELTA = {
    "ARCH_MMAP_RND_BITS_MAX": ["24", "30"],
    "ARCH_MMAP_RND_BITS_MIN": ["18", "16"],
    "ARCH_MMAP_RND_COMPAT_BITS_MIN": ["11", "9"],
    "ARM64_16K_PAGES": ["n", "y"],
    "ARM64_4K_PAGES": ["y", "n"],
    "ARM64_CONT_SHIFT": ["4", "7"],
    "ARM64_PAGE_SHIFT": ["12", "14"],
    "ARM64_VA_BITS": ["39", "47"],
    "ARM64_VA_BITS_39": ["y", "n"],
    "ARM64_VA_BITS_47": ["n", "y"],
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_config(data):
    return {m[1]: m[2] for line in data.decode().splitlines()
            if (m := re.fullmatch(r"CONFIG_(\w+)=(.*)", line))}


def audit_config(base, candidate):
    a, b = (Path(p).read_bytes() for p in (base, candidate))
    if sha(a) != SEED_CONFIG:
        raise ValueError("input is not the pinned physically tested probe-only configuration")
    before, after = map(read_config, (a, b))
    delta = {k: [before.get(k, "n"), after.get(k, "n")]
             for k in sorted(before.keys() | after.keys())
             if before.get(k, "n") != after.get(k, "n")}
    if delta != EFFECTIVE_CONFIG_DELTA:
        raise ValueError(f"unexpected effective config delta: {delta}")
    retained_keys = ("PGTABLE_LEVELS", "ARCH_MMAP_RND_BITS", "ARCH_MMAP_RND_COMPAT_BITS",
                     "EXPERT", "COMPAT", "COMPAT_VDSO", "RANDOMIZE_BASE", "DEBUG_RODATA",
                     "SECCOMP", "SECURITY_SELINUX", "XNL49_HOST_PROBE", "MACH_XIAOMI_E1N",
                     "ION_MSM", "DRM_MSM", "USB_DWC3_MSM", "USB_CONFIGFS_F_FS", "SCSI_UFS_QCOM")
    return {"seed_sha256": sha(a), "candidate_sha256": sha(b), "effective_delta": delta,
            "retained": {k: after[k] for k in retained_keys}}


def inspect_image(path):
    blob = Path(path).read_bytes()
    member = zlib.decompressobj(31)
    img = member.decompress(blob)
    if not member.eof or img[0x38:0x3c] != b"ARM\x64":
        raise ValueError("file is not an ARM64 Image gzip stream")
    text, memsize, flags = struct.unpack_from("<QQQ", img, 0x08)
    size_bytes = {1: 4096, 2: 16384, 3: 65536}.get((flags >> 1) & 3)
    dtbs = member.unused_data
    dtb_digest = sha(dtbs)
    individual = []
    while dtbs:
        if len(dtbs) < 40 or dtbs[:4] != b"\xd0\x0d\xfe\xed":
            raise ValueError("invalid FDT in the appended DTB sequence")
        size, = struct.unpack_from(">I", dtbs, 4)
        if not 40 <= size <= len(dtbs):
            raise ValueError("invalid FDT length in the appended DTB sequence")
        individual.append(sha(dtbs[:size]))
        dtbs = dtbs[size:]
    return {"name": Path(path).parent.name + "/" + Path(path).name,
            "bytes": len(blob), "sha256": sha(blob), "header_flags": f"0x{flags:x}",
            "header_page_bytes": size_bytes, "text_offset": text, "header_memory_bytes": memsize,
            "decompressed_bytes": len(img), "dtb_count": len(individual),
            "dtb_bundle_sha256": dtb_digest, "dtb_sha256_in_order": individual}


def audit_image(base, candidate):
    a, b = map(inspect_image, (base, candidate))
    if a["sha256"] != SEED_IMAGE or a["header_page_bytes"] != 4096:
        raise ValueError("input is not the pinned 4 KiB probe-only image")
    if b["header_page_bytes"] != 16384:
        raise ValueError("candidate Image header does not advertise the 16 KiB granule")
    equal = (a["dtb_count"] == b["dtb_count"] == 24
             and a["dtb_bundle_sha256"] == b["dtb_bundle_sha256"]
             and a["dtb_sha256_in_order"] == b["dtb_sha256_in_order"])
    if not equal:
        raise ValueError("appended DTB sequence differs from the exact 4 KiB probe baseline")
    return {"base": a, "candidate": b, "all_24_dtbs_equal": equal,
            "bytes_delta": b["bytes"] - a["bytes"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("config", "image"):
        p = sub.add_parser(mode)
        p.add_argument("base")
        p.add_argument("candidate")
    args = parser.parse_args()
    try:
        result = (audit_config if args.mode == "config" else audit_image)(args.base, args.candidate)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
