#!/usr/bin/env python3
"""Verify the raw ARM64 kernel gzip prefix and all appended FDTs before comparison."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def inspect(path):
    blob = Path(path).read_bytes()
    gz = zlib.decompressobj(wbits=31)
    image = gz.decompress(blob)
    if not gz.eof or image[0x38:0x3c] != b"ARM\x64":
        raise ValueError(f"not an ARM64 Image gzip stream: {path}")
    appended = gz.unused_data
    tree_hashes = []
    while appended:
        if len(appended) < 40 or appended[:4] != b"\xd0\x0d\xfe\xed":
            raise ValueError(f"invalid appended DTB after DTB #{len(tree_hashes)}: {path}")
        size, = struct.unpack_from(">I", appended, 4)
        if not 40 <= size <= len(appended):
            raise ValueError(f"invalid DTB totalsize at DTB #{len(tree_hashes)+1}: {path}")
        tree_hashes.append(sha(appended[:size]))
        appended = appended[size:]
    if not tree_hashes:
        raise ValueError(f"no appended DTB: {path}")
    return {"file": Path(path).parent.name + "/" + Path(path).name,
            "bytes": len(blob), "sha256": sha(blob), "image_bytes": len(image),
            "image_gzip_bytes": len(blob) - len(gz.unused_data),
            "appended_dtb_bytes": len(gz.unused_data), "dtb_count": len(tree_hashes),
            "dtb_sha256": tree_hashes}


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: compare-lineage-host-images.py BASELINE_IMG CANDIDATE_IMG [...]")
    rows = [inspect(path) for path in sys.argv[1:]]
    base = rows[0]
    for row in rows[1:]:
        row["dtb_identical_to_baseline"] = row["dtb_sha256"] == base["dtb_sha256"]
        if not row["dtb_identical_to_baseline"]:
            raise SystemExit("appended DTB changed; audit is required")
        row["bytes_delta_from_baseline"] = row["bytes"] - base["bytes"]
        row["image_gzip_delta_from_baseline"] = row["image_gzip_bytes"] - base["image_gzip_bytes"]
        row["image_bytes_delta_from_baseline"] = row["image_bytes"] - base["image_bytes"]
    print(json.dumps(rows, indent=2))
