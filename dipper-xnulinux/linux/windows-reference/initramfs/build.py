#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile static ARM64 init and write a deterministic gzip newc initramfs."""
import argparse
import gzip
import io
from pathlib import Path
import stat
import struct
import subprocess
import tempfile


def validate_init(data):
    if not 64 <= len(data) <= 1024 * 1024:
        raise ValueError("/init must be a small ELF binary")
    if data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("/init must be little-endian ELF64")
    e_type, machine, version, entry, phoff, _, _, _, ph_size, ph_num = (
        struct.unpack_from("<HHIQQQIHHH", data, 16)
    )
    if (e_type, machine, version, ph_size) != (2, 183, 1, 56) or not ph_num:
        raise ValueError("/init must be an ARM64 ET_EXEC binary")
    if phoff < 64 or phoff + ph_size * ph_num > len(data):
        raise ValueError("invalid ELF program headers")
    executable_entry = False
    for i in range(ph_num):
        kind, flags, off, addr, _, size, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * ph_size
        )
        if kind in (2, 3):
            raise ValueError("/init cannot use a dynamic linker")
        if kind == 1:
            if off + size > len(data) or size > memsz:
                raise ValueError("invalid ELF load segment")
            executable_entry |= bool(flags & 1 and addr <= entry < addr + size)
    if not executable_entry:
        raise ValueError("entry point is not in an executable segment")


def newc(init):
    validate_init(init)
    out = bytearray()

    def pad():
        out.extend(b"\0" * (-len(out) % 4))

    def entry(ino, name, mode, data=b"", nlink=1, rmajor=0, rminor=0):
        name = name.encode("ascii") + b"\0"
        fields = (ino, mode, 0, 0, nlink, 0, len(data),
                  0, 0, rmajor, rminor, len(name), 0)
        out.extend(b"070701" + "".join(f"{x:08x}" for x in fields).encode("ascii"))
        out.extend(name)
        pad()
        out.extend(data)
        pad()

    entry(1, "dev", stat.S_IFDIR | 0o755, nlink=2)
    entry(2, "dev/console", stat.S_IFCHR | 0o600, rmajor=5, rminor=1)
    entry(3, "init", stat.S_IFREG | 0o755, init)
    entry(0, "TRAILER!!!", 0)
    return bytes(out)


def archive(init):
    out = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as stream:
        stream.write(newc(init))
    return out.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="aarch64-linux-gnu-gcc")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    source = Path(__file__).resolve().with_name("init.S")
    with tempfile.TemporaryDirectory(prefix="xnl49-init-") as d:
        binary = Path(d) / "init"
        subprocess.run([
            args.cc, "-ffreestanding", "-nostdlib", "-static", "-no-pie",
            "-Wl,--build-id=none,-s,-e,_start", "-o", str(binary), str(source)
        ], check=True)
        data = archive(binary.read_bytes())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as f:
        f.write(data)
    print(f"{args.output}: {len(data)} bytes (ARM64 static /init)")


if __name__ == "__main__":
    main()
