#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extract and audit exactly the two previously reviewed TEXT archives; no network."""
from hashlib import sha256
from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import json, os, subprocess, sys

ARCHIVES = {
    "c25": ("Mi8-FKI49-C25-console-wait-Linux-VM", 40,
            "bfeb66093b48217ef30fca82caf8336b6fb7a563b2a1317f91a1143742d82684"),
    "c29": ("Mi8-FKI49-C29-Linux-readiness-source", 12,
            "85dccb03624af7ce5f570aff33cb6087aba2fd99ac9fd7553e1e49ab735893fd"),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(fn):
    check(fn.is_file() and not fn.is_symlink(), "not a plain file: " + fn.name)
    return sha256(fn.read_bytes()).hexdigest()


def pin(fn, digest):
    check(sha(fn) == digest, "wrong digest: " + fn.name)


def extract(zip_path, root, name):
    directory, n, digest = ARCHIVES[name]
    pin(zip_path, digest)
    dst = root / name
    dst.mkdir(mode=0o700)
    with ZipFile(zip_path) as z:
        check(len(z.infolist()) == n and z.testzip() is None, "broken archive")
        for i in z.infolist():
            p = PurePosixPath(i.filename)
            check(len(p.parts) == 2 and p.parts[0] == directory and p.name not in ("", ".", "..")
                  and 0 < i.file_size <= 1048576, "unexpected path or size")
            b = z.read(i)
            check(b.decode() and b"\0" not in b, "non-text input")
            with (dst/p.name).open("xb") as out:
                out.write(b)
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=dst, check=True)
    subprocess.run([sys.executable, "-IB", "verify25.py" if name == "c25" else "audit29.py"],
                   cwd=dst, check=True)


def prepare(z25, z29, dst, inputs=None):
    dst.mkdir(mode=0o700)
    extract(z25, dst, "c25")
    extract(z29, dst, "c29")
    if inputs is None:
        return
    sys.path[:0] = [str(dst/"c25"), str(dst/"c29")]
    import restore, init29
    a, b = restore.PINS, init29.PINS
    check(len(a.keys() & b.keys()) == 8 and len(a | b) == 14 and
          all(a[i] == b[i] for i in a.keys() & b.keys()), "protocol source disagreement")
    r25, r29 = (json.loads((dst/k/"sources.json").read_text()) for k in ("c25","c29"))
    check(r25["lineage"] == r29["lineage"], "different base kernel")
    for item in ("public","private"):
        a1, b1 = r25[item], r29[item]
        check(a1["revision"] == b1["revision"] and a1["repository"] == b1["repository"],
              "different source origins")
        for key in a1["files"].keys() & b1["files"].keys():
            check(a1["files"][key] == b1["files"][key], "different input paths")
    target = dst / "inputs"
    target.mkdir(mode=0o700)
    for name, digest in (a | b).items():
        pin(inputs/name, digest)
        (target/name).write_bytes((inputs/name).read_bytes())
        pin(target/name, digest)
    print("PASS 14 pinned sources, 8 shared inputs with identical bytes and origins")


if __name__ == "__main__":
    if len(sys.argv) not in (4,5):
        sys.exit("seal31.py C25.zip C29.zip NEW-DIR [INPUTS]")
    prepare(*(Path(a).absolute() for a in sys.argv[1:]))
