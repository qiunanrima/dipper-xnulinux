"""Run the offline cases again in an isolated ARM64 Linux 4.9 QEMU guest.

No phone, host disk passthrough, network, real sysfs or raw input. Takes only
the known generic ARM64 kernel, a matching Debian BusyBox .deb, and QEMU.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import io
import os
import shlex
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import test_irq_window as cases

BB_SHA = "7d93682be37cf6ed46699f6fff546b80bf133cf8ec342c2d04bc23387f78bc34"
LINUX_SHA = "bae377cf1b0b2e192b9e425cdc3c8a579ae28165d5d70995a99d49cdd0a1275e"


def verified(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("unexpected input digest")
    return data


def collect():
    """Record only our generated fixtures and the checked local sh results."""
    run = subprocess.run
    records = []

    def record(command, **kwargs):
        result = run(command, **kwargs)
        cwd = kwargs["cwd"]
        files = {p.relative_to(cwd).as_posix(): p.read_bytes()
                 for p in cwd.rglob("*") if p.is_file()}
        records.append((command[command.index("--") + 1:], kwargs["input"],
                        files, result.stdout.decode("ascii").rstrip("\n"), result.returncode))
        return result

    with patch.object(cases.subprocess, "run", new=record):
        test = unittest.defaultTestLoader.loadTestsFromTestCase(cases.Windows)
        if not unittest.TextTestRunner().run(test).wasSuccessful():
            raise RuntimeError("host reference failed")
    if not records:
        raise ValueError("no cases collected")
    return records


def archive(entries):
    """Build a disposable newc root without invoking any host device tools."""
    raw = bytearray()
    for ino, (name, (mode, data, major, minor)) in enumerate(entries.items(), 1):
        name = name.encode("ascii") + b"\0"
        fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name), 0]
        raw.extend(b"070701" + b"".join(b"%08x" % n for n in fields) + name)
        raw.extend(b"\0" * (-len(raw) % 4))
        raw.extend(data)
        raw.extend(b"\0" * (-len(raw) % 4))
    return gzip.compress(bytes(raw), mtime=0)


def fixture_root(box, records):
    entries = {
        "bin": (0o40755, b"", 0, 0), "dev": (0o40755, b"", 0, 0),
        "dev/console": (0o20600, b"", 5, 1), "dev/null": (0o20666, b"", 1, 3),
        "bin/busybox": (0o100755, box, 0, 0), "bin/ash": (0o120777, b"busybox", 0, 0),
    }
    lines = ["export PATH=/bin", "echo IRQ_FIXTURE_BEGIN"]
    for i, (args, text, files, stdout, status) in enumerate(records):
        if b"/sys/" in text or b"/dev/input" in text:
            raise ValueError("fixture still points at a live device path")
        base = f"case{i}"
        entries[base] = (0o40755, b"", 0, 0)
        entries[f"{base}/probe"] = (0o100444, text, 0, 0)
        for name, content in sorted(files.items()):
            path = Path(base) / name
            for parent in reversed(path.parents):
                if str(parent) != ".":
                    entries[str(parent)] = (0o40755, b"", 0, 0)
            entries[str(path)] = (0o100444, content, 0, 0)
        lines += [
            f"cd /{base} || exit 1",
            f"out=$(/bin/ash -s -- {shlex.join(args)} < probe 2>&1)",
            "rc=$?",
            f'if [ "$rc" = {status} ] && [ "$out" = {shlex.quote(stdout)} ]; then',
            f"  echo IRQ_CASE_{i}_OK",
            "else",
            f'  echo IRQ_CASE_{i}_FAILED rc="$rc"',
            "fi",
        ]
    lines += ["echo IRQ_FIXTURE_END", "/bin/busybox poweroff -f"]
    entries["suite"] = (0o100444, ("\n".join(lines) + "\n").encode("ascii"), 0, 0)
    entries["TRAILER!!!"] = (0, b"", 0, 0)
    return archive(entries)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--image", type=Path, required=True)
    ap.add_argument("--busybox-deb", type=Path, required=True)
    ap.add_argument("--qemu-root", type=Path, required=True)
    ns = ap.parse_args()
    verified(ns.image.read_bytes(), LINUX_SHA)
    tar = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(ns.busybox_deb)])
    with tarfile.open(fileobj=io.BytesIO(tar)) as archive_file:
        box = verified(archive_file.extractfile("./usr/bin/busybox").read(), BB_SHA)
    records = collect()
    # Also exercise the actual BusyBox sleep applet on a fixed, quiet fixture.
    # Unlike the transitions above, only redirect the source of IRQ values.
    quiet = cases.SOURCE.replace(cases.ROOT, "IRQ_ROOT=./quiet").encode("ascii")
    expected_quiet = ("target=touch stage=baseline keep-still=2s\n"
                      "target=touch stage=single-test window=5s\n"
                      "dipper.irq.v1 target=touch status=no-irq-change evidence=irq-only")
    records.append((["touch"], quiet, {"quiet/77/actions": b"fts\n",
                    "quiet/77/per_cpu_count": b"0,0,0,0,0,0,0,0\n"}, expected_quiet, 1))
    root = ns.qemu_root.resolve()
    qemu = root / "usr/bin/qemu-system-aarch64"
    env = dict(os.environ, LD_LIBRARY_PATH=f"{root}/usr/lib/x86_64-linux-gnu:{root}/usr/lib")
    with tempfile.TemporaryDirectory(prefix="dipper-irq-test-") as folder:
        cpio = Path(folder) / "fixture.cpio.gz"
        cpio.write_bytes(fixture_root(box, records))
        command = [str(qemu), "-L", str(root / "usr/share/qemu"), "-machine", "virt",
                   "-cpu", "cortex-a57", "-accel", "tcg", "-smp", "1", "-m", "128M",
                   "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                   "-nic", "none", "-no-reboot", "-kernel", str(ns.image.resolve()),
                   "-initrd", str(cpio), "-append", "console=ttyAMA0 panic=-1 rdinit=/bin/ash -- /suite"]
        r = subprocess.run(command, cwd=folder, env=env, capture_output=True, timeout=40,
                           stdin=subprocess.DEVNULL, check=False)
    lines = r.stdout.decode("ascii", errors="replace").splitlines()
    actual = [line for line in lines if line.startswith("IRQ_")]
    expected = ["IRQ_FIXTURE_BEGIN"] + [f"IRQ_CASE_{i}_OK" for i in range(len(records))] + ["IRQ_FIXTURE_END"]
    if r.returncode != 0 or actual != expected:
        print("guest mismatch:", r.returncode, [row for row in actual if row not in expected])
        print("guest tail:", lines[-10:], r.stderr.decode(errors="replace")[-360:])
        raise SystemExit(1)
    print(f"PASS: {len(records)-1} ARM64 ash comparisons + one real guest timer case")


if __name__ == "__main__":
    main()
