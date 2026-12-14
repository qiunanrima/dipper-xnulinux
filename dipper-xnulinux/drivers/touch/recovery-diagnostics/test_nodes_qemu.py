# SPDX-License-Identifier: MIT
"""Test root-only Dipper node creation in a no-disk/no-NIC guest; no Android or TWRP code."""
from pathlib import Path
import argparse
import gzip
import hashlib
import io
import os
import subprocess
import tarfile
import tempfile

BB_SHA = "7d93682be37cf6ed46699f6fff546b80bf133cf8ec342c2d04bc23387f78bc34"
LINUX_SHA = "bae377cf1b0b2e192b9e425cdc3c8a579ae28165d5d70995a99d49cdd0a1275e"


def verified(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("unexpected input digest")
    return data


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


def fixture_root(box):
    entries = {
        "bin": (0o40755, b"", 0, 0), "dev": (0o40755, b"", 0, 0),
        "dev/console": (0o20600, b"", 5, 1), "dev/null": (0o20666, b"", 1, 3),
        "bin/busybox": (0o100755, box, 0, 0), "bin/ash": (0o120777, b"busybox", 0, 0),
        "xnl-input-nodes.sh": (0o100444, Path(__file__).with_name("xnl-input-nodes.sh").read_bytes(), 0, 0),
        "xnl-init": (0o100444, b"", 0, 0), "xnl-return-service": (0o100500, b"", 0, 0),
        "sys": (0o40755, b"", 0, 0), "sys/class": (0o40755, b"", 0, 0),
        "sys/class/input": (0o40755, b"", 0, 0), "sys/devices": (0o40755, b"", 0, 0),
        "sys/devices/platform": (0o40755, b"", 0, 0),
    }
    # Synthetic sysfs in the guest's own disposable newc. No sysfs/proc mount.
    for index, bus, name in (
            (9, "3-0049", "fts"), (0, "pon", "qpnp_pon"), (31, "keys", "gpio-keys"),
            (1, "virtual", "hbtp_vm"), (2, "goodix", "uinput-goodix"), (3, "bad", "fts"),
            (32, "dynamic", "qpnp_pon")):
        origin = f"sys/devices/platform/{bus}/input/input{index+5}"
        for directory in [f"sys/devices/platform/{bus}", f"sys/devices/platform/{bus}/input",
                          origin, f"{origin}/event{index}"]:
            entries[directory] = (0o40755, b"", 0, 0)
        entries[f"{origin}/name"] = (0o100444, f"{name}\n".encode(), 0, 0)
        entries[f"{origin}/event{index}/dev"] = (0o100444, f"13:{64+index}\n".encode(), 0, 0)
        entries[f"{origin}/event{index}/device"] = (0o120777, b"..", 0, 0)
        entries[f"sys/class/input/event{index}"] = (0o120777, f"/{origin}/event{index}".encode(), 0, 0)
    patch = Path(__file__).with_name("xnl-init.patch").read_text(encoding="ascii").splitlines()[3:]
    hook = "\n".join(line[1:] for line in patch if line.startswith("+"))
    if not hook or not hook.endswith("    fi"):
        raise ValueError("empty or invalid init hook")
    suite = r"""
B=/bin/busybox
run() { "$B" ash /xnl-input-nodes.sh "$@"; }
boot() { run --publish-ramdisk; }
die() { echo "NODE_FAIL $1"; "$B" poweroff -f; exit 1; }
check() { rc=$1; shift; "$@"; [ "$?" = "$rc" ] || die "expected-rc=$rc"; }
mode() { [ "$("$B" stat -c '%a:%u:%g:%t:%T' "$1")" = "600:0:0:d:$2" ] && [ -c "$1" ] || die mode; }
echo NODE_BEGIN
P=/sys/class/input
check 64 run --unexpected
check 0 run
[ ! -e /dev/input ] || die dry-run
echo NODE_PLAN
echo bad > "$P/event31/dev"
check 2 boot
echo 13:95 > "$P/event31/dev"
echo gpio-keys > "$P/event2/device/name"
check 2 boot
echo uinput-goodix > "$P/event2/device/name"
echo no-touch > "$P/event9/device/name"
check 1 boot
[ ! -e /dev/input ] || die negative-created
echo NODE_NEGATIVE
D=/test-status
(
    "$B" sleep 1
    echo fts > "$P/event9/device/name"
) &
@@HOOK@@
wait "$!" || die hook
"$B" grep -q '^dipper.input.v1 status=not-ready$' "$D" || die retry
"$B" grep -q '^dipper.input.v1 status=nodes-only count=3$' "$D" || die status
echo NODE_DELAYED
[ "$("$B" stat -c '%a:%u:%g' /dev/input)" = 700:0:0 ] || die directory
mode /dev/input/event0 40
mode /dev/input/event9 49
mode /dev/input/event31 5f
set -- /dev/input/*
[ "$#" = 3 ] || die extra-nodes
echo NODE_CREATED
check 3 boot
mode /dev/input/event9 49
echo NODE_END
"$B" poweroff -f
"""
    entries["suite"] = (0o100444, suite.replace("@@HOOK@@", hook).encode("ascii"), 0, 0)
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
    root = ns.qemu_root.resolve()
    qemu = root / "usr/bin/qemu-system-aarch64"
    env = dict(os.environ, LD_LIBRARY_PATH=f"{root}/usr/lib/x86_64-linux-gnu:{root}/usr/lib")
    with tempfile.TemporaryDirectory(prefix="dipper-node-test-") as folder:
        cpio = Path(folder) / "fixture.cpio.gz"
        cpio.write_bytes(fixture_root(box))
        command = [str(qemu), "-L", str(root / "usr/share/qemu"), "-machine", "virt",
                   "-cpu", "cortex-a57", "-accel", "tcg", "-smp", "1", "-m", "128M",
                   "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                   "-nic", "none", "-no-reboot", "-kernel", str(ns.image.resolve()),
                   "-initrd", str(cpio), "-append", "console=ttyAMA0 panic=-1 rdinit=/bin/ash -- /suite"]
        r = subprocess.run(command, cwd=folder, env=env, capture_output=True, timeout=40,
                           stdin=subprocess.DEVNULL, check=False)
    lines = r.stdout.decode("ascii", errors="replace").splitlines()
    actual = [line for line in lines if line.startswith("NODE_")]
    expected = ["NODE_BEGIN", "NODE_PLAN", "NODE_NEGATIVE", "NODE_DELAYED", "NODE_CREATED", "NODE_END"]
    if r.returncode != 0 or actual != expected:
        print("guest mismatch:", r.returncode, actual)
        print("guest tail:", lines[-25:], r.stderr.decode(errors="replace")[-360:])
        raise SystemExit(1)
    print("PASS: ARM64 BusyBox dry-run, invalid/duplicate/missing, late FTS retry, exact 3 synthetic nodes, permissions, no overwrite")


if __name__ == "__main__":
    main()
