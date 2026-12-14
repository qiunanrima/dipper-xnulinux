# SPDX-License-Identifier: MIT
"""No network, physical devices, sysfs or firmware required. Host or isolated ARM64 guest."""
import argparse
import io
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent
SRC = (ROOT / "wlfw-stage.sh").read_text(encoding="ascii")
SVC = "SVC00000045:00000001"
BOARD = "18800000.qcom,icnss"
P = "sys/bus/platform"
D = "sys/devices/platform"
C = "sys/class"
G = P + "/drivers/icnss"
VISIBLE = (P + "/drivers", P + "/devices", C + "/ieee80211", C + "/net", C + "/wlan")
BOUND = G + "/" + BOARD + "/driver"
CTRL = C + "/wlan/wlan/dev"
SERVICE = P + "/devices/" + SVC
RULES = ("icnss", "hdd_control", "wlfw", "phy", "wlan", "phy_link")
SEEN = "not-observed"
UNKNOWN = "unknown"
BASELINE = (SEEN,) * 6
U = (UNKNOWN,) * 6


def cases():
    """Directories only, apart from dev metadata placeholders. Names are never emitted."""
    yield "hidden", (), U, "unresolved"
    yield "empty-visible", VISIBLE, BASELINE, "unresolved"
    yield "visibility-guard", VISIBLE + (BOUND, CTRL, SERVICE + ".1", C + "/net/wlan0/phy80211"), U, "unresolved"
    yield "fallback-after-denial", VISIBLE + (SERVICE + ".1", D + "/" + SVC + ".1"), (
        UNKNOWN, UNKNOWN, "advertised", UNKNOWN, UNKNOWN, UNKNOWN), "wlfw-advertised"
    yield "registered", VISIBLE + (G,), ("registered",) + BASELINE[1:], "driver"
    yield "bound", VISIBLE + (BOUND,), ("bound",) + BASELINE[1:], "driver"
    yield "alt-bound", (D + "/soc/" + BOARD + "/driver",), (
        "endpoint-bound-unattributed", UNKNOWN, SEEN, UNKNOWN, UNKNOWN, UNKNOWN), "unresolved"
    yield "no-service", VISIBLE + (BOUND, CTRL), (
        "bound", "visible", SEEN, SEEN, SEEN, SEEN), "driver"
    yield "control-alt", ("sys/devices/virtual/wlan/wlan/dev",), (
        UNKNOWN, "visible", UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN), "driver"
    yield "service", VISIBLE + (BOUND, CTRL, SERVICE + ".1"), (
        "bound", "visible", "advertised", SEEN, SEEN, SEEN), "wlfw-advertised"
    yield "service-alt", (D + "/" + SVC + ".12",), (
        UNKNOWN, UNKNOWN, "advertised", UNKNOWN, UNKNOWN, UNKNOWN), "wlfw-advertised"
    yield "service-both", VISIBLE + (SERVICE + ".1", D + "/" + SVC + ".23"), (
        SEEN, SEEN, "advertised", SEEN, SEEN, SEEN), "wlfw-advertised"
    yield "reject-impostors", VISIBLE + (
        SERVICE + ".1x", SERVICE + ".0", SERVICE + ".01", SERVICE + ".2.2",
        SERVICE[:-1] + "2.1", SERVICE.replace("45:", "46:") + ".1",
        C + "/net/wlan1x", C + "/ieee80211/phy2x"), BASELINE, "unresolved"
    yield "phy-only", VISIBLE + (C + "/ieee80211/phy22",), (
        SEEN, SEEN, SEEN, "visible", SEEN, SEEN), "phy-visible"
    yield "name-only", VISIBLE + (C + "/net/wlan0",), (
        SEEN, SEEN, SEEN, SEEN, "visible", SEEN), "netdev-name-only"
    yield "renamed", VISIBLE + (C + "/net/private-alias/phy80211",), (
        SEEN, SEEN, SEEN, SEEN, SEEN, "unattributed"), "other-phy-linked"
    yield "unrelated", VISIBLE + (C + "/net/wlan2", C + "/net/p2p0/phy80211"), (
        SEEN, SEEN, SEEN, SEEN, "visible", "unattributed"), "netdev-name-only"
    yield "netdev", VISIBLE + (BOUND, CTRL, SERVICE + ".1",
        C + "/net/wlan5/phy80211", C + "/ieee80211/phy2"), (
        "bound", "visible", "advertised", "visible", "visible", "wlan"), "wlan-phy-linked"
    yield "netdev-alt", (BOUND, G + "/" + BOARD + "/net/wlan0/phy80211",
        G + "/" + BOARD + "/ieee80211/phy0"), (
        "bound", UNKNOWN, UNKNOWN, "visible", "visible", "wlan"), "wlan-phy-linked"
    for alias in ("/soc/", "/"):
        parent = D + alias + BOARD
        yield "alt-children-" + alias.strip("/"), VISIBLE + (parent + "/driver",
            parent + "/net/wlan1/phy80211", parent + "/ieee80211/phy3", D + "/" + SVC + ".2"), (
            "endpoint-bound-unattributed", UNKNOWN, "advertised", "visible", "visible", "wlan"), "wlan-phy-linked"
    yield "netdev-no-extrapolation", (C + "/net/wlan0/phy80211",), (
        UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, "visible", "wlan"), "wlan-phy-linked"


def expected(fields, checkpoint):
    state = "partial" if UNKNOWN in fields else "observed"
    lines = [
        "dipper.wifi.v1 " + " ".join(k + "=" + v for k, v in zip(RULES[:3], fields[:3])),
        "dipper.wifi.v1 " + " ".join(k + "=" + v for k, v in zip(RULES[3:], fields[3:])),
        f"dipper.wifi.v1 checkpoint={checkpoint} coverage={state} evidence=metadata-only"]
    return (2 if UNKNOWN in fields else 0), "\n".join(lines)


def policy(script, name):
    # Simulate access() denying the class and bus views, even in a root-owned
    # fixture. Never add paths or privileges to the production script.
    if name in ("visibility-guard", "fallback-after-denial") or name.startswith("alt-children-"):
        before = 'visible() { [ -d "$1" ]'
        if before not in script:
            raise ValueError("visibility test point disappeared")
        return script.replace(before, 'visible() { case "$1" in "$S"/class/*|"$S"/bus/*) return 1 ;; esac; [ -d "$1" ]')
    return script


def host():
    executable = shutil.which("sh")
    if not executable and os.name == "nt":
        executable = r"C:\Program Files\Git\bin\sh.exe"
    if not executable:
        raise SystemExit("POSIX sh is required")
    # Windows disallows ':' in NTFS names; encode the separator in fixtures
    # and in the synthetic script only. ARM64 mode uses literal source paths.
    def native(s):
        return s.replace(":", "_") if os.name == "nt" else s
    fixture = SRC.replace("S=/sys\n", "S=./sys\n").replace(SVC, native(SVC))
    if "S=/sys" in fixture or "S=./sys" not in fixture:
        raise ValueError("missing fixture redirect")
    count = 0
    for name, paths, fields, stage in cases():
        with tempfile.TemporaryDirectory(prefix="dipper-wlfw-fixture-") as tmp:
            for p in paths:
                path = Path(tmp) / native(p)
                if p.endswith("/dev"):
                    path.parent.mkdir(exist_ok=True, parents=True)
                    path.write_text("PRIVATE-CONTENT-MUST-NOT-BE-READ", encoding="ascii")
                else:
                    path.mkdir(exist_ok=True, parents=True)
            r = subprocess.run([executable, "-s"], input=policy(fixture, name), text=True, cwd=tmp,
                               capture_output=True, timeout=6, check=False)
            if r.stderr or (r.returncode, r.stdout.rstrip("\n")) != expected(fields, stage):
                raise ValueError(f"failed fixture: {name} rc={r.returncode}")
        count += 1
    print(f"PASS {count} synthetic host cases; no hardware or live sysfs")


def guest(args):
    """Use the sibling QEMU helper's existing verified input and archive definitions."""
    sys.path.insert(0, str(ROOT.parent / "dipper-twrp-input"))
    import test_nodes_qemu as assets
    assets.verified(args.image.read_bytes(), assets.LINUX_SHA)
    archive = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(args.busybox_deb)])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        box = assets.verified(tar.extractfile("./usr/bin/busybox").read(), assets.BB_SHA)
    entries = {
        "bin": (0o40755, b"", 0, 0), "dev": (0o40755, b"", 0, 0),
        "dev/console": (0o20600, b"", 5, 1), "dev/null": (0o20666, b"", 1, 3),
        "bin/busybox": (0o100755, box, 0, 0), "bin/ash": (0o120777, b"busybox", 0, 0),
    }
    script = ["export PATH=/bin", "echo WIFI_BEGIN"]
    markers = ["WIFI_BEGIN"]
    for i, (name, paths, fields, stage) in enumerate(cases()):
        base = f"t{i}"
        entries[base] = (0o40755, b"", 0, 0)
        test = SRC.replace("S=/sys\n", f"S=/{base}/sys\n")
        if "S=/sys" in test:
            raise ValueError("fixture redirect failed")
        entries[base + "/probe"] = (0o100444, policy(test, name).encode("ascii"), 0, 0)
        for p in paths:
            key = Path(base) / p
            for parent in reversed(key.parents):
                if str(parent) != ".":
                    entries[parent.as_posix()] = (0o40755, b"", 0, 0)
            entries[key.as_posix()] = ((0o100444, b"PRIVATE", 0, 0) if p.endswith("/dev")
                                      else (0o40755, b"", 0, 0))
        code, output = expected(fields, stage)
        script.extend([f'out=$(/bin/ash /{base}/probe 2>&1)', "rc=$?",
                       f'if [ "$rc" = {code} ] && [ "$out" = {shlex.quote(output)} ]; then',
                       f"  echo WIFI_OK_{i}", "else", f"  echo WIFI_FAIL_{i}", "fi"])
        markers.append(f"WIFI_OK_{i}")
    markers.append("WIFI_END")
    script += ["echo WIFI_END", "/bin/busybox poweroff -f"]
    entries["suite"] = (0o100444, ("\n".join(script)+"\n").encode("ascii"), 0, 0)
    entries["TRAILER!!!"] = (0, b"", 0, 0)
    root = args.qemu_root.resolve()
    qemu = root / "usr/bin/qemu-system-aarch64"
    env = dict(os.environ, LD_LIBRARY_PATH=f"{root}/usr/lib/x86_64-linux-gnu:{root}/usr/lib")
    with tempfile.TemporaryDirectory(prefix="dipper-wlfw-guest-") as tmp:
        cpio = Path(tmp) / "fixture.cpio.gz"
        cpio.write_bytes(assets.archive(entries))
        command = [str(qemu), "-L", str(root / "usr/share/qemu"), "-machine", "virt",
                   "-cpu", "cortex-a57", "-accel", "tcg", "-smp", "1", "-m", "128M",
                   "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                   "-nic", "none", "-no-reboot", "-kernel", str(args.image.resolve()),
                   "-initrd", str(cpio), "-append", "console=ttyAMA0 panic=-1 rdinit=/bin/ash -- /suite"]
        r = subprocess.run(command, cwd=tmp, env=env, capture_output=True, timeout=40,
                           stdin=subprocess.DEVNULL, check=False)
    got = [s for s in r.stdout.decode(errors="replace").splitlines() if s.startswith("WIFI_")]
    if r.returncode or got != markers:
        raise ValueError(f"guest mismatch rc={r.returncode}: {[s for s in got if s not in markers]}")
    print(f"PASS {len(markers)-2} isolated ARM64 BusyBox cases (literal service paths)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path)
    parser.add_argument("--busybox-deb", type=Path)
    parser.add_argument("--qemu-root", type=Path)
    args = parser.parse_args()
    host()
    if any(vars(args).values()):
        if not all(vars(args).values()):
            parser.error("supply all guest paths or none")
        guest(args)


if __name__ == "__main__":
    main()
