# SPDX-License-Identifier: MIT
"""Deterministic host / optional ARM64 ash tests; no real sysfs or hardware."""
import argparse
import copy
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
SOURCE = (ROOT / "mpss-state.sh").read_bytes().decode("ascii")
M = "sys/bus/platform/drivers/pil-q6v5-mss"
G = "sys/bus/platform/drivers/msm_glink_smem_native_xprt"
X = "sys/bus/platform/drivers/ipc_router_glink_xprt"
DEVICE = "4080000.qcom,mss"
PHYSICAL = "sys/devices/platform/soc/" + DEVICE
BUS = "sys/bus/msm_subsys/devices"
FW = "sys/class/firmware"
EMPTY = (M, G, X, BUS, FW)
BOUND = EMPTY + (M + "/" + DEVICE + "/driver",
                 G + "/86000000.qcom,glink-smem-native-xprt-modem/driver",
                 X + "/soc.qcom,ipc_router_modem_xprt/driver")
U = "unknown"
N = "not-observed"
B = ("bound",) * 3
R = ("registered",) * 3
H = (U,) * 3


def static():
    import inspect_mpss as audit
    cfg = "".join(f"CONFIG_{n}=y\n" for n in audit.BUILTIN) + 'CONFIG_EXTRA_FIRMWARE=""\n'
    tree = {"/soc": {}}
    for path, props in audit.NEED.items():
        tree[path] = {k: (v.to_bytes(4, "big") if isinstance(v, int) else
                          v.encode() + b"\0" if v else b"") for k, v in props.items()}
    clean = b"unrelated init"
    audit.check_config(cfg)
    audit.check_dt(tree)
    audit.check_ram(("init", "bin/ash"), clean)
    bad = [(audit.check_config, [cfg.replace("MSM_PIL=y", "MSM_PIL=m")]),
           (audit.check_config, [cfg.replace('=""', '="extra"')]),
           (audit.check_ram, [("a/modem.mdt",), clean]),
           (audit.check_ram, [("b/mba.b00",), clean]),
           (audit.check_ram, [("a/b/modem.b03",), clean]),
           (audit.check_ram, [("a/b/pm-service",), clean]),
           (audit.check_ram, [("init",), b"ueventd"]),
           (audit.check_ram, [("init",), b"/dev/subsys_modem"])]
    for node, key, value in [(audit.RTR, "qcom,default-peripheral", b"modem\0"),
                              (audit.XPRT, "qcom,pil-label", b"modem\0"),
                              (audit.XPRT, "qcom,xprt-remote", b"lpass\0"),
                              (audit.MSS, "qcom,is-not-loadable", b""),
                              (audit.EDGE, "label", b"dsps\0"),
                              (audit.WLAN, "status", b"disabled\0"),
                              ("/soc", "status", b"disabled\0")]:
        changed = copy.deepcopy(tree)
        changed[node][key] = value
        bad.append((audit.check_dt, [changed]))
    for fn, args in bad:
        try:
            fn(*args)
        except ValueError:
            continue
        raise AssertionError("accepted unexpected static change")
    print(f"PASS static baseline and {len(bad)} negative fixtures")


def endpoint(state, parent=BUS, who="modem", suffix="3"):
    p = parent + "/subsys" + suffix
    result = {p + "/name": who}
    if state is not None:
        result[p + "/state"] = state
    return result


def cases():
    yield "hidden", (), {}, H, U, U
    yield "empty", EMPTY, {}, R, N, N
    yield "wrong-edge", EMPTY + (G + "/86000000.qcom,glink-smem-native-xprt-adsp/driver",
                                X + "/soc.qcom,ipc_router_q6_xprt/driver"), endpoint("ONLINE", who="adsp"), R, N, N
    yield "online", BOUND, endpoint("ONLINE"), B, "online", N
    yield "offline", BOUND, endpoint("OFFLINE"), B, "offline", N
    yield "zero-state", BOUND, endpoint("OFFLINING"), B, "offlining-or-initial", N
    yield "masked-state", BOUND, endpoint(None), B, U, N
    yield "malformed", BOUND, endpoint("ONLINE-extra"), B, U, N
    yield "suffix", BOUND, endpoint("ONLINE", suffix="1z"), B, N, N
    yield "fallback", (), endpoint("ONLINE", PHYSICAL), H, "online", U
    yield "alias", BOUND, {**endpoint("ONLINE"), **endpoint("ONLINE", PHYSICAL)}, B, "online", N
    yield "race", BOUND, {**endpoint("OFFLINE"), **endpoint("ONLINE", PHYSICAL)}, B, "unstable", N
    yield "other-fw", EMPTY, {FW + "/adsp.mdt/loading": "private", FW + "/modem.b02x/loading": "private"}, R, N, N
    yield "no-loading", EMPTY + (FW + "/modem.mdt",), {}, R, N, N
    for firmware in ("modem.mdt", "modem.b02", "modem.b103", "mba.mbn", "mba.b00"):
        yield firmware, BOUND, {FW + "/" + firmware + "/loading": "private"}, B, N, "visible"
    yield "alt-fw", (), {PHYSICAL + "/firmware/modem.mdt/loading": "private"}, H, N, "visible"


def material():
    if SOURCE.count("S=/sys\n") != 1:
        raise ValueError("fixture redirect missing")
    for number, (name, dirs, files, drivers, state, fw) in enumerate(cases()):
        top = f"f{number}"
        script = SOURCE.replace("S=/sys\n", f"S=./{top}/sys\n")
        text = ("dipper.mpss.v1 pil=%s smem=%s ipcr=%s\n" % drivers
                + f"dipper.mpss.v1 modem={state} fw_fallback={fw} channel=unverified")
        code = 0 if state in ("online", "offline") else 2
        entries = {top: None}
        for rel, value in list(dict.fromkeys(dirs).items()) + list(files.items()):
            path = Path(top, rel)
            for parent in reversed(path.parents):
                if str(parent) != ".":
                    entries[parent.as_posix()] = None
            entries[path.as_posix()] = None if value is None else (value + "\n").encode("ascii")
        yield name, entries, script, code, text


def host():
    shell = shutil.which("sh")
    if not shell and os.name == "nt":
        shell = r"C:\Program Files\Git\bin\sh.exe"
    if not shell:
        raise SystemExit("need POSIX sh")
    count = 0
    for name, entries, script, code, expected in material():
        with tempfile.TemporaryDirectory(prefix="mpss-fixture-") as temp:
            for path, data in entries.items():
                p = Path(temp, path)
                if data is None:
                    p.mkdir(exist_ok=True)
                else:
                    p.write_bytes(data)
            r = subprocess.run([shell, "-s"], cwd=temp, text=True, capture_output=True,
                               input=script, timeout=5, check=False)
            if r.stderr or r.returncode != code or r.stdout.rstrip("\n") != expected:
                raise ValueError(f"host fixture failed: {name}")
        count += 1
    print(f"PASS {count} synthetic host snapshots")


def guest(args):
    sys.path.insert(0, str(ROOT.parent / "dipper-twrp-input"))
    import test_nodes_qemu as assets
    assets.verified(args.image.read_bytes(), assets.LINUX_SHA)
    archive = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(args.busybox_deb)])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        box = assets.verified(tar.extractfile("./usr/bin/busybox").read(), assets.BB_SHA)
    entries = {"bin": (0o40755, b"", 0, 0), "dev": (0o40755, b"", 0, 0),
               "dev/console": (0o20600, b"", 5, 1), "dev/null": (0o20666, b"", 1, 3),
               "bin/busybox": (0o100755, box, 0, 0), "bin/ash": (0o120777, b"busybox", 0, 0)}
    suite = ["cd /", "echo MPSS_BEGIN"]
    markers = ["MPSS_BEGIN"]
    for i, (_, paths, script, code, text) in enumerate(material()):
        for path, data in paths.items():
            entries[path] = (0o40755, b"", 0, 0) if data is None else (0o100444, data, 0, 0)
        entries[f"probe{i}"] = (0o100444, script.encode("ascii"), 0, 0)
        suite += [f'out=$(/bin/ash /probe{i} 2>&1)', "rc=$?",
                  f'if [ "$rc" = {code} ] && [ "$out" = {shlex.quote(text)} ]; then',
                  f"  echo MPSS_OK_{i}", "else", f"  echo MPSS_FAIL_{i}", "fi"]
        markers.append(f"MPSS_OK_{i}")
    markers.append("MPSS_END")
    suite += ["echo MPSS_END", "/bin/busybox poweroff -f"]
    entries["suite"] = (0o100444, ("\n".join(suite)+"\n").encode("ascii"), 0, 0)
    entries["TRAILER!!!"] = (0, b"", 0, 0)
    root = args.qemu_root.resolve()
    env = dict(os.environ, LD_LIBRARY_PATH=f"{root}/usr/lib/x86_64-linux-gnu:{root}/usr/lib")
    with tempfile.TemporaryDirectory(prefix="dipper-mpss-guest-") as tmp:
        cpio = Path(tmp) / "fixture.cpio.gz"
        cpio.write_bytes(assets.archive(entries))
        cmd = [str(root / "usr/bin/qemu-system-aarch64"), "-L", str(root / "usr/share/qemu"),
               "-machine", "virt", "-cpu", "cortex-a57", "-accel", "tcg", "-smp", "1", "-m", "128M",
               "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
               "-nic", "none", "-no-reboot", "-kernel", str(args.image.resolve()),
               "-initrd", str(cpio), "-append", "console=ttyAMA0 panic=-1 rdinit=/bin/ash -- /suite"]
        r = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, timeout=40,
                           stdin=subprocess.DEVNULL, check=False)
    got = [s for s in r.stdout.decode(errors="replace").splitlines() if s.startswith("MPSS_")]
    if r.returncode or got != markers:
        raise ValueError(f"guest mismatch rc={r.returncode}: {[s for s in got if s not in markers]}")
    print(f"PASS {len(markers)-2} isolated ARM64 BusyBox snapshots")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path)
    parser.add_argument("--busybox-deb", type=Path)
    parser.add_argument("--qemu-root", type=Path)
    args = parser.parse_args()
    static()
    host()
    if any(vars(args).values()):
        if not all(vars(args).values()):
            parser.error("supply all guest paths or none")
        guest(args)


if __name__ == "__main__":
    main()
