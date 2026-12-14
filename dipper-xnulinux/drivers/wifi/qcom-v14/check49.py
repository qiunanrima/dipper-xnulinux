#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline Mi8 Kbuild subtree proof. No download, device, firmware or full kernel target."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TAR_SHA = "fe138f99d9a9f9a9419ba72bf1e733f07574f2bf084688a4251e650cdedd5dca"
PATCH_SHA = "24008afeb916c5e014367bc8c85fcc5db9d76718bb85ce88003453464f867fcb"
TOOLS_SHA = "cd1abb404de741db146b02e0429c11048d97861c25373fb25fd6b81b8e2c9ce2"
BC_SHA = "9f396ad00dff938ecfb98613b2802a7fbfa6e76024e931df3e50df872e8a263c"
CFG_SHA = "9dd16a6a58b97bc33d169fb61cd2abb56a8c069a71e7d90652908f1a83c1143e"
PATCH = HERE / "0001-dipper-mpss-passive.patch"
LOCK = HERE / "toolchain.json"
WATCH = "XNL49_MPSS_WATCH"
Q = Path("drivers/soc/qcom")
OBJ = ("peripheral-loader.o", "subsystem_notif.o", "subsystem_restart.o")
NEW = "xnl49_mpss_watch.o"
PATTERNS = (
    "*/Kconfig*", "*/Kbuild*", "*/Makefile*", "*/arch/arm64/*",
    "*/arch/arm/include/*", "*/include/*", "*/scripts/*",
    "*/drivers/soc/qcom/*", "*/kernel/bounds.c", "*/kernel/time/timeconst.bc",
    "*/tools/build/*", "*/lib/vdso/*", "*/arch/x86/entry/syscalls/*.tbl",
    "*/arch/arm/vdso/*", "*/arch/arm/tools/*",
    "*/mm/*.h", "*/drivers/staging/android/*.h",
    "*/lib/vsprintf.c", "*/lib/*.h", "*/kernel/locking/*", "*/drivers/misc/qseecom_kernel.h",
    "*/drivers/base/firmware_class.c", "*/drivers/base/*.h",
)
FLAGS = ("ARCH=arm64", "LLVM=1", "LLVM_IAS=1", "CLANG_TRIPLE=aarch64-linux-gnu-",
         "CLANG_TRIPLE_ARM32=arm-linux-gnueabi-", "CROSS_COMPILE=aarch64-linux-",
         "CROSS_COMPILE_ARM32=arm-linux-gnueabi-", "KCFLAGS=-g0", "KAFLAGS=-g0",
         "HOSTCFLAGS=-Wall -Wmissing-prototypes -Wstrict-prototypes -O2 "
         "-fomit-frame-pointer -std=gnu89 -fcommon")


def check(value, why):
    if not value:
        raise ValueError(why)


def digest(p):
    check(p.is_file(), "not a regular file: " + p.name)
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def run(*args, cwd=None, data=None):
    p = subprocess.run(args, cwd=cwd, input=data, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    if p.returncode:
        sys.stderr.write(p.stderr[-1800:])
        raise RuntimeError(f"{args[0]} failed ({p.returncode})")
    if p.stderr:
        sys.stderr.write(p.stderr[-1000:])
    return p.stdout


def pin_tools(t, bc, tmp):
    check(digest(LOCK) == TOOLS_SHA, "different toolchain manifest")
    check(digest(bc) == BC_SHA and bc.name == "bc", "different bc")
    # Do not add a whole foreign binutils toolchain to PATH just to use bc.
    bindir = tmp / "bc-only"
    bindir.mkdir()
    (bindir / "bc").symlink_to(bc)
    bins = [t / "llvm/usr/lib/llvm-19/bin", t / "gcc-7.5.0-nolibc/aarch64-linux/bin",
            t / "gcc-7.5.0-nolibc/arm-linux-gnueabi/bin", bindir,
            Path("/usr/bin"), Path("/bin")]
    os.environ.clear()
    os.environ.update(PATH=os.pathsep.join(map(str, bins)),
                      LD_LIBRARY_PATH=str(t / "llvm/usr/lib/x86_64-linux-gnu"),
                      KBUILD_BUILD_TIMESTAMP="2026-01-01 00:00:00 +0000",
                      KBUILD_BUILD_VERSION="1", KBUILD_BUILD_USER="review",
                      KBUILD_BUILD_HOST="local", HOME=str(tmp), TMPDIR=str(tmp),
                      GIT_CONFIG_NOSYSTEM="1", LC_ALL="C", TZ="UTC")
    tools = json.loads(LOCK.read_text())["isolated_executables"]
    for name, meta in tools.items():
        file = Path(shutil.which(name) or ".").resolve()
        check(t in file.parents and digest(file) == meta["sha256"], "different tool: " + name)
        check(meta["version"] in run(name, "--version"), "wrong version: " + name)
    check(Path(shutil.which("bc")).resolve() == bc, "wrong bc")
    print("PASS pinned Clang/LLD 19.1.7, GCC 7.5 helpers, bc 1.07.1", flush=True)



TRIM_SHA = "da0cb8f25f33063ac6e8b0a26dcd9292358f4051f2b50d5cc188b22f4e661148"
HOST = {
    "Kconfig": "a393c9c2e411c85bc303a62574ef2348db51b4d2fe780b6ef56b02e6fdb60a0a",
    "Makefile": "dfcd95eca39e46c3d22138e3451b1f205403536491c17b3e8248f4859e1f2b9c",
    "xnl49_host.c": "e306d76920ae7241dab0b8a3c743319635748e054f074f9fefc3419e5e84f776",
    "xnl49_host.h": "ccdc1f0be7caafcc79c9875fbd78e75cdee558433b19b90cc8a87c08e0436f85",
}
PROVIDERS = {
    "drivers/base/firmware_class.o": {"request_firmware", "request_firmware_into_buf"},
    "lib/vsprintf.o": {"scnprintf"},
    "kernel/locking/spinlock.o": {"_raw_spin_lock_irqsave", "_raw_spin_unlock_irqrestore"},
    "arch/arm64/lib/strcmp.o": {"strcmp"},
}
REQUIRED = set(("pil-q6v5-mss.o pil-q6v5.o pil-msa.o msm_smem.o glink.o "
                "glink_smem_native_xprt.o ipc_router_glink_xprt.o icnss.o "
                "wlan_firmware_service_v01.o").split())


def stage_trim(k, o, trim, host):
    import zipfile
    check(digest(trim) == TRIM_SHA, "wrong AOA config source archive")
    with zipfile.ZipFile(trim) as z:
        cfg = z.read("lineage-4.9.337-dipper-aoa-trim/kernel.config")
    check(hashlib.sha256(cfg).hexdigest() == CFG_SHA, "not the matched v14 config")
    # Retain the stock Linux-only, previously enabled clock/console self-check.
    # Never add or execute external payloads. No new Kconfig option enabled here.
    d = k / "drivers/xnl49"
    d.mkdir()
    for name, h in HOST.items():
        check(not (host/name).is_symlink() and digest(host/name) == h, "wrong host input")
        shutil.copyfile(host/name, d/name)
    for n, line in (("Kconfig", 'source "drivers/xnl49/Kconfig"'),
                    ("Makefile", "obj-$(CONFIG_XNL49_HOST_PROBE) += xnl49/")):
        f = k / "drivers" / n
        check(not f.is_symlink() and line not in f.read_text(), "tree already staged")
        f.write_text(f.read_text().rstrip("\n") + "\n\n" + line + "\n")
    with (o / ".config").open("xb") as f:
        f.write(cfg)


def acquire(root, archive):
    check(digest(archive) == TAR_SHA and digest(PATCH) == PATCH_SHA, "source or patch differs")
    k = root / "linux"
    o = root / "out"
    k.mkdir()
    o.mkdir()
    run("tar", "--no-same-owner", "--no-same-permissions", "-xzf", archive,
        "--strip-components=1", "-C", k, "--wildcards", *PATTERNS)
    check(not (k / ".config").exists() and not (k / ".git").exists(), "unexpected source state")
    for n in OBJ:
        shutil.copyfile((k / Q / n).with_suffix(".c"), (root / n).with_suffix(".c"))
    return k, o


def build(root, archive, trim, host):
    k, o = acquire(root, archive)
    stage_trim(k, o, trim, host)
    def make(*targets):
        run("make", "-s", "-j3", "-C", k, "O=" + str(o), *FLAGS, *targets, cwd=o)

    def stage(name):
        active = name == "enabled"
        expect = OBJ + ((NEW,) if active else ())
        p = root / name
        p.mkdir()
        make("olddefconfig")
        if name == "stock":
            check(digest(o / ".config") == CFG_SHA, "stock config drift")
        shutil.copyfile(o / ".config", p / "config")
        # Drop only these temporary outputs. A requested .o alone is not proof of obj-y.
        for n in (*OBJ, NEW):
            (o / Q / n).unlink(missing_ok=True)
        make("drivers/soc/qcom/", "drivers/xnl49/", *PROVIDERS)
        check(digest(o / ".config") == digest(p / "config"), "configuration changed")
        check((o / "include/config/kernel.release").read_text().strip() == "4.9.337-perf",
              "wrong kernel release")
        check(not any((o / n).exists() for n in ("vmlinux", "arch/arm64/boot/Image",
              "arch/arm64/boot/Image.gz", "arch/arm64/boot/Image.gz-dtb")), "unexpected kernel")
        chk = ("include include/config/auto.conf\ninclude " + str(k / Q / "Makefile") +
               "\n.PHONY: display\n" + "display:\n\t@printf '%s\\n' '$(obj-y)'\n")
        members = run("make", "-sf", "-", "display", data=chk, cwd=o).split()
        check(all(members.count(x) == 1 for x in OBJ) and members.count(NEW) == int(active),
              "wrong Kbuild obj-y membership")
        linked = (o / Q / ".built-in.o.cmd").read_text().splitlines()[0].split()
        marker = str(Q / "built-in.o")
        check("ld.lld" in linked and "-r" in linked and "-o" in linked, "unexpected linker")
        check(linked[linked.index("-o") + 1] == marker, "wrong subtree target")
        targets = linked[linked.index("-o") + 2:]
        check(all(t.startswith(str(Q) + "/") and t.endswith(".o") and ".." not in t
                  for t in targets), "non-subtree input")
        check(set(str(Q / n) for n in (set(expect) | REQUIRED)) <= set(targets)
              and targets.count(str(Q / NEW)) == int(active), "actual subtree membership")
        check((o / Q / NEW).is_file() == active, "unexpected stale observer")
        # Record only relative target names, never build directories or command lines.
        (p / "members").write_text("\n".join(targets) + "\n")
        (p / "member-digests").write_text("".join(digest(o / t) + " " + t + "\n" for t in targets))
        shutil.copyfile(o / Q / "built-in.o", p / "qcom.o")
        shutil.copyfile(o / "drivers/xnl49/built-in.o", p / "host.o")
        for provider in PROVIDERS:
            shutil.copyfile(o / provider, p / Path(provider).name)
        run("ld.lld", "-r", "-o", p / "qcom_providers.o",
            p / "qcom.o", *(p / Path(t).name for t in PROVIDERS))
        print("PASS", name, "linked QCOM inputs:", len(targets), flush=True)
        for n in expect:
            command = (o / Q / ("." + n + ".cmd")).read_text().splitlines()[0].split()
            check({"clang", "--target=aarch64-linux-gnu", "-Werror", "-g0"} <= set(command)
                  and not any(x.startswith("-Wno-error") for x in command),
                  "incorrect warning policy or target")
            shutil.copyfile(o / Q / n, p / n)
        run("ld.lld", "-r", "-o", p / "merge.o", *(p / n for n in expect))
        print("PASS", name, len(expect), "ARM64 targets and obj-y, partial link", flush=True)

    stage("stock")
    run("git", "apply", "--check", "--whitespace=error-all", PATCH, cwd=k)
    run("git", "apply", "--whitespace=error-all", PATCH, cwd=k)
    stage("default")
    run(k / "scripts/config", "--file", o / ".config", "-e", WATCH, cwd=k)
    stage("enabled")
    run(k / "scripts/config", "--file", o / ".config", "-d", WATCH, cwd=k)
    stage("back_off")
    run("git", "apply", "--reverse", "--check", "--whitespace=error-all", PATCH, cwd=k)
    return k


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", type=Path, required=True, help="pinned local Lineage tar.gz")
    ap.add_argument("--tools", type=Path, required=True, help="isolated C33D tool directory")
    ap.add_argument("--bc", type=Path, required=True, help="pinned local bc executable")
    ap.add_argument("--record", type=Path, help="new local result JSON rather than checking supplied result")
    ap.add_argument("--trim", type=Path, required=True, help="verified source-config ZIP only")
    ap.add_argument("--host", type=Path, required=True, help="matching Linux-only host source directory")
    ap.add_argument("--c35p-config", type=Path, help="optional OTHER historical C35P back-off .config")
    ap.add_argument("--c35p-map", type=Path, help="optional corresponding historical System.map")
    opt = ap.parse_args()
    check(bool(opt.c35p_config) == bool(opt.c35p_map), "both C35P paths required")
    os.umask(0o077)
    # Only code from this package and the pinned source is used. No real working tree.
    sys.path.insert(0, str(HERE))
    from audit49 import audit
    with tempfile.TemporaryDirectory(prefix=".mi8-mpss-", dir=Path.cwd()) as tmp:
        root = Path(tmp).resolve()
        check(all(str(p).isascii() and not set(str(p)).intersection(" \t\n:#$%")
                  for p in (root, opt.tools.resolve())), "need plain local paths")
        pin_tools(opt.tools.resolve(), opt.bc.resolve(), root)
        k = build(root, opt.source.resolve(), opt.trim.resolve(), opt.host.resolve())
        from tree14 import stable_result
        result = stable_result(root, audit(root, k))
        if opt.c35p_config:
            from contrast import compare
            expected = json.loads((HERE/"contrast.json").read_text())
            check(compare(root, opt.c35p_config, opt.c35p_map) == expected, "other map drift")
            print("PASS optional C35P back-off name comparison (different config)")
    if opt.record:
        with opt.record.open("x", encoding="utf-8") as out:
            out.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
    else:
        check(result == json.loads((HERE / "result.json").read_text()), "evidence drift")
    print("PASS local v14 configuration QCOM partial link only; MPSS, WLFW, Wi-Fi and hardware remain untested")


if __name__ == "__main__":
    main()
