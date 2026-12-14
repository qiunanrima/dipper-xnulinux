#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline Mi8 object-only Kbuild proof. No download, device, firmware or kernel build target."""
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
CFG_SHA = "27b2a44c9a9309b89ec2bb7757dba44f860e50738ba12e245db4017b1668249a"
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


def build(root, archive):
    k, o = acquire(root, archive)
    def make(*targets):
        run("make", "-s", "-j2", "-C", k, "O=" + str(o), *FLAGS, *targets, cwd=o)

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
        make(*(Q / n for n in expect))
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
        check(set(x.name for x in (o / Q).glob("*.o")) == set(expect), "unexpected target objects")
        for n in expect:
            command = (o / Q / ("." + n + ".cmd")).read_text().splitlines()[0].split()
            check({"clang", "--target=aarch64-linux-gnu", "-Werror", "-g0"} <= set(command)
                  and not any(x.startswith("-Wno-error") for x in command),
                  "incorrect warning policy or target")
            shutil.copyfile(o / Q / n, p / n)
        run("ld.lld", "-r", "-o", p / "merge.o", *(p / n for n in expect))
        print("PASS", name, len(expect), "ARM64 targets and obj-y, partial link", flush=True)

    c = k / "arch/arm64/configs/vendor/xiaomi"
    run("sh", k / "scripts/kconfig/merge_config.sh", "-m",
        c / "mi845_defconfig", c / "dipper.config", cwd=o)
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
    opt = ap.parse_args()
    os.umask(0o077)
    # Only code from this package and the pinned source is used. No real working tree.
    sys.path.insert(0, str(HERE))
    from audit49 import audit
    with tempfile.TemporaryDirectory(prefix=".mi8-mpss-", dir=Path.cwd()) as tmp:
        root = Path(tmp).resolve()
        check(all(str(p).isascii() and not set(str(p)).intersection(" \t\n:#$%")
                  for p in (root, opt.tools.resolve())), "need plain local paths")
        pin_tools(opt.tools.resolve(), opt.bc.resolve(), root)
        k = build(root, opt.source.resolve())
        result = audit(root, k)
    if opt.record:
        with opt.record.open("x", encoding="utf-8") as out:
            out.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
    else:
        check(result == json.loads((HERE / "result.json").read_text()), "evidence drift")
    print("PASS local object audit only; MPSS, WLFW, Wi-Fi and hardware remain untested")


if __name__ == "__main__":
    main()
