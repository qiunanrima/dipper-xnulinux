#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""XNU 8796: four IIG inputs and a kernel IOService.h consumer; no link or boot."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess as sp
import sys
import tempfile

XNU = "c54f35ca767986246321eb901baf8f5ff7923f6a"
TREE = "7416d31214cb8928ebf3a9941488cef5705b8fe7376510cd5e44d1f1a1f6c1bb"
AV = "9c9db0ade2de0c4bfb4f75525ea3e43be774d8a8"
PERL = "6094094c9e781efc7fe2e3428405b5ff4d5da27b85e5cf33554fb76d137b9ba5"
HEADERS = {"posix_availability": "452bff9ae32655a49b65802e29b21c67a546be1446553f908ef9850a694746bd",
           "symbol_aliasing": "58a4a8ec13cad0114fa5675d8c1c2fa04bae41a73905aef51a081571ed0b0e9a"}
FLAGS = ("-x c++ -std=gnu++1z -D__IIG=1 -DDRIVERKIT_PRIVATE=1 "
         "-DPRIVATE_WIFI_ONLY=1 -DXNU_PLATFORM_iPhoneOS").split()
DEV = Path("/Applications/Xcode_16.4.app/Contents/Developer")
# The parent is included as an .iig, not as a pre-generated .h. The markers
# below are non-LOCAL methods of the corresponding pinned source interfaces.
INTERFACES = {"OSObject": (b"SetDispatchQueue", b"CopyDispatchQueue"),
              "IOService": (b"RegisterService", b"CopyProperties"),
              "IOMemoryDescriptor": (b"CreateMapping", b"CreateSubMemoryDescriptor"),
              "IOMemoryMap": (b"_CopyState",)}
PROVIDER = "1b42afc57e8163582e1c0fcb9418f2a0f27a9ae999e918a5e6050c0519684573"
IO_DEFS = "2428c6bf8f3e15b2db648a0077bd0bb85b792817a53cbb79ccee70210c23a459"
IO_META = "d157200a4e0481e11d6b148a049da72ade3206a14c6b77e0c69661c78f2c00b8"
MIG_MAP = "68494f5c0be7c61f784c8b1f546028049080cf6e878eecb5658110035aff369b"
CONSUMER = b"""#include <IOKit/IOService.h>
static_assert(__is_base_of(IORegistryEntry, IOService));
static_assert(sizeof(IOService) && sizeof(IOMemoryDescriptor) && sizeof(IOMemoryMap));
extern "C" bool xnu_iig_consume(const IOService *service) {
    return service->isInactive();
}
"""

def check(ok):
    if not ok:
        raise ValueError

def verify(src):
    # Same relative path/NUL/binary SHA-256 pin as the PE compiler gate.
    paths = []
    check(src.is_dir() and re.fullmatch(r"[\w./+-]+", str(src), re.ASCII))
    for root, dirs, files in os.walk(src):
        if Path(root) == src and ".git" in dirs:
            dirs.remove(".git")
        check(not any((Path(root)/p).is_symlink() for p in dirs + files))
        paths.extend((Path(root)/p).relative_to(src) for p in files)
    check(len(paths) == 4995)
    digest = hashlib.sha256()
    for p in sorted(paths):
        check((src/p).is_file())
        digest.update(p.as_posix().encode() + b"\0" + hashlib.sha256((src/p).read_bytes()).digest())
    check(digest.hexdigest() == TREE)

def command(tool, src, work, sdk, name="OSObject"):
    # iokit/DriverKit/Makefile:6-7,61. No kernel C flags, no unpinned extra flags.
    check(name in INTERFACES)
    inc = [src/"iokit", src/"osfmk", src/"bsd", work/"obj/bsd", src/"EXTERNAL_HEADERS"]
    return [tool, "--def", src/"iokit/DriverKit"/(name + ".iig"), "--header", name + ".h",
            "--impl", name + ".iig.cpp", "--framework-name", "DriverKit", "--",
            *("-I" + str(p) for p in inc), "-isysroot", sdk, *FLAGS]

def check_outputs(work, name):
    check(name in INTERFACES)
    data = []
    for suffix in (".h", ".iig.cpp"):
        file = work/(name + suffix)
        check(not file.is_symlink() and file.is_file() and 0 < file.stat().st_size < 4*1024*1024)
        data.append(file.read_bytes())
        check(name.encode("ascii") in data[-1])
    check(data[0] != data[1] and all(t in data[1] for t in INTERFACES[name]))

def configuration(g, src, base, cc, local):
    print("IOKit: generating original DEVELOPMENT configuration", flush=True)
    host = shutil.which("cc") if local else cc
    check(host)
    g["prepare"](src, base, host, () if local else g["macos_host_flags"]())
    out = base/"generated/iokit"
    out.mkdir()
    inv = src/"iokit/conf"
    env = dict(os.environ, SRCROOT=str(src), OBJROOT=str(base/"obj"), SOURCE=str(inv))
    g["run"](["tcsh", "-f", src/"SETUP/config/doconf", "-verbose", "-c", "-cpu", "arm64",
              "-soc", "bcm2837", "-platform", "iPhoneOS", "-d", out, "-s", inv,
              "-m", src/"config", "DEVELOPMENT"], base, env=env)
    check(g["sha"]((out/"meta_features.h").read_bytes()) == IO_META)
    vectors = {}
    for part, digest in (("osfmk", g["CONFIG"]["osfmk"]), ("iokit", IO_DEFS)):
        mk = (base/"generated"/part/"Makefile").read_text()
        lines = re.findall(r"(?m)^export[ \t]+CONFIG_DEFINES[ \t]*=(.*)$", mk)
        check(len(lines) == 1)
        v = shlex.split(lines[0])
        check(g["sha"](b"".join(x.encode()+b"\0" for x in v)) == digest)
        check({"-DCONFIG_PMAP_PPL", "-DCONFIG_KERNEL_INTEGRITY", "-DCONFIG_SECURE_BSD_ROOT"} <= set(v))
        vectors[part] = v
    check(all(n + ".iig.cpo: DriverKit/" + n + ".iig.cpp" in mk for n in INTERFACES))
    print("IOKit: OSFMK + IOKit configuration pins PASS", flush=True)
    return vectors

def mach_headers(g, src, base, cc, mig, vector):
    # osfmk/mach/Makefile:284-301 exported headers, NOT the kernel IPC server rules.
    mach = src/"osfmk/mach"
    paths = re.findall(r"#include <mach/(\w+)\.h>", (mach/"mach_interface.h").read_text())
    names = sorted(n for n in paths if not (mach/(n+".h")).is_file())
    check(len(names) == len(set(names)) == 16 and sum(n.endswith("_server") for n in names) == 4)
    flags = ["-target", "arm64-apple-ios16.5", "-march=armv8-a", "-mkernel", "-nostdinc", "-D__MACH30__",
             *("-I"+str(src/d) for d in ("osfmk","bsd","libkern","EXTERNAL_HEADERS")),
             *("-DAPPLE -DKERNEL -DKERNEL_PRIVATE -DXNU_KERNEL_PRIVATE -DPRIVATE -D__MACHO__=1 "
               "-Dvolatile=__volatile -DXNU_KERN_EVENT_DATA_IS_VLA -DCURRENT_MACHINE_CONFIG_LC=bcm2837 "
               "-Darm64 -DARM64 -D__ARM64__ -DLP64 -DPAGE_SIZE_FIXED "
               "-DVM_KERNEL_LINK_ADDRESS=0xfffffff007004000").split(), *vector]
    out = base/"export/mach"
    out.mkdir()
    h = hashlib.sha256()
    total = 0
    for name in names:
        print("IOKit MIG: " + name, flush=True)
        stem = name.removesuffix("_server")
        pp = g["run"]([cc, *flags, "-x", "c", "-E", mach/(stem+".defs")], out)
        header = name+".h"
        g["run"]([mig, "-novouchers", "-user", "/dev/null", "-server", "/dev/null",
                  "-sheader", header if name != stem else "/dev/null",
                  "-header", header if name == stem else "/dev/null"], out, pp)
        p = out/header
        check(not p.is_symlink() and p.is_file() and 0 < p.stat().st_size < 4*1024*1024)
        raw = p.read_bytes()
        counts = re.findall(rb"#define\s+(\w+)_MSG_COUNT\s+(\d+)", raw)
        ids = re.findall(rb'\{\s*"(\w+)"\s*,\s*(\d+)\s*\}', raw)
        check(len(counts) == 1 and counts[0][0] == stem.encode() and ids)
        h.update(header.encode() + b"\0")
        for a, b in counts + ids:
            h.update(a + b"\0" + b + b"\0")
        total += len(ids)
    check({p.name for p in out.iterdir()} == {n+".h" for n in names})
    check(total == 257 and h.hexdigest() == MIG_MAP)
    print("IOKit: 16/16 MIG headers + 257 message IDs PASS", flush=True)
    return {out/(n+".h") for n in names}

def consume(src, work, clang, migcom):
    helper = Path(__file__).resolve().with_name("provider_gate.py")
    check(not helper.is_symlink() and hashlib.sha256(helper.read_bytes()).hexdigest() == PROVIDER)
    g = runpy.run_path(str(helper))
    check(g["REV"] == XNU and g["TREE"] == TREE)
    base = work/"consumer"
    base.mkdir()
    local = clang is not None
    try:
        if local:
            check(sys.platform.startswith("linux") and migcom)
            cc, mig = (p.resolve(strict=True) for p in (clang, migcom))
        else:
            check(migcom is None and sys.platform == "darwin")
            cc = g["apple"](DEV.parent.parent)
            mig = g["apple_mig"](cc)
        v = configuration(g, src, base, cc, local)
        mach = mach_headers(g, src, base, cc, mig, v["osfmk"])
        gen = base/"generated"
        inc = [base/"export", *(gen/n for n in ("iokit","osfmk","bsd","pexpert")),
               *(src/n for n in ("iokit","osfmk","libkern","bsd","pexpert",".","EXTERNAL_HEADERS","osfmk/libsa"))]
        flags = [*g["TARGET"], *g["FLAGS"], "-std=gnu++1z", "-fsized-deallocation", "-fapple-kext",
                 "-DDRIVER_PRIVATE", "-DIOKIT_KERNEL_PRIVATE", "-DDRIVERKIT_PRIVATE=1", "-DIOMATCHDEBUG=1",
                 "-DIOALLOCDEBUG=1", "-DPRIVATE_WIFI_ONLY=1", "-DIOASSERT=1", *v["iokit"],
                 *("-I"+str(d) for d in inc), "-include", gen/"iokit/meta_features.h", "-x", "c++"]
        required = {src/"iokit/IOKit/IOService.h", src/"iokit/IOKit/IOMemoryDescriptor.h",
                    src/"libkern/libkern/c++/OSObject.h", *mach}
        if local:
            # -MG is ONLY a list of missing files, never a compile or a substitute header.
            d = g["run"]([cc,*flags,"-M","-MG","-MT","input","-"],base,CONSUMER)
            deps = {Path(x) for x in d.decode().split() if x.endswith(".h")}
            check(required <= deps and {p for p in deps if not p.is_absolute()} ==
                  {Path("DriverKit")/(n+".h") for n in INTERFACES})
            print("IOKit: unresolved inputs exactly 4 DriverKit headers; consumer compile NOT TESTED")
            return
        dest = base/"export/DriverKit"
        dest.mkdir()
        for name in INTERFACES:
            check_outputs(work, name)
            header = name+".h"
            shutil.copyfile(work/header, dest/header)
            required.add(dest/header)
        print("IOKit: compiling original IOService.h consumer (plain ARM64)", flush=True)
        obj, dep = base/"consumer.o", base/"consumer.d"
        result = sp.run([cc,*flags,"-MD","-MF",dep,"-MT","input","-c","-","-o",obj],
                        cwd=base,input=CONSUMER,capture_output=True,timeout=40)
        if result.returncode:
            # Report the first failing public header and line, not environment data or paths.
            m = re.search(rb"([\w.+-]+\.(?:h|hpp)):(\d+):\d+: (?:fatal )?error:", result.stderr)
            if m:
                print("IOKit: first error in " + b":".join(m.groups()).decode("ascii"), flush=True)
            m = re.search(rb"fatal error: '([A-Za-z0-9_+./-]+\.h)' file not found", result.stderr)
            if m:
                print("IOKit: needs " + Path(m[1].decode()).name, flush=True)
            raise ValueError
        check(required <= {Path(x) for x in dep.read_text().split() if x.endswith(".h")})
        print("IOKit: verifying Mach-O + real IOService::isInactive import", flush=True)
        defs, refs = g["object_sets"](obj)
        check(b"_xnu_iig_consume" in defs and b"__ZNK9IOService10isInactiveEv" in refs)
        check(g["sections"](obj).get(b"__text", 0) > 0)
        print("IOKit: PASS (ARM64 IOService.h consumer object; no implementation build, link or boot)")
    except g["Failure"] as exc:
        raise ValueError from exc

def exercise(src, av, clang, work, migcom=None):
    env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL="C", HOME=str(work), TMPDIR=str(work))
    def run(*args):
        return sp.run(args, cwd=work, env=env, input=b"", stdout=sp.PIPE, stderr=sp.DEVNULL,
                      check=True, timeout=30).stdout.decode("utf-8").strip()
    print("IIG: verifying XNU and AvailabilityVersions pins", flush=True)
    verify(src)
    check(not av.is_symlink() and av.is_file() and av.stat().st_size == 7432)
    raw = av.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == PERL)
    # A tool-only staging prefix for make_symbol_aliasing.sh, NEVER a compiler SDK.
    prefix = work/"AvailabilityVersions"
    pl = prefix/"usr/local/libexec/availability.pl"
    pl.parent.mkdir(parents=True)
    pl.write_bytes(raw)
    pl.chmod(0o700)
    here = work/"obj/bsd/sys"
    here.mkdir(parents=True)
    for name, digest in HEADERS.items():
        print("IIG: generating BSD " + name, flush=True)
        dest = here/("_" + name + ".h")
        run("/bin/bash", src/("bsd/sys/make_" + name + ".sh"),
            *([prefix] if name == "symbol_aliasing" else []), dest)
        check(hashlib.sha256(dest.read_bytes()).hexdigest() == digest)
    print("IIG: BSD setup headers PASS (2/2)", flush=True)
    if clang:
        # Local diagnostic ONLY: use Clang builtin headers, no Darwin SDK or host libc.
        if sys.platform.startswith("linux") and "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
        public = sorted(p for p in (src/"iokit/DriverKit").glob("*.iig")
                        if p.name not in {"IOEventLink.iig", "IOWorkGroup.iig"})
        check(len(public) == 15)
        cmd = command(None, src, work, None)
        inc = cmd[cmd.index("--")+1:cmd.index("-isysroot")]
        for p in public:
            print("IIG syntax: " + p.name, flush=True)
            dep = run(clang.resolve(strict=True), "-target", "arm64-apple-ios16.5",
                      "-nostdlibinc", "-nostdinc++", *inc, *FLAGS, "-fsyntax-only",
                      "-Werror", "-MD", "-MF", "-", "-MT", "input", p).split()
            expected = [p, src/"iokit/DriverKit/OSObject.iig", src/"osfmk/mach/arm/vm_types.h",
                        *(here/("_" + name + ".h") for name in HEADERS)]
            check(dep[:1] == ["input:"] and all(str(f) in dep for f in expected))
            if p.stem in INTERFACES:
                check({f for f in dep if f.endswith(".iig")} == {str(p), str(p.with_name("OSObject.iig"))})
                print("IIG input closure: " + p.stem + " PASS", flush=True)
        print("IIG public input syntax: PASS (15/15); Apple iig generation: NOT TESTED")
        if migcom:
            consume(src, work, clang, migcom)
        return
    print("IIG: Xcode 16.4 selection", flush=True)
    check(sys.platform == "darwin" and DEV.resolve(strict=True) == DEV)
    env["DEVELOPER_DIR"] = str(DEV)
    check(run("/usr/bin/xcodebuild", "-version") == "Xcode 16.4\nBuild version 16F6")
    print("IIG: public iPhoneOS SDK lookup", flush=True)
    sdk = Path(run("/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path")).resolve(strict=True)
    check(sdk.is_dir() and sdk.parent == DEV/"Platforms/iPhoneOS.platform/Developer/SDKs"
          and re.fullmatch(r"iPhoneOS(?:[0-9]+(?:\.[0-9]+)*)?\.sdk", sdk.name))
    print("IIG: tool lookup and signature", flush=True)
    tool = Path(run("/usr/bin/xcrun", "--sdk", sdk, "--find", "iig")).resolve(strict=True)
    check(DEV in tool.parents and tool.name == "iig" and tool.is_file())
    run("/usr/bin/codesign", "--verify", "--strict", "-R=anchor apple", tool)
    for name in INTERFACES:
        print("IIG: generating " + name, flush=True)
        run(*command(tool, src, work, sdk, name))
        print("IIG: checking " + name + " header and implementation", flush=True)
        check_outputs(work, name)
        print("IIG: PASS (" + name + " generation only; no build, link or boot)", flush=True)
    print("IIG: PASS (4/4 generated; consumer separate)", flush=True)
    consume(src, work, None, None)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--xnu", required=True, type=Path)
    p.add_argument("--availability-pl", required=True, type=Path)
    p.add_argument("--migcom", type=Path, help="Linux preflight only: bootstrap_cmds-129 migcom")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight-only", metavar="CLANG", type=Path)
    mode.add_argument("--apple", action="store_true")
    a = p.parse_args()
    if a.apple and a.migcom:
        p.error("--migcom is Linux preflight only")
    try:
        with tempfile.TemporaryDirectory(prefix="xnu-iig-", dir="/tmp") as d:
            exercise(a.xnu.resolve(strict=True), a.availability_pl, a.preflight_only, Path(d).resolve(), a.migcom)
        return 0
    except (ValueError, OSError, RuntimeError, sp.SubprocessError):
        print("IIG: FAIL at preceding stage")
        return 1

if __name__ == "__main__":
    sys.exit(main())
