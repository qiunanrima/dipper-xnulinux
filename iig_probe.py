#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Opt-in XNU 8796 OSObject + IOService IIG generation; no network or SDK edits."""
import argparse
import hashlib
import os
from pathlib import Path
import re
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
              "IOService": (b"RegisterService", b"CopyProperties")}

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

def exercise(src, av, clang, work):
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
    print("IIG: PASS (2/2 generated; compile, link and boot NOT TESTED)")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--xnu", required=True, type=Path)
    p.add_argument("--availability-pl", required=True, type=Path)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight-only", metavar="CLANG", type=Path)
    mode.add_argument("--apple", action="store_true")
    a = p.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="xnu-iig-", dir="/tmp") as d:
            exercise(a.xnu.resolve(strict=True), a.availability_pl, a.preflight_only, Path(d).resolve())
        return 0
    except (ValueError, OSError, RuntimeError, sp.SubprocessError):
        print("IIG: FAIL at preceding stage")
        return 1

if __name__ == "__main__":
    sys.exit(main())
