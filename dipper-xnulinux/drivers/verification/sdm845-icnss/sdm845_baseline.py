#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Dipper 4.9 audio Kbuild: an offline *baseline*, not a v3 provenance claim.
Usage: python3 -IB sdm845_baseline.py --self-test
Linux, from a new non-repo directory:
  python3 -IB sdm845_baseline.py --wifi WIFI_ZIP --source LINEAGE_TAR_GZ \
      --trim AOA_ZIP --host HOST_DIR --tools C33D_DIR --bc PATH_TO_BC
All inputs are local, fixed by the accepted 98c3255a source receipt. No device,
network, firmware, image, module, QCOM, host-driver or whole-kernel targets.
The generated .cmd contains local filenames: keep it private.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

WIFI = "98c3255acf072e94a79ca361e42e1ae69ee4208bca2608efd6c2ea5e0ebca24b"
SOURCE = "fe138f99d9a9f9a9419ba72bf1e733f07574f2bf084688a4251e650cdedd5dca"
CONFIG = "9dd16a6a58b97bc33d169fb61cd2abb56a8c069a71e7d90652908f1a83c1143e"
T = "techpack/audio/asoc/sdm845.o"
CMD = "techpack/audio/asoc/.sdm845.o.cmd"
CONF = "techpack/audio/config/sdm845auto.conf"
FORCE = "techpack/audio/config/sdm845autoconf.h"
SOURCE_FILES = (T[:-1]+"c", CONF, FORCE, "techpack/audio/Makefile", "techpack/audio/asoc/Makefile")
# Direct %.o Kbuild recurses straight into asoc/, skipping the parent directory.
# Include the actual vendor rules from the temporary tree; reset parent members.
SHIM = """include $(srctree)/techpack/audio/Makefile
obj-y :=
obj-m :=
include $(srctree)/techpack/audio/asoc/Makefile
ifneq ($(filter snd-soc-sdm845.o,$(obj-y)),snd-soc-sdm845.o)
$(error SDM845 machine driver not selected by vendor audio config)
endif
ifneq ($(strip $(snd-soc-sdm845-objs)),sdm845.o)
$(error Unexpected composite driver members)
endif
"""
def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for data in iter(lambda: f.read(1<<20), b""):
            h.update(data)
    return h.hexdigest()

def verify(command, obj, undefined):
    require(len(obj)>=64 and obj[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<HH",obj,16) == (1,183), "not ELF64 LE AArch64 ET_REL")
    line = command.splitlines()[0]
    require("--target=aarch64-linux-gnu" in line.split() and
            "snd_soc_sdm845" in line and " -g0 " in " "+line+" ", "wrong compile target or flags")
    require(re.search(r"(?:^|\s)-include\s+\S*"+re.escape(FORCE)+r"(?:\s|$)",line), "missing forced audio header")
    for suffix in ("techpack/audio/include/uapi","techpack/audio/include"):
        require(any(x.startswith("-I") and x.endswith(suffix) for x in line.split()), "missing "+suffix)
    require(b"qcom,sdm845-asoc-snd-tavil\x00" in obj, "missing Tavil match table")
    require("devm_snd_soc_register_card" in undefined, "missing registration reference")

def test():
    # Validate guards only. This never fabricates a passing build report.
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HH",hdr,16,1,183)
    obj = bytes(hdr)+b"qcom,sdm845-asoc-snd-tavil\x00"
    cmd = ("clang --target=aarch64-linux-gnu -g0 -DKBUILD_MODNAME=snd_soc_sdm845 "
           "-I/src/techpack/audio/include/uapi -I/src/techpack/audio/include -include /src/"+FORCE)
    sym = {"devm_snd_soc_register_card"}
    verify(cmd,obj,sym)
    rejected = 0
    for c,b,u in [(cmd,obj[:64],sym),(cmd,obj[1:],sym),(cmd,obj,set())]+[
            (cmd.replace(x,"BAD"),obj,sym) for x in (FORCE,"--target=aarch64-linux-gnu",
            "techpack/audio/include/uapi","-I/src/techpack/audio/include ","snd_soc_sdm845","-g0")]:
        try:
            verify(c,b,u)
        except ValueError:
            rejected += 1
        else:
            raise RuntimeError("acceptance guard did not reject bad fixture")
    if shutil.which("make"):
        for chosen,member,ok in (("y","sdm845.o",True),("n","sdm845.o",False),("y","other.o",False)):
            parent = "obj-y += asoc/\nCONFIG_SND_SOC_MACHINE_SDM845="+chosen
            child = "snd-soc-sdm845-objs := "+member+"\nobj-$(CONFIG_SND_SOC_MACHINE_SDM845) += snd-soc-sdm845.o"
            data = SHIM.replace("include $(srctree)/techpack/audio/Makefile",parent).replace(
                "include $(srctree)/techpack/audio/asoc/Makefile",child)
            p = subprocess.run(["make","-rn","-f","/dev/null","--eval="+data+"\ncheck:\n\t@:\n","check"],text=True,
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":"/usr/bin:/bin"})
            require((p.returncode==0)==ok and (ok or "not selected" in p.stderr or "Unexpected composite" in p.stderr),"Kbuild fixture mismatch")
        print("GNU Make gate: 1 selected, 2 refused")
    print("SYNTHETIC ONLY: 1 accepted guard fixture,",rejected,"rejected; no kernel build")

def build(args):
    require(platform.system()=="Linux" and platform.machine()=="x86_64","Linux x86-64 required")
    cwd = Path.cwd().resolve()
    require(not any((d/".git").exists() for d in (cwd,*cwd.parents)), "use an isolated non-repository cwd")
    require(not any(p.is_dir() and (p==cwd or p in cwd.parents) for p in (args.host,args.tools)),"keep outputs separate from inputs")
    require(not (cwd/"sdm845-receipt").exists(), "receipt already exists")
    require(sha(args.wifi)==WIFI and sha(args.source)==SOURCE, "Wi-Fi archive or Lineage tarball mismatch")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix=".mi8-audio-",dir=cwd) as tmp:
        root = Path(tmp)
        require(all(re.fullmatch(r"[/A-Za-z0-9._+-]+",str(p)) for p in (root,args.tools)),"plain paths needed")
        with zipfile.ZipFile(args.wifi) as z:
            for name in ("check49.py","toolchain.json"):
                (root/name).write_bytes(z.read(name))
        spec = importlib.util.spec_from_file_location("check49",root/"check49.py")
        k = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(k)
        require(k.TAR_SHA==SOURCE and k.CFG_SHA==CONFIG,"input pin drift")
        require(sha(args.trim)==k.TRIM_SHA and all(sha(args.host/n)==h for n,h in k.HOST.items()),"trim/host mismatch")
        k.pin_tools(args.tools,args.bc,root)
        src,out = root/"linux",root/"out"
        src.mkdir()
        out.mkdir()
        patterns = tuple(x for x in k.PATTERNS if x!="*/drivers/soc/qcom/*") + (
            "*/techpack/audio/*.h","*/techpack/audio/asoc/sdm845.c","*/techpack/audio/config/sdm845auto.conf")
        k.run("tar","--no-same-owner","--no-same-permissions","-xzf",args.source,
              "--strip-components=1","-C",src,"--wildcards",*patterns)
        k.stage_trim(src,out,args.trim,args.host)
        src_hashes = {n:sha(src/n) for n in SOURCE_FILES}
        shim = src/"techpack/audio/asoc/Kbuild"
        with shim.open("x") as f:
            f.write(SHIM)
        for target in ("olddefconfig",T):
            k.run("make","-j2","-s","-C",src,"O="+str(out),*k.FLAGS,target,cwd=out)
            require(sha(out/".config")==CONFIG,"config drift after "+target)
        require((out/"include/config/kernel.release").read_text().strip()=="4.9.337-perf","wrong release")
        require(all(sha(src/n)==v for n,v in src_hashes.items()), "vendor audio input changed")
        require([p.relative_to(out).as_posix() for p in (out/"techpack").rglob("*.o")]==[T],"unexpected audio objects")
        require(not (out/"vmlinux").exists() and not list((out/"arch/arm64/boot").glob("Image*")) and
                not list(out.rglob("*.ko")),"unexpected image or module")
        undefined = {l.split()[-1] for l in k.run("llvm-nm","-u",out/T).splitlines() if l.strip()}
        verify((out/CMD).read_text(),(out/T).read_bytes(),undefined)
        receipt = dict(scope="Baseline only: AArch64 ET_REL; not historical v3, linked kernel, card registration or playback.",
            wifi_receipt=WIFI,source=SOURCE,config=CONFIG,tool_manifest=sha(root/"toolchain.json"),
            host=k.HOST,audio_sources=src_hashes,isolated_kbuild_shim=sha(shim),target=T,flags=list(k.FLAGS),
            object_sha256=sha(out/T),command_sha256=sha(out/CMD),unresolved=sorted(undefined))
        dest = cwd/"sdm845-receipt"
        dest.mkdir()
        for path in (out/T,out/CMD,shim):
            shutil.copyfile(path,dest/path.name)
        require(sha(dest/"sdm845.o")==receipt["object_sha256"],"receipt copy mismatch")
        (dest/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("BASELINE OBJECT ONLY:",receipt["object_sha256"],"undefined names:",len(undefined))
if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    keys = ("wifi","source","trim","host","tools","bc")
    for key in keys:
        parser.add_argument("--"+key,type=Path)
    args = parser.parse_args()
    if args.self_test:
        test()
    else:
        for key in keys:
            p = getattr(args,key)
            if p is None: parser.error("missing --"+key)
            setattr(args,key,p.resolve(strict=True))
        build(args)
