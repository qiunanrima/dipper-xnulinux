#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Force new V1 object directories after the all-off control; no source edits."""
import os, subprocess, sys, json
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from seal31 import check, pin, sha
from link31 import REF, VM, BASE, DIAG, in_scope, nm, export_check, vetted
from assemble31 import dump

def verify(e, doc):
    d=doc["inventory"]["default"]
    v=doc["inventory"]["v1"]
    check(e["prior"]==doc["inventory"]["disabled"]["artifacts"]["Image"], "wrong starting image")
    check(e["artifacts"]==d["artifacts"], "nonreproducible default")
    check(e["rebuilt"]==[REF,VM], "not the two expected object trees")
    check(e["globals"]==d["global_definitions"]==v["global_definitions"], "changed symbols")
    check(all(value==v["artifacts"][name] for name,value in e["artifacts"].items()
              if name!="config"), "changed output after opt-out rebuild")


def run(root):
    stage=root/"proof31"
    vm=root/"run"; k=vm/"linux"; o=vm/"out"
    check(root.resolve()==root and (root/".fresh31").is_file() and (vm/".vm29").is_file() and
          not (k/".git").exists() and all(p.resolve()==p for p in (stage,vm,k,o,k/REF,k/VM,o/REF,o/VM)),
          "not the private VM fixture")
    # All boots read immutable Image copies from proof31/, not the Kbuild
    # output. Rebuilding after disabled has been captured cannot replace them.
    doc={"inventory":{name:json.loads((stage/name/"symbols.json").read_text())
                      for name in ("v1","default","scoped","unscoped","disabled")},
         "source":json.loads((stage/"stage/source-check.json").read_text())}
    for name, item in doc["inventory"].items():
        pin(stage/name/"Image",item["artifacts"]["Image"])
    pre=doc["inventory"]["disabled"]["artifacts"]
    pin(o/"arch/arm64/boot/Image",pre["Image"])
    pin(o/".config",pre["config"])
    pin(vm/"baseline.config",BASE)
    vetted(k/REF,doc["source"]["v1"])
    pin(k/VM/"selftest29.c",sha(root/"sealed/c29/selftest29.c"))
    hold=stage/"previous-object-dirs"
    hold.mkdir()
    for p in (REF,VM):
        check((o/p).is_dir(),"absent original outputs")
        (o/p).rename(hold/Path(p).name)
        check(not (o/p).exists(),"stale object path")
    (o/".config").write_text((vm/"baseline.config").read_text()+"\n"+DIAG+"=y\n")
    env=dict(os.environ,LC_ALL="C",KBUILD_BUILD_TIMESTAMP="2026-01-01 00:00:00 +0000",
             KBUILD_BUILD_VERSION="1",KBUILD_BUILD_USER="review",KBUILD_BUILD_HOST="local",
             HOME=str(o),TMPDIR=str(o))
    command=["make","-j3","-C",str(k),"O="+str(o),"ARCH=arm64","HOSTCC=gcc -fcommon",
             "CROSS_COMPILE=aarch64-linux-gnu-","CROSS_COMPILE_ARM32=arm-linux-gnueabi-"]
    with (stage/"rebuild-only.log").open("xb") as f:
        for goal in ("olddefconfig","Image"):
            subprocess.run(command+[goal],check=True,cwd=root,stdout=f,stderr=subprocess.STDOUT,env=env)
    files={"Image":o/"arch/arm64/boot/Image","vmlinux":o/"vmlinux","config":o/".config",
           "composite":o/REF/"fki49_builtin.o","selftest29.o":o/VM/"selftest29.o"}
    files.update({n:o/REF/n for n in ("readiness49.o","fki49_port.o","supervisor.o","drain.o")})
    inv={name:sha(path) for name,path in files.items()}
    actual=[n for n in nm(files["vmlinux"]) if in_scope(n)]
    export_check(files["vmlinux"])
    check(not nm(files["vmlinux"],True),"unresolved links")
    r={"prior":pre["Image"],"rebuilt":[REF,VM],"artifacts":inv,"globals":actual}
    verify(r,doc)
    dump(stage/"default-rebuild.json",r)
    print("PASS isolated fresh default objects and full Image/vmlinux match V1 byte for byte")

if __name__=="__main__":
    run(Path(sys.argv[1]).absolute())