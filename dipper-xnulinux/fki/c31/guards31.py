#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative tests against the exact isolated Kconfig declarations and splice guards."""
from pathlib import Path
import os, subprocess, sys
from tempfile import TemporaryDirectory
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from seal31 import check
from assemble31 import D, dump, unique
from link31 import DIAG, JOIN, SCOPED

MATRIX = [
    ("default","",0,0), ("C29","",1,1), ("child-alone","",6,0), ("nojoin","",5,1),
    ("unscoped","",3,3), ("combined","",7,7), ("no-FW","FW_LOADER",7,1),
    ("QCOM","ARCH_QCOM",7,1), ("no-4K","ARM64_4K_PAGES",7,0),
    ("no-VA39","ARM64_VA_BITS_39",7,0), ("no-SMP","SMP",7,0), ("no-ARM64","ARM64",7,0),
]
FIELDS=[DIAG, JOIN, SCOPED]
SPLICES=["serviceguard.inc","c24_time.inc","service996.inc"]


def run(stage,c25,conf):
    v=stage/"v1"/D
    k1=(v/"Kconfig").read_text()
    k2=(stage/"joined/Kconfig").read_text()
    check(k2==(HERE/"Kconfig.vm31").read_text(), "unrecognized VM Kconfig")
    report={"isolated_conf":{}, "splice_refusals":[]}
    env={k:v for k,v in os.environ.items() if not k.startswith("KCONFIG")}
    for label,flip,bits,want in MATRIX:
        setup='mainmenu "C31 isolated test only"\n'
        for key in ("ARM64","ARM64_4K_PAGES","ARM64_VA_BITS_39","SMP","FW_LOADER","ARCH_QCOM"):
            enabled=(key!="ARCH_QCOM") != (key==flip)
            setup+="config "+key+"\n\tbool\n\tdefault "+("y" if enabled else "n")+"\n\n"
        with TemporaryDirectory(prefix="kconf31-") as td:
            p=Path(td)
            (p/"Kconfig").write_text(setup+k1+"\n"+k2)
            (p/".config").write_text("".join(k+"=y\n" for i,k in enumerate(FIELDS) if bits&(1<<i)))
            proc=subprocess.run([conf,"--olddefconfig","Kconfig"],text=True,capture_output=True,env=env,cwd=p)
            check(not proc.returncode and not proc.stderr, "configuration issue: "+label+" "+proc.stderr)
            selected=[k for k in FIELDS if k+"=y" in (p/".config").read_text().splitlines()]
            check(selected==[k for i,k in enumerate(FIELDS) if want&(1<<i)], "selection: "+label)
            report["isolated_conf"][label]=selected
    # The real reader verifies each fragment occurs exactly once in the
    # byte-pinned source. Prove both omissions and ambiguities hit that gate.
    prior=(v/"supervisor.c").read_text()
    for name in SPLICES:
        part=(c25/name).read_text()
        check(prior.count(part)==1, "unrecognized splice")
        for tag,n in (("missing",0),("duplicate",2)):
            bad=unique(prior,part,part*n)
            try:
                unique(bad,part,part)
            except ValueError as exc:
                check(str(exc).startswith("ambiguous source anchor:"), "other refusal")
                report["splice_refusals"].append(name+":"+tag)
            else:
                raise ValueError("ambiguous fixture accepted")
    return report


if __name__=="__main__":
    if len(sys.argv)!=5:
        sys.exit("guards31.py STAGE C25-SOURCE-ON CONF OUTPUT.json")
    st,c25,conf,out=(Path(n).absolute() for n in sys.argv[1:])
    data=run(st,c25,conf)
    dump(out,data)
    print("PASS 12 isolated Linux conf cases and 6 splice refusals")
