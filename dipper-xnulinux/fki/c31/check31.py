#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Audit a C31 evidence set offline. This is not an emulator or a boot proof by itself."""
from pathlib import Path
from tempfile import TemporaryDirectory
from copy import deepcopy
import json, re, sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from seal31 import ARCHIVES, prepare, pin, sha, check
from assemble31 import CONFLICTS, HELPERS
from link31 import CONFIG, DIAG, JOIN, SCOPED, READY, ADD, MODE_DELTA, SLOTS, WAIT
from boot31 import RUNS, modules, classify, DONE
from guards31 import MATRIX, FIELDS, SPLICES
from sources31 import describe
from recheck31 import verify as rebuilt

RD = "316a00d5d5f764f915755ea665ec34be3636494b0609b2a098f5c286052e441d"
VM_DIFF_SHA = "7d206c65924604657c24a53c1304aa01b76f617d5d961a0e53997639a1cf542d"
FINGERPRINT = {
    "console23.patch": {"Kconfig":"context","drain.c":"clean","offer.inc":"missing"},
    "owner-to-events-v5.patch": {"Kconfig":"context","Makefile":"context",
                                 "fki49_port.c":"clean","supervisor.c":"context"},
}
OBJECTS = ["composite","fki49_port.o","supervisor.o","readiness49.o","drain.o","selftest29.o"]


def load(p):
    def unique(items):
        d=dict(items)
        check(len(d)==len(items), "duplicate JSON key")
        return d
    check(p.is_file() and not p.is_symlink() and 0 < p.stat().st_size <= 1024*1024, "evidence size")
    return json.loads(p.read_text(), object_pairs_hook=unique)


def digest(s):
    check(re.fullmatch("[0-9a-f]{64}",s)!=None, "bad digest")


def source_report(s, base25, base29):
    check(s["conflicts"] == FINGERPRINT and s["v1"] == base29["generated"] and
          s["shared"] == SLOTS[::-1] and s["fixture_localized"] == sorted(HELPERS),
          "wrong source stack")
    check(s["vm_only_diff"] == VM_DIFF_SHA, "overlay mismatch")
    pin(HERE/"vm-only.diff", VM_DIFF_SHA)
    check(s == load(HERE/"source-check.json"), "source inventory differs from reviewed base")
    d = s["joined"]
    for k in ["bridge31.inc","hook31.inc","scope31.inc","Kconfig","Makefile"]:
        pin(HERE/(k if k.endswith(".inc") else k+".vm31"), d[k])
    for k in ["upstream_fki.h","fki49_priv.h","reference.h","linux64_abi.h","fki49_port.c",
              "upstream_selected.inc","readiness49.c","readiness49.h"]:
        check(d[k]==s["v1"][k], "modified V1 input "+k)
    for k in ["drain.c","console23.inc","console23.h","offer.inc","post.inc","timer20.c",
              "observe21.c","c5-storage.inc","chan49_event.inc","service810.inc"]:
        check(d[k]==base25["build"]["on"]["fragments"][k], "modified C25 input "+k)


def symbols(d, base):
    inv = base["inventory"]
    declared = sorted(inv["linux_wired"]+inv["refusal_queries"]+inv["unsupported_stubs"])
    missing = inv["unlinked"]
    check(len(declared)==17 and len(missing)==67 and len(set(declared+missing))==84, "V1 set")
    check(set(d) == set(CONFIG), "image modes")
    for mode, cfg in CONFIG.items():
        row = d[mode]
        sel = row["selected"]
        on, joint, scoped = DIAG in cfg, JOIN in cfg, SCOPED in cfg
        check(row["mode"]==mode and sorted(s for s in sel if s.endswith("=y")) ==
              sorted(k+"=y" for k in cfg), "wrong config")
        check(len(sel)==len(set(sel)) and
              all((s.endswith("=y") or s in ["# "+k+" is not set" for k in [DIAG,JOIN,SCOPED] if k not in cfg])
                  for s in sel), "unrecognized switch")
        if mode=="default":
            check("# "+JOIN+" is not set" in sel, "join is not opt-in")
        if mode=="unscoped":
            check("# "+SCOPED+" is not set" in sel, "scope is not opt-in")
        if mode=="disabled":
            check(sel==["# "+DIAG+" is not set"], "disabled selection")
        expected = sorted((declared + READY + SLOTS if on else []) +
                          (ADD if joint else []) + ([MODE_DELTA] if scoped else []))
        check(row["global_definitions"]==expected, "unexpected or duplicate global")
        check(row["unavailable"] == (missing if on else sorted(missing+declared)), "unlinked report")
        artifacts = row["artifacts"]
        check(set(artifacts)==set(["Image","vmlinux","config"]+(OBJECTS if on else [])), "object list")
        for value in artifacts.values():
            digest(value)
        if on:
            check(row["public_provider"]==declared and row["typed_refs"]==inv["typed_anchor_refs"],
                  "wrong link provider")
            check(row["wait_refs"]==WAIT if joint else set(row["wait_refs"])<=set(WAIT),
                  "waiting API")
        else:
            check(not ({"public_provider","typed_refs","wait_refs"} & set(row)), "stray linkage")
    v1, default = (d[m]["artifacts"] for m in ("v1","default"))
    check(v1["config"]==base["artifacts"]["out/.config"], "wrong reference Kconfig")
    check(all(v1[k]==default[k] for k in OBJECTS), "default changed a V1 object")
    for mode in ("scoped","unscoped"):
        check(all(d[mode]["artifacts"][k]==v1[k] for k in ("fki49_port.o","readiness49.o","selftest29.o")),
              "joined changed a fixed provider or a reference test")
    check(len({r["artifacts"]["config"] for r in d.values()})==len(d), "identical configs")
    check(len({d[m]["artifacts"]["Image"] for m in ("default","disabled","scoped","unscoped")})==4,
          "reused Image for different tests")


def receipt(dupe, d):
    check(dupe["common"]==dupe["ld_rejected"]==CONFLICTS and dupe["link_rc"]==1 and
          dupe["output_exists"] is False and dupe["v1"]==d["v1"]["artifacts"]["composite"],
          "raw double-link not rejected")
    digest(dupe["c25"])
    check(dupe["c25"]!=dupe["v1"], "same input twice")


def check_runs(records, d, refs):
    check(len(records)==len(RUNS), "wrong run count")
    n = 0
    for x,(mode,profile,active) in zip(records,RUNS):
        check(x["mode"]==mode and x["profile"]==profile and x["active"] is active, "profile")
        check(x["image"]==d[mode]["artifacts"]["Image"] and x["ram"]==RD and
              x["qemu"].startswith("QEMU emulator version "), "boot provenance")
        rows=classify(x["markers"],mode,profile,active,refs)
        n+=len(rows)
    check(n==21, "generation count")
    return n


def mutations(records,d,dupe,refs,base):
    rejected=0
    def deny(f,*args):
        nonlocal rejected
        try:
            f(*args)
        except ValueError:
            rejected += 1
            return
        raise ValueError("accepted corrupted record")
    for run in records:
        args=(run["mode"],run["profile"],run["active"],refs)
        seq=run["markers"]
        for i,tag in enumerate(seq):
            deny(classify,seq[:i]+seq[i+1:],*args)
            deny(classify,seq[:i]+[tag,tag]+seq[i+1:],*args)
            for a,b in [("clean=1","clean=0"),("caps=0","caps=1"),("version=-95","version=5"),
                        ("excluded810=1","excluded810=0"),("stale=-116","stale=0"),
                        ("fixture_reset=1","fixture_reset=0"),("same=1","same=0"),
                        ("admitted=0","admitted=1"),("ack=0","ack=64"),("guard=1","guard=0"),
                        ("shared_slot=1","shared_slot=0"),("calls=5","calls=3")]:
                if a in tag:
                    deny(classify,seq[:i]+[tag.replace(a,b)]+seq[i+1:],*args)
        if DONE not in seq:
            deny(classify,seq[:-1]+[DONE]+seq[-1:],*args)
    for m in CONFIG:
        wrong=deepcopy(d)
        wrong[m]["global_definitions"].append("fki_events")
        deny(symbols,wrong,base)
    wrong=deepcopy(d)
    wrong["default"]["artifacts"]["composite"]="f"*64
    deny(symbols,wrong,base)
    wrong=deepcopy(d)
    wrong["scoped"]["wait_refs"]=WAIT[:-1]
    deny(symbols,wrong,base)
    deny(receipt,dict(dupe,ld_rejected=CONFLICTS[:-1]),d)
    deny(receipt,dict(dupe,output_exists=True),d)
    wrong=deepcopy(records)
    wrong[0]["image"]=d["unscoped"]["artifacts"]["Image"]
    deny(check_runs,wrong,d,refs)
    return rejected


def validate(z25,z29,result):
    doc=load(result)
    check(set(doc)=={"schema","archives","source","duplicate","inventory","runs","guards"} and
          doc["schema"]==1 and doc["archives"]=={n:v[2] for n,v in ARCHIVES.items()}, "header")
    check(doc["guards"] == {
        "isolated_conf": {label:[k for i,k in enumerate(FIELDS) if want&(1<<i)]
                          for label,_,_,want in MATRIX},
        "splice_refusals": [n+":"+s for n in SPLICES for s in ("missing","duplicate")]},
        "guard checks")
    with TemporaryDirectory(prefix="c31-audit-") as root:
        sealed=Path(root)/"sources"
        prepare(z25,z29,sealed)
        refs=modules(sealed)
        check(describe(sealed)==load(HERE/'sources.json'), 'source manifest')
        base25=load(sealed/"c25/evidence25.json")
        base29=load(sealed/"c29/evidence.json")
        source_report(doc["source"],base25,base29)
        d=doc["inventory"]
        symbols(d,base29)
        receipt(doc["duplicate"],d)
        rebuilt(load(result.with_name("default-rebuild.json")),doc)
        n=check_runs(doc["runs"],d,refs)
        rejected=mutations(doc["runs"],d,doc["duplicate"],refs,base29)
    print(f"PASS C31 offline: {len(d)} profiles plus clean default rebuild / {len(RUNS)} marker sets / {n} Linux generations; "
          f"11 real duplicate errors recorded, {rejected} altered records rejected; no guest.")


if __name__ == "__main__":
    if len(sys.argv) not in (3,4):
        sys.exit("check31.py C25.zip C29.zip [RESULT.json]")
    args=[Path(p).absolute() for p in sys.argv[1:]]
    validate(*args, *([] if len(args)==3 else [HERE/"result.json"]))
