#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe one built Linux composite at a time. No unfiltered serial logs retained."""
from pathlib import Path
import json, re, sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from seal31 import sha, check, ARCHIVES
from assemble31 import dump
from link31 import CONFIG, DIAG, JOIN, SCOPED
import capture31 as cap

# One A76 combined boot, one different virtual CPU, and the decisive controls.
RUNS = [("scoped","a76-2",True), ("v1","a76-2",True), ("default","a76-2",True),
        ("unscoped","a76-2",True), ("scoped","a57-1",True), ("scoped","a76-2",False),
        ("disabled","a76-2",True)]
TAG = re.compile(r"(?:fki: |C23 |C24 |C25 |VM22 |FKI49 |C29 |C31 )[^\n]*")
DONE = "C31 PASS generations=7 shared_slot=1 v1links=13 entry=0 admitted=0 version=-95 caps=0"


def modules(sealed):
    sys.path[:0] = [str(sealed/"c25"),str(sealed/"c29")]
    import run25, audit29
    return run25, audit29


def classify(records, mode, profile, active, refs):
    c25,c29 = refs
    cpus=cap.PROFILES[profile][1]
    ready=cap.READY.format(cpus)
    check(type(active) is bool, "wrong runtime flag")
    if DIAG not in CONFIG[mode]:
        check(records == [ready], "diagnostic linked while disabled")
        return []
    v1 = c29.expected(cpus,active)
    if JOIN not in CONFIG[mode] or not active:
        check(records == v1, "expected only C29 V1 control")
        return []
    scoped = SCOPED in CONFIG[mode]
    n = len(c29.expected(cpus,False))-1
    check(records[:n]==v1[:n],"V1 diagnostic missing or out of order")
    idx = n
    transfer = f"C31 transfer linux=1 prior=108 chunks=2 halt=1 joined=1 scoped={int(scoped)} fixture_reset=1 empty=1"
    check(records[idx:idx+1]==[transfer],"missing verified handover")
    idx += 1
    # Remove only the seven *checked* joint reports and keep all C25 rows
    # and fragments in order for the original, independent C25 validator.
    mid = []
    for j,key in enumerate(c25.CASES):
        amount = (1 if key == "wrong_post" else 2) if scoped else 0
        take = amount + 1 + int(j==0)
        mid.extend(records[idx:idx+take])
        idx += take
        calls = 5 if scoped and key != "wrong_post" else 3
        expected = f"C31 check gen={j+25} calls={calls} wired=1fff excluded810=1 stale=-116 same=1 version=-95 caps=0"
        check(records[idx:idx+1] == [expected], "missing matched report: "+key)
        idx += 1
    check(records[idx:] == [c25.SUMMARY,DONE] + v1[n:], "absent join, late test failure or no init")
    # Last C25 result and the single terminal /init both matched above.
    mid.extend([records[idx],records[-1]])
    return c25.markers(mid,cpus,scoped,True)


def parse(s,mode,profile,active,refs):
    c25,c29=refs
    text=s.replace("\r","")
    cpus=cap.PROFILES[profile][1]
    seq=TAG.findall(text)
    check(not any(x.search(text) for x in (cap.FAIL,c25.FAIL,c29.FAIL)) and "C31 FAIL" not in text,
          "Linux selftest failure")
    smp = f"SMP: Total of {cpus} processors activated."
    check(text.count(cap.KVER)==text.count("Linux version ")==1 and
          text.count(smp)==text.count("SMP: Total of ")==1 and seq and
          text.index(cap.KVER)<text.index(smp)<text.index(seq[0]),"wrong Linux boot order")
    rows=classify(seq,mode,profile,active,refs)
    return seq,rows


def run_one(image, rd, mode, profile, active, refs):
    s, version=cap.capture(image,rd,profile,active)
    try:
        records, rows=parse(s,mode,profile,active,refs)
    except (ValueError,IndexError):
        print("Unexpected local test markers only:",TAG.findall(s.replace("\r",""))[-9:])
        raise
    print("PASS",mode,profile,"opt-in" if active else "unset",
          "rows",len(rows),"PID1",records[-1],flush=True)
    return {"mode":mode,"image":sha(image),"ram":sha(rd),"profile":profile,
            "active":active,"qemu":version,"markers":records}


def main(root):
    refs=modules(root/"sealed")
    p=root/"proof31"
    read=lambda n: json.loads((p/n).read_text())
    result={
        "schema":1, "archives":{key:digest for key,(_,_,digest) in ARCHIVES.items()},
        "source":read("stage/source-check.json"), "duplicate":read("negative.json"),
        "guards":read("guards.json"),
        "inventory":{mode:read(mode+"/symbols.json") for mode in CONFIG}, "runs":[],
    }
    for mode,profile,active in RUNS:
        run=run_one(p/mode/"Image",p/"rd/valid.cpio",mode,profile,active,refs)
        result["runs"].append(run)
    dump(p/"result.json",result)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
