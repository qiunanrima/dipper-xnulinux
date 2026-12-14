# SPDX-License-Identifier: GPL-2.0-only
"""J51. One disposable session with B49 records in the original host owner."""
from pathlib import Path
import re,json
from link45 import HERE,match,check
from basewitness import change
import oldj50 as prev
variant=None

def pin():
    for name,value in {
        "oldj50.py":"0619f88f9115f57121c01d6a301f6a0e7d4f67a9c99ac96cd9bd4dcf5ec76a11",
        "old-j50-builds.json":"5f74c4a3a08c971423d70ec64403fea3fb51cc82991b89b93296d44e449237a9",
        "j50.h":"296d080f749be56ab2e8a8dff2141ac157429d4909d33eaca4ba4e617b7f95ca",
        "j50-backend.inc":"ea0a1c0b8b967e3352a75eba31ba8f1a0b9efb3d7130057ff86454fb5518434b",
        "event48.h":"4c255f4f01bc0093c7dfb0221f1a16a5972ec154bf662810d45f4d8f7e352b03",
        "runj.py":"f64e0c3baab0ebdce2ce989329053411b8cd984af473708c57c42646e124b1fe",
        "old-observe-build.json":"2fcece076f2a323ee41c973fea038385b5c1b23c9f382472e82fb2b068536f92",
    }.items():match(HERE/name,value)

def split_event():
    # Retain the original lock, wait, peer, budgets, denied owner checks and
    # disposal. Replace ONLY the multi-generation stress scenario with its
    # first session, split immediately after the initial claim-and-take.
    s=(HERE/'event48.h').read_text()
    a=s.index('static int e48_begin(void)')
    b=s.index('#ifdef E48_STOP',a)
    c=s.index('	/* Leave S1,',b)
    d=s.index('#undef T',c)
    check(s[c:d].count('T(O(CLOSE,')==2 and s[c:d].count('T(O(OPEN,')==1,'lifetime stress changed')
    opened=s[a:b].replace('static int e48_begin(void)','static int j51_open(void)')
    tx=s[b:c]
    tx=change(tx,'#ifdef E48_STOP\n','#ifdef E48_STOP\n\tint rc;\n')
    tx=change(tx,'#else\n','#elif defined(J51_TIMEOUT)\n\tint rc = e48_wait(1,1,HZ / 8,E_NOW); return rc != 1 ? rc : (e48_consume(1,1) == 1 ? 0 : -EINVAL);\n#else\n')
    scenario=opened+'\treturn 0;\n}\nstatic int j51_exchange(void)\n{\n'+tx+'\treturn 0;\n#endif\n}\n'
    check(scenario.count('T(O(OPEN,')==1 and 'O(CLOSE,' not in scenario and 'G_REOPEN' not in scenario,
          'not one continuous session')
    return s[:a]+scenario+s[d:]

def limited():
    core=prev.b49()
    hook='static void j51_observe(unsigned stage);\n'
    core=change(core,'\t\t*out = &j50_records[i];','\t\t*out = &j50_records[i];\n\t\tj51_observe(i == 2 ? 4 : i+1);')
    core=change(core,'\t\tj50_put++;','\t\tj50_put++;\n\t\tj51_observe(i == 2 ? 5 : i+6);')
    return hook+core

def instrument(path,header,mode):
    pin()
    check(variant in ('ok','abort','timeout','missing','late','consumer','j50','e48'),'variant')
    prev.variant={'j50':'ok','timeout':'ok'}.get(variant,variant)
    try:prev.instrument(path,header,mode)
    finally:prev.variant=None
    if variant in ('j50','e48'):return
    d=path.parent
    src=path.read_text()
    spec=json.loads((HERE/'old-j50-builds.json').read_text())['abort' if mode=='stop' else 'ok']
    # The owner, worker, controller and all calls in the supervisor stay
    # byte-identical to the appropriate previously checked J50 sources.
    match(path,spec['supervisor_source'])
    h=d/'owner-check.h'
    original=h.read_text()
    flags='#define J51_TIMEOUT 1\n' if variant=='timeout' else ''
    h.write_text(change(original,'#include "event48.h"\n',flags+'#include "j51-events.h"\n'))
    check(h.read_text().replace(flags+'#include "j51-events.h"\n','#include "event48.h"\n')==original,
          'owner changed')
    (d/'j51-events.h').write_text(split_event())
    local=d/'j50-local.h'
    j50=(HERE/'j50.h').read_text()
    head=j50[:j50.index('#define J50_ENSURE')]
    check(local.read_text()==j50.replace('/* GENERATED_B49_HERE */',prev.b49()),'unverified base')
    local.write_text(change(head,'/* GENERATED_B49_HERE */',limited())+'\n'+(HERE/'j51.h').read_text())
