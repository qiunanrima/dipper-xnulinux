#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect two trusted local Dipper ET_REL receipts; no kernel or device execution."""
from argparse import ArgumentParser
from pathlib import Path
import hashlib,json,os,struct,subprocess,sys
from collections import Counter
ap=ArgumentParser(description=__doc__)
for name in ('k14','audio','wifi','tools'):
    ap.add_argument('--'+name,required=True,type=lambda s:Path(s).resolve(strict=True))
args=ap.parse_args()
def check(c,msg):
    if not c: raise ValueError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
pins={'audit49.py':'cdd4ee398ebf56ba43f581b2691f526080aaf86da554548514ed38d0edb3c183',
      'check49.py':'0a0302f75ffe8b2fbcc32984e5b9e48193861b3bcbcc06f1441af50a002e3925',
      'toolchain.json':'cd1abb404de741db146b02e0429c11048d97861c25373fb25fd6b81b8e2c9ce2'}
check(all(sha(args.k14/n)==h for n,h in pins.items()),"unexpected helper")
tools=json.loads((args.k14/"toolchain.json").read_text())['isolated_executables']
bindir=args.tools/"llvm/usr/lib/llvm-19/bin"
check(sha(bindir/"llvm-nm")==tools["llvm-nm"]["sha256"],"wrong llvm-nm")
os.environ.clear()
os.environ.update(PATH=str(bindir)+":/usr/bin:/bin",LC_ALL="C",LD_LIBRARY_PATH=str(args.tools/"llvm/usr/lib/x86_64-linux-gnu"))
sys.path.insert(0,str(args.k14))
from audit49 import Elf,zname
def rec(d):return json.loads((d/"receipt.json").read_text())
a=rec(args.audio); w=rec(args.wifi)
check(a["config"]==w["config"]=="9dd16a6a58b97bc33d169fb61cd2abb56a8c069a71e7d90652908f1a83c1143e","base config")
audio=args.audio/"sdm845.o"; cmd=args.audio/".sdm845.o.cmd"
check(sha(audio)==a["object_sha256"] and sha(cmd)==a["command_sha256"],"audio object changed")
c=cmd.read_text().splitlines()[0].split()
check({"-Werror","clang","-g0","--target=aarch64-linux-gnu"}<=set(c) and not any(i.startswith("-Wno-error") for i in c),"audio warnings or target")
ea=Elf(audio)
check(ea.und==set(a["unresolved"]),"undefined names")
check(b"qcom,sdm845-asoc-snd-tavil\0" in ea.b,"missing tavil")
for name in ("devm_snd_soc_register_card","snd_soc_unregister_card"):
    check(ea.calls.count(name)==1,name)
out=dict(audio=dict(size=len(ea.b),werror=True,tavil=True,undefined_count=len(ea.und),devm_snd_soc_register_card_calls=1,snd_soc_unregister_card_calls=1))
es={}
for stage,s in w["stages"].items():
    o=args.wifi/(stage+".o")
    check(s["sha256"]==sha(o),stage+" digest")
    e=Elf(o);es[stage]=e
    check(s["undefined_count"]==len(e.und),stage+" imports")
    check((b"mi8w2" in e.b)==(stage=="enabled"),stage+" footprint")
before,after,on,back=(es[s] for s in ("baseline","default","enabled","back_off"))
check(before.glob==after.glob==on.glob==back.glob,"extern-visible export change")
check(after.b==back.b,"off not reproducible")
check(before.und==after.und==back.und,"default dependency change")
idx,off,size=on.sym("driver_attr_mi8w2")
section=on.names[idx]
check(size==32,"driver_attribute shape")
attr=on.take(idx)
typ,stridx,start=on.relas[(section,off)]
check(typ==257 and zname(on.take(stridx),start)=="mi8w2","attribute name")
check(struct.unpack_from('<H',attr,off+8)[0]==0o400,"attribute mode")
code,where,_=on.sym("mi8w2_show")
check(on.relas[(section,off+16)]==(257,code,where),"show pointer")
check(attr[off+24:off+32]==bytes(8) and (section,off+24) not in on.relas,"store pointer")
calls=lambda e:Counter(n for n in e.calls if n in e.und)
c0,c1,c2=map(calls,(before,after,on))
m={n:dict(baseline=c0[n],default=c1[n],enabled=c2[n]) for n in sorted(set(c0)|set(c1)|set(c2)) if c0[n]!=c1[n] or c1[n]!=c2[n]}
check(c0==c1,"disabled external calls changed")
for n in ("driver_create_file","driver_remove_file"):
    check(c2[n]==c1[n]+1,"attribute call "+n)
wifi=dict(attr="driver_attr_mi8w2: 0400, show only, store NULL",default_restored=True,global_definitions_stable=len(before.glob),enabled_call_relocation_delta=m,baseline_default_exec_equal=before.exec_sha()==after.exec_sha(),baseline_default_exact=before.b==after.b,enabled_new_undefined=sorted(on.und-after.und),enabled_dropped_undefined=sorted(after.und-on.und))
wifi["baseline_default_changed_sections"]=[n for i,n in enumerate(before.names) if before.s[i][1]!=8 and n in after.names and before.take(i)!=after.take(after.names.index(n))]
out["wifi"]=wifi
print(json.dumps(out,indent=2,sort_keys=True))

