#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Audit local trusted AArch64 audio outputs. No execution of any kernel object."""
from argparse import ArgumentParser
from pathlib import Path
from collections import Counter
import hashlib,os,json,sys,struct,re
P=ArgumentParser(description=__doc__)
for n in ['receipt','k14','tools']:
    P.add_argument('--'+n,type=lambda s:Path(s).resolve(strict=True),required=True)
a=P.parse_args()
def check(v,msg):
    if not v: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
for f,h in {'audit49.py':'cdd4ee398ebf56ba43f581b2691f526080aaf86da554548514ed38d0edb3c183','check49.py':'0a0302f75ffe8b2fbcc32984e5b9e48193861b3bcbcc06f1441af50a002e3925','toolchain.json':'cd1abb404de741db146b02e0429c11048d97861c25373fb25fd6b81b8e2c9ce2'}.items():
    check(digest(a.k14/f)==h,'unrecognized auditor or toolchain')
bin=a.tools/'llvm/usr/lib/llvm-19/bin'
check(digest(bin/'llvm-nm')==json.loads((a.k14/'toolchain.json').read_text())['isolated_executables']['llvm-nm']['sha256'],'llvm-nm')
os.environ.clear()
os.environ.update(PATH=str(bin)+':/usr/bin:/bin',LC_ALL='C',LD_LIBRARY_PATH=str(a.tools/'llvm/usr/lib/x86_64-linux-gnu'))
sys.path.insert(0,str(a.k14))
from audit49 import Elf,zname
def probe_card_paths(e,enabled):
    # For this exact compiler output only: follow direct intraprocedural branches,
    # not dynamic executions, recursive calls, or separate/retried probe invocations.
    idx,lo,length=e.sym('msm_asoc_machine_probe')
    body=e.take(idx);end=lo+length;section=e.names[idx]
    calls={}
    for i,ent in enumerate(e.s):
        if ent[1]!=4 or ent[7]!=idx:continue
        for pc,info,add in struct.iter_unpack('<QQq',e.take(i)):
            if not lo<=pc<end:continue
            typ=info & 0xffffffff
            if typ==283: calls[pc]=e.syms[info>>32][0]
            check(typ not in (282,280,279),'external branch in probe; recheck CFG')
    reg={pc for pc,name in calls.items() if name=='devm_snd_soc_register_card'}
    check(reg==({0x6b0,0x6d0} if enabled else {0x640}),'unexpected static registration sites')
    def sx(x,b):
        mask=1<<(b-1)
        return (x^mask)-mask
    todo=[(lo,None)]
    visited=set();reached=set();return_after=set()
    while todo:
        pc,prior=todo.pop()
        if (pc,prior) in visited:continue
        visited.add((pc,prior))
        check(lo<=pc<end and pc%4==0,'nonlocal flow in probe')
        x=struct.unpack_from('<I',body,pc)[0]
        if pc in reg:
            check(prior is None and (x >> 26)==0b100101,'double registration path or not BL')
            prior=pc;reached.add(pc)
        nxt=[pc+4]
        if (x&0xfc000000)==0x14000000:
            nxt=[pc+4*sx(x&0x3ffffff,26)]
        elif (x&0xff000010)==0x54000000 or (x&0x7e000000)==0x34000000:
            nxt.append(pc+4*sx((x>>5)&0x7ffff,19))
        elif (x&0x7e000000)==0x36000000:
            nxt.append(pc+4*sx((x>>5)&0x3fff,14))
        elif (x&0xfffffc1f)==0xd65f0000:
            nxt=[]
            if prior is not None:return_after.add(prior)
        elif (x&0xfe000000)==0xd6000000:
            raise ValueError('indirect control flow, not covered')
        elif calls.get(pc)=='__stack_chk_fail':
            nxt=[]
        todo.extend((p,prior) for p in nxt)
    check(reached==return_after==reg,'registration reachability')
    return dict(section=section,sites=sorted(map(hex,reg)),max_per_direct_probe_path=1,
                model='Static AArch64 direct branches only. Calls return except __stack_chk_fail. Separate invocations excluded.')

R=a.receipt; states=['stock','default','enabled','back_off']
common=['dsp/audio_notifier.o','dsp/audio_pdr.o','ipc/apr.o','asoc/sdm845.o']
extra='dsp/mi8_audio_watch.o'
rec=json.loads((R/'receipt.json').read_text())
report=dict(stages={},off_comparison={},on_comparison={},scope='Static AArch64 ET_REL inspection; no final link or runtime claim.')
E={}
for stage in states:
    s=rec['stages'][stage];objs=s['objects']; active=stage=='enabled'
    check(set(objs)==set(common+([extra] if active else [])),stage+' object count')
    check(s['obj_y']['dsp'].count('mi8_audio_watch.o')==int(active),'dsp obj-y')
    es=E[stage]={};out={}
    for n,meta in objs.items():
        path=R/stage/Path(n).name
        cmd=path.with_name('.'+path.name+'.cmd')
        check(digest(path)==meta['sha256'] and digest(cmd)==meta['command_sha256'],stage+': '+n)
        args=cmd.read_text().splitlines()[0].split()
        check({'-Werror','-g0','clang','--target=aarch64-linux-gnu'}<=set(args) and not any(x.startswith('-Wno-error') for x in args),'target')
        check(any(x=='-include' and args[i+1].endswith('/techpack/audio/config/sdm845autoconf.h') for i,x in enumerate(args)),'forced include')
        check(all(any(x.startswith('-I') and x.endswith('/techpack/audio/'+q) for x in args) for q in ('include/uapi','include')),'include')
        e=es[n]=Elf(path)
        m=dict(defined_global_count=len(e.glob),undefined_count=len(e.und),exec_sha256=e.exec_sha(),
               mi8a_record_branches=e.calls.count('mi8a_record'))
        if n in common:
            check(('mi8a_record' in e.und)==active and bool(m['mi8a_record_branches'])==active,'recorder ref '+n)
            if not active:check(b'mi8a_' not in e.b and b'mi8a1' not in e.b,'disabled footprint '+n)
        if n=='asoc/sdm845.o':
            check(b'qcom,sdm845-asoc-snd-tavil\0' in e.b and 'devm_snd_soc_register_card' in e.und,'Tavil '+stage)
            check(e.calls.count('snd_soc_unregister_card')==1,'unregistration mismatch '+stage)
            graph=probe_card_paths(e,active)
            check(e.calls.count('devm_snd_soc_register_card')==len(graph['sites']),'registration outside probe')
            m.update(tavil=True,register_card_branches=len(graph['sites']),unregister_card_branches=1,probe_cfg=graph)
        out[n]=m
    defs=Counter(sym for e in es.values() for sym in e.glob)
    externals=set.union(*(e.und for e in es.values()))-set(defs)
    check(defs['mi8a_record']==int(active) and 'mi8a_record' not in externals,'recorder definition')
    if stage=='stock':base_externals=externals
    report['stages'][stage]=dict(objects=out,external_name_count=len(externals),added_externals=sorted(externals-base_externals),
         dropped_externals=sorted(base_externals-externals),mi8a_record_definitions=defs['mi8a_record'],
         mi8a_record_branch_sites=sum(x['mi8a_record_branches'] for x in out.values()))
on=E['enabled'][extra]
check(on.glob=={'mi8a_record'} and b'__ksymtab_mi8a_record' not in on.b,'unexpected observer exports')
check('kernel_kobj' in on.und and 'sysfs_create_file_ns' in on.und,'attribute creation')
idx,off,size=on.sym('mi8a_attr')
check(size==32,'unexpected kobj_attribute layout')
sec=on.names[idx]; data=on.take(idx);rtype,sidx,start=on.relas[(sec,off)]
check(rtype==257 and zname(on.take(sidx),start)=='mi8a1','bad attribute name')
check(struct.unpack_from('<H',data,off+8)[0]==0o400,'bad mode')
code,loc,_=on.sym('mi8a_show')
check(on.relas[(sec,off+16)]==(257,code,loc),'missing show')
check(data[off+24:off+32]==bytes(8) and (sec,off+24) not in on.relas,'store present')
report['attribute']=dict(name='mi8a1',mode='0400',show='mi8a_show',store=None,store_relocation=False)
report['observer_imports']=sorted(on.und)
for n in common:
    b,d,c,t=[E[s][n] for s in states]
    check(d.b==t.b and b.glob==d.glob==c.glob==t.glob and b.und==d.und==t.und,'off regression '+n)
    check(Counter(b.calls)==Counter(d.calls),'disabled branch-site drift '+n)
    changes=[x for i,x in enumerate(b.names) if b.s[i][1]!=8 and (x not in d.names or b.take(i)!=d.take(d.names.index(x)))]
    report['off_comparison'][n]=dict(default_back_off_exact=d.b==t.b,stock_default_exact=b.b==d.b,
       stock_default_exec_equal=b.exec_sha()==d.exec_sha(),stock_default_changed_sections=changes,
       stock_default_undefined_equal=b.und==d.und,stock_default_globals_equal=b.glob==d.glob,
       stock_default_branch_counts_equal=Counter(b.calls)==Counter(d.calls))
    report['on_comparison'][n]=dict(added_undefined=sorted(c.und-d.und),dropped_undefined=sorted(d.und-c.und),
                                     global_definitions_equal=d.glob==c.glob)
check(rec['stages']['default']['config']==rec['stages']['back_off']['config'],'config did not restore')
print(json.dumps(report,sort_keys=True,indent=2))

