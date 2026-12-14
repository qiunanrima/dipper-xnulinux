#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Audit local trusted AArch64 Dipper FTS outputs. No execution of any kernel object."""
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
R=a.receipt
rec=json.loads((R/'receipt.json').read_text())
here=Path(__file__).resolve().parent
lockfile=here/'candidate-lock.json'; patch=here/'0001-dipper-fts-init-status.patch'
check(digest(lockfile)==rec['lock']=='bd80720377a8c09e9ce0d580fb7c5742e0e91247c713d2a128f05b97802b0b15','manifest')
lock=json.loads(lockfile.read_text())
check(digest(patch)==rec['patch']==lock['patchSha'],'patch pin')
check(rec['reverse_restored'] and rec['target']=='drivers/input/touchscreen/fts_521/fts.o','target or reverse')
st=rec['stages']; phases=('stock','default','enabled','back_off')
check(set(st)==set(phases) and st['stock']['config']=='9dd16a6a58b97bc33d169fb61cd2abb56a8c069a71e7d90652908f1a83c1143e','v14')
check(st['default']['config']==st['back_off']['config'] and len({s['config'] for s in st.values()})==3,'config restore')
report=dict(scope='FTS V521 ARM64 ET_REL static review; no loading, linking, firmware update or touch testing.',
            original_fw_path='FW_UPDATE_ON_PROBE remains in original driver. The log patch is not a firmware guard.',
            stages={})
E={}
for s in phases:
    root=R/s;info=st[s]; path=root/'fts.o';cmd=root/'.fts.o.cmd'
    check(digest(path)==info['sha256'] and digest(cmd)==info['command_sha256'],'raw digests '+s)
    check(info['fts_source_sha256']==(lock['original']['fts.c'] if s=='stock' else lock['candidateSha']),'source id')
    check([x['entry'] for x in info['obj_y'] if x['count']==1]==['touchscreen/','fts_521/','fts.o'],'not selected')
    flags=cmd.read_text().splitlines()[0].split()
    check({'clang','--target=aarch64-linux-gnu','-Werror','-g0'}<=set(flags) and not any(x.startswith('-Wno-error') for x in flags),'compile flags')
    e=E[s]=Elf(path)
    names=sorted(x.decode() for x in re.findall(rb'fts-init-v1 stage=([a-z_]+)',e.b))
    expected=sorted(lock['statusSites']) if s=='enabled' else []
    check(names==expected and names==info['markers'],'marker drift: '+s+' '+str(names))
    check('fts_fw_update' in e.glob and 'flashProcedure' in e.und,'original automatic FW path not found')
    calls=Counter(n for n in e.calls if n in e.und)
    relevant=['input_register_device','request_threaded_irq','drm_register_client','fts_enableInterrupt','flashProcedure','fts_crc_check','_dev_info','dev_info']
    report['stages'][s]=dict(exec_sha256=e.exec_sha(),defined_global_count=len(e.glob),undefined_count=len(e.und),
                markers_in_object=names,static_external_branches={n:calls[n] for n in relevant if n in e.und},
                total_external_branch_sites=sum(calls.values()))
base,off,on,back=(E[s] for s in phases)
check(off.b==back.b,'not restored')
check(base.und==off.und==back.und and base.glob==off.glob==on.glob==back.glob,'name drift')
check(Counter(base.calls)==Counter(off.calls),'branch changes with logging off')
ext=lambda e:Counter(n for n in e.calls if n in e.und)
a0,a1=ext(base),ext(on)
delta={n:[a0[n],a1[n]] for n in sorted(set(a0)|set(a1)) if a0[n]!=a1[n]}
changes=[n for i,n in enumerate(base.names) if base.s[i][1]!=8 and (n not in off.names or base.take(i)!=off.take(off.names.index(n)))]
report['comparisons']=dict(default_back_off_exact=off.b==back.b,stock_default_exact=base.b==off.b,
    stock_default_exec_equal=base.exec_sha()==off.exec_sha(),stock_default_changed_sections=changes,
    defined_global_names_identical=True,stock_default_branch_counts_equal=True,stock_default_undefined_equal=True,
    enabled_added_undefined=sorted(on.und-off.und),enabled_dropped_undefined=sorted(off.und-on.und),
    enabled_external_branch_delta=delta,enabled_bytes_delta=len(on.b)-len(off.b))
# Verify the 15 expected marker strings actually receive direct text references.
# This is a check on this compiler's static output, not a runtime log.
check(on.und-off.und=={'_dev_info'} and not off.und-on.und,'unplanned imports')
check(a1['_dev_info']==15 and a0['_dev_info']==0,'logger branch count')
loc={}
for (section,pc),(rt,sec,val) in on.relas.items():
    if section!='.text' or rt!=275 or not on.names[sec].startswith('.rodata'):continue
    if not on.take(sec)[val:].startswith(b'fts-init-v1 stage='):continue
    text=zname(on.take(sec),val)
    name=text.split("stage=",1)[1].split()[0]
    check(name in lock['statusSites'],'unexpected record name')
    check(on.relas.get((section,pc+4))==(277,sec,val),'not a paired address')
    words=struct.unpack_from('<II',on.take(on.names.index(section)),pc)
    check(words==(0x90000001,0x91000021),'expected adrp x1 + add x1')
    loc.setdefault(name,[]).append(hex(pc))
check(set(loc)==set(lock['statusSites']),'unreferenced strings')
report['enabled_log_format_address_sites']=loc
report['enabled_observation']='String references and call sites are static. They do not measure event counts.'
print(json.dumps(report,sort_keys=True,indent=2))

