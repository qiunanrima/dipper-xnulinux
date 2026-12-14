#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""R46: normal Linux readiness transition before the original owner.
No synthetic successes: if the kernel does not notify, the experiment fails.
"""
import json, os, re, sys
from pathlib import Path
import link45 as link
import suite45 as old
from suite45 import check
AX=('cortex-a76',2,3)
CASES=[('ready_at_start','observe',False,False),('timeout','observe',True,False),
       ('cancel','cancel',True,False),('already_ready_skip','observe',False,True),
       ('transition','observe',True,True),('plain_transition','on',True,True)]

def rec(mode,enabled):
    return json.loads((link.HERE/(mode+('-consumer' if enabled else '-build')+'.json')).read_text())

def inspect(buf,mode,cold,enabled):
    check(b'R46 incomplete' not in buf and not old.BAD.search(buf) and len(buf)<1024*1024,'kernel health')
    if not enabled:
        check(b'R46 ' not in buf and b'r46_' not in buf,'not an untouched control')
        return old.validate(buf,mode,cold,*AX)
    pid=b'C23 userspace-ready pagesize=4096 cpus=2 pid=1'
    check(b'Linux version 4.9.337-c23-hostcheck' in buf,'kernel base')
    check(buf.count(b'FKI49 direct-subset')==1 and buf.count(b'fki: ')==2,'output count')
    check(buf.count(b'FKI49 readiness')==buf.count(b'C29 PASS')==buf.count(b'C23 userspace-ready')==1,'gate count')
    check(buf.count(b'R46 ')==(3 if cold else 2),'unexpected consumer evidence')
    check(buf.count(b'R45 ')==(2 if mode=='observe' else 0),'supervisor observation count')
    shifted={}
    for s in ('r46_front','run_fki49','r46_back'):
        tag=s.encode()+rb'\+0x0/(0x[0-9a-f]+)'
        call=re.findall(rb'calling  '+tag+rb' @ 1\r?\n',buf)
        ret=re.findall(rb'initcall '+tag+rb' returned 0 after (\d+) usecs\r?\n',buf)
        check(len(call)==len(ret)==1 and call[0]==ret[0][0] and buf.count(s.encode()+b'+')==2,s+' failed')
        shifted[s]=int(ret[0][1])
    d_ms=shifted['run_fki49']*1024//1_000_000
    rng=b'random: crng init done'
    order=[] if cold else [rng]
    order += [b'calling  r46_front', b'R46 initial=0' if cold else b'R46 initial=1',
              b'initcall r46_front', b'calling  run_fki49',old.GATE]
    if cold:
        order += [b'R46 consume cold=1',rng]
    order += [old.PRINT,old.OK]
    pre=own=None
    if mode=='observe':
        order += [b'R45 PRE ',b'R45 OWNER ']
        pre=old.fields(buf,b'PRE')
        own=old.fields(buf,b'OWNER')
        expected=dict(checks=1,reg=0 if cold else -114,drops=int(cold),dropped=0,notified=int(cold),
                      native=1,done=1,joined=1,ready_rc=0,helper=0,prebad=0,active=0,poisoned=0)
        check(set(pre)==set(expected)|{'sleeps','ticks'} and all(pre[k]==v for k,v in expected.items()),
              'notification, registration, or cleanup error')
        check((pre['sleeps']>=1 and 0<pre['ticks']<300) if cold else
              (pre['sleeps']==0 and pre['ticks']<100),'wait not observed')
        check(own==dict(locks=1,unlocks=1,workers=1,owned=1,blocked=0,wrong=0,prewrong=0,
                        wallwrong=0,joined=1,owner=0,go=1,halted=1,written=108,chunks=2,
                        workbad=0,outcome=0,rc=0),'owner did not run and release')
    end=b'R46 joined=1 rc=0 result=0 ready=1 elapsed='
    order += [b'initcall run_fki49',old.C29,b'calling  r46_back',
              end if cold else b'R46 skipped=1',b'initcall r46_back',pid]
    check(all(buf.count(t)==1 for t in order),'missing or duplicate evidence')
    stamps=[buf.index(t) for t in order]
    check(stamps==sorted(stamps),'incorrect transition order')
    wait=None
    if cold:
        found=re.findall(end+rb'(\d+)\r?\n',buf)
        check(len(found)==1,'missing consumer return')
        wait=int(found[0])
        check(0<wait<350 and 0<d_ms<4000,'late or unbounded result')
    else:
        check(d_ms<1500,'unexpected wait')
    return dict(mode=mode,cpu=AX[0],cpus=2,gic=3,cold=cold,linux_pid1=True,pre=pre,owner=own,
                initcall_shift10=shifted['run_fki49'],elapsed_ms_floor=d_ms,
                consumer_ticks=wait,rc=0,original_ref_bytes=108,gate_checks=131,version=-95,
                caps=0,admitted=False,live=False)

def execute(tree,dirs):
    link.pin(tree)
    link.match(link.HERE/'consumer.c','503173344e56c3f1b69abc39e891768a91f385a191d24cd5bb0a58d5a620fbe4')
    link.match(link.HERE/'suite45.py','3f68ce8d8d0dfbd1b5ed3fb06529ec08324bad1afe61a77621e6991b3bf1885d')
    link.match(link.HERE/'witness.py','a49eb968d61e35900d6edcc13ac99a1793ab5a3529dce8ec14ddcf8397364bd6')
    rows=[]
    for label,mode,cold,consumer in CASES:
        path=dirs[(mode,consumer)]
        info=rec(mode,consumer)
        link.match(path/'supervisor.o',rec(mode,False)['supervisor_object'])
        if consumer:
            link.match(path/'consumer.o',info['consumer_object'])
            check(info['consumer_imports']==sorted('__put_task_struct complete jiffies kthread_create_on_node '
                  'kthread_stop printk rng_is_initialized schedule_timeout_uninterruptible '
                  'wait_for_completion_timeout wait_for_random_bytes wake_up_process'.split()),'unexpected import')
        image=path/'test.virt'
        link.match(image,info['image'])
        print(label,file=sys.stderr,flush=True)
        buf=old.boot(image,tree/'raminit/ram.cpio',*AX,cold)
        try:
            row=inspect(buf,mode,cold,consumer)
        except RuntimeError:
            for l in buf.splitlines():
                if l.startswith((b'R45 ',b'R46 ',b'initcall run_fki49',b'random: crng init done')):
                    print(l[:224].decode(errors='replace'),file=sys.stderr)
            raise
        link.match(image,info['image'])
        row.update(case=label,consumer_linked=consumer,supervisor_object=info['supervisor_object'],image=info['image'])
        rows.append(row)
        print(row['rc'],row['elapsed_ms_floor'],row.get('pre'),file=sys.stderr,flush=True)
    link.pin(tree)
    return dict(platform='Linux ARM64 virt, A76 x2, GICv3, 4.9.337, HZ=100, 4K',
                runs=rows,public_FKI_added=False,device_run=False,xnu_boot=False)

if __name__=='__main__':
    check(len(sys.argv)==3,'expected C30S-root new-private-build-dir')
    tree,out=map(lambda v:Path(v).resolve(),sys.argv[1:])
    os.umask(0o077)
    out.mkdir(mode=0o700)
    dirs={}
    for _,mode,_,consumer in CASES:
        if (mode,consumer) in dirs:
            continue
        d=out/(mode+('-consumer' if consumer else '-base'))
        result=link.create(tree,d,mode,consumer)
        check(result==rec(mode,consumer),'new image mismatch')
        dirs[(mode,consumer)]=d
    print(json.dumps(execute(tree,dirs),indent=2))
