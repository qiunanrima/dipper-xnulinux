#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read only the whitelisted markers from the in-memory Linux virt console."""
import link45 as build
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time

RD = "9c8f7a599a07913c4718e6762463d01ab5ef4403c89105ce2cab4955221e66d5"
BAD = re.compile(rb"Kernel panic|Oops:|BUG:|WARNING:|Call trace:|sleeping function called|"
                 rb"R45 BROKEN|C29 FAIL|failed to come online|Unable to handle kernel|"
                 rb"watchdog: BUG|soft lockup|rcu_sched detected stalls|Failed to execute /init|preemption imbalance|disabled interrupts")

def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def boot(image,rd,cpu,n,gic,cold):
    cmd = "console=ttyAMA0,115200 earlycon=pl011,0x9000000 rdinit=/init panic=-1 c29=1 initcall_debug loglevel=8"
    args = ["qemu-system-aarch64", "-no-user-config", "-nodefaults", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
            "-machine", f"virt,gic-version={gic}" + (",dtb-randomness=off" if cold else ""), "-cpu", cpu, "-smp", str(n),
            "-accel", "tcg,thread=multi" if n == 2 else "tcg,thread=single", "-m", "384", "-kernel", str(image),
            "-initrd", str(rd), "-append", cmd]
    if n == 1:
        args.extend(["-icount", "shift=2,align=off,sleep=off"])
    if os.getenv("QEMU_DATA"):
        args.extend(["-L", os.environ["QEMU_DATA"]])
    buf = bytearray()
    ready = f"C23 userspace-ready pagesize=4096 cpus={n} pid=1".encode()
    stop = time.monotonic() + 35
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc, selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        try:
            while time.monotonic() < stop:
                if not sel.select(0.5):
                    if proc.poll() is not None:
                        break
                    continue
                part = os.read(proc.stdout.fileno(), 8192)
                if not part:
                    break
                buf += part
                if len(buf) > 1024 * 1024 or ready in buf or BAD.search(buf):
                    break
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    check(ready in buf and time.monotonic() < stop + 5, 'external wall-time budget or missing PID 1')
    return bytes(buf)

OK = (b"FKI49 direct-subset PASS cpu=0 thread=start,wake,stop counter=ok wallclock=812 "
      b"console=996 peer-writer=64+44 halt=992 Linux-return=ok no-image-entry")
DENIED = b"FKI49 direct-subset FAIL rc=-22"
GATE = (b"FKI49 readiness wired=1fff local=e000 absent=ff0000 observed=1fff "
        b"entry=0 version=-95 caps=0 admitted=0")
C29 = b"C29 PASS checks=131 version=-95 caps=0 admitted=0 live=0"
REF = (b"XNU8796-source-console-reference: abcdefghijklmnopqrstuvwxyz\r\n"
       b"xnl49-996-next-slice: not an XNU boot marker\r\n")
PRINT = b"".join(b"fki: "+part.replace(b"\n",b"\r\n")+b"\r\n" for part in (REF[:64],REF[64:]))
MATRIX = [('off',False),('off',True),('on',False),('on',True),
          ('observe',False),('observe',True),('cancel',True),
          ('compete',False),('stop',False),('nogo',False)]
BOARDS = [('cortex-a57',1,2),('cortex-a76',2,3)]

def fields(data, name):
    prefix=b"R45 "+name+b" "
    rows=[s for s in data.splitlines() if s.startswith(prefix)]
    check(len(rows)==1, 'missing/duplicate '+name.decode())
    out={}
    for field in rows[0][len(prefix):].split():
        check(re.fullmatch(rb'[a-z_]+=-?[0-9]+',field),'invalid witness field')
        k,v=field.decode().split('=')
        check(k not in out, 'duplicate field')
        out[k]=int(v)
    return out

def validate(buf,mode,cold,cpu,n,gic):
    check((mode,cold) in MATRIX and (cpu,n,gic) in BOARDS, 'unknown case')
    check(len(buf)<1024*1024 and not BAD.search(buf), 'VM health')
    check(b"Linux version 4.9.337-c23-hostcheck" in buf, 'not the retained Linux')
    pid=f"C23 userspace-ready pagesize=4096 cpus={n} pid=1".encode()
    call=re.findall(rb'calling  run_fki49\+0x0/(0x[0-9a-f]+) @ 1\r?\n',buf)
    ret=re.findall(rb'initcall run_fki49\+0x0/(0x[0-9a-f]+) returned (-?\d+) after (\d+) usecs\r?\n',buf)
    check(len(call)==len(ret)==1 and ret[0][0]==call[0] and buf.count(b'run_fki49+')==2,'initcall identity')
    rc,printed=map(int,ret[0][1:])
    # init/main.c do_one_initcall_debug() prints ktime_to_ns(delta)>>10, not /1000.
    duration_ms=(printed*1024)//1000000
    denied=mode in ('stop','nogo')
    blocked=cold and mode!='off'
    witness=mode not in ('off','on')
    compete=mode in ('compete','stop')
    cancel=mode=='cancel'
    expected=-110 if blocked else -22 if denied else 0
    check(expected==rc,'wrong controller result')
    check(((150<=duration_ms<=1750) if (cancel or denied) else
           (2700<=duration_ms<=4250) if blocked else (0<duration_ms<1500)), 'timing envelope')
    check(buf.count(b"random: crng init done")==int(not cold),'unexpected readiness timing')
    if not cold:
        check(buf.index(b"random: crng init done")<buf.index(b"calling  run_fki49"),'RNG not ready on entry')
    check(buf.count(b'FKI49 readiness')==buf.count(b'C29 PASS')==buf.count(b'C23 userspace-ready')==1,'gate identity')
    check(buf.count(b'R45 ')==2*int(witness),'unexpected witness')
    check(buf.count(b'FKI49 direct-subset')==int(not blocked),'worker admission')
    check(buf.count(b'fki: ')==2*int(rc==0),'unexpected output')
    check(buf.count(PRINT)==int(rc==0) and len(REF)==108,'actual two console writes')
    order=[b"calling  run_fki49",GATE]
    if not blocked:
        order+=[DENIED] if denied else [PRINT,OK]
    pre=own=None
    if witness:
        order+=[b'R45 PRE ',b'R45 OWNER ']
        pre=fields(buf,b'PRE')
        own=fields(buf,b'OWNER')
        exp_pre=dict(checks=1,reg=0 if cold else -114,drops=int(cold),dropped=0,notified=0,
                     native=int(not cold),done=int(not cancel),joined=1,
                     ready_rc=-125 if cancel else -110 if cold else 0,helper=0,prebad=0,
                     active=0,poisoned=0)
        check({k:v for k,v in pre.items() if k not in ('sleeps','ticks')}==exp_pre,'wrong preflight')
        check(set(pre)==set(exp_pre)|{'sleeps','ticks'},'missing interval')
        if cold:
            check(pre['sleeps']>=1 and ((1<=pre['ticks']<100) if cancel else (300<=pre['ticks']<400)),'sleep interval')
        else:
            check(not pre['sleeps'] and pre['ticks']<100,'unexpected sleep')
        entered=int(not blocked)
        exp_owner=dict(locks=entered,unlocks=entered,workers=entered,
                       owned=2 if mode=='compete' else int(not blocked and mode!='nogo'),
                       blocked=int(compete),wrong=-int(compete),prewrong=-int(compete),wallwrong=int(compete),
                       joined=entered,owner=0,go=int(not blocked and mode!='nogo'),halted=int(rc==0),
                       written=108 if not rc else 0,chunks=2 if not rc else 0,workbad=0,
                       outcome=-22 if blocked else -125 if denied else 0,rc=rc)
        check(own==exp_owner,'wrong owner handover')
    order += [b"initcall run_fki49",C29,pid]
    check(all(buf.count(tag)==1 for tag in order), 'missing/duplicate ordered marker')
    index=[buf.index(tag) for tag in order]
    check(index==sorted(index),'marker order')
    return dict(mode=mode,cpu=cpu,cpus=n,gic=gic,cold=cold,linux_pid1=True,
                initcall_shift10=printed,elapsed_ms_floor=duration_ms,rc=rc,pre=pre,owner=own,
                original_ref_bytes=108 if not rc else 0,gate_checks=131,version=-95,caps=0,
                admitted=False,live=False)

def reject_mutations(buf,mode,cold,cpu,n,gic):
    changes=[(C29,b''),(GATE,GATE+GATE),(b'version=-95',b'version=5'),(b'caps=0',b'caps=1'),
             (b'pid=1',b'pid=2'),(b'calling  run_fki49',b'BUG: calling  run_fki49'),
             (b'initcall run_fki49',b'initcall changed')]
    timing=re.search(rb'initcall run_fki49[^\r\n]+? after \d+ usecs',buf)[0]
    changes.append((timing,re.sub(rb'after \d+ usecs',b'after 9000000 usecs',timing)))
    if PRINT in buf:
        changes.append((PRINT,PRINT.replace(b'xn\r\n',b'xx\r\n')))
    else:
        changes.append((C29,PRINT+C29))
    if b'R45 PRE' in buf:
        changes += [(b'helper=0',b'helper=1'),(b'owner=0',b'owner=1'),(b'poisoned=0',b'poisoned=1'),
                    (b'active=0',b'active=1'),(b'prebad=0',b'prebad=1'),(b'workbad=0',b'workbad=1')]
        if cold:
            changes+=[(b'drops=1',b'drops=0'),(b'native=0',b'native=1')]
        if mode in ('compete','stop'):
            changes += [(b'wrong=-1',b'wrong=0'),(b'wallwrong=1',b'wallwrong=0')]
        if mode in ('stop','nogo'):
            changes.append((b'outcome=-125',b'outcome=0'))
        if mode=='cancel':
            changes.append((b'ready_rc=-125',b'ready_rc=0'))
    for orig,new in changes:
        alt=buf.replace(orig,new,1)
        check(alt!=buf,'mutation did not apply')
        try:
            validate(alt,mode,cold,cpu,n,gic)
        except RuntimeError:
            continue
        raise RuntimeError('invalid evidence accepted for '+orig.decode(errors='ignore')[:25])
    return len(changes)

def suite(tree,dirs):
    build.pin(tree)
    check(set(dirs)==set(build.MODES),'missing mode')
    rd=tree/'raminit/ram.cpio'
    build.match(rd,RD)
    results=[]
    for cpu,n,gic in BOARDS:
        for mode,cold in MATRIX:
            img=dirs[mode]/'test.virt'
            report=json.loads((build.HERE/(mode+'-build.json')).read_text())
            check(report['mode']==mode and not report['xnu_entry'],'wrong artifact')
            build.match(img,report['image'])
            print('virt',cpu,mode,'cold' if cold else 'default',file=sys.stderr,flush=True)
            data=boot(img,rd,cpu,n,gic,cold)
            row=validate(data,mode,cold,cpu,n,gic)
            row['mutations_rejected']=reject_mutations(data,mode,cold,cpu,n,gic)
            results.append(row)
            build.match(img,report['image'])
            print('  rc',row['rc'],'duration_ms',row['elapsed_ms_floor'],file=sys.stderr,flush=True)
    build.pin(tree)
    return dict(runs=results,boots=len(results),negative_replays=sum(x['mutations_rejected'] for x in results),
                health='all Linux PID 1',board_execution=False,new_public_FKI=False)

if __name__=='__main__':
    check(len(sys.argv)==3,'expected retained-C30S new-private-output')
    tree,out=map(lambda p:Path(p).resolve(),sys.argv[1:])
    os.umask(0o077)
    out.mkdir(mode=0o700)
    dirs={mode:out/mode for mode in build.MODES}
    for mode,dest in dirs.items():
        actual=build.create(tree,dest,mode)
        expect=json.loads((build.HERE/(mode+'-build.json')).read_text())
        check(actual==expect,mode+' build mismatch')
    print(json.dumps(suite(tree,dirs),indent=2))
