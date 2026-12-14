# SPDX-License-Identifier: GPL-2.0-only
"""Disposable Linux 4.9.337 ARM64 synthesized resources across E48 wake; no guest."""
from pathlib import Path
import sys,os,re,json
import buildj as build, link45 as link, suite45 as base, suite46 as rng, r46_single, checke
from suite45 import check
HERE=Path(__file__).resolve().parent
BOARDS=tuple(base.BOARDS)
TASKS=(('ok',False),('missing',False),('late',False),('abort',False),
       ('ok',True),('e48',False),('off',False),('off',True))
MATRIX=[(board,name,cold) for board in reversed(BOARDS) for name,cold in TASKS]+[(BOARDS[1],'consumer',flag) for flag in (False,True)]

def counters(buf,tag):
    lines=[x for x in buf.splitlines() if x.startswith(tag)]
    check(len(lines)==1 and buf.count(tag[:4])==1,'missing/duplicate counters')
    out={}
    for token in lines[0][len(tag):].split():
        check(re.fullmatch(rb'[a-z_]+=-?[0-9]+',token),'field grammar')
        k,v=token.decode().split('=')
        check(k not in out,'duplicate field')
        out[k]=int(v)
    return out

def jrules(fields,name,cold):
    active=int(not (name=='ok' and cold))
    stop=int(name=='abort')
    absent=int(name=='missing')
    late=int(name=='late')
    post=active-stop
    complete=post-absent
    total=3*active+complete
    expect=dict(entered=active,busy=active,stale=2*active,before=2*active,wake=-125*stop,
                after=2*post,eof=4*post,absent=absent,late=late,revoked=4*stop,
                outsider=5*stop,emergency=2*stop,trace=312*complete+12*(stop+absent),
                loops=2*active,result=-125*stop-2*absent-34*late,fault=0,
                attempts=3*active+post,got=total,put=total,empty=1)
    check(fields==expect,'B49 lifetime or cleanup mismatch')

def common(buf,board):
    cpu,n,gic=board
    check(not base.BAD.search(buf) and len(buf)<1024*1024,'health')
    check(b'Linux version 4.9.337-c23-hostcheck' in buf,'wrong Linux')
    pid=f'C23 userspace-ready pagesize=4096 cpus={n} pid=1'.encode()
    order=[b'calling  run_fki49',base.GATE,b'initcall run_fki49',base.C29,pid]
    check(all(buf.count(x)==1 for x in order),'missing gate')
    indexes=[buf.index(x) for x in order]
    check(indexes==sorted(indexes),'boot sequence')
    check(buf.count(b'FKI49 readiness')==buf.count(b'C29 PASS')==buf.count(b'C23 userspace-ready')==1,
          'duplicate gate')

def negative_resource(buf,board,name):
    cpu,n,gic=board
    rc={'missing':-2,'late':-34}[name]
    call=re.findall(rb'calling  run_fki49\+0x0/(0x[0-9a-f]+) @ 1\r?\n',buf)
    ret=re.findall(rb'initcall run_fki49\+0x0/(0x[0-9a-f]+) returned (-?\d+) after (\d+) usecs\r?\n',buf)
    check(len(call)==len(ret)==1 and call[0]==ret[0][0] and buf.count(b'run_fki49+')==2,'controller identity')
    check(int(ret[0][1])==rc,'error not propagated')
    printed=int(ret[0][2])
    duration=printed*1024//1000000
    check(0<duration<1500,'unexpected delay')
    marker=f'FKI49 direct-subset FAIL rc={rc}'.encode()
    check(marker in buf.splitlines() and buf.count(b'FKI49 direct-subset')==1,'failure identity')
    check(not buf.count(b'fki: ') and base.PRINT not in buf,'unexpected write')
    check(buf.count(b'R45 ')==2,'owner count')
    seed=b'random: crng init done'
    check(buf.count(seed)==1 and buf.index(seed)<buf.index(b'calling  run_fki49'),'not warm')
    pre=base.fields(buf,b'PRE'); own=base.fields(buf,b'OWNER')
    check(pre==dict(checks=1,reg=-114,sleeps=0,drops=0,dropped=0,notified=0,native=1,done=1,
        joined=1,ticks=pre.get('ticks',-1),ready_rc=0,helper=0,prebad=0,active=0,poisoned=0)
        and 0<=pre['ticks']<100,'wrong warm handover')
    check(own==dict(locks=1,unlocks=1,workers=1,owned=1,blocked=0,wrong=0,prewrong=0,wallwrong=0,
        joined=1,owner=0,go=1,halted=0,written=0,chunks=0,workbad=0,outcome=rc,rc=rc),'wrong unwind')
    return dict(mode='observe',cpu=cpu,cpus=n,gic=gic,cold=False,linux_pid1=True,pre=pre,owner=own,
        initcall_shift10=printed,elapsed_ms_floor=duration,rc=rc,original_ref_bytes=0,gate_checks=131,
        version=-95,caps=0,admitted=False,live=False)

def evaluate(buf,board,name,cold):
    check((board,name,cold) in MATRIX,'unknown combination')
    common(buf,board)
    if name!='consumer':
        check(b'R46 ' not in buf and b'r46_' not in buf,'unexpected waiter')
    if name=='consumer':
        row=rng.inspect(buf,'observe',cold,True)
    elif name in ('missing','late'):
        row=negative_resource(buf,board,name)
    else:
        mode={'off':'off','abort':'stop'}.get(name,'observe')
        row=base.validate(buf,mode,cold,*board)
    row.update(case=name,tcg='multi' if board[1]==2 and name!='consumer' else 'single',
               resources=None,events=None)
    if name=='off':
        check(b'E48 ' not in buf and b'J50 ' not in buf,'unexpected test path')
        return row
    row['events']=counters(buf,b'E48 STATS ')
    checke.rules(row['events'],'stop' if name=='abort' else 'observe',board[1],name=='ok' and cold)
    order=[base.GATE]
    if not (name=='ok' and cold):order += [b'FKI49 direct-subset']
    order += [b'E48 STATS ']
    if name=='e48':
        check(b'J50 ' not in buf,'failed rollback')
    else:
        row['resources']=counters(buf,b'J50 STATS ')
        jrules(row['resources'],name,cold)
        order += [b'J50 STATS ']
    order += [b'R45 PRE ',b'R45 OWNER ',b'initcall run_fki49']
    check(all(buf.count(t)==1 for t in order),'sequence markers')
    ix=[buf.index(t) for t in order]
    check(ix==sorted(ix),'unexpected stage order')
    return row

def mutants(buf,board,name,cold):
    targets=[(base.GATE,b''),(base.C29,b''),(b'version=-95',b'version=5'),(b'caps=0',b'caps=1'),
             (b'pid=1',b'pid=9'),(b'calling  run_fki49',b'BUG: calling  run_fki49'),
             (b'initcall run_fki49',b'changed initcall name')]
    if base.PRINT in buf:targets.append((base.PRINT,b''))
    else:targets.append((base.C29,base.PRINT+base.C29))
    if name=='consumer':targets.append((b'R46 ',b'R47 '))
    if name in ('missing','late'):targets.append((b'FKI49 direct-subset FAIL',b'FKI49 direct-subset PASS'))
    for prefix in (b'J50 STATS ',b'E48 STATS ',b'R45 PRE ',b'R45 OWNER '):
        if prefix not in buf:continue
        line=next(l for l in buf.splitlines() if l.startswith(prefix))
        targets.extend([(line,b''),(line,line+b'\r\n'+line),(line,line+b' other=1'),
                        (line,line+b' '+line[len(prefix):].split()[0])])
        for item in line[len(prefix):].split():
            key,num=item.split(b'=')
            # Some timing counters are intervals; invalidate these rather than add one.
            value=90000 if key==b'ticks' else -1 if key==b'sleeps' else int(num)+1
            targets.append((line,line.replace(b' '+item,b' '+key+b'='+str(value).encode(),1)))
    for old,new in targets:
        changed=buf.replace(old,new,1)
        check(changed!=buf,'invalid mutation')
        try:evaluate(changed,board,name,cold)
        except RuntimeError:continue
        raise RuntimeError('corrupted sample accepted: '+new.decode(errors='ignore')[:62])
    return len(targets)

def verify_build(tree,work):
    build.pin(tree)
    cache=json.loads((work/'builds.json').read_text())
    check(cache==json.loads((HERE/'builds.json').read_text()),'nonidentical build')
    check(tuple(cache)==build.ORDER,'build matrix')
    for name,record in cache.items():
        d=work/name
        for key,p in [('image','test.virt'),('elf','vmlinux'),('vmlinux_map','vmlinux.map'),
                      ('supervisor_object','supervisor.o')]:
            link.match(d/p,record[key])
        if name=='consumer':link.match(d/'consumer.o',record['consumer_object'])
        if 'local_header' in record:link.match(d/link.REL/'j50-local.h',record['local_header'])
    return cache

def run(tree,work):
    os.umask(0o077)
    if not work.exists():build.build(tree,work)
    cache=verify_build(tree,work)
    rd=tree/'raminit/ram.cpio'; rows=[]
    for board,name,cold in MATRIX:
        info=cache[name]
        image=work/name/'test.virt'
        link.match(image,info['image']);link.match(rd,base.RD)
        print(board[0],name,'cold' if cold else 'normal',file=sys.stderr,flush=True)
        data=(r46_single if name=='consumer' else base).boot(image,rd,*board,cold)
        try:
            row=evaluate(data,board,name,cold)
            row['mutations']=mutants(data,board,name,cold)
        except Exception:
            for x in data.splitlines():
                if x.startswith((b'J50 ',b'E48 ',b'R45 ',b'R46 ',b'initcall run_fki49',b'FKI49 direct-subset')):
                    print(x.decode(errors='replace')[:380],file=sys.stderr)
            raise
        row.update(kernel_sha256=info['image'])
        rows.append(row)
        (work/'partial.json').write_text(json.dumps(rows,indent=2)+'\n')
        print('rc',row['rc'],'ms',row['elapsed_ms_floor'],'reject',row['mutations'],file=sys.stderr,flush=True)
        link.match(image,info['image'])
    verify_build(tree,work)
    result=dict(host_only=True,public_delta=0,new_xnu_entry=False,device_run=False,
                negatives=sum(r['mutations'] for r in rows),boots=len(rows),results=rows)
    out=work/'verified.json'
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(out.read_text(),end='')

if __name__=='__main__':run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
