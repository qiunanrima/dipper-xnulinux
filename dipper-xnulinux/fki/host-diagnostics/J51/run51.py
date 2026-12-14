# SPDX-License-Identifier: GPL-2.0-only
"""R46 initial check + A + B + same-generation private channel + C, arm64 virt only."""
from pathlib import Path
import sys,os,re,json
import build51 as build, link45 as link, suite45 as base, suite46 as rng, r46_single, runj as prev
from suite45 import check
from runj import counters,common
HERE=Path(__file__).resolve().parent
BOARDS=tuple(base.BOARDS)
TASKS=(('ok',False),('abort',False),('timeout',False),('missing',False),('late',False),
       ('ok',True),('j50',False),('e48',False),('off',False),('off',True))
MATRIX=[(board,name,cold) for board in reversed(BOARDS) for name,cold in TASKS]+[(BOARDS[1],'consumer',flag) for flag in (False,True)]

def rules(r,name,cold,n):
    active=int(not (name=='ok' and cold))
    stop=int(name=='abort')
    absent=int(name=='missing')
    late=int(name=='late')
    timeout=int(name=='timeout')
    held=active-absent
    exchange=held-stop-timeout
    total=2*active+held
    result=-125*stop-2*absent-34*late-110*timeout
    e=dict(controller=2*stop,started=active,joined=active,cpu=(n-1)*active,tests=5*active+6*exchange,
           error=0,sent=active+exchange,replies=active+exchange,wrong=2*active,session=active,epoch=active,
           stale=0,late=0,late_queued=0,wake_queued=exchange,notified=active+exchange,slept=held,
           sleep_wake=exchange,timeouts=timeout,pre=active,stopped=stop,revoked_wait=-125*stop,
           revoked=-125*stop,taken=active+exchange,mask=active+exchange,filtered=0,peer=0,queued=0,cmd=0,empty=1)
    b=dict(entered=active,busy=active,stale=2*(active-stop),before=2*active,wake=-125*stop-110*timeout,
           after=3*exchange,eof=4*exchange,absent=absent,late=late,revoked=4*stop,
           outsider=5*stop,emergency=3*stop,trace=312*held+12*absent,loops=2*active,result=result,
           fault=0,attempts=3*active,got=total,put=total,empty=1)
    o=dict(flow=12345678*held+123678*absent,samples=8*held+6*absent,open_releases=total,joined_open=held,
           before_wait=held,after_wait=held,mismatch=0,close_rc=-125*stop,teardown=stop,empty_before_close=active)
    check(r['events']==e,'wrong E48 event observations')
    check(r['resources']==b,'wrong B49/Gate observations')
    check(r['lifetime']==o,'wrong generation or release order')

def negative_resource(buf,board,name):
    cpu,n,gic=board
    rc={'missing':-2,'late':-34,'timeout':-110}[name]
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
    check((board,name,cold) in MATRIX,'unknown case')
    common(buf,board)
    if name in ('off','j50','e48'):
        check(b'J51 ' not in buf and b'L51 ' not in buf,'J51 leak')
        row=prev.evaluate(buf,board,'ok' if name=='j50' else name,cold)
        row.update(case=name,lifetime=None)
        return row
    if name!='consumer':
        check(b'R46 ' not in buf and b'r46_' not in buf,'unexpected external waiter')
    check(b'J50 ' not in buf,'duplicate scenarios')
    if name=='consumer':
        row=rng.inspect(buf,'observe',cold,True)
    elif name in ('missing','late','timeout'):
        row=negative_resource(buf,board,name)
    else:
        row=base.validate(buf,'stop' if name=='abort' else 'observe',cold,*board)
    row.update(case=name,tcg='multi' if board[1]==2 and name!='consumer' else 'single',
               resources=counters(buf,b'J51 LEASE '),events=counters(buf,b'E48 STATS '),
               lifetime=counters(buf,b'L51 ORDER '))
    rules(row,name,cold,board[1])
    order=[base.GATE]
    if not (name=='ok' and cold):order += [b'FKI49 direct-subset']
    order += [b'E48 STATS ',b'J51 LEASE ',b'L51 ORDER ',b'R45 PRE ',b'R45 OWNER ',b'initcall run_fki49']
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
    if name in ('missing','late','timeout'):targets.append((b'FKI49 direct-subset FAIL',b'FKI49 direct-subset PASS'))
    if b'flow=12345678 ' in buf:
        for bad in (12384567,12345867,12346578,12356784):
            targets.append((b'flow=12345678 ',('flow='+str(bad)+' ').encode()))
    for prefix in (b'J51 LEASE ',b'L51 ORDER ',b'J50 STATS ',b'E48 STATS ',b'R45 PRE ',b'R45 OWNER '):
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
        if 'single_event_header' in record:link.match(d/link.REL/'j51-events.h',record['single_event_header'])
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
                if x.startswith((b'J51 ',b'L51 ',b'J50 ',b'E48 ',b'R45 ',b'R46 ',b'initcall run_fki49',b'FKI49 direct-subset')):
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
