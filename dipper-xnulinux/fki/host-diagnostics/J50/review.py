# SPDX-License-Identifier: GPL-2.0-only
"""Check the saved, allowlisted summaries; no compiler or emulation needed."""
from pathlib import Path
import sys,hashlib,json
import runj as j,link45 as l
from suite45 import check
from collections import Counter
HERE=Path(__file__).resolve().parent

def load(name):
    return json.loads((HERE/name).read_text())

def analyze(data):
    registry=load("builds.json")
    check(tuple(registry)==j.build.ORDER,"missing build")
    check(registry['e48']==load("old-e48-builds.json")['observe'],"E48 rollback")
    old=load('observe-consumer.json')
    check(registry['consumer']['consumer_object']==old['consumer_object'] and
          registry['consumer']['consumer_imports']==old['consumer_imports'],"R46 consumer")
    check(registry['consumer']['supervisor_object']==registry['ok']['supervisor_object']==
          load('observe-build.json')['supervisor_object'],"R46 composition changed owner")
    check(registry['off']['image']==l.BASE,"base rollback")
    for name,r in registry.items():
        check(not r['fki_imports_added'] and r['one_supervisor'] and not r['xnu_entry'],'private')
        if name!='off':
            check(r['version_words']==['12800bc0','d65f03c0'] and
                  r['caps_words']==['d2800000','d65f03c0'] and not r['public_delta'] and
                  r['global_count']==29,'changed symbol surface')
    rows=data['results']
    check(len(rows)==data['boots']==len(j.MATRIX) and data['host_only'] and data['public_delta']==0 and
          not data['new_xnu_entry'] and not data['device_run'],'scope')
    check(sum(r['mutations'] for r in rows)==data['negatives'],'negative count')
    totals=Counter()
    for row,(board,name,cold) in zip(rows,j.MATRIX):
        check((row['cpu'],row['cpus'],row['gic'])==board and row['case']==name and row['cold']==cold,'case sequence')
        check(row['kernel_sha256']==registry[name]['image'],'kernel hash')
        check(row['linux_pid1'] and row['version']==-95 and row['caps']==0 and not row['admitted'] and
              not row['live'] and row['gate_checks']==131,'gate')
        check(row['tcg']==('multi' if board[1]==2 and name!='consumer' else 'single'),'TCG')
        check(row['elapsed_ms_floor']==row['initcall_shift10']*1024//1000000,'timer')
        blocked=name=='ok' and cold
        rc=-110 if blocked else {'abort':-22,'missing':-2,'late':-34}.get(name,0)
        check(row['rc']==rc and row['original_ref_bytes']==(0 if rc else 108),'controller')
        if name=='off':
            check(all(row[k] is None for k in ('pre','owner','resources','events')),'off marker')
            continue
        p=row['pre']; o=row['owner']; g=int(not blocked)
        check(p['ready_rc']==(-110 if blocked else 0) and p['native']==g and p['joined']==1 and
              not (p['helper'] or p['poisoned'] or p['prebad'] or p['active']),'helper not quiescent')
        check(p['notified']==int(name=='consumer' and cold) and p['drops']==int(cold) and
              p['reg']==(0 if cold else -114) and not p['dropped'],'readiness evidence')
        if cold:check(p['sleeps']>0 and ((300<=p['ticks']<400) if blocked else (0<p['ticks']<300)),'timing')
        check(not o['owner'] and not o['workbad'] and o['owned']==o['locks']==o['unlocks']==o['workers']==o['joined']==g
            and o['outcome']==(-22 if blocked else -125 if name=='abort' else rc) and o['rc']==rc and
            o['written']==row['original_ref_bytes'] and o['chunks']==2*int(rc==0),'owner')
        j.checke.rules(row['events'],'stop' if name=='abort' else 'observe',board[1],blocked)
        b=row['resources']
        if name=='e48':
            check(b is None,'J50 leaked into E48')
            continue
        j.jrules(b,name,cold)
        for k in ('got','put','entered','outsider','revoked','emergency','loops'):totals[k]+=b[k]
    return dict(boots=len(rows),negatives=data['negatives'],resource_totals=dict(totals),
                owner_events_only=True,public_fki_added=0,real_guest=False)

if __name__=='__main__':
    data=load('results.json') if len(sys.argv)==1 else json.loads(Path(sys.argv[1]).read_text())
    print(json.dumps(analyze(data),indent=2))
