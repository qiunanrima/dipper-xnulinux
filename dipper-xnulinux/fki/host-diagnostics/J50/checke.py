#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline evidence integrity checks. Do not mistake these for live VM runs."""
import json,sys
from pathlib import Path
def check(ok,why):
    if not ok: raise RuntimeError(why)
HERE=Path(__file__).resolve().parent
CASES=('observe','stop')
BOARDS=(('cortex-a57',1,2),('cortex-a76',2,3))

def rules(fields,name,n,cold):
    active=int(not cold)
    stop=int(name=='stop')
    normal=active-stop
    check(normal >= 0,'unexpected cold stop')
    edges=4*normal+stop
    sessions=2*normal+stop
    expected=dict(controller=2*stop,started=active,joined=active,cpu=(n-1)*active,
        tests=32*normal+5*stop,error=0,sent=5*normal+stop,replies=5*normal+stop,
        wrong=2*active,session=sessions,epoch=sessions,stale=3*normal,late=-116*normal,
        late_queued=normal,wake_queued=2*normal,notified=edges,slept=3*normal+stop,sleep_wake=2*normal,timeouts=normal,pre=sessions,
        stopped=stop,revoked_wait=-125*stop,revoked=-125*stop,taken=edges,mask=edges,
        filtered=0,peer=0,queued=0,cmd=0,empty=1)
    check(fields==expected,'state mismatch: '+str([(k,fields.get(k),v) for k,v in expected.items() if fields.get(k)!=v]))
def review(path):
    report=json.loads(path.read_text())
    images=json.loads((HERE/'builds.json').read_text())
    check(tuple(images)==CASES and len({a['image'] for a in images.values()})==2,'image set')
    for im in images.values():
        check(not im['public_delta'] and im['global_count']==29 and not im['fki_imports_added'] and not im['xnu_entry'],'ABI')
        check(im['version_words']==['12800bc0','d65f03c0'] and im['caps_words']==['d2800000','d65f03c0'],'gate')
    rows=report['results']
    matrix={(name,board[1],False) for name in CASES for board in BOARDS}|{('observe',n,True) for n in (1,2)}
    check(len(rows)==len(matrix) and {(r['case'],r['cpus'],r['cold']) for r in rows}==matrix,'matrix')
    for r in rows:
        name,n,cold=r['case'],r['cpus'],r['cold']
        check((r['cpu'],n,r['gic']) in BOARDS and r['tcg']==('multi' if n==2 else 'single'),'CPU/GIC')
        rules(r['private'],name,n,cold)
        stopped=name=='stop'
        check(r['linux_pid1'] and r['gate_checks']==131 and not r['live'] and not r['admitted'] and
            (r['version'],r['caps'])==(-95,0),'Linux')
        check(r['rc']==(-110 if cold else -22 if stopped else 0),'controller')
        own=r['owner']
        check(not own['owner'] and own['locks']==own['unlocks']==own['joined']==int(not cold) and
            own['outcome']==(-22 if cold else -125 if stopped else 0),'owner')
        check(r['original_ref_bytes']==(0 if cold or stopped else 108),'diagnostic')
    mutations=sum(r['mutations'] for r in rows)
    check(mutations==report['mutations'],'mutation count')
    return '6 Linux boots: 2 sleeping-owner wake and timeout, 2 sleeping-owner stops, 2 cold denials; '+str(mutations)+' rejected evidence mutations; public ABI unchanged.'
if __name__=='__main__':
    print(review(Path(sys.argv[1]) if len(sys.argv)>1 else HERE/'results.json'))
