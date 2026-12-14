#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate the saved observations without executing a VM."""
from build50 import HERE, checkbase, need
from pathlib import Path
import json, sys, hashlib
BUILD_SHA='2514b6d8ab31be0a11c5b643167350bf8a708a32cb7c46451534350be36bb624'
PLAN=[(2,'observe',False),(1,'observe',False)]*2+[(2,'observe',False)]*6+[
    (2,'stop',False),(1,'stop',False),(2,'observe',True),(1,'observe',True)]
BOARDS={1:('cortex-a57',1,2),2:('cortex-a76',2,3)}

def builds():
    checkbase()
    f=HERE/'builds50.json'
    need(hashlib.sha256(f.read_bytes()).hexdigest()==BUILD_SHA,'wrong binary manifest')
    images=json.loads(f.read_text())
    need(set(images)=={'observe','stop'},'cases')
    for name,im in images.items():
        need(im['mode']==name and not im['public_delta'] and im['global_count']==29 and
            not im['fki_imports_added'] and not im['xnu_entry'],'public symbols')
        need(im['version_words']==['12800bc0','d65f03c0'] and im['caps_words']==['d2800000','d65f03c0'],'gate')
    return images

def compare(tag,obs,want):
    need(set(obs)==set(want), tag+' fields')
    for k,v in want.items():
        need(type(obs[k]) is int and obs[k]==v, tag+' '+k+': '+str(obs[k])+' != '+str(v))

def rules(e48,e50,n,case,cold):
    normal=int(case=='observe' and not cold)
    stop=int(case=='stop')
    entered=normal+stop
    dual=(n-1)*normal
    count=11*normal+2*dual+stop
    taken=5*normal+dual+stop
    nrun=9*normal+2*dual
    compare('E48',e48,dict(controller=2*stop,started=entered,joined=entered,cpu=(n-1)*entered,
        tests=62*normal+13*dual+5*stop,error=0,sent=count,replies=count,wrong=2*entered,
        session=2*normal+stop,epoch=2*normal+stop,stale=0,late=0,late_queued=0,
        wake_queued=normal+dual,notified=7*normal+dual+stop,slept=entered+dual,
        sleep_wake=normal,timeouts=dual,pre=2*normal+stop,stopped=stop,
        revoked_wait=-125*stop,revoked=-125*stop,taken=taken,mask=taken,filtered=0,
        peer=0,queued=0,cmd=0,empty=1))
    compare('E50',e50,dict(observed=nrun,run=9*normal,gap=dual,stale_queued=dual,empty_gap=2*dual,
        duplicate=10*normal+4*dual,invalid=0,running_after_wake=nrun,no_block=nrun,in_time=2*dual,
        no_data=dual,run_edges=5*normal,checks=62*normal+13*dual,old_epoch=normal,
        old_session=normal,invalidated=normal,merged=normal,phase=0,finished=count))

def review(path):
    images=builds()
    report=json.loads(path.read_text())
    rows=report['results']
    need(len(rows)==len(PLAN) and report['manifest']==BUILD_SHA and report['type']=='Linux-only E50','series')
    for idx,(r,(n,case,cold)) in enumerate(zip(rows,PLAN)):
        stop=case=='stop'
        rc=-110 if cold else -22 if stop else 0
        active=int(not cold)
        need((r['cpu'],r['cpus'],r['gic'])==BOARDS[n] and r['mode']==case and
              r['cold'] is cold and r['image']==images[case]['image'] and r['ordinal']==idx+1,'matrix')
        need(r['tcg']==('multi' if n==2 else 'single'),'TCG')
        rules(r['base'],r['new'],n,case,cold)
        need(r['linux_pid1'] is True and r['live'] is False and r['admitted'] is False and
              r['gate_checks']==131 and (r['version'],r['caps'])==(-95,0),'Linux status')
        ms=(r['initcall_shift10']*1024)//1000000
        need(ms==r['elapsed_ms_floor'] and (2700<=ms<=4250 if cold else 150<=ms<=1750 if stop else 0<ms<1500),'time')
        need(r['rc']==rc and r['original_ref_bytes']==(0 if rc else 108),'outcome')
        own=r['owner']; pre=r['pre']
        need(own['owner']==0 and own['locks']==own['unlocks']==own['joined']==active and
              own['outcome']==(-22 if cold else -125 if stop else 0) and own['rc']==rc and
              own['workbad']==0 and pre['joined']==1 and not (pre['prebad'] or pre['helper'] or
              pre['active'] or pre['poisoned']) and pre['ready_rc']==(-110 if cold else 0),'owner')
        need(r['mutations']==15+2*int(cold)+3*int(stop)+len(r['base'])+len(r['new'])+8,'mutation replays')
    total=sum(r['mutations'] for r in rows)
    need(total==report['mutations'],'count')
    return ('14 Linux PID1 boots: 8 dual race pairs, 2 same-CPU runnable controls, 2 stops, 2 cold denials; '
            +str(total)+' malformed console replays refused. No guest or public API.')
if __name__=='__main__':
    print(review(Path(sys.argv[1]) if len(sys.argv)>1 else HERE/'results50.json'))
