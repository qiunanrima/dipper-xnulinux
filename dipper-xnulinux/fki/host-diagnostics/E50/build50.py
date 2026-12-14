#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate an E50 disposable witness; do not edit the E48 base or kernel."""
from pathlib import Path
import hashlib, json, os, sys, shutil

HERE=Path(__file__).resolve().parent
BASE=HERE/'e48'
PIN='3684f72f2cc50be922e21fb3b4f83e5bbea168fb0f456bdd25156d86c7f52589'

def need(x, why):
    if not x:
        raise RuntimeError(why)

def checkbase():
    sums=BASE/'SHA256SUMS'
    need(hashlib.sha256(sums.read_bytes()).hexdigest()==PIN,'E48 manifest')
    names=[]
    for row in sums.read_text().splitlines():
        sha,name=row.split('  ')
        p=BASE/name
        need(not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==sha,name)
        names.append(name)
    return names

def change(s,a,b):
    need(s.count(a)==1,'wrong anchor: '+a[:75])
    return s.replace(a,b)

def event():
    h=(BASE/'event48.h').read_text()
    h=change(h,'No polling.','E50 uses a separate bounded test rendezvous.')
    h=change(h,'enum e48_test_sync { E_NOW, E_RELEASE_PEER, E_NOTIFY_STOP_TEST };',
             '#include "phase50.h"\nenum e48_test_sync { E_NOW, E_RELEASE_PEER, E_NOTIFY_STOP_TEST, E50_GAP, E50_NOISE };')
    h=change(h,'\tbool armed = false, slept = false;', '\tbool armed = false, slept = false, forced = false;')
    at='\t\t\tarmed = true;'
    h=change(h,at,at+r'''
			if (sync == E50_GAP || sync == E50_NOISE) {
				bool noise = sync == E50_NOISE;

				forced = true;
				WRITE_ONCE(e48_test_deadline, end);
				e50.empty_gap++;
				rc = e50_submit(G_PUT, noise ? 1 : 2, 2, 11, 4,
						noise ? P_NOISE : P_GAP, end);
				if (rc)
					break;
			}''')
    at='\t\tschedule_timeout(left);'
    h=change(h,at,at+r'''
		if (forced) {
			if (READ_ONCE(current->nvcsw) != before || !time_before(jiffies, end)) {
				rc = -EIO;
				break;
			}
			e50.in_time++;
			forced = false;
		}''')
    at='\t\te48_reply = g47_peer_op('
    h=change(h,at,'\t\te50_before();\n'+at)
    at='\t\tif (e48_reply == -ESTALE && e48_inside_wait())'
    h=change(h,at,'\t\te50_after();\n'+at)
    at='\t\tcomplete(&e48_done);\n\t}\n}'
    h=change(h,at,'\t\tcomplete(&e48_done);\n\t\tsmp_store_release(&e50_finished, seq);\n\t}\n}')
    h=change(h,'return deferred ? 0 : e48_answer();\n}',
            'return deferred || e50_phase != P_NONE ? 0 : e48_answer();\n}\n#include "submit50.h"')
    a=h.index('\t/* The byte that arrives')
    b=h.index('#endif\n}',a)
    h=change(h,h[a:b],'#include "cases50.h"\n')
    at='\tpr_info("E48 STATS '
    h=change(h,at,r'''	pr_info("E50 STATS observed=%d run=%d gap=%d stale_queued=%d empty_gap=%d duplicate=%d invalid=%d running_after_wake=%d no_block=%d in_time=%d no_data=%d run_edges=%d checks=%d old_epoch=%d old_session=%d invalidated=%d merged=%d phase=%d finished=%d\n",
		e50.observed, e50.run, e50.gap, e50.stale_queued, e50.empty_gap, e50.duplicate,
		e50.invalid, e50.running_after_wake, e50.no_block, e50.in_time, e50.no_data,
		e50.run_edges, e50.checks, e50.old_epoch, e50.old_session,
		e50.invalidated, e50.merged, e50_phase, e50_finished);
'''+at)
    return h

def prepare(d):
    names=checkbase()
    d.mkdir(mode=0o700)
    for name in names:
        if name.endswith(('.h','.inc','.py')) or name=='inputs.json':
            shutil.copyfile(BASE/name,d/name)
    for name in ('phase50.h','submit50.h','cases50.h'):
        shutil.copyfile(HERE/name,d/name)
    w=d/'witness.py'
    w.write_text(change(w.read_text(),'#include "event48.h"','#include "event50.h"'))
    (d/'event50.h').write_text(event())
    for name in ('phase50.h','submit50.h','cases50.h','event50.h'):
        h=(d/name).read_text()
        for term in ('WRITE_ONCE(owner,','WRITE_ONCE(go,','EXPORT_SYMBOL','kthread_bind(current',
                'set_cpus_allowed','fki49_is_owner_worker(', 'fki49_hostcall_v8(', 'fki_enter(',
                'fki_kick_cpu(', 'fki_events(', 'fki_idle_until(', 'smp_call_function','__set_current_state(TASK_INTERRUPTIBLE)'):
            need(term not in h,'unexpected call: '+term)
    need((d/'e48-core.h').read_bytes()==(BASE/'e48-core.h').read_bytes(),'event implementation changed')

def build(tree,work):
    os.umask(0o077)
    sys.dont_write_bytecode=True
    work.mkdir(mode=0o700)
    src=work/'src'
    prepare(src)
    sys.path.insert(0,str(src))
    import builde
    need(Path(builde.__file__).resolve()==src/'builde.py','module location')
    outputs=builde.build(tree,work/'images')
    for name,info in outputs.items():
        syms=builde.run(builde.NM,'--defined-only',work/'images'/name/'host.o').decode()
        need(not any('__ksymtab' in ln and 'e50' in ln for ln in syms.splitlines()),'export')
        need(info['public_delta']==0 and info['global_count']==29,'global definitions')
    print(json.dumps(outputs,indent=2))

if __name__=='__main__':
    build(*[Path(a).resolve() for a in sys.argv[1:]])
