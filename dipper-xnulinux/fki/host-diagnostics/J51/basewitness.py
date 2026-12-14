#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate only private compile-time observational/negative cases in fresh test dirs.

No testing path forces either ready or success, or changes worker affinity, the
production API, admission, hotplug primitives or the gate implementation.
"""
RECS = r"""
/* Written by one helper, then inspected after join. Callback only increments a
 * counter under Linux's notifier lock. Remaining fields are either sequenced
 * under completions or single-writer, read after the corresponding join. */
static struct {
	int checks, reg, sleeps, drops, dropped, notified, native, done, joined;
	int locks, unlocks, workers, owned, blocked, wrong, prewrong, wallwrong;
	int prebad, workbad, joined_worker;
	unsigned long elapsed;
} r45;
"""
FINAL = r"""
static int __init r45_end(int rc)
{
	pr_info("R45 PRE checks=%d reg=%d sleeps=%d drops=%d dropped=%d notified=%d native=%d done=%d joined=%d ticks=%lu ready_rc=%d helper=%d prebad=%d active=%d poisoned=%d\n",
		r45.checks, r45.reg, r45.sleeps, r45.drops, r45.dropped,
		r45.notified, r45.native, r45.done, r45.joined, r45.elapsed,
		r44_result, !!READ_ONCE(r44_helper), r45.prebad,
		!!waitqueue_active(&r43_queue), r43_poisoned);
	pr_info("R45 OWNER locks=%d unlocks=%d workers=%d owned=%d blocked=%d wrong=%d prewrong=%d wallwrong=%d joined=%d owner=%d go=%lu halted=%d written=%u chunks=%u workbad=%d outcome=%d rc=%d\n",
		r45.locks, r45.unlocks, r45.workers, r45.owned, r45.blocked,
		r45.wrong, r45.prewrong, r45.wallwrong, r45.joined_worker,
		!!READ_ONCE(owner), READ_ONCE(go), READ_ONCE(halted),
		written, chunks, r45.workbad, outcome, rc);
	return rc;
}
"""
EXTRA = r"""
static DECLARE_COMPLETION(r45_armed);
static unsigned long r45_ack;
"""
PAUSE = r"""	complete(&r45_armed);
	cancel = fki49_worker_gate(&r45_ack, F49_GATE_LIMIT);
	if (cancel)
		goto done;
	cancel = r44_owner_check();
	if (cancel)
		goto done;
	r45.owned++;
"""
CHALLENGE = r"""	if (!wait_for_completion_timeout(&r45_armed, HZ))
		goto stop;
	if (READ_ONCE(owner) != t || current == t || !READ_ONCE(go) ||
	    READ_ONCE(halted) || READ_ONCE(r44_helper) || !rng_is_initialized())
		goto stop;
	/* Verify Linux's controller cannot consume a successful preflight as
	 * a bearer token: original hostcall must deny a structurally valid op. */
	r45.wrong = r44_owner_check();
	r45.prewrong = r43_preflight(1);
	r45.wallwrong = fki49_hostcall_v8(LINUX64_CALL_WALLCLOCK,
					   (unsigned long)slot.utc, 0);
	if (r45.wrong != -EPERM || r45.prewrong != -EPERM ||
	    r45.wallwrong != 1 || slot.utc[0] || slot.utc[1] || written || chunks)
		goto stop;
	r45.blocked++;
"""
ACK = r"""	WRITE_ONCE(r45_ack, 1UL);
	fki_thread_wake(t);
"""

def change(s, a, b):
    if s.count(a) != 1:
        raise ValueError('bad anchor: '+a)
    return s.replace(a,b)

def instrument(path,header,mode):
    if mode not in ('observe','cancel','compete','stop','nogo'):
        raise ValueError('unexpected instrument')
    src=path.read_text()
    h=header.read_text()
    reg='static int r44_result = -EINPROGRESS;'
    h=change(h,reg,reg+'\n'+RECS)
    h=change(h,'\treturn r42_wait();','\tr45.native++;\n\treturn r42_wait();')
    h=change(h,'\twake_up_interruptible(&r43_queue);',
             '\tr45.notified++;\n\twake_up_interruptible(&r43_queue);')
    h=change(h,'\treturn register_random_ready_notifier(&r44_block);',
             '\tr45.reg = register_random_ready_notifier(&r44_block);\n\treturn r45.reg;')
    h=change(h,'\treturn unregister_random_ready_notifier(&r44_block);',
             '\tr45.drops++;\n\tr45.dropped = unregister_random_ready_notifier(&r44_block);\n\treturn r45.dropped;')
    h=change(h,'static void r43_observe_queued(void)\n{\n}',
             'static void r43_observe_queued(void)\n{\n\tr45.sleeps++;\n'
             '\tif (r45.locks || READ_ONCE(owner))\n\t\tr45.prebad++;\n}')
    pre='\tr44_result = r43_preflight(F49_GATE_LIMIT);'
    h=change(h,pre,'\tunsigned long start = jiffies;\n\tr45.checks++;\n'
             '\tif (r45.locks || !r43_allowed())\n\t\tr45.prebad++;\n'+pre+
             '\n\tr45.elapsed = jiffies - start;\n'
             '\tif (r45.locks || READ_ONCE(owner))\n\t\tr45.prebad++;')
    h=change(h,'\tstatus = kthread_stop(t);','\tstatus = kthread_stop(t);\n'
             '\tr45.done = !!done;\n\tr45.joined = !status;')
    if mode=='cancel':
        h=change(h,'wait_for_completion_timeout(&r44_done, F49_GATE_LIMIT + HZ)',
                 'wait_for_completion_timeout(&r44_done, HZ / 4)')
    comps=mode in ('compete','stop')
    h+=FINAL
    if comps:
        h+=EXTRA
    at='\tWRITE_ONCE(owner,current);'
    before='\tr45.workers++;\n\tif (r45.locks != 1 || r45.unlocks || READ_ONCE(r44_helper) ||\n'\
           '\t    !r45.joined || r44_result || READ_ONCE(owner))\n\t\tr45.workbad++;\n'
    wait='\n\tcancel = fki49_worker_gate(&never, F49_GATE_LIMIT);\n\tif (cancel)\n\t\tgoto done;'
    src=change(src,at,before+at+(wait if mode=='nogo' else ''))
    ck='\tcancel = r44_owner_check();\n\tif (cancel)\n\t\tgoto done;\n'
    src=change(src,ck,ck+'\tr45.owned++;\n'+(PAUSE if comps else ''))
    src=change(src,'\trc = r44_before_lock();\n\tif (rc)\n\t\treturn rc;',
               '\trc = r44_before_lock();\n\tif (rc)\n\t\treturn r45_end(rc);')
    src=change(src,'\tget_online_cpus(); /* 4.9 hotplug read exclusion while fixture is bound */',
               '\tget_online_cpus(); /* 4.9 hotplug read exclusion while fixture is bound */\n\tr45.locks++;')
    src=change(src,'\tput_online_cpus();','\tput_online_cpus();\n\tr45.unlocks++;')
    src=change(src,'\tfki_thread_stop(t);','\tfki_thread_stop(t);\n\tr45.joined_worker++;')
    src=change(src,'\treturn rc;\n}\nlate_initcall(run_fki49);',
               '\treturn r45_end(rc);\n}\nlate_initcall(run_fki49);')
    if comps:
        go='\tWRITE_ONCE(go,1UL);fki_thread_wake(t);\n'
        src=change(src,go,go+CHALLENGE+(ACK if mode=='compete' else ''))
    if mode in ('stop','nogo'):
        evt='finished' if mode=='stop' else 'started'
        src=change(src,'wait_for_completion_timeout(&'+evt+',3*HZ)',
                   'wait_for_completion_timeout(&'+evt+',HZ / 4)')
    path.write_text(src)
    (path.parent/'owner-check.h').write_text(h)
