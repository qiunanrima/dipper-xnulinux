/* SPDX-License-Identifier: GPL-2.0-only */
/* Private test only: one outstanding request, no extra owner or service. */
#if !defined(E48_VIRT) || !defined(__KERNEL__) || !defined(R44_OWNER_PROOF)
#error "Requires the isolated original Linux owner"
#endif
enum e50_phase { P_NONE, P_RUN, P_GAP, P_NOISE };
static enum e50_phase e50_phase;
static int e50_finished;
static struct {
	int observed, run, gap, stale_queued, empty_gap, duplicate, invalid;
	int running_after_wake, no_block, in_time, no_data, run_edges, checks;
	int old_epoch, old_session, invalidated, merged;
} e50;
static int e50_submit(enum g47_action op, u64 s, u64 e,
		      unsigned long off, unsigned long len, enum e50_phase phase,
		      unsigned long end);

/* The original owner is alive and is responsible for stopping this peer.
 * No state write. The private queue can contain only this owner. */
static bool e50_observe(bool queued)
{
	unsigned long flags;
	struct task_struct *t = READ_ONCE(owner);
	bool ok;

	if (!t)
		return false;
	spin_lock_irqsave(&e48_events.lock, flags);
	ok = (queued == !!waitqueue_active(&e48_events)) &&
	     READ_ONCE(t->state) == (queued ? TASK_INTERRUPTIBLE : TASK_RUNNING);
	spin_unlock_irqrestore(&e48_events.lock, flags);
	return ok;
}

/* Written and read only by the test peer until join. */
static int e50_edges_before;
static void e50_before(void)
{
	if (e50_phase == P_NONE)
		return;
	e50_edges_before = ea.notified;
	if (!e50_observe(e50_phase != P_RUN))
		e50.invalid++;
	else
		e50.observed++;
}

/* Observe the original E48 notify BEFORE any deliberate extra wake. */
static void e50_after(void)
{
	bool edge = ea.notified != e50_edges_before;

	if (e50_phase == P_NONE)
		return;
	if (e50_phase == P_NOISE) {
		if (edge || e48_reply != -ESTALE || !e50_observe(true))
			e50.invalid++;
		else
			e50.stale_queued++;
	} else if (!e50_observe(false)) {
		e50.invalid++;
	} else if (e50_phase == P_GAP) {
		if (!edge || e48_reply != 4)
			e50.invalid++;
		else
			e50.gap++;
	} else {
		e50.run++;
		if (edge)
			e50.run_edges++;
	}
	/* Two redundant hints, not additional data posts. In P_NOISE there
	 * was no valid data or notify: make only a spurious wake instead. */
	if (edge || e50_phase == P_NOISE) {
		wake_up_interruptible(&e48_events);
		wake_up_interruptible(&e48_events);
		e50.duplicate += 2;
	}
	if (e50_observe(false))
		e50.running_after_wake++;
	else
		e50.invalid++;
}
