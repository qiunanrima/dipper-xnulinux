/* SPDX-License-Identifier: GPL-2.0-only */
/* Test rendezvous, never an owner event. In P_GAP/P_NOISE the peer must
 * have completed BEFORE the original schedule_timeout; never block on a
 * completion here. No affinity, IRQ or preemption changes. */
static int e50_submit(enum g47_action op, u64 s, u64 e,
		      unsigned long off, unsigned long len, enum e50_phase phase,
		      unsigned long end)
{
	unsigned long before = READ_ONCE(current->nvcsw);
	int seq, rc = r44_owner_check();

	if (rc)
		return rc;
	if (e50_phase != P_NONE || phase == P_NONE || ea.sent != ea.replies ||
	    (phase != P_RUN && !ea.selected) || !e50_observe(phase != P_RUN))
		return -EINVAL;
	seq = ea.sent + 1;
	/* Published with e48_request by the existing sequence release. */
	e50_phase = phase;
	rc = e48_send(op, s, e, off, len, false);
	if (rc)
		return rc;
	while (smp_load_acquire(&e50_finished) != seq) {
		if (time_after_eq(jiffies, end) || kthread_should_stop())
			return -ETIMEDOUT;
		if (ea.selected)
			cpu_relax();
		else
			/* UP control: give peer a turn, remaining runnable. */
			schedule();
	}
	e50_phase = P_NONE;
	if (!e50_observe(false) || READ_ONCE(current->nvcsw) != before ||
	    time_after_eq(jiffies, end) || e50.invalid)
		return -EIO;
	e50.no_block++;
	/* Only P_RUN takes its command receipt now. GAP cases collect it
	 * after the event wait has returned and finish_wait has run. */
	return phase == P_RUN ? e48_answer() : 0;
}
