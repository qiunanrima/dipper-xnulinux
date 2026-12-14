/* SPDX-License-Identifier: GPL-2.0-only */
/* Append only to pinned J50 private code. Model the order of three opaque
 * samples and one uninterrupted Linux channel, not upstream data or a guest. */
static struct {
	unsigned flow, samples, open_releases, joined_open, before_wait, after_wait;
	int mismatch, close_rc, teardown, empty_before_close;
} jb;

/* Read-only measurements. The original owner already holds the hotplug
 * exclusion. Never use the observation as a credential, even on stop. */
static int j51_channel_state(void)
{
	unsigned long flags;
	int state = -1;

	if (current != READ_ONCE(owner) || !r44_context() ||
	    raw_smp_processor_id() != 0 || !cpu_online(0))
		return -1;
	raw_spin_lock_irqsave(&g47_lock, flags);
	if (serial == 1 && epoch_serial == 1 && gs.session == 1 && gs.epoch == 1 &&
	    gs.channel.end[C4_FKI].open && gs.channel.end[C4_PEER].open &&
	    !gs.channel.end[C4_FKI].hup && !gs.channel.end[C4_PEER].hup &&
	    READ_ONCE(g47_peer))
		state = 1;
	else if (!gs.session && !gs.epoch && !gs.channel.end[C4_FKI].open &&
		 !gs.channel.end[C4_PEER].open && !gs.event)
		state = 0;
	raw_spin_unlock_irqrestore(&g47_lock, flags);
	return state;
}

static unsigned j51_mask(void)
{
	return (!!j50_live[0]) | ((!!j50_live[1]) << 1) | ((!!j50_live[2]) << 2);
}

/* Sample after the fixture actually stores/clears each backing record.
 * 1=A, 2=B, 3=claimed channel, 4=C, 5=-C, 6=-A, 7=-B, 8=closed.
 * No gate outcome is manufactured here. The checks observe only the same
 * owner's three static occupancy bits and the protected channel state. */
static void j51_observe(unsigned stage)
{
	static const unsigned masks[] = {0,1,3,3,7,3,2,0,0};
	int state = j51_channel_state();

	if (!stage || stage > 8 || jb.samples >= 8 || masks[stage] != j51_mask() ||
	    state != (stage >= 3 && stage <= 7)) {
		jb.mismatch++;
		return;
	}
	jb.flow = 10 * jb.flow + stage;
	jb.samples++;
	if (stage == 4)
		jb.joined_open++;
	if (stage >= 5 && stage <= 7)
		jb.open_releases++;
}
#define J51_REQUIRE(expr) do { if (!(expr)) { ja.fault = __LINE__; rc = -EINVAL; goto out; } } while (0)
static int j50_run(void)
{
	struct j50_ticket a = {0}, b = {0}, c = {0}, unused = {0};
	unsigned k;
	int rc = r44_owner_check();
	int gate;

	if (rc)
		return rc;
	if (ja.entered || !j50_empty() || j50_sequence || !r45.owned || r44_result)
		return -EINVAL;
	ja.entered = 1;
	j50_sample_size = sizeof(j50_bytes);
	J51_REQUIRE(!j50_acquire(SIDE_A, &a));
	J51_REQUIRE(!j50_acquire(SIDE_B, &b));
	J51_REQUIRE(j50_acquire(SIDE_A, &unused) == -EBUSY && !unused.serial && j50_attempts == 2);
	ja.busy = 1;
	J51_REQUIRE(!j50_inspect_span(a, 0, 64) && !j50_inspect_span(b, 63, 1));
	ja.before = 2;
	rc = j51_open();
	if (rc)
		goto out;
	j51_observe(3);
	J51_REQUIRE(!jb.mismatch);
#ifdef J50_MISSING
	j50_inject_error = -ENOENT;
#endif
	rc = j50_acquire(REQUIRED_C, &c);
	j50_inject_error = 0;
	if (rc) {
		if (rc == -ENOENT && !c.slot && !c.serial && !j50_held[REQUIRED_C].handle)
			ja.absent = 1;
		goto out;
	}
	J51_REQUIRE(!jb.mismatch && !j50_inspect_span(c, 0, 64));
	J51_REQUIRE(j51_channel_state() == 1 && j51_mask() == 7);
	jb.before_wait = 1;
	rc = j51_exchange();
	ja.wake = rc;
	if (j51_channel_state() == 1 && j51_mask() == 7)
		jb.after_wait = 1;
	else
		jb.mismatch++;
	if (rc)
		goto out;
	J51_REQUIRE(!j50_inspect_span(a, 0, 64) && !j50_inspect_span(b, 63, 1) &&
		    !j50_inspect_span(c, 0, 64));
	ja.after = 3;
	J51_REQUIRE(!j50_inspect_span(c, 64, 0) && j50_inspect_span(c, 64, 1) == -ERANGE &&
		    j50_inspect_span(a, ~0UL, 0) == -ERANGE && j50_inspect_span(b, 1, ~0UL) == -ERANGE);
	ja.eof = 4;
#ifdef J50_LATE
	ja.late = 1;
	rc = j50_inspect_span(c, 64, 1);
#endif
out:
	j50_keep_trace = 1;
	gate = r44_owner_check();
	if (gate) {
		if (j50_acquire(REQUIRED_C, &unused) == gate && j50_inspect_span(c, 0, 1) == gate &&
		    j50_drop(c) == gate && j50_unwind() == gate)
			ja.revoked = 4;
		if (!rc)
			rc = gate;
	}
	for (k = 0; k < 2; k++) {
		int clean = gate ? j50_destruct() : j50_unwind();

		if (clean || !j50_empty()) {
			ja.fault = __LINE__;
			if (!rc)
				rc = clean ? clean : -EINVAL;
			j50_destruct();
			break;
		}
		ja.loops++;
	}
	for (k = 0; k < j50_n_released; k++)
		ja.trace = 10 * ja.trace + j50_release_trace[k] + 1;
	if (!gate && j50_drop(a) == -ESTALE && j50_inspect_span(a, 0, 1) == -ESTALE)
		ja.stale = 2;
	if (serial) {
		if (j50_empty() && j51_channel_state() == 1)
			jb.empty_before_close = 1;
		else
			jb.mismatch++;
		/* On cancellation this MUST fail with -ECANCELED. Only the
		 * original non-publishing E48 owner teardown can then scrub gs. */
		jb.close_rc = g47_owner_op(G_CLOSE, 1, 1, 0, 0);
		if (!jb.close_rc)
			j51_observe(8);
		else if (!rc)
			rc = jb.close_rc;
		e48_end();
		if (jb.close_rc && gate && !j51_channel_state()) {
			jb.teardown = 1;
			j51_observe(8);
		}
	}
	memzero_explicit(j50_release_trace, sizeof(j50_release_trace));
	j50_keep_trace = 0;
	j50_sample_size = 0;
	if (jb.mismatch && !rc)
		rc = -EINVAL;
	ja.result = rc;
	return rc;
}
#undef J51_REQUIRE
static void __init j50_report(void)
{
	pr_info("J51 LEASE entered=%d busy=%d stale=%d before=%d wake=%d after=%d eof=%d absent=%d late=%d revoked=%d outsider=%d emergency=%d trace=%d loops=%d result=%d fault=%d attempts=%u got=%u put=%u empty=%d\n",
		ja.entered, ja.busy, ja.stale, ja.before, ja.wake, ja.after, ja.eof, ja.absent, ja.late,
		ja.revoked, ja.outsider, ja.emergency, ja.trace, ja.loops, ja.result, ja.fault,
		j50_attempts, j50_got, j50_put, j50_empty());
	pr_info("L51 ORDER flow=%u samples=%u open_releases=%u joined_open=%u before_wait=%u after_wait=%u mismatch=%d close_rc=%d teardown=%d empty_before_close=%d\n",
		jb.flow, jb.samples, jb.open_releases, jb.joined_open, jb.before_wait, jb.after_wait,
		jb.mismatch, jb.close_rc, jb.teardown, jb.empty_before_close);
}
