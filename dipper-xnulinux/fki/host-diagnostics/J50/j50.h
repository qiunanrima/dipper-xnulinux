/* SPDX-License-Identifier: GPL-2.0-only */
#if !defined(__KERNEL__) || !defined(E48_VIRT) || !defined(R44_OWNER_PROOF) || !defined(J50_PRIVATE_VIRT)
#error "J50 is restricted to its disposable Linux virt diagnostic"
#endif
/* GENERATED_B49_HERE */

static struct {
	int entered, busy, stale, before, wake, after, eof, absent, late;
	int revoked, outsider, emergency, trace, loops, result, fault;
} ja;

static int j50_empty(void)
{
	unsigned i;

	for (i = 0; i < NSLOT; i++) {
		if (j50_live[i] || j50_records[i].data || j50_records[i].size ||
		    j50_held[i].handle || j50_held[i].p ||
		    j50_held[i].serial || j50_held[i].size)
			return 0;
	}
	return j50_got == j50_put;
}

/* On cancellation the normal gate remains closed, including to the prior
 * worker. Destruction of its fixed records is the only remaining operation. */
static int j50_destruct(void)
{
	static const unsigned order[] = {REQUIRED_C, SIDE_A, SIDE_B};
	unsigned i;

	if (current != READ_ONCE(owner) || !r44_context() ||
	    raw_smp_processor_id() != 0 || !cpu_online(0))
		return -EPERM;
	for (i = 0; i < NSLOT; i++) {
		unsigned k = order[i];
		void *h = j50_held[k].handle;

		if (!h)
			continue;
		if (j50_n_released >= NSLOT)
			return -EOVERFLOW;
		memzero_explicit(&j50_held[k], sizeof(j50_held[k]));
		j50_shadow_put(h);
		j50_release_trace[j50_n_released++] = k;
		ja.emergency++;
	}
	return 0;
}
#ifdef E48_STOP
/* Controller is a different Linux task and never receives a ticket. */
static void j50_wrong_controller(void)
{
	struct j50_ticket dummy = {SIDE_A, 0};

	if (j50_acquire(REQUIRED_C, &dummy) == -EPERM &&
	    j50_inspect_span(dummy, 0, 0) == -EPERM &&
	    j50_drop(dummy) == -EPERM && j50_unwind() == -EPERM &&
	    j50_destruct() == -EPERM)
		ja.outsider = 5;
}
#endif

#define J50_ENSURE(expr) do { if (!(expr)) { ja.fault = __LINE__; rc = -EINVAL; goto out; } } while (0)
static int j50_run(void)
{
	struct j50_ticket a = {0}, b = {0}, c = {0}, old = {0};
	unsigned k;
	int rc = r44_owner_check();
	int gate;

	if (rc)
		return rc;
	if (ja.entered || !j50_empty() || j50_sequence || !r45.owned || r44_result)
		return -EINVAL;
	ja.entered = 1;
	j50_sample_size = sizeof(j50_bytes);
	J50_ENSURE(!j50_acquire(SIDE_A, &old));
	J50_ENSURE(!j50_acquire(SIDE_B, &b));
	J50_ENSURE(j50_acquire(SIDE_A, &a) == -EBUSY && !a.serial && j50_attempts == 2);
	ja.busy = 1;
	J50_ENSURE(!j50_drop(old) && !j50_acquire(SIDE_A, &a));
	J50_ENSURE(j50_held[SIDE_A].handle == &j50_records[0] && a.serial != old.serial);
	J50_ENSURE(j50_drop(old) == -ESTALE && j50_inspect_span(old, 0, 1) == -ESTALE);
	ja.stale = 2;
	J50_ENSURE(!j50_inspect_span(a, 0, 64) && !j50_inspect_span(b, 63, 1));
	ja.before = 2;
	/* Keep both local references live over the unmodified E48 wait/wake.
	 * Never give the producer an address or copy resource bytes into E48. */
	rc = e48_begin();
	e48_end();
	ja.wake = rc;
	if (rc)
		goto out;
	J50_ENSURE(!j50_inspect_span(a, 0, 64) && !j50_inspect_span(b, 63, 1));
	ja.after = 2;
	J50_ENSURE(!j50_inspect_span(a, 64, 0) && j50_inspect_span(b, 64, 1) == -ERANGE &&
		    j50_inspect_span(a, ~0UL, 0) == -ERANGE && j50_inspect_span(b, 1, ~0UL) == -ERANGE);
	ja.eof = 4;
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
	J50_ENSURE(!j50_inspect_span(c, 0, 64));
#ifdef J50_LATE
	/* Deliberate one-byte overshoot on C; propagate the actual result. */
	ja.late = 1;
	rc = j50_inspect_span(c, 64, 1);
#endif
out:
	j50_keep_trace = 1;
	gate = r44_owner_check();
	if (gate) {
		if (j50_acquire(REQUIRED_C, &c) == gate && j50_inspect_span(a, 0, 1) == gate &&
		    j50_drop(a) == gate && j50_unwind() == gate)
			ja.revoked = 4;
		if (!rc)
			rc = gate;
	}
	for (k = 0; k < 2; k++) {
		int clean = gate ? j50_destruct() : j50_unwind();

		if (clean || !j50_empty()) {
			/* A stop during the ordinary drain cannot permit another
			 * access. Destroy only our own inert records and fail. */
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
	memzero_explicit(j50_release_trace, sizeof(j50_release_trace));
	j50_keep_trace = 0;
	j50_sample_size = 0;
	ja.result = rc;
	return rc;
}
#undef J50_ENSURE
static void __init j50_report(void)
{
	pr_info("J50 STATS entered=%d busy=%d stale=%d before=%d wake=%d after=%d eof=%d absent=%d late=%d revoked=%d outsider=%d emergency=%d trace=%d loops=%d result=%d fault=%d attempts=%u got=%u put=%u empty=%d\n",
		ja.entered, ja.busy, ja.stale, ja.before, ja.wake, ja.after, ja.eof, ja.absent, ja.late,
		ja.revoked, ja.outsider, ja.emergency, ja.trace, ja.loops, ja.result, ja.fault,
		j50_attempts, j50_got, j50_put, j50_empty());
}
