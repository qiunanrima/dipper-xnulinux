// SPDX-License-Identifier: GPL-2.0-only
/*
 * Test instrumentation inside the disposable Linux/QEMU translation unit.
 * Never add it to an owner implementation or a phone kernel.
 *
 * The preceding V1 probe owns the same owner, slot, snapshot and counters.
 * The C25 harness is synthetic; transfer test state only after a successful
 * V1 join and verified terminal state. No claim of real owner retirement.
 */
static int c31_transfer(void)
{
	if (READ_ONCE(owner) || outcome || halted != 1 || written != 108 ||
	    chunks != 2 || !EMPTY_OBJ(slot) || !EMPTY_OBJ(snapshot) ||
	    !EMPTY_OBJ(receipt) || verified_generation || !EMPTY_OBJ(c4) ||
	    !EMPTY_OBJ(c4_local) || !EMPTY_OBJ(c5) || c5_parked() ||
	    atomic_read(&finish_gate) != FKI49_OPEN || silent() ||
	    fki_version() != -EOPNOTSUPP || fki_caps())
		return -EPROTO;
#ifdef CONFIG_XNL49_DIPPER_CONSOLE23
	if (!c23.legacy_closed || c23.legacy_cursor != 108 || c23.gen ||
	    c23.draining || c23.sending || c23.uncertain || c23.status ||
	    c23.accepted || c23.returned || c23.acked || c23.submitted ||
	    c23.attempted)
		return -EPROTO;
	/* Only the harness-created V1 diagnostic has completed. No live offer. */
	memzero_explicit(&c23, sizeof(c23));
#endif
	written = chunks = halted = 0;
	if (!silent() || !EMPTY_OBJ(c31_trace))
		return -EUCLEAN;
	pr_info("C31 transfer linux=1 prior=108 chunks=2 halt=1 joined=1 scoped=%d fixture_reset=1 empty=1\n",
		SCOPED);
	return 0;
}

static int c31_report(const struct r49_batch *b, u64 g, struct r49_report *r)
{
	if (r49_inspect(b, g, r) != -EOPNOTSUPP || r->generation != g ||
	    r->wired != R49_HOST || r->seen != R49_HOST || r->missing ||
	    r->absent != R49_ABSENT || r->local != R49_LOCAL ||
	    !(r->absent & R49_BIT(R49_IDLE810)) ||
	    !(r->absent & R49_BIT(R49_EVENTS)) || r->version != -EOPNOTSUPP ||
	    r->caps)
		return -EPROTO;
	return 0;
}

static int c31_case(struct t20_state *t, u64 hz, enum scenario n,
		    struct r49_batch *b)
{
	struct r49_report before, after;
	u64 g = n + 25;
	/* An armed but too-early #810, then #812, zero/one/two #996
	 * fragments, and a final #810 unless a failed post terminated it. */
	static const unsigned long scoped[] = { 810, 812, 996, 996, 810 };
	static const unsigned long off[] = { 810, 812, 810 };
	unsigned int count = SCOPED ? (n == BAD_POST ? 3 : 5) : 3;
	int rc;

	if (!EMPTY_OBJ(c31_trace) || !silent() || b->live)
		return -EUCLEAN;
	rc = r49_begin(b, g, FKI_VERSION, LINUX64_ABI_VERSION);
	if (rc)
		return rc;
	rc = r49_observe_linked(b, g);
	if (!rc)
		rc = c31_report(b, g, &before);
	if (!rc) {
		c31_trace.gen = g;
		rc = run_case(t, hz, n);
		if (!rc && (c31_trace.gen != g || c31_trace.mismatch ||
		    c31_trace.n != count ||
		    memcmp(c31_trace.ops, SCOPED ? scoped : off,
			   count * sizeof(c31_trace.ops[0])) ||
		    t->latest.id.owner != g || !silent()))
			rc = -EPROTO;
		memzero_explicit(&c31_trace, sizeof(c31_trace));
	}
	if (!rc && (c31_report(b, g, &after) ||
		    memcmp(&before, &after, sizeof(before)) ||
		    r49_note(b, g, R49_IDLE810) != -EOPNOTSUPP ||
		    r49_inspect(b, g, &after) != -EOPNOTSUPP ||
		    after.generation || after.wired || after.seen ||
		    after.caps || after.version != -EOPNOTSUPP))
		rc = -EPROTO;
	if (r49_end(b, g) || b->live || b->generation != g ||
	    r49_begin(b, g, FKI_VERSION, LINUX64_ABI_VERSION) != -ESTALE ||
	    b->live || !EMPTY_OBJ(c31_trace))
		return -EUCLEAN;
	if (!rc)
		pr_info("C31 check gen=%llu calls=%u wired=%x excluded810=1 stale=-116 same=1 version=%d caps=%lu\n",
			g, count, before.wired, before.version, before.caps);
	return rc;
}

static int __init c31_init(void)
{
	int rc;

	if (!of_machine_is_compatible("linux,dummy-virt"))
		return -ENODEV;
	/* This C29 function is byte-for-byte the original patched source. */
	rc = run_fki49();
	if (!rc && enabled) {
		rc = c31_transfer();
		if (!rc)
			rc = c25_init();
		if (!rc && (!silent() || !EMPTY_OBJ(c31_trace) ||
			    fki_version() != -EOPNOTSUPP || fki_caps()))
			rc = -EUCLEAN;
		if (!rc)
			pr_info("C31 PASS generations=7 shared_slot=1 v1links=13 entry=0 admitted=0 version=-95 caps=0\n");
	}
	if (rc)
		pr_err("C31 FAIL rc=%d\n", rc);
	return rc;
}
late_initcall(c31_init);
