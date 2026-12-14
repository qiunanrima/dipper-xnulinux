/* SPDX-License-Identifier: GPL-2.0-only */
/* Three in-memory records only; never a filesystem or device. */
static int sample_get(const struct sample **out, const char *name, const void *ctx)
{
	unsigned i;
	int rc = r44_owner_check();

	if (rc)
		return rc;
	if (ctx || name != fixed_name)
		return -ENOENT;
	attempts++;
	if (inject_error)
		return inject_error;
	for (i = 0; i < NSLOT; i++) {
		if (live[i])
			continue;
		live[i] = 1;
		got++;
		records[i] = (struct sample){bytes, sample_size};
		*out = &records[i];
		return 0;
	}
	return -ENOSPC;
}
/* Destruction only: the originating worker can scrub its private static
 * records even during cancellation. No data is touched or returned here. */
static void sample_put(void *token)
{
	unsigned i;

	if (current != READ_ONCE(owner) || !r44_context())
		return;
	for (i = 0; i < NSLOT; i++) {
		if (token != &records[i] || !live[i])
			continue;
		memzero_explicit(&records[i], sizeof(records[i]));
		live[i] = 0;
		put++;
		return;
	}
}
