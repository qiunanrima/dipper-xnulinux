/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R43_PREFLIGHT_PRIVATE_H
#define R43_PREFLIGHT_PRIVATE_H
/*
 * Single owner, single generation at a time. No public ABI or return ticket.
 * All waits occur without a CPU-hotplug lock. The Linux wait queue and
 * notifier are static, so even a failed unregister cannot leave a dangling
 * on-stack object. Never re-use the block after a failed unregister.
 */
#if defined(__KERNEL__) && (!defined(CONFIG_XNL49_R43_LINUX_TEST) || defined(R43_HOST_ORACLE))
#error "Explicitly enabled Linux test builds only"
#elif !defined(__KERNEL__) && !defined(R43_HOST_ORACLE)
#error "Not a userspace RNG service"
#endif

#define R43_LIMIT_TICKS (12UL * HZ)
static int r43_poisoned;

static int r43_park(unsigned long end)
{
	wait_queue_t wait;
	int rc = 0;
	long sig, left;

	init_wait_entry(&wait, 0);
	for (;;) {
		/* Set TASK_INTERRUPTIBLE and enqueue before rechecking. No
		 * notifier or stop wakeup can be lost in the test/sleep gap. */
		sig = prepare_to_wait_event(&r43_queue, &wait, TASK_INTERRUPTIBLE);
		if (kthread_should_stop() || rng_is_initialized())
			break;
		if (sig) {
			rc = (int)sig;
			break;
		}
		left = (long)(end - jiffies);
		if (left <= 0) {
			rc = -ETIMEDOUT;
			break;
		}
		r43_observe_queued();
		schedule_timeout(left);
	}
	finish_wait(&r43_queue, &wait);
	return rc;
}

static int r43_recheck(unsigned long end)
{
	if (!r43_allowed())
		return -EPERM;
	if (kthread_should_stop())
		return -ECANCELED;
	if ((long)(end - jiffies) <= 0)
		return -ETIMEDOUT;
	if (!rng_is_initialized())
		return -EAGAIN;
	return 0;
}

static int r43_preflight(unsigned long budget)
{
	unsigned long end;
	int reg, rc, drop;

	if (!r43_allowed())
		return -EPERM;
	if (!budget || budget > R43_LIMIT_TICKS)
		return -EINVAL;
	if (r43_poisoned)
		return -EIO;
	if (kthread_should_stop())
		return -ECANCELED;
	end = jiffies + budget;
	reg = r43_register();
	if (!reg) {
		rc = r43_park(end);
		drop = r43_unregister();
		if (drop)
			r43_poisoned = 1;
		if (rc || drop)
			return rc ? rc : drop;
	} else if (reg != -EALREADY) {
		return reg;
	}
	rc = r43_recheck(end);
	if (rc)
		return rc;
	/* 4.9.337: CRNG_READY never regresses. Only at this point can
	 * the original Linux call be made without an unbounded wait. */
	rc = r43_verified_wait();
	if (rc)
		return rc;
	return r43_recheck(end);
}
#endif
