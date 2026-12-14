// SPDX-License-Identifier: GPL-2.0-only
/* Independent disposable Linux virt workload; deliberately no FKI includes.
 * - No entropy data is supplied, consumed, inspected, recorded or credited.
 * - This is an independent Linux consumer of readiness, not a readiness
 *   override or a production path. No hook or signal to the supervisor.
 * - Linux wait_for_random_bytes() may block; an external VM budget applies.
 */
#if !defined(__KERNEL__) || !defined(R46_DISPOSABLE_VIRT)
#error "Not enabled. Linux-only, isolated VM experiment."
#endif
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/cpu.h>
#include <linux/kthread.h>
#include <linux/random.h>
#include <linux/completion.h>
#include <linux/sched.h>
#include <linux/jiffies.h>

static DECLARE_COMPLETION(stopped);
static struct task_struct *consumer;
static int already;
static int result = -EINPROGRESS;
static unsigned long dt;

static int r46_consume(void *unused)
{
	unsigned long start;

	/* Give the independent initcall a short head start. This is not
	 * the owner, the preflight helper, or a component of either. */
	schedule_timeout_uninterruptible(4);
	if (rng_is_initialized()) {
		result = -EALREADY;
		goto out;
	}
	pr_info("R46 consume cold=1\n");
	start = jiffies;
	result = wait_for_random_bytes();
	dt = jiffies - start;
out:
	complete(&stopped);
	return result;
}

static int __init r46_front(void)
{
	struct task_struct *task;

	BUILD_BUG_ON(HZ != 100);
	already = !!rng_is_initialized();
	pr_info("R46 initial=%d\n", already);
	if (already)
		return 0;
	task = kthread_create(r46_consume, NULL, "r46-linux-wait");
	if (IS_ERR(task))
		return PTR_ERR(task);
	get_task_struct(task);
	consumer = task;
	wake_up_process(task);
	return 0;
}
late_initcall(r46_front);

static int __init r46_back(void)
{
	int rc;

	if (already) {
		pr_info("R46 skipped=1\n");
		return 0;
	}
	if (!consumer)
		return -EINVAL;
	if (!wait_for_completion_timeout(&stopped, HZ)) {
		/* No signal or forced stop. The controller reports failure; the
		 * VM is discarded. All storage lives for the lifetime of Linux. */
		put_task_struct(consumer);
		consumer = NULL;
		pr_info("R46 incomplete=1\n");
		return -ETIMEDOUT;
	}
	rc = kthread_stop(consumer);
	put_task_struct(consumer);
	consumer = NULL;
	pr_info("R46 joined=1 rc=%d result=%d ready=%d elapsed=%lu\n",
		rc, result, !!rng_is_initialized(), dt);
	if (rc || result)
		return rc ? rc : result;
	return rng_is_initialized() ? 0 : -EAGAIN;
}
late_initcall_sync(r46_back);
