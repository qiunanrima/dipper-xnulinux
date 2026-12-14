/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Translation-unit-local, one-shot R44 host test, not an FKI service.
 * Test generator is the only includer. No _init_ path may call this outside
 * the private generated test; no runtime knob, stored pass flag or ticket.
 */
#if !defined(R44_OWNER_PROOF)
#error "isolated host test only"
#endif
#ifdef __KERNEL__
#include <linux/kthread.h>
#include <linux/random.h>
#include <linux/notifier.h>
#include <linux/wait.h>
#if !defined(CONFIG_ARM64_4K_PAGES) || !defined(CONFIG_PREEMPT_COUNT) || !defined(CONFIG_SMP) || !defined(CONFIG_HOTPLUG_CPU)
#error "test needs the pinned, preempt-counted, ARM64 4K SMP configuration"
#endif
#endif

/* This task is only allowed to check Linux RNG readiness. It never becomes
 * owner. It starts and exits before the original hotplug section. */
static struct task_struct *r44_helper;
static DECLARE_COMPLETION(r44_done);
static DECLARE_WAIT_QUEUE_HEAD(r43_queue);
static int r44_used;
static int r44_result = -EINPROGRESS;

static int r44_context(void)
{
	return !in_interrupt() && !irqs_disabled() && !in_atomic();
}

static int r44_inactive(void)
{
	return !READ_ONCE(owner) && !READ_ONCE(go) && !READ_ONCE(halted);
}

static int r43_allowed(void)
{
	return current == READ_ONCE(r44_helper) && r44_inactive() &&
	       r44_context() && raw_smp_processor_id() == 0 && cpu_online(0);
}

static int r42_permitted(void)
{
	return r43_allowed() && !kthread_should_stop() && rng_is_initialized();
}
#include "rng_wait_private.h"

static int r43_verified_wait(void)
{
	return r42_wait();
}

static int r44_notify(struct notifier_block *n, unsigned long v, void *arg)
{
	wake_up_interruptible(&r43_queue);
	return NOTIFY_DONE;
}
static struct notifier_block r44_block = { .notifier_call = r44_notify };

static int r43_register(void)
{
	return register_random_ready_notifier(&r44_block);
}

static int r43_unregister(void)
{
	return unregister_random_ready_notifier(&r44_block);
}

static void r43_observe_queued(void)
{
}
#include "preflight.h"

static int r44_check_only(void *unused)
{
	r44_result = r43_preflight(F49_GATE_LIMIT);
	complete(&r44_done);
	/* Remain alive until our own controller has requested stop. */
	for (;;) {
		set_current_state(TASK_UNINTERRUPTIBLE);
		if (kthread_should_stop())
			break;
		schedule();
	}
	__set_current_state(TASK_RUNNING);
	return 0;
}

/* Only the original single late-init controller reaches this. It is not
 * safe to offer as a concurrent entry point, and none is added. */
static int __init r44_before_lock(void)
{
	struct task_struct *t;
	unsigned long done;
	int status;

	BUILD_BUG_ON(!__same_type(&r42_wait, &fki_random_wait));
	BUILD_BUG_ON(!__same_type(&r42_wait, &wait_for_random_bytes));
	if (r44_used)
		return -EALREADY;
	r44_used = 1;
	if (!r44_context() || !r44_inactive() || READ_ONCE(r44_helper))
		return -EPERM;
	if (!cpu_online(0))
		return -ENODEV;
	t = kthread_create(r44_check_only, NULL, "r44-precheck");
	if (IS_ERR(t))
		return PTR_ERR(t);
	kthread_bind(t, 0);
	WRITE_ONCE(r44_helper, t);
	wake_up_process(t);
	done = wait_for_completion_timeout(&r44_done, F49_GATE_LIMIT + HZ);
	status = kthread_stop(t);
	WRITE_ONCE(r44_helper, NULL);
	if (!done)
		return -ETIMEDOUT;
	if (r44_result)
		return r44_result;
	if (status)
		return status;
	if (!r44_inactive() || !r44_context())
		return -EPERM;
	return rng_is_initialized() ? 0 : -EAGAIN;
}

/* This is a denial-only additional checkpoint. The existing owner, go,
 * scheduler checks, hotplug exclusion, stop/halt and hostcall gates remain.
 * Crucially, this function never sleeps to obtain RNG readiness. */
static int r44_owner_check(void)
{
	int rc;

	if (current != READ_ONCE(owner) || READ_ONCE(halted) || !READ_ONCE(go) ||
	    READ_ONCE(r44_helper) || !r44_context() ||
	    raw_smp_processor_id() != 0 || !cpu_online(0))
		return -EPERM;
	rc = fki49_worker_checkpoint();
	if (rc)
		return rc;
	if (!rng_is_initialized())
		return -EAGAIN;
	return fki49_worker_checkpoint();
}
