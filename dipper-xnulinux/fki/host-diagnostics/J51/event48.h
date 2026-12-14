/* SPDX-License-Identifier: GPL-2.0-only */
/* E48 private channel-zero readiness. One bounded, disposable test only.
 * This is normal Linux task context, not a foreign return or an interrupt. */
#include "e48-core.h"
static DECLARE_WAIT_QUEUE_HEAD(e48_commands);
static DECLARE_COMPLETION(e48_release);
static DECLARE_COMPLETION(e48_done);
#ifdef E48_STOP
static DECLARE_COMPLETION(e48_armed);
#endif
static struct {
	enum g47_action op;
	u64 s, e;
	unsigned long off, len;
	bool wait;
} e48_request;
static int e48_sequence, e48_reply;

/* Test-owner-only wait. A queue entry is registered before the second
 * pending check. The producer publishes under the channel lock and drops
 * it before waking this queue. Never pass in an external flag or task.
 * Every retry, even a wake without an event, pays from the same deadline.
 * This operation only observes a hint. Take is a separate validated step. */
enum e48_test_sync { E_NOW, E_RELEASE_PEER, E_NOTIFY_STOP_TEST };
static int e48_wait(u64 s, u64 e, long budget, enum e48_test_sync sync)
{
	wait_queue_t w;
	unsigned long end, left, now, before;
	bool armed = false, slept = false;
	long interrupted;
	int rc = r44_owner_check();

	if (rc)
		return rc;
	if (budget <= 0 || budget > HZ)
		return -EINVAL;
	end = jiffies + budget;
	init_wait_entry(&w, 0);
	for (;;) {
		interrupted = prepare_to_wait_event(&e48_events, &w, TASK_INTERRUPTIBLE);
		rc = g47_owner_op(G_PEEK, s, e, 0, 0);
		if (rc < 0)
			break;
		if (interrupted || signal_pending(current)) {
			rc = -EINTR;
			break;
		}
		if (rc)
			break;
		now = jiffies;
		if (time_after_eq(now, end)) {
			rc = -ETIMEDOUT;
			break;
		}
		left = end - now;
		if (!armed) {
			armed = true;
			/* Test barriers only. No completion is used as a proxy
			 * for receipt of a byte-channel notification. */
			if (sync == E_RELEASE_PEER) {
				WRITE_ONCE(e48_test_deadline, end);
				complete(&e48_release);
			}
#ifdef E48_STOP
			if (sync == E_NOTIFY_STOP_TEST)
				complete(&e48_armed);
#endif
		}
		before = READ_ONCE(current->nvcsw);
		schedule_timeout(left);
		if (READ_ONCE(current->nvcsw) != before)
			slept = true;
	}
	finish_wait(&e48_events, &w);
	if (slept)
		ea.slept++;
	if (rc == FKI_EVENT_CHAN(0)) {
		if (!armed) {
			ea.pre++;
		} else if (slept && time_before(jiffies, end)) {
			ea.sleep_wake++;
		}
	} else if (rc == -ETIMEDOUT && slept && time_after_eq(jiffies, end)) {
		ea.timeouts++;
	} else if (rc == -ECANCELED && slept && time_before(jiffies, end)) {
		ea.stopped++;
	}
	return rc;
}

/* One fixed private request at a time: release/acquire at publication,
 * a completion after each operation for reply ownership. No polling. */
static int g47_peer_worker(void *unused)
{
	int seq = 0;
	long left;

	ea.actual = raw_smp_processor_id();
	if (e48_wait(1, 0, 10, E_NOW) == -EPERM &&
	    g47_owner_op(G_TAKE, 1, 0, 0, 0) == -EPERM)
		ea.wrong = 2;
	for (;;) {
		int rc = wait_event_interruptible(e48_commands,
			kthread_should_stop() || smp_load_acquire(&e48_sequence) != seq);

		if (kthread_should_stop())
			return 0;
		if (rc)
			continue;
		seq = smp_load_acquire(&e48_sequence);
		if (e48_request.wait) {
			if (!wait_for_completion_timeout(&e48_release, HZ)) {
				e48_reply = -ETIMEDOUT;
				complete(&e48_done);
				continue;
			}
			/* Keep the event producer back for two scheduler ticks
			 * after registration. The owner proves a context switch. */
			left = 2;
			while (left && !kthread_should_stop()) {
				set_current_state(TASK_INTERRUPTIBLE);
				if (kthread_should_stop())
					break;
				left = schedule_timeout(left);
			}
			__set_current_state(TASK_RUNNING);
		}
		if (kthread_should_stop())
			return 0;
		e48_reply = g47_peer_op(e48_request.op, e48_request.s, e48_request.e,
					e48_request.off, e48_request.len);
		if (e48_reply == -ESTALE && e48_inside_wait())
			ea.late_queued++;
		complete(&e48_done);
	}
}

static int e48_answer(void)
{
	int rc = r44_owner_check();

	if (rc)
		return rc;
	if (ea.sent != ea.replies + 1)
		return -EINVAL;
	if (!wait_for_completion_timeout(&e48_done, HZ))
		return -ETIMEDOUT;
	ea.replies++;
	return e48_reply;
}

static int e48_send(enum g47_action op, u64 s, u64 e, unsigned long off,
		    unsigned long len, bool deferred)
{
	int rc = r44_owner_check();

	if (rc)
		return rc;
	if (ea.sent != ea.replies || !READ_ONCE(g47_peer) || ea.sent >= 16)
		return -EINVAL;
	e48_request.op = op;
	e48_request.s = s;
	e48_request.e = e;
	e48_request.off = off;
	e48_request.len = len;
	e48_request.wait = deferred;
	ea.sent++;
	smp_store_release(&e48_sequence, ea.sent);
	wake_up_interruptible(&e48_commands);
	return deferred ? 0 : e48_answer();
}

/* No XNU-open channel in this fixture. Channel 0 is reserved by the host.
 * Run the raw-take-before-mask rule; never store into a foreign target.
 * This is a negative mask control, not a test of a guest IPI receiver. */
static unsigned int e48_guest_open;
static int e48_consume(u64 s, u64 e)
{
	int rc = g47_owner_op(G_TAKE, s, e, 0, 0);

	if (rc <= 0)
		return rc;
	ea.checked_mask++;
	ea.filtered |= rc & READ_ONCE(e48_guest_open);
	return rc;
}

#define T(expr,expected) do { if ((expr) != (expected)) { ea.error = __LINE__; return -EINVAL; } ea.tests++; } while (0)
#define O(op,s,e) g47_owner_op(G_##op,s,e,0,0)
static int e48_begin(void)
{
	struct task_struct *peer;
	int rc = r44_owner_check();

	BUILD_BUG_ON(FKI_EVENT_CHAN(0) != 1 || LINUX64_EVENT_CHAN(0) != 1 ||
		     LINUX64_CALL_CONSOLE_READ != 993 || HZ != 100 || C4_SIZE != 64);
	if (rc)
		return rc;
	if (ea.started || READ_ONCE(g47_peer) || serial || epoch_serial ||
	    fki49_peer_reference.committed != 108)
		return -EINVAL;
	T(O(OPEN,0,0),0);
	peer = kthread_create(g47_peer_worker, NULL, "e48-test-peer");
	if (IS_ERR(peer))
		return PTR_ERR(peer);
	ea.selected = cpu_online(1) ? 1 : 0;
	kthread_bind(peer, ea.selected);
	WRITE_ONCE(g47_peer, peer);
	ea.started++;
	wake_up_process(peer);
	T(e48_send(G_CLAIM,1,1,0,0,false),0);
	T(e48_wait(1,1,HZ,E_NOW),1);
	T(e48_consume(1,1),1);
	T(e48_consume(1,1),0);
#ifdef E48_STOP
	/* Controller requests the normal original stop, after park. */
	rc = e48_wait(1,1,HZ,E_NOTIFY_STOP_TEST);
	ea.revoked_wait = rc;
	if (rc != 1)
		return rc;
	/* Unexpected data would still require an owner-validated take,
	 * followed by the original controller gate. Evidence rejects this. */
	return e48_consume(1,1) == 1 ? 0 : -EINVAL;
#else
	/* The byte that arrives on an empty ring must wake a sleeping owner.
	 * No peer acknowledgement can satisfy the event wait. */
	T(e48_send(G_PUT,1,1,0,4,true),0);
	T(e48_wait(1,1,HZ,E_RELEASE_PEER),1);
	T(e48_answer(),4);
	T(e48_consume(1,1),1);
	T(e48_consume(1,1),0);
	T(g47_owner_op(G_RX,1,1,0,4),4);
	/* Leave S1, verify a new event survives a stale wait and take. */
	T(O(CLOSE,1,1),0);
	T(O(OPEN,0,0),0);
	T(e48_send(G_CLAIM,2,2,0,0,false),0);
	T(e48_wait(1,1,HZ,E_NOW),-ESTALE);
	T(e48_consume(1,1),-ESTALE);
	ea.stale += 2;
	T(e48_wait(2,2,HZ,E_NOW),1);
	T(e48_consume(2,2),1);
	T(e48_consume(2,2),0);
	/* An expired sender while a new waiter is queued is not an event. */
	T(e48_send(G_PUT,1,1,4,3,true),0);
	T(e48_wait(2,2,HZ / 8,E_RELEASE_PEER),-ETIMEDOUT);
	ea.late = e48_answer();
	T(ea.late,-ESTALE);
	ea.stale++;
	T(e48_consume(2,2),0);
	T(g47_owner_op(G_RX,2,2,4,3),0);
	T(ea.notified,3);
	/* After the timeout a fresh current-epoch hangup still wakes it. */
	T(e48_send(G_LEAVE,2,2,0,0,true),0);
	T(e48_wait(2,2,HZ,E_RELEASE_PEER),1);
	T(e48_answer(),0);
	T(O(HUP,2,2),1);
	T(e48_consume(2,2),1);
	T(e48_consume(2,2),0);
	T(O(CLOSE,2,2),0);
	return 0;
#endif
}
#undef T
#undef O

/* Sole teardown by the same original task; stop precludes any new take. */
static void e48_end(void)
{
	struct task_struct *peer = READ_ONCE(g47_peer);
	unsigned long irq;

	if (current != READ_ONCE(owner) || !serial)
		return;
	if (r44_owner_check())
		ea.revoked = e48_consume(1,1);
	raw_spin_lock_irqsave(&g47_lock, irq);
	memzero_explicit(&gs, sizeof(gs));
	raw_spin_unlock_irqrestore(&g47_lock, irq);
	if (peer) {
		complete(&e48_release);
		if (!kthread_stop(peer))
			ea.joined++;
		WRITE_ONCE(g47_peer, NULL);
	}
	memzero_explicit(&e48_request, sizeof(e48_request));
	e48_reply = 0;
	WRITE_ONCE(e48_test_deadline, 0);
}

static void __init e48_report(void)
{
	unsigned int i;
	const u8 *p = (const u8 *)&gs;

	for (i = 0; i < sizeof(gs); i++)
		if (READ_ONCE(p[i]))
			break;
	pr_info("E48 STATS controller=%d started=%d joined=%d cpu=%d tests=%d error=%d sent=%d replies=%d wrong=%d session=%llu epoch=%llu stale=%d late=%d late_queued=%d wake_queued=%d notified=%d slept=%d sleep_wake=%d timeouts=%d pre=%d stopped=%d revoked_wait=%d revoked=%d taken=%d mask=%d filtered=%d peer=%d queued=%d cmd=%d empty=%d\n",
		ea.controller, ea.started, ea.joined, ea.actual, ea.tests, ea.error, ea.sent,
		ea.replies, ea.wrong, serial, epoch_serial, ea.stale, ea.late,
		ea.late_queued, ea.wake_queued, ea.notified, ea.slept, ea.sleep_wake, ea.timeouts, ea.pre,
		ea.stopped, ea.revoked_wait, ea.revoked, ea.taken, ea.checked_mask,
		ea.filtered, !!READ_ONCE(g47_peer), !!waitqueue_active(&e48_events),
		!!waitqueue_active(&e48_commands), i == sizeof(gs));
}
