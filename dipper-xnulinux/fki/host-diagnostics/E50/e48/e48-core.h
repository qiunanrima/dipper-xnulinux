/* SPDX-License-Identifier: GPL-2.0-only */
/* C47G private value engine with read-only peek and post-unlock notify.
 * Fixed private fixture in one Linux worker; not an FKI device or a grant.
 * The separate, joined Linux test peer can post fixed bytes on channel 0
 * only. No address, queue, data or event is supplied by the outside world. */
#if !defined(__KERNEL__) || !defined(E48_VIRT) || !defined(R44_OWNER_PROOF)
#error "not enabled here"
#endif
#include <linux/spinlock.h>
#include "c47-value.inc"
#include "g47-io.inc"

enum g47_action {
	G_OPEN, G_REOPEN, G_CLOSE, G_TAKE, G_PEEK, G_RX, G_TX, G_HUP,
	G_CLAIM, G_PUT, G_PULL, G_LEAVE
};
static DEFINE_RAW_SPINLOCK(g47_lock);
static struct task_struct *g47_peer;
/* lock protects ALL live fields and both never-reused counters; no data or
 * pending event is handed off outside the lock. No completion under lock. */
static struct {
	struct c4_channel channel;
	u64 session, epoch, pending_s, pending_e;
	unsigned int event;
} gs;
static u64 serial, epoch_serial;
static DECLARE_WAIT_QUEUE_HEAD(e48_events);
static struct {
	int controller, started, joined, revoked, wrong, selected, actual, tests, error;
	int sent, replies, stale, taken, notified, sleep_wake, timeouts, pre;
	int late_queued, wake_queued;
	int slept, stopped, checked_mask, filtered, late, revoked_wait;
} ea;
/* Evidence only: sample the waiter under the queue's own lock. This
 * never decides whether to send or accept an operation. Called without
 * g47_lock held; only the original task can join this private queue. */
static unsigned long e48_test_deadline;
static bool e48_inside_wait(void)
{
	unsigned long irq;
	bool seen;

	spin_lock_irqsave(&e48_events.lock, irq);
	seen = waitqueue_active(&e48_events) &&
	       time_before(jiffies, READ_ONCE(e48_test_deadline));
	spin_unlock_irqrestore(&e48_events.lock, irq);
	return seen;
}

/* Only fixed slices of the pre-existing 108-byte synthetic fixture. */
static int g47_range(unsigned long off, unsigned long len)
{
	if (len > C4_SIZE || off > 108 || len > 108 - off)
		return -EMSGSIZE;
	return 0;
}

/* Called with the lock held. Clear private scratch after verifying the bytes. */
static int g47_compare(struct c4_fifo *f, unsigned long off, unsigned long len)
{
	u8 buf[C4_SIZE];
	unsigned int i, n;

	n = c4_pull(f, buf, len);
	for (i = 0; i < n; i++)
		if (READ_ONCE(buf[i]) != fki49_peer_reference.bytes[off + i])
			break;
	memzero_explicit(buf, sizeof(buf));
	return i == n ? (int)n : -EIO;
}

static void g47_raise_locked(void)
{
	gs.pending_s = gs.session;
	gs.pending_e = gs.epoch;
	gs.event |= FKI_EVENT_CHAN(0);
}

static void g47_clear_locked(void)
{
	gs.event = 0;
	gs.pending_s = gs.pending_e = 0;
}

static int g47_owner_op(enum g47_action op, u64 s, u64 e,
			unsigned long off, unsigned long len)
{
	struct c4_end *self = &gs.channel.end[C4_FKI];
	unsigned long irq;
	int rc = r44_owner_check();

	if (rc)
		return rc;
	raw_spin_lock_irqsave(&g47_lock, irq);
	/* Revalidate after taking the lock. The outer check is deliberately
	 * before irqsave: r44_context() precludes calling it with IRQs off. */
	if (current != READ_ONCE(owner) || !READ_ONCE(go) || READ_ONCE(halted) ||
	    READ_ONCE(r44_helper) || raw_smp_processor_id() || !cpu_online(0) ||
	    !rng_is_initialized()) {
		rc = -EPERM;
		goto out;
	}
	rc = fki49_worker_checkpoint();
	if (rc)
		goto out;
	if (op == G_OPEN) {
		if (s || e)
			rc = -ESTALE;
		else if (gs.session)
			rc = -EBUSY;
		else if (serial == ~0ULL)
			rc = -EOVERFLOW;
		else {
			rc = c47_value(&gs.channel, C4_OPEN);
			if (!rc)
				gs.session = ++serial;
		}
		goto out;
	}
	if (!s || s != gs.session || e != gs.epoch || !self->open) {
		rc = -ESTALE;
		goto out;
	}
	switch (op) {
	case G_REOPEN:
		if (serial == ~0ULL) {
			rc = -EOVERFLOW;
			break;
		}
		rc = c47_value(&gs.channel, C4_REOPEN);
		if (!rc) {
			gs.session = ++serial;
			g47_clear_locked();
		}
		break;
	case G_CLOSE:
		/* Retire this entire one-peer synthetic session. Not a device
		 * close: the peer has no external handle beyond these tags. */
		rc = c47_value(&gs.channel, C4_CLOSE);
		if (!rc)
			memzero_explicit(&gs, sizeof(gs));
		break;
	case G_PEEK:
	case G_TAKE:
		if (gs.event && (s != gs.pending_s || e != gs.pending_e)) {
			rc = -ESTALE;
			break;
		}
		rc = gs.event;
		if (op == G_PEEK)
			break;
		g47_clear_locked();
		if (rc)
			ea.taken++;
		break;
	case G_HUP:
		rc = !!self->hup;
		break;
	case G_RX:
	case G_TX:
		rc = g47_range(off, len);
		if (!rc && len)
			rc = op == G_RX ? g47_compare(&self->inbox, off, len) :
				c4_push(&gs.channel, C4_FKI, fki49_peer_reference.bytes + off, len);
		break;
	default:
		rc = -EPERM;
	}
out:
	raw_spin_unlock_irqrestore(&g47_lock, irq);
	return rc;
}

static int g47_peer_op(enum g47_action op, u64 s, u64 e,
		       unsigned long off, unsigned long len)
{
	struct c4_end *peer = &gs.channel.end[C4_PEER];
	struct c4_fifo *in = &gs.channel.end[C4_FKI].inbox;
	unsigned long irq;
	int rc = 0;
	bool edge, notify = false;

	if (current != READ_ONCE(g47_peer) || current == READ_ONCE(owner) || !r44_context())
		return -EPERM;
	raw_spin_lock_irqsave(&g47_lock, irq);
	if (current != READ_ONCE(g47_peer) || !READ_ONCE(owner) ||
	    current == READ_ONCE(owner) || !READ_ONCE(go) || READ_ONCE(halted) ||
	    raw_smp_processor_id() != ea.selected || !cpu_online(ea.selected) ||
	    kthread_should_stop()) {
		rc = -EPERM;
		goto out;
	}
	if (!s || s != gs.session || !gs.channel.end[C4_FKI].open) {
		rc = -ESTALE;
		goto out;
	}
	if (op == G_CLAIM) {
		if (peer->open)
			rc = -EBUSY;
		else if (epoch_serial == ~0ULL)
			rc = -EOVERFLOW;
		else if (e != epoch_serial + 1)
			rc = -ESTALE;
		else {
			gs.epoch = ++epoch_serial;
			peer->open = true;
			g47_raise_locked();
			notify = true;
		}
		goto out;
	}
	if (!peer->open || !e || e != gs.epoch) {
		rc = -ESTALE;
		goto out;
	}
	if (op == G_LEAVE) {
		c4_depart(&gs.channel, C4_PEER, false);
		g47_raise_locked();
		notify = true;
		goto out;
	}
	if (op != G_PUT && op != G_PULL) {
		rc = -EPERM;
		goto out;
	}
	rc = g47_range(off, len);
	if (rc || !len)
		goto out;
	edge = op == G_PUT ? !in->count : peer->inbox.count == C4_SIZE;
	rc = op == G_PUT ? c4_push(&gs.channel, C4_PEER, fki49_peer_reference.bytes + off, len) :
			  g47_compare(&peer->inbox, off, len);
	if (rc > 0 && edge) {
		g47_raise_locked();
		notify = true;
	}
out:
	raw_spin_unlock_irqrestore(&g47_lock, irq);
	/* Never nest the wait queue lock with the channel lock. A wake is
	 * advisory; only a current, matching tag can authorize a take. */
	if (notify) {
		ea.notified++;
		if (e48_inside_wait())
			ea.wake_queued++;
		wake_up_interruptible(&e48_events);
	}
	return rc;
}
