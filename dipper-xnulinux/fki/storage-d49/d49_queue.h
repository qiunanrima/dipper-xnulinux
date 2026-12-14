/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef D49_QUEUE_H
#define D49_QUEUE_H
#include "d49.h"
#ifndef __KERNEL__
#error "This is a Linux-kernel-only queue"
#endif
#define D49Q_SLOTS 4
struct d49q;
/* A generation must not be reused across queues accessible to old callers.
 * An issued ticket represents one accepted operation, even after timeout. */
struct d49q_ticket {
	d49_u64 generation, serial;
	unsigned int slot;
};
struct d49q_reply {
	d49_u64 call;
	int transport;
	union {
		struct d49_req rw;
		d49_u64 bytes;
		d49_s64 status;
	} body;
};
/* Sleepable trusted Linux kernel callers only. No userspace or guest memory.
 * Caller holds stable file refs through open, and controls exclusive I/O until
 * shutdown has completed. On success the worker owns extra references.
 * DISK must be RW, ROOT must be RO. Both must be regular and distinct. */
int d49q_open(struct d49q **out, d49_u64 generation, struct file *disk,
	      struct file *root);
/* Copy the framed request and (for writes) the entire payload before return.
 * For reads only the token belongs in the frame; supply the dst to collect.
 * No output ticket on error, no operation accepted. Do not alias arguments. */
int d49q_submit(struct d49q *, d49_u64 generation, d49_u64 call,
		const void *copied_body, unsigned long n,
		const struct d49_window *src, struct d49q_ticket *ticket);
/* 0 consumes a ticket; check reply.transport AND the service's return.
 * Timeout, busy, or bad destination keeps the ticket for another collect.
 * An intentional NULL reply discards a completed result, never cancels I/O.
 * A zero wait is a poll; waits above MAX_SCHEDULE_TIMEOUT are invalid. Waits are in jiffies, not hard end-to-end deadlines. */
int d49q_collect(struct d49q *, const struct d49q_ticket *,
		 struct d49q_reply *, const struct d49_window *dst,
		 unsigned long wait);
/* Seal admission irrevocably. Drain accepted requests in FIFO order, flush
 * dirty data, drop file refs, then signal completion. A timeout in this
 * function does NOT imply cancellation; finished distinguishes it from an
 * underlying filesystem returning -ETIMEDOUT. Repeat calls are safe. */
int d49q_shutdown(struct d49q *, unsigned long wait, bool *finished);
/* Caller must quiesce all API users first. Outstanding tickets and a worker
 * still draining both prevent destruction. This does not report I/O status. */
int d49q_destroy(struct d49q *);
#ifdef D49_QUEUE_TEST
/* Isolated VM harness only; never enabled for a board component. */
int d49q_open_probe(struct d49q **, d49_u64, int (*)(struct d49 *, void *), void *);
int d49q_vmtest(struct file *disk, struct file *root);
#endif
#endif
