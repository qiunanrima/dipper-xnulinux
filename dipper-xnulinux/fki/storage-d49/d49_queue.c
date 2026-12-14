/* SPDX-License-Identifier: GPL-2.0-only */
/* Built-in 4.9 candidate. Bounded copied I/O, one serialization domain for
 * both disks, one file owner. No externally callable device or path opener. */
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/completion.h>
#include <linux/interrupt.h>
#include <linux/kthread.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include "d49_queue.h"

enum slot_state { SQ_FREE, SQ_PENDING, SQ_WORKING, SQ_READY };
struct slot {
	struct list_head link;
	struct completion ready;
	struct d49q_reply reply;
	unsigned char *data;
	d49_u64 serial;
	enum slot_state state;
	bool collecting;
};
struct d49q {
	struct mutex lock;
	struct task_struct *thread;
	wait_queue_head_t work;
	struct completion started, stopped;
	int (*bind)(struct d49 *, void *);
	void *bind_arg;
	int start_rc, end_rc;
	struct list_head pending;
	unsigned int queued, used;
	bool sealing, closed;
	d49_u64 gen, serial;
	struct slot slots[D49Q_SLOTS];
};

static bool can_sleep_here(void)
{
	return !in_interrupt() && !irqs_disabled() && !in_atomic();
}
static bool is_rw(d49_u64 op)
{
	return op == D49_DISK_RW || op == D49_ROOT_RW;
}
static void run_request(struct d49 *d, struct slot *s)
{
	struct d49q_reply *r = &s->reply;
	if (is_rw(r->call)) {
		struct d49_window w = { r->body.rw.token, s->data, D49_MAX };

		r->transport = d49_call(d, d->generation, r->call, &r->body.rw,
					sizeof(r->body.rw), &w);
	} else {
		r->transport = d49_call(d, d->generation, r->call, &r->body,
					sizeof(r->body.bytes), NULL);
	}
}

static int run_queue(void *arg)
{
	struct d49q *q = arg;
	struct d49 d = { 0 };
	int rc = d49_begin(&d, q->gen, 5, 8);

	if (!rc)
		rc = q->bind(&d, q->bind_arg);
	q->bind = NULL;
	q->bind_arg = NULL;
	q->start_rc = rc > 0 ? -EIO : rc;
	complete(&q->started);
	while (!rc) {
		struct slot *s;

		wait_event(q->work, READ_ONCE(q->queued) || READ_ONCE(q->sealing));
		mutex_lock(&q->lock);
		if (list_empty(&q->pending)) {
			bool done = q->sealing;
			mutex_unlock(&q->lock);
			if (done)
				break;
			continue;
		}
		s = list_first_entry(&q->pending, struct slot, link);
		list_del_init(&s->link);
		WRITE_ONCE(q->queued, q->queued - 1);
		s->state = SQ_WORKING;
		mutex_unlock(&q->lock);

		/* Never execute a backend call, even fsync, under the queue lock. */
		run_request(&d, s);
		mutex_lock(&q->lock);
		s->state = SQ_READY;
		complete_all(&s->ready);
		mutex_unlock(&q->lock);
	}
	rc = d.active ? d49_end(&d, q->gen) : q->start_rc;
	mutex_lock(&q->lock);
	q->end_rc = rc;
	q->closed = true;
	complete_all(&q->stopped);
	mutex_unlock(&q->lock);
	return 0;
}

static void free_queue(struct d49q *q)
{
	unsigned int i;

	for (i = 0; i < D49Q_SLOTS; i++)
		vfree(q->slots[i].data);
	kfree(q);
}
static void join_queue(struct d49q *q)
{
	/* Keep an explicit task reference even after the worker exits itself. */
	kthread_stop(q->thread);
	put_task_struct(q->thread);
	free_queue(q);
}

static int make_queue(struct d49q **out, d49_u64 gen,
		      int (*bind)(struct d49 *, void *), void *arg)
{
	struct d49q *q;
	unsigned int i;
	int rc;

	if (!out || !gen || !bind)
		return -EINVAL;
	if (!can_sleep_here())
		return -EWOULDBLOCK;
	*out = NULL;
	q = kzalloc(sizeof(*q), GFP_KERNEL);
	if (!q)
		return -ENOMEM;
	mutex_init(&q->lock);
	init_waitqueue_head(&q->work);
	init_completion(&q->started);
	init_completion(&q->stopped);
	INIT_LIST_HEAD(&q->pending);
	q->gen = gen;
	q->bind = bind;
	q->bind_arg = arg;
	for (i = 0; i < D49Q_SLOTS; i++) {
		init_completion(&q->slots[i].ready);
		q->slots[i].data = vzalloc(D49_MAX);
		if (!q->slots[i].data) {
			free_queue(q);
			return -ENOMEM;
		}
	}
	q->thread = kthread_create(run_queue, q, "d49-storage");
	if (IS_ERR(q->thread)) {
		rc = PTR_ERR(q->thread);
		free_queue(q);
		return rc;
	}
	get_task_struct(q->thread);
	wake_up_process(q->thread);
	wait_for_completion(&q->started);
	rc = q->start_rc;
	if (rc) {
		wait_for_completion(&q->stopped);
		join_queue(q);
		return rc;
	}
	*out = q;
	return 0;
}
struct bindings {
	struct file *disk, *root;
};
static int bind_files(struct d49 *d, void *arg)
{
	struct bindings *files = arg;
	int rc = d49_bind_file(d, d->generation, D49_DISK, files->disk);

	return rc ? rc : d49_bind_file(d, d->generation, D49_ROOT, files->root);
}
int d49q_open(struct d49q **out, d49_u64 gen, struct file *disk, struct file *root)
{
	struct bindings files = { disk, root };

	return make_queue(out, gen, bind_files, &files);
}
#ifdef D49_QUEUE_TEST
int d49q_open_probe(struct d49q **out, d49_u64 gen,
		    int (*bind)(struct d49 *, void *), void *arg)
{
	return make_queue(out, gen, bind, arg);
}
#endif

int d49q_submit(struct d49q *q, d49_u64 gen, d49_u64 op, const void *body,
		unsigned long n, const struct d49_window *src,
		struct d49q_ticket *ticket)
{
	struct slot *s;
	struct d49_req rw = { 0 };
	unsigned int i;
	int rc = 0;

	if (!q || !body || !ticket)
		return -EINVAL;
	if (!can_sleep_here())
		return -EWOULDBLOCK;
	if (current == q->thread)
		return -EDEADLK;
	if (gen != q->gen)
		return -ESTALE;
	if (is_rw(op)) {
		if (n != sizeof(rw))
			return -EMSGSIZE;
		memcpy(&rw, body, n);
		if (rw.write > 1)
			return -EINVAL;
		if (rw.len > D49_MAX)
			return -EMSGSIZE;
		if (rw.len && (!rw.token || (rw.write &&
		    (!src || !src->data || src->token != rw.token || src->capacity < rw.len))))
			return -EFAULT;
		rw.result = 0;
	} else if (op == D49_DISK_SYNC || op == D49_DISK_SIZE || op == D49_ROOT_SIZE) {
		if (n != 8)
			return -EMSGSIZE;
	} else {
		return -EOPNOTSUPP;
	}
	mutex_lock(&q->lock);
	if (q->sealing) {
		rc = -ESHUTDOWN;
		goto out;
	}
	if (q->serial == ~(d49_u64)0) {
		rc = -EOVERFLOW;
		goto out;
	}
	for (i = 0; i < D49Q_SLOTS; ++i)
		if (q->slots[i].state == SQ_FREE)
			break;
	if (i == D49Q_SLOTS) {
		rc = -EAGAIN;
		goto out;
	}
	s = &q->slots[i];
	if (rw.write && rw.len)
		memcpy(s->data, src->data, (unsigned long)rw.len);
	reinit_completion(&s->ready);
	s->state = SQ_PENDING;
	s->reply.call = op;
	s->reply.body.rw = rw;
	s->serial = ++q->serial;
	ticket->generation = gen;
	ticket->serial = s->serial;
	ticket->slot = i;
	list_add_tail(&s->link, &q->pending);
	++q->used;
	WRITE_ONCE(q->queued, q->queued + 1);
	wake_up(&q->work);
out:
	mutex_unlock(&q->lock);
	return rc;
}

int d49q_collect(struct d49q *q, const struct d49q_ticket *t,
		 struct d49q_reply *out, const struct d49_window *dst,
		 unsigned long wait)
{
	struct slot *s;
	struct d49_req *rw;
	bool done;
	int rc = 0;

	if (!q || !t || t->slot >= D49Q_SLOTS || wait > MAX_SCHEDULE_TIMEOUT)
		return -EINVAL;
	if (!can_sleep_here())
		return -EWOULDBLOCK;
	if (current == q->thread)
		return -EDEADLK;
	s = &q->slots[t->slot];
	mutex_lock(&q->lock);
	if (q->gen != t->generation || s->state == SQ_FREE || s->serial != t->serial) {
		rc = -ESTALE;
		goto unlock;
	}
	if (s->collecting) {
		rc = -EBUSY;
		goto unlock;
	}
	s->collecting = true;
	done = s->state == SQ_READY;
	if (!done && wait) {
		mutex_unlock(&q->lock);
		done = !!wait_for_completion_timeout(&s->ready, wait);
		mutex_lock(&q->lock);
	}
	if (!done) {
		rc = -ETIMEDOUT;
		goto unclaim;
	}
	rw = &s->reply.body.rw;
	if (out && !s->reply.transport && is_rw(s->reply.call) &&
	    !rw->write && rw->result > 0) {
		unsigned long len = (unsigned long)rw->result;

		if (len > rw->len || len > D49_MAX) {
			rc = -EIO;
			goto unclaim;
		}
		if (!dst || !dst->data || dst->token != rw->token || dst->capacity < len) {
			rc = -EFAULT;
			goto unclaim;
		}
		memcpy(dst->data, s->data, len);
	}
	if (out)
		*out = s->reply;
	if (is_rw(s->reply.call) && rw->len)
		memzero_explicit(s->data, (unsigned long)rw->len);
	memset(&s->reply, 0, sizeof(s->reply));
	s->state = SQ_FREE;
	--q->used;
unclaim:
	s->collecting = false;
unlock:
	mutex_unlock(&q->lock);
	return rc;
}

int d49q_shutdown(struct d49q *q, unsigned long wait, bool *finished)
{
	bool done;
	int rc;

	if (!q || !finished)
		return -EINVAL;
	*finished = false;
	if (wait > MAX_SCHEDULE_TIMEOUT)
		return -EINVAL;
	if (!can_sleep_here())
		return -EWOULDBLOCK;
	if (current == q->thread)
		return -EDEADLK;
	mutex_lock(&q->lock);
	if (!q->sealing) {
		WRITE_ONCE(q->sealing, true);
		wake_up(&q->work);
	}
	done = q->closed;
	mutex_unlock(&q->lock);
	if (!done && (!wait || !wait_for_completion_timeout(&q->stopped, wait)))
		return -ETIMEDOUT;
	mutex_lock(&q->lock);
	*finished = true;
	rc = q->end_rc;
	mutex_unlock(&q->lock);
	return rc;
}

int d49q_destroy(struct d49q *q)
{
	int rc = 0;

	if (!q)
		return -EINVAL;
	if (!can_sleep_here())
		return -EWOULDBLOCK;
	if (current == q->thread)
		return -EDEADLK;
	mutex_lock(&q->lock);
	if (!q->closed || q->used)
		rc = -EBUSY;
	mutex_unlock(&q->lock);
	if (!rc)
		join_queue(q);
	return rc;
}
