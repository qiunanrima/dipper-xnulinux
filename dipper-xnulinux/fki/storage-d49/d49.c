/* SPDX-License-Identifier: GPL-2.0-only */
#include "d49.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/interrupt.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#endif
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__ || __SIZEOF_POINTER__ != 8 || __SIZEOF_LONG__ != 8
#error "D49 requires little-endian LP64"
#endif
#define ASSERT(name, test) typedef char d49_assert_ ## name[(test) ? 1 : -1]
ASSERT(request_size, sizeof(struct d49_req) == 40);
ASSERT(result_offset, __builtin_offsetof(struct d49_req, result) == 32);
#ifdef D49_PIN_ABI
#include "upstream_fki.h"
#include "linux64_abi.h"
ASSERT(versions, FKI_VERSION == 5 && LINUX64_ABI_VERSION == 8);
ASSERT(ids, (int)LINUX64_CALL_DISK_RW == D49_DISK_RW &&
       (int)LINUX64_CALL_DISK_SIZE == D49_DISK_SIZE &&
       (int)LINUX64_CALL_DISK_SYNC == D49_DISK_SYNC &&
       (int)LINUX64_CALL_RAMDISK_RW == D49_ROOT_RW &&
       (int)LINUX64_CALL_RAMDISK_SIZE == D49_ROOT_SIZE);
ASSERT(length, sizeof(struct linux64_rw_req) == sizeof(struct d49_req));
#define FIELD(a,b) ASSERT(a, __builtin_offsetof(struct d49_req, a) == \
			     __builtin_offsetof(struct linux64_rw_req, b) && \
			     sizeof(((struct d49_req *)0)->a) == sizeof(((struct linux64_rw_req *)0)->b))
FIELD(write,write);
FIELD(off,off);
FIELD(len,len);
FIELD(token,buf);
FIELD(result,result);
#define CHECK_FN(fn,member) ASSERT(fn, __builtin_types_compatible_p( \
	__typeof__(&(fn)), __typeof__(((struct d49_ops *)0)->member)))
CHECK_FN(fki_file_rw, rw);
CHECK_FN(fki_file_sync, sync);
CHECK_FN(fki_file_close, close);
#endif

static int owner(const struct d49 *d, d49_u64 gen)
{
	if (!d || !gen)
		return -EINVAL;
	if (!d->active || d->generation != gen)
		return -ESTALE;
#ifdef __KERNEL__
	if (d->owner != current)
		return -EPERM;
	if (in_interrupt() || irqs_disabled() || in_atomic())
		return -EWOULDBLOCK;
#endif
	return d->busy ? -EBUSY : 0;
}

int d49_begin(struct d49 *d, d49_u64 gen, unsigned int fki, unsigned int abi)
{
	if (!d || !gen)
		return -EINVAL;
	if (d->active || d->busy)
		return -EBUSY;
	if (gen <= d->generation)
		return -ESTALE;
	if (fki != 5 || abi != 8)
		return -EPROTONOSUPPORT;
#ifdef __KERNEL__
	if (in_interrupt() || irqs_disabled() || in_atomic())
		return -EWOULDBLOCK;
#endif
	memset(d, 0, sizeof(*d));
	d->generation = gen;
#ifdef __KERNEL__
	get_task_struct(current);
	d->owner = current;
#endif
	d->active = 1;
	return 0;
}

int d49_adopt(struct d49 *d, d49_u64 gen, enum d49_role role,
	      const struct d49_ops *op, void *file)
{
	struct d49_slot *s, *other;
	struct d49_identity id = { 0 };
	int rc = owner(d, gen);

	if (rc)
		return rc;
	if ((unsigned int)role >= D49_ROLES || !file || !op || !op->inspect ||
	    !op->rw || !op->sync || !op->close)
		return -EINVAL;
	s = &d->slot[role];
	other = &d->slot[role == D49_DISK ? D49_ROOT : D49_DISK];
	if (s->file)
		return -EBUSY;
	d->busy = 1;
	rc = op->inspect(file, role, &id);
	d->busy = 0;
	if (rc)
		return rc < 0 ? rc : -EIO;
	if (id.bytes > D49_SIGNED_MAX)
		return -EOVERFLOW;
	if (id.bytes < D49_MIN || id.bytes % 512)
		return -EINVAL;
	if (other->file && (other->file == file ||
	    (other->id.dev == id.dev && other->id.ino == id.ino)))
		return -EXDEV;
	s->op = op;
	s->file = file;
	s->id = id;
	return 0;
}

static int recheck(struct d49_slot *s, enum d49_role role)
{
	struct d49_identity id = { 0 };
	int rc = s->op->inspect(s->file, role, &id);

	if (rc)
		return rc < 0 ? rc : -EIO;
	if (id.bytes != s->id.bytes || id.dev != s->id.dev || id.ino != s->id.ino)
		return -ESTALE;
	return 0;
}

/* Preserve the upstream short-count contract. The caller may only report a
 * successful XnuDisk piece when returned bytes == original request length. */
static long transfer(struct d49 *d, enum d49_role role, const struct d49_req *q,
		     const struct d49_window *w)
{
	struct d49_slot *s = &d->slot[role];
	unsigned long done = 0;
	unsigned int retries = 0;
	long rc = 0;

	if (!s->file)
		return -ENXIO;
	if (q->write > 1)
		return -EINVAL;
	if (q->write && role == D49_ROOT)
		return -EROFS;
	if (q->write && d->flush_error)
		return d->flush_error;
	if (q->len > D49_MAX)
		return -EMSGSIZE;
	if (q->off > D49_SIGNED_MAX || q->len > D49_SIGNED_MAX - q->off)
		return -EOVERFLOW;
	if (q->off > s->id.bytes || q->len > s->id.bytes - q->off)
		return -ERANGE;
	if (!q->len)
		return 0;
	if (!w || !w->data || !q->token || q->token != w->token || q->len > w->capacity)
		return -EFAULT;
	while (done < q->len) {
		unsigned long n = (unsigned long)q->len - done;

		if (n > D49_CHUNK)
			n = D49_CHUNK;
		rc = recheck(s, role);
		if (rc)
			break;
		rc = s->op->rw(s->file, (int)q->write, w->data + done,
			       n, q->off + done);
		if (rc == -EINTR && retries++ < 8)
			continue;
		if (rc < 0)
			break;
		if (rc > (long)n) {
			rc = -EIO;
			break;
		}
		if (rc && q->write)
			d->dirty = 1;
		done += (unsigned long)rc;
		if ((unsigned long)rc < n)
			break;
	}
	return done ? (long)done : rc;
}

static long flush(struct d49 *d)
{
	struct d49_slot *s = &d->slot[D49_DISK];
	unsigned int retries = 0;
	long rc;

	if (!s->file)
		return -ENXIO;
	rc = recheck(s, D49_DISK);
	if (!rc) {
		do {
			rc = s->op->sync(s->file);
		} while (rc == -EINTR && retries++ < 8);
	}
	if (rc && !d->flush_error)
		d->flush_error = (rc < 0 && rc >= -4095) ? (int)rc : -EIO;
	if (!rc)
		d->dirty = 0;
	return d->flush_error;
}

int d49_call(struct d49 *d, d49_u64 gen, d49_u64 call, void *body,
	     unsigned long n, const struct d49_window *w)
{
	struct d49_req q;
	struct d49_slot *s;
	d49_u64 size;
	d49_s64 status;
	enum d49_role role;
	int rc = owner(d, gen);

	if (rc)
		return rc;
	if (call != D49_DISK_RW && call != D49_DISK_SIZE && call != D49_DISK_SYNC &&
	    call != D49_ROOT_RW && call != D49_ROOT_SIZE)
		return -EOPNOTSUPP;
	if (!body || n != ((call == D49_DISK_RW || call == D49_ROOT_RW) ? sizeof(q) : 8))
		return -EMSGSIZE;
	d->busy = 1;
	role = (call == D49_ROOT_RW || call == D49_ROOT_SIZE) ? D49_ROOT : D49_DISK;
	s = &d->slot[role];
	if (call == D49_DISK_SIZE || call == D49_ROOT_SIZE) {
		size = s->file && !recheck(s, role) ? s->id.bytes : 0;
		memcpy(body, &size, sizeof(size));
	} else if (call == D49_DISK_SYNC) {
		status = flush(d);
		memcpy(body, &status, sizeof(status));
	} else {
		memcpy(&q, body, sizeof(q));
		q.result = transfer(d, role, &q, w);
		memcpy((unsigned char *)body + __builtin_offsetof(struct d49_req, result),
		       &q.result, sizeof(q.result));
	}
	d->busy = 0;
	return 0;
}

int d49_end(struct d49 *d, d49_u64 gen)
{
	unsigned int i;
	int rc = owner(d, gen);

	if (rc)
		return rc;
	d->busy = 1;
	rc = d->dirty ? (int)flush(d) : d->flush_error;
	for (i = 0; i < D49_ROLES; i++) {
		struct d49_slot *s = &d->slot[i];

		if (s->file)
			s->op->close(s->file);
	}
#ifdef __KERNEL__
	put_task_struct(d->owner);
#endif
	memset(d, 0, sizeof(*d));
	d->generation = gen;
	return rc;
}
