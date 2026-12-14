/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef D49_DISK_H
#define D49_DISK_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u64 d49_u64;
typedef s64 d49_s64;
#else
#include <stdint.h>
typedef uint64_t d49_u64;
typedef int64_t d49_s64;
#endif
/* Little-endian LP64 only. Host-owned, already COPIED requests. The original
 * ABI pointer slot is opaque; the dispatcher never casts it to an address. */
struct d49_req {
	d49_u64 write, off, len, token;
	d49_s64 result;
};
struct d49_window {
	d49_u64 token;
	unsigned char *data;
	unsigned long capacity;
};
enum d49_call {
	D49_DISK_RW = 820, D49_DISK_SIZE = 821, D49_DISK_SYNC = 823,
	D49_ROOT_RW = 994, D49_ROOT_SIZE = 995
};
enum d49_role { D49_DISK, D49_ROOT, D49_ROLES };
#define D49_MAX (1024UL * 1024)
#define D49_CHUNK (256UL * 1024)
#define D49_MIN 8192UL
#define D49_SIGNED_MAX 0x7fffffffffffffffULL
struct d49_identity {
	d49_u64 bytes, dev, ino;
};
struct d49_ops {
	/* inspect must reject non-regular files, wrong access and O_APPEND. */
	int (*inspect)(void *, enum d49_role, struct d49_identity *);
	long (*rw)(void *, int, void *, unsigned long, d49_u64);
	long (*sync)(void *);
	void (*close)(void *);
};
struct d49_slot {
	const struct d49_ops *op;
	void *file;
	struct d49_identity id;
};
struct d49 {
	struct d49_slot slot[D49_ROLES];
	d49_u64 generation;
	int active, busy, dirty, flush_error;
#ifdef __KERNEL__
	struct task_struct *owner;
#endif
};
/* One serialized process-context owner, zero-init once. No cross-thread
 * entry, aliasing or external size/flag changes during the binding.
 * Successful adopt consumes one held reference; failure consumes none.
 * call() reports transport errors directly, service errors in the reply.
 * An end() flush failure still consumes the binding and releases both refs. */
int d49_begin(struct d49 *, d49_u64 generation, unsigned int fki, unsigned int abi);
int d49_adopt(struct d49 *, d49_u64, enum d49_role, const struct d49_ops *, void *);
int d49_call(struct d49 *, d49_u64, d49_u64 call, void *copied_body,
	     unsigned long body_size, const struct d49_window *owned);
int d49_end(struct d49 *, d49_u64);
#ifdef __KERNEL__
struct file;
int d49_bind_file(struct d49 *, d49_u64, enum d49_role, struct file *);
#else
int d49_bind_fd(struct d49 *, d49_u64, enum d49_role, int fd);
#endif
#endif
