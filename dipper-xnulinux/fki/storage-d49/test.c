/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include "d49.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef D49_PIN_ABI
#include "linux64_abi.h"
#endif

static unsigned int tests;
#define T(x) do { if (!(x)) { fprintf(stderr, "%d: %s failed (errno=%d)\n", \
	__LINE__, #x, errno); exit(1); } tests++; } while (0)
#define MEDIA (D49_MAX + 8192UL)
static unsigned char data[D49_MAX + 1];
static struct d49_window w = { 0xabc, data, D49_MAX };
static long send(struct d49 *d, unsigned int op, d49_u64 write, d49_u64 off,
		 d49_u64 len)
{
	struct d49_req q = { write, off, len, w.token, 1234 };
	unsigned char frame[42];

	memset(frame, 0xa5, sizeof(frame));
	memcpy(frame + 1, &q, sizeof(q));
	T(!d49_call(d, d->generation, op, frame + 1, sizeof(q), &w));
	T(frame[0] == 0xa5 && frame[41] == 0xa5 && !memcmp(frame + 1, &q, 32));
	memcpy(&q, frame + 1, sizeof(q));
	return q.result;
}
static long flush(struct d49 *d)
{
	d49_s64 status = 42;

	T(!d49_call(d, d->generation, D49_DISK_SYNC, &status, 8, NULL));
	return status;
}
static d49_u64 size(struct d49 *d, unsigned int call)
{
	d49_u64 value = 9;

	T(!d49_call(d, d->generation, call, &value, 8, NULL));
	return value;
}
static void real_files(void)
{
	struct d49 d = { 0 };
	struct d49_req q = { 1, 0, 8, 0xdead, 31 };
	char root_name[] = "./d49-rt.XXXXXX", disk_name[] = "./d49-rw.XXXXXX";
	int root = mkstemp(root_name), disk = mkstemp(disk_name);
	int ro, alias, pipefd[2], initial_flags;
	struct stat st;
	unsigned long i;
	unsigned char sample[16];
	int nr;

	T(root >= 0 && disk >= 0);
	ro = open(root_name, O_RDONLY | O_CLOEXEC);
	alias = open(disk_name, O_RDONLY | O_CLOEXEC);
	T(ro >= 0 && alias >= 0);
	T(!unlink(root_name) && !unlink(disk_name));
	T(!posix_fallocate(root, 0, 8192));
	T(!posix_fallocate(disk, 0, MEDIA));
	T(pwrite(root, "ROOTONLY", 8, 512) == 8);
	T(!close(root));
	T(!d49_begin(&d, 4, 5, 8));
	T(d49_bind_fd(&d, 4, D49_DISK, -1) == -EBADF);
	T(!pipe(pipefd));
	T(d49_bind_fd(&d, 4, D49_ROOT, pipefd[0]) == -ENOTSUP);
	T(!close(pipefd[0]) && !close(pipefd[1]));
	T(d49_bind_fd(&d, 4, D49_ROOT, disk) == -EBADF);
	T(d49_bind_fd(&d, 4, D49_DISK, ro) == -EBADF);
	T(!d49_bind_fd(&d, 4, D49_DISK, disk));
	T(d49_bind_fd(&d, 4, D49_ROOT, alias) == -EXDEV);
	T(!close(alias));
	T(!d49_bind_fd(&d, 4, D49_ROOT, ro));
	T(d49_bind_fd(&d, 4, D49_ROOT, ro) == -EBUSY);
	T(!close(ro));
	T(size(&d, D49_DISK_SIZE) == MEDIA);
	T(size(&d, D49_ROOT_SIZE) == 8192);
	T(send(&d, D49_ROOT_RW, 1, 512, 8) == -EROFS);
	T(send(&d, D49_ROOT_RW, 0, 512, 8) == 8 && !memcmp(data, "ROOTONLY", 8));
	T(d49_call(&d, 4, D49_DISK_RW, NULL, 40, &w) == -EMSGSIZE);
	T(d49_call(&d, 4, D49_DISK_RW, &q, 39, &w) == -EMSGSIZE && q.result == 31);
	T(d49_call(&d, 4, D49_ROOT_SIZE, &q, 40, &w) == -EMSGSIZE);
	T(d49_call(&d, 4, 819, &q, sizeof(q), &w) == -EOPNOTSUPP);
	T(d49_call(&d, 4, 822, &q, sizeof(q), &w) == -EOPNOTSUPP);
	T(d49_call(&d, 4, 0x10000u + 820, &q, sizeof(q), &w) == -EOPNOTSUPP);
	T(d49_call(&d, 4, (1ULL << 32) | 820, &q, sizeof(q), &w) == -EOPNOTSUPP && q.result == 31);
	T(d49_call(&d, 4, (1ULL << 63) | 823, &q, 8, NULL) == -EOPNOTSUPP && q.write == 1);
	T(!d49_call(&d, 4, D49_DISK_RW, &q, sizeof(q), &w) && q.result == -EFAULT);
	q.token = w.token;
	T(!d49_call(&d, 4, D49_DISK_RW, &q, sizeof(q), NULL) && q.result == -EFAULT);
	w.capacity = 7;
	T(send(&d, D49_DISK_RW, 1, 0, 8) == -EFAULT);
	w.capacity = D49_MAX;
	T(send(&d, D49_DISK_RW, 2, 0, 8) == -EINVAL);
	T(send(&d, D49_DISK_RW, 0x100000000ULL, 0, 8) == -EINVAL);
	T(send(&d, D49_DISK_RW, 1, 0, D49_MAX + 1) == -EMSGSIZE);
	T(send(&d, D49_DISK_RW, 1, 0, UINT64_MAX) == -EMSGSIZE);
	T(send(&d, D49_DISK_RW, 1, UINT64_MAX, 8) == -EOVERFLOW);
	T(send(&d, D49_DISK_RW, 1, D49_SIGNED_MAX - 7, 8) == -EOVERFLOW);
	T(send(&d, D49_DISK_RW, 1, MEDIA - 7, 8) == -ERANGE);
	T(send(&d, D49_DISK_RW, 1, MEDIA + 1, 0) == -ERANGE);
	T(send(&d, D49_DISK_RW, 1, MEDIA, 0) == 0 && !d.dirty);
	T(lseek(disk, 17, SEEK_SET) == 17);
	memcpy(data, "EFI PART", 8);
	T(send(&d, D49_DISK_RW, 1, 4096, 8) == 8);
	memset(data, 0, 8);
	T(send(&d, D49_DISK_RW, 0, 4096, 8) == 8 && !memcmp(data, "EFI PART", 8));
	T(send(&d, D49_DISK_RW, 0, 512, 8) == 8 && memcmp(data, "EFI PART", 8));
#ifdef D49_PIN_ABI
	{
		/* A real upstream request shape holding a LOCAL token. */
		struct linux64_rw_req actual = { 0, 4096, 8, sample, 444 };
		struct d49_window local = { (uintptr_t)sample, data, sizeof(sample) };
		memset(sample, 0x5a, sizeof(sample));
		T(!d49_call(&d, 4, LINUX64_CALL_DISK_RW, &actual, sizeof(actual), &local));
		T(actual.result == 8 && !memcmp(data, "EFI PART", 8));
		T(sample[0] == 0x5a && sample[7] == 0x5a);
	}
#endif
	for (i = 0; i < D49_MAX; i++)
		data[i] = (unsigned char)(i * 23 + (i >> 17) + 9);
	data[D49_MAX] = 0xbe;
	T(send(&d, D49_DISK_RW, 1, 8192, D49_MAX) == D49_MAX && d.dirty);
	T(!flush(&d) && !d.dirty);
	T(lseek(disk, 0, SEEK_CUR) == 17);
	T(!fstat(disk, &st) && st.st_size == MEDIA);
	memset(data, 0, D49_MAX);
	T(send(&d, D49_DISK_RW, 0, 8192, D49_MAX) == D49_MAX);
	for (i = 0; i < D49_MAX; i++)
		if (data[i] != (unsigned char)(i * 23 + (i >> 17) + 9))
			break;
	T(i == D49_MAX && data[D49_MAX] == 0xbe);
	nr = (int)pread(disk, sample, sizeof(sample), MEDIA - sizeof(sample));
	T(nr == 16 && !memcmp(sample, data + D49_MAX - 16, 16));
	initial_flags = fcntl(disk, F_GETFL);
	T(initial_flags >= 0 && !fcntl(disk, F_SETFL, initial_flags | O_APPEND));
	T(send(&d, D49_DISK_RW, 1, 0, 8) == -EINVAL);
	T(!fcntl(disk, F_SETFL, initial_flags));
	T(!ftruncate(disk, 8192));
	T(send(&d, D49_DISK_RW, 1, 0, 8) == -ESTALE && size(&d, D49_DISK_SIZE) == 0);
	T(!d49_end(&d, 4));
	T(!fstat(disk, &st) && st.st_size == 8192);
	T(!d49_begin(&d, 5, 5, 8));
	T(!d49_bind_fd(&d, 5, D49_DISK, disk));
	T(!close(disk));
	T(send(&d, D49_DISK_RW, 1, 0, 512) == 512);
	T(!d49_end(&d, 5));
	T(!d.active && !d.slot[D49_DISK].file && !d.slot[D49_ROOT].file);
}
struct fake {
	struct d49 *d;
	d49_u64 off;
	unsigned long max, moved;
	int nth, fail, writes, closed, syncs, eintr, sync_eintr, sync_err;
	long reply;
};
static int test_stat(void *file, enum d49_role role, struct d49_identity *id)
{
	struct fake *f = file;
	id->bytes = f->max;
	id->dev = 1;
	id->ino = role + 1;
	return 0;
}
static long test_rw(void *file, int write, void *buf, unsigned long n, d49_u64 off)
{
	struct fake *f = file;
	long rc = (long)n;
	T(n && n <= D49_CHUNK && off == f->off + f->moved && buf == data + f->moved);
	T(d49_end(f->d, f->d->generation) == -EBUSY);
	if (f->eintr-- > 0)
		return -EINTR;
	if (++f->nth == f->fail)
		rc = f->reply;
	if (rc > 0 && (unsigned long)rc <= n) {
		f->moved += (unsigned long)rc;
		if (write)
			f->writes++;
	}
	return rc;
}
static long test_sync(void *file)
{
	struct fake *f = file;
	f->syncs++;
	return f->sync_eintr-- > 0 ? -EINTR : f->sync_err;
}
static void test_close(void *file)
{
	struct fake *f = file;
	f->closed++;
}
static const struct d49_ops op = { test_stat, test_rw, test_sync, test_close };
static void errors(void)
{
	struct d49 d = { 0 };
	struct fake f = { .d = &d, .max = MEDIA };
	struct d49_req q = { 0 };
	unsigned int i;

	T(d49_begin(&d, 1, 6, 8) == -EPROTONOSUPPORT);
	T(d49_begin(&d, 1, 5, 9) == -EPROTONOSUPPORT);
	T(d49_begin(&d, 0, 5, 8) == -EINVAL);
	T(!d49_begin(&d, 1, 5, 8));
	T(d49_begin(&d, 2, 5, 8) == -EBUSY);
	T(!size(&d, D49_ROOT_SIZE) && !size(&d, D49_DISK_SIZE));
	T(flush(&d) == -ENXIO);
	T(send(&d, D49_ROOT_RW, 0, 0, 8) == -ENXIO);
	T(send(&d, D49_DISK_RW, 0, 0, 8) == -ENXIO);
	T(d49_adopt(&d, 2, D49_ROOT, &op, &f) == -ESTALE);
	T(d49_adopt(&d, 1, (enum d49_role)-1, &op, &f) == -EINVAL);
	f.max = 4096;
	T(d49_adopt(&d, 1, D49_DISK, &op, &f) == -EINVAL);
	f.max = 8193;
	T(d49_adopt(&d, 1, D49_DISK, &op, &f) == -EINVAL);
	f.max = UINT64_MAX;
	T(d49_adopt(&d, 1, D49_DISK, &op, &f) == -EOVERFLOW);
	f.max = 8UL << 30;
	T(!d49_adopt(&d, 1, D49_DISK, &op, &f));
	f.off = (5UL << 30) + 123;
	f.eintr = 1;
	T(send(&d, D49_DISK_RW, 1, f.off, D49_MAX) == D49_MAX);
	T(f.writes == 4 && f.moved == D49_MAX);
	f.sync_eintr = 1;
	T(!flush(&d) && f.syncs == 2 && !d.dirty);
	f.eintr = 99;
	f.moved = 0;
	T(send(&d, D49_DISK_RW, 1, f.off, 512) == -EINTR && f.eintr == 90);
	f.eintr = 0;
	f.nth = 0; f.fail = 2; f.reply = -ENOSPC;
	T(send(&d, D49_DISK_RW, 1, f.off, D49_MAX) == D49_CHUNK && d.dirty);
	f.nth = 0; f.moved = 0; f.fail = 1; f.reply = -ENOSPC;
	T(send(&d, D49_DISK_RW, 1, f.off, D49_MAX) == -ENOSPC);
	f.nth = 0; f.fail = 1; f.reply = 0;
	T(send(&d, D49_DISK_RW, 0, f.off, 512) == 0);
	f.nth = 0; f.fail = 1; f.reply = 513;
	T(send(&d, D49_DISK_RW, 0, f.off, 512) == -EIO);
	f.nth = 0; f.fail = 1; f.reply = 7;
	T(send(&d, D49_DISK_RW, 1, f.off, 512) == 7 && f.nth == 1);
	f.nth = 0; f.moved = 0; f.fail = 2; f.reply = 17;
	T(send(&d, D49_DISK_RW, 0, f.off, D49_MAX) == D49_CHUNK + 17 && f.nth == 2);
	f.sync_err = -EIO;
	T(flush(&d) == -EIO && d.dirty);
	f.sync_err = 0;
	T(send(&d, D49_DISK_RW, 1, f.off, 512) == -EIO);
	T(d49_end(&d, 1) == -EIO && f.closed == 1 && f.syncs == 4);
	T(d49_end(&d, 1) == -ESTALE);
	T(d49_begin(&d, 1, 5, 8) == -ESTALE);
	T(!d49_begin(&d, 2, 5, 8));
	T(d49_call(&d, 1, D49_DISK_RW, &q, sizeof(q), &w) == -ESTALE);
	T(!d49_end(&d, 2));
	{
		struct d49 sick = { 0 };
		struct fake bad = { .d = &sick, .max = MEDIA, .sync_err = -ENOSPC };
		T(!d49_begin(&sick, UINT64_MAX, 5, 8));
		T(!d49_adopt(&sick, UINT64_MAX, D49_DISK, &op, &bad));
		T(send(&sick, D49_DISK_RW, 1, 0, 512) == 512);
		T(d49_end(&sick, UINT64_MAX) == -ENOSPC);
		T(bad.closed == 1 && bad.syncs == 1 && !sick.active && !sick.slot[D49_DISK].file);
		T(d49_begin(&sick, 1, 5, 8) == -ESTALE);
	}
	for (i = 0; i < 64; i++) {
		T(!d49_begin(&d, i + 3, 5, 8));
		T(!d49_adopt(&d, i + 3, D49_DISK, &op, &f));
		T(!d49_end(&d, i + 3));
	}
	T(f.closed == 65);
}
/* Ordinary-file, all-references-closed round trip. This checks fsync
 * dispatch and cross-open data visibility, not power-loss durability. */
static void reopen_files(void)
{
	struct d49 d = { 0 };
	char name[] = "./d49-crossopen.XXXXXX";
	struct stat before, after;
	int fd = mkstemp(name);
	unsigned long i;
	static unsigned char bytes[MEDIA];
	static const unsigned long start = 4096;

	T(fd >= 0);
	T(!posix_fallocate(fd, 0, MEDIA));
	T(!fstat(fd, &before) && before.st_size == MEDIA);
	memset(bytes, 0xac, sizeof(bytes));
	T(pwrite(fd, bytes, sizeof(bytes), 0) == (ssize_t)sizeof(bytes));
	for (i = 0; i < D49_MAX; i++)
		data[i] = (unsigned char)((i >> 10) ^ i ^ (i >> 18));
	T(!d49_begin(&d, 9, 5, 8));
	T(!d49_bind_fd(&d, 9, D49_DISK, fd));
	T(!close(fd));
	T(send(&d, D49_DISK_RW, 1, start, D49_MAX) == D49_MAX);
	T(!flush(&d) && !d.dirty);
	T(!d49_end(&d, 9));
	fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	T(fd >= 0 && !fstat(fd, &after));
	T(after.st_size == before.st_size && after.st_dev == before.st_dev &&
	  after.st_ino == before.st_ino && S_ISREG(after.st_mode));
	T(!unlink(name));
	memset(bytes, 0, sizeof(bytes));
	T(pread(fd, bytes, sizeof(bytes), 0) == (ssize_t)sizeof(bytes));
	T(!memcmp(bytes + start, data, D49_MAX));
	for (i = 0; i < start; i++)
		if (bytes[i] != 0xac || bytes[start + D49_MAX + i] != 0xac)
			break;
	T(i == start);
	T(!d49_begin(&d, 10, 5, 8));
	T(!d49_bind_fd(&d, 10, D49_ROOT, fd));
	T(!close(fd));
	T(send(&d, D49_ROOT_RW, 1, start, D49_MAX) == -EROFS);
	memset(data, 0, D49_MAX);
	T(send(&d, D49_ROOT_RW, 0, start, D49_MAX) == D49_MAX);
	T(!memcmp(bytes + start, data, D49_MAX));
	T(!d49_end(&d, 10));
}
static int fd_count(void)
{
	int i, descriptors = 0;
	for (i = 0; i != 256; i++)
		descriptors += fcntl(i, F_GETFD) >= 0;
	return descriptors;
}
int main(void)
{
	int before = fd_count();
	real_files();
	reopen_files();
	T(fd_count() == before);
	errors();
	printf("D49 host PASS checks=%u bytes=%lu chunk=%lu cycles=64\n",
	       tests, D49_MAX, D49_CHUNK);
	return 0;
}
