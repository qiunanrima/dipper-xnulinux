/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include "d49.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

struct handle { int fd; };
static int inspect(void *p, enum d49_role role, struct d49_identity *id)
{
	struct handle *h = p;
	struct stat st;
	int f = fcntl(h->fd, F_GETFL);

	if (f < 0 || fstat(h->fd, &st) < 0)
		return -errno;
	if (!S_ISREG(st.st_mode))
		return -ENOTSUP;
	if (f & (O_APPEND | O_DIRECT | O_PATH))
		return -EINVAL;
	if ((f & O_ACCMODE) != (role == D49_ROOT ? O_RDONLY : O_RDWR))
		return -EBADF;
	if (st.st_size < 0)
		return -EOVERFLOW;
	id->bytes = (d49_u64)st.st_size;
	id->dev = st.st_dev;
	id->ino = st.st_ino;
	return 0;
}
static long fd_rw(void *p, int write, void *buf, unsigned long len, d49_u64 off)
{
	struct handle *h = p;
	ssize_t n = write ? pwrite(h->fd, buf, len, (off_t)off) :
			     pread(h->fd, buf, len, (off_t)off);
	return n < 0 ? -errno : n;
}
static long fd_sync(void *p)
{
	return fsync(((struct handle *)p)->fd) < 0 ? -errno : 0;
}
static void fd_close(void *p)
{
	struct handle *h = p;

	(void)close(h->fd);
	free(h);
}
static const struct d49_ops ops = { inspect, fd_rw, fd_sync, fd_close };

int d49_bind_fd(struct d49 *d, d49_u64 gen, enum d49_role role, int fd)
{
	struct handle *h = malloc(sizeof(*h));
	int rc;

	if (!h)
		return -ENOMEM;
	h->fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
	if (h->fd == -1) {
		rc = -errno;
		free(h);
		return rc;
	}
	rc = d49_adopt(d, gen, role, &ops, h);
	if (rc)
		fd_close(h);
	return rc;
}
