/* SPDX-License-Identifier: GPL-2.0-only */
/* Xiaomi sdm845 4.9 API signatures. Process context, host buffers only.
 * Caller holds a private file reference and serializes file ownership.
 * No opener, pathname, device, user memory, or guest context here. */
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include "d49.h"
static int inspect(void *p, enum d49_role role, struct d49_identity *id)
{
	struct file *file = p;
	struct inode *inode = file_inode(file);
	loff_t len;

	if (!inode || !S_ISREG(inode->i_mode))
		return -EOPNOTSUPP;
	if (file->f_flags & (O_APPEND | O_DIRECT | O_PATH))
		return -EINVAL;
	if ((file->f_mode & (FMODE_READ | FMODE_WRITE)) !=
	    (role == D49_ROOT ? FMODE_READ : (FMODE_READ | FMODE_WRITE)))
		return -EBADF;
	if (!(file->f_mode & FMODE_CAN_READ) ||
	    (role == D49_DISK &&
	     (!(file->f_mode & FMODE_CAN_WRITE) || !file->f_op || !file->f_op->fsync)))
		return -EOPNOTSUPP;
	len = i_size_read(inode);
	if (len < 0)
		return -EOVERFLOW;
	id->bytes = (d49_u64)len;
	id->dev = inode->i_sb->s_dev;
	id->ino = inode->i_ino;
	return 0;
}
static long file_rw(void *p, int write, void *buf, unsigned long len, d49_u64 off)
{
	if (write)
		return kernel_write(p, buf, len, (loff_t)off);
	return kernel_read(p, (loff_t)off, buf, len);
}
static long file_sync(void *p)
{
	return vfs_fsync(p, 0);
}
static void file_close(void *p)
{
	fput(p);
}
static const struct d49_ops ops = { inspect, file_rw, file_sync, file_close };

int d49_bind_file(struct d49 *d, d49_u64 gen, enum d49_role role, struct file *file)
{
	int rc;

	if (IS_ERR_OR_NULL(file))
		return -EBADF;
	get_file(file);
	rc = d49_adopt(d, gen, role, &ops, file);
	if (rc)
		fput(file);
	return rc;
}
