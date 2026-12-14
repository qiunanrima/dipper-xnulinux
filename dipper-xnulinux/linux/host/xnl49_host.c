// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kfifo.h>
#include <linux/ktime.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/version.h>
#include "xnl49_host.h"

#if !defined(CONFIG_ARM64) || LINUX_VERSION_CODE < KERNEL_VERSION(4, 9, 0) || LINUX_VERSION_CODE >= KERNEL_VERSION(4, 10, 0)
#error "This probe targets ARM64 Linux 4.9."
#endif

static DEFINE_KFIFO(xnl49_console, u8, XNL49_CONSOLE_CAPACITY);
static DEFINE_SPINLOCK(xnl49_console_lock);

int xnl49_clock_read(u32 abi, u32 clock_id, u64 *value_ns)
{
	if (abi != XNL49_ABI_VERSION)
		return -EPROTONOSUPPORT;
	if (!value_ns)
		return -EINVAL;
	switch (clock_id) {
	case XNL49_CLOCK_MONOTONIC:
		*value_ns = ktime_get_ns();
		return 0;
	case XNL49_CLOCK_REALTIME:
		*value_ns = ktime_get_real_ns();
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

int xnl49_console_enqueue(const void *buf, size_t len)
{
	unsigned long flags;
	int ret;

	if (!buf || !len)
		return -EINVAL;
	if (len > XNL49_CONSOLE_CHUNK)
		return -EMSGSIZE;
	spin_lock_irqsave(&xnl49_console_lock, flags);
	/* All-or-nothing enqueue; never silently truncate a write. */
	if (kfifo_avail(&xnl49_console) < len)
		ret = -ENOSPC;
	else
		ret = kfifo_in(&xnl49_console, (const u8 *)buf, len);
	spin_unlock_irqrestore(&xnl49_console_lock, flags);
	return ret;
}

int xnl49_console_dequeue(void *buf, size_t len)
{
	unsigned long flags;
	int ret;

	if (!buf || !len)
		return -EINVAL;
	if (len > XNL49_CONSOLE_CHUNK)
		return -EMSGSIZE;
	spin_lock_irqsave(&xnl49_console_lock, flags);
	ret = kfifo_out(&xnl49_console, (u8 *)buf, len);
	spin_unlock_irqrestore(&xnl49_console_lock, flags);
	return ret ? ret : -EAGAIN;
}

static int __init xnl49_builtin_selftest(void)
{
	u64 before, after, wall, unchanged = 1;
	u8 msg[XNL49_CONSOLE_CHUNK], output[XNL49_CONSOLE_CHUNK];
	unsigned int i;
	int ret = -EINVAL;

	if (xnl49_clock_read(0, XNL49_CLOCK_MONOTONIC, &unchanged) != -EPROTONOSUPPORT ||
	    xnl49_clock_read(XNL49_ABI_VERSION, 0, &unchanged) != -EOPNOTSUPP ||
	    xnl49_clock_read(XNL49_ABI_VERSION, XNL49_CLOCK_REALTIME, NULL) != -EINVAL ||
	    unchanged != 1 ||
	    xnl49_clock_read(XNL49_ABI_VERSION, XNL49_CLOCK_MONOTONIC, &before) ||
	    xnl49_clock_read(XNL49_ABI_VERSION, XNL49_CLOCK_REALTIME, &wall) ||
	    xnl49_clock_read(XNL49_ABI_VERSION, XNL49_CLOCK_MONOTONIC, &after) ||
	    after < before)
		goto out;

	if (xnl49_console_enqueue(NULL, 1) != -EINVAL ||
	    xnl49_console_enqueue(msg, sizeof(msg) + 1) != -EMSGSIZE ||
	    xnl49_console_dequeue(output, sizeof(output)) != -EAGAIN)
		goto out;

	for (i = 0; i < XNL49_CONSOLE_CAPACITY / XNL49_CONSOLE_CHUNK; ++i) {
		memset(msg, 0x41 + i, sizeof(msg));
		if (xnl49_console_enqueue(msg, sizeof(msg)) != sizeof(msg))
			goto out;
	}
	if (xnl49_console_enqueue(msg, 1) != -ENOSPC)
		goto out;
	for (i = 0; i < XNL49_CONSOLE_CAPACITY / XNL49_CONSOLE_CHUNK; ++i) {
		memset(msg, 0x41 + i, sizeof(msg));
		if (xnl49_console_dequeue(output, sizeof(output)) != sizeof(output) ||
		    memcmp(msg, output, sizeof(msg)))
			goto out;
	}
	if (xnl49_console_dequeue(output, sizeof(output)) != -EAGAIN)
		goto out;
	ret = 0;

out:
	/* This init-only test runs before any consumer exists. */
	kfifo_reset(&xnl49_console);
	if (ret)
		pr_err("xnl49: built-in host probe selftest FAIL (%d)\n", ret);
	else
		pr_info("xnl49: built-in host probe selftest PASS (clock, copied console queue)\n");
	return ret;
}
late_initcall(xnl49_builtin_selftest);
