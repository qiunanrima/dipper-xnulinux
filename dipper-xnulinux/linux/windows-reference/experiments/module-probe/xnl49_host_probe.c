// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/version.h>
#include "xnl49_host_abi.h"

#ifndef CONFIG_ARM64
#error "This milestone targets ARM64."
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 9, 0) || LINUX_VERSION_CODE >= KERNEL_VERSION(4, 10, 0)
#error "Build this milestone against a Linux 4.9 kernel tree."
#endif

int xnl49_host_clock_read(u32 abi_version, u32 clock_id, u64 *value_ns)
{
	if (abi_version != XNL49_HOST_ABI_VERSION)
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
EXPORT_SYMBOL_GPL(xnl49_host_clock_read);

static int __init xnl49_init(void)
{
	u64 before, after, wall, rejected = U64_MAX;

	if (xnl49_host_clock_read(0, XNL49_CLOCK_MONOTONIC, &rejected) != -EPROTONOSUPPORT ||
	    xnl49_host_clock_read(XNL49_HOST_ABI_VERSION, 0, &rejected) != -EOPNOTSUPP ||
	    xnl49_host_clock_read(XNL49_HOST_ABI_VERSION, XNL49_CLOCK_MONOTONIC, NULL) != -EINVAL ||
	    rejected != U64_MAX)
		return -EINVAL;

	if (xnl49_host_clock_read(XNL49_HOST_ABI_VERSION, XNL49_CLOCK_MONOTONIC, &before) ||
	    xnl49_host_clock_read(XNL49_HOST_ABI_VERSION, XNL49_CLOCK_REALTIME, &wall) ||
	    xnl49_host_clock_read(XNL49_HOST_ABI_VERSION, XNL49_CLOCK_MONOTONIC, &after) ||
	    after < before)
		return -EIO;

	pr_info("xnl49_host_probe: selftest=PASS abi=%u kernel=%u.%u.%u\n",
		XNL49_HOST_ABI_VERSION, (LINUX_VERSION_CODE >> 16) & 255,
		(LINUX_VERSION_CODE >> 8) & 255, LINUX_VERSION_CODE & 255);
	return 0;
}
module_init(xnl49_init);

static void __exit xnl49_exit(void)
{
	pr_info("xnl49_host_probe: unloaded\n");
}
module_exit(xnl49_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ARM64 Linux 4.9 host-clock probe; no XNU payload");
