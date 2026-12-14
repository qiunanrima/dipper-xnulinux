/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XNL49_HOST_ABI_H
#define XNL49_HOST_ABI_H
#include <linux/types.h>

/* This is a local probe ABI, not xnulinux's linux64 ABI. */
#define XNL49_HOST_ABI_VERSION 1U
enum xnl49_clock_id {
	XNL49_CLOCK_MONOTONIC = 1,
	XNL49_CLOCK_REALTIME = 2,
};

/* Trusted in-kernel callers only. No user pointers or ioctl. */
int xnl49_host_clock_read(u32 abi_version, u32 clock_id, u64 *value_ns);
#endif
