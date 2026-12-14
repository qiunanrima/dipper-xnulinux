/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XNL49_HOST_H
#define XNL49_HOST_H
#include <linux/types.h>

#define XNL49_ABI_VERSION 1U
#define XNL49_CONSOLE_CHUNK 64U
#define XNL49_CONSOLE_CAPACITY 256U

enum xnl49_clock_id {
	XNL49_CLOCK_MONOTONIC = 1,
	XNL49_CLOCK_REALTIME = 2,
};

/* Trusted, in-kernel callers only. These are not user-address interfaces.
 * Local probe ABI only; do not pass upstream linux64 ABI structures here.
 */
int xnl49_clock_read(u32 abi, u32 clock_id, u64 *value_ns);
int xnl49_console_enqueue(const void *buf, size_t len);
int xnl49_console_dequeue(void *buf, size_t len);
#endif
