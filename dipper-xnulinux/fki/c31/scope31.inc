// SPDX-License-Identifier: GPL-2.0-only
/* VM-only. Keep the five helper names local. They are not V1 providers. */
#if !defined(C25_VM_ONLY) || !defined(C24_VM_ONLY) || \
	!defined(CONFIG_XNL49_VM31_JOIN) || defined(CONFIG_ARCH_QCOM)
#error VM-only
#endif
#ifdef CONFIG_XNL49_DIPPER_CONSOLE23
#ifndef CONFIG_XNL49_VM31_SCOPED
#error bad scope
#endif
#else
#ifdef CONFIG_XNL49_VM31_SCOPED
#error missing scope
#endif
#endif
#include <linux/of.h>
#include <linux/wait.h>
#include <linux/firmware.h>
#include <linux/kthread.h>
#include <linux/timekeeping.h>
#include <linux/ktime.h>
#include <asm/arch_timer.h>
#include <asm/cputype.h>

static typeof(fki_cpu_mpidr) c31_mpidr;
static typeof(fki_fatal_signal_pending) c31_pending;
static typeof(fki_events) c31_take_events;
static typeof(fki_blob_get) c31_blob_get;
static typeof(fki_blob_put) c31_blob_put;
#define fki_cpu_mpidr c31_mpidr
#define fki_fatal_signal_pending c31_pending
#define fki_events c31_take_events
#define fki_blob_get c31_blob_get
#define fki_blob_put c31_blob_put

/* Controller publishes the expected generation before creating one kthread,
 * and reads+clears the trace only after kthread_stop joins. The worker is
 * the only writer between those boundaries. No argument or address stored. */
static struct {
	u64 gen;
	unsigned long ops[5];
	unsigned int n;
	bool mismatch;
} c31_trace;
