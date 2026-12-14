/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R42_RNG_WAIT_PRIVATE_H
#define R42_RNG_WAIT_PRIVATE_H
/*
 * Private proof for the pinned int(void) readiness contract. The includer
 * must supply a private, synchronous r42_permitted() guard. No dispatch,
 * data reads, retry, timeout, error conversion or alternate generator.
 * Never installed or referenced by the production FKI diagnostic.
 */
#if defined(__KERNEL__) && (!defined(CONFIG_XNL49_R42_LINUX_TEST) || defined(R42_HOST_ORACLE))
#error "R42 is for the explicitly enabled Linux test build only"
#elif !defined(__KERNEL__) && !defined(R42_HOST_ORACLE)
#error "Not a userspace RNG service"
#endif

static __attribute__((__noinline__)) int r42_wait(void)
{
	if (!r42_permitted())
		return -EPERM;
	return wait_for_random_bytes();
}
#endif
