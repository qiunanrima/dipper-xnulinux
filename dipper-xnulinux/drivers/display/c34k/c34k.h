/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef C34K_H
#define C34K_H

/* Linux userspace only. Caller owns an already selected, trusted DSI connector
 * directory descriptor. Never resolves a connector name or follows a link. */
enum c34k_observation {
    C34K_UNAVAILABLE = 0,
    C34K_INVALID,
    C34K_CHANGED,
    C34K_STABLE
};

struct c34k_result {
    enum c34k_observation state;
    char marker[64];
};

/* Does not take ownership of dirfd. Result has one fixed-vocabulary line,
 * no device path, raw value, or implication of a frame having been seen.
 * This function does not write the marker anywhere. */
struct c34k_result c34k_observe(int dirfd);

#endif
