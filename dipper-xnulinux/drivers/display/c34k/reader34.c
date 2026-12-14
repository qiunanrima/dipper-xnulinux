// SPDX-License-Identifier: GPL-2.0-only
/* Optional userspace adapter. Caller selects an authorized trusted directory
 * beforehand. No pathname accepted. Only writes a marker to standard output. */
#define _POSIX_C_SOURCE 200809L
#include <limits.h>
#include <stdio.h>
#include "c34k.h"

int main(int argc, char **argv)
{
    struct c34k_result result;
    int fd = 0;
    const unsigned char *s;
    if (argc != 2)
        return 2;
    s = (const unsigned char *)argv[1];
    if (*s == '0' || *s == '\0')
        return 2;
    for (; *s; ++s) {
        int d = *s - '0';
        if (d < 0 || d > 9 || fd > (INT_MAX - d) / 10)
            return 2;
        fd = fd * 10 + d;
    }
    if (fd < 3)
        return 2;
    result = c34k_observe(fd);
    if (fputs(result.marker, stdout) == EOF || fflush(stdout) != 0)
        return 3;
    return result.state == C34K_STABLE ? 0 : 1;
}
