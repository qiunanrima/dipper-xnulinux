// SPDX-License-Identifier: GPL-2.0-only
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "c34k.h"

enum { STATUS, ENABLED, DPMS, FIELDS };
static const char *const name[FIELDS] = { "status", "enabled", "dpms" };
static const char *const words[FIELDS][5] = {
    { "connected", "disconnected", "unknown", NULL },
    { "enabled", "disabled", NULL },
    { "On", "Standby", "Suspend", "Off", NULL }
};
struct field {
    dev_t dev;
    ino_t ino;
    const char *word;
};

static enum c34k_observation one(int dirfd, unsigned index, struct field *out)
{
    struct stat before, after;
    char bytes[16], extra;
    int fd, closed;
    ssize_t count, tail;
    unsigned k;

    if (fstatat(dirfd, name[index], &before, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(before.st_mode) || before.st_nlink != 1)
        return C34K_UNAVAILABLE;
    fd = openat(dirfd, name[index],
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    if (fd < 0)
        return C34K_UNAVAILABLE;
    if (fstat(fd, &after) || !S_ISREG(after.st_mode) || after.st_nlink != 1 ||
        before.st_dev != after.st_dev || before.st_ino != after.st_ino) {
        (void)close(fd);
        return C34K_UNAVAILABLE;
    }
    count = read(fd, bytes, sizeof(bytes));
    tail = count > 0 ? read(fd, &extra, 1) : 0;
    closed = close(fd);
    if (count < 0 || tail < 0 || closed)
        return C34K_UNAVAILABLE;
    if (tail || count < 2 || bytes[count - 1] != '\n')
        return C34K_INVALID;
    for (k = 0; words[index][k] != NULL; ++k) {
        const char *word = words[index][k];
        size_t size = strlen(word);
        if (size + 1 == (size_t)count && !memcmp(bytes, word, size)) {
            out->word = word;
            out->dev = after.st_dev;
            out->ino = after.st_ino;
            return C34K_STABLE;
        }
    }
    return C34K_INVALID;
}

struct c34k_result c34k_observe(int dirfd)
{
    struct c34k_result missing = { C34K_UNAVAILABLE, "C34K cached=unavailable\n" };
    struct c34k_result invalid = { C34K_INVALID, "C34K cached=invalid\n" };
    struct c34k_result changed = { C34K_CHANGED, "C34K cached=changed\n" };
    struct c34k_result result = { C34K_STABLE, { 0 } };
    struct field first[FIELDS], again;
    struct stat directory;
    unsigned i;
    int n;

    if (dirfd < 0 || fstat(dirfd, &directory) || !S_ISDIR(directory.st_mode))
        return missing;
    for (i = 0; i < 2 * FIELDS; ++i) {
        unsigned key = i < FIELDS ? i : (2 * FIELDS - 1 - i);
        struct field *current = i < FIELDS ? &first[key] : &again;
        enum c34k_observation rc = one(dirfd, key, current);
        if (rc != C34K_STABLE)
            return rc == C34K_INVALID ? invalid : missing;
        if (i >= FIELDS &&
            (first[key].word != again.word || first[key].dev != again.dev ||
             first[key].ino != again.ino))
            return changed;
    }
    n = snprintf(result.marker, sizeof(result.marker), "C34K cached=%s,%s,%s\n",
                 first[STATUS].word, first[ENABLED].word, first[DPMS].word);
    if (n < 0 || (size_t)n >= sizeof(result.marker))
        return invalid;
    return result;
}
