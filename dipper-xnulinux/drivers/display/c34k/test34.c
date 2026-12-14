// SPDX-License-Identifier: GPL-2.0-only
/* All probes see private fixtures. Linker wrappers observe the actual reader
 * and introduce deterministic failures. No path or real sysfs argument. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "c34k.h"

#define ASSERT(x) do { if (!(x)) { \
    fprintf(stderr, "unit check failed at line %d\n", __LINE__); exit(1); \
} } while (0)

int __real_openat(int, const char *, int, ...);
ssize_t __real_read(int, void *, size_t);
int __real_close(int);
int __real_fstat(int, struct stat *);

enum fault {
    NONE, BAD_OPEN, BAD_READ, BAD_TAIL, BAD_CLOSE, BAD_STAT, BAD_INODE,
    DIFFERENT_VALUE, CHOP, PARTIAL_TAIL
};
static enum fault inject;
static const char *const names[] = {
    "status", "enabled", "dpms", "dpms", "enabled", "status"
};
static const char *const alt[] = {
    "", "", "", "Off\n", "disabled\n", "disconnected\n"
};
static int active, input, own = -1, index_at, nr, site, opened, closed, tests;
static int observed_opens, observed_reads, observed_closes;

int __wrap_openat(int dirfd, const char *path, int flags, ...)
{
    ASSERT(active && own == -1 && dirfd == input && index_at < 6);
    ASSERT(!strcmp(path, names[index_at]));
    ASSERT(flags == (O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NOCTTY|O_NONBLOCK));
    ++index_at;
    nr = 0;
    if (site == index_at && inject == BAD_OPEN) {
        errno = EACCES;
        return -1;
    }
    own = __real_openat(dirfd, path, flags);
    ASSERT(own >= 0);
    ++opened;
    ++observed_opens;
    return own;
}

int __wrap_fstat(int fd, struct stat *buf)
{
    int rc = __real_fstat(fd, buf);
    if (!active || fd != own || index_at != site)
        return rc;
    if (inject == BAD_STAT) {
        errno = EIO;
        return -1;
    }
    if (!rc && inject == BAD_INODE)
        ++buf->st_ino;
    return rc;
}

ssize_t __wrap_read(int fd, void *buf, size_t capacity)
{
    ssize_t n;
    ASSERT(active && fd == own && index_at >= 1 && index_at <= 6);
    ++observed_reads;
    ++nr;
    ASSERT((nr == 1 && capacity == 16) || (nr == 2 && capacity == 1));
    if (site == index_at && ((nr == 1 && inject == BAD_READ) ||
                              (nr == 2 && inject == BAD_TAIL))) {
        errno = EINTR;
        return -1;
    }
    n = __real_read(fd, buf, capacity);
    if (site != index_at)
        return n;
    if (inject == DIFFERENT_VALUE && nr == 1) {
        size_t sz = strlen(alt[index_at - 1]);
        ASSERT(sz && sz <= capacity);
        memcpy(buf, alt[index_at - 1], sz);
        return (ssize_t)sz;
    }
    if (inject == CHOP && nr == 1)
        return 1;
    if (inject == PARTIAL_TAIL && nr == 2) {
        ((char *)buf)[0] = 'Z';
        return 1;
    }
    return n;
}

int __wrap_close(int fd)
{
    int rc = __real_close(fd);
    if (!active)
        return rc;
    ASSERT(fd == own && rc == 0);
    own = -1;
    ++closed;
    ++observed_closes;
    if (site == index_at && inject == BAD_CLOSE) {
        errno = EIO;
        return -1;
    }
    return rc;
}

static void check(int dirfd, enum fault f, int which, enum c34k_observation state,
                  const char *marker)
{
    struct c34k_result got;
    input = dirfd;
    opened = closed = index_at = 0;
    inject = f;
    site = which;
    active = 1;
    got = c34k_observe(dirfd);
    active = 0;
    ASSERT(got.state == state && !strcmp(got.marker, marker));
    ASSERT(own == -1 && opened == closed && index_at <= 6);
    if (state == C34K_STABLE)
        ASSERT(index_at == 6 && closed == 6);
    if (f != NONE)
        ASSERT(index_at == which);
    if (dirfd >= 0)
        ASSERT(fcntl(dirfd, F_GETFD) >= 0);
    ++tests;
}

static void new_file(int i, const void *s, size_t n)
{
    int fd = open(names[i], O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW, 0600);
    ASSERT(fd >= 0 && write(fd, s, n) == (ssize_t)n);
    ASSERT(!close(fd));
}
static void set_file(int i, const char *s)
{
    char value[24];
    int n = snprintf(value, sizeof(value), "%s\n", s);
    ASSERT(n > 0 && (size_t)n < sizeof(value));
    new_file(i, value, (size_t)n);
}

int main(void)
{
    static const char *const S[] = {"connected","disconnected","unknown"};
    static const char *const E[] = {"enabled","disabled"};
    static const char *const P[] = {"On","Standby","Suspend","Off"};
    static const char *const miss = "C34K cached=unavailable\n";
    static const char *const invalid = "C34K cached=invalid\n";
    static const char *const changed = "C34K cached=changed\n";
    static const char *const base[] = {"connected","enabled","On"};
    static const char *const bad[] = {"", "garbage\n", "on\n", "x", "\n",
        "untrusted-prefix-XXXXXXXXXXXXXXXX\n", "enabled \n", "unknown\r\n"};
    char tmp[] = "./c34k-fixture.XXXXXX", marker[64];
    int parent, d, other, i,j,k, n, stable, faultcount, malformed, files, at;
    int unavailable = 0, altered = 0, format = 0;
    parent = open(".", O_RDONLY|O_CLOEXEC|O_DIRECTORY);
    ASSERT(parent >= 0 && mkdtemp(tmp) != NULL);
    d = open(tmp, O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
    ASSERT(d >= 0 && !fchdir(d));

    for (i=0; i<3; ++i) {
        set_file(0,S[i]);
        for (j=0; j<2; ++j) {
            set_file(1,E[j]);
            for (k=0; k<4; ++k) {
                set_file(2,P[k]);
                n = snprintf(marker, sizeof(marker), "C34K cached=%s,%s,%s\n",
                             S[i], E[j], P[k]);
                ASSERT(n > 0 && (size_t)n < sizeof(marker));
                check(d,NONE,0,C34K_STABLE,marker);
                ASSERT(!unlink(names[2]));
            }
            ASSERT(!unlink(names[1]));
        }
        ASSERT(!unlink(names[0]));
    }
    stable = tests;
    for (i=0; i<3; ++i)
        set_file(i,base[i]);
    for (at=1; at<=6; ++at) {
        for (i=BAD_OPEN; i<=BAD_INODE; ++i) {
            check(d,(enum fault)i,at,C34K_UNAVAILABLE,miss);
            ++unavailable;
        }
        check(d,CHOP,at,C34K_INVALID,invalid);
        check(d,PARTIAL_TAIL,at,C34K_INVALID,invalid);
        format += 2;
        if (at >= 4) {
            check(d,DIFFERENT_VALUE,at,C34K_CHANGED,changed);
            ++altered;
        }
    }
    faultcount = tests - stable;
    ASSERT(faultcount == unavailable + altered + format);
    for (i=0; i<3; ++i) {
        ASSERT(!unlink(names[i]));
        for (j=0; j<(int)(sizeof(bad)/sizeof(bad[0])); ++j) {
            new_file(i,bad[j],strlen(bad[j]));
            check(d,NONE,0,C34K_INVALID,invalid);
            ASSERT(!unlink(names[i]));
        }
        new_file(i,"connected\0junk\n",15);
        check(d,NONE,0,C34K_INVALID,invalid);
        ASSERT(!unlink(names[i]));
        new_file(i,base[i],strlen(base[i]));
        check(d,NONE,0,C34K_INVALID,invalid);
        ASSERT(!unlink(names[i]));
        set_file(i,base[i]);
    }
    malformed = tests - stable - faultcount;
    check(-1,NONE,0,C34K_UNAVAILABLE,miss);
    check(AT_FDCWD,NONE,0,C34K_UNAVAILABLE,miss);
    other = open(names[0], O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    ASSERT(other >= 0);
    check(other,NONE,0,C34K_UNAVAILABLE,miss);
    ASSERT(!close(other));
    for (i=0; i<3; ++i) {
        ASSERT(!unlink(names[i]));
        check(d,NONE,0,C34K_UNAVAILABLE,miss);
        ASSERT(!symlink("never-follow-this",names[i]));
        check(d,NONE,0,C34K_UNAVAILABLE,miss);
        ASSERT(!unlink(names[i]));
        ASSERT(!mkdir(names[i],0700));
        check(d,NONE,0,C34K_UNAVAILABLE,miss);
        ASSERT(!rmdir(names[i]));
        ASSERT(!mkfifo(names[i],0600));
        check(d,NONE,0,C34K_UNAVAILABLE,miss);
        ASSERT(!unlink(names[i]));
        set_file(i,base[i]);
        ASSERT(!link(names[i],"extra"));
        check(d,NONE,0,C34K_UNAVAILABLE,miss);
        ASSERT(!unlink("extra"));
    }
    files = tests - stable - faultcount - malformed;
    check(d,NONE,0,C34K_STABLE,"C34K cached=connected,enabled,On\n");
    for (i=0;i<3;++i)
        ASSERT(!unlink(names[i]));
    ASSERT(!fchdir(parent) && !close(d) && !rmdir(tmp) && !close(parent));
    ASSERT(observed_opens == observed_closes);
    printf("observations=%d combinations=%d injected=%d changed=%d bad_tokens=%d "
           "bad_files=%d recovery=1 opened=%d reads=%d closed=%d\n",
           tests,stable,faultcount,altered,malformed,files,
           observed_opens,observed_reads,observed_closes);
    return 0;
}
