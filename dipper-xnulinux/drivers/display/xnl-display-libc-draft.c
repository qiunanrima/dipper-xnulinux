/* SPDX-License-Identifier: MIT */
/* RAM-only direct DRM/KMS display smoke: no Android graphics stack. */
#define _GNU_SOURCE
#include <drm.h>
#include <drm_mode.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define PTR(p) ((__u64)(uintptr_t)(p))
#define XRGB8888 ((uint32_t)'X' | ((uint32_t)'R' << 8) | ((uint32_t)'2' << 16) | ((uint32_t)'4' << 24))
#define CONNECTED 1u /* libdrm drmModeConnection enum */
#define MAX_BUF (32u * 1024u * 1024u)

struct frame { uint32_t handle, fb; size_t len; void *map; };
struct output { uint32_t conn, crtc; struct drm_mode_modeinfo mode; };

static int xioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do r = ioctl(fd, req, arg); while (r < 0 && errno == EINTR);
    return r;
}

static void delay(unsigned seconds)
{
    struct timespec t = { .tv_sec = seconds };
    while (nanosleep(&t, &t) && errno == EINTR) {}
}

/* The debug initramfs has no devtmpfs. Resolve only registered primary DRM
 * character nodes from their kernel sysfs identities, never block nodes. */
static int drm_fd(unsigned index)
{
    char sys[80], dev[48], tail;
    unsigned maj, min;
    struct stat st;
    snprintf(sys, sizeof(sys), "/sys/class/drm/card%u/dev", index);
    FILE *f = fopen(sys, "r");
    if (!f) return -1;
    int parsed = fscanf(f, "%u:%u%c", &maj, &min, &tail);
    fclose(f);
    if (parsed != 3 || tail != '\n' || maj != 226 || min >= 64) return -1;
    snprintf(dev, sizeof(dev), "/dev/xnl-display-card%u", index);
    if (mknod(dev, S_IFCHR | 0600, makedev(maj, min))) return -1;
    int fd = open(dev, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    int saved = errno;
    if (unlink(dev) || (fd >= 0 && (fstat(fd, &st) || !S_ISCHR(st.st_mode) ||
                                   st.st_rdev != makedev(maj, min)))) {
        if (fd >= 0) close(fd);
        return -1;
    }
    errno = saved;
    return fd;
}

static int get_output(int fd, struct output *out)
{
    uint32_t connectors[32], crtcs[32], encoders[32];
    struct drm_mode_modeinfo modes[32];
    struct drm_mode_card_res res = {0};
    if (xioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res)) return -1;
    if (!res.count_crtcs || res.count_crtcs > COUNT(crtcs) ||
        !res.count_connectors || res.count_connectors > COUNT(connectors))
        return -1;
    res.crtc_id_ptr = PTR(crtcs);
    res.connector_id_ptr = PTR(connectors);
    res.count_fbs = res.count_encoders = 0;
    if (xioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) ||
        res.count_crtcs > COUNT(crtcs) || res.count_connectors > COUNT(connectors))
        return -1;
    for (uint32_t i = 0; i < res.count_connectors; ++i) {
        struct drm_mode_get_connector c = { .connector_id = connectors[i] };
        if (xioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &c)) continue;
        if (c.connector_type != DRM_MODE_CONNECTOR_DSI || c.connection != CONNECTED ||
            !c.count_modes || c.count_modes > COUNT(modes) ||
            !c.count_encoders || c.count_encoders > COUNT(encoders)) continue;
        c.modes_ptr = PTR(modes);
        c.encoders_ptr = PTR(encoders);
        c.count_props = 0;
        if (xioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &c) ||
            c.connection != CONNECTED || c.count_modes > COUNT(modes) ||
            c.count_encoders > COUNT(encoders) || !c.count_modes) continue;
        uint32_t selected = 0;
        for (uint32_t j = 0; j < c.count_modes; ++j) {
            if (modes[j].type & DRM_MODE_TYPE_PREFERRED) { selected = j; break; }
        }
        for (uint32_t j = 0; j < c.count_encoders; ++j) {
            struct drm_mode_get_encoder e = { .encoder_id = encoders[j] };
            if (xioctl(fd, DRM_IOCTL_MODE_GETENCODER, &e)) continue;
            for (uint32_t k = 0; k < res.count_crtcs; ++k) {
                if (!(e.possible_crtcs & (1u << k))) continue;
                struct drm_mode_crtc old = { .crtc_id = crtcs[k] };
                if (xioctl(fd, DRM_IOCTL_MODE_GETCRTC, &old) || old.mode_valid || old.fb_id) continue;
                out->conn = c.connector_id;
                out->crtc = crtcs[k];
                out->mode = modes[selected];
                return 0;
            }
        }
    }
    return -1;
}

static int fill(void *buf, size_t len, uint32_t pitch, uint32_t width, uint32_t height, uint32_t color)
{
    if (!width || !height || width > 4096 || height > 4096 ||
        pitch % 4 || pitch < width * 4 || (uint64_t)pitch * height > len) return -1;
    memset(buf, 0, len);
    for (uint32_t y = 0; y < height; ++y) {
        uint32_t *row = (uint32_t *)((uint8_t *)buf + (size_t)y * pitch);
        for (uint32_t x = 0; x < width; ++x) row[x] = color;
    }
    __sync_synchronize();
    return 0;
}

static int prepare(int fd, struct frame *f, uint32_t w, uint32_t h, uint32_t color)
{
    struct drm_mode_create_dumb c = { .width = w, .height = h, .bpp = 32 };
    if (xioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &c)) { perror("create-dumb"); return -1; }
    f->handle = c.handle;
    if (!c.size || c.size > MAX_BUF) { fprintf(stderr,"unsafe buffer size\n"); return -1; }
    struct drm_mode_map_dumb m = { .handle = c.handle };
    if (xioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &m)) { perror("map-dumb"); return -1; }
    f->len = (size_t)c.size;
    f->map = mmap(NULL, f->len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)m.offset);
    if (f->map == MAP_FAILED) { f->map = NULL; perror("mmap-dumb"); return -1; }
    if (fill(f->map, f->len, c.pitch, w, h, color)) return -1;
    struct drm_mode_fb_cmd2 b = { .width = w, .height = h, .pixel_format = XRGB8888,
                                 .handles = { c.handle }, .pitches = { c.pitch } };
    if (xioctl(fd, DRM_IOCTL_MODE_ADDFB2, &b)) { perror("addfb2-XRGB8888"); return -1; }
    f->fb = b.fb_id;
    return 0;
}

static void cleanup(int fd, struct frame *f)
{
    if (f->fb) xioctl(fd, DRM_IOCTL_MODE_RMFB, &f->fb);
    if (f->map) munmap(f->map, f->len);
    if (f->handle) {
        struct drm_mode_destroy_dumb d = { .handle = f->handle };
        xioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &d);
    }
}

static int selftest(void)
{
    uint32_t p[8];
    if (fill(p, sizeof(p), 16, 3, 2, 0x00ff0000) ||
        p[0] != 0x00ff0000 || p[2] != p[0] || p[3] != 0 ||
        p[4] != p[0] || p[6] != p[0] || p[7] != 0 ||
        fill(p, sizeof(p)-1, 16, 3, 2, 0) == 0 ||
        fill(p, sizeof(p), 10, 3, 2, 0) == 0 ||
        fill(p, sizeof(p), 8, 3, 2, 0) == 0) return 1;
    puts("XNL49_DISPLAY_SELFTEST PASS (pixel layout and bounds only)");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--selftest")) return selftest();
    if (argc != 1) return 2;
    if (geteuid() != 0) { puts("XNL49_DISPLAY_UNAVAILABLE requires trusted RAM init"); return 3; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct output out = {0};
    int fd = -1;
    /* Wait for asynchronous DRM/device-tree probe, but not indefinitely. */
    for (unsigned attempt = 0; attempt < 8 && fd < 0; ++attempt) {
        for (unsigned card = 0; card < 4; ++card) {
            int test = drm_fd(card);
            if (test < 0) continue;
            struct drm_get_cap cap = { .capability = DRM_CAP_DUMB_BUFFER };
            if (!xioctl(test, DRM_IOCTL_GET_CAP, &cap) && cap.value &&
                !get_output(test, &out)) { fd = test; break; }
            close(test);
        }
        if (fd < 0 && attempt != 7) delay(1);
    }
    if (fd < 0) { puts("XNL49_DISPLAY_UNAVAILABLE no-connected-DSI-with-idle-CRTC-and-dumb-buffer"); return 4; }
    uint32_t w = out.mode.hdisplay, h = out.mode.vdisplay;
    printf("XNL49_DISPLAY_MODE %ux%u connector=%u crtc=%u\n", w, h, out.conn, out.crtc);
    if (!w || !h || w > 4096 || h > 4096 || (uint64_t)w * h * 4 > MAX_BUF) { close(fd); return 5; }
    if (xioctl(fd, DRM_IOCTL_SET_MASTER, NULL)) { perror("set-master"); close(fd); return 6; }
    static const uint32_t colors[] = { 0x00ff0000, 0x0000ff00, 0x000000ff };
    static const char *const names[] = { "red", "green", "blue" };
    struct frame frames[COUNT(colors)] = {{0}};
    int result = 7, active = 0;
    for (unsigned k = 0; k < COUNT(colors); ++k)
        if (prepare(fd, &frames[k], w, h, colors[k])) goto done;
    for (unsigned repeat = 0; repeat < 3; ++repeat) {
        for (unsigned k = 0; k < COUNT(colors); ++k) {
            struct drm_mode_crtc next = { .set_connectors_ptr = PTR(&out.conn),
                .count_connectors = 1, .crtc_id = out.crtc, .fb_id = frames[k].fb,
                .mode_valid = 1, .mode = out.mode };
            if (xioctl(fd, DRM_IOCTL_MODE_SETCRTC, &next)) { perror("setcrtc"); goto done; }
            active = 1;
            struct drm_mode_crtc seen = { .crtc_id = out.crtc };
            if (xioctl(fd, DRM_IOCTL_MODE_GETCRTC, &seen) || !seen.mode_valid ||
                seen.fb_id != next.fb_id) { fputs("CRTC readback mismatch\n", stderr); goto done; }
            printf("XNL49_DISPLAY_COLOR %s scanout-state-ok\n", names[k]);
            delay(2);
        }
    }
    puts("XNL49_DISPLAY_KMS_PASS (physical panel visibility requires human observation)");
    result = 0;
done:
    if (active) {
        struct drm_mode_crtc disable = { .crtc_id = out.crtc };
        if (xioctl(fd, DRM_IOCTL_MODE_SETCRTC, &disable)) perror("disable-crtc");
    }
    for (unsigned k = 0; k < COUNT(frames); ++k) cleanup(fd, &frames[k]);
    xioctl(fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(fd);
    return result;
}
