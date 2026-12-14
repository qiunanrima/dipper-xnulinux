/* SPDX-License-Identifier: MIT */
/* RAM-only Dipper v3 image diagnostic: one bounded static XRGB8888 frame. */
/* No libc: pinned Linux ARM64 UAPI + six-register syscalls only. */
#include <stddef.h>
#include <stdint.h>
#include <asm/fcntl.h>
#include <linux/fcntl.h>
#include <asm/stat.h>
#include <asm/unistd.h>
#include <asm-generic/mman-common.h>
#include <linux/errno.h>
#include <linux/stat.h>
#include <linux/time.h>
#include <drm.h>
#include <drm_mode.h>

static long sc(long n, long a, long b, long c, long d, long e, long f)
{
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc 0": "+r"(x0): "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8): "memory");
    return x0;
}
#define S(n,a,b,c) sc(__NR_##n,(long)(a),(long)(b),(long)(c),0,0,0)
static long err_no;
static long checked(long x) { if ((unsigned long)x >= (unsigned long)-4095) { err_no=-x; return -1; } return x; }
static long ioctl(int fd,unsigned long req,void *arg) { return checked(S(ioctl,fd,req,arg)); }
static int close(int fd) { return (int) S(close,fd,0,0); }
static int munmap(void *p,size_t n) { return (int)S(munmap,p,n,0); }
static int geteuid(void) { return (int)S(geteuid,0,0,0); }
void *memset(void *p, int v, size_t n) { unsigned char *d=p; for (size_t i=0;i<n;i++) d[i]=(unsigned char)v; return p; }
void *memcpy(void *p, const void *v, size_t n) { unsigned char *d=p; const unsigned char *s=v; for(size_t i=0;i<n;i++)d[i]=s[i]; return p; }
static int streq(const char *a,const char *b) { for (;*a && *a==*b;++a,++b) {} return *a==*b; }
static void writeall(int fd, const char *p, size_t n) {
    while (n) {
        long w=S(write,fd,p,n);
        if (w == -EINTR) continue;
        if (w <= 0) return;
        n -= (size_t)w;
        p += w;
    }
}
static void msg(int fd,const char *s) { size_t n=0;while(s[n])++n;writeall(fd,s,n); }
static void num(int fd,unsigned v) {
    char b[12]; unsigned i=sizeof(b);
    do { b[--i]=(char)('0' + v%10); v/=10; } while(v);
    writeall(fd,b+i,sizeof(b)-i);
}
static void puts(const char *s) { msg(1,s);msg(1,"\n"); }
static void perror(const char *s) { msg(2,s);msg(2," errno=");num(2,(unsigned)err_no);msg(2,"\n"); }
#define MAP_FAILED ((void *)-1)
static void *mmap(void *p, size_t n,int prot,int flags,int fd, long off) { return (void *)checked(sc(__NR_mmap,(long)p,(long)n,prot,flags,fd,off)); }
static int nanosleep(const struct timespec *t, struct timespec *left) { return (int)checked(S(nanosleep,t,left,0)); }

/* Linux AArch64 process entry, initial PC with argv array on stack. */
__asm__(".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "ldr x0, [sp]\n"
        "add x1, sp, #8\n"
        "bl main\n"
        "mov x8, #93\n"
        "svc #0\n"
        "b .\n"
        ".size _start,.-_start\n");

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
    do r = ioctl(fd, req, arg); while (r < 0 && err_no == EINTR);
    return r;
}

static void delay(unsigned seconds)
{
    struct timespec t = { .tv_sec = seconds };
    while (nanosleep(&t, &t) && err_no == EINTR) {}
}

/* The debug initramfs has no devtmpfs. Resolve only registered primary DRM
 * character nodes from their kernel sysfs identities, never block nodes. */
static int drm_fd(unsigned index)
{
    char sys[]="/sys/class/drm/card0/dev", dev[]="/dev/xnl-display-card0";
    char b[24];
    struct stat st;
    sys[sizeof(sys)-6]=dev[sizeof(dev)-2]=(char)('0'+index);
    int src=(int)S(openat,AT_FDCWD,sys,O_RDONLY | O_CLOEXEC);
    if (src < 0) return -1;
    long n=S(read,src,b,sizeof(b));
    close(src);
    if (n<6 || n>7 || b[0]!='2' || b[1]!='2' || b[2]!='6' || b[3]!=':' || b[n-1]!='\n') return -1;
    unsigned minor=0;
    for (long i=4;i<n-1;++i) {
        if (b[i]<'0'||b[i]>'9') return -1;
        minor=minor*10+(unsigned)(b[i]-'0');
    }
    if (minor>=64) return -1;
    unsigned long devnum=(226u<<8)|minor; /* Linux new_encode_dev for minor<256. */
    if (sc(__NR_mknodat,AT_FDCWD,(long)dev,S_IFCHR|0600,(long)devnum,0,0)) return -1;
    int fd=(int)S(openat,AT_FDCWD,dev,O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (S(unlinkat,AT_FDCWD,dev,0) || (fd >= 0 &&
        (S(fstat,fd,&st,0) || !S_ISCHR(st.st_mode) || st.st_rdev!=devnum))) {
        if (fd >= 0) close(fd);
        return -1;
    }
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

#define IMAGE_WIDTH 1080u
#define IMAGE_HEIGHT 2248u
#define IMAGE_ROW (IMAGE_WIDTH * 4u)
#define IMAGE_BYTES (IMAGE_ROW * IMAGE_HEIGHT)
#define INPUT_REJECT 8

static int open_pixels(void)
{
    static const char name[]="/tmp/xnl-image.xrgb";
    struct stat st;
    int fd=(int)S(openat,AT_FDCWD,name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -1;
    if (S(fstat,fd,&st,0) || !S_ISREG(st.st_mode) || st.st_uid!=65534u ||
        st.st_gid!=65534u || st.st_nlink!=1 || st.st_size!=(long)IMAGE_BYTES) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Copy only packed row bytes, not DRM pitch. Never display a partial
 * image: verify every X byte and EOF before adding the framebuffer. */
static int load_pixels(int fd, void *map, size_t len, uint32_t pitch)
{
    uint8_t scratch[IMAGE_ROW];
    unsigned char extra;
    if (map) {
        if (pitch < IMAGE_ROW || pitch % 4 || (uint64_t)pitch * IMAGE_HEIGHT > len) return -1;
        memset(map,0,len);
    }
    for (uint32_t y=0; y<IMAGE_HEIGHT; ++y) {
        uint8_t *row=map ? (uint8_t *)map + (size_t)y*pitch : scratch;
        unsigned n=0;
        while (n<IMAGE_ROW) {
            long r=S(read,fd,row+n,IMAGE_ROW-n);
            if (r==-EINTR) continue;
            if (r<=0) return -1;
            n+=(unsigned)r;
        }
        for (unsigned x=3; x<IMAGE_ROW; x+=4) if (row[x]) return -1;
    }
    long r;
    do r=S(read,fd,&extra,1); while (r==-EINTR);
    if (r!=0) return -1;
    __sync_synchronize();
    return 0;
}

static int prepare(int fd, int pixels, struct frame *f, uint32_t w, uint32_t h)
{
    struct drm_mode_create_dumb c = { .width = w, .height = h, .bpp = 32 };
    if (xioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &c)) { perror("create-dumb"); return -1; }
    f->handle = c.handle;
    if (!c.size || c.size > MAX_BUF || c.pitch < IMAGE_ROW || c.pitch % 4 ||
        (uint64_t)c.pitch*IMAGE_HEIGHT > c.size) { msg(2,"unsafe buffer size or pitch\n"); return -1; }
    struct drm_mode_map_dumb m = { .handle = c.handle };
    if (xioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &m)) { perror("map-dumb"); return -1; }
    if (m.offset > (uint64_t)__LONG_MAX__) return -1;
    f->len = (size_t)c.size;
    f->map = mmap(NULL, f->len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (long)m.offset);
    if (f->map == MAP_FAILED) { f->map = NULL; perror("mmap-dumb"); return -1; }
    if (load_pixels(pixels,f->map,f->len,c.pitch)) return -2;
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

int main(int argc, char **argv)
{
    const int validate = argc == 2 && streq(argv[1], "--validate-only");
    if (argc != 1 && !validate) return 2;
    if (!validate && geteuid() != 0) { puts("XNL49_DISPLAY_V3_UNAVAILABLE requires trusted RAM init"); return 3; }
    int pixels=open_pixels();
    if (pixels<0) { puts("XNL49_DISPLAY_V3_INPUT_REJECT missing, wrong size, not owned by uploader, or not regular"); return INPUT_REJECT; }
    if (validate) {
        int rc=load_pixels(pixels,NULL,0,0);
        close(pixels);
        if (rc) { puts("XNL49_DISPLAY_V3_INPUT_REJECT invalid X byte, incomplete row, or missing EOF"); return INPUT_REJECT; }
        puts("XNL49_DISPLAY_V3_VALIDATED 1080x2248 B,G,R,0");
        return 0;
    }
    puts("XNL49_DISPLAY_V3_START manual fixed RAM image diagnostic");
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
    if (fd < 0) { close(pixels); puts("XNL49_DISPLAY_V3_UNAVAILABLE no-connected-DSI-with-idle-CRTC-and-dumb-buffer"); return 4; }
    uint32_t w = out.mode.hdisplay, h = out.mode.vdisplay;
    msg(1,"XNL49_DISPLAY_V3_MODE "); num(1,w); msg(1,"x"); num(1,h);
    msg(1," connector="); num(1,out.conn); msg(1," crtc="); num(1,out.crtc); msg(1,"\n");
    if (w != IMAGE_WIDTH || h != IMAGE_HEIGHT) {
        puts("XNL49_DISPLAY_V3_MODE_REJECT expected 1080x2248");
        close(pixels); close(fd); return 5;
    }
    puts("XNL49_DISPLAY_V3_PRE_SET_MASTER");
    int rc = xioctl(fd, DRM_IOCTL_SET_MASTER, NULL);
    puts("XNL49_DISPLAY_V3_POST_SET_MASTER");
    if (rc) { perror("set-master"); close(pixels); close(fd); return 6; }
    struct frame pattern = {0};
    int result = 7;
    puts("XNL49_DISPLAY_V3_PRE_PREPARE_FB");
    rc = prepare(fd, pixels, &pattern, w, h);
    close(pixels);
    puts("XNL49_DISPLAY_V3_POST_PREPARE_FB");
    if (rc == -2) {
        puts("XNL49_DISPLAY_V3_INPUT_REJECT invalid X byte, incomplete row, or missing EOF");
        result = INPUT_REJECT;
        goto done;
    }
    if (rc) goto done;

    /* Exactly one SETCRTC per launch. No subsequent color change/modeset. */
    struct drm_mode_crtc next = { .set_connectors_ptr = PTR(&out.conn),
        .count_connectors = 1, .crtc_id = out.crtc, .fb_id = pattern.fb,
        .mode_valid = 1, .mode = out.mode };
    puts("XNL49_DISPLAY_V3_PRE_SETCRTC");
    rc = xioctl(fd, DRM_IOCTL_MODE_SETCRTC, &next);
    puts("XNL49_DISPLAY_V3_POST_SETCRTC");
    if (rc) { perror("setcrtc"); goto done; }

    struct drm_mode_crtc seen = { .crtc_id = out.crtc };
    puts("XNL49_DISPLAY_V3_PRE_GETCRTC");
    rc = xioctl(fd, DRM_IOCTL_MODE_GETCRTC, &seen);
    puts("XNL49_DISPLAY_V3_POST_GETCRTC");
    if (rc) { perror("getcrtc"); goto done; }
    if (!seen.mode_valid || seen.fb_id != next.fb_id) {
        msg(2,"XNL49_DISPLAY_V3_READBACK_MISMATCH\n");
        goto done;
    }
    puts("XNL49_DISPLAY_V3_KMS_PASS 45-second image hold; physical visibility is a separate check");
    result = 0;
    delay(45);
    puts("XNL49_DISPLAY_V3_HOLD_DONE");

done:
    /* Removing the active fb may itself wait for display driver completion.
     * Log around all final ioctls; no second SETCRTC. */
    puts("XNL49_DISPLAY_V3_PRE_FB_RELEASE");
    cleanup(fd, &pattern);
    puts("XNL49_DISPLAY_V3_POST_FB_RELEASE");
    puts("XNL49_DISPLAY_V3_PRE_MASTER_RELEASE");
    xioctl(fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(fd);
    puts("XNL49_DISPLAY_V3_DONE");
    return result;
}

