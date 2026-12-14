/* SPDX-License-Identifier: GPL-2.0-only
 * Private, userspace-only ownership tests. No filename, device or resource input.
 * Never linked against FKI or Linux. Only main() has public linkage.
 */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"verification failed line %d: %s\n",__LINE__,#x); exit(1); } } while(0)
_Static_assert(CHAR_BIT == 8 && sizeof(unsigned long)==8, "LP64 required");
enum { SIDE_A, SIDE_B, REQUIRED_C, NSLOT };
static const unsigned char bytes[64]={
  0x25,0x92,0xff,0x6c,0xd9,0x46,0xb3,0x20,0x8d,0xfa,0x67,0xd4,0x41,0xae,0x1b,0x88,
  0xf5,0x62,0xcf,0x3c,0xa9,0x16,0x83,0xf0,0x5d,0xca,0x37,0xa4,0x11,0x7e,0xeb,0x58,
  0xc5,0x32,0x9f,0x0c,0x79,0xe6,0x53,0xc0,0x2d,0x9a,0x07,0x74,0xe1,0x4e,0xbb,0x28,
  0x95,0x02,0x6f,0xdc,0x49,0xb6,0x23,0x90,0xfd,0x6a,0xd7,0x44,0xb1,0x1e,0x8b,0xf8
};
/* Names are pointer-identity tags in this fixture, never paths. */
static const char fixed_name[]="unit";
static const char missing_name[]="not-present";
static const char guard[]="sentinel";
struct sample { const unsigned char *data; unsigned long size; };
static struct sample records[NSLOT];
static int live[NSLOT],inject_error;
static unsigned int got,put,attempts;
static unsigned long sample_size;
static unsigned int n_released,release_trace[NSLOT];
static int keep_trace;
static pthread_t creator;

static int same_owner(void) {return pthread_equal(creator,pthread_self());}
static int sample_get(const struct sample **out,const char *name, const void *context)
{
    REQUIRE(context==NULL && same_owner());
    ++attempts;
    if (inject_error) return inject_error;
    if (name!=fixed_name) return -ENOENT;
    for (unsigned i=0;i<NSLOT;++i) if (!live[i]) {
        live[i]=1; ++got;
        /* For policy rejection tests, the fixture can advertise size>64. The
         * consumer must reject that descriptor before reading a single byte. */
        records[i]=(struct sample){bytes,sample_size};
        *out=&records[i];
        return 0;
    }
    return -ENOSPC;
}
static void sample_put(void *token)
{
    REQUIRE(same_owner());
    for (unsigned i=0;i<NSLOT;++i) if (token==&records[i]) {
        REQUIRE(live[i]==1);
        live[i]=0; ++put; return;
    }
    REQUIRE(0);
}
#ifdef PINNED_ORACLE
/* Generated only under a temporary build directory from three verified pins. */
#include "shim.inc"
#else
/* Small self-contained contract proxy, not production code. */
static int shadow_get(const char *name, const void **data, unsigned long *size, void **handle)
{
    const struct sample *s=NULL;
    int ret=sample_get(&s,name,NULL);
    if (ret!=0) return ret;
    *data=s->data;
    *size=s->size;
    *handle=(void *)s;
    return 0;
}
static void shadow_put(void *token) { sample_put(token); }
#endif

/* Single synthetic owner for the duration of main. Sequence numbers are local
 * test bookkeeping, not an upstream handle format or authorization protocol. */
struct ticket { unsigned int slot; uint64_t serial; };
struct view { const unsigned char *p; unsigned long size; void *handle; uint64_t serial; };
static struct view held[NSLOT];
static uint64_t sequence;
static int acquire(unsigned slot, struct ticket *out)
{
    const void *p=NULL;
    unsigned long n=0;
    void *h=NULL;
    int err;
    if (!same_owner()) return -EPERM;
    if (slot>=NSLOT) return -EINVAL;
    if (held[slot].handle) return -EBUSY;
    if (sequence==UINT64_MAX) return -EOVERFLOW;
    err=shadow_get(fixed_name,&p,&n,&h);
    if (err) return err;
    /* Only a test policy over our fixed backend, not FKI assertions. */
    if (p!=bytes || n>sizeof bytes || !h) {
        if (h) shadow_put(h);
        return -EOVERFLOW;
    }
    held[slot]=(struct view){p,n,h,++sequence};
    *out=(struct ticket){slot,sequence};
    return 0;
}
static int check_ticket(struct ticket t)
{
    if (!same_owner()) return -EPERM;
    if (t.slot>=NSLOT) return -EINVAL;
    if (!held[t.slot].handle || t.serial!=held[t.slot].serial) return -ESTALE;
    return 0;
}
static int drop(struct ticket t)
{
    int err=check_ticket(t);
    if (err) return err;
    void *h=held[t.slot].handle;
    held[t.slot]=(struct view){0};
    shadow_put(h);
    if (keep_trace) {
        REQUIRE(n_released<NSLOT);
        release_trace[n_released++]=t.slot;
    }
    return 0;
}
static int unwind(void)
{
    static const unsigned order[NSLOT]={REQUIRED_C,SIDE_A,SIDE_B};
    if (!same_owner()) return -EPERM;
    for (unsigned k=0;k<NSLOT;++k) {
        unsigned slot=order[k];
        if (held[slot].handle) {
            int r=drop((struct ticket){slot,held[slot].serial});
            if (r) return r;
        }
    }
    return 0;
}
/* Private test observer, NOT a file/read API. Returns whether a slice is in
 * range. No pointer leaves the procedure. At end, only an empty span is valid. */
static int inspect_span(struct ticket t, unsigned long off, unsigned long len)
{
    int err=check_ticket(t);
    if (err) return err;
    const struct view *v=held+t.slot;
    if (off>v->size || len>v->size-off) return -ERANGE;
    for (unsigned long k=0;k<len;k++)
        REQUIRE(v->p[off+k]==(unsigned char)(109*(off+k)+37));
    return 0;
}
static void empty(void)
{
    for (unsigned i=0;i<NSLOT;++i) {
        REQUIRE(!live[i] && !held[i].handle && !held[i].p);
        REQUIRE(held[i].size==0 && held[i].serial==0);
    }
    REQUIRE(put==got);
}

static void test_raw(void)
{
    const void *ptr=guard;
    void *token=&records[0];
    unsigned long n=ULONG_MAX;
    for (int i=1;i<=4095;i++) {
        inject_error=-i;
        REQUIRE(shadow_get(fixed_name,&ptr,&n,&token)==-i);
        REQUIRE(ptr==guard && token==&records[0] && n==ULONG_MAX);
    }
    inject_error=0;
    REQUIRE(shadow_get(missing_name,&ptr,&n,&token)==-ENOENT);
    REQUIRE(ptr==guard && token==&records[0] && n==ULONG_MAX);
    sample_size=sizeof bytes;
    void *handles[NSLOT]={NULL},*extra=NULL;
    for (unsigned i=0;i<NSLOT;++i) {
        REQUIRE(shadow_get(fixed_name,&ptr,&n,&handles[i])==0);
        REQUIRE(ptr==bytes && n==sizeof bytes && handles[i]==&records[i]);
    }
    REQUIRE(shadow_get(fixed_name,&ptr,&n,&extra)==-ENOSPC && extra==NULL);
    shadow_put(handles[1]);
    REQUIRE(live[0] && live[2] && !live[1]);
    shadow_put(handles[2]);shadow_put(handles[0]);empty();
}
/* All optional subsets, all acquisition failure positions, an early abort
 * at the intervening non-resource stage, and normal + late cleanup. */
static unsigned test_paths(void)
{
    unsigned total=0;
    for(unsigned opt=0;opt<4;opt++) for(unsigned fail=0;fail<6;fail++) {
        if(fail==1 && !(opt&1)) continue;
        if(fail==2 && !(opt&2)) continue;
        const unsigned plan[3]={opt&1u,opt&2u,1u};
        unsigned success[NSLOT]={0};
        unsigned before=got;
        int aborted=0;
        keep_trace=1;n_released=0;
        for(unsigned i=0;i<NSLOT;i++) {
            if(i==REQUIRED_C && fail==4) {aborted=1;break;}
            if(!plan[i]) continue;
            struct ticket t={NSLOT,0};
            inject_error=(fail==i+1)?-EIO:0;
            int r=acquire(i,&t);
            if(inject_error) {
                REQUIRE(r==-EIO && t.slot==NSLOT && !t.serial);
                aborted=1;break;
            }
            REQUIRE(!r);success[i]=1;
        }
        inject_error=0;
        if(fail==5) aborted=1;
        REQUIRE(aborted==(fail!=0));
        REQUIRE(unwind()==0 && unwind()==0);
        REQUIRE(n_released==got-before);
        unsigned j=0;
        if(success[REQUIRED_C]) REQUIRE(release_trace[j++]==REQUIRED_C);
        if(success[SIDE_A]) REQUIRE(release_trace[j++]==SIDE_A);
        if(success[SIDE_B]) REQUIRE(release_trace[j++]==SIDE_B);
        REQUIRE(j==n_released);keep_trace=0;empty();++total;
    }
    return total;
}
static void *stranger(void *arg)
{
    const struct ticket t=*(const struct ticket *)arg;
    struct ticket other={NSLOT,0};
    REQUIRE(acquire(SIDE_B,&other)==-EPERM);
    REQUIRE(other.slot==NSLOT && !other.serial);
    REQUIRE(inspect_span(t,0,1)==-EPERM);
    REQUIRE(drop(t)==-EPERM && unwind()==-EPERM);
    return NULL;
}
static void test_aliases(void)
{
    struct ticket first={0},second={0},third={0};
    pthread_t other;
    REQUIRE(acquire(SIDE_A,&first)==0);
    const void *original=held[SIDE_A].handle;
    unsigned before=attempts;
    REQUIRE(acquire(SIDE_A,&second)==-EBUSY && !second.serial);
    REQUIRE(pthread_create(&other,NULL,stranger,&first)==0);
    REQUIRE(pthread_join(other,NULL)==0);
    REQUIRE(attempts==before && held[SIDE_A].handle==original);
    REQUIRE(acquire(SIDE_B,&second)==0);
    REQUIRE(held[SIDE_A].p==held[SIDE_B].p && first.serial!=second.serial);
    REQUIRE(drop(first)==0 && drop(first)==-ESTALE);
    REQUIRE(inspect_span(second,0,64)==0);
    REQUIRE(acquire(SIDE_A,&third)==0);
    REQUIRE(held[SIDE_A].handle==original && third.serial!=first.serial);
    REQUIRE(drop(first)==-ESTALE && inspect_span(first,0,1)==-ESTALE);
    REQUIRE(inspect_span((struct ticket){SIDE_A,second.serial},0,1)==-ESTALE);
    REQUIRE(inspect_span((struct ticket){UINT_MAX,third.serial},0,0)==-EINVAL);
    REQUIRE(inspect_span(third,0,64)==0 && inspect_span(second,0,64)==0);
    REQUIRE(unwind()==0 && !unwind());empty();
}
static unsigned long test_bounds(void)
{
    unsigned long cases=0;
    struct ticket t={0};
    for (sample_size=0;sample_size<=sizeof bytes;sample_size++) {
        REQUIRE(acquire(REQUIRED_C,&t)==0);
        for(unsigned long x=0;x<69;++x) for(unsigned long y=0;y<69;++y) {
            unsigned long off=(x<67)?x:(ULONG_MAX-(x-67));
            unsigned long len=(y<67)?y:(ULONG_MAX-(y-67));
            int expected = (off<=64 && len<=64 && off+len<=sample_size)?0:-ERANGE;
            REQUIRE(inspect_span(t,off,len)==expected);++cases;
        }
        REQUIRE(!drop(t));empty();
    }
    sample_size=65;REQUIRE(acquire(0,&t)==-EOVERFLOW);empty();
    sample_size=ULONG_MAX;REQUIRE(acquire(0,&t)==-EOVERFLOW);empty();
    sample_size=64;sequence=UINT64_MAX-1;
    REQUIRE(acquire(0,&t)==0 && t.serial==UINT64_MAX);
    REQUIRE(drop(t)==0);unsigned before=attempts;
    REQUIRE(acquire(0,&t)==-EOVERFLOW && attempts==before);
    empty();return cases;
}
int main(void)
{
    creator=pthread_self();
    test_raw();
    unsigned paths=test_paths();
    test_aliases();
    unsigned long spans=test_bounds();
    printf("{\"error_codes\":4095,\"cleanup_paths\":%u,\"slice_cases\":%lu,"
           "\"gets_ok\":%u,\"puts\":%u,\"foreign_thread_denials\":4,"
           "\"reused_handle_stale_refused\":true,\"no_new_public_fki\":true}\n",
           paths,spans,got,put);
    return 0;
}
