// SPDX-License-Identifier: GPL-2.0-only
/* Offline lifecycle fixture only: no external input, callbacks or devices.
 * Objects A and B are ordinary private heap words, not production handles.
 * Controller is serialized: boot, then a single delayed work invocation.
 */
#if !defined(__KERNEL__) || defined(MODULE) || !defined(R81_DISPOSABLE_TEST) || \
    !defined(CONFIG_ARM64_4K_PAGES) || !defined(CONFIG_SMP)
#error "R81: disposable built-in ARM64 4K fixture only"
#endif
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/slab.h>
#include <linux/sched.h>

enum r81_case { NEVER_STARTED, BEFORE_GO, FAIL_NONE, FAIL_A, FAIL_AB,
                CANCEL_A, HARD_STOP_CONTROL, RESIDENT_OK, NR_CASES };
struct trial {
        enum r81_case id;
        struct completion ready, hold, exercised, drained;
        wait_queue_head_t wq;
        struct task_struct *task, *actor;
        unsigned int *ticket, *a, *b;
        int go, exercise, drain;
        int ended, starts, entries, gets, releases, order, unwinds;
        int stop_during_unwind, use, running, invalid, joined, ticket_freed;
};

static struct trial tests[NR_CASES];
static void r81_after_init(struct work_struct *);
static DECLARE_DELAYED_WORK(r81_stop_work, r81_after_init);
static int retries;

static noinline void r81_dispose(struct trial *s, unsigned int **p, int id)
{
        if (!*p)
                return;
        if (*(*p) != (0xa500U + id) || s->actor != current || s->ended ||
            !READ_ONCE(s->go))
                s->invalid++;
        kfree(*p);
        *p = NULL;
        s->order = 10 * s->order + id;
        s->releases++;
}

static noinline void r81_unwind(struct trial *s)
{
        /* Deliberately record the hard-stop control as too late, even though
         * freeing private kmalloc words is legal in this toy worker. */
        s->unwinds++;
        s->stop_during_unwind = !!kthread_should_stop();
        r81_dispose(s, &s->b, 2);
        r81_dispose(s, &s->a, 1);
}

static int r81_take(struct trial *s, unsigned int **p, int id)
{
        if (current != s->actor || !READ_ONCE(s->go) || s->ended || *p ||
            READ_ONCE(s->drain) || kthread_should_stop())
                return -ECANCELED;
        *p = kmalloc(sizeof(**p), GFP_KERNEL);
        if (!*p)
                return -ENOMEM;
        **p = 0xa500U + id;
        s->gets++;
        return 0;
}

static noinline int r81_actor(void *arg)
{
        struct trial *s = arg;
        int rc = -ECANCELED;

        s->starts++;
        s->actor = current;
        complete(&s->ready);
        wait_event(s->wq, READ_ONCE(s->go) || kthread_should_stop());
        if (kthread_should_stop())
                goto done;
        s->entries++;
        rc = -EIO;
        if (s->id == FAIL_NONE)
                goto unwind;
        rc = r81_take(s, &s->a, 1);
        if (rc)
                goto unwind;
        if (s->id == FAIL_A) {
                rc = -EIO;
                goto unwind;
        }
        if (s->id == CANCEL_A) {
                complete(&s->hold);
                wait_event(s->wq, READ_ONCE(s->drain) || kthread_should_stop());
                rc = -ECANCELED;
                goto unwind;
        }
        rc = r81_take(s, &s->b, 2);
        if (rc)
                goto unwind;
        if (s->id == FAIL_AB) {
                rc = -EIO;
                goto unwind;
        }
        complete(&s->hold);
        wait_event(s->wq, READ_ONCE(s->exercise) || READ_ONCE(s->drain) ||
                   kthread_should_stop());
        if (READ_ONCE(s->exercise) && !READ_ONCE(s->drain) &&
            !kthread_should_stop()) {
                s->running = READ_ONCE(system_state) == SYSTEM_RUNNING;
                if (s->actor != current || !READ_ONCE(s->go) || s->ended ||
                    *s->a != 0xa501U || *s->b != 0xa502U || !s->running)
                        s->invalid++;
                else
                        s->use++;
                complete(&s->exercised);
                wait_event(s->wq, READ_ONCE(s->drain) || kthread_should_stop());
        }
        rc = kthread_should_stop() ? -ECANCELED : 0;
unwind:
        r81_unwind(s);
done:
        s->ended = 1;
        s->actor = NULL;
        complete(&s->drained);
        /* The actor stays alive until its sole controller joins it.
         * Completion is not a replacement for kthread_stop(). */
        wait_event(s->wq, kthread_should_stop());
        return rc;
}

static void r81_controller_free(struct trial *s)
{
        if (!s->ticket || *s->ticket != 81 || s->task)
                s->invalid++;
        kfree(s->ticket);
        s->ticket = NULL;
        s->ticket_freed++;
}

/* Only for this single-controller fixture; NOT a concurrent idempotent API. */
static noinline int r81_join(struct trial *s)
{
        int rc;

        if (!s->task)
                return -EALREADY;
        rc = kthread_stop(s->task);
        s->task = NULL;
        s->joined++;
        r81_controller_free(s);
        return rc;
}

static int r81_wait(struct completion *c)
{
        return wait_for_completion_timeout(c, 3 * HZ) ? 0 : -ETIMEDOUT;
}

static noinline int r81_report(struct trial *s, int rc)
{
        int again = r81_join(s);
        int held = !!(s->task || s->ticket || s->a || s->b || s->actor);
        int expected = s->id == NEVER_STARTED ? -EINTR :
                s->id == RESIDENT_OK ? 0 :
                (s->id >= FAIL_NONE && s->id <= FAIL_AB) ? -EIO : -ECANCELED;
        int n = s->id <= FAIL_NONE ? 0 :
                (s->id == FAIL_A || s->id == CANCEL_A) ? 1 : 2;

        pr_info("R81 id=%d rc=%d start=%d go=%d enter=%d get=%d put=%d order=%d unwind=%d late=%d use=%d running=%d end=%d join=%d ctrl=%d again=%d held=%d bad=%d\n",
                s->id, rc, s->starts, s->go, s->entries, s->gets, s->releases,
                s->order, s->unwinds, s->stop_during_unwind, s->use, s->running,
                s->ended, s->joined, s->ticket_freed, again, held, s->invalid);
        if (rc != expected || s->starts != (s->id != NEVER_STARTED) ||
            s->go != (s->id >= FAIL_NONE) || s->entries != s->go ||
            s->gets != n || s->releases != n || s->order != (n == 2 ? 21 : n) ||
            s->unwinds != s->entries || s->stop_during_unwind != (s->id == HARD_STOP_CONTROL) ||
            s->use != (s->id == RESIDENT_OK) || s->running != s->use ||
            s->ended != s->starts || s->joined != 1 || s->ticket_freed != 1 ||
            again != -EALREADY || held || s->invalid)
                return -EPROTO;
        return 0;
}

static noinline int r81_drain_join(struct trial *s)
{
        int err, rc;

        WRITE_ONCE(s->drain, 1);
        wake_up(&s->wq);
        err = r81_wait(&s->drained);
        rc = r81_join(s);
        return err ? err : r81_report(s, rc);
}

/* Resident control and work. No path back into __init or __exit. */
static void r81_after_init(struct work_struct *unused)
{
        struct trial *s = &tests[RESIDENT_OK];
        int rc = -ETIMEDOUT;

        if (READ_ONCE(system_state) == SYSTEM_BOOTING && ++retries < 20 &&
            schedule_delayed_work(&r81_stop_work, HZ / 4))
                return;
        if (READ_ONCE(system_state) == SYSTEM_RUNNING) {
                pr_info("R81 exercise requested running=1\n");
                WRITE_ONCE(s->exercise, 1);
                wake_up(&s->wq);
                rc = r81_wait(&s->exercised);
        }
        if (r81_drain_join(s) || rc)
                pr_err("R81 FAIL resident\n");
        else
                pr_info("R81 PASS ordinary-only cases=%d\n", NR_CASES);
}

static int __init r81_start(struct trial *s, int i)
{
        int rc;

        s->id = i;
        init_waitqueue_head(&s->wq);
        init_completion(&s->ready);
        init_completion(&s->hold);
        init_completion(&s->exercised);
        init_completion(&s->drained);
        s->ticket = kmalloc(sizeof(*s->ticket), GFP_KERNEL);
        if (!s->ticket)
                return -ENOMEM;
        *s->ticket = 81;
        s->task = kthread_create(r81_actor, s, "r81-word%d", i);
        if (IS_ERR(s->task)) {
                rc = PTR_ERR(s->task);
                s->task = NULL;
                r81_controller_free(s);
                return rc;
        }
        if (i == NEVER_STARTED)
                return r81_report(s, r81_join(s));
        wake_up_process(s->task);
        rc = r81_wait(&s->ready);
        if (rc)
                goto abort;
        if (i == BEFORE_GO)
                return r81_report(s, r81_join(s));
        WRITE_ONCE(s->go, 1);
        wake_up(&s->wq);
        if (i <= FAIL_AB) {
                rc = r81_wait(&s->drained);
                if (rc)
                        goto abort;
                return r81_report(s, r81_join(s));
        }
        rc = r81_wait(&s->hold);
        if (rc)
                goto abort;
        if (i == CANCEL_A)
                return r81_drain_join(s);
        if (i == HARD_STOP_CONTROL)
                return r81_report(s, r81_join(s));
        if (i == RESIDENT_OK && schedule_delayed_work(&r81_stop_work, HZ / 4))
                return 0;
        rc = -EBUSY;
abort:
        r81_join(s);
        return rc;
}

static int __init r81_boot(void)
{
        int i, rc;

        for (i = 0; i < NR_CASES; i++) {
                rc = r81_start(&tests[i], i);
                if (rc) {
                        pr_err("R81 FAIL setup id=%d rc=%d\n", i, rc);
                        return rc;
                }
        }
        pr_info("R81 pending resident=1\n");
        return 0;
}
late_initcall_sync(r81_boot);
