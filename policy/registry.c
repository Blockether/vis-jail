#include "registry.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

/* The left operand is the validated private snapshot. Never compare
 * padding, pointer values or NUL-terminated prefixes. */
static int same(Text a, Text b) {
    return a.n == b.n && (a.n ? (b.ptr && !memcmp(a.ptr, b.ptr, a.n)) : !b.ptr);
}
static int binding_matches(const Binding *a, const Binding *b) {
    return b && same(a->owner, b->owner) && a->admission == b->admission && a->grant == b->grant &&
           a->deadline == b->deadline && a->output == b->output && a->staged == b->staged;
}
#define EACH(field, T, expr)                                                                       \
    do {                                                                                           \
        if (a->field.n != b->field.n || (!a->field.n) != (!b->field.ptr))                          \
            return 0;                                                                              \
        for (uint32_t i = 0; i < a->field.n; i++) {                                                \
            const T *x = &a->field.ptr[i], *y = &b->field.ptr[i];                                  \
            if (!(expr))                                                                           \
                return 0;                                                                          \
        }                                                                                          \
    } while (0)
static int policy_matches(const Policy *a, const Policy *b) {
    /* Context was used for lookup and is absent from the template. */
    if (a->size != b->size || a->profile != b->profile || a->network != b->network ||
        a->lifecycle != b->lifecycle || a->required != b->required || a->scripts != b->scripts)
        return 0;
    EACH(mounts, Mount,
         same(x->source, y->source) && same(x->target, y->target) && x->kind == y->kind &&
             x->rights == y->rights);
    EACH(masks, Mask, same(x->target, y->target) && x->rights == y->rights);
    EACH(ipc, Ipc, x->kind == y->kind && same(x->path, y->path) && x->target == y->target);
    EACH(endpoints, Endpoint,
         x->direction == y->direction && x->port == y->port && same(x->peer, y->peer));
    EACH(manifest, Entry,
         same(x->path, y->path) && x->kind == y->kind && same(x->digest, y->digest) &&
             x->evaluation == y->evaluation);
    return 1;
}
static int request_matches(const Request *a, const Request *b) {
    if (a->size != b->size || a->flags != b->flags || a->rows != b->rows || a->cols != b->cols ||
        !same(a->cwd, b->cwd))
        return 0;
    EACH(argv, Text, same(*x, *y));
    EACH(env, Text, same(*x, *y));
    EACH(ops, Op,
         x->kind == y->kind && x->target == y->target && x->value == y->value &&
             x->hard == y->hard);
    EACH(maps, Map, x->source == y->source && x->target == y->target);
    return policy_matches(a->policy, b->policy);
}
#undef EACH

#ifdef __APPLE__
#include <mach/mach_time.h>
#endif

enum { SLOTS = 8, ISSUES = 4096 };
typedef struct {
    Snapshot *snapshot;
    NativeSeal *seal;
    uint32_t serial;
} Ticket;
struct Registry {
    Sealer port;
    pid_t owner;
    pthread_mutex_t lock;
    pthread_t timer;
    int stopped;
    unsigned count, issued;
    char ids[ISSUES][33];
    Ticket slots[SLOTS];
};
static int here(Registry *r) { return r && r->owner == getpid(); }
static void enter(Registry *r) {
    if (pthread_mutex_lock(&r->lock))
        abort();
}
static void leave(Registry *r) {
    if (pthread_mutex_unlock(&r->lock))
        abort();
}
static int live(const Snapshot *s) {
#ifdef __APPLE__
    mach_timebase_info_data_t scale;
    if (mach_timebase_info(&scale) != KERN_SUCCESS || !scale.denom || !scale.numer)
        return 0;
    __uint128_t ms = (__uint128_t)mach_absolute_time() * scale.numer / scale.denom / 1000000;
#else
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return 0;
    __uint128_t ms = (__uint128_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
#endif
    return ms < snapshot_binding(s)->deadline;
}
/* Count covers reservations, published tickets, use and final disposal. */
static void retire(Registry *r, Ticket t) {
    if (t.seal)
        r->port.release(r->port.provider, t.seal);
    snapshot_free(t.snapshot);
    enter(r);
    r->count--;
    leave(r);
}
static Ticket take(Ticket *slot) {
    Ticket t = *slot;
    *slot = (Ticket){0};
    return t;
}
static void *expire(void *arg) {
    Registry *r = arg;
    for (;;) {
        enter(r);
        int stop = r->stopped;
        Ticket dead[SLOTS];
        unsigned n = 0;
        for (unsigned i = 0; i < SLOTS; i++) {
            Ticket *t = &r->slots[i];
            if (t->snapshot && (stop || !live(t->snapshot)))
                dead[n++] = take(t);
        }
        leave(r);
        for (unsigned i = 0; i < n; i++)
            retire(r, dead[i]);
        if (stop)
            return NULL;
        struct timespec delay = {0, 10000000};
        if (nanosleep(&delay, NULL) && errno != EINTR) {
            enter(r);
            r->stopped = 1;
            leave(r);
        }
    }
}
Registry *registry_new(Sealer port) {
    if (!port.capture || !port.current || !port.release)
        return NULL;
    Registry *r = calloc(1, sizeof *r);
    if (!r)
        return NULL;
    r->owner = getpid();
    r->port = port;
    if (pthread_mutex_init(&r->lock, NULL)) {
        free(r);
        return NULL;
    }
    if (pthread_create(&r->timer, NULL, expire, r)) {
        pthread_mutex_destroy(&r->lock);
        free(r);
        return NULL;
    }
    return r;
}
/* Exclusive destruction after host callers quiesce. */
void registry_free(Registry *r) {
    if (!here(r))
        return;
    enter(r);
    r->stopped = 1;
    leave(r);
    if (pthread_join(r->timer, NULL) || pthread_mutex_destroy(&r->lock))
        abort();
    free(r);
}
static int generate(char out[33]) {
    unsigned char bytes[16];
#ifdef __APPLE__
    arc4random_buf(bytes, sizeof bytes);
#else
    if (getentropy(bytes, sizeof bytes))
        return 0;
#endif
    static const char digits[] = "0123456789abcdef";
    for (unsigned i = 0; i < 16; i++) {
        out[i * 2] = digits[bytes[i] >> 4];
        out[i * 2 + 1] = digits[bytes[i] & 15];
    }
    out[32] = 0;
    return 1;
}
static int publish(Registry *r, Ticket t, char id[33]) {
    char key[33];
    if (!generate(key))
        return 0;
    enter(r);
    if (r->stopped || r->issued >= ISSUES)
        goto fail;
    for (unsigned i = 0; i < r->issued; i++)
        if (!memcmp(r->ids[i], key, 32))
            goto fail;
    if (!live(t.snapshot))
        goto fail;
    for (unsigned i = 0; i < SLOTS; i++)
        if (!r->slots[i].snapshot) {
            t.serial = r->issued++;
            memcpy(r->ids[t.serial], key, 33);
            r->slots[i] = t;
            memcpy(id, key, 33);
            leave(r);
            return 1;
        }
fail:
    leave(r);
    return 0;
}
int registry_prepare(Registry *r, const Catalog *c, const Request *q, const Binding *b,
                     char id[33]) {
    if (!id)
        return -1;
    id[0] = 0;
    if (!here(r))
        return -1;
    enter(r);
    if (r->stopped || r->count >= SLOTS || r->issued >= ISSUES) {
        leave(r);
        return -1;
    }
    r->count++;
    leave(r);
    Ticket t = {.snapshot = confined_copy(c, q, b)};
    if (t.snapshot && live(t.snapshot)) {
        t.seal = r->port.capture(r->port.provider, t.snapshot);
        if (t.seal && r->port.current(r->port.provider, t.seal, t.snapshot) == 1 &&
            publish(r, t, id))
            return 0;
    }
    retire(r, t);
    return -1;
}
static Ticket consume(Registry *r, Text id) {
    Ticket result = {0};
    if (!here(r) || !id.ptr || id.n != 32)
        return result;
    enter(r);
    if (!r->stopped)
        for (unsigned i = 0; i < SLOTS; i++) {
            Ticket *t = &r->slots[i];
            if (t->snapshot && !memcmp(r->ids[t->serial], id.ptr, 32)) {
                result = take(t);
                break;
            }
        }
    leave(r);
    return result;
}
int registry_discard(Registry *r, Text id) {
    Ticket t = consume(r, id);
    if (!t.snapshot)
        return -1;
    retire(r, t);
    return 0;
}
int registry_claim(Registry *r, const Request *q, const Binding *b, Use use, void *arg) {
    if (!q || !q->policy)
        return -1;
    Ticket t = consume(r, q->policy->context);
    if (!t.snapshot)
        return -1;
    int result = -1;
    if (use && binding_matches(snapshot_binding(t.snapshot), b) &&
        request_matches(snapshot_request(t.snapshot), q) && live(t.snapshot) &&
        r->port.current(r->port.provider, t.seal, t.snapshot) == 1 && live(t.snapshot))
        result = use(t.snapshot, t.seal, arg);
    retire(r, t);
    return result;
}
