#include "gate.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <mach/mach_time.h>
#endif
#define T(s) ((Text){s, sizeof(s) - 1})
#define ID "0123456789abcdef0123456789abcdef"
struct NativeSeal {
    int valid;
};
typedef struct {
    Gate *gate;
    NativeSeal seal;
    atomic_int reserved, proceed, waiting;
    unsigned entries, stops, bytes, checkpoints, captured, disposed;
    int stale, fail, expired, rc;
    Request q;
    Policy p;
    Binding b;
    char id[33];
} Host;
static NativeSeal *capture(void *ctx, const Snapshot *s) {
    (void)s;
    Host *h = ctx;
    h->captured++;
    h->seal.valid = 1;
    return &h->seal;
}
static int current(void *ctx, const NativeSeal *seal, const Snapshot *s) {
    (void)s;
    Host *h = ctx;
    return seal == &h->seal && seal->valid;
}
static void dispose(void *ctx, NativeSeal *seal) {
    Host *h = ctx;
    assert(seal == &h->seal && seal->valid);
    h->disposed++;
    seal->valid = 0;
}
static uint64_t clock_ms(void *ctx) {
    Host *h = ctx;
    if (h->expired)
        return UINT64_MAX;
#ifdef __APPLE__
    mach_timebase_info_data_t t;
    assert(!mach_timebase_info(&t));
    return (uint64_t)((__uint128_t)mach_absolute_time() * t.numer / t.denom / 1000000);
#else
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
#endif
}
static int reserve(void *ctx, const Snapshot *s, NativeSeal *seal) {
    Host *h = ctx;
    assert(current(ctx, seal, s));
    h->reserved = 1;
    while (!h->proceed)
        sched_yield();
    return h->fail != 1;
}
static int ready(void *ctx, const Snapshot *s, NativeSeal *seal) {
    Host *h = ctx;
    return !h->stale && current(ctx, seal, s) && snapshot_binding(s)->grant == 5;
}
static int release(void *ctx, uint64_t deadline) {
    Host *h = ctx;
    assert(h->reserved && !h->entries);
    if (h->fail == 4)
        h->expired = 1;
    if (clock_ms(ctx) >= deadline || h->fail == 2)
        return 0;
    h->entries++;
    return 1;
}
static void stop(void *ctx) {
    Host *h = ctx;
    assert(h->entries && !h->stops);
    h->stops++;
}
static int handoff(void *ctx, Effect e, const void *data, uint32_t n, uint64_t deadline) {
    Host *h = ctx;
    assert(data && !h->stops && h->entries);
    if (h->fail == 5)
        h->expired = 1;
    if (clock_ms(ctx) >= deadline || h->fail == 3)
        return 0;
    if (e == CHECKPOINT)
        h->checkpoints++;
    h->bytes += n;
    return 1;
}
static void setup(Host *h) {
    *h = (Host){0};
    static const Text args[] = {{"/tool", 5}};
    static const Mount mounts[] = {{{"/tool", 5}, {"/tool", 5}, 1, 5}, {{0}, {"/work", 5}, 3, 3}};
    static const Entry entry = {{"/tool", 5}, 1, {ID ID, 64}, 1};
    h->p = (Policy){.size = sizeof(Policy),
                    .profile = 1,
                    .network = 1,
                    .lifecycle = 1,
                    .required = 0x4807,
                    .mounts = {mounts, 2},
                    .manifest = {&entry, 1},
                    .scripts = 1};
    h->q = (Request){
        .size = sizeof(Request), .flags = 4, .cwd = T("/work"), .argv = {args, 1}, .policy = &h->p};
    h->b = (Binding){T(ID), 4, 5, clock_ms(h) + 30000, 6, 0};
    h->gate = gate_new((Sealer){h, capture, current, dispose},
                       (Barrier){h, reserve, ready, release, stop, handoff, clock_ms});
    assert(h->gate);
    Offer offer = {1, 0x4807};
    Catalog c = {
#ifdef __APPLE__
        DARWIN_HOST,
#else
        LINUX_HOST,
#endif
        &offer, 1};
    assert(gate_prepare(h->gate, INDIRECT_ROOT, &c, &h->q, &h->b, h->id) && !h->captured &&
           !h->id[0]);
    assert(!gate_prepare(h->gate, DIRECT_ROOT, &c, &h->q, &h->b, h->id));
    char other[33];
    assert(gate_prepare(h->gate, DIRECT_ROOT, &c, &h->q, &h->b, other) && !other[0] &&
           h->captured == 1);
    h->p.context = (Text){h->id, 32};
}
static void *launch(void *arg) {
    Host *h = arg;
    h->rc = gate_claim(h->gate, &h->q, &h->b);
    return NULL;
}
static void *late(void *arg) {
    Host *h = arg;
    h->waiting = 1;
    while (!h->proceed)
        sched_yield();
    assert(gate_deliver(h->gate, STREAM_BYTES, "a", 1));
    assert(gate_deliver(h->gate, CHECKPOINT, "b", 1));
    return NULL;
}
static void finish(Host *h) {
    assert(h->disposed == 1);
    h->fail = h->expired = h->stale = 0;
    h->b.grant = 5;
    h->proceed = 1;
    assert(gate_claim(h->gate, &h->q, &h->b));
    gate_free(h->gate);
    assert(h->disposed == 1 && h->entries == h->stops);
}
int main(void) {
    Host h;
    pthread_t worker;
    setup(&h);
    assert(!pthread_create(&worker, NULL, launch, &h));
    while (!h.reserved)
        sched_yield();
    gate_revoke(h.gate);
    h.proceed = 1;
    assert(!pthread_join(worker, NULL));
    assert(h.rc && !h.entries);
    finish(&h);
    setup(&h);
    h.proceed = 1;
    launch(&h);
    assert(!h.rc);
    assert(!gate_deliver(h.gate, STREAM_BYTES, "abc", 3));
    h.proceed = 0;
    assert(!pthread_create(&worker, NULL, late, &h));
    while (!h.waiting)
        sched_yield();
    gate_revoke(h.gate);
    h.proceed = 1;
    assert(!pthread_join(worker, NULL));
    assert(h.bytes == 3 && !h.checkpoints && h.stops == 1);
    finish(&h);
    for (int i = 0; i < 6; i++) {
        setup(&h);
        h.proceed = 1;
        h.stale = i == 0;
        h.expired = i == 1;
        h.fail = i == 2 ? 1 : i == 3 ? 2 : 0;
        if (i == 4)
            h.b.grant++;
        if (i == 5)
            h.fail = 4;
        launch(&h);
        assert(h.rc && !h.entries);
        finish(&h);
    }
    setup(&h);
    h.proceed = 1;
    launch(&h);
    assert(!h.rc);
    assert(!gate_deliver(h.gate, CHECKPOINT, "ab", 2));
    assert(!gate_deliver(h.gate, STREAM_BYTES, "abcd", 4));
    assert(gate_deliver(h.gate, STREAM_BYTES, "x", 1));
    assert(h.stops == 1 && h.bytes == 6 && h.checkpoints == 1);
    finish(&h);
    for (int i = 0; i < 3; i++) {
        setup(&h);
        h.proceed = 1;
        launch(&h);
        assert(!h.rc);
        h.expired = i == 1;
        h.fail = i == 2 ? 5 : i ? 0 : 3;
        assert(gate_deliver(h.gate, CHECKPOINT, "x", 1));
        assert(h.stops == 1 && !h.bytes);
        finish(&h);
    }
    setup(&h);
    gate_revoke(h.gate);
    finish(&h);
    puts("Synthetic gate: P6 ordering, P9 replay, direct root and output limits passed");
    return 0;
}
