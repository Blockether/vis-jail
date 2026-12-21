#include "gate.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

enum Phase { EMPTY, PREPARING, ARMED, RUNNING, CLOSED };
struct Gate {
    pthread_mutex_t authority;
    enum Phase phase;
    Registry *registry;
    Barrier port;
    char id[33];
    uint64_t deadline, remaining;
};
static void lock(Gate *g) {
    if (pthread_mutex_lock(&g->authority))
        abort();
}
static void unlock(Gate *g) {
    if (pthread_mutex_unlock(&g->authority))
        abort();
}
Gate *gate_new(Sealer s, Barrier b) {
    if (!b.reserve || !b.ready || !b.release || !b.stop || !b.handoff || !b.now)
        return NULL;
    Gate *g = calloc(1, sizeof *g);
    if (!g)
        return NULL;
    if (pthread_mutex_init(&g->authority, NULL)) {
        free(g);
        return NULL;
    }
    g->registry = registry_new(s);
    if (!g->registry) {
        pthread_mutex_destroy(&g->authority);
        free(g);
        return NULL;
    }
    g->port = b;
    return g;
}
static int timely(Gate *g) {
    uint64_t t = g->port.now(g->port.host);
    return t && t < g->deadline;
}
static void retire(Gate *g) {
    int active = g->phase == RUNNING;
    g->phase = CLOSED;
    if (active)
        g->port.stop(g->port.host);
}
void gate_revoke(Gate *g) {
    lock(g);
    int armed = g->phase == ARMED;
    retire(g);
    unlock(g);
    if (armed)
        registry_discard(g->registry, (Text){g->id, 32});
}
void gate_free(Gate *g) {
    if (!g)
        return;
    gate_revoke(g);
    registry_free(g->registry);
    if (pthread_mutex_destroy(&g->authority))
        abort();
    free(g);
}
int gate_prepare(Gate *g, Origin origin, const Catalog *c, const Request *q, const Binding *b,
                 char id[33]) {
    if (!id)
        return -1;
    id[0] = 0;
    if (!g || origin != DIRECT_ROOT)
        return -1;
    lock(g);
    if (g->phase != EMPTY) {
        unlock(g);
        return -1;
    }
    g->phase = PREPARING;
    unlock(g);
    char local[33];
    int rc = registry_prepare(g->registry, c, q, b, local);
    lock(g);
    if (!rc && g->phase == PREPARING) {
        g->deadline = b->deadline;
        g->remaining = b->output;
        if (timely(g)) {
            memcpy(g->id, local, 33);
            memcpy(id, local, 33);
            g->phase = ARMED;
            unlock(g);
            return 0;
        }
    }
    retire(g);
    unlock(g);
    if (!rc)
        registry_discard(g->registry, (Text){local, 32});
    return -1;
}
static int commit(const Snapshot *s, NativeSeal *seal, void *arg) {
    Gate *g = arg;
    Barrier *p = &g->port;
    /* The seal owns any provisional setup even if reservation fails. */
    if (p->reserve(p->host, s, seal) != 1)
        return -1;
    lock(g);
    int ok = g->phase == ARMED && p->ready(p->host, s, seal) == 1 && timely(g) &&
             p->release(p->host, g->deadline) == 1;
    if (ok)
        g->phase = RUNNING;
    unlock(g);
    return ok ? 0 : -1;
}
int gate_claim(Gate *g, const Request *q, const Binding *b) {
    if (!g || !q || !q->policy)
        return -1;
    lock(g);
    int armed = g->phase == ARMED;
    unlock(g);
    return armed ? registry_claim(g->registry, q, b, commit, g) : -1;
}
int gate_deliver(Gate *g, Effect effect, const void *data, uint32_t n) {
    lock(g);
    if (g->phase != RUNNING) {
        unlock(g);
        return -1;
    }
    int ok = (effect == STREAM_BYTES || effect == CHECKPOINT) && data && n && n <= 65536 &&
             n <= g->remaining && timely(g) &&
             g->port.handoff(g->port.host, effect, data, n, g->deadline) == 1;
    if (ok)
        g->remaining -= n;
    else
        retire(g);
    unlock(g);
    return ok ? 0 : -1;
}
