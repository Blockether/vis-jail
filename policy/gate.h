#ifndef PRIVATE_GATE_H
#define PRIVATE_GATE_H
#include "registry.h"

typedef struct Gate Gate;
typedef enum { DIRECT_ROOT = 1, INDIRECT_ROOT } Origin;
typedef enum { STREAM_BYTES = 1, CHECKPOINT } Effect;
/* One trusted host, one root. No reentry. Reserve and dispose outside
 * authority. Remaining operations under authority must be bounded. */
typedef struct {
    void *host;
    int (*reserve)(void *, const Snapshot *, NativeSeal *);
    int (*ready)(void *, const Snapshot *, NativeSeal *);
    int (*release)(void *, uint64_t deadline);
    void (*stop)(void *);
    int (*handoff)(void *, Effect, const void *, uint32_t, uint64_t deadline);
    uint64_t (*now)(void *);
} Barrier;
Gate *gate_new(Sealer, Barrier);
int gate_prepare(Gate *, Origin, const Catalog *, const Request *, const Binding *, char id[33]);
int gate_claim(Gate *, const Request *, const Binding *);
void gate_revoke(Gate *);
int gate_deliver(Gate *, Effect, const void *, uint32_t);
void gate_free(Gate *);
#endif
