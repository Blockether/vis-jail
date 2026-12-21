#ifndef PRIVATE_REGISTRY_H
#define PRIVATE_REGISTRY_H
#include "policy.h"

typedef struct Registry Registry;
typedef struct NativeSeal NativeSeal;
/* Provider only. Capture owns all pins, or cleans up and returns NULL.
 * Check includes the exact native supervisor, objects and live descriptors.
 * No callback may reenter this registry or retain a borrowed argument. */
typedef struct {
    void *provider;
    NativeSeal *(*capture)(void *, const Snapshot *);
    int (*current)(void *, const NativeSeal *, const Snapshot *);
    void (*release)(void *, NativeSeal *);
} Sealer;
typedef int (*Use)(const Snapshot *, NativeSeal *, void *);
Registry *registry_new(Sealer);
void registry_free(Registry *);
int registry_prepare(Registry *, const Catalog *, const Request *, const Binding *, char id[33]);
int registry_discard(Registry *, Text id);
int registry_claim(Registry *, const Request *, const Binding *, Use, void *);
#endif
