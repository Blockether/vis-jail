/* Private, synchronous Linux leaf. Not part of the shared ABI. */
#ifndef VISJAIL_LEAF_H
#define VISJAIL_LEAF_H
#include <stddef.h>

#define LEAF_IO 4096
#define LEAF_IMAGE (16U * 1024 * 1024)

/* Single-threaded dedicated unprivileged supervisor. Default signals,
 * no competing reaper. The host holds admission for this call and supplies the immutable reviewed bytes
 * (not a guest digest), an independently selected candidate fd and an
 * exclusive fresh 0700 parent directory. Retire that directory after use,
 * including failures. Two seconds is the worker kill threshold, not a
 * bound on snapshot I/O or reaping. On lost supervision the supervisor
 * exits fatally; its host must quarantine the job until confirmed dead. No path, argv, environment or policy from the guest.
 * Returns output length, or -1 without publishing partial output. */
__attribute__((visibility("hidden")))
int leaf_run(int parent, int candidate, const void *approved, size_t size,
             const void *input, size_t length, unsigned char output[LEAF_IO]);
#endif
