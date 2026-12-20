/* Private fixed invocations, not part of the shared ABI. */
#ifndef VIS_PROFILE_H
#define VIS_PROFILE_H
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>

enum image { PYTHON, PERL, DASH, BASH, NATIVE, OP, IMAGE_COUNT };
enum role { RUNTIME = 2, SHELL, PROGRAM, EXTENSION };
enum right {
    PRIVATE_TREE = 1,
    SCRATCH = 2,
    EXACT_EXEC = 4,
    PRIVATE_NS = 8,
    DYNAMIC = 16,
    VIEW = 32,
    CHANNEL = 64,
    EXEC_GRANT = 128,
    PTY = 256,
    PROGRAM_IPC = 512,
    OPERATION = 1024
};
struct binding {
    uint64_t owner, project, session, admission, grant;
};
struct profile {
    unsigned image, role, rights, target, rows, cols;
};
/* Host-private, immutable except for spent. Never copy or reissue. The host
 * authenticates owner (including client and gateway), serializes revocation
 * through exec, and selects the pinned catalog and fresh project view. */
struct ticket {
    struct binding binding;
    struct profile approved;
    atomic_bool spent;
};
bool claim(struct ticket *, struct binding live, struct profile requested);
#endif
