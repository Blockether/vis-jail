#include "profile.h"
static struct profile fixture(unsigned image) {
    struct profile p = {.image = image,
                        .rights =
                            PRIVATE_TREE | SCRATCH | EXACT_EXEC | PRIVATE_NS | DYNAMIC | VIEW};
    if (image <= PERL) {
        p.role = RUNTIME;
        p.rights |= CHANNEL;
        p.target = 3;
    } else if (image <= BASH) {
        p.role = SHELL;
        p.rights |= EXEC_GRANT | PTY;
        p.rows = 24;
        p.cols = 80;
    } else if (image == NATIVE) {
        p.role = PROGRAM;
        p.rights |= PROGRAM_IPC;
        p.target = 3;
    } else {
        p.role = EXTENSION;
        p.rights |= OPERATION;
    }
    return p;
}
static struct binding identity(unsigned who) {
    return (struct binding){11 + who, 31 + who, 21 + who, 7, 9};
}
