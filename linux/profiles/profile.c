#include "profile.h"

static bool supported(struct profile p) {
    unsigned rights = PRIVATE_TREE | SCRATCH | EXACT_EXEC | PRIVATE_NS | DYNAMIC | VIEW;
    unsigned role, target = 0, rows = 0, cols = 0;
    switch (p.image) {
    case PYTHON:
    case PERL:
        role = RUNTIME;
        rights |= CHANNEL;
        target = 3;
        break;
    case DASH:
    case BASH:
        role = SHELL;
        rights |= EXEC_GRANT | PTY;
        rows = 24;
        cols = 80;
        break;
    case NATIVE:
        role = PROGRAM;
        rights |= PROGRAM_IPC;
        target = 3;
        break;
    case OP:
        role = EXTENSION;
        rights |= OPERATION;
        break;
    default:
        return false;
    }
    return p.role == role && p.rights == rights && p.target == target && p.rows == rows &&
           p.cols == cols;
}

bool claim(struct ticket *ticket, struct binding live, struct profile requested) {
    if (!ticket || atomic_exchange(&ticket->spent, true))
        return false;
    const struct binding b = ticket->binding;
    return b.owner && b.owner == live.owner && b.project && b.project == live.project &&
           b.session && b.session == live.session && b.admission && b.admission == live.admission &&
           b.grant && b.grant == live.grant && ticket->approved.image == requested.image &&
           supported(ticket->approved) && supported(requested);
}
