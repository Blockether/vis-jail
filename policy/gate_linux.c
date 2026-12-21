#ifdef NDEBUG
#error These tests require assertions
#endif
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gate.h"
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

enum Mode { NORMAL, BEFORE, CANCEL, LOSS, PRELOSS, STALL, OVER, REPLAY, DEADLINE, BROKEN };
static void send_byte(int fd, char b) { assert(write(fd, &b, 1) == 1); }
static char receive(int fd) {
    char c;
    assert(read(fd, &c, 1) == 1);
    return c;
}
static int map_id(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    int n = dprintf(fd, "%s", s);
    assert(!close(fd));
    return n;
}
static int enter(void) {
    char u[48], g[48];
    snprintf(u, sizeof u, "0 %u 1", getuid());
    snprintf(g, sizeof g, "0 %u 1", getgid());
    if (unshare(CLONE_NEWUSER) < 0) {
        assert(errno == EPERM);
        return 77;
    }
    if (map_id("/proc/self/setgroups", "deny") < 0) {
        assert(errno == EACCES);
        return 77;
    }
    assert(map_id("/proc/self/uid_map", u) > 0 && map_id("/proc/self/gid_map", g) > 0);

    return 0;
}

static uint64_t now(void *unused) {
    (void)unused;
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void elapsed(int sig) {
    (void)sig;
    _exit(19);
}
/* This trusted fixed process is the only worker. Do not execute user code. */
static void worker(int parent, int control, int ack, int witness, int output, int tree,
                   enum Mode mode, uint64_t limit) {
    assert(!prctl(PR_SET_PDEATHSIG, SIGKILL));
    struct pollfd owner = {parent, POLLIN, 0};
    if (poll(&owner, 1, 0) != 0)
        _exit(22);
    assert((getpid() == 1) == tree);
    int fds[] = {control, ack, witness, output};
    for (int i = 0; i < 4; i++) {
        fds[i] = fcntl(fds[i], F_DUPFD_CLOEXEC, 32);
        assert(fds[i] >= 32);
    }
    for (int i = 0; i < 4; i++)
        assert(dup3(fds[i], 3 + i, O_CLOEXEC) == 3 + i);
    assert(!close_range(0, 2, 0) && !close_range(7, ~0U, 0));
    control = 3;
    ack = 4;
    witness = 5;
    output = 6;
    struct sigaction action = {.sa_handler = elapsed};
    sigset_t set;
    assert(!sigemptyset(&action.sa_mask) && !sigaction(SIGALRM, &action, NULL));
    assert(!sigemptyset(&set) && !sigaddset(&set, SIGALRM) &&
           !sigprocmask(SIG_UNBLOCK, &set, NULL));
    timer_t timer;
    assert(!timer_create(CLOCK_MONOTONIC, NULL, &timer));
    struct itimerspec timeout = {.it_value = {limit / 1000, (limit % 1000) * 1000000}};
    assert(!timer_settime(timer, TIMER_ABSTIME, &timeout, NULL));
    send_byte(ack, 'A');
    char permit;
    if (read(control, &permit, 1) != 1 || permit != 'G')
        _exit(18);
    close(control);
    if (now(NULL) >= limit)
        _exit(19);
    send_byte(witness, 'W');
    if (tree) {
        int sync[2];
        assert(!pipe(sync));
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            close(sync[0]);
            close(ack);
            close(output);
            assert(setsid() == getpid());
            send_byte(witness, 'D');
            send_byte(sync[1], 'R');
            close(sync[1]);
            for (;;)
                pause();
        }
        close(sync[1]);
        assert(receive(sync[0]) == 'R');
        close(sync[0]);
    }
    send_byte(ack, 'R');
    close(ack);
    if (mode == NORMAL)
        _exit(0);
    if (mode == STALL) {
        char block[4096] = {0};
        for (;;)
            assert(write(output, block, sizeof block) > 0);
    }
    if (mode == OVER)
        assert(write(output, "1234567", 7) == 7);
    for (;;)
        pause();
}
struct NativeSeal {
    int pidfd;
};
typedef struct {
    struct NativeSeal seal;
    int control, output, ack;
    enum Mode mode;
    unsigned captures, releases, delivered, disposed;
    int reserved;
} Host;
static NativeSeal *capture(void *ctx, const Snapshot *s) {
    (void)s;
    Host *h = ctx;
    h->captures++;
    return &h->seal;
}
static int current(void *ctx, const NativeSeal *s, const Snapshot *snap) {
    (void)snap;
    Host *h = ctx;
    struct pollfd p = {s->pidfd, POLLIN, 0};
    return s == &h->seal && s->pidfd >= 0 && poll(&p, 1, 0) == 0;
}
static void dispose(void *ctx, NativeSeal *s) {
    Host *h = ctx;
    assert(s == &h->seal);
    h->disposed++;
}
static int reserve(void *ctx, const Snapshot *snap, NativeSeal *s) {
    Host *h = ctx;
    assert(current(ctx, s, snap));
    h->reserved = fcntl(h->output, F_GETFD) >= 0 && fcntl(h->control, F_GETFD) >= 0;
    return h->reserved;
}
static int ready(void *ctx, const Snapshot *snap, NativeSeal *s) {
    Host *h = ctx;
    return h->reserved && current(ctx, s, snap);
}
static int release(void *ctx, uint64_t deadline) {
    Host *h = ctx;
    assert(h->reserved && !h->releases);
    if (now(NULL) >= deadline || write(h->control, "G", 1) != 1)
        return 0;
    h->releases++;
    return 1;
}
static void stop(void *ctx) {
    Host *h = ctx;
    assert(!syscall(SYS_pidfd_send_signal, h->seal.pidfd, SIGKILL, NULL, 0) || errno == ESRCH);
}
static int handoff(void *ctx, Effect e, const void *data, uint32_t n, uint64_t deadline) {
    Host *h = ctx;
    (void)data;
    (void)e;
    if (now(NULL) >= deadline)
        return 0;
    h->delivered += n;
    return 1;
}

#define ID "0123456789abcdef0123456789abcdef"
#define T(s) ((Text){s, sizeof(s) - 1})
typedef struct {
    int parent, control, ack, witness, output, tree;
    enum Mode mode;
    uint64_t limit;
} Setup;
static int child_main(void *arg) {
    Setup *s = arg;
    worker(s->parent, s->control, s->ack, s->witness, s->output, s->tree, s->mode, s->limit);
    return 99;
}
static void supervise(int tree, enum Mode mode, int witness) {
    alarm(5);
    if (tree && enter())
        _exit(77);
    int ctl[2], ack[2], out[2];
    assert(!pipe2(ctl, O_CLOEXEC) && !pipe2(ack, O_CLOEXEC) && !pipe2(out, O_CLOEXEC));
    assert(!fcntl(ctl[1], F_SETFL, O_NONBLOCK));
    assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    int parent = syscall(SYS_pidfd_open, getpid(), 0);
    assert(parent >= 0);
    uint64_t limit = now(NULL) + ((mode == STALL || mode == DEADLINE) ? 500 : 3000);
    /* Clone before creating the registry timer thread. Trusted setup closes the
     * inherited release writer before acknowledging readiness. */
    Setup setup = {parent, ctl[0], ack[1], witness, out[1], tree, mode, limit};
    /* Keep the supervisor in its original PID namespace so its registry
     * thread shares the same PID namespace as the creating thread. */
    static _Alignas(16) unsigned char stack[1024 * 1024];
    pid_t job = clone(child_main, stack + sizeof stack,
                      SIGCHLD | (tree ? (CLONE_NEWPID | CLONE_NEWNET) : 0), &setup);
    assert(job >= 0);
    close(parent);
    close(ctl[0]);
    close(ack[1]);
    close(out[1]);
    close(witness);
    Host h = {.seal = {syscall(SYS_pidfd_open, job, 0)},
              .control = ctl[1],
              .output = out[0],
              .ack = ack[0],
              .mode = mode};
    assert(h.seal.pidfd >= 0 && receive(h.ack) == 'A');
    Gate *g = gate_new((Sealer){&h, capture, current, dispose},
                       (Barrier){&h, reserve, ready, release, stop, handoff, now});
    assert(g);
    Text args[] = {T("/fixture")};
    Mount mounts[] = {{args[0], args[0], 1, 5}, {{0}, T("/work"), 3, 3}};
    Entry main_entry = {args[0], 1, T(ID ID), 1};
    Policy policy = {.size = sizeof policy,
                     .profile = tree ? 4 : 1,
                     .network = 1,
                     .lifecycle = 1,
                     .required = tree ? 0x4007 : 0x4807,
                     .mounts = {mounts, 2},
                     .manifest = {&main_entry, 1},
                     .scripts = 1};
    Request q = {
        .size = sizeof q, .flags = 4, .cwd = T("/work"), .argv = {args, 1}, .policy = &policy};
    Binding b = {T(ID), 4, 5, limit, 6, 0};
    Offer offer = {policy.profile, policy.required};
    Catalog c = {LINUX_HOST, &offer, 1};
    char id[33];
    assert(gate_prepare(g, INDIRECT_ROOT, &c, &q, &b, id) && !h.captures);
    assert(!gate_prepare(g, DIRECT_ROOT, &c, &q, &b, id));
    policy.context = (Text){id, 32};
    if (mode == PRELOSS) {
        kill(getpid(), SIGKILL);
        abort();
    }
    if (mode == BEFORE)
        gate_revoke(g);
    if (mode == BROKEN)
        h.control = h.output; /* Read end: deterministic release failure. */
    if (mode == REPLAY)
        b.grant++;
    int rc = gate_claim(g, &q, &b);
    int deny = mode == BEFORE || mode == BROKEN || mode == REPLAY;
    assert((rc != 0) == deny && h.releases == (unsigned)!deny && h.disposed == 1);
    b.grant = 5;
    h.control = ctl[1];
    assert(gate_claim(g, &q, &b));
    close(ctl[1]);
    if (!deny) {
        assert(receive(h.ack) == 'R');
        if (mode == LOSS) {
            kill(getpid(), SIGKILL);
            abort();
        }
        if (mode == CANCEL) {
            gate_revoke(g);
            assert(gate_deliver(g, STREAM_BYTES, "a", 1) && gate_deliver(g, CHECKPOINT, "b", 1));
        }
        if (mode == OVER) {
            char data[7];
            assert(read(h.output, data, 7) == 7);
            assert(gate_deliver(g, STREAM_BYTES, data, 7));
        }
    }
    assert(!h.delivered);
    struct pollfd done = {h.seal.pidfd, POLLIN, 0};
    assert(poll(&done, 1, 2000) == 1 && (done.revents & POLLIN));
    if (mode == STALL) {
        int capacity = fcntl(h.output, F_GETPIPE_SZ);
        assert(capacity >= 4096);
        char buf[4096];
        int bytes = 0;
        ssize_t n;
        while ((n = read(h.output, buf, sizeof buf)) > 0)
            bytes += (int)n;
        assert(!n && bytes == capacity);
    }
    gate_free(g);
    int status;
    assert(waitpid(job, &status, 0) == job);
    if (deny)
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 18);
    else if (mode == NORMAL)
        assert(WIFEXITED(status) && !WEXITSTATUS(status));
    else if (mode == STALL || mode == DEADLINE)
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 19 && now(NULL) >= limit);
    else
        assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    assert(syscall(SYS_pidfd_send_signal, h.seal.pidfd, 0, NULL, 0) == -1 && errno == ESRCH);
    close(h.seal.pidfd);
    close(h.output);
    close(h.ack);
    _exit(0);
}
static int observe(int tree, enum Mode mode) {
    int trace[2];
    assert(!pipe(trace));
    pid_t host = fork();
    assert(host >= 0);
    if (!host) {
        close(trace[0]);
        supervise(tree, mode, trace[1]);
        _exit(99);
    }
    close(trace[1]);
    int status;
    assert(waitpid(host, &status, 0) == host);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    int refused = tree && code == 77;
    if (!refused) {
        if (mode == LOSS || mode == PRELOSS)
            assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        else
            assert(code == 0);
        if (mode == LOSS || mode == PRELOSS) {
            int child;
            assert(waitpid(-1, &child, 0) > 0);
            assert((WIFSIGNALED(child) && WTERMSIG(child) == SIGKILL) ||
                   (mode == PRELOSS && WIFEXITED(child) && WEXITSTATUS(child) == 18));
        }
        if (mode != BEFORE && mode != PRELOSS && mode != BROKEN && mode != REPLAY) {
            assert(receive(trace[0]) == 'W');
            if (tree)
                assert(receive(trace[0]) == 'D');
        }
    }
    char x;
    assert(read(trace[0], &x, 1) == 0);
    close(trace[0]);
    assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    return refused;
}
int main(void) {
    alarm(35);
    assert(!prctl(PR_SET_CHILD_SUBREAPER, 1));
    for (int tree = 0; tree <= 1; tree++) {
        int refusals = 0;
        for (int mode = NORMAL; mode <= BROKEN; mode++)
            refusals += observe(tree, mode);
        assert(!refusals || (tree && refusals == 10));
        printf("%s: %s\n", tree ? "tree" : "single",
               refusals ? "10 refused before entry" : "10 passed");
    }
    return 0;
}
