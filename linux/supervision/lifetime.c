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

enum scenario {
    CANCEL,
    TIMEOUT,
    LOSS,
    BEFORE,
    NORMAL,
    REVOKE,
    NO_SIGNAL_BEFORE,
    NO_SIGNAL_LOSS,
    UNPUBLISHED,
    SELF_BEFORE,
    SELF_LOSS
};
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
    assert(!unshare(CLONE_NEWPID | CLONE_NEWNET));
    return 0;
}
/* PID 1 needs an explicit handler. Remain bounded even if both the
 * supervisor and the observer disappear during a fault injection. */
static void expired(int sig) {
    (void)sig;
    _exit(19);
}
static void arm_limit(void) {
    struct sigaction action = {.sa_handler = expired};
    sigset_t mask;
    assert(!sigemptyset(&action.sa_mask) && !sigaction(SIGALRM, &action, NULL));
    assert(!sigemptyset(&mask) && !sigaddset(&mask, SIGALRM) &&
           !sigprocmask(SIG_UNBLOCK, &mask, NULL));
    alarm(6);
}
static void worker(int control, int ack, int witness, int owner, int tree, enum scenario mode) {
    if (mode < NO_SIGNAL_BEFORE)
        assert(!prctl(PR_SET_PDEATHSIG, SIGKILL));
    struct pollfd p = {owner, POLLIN, 0};
    assert(poll(&p, 1, 0) == 0);
    close(owner);
    /* Preserve only the release pipe, acknowledgement and observation pipe. */
    int a = fcntl(control, F_DUPFD_CLOEXEC, 10), b = fcntl(ack, F_DUPFD_CLOEXEC, 10),
        cfd = fcntl(witness, F_DUPFD_CLOEXEC, 10);
    assert(a >= 10 && b >= 10 && cfd >= 10);
    assert(dup3(a, 3, O_CLOEXEC) == 3 && dup3(b, 4, O_CLOEXEC) == 4 &&
           dup3(cfd, 5, O_CLOEXEC) == 5);
    assert(!close_range(0, 2, 0));
    assert(!close_range(6, ~0U, 0));
    for (int i = 0; i < 3; i++)
        assert(fcntl(i, F_GETFD) < 0 && errno == EBADF);
    for (int i = 3; i <= 5; i++)
        assert(fcntl(i, F_GETFD) == FD_CLOEXEC);
    assert(fcntl(99, F_GETFD) < 0 && errno == EBADF);
    control = 3;
    ack = 4;
    witness = 5;
    if (mode == SELF_BEFORE)
        alarm(1);
    send_byte(ack, 'A');
    /* BEFORE checks only the death signal. REVOKE checks EOF separately. */
    if ((mode == BEFORE || mode == NO_SIGNAL_BEFORE || mode == SELF_BEFORE))
        for (;;)
            pause();
    char c;
    if (read(control, &c, 1) != 1 || c != 'G')
        _exit(17);
    close(control);
    assert((getpid() == 1) == tree);
    if (tree) {
        int sync[2];
        assert(!pipe(sync));
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            close(sync[0]);
            close(ack);
            alarm(7);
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
    send_byte(witness, 'W');
    if (mode == SELF_LOSS)
        alarm(1);
    send_byte(ack, 'R');
    close(ack);
    if (mode == NORMAL)
        _exit(0);
    for (;;)
        pause();
}
static void supervise(enum scenario mode, int witness, int tree, int report) {
    alarm(4);
    if (tree && enter())
        _exit(77);
    int ctl[2], ack[2];
    assert(!pipe2(ctl, O_CLOEXEC) && !pipe2(ack, O_CLOEXEC));
    int owner = syscall(SYS_pidfd_open, getpid(), 0);
    assert(owner >= 0);
    assert(dup2(owner, 99) == 99);
    pid_t job = fork();
    assert(job >= 0);
    if (!job) {
        close(ctl[1]);
        close(ack[0]);
        close(report);
        /* The observer must know our PID before we can wait for release. */
        arm_limit();
        char published;
        if (read(ctl[0], &published, 1) != 1 || published != 'P')
            _exit(18);
        worker(ctl[0], ack[1], witness, owner, tree, mode);
        _exit(99);
    }
    if (mode == UNPUBLISHED)
        _exit(23);
    assert(write(report, &job, sizeof job) == sizeof job);
    close(report);
    send_byte(ctl[1], 'P');
    close(99);
    close(owner);
    close(ctl[0]);
    close(ack[1]);
    close(witness);
    int fd = syscall(SYS_pidfd_open, job, 0);
    assert(fd >= 0);
    assert(receive(ack[0]) == 'A');
    if ((mode == BEFORE || mode == NO_SIGNAL_BEFORE || mode == SELF_BEFORE))
        _exit(21);
    if (mode != REVOKE) {
        send_byte(ctl[1], 'G');
        assert(receive(ack[0]) == 'R');
    }
    close(ctl[1]);
    close(ack[0]);
    if ((mode == LOSS || mode == NO_SIGNAL_LOSS || mode == SELF_LOSS))
        _exit(22);
    struct pollfd p = {fd, POLLIN, 0};
    if (mode == TIMEOUT)
        assert(!poll(&p, 1, 40));
    if (mode != REVOKE && mode != NORMAL)
        assert(!syscall(SYS_pidfd_send_signal, fd, SIGKILL, NULL, 0));
    assert(poll(&p, 1, 1500) == 1 && (p.revents & POLLIN));
    int status;
    assert(waitpid(job, &status, 0) == job);
    if (mode == REVOKE)
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 17);
    else if (mode == NORMAL)
        assert(WIFEXITED(status) && !WEXITSTATUS(status));
    else
        assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    _exit(0);
}
static int run(enum scenario mode, int tree) {
    int report[2];
    assert(!pipe2(report, O_CLOEXEC));
    int witness[2];
    assert(!pipe(witness));
    pid_t host = fork();
    assert(host >= 0);
    if (!host) {
        close(witness[0]);
        close(report[0]);
        supervise(mode, witness[1], tree, report[1]);
    }
    close(report[1]);
    close(witness[1]);
    int status;
    assert(waitpid(host, &status, 0) == host);
    pid_t job = -1;
    ssize_t reported = read(report[0], &job, sizeof job);
    close(report[0]);
    if (mode == UNPUBLISHED && WIFEXITED(status) && WEXITSTATUS(status) == 23) {
        assert(!reported);
        int child_status;
        assert(waitpid(-1, &child_status, 0) > 0 && WIFEXITED(child_status) &&
               WEXITSTATUS(child_status) == 18);
        assert(waitpid(-1, &child_status, 0) == -1 && errno == ECHILD);
        char ch;
        assert(read(witness[0], &ch, 1) == 0);
        close(witness[0]);
        return 0;
    }
    bool fallback = false;
    if (reported == sizeof job) {
        /* Only an adopted, unreaped child can be targeted. The observer
         * is single threaded and never waits concurrently. */
        int observed;
        pid_t got = waitpid(job, &observed, WNOHANG);
        if (!got) {
            struct pollfd p = {syscall(SYS_pidfd_open, job, 0), POLLIN, 0};
            if (p.fd < 0 ||
                poll(&p, 1,
                     mode >= SELF_BEFORE        ? 3000
                     : mode >= NO_SIGNAL_BEFORE ? 50
                                                : 1000) != 1 ||
                !(p.revents & POLLIN)) {
                assert(!kill(job, SIGKILL) || errno == ESRCH);
                fallback = true;
            }
            if (p.fd >= 0)
                close(p.fd);
            got = waitpid(job, &observed, 0);
        }
        if (got == job && mode >= SELF_BEFORE)
            assert(WIFEXITED(observed) && WEXITSTATUS(observed) == 19);
        else if (got == job)
            assert(WIFSIGNALED(observed) && WTERMSIG(observed) == SIGKILL);
        else
            assert(got == -1 && errno == ECHILD);
        assert((got == job) == (mode == BEFORE || mode == LOSS || mode >= NO_SIGNAL_BEFORE));
        assert(fallback == (mode == NO_SIGNAL_BEFORE || mode == NO_SIGNAL_LOSS));
    } else
        assert(!reported && WIFEXITED(status) && WEXITSTATUS(status) == 77);
    assert(WIFEXITED(status));
    int rc = WEXITSTATUS(status);
    int expected = (mode == BEFORE || mode == NO_SIGNAL_BEFORE || mode == SELF_BEFORE) ? 21
                   : (mode == LOSS || mode == NO_SIGNAL_LOSS || mode == SELF_LOSS)     ? 22
                                                                                       : 0;
    assert((tree && rc == 77) || rc == expected);
    int reaped = 0;
    pid_t orphan;
    while ((orphan = waitpid(-1, &status, 0)) > 0) {
        assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        reaped++;
    }
    assert(orphan == -1 && errno == ECHILD);
    assert(!reaped);
    if (rc != 77 && mode != BEFORE && mode != NO_SIGNAL_BEFORE && mode != SELF_BEFORE &&
        mode != REVOKE) {
        if (tree)
            assert(receive(witness[0]) == 'D');
        assert(receive(witness[0]) == 'W');
    }
    char b;
    assert(read(witness[0], &b, 1) == 0);
    close(witness[0]);
    return rc == 77;
}
int main(void) {
    assert(getuid() && getgid());
    alarm(30);
    assert(!prctl(PR_SET_CHILD_SUBREAPER, 1));
    for (int tree = 0; tree <= 1; tree++) {
        int refused = 0;
        for (int n = 0; n < 5; n++)
            for (int m = CANCEL; m <= UNPUBLISHED; m++)
                refused += run(m, tree);
        refused += run(SELF_BEFORE, tree) + run(SELF_LOSS, tree);
        assert(!refused || (tree && refused == 47));
        printf("tree=%d completed=%d refused=%d\n", tree, 47 - refused, refused);
    }
}
