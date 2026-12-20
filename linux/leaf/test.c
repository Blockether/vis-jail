#define _GNU_SOURCE
#include "leaf.h"
#include "libminijail.h"
#include <dlfcn.h>
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned char image[LEAF_IMAGE], output[LEAF_IO];
static int entry, last_status, watchdog_expired;
int __real_poll(struct pollfd *, nfds_t, int);
int __wrap_poll(struct pollfd *set, nfds_t count, int timeout) {
    int n = __real_poll(set, count, timeout);
    if (count == 1 && timeout > 0 && n == 0) watchdog_expired = 1;
    return n;
}
pid_t __real_waitpid(pid_t, int *, int);
pid_t __wrap_waitpid(pid_t pid, int *status, int flags) {
    pid_t r = __real_waitpid(pid, status, flags);
    if (r > 0 && r == pid && status) last_status = *status;
    return r;
}
static size_t size;
static void check(char c, int success) {
    char dir[] = "test.XXXXXX";
    assert(mkdtemp(dir));
    int p = open(dir, O_RDONLY | O_DIRECTORY);
    assert(p >= 3);
    assert(close(openat(p, "private", O_CREAT | O_EXCL | O_RDWR, 0600)) == 0);
    assert(!symlinkat("private", p, "alias"));
    if (c == 's') assert(!symlinkat(".", p, "work"));
    if (c == 'p') assert(!fchmod(p, 0755));
    if (c == 'm') image[size - 1] ^= 1;
    memset(output, 123, sizeof(output));
    last_status = -1;
    watchdog_expired = 0;
    int n = leaf_run(p, entry, image, size, &c, c == 'i' ? LEAF_IO + 1 : 1, output);
    if (c == 'm') image[size - 1] ^= 1;
    if (success) {
        assert(n == 1 && output[0] == c);
        assert(leaf_run(p, entry, image, size, &c, 1, output) == -1);
    } else {
        assert(n == -1);
        for (size_t i = 0; i < sizeof(output); i++) assert(output[i] == 123);
    }
    assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    if (c == 'o' || c == 'e') assert(last_status == 0);
    if (c == 't') assert(watchdog_expired && WIFSIGNALED(last_status) && WTERMSIG(last_status) == SIGKILL);
    if (!success && c != 't' && c != 'o' && c != 'e')
        {
            struct stat st;
            assert(fstatat(p, "work/scratch", &st, AT_SYMLINK_NOFOLLOW) || !st.st_size);
        }
    if (c != 's') unlinkat(p, "work/scratch", 0);
    unlinkat(p, "work", c == 's' ? 0 : AT_REMOVEDIR);
    assert(!unlinkat(p, "alias", 0) && !unlinkat(p, "private", 0));
    assert(!close(p) && !rmdir(dir));
}
int __real_pipe2(int *, int);
int __wrap_pipe2(int *p, int flags) {
    int rc = __real_pipe2(p, flags);
    if (!rc) assert(fcntl(p[1], F_GETPIPE_SZ) > LEAF_IO);
    return rc;
}
#ifdef DENY_CALL
static void reject_call(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DENY_CALL, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog filter = { .len = 4, .filter = code };
    assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    assert(!prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter));
}
#endif
#ifdef AFTER_ENTER
void __real_minijail_enter(const struct minijail *);
void __wrap_minijail_enter(const struct minijail *j) {
    __real_minijail_enter(j);
    reject_call();
}
#endif
int main(int argc, char **argv) {
    Dl_info info;
    struct stat expected_file, loaded;
    assert(argc == 2 && dladdr((void *)minijail_new, &info));
    assert(!stat(argv[1], &expected_file) && !stat(info.dli_fname, &loaded));
    assert(expected_file.st_dev == loaded.st_dev && expected_file.st_ino == loaded.st_ino);
    assert(!setenv("VIS_TEST_MARK", "dirty", 1));
    entry = open("./probe", O_RDONLY);
    assert(entry >= 3 && dup2(entry, 63) == 63);
    ssize_t n = read(entry, image, sizeof(image));
    assert(n > 0 && (size_t)n < sizeof(image));
    size = (size_t)n;
#ifdef DENY_CALL
#ifndef AFTER_ENTER
    reject_call();
#endif
    check('x', 0);
    #ifdef AFTER_ENTER
    assert(WIFEXITED(last_status) && WEXITSTATUS(last_status) == 103);
#else
    if (DENY_CALL == SYS_landlock_restrict_self) {
        /* The pinned Minijail aborts on a rejected kernel restriction. */
        assert(WIFSIGNALED(last_status) && WTERMSIG(last_status) == SIGABRT);
    } else {
        int expected = DENY_CALL == SYS_seccomp ? 105 : DENY_CALL == SYS_close_range ? 104 : 103;
        assert(WIFEXITED(last_status) && WEXITSTATUS(last_status) == expected);
    }
#endif
#else
    for (int i = 0; i < 30; i++) check('x', 1);
    for (const char *c = "spmitoe"; *c; c++) check(*c, 0);
#endif
    puts("PASS");
}
