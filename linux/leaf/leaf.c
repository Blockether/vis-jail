#define _GNU_SOURCE
#include "leaf.h"
#include "libminijail.h"
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#define MACHINE EM_AARCH64
#elif defined(__x86_64__) && !defined(__ILP32__)
#define ARCH AUDIT_ARCH_X86_64
#define MACHINE EM_X86_64
#else
#error Unsupported leaf architecture
#endif

/* Eligibility (including no interpreter) is a host review decision. Also
 * reject dynamic loaders, shared objects and executable stacks here. */
static int snapshot(int fd, const unsigned char *approved, size_t size) {
    struct stat st;
    Elf64_Ehdr h;
    if (!approved || size < sizeof(h) || size > LEAF_IMAGE || fstat(fd, &st) ||
        !S_ISREG(st.st_mode) || st.st_size != (off_t)size) return -1;
    memcpy(&h, approved, sizeof(h));
    if (memcmp(h.e_ident, ELFMAG, SELFMAG) || h.e_ident[EI_CLASS] != ELFCLASS64 ||
        h.e_ident[EI_DATA] != ELFDATA2LSB || h.e_machine != MACHINE ||
        h.e_type != ET_EXEC || !h.e_phnum || h.e_phentsize != sizeof(Elf64_Phdr) ||
        h.e_phoff > size || h.e_phnum > (size - h.e_phoff) / sizeof(Elf64_Phdr))
        return -1;
    int stack = 0;
    for (unsigned i = 0; i < h.e_phnum; ++i) {
        Elf64_Phdr p;
        memcpy(&p, approved + h.e_phoff + i * sizeof(p), sizeof(p));
        if (p.p_type == PT_INTERP || p.p_type == PT_DYNAMIC ||
            ((p.p_flags & PF_X) && (p.p_flags & PF_W))) return -1;
        if (p.p_type == PT_GNU_STACK) {
            if (p.p_flags & PF_X) return -1;
            stack++;
        }
    }
    if (stack != 1) return -1;
    int image = memfd_create("leaf", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (image < 0) return -1;
    unsigned char buf[16384];
    for (size_t pos = 0; pos < size;) {
        size_t n = size - pos < sizeof(buf) ? size - pos : sizeof(buf);
        if (pread(fd, buf, n, pos) != (ssize_t)n || memcmp(buf, approved + pos, n) ||
            write(image, buf, n) != (ssize_t)n) goto fail;
        pos += n;
    }
    if (!fcntl(image, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_GROW | F_SEAL_SHRINK |
                                   F_SEAL_WRITE)) return image;
fail:
    close(image);
    return -1;
}

/* Minijail's optional filesystem support is not proof of enforcement.
 * Require a second, checked kernel restriction on the pinned directory. */
static int confine(int scratch) {
    if (!minijail_is_fs_restriction_available()) return -1;
    struct minijail *j = minijail_new();
    if (!j || !minijail_add_fs_restriction_rw(j, ".") ||
        !minijail_is_fs_restriction_ruleset_initialized(j)) return -1;
    minijail_no_new_privs(j);
    minijail_enter(j);
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -1;
    const struct landlock_ruleset_attr rules = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_TRUNCATE << 1) - 1
    };
    const struct landlock_path_beneath_attr grant = {
        .parent_fd = scratch,
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                          LANDLOCK_ACCESS_FS_TRUNCATE
    };
    int set = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);
    if (set < 0 || syscall(SYS_landlock_add_rule, set, LANDLOCK_RULE_PATH_BENEATH,
                           &grant, 0) || syscall(SYS_landlock_restrict_self, set, 0))
        return -1;
    return close(set);
}

#define RET(x) BPF_STMT(BPF_RET | BPF_K, (x))
#define IS(x, yes, no) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (x), yes, no)
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define ALLOW(call) IS(SYS_##call, 0, 1), RET(SECCOMP_RET_ALLOW)
#define DENY RET(SECCOMP_RET_ERRNO | EPERM)
#define EXCLUDE(call, idx, bits) IS(SYS_##call, 0, 4), LOAD(args[idx]), \
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (bits), 0, 1), DENY, RET(SECCOMP_RET_ALLOW)

static int restrict_calls(void) {
    struct sock_filter code[] = {
        LOAD(arch), IS(ARCH, 1, 0), RET(SECCOMP_RET_KILL_PROCESS), LOAD(nr),
        ALLOW(read), ALLOW(write), ALLOW(close), ALLOW(exit), ALLOW(exit_group),
        ALLOW(brk), ALLOW(munmap), ALLOW(set_tid_address), ALLOW(set_robust_list),
        ALLOW(rseq), ALLOW(getrandom), ALLOW(rt_sigaction), ALLOW(rt_sigprocmask),
        ALLOW(rt_sigreturn), ALLOW(getpid), ALLOW(futex), ALLOW(clock_gettime),
#ifdef __x86_64__
        ALLOW(arch_prctl),
#endif
        EXCLUDE(mmap, 2, PROT_EXEC), EXCLUDE(mprotect, 2, PROT_EXEC),
        EXCLUDE(openat, 2, ~(O_ACCMODE | O_CLOEXEC | O_NOFOLLOW)),
        /* Only the sealed image survives setup. Its descriptor closes at
         * exec. Landlock denies execution of every filesystem path. */
        IS(SYS_execveat, 0, 5), LOAD(args[0]), IS(3, 0, 3), LOAD(args[4]),
        IS(AT_EMPTY_PATH, 0, 1), RET(SECCOMP_RET_ALLOW), DENY
    };
    struct sock_fprog filter = { .len = sizeof(code) / sizeof(code[0]), .filter = code };
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter);
}

static void limit(int resource, rlim_t value) {
    struct rlimit bound = { value, value };
    if (setrlimit(resource, &bound)) _exit(101);
}

static void child(pid_t owner, int work, int image, int in, int out, int err) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner || clearenv()) _exit(102);
    limit(RLIMIT_CORE, 0);
    limit(RLIMIT_CPU, 2);
    limit(RLIMIT_AS, 128U << 20);
    limit(RLIMIT_FSIZE, LEAF_IO);
    umask(077);
    if (fchdir(work)) _exit(103);
    /* One file, not an unbounded number of files each under RLIMIT_FSIZE. */
    int scratch = openat(work, "scratch", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (scratch < 0 || confine(scratch)) _exit(103);
    if (dup2(in, 0) || dup2(out, 1) != 1 || dup2(err, 2) != 2 ||
        (image != 3 && dup3(image, 3, O_CLOEXEC) != 3) ||
        close_range(4, ~0U, 0)) _exit(104);
    limit(RLIMIT_NOFILE, 8);
    char *args[] = { "leaf", NULL }, *env[] = { NULL };
    if (restrict_calls()) _exit(105);
    syscall(SYS_execveat, 3, "", args, env, AT_EMPTY_PATH);
    _exit(106);
}

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int finish(pid_t pid, int out, int err, int64_t deadline, unsigned char *output) {
    struct pollfd job = { .fd = syscall(SYS_pidfd_open, pid, 0), .events = POLLIN };
    int64_t now = now_ms();
    int ready = job.fd >= 0 && now >= 0 && now < deadline &&
                poll(&job, 1, (int)(deadline - now)) == 1 && (job.revents & POLLIN);
    if (!ready) {
        /* Dedicated supervisor: no competing reaper, no SIGCHLD auto-reap. */
        if ((job.fd < 0 || syscall(SYS_pidfd_send_signal, job.fd, SIGKILL, NULL, 0)) &&
            kill(pid, SIGKILL) && errno != ESRCH) _exit(107);
    }
    if (job.fd >= 0) close(job.fd);
    int status;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    now = now_ms();
    if (waited != pid) _exit(108);
    if (!ready || now < 0 || now >= deadline ||
        !WIFEXITED(status) || WEXITSTATUS(status)) return -1;
    unsigned char buf[LEAF_IO + 1];
    if (read(err, buf, 1) != 0) return -1;
    ssize_t n = read(out, buf, sizeof(buf));
    unsigned char extra;
    if (n < 0 || n > LEAF_IO || read(out, &extra, 1) != 0) return -1;
    memcpy(output, buf, (size_t)n);
    return (int)n;
}

static int unprivileged(void) {
    uid_t u, e, s;
    gid_t g, eg, sg;
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3];
    if (getresuid(&u, &e, &s) || !u || u != e || u != s ||
        getresgid(&g, &eg, &sg) || !g || g != eg || g != sg ||
        syscall(SYS_capget, &h, caps)) return 0;
    for (unsigned i = 0; i < _LINUX_CAPABILITY_U32S_3; ++i)
        if (caps[i].effective || caps[i].permitted || caps[i].inheritable) return 0;
    return 1;
}

int leaf_run(int parent, int candidate, const void *approved, size_t size,
             const void *input, size_t length, unsigned char output[LEAF_IO]) {
    struct stat st;
    struct sigaction action;
    if (!unprivileged() || !output || length > LEAF_IO || (!input && length) ||
        sigaction(SIGCHLD, NULL, &action) || action.sa_handler != SIG_DFL ||
        (action.sa_flags & SA_NOCLDWAIT) || fstat(parent, &st) ||
        !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
        return -1;
    for (int i = 0; i < 3; i++) if (fcntl(i, F_GETFD) < 0) return -1;
    int image = snapshot(candidate, approved, size);
    if (image < 0) return -1;
    int work = -1, pipes[6] = {-1,-1,-1,-1,-1,-1}, rc = -1;
    if (mkdirat(parent, "work", 0700)) goto done;
    work = openat(parent, "work", O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (work < 0 || pipe2(pipes, O_CLOEXEC) || pipe2(pipes + 2, O_CLOEXEC) ||
        pipe2(pipes + 4, O_CLOEXEC)) goto done;
    /* A single PIPE_BUF request, no producer left open while the worker runs. */
    if (length && write(pipes[1], input, length) != (ssize_t)length) goto done;
    close(pipes[1]);
    pipes[1] = -1;
    pid_t owner = getpid();
    int64_t now = now_ms();
    if (now < 0) goto done;
    pid_t pid = fork();
    if (pid < 0) goto done;
    if (!pid) child(owner, work, image, pipes[0], pipes[3], pipes[5]);
    close(pipes[3]); pipes[3] = -1;
    close(pipes[5]); pipes[5] = -1;
    rc = finish(pid, pipes[2], pipes[4], now + 2000, output);
done:
    for (int i = 0; i < 6; i++) if (pipes[i] >= 0) close(pipes[i]);
    if (work >= 0) close(work);
    close(image);
    return rc;
}
