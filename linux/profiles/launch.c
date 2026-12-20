#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#include <sys/sysmacros.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sched.h>
#include <sys/stat.h>
#include <linux/landlock.h>
#include <linux/capability.h>
#include <sys/syscall.h>
#include "libminijail.h"
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            perror(#x);                                                                            \
            _exit(100);                                                                            \
        }                                                                                          \
    } while (0)
static void put(const char *p, const char *fmt, unsigned id) {
    FILE *f = fopen(p, "w");
    if (!f) {
        int e = errno;
        perror(p);
        _exit(e == EACCES ? 77 : 100);
    }
    CHECK(fprintf(f, fmt, id) > 0);
    CHECK(!fclose(f));
}
static void bind_ro(const char *src, const char *dst) {
    CHECK(!close(creat(dst, 0600)));
    CHECK(!mount(src, dst, NULL, MS_BIND, NULL));
    CHECK(!mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL));
}
#include "fixture.h"
#if defined(UBUNTU)
#define PY "python3.12"
#else
#define PY "python3.13"
#endif
struct file {
    const char *src, *dst;
};
#define FILE_AT(path) {path, "root" path}
#define LIB(name) {"/lib/aarch64-linux-gnu/" name, "root/lib/" name}
#define BASE LIB("ld-linux-aarch64.so.1"), LIB("libc.so.6")
#define MODULE(path) FILE_AT("/usr/lib/" PY "/" path ".py")
#define PROBE {"probe", "root/usr/bin/probe"}
static const struct file files[IMAGE_COUNT][13] = {
    [PYTHON] = {FILE_AT("/usr/bin/" PY), BASE, LIB("libm.so.6"), LIB("libz.so.1"),
                LIB("libexpat.so.1"), MODULE("encodings/__init__"), MODULE("encodings/aliases"),
                MODULE("encodings/utf_8"), MODULE("encodings/ascii"), MODULE("linecache"),
                MODULE("os")},
    [PERL] = {FILE_AT("/usr/bin/perl"), BASE, LIB("libm.so.6"), LIB("libcrypt.so.1")},
    [DASH] = {FILE_AT("/usr/bin/dash"), BASE},
    [BASH] = {FILE_AT("/usr/bin/bash"), BASE, LIB("libtinfo.so.6")},
    [NATIVE] = {PROBE, BASE},
    [OP] = {PROBE, BASE}};
static const char *scripts[] = {
    "import os,sys\nassert sys.flags.isolated and os.getpid()==1 and os.read(3,1)==b'2'\nassert "
    "open('/ro').read()=='R' and not "
    "os.path.exists('/hidden')\nopen('/work/state','x').close()\nos.write(3,b'2')",
    "open(my $s,\"+<&=3\") or die \"$!\";\n my $n=sysread($s,my $b,1); die \"fd=\".fileno($s).\" "
    "n=$n b=$b err=$!\" unless $n==1 && $b eq \"2\";\n open(my $f,\"<\",\"/ro\") or die \"$!\";\n "
    "(<$f> eq \"R\" and !-e \"/hidden\" and !-e \"/work/state\") or die \"$!\";\nopen(my "
    "$o,\">\",\"/work/state\") or die \"$!\";\nsyswrite($s,\"2\")==1 or die \"$!\";\n",
    "test -t 0 && test ! -e /hidden && test ! -e /work/state && test -r /ro && test ! -w /ro && "
    "printf ok >/work/state || exit 9",
    "test -t 0 && test ! -e /hidden && test ! -e /work/state && test -r /ro && test ! -w /ro && "
    "printf ok >/work/state || exit 9"};
/* The two fixture owners have disjoint views even when live concurrently. */
static int launch(struct ticket *ticket, struct binding live, struct profile request, int missing) {
    if (!claim(ticket, live, request))
        return 79;
    unsigned uid = getuid(), gid = getgid();
    CHECK(live.owner == 11 || live.owner == 12);
    int who = live.owner == 12, k = request.image;
    CHECK(live.project == 31u + who && live.session == 21u + who);
    char r = '0' + request.role;
    const char *mark = who ? "B" : "A";
    const struct file *list = files[k];
    for (int j = 0; list[j].src; j++) {
        struct stat a;
        CHECK(!stat(list[j].src, &a) && a.st_uid == ((k >= NATIVE && !j) ? uid : 0) &&
              !(a.st_mode & 022));
    }
    if (unshare(CLONE_NEWUSER) < 0) {
        int e = errno;
        perror("userns");
        return e == EPERM ? 77 : 100;
    }
    put("/proc/self/setgroups", "deny", 0);
    put("/proc/self/uid_map", "0 %u 1", uid);
    put("/proc/self/gid_map", "0 %u 1", gid);
    CHECK(!unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS));
    CHECK(!mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    CHECK(!mount("tmpfs", "root", "tmpfs", MS_NODEV | MS_NOSUID, "size=1m"));
    CHECK(!mkdir("root/lib", 0755));
    CHECK(!mkdir("root/work", 0700));
    CHECK(!mount("tmpfs", "root/work", "tmpfs", MS_NODEV | MS_NOSUID | MS_NOEXEC, "size=64k"));
    CHECK(!mkdir("root/usr", 0755));
    CHECK(!mkdir("root/usr/bin", 0755));
    CHECK(!mkdir("root/usr/lib", 0755));
    CHECK(!mkdir("root/usr/lib/" PY "", 0755));
    CHECK(!mkdir("root/usr/lib/" PY "/encodings", 0755));
    CHECK(!mkdir("root/usr/lib/" PY "/lib-dynload", 0755));
    if (k == PERL) {
        CHECK(!mkdir("root/dev", 0755));
        if (missing != 98) {
            CHECK(!close(creat("root/dev/null", 0600)));
            CHECK(!mount("/dev/null", "root/dev/null", NULL, MS_BIND, NULL));
        }
        struct stat st;
        if (lstat("root/dev/null", &st) || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(1, 3)) {
            puts("rejected:null");
            return 78;
        }
    }
    if (missing == -1)
        CHECK(!unlink(who ? "B/future" : "A/future") || errno == ENOENT);
    CHECK(!close(creat("root/canary", 0444)));
    bind_ro("ro", "root/ro");
    CHECK(!mkdir("root/view", 0755));
    bind_ro(who ? "B/public" : "A/public", "root/view/public");
    for (int j = 0; list[j].src; j++)
        if (j != missing)
            bind_ro(missing == 99 && j == 2 ? "ro" : list[j].src, list[j].dst);
    CHECK(!mount(NULL, "root", NULL, MS_REMOUNT | MS_RDONLY | MS_NODEV | MS_NOSUID, NULL));
    for (int j = 0; list[j].src; j++) {
        struct stat a, b;
        struct statvfs v;
        if (stat(list[j].src, &a) || lstat(list[j].dst, &b) || !S_ISREG(b.st_mode) ||
            a.st_dev != b.st_dev || a.st_ino != b.st_ino || a.st_mode & 022 || !b.st_size ||
            statvfs(list[j].dst, &v) || !(v.f_flag & ST_RDONLY) ||
            (j < 2 && (!(b.st_mode & 0111) || (v.f_flag & ST_NOEXEC)))) {
            printf("rejected:%d\n", j);
            return 78;
        }
    }
    if (missing == -1) {
        CHECK(!close(open(who ? "B/future" : "A/future", O_CREAT | O_EXCL | O_WRONLY, 0600)));
        char ready[32], peer[32];
        snprintf(ready, sizeof ready, "ready-%d-%d", k, who);
        snprintf(peer, sizeof peer, "ready-%d-%d", k, 1 - who);
        CHECK(!close(open(ready, O_CREAT | O_EXCL | O_WRONLY, 0600)));
        while (access(peer, F_OK) != 0) {
            CHECK(errno == ENOENT);
            usleep(1000);
        }
    }
    int p[2] = {-1, -1}, master = -1, slave = -1;
    if (request.target)
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, p));
    if (request.role == SHELL) {
        master = posix_openpt(O_RDWR | O_NOCTTY);
        CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
        slave = open(ptsname(master), O_RDWR | O_NOCTTY);
        struct winsize w = {request.rows, request.cols, 0, 0};
        CHECK(slave >= 0 && !ioctl(slave, TIOCSWINSZ, &w));
    }
    if (request.target)
        CHECK(write(p[0], &r, 1) == 1);
    CHECK(signal(SIGCHLD, SIG_DFL) != SIG_ERR);
    alarm(0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (missing == 97) {
            CHECK(write(2, "waiting\n", 8) == 8);
            for (;;)
                pause();
        }
        CHECK(!chdir("root") && !chroot(".") && !chdir("/"));
        struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct caps[2] = {{0}};
        CHECK(!syscall(SYS_capset, &h, caps));
        CHECK(minijail_is_fs_restriction_available());
        struct minijail *j = minijail_new();
        CHECK(j);
        CHECK(minijail_add_fs_restriction_access_rights(
            j, list[0].dst + 4, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE));
        CHECK(minijail_add_fs_restriction_ro(j, "/lib") &&
              minijail_add_fs_restriction_rw(j, "/work"));
        CHECK(minijail_add_fs_restriction_access_rights(j, "/ro", LANDLOCK_ACCESS_FS_READ_FILE));
        CHECK(minijail_add_fs_restriction_ro(j, "/view"));
        if (k == PERL)
            CHECK(minijail_add_fs_restriction_access_rights(
                j, "/dev/null", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE));
        if (k == PYTHON)
            CHECK(minijail_add_fs_restriction_ro(j, "/usr/lib"));
        CHECK(minijail_add_fs_restriction_access_rights(j, "/lib/ld-linux-aarch64.so.1",
                                                        LANDLOCK_ACCESS_FS_READ_FILE |
                                                            LANDLOCK_ACCESS_FS_EXECUTE));
        CHECK(minijail_is_fs_restriction_ruleset_initialized(j));
        minijail_no_new_privs(j);
        /* Same visible inode and DAC before and after the Landlock transition. */
        CHECK(!close(open("/canary", O_RDONLY)));
        if (missing != 96)
            minijail_enter(j);
        int canary = open("/canary", O_RDONLY);
        if (canary >= 0) {
            CHECK(write(2, "unrestricted\n", 13) == 13);
            _exit(81);
        }
        CHECK(errno == EACCES);
        if (request.role == SHELL)
            CHECK(dup2(slave, 0) == 0);
        if (request.target) {
            CHECK(dup2(p[1], 3) == 3);
            CHECK(!close_range(4, ~0U, 0));
        } else
            CHECK(!close_range(3, ~0U, 0));
        const char *path = list[0].dst + 4;
        char name[2] = {r, 0};
        const char *native[] = {path, name, mark, NULL};
        if (k >= NATIVE) {
            char *empty[] = {NULL};
            CHECK(write(2, "EXEC\n", 5) == 5);
            execve(path, (char *const *)native, empty);
            _exit(92);
        }
        const char *py[] = {path, "-I", "-S", "-B", "-c", scripts[k], NULL};
        const char *other[] = {path, k == 1 ? "-e" : "-c", scripts[k], NULL};
        char *env[] = {NULL};
        CHECK(write(2, "EXEC\n", 5) == 5);
        execve(path, (char *const *)(k ? other : py), env);
        _exit(92);
    }
    /* The child is PID 1. Only its supervisor enforces the deadline. */
    struct pollfd job = {.fd = syscall(SYS_pidfd_open, child, 0), .events = POLLIN};
    int ready = job.fd < 0 ? -1 : poll(&job, 1, missing == 97 ? 500 : 5000);
    bool expired = ready != 1 || !(job.revents & POLLIN);
    if (expired)
        CHECK(!kill(child, SIGKILL) || errno == ESRCH);
    int status;
    pid_t done;
    do {
        done = waitpid(child, &status, 0);
    } while (done < 0 && errno == EINTR);
    CHECK(done == child);
    if (expired) {
        CHECK(ready == 0 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        puts("timeout:reaped");
        return 80;
    }
    CHECK(WIFEXITED(status));
    if (request.target)
        CHECK(!close(p[1]));
    int code = WEXITSTATUS(status);
    printf("exit:%d\n", code);
    if (code)
        return 1;
    if (request.target) {
        char b;
        CHECK(recv(p[0], &b, 1, MSG_DONTWAIT) == 1 && b == r);
    }
    return 0;
}
static int number(const char *s) {
    char *end;
    long n = strtol(s, &end, 10);
    CHECK(s != end && !*end && n >= -1 && n <= 99);
    return (int)n;
}
/* Dedicated test supervisor. Only the fixture constructs grants, never a guest. */
int main(int argc, char **argv) {
    CHECK(argc == 5);
    alarm(8);
    CHECK(getuid() && getgid());
    int k = number(argv[1]), missing = number(argv[2]), who = number(argv[3]),
        change = number(argv[4]);
    CHECK(k >= 0 && k < IMAGE_COUNT && who >= 0 && who <= 1 && change >= 0 && change <= 10);
    struct ticket t = {identity(who), fixture(k), false};
    struct binding live = identity(who);
    struct profile request = fixture(k);
    switch (change) {
    case 1:
        request = fixture((k + 1) % IMAGE_COUNT);
        break;
    case 2:
        live.owner++;
        break;
    case 3:
        live.project++;
        break;
    case 4:
        live.session++;
        break;
    case 5:
        live.admission++;
        break;
    case 6:
        live.grant++;
        break;
    case 7:
        t.approved.rights &= ~PRIVATE_NS;
        break;
    case 8:
        t.approved.rights &= ~(OPERATION | EXEC_GRANT | PROGRAM_IPC | CHANNEL);
        break;
    case 9:
        request.target++;
        break;
    case 10:
        CHECK(claim(&t, live, request));
        break;
    }
    return launch(&t, live, request, missing);
}
