#include "namespace_plan.h"
#include <stdlib.h>
#define REQUIRE(x) do { if (!(x)) abort(); } while (0)
/* The parser has no filesystem effects. Kernel fixtures should separately
   assert that a read/exec mask through a symlink covers the guest referent,
   a read-only bind through a symlink leaves that referent read-only, and
   host contents are untouched. Also exercise a masked or absent cwd, cwd
   through an ordinary symlink, magic-link refusal, and the guest-not-run
   sentinel on failed setup. */
static void generated(void) {
    enum { FILE_MASK = 40, DIR_MASK = 42, DIR_LOCK = 45, CWD = 49 };
    char *v[] = {
        "visjail", "--die-with-parent", "--unshare-pid", "--proc", "/proc", "--dev", "/dev",
        "--new-session",
        "--ro-bind-try", "/usr", "/usr",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/sbin", "/sbin",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/lib32", "/lib32",
        "--ro-bind-try", "/etc", "/etc",
        "--bind-try", "/work", "/work",
        "--symlink", "/work", "/work-alias",
        "--ro-bind-try", "/work/readonly-via-link", "/work/readonly-via-link",
        "--ro-bind-try", "/dev/null", "/work/file-link",
        "--tmpfs", "/work/dir-link",
        "--unshare-net",
        "--remount-ro", "/work/dir-link",
        "--remount-ro", "/",
        "--chdir", "/work-alias/./sub/../",
        "--", "/bin/sh", "-c", "true",
    };
    const int n = sizeof v / sizeof *v;
    struct ns_plan p;
    REQUIRE(parse_plan(v, n, 0, &p));
    REQUIRE(p.session && p.offline && !strcmp(p.cwd, v[CWD]) && p.command == v + n - 3);
    char *late[] = {"visjail", "--die-with-parent", "--unshare-pid", "--proc", "/proc", "--dev", "/dev",
                    "--deny-write", "/lib", "--ro-bind-try", "/run/bus", "/run/bus",
                    "--remount-ro", "/", "--chdir", "/", "--", "/bin/sh"};
    REQUIRE(!parse_plan(late, sizeof late / sizeof *late, 0, &p));
    REQUIRE(parse_plan(v, n, 0, &p));
    int i = FILE_MASK - 2;
    struct mount_step m;
    REQUIRE(next_mount(v, p.end, &i, &m) && null_mask(m));
    v[DIR_LOCK] = "/different/referent";
    REQUIRE(!parse_plan(v, n, 0, &p));
    v[DIR_LOCK] = v[DIR_MASK];
    v[CWD] = "work-alias";
    REQUIRE(!parse_plan(v, n, 0, &p));
    v[CWD] = "/work-alias//";
    REQUIRE(parse_plan(v, n, 0, &p));
    char *saved = v[FILE_MASK];
    const char *special[] = {"/", "/proc/1", "/dev/shm", "/work/../proc/1", "/work//file"};
    for (size_t j = 0; j < sizeof special / sizeof *special; ++j) {
        v[FILE_MASK] = (char *)special[j];
        REQUIRE(!parse_plan(v, n, 0, &p));
    }
    v[FILE_MASK] = saved;
    REQUIRE(parse_plan(v, n, 0, &p));
}
static void leaf(void) {
    char *v[] = {"visjail", "--die-with-parent", "--unshare-pid", "--proc", "/proc",
                 "--dev", "/dev", "--leaf-no-tasks", "--unshare-net", "--remount-ro", "/",
                 "--chdir", "/work", "--", "/entry"};
    int n = sizeof v / sizeof *v;
    struct ns_plan p;
    REQUIRE(parse_plan(v, n, 0, &p));
    REQUIRE(!parse_plan(v, n, 1, &p));
    v[8] = "--new-session";
    REQUIRE(!parse_plan(v, n, 0, &p));
    v[8] = "--unshare-net";
    v[n - 1] = "entry";
    REQUIRE(!parse_plan(v, n, 0, &p));
}
int main(void) {
    leaf();
    char *late[] = {"visjail", "--die-with-parent", "--unshare-pid", "--proc", "/proc",
                    "--dev", "/dev", "--ro-bind", "/etc", "/etc", "--bind-try", "/usr", "/usr",
                    "--remount-ro", "/", "--chdir", "/", "--", "/bin/true", NULL};
    struct ns_plan layout;
    REQUIRE(!parse_plan(late, (int)(sizeof late / sizeof *late) - 1, 0, &layout));
    late[10] = "--ro-bind";
    REQUIRE(parse_plan(late, (int)(sizeof late / sizeof *late) - 1, 0, &layout));
    generated();
    char *v[] = {"visjail",
                 "--die-with-parent",
                 "--unshare-pid",
                 "--proc",
                 "/proc",
                 "--dev",
                 "/dev",
                 "--new-session",
                 "--ro-bind-try",
                 "/usr",
                 "/usr",
                 "--ro-bind",
                 "/exe",
                 "/exe",
                 "--bind-try",
                 "/work",
                 "/work",
                 "--symlink",
                 "/work",
                 "/link",
                 "--tmpfs",
                 "/work/hidden",
                 "--ro-bind-try",
                 "/dev/null",
                 "/work/file",
                 "--tmpfs",
                 "/work/hidden/sub",
                 "--unshare-net",
                 "--remount-ro",
                 "/work/hidden",
                 "--remount-ro",
                 "/work/hidden/sub",
                 "--remount-ro",
                 "/",
                 "--chdir",
                 "/work",
                 "--",
                 "bash",
                 "-lc",
                 "--bind-try",
                 NULL};
    struct ns_plan p = {0};
    const int n = sizeof v / sizeof *v - 1;
    REQUIRE(parse_plan(v, n, 0, &p) && p.offline && p.session && p.command == v + n - 3);
    REQUIRE(!parse_plan(v, n, 1, &p));
    for (int i = 0; i <= n - 3; i++)
        REQUIRE(!parse_plan(v, i, 0, &p));
    for (int i = 0; i < n - 5; i++) {
        char *save = v[i];
        v[i] = "/unsafe/../name";
        REQUIRE(!parse_plan(v, n, 0, &p));
        v[i] = save;
    }
    v[29] = "/work/hidden/sub";
    REQUIRE(!parse_plan(v, n, 0, &p));
    char *plain[] = {"visjail",
                     "--die-with-parent",
                     "--unshare-pid",
                     "--proc",
                     "/proc",
                     "--dev",
                     "/dev",
                     "--remount-ro",
                     "/",
                     "--chdir",
                     "/",
                     "--",
                     "/bin/true",
                     NULL};
    for (int bridge = 0; bridge < 2; bridge++)
        REQUIRE(parse_plan(plain, 13, bridge, &p) && !p.offline && !p.session && p.start == p.end);
    return 0;
}
