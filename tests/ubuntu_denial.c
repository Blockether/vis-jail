/* Private negative control for the pinned Ubuntu ARM64 diagnostic library. */
#define _XOPEN_SOURCE 700
#include "visjail.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL denial line %d\n", __LINE__); exit(1); } } while (0)

static void exact(int fd, const char *expected) {
    char buf[128];
    size_t left = strlen(expected);
    while (left) {
        int n = visjail_read(fd, buf, sizeof buf);
        CHECK(n > 0 && (size_t)n <= left && !memcmp(buf, expected, (size_t)n));
        expected += n;
        left -= (size_t)n;
    }
    CHECK(visjail_read(fd, buf, 1) == 0);
    CHECK(visjail_close(fd) == 0);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "marker"))
        return write(STDOUT_FILENO, "entered\n", 8) == 8 ? 0 : 2;
    CHECK(argc == 1 && getuid() != 0 && getuid() == geteuid());
    alarm(20);
    CHECK(visjail_abi_version() == VISJAIL_ABI_VERSION);
    char self[PATH_MAX], lib[PATH_MAX];
    CHECK(realpath(argv[0], self));
    const char *slash = strrchr(self, '/');
    CHECK(slash != NULL);
    int n = snprintf(lib, sizeof lib, "%.*s/libvisjail.so", (int)(slash - self), self);
    struct stat st;
    CHECK(n > 0 && (size_t)n < sizeof lib && !lstat(lib, &st) && S_ISREG(st.st_mode));
    const char *args[] = {"visjail", "--die-with-parent", "--unshare-pid",
        "--proc", "/proc", "--dev", "/dev", "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", self, self, "--ro-bind", lib, lib, "--unshare-net",
        "--remount-ro", "/", "--chdir", "/", "--", self, "marker"};
    char blob[PATH_MAX * 6], error[256];
    size_t used = 0;
    for (size_t i = 0; i < sizeof args / sizeof *args; i++) {
        size_t len = strlen(args[i]) + 1;
        CHECK(len <= sizeof blob - used);
        memcpy(blob + used, args[i], len);
        used += len;
    }
    int r[VISJAIL_RESULT_COUNT], status = -1;
    CHECK(!visjail_spawn(blob, (int)used, "", 1, "/", "", VISJAIL_CONFINED,
                         0, 0, 0, 0, r, error, sizeof error));
    CHECK(!visjail_close(r[1]));
    CHECK(visjail_wait(r[0], 0, &status) == 1);
    CHECK(status == 125);
    exact(r[2], "");
    /* Stage 10003 identifies the setgroups check independently of line numbers. */
    exact(r[3], "stage=0000010003 errno_hint=0000000013\n");
    puts("PASS Ubuntu setgroups refusal before guest entry");
    return 0;
}
