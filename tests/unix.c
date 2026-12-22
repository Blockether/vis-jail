#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#define _XOPEN_SOURCE 700
#if defined(VISJAIL_TEST_SWEEP_FAULTS)
#define _DARWIN_C_SOURCE
#endif
#include "visjail.h"

#if defined(VISJAIL_TEST_SWEEP_FAULTS)
#include <libproc.h>
#elif defined(__linux__)
#include <arpa/inet.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <termios.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static char self[PATH_MAX];
static char profile[512];
static const char *root;
static int proxy_port, inbound_port;

#if defined(VISJAIL_TEST_SWEEP_FAULTS)
static enum { SCAN_NATIVE, SCAN_SIZE_FAIL, SCAN_LIST_FAIL, SCAN_ALLOC_FAIL,
              SCAN_FULL_ONCE, SCAN_FULL } scan;
static int passes, previous_size;

void *
visjail_test_calloc(size_t count, size_t size)
{
  return scan == SCAN_ALLOC_FAIL ? NULL : calloc(count, size);
}

int
visjail_test_list_pids(void *buffer, int size)
{
  if (buffer == NULL)
    {
      passes++;
      if (scan == SCAN_SIZE_FAIL && passes > 1)
        return 0;
    }
  else
    {
      if (scan == SCAN_LIST_FAIL)
        return -1;
      if (previous_size != 0)
        CHECK(size > previous_size);
      if (scan == SCAN_FULL || scan == SCAN_FULL_ONCE)
        {
          previous_size = size;
          memset(buffer, 0, (size_t) size);
          if (scan == SCAN_FULL_ONCE)
            scan = SCAN_NATIVE;
          return size / (int) sizeof(pid_t);
        }
      previous_size = 0;
    }
  return proc_listallpids(buffer, size);
}

#endif

static void
add(char *blob, size_t cap, size_t *used, const char *arg)
{
  size_t len = strlen(arg) + 1;
  CHECK(*used + len <= cap);
  memcpy(blob + *used, arg, len);
  *used += len;
}

static int
spawn_fds(int r[4], int flags, const char *mode, const char *arg,
          const visjail_fd *fds, int count)
{
  char blob[PATH_MAX * 10], error[512] = {0};
  size_t used = 0;
#if defined(__linux__)
  if (flags & VISJAIL_CONFINED)
    {
      /* The test loader uses $ORIGIN. Expose only its verified sibling. */
      char library[PATH_MAX];
      struct stat st;
      const char *slash = strrchr(self, '/');
      CHECK(slash != NULL);
      int n = snprintf(library, sizeof library, "%.*s/libvisjail.so", (int)(slash - self), self);
      CHECK(n > 0 && (size_t)n < sizeof library);
      CHECK(lstat(library, &st) == 0 && S_ISREG(st.st_mode));
      const char *args[] = {"visjail", "--die-with-parent", "--unshare-pid",
        "--proc", "/proc", "--dev", "/dev", "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", self, self, "--ro-bind", library, library,
        "--ro-bind", root, root, "--tmpfs", root};
      for (size_t i = 0; i < sizeof args / sizeof *args; i++)
        add(blob, sizeof blob, &used, args[i]);
      if (!proxy_port && !inbound_port)
        add(blob, sizeof blob, &used, "--unshare-net");
      const char *end[] = {"--remount-ro", root, "--remount-ro", "/", "--chdir", "/", "--"};
      for (size_t i = 0; i < sizeof end / sizeof *end; i++)
        add(blob, sizeof blob, &used, end[i]);
    }
#endif
  add(blob, sizeof blob, &used, self);
  add(blob, sizeof blob, &used, mode);
  if (arg)
    add(blob, sizeof blob, &used, arg);
  if (fds || count)
    return visjail_spawn_v2(blob, (int) used, "", 1, "/", flags ? profile : NULL,
                            flags, 0, 0, proxy_port, inbound_port, NULL, 0,
                            fds, count, r, error, sizeof error);
  if (visjail_spawn(blob, (int) used, "", 1, "/", flags ? profile : NULL, flags,
      (flags & VISJAIL_PTY) ? 40 : 0, (flags & VISJAIL_PTY) ? 120 : 0, proxy_port, inbound_port,
      r, error, sizeof error) != 0)
    {
      fprintf(stderr, "spawn: %s\n", error);
      exit(1);
    }
  return 0;
}

static void
spawn(int r[4], int flags, const char *mode, const char *arg)
{
  CHECK(spawn_fds(r, flags, mode, arg, NULL, 0) == 0);
  CHECK(visjail_close(r[1]) == 0);
}

static int
launch(int r[4], const visjail_launch_op *ops, int count, int flags)
{
  char blob[PATH_MAX + 8], error[256];
  int length = snprintf(blob, sizeof blob, "%s%cops", self, 0);
  return visjail_spawn_v2(blob, length + 1, "", 1, "/", NULL, flags, 0, 0, 0, 0,
                          ops, count, NULL, 0, r, error, sizeof error);
}

static void
finish(int r[4], int expected)
{
  int status;
  char error[1024] = {0};
  CHECK(visjail_wait(r[0], 0, &status) == 1);
  CHECK(visjail_read(r[3], error, sizeof error - 1) >= 0);
  if (status != expected)
    fprintf(stderr, "exit=%d expected=%d stderr=%s\n", status, expected, error);
  CHECK(status == expected);
  CHECK(visjail_close(r[2]) == 0);
  CHECK(visjail_close(r[3]) == 0);
}

static void
test_launch_ops(void)
{
  int r[4];
  visjail_launch_op ops[] = {
    {VISJAIL_SETPGID, 0, 0, 0}, {VISJAIL_UMASK, 0, 0077, 0},
    {VISJAIL_SETRLIMIT, RLIMIT_CORE, 0, 0}, {VISJAIL_RESET_SIGNAL, SIGPIPE, 0, 0},
    {VISJAIL_NICE, 0, 19, 0}
  };
  visjail_launch_op bad[] = {
    {999, 0, 0, 0}, {VISJAIL_SETPGID, 1, 0, 0}, {VISJAIL_UMASK, 0, 01000, 0},
    {VISJAIL_SETRLIMIT, -1, 0, 0}, {VISJAIL_SETRLIMIT, RLIMIT_CORE, 2, 1},
    {VISJAIL_RESET_SIGNAL, SIGKILL, 0, 0}, {VISJAIL_NICE, 0, -1, 0}
  };
  for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
    CHECK(launch(r, &bad[i], 1, 0) < 0 && r[0] == -1);
  CHECK(launch(r, NULL, 1, 0) < 0);
  CHECK(launch(r, ops, VISJAIL_MAX_OPS + 1, 0) < 0);
  visjail_launch_op raise_limit[] = {
    {VISJAIL_SETRLIMIT, RLIMIT_CORE, 0, 0}, {VISJAIL_SETRLIMIT, RLIMIT_CORE, 1, 1}
  };
#ifdef __linux__
  char reason[256], expected[256], args[PATH_MAX + 8];
  int len = snprintf(args, sizeof args, "%s%cops", self, 0);
  snprintf(expected, sizeof expected, "Cannot prepare Linux child: %s", strerror(EPERM));
  CHECK(visjail_spawn_v2(args, len + 1, "", 1, "/", NULL, 0, 0, 0, 0, 0,
                         raise_limit, 2, NULL, 0, r, reason, sizeof reason) < 0);
  CHECK(r[0] == -1 && !strcmp(reason, expected));
#else
  CHECK(launch(r, raise_limit, 2, 0) < 0 && r[0] == -1);
#endif
  CHECK(launch(r, ops, 1, VISJAIL_PTY) < 0);
  void (*saved)(int) = signal(SIGPIPE, SIG_IGN);
  CHECK(saved != SIG_ERR && launch(r, ops, 5, 0) == 0);
  CHECK(signal(SIGPIPE, saved) != SIG_ERR);
  CHECK(visjail_close(r[1]) == 0);
  finish(r, 0);
}

static void
pass_fds(int flags)
{
  int r[4], pair[2], extra = open("/dev/null", O_RDONLY);
  char numbers[64];
  CHECK(extra >= 3 && pipe(pair) == 0);
  CHECK(fcntl(pair[0], F_SETFD, FD_CLOEXEC) == 0);
  visjail_fd maps[11] = {{pair[0], pair[1]}, {pair[1], pair[0]}, {extra, extra}};
  int hidden = open("/dev/null", O_RDONLY);
  CHECK(hidden >= 3);
  snprintf(numbers, sizeof numbers, "%d,%d,%d,%d", pair[1], pair[0], extra, hidden);
  /* Cover all eight pipe ends, including the readiness writer. */
  for (int i = 0; i < 8; i++)
    maps[i + 3] = (visjail_fd){extra, hidden + i + 1};
  CHECK(spawn_fds(r, flags, "mapped", numbers, maps, 11) == 0);
  CHECK(visjail_close(r[1]) == 0);
  finish(r, 0);
  CHECK(fcntl(pair[0], F_GETFD) == FD_CLOEXEC);
  CHECK(close(hidden) == 0);
  visjail_fd invalid[] = {{extra, 0}, {extra, 1}, {extra, 2}, {hidden, 3}, {-1, 3}};
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++)
    CHECK(spawn_fds(r, flags, "mapped", numbers, invalid + i, 1) < 0 && r[0] == -1);
  CHECK(spawn_fds(r, flags, "mapped", numbers, maps, VISJAIL_MAX_FDS + 1) < 0);
  maps[1].target_fd = maps[0].target_fd;
  CHECK(spawn_fds(r, flags, "mapped", numbers, maps, 2) < 0);
  CHECK(spawn_fds(r, flags, "mapped", numbers, NULL, 1) < 0);
  CHECK(spawn_fds(r, flags, "mapped", numbers, maps, -1) < 0);
  CHECK(close(pair[0]) == 0 && close(pair[1]) == 0 && close(extra) == 0);
}

static void
tree(int confined)
{
  int r[4];
  char byte;
  spawn(r, confined, "tree", NULL);
  CHECK(visjail_poll(r[2], 10000) == 1);
  CHECK(visjail_read(r[2], &byte, 1) == 1 && byte == 'R');
  CHECK(visjail_kill(r[0], SIGKILL) == 0);
  CHECK(visjail_poll(r[2], 10000) == 1);
  /* A descendant owns the writer. EOF proves the whole fixture stopped. */
  CHECK(visjail_read(r[2], &byte, 1) == 0);
  finish(r, 128 + SIGKILL);
}

static void
refuses_unsupported(void)
{
  const char argv[] = "unused";
  int result[4];
  char error[128];
#if defined(__APPLE__)
  CHECK(visjail_spawn(argv, sizeof argv, "", 1, "/", profile, VISJAIL_CONFINED,
                      0, 0, 1, 0, result, error, sizeof error) < 0);
  CHECK(strstr(error, "proxy_port") != NULL);
#else
  CHECK(visjail_spawn(argv, sizeof argv, "", 1, "/", "unused", VISJAIL_CONFINED,
                      0, 0, 0, 0, result, error, sizeof error) < 0);
  CHECK(strstr(error, "seatbelt_profile") != NULL);
#endif
}

#if defined(__linux__)
static double now_ms(void);

static void
mount_test_path(char out[PATH_MAX], const char *base, const char *leaf)
{
  int n = snprintf(out, PATH_MAX, "%s/%s", base, leaf);
  CHECK(n > 0 && n < PATH_MAX);
}

static void
mount_test_host_file(const char *path)
{
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0 && write(fd, "H", 1) == 1 && close(fd) == 0);
}

static void
mount_test_check_host_file(const char *path)
{
  struct stat st;
  char byte;
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
  CHECK(read(fd, &byte, 1) == 1 && byte == 'H' && close(fd) == 0);
}

static void
mount_test_check_null(const char *path)
{
  struct stat masked, null;
  char byte;
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0 && fstat(fd, &masked) == 0 && S_ISCHR(masked.st_mode));
  CHECK(stat("/dev/null", &null) == 0 && masked.st_rdev == null.st_rdev);
  CHECK(read(fd, &byte, 1) == 0 && close(fd) == 0);
}

static void
mount_test_check_link(const char *path, const char *target)
{
  char link[PATH_MAX];
  size_t len = strlen(target);
  ssize_t got = readlink(path, link, sizeof link);
  CHECK(got >= 0 && (size_t)got == len && memcmp(link, target, len) == 0);
}

static void
mount_test_check_readonly(const char *path)
{
  struct statvfs fs;
  CHECK(statvfs(path, &fs) == 0 && (fs.f_flag & ST_RDONLY));
}

static void
mount_test_check_no_create(const char *dir)
{
  char path[PATH_MAX];
  mount_test_path(path, dir, "never-created");
  CHECK(mkdir(path, 0700) < 0 && errno == EROFS);
}

static void
mount_test_check_dir(const char *path)
{
  char hidden[PATH_MAX];
  struct stat st;
  mount_test_check_readonly(path);
  mount_test_check_no_create(path);
  mount_test_path(hidden, path, "hidden");
  CHECK(lstat(hidden, &st) < 0 && errno == ENOENT);
}

static void
mount_test_check_bound_tree(const char *base)
{
  char source[PATH_MAX], dir[PATH_MAX], file[PATH_MAX];
  mount_test_path(source, base, "source");
  mount_test_path(dir, source, "deep");
  mount_test_check_readonly(source);
  mount_test_check_readonly(dir);
  mount_test_check_no_create(dir);
  mount_test_path(file, dir, "sentinel");
  mount_test_check_host_file(file);
  CHECK(open(file, O_WRONLY | O_NOFOLLOW) < 0 && errno == EROFS);
}

static void
mount_test_guest(const char *base, int merged, int guest_only)
{
  char path[PATH_MAX], cwd[PATH_MAX], second[PATH_MAX];
  mount_test_path(path, base, "mask-a");
  if (guest_only) {
    char expected[PATH_MAX];
    mount_test_path(expected, path, "guest-only");
    CHECK(getcwd(cwd, sizeof cwd) && !strcmp(cwd, expected));
    mount_test_check_null("marker");
    struct stat hidden;
    mount_test_check_dir("/covered");
    CHECK(lstat("/covered/link", &hidden) == -1 && errno == ENOENT);
    CHECK(!chdir(path));
  }
  CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, path) == 0);
  mount_test_check_dir(path);
  mount_test_path(second, base, "mask-b");
  mount_test_check_dir(second);
  mount_test_path(path, base, "dir-link");
  mount_test_check_link(path, second);
  mount_test_check_dir(path);
  mount_test_check_bound_tree(base);
  CHECK(access("/etc/passwd", F_OK) == -1 && errno == ENOENT);
  struct stat lib, referent;
  CHECK(!lstat("/lib", &lib));
  CHECK(access("/lib/vis-test-missing-entry", F_OK) == -1 && errno == ENOENT);
  CHECK((S_ISLNK(lib.st_mode) != 0) == merged);
  if (merged) {
    mount_test_check_link("/lib", "/usr/lib");
    CHECK(!stat("/lib", &lib) && !stat("/usr/lib", &referent));
    CHECK(lib.st_dev == referent.st_dev && lib.st_ino == referent.st_ino);
  }
  struct statvfs flags;
  const unsigned long need = ST_RDONLY | ST_NOSUID | ST_NODEV;
  CHECK(!statvfs("/lib", &flags) && (flags.f_flag & need) == need);
  CHECK(!statvfs("/usr", &flags) && (flags.f_flag & need) == need);

  /* Only the nested mountpoint is recreated, never the original files. */
  CHECK(!statvfs("nested", &flags) && (flags.f_flag & (need | ST_NOEXEC)) == (need | ST_NOEXEC));
  CHECK(access("nested/original", F_OK) == -1 && errno == ENOENT);
  mount_test_check_null("nested/file");
  mount_test_check_null("/missing-mask");

  /* An explicit file mask keeps the symlink and replaces its guest referent. */
  mount_test_path(path, base, "file-link");
  const char target[] = "file-target";
  mount_test_check_link(path, target);
  mount_test_check_null(path);
  mount_test_path(path, base, target);
  mount_test_check_null(path);
}

enum mount_test_mode { MOUNT_TEST_GUEST_CWD, MOUNT_TEST_ENTER, MOUNT_TEST_PLAIN, MOUNT_TEST_REVERSED, MOUNT_TEST_REFUSE, MOUNT_TEST_ABSENT, MOUNT_TEST_LINK_ABSENT };

static int
mount_test_launch(int r[4], const char *base, const char *first, const char *second,
                  const char *child, const char *file_link, const char *cwd,
                  enum mount_test_mode mode)
{
  const int reversed = mode == MOUNT_TEST_REVERSED;
  const int guest_only = mode == MOUNT_TEST_GUEST_CWD;
  char guest_marker[PATH_MAX];
  mount_test_path(guest_marker, first, "guest-only/marker");
  char library[PATH_MAX], blob[PATH_MAX * 20], error[512] = {0};
  struct stat st;
  size_t used = 0;
  const char *slash = strrchr(self, '/');
  CHECK(slash != NULL);
  int n = snprintf(library, sizeof library, "%.*s/libvisjail.so", (int)(slash - self), self);
  CHECK(n > 0 && (size_t)n < sizeof library);
  CHECK(lstat(library, &st) == 0 && S_ISREG(st.st_mode));
  char source[PATH_MAX], nested_write[PATH_MAX], restricted[PATH_MAX];
  mount_test_path(source, base, "source");
  mount_test_path(nested_write, source, "deep");
  char missing[PATH_MAX], hidden[PATH_MAX], intermediate[PATH_MAX];
  mount_test_path(missing, source, "absent");
  mount_test_path(hidden, first, "hidden");
  mount_test_path(intermediate, first, "nested");
  mount_test_path(restricted, base, "restricted");
  CHECK(!lstat("/lib", &st));
  const char *args[] = {"visjail", "--die-with-parent", "--unshare-pid",
    "--proc", "/proc", "--dev", "/dev", "--ro-bind", "/usr", "/usr",
    "--ro-bind-try", "/lib64", "/lib64",
    mode == MOUNT_TEST_PLAIN && S_ISLNK(st.st_mode) ? "--symlink" : "--ro-bind-try",
    mode == MOUNT_TEST_PLAIN && S_ISLNK(st.st_mode) ? "/usr/lib" : "/lib", "/lib",
    "--ro-bind", self, self, "--ro-bind", library, library,
    "--ro-bind", base, base,
    "--bind-try", source, source, "--bind-try", nested_write, nested_write,
    "--symlink", base, "/readonly-alias", "--symlink", source, "/write-alias",

    "--deny-write", "/readonly-alias/never-created",
    "--deny-write", mode == MOUNT_TEST_ABSENT ? missing :
                    mode == MOUNT_TEST_LINK_ABSENT ? "/write-alias/absent" :
                    mode == MOUNT_TEST_PLAIN ? source : restricted,
    "--deny-write", "/missing-mask", "--ro-bind-try", "/dev/null", "/missing-mask",
    "--deny-write", hidden, "--deny-write", intermediate, "--deny-write", file_link,
    "--deny-write", "/lib/os-release", "--deny-write", "/usr/lib",
    "--deny-write", first, "--deny-write", file_link,
    "--deny-write", "/etc/passwd", "--deny-write", "/lib/vis-test-missing-entry",
    "--ro-bind-try", "/dev/null", child,
    "--tmpfs", intermediate, "--tmpfs", first, "--tmpfs", second,
    "--ro-bind-try", "/dev/null", child, "--tmpfs", intermediate,
    "--deny-write", second, "--deny-write", mode == MOUNT_TEST_PLAIN ? base : first,
    "--ro-bind-try", "/dev/null", child, "--ro-bind-try", "/dev/null", file_link,
    "--ro-bind-try", "/dev/null", file_link,
    "--ro-bind-try", "/dev/null", guest_marker,
    "--unshare-net", "--remount-ro", intermediate, "--remount-ro", reversed ? second : first,
    "--remount-ro", reversed ? first : second, "--remount-ro", intermediate, "--remount-ro", "/",
    "--chdir", cwd, "--", self, guest_only ? "guest-cwd" : "mount-regression", base, S_ISLNK(st.st_mode) ? "merged" : "plain"};
  for (size_t i = 0; i < sizeof args / sizeof *args; i++) {
    if (guest_only && i && !strcmp(args[i - 1], "/write-alias")) {
      CHECK(!strcmp(args[i], "--deny-write"));
      const char *mask[] = {"--symlink", source, "/covered/link",
                            "--deny-write", "/covered/link/missing", "--tmpfs", "/covered"};
      for (size_t j = 0; j < sizeof mask / sizeof *mask; j++)
        add(blob, sizeof blob, &used, mask[j]);
    }
    if (guest_only && i && !strcmp(args[i - 1], "--unshare-net")) {
      add(blob, sizeof blob, &used, "--remount-ro");
      add(blob, sizeof blob, &used, "/covered");
    }
    add(blob, sizeof blob, &used, args[i]);
  }
  int marker[2];
  CHECK(pipe(marker) == 0);
  visjail_fd map = {marker[1], 3};
  int result = visjail_spawn_v2(blob, (int)used, "", 1, cwd, NULL, VISJAIL_CONFINED,
                               0, 0, 0, 0, NULL, 0, &map, 1, r, error, sizeof error);
  CHECK(!close(marker[1]));
  if (!reversed) {
    if (result != 0) fprintf(stderr, "mount regression spawn: %s\n", error);
    CHECK(result == 0);
  }
  char entry;
  struct pollfd event = {marker[0], POLLIN, 0};
  if (guest_only || mode == MOUNT_TEST_ENTER || mode == MOUNT_TEST_PLAIN) {
    CHECK(poll(&event, 1, 5000) == 1);
    CHECK(read(marker[0], &entry, 1) == 1 && entry == 'M');
  }
  CHECK(poll(&event, 1, 5000) == 1);
  CHECK(read(marker[0], &entry, 1) == 0 && !close(marker[0]));
  if (reversed) CHECK(result < 0 && !strcmp(error, "invalid namespace plan"));

  return result;
}

static void
mount_test_failure(int r[4], const char *expected)
{
  int status;
  char reason[96] = {0};
  size_t used = 0;
  CHECK(!visjail_close(r[1]));
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == 125);
  for (;;) {
    CHECK(used < sizeof reason - 1);
    int got = visjail_read(r[3], reason + used, (int)(sizeof reason - 1 - used));
    CHECK(got >= 0);
    if (!got) break;
    used += (size_t)got;
  }
  CHECK(used == strlen(expected) && !memcmp(reason, expected, used));
  CHECK(!visjail_close(r[2]) && !visjail_close(r[3]));
}

/* Without /lib the dynamic guest may not start. Require the exact cwd
   refusal *after* verifying /usr identity and ro,nodev,nosuid, before exec. */
static void mount_usr_only(int deny)
{
  const char *args[] = {"visjail", "--die-with-parent", "--unshare-pid",
    "--proc", "/proc", "--dev", "/dev", "--ro-bind", "/usr", "/usr",
    "--deny-write", "/usr", "--unshare-net", "--remount-ro", "/", "--chdir", "/missing-cwd", "--", "/never"};
  char blob[4096], error[512] = {0};
  size_t used = 0;
  int r[4];
  for (size_t i = 0; i < sizeof args / sizeof *args; ++i) {
    if (deny >= 2 && i == 7) {
      add(blob, sizeof blob, &used, "--ro-bind");
      add(blob, sizeof blob, &used, "/etc");
      add(blob, sizeof blob, &used, "/etc");
      if (deny == 3) { i += 2; continue; }
    }
    if (deny != 1 && !strcmp(args[i], "--deny-write")) { ++i; continue; }
    add(blob, sizeof blob, &used, args[i]);
  }
  CHECK(!visjail_spawn(blob, (int)used, "", 1, "/dev/null/not-a-host-dir", NULL, VISJAIL_CONFINED,
                       0, 0, 0, 0, r, error, sizeof error));
  mount_test_failure(r, "stage=0000010001 errno_hint=0000000002\n");
}

static void
mount_test_regressions(void)
{
  mount_usr_only(0);
  mount_usr_only(1);
  mount_usr_only(2); /* late */
  mount_usr_only(3); /* absent */
  char base[PATH_MAX], first[PATH_MAX], second[PATH_MAX], nested[PATH_MAX], child[PATH_MAX];
  char first_hidden[PATH_MAX], second_hidden[PATH_MAX], file_link[PATH_MAX], target[PATH_MAX];
  char cwd_link[PATH_MAX], cwd[PATH_MAX], dir_link[PATH_MAX];
  char source[PATH_MAX], deep[PATH_MAX], sentinel[PATH_MAX];
  int r[4];
  mount_test_path(base, root, "mount-regression-XXXXXX");
  CHECK(mkdtemp(base) != NULL);
  mount_test_path(first, base, "mask-a");
  mount_test_path(second, base, "mask-b");
  mount_test_path(nested, first, "nested");
  mount_test_path(child, nested, "file");
  char original[PATH_MAX];
  mount_test_path(original, nested, "original");
  mount_test_path(first_hidden, first, "hidden");
  mount_test_path(second_hidden, second, "hidden");
  mount_test_path(file_link, base, "file-link");
  mount_test_path(target, base, "file-target");
  mount_test_path(cwd_link, base, "work");
  mount_test_path(cwd, base, "work/");
  mount_test_path(dir_link, base, "dir-link");
  mount_test_path(source, base, "source");
  mount_test_path(deep, source, "deep");
  mount_test_path(sentinel, deep, "sentinel");
  CHECK(mkdir(first, 0700) == 0 && mkdir(second, 0700) == 0 && mkdir(nested, 0700) == 0);
  CHECK(mkdir(source, 0700) == 0 && mkdir(deep, 0700) == 0);
  mount_test_host_file(child);
  mount_test_host_file(original);
  mount_test_host_file(first_hidden);
  mount_test_host_file(second_hidden);
  mount_test_host_file(target);
  mount_test_host_file(sentinel);
  CHECK(symlink("file-target", file_link) == 0 && symlink("mask-a", cwd_link) == 0);
  CHECK(symlink(second, dir_link) == 0);
  char restricted[PATH_MAX];
  mount_test_path(restricted, base, "restricted");
  CHECK(!symlink("source", restricted));

  /* Lock masks in tmpfs order, then lock /. Use the mask operand for both ops. */
  CHECK(mount_test_launch(r, base, first, dir_link, child, file_link, cwd, MOUNT_TEST_ENTER) == 0);
  CHECK(visjail_close(r[1]) == 0);
  finish(r, 0);
  char guest[PATH_MAX];
  struct stat host;
  mount_test_path(guest, first, "guest-only");
  CHECK(lstat(guest, &host) < 0 && errno == ENOENT);
  CHECK(!mount_test_launch(r, base, first, dir_link, child, file_link, guest, MOUNT_TEST_GUEST_CWD));
  CHECK(!visjail_close(r[1]));
  finish(r, 0);
  CHECK(lstat(guest, &host) < 0 && errno == ENOENT);
  CHECK(!mount_test_launch(r, base, first, dir_link, child, file_link, cwd, MOUNT_TEST_PLAIN));
  CHECK(!visjail_close(r[1]));
  finish(r, 0);
  CHECK(mount_test_launch(r, base, first, dir_link, child, file_link, cwd, MOUNT_TEST_REVERSED) < 0
        && r[0] == -1);

  CHECK(!mount_test_launch(r, base, first, dir_link, child, file_link, cwd, MOUNT_TEST_ABSENT));
  mount_test_failure(r, "stage=0000010004 errno_hint=0000000013\n");
  CHECK(!mount_test_launch(r, base, first, dir_link, child, file_link, cwd, MOUNT_TEST_LINK_ABSENT));
  mount_test_failure(r, "stage=0000010004 errno_hint=0000000013\n");
  char absent[PATH_MAX];
  mount_test_path(absent, second, "hidden-directory");
  CHECK(!mkdir(absent, 0700));
  CHECK(!mount_test_launch(r, base, first, dir_link, child, file_link, absent, MOUNT_TEST_REFUSE));
  mount_test_failure(r, "stage=0000010001 errno_hint=0000000002\n");
  CHECK(!rmdir(absent));

  /* Keep the same plan and alias operand. Only change the fixture link target. */
  const char *protected[] = {"/proc", "/dev"};
  CHECK(!unlink(dir_link));
  for (size_t i = 0; i < sizeof protected / sizeof *protected; i++) {
    CHECK(!symlink(protected[i], dir_link));
    CHECK(!mount_test_launch(r, base, first, dir_link, child, file_link, cwd, MOUNT_TEST_REFUSE));
    mount_test_failure(r, "stage=0000010002 errno_hint=0000000001\n");
    mount_test_check_link(dir_link, protected[i]);
    CHECK(!unlink(dir_link));
  }

  mount_test_check_host_file(child);
  mount_test_check_host_file(first_hidden);
  mount_test_check_host_file(second_hidden);
  mount_test_check_host_file(target);
  mount_test_check_host_file(sentinel);
  int fd = open(sentinel, O_WRONLY | O_NOFOLLOW);
  CHECK(fd >= 0 && !close(fd));
  CHECK(!unlink(restricted));
  CHECK(!unlink(sentinel) && !rmdir(deep) && !rmdir(source));
  CHECK(!unlink(original));
  CHECK(unlink(child) == 0 && unlink(first_hidden) == 0 && unlink(second_hidden) == 0);
  CHECK(unlink(file_link) == 0 && unlink(target) == 0 && unlink(cwd_link) == 0);
  CHECK(rmdir(nested) == 0 && rmdir(first) == 0 && rmdir(second) == 0 && rmdir(base) == 0);
  puts("PASS mount ordering, symlink masks, nested write denial and protected destinations");
}

static struct sockaddr_in
loopback(int port)
{
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons((unsigned short)port);
  return addr;
}

static int
listener(int *port)
{
  struct sockaddr_in addr = loopback(*port);
  socklen_t len = sizeof addr;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(bind(fd, (struct sockaddr *)&addr, len) == 0 && listen(fd, 1) == 0);
  CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
  *port = ntohs(addr.sin_port);
  return fd;
}

static int
connect_local(int port)
{
  struct sockaddr_in addr = loopback(port);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
  return fd;
}

static void
bridge_guest(const char *ports)
{
  int outbound, inbound;
  char byte;
  alarm(15);
  CHECK(sscanf(ports, "%d:%d", &outbound, &inbound) == 2);
  CHECK(read(42, &byte, 1) == 0);
  int server = listener(&inbound);
  CHECK(write(STDOUT_FILENO, "R", 1) == 1);
  int peer = connect_local(outbound);
  CHECK(write(peer, "O", 1) == 1 && close(peer) == 0);
  peer = accept(server, NULL, NULL);
  CHECK(peer >= 0 && read(peer, &byte, 1) == 1 && byte == 'I');
  CHECK(close(peer) == 0 && close(server) == 0);
}

static void
bridge(void)
{
  char byte, ports[32];
  int r[4], server = listener(&proxy_port), reserved = listener(&inbound_port);
  CHECK(snprintf(ports, sizeof ports, "%d:%d", proxy_port, inbound_port) < (int)sizeof ports);
  CHECK(close(reserved) == 0);
  visjail_fd map = {open("/dev/null", O_RDONLY), 42};
  CHECK(map.source_fd >= 3);
  CHECK(spawn_fds(r, VISJAIL_CONFINED, "bridge", ports, &map, 1) == 0);
  CHECK(close(map.source_fd) == 0 && visjail_close(r[1]) == 0);
  CHECK(visjail_poll(r[2], 10000) == 1 && visjail_read(r[2], &byte, 1) == 1 && byte == 'R');
  CHECK(visjail_poll(server, 10000) == 1);
  int peer = accept(server, NULL, NULL);
  CHECK(peer >= 0 && visjail_poll(peer, 10000) == 1 && read(peer, &byte, 1) == 1 && byte == 'O');
  CHECK(close(peer) == 0 && close(server) == 0);
  peer = connect_local(inbound_port);
  CHECK(write(peer, "I", 1) == 1 && close(peer) == 0);
  finish(r, 0);
  proxy_port = inbound_port = 0;
  puts("PASS Linux loopback bridge");
}

static void
expect_byte(int fd, char expected)
{
  char byte;
  CHECK(visjail_poll(fd, 5000) == 1);
  CHECK(visjail_read(fd, &byte, 1) == 1 && byte == expected);
}

static void
expect_eof(int fd)
{
  char byte;
  CHECK(visjail_poll(fd, 5000) == 1);
  CHECK(visjail_read(fd, &byte, 1) == 0);
}

enum { DRAIN_BYTES = 128 * 1024, PRESSURE_BYTES = 32 * 1024 * 1024 };

static int
socket_ready(int fd, short events, double deadline)
{
  struct pollfd p = {fd, events, 0};
  for (;;)
    {
      double left = deadline - now_ms();
      if (left <= 0)
        return 0;
      int n = poll(&p, 1, (int)left + 1);
      if (n < 0 && errno == EINTR)
        continue;
      CHECK(n >= 0 && !(p.revents & (POLLERR | POLLNVAL)));
      return n != 0;
    }
}

static unsigned char
payload_byte(size_t offset)
{
  return (unsigned char)((offset ^ (offset >> 8) ^ (offset >> 16) ^ (offset >> 24)) & 255U);
}

/* While stall is true the far end is not reading. Prove sustained pressure,
   not just an EAGAIN from the sender's initially small local send buffer. */
static size_t
send_payload(int fd, size_t offset, size_t total, int stall)
{
  unsigned char buffer[8192];
  double deadline = now_ms() + 8000;
  while (offset < total)
    {
      CHECK(now_ms() < deadline);
      size_t count = total - offset;
      if (count > sizeof buffer)
        count = sizeof buffer;
      for (size_t i = 0; i < count; i++)
        buffer[i] = payload_byte(offset + i);
      ssize_t n = send(fd, buffer, count, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0)
        offset += (size_t)n;
      else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
          double until = now_ms() + 200;
          if (until > deadline || !stall)
            until = deadline;
          if (!socket_ready(fd, POLLOUT, until))
            {
              CHECK(stall && until < deadline && offset > 0);
              return offset;
            }
        }
      else
        CHECK(n < 0 && errno == EINTR);
    }
  CHECK(!stall);
  return offset;
}

static size_t
recv_some(int fd, unsigned char *buffer, size_t cap, double deadline)
{
  for (;;)
    {
      CHECK(socket_ready(fd, POLLIN, deadline));
      ssize_t n = recv(fd, buffer, cap, MSG_DONTWAIT);
      if (n >= 0)
        return (size_t)n;
      CHECK(errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
}

static void
receive_payload_and_fin(int fd, size_t total)
{
  unsigned char buffer[8192];
  double deadline = now_ms() + 8000;
  size_t offset = 0;
  while (offset < total)
    {
      size_t n = recv_some(fd, buffer, sizeof buffer, deadline);
      CHECK(n > 0 && n <= total - offset);
      for (size_t i = 0; i < n; i++)
        CHECK(buffer[i] == payload_byte(offset + i));
      offset += n;
    }
  /* The same absolute deadline bounds the drain and the final EOF. */
  CHECK(recv_some(fd, buffer, sizeof buffer, deadline) == 0);
}

static void
bridge_drain_guest(const char *arg, int pressure)
{
  size_t total = pressure ? PRESSURE_BYTES : DRAIN_BYTES;
  int fd = connect_local(atoi(arg));
  size_t sent = 0;
  if (pressure)
    {
      int small = 32768;
      CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0);
      sent = send_payload(fd, 0, total, 1);
      CHECK(write(STDOUT_FILENO, "B", 1) == 1);
      int control = connect_local(atoi(arg));
      CHECK(send(control, "Q", 1, MSG_NOSIGNAL) == 1);
      expect_byte(control, 'A');
      CHECK(write(STDOUT_FILENO, "R", 1) == 1);
      CHECK(close(control) == 0);
    }
  CHECK(send_payload(fd, sent, total, 0) == total);
  CHECK(shutdown(fd, SHUT_WR) == 0);
  /* The peer only replies after observing our FIN and every payload byte. */
  expect_byte(fd, 'F');
  expect_eof(fd);
  CHECK(close(fd) == 0);
}

static void
bridge_drain(int pressure)
{
  char port[16];
  int r[4], server = listener(&proxy_port);
  if (pressure)
    {
      int small = 65536;
      /* Set this before the handshake so accepted streams inherit the cap. */
      CHECK(setsockopt(server, SOL_SOCKET, SO_RCVBUF, &small, sizeof small) == 0);
    }
  int n = snprintf(port, sizeof port, "%d", proxy_port);
  CHECK(n > 0 && (size_t)n < sizeof port);
  spawn(r, VISJAIL_CONFINED, pressure ? "bridge-backpressure" : "bridge-drain", port);
  CHECK(visjail_poll(server, 5000) == 1);
  int peer = accept(server, NULL, NULL);
  CHECK(peer >= 0);
  if (pressure)
    {
      char marker;
      CHECK(visjail_poll(r[2], 9000) == 1 &&
            visjail_read(r[2], &marker, 1) == 1 && marker == 'B');
      /* Service a second connection before reading any bytes from peer. */
      CHECK(visjail_poll(server, 5000) == 1);
      int control = accept(server, NULL, NULL);
      CHECK(control >= 0);
      expect_byte(control, 'Q');
      CHECK(send(control, "A", 1, MSG_NOSIGNAL) == 1 && close(control) == 0);
      CHECK(visjail_poll(r[2], 5000) == 1 &&
            visjail_read(r[2], &marker, 1) == 1 && marker == 'R');
    }
  receive_payload_and_fin(peer, pressure ? PRESSURE_BYTES : DRAIN_BYTES);
  CHECK(send(peer, "F", 1, MSG_NOSIGNAL) == 1 && shutdown(peer, SHUT_WR) == 0);
  expect_eof(r[2]);
  expect_eof(r[3]);
  finish(r, 0);
  CHECK(close(peer) == 0 && close(server) == 0);
  proxy_port = 0;
  puts(pressure ? "PASS bridge backpressure and concurrent connection" :
                  "PASS bridge half-close and bounded drain");
}

static void
leaf_start(int r[VISJAIL_RESULT_COUNT])
{
  char blob[PATH_MAX * 10], library[PATH_MAX], why[512] = {0};
  size_t used = 0;
  const char *slash = strrchr(self, '/');
  CHECK(slash != NULL);
  int n = snprintf(library, sizeof library, "%.*s/libvisjail.so", (int)(slash - self), self);
  CHECK(n > 0 && (size_t)n < sizeof library);
  const char *args[] = {"visjail", "--die-with-parent", "--unshare-pid",
    "--proc", "/proc", "--dev", "/dev", "--leaf-no-tasks",
    "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/lib", "/lib",
    "--ro-bind-try", "/lib64", "/lib64", "--ro-bind", self, self,
    "--ro-bind", library, library, "--unshare-net", "--remount-ro", "/",
    "--chdir", "/", "--", self};
  for (size_t i = 0; i < sizeof args / sizeof *args; ++i)
    add(blob, sizeof blob, &used, args[i]);
  int rc = visjail_spawn_v2(blob, (int)used, "", 1, "/", NULL,
                            VISJAIL_CONFINED | VISJAIL_LEAF_NO_TASKS, 0, 0, 0, 0,
                            NULL, 0, NULL, 0, r, why, sizeof why);
  if (rc) fprintf(stderr, "leaf: %s\n", why);
  CHECK(rc == 0);
}

/* Both guests must be able to own the same keys while the host holds them. */
static void
ipc_guest(void)
{
  key_t key;
  CHECK(read(STDIN_FILENO, &key, sizeof key) == sizeof key && key != IPC_PRIVATE);
  CHECK(msgget(key, 0) == -1 && errno == ENOENT);
  CHECK(semget(key, 0, 0) == -1 && errno == ENOENT);
  CHECK(shmget(key, 0, 0) == -1 && errno == ENOENT);
  int flags = IPC_CREAT | IPC_EXCL | 0600;
  CHECK(msgget(key, flags) >= 0);
  CHECK(semget(key, 1, flags) >= 0);
  CHECK(shmget(key, 1, flags) >= 0);
  CHECK(write(STDOUT_FILENO, "R", 1) == 1);
  char byte;
  CHECK(read(STDIN_FILENO, &byte, 1) == 0);
}

static void
private_ipc(void)
{
  int leaf[VISJAIL_RESULT_COUNT], session[VISJAIL_RESULT_COUNT];
  leaf_start(leaf);
  CHECK(!spawn_fds(session, VISJAIL_CONFINED, "ipc", NULL, NULL, 0));
  key_t key = ftok(root, 'V');
  CHECK(key != (key_t)-1 && key != IPC_PRIVATE);
  int flags = IPC_CREAT | IPC_EXCL | 0600;
  int queue = msgget(key, flags);
  int sem = semget(key, 1, flags);
  int shm = shmget(key, 1, flags);
  int ready = 0;
  if (queue >= 0 && sem >= 0 && shm >= 0) {
    int *jobs[] = {leaf, session};
    for (int i = 0; i < 2; ++i) {
      char byte;
      if (visjail_write(jobs[i][1], &key, sizeof key) == sizeof key &&
          visjail_poll(jobs[i][2], 5000) == 1 &&
          visjail_read(jobs[i][2], &byte, 1) == 1 && byte == 'R')
        ++ready;
    }
  }
  if (queue >= 0) CHECK(!msgctl(queue, IPC_RMID, NULL));
  if (sem >= 0) CHECK(!semctl(sem, 0, IPC_RMID));
  if (shm >= 0) CHECK(!shmctl(shm, IPC_RMID, NULL));
  CHECK(!visjail_close(leaf[1]) && !visjail_close(session[1]));
  finish(leaf, 0);
  finish(session, 0);
  CHECK(ready == 2);
  puts("PASS private System V IPC across host, namespace leaf and session");
}

static void
leaf_refusals(void)
{
  const char argv[] = "visjail\0--die-with-parent\0--unshare-pid\0--proc\0/proc\0--dev\0/dev\0"
                      "--leaf-no-tasks\0--unshare-net\0--remount-ro\0/\0--chdir\0/\0--\0/bin/true";
  CHECK(strstr(visjail_capabilities(), "\"namespace_leaf_no_tasks\"") != NULL);
  for (int mode = 0; mode < 4; ++mode) {
    int r[VISJAIL_RESULT_COUNT];
    char why[256] = {0};
    int flags = VISJAIL_CONFINED | VISJAIL_LEAF_NO_TASKS;
    int rc = mode == 0
      ? visjail_spawn(argv, sizeof argv, "", 1, "/", NULL, flags, 0, 0, 0, 0,
                      r, why, sizeof why)
      : visjail_spawn_v2(argv, sizeof argv, mode == 3 ? "X=Y" : "", mode == 3 ? 4 : 1,
                         "/", mode == 1 ? "landlock:off\n" : NULL,
                         mode == 2 ? VISJAIL_CONFINED : flags, 0, 0, 0, 0,
                         NULL, 0, NULL, 0, r, why, sizeof why);
    CHECK(rc != 0 && why[0]);
    for (int i = 0; i < VISJAIL_RESULT_COUNT; ++i) CHECK(r[i] == -1);
  }
}

static void
mapping_policy(void)
{
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!prctl(PR_SET_DUMPABLE, 0, 0, 0, 0));
    for (int mode = 0; mode < 4; ++mode) {
      int port = mode == 1;
      int flags = mode == 2 ? 0 : VISJAIL_CONFINED;
      const char *profile = mode == 3 ? "landlock:off\n" : NULL;
      int r[4];
      char why[256] = {0};
      CHECK(visjail_spawn("visjail", 8, "", 1, "/", profile, flags,
                          0, 0, port, 0, r, why, sizeof why) != 0);
      for (int j = 0; j < VISJAIL_RESULT_COUNT; ++j) CHECK(r[j] == -1);
      CHECK(!strcmp(why, "Linux setup unavailable under caller dump policy"));
      CHECK(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0);
      CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    }
    int report[2], slots[VISJAIL_RESULT_COUNT];
    CHECK(pipe(report) == 0);
    visjail_fd map = {report[1], 3};
    char error[256] = {0};
    CHECK(visjail_spawn_v2("visjail", 8, "", 1, "/", NULL,
                           VISJAIL_CONFINED | VISJAIL_BACKGROUND, 0, 0, 0, 0,
                           NULL, 0, &map, 1, slots, error, sizeof error) != 0);
    CHECK(!strcmp(error, "Linux setup unavailable under caller dump policy"));
    for (int j = 0; j < VISJAIL_RESULT_COUNT; ++j) CHECK(slots[j] == -1);
    CHECK(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0);
    CHECK(!close(report[0]) && !close(report[1]));
    CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}

static void
background_lifetime(int detached)
{
  const double deadline = now_ms() + 7000; /* Before the 12s guest watchdog. */
  int status, r[4], report[2];
  CHECK(pipe(report) == 0);
  for (int i = 0; i < 2; i++) CHECK(!fcntl(report[i], F_SETFD, FD_CLOEXEC));
  visjail_fd map = {report[1], 3};
  CHECK(!spawn_fds(r, VISJAIL_CONFINED | VISJAIL_BACKGROUND, detached ? "background-detach" : "background-parent", NULL, &map, 1));
  CHECK(!close(report[1]));
  CHECK(read(report[0], &status, sizeof status) == sizeof status);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 31);
  char end;
  CHECK(read(report[0], &end, 1) == 0 && !close(report[0]));
  CHECK(visjail_wait(r[0], 1, NULL) == 0);
  CHECK(visjail_write(r[1], "Q", 1) == 1);
  expect_byte(r[2], 'A');
  CHECK(!visjail_kill(r[0], SIGKILL));
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == 137);
  expect_eof(r[2]);
  expect_eof(r[3]);
  CHECK(now_ms() < deadline);
  for (int i = 1; i < 4; i++) CHECK(!visjail_close(r[i]));
  puts("PASS background principal status, live descendant and managed stop");
}

static void
signal_contract(int bridge)
{
  int r[4], server = bridge ? listener(&proxy_port) : -1;
  struct sigaction ignore = {.sa_handler = SIG_IGN}, saved;
  sigset_t block, before;
  CHECK(!sigemptyset(&ignore.sa_mask) && !sigemptyset(&block));
  CHECK(!sigprocmask(SIG_SETMASK, NULL, &before));
  block = before;
  CHECK(!sigaddset(&block, SIGTERM) && !sigdelset(&block, SIGINT));
  CHECK(!sigdelset(&block, SIGWINCH) && !sigprocmask(SIG_SETMASK, &block, NULL));
  struct sigaction current;
  CHECK(!sigaction(SIGCHLD, NULL, &current) && current.sa_handler == SIG_DFL &&
        !(current.sa_flags & SA_NOCLDWAIT));
  CHECK(!sigaction(SIGUSR1, &ignore, &saved));
  CHECK(!spawn_fds(r, VISJAIL_CONFINED, "signal-contract", NULL, NULL, 0));
  CHECK(!sigaction(SIGUSR1, &saved, NULL));
  CHECK(!sigprocmask(SIG_SETMASK, &before, NULL));
  CHECK(visjail_write(r[1], "S", 1) == 1 && !visjail_close(r[1]));
  expect_byte(r[2], 'Y');
  finish(r, 0);
  if (bridge) CHECK(!close(server));
  proxy_port = 0;
}

static void
inbound_late(void)
{
  int r[4], reserved = listener(&inbound_port);
  char port[16];
  CHECK(!close(reserved));
  CHECK(snprintf(port, sizeof port, "%d", inbound_port) > 0);
  CHECK(!spawn_fds(r, VISJAIL_CONFINED, "inbound-late", port, NULL, 0));
  expect_byte(r[2], 'R');
  int peer = connect_local(inbound_port);
  CHECK(visjail_write(r[1], "L", 1) == 1);
  CHECK(send_payload(peer, 0, DRAIN_BYTES, 0) == DRAIN_BYTES);
  CHECK(!shutdown(peer, SHUT_WR));
  expect_byte(peer, 'F');
  expect_eof(peer);
  CHECK(visjail_write(r[1], "D", 1) == 1 && !visjail_close(r[1]));
  CHECK(!close(peer));
  finish(r, 0);
  inbound_port = 0;
}

static void
stdio_roundtrip_guest(void)
{
  expect_byte(STDIN_FILENO, 'I');
  expect_eof(STDIN_FILENO);
  CHECK(write(STDOUT_FILENO, "O", 1) == 1);
  CHECK(write(STDERR_FILENO, "E", 1) == 1);
}

static void
closed_stdio_case(int mask, int flags)
{
  int r[4];
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0)
    {
      alarm(12);
      for (int i = 0; i < 3; i++)
        if (mask & (1 << i))
          CHECK(close(i) == 0);
      CHECK(spawn_fds(r, flags, "stdio-roundtrip", NULL, NULL, 0) == 0);
      CHECK(r[0] > 0 && r[1] >= 3 && r[2] >= 3 && r[3] >= 3);
      CHECK(r[1] != r[2] && r[1] != r[3] && r[2] != r[3]);
      for (int i = 0; i < 3; i++)
        if (mask & (1 << i))
          CHECK(fcntl(i, F_GETFD) < 0 && errno == EBADF);
      CHECK(visjail_write(r[1], "I", 1) == 1 && visjail_close(r[1]) == 0);
      expect_byte(r[2], 'O');
      expect_byte(r[3], 'E');
      expect_eof(r[2]);
      expect_eof(r[3]);
      finish(r, 0);
      _exit(0);
    }
  pid_t waited;
  int status;
  do waited = waitpid(child, &status, 0); while (waited < 0 && errno == EINTR);
  if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    fprintf(stderr, "closed stdio: mask=%d flags=%d bridge=%d\n", mask, flags, proxy_port != 0);
  CHECK(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void
closed_stdio(void)
{
  const int masks[] = {1, 2, 4, 7};
  for (size_t i = 0; i < sizeof masks / sizeof *masks; i++)
    closed_stdio_case(masks[i], 0);
  closed_stdio_case(7, VISJAIL_CONFINED);
  int server = listener(&proxy_port);
  closed_stdio_case(7, VISJAIL_CONFINED);
  CHECK(close(server) == 0);
  proxy_port = 0;
  puts("PASS launcher with closed standard descriptors");
}

static void
await_release(int fd)
{
  char byte;
  CHECK(read(fd, &byte, 1) == 1 && byte == 'G');
}

static void
stdio_eof_guest(void)
{
  char byte;
  CHECK(read(STDIN_FILENO, &byte, 1) == 0);
  CHECK(write(STDOUT_FILENO, "O", 1) == 1);
  CHECK(write(STDERR_FILENO, "E", 1) == 1);
  CHECK(close(STDIN_FILENO) == 0 && close(STDOUT_FILENO) == 0 && close(STDERR_FILENO) == 0);
  await_release(42);
}

static void
bridge_stdio_eof(void)
{
  int r[4], gate[2], server = listener(&proxy_port);
  CHECK(pipe(gate) == 0);
  visjail_fd map = {gate[0], 42};
  CHECK(spawn_fds(r, VISJAIL_CONFINED, "bridge-stdio-eof", NULL, &map, 1) == 0);
  CHECK(close(gate[0]) == 0 && visjail_close(r[1]) == 0);
  expect_byte(r[2], 'O');
  expect_byte(r[3], 'E');
  expect_eof(r[2]);
  expect_eof(r[3]);
  /* Neither stream may depend on the guest or bridge supervisor exiting. */
  CHECK(visjail_wait(r[0], 1, NULL) == 0);
  CHECK(visjail_write(gate[1], "G", 1) == 1 && close(gate[1]) == 0);
  finish(r, 0);
  CHECK(close(server) == 0);
  proxy_port = 0;
  puts("PASS bridge stdio EOF before guest exit");
}

static void
terminal_event(int sig)
{
  if (sig == SIGTERM) _exit(42);
  if (sig == SIGHUP) _exit(43);
  if (sig != SIGINT || write(STDOUT_FILENO, "I", 1) != 1) _exit(44);
}

static void
terminal_signals(int bridged, int hangup)
{
  int r[4], status;
  int server = bridged ? listener(&proxy_port) : -1;
  CHECK(spawn_fds(r, VISJAIL_CONFINED | VISJAIL_PTY, "tty-signals", NULL, NULL, 0) == 0);
  expect_byte(r[2], 'T');
  CHECK(visjail_write(r[1], "\003", 1) == 1);
  expect_byte(r[2], 'I');
  CHECK(visjail_kill(r[0], SIGINT) == 0);
  expect_byte(r[2], 'I');
  if (hangup)
    CHECK(visjail_close(r[1]) == 0);
  else
    CHECK(visjail_kill(r[0], SIGTERM) == 0);
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == (hangup ? 43 : 42));
  if (!hangup)
    {
      expect_eof(r[2]);
      CHECK(visjail_close(r[2]) == 0);
    }
  if (bridged) CHECK(close(server) == 0);
  proxy_port = 0;
}

static void
pty_guest(int events)
{
  struct termios term;
  char byte;
  CHECK(isatty(STDIN_FILENO) && isatty(STDOUT_FILENO) && isatty(STDERR_FILENO));
  int tty = open("/dev/tty", O_RDWR | O_NOCTTY);
  CHECK(tty >= 0 && getpgrp() > 0 && tcgetpgrp(tty) == getpgrp());
  CHECK(tcgetattr(tty, &term) == 0);
  term.c_lflag &= ~(ICANON | ECHO);
  term.c_lflag |= ISIG;
  term.c_cc[VINTR] = 3;
  term.c_cc[VMIN] = 1;
  term.c_cc[VTIME] = 0;
  CHECK(tcsetattr(tty, TCSANOW, &term) == 0);
  if (events)
    {
      struct sigaction action = {.sa_handler = terminal_event};
      CHECK(sigemptyset(&action.sa_mask) == 0);
      CHECK(!sigaction(SIGINT, &action, NULL) && !sigaction(SIGTERM, &action, NULL));
      CHECK(!sigaction(SIGHUP, &action, NULL));
    }
  CHECK(write(STDERR_FILENO, "T", 1) == 1);
  if (events) for (;;) pause();
  CHECK(read(tty, &byte, 1) == 1 && byte == 'P');
  CHECK(write(STDOUT_FILENO, "P", 1) == 1 && close(tty) == 0);
}

static void
confined_pty(int bridged)
{
  int r[4], status;
  int server = bridged ? listener(&proxy_port) : -1;
  CHECK(spawn_fds(r, VISJAIL_CONFINED | VISJAIL_PTY, "pty", NULL, NULL, 0) == 0);
  CHECK(r[1] >= 3 && r[1] == r[2] && r[2] == r[3]);
  struct winsize size;
  CHECK(fcntl(r[2], F_GETFD) == FD_CLOEXEC);
  CHECK(!ioctl(r[2], TIOCGWINSZ, &size) && size.ws_row == 40 && size.ws_col == 120);
  expect_byte(r[2], 'T');
  CHECK(visjail_write(r[1], "P", 1) == 1);
  expect_byte(r[2], 'P');
  expect_eof(r[2]);
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == 0);
  CHECK(visjail_close(r[2]) == 0);
  if (bridged)
    CHECK(close(server) == 0);
  proxy_port = 0;
  printf("PASS confined PTY controlling terminal and cleanup (%s)\n",
         bridged ? "bridge" : "offline");
}

static int
separate_session_guest(void)
{
  pid_t holder = fork();
  CHECK(holder >= 0);
  if (holder == 0)
    {
      alarm(30);
      CHECK(setsid() == getpid());
      CHECK(close(STDIN_FILENO) == 0 && close(STDERR_FILENO) == 0);
      CHECK(write(STDOUT_FILENO, "S", 1) == 1);
      /* Do not exit with the principal; only namespace cleanup or the watchdog ends us. */
      for (;;)
        pause();
    }
  CHECK(close(STDOUT_FILENO) == 0);
  await_release(STDIN_FILENO);
  return 23;
}

static void
namespace_session_cleanup(void)
{
  int r[4];
  CHECK(spawn_fds(r, VISJAIL_CONFINED, "separate-session", NULL, NULL, 0) == 0);
  expect_byte(r[2], 'S');
  CHECK(visjail_wait(r[0], 1, NULL) == 0);
  CHECK(visjail_write(r[1], "G", 1) == 1 && visjail_close(r[1]) == 0);
  /* No process-group signal: the principal's exit must clean up its PID namespace. */
  expect_eof(r[2]);
  finish(r, 23);
  puts("PASS namespace cleanup after principal exit with separate session");
}

static void
relay_guest(const char *ports)
{
  int outbound, inbound;
  CHECK(sscanf(ports, "%d:%d", &outbound, &inbound) == 2);
  int server = listener(&inbound);
  CHECK(write(STDOUT_FILENO, "R", 1) == 1);
  int outgoing = connect_local(outbound);
  CHECK(write(outgoing, "O", 1) == 1);
  expect_byte(outgoing, 'o');
  int incoming = accept(server, NULL, NULL);
  CHECK(incoming >= 0);
  expect_byte(incoming, 'I');
  CHECK(write(incoming, "i", 1) == 1);
  /* Leave both sockets open for normal exit or cancellation. */
  await_release(STDIN_FILENO);
}

static void
expect_socket_closed(int fd)
{
  char byte;
  CHECK(visjail_poll(fd, 5000) == 1);
  ssize_t received = recv(fd, &byte, 1, 0);
  CHECK(received == 0 || (received < 0 && errno == ECONNRESET));
}

static void
account_bridge_children(int forced)
{
  const double deadline = now_ms() + 5000;
  const struct timespec delay = {0, 10000000};
  unsigned exited = 0, killed = 0;
  for (;;)
    {
      int status;
      pid_t pid = waitpid(-1, &status, WNOHANG);
      if (pid < 0 && errno == ECHILD)
        break;
      if (pid > 0)
        {
          CHECK(WIFEXITED(status) || WIFSIGNALED(status));
          if (WIFEXITED(status))
            exited++;
          else
            {
              CHECK(WTERMSIG(status) == SIGKILL);
              killed++;
            }
        }
      else
        {
          CHECK(pid == 0 || errno == EINTR);
          if (pid == 0)
            nanosleep(&delay, NULL);
        }
      CHECK(now_ms() < deadline);
    }
  printf("Bridge reaping (%s): %u exited, %u killed adopted children\n",
         forced ? "SIGKILL" : "normal exit", exited, killed);
  CHECK(exited == 0 && killed == 0);
}

#include <pthread.h>
static void *launch_thread(void *arg)
{
  int *r = arg;
  CHECK(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL));
  CHECK(!spawn_fds(r, VISJAIL_CONFINED, "owner-test", NULL, NULL, 0));
  expect_byte(r[2], 'R');
  return NULL;
}
#ifdef VIS_TEST_THREAD_LAUNCH
static pthread_barrier_t race;
static void *concurrent_launch(void *arg)
{
  int res = pthread_barrier_wait(&race);
  CHECK(!res || res == PTHREAD_BARRIER_SERIAL_THREAD);
  return launch_thread(arg);
}
#endif
static void raw_wait_test(void)
{
  int r[4], status;
  spawn(r, 0, "exit-31", NULL);
  CHECK(visjail_wait_status(r[0], 0, &status) == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 31);
  CHECK(visjail_wait(r[0], 1, NULL) == -ECHILD);
  CHECK(!visjail_close(r[2]) && !visjail_close(r[3]));
  CHECK(!spawn_fds(r, 0, "owner-test", NULL, NULL, 0));
  expect_byte(r[2], 'R');
  status = 31;
  CHECK(!visjail_wait_status(r[0], 1, &status) && status == 31);
  CHECK(!visjail_kill(r[0], SIGKILL));
  CHECK(visjail_wait_status(r[0], 0, &status) == 1 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
  CHECK(visjail_wait(r[0], 1, NULL) == -ECHILD);
  CHECK(!visjail_close(r[1]) && !visjail_close(r[2]) && !visjail_close(r[3]));
}
static void owner_test(void)
{
  int r[4], status;

  pid_t sibling = fork();
  CHECK(sibling >= 0);
  if (!sibling) _exit(31);
  raw_wait_test();
  launch_thread(r);
  CHECK(visjail_wait(r[0], 1, NULL) == 0);
  CHECK(visjail_write(r[1], "X", 1) == 1);
  expect_byte(r[2], 'Y');
  CHECK(!visjail_close(r[1]));
  finish(r, 0);
  CHECK(waitpid(sibling, &status, 0) == sibling && WIFEXITED(status) && WEXITSTATUS(status) == 31);
  int prior, transit[2];
  CHECK(!prctl(PR_GET_CHILD_SUBREAPER, &prior, 0, 0, 0));
  CHECK(!prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) && !pipe(transit));
  pid_t owner = fork();
  CHECK(owner >= 0);
  if (!owner) {
    CHECK(!close(transit[0]));
    CHECK(!spawn_fds(r, VISJAIL_CONFINED, "owner-die", NULL, NULL, 0));
    expect_byte(r[2], 'R');
    CHECK(write(transit[1], r, sizeof *r) == sizeof *r);
    _exit(0);
  }
  CHECK(!close(transit[1]) && read(transit[0], r, sizeof *r) == sizeof *r && !close(transit[0]));
  CHECK(waitpid(owner, &status, 0) == owner && WIFEXITED(status) && !WEXITSTATUS(status));
  CHECK(waitpid(r[0], &status, 0) == r[0] && WIFEXITED(status) && WEXITSTATUS(status) == 137);
  CHECK(waitpid(-1, &status, WNOHANG) < 0 && errno == ECHILD);
  CHECK(!prctl(PR_SET_CHILD_SUBREAPER, (long)prior, 0, 0, 0));
#ifdef VIS_TEST_THREAD_LAUNCH
  pthread_t t, second;
  int other[4];
  CHECK(!pthread_barrier_init(&race, NULL, 2));
  CHECK(!pthread_create(&t, NULL, concurrent_launch, r));
  CHECK(!pthread_create(&second, NULL, concurrent_launch, other));
  CHECK(!pthread_join(t, NULL) && !pthread_join(second, NULL));
  CHECK(r[0] != other[0] && visjail_wait(other[0], 1, NULL) == 0);
  CHECK(!pthread_barrier_destroy(&race));
  CHECK(!visjail_kill(r[0], SIGKILL));
  CHECK(visjail_wait_status(r[0], 0, &status) == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 137);
  CHECK(visjail_wait(r[0], 1, NULL) == -ECHILD);
  CHECK(!visjail_close(r[1]) && !visjail_close(r[2]) && !visjail_close(r[3]));
  CHECK(visjail_write(other[1], "X", 1) == 1);
  expect_byte(other[2], 'Y');
  CHECK(!visjail_close(other[1]));
  finish(other, 0);
  CHECK(visjail_wait_status(other[0], 1, NULL) == -ECHILD);
  puts("PASS concurrent callers and launcher thread exit");
#endif
  puts("PASS unrelated child and owner exit");
}

static void
bridge_relay_cleanup(int cancel)
{
  char ports[32];
  int r[4], server = listener(&proxy_port), reserved = listener(&inbound_port);
  CHECK(snprintf(ports, sizeof ports, "%d:%d", proxy_port, inbound_port) < (int)sizeof ports);
  CHECK(close(reserved) == 0);
  /* Make orphaned workers visible to waitpid in this test process only. */
  int was_subreaper;
  CHECK(prctl(PR_GET_CHILD_SUBREAPER, &was_subreaper, 0L, 0L, 0L) == 0);
  CHECK(prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L) == 0);
  CHECK(spawn_fds(r, VISJAIL_CONFINED, "relay-cleanup", ports, NULL, 0) == 0);
  expect_byte(r[2], 'R');
  CHECK(visjail_poll(server, 5000) == 1);
  int outbound = accept(server, NULL, NULL);
  CHECK(outbound >= 0 && close(server) == 0);
  expect_byte(outbound, 'O');
  CHECK(write(outbound, "o", 1) == 1);
  int inbound = connect_local(inbound_port);
  CHECK(write(inbound, "I", 1) == 1);
  expect_byte(inbound, 'i');

  CHECK(visjail_wait(r[0], 1, NULL) == 0);
  if (cancel)
    CHECK(visjail_kill(r[0], SIGKILL) == 0);
  else
    CHECK(visjail_write(r[1], "G", 1) == 1);
  expect_socket_closed(outbound);
  expect_socket_closed(inbound);
  expect_eof(r[2]);
  expect_eof(r[3]);
  finish(r, cancel ? 128 + SIGKILL : 0);
  /* A relayed FIN alone does not prove the relay exited. Keep our peers open. */
  account_bridge_children(cancel);
  /* Do not release a guest that cancellation failed to stop via stdin EOF. */
  CHECK(visjail_close(r[1]) == 0);
  CHECK(prctl(PR_SET_CHILD_SUBREAPER, (long)was_subreaper, 0L, 0L, 0L) == 0);
  CHECK(close(outbound) == 0 && close(inbound) == 0);

  /* Established sockets closing is not enough: the host listener must go too. */
  int probe = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = loopback(inbound_port);
  CHECK(probe >= 0);
  CHECK(connect(probe, (struct sockaddr *)&addr, sizeof addr) < 0 && errno == ECONNREFUSED);
  CHECK(close(probe) == 0);
  proxy_port = inbound_port = 0;
  printf("PASS bridge relay teardown (%s)\n", cancel ? "SIGKILL" : "normal exit");
}
#endif

static double
now_ms(void)
{
  struct timespec t;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
  return (double) t.tv_sec * 1000.0 + (double) t.tv_nsec / 1e6;
}

/* A host can raise the descriptor limit to about one million. The child must
   still close an inherited descriptor, and the start must stay fast. */
static void
descriptors(int flags)
{
  struct rlimit limit, raised;
  char number[16];
  int r[4], fd = open("/dev/null", O_RDONLY);
  CHECK(fd >= 3 && getrlimit(RLIMIT_NOFILE, &limit) == 0);
  raised = limit;
  raised.rlim_cur = limit.rlim_max < 1048576 ? limit.rlim_max : 1048576;
  CHECK(setrlimit(RLIMIT_NOFILE, &raised) == 0);
  CHECK(snprintf(number, sizeof number, "%d", fd) < (int) sizeof number);
  double start = now_ms();
  for (int i = 0; i < 5; i++)
    {
      spawn(r, flags, "fd", number);
      finish(r, 0);
    }
  double each = (now_ms() - start) / 5;
  CHECK(close(fd) == 0 && setrlimit(RLIMIT_NOFILE, &limit) == 0);
  printf("PASS %s spawn closes inherited descriptors: %.1f ms each, limit %llu\n",
         flags ? "confined" : "unconfined", each, (unsigned long long) raised.rlim_cur);
#if defined(__APPLE__)
  CHECK(each < 50);
#endif
}

#if defined(__linux__)
static void *leaf_thread(void *arg)
{
  return arg;
}
#endif

int
main(int argc, char **argv)
{
  int r[4], fd;
  char fixture[PATH_MAX];
  const char *caps;
#if defined(__linux__)
  if (argc == 2 && !strcmp(argv[1], "ipc")) {
    ipc_guest();
    return 0;
  }
  if (argc == 1) {
    ipc_guest();
    extern char **environ;
    if (*environ) return 2;
    pid_t pid = fork();
    if (pid == 0) _exit(3);
    if (pid > 0) {
      (void)waitpid(pid, NULL, 0);
      return 4;
    }
    if (errno != EPERM) return 5;
    pthread_t thread;
    int result = pthread_create(&thread, NULL, leaf_thread, NULL);
    if (!result) {
      (void)pthread_join(thread, NULL);
      return 6;
    }
    return result == EPERM ? 0 : 7;
  }
#endif
  if (argc > 1 && !strcmp(argv[1], "tree"))
    {
      alarm(15);
      pid_t pid = fork();
      if (pid < 0)
        return 2;
      if (!pid)
        {
          alarm(15);
          if (write(STDOUT_FILENO, "R", 1) != 1)
            _exit(2);
        }
      for (;;)
        pause();
    }
  if (argc == 3 && !strcmp(argv[1], "mapped"))
    {
      int in, out, extra, hidden;
      char byte;
      CHECK(sscanf(argv[2], "%d,%d,%d,%d", &in, &out, &extra, &hidden) == 4);
      CHECK(fcntl(hidden, F_GETFD) < 0 && errno == EBADF);
#if defined(__linux__)
      struct stat original;
      CHECK(fstat(extra, &original) == 0 && S_ISCHR(original.st_mode));
      for (int i = 1; i <= 8; i++)
        {
          struct stat mapped;
          int target = hidden + i;
          CHECK(fcntl(target, F_GETFD) == 0);
          CHECK(fstat(target, &mapped) == 0 && S_ISCHR(mapped.st_mode));
          CHECK(mapped.st_dev == original.st_dev && mapped.st_ino == original.st_ino &&
                mapped.st_rdev == original.st_rdev);
          CHECK(read(target, &byte, 1) == 0);
        }
#endif
      CHECK(read(extra, &byte, 1) == 0 && write(out, "X", 1) == 1);
      CHECK(read(in, &byte, 1) == 1 && byte == 'X');
      return 0;
    }
  if (argc == 3 && !strcmp(argv[1], "fd"))
    return fcntl(atoi(argv[2]), F_GETFD) < 0 && errno == EBADF ? 0 : 12;
  if (argc > 1 && !strcmp(argv[1], "wait"))
    {
      alarm(15);
      for (;;)
        pause();
    }
  if (argc == 3 && !strcmp(argv[1], "read"))
    {
      fd = open(argv[2], O_RDONLY);
      if (fd >= 0)
        {
          close(fd);
          return 0;
        }
      return errno == EACCES || errno == EPERM || errno == ENOENT ? 11 : 2;
    }
#if defined(__linux__)
  if (argc == 3 && (!strcmp(argv[1], "bridge-drain") ||
                    !strcmp(argv[1], "bridge-backpressure")))
    {
      alarm(24);
      bridge_drain_guest(argv[2], !strcmp(argv[1], "bridge-backpressure"));
      return 0;
    }
  if (argc == 2 && !strcmp(argv[1], "exit-31")) return 31;
  if (argc == 2 && (!strcmp(argv[1], "owner-test") || !strcmp(argv[1], "owner-die")))
    {
      alarm(15);
      CHECK(write(1, "R", 1) == 1);
      if (!strcmp(argv[1], "owner-die")) for (;;) pause();
      expect_byte(0, 'X');
      CHECK(write(1, "Y", 1) == 1);
      return 0;
    }
  if (argc == 2 && (!strcmp(argv[1], "background-parent") || !strcmp(argv[1], "background-detach")))
    {
      CHECK(fcntl(3, F_GETFD) == -1 && errno == EBADF);
      pid_t p = fork();
      CHECK(p >= 0);
      if (p) return 31;
      if (!strcmp(argv[1], "background-detach")) CHECK(setsid() >= 0);
      alarm(12);
      expect_byte(STDIN_FILENO, 'Q');
      CHECK(write(STDOUT_FILENO, "A", 1) == 1);
      for (;;) pause();
    }
  if (argc == 2 && !strcmp(argv[1], "signal-contract"))
    {
      struct sigaction action;
      sigset_t mask;
      expect_byte(STDIN_FILENO, 'S');
      CHECK(!sigaction(SIGCHLD, NULL, &action) && action.sa_handler == SIG_DFL);
      CHECK(!sigaction(SIGUSR1, NULL, &action) && action.sa_handler == SIG_IGN);
      CHECK(!sigprocmask(SIG_SETMASK, NULL, &mask) && sigismember(&mask, SIGTERM) == 1);
      CHECK(!sigismember(&mask, SIGINT) && !sigismember(&mask, SIGWINCH));
      CHECK(write(STDOUT_FILENO, "Y", 1) == 1);
      return 0;
    }
  if (argc == 3 && !strcmp(argv[1], "inbound-late"))
    {
      alarm(15);
      int port = atoi(argv[2]);
      CHECK(write(STDOUT_FILENO, "R", 1) == 1);
      expect_byte(STDIN_FILENO, 'L');
      /* The connector unit gates listen on refusal. Here test payload and FIN. */
      int server = listener(&port);
      int peer = accept(server, NULL, NULL);
      CHECK(peer >= 0);
      receive_payload_and_fin(peer, DRAIN_BYTES);
      CHECK(send(peer, "F", 1, MSG_NOSIGNAL) == 1 && !shutdown(peer, SHUT_WR));
      CHECK(!close(peer) && !close(server));
      expect_byte(STDIN_FILENO, 'D');
      return 0;
    }
  if (argc == 2 && !strcmp(argv[1], "stdio-roundtrip"))
    {
      alarm(10);
      stdio_roundtrip_guest();
      return 0;
    }
  if (argc == 4 && (!strcmp(argv[1], "mount-regression") || !strcmp(argv[1], "guest-cwd")))
    {
      alarm(15);
      CHECK(write(3, "M", 1) == 1 && !close(3));
      mount_test_guest(argv[2], !strcmp(argv[3], "merged"), !strcmp(argv[1], "guest-cwd"));
      return 0;
    }
  if (argc == 2 && !strcmp(argv[1], "bridge-stdio-eof"))
    {
      alarm(20);
      stdio_eof_guest();
      return 0;
    }
  if (argc == 2 && (!strcmp(argv[1], "pty") || !strcmp(argv[1], "tty-signals")))
    {
      alarm(20);
      pty_guest(!strcmp(argv[1], "tty-signals"));
      return 0;
    }
  if (argc == 2 && !strcmp(argv[1], "separate-session"))
    {
      alarm(20);
      return separate_session_guest();
    }
  if (argc == 3 && !strcmp(argv[1], "relay-cleanup"))
    {
      alarm(20);
      relay_guest(argv[2]);
      return 0;
    }
  if (argc == 3 && !strcmp(argv[1], "bridge"))
    {
      bridge_guest(argv[2]);
      return 0;
    }
#endif
  if (argc == 2 && !strcmp(argv[1], "ops"))
    {
      struct rlimit limit;
      struct sigaction action;
      CHECK(getpgrp() == getpid() && getsid(0) != getpid());
      CHECK(umask(0) == 0077);
      CHECK(getrlimit(RLIMIT_CORE, &limit) == 0 && !limit.rlim_cur && !limit.rlim_max);
      CHECK(sigaction(SIGPIPE, NULL, &action) == 0 && action.sa_handler == SIG_DFL);
      errno = 0;
      {
        int prio = getpriority(PRIO_PROCESS, 0);
        /* macOS runners can cap the requested niceness; require a raise. */
        if (prio <= 0)
          fprintf(stderr, "ops child priority %d errno %d\n", prio, errno);
        CHECK(prio > 0);
      }
      return 0;
    }
  alarm(45);
  CHECK(argc == 2 && realpath(argv[0], self));
  root = argv[1];
  int length = snprintf(fixture, sizeof fixture, "%s/host-only", root);
  CHECK(length > 0 && (size_t) length < sizeof fixture);
  fd = open(fixture, O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0 && close(fd) == 0);
  CHECK(visjail_abi_version() == VISJAIL_ABI_VERSION);
  test_launch_ops();
  caps = visjail_capabilities();
  CHECK(strstr(caps, "\"launch_ops\"") && strstr(caps, "\"pass_fds\""));
  CHECK(strstr(caps, "\"profile\":\"live-path\"") && strstr(caps, "\"unconfined\""));
#if defined(__APPLE__)
  char mark[128], other[128];
  CHECK(strstr(caps, "\"platform\":\"darwin\"") && strstr(caps, "\"owner_mark\""));
  snprintf(mark, sizeof mark, "com.blockether.visjail.test.%ld", (long) getpid());
  snprintf(other, sizeof other, "%s.other", mark);
  CHECK(snprintf(profile, sizeof profile, "(version 1)(allow default)(deny mach-lookup)"
       "(allow mach-lookup (global-name \"%s\"))(deny file-read-data (literal \"%s\"))",
       mark, fixture) < (int) sizeof profile);
#elif defined(__linux__)
  CHECK(strstr(caps, "\"platform\":\"linux\"") && strstr(caps, "\"namespace_argv\""));
  CHECK((strstr(caps, "\"signal_scope\"") != NULL) == visjail_signal_scoped());
#endif
  refuses_unsupported();
  pass_fds(0);
  pass_fds(VISJAIL_CONFINED);
  descriptors(0);
  descriptors(VISJAIL_CONFINED);
  spawn(r, 0, "read", fixture);
  finish(r, 0);
  tree(0);
  spawn(r, VISJAIL_CONFINED, "read", fixture);
  finish(r, 11);
  tree(VISJAIL_CONFINED);
#if defined(__APPLE__)
  /* The fixture installs its mark before exec. A setup failure may also
     return a child handle; check the sweep count and final status. */
  spawn(r, VISJAIL_CONFINED, "wait", NULL);
  CHECK(visjail_end_confined(mark) == 1);
  finish(r, 128 + SIGKILL);
  CHECK(visjail_end_confined(mark) == 0);
  spawn(r, VISJAIL_CONFINED, "wait", NULL);
  CHECK(visjail_end_confined(other) == 0);
  CHECK(visjail_end_confined(mark) == 1);
  finish(r, 128 + SIGKILL);

#if defined(VISJAIL_TEST_SWEEP_FAULTS)
  /* A later pass fails after the fixture process has already stopped. */
  spawn(r, VISJAIL_CONFINED, "wait", NULL);
  passes = 0;
  scan = SCAN_SIZE_FAIL;
  CHECK(visjail_end_confined(mark) == -EAGAIN);
  finish(r, 128 + SIGKILL);

  scan = SCAN_LIST_FAIL;
  CHECK(visjail_end_confined(mark) == -EAGAIN);
  scan = SCAN_ALLOC_FAIL;
  CHECK(visjail_end_confined(mark) == -ENOMEM);
  scan = SCAN_FULL;
  CHECK(visjail_end_confined(mark) == -EAGAIN);

  spawn(r, VISJAIL_CONFINED, "wait", NULL);
  passes = previous_size = 0;
  scan = SCAN_FULL_ONCE;
  CHECK(visjail_end_confined(mark) == 1);
  finish(r, 128 + SIGKILL);
  puts("PASS macOS incomplete owner scan and retry");
#endif
#elif defined(__linux__)
  mount_test_regressions();
  owner_test();
  CHECK(strstr(caps, "\"namespace_private_ipc\"") != NULL);
  leaf_refusals();
  private_ipc();
  mapping_policy();
  {
    char message[256] = {0};
    int missing[4];
    /* /dev/null is never a directory. No guest can run here. */
    CHECK(visjail_spawn("unused", 7, "", 1, "/dev/null", NULL, 0, 0, 0, 0, 0,
                        missing, message, sizeof message) < 0);
    CHECK(strstr(message, strerror(ENOTDIR)) && missing[0] == -1);
  }
  background_lifetime(0);
  background_lifetime(1);
  signal_contract(0);
  signal_contract(1);
  inbound_late();
  bridge();
  bridge_drain(0);
  bridge_drain(1);
  closed_stdio();
  bridge_stdio_eof();
  confined_pty(0);
  confined_pty(1);
  {
    pid_t closed = fork();
    CHECK(closed >= 0);
    if (!closed) {
      alarm(15);
      CHECK(!close(0) && !close(1) && !close(2));
      confined_pty(0);
      for (int i = 0; i < 3; ++i) CHECK(fcntl(i, F_GETFD) == -1 && errno == EBADF);
      _exit(0);
    }
    int status;
    CHECK(waitpid(closed, &status, 0) == closed && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  for (int bridge_mode = 0; bridge_mode <= 1; ++bridge_mode)
    for (int hup = 0; hup <= 1; ++hup) terminal_signals(bridge_mode, hup);
  namespace_session_cleanup();
  bridge_relay_cleanup(0);
  bridge_relay_cleanup(1);
#endif
  CHECK(unlink(fixture) == 0);
  puts(caps);
  puts("PASS Unix spawn, denial and process-tree cleanup");
#if defined(__APPLE__)
  puts("PASS macOS owner scan and mark");
#endif
  return 0;
}
