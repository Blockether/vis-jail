#define _XOPEN_SOURCE 700
#if defined(VISJAIL_TEST_SWEEP_FAULTS)
#define _DARWIN_C_SOURCE
#endif
#include "visjail.h"

#if defined(VISJAIL_TEST_SWEEP_FAULTS)
#include <libproc.h>
#elif defined(__linux__)
#include <arpa/inet.h>
#include <sys/socket.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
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

static void
spawn(int r[4], int flags, const char *mode, const char *arg)
{
  char blob[PATH_MAX * 4], error[512] = {0};
  size_t used = 0;
#if defined(__linux__)
  if (flags & VISJAIL_CONFINED)
    {
      const char *args[] = {"bwrap", "--unshare-user", "--unshare-pid",
        "--die-with-parent", "--ro-bind", "/", "/", "--tmpfs", root, "--"};
      add(blob, sizeof blob, &used, args[0]);
      if (!proxy_port && !inbound_port)
        add(blob, sizeof blob, &used, "--unshare-net");
      for (size_t i = 1; i < sizeof args / sizeof *args; i++)
        add(blob, sizeof blob, &used, args[i]);
    }
#endif
  add(blob, sizeof blob, &used, self);
  add(blob, sizeof blob, &used, mode);
  if (arg)
    add(blob, sizeof blob, &used, arg);
  if (visjail_spawn(blob, (int) used, "", 1, "/", flags ? profile : NULL, flags, 0, 0, proxy_port, inbound_port,
      r, error, sizeof error) != 0)
    {
      fprintf(stderr, "spawn: %s\n", error);
      exit(1);
    }
  CHECK(visjail_close(r[1]) == 0);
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
  spawn(r, VISJAIL_CONFINED, "bridge", ports);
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

int
main(int argc, char **argv)
{
  int r[4], fd;
  char fixture[PATH_MAX];
  const char *caps;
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
  if (argc == 3 && !strcmp(argv[1], "bridge"))
    {
      bridge_guest(argv[2]);
      return 0;
    }
#endif
  alarm(45);
  CHECK(argc == 2 && realpath(argv[0], self));
  root = argv[1];
  int length = snprintf(fixture, sizeof fixture, "%s/host-only", root);
  CHECK(length > 0 && (size_t) length < sizeof fixture);
  fd = open(fixture, O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0 && close(fd) == 0);
  CHECK(visjail_abi_version() == 1);
  caps = visjail_capabilities();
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
  CHECK(strstr(caps, "\"platform\":\"linux\"") && strstr(caps, "\"bubblewrap_argv\""));
  CHECK((strstr(caps, "\"signal_scope\"") != NULL) == visjail_signal_scoped());
#endif
  refuses_unsupported();
  descriptors(0);
  descriptors(VISJAIL_CONFINED);
  spawn(r, 0, "read", fixture);
  finish(r, 0);
  tree(0);
  spawn(r, VISJAIL_CONFINED, "read", fixture);
  finish(r, 11);
  tree(VISJAIL_CONFINED);
#if defined(__APPLE__)
  /* No guest readiness handshake: a successful spawn already has its mark. */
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
#else
  bridge();
#endif
  CHECK(unlink(fixture) == 0);
  puts(caps);
  puts("PASS Unix spawn, denial and process-tree cleanup");
#if defined(__APPLE__)
  puts("PASS macOS owner scan and mark");
#endif
  return 0;
}
