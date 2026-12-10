#define _GNU_SOURCE
#include "visjail.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s (%s)\n", \
  __LINE__, #x, strerror(errno)); exit(1); } } while (0)

static void
child(int orphan)
{
  int fd = open("allowed", O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0);
  close(fd);
  CHECK(open("../outside", O_WRONLY | O_TRUNC) < 0 && errno == EACCES);
  CHECK(open("../outside", O_RDONLY) < 0 && errno == EACCES);
  CHECK(chmod("../outside", 0777) < 0 && errno == EPERM);
  CHECK(kill(getppid(), SIGCONT) < 0 && errno == EPERM);
  CHECK(socket(AF_UNIX, SOCK_STREAM, 0) < 0 && errno == EPERM);
  CHECK(socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
  CHECK(socket(AF_INET6, SOCK_DGRAM, 0) < 0 && errno == EPERM);
  CHECK(socket(AF_NETLINK, SOCK_RAW, 0) < 0 && errno == EPERM);
  int fds[2];
  CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) < 0 && errno == EPERM);
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  CHECK(fcntl(fds[0], F_SETOWN, getppid()) < 0 && errno == EPERM);
  close(fds[0]);
  close(fds[1]);
  CHECK(syscall(SYS_ptrace, 0, 0, 0, 0) < 0 && errno == EPERM);
  pid_t consumer = fork();
  CHECK(consumer >= 0);
  if (!consumer)
    {
      CHECK(setsid() < 0 && errno == EPERM);
      CHECK(setpgid(0, 0) < 0 && errno == EPERM);
      CHECK(write(STDOUT_FILENO, "R", 1) == 1);
      for (;;) pause();
    }
  if (!orphan) for (;;) pause();
}

int
main(int argc, char **argv)
{
  if (argc == 1 || (argc == 2 && !strcmp(argv[1], "orphan")))
    {
      child(argc == 2);
      return 0;
    }
  CHECK(argc == 3);
  char self[PATH_MAX], lib[PATH_MAX], artifact[PATH_MAX], blob[PATH_MAX];
  char profile[PATH_MAX * 5], error[512] = {0};
  int r[4], status;
  CHECK(realpath(argv[0], self));
  CHECK(snprintf(blob, sizeof blob, "%s", self) < (int) sizeof blob);
  CHECK(realpath("/lib", lib));
  CHECK(realpath(argv[2], artifact));
  CHECK(snprintf(profile, sizeof profile, "landlock:off\nrx:/usr/lib\nrx:%s\n"
                 "rx:%s\nrx:%s\nrw:%s\n", lib, self, artifact, argv[1]) < (int) sizeof profile);
  if (visjail_spawn(blob, (int) strlen(blob) + 1, "", 1, argv[1], profile,
                    VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error) < 0)
    {
      fprintf(stderr, "%s\n", error);
      return 1;
    }
  CHECK(visjail_close(r[1]) == 0);
  char byte;
  CHECK(visjail_poll(r[2], 5000) == 1);
  if (visjail_read(r[2], &byte, 1) != 1 || byte != 'R')
    {
      int n = visjail_read(r[3], error, sizeof error - 1);
      if (n > 0) fprintf(stderr, "%s", error);
      return 1;
    }
  CHECK(visjail_kill(r[0], SIGKILL) == 0);
  CHECK(visjail_poll(r[2], 5000) == 1);
  CHECK(visjail_read(r[2], &byte, 1) == 0);
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == 128 + SIGKILL);
  CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
  char allowed[PATH_MAX];
  CHECK(snprintf(allowed, sizeof allowed, "%s/allowed", argv[1]) < (int) sizeof allowed);
  CHECK(unlink(allowed) == 0);
  size_t used = strlen(blob) + 1;
  CHECK(used + sizeof "orphan" <= sizeof blob);
  memcpy(blob + used, "orphan", sizeof "orphan");
  CHECK(visjail_spawn(blob, (int) (used + sizeof "orphan"), "", 1, argv[1], profile,
                      VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error) == 0);
  CHECK(visjail_close(r[1]) == 0);
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == 0);
  CHECK(visjail_poll(r[2], 5000) == 1);
  CHECK(visjail_read(r[2], &byte, 1) >= 0);
  CHECK(visjail_read(r[2], &byte, 1) == 0);
  CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
  puts("PASS Landlock path, syscall, network and process-group isolation");
  return 0;
}
