#define _GNU_SOURCE
#include "visjail.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s (%s)\n", \
  __LINE__, #x, strerror(errno)); exit(1); } } while (0)

/* Use invalid IDs so a missing filter cannot change host objects. */
static void
deny_sysv_ipc(void)
{
  const long calls[] = {
    SYS_msgget, SYS_msgctl, SYS_msgsnd, SYS_msgrcv,
    SYS_semget, SYS_semctl, SYS_semop, SYS_semtimedop,
    SYS_shmget, SYS_shmctl, SYS_shmat, SYS_shmdt
  };
  for (size_t i = 0; i < sizeof calls / sizeof *calls; ++i)
    CHECK(syscall(calls[i], -1L, 0L, 0L, 0L, 0L, 0L) == -1 && errno == EPERM);
}

static void
child(int orphan, int online, int shell)
{
  deny_sysv_ipc();
  int fd = open("allowed", O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0);
  CHECK(ioctl(fd, FIOCLEX) == 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
  CHECK(ioctl(fd, FIONCLEX) == 0 && !(fcntl(fd, F_GETFD) & FD_CLOEXEC));
  if (shell)
    {
      CHECK(chmod("allowed", 0700) == 0);
      CHECK(fchmod(fd, 0600) == 0);
      CHECK(fchmodat(AT_FDCWD, "allowed", 0700, 0) == 0);
      CHECK(utimensat(AT_FDCWD, "allowed", NULL, 0) == 0);
    }
  else
    {
      CHECK(fchmod(fd, 0700) < 0 && errno == EPERM);
      CHECK(utimensat(AT_FDCWD, "allowed", NULL, 0) < 0 && errno == EPERM);
    }
  CHECK(fchown(fd, getuid(), getgid()) < 0 && errno == EPERM);
  CHECK(fsetxattr(fd, "user.test", "x", 1, 0) < 0 && errno == EPERM);
  CHECK(mount(NULL, ".", NULL, MS_PRIVATE, NULL) < 0 && errno == EPERM);
  close(fd);
  fd = open("/proc/self/maps", O_RDONLY);
  if (shell) CHECK(fd < 0 && errno == EACCES);
  else CHECK(fd >= 0 && close(fd) == 0);
  char parent_maps[64];
  snprintf(parent_maps, sizeof parent_maps, "/proc/%ld/maps", (long) getppid());
  CHECK(open(parent_maps, O_RDONLY) < 0 && errno == EACCES);
  CHECK(open("../outside", O_WRONLY | O_TRUNC) < 0 && errno == EACCES);
  CHECK(open("../outside", O_RDONLY) < 0 && errno == EACCES);
  if (!shell) CHECK(chmod("../outside", 0777) < 0 && errno == EPERM);
  CHECK(kill(getppid(), SIGCONT) < 0 && errno == EPERM);
  CHECK(socket(AF_UNIX, SOCK_STREAM, 0) < 0 && errno == EPERM);
  if (online)
    {
      fd = socket(AF_INET, SOCK_STREAM, 0);
      CHECK(fd >= 0 && close(fd) == 0);
    }
  else
    {
      CHECK(socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
      CHECK(socket(AF_INET6, SOCK_DGRAM, 0) < 0 && errno == EPERM);
    }
  CHECK(socket(AF_NETLINK, SOCK_RAW, 0) < 0 && errno == EPERM);
  int fds[2];
  CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) < 0 && errno == EPERM);
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 1, fds) < 0 && errno == EPERM);
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  struct sockaddr_un peer = {.sun_family = AF_UNIX, .sun_path = "../listener"};
  struct stat entry;
  CHECK(stat(peer.sun_path, &entry) == 0 && S_ISSOCK(entry.st_mode));
  CHECK(connect(fds[0], (struct sockaddr *) &peer, sizeof peer) < 0 &&
        errno == (online ? EISCONN : EPERM));
  CHECK(bind(fds[0], (struct sockaddr *) &peer, sizeof peer) < 0 && errno == EPERM);
  const struct sockaddr_un abstract = {.sun_family = AF_UNIX, .sun_path = "\0vis-test"};
  CHECK(bind(fds[0], (const struct sockaddr *) &abstract, sizeof abstract) < 0 && errno == EPERM);
  char echo;
  CHECK(write(fds[0], "P", 1) == 1 && read(fds[1], &echo, 1) == 1 && echo == 'P');
  CHECK(fcntl(fds[0], F_SETOWN, getppid()) < 0 && errno == EPERM);
  close(fds[0]);
  close(fds[1]);
  CHECK(syscall(SYS_ptrace, 0, 0, 0, 0) < 0 && errno == EPERM);
  if (online || shell) return;
  int ready[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, ready) == 0);
  pid_t consumer = fork();
  CHECK(consumer >= 0);
  if (!consumer)
    {
      CHECK(setsid() < 0 && errno == EPERM);
      CHECK(setpgid(0, 0) < 0 && errno == EPERM);
      CHECK(close(ready[0]) == 0);
      CHECK(write(STDOUT_FILENO, "R", 1) == 1);
      CHECK(write(ready[1], "Y", 1) == 1);
      for (;;) pause();
    }
  char ack;
  CHECK(close(ready[1]) == 0 && read(ready[0], &ack, 1) == 1 && ack == 'Y');
  CHECK(close(ready[0]) == 0);
  if (!orphan) for (;;) pause();
}

/* Program profiles: shell relaxations plus Unix sockets, sessions and /dev/shm. */
static void
program_child(int online)
{
  deny_sysv_ipc();
  int fd = open("allowed", O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0);
  CHECK(fchmod(fd, 0700) == 0 && utimensat(AT_FDCWD, "allowed", NULL, 0) == 0);
  CHECK(fchown(fd, getuid(), getgid()) < 0 && errno == EPERM);
  CHECK(fsetxattr(fd, "user.test", "x", 1, 0) < 0 && errno == EPERM);
  CHECK(mount(NULL, ".", NULL, MS_PRIVATE, NULL) < 0 && errno == EPERM);
  close(fd);
  fd = open("/proc/self/maps", O_RDONLY);
  CHECK(fd >= 0 && close(fd) == 0);
  char parent_maps[64];
  snprintf(parent_maps, sizeof parent_maps, "/proc/%ld/maps", (long) getppid());
  CHECK(open(parent_maps, O_RDONLY) < 0 && errno == EACCES);
  CHECK(open("../outside", O_WRONLY | O_TRUNC) < 0 && errno == EACCES);
  CHECK(open("../outside", O_RDONLY) < 0 && errno == EACCES);
  CHECK(kill(getppid(), SIGCONT) < 0 && errno == EPERM);
  CHECK(syscall(SYS_ptrace, 0, 0, 0, 0) < 0 && errno == EPERM);
  CHECK(socket(AF_NETLINK, SOCK_RAW, 0) < 0 && errno == EPERM);
  int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
  int fds[2];
  for (size_t i = 0; i < sizeof types / sizeof *types; i++)
    {
      fd = socket(AF_UNIX, types[i] | SOCK_CLOEXEC, 0);
      CHECK(fd >= 0 && close(fd) == 0);
      CHECK(socketpair(AF_UNIX, types[i], 0, fds) == 0);
      CHECK(close(fds[0]) == 0 && close(fds[1]) == 0);
    }
  CHECK(socketpair(AF_INET, SOCK_STREAM, 0, fds) < 0 && errno == EPERM);
  /* A daemon socket in a writable path: bind, listen, connect, accept. */
  struct sockaddr_un local = {.sun_family = AF_UNIX, .sun_path = "daemon.sock"};
  int server = socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(server >= 0);
  CHECK(bind(server, (struct sockaddr *) &local, sizeof local) == 0);
  CHECK(listen(server, 1) == 0);
  int client = socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(client >= 0 && connect(client, (struct sockaddr *) &local, sizeof local) == 0);
  int accepted = accept(server, NULL, NULL);
  char echo;
  CHECK(accepted >= 0 && write(client, "P", 1) == 1 && read(accepted, &echo, 1) == 1 && echo == 'P');
  CHECK(close(accepted) == 0 && close(client) == 0 && close(server) == 0);
  CHECK(unlink("daemon.sock") == 0);
  /* Landlock still refuses a socket file outside the writable paths. */
  struct sockaddr_un outside = {.sun_family = AF_UNIX, .sun_path = "../outside.sock"};
  server = socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(server >= 0);
  CHECK(bind(server, (struct sockaddr *) &outside, sizeof outside) < 0 && errno == EACCES);
  CHECK(close(server) == 0);
  const struct sockaddr_un abstract = {.sun_family = AF_UNIX, .sun_path = "\0vis-program-test"};
  server = socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(server >= 0 && bind(server, (const struct sockaddr *) &abstract, sizeof abstract) == 0);
  CHECK(close(server) == 0);
  /* Accepted limit: Landlock does not mediate connect to an existing socket path. */
  struct sockaddr_un peer = {.sun_family = AF_UNIX, .sun_path = "../listener"};
  client = socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(client >= 0 && connect(client, (struct sockaddr *) &peer, sizeof peer) == 0);
  CHECK(close(client) == 0);
  int abi = (int) syscall(SYS_landlock_create_ruleset, NULL, 0, 1);
  if (online)
    {
      struct sockaddr_in any = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      fd = socket(AF_INET, SOCK_STREAM, 0);
      CHECK(fd >= 0);
      if (abi >= 4) CHECK(bind(fd, (struct sockaddr *) &any, sizeof any) < 0 && errno == EACCES);
      CHECK(close(fd) == 0);
    }
  else
    {
      CHECK(socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
      CHECK(socket(AF_INET6, SOCK_DGRAM, 0) < 0 && errno == EPERM);
    }
  /* Shared memory under the granted /dev/shm. */
  char shm[64];
  snprintf(shm, sizeof shm, "/dev/shm/visjail-test-%ld", (long) getpid());
  fd = open(shm, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  CHECK(fd >= 0 && ftruncate(fd, 4096) == 0 && fchmod(fd, 0600) == 0);
  char *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(map != MAP_FAILED);
  map[0] = 'S';
  CHECK(munmap(map, 4096) == 0 && close(fd) == 0 && unlink(shm) == 0);
  /* A daemon may form its own group and session. */
  pid_t daemon = fork();
  CHECK(daemon >= 0);
  if (!daemon)
    {
      CHECK(setpgid(0, 0) == 0 && getpgrp() == getpid());
      pid_t leader = fork();
      CHECK(leader >= 0);
      if (!leader)
        {
          CHECK(setsid() == getpid());
          _exit(0);
        }
      int status;
      CHECK(waitpid(leader, &status, 0) == leader && WIFEXITED(status) && !WEXITSTATUS(status));
      _exit(0);
    }
  int status;
  CHECK(waitpid(daemon, &status, 0) == daemon && WIFEXITED(status) && !WEXITSTATUS(status));
}

int
main(int argc, char **argv)
{
  if (argc == 2 && !strncmp(argv[1], "program-", 8))
    {
      program_child(!strcmp(argv[1], "program-open"));
      return 0;
    }
  if (argc <= 2)
    {
      if (argc == 1)
        {
          char byte;
          CHECK(read(42, &byte, 1) == 0 && close(42) == 0);
        }
      int shell = argc == 2 && !strncmp(argv[1], "shell", 5);
      child(argc == 2, argc == 2 && (!strcmp(argv[1], "online") ||
                                    !strcmp(argv[1], "shell-open")), shell);
      return 0;
    }
  CHECK(argc == 3);
  char self[PATH_MAX], lib[PATH_MAX], artifact[PATH_MAX], blob[PATH_MAX], shm[PATH_MAX];
  char profile[PATH_MAX * 5], error[512] = {0};
  int r[4], status;
  int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  CHECK(listener >= 0);
  struct sockaddr_un peer = {.sun_family = AF_UNIX};
  int length = snprintf(peer.sun_path, sizeof peer.sun_path, "%s/../listener", argv[1]);
  CHECK(length > 0 && (size_t) length < sizeof peer.sun_path);
  CHECK(bind(listener, (struct sockaddr *) &peer, sizeof peer) == 0);
  CHECK(listen(listener, 8) == 0);
  CHECK(realpath(argv[0], self));
  CHECK(snprintf(blob, sizeof blob, "%s", self) < (int) sizeof blob);
  CHECK(realpath("/lib", lib));
  CHECK(realpath(argv[2], artifact));
  CHECK(realpath("/dev/shm", shm));
  CHECK(snprintf(profile, sizeof profile, "landlock:off\nrx:/usr/lib\nrx:%s\n"
                 "rx:%s\nrx:%s\nrw:%s\n", lib, self, artifact, argv[1]) < (int) sizeof profile);
  visjail_fd inherited = {open("/dev/null", O_RDONLY | O_CLOEXEC), 42};
  CHECK(inherited.source_fd >= 3);
  CHECK(visjail_spawn(blob, (int) strlen(blob) + 1, "", 1, argv[1], "landlock:off\ninvalid\n",
                      VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error) < 0);
  CHECK(strstr(error, "Cannot enter Linux Landlock and seccomp jail") && r[0] == -1);
  char link[PATH_MAX], linked[PATH_MAX + 32];
  CHECK(snprintf(link, sizeof link, "%s/alias", argv[1]) < (int)sizeof link);
  CHECK(!symlink(argv[1], link));
  char leaf[PATH_MAX + 16];
  CHECK(snprintf(leaf, sizeof leaf, "%s/leaf", argv[1]) < (int)sizeof leaf);
  CHECK(!mkdir(leaf, 0700));
  for (int ancestor = 0; ancestor <= 1; ++ancestor) {
    CHECK(snprintf(linked, sizeof linked, "landlock:off\nr:%s%s\n", link,
                   ancestor ? "/leaf" : "") < (int)sizeof linked);
    CHECK(visjail_spawn(blob, (int)strlen(blob) + 1, "", 1, argv[1], linked,
                        VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error) < 0);
    CHECK(strstr(error, strerror(ELOOP)) && r[0] == -1);
  }
  CHECK(!rmdir(leaf));
  CHECK(!unlink(link));
  if (visjail_spawn_v2(blob, (int) strlen(blob) + 1, "", 1, argv[1], profile,
                       VISJAIL_CONFINED, 0, 0, 0, 0, NULL, 0, &inherited, 1,
                       r, error, sizeof error) < 0)
    {
      fprintf(stderr, "%s\n", error);
      return 1;
    }
  CHECK(close(inherited.source_fd) == 0);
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
  alarm(12);
  memcpy(blob + used, "orphan", sizeof "orphan");
  CHECK(visjail_spawn(blob, (int) (used + sizeof "orphan"), "", 1, argv[1], profile,
                      VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error) == 0);
  CHECK(visjail_close(r[1]) == 0);
  CHECK(visjail_wait(r[0], 0, &status) == 1 && status == 0);
  CHECK(visjail_poll(r[2], 5000) == 1);
  CHECK(visjail_read(r[2], &byte, 1) == 1 && byte == 'R');
  CHECK(visjail_read(r[2], &byte, 1) == 0);
  alarm(0);
  CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
  CHECK(unlink(allowed) == 0);
  CHECK(snprintf(profile, sizeof profile, "landlock:open\nrx:/usr/lib\nrx:%s\n"
                 "rx:%s\nrx:%s\nrw:%s\n", lib, self, artifact, argv[1]) < (int) sizeof profile);
  CHECK(used + sizeof "online" <= sizeof blob);
  memcpy(blob + used, "online", sizeof "online");
  CHECK(visjail_spawn(blob, (int) (used + sizeof "online"), "", 1, argv[1], profile,
                      VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error) == 0);
  CHECK(visjail_close(r[1]) == 0);
  CHECK(visjail_wait(r[0], 0, &status) == 1);
  if (status != 0)
    {
      int n = visjail_read(r[3], error, sizeof error - 1);
      if (n > 0) fprintf(stderr, "%s", error);
      return 1;
    }
  CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
  const char *shell_modes[] = {"shell-off", "shell-open", "program-off", "program-open"};
  for (size_t i = 0; i < sizeof shell_modes / sizeof *shell_modes; i++)
    {
      CHECK(unlink(allowed) == 0);
      const char *mode = shell_modes[i];
      int program = !strncmp(mode, "program-", 8);
      CHECK(snprintf(profile, sizeof profile, "landlock:%s\nrx:/usr/lib\nrx:%s\n"
                     "rx:%s\nrx:%s\nrw:%s\n%s%s%s", mode, lib, self, artifact, argv[1],
                     program ? "rw:" : "", program ? shm : "", program ? "\n" : "") < (int) sizeof profile);
      size_t arg_size = strlen(mode) + 1;
      CHECK(used + arg_size <= sizeof blob);
      memcpy(blob + used, mode, arg_size);
      int result = visjail_spawn(blob, (int) (used + arg_size), "", 1, argv[1], profile,
                                VISJAIL_CONFINED, 0, 0, 0, 0, r, error, sizeof error);
      if (result < 0) fprintf(stderr, "%s\n", error);
      CHECK(result == 0);
      CHECK(visjail_close(r[1]) == 0);
      CHECK(visjail_wait(r[0], 0, &status) == 1);
      if (status != 0)
        {
          int n = visjail_read(r[3], error, sizeof error - 1);
          if (n > 0) fprintf(stderr, "%s", error);
          return 1;
        }
      CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
    }
  CHECK(close(listener) == 0 && unlink(peer.sun_path) == 0);
  puts("PASS Landlock path, syscall, network, process-group and program isolation");
  return 0;
}
