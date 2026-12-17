#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "visjail.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#if defined(__linux__)
#include "network_bridge.h"
#include "landlock_jail.h"
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <arpa/inet.h>
#include <libproc.h>
#include <sandbox.h>
#include <util.h>
#else
#include <pty.h>
#endif

extern char **environ;

#if defined(__linux__)
/* Landlock ABI 6 (Linux 6.12) can keep a process from signalling outside its
   domain. Older kernel headers lack these names. */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#define VISJAIL_LANDLOCK_VERSION 1U
#define VISJAIL_LANDLOCK_SCOPE_SIGNAL (1ULL << 1)

struct visjail_landlock_ruleset
{
  uint64_t handled_access_fs;
  uint64_t handled_access_net;
  uint64_t scoped;
};

int
visjail_signal_scoped(void)
{
  return syscall(__NR_landlock_create_ruleset, NULL, 0, VISJAIL_LANDLOCK_VERSION) >= 6;
}

/* The calling process and its descendants signal only inside their own domain.
   Returns 0, also when the kernel has no signal scope, or -1 when it refuses. */
static int
scope_signals(void)
{
  struct visjail_landlock_ruleset ruleset = {0, 0, VISJAIL_LANDLOCK_SCOPE_SIGNAL};
  long fd;
  int result;

  if (!visjail_signal_scoped())
    return 0;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    return -1;
  fd = syscall(__NR_landlock_create_ruleset, &ruleset, sizeof ruleset, 0);
  if (fd < 0)
    return -1;
  result = syscall(__NR_landlock_restrict_self, (int) fd, 0) == 0 ? 0 : -1;
  close((int) fd);
  return result;
}
#endif

static int
answer_error(char *out, int cap, const char *format, ...)
{
  if (out != NULL && cap > 0)
    {
      va_list ap;
      va_start(ap, format);
      vsnprintf(out, (size_t) cap, format, ap);
      va_end(ap);
      out[cap - 1] = '\0';
    }
  return -1;
}

static char **
decode_blob(const char *blob, int length, int *count)
{
  int n = 0;
  int i;
  int at = 0;
  char **items;

  if (blob == NULL || length <= 0 || blob[length - 1] != '\0')
    return NULL;
  if (length == 1)
    {
      items = calloc(1, sizeof(char *));
      if (items != NULL)
        *count = 0;
      return items;
    }
  for (i = 0; i < length; i++)
    if (blob[i] == '\0')
      n++;
  items = calloc((size_t) n + 1, sizeof(char *));
  if (items == NULL)
    return NULL;
  for (i = 0; i < n; i++)
    {
      size_t size = strlen(blob + at) + 1;
      items[i] = malloc(size);
      if (items[i] == NULL)
        {
          while (i-- > 0)
            free(items[i]);
          free(items);
          return NULL;
        }
      memcpy(items[i], blob + at, size);
      at += (int) size;
    }
  items[n] = NULL;
  *count = n;
  return items;
}

static void
free_items(char **items)
{
  int i;
  if (items == NULL)
    return;
  for (i = 0; items[i] != NULL; i++)
    free(items[i]);
  free(items);
}

static int
make_pipe(int pair[2])
{
#if defined(__linux__)
  return pipe2(pair, O_CLOEXEC);
#else
  if (pipe(pair) != 0)
    return -1;
  if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) != 0 ||
      fcntl(pair[1], F_SETFD, FD_CLOEXEC) != 0)
    {
      int saved = errno;
      close(pair[0]);
      close(pair[1]);
      errno = saved;
      return -1;
    }
  return 0;
#endif
}

static void
close_pair(int pair[2])
{
  if (pair[0] >= 0)
    close(pair[0]);
  if (pair[1] >= 0)
    close(pair[1]);
  pair[0] = pair[1] = -1;
}

static int
is_target(int fd, const visjail_fd *maps, int count)
{
  for (int i = 0; i < count; i++)
    if (maps[i].target_fd == fd)
      return 1;
  return 0;
}

/* Save sources outside the destination set before replacing stdio. This also
   handles cycles and makes dup2 clear CLOEXEC even for identity mappings. */
static int
save_fd(int source, const visjail_fd *maps, int count)
{
  int low = 3;
  for (;;)
    {
      int fd = fcntl(source, F_DUPFD_CLOEXEC, low);
      if (fd < 0 || !is_target(fd, maps, count))
        return fd;
      close(fd);
      low = fd + 1;
    }
}

static void
close_from_three(int keep, const visjail_fd *maps, int map_count)
{
#if defined(__linux__) && defined(__NR_close_range)
  for (unsigned first = 3;;)
    {
      unsigned next = (unsigned) keep >= first ? (unsigned) keep : UINT_MAX;
      for (int i = 0; i < map_count; i++)
        {
          unsigned target = (unsigned) maps[i].target_fd;
          if (target >= first && target < next)
            next = target;
        }
      if (first < next && syscall(__NR_close_range, first, next == UINT_MAX ? next : next - 1, 0U) != 0)
        break;
      if (next == UINT_MAX)
        return;
      first = next + 1;
    }
#endif
#if defined(__APPLE__)
  /* Close only the open descriptors. A host can raise RLIMIT_NOFILE to about
     one million; a close() of each possible number then takes about 100 ms.
     The list is a system call into a stack buffer, so the forked child does
     not allocate. A full buffer can be incomplete: then close each number. */
  {
    struct proc_fdinfo fds[4096];
    int size = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, (int) sizeof fds);
    if (size > 0 && (size_t) size < sizeof fds)
      {
        int count = size / (int) PROC_PIDLISTFD_SIZE;
        for (int i = 0; i < count; i++)
          if (fds[i].proc_fd >= 3 && fds[i].proc_fd != keep &&
              !is_target(fds[i].proc_fd, maps, map_count))
            close(fds[i].proc_fd);
        return;
      }
  }
#endif
  {
    /* An inherited descriptor can exceed today's soft limit. */
    for (int fd = 3; fd < 1048576; fd++)
      if (fd != keep && !is_target(fd, maps, map_count))
        close(fd);
  }
}

/* Give each caught signal its default action, as exec would. Until exec the child
   still has the handlers of its host. A JVM handler takes a signal for a thread that
   the child does not have, so a TERM sent before exec was lost. Ignored signals stay
   ignored, as exec keeps them. */
static void
default_caught_signals(void)
{
  struct sigaction current;
  struct sigaction fallback;

  memset(&fallback, 0, sizeof fallback);
  fallback.sa_handler = SIG_DFL;
  sigemptyset(&fallback.sa_mask);
  for (int signal_number = 1; signal_number < NSIG; signal_number++)
    {
      if (signal_number == SIGKILL || signal_number == SIGSTOP)
        continue;
      if (sigaction(signal_number, NULL, &current) != 0)
        continue;
      if ((current.sa_flags & SA_SIGINFO) != 0 ||
          (current.sa_handler != SIG_DFL && current.sa_handler != SIG_IGN))
        sigaction(signal_number, &fallback, NULL);
    }
}

static void
child_fail(const char *message)
{
  int saved = errno;
  dprintf(STDERR_FILENO, "visjail: %s: %s\n", message, strerror(saved));
  _exit(125);
}

static void
child_setup_failed(int fd)
{
  int saved = errno;
  ssize_t sent;
  do sent = write(fd, &saved, sizeof saved); while (sent < 0 && errno == EINTR);
  _exit(125);
}

static void
child_ready(int fd)
{
  char ready_byte = 1;
  ssize_t written;
  do written = write(fd, &ready_byte, 1); while (written < 0 && errno == EINTR);
  if (written != 1)
    child_fail("process group ready");
  close(fd);
}

static void
install_environment(char **env)
{
  environ = env;
}

static int
decode_status(int status)
{
  if (WIFEXITED(status))
    return WEXITSTATUS(status);
  if (WIFSIGNALED(status))
    return 128 + WTERMSIG(status);
  return 255;
}

static int
valid_op(const visjail_launch_op *op)
{
  switch (op->kind)
    {
    case VISJAIL_SETPGID:
      return !op->target && !op->value && !op->hard;
    case VISJAIL_UMASK:
      return !op->target && op->value >= 0 && op->value <= 0777 && !op->hard;
    case VISJAIL_SETRLIMIT:
      return (op->target == RLIMIT_CORE || op->target == RLIMIT_CPU ||
              op->target == RLIMIT_FSIZE || op->target == RLIMIT_NOFILE ||
              op->target == RLIMIT_AS) && op->value >= 0 && op->value <= op->hard &&
             (int64_t) (rlim_t) op->hard == op->hard;
    case VISJAIL_RESET_SIGNAL:
      return op->target > 0 && op->target < NSIG && op->target != SIGKILL &&
             op->target != SIGSTOP && !op->value && !op->hard;
    case VISJAIL_NICE:
      return !op->target && op->value > 0 && op->value <= 19 && !op->hard;
    default:
      return 0;
    }
}

static int
apply_op(const visjail_launch_op *op)
{
  struct sigaction action = {0};
  struct rlimit current;
  switch (op->kind)
    {
    case VISJAIL_SETPGID:
      return 0; /* Already established in place of setsid. */
    case VISJAIL_UMASK:
      umask((mode_t) op->value);
      return 0;
    case VISJAIL_SETRLIMIT:
      if (getrlimit(op->target, &current) < 0)
        return -1;
      if ((rlim_t) op->hard > current.rlim_max)
        {
          errno = EPERM;
          return -1;
        }
      current.rlim_cur = (rlim_t) op->value;
      current.rlim_max = (rlim_t) op->hard;
      return setrlimit(op->target, &current);
    case VISJAIL_RESET_SIGNAL:
      action.sa_handler = SIG_DFL;
      sigemptyset(&action.sa_mask);
      return sigaction(op->target, &action, NULL);
    case VISJAIL_NICE:
      {
        int now, want;
        errno = 0;
        now = getpriority(PRIO_PROCESS, 0);
        if (now == -1 && errno)
          return -1;
        /* Raise niceness by value, clamped to the weakest priority. */
        want = now + (int) op->value > 19 ? 19 : now + (int) op->value;
        if (want < now)
          want = now;
        return setpriority(PRIO_PROCESS, 0, want);
      }
    default:
      errno = EINVAL;
      return -1;
    }
}

int
visjail_spawn(const char *argv_blob, int argv_len,
              const char *env_blob, int env_len,
              const char *cwd, const char *profile,
               int flags, int rows, int cols,
               int proxy_port, int inbound_port,
              int result[VISJAIL_RESULT_COUNT],
              char *error, int error_cap)
{
  return visjail_spawn_v2(argv_blob, argv_len, env_blob, env_len, cwd, profile,
                          flags, rows, cols, proxy_port, inbound_port,
                          NULL, 0, NULL, 0, result, error, error_cap);
}

int visjail_spawn_v2(const char *argv_blob, int argv_len, const char *env_blob, int env_len,
    const char *cwd, const char *profile, int flags, int rows, int cols,
    int proxy_port, int inbound_port, const visjail_launch_op *ops, int op_count,
    const visjail_fd *fds, int fd_count, int result[VISJAIL_RESULT_COUNT], char *error, int error_cap)
{
  int new_group = 0;
  char **argv = NULL;
  char **env = NULL;
  int argc = 0;
  int envc = 0;
  int input[2] = {-1, -1};
  int output[2] = {-1, -1};
  int errors[2] = {-1, -1};
  int ready[2] = {-1, -1};
  int master = -1;
  int slave = -1;
  pid_t pid;
  int use_pty = (flags & VISJAIL_PTY) != 0;
  int merge_error = (flags & VISJAIL_MERGE_STDERR) != 0;
  int confined = (flags & VISJAIL_CONFINED) != 0;
#if defined(__APPLE__)
  pid_t owner = getpid();
  int mark_before_ready = confined;
#else
  int landlock = profile != NULL && !strncmp(profile, "landlock:", 9);
  int landlock_abi = 0;
  int mark_before_ready = confined && landlock;
#endif

  if (result == NULL)
    return answer_error(error, error_cap, "result buffer is required");
  for (int i = 0; i < VISJAIL_RESULT_COUNT; i++)
    result[i] = -1;
  if (op_count < 0 || op_count > VISJAIL_MAX_OPS || (op_count && !ops))
    return answer_error(error, error_cap, "invalid launch operation array");
  for (int i = 0; i < op_count; i++)
    {
      if (!valid_op(&ops[i]))
        return answer_error(error, error_cap, "invalid launch operation %d", i);
      if (ops[i].kind == VISJAIL_SETPGID)
        new_group = 1;
    }
  if (new_group && use_pty)
    return answer_error(error, error_cap, "setpgid conflicts with PTY session");
  if (fd_count < 0 || fd_count > VISJAIL_MAX_FDS || (fd_count && !fds))
    return answer_error(error, error_cap, "invalid descriptor array");
  /* Validate before creating pipes: a closed source must not alias one. */
  for (int i = 0; i < fd_count; i++)
    if (fds[i].target_fd < 3 || is_target(fds[i].target_fd, fds, i) ||
        fcntl(fds[i].source_fd, F_GETFD) < 0)
      return answer_error(error, error_cap, "invalid descriptor mapping %d", i);
  if (flags & ~(VISJAIL_PTY | VISJAIL_MERGE_STDERR | VISJAIL_CONFINED))
    return answer_error(error, error_cap, "unsupported spawn flags");
  if (proxy_port < 0 || proxy_port > 65535 || inbound_port < 0 || inbound_port > 65535)
    return answer_error(error, error_cap, "network bridge ports must be between 0 and 65535");
#if defined(__APPLE__)
  if (proxy_port || inbound_port)
    return answer_error(error, error_cap, "unsupported proxy_port or inbound_port; use seatbelt_profile");
  if (!confined && profile != NULL && profile[0] != '\0')
    return answer_error(error, error_cap, "seatbelt_profile requires confinement");
#else
  if (landlock)
    {
      if (!confined || proxy_port || inbound_port)
        return answer_error(error, error_cap, "Landlock requires confinement and no network bridge ports");
      landlock_abi = visjail_landlock_abi();
      if (landlock_abi < 3)
        return answer_error(error, error_cap, "Linux Landlock ABI 3 or newer is required for the unprivileged jail");
    }
  else if (profile != NULL && profile[0] != '\0')
    return answer_error(error, error_cap, "unsupported seatbelt_profile; use landlock or bubblewrap_argv");
  if (!confined && (proxy_port || inbound_port))
    return answer_error(error, error_cap, "proxy_port and inbound_port require confinement");
#endif
  argv = decode_blob(argv_blob, argv_len, &argc);
  env = decode_blob(env_blob, env_len, &envc);
  if (argv == NULL || argc == 0)
    {
      free_items(argv);
      free_items(env);
      return answer_error(error, error_cap, "argv must contain at least one string");
    }
  if (env == NULL)
    {
      free_items(argv);
      return answer_error(error, error_cap, "environment blob is invalid");
    }
  if (use_pty)
    {
      struct winsize size = {(unsigned short) rows, (unsigned short) cols, 0, 0};
      if (openpty(&master, &slave, NULL, NULL, &size) != 0)
        goto system_error;
      if (fcntl(master, F_SETFD, FD_CLOEXEC) != 0 ||
          fcntl(slave, F_SETFD, FD_CLOEXEC) != 0)
        goto system_error;
    }
  else if (make_pipe(input) != 0 || make_pipe(output) != 0 ||
           (!merge_error && make_pipe(errors) != 0))
    goto system_error;

  if (make_pipe(ready) != 0)
    goto system_error;
  pid = fork();
  if (pid < 0)
    goto system_error;
  if (pid == 0)
    {
      int saved_fds[VISJAIL_MAX_FDS];
      close(ready[0]);
      default_caught_signals();
      if (is_target(ready[1], fds, fd_count))
        {
          int copy = save_fd(ready[1], fds, fd_count);
          if (copy < 0)
            child_setup_failed(ready[1]);
          close(ready[1]);
          ready[1] = copy;
        }
      for (int i = 0; i < fd_count; i++)
        if ((saved_fds[i] = save_fd(fds[i].source_fd, fds, fd_count)) < 0)
          child_setup_failed(ready[1]);
      if ((new_group ? setpgid(0, 0) : setsid()) < 0)
        child_fail(new_group ? "setpgid" : "setsid");
      if (!mark_before_ready && !op_count && !fd_count)
        child_ready(ready[1]);
      if (use_pty)
        {
          if (ioctl(slave, TIOCSCTTY, 0) < 0)
            child_fail("TIOCSCTTY");
          if (dup2(slave, STDIN_FILENO) < 0 ||
              dup2(slave, STDOUT_FILENO) < 0 ||
              dup2(slave, STDERR_FILENO) < 0)
            child_fail("dup2 pty");
        }
      else
        {
          if (dup2(input[0], STDIN_FILENO) < 0 ||
              dup2(output[1], STDOUT_FILENO) < 0 ||
              dup2(merge_error ? output[1] : errors[1], STDERR_FILENO) < 0)
            child_fail("dup2 pipe");
        }
      for (int i = 0; i < fd_count; i++)
        if (dup2(saved_fds[i], fds[i].target_fd) < 0)
          child_setup_failed(ready[1]);
      close_from_three(ready[1], fds, fd_count);
      for (int i = 0; i < op_count; i++)
        if (apply_op(&ops[i]) < 0)
          child_setup_failed(ready[1]);
      if (!mark_before_ready && (op_count || fd_count))
        child_ready(ready[1]);
      install_environment(env);
      if (cwd != NULL && cwd[0] != '\0' && chdir(cwd) != 0)
        child_fail("chdir");
      if (!confined)
        {
          execvp(argv[0], argv);
          child_fail("execvp");
        }
#if defined(__APPLE__)
      {
        char *sandbox_error = NULL;
        if (profile == NULL || profile[0] == '\0')
          {
            errno = EINVAL;
            child_fail("Seatbelt profile is required");
          }
        if (sandbox_init(profile, 0, &sandbox_error) != 0)
          {
            if (sandbox_error != NULL)
              dprintf(STDERR_FILENO, "visjail: Seatbelt: %s\n", sandbox_error);
            sandbox_free_error(sandbox_error);
            _exit(125);
          }
        /* The mark is now visible. If an owner scan ran before that, the
           owner is dead and this child must not execute. Check parent identity
           as well as the pipe: another concurrent fork can inherit its reader. */
        if (getppid() != owner)
          _exit(125);
        child_ready(ready[1]);
        execvp(argv[0], argv);
        child_fail("execvp");
      }
#else
      if (landlock)
        {
          if (visjail_landlock_enter(profile, landlock_abi) < 0)
            child_setup_failed(ready[1]);
          child_ready(ready[1]);
          execve(argv[0], argv, env);
          child_fail("execve");
        }
      if (scope_signals() != 0)
        child_fail("Landlock signal scope");
      _exit(visjail_linux_bridge_run(argv, argc, proxy_port, inbound_port));
#endif
    }

  close(ready[1]); ready[1] = -1;
  int ready_value = 0;
  ssize_t received;
  do received = read(ready[0], &ready_value, sizeof ready_value);
  while (received < 0 && errno == EINTR);
#if defined(__linux__)
  if (!op_count && !fd_count && mark_before_ready && received != 1)
    {
      int saved = received == sizeof ready_value ? ready_value : (received < 0 ? errno : EIO);
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
      close_pair(input);
      close_pair(output);
      close_pair(errors);
      close_pair(ready);
      if (master >= 0) close(master);
      if (slave >= 0) close(slave);
      free_items(argv);
      free_items(env);
      return answer_error(error, error_cap, "Cannot enter Linux Landlock and seccomp jail: %s", strerror(saved));
    }
#endif
  if (received < 0 || ((op_count || fd_count) && received != 1))
    {
      int saved = received == sizeof ready_value ? ready_value : (received < 0 ? errno : EIO);
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
      errno = saved;
      goto system_error;
    }
  close_pair(ready);
  if (use_pty)
    {
      close(slave); slave = -1;
      result[0] = (int) pid;
      result[1] = master;
      result[2] = master;
      result[3] = master;
      master = -1;
    }
  else
    {
      close(input[0]); input[0] = -1;
      close(output[1]); output[1] = -1;
      if (!merge_error)
        { close(errors[1]); errors[1] = -1; }
      result[0] = (int) pid;
      result[1] = input[1]; input[1] = -1;
      result[2] = output[0]; output[0] = -1;
      result[3] = merge_error ? -1 : errors[0]; errors[0] = -1;
    }
  free_items(argv);
  free_items(env);
  return 0;

system_error:
  {
    int saved = errno;
    close_pair(input);
    close_pair(output);
    close_pair(errors);
    close_pair(ready);
    if (master >= 0) close(master);
    if (slave >= 0) close(slave);
    free_items(argv);
    free_items(env);
    errno = saved;
    return answer_error(error, error_cap, "%s", strerror(saved));
  }
}

int
visjail_read(int fd, void *buffer, int length)
{
  ssize_t n;
  do n = read(fd, buffer, (size_t) length); while (n < 0 && errno == EINTR);
  if (n < 0 && errno == EIO)
    return 0;
  return n < 0 ? -errno : (int) n;
}

int
visjail_write(int fd, const void *buffer, int length)
{
  ssize_t n;
  do n = write(fd, buffer, (size_t) length); while (n < 0 && errno == EINTR);
  return n < 0 ? -errno : (int) n;
}

int
visjail_close(int fd)
{
  return close(fd) == 0 ? 0 : -errno;
}

int
visjail_poll(int fd, int timeout_ms)
{
  struct pollfd item = {fd, POLLIN, 0};
  int answer;
  do answer = poll(&item, 1, timeout_ms); while (answer < 0 && errno == EINTR);
  if (answer < 0)
    return -errno;
  return answer == 0 ? 0 : 1;
}

int
visjail_wait(int pid, int nohang, int *exit_code)
{
  int status;
  pid_t answer;
#if defined(__linux__)
  /* Keep the child's PID (also its PGID) reserved while ending descendants. */
  siginfo_t info;
  int peek;
  if (pid <= 0) return -EINVAL;
  memset(&info, 0, sizeof info);
  do peek = waitid(P_PID, (id_t) pid, &info, WEXITED | WNOWAIT | (nohang ? WNOHANG : 0));
  while (peek < 0 && errno == EINTR);
  if (peek < 0) return -errno;
  if (info.si_pid == 0) return 0;
  if (getpgid((pid_t) pid) == (pid_t) pid)
    kill((pid_t) -pid, SIGKILL);
#endif
  do answer = waitpid((pid_t) pid, &status, nohang ? WNOHANG : 0);
  while (answer < 0 && errno == EINTR);
  if (answer == 0)
    return 0;
  if (answer < 0)
    return -errno;
  if (exit_code != NULL)
    *exit_code = decode_status(status);
  return 1;
}

int
visjail_kill(int pid, int signal_number)
{
  return kill((pid_t) -pid, signal_number) == 0 ? 0 : -errno;
}

#if defined(__APPLE__)
/* Exported by libsystem_sandbox, but no public header declares it. */
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
#define VISJAIL_FILTER_GLOBAL_NAME 2
#define VISJAIL_CHECK_NO_REPORT 0x40000000
#define VISJAIL_SWEEP_PASSES 64
#define VISJAIL_LIST_ATTEMPTS 4

/* A process that a profile with this owner confined: it is sandboxed, its profile
   allows the owner's Mach name and denies a name that no profile allows. Another
   sandbox gives the same answer for both names. */
static int
confined_by(pid_t pid, const char *service, const char *control)
{
  int type = VISJAIL_FILTER_GLOBAL_NAME | VISJAIL_CHECK_NO_REPORT;
  return sandbox_check(pid, NULL, 0) == 1
         && sandbox_check(pid, "mach-lookup", type, service) == 0
         && sandbox_check(pid, "mach-lookup", type, control) == 1;
}

static int
contains_pid(const pid_t *pids, int count, pid_t pid)
{
  for (int i = 0; i < count; i++)
    if (pids[i] == pid)
      return 1;
  return 0;
}

/* A full buffer can mean that new processes appeared after the size query. */
static int
list_all_pids(pid_t **result)
{
  const int limit = INT_MAX / (int) sizeof(pid_t);
  int room = proc_listallpids(NULL, 0);
  if (room <= 0 || room > limit - 64)
    return -EAGAIN;
  room += 64;
  for (int attempt = 0; attempt < VISJAIL_LIST_ATTEMPTS; attempt++)
    {
      pid_t *pids = calloc((size_t) room, sizeof(pid_t));
      if (pids == NULL)
        return -ENOMEM;
      int n = proc_listallpids(pids, room * (int) sizeof(pid_t));
      if (n > 0 && n < room)
        {
          *result = pids;
          return n;
        }
      free(pids);
      if (n <= 0 || room == limit)
        break;
      room = room > limit / 2 ? limit : room * 2;
    }
  return -EAGAIN;
}

int
visjail_end_confined(const char *service)
{
  char control[512];
  pid_t *stopped = NULL;
  int count = 0;
  int capacity = 0;
  int changed = 1;
  int error = 0;
  pid_t self = getpid();

  if (service == NULL || service[0] == '\0'
      || snprintf(control, sizeof control, "%s.control", service) >= (int) sizeof control)
    return -EINVAL;
  /* Stop first: a stopped process cannot fork, so a pass that finds no new
     process has them all. The kill comes after the last pass. */
  for (int pass = 0; changed && !error && pass < VISJAIL_SWEEP_PASSES; pass++)
    {
      pid_t *pids = NULL;
      int n = list_all_pids(&pids);
      if (n < 0)
        {
          error = n;
          break;
        }
      changed = 0;
      for (int i = 0; i < n; i++)
        {
          pid_t pid = pids[i];
          if (pid <= 1 || pid == self || contains_pid(stopped, count, pid))
            continue;
          if (!confined_by(pid, service, control) || kill(pid, SIGSTOP) != 0)
            continue;
          /* The pid can belong to another process after the check. */
          if (!confined_by(pid, service, control))
            {
              kill(pid, SIGCONT);
              continue;
            }
          if (count == capacity)
            {
              int grown = capacity == 0 ? 64 : capacity * 2;
              pid_t *larger = realloc(stopped, (size_t) grown * sizeof(pid_t));
              if (larger == NULL)
                {
                  kill(pid, SIGKILL);
                  error = -ENOMEM;
                  break;
                }
              stopped = larger;
              capacity = grown;
            }
          stopped[count++] = pid;
          changed = 1;
        }
      free(pids);
    }
  for (int i = 0; i < count; i++)
    kill(stopped[i], SIGKILL);
  free(stopped);
  return error ? error : changed ? -EAGAIN : count;
}

static int
loopback_address(const struct in_sockinfo *in, int local)
{
  if (in->insi_vflag & INI_IPV4)
    {
      struct in_addr address = local ? in->insi_laddr.ina_46.i46a_addr4
                                     : in->insi_faddr.ina_46.i46a_addr4;
      return (ntohl(address.s_addr) >> 24) == 127;
    }
  if (in->insi_vflag & INI_IPV6)
    {
      const struct in6_addr *address = local ? &in->insi_laddr.ina_6 : &in->insi_faddr.ina_6;
      return IN6_IS_ADDR_LOOPBACK(address)
             || (IN6_IS_ADDR_V4MAPPED(address) && address->s6_addr[12] == 127);
    }
  return 0;
}

/* Whether pid holds a TCP socket from loopback peer_port to loopback server_port. */
static int
holds_connection(pid_t pid, int server_port, int peer_port)
{
  int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
  struct proc_fdinfo *fds;
  int found = 0;
  int n;

  if (size <= 0)
    return 0;
  size += 16 * (int) sizeof *fds;
  fds = malloc((size_t) size);
  if (fds == NULL)
    return -ENOMEM;
  n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, size) / (int) sizeof *fds;
  for (int i = 0; i < n && !found; i++)
    {
      struct socket_fdinfo info;
      const struct in_sockinfo *in;
      if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET
          || proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof info)
             != (int) sizeof info
          || info.psi.soi_kind != SOCKINFO_TCP)
        continue;
      in = &info.psi.soi_proto.pri_tcp.tcpsi_ini;
      found = ntohs((uint16_t) in->insi_lport) == peer_port
              && ntohs((uint16_t) in->insi_fport) == server_port
              && loopback_address(in, 1) && loopback_address(in, 0);
    }
  free(fds);
  return found;
}

int
visjail_loopback_peer_confined(int server_port, int peer_port, const char *mark,
                               const char *own_service)
{
  char control[512];
  int type = VISJAIL_FILTER_GLOBAL_NAME | VISJAIL_CHECK_NO_REPORT;
  int room;
  pid_t *pids;
  int n;
  int found = 0;

  if (server_port < 1 || server_port > 65535 || peer_port < 1 || peer_port > 65535
      || mark == NULL || mark[0] == '\0'
      || snprintf(control, sizeof control, "%s.control", mark) >= (int) sizeof control)
    return -EINVAL;
  room = proc_listpids(PROC_UID_ONLY, getuid(), NULL, 0);
  if (room <= 0)
    return -errno;
  room += 64 * (int) sizeof(pid_t);
  pids = malloc((size_t) room);
  if (pids == NULL)
    return -ENOMEM;
  n = proc_listpids(PROC_UID_ONLY, getuid(), pids, room) / (int) sizeof(pid_t);
  for (int i = 0; i < n && found == 0; i++)
    {
      pid_t pid = pids[i];
      /* The fd holder counts, not the process that opened the socket: a parent can
         pass the connection to a child and exit. */
      if (pid <= 1 || !confined_by(pid, mark, control))
        continue;
      if (own_service != NULL && own_service[0] != '\0'
          && sandbox_check(pid, "mach-lookup", type, own_service) == 0)
        continue;
      found = holds_connection(pid, server_port, peer_port);
    }
  free(pids);
  return found;
}
#endif
