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
#ifdef __linux__
#include <sys/vfs.h>
#include <linux/magic.h>
#endif
#if defined(__linux__)
#include "network_bridge.h"
#include "namespace_run.h"
#ifdef VIS_SETUP
#include "close_interval.h"
#endif
#ifndef VIS_SETUP
#include "namespace_plan.h"
#endif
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

#if defined(VIS_SETUP)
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
#endif

#if !defined(VIS_SETUP)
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

#endif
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

#if !defined(VIS_SETUP)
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

#endif
#if defined(__linux__)
static int above_stdio(int *slot)
{
  if (*slot < 0 || *slot > 2) return 0;
  int fd = fcntl(*slot, F_DUPFD_CLOEXEC, 3);
  if (fd < 0) return -1;
  close(*slot);
  *slot = fd;
  return 0;
}
#endif

#if !defined(VIS_SETUP)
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

#endif
static int
is_target(int fd, const visjail_fd *maps, int count)
{
  for (int i = 0; i < count; i++)
    if (maps[i].target_fd == fd)
      return 1;
  return 0;
}

#if !defined(__linux__) || defined(VIS_SETUP)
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

static _Noreturn void child_setup_failed(int fd);
static void
close_from_three(int keep, const visjail_fd *maps, int map_count)
{
#if defined(__linux__)
  for (unsigned first = 3;;)
    {
      unsigned next = (unsigned) keep >= first ? (unsigned) keep : UINT_MAX;
      for (int i = 0; i < map_count; i++)
        {
          unsigned target = (unsigned) maps[i].target_fd;
          if (target >= first && target < next)
            next = target;
        }
      if (first < next && close_interval(first, next == UINT_MAX ? next : next - 1) != 0)
        child_setup_failed(keep);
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

#endif
#if defined(__APPLE__)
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

#endif
#if !defined(__linux__) || defined(VIS_SETUP)
static void
child_fail(const char *message)
{
  int saved = errno;
  dprintf(STDERR_FILENO, "visjail: %s: %s\n", message, strerror(saved));
  _exit(125);
}

static _Noreturn void
child_setup_failed(int fd)
{
  int saved = errno ? errno : EIO;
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

#endif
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

#if !defined(__linux__) || defined(VIS_SETUP)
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

#endif
#if defined(__linux__)
#include <pthread.h>
#include <sys/socket.h>
/* Private same-build frame. No pointers or ambient environment cross exec. */
#include <sys/mman.h>
#include <spawn.h>
struct launch_frame {
  sigset_t caller_mask;
  pid_t owner;
  int flags, proxy, inbound, argc_bytes, env_bytes, op_count, fd_count, supervised;
  size_t cwd_bytes, profile_bytes;
  visjail_launch_op ops[VISJAIL_MAX_OPS];
  int targets[VISJAIL_MAX_FDS];
};
enum { REQUEST = 3, READY = 4, IMAGE = 5, EXTRA = 6 };
#define LOCKS (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)
#ifndef VIS_SETUP
/* Only namespace launches use a private reaper. Neither SIGCHLD disposition
   nor subreaper state is changed in the embedding process. */
struct control_slot {
  pid_t owner, child;
  int fd;
  struct control_slot *next;
};
static pthread_mutex_t control_lock = PTHREAD_MUTEX_INITIALIZER;
static struct control_slot *controls;
static void publish_control(struct control_slot *slot, pid_t pid, int fd)
{
  slot->owner = getpid(); slot->child = pid; slot->fd = fd;
  pthread_mutex_lock(&control_lock);
  slot->next = controls;
  controls = slot;
  pthread_mutex_unlock(&control_lock);
}
/* Caller serializes signal vs final wait. No blocking I/O under the lock. */
static int route_control(pid_t pid, int sig, int release)
{
  int rc = 1;
  pthread_mutex_lock(&control_lock);
  for (struct control_slot **at = &controls; *at; at = &(*at)->next) {
    struct control_slot *s = *at;
    if (s->owner != getpid() || s->child != pid) continue;
    if (release) {
      *at = s->next;
      syscall(SYS_close, s->fd);
      free(s);
      rc = 0;
    } else if (sig == SIGKILL) {
      rc = shutdown(s->fd, SHUT_RDWR) == 0 ? 0 : -errno;
    } else {
      long n;
      do n = syscall(SYS_sendto, s->fd, &sig, sizeof sig, MSG_DONTWAIT | MSG_NOSIGNAL, NULL, 0);
      while (n < 0 && errno == EINTR);
      rc = n == sizeof sig ? 0 : -errno;
    }
    break;
  }
  pthread_mutex_unlock(&control_lock);
  return rc;
}
extern const unsigned char setup_start[], setup_end[];
static int append_block(int fd, const void *buf, size_t size) {
  const unsigned char *p = buf;
  while (size) {
    ssize_t n = write(fd, p, size);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    size -= (size_t)n;
    p += n;
  }
  return 0;
}
static int start_setup(pid_t *child, struct launch_frame *frame,
                       const char *args, const char *env, const char *cwd,
                       const char *profile, int *sources) {
  int count = EXTRA + frame->fd_count + frame->supervised;
  int saved[EXTRA + 1 + VISJAIL_MAX_FDS], used = 0;
  int req = -1, image = -1, err = 0;
  posix_spawn_file_actions_t actions;
  if (sigprocmask(SIG_SETMASK, NULL, &frame->caller_mask)) return -1;
  req = memfd_create("vis-request", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (req < 0) return -1;
  image = memfd_create("vis-setup", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (image < 0 || append_block(image, setup_start, (uintptr_t)setup_end - (uintptr_t)setup_start) ||
      fchmod(image, 0500) || fcntl(image, F_ADD_SEALS, LOCKS) ||
      append_block(req, frame, sizeof *frame) || append_block(req, args, frame->argc_bytes) ||
      append_block(req, env, frame->env_bytes) || append_block(req, cwd, frame->cwd_bytes) ||
      append_block(req, profile, frame->profile_bytes) || fcntl(req, F_ADD_SEALS, LOCKS)) {
    err = errno ? errno : EIO;
    goto out;
  }
  sources[REQUEST] = req;
  sources[IMAGE] = image;
  err = posix_spawn_file_actions_init(&actions);
  if (err) goto out;
  /* Reserve sources outside the destination set. No CLOEXEC window. */
  for (int i = 0; i < count; ++i) {
    int fd = fcntl(sources[i], F_DUPFD_CLOEXEC, count);
    if (fd < 0) { err = errno; break; }
    saved[used++] = fd;
    err = posix_spawn_file_actions_adddup2(&actions, fd, i);
    if (err) break;
  }
  if (!err) err = posix_spawn_file_actions_addclosefrom_np(&actions, count);
  char *args_out[] = {"vis-setup", NULL}, *empty[] = {NULL};
  if (!err) {
    posix_spawnattr_t attr;
    sigset_t hold;
    err = posix_spawnattr_init(&attr);
    if (!err) {
      if (sigfillset(&hold)) err = errno;
      if (!err) err = posix_spawnattr_setsigmask(&attr, &hold);
      if (!err) err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
      if (!err) err = posix_spawn(child, "/proc/self/fd/5", &actions, &attr, args_out, empty);
      posix_spawnattr_destroy(&attr);
    }
  }
  posix_spawn_file_actions_destroy(&actions);
out:
  while (used) close(saved[--used]);
  close(req);
  if (image >= 0) close(image);
  if (err) { errno = err; return -1; }
  return 0;
}
#else
static volatile sig_atomic_t active_group;
static void relay_signal(int sig)
{
  int saved = errno;
  if (active_group > 1) kill(-active_group, sig);
  errno = saved;
}
/* Process pidfd, not the lifetime of the individual thread calling fork.
   Workload gets its own group and its original signal state. */
static _Noreturn void setup_error(int fd, int error) {
  errno = error;
  child_setup_failed(fd);
}
static void private_reaper(pid_t owner, int control, int ready)
{
  int parent = syscall(SYS_pidfd_open, owner, 0);
  if (getppid() != owner) setup_error(ready, ESRCH);
  if (parent < 0 || above_stdio(&parent) || setsid() < 0 ||
      prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
    child_setup_failed(ready);
  struct sigaction action = {.sa_handler = relay_signal, .sa_flags = SA_RESTART};
  sigset_t before, block;
  if (sigemptyset(&action.sa_mask) || sigfillset(&block) || sigprocmask(SIG_SETMASK, &block, &before))
    child_setup_failed(ready);
  int gate[2];
  if (pipe2(gate, O_CLOEXEC) || above_stdio(&gate[0]) || above_stdio(&gate[1]))
    child_setup_failed(ready);
  pid_t guardian = getpid(), worker = fork();
  if (worker < 0) child_setup_failed(ready);
  if (!worker) {
    char token;
    /* The guardian is the only reporter until the grant is consumed. */
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || close(gate[1]) || getppid() != guardian)
      _exit(125);
    ssize_t n;
    do n = read(gate[0], &token, 1); while (n < 0 && errno == EINTR);
    if (n != 1 || token != 'G') _exit(125);
    if (close(gate[0]) ||
        close(control) || close(parent) || sigprocmask(SIG_SETMASK, &before, NULL))
      child_setup_failed(ready);
    return;
  }
  /* Keep pid and pgid reserved until the last group signal. */
  int code = 125, status, granted = 0;
  /* Keep the caller's dump policy in the mapping worker. Harden the
     guardian before granting entry. Never turn dumpability on. */
  if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
      dup3(parent, 0, O_CLOEXEC) < 0 || dup3(control, 1, O_CLOEXEC) < 0 ||
      dup3(gate[1], 2, O_CLOEXEC) < 0 || close_interval(3, READY-1) ||
      close_interval(READY+1, ~0U)) goto stop;
  int signals[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH};
  active_group = worker;
  for (size_t i = 0; i < sizeof signals / sizeof *signals; ++i)
    if (sigaction(signals[i], &action, NULL) || sigdelset(&block, signals[i])) goto stop;
  int monitor = syscall(SYS_pidfd_open, worker, 0);
  if (monitor < 0 || sigprocmask(SIG_SETMASK, &block, NULL)) goto stop;
  struct pollfd fds[] = {{0,POLLIN,0}, {1,POLLIN,0}, {monitor,POLLIN,0}};
  int initial = poll(fds, 3, 0);
  if (initial > 0) errno = ECANCELED;
  if (initial || write(2, "G", 1) != 1) goto stop;
  granted = 1;
  if (close(ready) || close(2)) goto stop;
  for (;;) {
    int rc = poll(fds, 3, -1);
    if (rc < 0 && errno == EINTR) continue;
    if (rc <= 0 || fds[0].revents || fds[2].revents) break;
    if (vis_dispatch_control(fds[1], worker)) break;
  }
stop:
  if (!granted) {
    int failure = errno ? errno : EIO;
    ssize_t sent;
    do sent = write(ready, &failure, sizeof failure); while (sent < 0 && errno == EINTR);
    close(ready);
  }
  active_group = 0;
  kill(-worker, SIGKILL);
  kill(worker, SIGKILL);
  for (;;) {
    pid_t got = waitpid(-1, &status, 0);
    if (got < 0 && errno == EINTR) continue;
    if (got < 0) _exit(errno == ECHILD ? code : 125);
    if (got == worker) code = decode_status(status);
  }
}
static char *field(char **cursor, size_t *left, size_t n) {
  if (!n || n > *left || (*cursor)[n-1]) setup_error(READY, EINVAL);
  char *out = *cursor;
  *cursor += n;
  *left -= n;
  return out;
}
int main(void) {
  struct stat st;
  int seals = fcntl(REQUEST, F_GET_SEALS);
  if (seals < 0 || close(IMAGE) || fstat(REQUEST, &st)) child_setup_failed(READY);
  if ((seals & LOCKS) != LOCKS ||
      st.st_size < (off_t)sizeof(struct launch_frame)) setup_error(READY, EINVAL);
  size_t size = (size_t)st.st_size;
  struct launch_frame *f = mmap(NULL, size, PROT_READ, MAP_PRIVATE, REQUEST, 0);
  if (f == MAP_FAILED || close(REQUEST)) child_setup_failed(READY);
  if (f->owner != getppid()) setup_error(READY, ESRCH);
  if (f->argc_bytes <= 0 || f->env_bytes <= 0 ||
      (unsigned)f->op_count > VISJAIL_MAX_OPS || (unsigned)f->fd_count > VISJAIL_MAX_FDS)
    setup_error(READY, EINVAL);
  size_t left = size - sizeof *f;
  char *cursor = (char *)(f+1);
  int argc = 0, envc = 0;
  char **argv = decode_blob(field(&cursor, &left, f->argc_bytes), f->argc_bytes, &argc);
  char **env = decode_blob(field(&cursor, &left, f->env_bytes), f->env_bytes, &envc);
  const char *cwd = f->cwd_bytes ? field(&cursor, &left, f->cwd_bytes) : NULL;
  const char *profile = f->profile_bytes ? field(&cursor, &left, f->profile_bytes) : NULL;
  int confined = !!(f->flags & VISJAIL_CONFINED), use_pty = !!(f->flags & VISJAIL_PTY);
  int landlock = profile && !strncmp(profile, "landlock:", 9);
  int landlock_abi = landlock ? visjail_landlock_abi() : 0;
  if (!argv || !env) setup_error(READY, ENOMEM);
  if (left || !argc || f->supervised != (confined && !landlock)) setup_error(READY, EINVAL);
  int proxy_port = f->proxy, inbound_port = f->inbound;
  int op_count = f->op_count, fd_count = f->fd_count, new_group = 0;
  const visjail_launch_op *ops = f->ops;
  int saved_fds[VISJAIL_MAX_FDS], ready[2] = {-1, READY};
  visjail_fd fds[VISJAIL_MAX_FDS];
  for (int i = 0; i < op_count; ++i) {
    if (!valid_op(&ops[i])) setup_error(READY, EINVAL);
    if (ops[i].kind == VISJAIL_SETPGID) new_group = 1;
  }
  for (int i = 0; i < fd_count; ++i) {
    fds[i].source_fd = EXTRA + f->supervised + i;
    fds[i].target_fd = f->targets[i];
    if (fds[i].target_fd < 3 || is_target(fds[i].target_fd, fds, i)) setup_error(READY, EINVAL);
  }
  int background = !!(f->flags & VISJAIL_BACKGROUND);
  if (background && (f->flags != (VISJAIL_CONFINED | VISJAIL_BACKGROUND) || landlock ||
                     proxy_port || inbound_port || fd_count != 1 || fds[0].target_fd != 3 || op_count))
    setup_error(READY, EINVAL);
  if (background) {
    struct stat st;
    struct statfs fs;
    int writer = fds[0].source_fd;
    int mode = fcntl(writer, F_GETFL);
    if (mode < 0 || (mode & O_ACCMODE) != O_WRONLY || fstat(writer, &st) ||
        !S_ISFIFO(st.st_mode) || fstatfs(writer, &fs) || fs.f_type != PIPEFS_MAGIC ||
        fcntl(writer, F_SETFL, mode | O_NONBLOCK))
      setup_error(READY, EINVAL);
  }
  if (f->supervised) private_reaper(f->owner, EXTRA, READY);
  int mark_before_ready = confined;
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
        child_setup_failed(ready[1]);

  if (use_pty && (!confined || landlock) && ioctl(0, TIOCSCTTY, 0) < 0)
    child_setup_failed(ready[1]);
      for (int i = 0; i < fd_count; i++)
        if (dup2(saved_fds[i], fds[i].target_fd) < 0)
          child_setup_failed(ready[1]);
      close_from_three(ready[1], fds, fd_count);
      for (int i = 0; i < op_count; i++)
        if (apply_op(&ops[i]) < 0)
          child_setup_failed(ready[1]);
      if ((!confined || landlock) && sigprocmask(SIG_SETMASK, &f->caller_mask, NULL))
        child_setup_failed(ready[1]);
      install_environment(env);
      if ((!confined || landlock) && cwd != NULL && cwd[0] != '\0' && chdir(cwd) != 0)
        child_setup_failed(ready[1]);
      if (!mark_before_ready) child_ready(ready[1]);
      if (!confined)
        {
          execvp(argv[0], argv);
          child_fail("execvp");
        }
      if (landlock)
        {
          if (visjail_landlock_enter(profile, landlock_abi) < 0)
            child_setup_failed(ready[1]);
          child_ready(ready[1]);
          execve(argv[0], argv, env);
          child_fail("execve");
        }
      if (scope_signals() != 0)
        child_setup_failed(ready[1]);
      if (vis_private_signals(&f->caller_mask)) child_setup_failed(ready[1]);
      child_ready(ready[1]);
      if (background)
        _exit(vis_namespace_run(argc, argv, 0, 0, vis_capture(argc, argv, 0), 3));
      _exit(visjail_linux_bridge_run(argv, argc, proxy_port, inbound_port, use_pty));
}
#endif
#endif
#ifndef VIS_SETUP
int
visjail_spawn(const char *argv_blob, int argv_len,
              const char *env_blob, int env_len,
              const char *cwd, const char *profile,
               int flags, int rows, int cols,
               int proxy_port, int inbound_port,
              int result[VISJAIL_RESULT_COUNT],
              char *error, int error_cap)
{
  /* The legacy entry never accepts a leaf request. */
  int legacy_leaf = flags & VISJAIL_LEAF_NO_TASKS;
  return visjail_spawn_v2(argv_blob, argv_len, env_blob, env_len, cwd, profile,
                          legacy_leaf ? -1 : flags, rows, cols, proxy_port, inbound_port,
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
  pid_t owner = getpid();
#if defined(__APPLE__)
  int mark_before_ready = confined;
#else
  int landlock = profile != NULL && !strncmp(profile, "landlock:", 9);
  struct control_slot *slot = NULL;
  int channel[2] = {-1,-1};
  int landlock_abi = 0;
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
  if (flags & VISJAIL_BACKGROUND) {
#if defined(__linux__)
    if (flags != (VISJAIL_CONFINED | VISJAIL_BACKGROUND) || landlock || proxy_port || inbound_port ||
        fd_count != 1 || fds[0].target_fd != 3 || op_count != 0)
      return answer_error(error, error_cap, "invalid namespace background request");
#else
    return answer_error(error, error_cap, "background status requires Linux namespaces");
#endif
  }
  if (flags & VISJAIL_LEAF_NO_TASKS) {
#if defined(__linux__)
    if (flags != (VISJAIL_CONFINED | VISJAIL_LEAF_NO_TASKS) || landlock || proxy_port || inbound_port || op_count || fd_count)
      return answer_error(error, error_cap, "invalid namespace leaf request");
#else
    return answer_error(error, error_cap, "leaf requires Linux namespaces");
#endif
  }
  if (flags & ~(VISJAIL_PTY | VISJAIL_MERGE_STDERR | VISJAIL_CONFINED | VISJAIL_BACKGROUND | VISJAIL_LEAF_NO_TASKS))
    return answer_error(error, error_cap, "unsupported spawn flags");
  if (proxy_port < 0 || proxy_port > 65535 || inbound_port < 0 || inbound_port > 65535)
    return answer_error(error, error_cap, "network bridge ports must be between 0 and 65535");
#if defined(__APPLE__)
  if (proxy_port || inbound_port)
    return answer_error(error, error_cap, "unsupported proxy_port or inbound_port; use seatbelt_profile");
  if (!confined && profile != NULL && profile[0] != '\0')
    return answer_error(error, error_cap, "seatbelt_profile requires confinement");
#else
  if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1)
    return answer_error(error, error_cap, "Linux setup unavailable under caller dump policy");
  if (landlock)
    {
      if (!confined || proxy_port || inbound_port)
        return answer_error(error, error_cap, "Landlock requires confinement and no network bridge ports");
      landlock_abi = visjail_landlock_abi();
      if (landlock_abi < 3)
        return answer_error(error, error_cap, "Linux Landlock ABI 3 or newer is required for the unprivileged jail");
    }
  else if (profile != NULL && profile[0] != '\0')
    return answer_error(error, error_cap, "unsupported seatbelt_profile; use landlock or namespace_argv");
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
#if defined(__linux__)
  if (confined && !landlock)
    {
      struct ns_plan plan;
      if (!parse_plan(argv, argc, proxy_port || inbound_port, &plan) ||
          plan.no_tasks != !!(flags & VISJAIL_LEAF_NO_TASKS) || (plan.no_tasks && envc))
        {
          free_items(argv);
          free_items(env);
          return answer_error(error, error_cap, "invalid namespace plan");
        }
    }
#endif
  if (use_pty)
    {
      struct winsize size = {(unsigned short) rows, (unsigned short) cols, 0, 0};
#if defined(__linux__)
      int flags = O_RDWR | O_NOCTTY | O_CLOEXEC;
      master = posix_openpt(flags);
      if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0)
        goto system_error;
      /* Open the linked slave atomically, without a path-based fallback. */
      slave = ioctl(master, TIOCGPTPEER, flags);
      if (slave < 0)
        goto system_error;
      /* Match openpty with NULL termios and best-effort sizing on Linux. */
      (void) ioctl(slave, TIOCSWINSZ, &size);
#else
      if (openpty(&master, &slave, NULL, NULL, &size) != 0)
        goto system_error;
      if (fcntl(master, F_SETFD, FD_CLOEXEC) != 0 ||
          fcntl(slave, F_SETFD, FD_CLOEXEC) != 0)
        goto system_error;
#endif
    }
  else if (make_pipe(input) != 0 || make_pipe(output) != 0 ||
           (!merge_error && make_pipe(errors) != 0))
    goto system_error;

  if (make_pipe(ready) != 0)
    goto system_error;
#if defined(__linux__)
  int *internal[] = {&master, &slave, &input[0], &input[1], &output[0], &output[1],
                     &errors[0], &errors[1], &ready[0], &ready[1]};
  for (size_t j = 0; j < sizeof internal / sizeof *internal; ++j)
    if (above_stdio(internal[j])) goto system_error;
  if (confined && !landlock) {
    slot = calloc(1, sizeof *slot);
    if (!slot || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel) ||
        above_stdio(&channel[0]) || above_stdio(&channel[1])) goto system_error;
  }
#endif
#if defined(__linux__)
  struct launch_frame frame = {
    .owner = owner, .flags = flags, .proxy = proxy_port, .inbound = inbound_port,
    .argc_bytes = argv_len, .env_bytes = env_len, .op_count = op_count, .fd_count = fd_count,
    .supervised = slot != NULL, .cwd_bytes = cwd ? strlen(cwd)+1 : 0,
    .profile_bytes = profile ? strlen(profile)+1 : 0
  };
  int sources[EXTRA + 1 + VISJAIL_MAX_FDS] = {
    use_pty ? slave : input[0], use_pty ? slave : output[1],
    use_pty ? slave : merge_error ? output[1] : errors[1], [READY] = ready[1]
  };
  if (slot) sources[EXTRA] = channel[1];
  for (int i = 0; i < fd_count; i++) {
    sources[EXTRA + frame.supervised + i] = fds[i].source_fd;
    frame.targets[i] = fds[i].target_fd;
  }
  for (int i = 0; i < op_count; ++i) frame.ops[i] = ops[i];
  if (start_setup(&pid, &frame, argv_blob, env_blob, cwd, profile, sources)) goto system_error;
#else
  pid = fork();
  if (pid < 0)
    goto system_error;
  if (pid == 0)
    {
      int saved_fds[VISJAIL_MAX_FDS];
      close(ready[0]);
      default_caught_signals();
#if defined(__linux__)
      if (slot) {
        close(channel[0]);
        private_reaper(owner, channel[1], ready[1]);
      }
#endif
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
          if (
#if defined(__linux__)
              (!confined || landlock) &&
#endif
              ioctl(slave, TIOCSCTTY, 0) < 0)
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
      if (vis_private_signals()) child_setup_failed(ready[1]);
      child_ready(ready[1]);
      _exit(visjail_linux_bridge_run(argv, argc, proxy_port, inbound_port, use_pty));
#endif
    }
#endif

#if defined(__linux__)
  if (slot) { close(channel[1]); channel[1] = -1; }
#endif
  close(ready[1]); ready[1] = -1;
  int ready_value = 0;
  ssize_t received;
  do received = read(ready[0], &ready_value, sizeof ready_value);
  while (received < 0 && errno == EINTR);
#if defined(__linux__)
  if (received != 1 || *(unsigned char *)&ready_value != 1)
    {
      int saved = received == sizeof ready_value ? ready_value : (received < 0 ? errno : EIO);
      if (slot) shutdown(channel[0], SHUT_RDWR);
      else {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
      }
      while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
      close_pair(channel);
      free(slot);
      close_pair(input);
      close_pair(output);
      close_pair(errors);
      close_pair(ready);
      if (master >= 0) close(master);
      if (slave >= 0) close(slave);
      free_items(argv);
      free_items(env);
      return answer_error(error, error_cap, !confined ? "Cannot prepare Linux child: %s" : landlock ? "Cannot enter Linux Landlock and seccomp jail: %s" :
                          "Cannot prepare Linux namespace supervisor: %s", strerror(saved));
    }
#endif
  if (received < 0 || ((op_count || fd_count) && received != 1))
    {
      int saved = received == sizeof ready_value ? ready_value : (received < 0 ? errno : EIO);
#if defined(__linux__)
      if (slot) shutdown(channel[0], SHUT_RDWR);
      else
#endif
      {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
      }
      while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
      errno = saved;
      goto system_error;
    }
#if defined(__linux__)
  if (slot) publish_control(slot, pid, channel[0]);
#endif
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
#if defined(__linux__)
    close_pair(channel);
    free(slot);
#endif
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

static int
wait_child(int pid, int nohang, int *exit_code, int raw)
{
  int status;
  pid_t answer;
#if defined(__linux__)
  /* Keep the child's PID (also its PGID) reserved while ending descendants. */
  siginfo_t info;
  int peek;
  if (pid <= 1) return -EINVAL;
  memset(&info, 0, sizeof info);
  do peek = waitid(P_PID, (id_t) pid, &info, WEXITED | WNOWAIT | (nohang ? WNOHANG : 0));
  while (peek < 0 && errno == EINTR);
  if (peek < 0) return -errno;
  if (info.si_pid == 0) return 0;
  if (route_control(pid, 0, 1) && getpgid((pid_t) pid) == (pid_t) pid)
    kill((pid_t) -pid, SIGKILL);
#endif
  do answer = waitpid((pid_t) pid, &status, nohang ? WNOHANG : 0);
  while (answer < 0 && errno == EINTR);
  if (answer == 0)
    return 0;
  if (answer < 0)
    return -errno;
  if (exit_code != NULL)
    *exit_code = raw ? status : decode_status(status);
  return 1;
}

int visjail_wait(int pid, int nohang, int *exit_code) {
  return wait_child(pid, nohang, exit_code, 0);
}
#if defined(__linux__)
int visjail_wait_status(int pid, int nohang, int *status) {
  return wait_child(pid, nohang, status, 1);
}
#endif

int
visjail_kill(int pid, int signal_number)
{
  if (pid <= 1) return -EINVAL;
#if defined(__linux__)
  /* ABI2 callers serialize wait and signal for their direct child. */
  siginfo_t info = {0};
  int rc;
  do rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT);
  while (rc < 0 && errno == EINTR);
  if (rc < 0) return -errno;
  if (getpgid(pid) != pid) return -ESRCH;
  if (signal_number < 0 || signal_number >= NSIG) return -EINVAL;
  if (signal_number) {
    int result = route_control(pid, signal_number, 0);
    if (result != 1) return result;
  }
#endif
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
#endif
