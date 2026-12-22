/* Relay EOF drains its direction while the principal lives. Principal exit
   cancels all remaining streams, including buffered data. ABI2 requires an
   exclusive reaper and serialized wait/signal calls. FD cleanup assumes a
   private table and trusted procfs before guest entry. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "network_bridge.h"

#if defined(__linux__)

#include <arpa/inet.h>
#include <sys/mman.h>
#include "close_interval.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "namespace_run.h"

enum bridge_kind
{
  BRIDGE_OUTBOUND = 1,
  BRIDGE_INBOUND = 2
};

struct direction
{
  int source;
  int destination;
  unsigned char buffer[16384];
  size_t offset;
  size_t length;
  int eof;
  int shutdown_sent;
};

static int
decode_status(int status)
{
  if (WIFEXITED(status))
    return WEXITSTATUS(status);
  if (WIFSIGNALED(status))
    return 128 + WTERMSIG(status);
  return 255;
}

static void
bridge_error(const char *operation)
{
  dprintf(STDERR_FILENO, "visjail: network bridge %s: %s\n", operation, strerror(errno));
}

static int
write_text(const char *path, const char *text)
{
  size_t length = strlen(text);
  size_t offset = 0;
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  while (offset < length)
    {
      ssize_t count = write(fd, text + offset, length - offset);
      if (count < 0 && errno == EINTR)
        continue;
      if (count <= 0)
        {
          int saved = errno == 0 ? EIO : errno;
          close(fd);
          errno = saved;
          return -1;
        }
      offset += (size_t) count;
    }
  return close(fd);
}


static int
enter_network_namespace(void)
{
  char mapping[96];
  uid_t uid = geteuid();
  gid_t gid = getegid();

  if (unshare(CLONE_NEWUSER) != 0)
    return -1;
  if (write_text("/proc/self/setgroups", "deny") != 0 && errno != ENOENT)
    return -1;
  /* Map namespace root to the caller. Its capabilities are scoped to this user
   * namespace, while filesystem ownership still resolves to the invoking user. */
  snprintf(mapping, sizeof(mapping), "0 %u 1\n", (unsigned int) uid);
  if (write_text("/proc/self/uid_map", mapping) != 0)
    return -1;
  snprintf(mapping, sizeof(mapping), "0 %u 1\n", (unsigned int) gid);
  if (write_text("/proc/self/gid_map", mapping) != 0)
    return -1;
  if (unshare(CLONE_NEWNET) != 0)
    return -1;

  {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq request;
    if (fd < 0)
      return -1;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, "lo", 3);
    if (ioctl(fd, SIOCGIFFLAGS, &request) != 0)
      {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
      }
    request.ifr_flags = (short) (request.ifr_flags | IFF_UP | IFF_RUNNING);
    if (ioctl(fd, SIOCSIFFLAGS, &request) != 0)
      {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
      }
    close(fd);
  }
  return 0;
}

static int
loopback_listener(int port)
{
  struct sockaddr_in address;
  int fd;
  int one = 1;
  fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons((unsigned short) port);
  if (bind(fd, (struct sockaddr *) &address, sizeof(address)) != 0 || listen(fd, 64) != 0)
    {
      int saved = errno;
      close(fd);
      errno = saved;
      return -1;
    }
  return fd;
}

static long long
clock_ms(void)
{
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int
loopback_connect(int port, int attempts)
{
  struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  long long start = clock_ms();
  if (start < 0) return -1;
  long long end = start + 20LL * attempts;
  for (;;) {
    long long now = clock_ms();
    if (now < 0 || now >= end) return -1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    if (!connect(fd, (struct sockaddr *)&address, sizeof address)) return fd;
    int error = errno;
    if (error == EINPROGRESS) {
      struct pollfd p = {fd, POLLOUT, 0};
      for (;;) {
        now = clock_ms();
        if (now < 0 || now >= end) { close(fd); return -1; }
        int rc = poll(&p, 1, (int)(end - now));
        if (rc < 0 && errno == EINTR) continue;
        socklen_t len = sizeof error;
        if (rc <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len)) {
          close(fd);
          return -1;
        }
        if (!error) return fd;
        break;
      }
    }
    close(fd);
    if (error != ECONNREFUSED && error != EINTR) return -1;
#ifdef VIS_TEST_REFUSAL
    if (error == ECONNREFUSED) VIS_TEST_REFUSAL();
#endif
    struct timespec delay = {0, 20000000};
    nanosleep(&delay, NULL);
  }
}

static int
send_descriptor(int control, int kind, int descriptor)
{
  struct msghdr message;
  struct iovec vector;
  char ancillary[CMSG_SPACE(sizeof(int))];
  struct cmsghdr *header;
  memset(&message, 0, sizeof(message));
  memset(ancillary, 0, sizeof(ancillary));
  vector.iov_base = &kind;
  vector.iov_len = sizeof(kind);
  message.msg_iov = &vector;
  message.msg_iovlen = 1;
  message.msg_control = ancillary;
  message.msg_controllen = sizeof(ancillary);
  header = CMSG_FIRSTHDR(&message);
  header->cmsg_level = SOL_SOCKET;
  header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
  return sendmsg(control, &message, MSG_NOSIGNAL) == (ssize_t) sizeof(kind) ? 0 : -1;
}

static int
receive_descriptor(int control, int *kind)
{
  struct msghdr message;
  struct iovec vector;
  char ancillary[CMSG_SPACE(sizeof(int))];
  struct cmsghdr *header;
  int descriptor = -1;
  memset(&message, 0, sizeof(message));
  memset(ancillary, 0, sizeof(ancillary));
  vector.iov_base = kind;
  vector.iov_len = sizeof(*kind);
  message.msg_iov = &vector;
  message.msg_iovlen = 1;
  message.msg_control = ancillary;
  message.msg_controllen = sizeof(ancillary);
  ssize_t received = recvmsg(control, &message, MSG_CMSG_CLOEXEC);
  if (received == 0) { errno = EPIPE; return -1; }
  if (received < 0) return -1;
  int invalid = received != sizeof *kind || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
  for (header = CMSG_FIRSTHDR(&message); header != NULL; header = CMSG_NXTHDR(&message, header))
    if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
        header->cmsg_len >= CMSG_LEN(sizeof(int)))
      {
        size_t bytes = header->cmsg_len - CMSG_LEN(0);
        if (bytes != sizeof(int)) invalid = 1;
        for (size_t i = 0; i + sizeof(int) <= bytes; i += sizeof(int)) {
          int fd;
          memcpy(&fd, (char *)CMSG_DATA(header) + i, sizeof fd);
          if (descriptor < 0) descriptor = fd;
          else { close(fd); invalid = 1; }
        }
      }
  if (invalid || descriptor < 0) {
    if (descriptor >= 0) close(descriptor);
    /* A truncated rights transfer rejects this record, never the guest. */
    errno = (message.msg_flags & MSG_CTRUNC) ? ENOBUFS : EBADMSG;
    return -1;
  }
  return descriptor;
}

static int
close_except(int first, int second)
{
  if (first < 0) return -1;
  if (second >= 0 && second < first) {
    int swap = first;
    first = second;
    second = swap;
  }
  if (first && close_interval(0, (unsigned)first - 1)) return -1;
  unsigned next = (unsigned)first + 1;
  if (second > first) {
    if (close_interval(next, (unsigned)second - 1)) return -1;
    next = (unsigned)second + 1;
  }
  return close_interval(next, UINT_MAX);
}

static int
nonblocking(int fd)
{
  int flags = fcntl(fd, F_GETFL, 0);
  return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int
move_direction(struct direction *direction, short source_events, short destination_events)
{
  if (!direction->eof && direction->length == 0 && (source_events & (POLLIN | POLLHUP)))
    {
      ssize_t count = recv(direction->source, direction->buffer, sizeof(direction->buffer), 0);
      if (count > 0)
        {
          direction->offset = 0;
          direction->length = (size_t) count;
        }
      else if (count == 0)
        direction->eof = 1;
      else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
        return -1;
    }
  if (direction->length && (destination_events & POLLHUP)) return -1;
  if (direction->length > 0 && (destination_events & POLLOUT))
    {
      ssize_t count = send(direction->destination, direction->buffer + direction->offset,
                           direction->length, MSG_NOSIGNAL);
      if (count > 0)
        {
          direction->offset += (size_t) count;
          direction->length -= (size_t) count;
        }
      else if (count < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
        return -1;
    }
  if (direction->eof && direction->length == 0 && !direction->shutdown_sent)
    {
      shutdown(direction->destination, SHUT_WR);
      direction->shutdown_sent = 1;
    }
  return 0;
}

/* Finish the unaffected direction, including buffered bytes, after a failed send. */
static void abandon(struct direction *d)
{
  d->length = 0;
  d->eof = d->shutdown_sent = 1;
  shutdown(d->source, SHUT_RD);
  shutdown(d->destination, SHUT_WR);
}

static int
relay(int first, int second)
{
  struct direction forward = {first, second, {0}, 0, 0, 0, 0};
  struct direction reverse = {second, first, {0}, 0, 0, 0, 0};
  if (nonblocking(first) != 0 || nonblocking(second) != 0)
    return 1;
  while (!(forward.eof && forward.length == 0 && reverse.eof && reverse.length == 0))
    {
      struct pollfd descriptors[2];
      descriptors[0].fd = first;
      descriptors[0].events = (short) ((!forward.eof && forward.length == 0 ? POLLIN : 0) |
                                       (reverse.length > 0 ? POLLOUT : 0));
      descriptors[0].revents = 0;
      descriptors[1].fd = second;
      descriptors[1].events = (short) ((!reverse.eof && reverse.length == 0 ? POLLIN : 0) |
                                       (forward.length > 0 ? POLLOUT : 0));
      descriptors[1].revents = 0;
      for (int i = 0; i < 2; ++i)
        if (!descriptors[i].events) descriptors[i].fd = -1;
      if (poll(descriptors, 2, -1) < 0)
        {
          if (errno == EINTR)
            continue;
          return 1;
        }
      if ((descriptors[0].revents | descriptors[1].revents) & POLLNVAL) return 1;
      for (int i = 0; i < 2; ++i)
        if (descriptors[i].revents & POLLERR) descriptors[i].revents |= POLLHUP;
      if (move_direction(&forward, descriptors[0].revents, descriptors[1].revents))
        abandon(&forward);
      if (move_direction(&reverse, descriptors[1].revents, descriptors[0].revents))
        abandon(&reverse);
    }
  return 0;
}

/* Only the two namespace supervisors hold the control channel. A relay owns
   one stream and opens its peer itself, never blocking the supervisor. */
struct worker {
  pid_t pid;
  struct worker *next;
};

static int
start_worker(struct worker **head, int stream, int port, int attempts)
{
  unsigned active = 0;
  for (struct worker *p = *head; p; p = p->next)
    if (++active >= 256) return -1;
  struct worker *w = mmap(NULL, sizeof *w, PROT_READ | PROT_WRITE,
                          MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (w == MAP_FAILED) return -1;
  pid_t owner = getpid();
  pid_t pid = fork();
  if (pid < 0) { munmap(w, sizeof *w); return -1; }
  if (!pid)
    {
      if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner || close_except(stream, -1))
        _exit(125);
      int target = loopback_connect(port, attempts);
      _exit(target < 0 ? 1 : relay(stream, target));
    }
  w->pid = pid;
  w->next = *head;
  *head = w;
  return 0;
}

/* SIGCHLD is default. No other thread waits; an unreaped child reserves its PID. */
static int
collect_workers(struct worker **head, int stop)
{
  int result = 0;
  while (*head)
    {
      struct worker *w = *head;
      if (stop && kill(w->pid, SIGKILL) && errno != ESRCH) result = -1;
      pid_t p;
      do p = waitpid(w->pid, NULL, stop ? 0 : WNOHANG); while (p < 0 && errno == EINTR);
      if (!p) { head = &w->next; continue; }
      if (p != w->pid) result = -1;
      *head = w->next;
      munmap(w, sizeof *w);
    }
  return result;
}

static int
supervise(pid_t principal, int control, int listener, int kind, int port, int attempts)
{
  int status, result = 125;
  struct worker *workers = NULL;
  int watch = -1;
  vis_supervising();
  /* The child still needs to map IDs. Harden only this supervisor. */
  if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) || close_except(control, listener)) goto stop;
  watch = syscall(SYS_pidfd_open, principal, 0);
  if (watch < 0) goto stop;
  for (;;)
    {
      struct pollfd fds[] = {{watch, POLLIN, 0}, {control, POLLIN, 0}, {listener, POLLIN, 0}};
      if (collect_workers(&workers, 0)) goto stop;
      int rc = poll(fds, 3, 100);
      if (rc < 0 && errno == EINTR) continue;
      if (rc < 0 || (fds[0].revents & (POLLERR | POLLNVAL))) goto stop;
      if (fds[0].revents & POLLIN) break;
      if (fds[1].revents & (POLLERR | POLLNVAL)) goto stop;
      if (fds[2].revents & (POLLERR | POLLNVAL)) goto stop;
      if (fds[1].revents & POLLHUP)
        {
          /* Only the inner supervisor owns its endpoint until exit. */
          if (kind == BRIDGE_OUTBOUND) break;
          goto stop;
        }
      if (fds[2].revents & POLLHUP) goto stop;
      if (fds[1].revents & POLLIN)
        {
          int received = 0;
          int stream = receive_descriptor(control, &received);
          if (stream < 0 && (errno == EAGAIN || errno == EINTR)) continue;
          if (stream < 0 && errno == ENOBUFS) continue;
          if (stream < 0 && errno == EPIPE && kind == BRIDGE_OUTBOUND) break;
          if (stream < 0) goto stop;
          if (received != kind || port <= 0) { close(stream); goto stop; }
          /* Resource pressure rejects this stream, not the principal. */
          start_worker(&workers, stream, port, attempts);
          close(stream);
        }
      if (fds[2].revents & POLLIN)
        {
          int stream = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
          if (stream < 0 && (errno == EAGAIN || errno == EINTR)) continue;
          if (stream < 0) {
            if (errno == EBADF || errno == ENOTSOCK || errno == EINVAL) goto stop;
            /* Back off on transient network or descriptor pressure. */
            (void)poll(fds, 1, 25);
            continue;
          }
          int sent = send_descriptor(control, kind == BRIDGE_INBOUND ? BRIDGE_OUTBOUND : BRIDGE_INBOUND, stream);
          int err = errno;
          close(stream);
          if (sent && (err == EAGAIN || err == ENOBUFS || err == EINTR || err == ETOOMANYREFS)) continue;
          if (sent && kind == BRIDGE_OUTBOUND && (err == EPIPE || err == ECONNRESET)) break;
          if (sent) goto stop;
        }
    }
  result = 0;
stop:
  if (watch >= 0) close(watch);
  if (listener >= 0) close(listener);
  if (result) kill(principal, SIGKILL);
  if (collect_workers(&workers, 1)) result = 125;
  pid_t waited;
  do waited = waitpid(principal, &status, 0); while (waited < 0 && errno == EINTR);
  close(control);
  if (waited != principal || result) return 125;
  return decode_status(status);
}

static int
run_inside(char **argv, int argc, int control, int proxy_port, int inbound_port, int pty)
{
  int outbound = -1;
  pid_t payload;
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() == 1)
    return 125;
  struct vis_proof *pins = vis_capture(argc, argv, 1);
  if (enter_network_namespace() != 0)
    {
      bridge_error("namespace");
      return 125;
    }
  if (proxy_port > 0 && (outbound = loopback_listener(proxy_port)) < 0)
    {
      bridge_error("outbound listener");
      return 125;
    }
  pid_t relay_owner = getpid();
  payload = fork();
  if (payload < 0)
    {
      bridge_error("payload fork");
      return 125;
    }
  if (payload == 0)
    {
      if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != relay_owner)
        _exit(125);
      close(control);
      if (outbound >= 0) close(outbound);
      _exit(vis_namespace_run(argc, argv, 1, pty, pins, -1));
    }
  return supervise(payload, control, outbound, BRIDGE_INBOUND, inbound_port, 1500);
}

int
visjail_linux_bridge_run(char **argv, int argc, int proxy_port, int inbound_port, int pty)
{
  int control[2] = {-1, -1};
  int inbound_listener = -1;
  pid_t inside;
  if (proxy_port <= 0 && inbound_port <= 0)
    return vis_namespace_run(argc, argv, 0, pty, vis_capture(argc, argv, 0), -1);
  if (signal(SIGCHLD, SIG_DFL) == SIG_ERR) return 125;
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, control) != 0)
    {
      bridge_error("control socket");
      return 125;
    }
  if (inbound_port > 0 && (inbound_listener = loopback_listener(inbound_port)) < 0)
    {
      bridge_error("inbound listener");
      close(control[0]);
      close(control[1]);
      return 125;
    }
  pid_t outer_owner = getpid();
  inside = fork();
  if (inside < 0)
    {
      bridge_error("namespace fork");
      if (inbound_listener >= 0) close(inbound_listener);
      close(control[0]);
      close(control[1]);
      return 125;
    }
  if (inside == 0)
    {
      if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != outer_owner)
        _exit(125);
      close(control[0]);
      if (inbound_listener >= 0) close(inbound_listener);
      /* visjail_spawn already closed everything except mapped descriptors. */
      _exit(run_inside(argv, argc, control[1], proxy_port, inbound_port, pty));
    }
  close(control[1]);
  return supervise(inside, control[0], inbound_listener, BRIDGE_OUTBOUND, proxy_port, 100);
}

#endif
