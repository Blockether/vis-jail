#ifdef NDEBUG
#error These tests require assertions
#endif
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
static int map_id(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    int n = dprintf(fd, "%s", s);
    assert(!close(fd));
    return n;
}
static int enter(void) {
    char u[48], g[48];
    snprintf(u, sizeof u, "0 %u 1", getuid());
    snprintf(g, sizeof g, "0 %u 1", getgid());
    if (unshare(CLONE_NEWUSER) < 0) {
        assert(errno == EPERM);
        return 77;
    }
    if (map_id("/proc/self/setgroups", "deny") < 0) {
        assert(errno == EACCES);
        return 77;
    }
    assert(map_id("/proc/self/uid_map", u) > 0 && map_id("/proc/self/gid_map", g) > 0);
    assert(!unshare(CLONE_NEWPID | CLONE_NEWNET));
    return 0;
}

enum direction { PROXY = 1, INBOUND, IPC };
struct permit {
    unsigned job, peer, epoch, dir;
    unsigned short port;
    uint64_t listener, client, server;
};
static uint64_t cookie(int fd) {
    uint64_t id = 0;
    socklen_t n = sizeof id;
    return !getsockopt(fd, SOL_SOCKET, SO_COOKIE, &id, &n) && n == sizeof id ? id : 0;
}
static int address(int fd, bool peer, struct sockaddr_in *a) {
    socklen_t n = sizeof *a;
    int rc = peer ? getpeername(fd, (struct sockaddr *)a, &n)
                  : getsockname(fd, (struct sockaddr *)a, &n);
    return !rc && n == sizeof *a && a->sin_family == AF_INET &&
           a->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && a->sin_port;
}
static bool match(struct permit grant, unsigned job, unsigned peer, unsigned epoch, unsigned dir,
                  int listener, int client, int server) {
    if (!job || !peer || !epoch || job != grant.job || peer != grant.peer || epoch != grant.epoch ||
        dir != grant.dir)
        return false;
    if (!grant.client || !grant.server || cookie(client) != grant.client ||
        cookie(server) != grant.server || grant.client == grant.server)
        return false;
    if (dir == IPC)
        return listener == -1 && !grant.listener && !grant.port;
    if ((dir != PROXY && dir != INBOUND) || !grant.port || !grant.listener ||
        cookie(listener) != grant.listener)
        return false;
    struct sockaddr_in l, c, s, cp, sp;
    return address(listener, false, &l) && address(client, false, &c) &&
           address(server, false, &s) && address(client, true, &cp) && address(server, true, &sp) &&
           ntohs(l.sin_port) == grant.port && l.sin_port == s.sin_port &&
           s.sin_port == cp.sin_port && sp.sin_port == c.sin_port;
}

#include <sys/stat.h>
#include <sys/un.h>
#include <stdlib.h>

/* The single-threaded host owns every socket and serializes revocation and
 * delivery. The host creates the pairs; never infer authority from a port. */
struct binding {
    uint64_t job, peer, epoch;
    unsigned dir;
};
struct route {
    struct binding approved;
    int from, to;
    uint64_t source, sink;
    unsigned char bytes[128];
    size_t count;
    bool dead;
};
static bool active(const struct route *r, struct binding live) {
    return !r->dead && live.job && live.job == r->approved.job && live.peer &&
           live.peer == r->approved.peer && live.epoch && live.epoch == r->approved.epoch &&
           live.dir == r->approved.dir && r->source && r->sink && r->source != r->sink &&
           cookie(r->from) == r->source && cookie(r->to) == r->sink;
}
static bool stop(struct route *r) {
    if (!r->dead) {
        close(r->from);
        close(r->to);
        r->dead = true;
    }
    r->count = 0;
    memset(r->bytes, 0, sizeof r->bytes);
    return false;
}
static bool collect(struct route *r, struct binding live) {
    if (!active(r, live) || r->count)
        return stop(r);
    struct iovec vec = {r->bytes, sizeof r->bytes};
    /* No control buffer: kernel discards attached rights. Do not forward payload either. */
    struct msghdr m = {.msg_iov = &vec, .msg_iovlen = 1};
    ssize_t n = recvmsg(r->from, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n <= 0 || (m.msg_flags & (MSG_CTRUNC | MSG_TRUNC)))
        return stop(r);
    r->count = n;
    return true;
}
static bool deliver(struct route *r, struct binding live) {
    if (!active(r, live) || !r->count)
        return stop(r);
    ssize_t n = send(r->to, r->bytes, r->count, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n <= 0)
        return stop(r);
    r->count -= n;
    memmove(r->bytes, r->bytes + n, r->count);
    return true;
}
static void attach(int fd, int passed) {
    char ch = '!';
    struct iovec vec = {&ch, 1};
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } u = {0};
    struct msghdr m = {
        .msg_iov = &vec, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof u.buf};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof passed);
    memcpy(CMSG_DATA(c), &passed, sizeof passed);
    assert(sendmsg(fd, &m, MSG_NOSIGNAL) == 1);
}
static bool same_peer(int fd) {
    struct ucred cr;
    socklen_t n = sizeof cr;
    return !getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &n) && n == sizeof cr &&
           cr.pid == getpid() && cr.uid == getuid() && cr.gid == getgid();
}
static void path_pair(int pair[2]) {
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "peer.sock"};
    int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(l >= 0);
    assert(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 1));
    struct stat st;
    assert(!lstat(a.sun_path, &st) && S_ISSOCK(st.st_mode) && st.st_uid == getuid());
    pair[0] = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(pair[0] >= 0);
    assert(!connect(pair[0], (struct sockaddr *)&a, sizeof a));
    pair[1] = accept4(l, NULL, NULL, SOCK_CLOEXEC);
    assert(pair[1] >= 0 && same_peer(pair[0]) && same_peer(pair[1]));
    assert(!unlink(a.sun_path));
    close(l);
}
/* One bounded transfer per test. Pins are captured before any payload. */
static void relay(int dir, int listener, int client, int server, int other, unsigned port) {
    struct permit p = {11, 12, 13, dir, port, cookie(listener), cookie(client), cookie(server)};
    assert(match(p, 11, 12, 13, dir, listener, client, server));
    int host[2];
    path_pair(host);
    int sender = dir == INBOUND ? host[0] : client, receiver = dir == INBOUND ? server : host[0];
    int input = dir == INBOUND ? host[1] : server, output = dir == INBOUND ? client : host[1];
    struct binding grant = {11, 12, 13, dir};
    struct route r = {.approved = grant,
                      .from = fcntl(input, F_DUPFD_CLOEXEC, 10),
                      .to = fcntl(output, F_DUPFD_CLOEXEC, 10),
                      .source = cookie(input),
                      .sink = cookie(output)};
    assert(active(&r, grant));
    assert(write(sender, "A", 1) == 1 && collect(&r, grant) && deliver(&r, grant));
    char ch;
    assert(read(receiver, &ch, 1) == 1 && ch == 'A');
    assert(write(sender, "B", 1) == 1 && collect(&r, grant));
    struct binding revoked = grant;
    revoked.epoch++;
    assert(!deliver(&r, revoked) && r.dead && !r.count && !deliver(&r, grant));
    assert(recv(receiver, &ch, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    r = (struct route){.approved = grant,
                       .from = fcntl(input, F_DUPFD_CLOEXEC, 10),
                       .to = fcntl(other, F_DUPFD_CLOEXEC, 10),
                       .source = cookie(input),
                       .sink = cookie(output)};
    assert(!active(&r, grant));
    stop(&r);
    close(host[0]);
    close(host[1]);
}
static void rights(void) {
    int src[2], dst[2], witness[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, src) &&
           !socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, dst) && !pipe2(witness, O_CLOEXEC));
    struct binding grant = {11, 12, 13, IPC};
    struct route r = {.approved = grant,
                      .from = src[1],
                      .to = dst[1],
                      .source = cookie(src[1]),
                      .sink = cookie(dst[1])};
    attach(src[0], witness[1]);
    close(witness[1]);
    assert(!collect(&r, grant) && r.dead);
    char ch;
    assert(!read(witness[0], &ch, 1) && !read(dst[0], &ch, 1));
    close(witness[0]);
    close(src[0]);
    close(dst[0]);
}

static void exercise(int dir, int l, int c, int s, int other, unsigned port) {
    relay(dir, l, c, s, other, port);
    int a = fcntl(c, F_DUPFD_CLOEXEC, 10), b = fcntl(s, F_DUPFD_CLOEXEC, 10);
    assert(a >= 0 && b >= 0);
    struct permit p = {11, 12, 13, dir, port, cookie(l), cookie(c), cookie(s)};
    assert(match(p, 11, 12, 13, dir, l, a, b));
    assert(!match(p, 10, 12, 13, dir, l, a, b));
    assert(!match(p, 11, 10, 13, dir, l, a, b));
    assert(!match(p, 11, 12, 14, dir, l, a, b));
    assert(!match(p, 11, 12, 13, dir + 1, l, a, b));
    assert(!match(p, 11, 12, 13, dir, l, b, a));
    assert(!match(p, 11, 12, 13, dir, l, a, other));
    assert(!match(p, 11, 12, 13, dir, other, a, b));
    if (dir != IPC) {
        struct permit q = p;
        q.port = 0;
        assert(!match(q, 11, 12, 13, dir, l, a, b));
        q.port = port == 65535 ? 1 : port + 1;
        assert(!match(q, 11, 12, 13, dir, l, a, b));
    }
    assert(dup2(other, c) == c);
    assert(!match(p, 11, 12, 13, dir, l, c, b));
    assert(match(p, 11, 12, 13, dir, l, a, b));
    char ch;
    assert(recv(b, &ch, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    assert(write(a, "X", 1) == 1 && read(b, &ch, 1) == 1 && ch == 'X');
    close(a);
    close(b);
    close(c);
    close(s);
}
static int tcp(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    return fd;
}
enum network { OFF = 1, BRIDGE, DIRECT };
struct endpoint {
    unsigned port;
    uint64_t peer, listener;
};
struct policy {
    unsigned network;
    struct endpoint proxy, inbound;
    bool private_net;
};
static bool empty(struct endpoint e) { return !e.port && !e.peer && !e.listener; }
static bool valid(struct endpoint e) { return e.port && e.port <= 65535 && e.peer && e.listener; }
static bool supported(struct policy p) {
    bool proxy = !empty(p.proxy), inbound = !empty(p.inbound);
    switch (p.network) {
    case OFF:
        return !proxy && !inbound;
    case BRIDGE:
        if (!p.private_net || (!proxy && !inbound))
            return false;
        if ((proxy && !valid(p.proxy)) || (inbound && !valid(p.inbound)))
            return false;
        return !(proxy && inbound &&
                 (p.proxy.port == p.inbound.port || p.proxy.listener == p.inbound.listener));
    default:
        return false; /* No verified post-route boundary for DIRECT. */
    }
}
static void matrix(void) {
    struct policy p = {.network = OFF};
    assert(supported(p));
    p.network = DIRECT;
    assert(!supported(p));
    p.private_net = true;
    assert(!supported(p));
    p.network = 0;
    assert(!supported(p));
    p.network = 4;
    assert(!supported(p));
    p.network = BRIDGE;
    assert(!supported(p));
    p.proxy = (struct endpoint){1, 2, 3};
    assert(supported(p));
    p.inbound = (struct endpoint){65535, 4, 5};
    assert(supported(p));
    struct policy t = p;
    t.network = OFF;
    assert(!supported(t));
    t.network = DIRECT;
    assert(!supported(t));
    t = p;
    t.private_net = false;
    assert(!supported(t));
    t = p;
    t.proxy.port = 65535;
    assert(!supported(t));
    t = p;
    t.inbound.listener = 3;
    assert(!supported(t));
    t = p;
    t.proxy = (struct endpoint){0};
    assert(supported(t));
    for (int side = 0; side <= 1; side++) {
        t = p;
        struct endpoint *e = side ? &t.proxy : &t.inbound;
        e->port = 65536;
        assert(!supported(t));
        e->port = 0;
        assert(!supported(t));
        e->port = 88;
        e->peer = 0;
        assert(!supported(t));
        e->peer = 1;
        e->listener = 0;
        assert(!supported(t));
    }
}

int main(void) {
    matrix();
    assert(getuid() && getgid());
    alarm(8);
    umask(077);
    struct stat cwd;
    assert(!stat(".", &cwd) && cwd.st_uid == getuid() && !(cwd.st_mode & 077));
    rights();
    int local[2], other[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, local));
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, other));
    exercise(IPC, -1, local[0], local[1], other[0], 0);
    puts("unix: ok");
    if (enter()) {
        puts("private TCP: refused");
        return 0;
    }
    int l = tcp();
    struct ifreq ifr = {.ifr_name = "lo"};
    assert(!ioctl(l, SIOCGIFFLAGS, &ifr));
    ifr.ifr_flags |= IFF_UP;
    assert(!ioctl(l, SIOCSIFFLAGS, &ifr));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(!bind(l, (struct sockaddr *)&addr, sizeof addr) && !listen(l, 2) &&
           address(l, false, &addr));
    int l2 = tcp();
    assert(bind(l2, (struct sockaddr *)&addr, sizeof addr) < 0 && errno == EADDRINUSE);
    for (int d = PROXY; d <= INBOUND; d++) {
        int c = tcp();
        assert(!connect(c, (struct sockaddr *)&addr, sizeof addr));
        int s = accept4(l, NULL, NULL, SOCK_CLOEXEC);
        assert(s >= 0);
        struct policy actual = {.network = BRIDGE, .private_net = true};
        struct endpoint pin = {ntohs(addr.sin_port), 12, cookie(l)};
        if (d == PROXY)
            actual.proxy = pin;
        else
            actual.inbound = pin;
        assert(supported(actual));
        exercise(d, l, c, s, l2, ntohs(addr.sin_port));
    }
    puts("private TCP: ok");
}
