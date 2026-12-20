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
    uint64_t job, peer, epoch;
    unsigned dir;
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
static bool match(struct permit grant, uint64_t job, uint64_t peer, uint64_t epoch, unsigned dir,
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

/* An endpoint is a complete TCP connection made by the trusted fixture.
 * It retains both ends for independent peer checks, never guest handles. */
struct leg {
    int listener, client, server;
};
struct link_pin {
    uint64_t net;
    struct permit permit;
};
struct authorization {
    struct binding live;
    struct link_pin origin, destination;
    bool enabled;
};
struct bridge {
    struct leg origin, destination;
    struct route forward, reply;
    bool dead;
};

static uint64_t net_id(int fd) {
    uint64_t id = 0;
    socklen_t n = sizeof id;
    return !getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &id, &n) && n == sizeof id ? id : 0;
}
static void loopback(void) {
    int fd = tcp();
    struct ifreq ifr = {.ifr_name = "lo"};
    assert(!ioctl(fd, SIOCGIFFLAGS, &ifr));
    ifr.ifr_flags |= IFF_UP;
    assert(!ioctl(fd, SIOCSIFFLAGS, &ifr));
    close(fd);
}
static struct leg connect_local(unsigned port) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port)};
    struct leg leg = {.listener = tcp(), .client = tcp()};
    assert(!bind(leg.listener, (struct sockaddr *)&addr, sizeof addr));
    assert(!listen(leg.listener, 1) && address(leg.listener, false, &addr));
    assert(!connect(leg.client, (struct sockaddr *)&addr, sizeof addr));
    leg.server = accept4(leg.listener, NULL, NULL, SOCK_CLOEXEC);
    assert(leg.server >= 0);
    return leg;
}
static struct link_pin register_leg(struct leg leg, struct binding b) {
    struct sockaddr_in a;
    assert(address(leg.listener, false, &a));
    return (struct link_pin){net_id(leg.listener),
                             {b.job, b.peer, b.epoch, b.dir, ntohs(a.sin_port),
                              cookie(leg.listener), cookie(leg.client), cookie(leg.server)}};
}
static bool pinned(struct leg leg, struct link_pin pin, struct binding live) {
    int listening = 0;
    socklen_t n = sizeof listening;
    return pin.net && pin.net == net_id(leg.listener) && pin.net == net_id(leg.client) &&
           pin.net == net_id(leg.server) &&
           !getsockopt(leg.listener, SOL_SOCKET, SO_ACCEPTCONN, &listening, &n) && listening == 1 &&
           match(pin.permit, live.job, live.peer, live.epoch, live.dir, leg.listener, leg.client,
                 leg.server);
}
static struct route lane(struct binding b, int from, int to) {
    return (struct route){.approved = b,
                          .from = fcntl(from, F_DUPFD_CLOEXEC, 10),
                          .to = fcntl(to, F_DUPFD_CLOEXEC, 10),
                          .source = cookie(from),
                          .sink = cookie(to)};
}
static bool authorized(const struct bridge *bridge, const struct authorization *a) {
    return !bridge->dead && a->enabled && a->origin.net != a->destination.net &&
           (a->live.dir == PROXY || a->live.dir == INBOUND) &&
           a->origin.permit.port == a->destination.permit.port &&
           pinned(bridge->origin, a->origin, a->live) &&
           pinned(bridge->destination, a->destination, a->live) &&
           active(&bridge->forward, a->live) && active(&bridge->reply, a->live) &&
           bridge->forward.source == a->origin.permit.server &&
           bridge->forward.sink == a->destination.permit.client &&
           bridge->reply.source == a->destination.permit.client &&
           bridge->reply.sink == a->origin.permit.server;
}
/* One non-copyable registry per authenticated job. All calls on its owner
 * thread, including revocation. Handles never carry an authorization snapshot. */
struct handle {
    uint64_t job, peer, epoch;
    unsigned dir;
};
struct entry {
    struct authorization grant;
    struct bridge bridge;
    bool used;
};
struct registry {
    uint64_t job, epoch, host_net, guest_net;
    struct entry slots[2];
    int worker;
    bool retired;
};
static void invalidate(struct entry *e) {
    if (!e->used || e->bridge.dead)
        return;
    e->grant.enabled = false;
    e->bridge.dead = true;
    stop(&e->bridge.forward);
    stop(&e->bridge.reply);
}
static void retire(struct registry *r) {
    r->retired = true;
    for (unsigned i = 0; i < 2; i++)
        invalidate(&r->slots[i]);
}
/* Exclusive pidfd, opened before any broker sockets. Never transferred or
 * closed until after retirement. Fail closed even on interrupted polls. */
static bool running(struct registry *r) {
    struct pollfd p = {.fd = r->worker, .events = POLLIN};
    if (!r->retired && p.fd >= 0 && poll(&p, 1, 0) == 0)
        return true;
    retire(r);
    return false;
}
/* Terminal idle wait. A timeout or poll error also ends the job's routes.
 * The supervisor remains responsible for stopping and reaping the child. */
static bool idle_until_exit(struct registry *r, int timeout_ms) {
    struct pollfd p = {.fd = r->worker, .events = POLLIN};
    bool exited = !r->retired && p.fd >= 0 && timeout_ms >= 0 && poll(&p, 1, timeout_ms) == 1 &&
                  (p.revents & POLLIN);
    retire(r);
    return exited;
}
static bool conflict(struct link_pin a, struct link_pin b) {
    struct permit x = a.permit, y = b.permit;
    return x.port == y.port || x.listener == y.listener || x.client == y.client ||
           x.server == y.server || x.client == y.server || x.server == y.client;
}
/* The host supplies both exclusive, connected legs. Retain the original
 * sockets until retirement; pin separate close-on-exec relay descriptors. */
static bool enroll(struct registry *r, struct authorization grant, struct leg from, struct leg to) {
    struct binding b = grant.live;
    if (!running(r) || !grant.enabled || !r->job || !r->epoch || b.job != r->job ||
        b.epoch != r->epoch || !b.peer || (b.dir != PROXY && b.dir != INBOUND))
        return false;
    if (!r->host_net || !r->guest_net || r->host_net == r->guest_net ||
        grant.origin.net != (b.dir == PROXY ? r->guest_net : r->host_net) ||
        grant.destination.net != (b.dir == PROXY ? r->host_net : r->guest_net))
        return false;
    struct entry *e = &r->slots[b.dir - PROXY];
    if (e->used)
        return false;
    for (unsigned i = 0; i < 2; i++) {
        const struct entry *old = &r->slots[i];
        if (!old->used)
            continue;
        if (conflict(old->grant.origin, grant.origin) ||
            conflict(old->grant.origin, grant.destination) ||
            conflict(old->grant.destination, grant.origin) ||
            conflict(old->grant.destination, grant.destination))
            return false;
    }
    struct bridge bridge = {from, to, lane(b, from.server, to.client),
                            lane(b, to.client, from.server), false};
    if (!authorized(&bridge, &grant)) {
        stop(&bridge.forward);
        stop(&bridge.reply);
        return false;
    }
    *e = (struct entry){grant, bridge, true};
    return true;
}
static struct entry *lookup(struct registry *r, struct handle h) {
    if (!running(r) || r->job != h.job || r->epoch != h.epoch ||
        (h.dir != PROXY && h.dir != INBOUND))
        return NULL;
    struct entry *e = &r->slots[h.dir - PROXY];
    if (!e->used || e->grant.live.peer != h.peer || !e->grant.enabled)
        return NULL;
    if (!authorized(&e->bridge, &e->grant)) {
        invalidate(e);
        return NULL;
    }
    return e;
}
static bool step(struct registry *r, struct handle h, bool reply, bool send_now) {
    struct entry *e = lookup(r, h);
    if (!e)
        return false;
    struct route *lane = reply ? &e->bridge.reply : &e->bridge.forward;
    if (send_now ? deliver(lane, e->grant.live) : collect(lane, e->grant.live))
        return true;
    invalidate(e);
    return false;
}
static bool revoke_route(struct registry *r, struct handle h) {
    struct entry *e = lookup(r, h);
    if (!e)
        return false;
    invalidate(e);
    return true;
}
static void roundtrip(struct registry *r, struct handle h, int sender, int receiver) {
    struct handle bad = h;
    bad.job++;
    assert(!step(r, bad, false, false));
    bad = h;
    bad.epoch++;
    assert(!step(r, bad, false, false));
    bad = h;
    bad.peer++;
    assert(!revoke_route(r, bad));
    bad = h;
    bad.dir = IPC;
    assert(!lookup(r, bad));
    for (int reply = 0; reply < 2; reply++) {
        char data = 'a' + reply, got;
        assert(write(sender, &data, 1) == 1);
        assert(step(r, h, reply, false));
        bad = h;
        bad.peer++;
        assert(!step(r, bad, reply, true));
        assert(step(r, h, reply, true));
        assert(read(receiver, &got, 1) == 1 && data == got);
        int tmp = sender;
        sender = receiver;
        receiver = tmp;
    }
    assert(write(sender, "x", 1) == 1 && write(receiver, "y", 1) == 1);
    assert(step(r, h, false, false) && step(r, h, true, false));
}
static void discarded(struct registry *r, struct handle h, int sender, int receiver) {
    struct entry *e = &r->slots[h.dir - PROXY];
    assert(!lookup(r, h) && !step(r, h, false, true) && !step(r, h, true, true));
    assert(e->bridge.dead && e->bridge.forward.dead && e->bridge.reply.dead &&
           !e->bridge.forward.count && !e->bridge.reply.count);
    assert(write(sender, "z", 1) == 1 && !step(r, h, false, false));
    char ch;
    assert(recv(receiver, &ch, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    assert(recv(sender, &ch, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
}
static void drop_leg(struct leg l) {
    close(l.listener);
    close(l.client);
    close(l.server);
}
struct child {
    pid_t pid;
    int watch, gate;
};
static struct child spawn(void) {
    int gate[2];
    assert(!pipe2(gate, O_CLOEXEC));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(gate[0] >= 3 && !dup2(gate[0], 0) && !syscall(SYS_close_range, 1U, ~0U, 0));
        char c;
        _exit(read(0, &c, 1) == 0 ? 0 : 1);
    }
    assert(!close(gate[0]));
    int fd = syscall(SYS_pidfd_open, pid, 0);
    assert(fd >= 0);
    return (struct child){pid, fd, gate[1]};
}
static void reap(struct child child) {
    int status;
    assert(waitpid(child.pid, &status, 0) == child.pid && WIFEXITED(status) &&
           !WEXITSTATUS(status));
}
static void finish(struct child child) {
    assert(!close(child.gate));
    reap(child);
}
enum scenario { EXPLICIT, ON_STEP, IDLE, DEADLINE };
static void cross_networks(struct child child, enum scenario mode) {
    /* Host-side stand-in: already in a private loopback-only namespace. */
    struct leg service = connect_local(0), caller = connect_local(0);
    struct binding px = {11, 12, 13, PROXY}, in = {11, 12, 13, INBOUND};
    struct link_pin host_service = register_leg(service, px),
                    host_caller = register_leg(caller, in);
    struct policy p = {.network = BRIDGE,
                       .private_net = true,
                       .proxy = {host_service.permit.port, px.peer, host_service.permit.listener},
                       .inbound = {host_caller.permit.port, in.peer, host_caller.permit.listener}};
    assert(supported(p));
    assert(!unshare(CLONE_NEWNET));
    loopback();
    struct leg guest_proxy = connect_local(p.proxy.port),
               guest_listener = connect_local(p.inbound.port);
    assert(pinned(service, host_service, px) && pinned(caller, host_caller, in));
    assert(!pinned(guest_proxy, host_service, px) && !pinned(guest_listener, host_caller, in));
    struct registry registry = {.worker = child.watch,
                                .job = px.job,
                                .epoch = px.epoch,
                                .host_net = host_service.net,
                                .guest_net = net_id(guest_proxy.listener)};
    struct handle outgoing = {px.job, px.peer, px.epoch, PROXY},
                  incoming = {in.job, in.peer, in.epoch, INBOUND};
    struct authorization proxy = {px, register_leg(guest_proxy, px), host_service, true};
    struct authorization inbound = {in, host_caller, register_leg(guest_listener, in), true};
    struct authorization bad = {px, host_service, proxy.origin, true};
    assert(!enroll(&registry, bad, service, guest_proxy));
    bad = proxy;
    bad.destination = bad.origin;
    assert(!enroll(&registry, bad, guest_proxy, service));
    bad = proxy;
    bad.live.peer++;
    assert(!enroll(&registry, bad, guest_proxy, service));
    bad = proxy;
    bad.live.epoch++;
    assert(!enroll(&registry, bad, guest_proxy, service));
    bad = proxy;
    bad.destination.permit.listener = bad.origin.permit.listener;
    assert(!enroll(&registry, bad, guest_proxy, service));
    assert(!lookup(&registry, outgoing) && !lookup(&registry, incoming));
    assert(enroll(&registry, proxy, guest_proxy, service));
    assert(!enroll(&registry, proxy, guest_proxy, service));
    bad =
        (struct authorization){in, register_leg(service, in), register_leg(guest_proxy, in), true};
    assert(!enroll(&registry, bad, service, guest_proxy));
    assert(enroll(&registry, inbound, caller, guest_listener));
    roundtrip(&registry, outgoing, guest_proxy.client, service.server);
    if (mode != EXPLICIT) {
        roundtrip(&registry, incoming, caller.client, guest_listener.server);
        if (mode == ON_STEP) {
            finish(child);
            assert(!step(&registry, outgoing, false, true));
        } else {
            assert(running(&registry));
            if (mode == IDLE)
                assert(!close(child.gate));
            assert(idle_until_exit(&registry, mode == IDLE ? 2000 : 1) == (mode == IDLE));
            for (unsigned i = 0; i < 2; i++) {
                struct bridge *b = &registry.slots[i].bridge;
                assert(registry.retired && b->dead && b->forward.dead && b->reply.dead &&
                       !b->forward.count && !b->reply.count);
            }
            if (mode == IDLE)
                reap(child);
            else {
                assert(!waitpid(child.pid, NULL, WNOHANG));
                finish(child);
            }
        }
        assert(registry.retired && registry.slots[0].bridge.dead && registry.slots[1].bridge.dead);
        discarded(&registry, outgoing, guest_proxy.client, service.server);
    } else {
        assert(revoke_route(&registry, outgoing) && !revoke_route(&registry, outgoing));
        assert(!enroll(&registry, proxy, guest_proxy, service));
        discarded(&registry, outgoing, guest_proxy.client, service.server);
        roundtrip(&registry, incoming, caller.client, guest_listener.server);
        retire(&registry);
        finish(child);
    }
    discarded(&registry, incoming, caller.client, guest_listener.server);
    assert(!enroll(&registry, inbound, caller, guest_listener));
    drop_leg(guest_proxy);
    drop_leg(service);
    drop_leg(guest_listener);
    drop_leg(caller);
}

int main(int argc, char **argv) {
    enum scenario mode = EXPLICIT;
    if (argc != 1) {
        assert(argc == 2);
        if (!strcmp(argv[1], "idle"))
            mode = IDLE;
        else if (!strcmp(argv[1], "deadline"))
            mode = DEADLINE;
        else {
            assert(!strcmp(argv[1], "exit"));
            mode = ON_STEP;
        }
    }
    matrix();
    assert(getuid() && getgid());
    alarm(8);
    umask(077);
    struct stat cwd;
    assert(!stat(".", &cwd) && cwd.st_uid == getuid() && !(cwd.st_mode & 077));
    struct child child = spawn();
    rights();
    int local[2], other[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, local));
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, other));
    exercise(IPC, -1, local[0], local[1], other[0], 0);
    puts("unix: ok");
    if (enter()) {
        finish(child);
        assert(!close(child.watch));
        puts("private TCP: refused");
        puts("cross-net: refused");
        return 0;
    }
    int l = tcp();
    loopback();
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
    close(l2);
    close(l);
    cross_networks(child, mode);
    assert(!close(child.watch));
    puts("private TCP: ok");
    puts("cross-net: ok");
}
