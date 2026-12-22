/* Private regression: no inherited stdio or high FD after lowering the limit. */
static void refused_once(void);
#define VIS_TEST_REFUSAL refused_once
#include "network_bridge.c"
static int delayed = -1, refusals;
static void refused_once(void) {
    if (++refusals != 1 || listen(delayed, 1)) _exit(4);
}
#include <sys/resource.h>
#define REQUIRE(x) do { if (!(x)) return 3; } while (0)
int main(void) {
    alarm(10);
    int pair_control[2], soft = SIGWINCH;
    REQUIRE(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair_control));
    REQUIRE(send(pair_control[0], &soft, sizeof soft, MSG_NOSIGNAL) == sizeof soft);
    REQUIRE(!shutdown(pair_control[0], SHUT_RDWR));
    struct pollfd control = {pair_control[1], POLLIN, 0};
    REQUIRE(poll(&control, 1, 1000) == 1 && (control.revents & POLLIN));
    REQUIRE(control.revents & POLLHUP);
    REQUIRE(vis_dispatch_control(control, 0) < 0);
    int pending = 0;
    REQUIRE(recv(control.fd, &pending, sizeof pending, MSG_DONTWAIT) == sizeof pending);
    REQUIRE(pending == soft);
    unsigned long safe = ST_NODEV | ST_NOSUID;
    REQUIRE(vis_alias_flags(safe | ST_RDONLY, 0) && !vis_alias_flags(safe, 0));
    REQUIRE(vis_alias_flags(safe, 1) && !vis_alias_flags(ST_NOSUID, 1));
    REQUIRE(!vis_alias_flags(ST_NODEV, 1));
    REQUIRE(!close(pair_control[0]) && !close(pair_control[1]));
    /* The sole remaining reader belongs to the supervisor. */
    int gate[2];
    REQUIRE(!pipe(gate));
    REQUIRE(!vis_grant_entry(gate));
    REQUIRE(fcntl(gate[0], F_GETFD) == -1 && errno == EBADF);
    REQUIRE(fcntl(gate[1], F_GETFD) == -1 && errno == EBADF);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    delayed = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(delayed >= 0 && !bind(delayed, (struct sockaddr *)&addr, len));
    REQUIRE(!getsockname(delayed, (struct sockaddr *)&addr, &len));
    int client = loopback_connect(ntohs(addr.sin_port), 100);
    REQUIRE(client >= 0 && refusals == 1);
    int peer = accept(delayed, NULL, NULL);
    char byte;
    REQUIRE(peer >= 0 && write(client, "R", 1) == 1 && !shutdown(client, SHUT_WR));
    REQUIRE(read(peer, &byte, 1) == 1 && byte == 'R' && !read(peer, &byte, 1));
    REQUIRE(!close(peer) && !close(client) && !close(delayed));
    int pair[2];
    for (int i = 0; i < 3; ++i) REQUIRE(fcntl(i, F_GETFD) >= 0);
    REQUIRE(!pipe(pair));
    int gap = pair[1];
    pair[1] = fcntl(gap, F_DUPFD, gap + 1);
    REQUIRE(pair[0] < gap && pair[1] > gap);
    int hidden = fcntl(pair[0], F_DUPFD, 256);
    REQUIRE(hidden >= 256);
    struct rlimit lim;
    REQUIRE(!getrlimit(RLIMIT_NOFILE, &lim));
    lim.rlim_cur = 64;
    REQUIRE(!setrlimit(RLIMIT_NOFILE, &lim));
    REQUIRE(!close_except(pair[0], pair[1]));
    REQUIRE(fcntl(gap, F_GETFD) < 0 && errno == EBADF);
    if (fcntl(hidden, F_GETFD) != -1 || errno != EBADF) return 1;
    for (int i = 0; i < 3; i++)
        if (fcntl(i, F_GETFD) != -1 || errno != EBADF) return 2;
    char x;
    REQUIRE(write(pair[1], "x", 1) == 1 && read(pair[0], &x, 1) == 1 && x == 'x');
    return 0;
}
