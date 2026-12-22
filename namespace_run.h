void vis_supervising(void);
#include <signal.h>
int vis_private_signals(const sigset_t *mask);
struct vis_proof *vis_capture(int n, char **v, int bridge);
int vis_namespace_run(int n, char **v, int bridge, int pty, struct vis_proof *pins, int report);
#include <unistd.h>
static inline int vis_grant_entry(int gate[2]) {
    return write(gate[1], "E", 1) != 1 || close(gate[1]) || close(gate[0]);
}
#include <sys/statvfs.h>
#include <sys/socket.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
static inline int vis_alias_flags(unsigned long flags, int exact_write) {
    unsigned long need = ST_NOSUID | ST_NODEV | (exact_write ? 0 : ST_RDONLY);
    return (flags & need) == need;
}
/* Shared poll step. Termination takes priority even with unread data. */
static inline int vis_dispatch_control(struct pollfd port, pid_t worker) {
    if (port.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if (!(port.revents & POLLIN)) return 0;
    int sig;
    if (recv(port.fd, &sig, sizeof sig, MSG_DONTWAIT) != sizeof sig ||
        sig <= 0 || sig >= NSIG || sig == SIGKILL || worker <= 1) return -1;
    return kill(-worker, sig) && errno != ESRCH ? -1 : 0;
}
