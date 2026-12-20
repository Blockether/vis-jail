#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#define NEED(x)                                                                                    \
    do {                                                                                           \
        if (!(x))                                                                                  \
            return __LINE__;                                                                       \
    } while (0)
int main(int argc, char **argv, char **env) {
    NEED(argc == 3 && !env[0] && getpid() == 1 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    char role = argv[1][0], b;
    NEED(fcntl(4, F_GETFD) < 0 && errno == EBADF);
    if (role == '2' || role == '4') {
        NEED(read(3, &b, 1) == 1 && b == role);
        NEED(write(3, &b, 1) == 1);
    } else
        NEED(fcntl(3, F_GETFD) < 0 && errno == EBADF);
    if (role == '3') {
        struct winsize w;
        NEED(!ioctl(0, TIOCGWINSZ, &w) && w.ws_row == 24 && w.ws_col == 80);
    } else
        NEED(!isatty(0));
    int f = open("/view/public", O_RDONLY);
    NEED(f >= 0 && read(f, &b, 1) == 1 && b == argv[2][0]);
    close(f);
    NEED(open("/view/public", O_WRONLY) < 0 && (errno == EROFS || errno == EACCES));
    NEED(open("/view/hidden", O_RDONLY) < 0 && errno == ENOENT);
    NEED(open("/work/state", O_CREAT | O_EXCL | O_WRONLY, 0600) >= 0);
    NEED(open("/unexpected", O_CREAT | O_WRONLY, 0600) < 0 && (errno == EROFS || errno == EACCES));
    NEED(open("/view/future", O_RDONLY) < 0 && errno == ENOENT);
    NEED(open("/view/future", O_CREAT | O_WRONLY, 0600) < 0 && (errno == EROFS || errno == EACCES));
    NEED(open("/view/other", O_RDONLY) < 0 && errno == ENOENT);
    NEED(open("/work/state", O_CREAT | O_EXCL | O_WRONLY, 0600) < 0 && errno == EEXIST);
    return 0;
}