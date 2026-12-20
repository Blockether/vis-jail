#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

extern char **environ;
int main(int argc, char **argv) {
    char c;
    if (*environ || argc != 1 || argv[0][0] != 'l' || read(0, &c, 1) != 1)
        return 2;
    int scratch = open("scratch", O_RDWR);
    if (scratch != 3 || write(scratch, &c, 1) != 1 || close(scratch)) return 14;
    if (c == 't') {
        int word = 0;
        syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
        return 17;
    }
    if (c == 'o') {
        char bytes[4097] = {0};
        return write(1, bytes, sizeof(bytes)) == sizeof(bytes) ? 0 : 3;
    }
    if (c == 'e') return write(2, "!", 1) == 1 ? 0 : 4;
    if (read(3, &c, 1) != -1 || errno != EBADF) return 5;
    if (open("../private", O_RDONLY) >= 0 || errno != EACCES) return 6;
    if (open("../alias", O_WRONLY) >= 0 || errno != EACCES) return 7;
    if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM) return 8;
    if (socket(AF_UNIX, SOCK_STREAM, 0) >= 0 || errno != EPERM) return 9;
    if (fork() >= 0 || errno != EPERM) return 10;
    if (mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_ANONYMOUS | MAP_PRIVATE,
             -1, 0) != MAP_FAILED || errno != EPERM) return 11;
    int fd = open("own", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd >= 0 || errno != EPERM) return 12;
    if (open(".", O_TMPFILE | O_RDWR, 0600) >= 0 || errno != EPERM) return 15;
    if (read(63, &c, 1) != -1 || errno != EBADF) return 16;
    return write(1, &c, 1) == 1 ? 0 : 13;
}
