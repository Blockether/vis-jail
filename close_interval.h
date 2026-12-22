/* Single-threaded post-fork children only. Never infer the descriptor table
   from RLIMIT_NOFILE: it may have been lowered after descriptors were opened. */
#ifndef VIS_CLOSE_INTERVAL_H
#define VIS_CLOSE_INTERVAL_H
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
static int close_interval(unsigned first, unsigned last)
{
  if (first > last) return 0;
#if defined(SYS_close_range) && !defined(VIS_TEST_PROC_FDS)
  if (!syscall(SYS_close_range, first, last, 0U)) return 0;
#endif
  struct entry { uint64_t ino; int64_t off; unsigned short size; unsigned char type; char name[]; };
  _Alignas(struct entry) char buf[4096];
  int scan = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  struct statfs fs;
  if (scan < 0) return -1;
  if (fstatfs(scan, &fs) || fs.f_type != PROC_SUPER_MAGIC) goto fail;
  for (;;) {
    long n = syscall(SYS_getdents64, scan, buf, sizeof buf);
    if (!n) return close(scan);
    if (n < 0) goto fail;
    for (long i = 0; i < n;) {
      struct entry *e = (struct entry *)(buf + i);
      if (n - i < (long)offsetof(struct entry, name) + 2 ||
          e->size < offsetof(struct entry, name) + 2 || e->size > n - i ||
          e->size % _Alignof(struct entry)) goto fail;
      i += e->size;
      const char *p = e->name;
      if (*p == '.') continue;
      unsigned fd = 0;
      while (p < buf + i && *p) {
        unsigned digit = (unsigned)(*p++ - '0');
        if (digit > 9 || fd > (INT_MAX - digit) / 10) goto fail;
        fd = fd * 10 + digit;
      }
      if (p == buf + i) goto fail;
      if (fd != (unsigned)scan && fd >= first && fd <= last && close((int)fd)) goto fail;
    }
  }
fail:
  close(scan);
  errno = EIO;
  return -1;
}
#endif
