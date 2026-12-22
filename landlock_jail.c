#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "landlock_jail.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule 445
#define SYS_landlock_restrict_self 446
#endif

/* Build against headers that predate newer Landlock rights. */
#define FS_EXECUTE (1ULL << 0)
#define FS_WRITE_FILE (1ULL << 1)
#define FS_READ_FILE (1ULL << 2)
#define FS_READ_DIR (1ULL << 3)
#define FS_REMOVE_DIR (1ULL << 4)
#define FS_REMOVE_FILE (1ULL << 5)
#define FS_MAKE_DIR (1ULL << 7)
#define FS_MAKE_REG (1ULL << 8)
#define FS_MAKE_SOCK (1ULL << 9)
#define FS_MAKE_FIFO (1ULL << 10)
#define FS_MAKE_SYM (1ULL << 12)
#define FS_REFER (1ULL << 13)
#define FS_TRUNCATE (1ULL << 14)
#define FS_IOCTL_DEV (1ULL << 15)

struct ruleset { uint64_t fs, net, scoped; };
struct path_rule { uint64_t access; int32_t fd; } __attribute__((packed));

int
visjail_landlock_abi(void)
{
  return (int) syscall(SYS_landlock_create_ruleset, NULL, 0, 1);
}

static int
add_rule(int rules, const char *entry, size_t size)
{
  int execute = 0, write = 0, result = -1;
  char path[PATH_MAX];
  struct path_rule rule = {FS_READ_FILE, -1};
  struct stat st;
  if (!size || *entry != 'r') goto invalid;
  entry++; size--;
  if (size && *entry == 'w') { write = 1; entry++; size--; }
  if (size && *entry == 'x') { execute = 1; entry++; size--; }
  if (size < 3 || size > sizeof path || entry[0] != ':' || entry[1] != '/') goto invalid;
  memcpy(path, entry + 1, size - 1);
  path[size - 1] = '\0';
  /* The caller checks denies on canonical names. Do not follow a link swapped
     into an ancestor between that check and opening this grant. */
  struct open_how how = {O_PATH | O_CLOEXEC, 0, RESOLVE_NO_SYMLINKS};
  rule.fd = (int) syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof how);
  if (rule.fd < 0) return -1;
  if (fstat(rule.fd, &st) < 0) goto close_path;
  if (execute) rule.access |= FS_EXECUTE;
  if (write) rule.access |= FS_WRITE_FILE | FS_TRUNCATE;
  if (S_ISDIR(st.st_mode))
    {
      rule.access |= FS_READ_DIR;
      if (write)
        rule.access |= FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_DIR | FS_MAKE_REG |
                       FS_MAKE_SOCK | FS_MAKE_FIFO | FS_MAKE_SYM | FS_REFER;
    }
  result = (int) syscall(SYS_landlock_add_rule, rules, 1, &rule, 0);
close_path:
  {
    int saved = errno;
    close(rule.fd);
    errno = saved;
  }
  return result;
invalid:
  errno = EINVAL;
  return -1;
}

#define NET_BIND_TCP (1ULL << 0)

static int
restrict_paths(const char *entries, int abi, int shell, int program)
{
  struct ruleset rule = {(1ULL << 15) - 1, 0, 0};
  if (abi >= 5) rule.fs |= FS_IOCTL_DEV;
  /* Program profiles open bind for Unix sockets. Seccomp cannot see the family
     of bind, so Landlock refuses every TCP port where the kernel can. */
  if (program && abi >= 4) rule.net = NET_BIND_TCP;
  if (abi >= 6) rule.scoped = 3; /* Abstract UNIX sockets and signals. */
  size_t size = abi >= 6 ? sizeof rule : offsetof(struct ruleset, scoped);
  if (abi < 4) size = sizeof rule.fs;
  int fd = (int) syscall(SYS_landlock_create_ruleset, &rule, size, 0);
  if (fd < 0) return -1;
  int result = -1;
  /* The already-forked guest can inspect only its own map (Graal needs it
     at startup). Unlike policy paths, this fixed proc link cannot be swapped. */
  if (!shell || program)
    {
      struct path_rule maps = {FS_READ_FILE, open("/proc/self/maps", O_PATH | O_CLOEXEC)};
      if (maps.fd < 0) goto close_ruleset;
      int added = (int) syscall(SYS_landlock_add_rule, fd, 1, &maps, 0);
      int rule_error = errno;
      close(maps.fd);
      errno = rule_error;
      if (added < 0) goto close_ruleset;
    }
  while (*entries)
    {
      const char *end = strchr(entries, '\n');
      if (!end) { errno = EINVAL; goto close_ruleset; }
      if (add_rule(fd, entries, (size_t) (end - entries)) < 0) goto close_ruleset;
      entries = end + 1;
    }
  result = (int) syscall(SYS_landlock_restrict_self, fd, 0);
close_ruleset:
  {
    int saved = errno;
    close(fd);
    errno = saved;
  }
  return result;
}

#if defined(__x86_64__)
#define HOST_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define HOST_ARCH AUDIT_ARCH_AARCH64
#else
#error Unsupported Linux seccomp architecture
#endif

#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define EQ(value, yes, no) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (value), (yes), (no))
#define HAS(value, yes, no) BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (value), (yes), (no))
#define RET(value) BPF_STMT(BPF_RET | BPF_K, (value))
#define REJECT(error) RET(SECCOMP_RET_ERRNO | (error))
#define DENY(call) EQ((call), 0, 1), REJECT(EPERM)
#define STRICT(call) DENY(shell ? (unsigned) -1 : (call))
#define CONTAINED(call) DENY(program ? (unsigned) -1 : (call))
#define SELF(call) EQ((call), 0, 4), LOAD(args[0]), EQ(0, 1, 0), REJECT(EPERM), RET(SECCOMP_RET_ALLOW)

static int
restrict_syscalls(int network, int scope_signals, int shell, int program)
{
  /* Check the architecture before decoding syscalls. x86 x32 shares the audit tag. */
  struct sock_filter rules[] = {
    LOAD(arch), EQ(HOST_ARCH, 1, 0), RET(SECCOMP_RET_KILL_PROCESS),
    LOAD(nr),
#if defined(__x86_64__)
    HAS(0x40000000U, 0, 1), REJECT(ENOSYS),
#endif
    DENY(SYS_ptrace), DENY(SYS_process_vm_readv), DENY(SYS_process_vm_writev),
    DENY(SYS_mount), DENY(SYS_umount2), DENY(SYS_pivot_root), DENY(SYS_chroot),
    DENY(SYS_unshare), DENY(SYS_setns), DENY(SYS_bpf), DENY(SYS_userfaultfd),
    /* Without a private IPC namespace all System V IDs belong to the host. */
    DENY(SYS_msgget), DENY(SYS_msgctl), DENY(SYS_msgsnd), DENY(SYS_msgrcv),
    DENY(SYS_semget), DENY(SYS_semctl), DENY(SYS_semop), DENY(SYS_semtimedop),
    DENY(SYS_shmget), DENY(SYS_shmctl), DENY(SYS_shmat), DENY(SYS_shmdt),
    DENY(SYS_keyctl), DENY(SYS_add_key), DENY(SYS_request_key),
    DENY(SYS_perf_event_open), DENY(SYS_open_by_handle_at),
    /* Program daemons start their own sessions. Their descendants then leave
       the group that the host signals. */
    CONTAINED(SYS_setsid), CONTAINED(SYS_setpgid), DENY(SYS_capset),
    DENY(SYS_init_module), DENY(SYS_finit_module), DENY(SYS_delete_module),
    DENY(SYS_reboot), DENY(SYS_swapon), DENY(SYS_swapoff),
    DENY(SYS_quotactl), DENY(SYS_acct),
    /* Landlock does not mediate inode owners, modes, times or extended attributes. */
    STRICT(SYS_fchmod), STRICT(SYS_fchmodat), STRICT(SYS_utimensat),
    DENY(SYS_fchown), DENY(SYS_fchownat),
    DENY(SYS_setxattr), DENY(SYS_lsetxattr), DENY(SYS_fsetxattr),
    DENY(SYS_removexattr), DENY(SYS_lremovexattr), DENY(SYS_fremovexattr),
#if defined(__x86_64__)
    STRICT(SYS_chmod), STRICT(SYS_utime), STRICT(SYS_utimes), STRICT(SYS_futimesat),
    DENY(SYS_chown), DENY(SYS_lchown),
#endif
    /* These numbers are common to the supported native ABIs. */
    STRICT(452), /* fchmodat2 */
    DENY(463), DENY(466), /* setxattrat, removexattrat */
#if !defined(SYS_open_tree) || !defined(SYS_mount_setattr) || !defined(SYS_io_uring_setup) || \
    !defined(SYS_pidfd_getfd) || !defined(SYS_clone3) || !defined(SYS_pidfd_send_signal)
#error Linux syscall headers are too old for the required jail policy
#endif
    DENY(SYS_open_tree), DENY(SYS_move_mount), DENY(SYS_fsopen),
    DENY(SYS_fsconfig), DENY(SYS_fsmount), DENY(SYS_fspick),
    DENY(SYS_mount_setattr),
    DENY(SYS_io_uring_setup), DENY(SYS_io_uring_enter), DENY(SYS_io_uring_register),
    DENY(SYS_pidfd_getfd),
    /* libc falls back to clone on ENOSYS; clone3 hides flags behind a pointer. */
    EQ(SYS_clone3, 0, 1), REJECT(ENOSYS),
    EQ(SYS_clone, 0, 4), LOAD(args[0]),
    HAS(CLONE_NEWCGROUP | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWNS |
        CLONE_NEWPID | CLONE_NEWUSER | CLONE_NEWUTS | CLONE_PTRACE, 0, 1),
    REJECT(EPERM), RET(SECCOMP_RET_ALLOW),
    SELF(SYS_prlimit64),
    DENY(SYS_sched_setaffinity), DENY(SYS_sched_setscheduler),
    DENY(SYS_sched_setparam), DENY(SYS_sched_setattr), DENY(SYS_setpriority),
    DENY(SYS_ioprio_set),
    /* Do not let the kernel send an asynchronous signal on the child’s behalf. */
    EQ(SYS_fcntl, 0, 5), LOAD(args[1]), EQ(F_SETOWN, 2, 0),
    EQ(F_SETOWN_EX, 1, 0), EQ(F_SETSIG, 0, 1), REJECT(EPERM),
    LOAD(nr),
    /* Allow terminal settings, stream queries and descriptor flags. */
    EQ(SYS_ioctl, 0, 12), LOAD(args[1]), EQ(TCGETS, 9, 0),
    EQ(TCSETS, 8, 0), EQ(TCSETSW, 7, 0), EQ(TCSETSF, 6, 0),
    EQ(TIOCGWINSZ, 5, 0), EQ(FIONREAD, 4, 0), EQ(FIONBIO, 3, 0),
    EQ(FIOCLEX, 2, 0), EQ(FIONCLEX, 1, 0),
    REJECT(EPERM), RET(SECCOMP_RET_ALLOW),
    /* On kernels without signal scoping, only group-directed kill(0) is safe. */
    EQ(scope_signals ? (unsigned) -1 : SYS_kill, 0, 4),
    LOAD(args[0]), EQ(0, 1, 0), REJECT(EPERM), RET(SECCOMP_RET_ALLOW),
    DENY(scope_signals ? (unsigned) -1 : SYS_tkill),
    DENY(scope_signals ? (unsigned) -1 : SYS_tgkill),
    DENY(scope_signals ? (unsigned) -1 : SYS_rt_sigqueueinfo),
    DENY(scope_signals ? (unsigned) -1 : SYS_rt_tgsigqueueinfo),
    /* No pidfd from the host is part of the child ABI. */
    DENY(SYS_pidfd_send_signal),
    EQ(SYS_socket, 0, 6), LOAD(args[0]),
    EQ(program ? AF_UNIX : (unsigned) -1, 3, 0),
    EQ(network ? AF_INET : (unsigned) -1, 2, 0),
    EQ(network ? AF_INET6 : (unsigned) -1, 1, 0), REJECT(EPERM), RET(SECCOMP_RET_ALLOW),
    /* Landlock does not mediate connect to an existing Unix socket path. */
    DENY(network || program ? (unsigned) -1 : SYS_connect),
    /* Seccomp cannot inspect the address family of bind or the socket behind its fd.
       A private Unix socket pair can also bind, so only program profiles open it. */
    CONTAINED(SYS_bind),
    /* Program profiles allow every Unix socket pair type. */
    EQ(program ? SYS_socketpair : (unsigned) -1, 0, 4), LOAD(args[0]),
    EQ(AF_UNIX, 1, 0), REJECT(EPERM), RET(SECCOMP_RET_ALLOW),
    /* A fresh private stream pair has no route to a host listener. Python needs it. */
    EQ(SYS_socketpair, 0, 11), LOAD(args[0]), EQ(AF_UNIX, 1, 0),
    REJECT(EPERM), LOAD(args[1]),
    BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~(SOCK_CLOEXEC | SOCK_NONBLOCK)),
    EQ(SOCK_STREAM, 1, 0), REJECT(EPERM), LOAD(args[2]), EQ(0, 1, 0), REJECT(EPERM),
    RET(SECCOMP_RET_ALLOW),
    RET(SECCOMP_RET_ALLOW),
  };
  struct sock_fprog filter = {(unsigned short) (sizeof rules / sizeof *rules), rules};
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter, 0, 0);
}

static int
limit(int which, rlim_t cap)
{
  struct rlimit value;
  if (getrlimit(which, &value) < 0) return -1;
  if (value.rlim_max > cap) value.rlim_max = cap;
  if (value.rlim_cur > value.rlim_max) value.rlim_cur = value.rlim_max;
  return setrlimit(which, &value);
}

int
visjail_landlock_enter(const char *profile, int abi)
{
  const char *entries;
  if (strncmp(profile, "landlock:", 9)) { errno = EINVAL; return -1; }
  profile += 9;
  int program = !strncmp(profile, "program-", 8);
  if (program) profile += 8;
  int shell = program || !strncmp(profile, "shell-", 6);
  if (shell && !program) profile += 6;
  int network;
  if (!strncmp(profile, "off\n", 4)) { entries = profile + 4; network = 0; }
  else if (!strncmp(profile, "open\n", 5)) { entries = profile + 5; network = 1; }
  else { errno = EINVAL; return -1; }
  if (limit(RLIMIT_CORE, 0) < 0 || limit(RLIMIT_NOFILE, 4096) < 0 ||
      limit(RLIMIT_NPROC, 1024) < 0) return -1;
  const struct __user_cap_header_struct caps = {_LINUX_CAPABILITY_VERSION_3, 0};
  const struct __user_cap_data_struct empty[2] = {{0}};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 || syscall(SYS_capset, &caps, empty) < 0)
    return -1;
  if (restrict_paths(entries, abi, shell, program) < 0) return -1;
  return restrict_syscalls(network, abi >= 6, shell, program);
}
