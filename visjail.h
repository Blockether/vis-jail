#ifndef VISJAIL_H
#define VISJAIL_H

#include <stddef.h>
#include <stdint.h>

#define VISJAIL_PTY 1
#define VISJAIL_MERGE_STDERR 2
#define VISJAIL_CONFINED 4
/* Restricted Linux namespace support only, not Landlock or general parity.
 * Requires a dedicated namespace. Linux visjail_spawn_v2 only. Exactly CONFINED | BACKGROUND. No PTY,
 * bridge, Landlock or launch operations. Map only one fresh anonymous
 * write-only pipe to FD 3. Setup sets O_NONBLOCK on its writer. Keep
 * the reader alive through status collection. PID 1 reports the principal wait status, then reaps
 * descendants. No other writers. Read one raw native Linux
 * wait word (int), not a decoded exit code or guardian status, then EOF.
 * EOF without a complete word means failure or cancellation. The word
 * is not a guardian reap. Every inherited writer must close promptly.
 * Close the caller writer on every spawn return. Concurrent forks must
 * exec with CLOEXEC or close the writer; never pass it to other guests.
 * PID 1 stops forwarding after principal exit. Soft group signals may
 * still reach shared-group survivors. Hard cancel, then reap the guardian. */
#define VISJAIL_BACKGROUND 8
/* Linux namespace only, spawn_v2 only. Requires --leaf-no-tasks. */
#define VISJAIL_LEAF_NO_TASKS 16
#define VISJAIL_RESULT_COUNT 4
#ifdef __linux__
#define VISJAIL_ABI_VERSION 3
#else
#define VISJAIL_ABI_VERSION 2
#endif

int visjail_abi_version(void);
/* NUL-terminated UTF-8 JSON. Owned by the library; do not free or modify it. */
const char *visjail_capabilities(void);

/*
 * Spawn one detached child. VISJAIL_CONFINED enters private namespaces or Landlock
 * on Linux, or Seatbelt on macOS. Without confinement
 * the child execs directly.
 * argv_blob and env_blob are NUL-separated UTF-8 strings. A confined Linux
 * argv is a namespace plan (argv[0], policy flags, --, command), or
 * a normal absolute executable and arguments with a Landlock profile. That
 * profile starts with "landlock:off\n" (network off) or "landlock:open\n"
 * (IP outbound only). A `landlock:shell-off` or `landlock:shell-open` line
 * lets shells change inode modes and times but grants no access to /proc.
 * A `landlock:program-off` or `landlock:program-open` line adds Unix sockets
 * (socket, bind, listen, connect, socketpair), setsid and setpgid for a
 * reviewed program and its daemons, and lets the first process read its own
 * /proc/self/maps. Grant /dev/shm by path for shared memory.
 * Each remaining line is `r`, `rx`, `rw`, or `rwx`, a colon,
 * and an existing canonical absolute path without a newline. No ports are supported.
 * Landlock needs ABI 3 or later and closes every inherited FD except the three
 * standard streams and explicit ABI 2 mappings. Outside program profiles,
 * the child cannot leave its process group.
 * proxy_port and inbound_port create a private Linux network namespace whose only
 * host crossings are those two loopback endpoints. The policy compiler omits its
 * own network-namespace flag whenever this bridge owns the namespace. Result
 * receives pid, stdin-write, stdout-read and stderr-read on Unix. A Unix
 * PTY aliases a single descriptor in all three slots. Close it once. Wait
 * for guest confirmation, not supervisor readiness, before terminal I/O.
 * Windows requires CONFINED, profile "windows:<context-id>", no network ports,
 * an absolute executable from staged app, OS System32, Program Files or a
 * read-only grant (only System32 allows hard links), and an absolute cwd in work,
 * tmp, app or a granted directory.
 * Result[0] is opaque (use
 * visjail_windows_pid for the descriptive OS PID); descriptors are opaque IDs,
 * never HANDLE casts. A PTY shares one duplex descriptor in all stream slots.
 * Environment is complete. Windows main-process reaping terminates descendants.
 * No Windows request trusts VIS_SEATBELT_ACTIVE or accepts a Unix path policy.
 */
/* Linux: reserve exclusive child reaping before spawn through final reap.
 * Linux namespace launches ignore cwd. The absolute --chdir path in the
 * plan is authoritative and resolves in the completed guest filesystem.
 * Linux Landlock and unconfined launches use cwd on the host instead.
 * Do not auto-reap SIGCHLD. Serialize wait and kill. Linux
 * setup requires an already dumpable caller (value 1). Serialize changes
 * to caller dump policy with every spawn. Refuse
 * otherwise; never relax caller policy to make it work. Namespace readiness
 * confirms supervisor preparation only. Later namespace, bridge and guest
 * failures are reported through child exit status. */
int visjail_spawn(const char *argv_blob, int argv_len,
                              const char *env_blob, int env_len,
                              const char *cwd, const char *profile,
                               int flags, int rows, int cols,
                               int proxy_port, int inbound_port,
                              int result[VISJAIL_RESULT_COUNT],
                              char *error, int error_cap);
/* On Linux hold mapped sources open and unchanged through spawn. Requires
 * trusted procfs and executable sealed memfds. Dependency floors, not a
 * support matrix: glibc builds require 2.34+ for spawn closefrom; namespace
 * supervision needs Linux 5.3+ pidfd_open and additional kernel features.
 * A restrictive mount or kernel
 * policy is a launch error, never a request to change host policy. Use only
 * the spawning library for serialized wait and signal, not raw PID calls. */
/* ABI 2. Unused fields must be zero. target is the native resource or signal.
 * value is the mask, soft limit or positive nice increment. */
#define VISJAIL_SETPGID 1
#define VISJAIL_UMASK 2
#define VISJAIL_SETRLIMIT 3
#define VISJAIL_RESET_SIGNAL 4
#define VISJAIL_NICE 5
#define VISJAIL_MAX_OPS 64
#define VISJAIL_MAX_FDS 64
#if defined(_WIN32)
/* Windows VISJAIL_SETRLIMIT targets, numbered as on Linux. The job of the launch
 * enforces AS and DATA as one commit limit and CPU as user time per process; NPROC
 * caps the live processes of that job. Other targets, UMASK and RESET_SIGNAL fail.
 * NICE 1-9 is below-normal priority, 10-19 idle. SETPGID is a new process group.
 * A handle map passes an open inheritable HANDLE value; target equals source. */
#define VISJAIL_RLIMIT_CPU 0
#define VISJAIL_RLIMIT_DATA 2
#define VISJAIL_RLIMIT_NPROC 6
#define VISJAIL_RLIMIT_AS 9
#endif

typedef struct {
    int kind, target;
    int64_t value, hard;
} visjail_launch_op;

typedef struct {
    int source_fd, target_fd;
} visjail_fd;

/* Linux: reserve exclusive child reaping before spawn through final reap.
 * Linux namespace launches ignore cwd. The absolute --chdir path in the
 * plan is authoritative and resolves in the completed guest filesystem.
 * Linux Landlock and unconfined launches use cwd on the host instead.
 * Do not auto-reap SIGCHLD. Serialize wait and kill. Linux
 * setup requires an already dumpable caller (value 1). Serialize changes
 * to caller dump policy with every spawn. Refuse
 * otherwise; never relax caller policy to make it work. Namespace readiness
 * confirms supervisor preparation only. Later namespace, bridge and guest
 * failures are reported through child exit status. */
int visjail_spawn_v2(const char *argv_blob, int argv_len, const char *env_blob, int env_len,
    const char *cwd, const char *profile, int flags, int rows, int cols,
    int proxy_port, int inbound_port, const visjail_launch_op *ops, int op_count,
    const visjail_fd *fds, int fd_count, int result[VISJAIL_RESULT_COUNT], char *error, int error_cap);
int visjail_read(int fd, void *buffer, int length);
int visjail_write(int fd, const void *buffer, int length);
int visjail_close(int fd);
int visjail_poll(int fd, int timeout_ms);
/* Returns 1 and consumes exit status (128 + signal for signal death), 0 when
 * nohang reports pending, or negative errno. Use nohang for application-level
 * cancellation. Keep pthread cancellation disabled during the call. */
int visjail_wait(int pid, int nohang, int *exit_code);
#if defined(__linux__)
/* Same return convention, cancellation rules and exclusive wait slot as visjail_wait.
 * Pending leaves the output untouched. Both wait APIs consume the same status. Return the direct child's Unix wait word, not
 * the decoded exit code. For namespaces the direct child is the guardian. */
int visjail_wait_status(int pid, int nohang, int *status);
#endif
/* Linux: namespace launches require visjail_kill and either wait API from
 * the spawning process and library instance. Disable pthread cancellation
 * from before spawn through transfer of the handle to its lasting owner,
 * and throughout serialized wait/kill calls. Never signal or reap the direct
 * supervisor by raw PID. Do not fork and reuse this instance in a child of a
 * multi-threaded caller. The private supervisor observes owner process exit,
 * forwards signals to the workload group and reaps adopted descendants.
 * Successful delivery means queued, not that the workload has exited.
 * Hard cancel takes priority over queued packets seen with hangup. It cannot
 * retract an already dispatched signal. Multi-threaded setup is unqualified.
 * PID 1 relays HUP, INT, QUIT, TERM and WINCH to a separate guest session's
 * initial group. KILL tears down its PID namespace. Other signals target
 * the launch group only. Serialize wait and kill; keep exclusive reap rights.
 * The direct child must remain waitable: no SIGCHLD auto-reaping. */
int visjail_kill(int pid, int signal_number);

#if defined(__APPLE__)
/* Best-effort sweep of processes marked by the Seatbelt service, including
 * detached ones. A nonnegative count measures recorded SIGSTOP successes,
 * not confirmed exits. Final SIGKILL is not acknowledged. A negative errno
 * reports a scan error. Do not treat this as proof of complete cleanup. */
int visjail_end_confined(const char *service);
/* 1 when a live process whose profile allows the Mach name `mark` holds a TCP
 * connection from loopback peer_port to loopback server_port, else 0, or a negative
 * errno. A process whose profile allows own_service does not count; NULL counts all. */
int visjail_loopback_peer_confined(int server_port, int peer_port, const char *mark,
                                   const char *own_service);
#endif

#if defined(__linux__)
/* 1 when the kernel can keep a confined child from signalling outside its domain. */
int visjail_signal_scoped(void);
#endif

#if defined(_WIN32)
/* Existing empty local directory, retained on close. No source object gets ACEs.
 * stage copies a regular file/tree under a new relative app path; all reparse
 * points and multilink files are rejected. Failure poisons partially staged apps.
 * seal pins and publishes app read/execute; work/tmp are writable, not replaceable.
 * destroy terminates and waits for every context descendant before releasing it.
 * create returns a positive context ID; other lifecycle calls return zero on
 * success, negative Windows error on failure. pid returns unsigned DWORD bits,
 * or zero for an unknown opaque ID. IDs are process-local and never recycled.
 * grant, before seal only, lets the guest use an existing local host directory
 * in place: read and execute, and with write=1 also write and delete. It adds an
 * inheritable ACE for the package SID to the directory tree; write also sets an
 * inheritable low mandatory label. It refuses a drive root, the Windows directory,
 * a path that overlaps the jail directory or another grant, and reparse points.
 * The directory cannot be deleted or renamed while granted. destroy removes the
 * ACE and puts back the prior label; a failed destroy keeps the grant for retry. */
int visjail_windows_create(const char *directory, char *error, int error_cap);
int visjail_windows_stage(int id, const char *source,
    const char *relative_destination, char *error, int error_cap);
int visjail_windows_seal(int id, char *error, int error_cap);
int visjail_windows_grant(int id, const char *directory, int write,
    char *error, int error_cap);
int visjail_windows_destroy(int id);
int visjail_windows_pid(int process_id);
#endif

#endif
