# vis-jail

Use `vis-jail` to start and manage confined child processes from a C host.
The [native library][header] runs without a JVM or Python. The host compiles
its policy and checks the provider profile before each launch.

## Build and test

| Platform | Requirements | Command |
| --- | --- | --- |
| macOS arm64 or x64 | Xcode command line tools and Bash | `make test` |
| Linux arm64 or x64 | C toolchain, Linux headers, Bash, Make, binutils, GNU Coreutils, GNU tar, grep and gzip | `make test` |
| Windows x64 or arm64 | MSVC developer prompt of the host architecture, Windows SDK, PowerShell 7.3 or later | `pwsh -NoProfile -File test.ps1` |

To build without tests, run `make` on Unix or `pwsh -NoProfile -File build.ps1`
on Windows. The [Unix build][makefile] and the
[Windows build][windows-build] put files in `build/`.

The [Linux build][unix-build] uses the kernel mount API directly.
Use Linux UAPI and libc headers that define the mount API, `mount_setattr`,
`io_uring`, `clone3`, `pidfd_getfd` and `pidfd_send_signal` system calls.
The [Linux tests][unix-tests] require Landlock ABI 3 or later and user, PID,
mount, IPC and network namespaces.

Keep [`visjail-ui.exe` beside `visjail.dll`][windows-source] on a fixed local
drive. Use a fixed local drive for workspaces. The [Windows build][windows-build]
uses `/MT` and does not require a separate Visual C++ Redistributable.
Windows must support AppContainer and the Windows pseudoconsole API. The
[window station][windows-desktop] must let the helper create a private desktop.

## Verify the models

Run `scripts/check-tla` from the repository root. Use Python 3.10 or later on
macOS arm64 or Linux x64 or arm64 with glibc 2.35 or later. The first run
requires network access to install the pinned checker. The C library does
not use the checker at run time.

[`expected.txt`](specs/tla/jail/expected.txt) lists the expected result for
each configuration. `pass` requires an exhaustive check of the bounded model.
`fail Property` requires a violation of the named property. Each mutant
removes one check from a model and must fail its property. The models do not
replace the native tests.

## Release archives

[Release v0.4.0](https://github.com/Blockether/vis-jail/releases/tag/v0.4.0)
contains these files:

- `vis-jail-darwin-arm64.tar.gz`
- `vis-jail-darwin-x64.tar.gz`
- `vis-jail-linux-arm64.tar.gz`
- `vis-jail-linux-x64.tar.gz`
- `vis-jail-windows-x64.zip`
- `vis-jail-windows-arm64.zip`
- `SHA256SUMS`

The [workflow][workflow] tests each extracted archive
before it uploads that archive. The release job starts only after all four
Unix test runs and the Windows test run pass. Use `SHA256SUMS` to verify the
archives.

Each archive contains the public C header and the library. The Windows
archive also contains `visjail-ui.exe` and the MSVC import library
`visjail.lib`. After a Unix build, run
[`bash archive.sh`][archive-script] to make an archive in `dist/`.

## Select a profile

Before you use the library, call [`visjail_abi_version()`][header]. Refuse to
use the library if it reports an ABI version that the host does not support.
Linux reports ABI 3. Other platforms still report ABI 2.
Linux hosts must use `visjail_kill` and `visjail_wait` or `visjail_wait_status`
from the spawning library. Never use raw signals or waitpid on the guardian.
A successful spawn confirms supervisor preparation, not guest readiness.
For confined background jobs, follow the private status pipe contract in the
header. This requires a dedicated namespace; Landlock is not a fallback. Call `visjail_capabilities()` to get a
NUL-terminated UTF-8 JSON string. The library owns the string. Do not free or
modify it.

The [JSON object][capability-source] has a `platform`, a `profile`, and a
`policy_fields` array. The array lists provider inputs and guarantees.
Each provider uses its own policy format. Check that the selected profile
meets every requirement of the host policy.

| Platform | Profile | Policy fields |
| --- | --- | --- |
| `darwin` | `live-path` | `seatbelt_profile`, `owner_mark`, `unconfined` |
| `linux` | `live-path` | `namespace_argv`, `namespace_leaf_no_tasks`, `namespace_private_ipc`, `exec_setup`, `managed_wait`, `background_status`, `proxy_port`, `inbound_port`, `unconfined`. Also `landlock_profile` with Landlock ABI 3 or later, and `signal_scope` and `abstract_unix_scope` with ABI 6 or later. |
| `windows` | `copy-in` | `staged_app`, `private_work`, `private_tmp`, `host_grant`, `network_off`, `proxy_port` |

Every platform also reports `launch_ops` and `pass_fds`. `visjail_spawn_v2` takes two
arrays before the result buffer. Use NULL and zero for each empty array.
Windows enforces a subset:

| Operation | Unix | Windows |
| --- | --- | --- |
| `VISJAIL_SETPGID` | `setpgid(0, 0)` | `CREATE_NEW_PROCESS_GROUP`; no PTY |
| `VISJAIL_NICE` | adds 1 to 19 | sum 1-9: below-normal priority; 10-19: idle priority |
| `VISJAIL_SETRLIMIT` AS | native limit | commit limit per process of the launch job |
| `VISJAIL_SETRLIMIT` DATA | refused | same commit limit as AS; the lowest wins |
| `VISJAIL_SETRLIMIT` CPU | native limit | user time per process of the launch job |
| `VISJAIL_SETRLIMIT` NPROC | refused | live processes in the launch job |
| `VISJAIL_SETRLIMIT` CORE, FSIZE, NOFILE | native limit | `ERROR_NOT_SUPPORTED` |
| `VISJAIL_UMASK`, `VISJAIL_RESET_SIGNAL` | native call | `ERROR_NOT_SUPPORTED` |
| descriptor map | copy source to target 3 or higher | open inheritable HANDLE value; target equals source |

Windows takes the `VISJAIL_RLIMIT_*` targets from the header, numbered as on
Linux. Windows limits need a value of 1 or more. A child keeps the value of an
inherited handle, so a map with a different target fails with
`ERROR_INVALID_PARAMETER`. Only the listed handles are inherited.

- Up to 64 launch operations run in the child before confinement and exec.
  `VISJAIL_SETPGID` runs `setpgid(0, 0)` instead of `setsid()` and excludes
  PTYs. `VISJAIL_UMASK` takes a mode from 0 to 0777. `VISJAIL_NICE` adds
  1 to 19. `VISJAIL_RESET_SIGNAL` restores the default action of a native
  signal except SIGKILL and SIGSTOP. `VISJAIL_SETRLIMIT` takes a native
  RLIMIT_CORE, CPU, FSIZE, NOFILE or AS and nonnegative soft and hard limits.
  The hard limit cannot increase. Limits also affect jail setup and helpers.
  Set unused fields to zero. Unknown operations fail the spawn.
- Up to 64 descriptor maps copy an open source (0 or higher) to a unique
  child descriptor (3 or higher). Only pass descriptors the guest may use.

Refuse a request if the provider cannot enforce a required field. Windows
`copy-in` stages files. With `host_grant`, it can also give the child one or
more whole host directories in place. It cannot satisfy a general live
host-path policy (per-path rules, denied subpaths). On Linux,
refuse a request that requires [`signal_scope`][unix-source] when that
field is absent. `abstract_unix_scope` applies to the Landlock profile only.

On [macOS and Linux][unix-source], set `VISJAIL_CONFINED` for a confined launch.
Clear it only for a launch that the host explicitly trusts. Both launch modes
use the same stream functions and process-group signaling.
[Windows][windows-source] requires `VISJAIL_CONFINED` and rejects a nonzero
`inbound_port`. With `proxy_port`, the context starts a relay once: the host
listens on a socket file in the context directory and forwards to
`127.0.0.1:<proxy_port>`, and `visjail-ui.exe relay`, copied into the context
and run in the same AppContainer, listens on a loopback port of the container.
Each `127.0.0.1:<proxy_port>` in the environment points at that port. A context
serves one proxy port; a different one is refused. The direct host port stays
closed to the container.

## Start and stop a process

Call [`visjail_spawn()`][header] with NUL-separated UTF-8 arguments and
environment entries. Include the final NUL byte in each buffer length. The
library does not inherit the host environment. To supply no environment
entries, pass one NUL byte with length 1. On [Windows][windows-source], the
launcher sets or replaces `TEMP`, `TMP`, and `LOCALAPPDATA` with the context's
`tmp` path. It sets or replaces `SystemRoot` with the system Windows directory.

Use `visjail_read`, `visjail_write`, and `visjail_poll` with the returned stream
descriptors. Close each distinct descriptor once with `visjail_close`. With
`VISJAIL_PTY`, all three stream slots contain one descriptor for reads and
writes. Without `VISJAIL_PTY`, `VISJAIL_MERGE_STDERR` sends stderr to stdout
and sets the stderr slot to `-1`. Do not close `-1`. On Windows, context
destruction closes any streams that are still open. Call `visjail_wait` with a
pointer to an `int` to get the exit status.

On Unix, a `visjail_spawn` result of `0` does not confirm that the requested
program started. Child setup can still fail. Read both output streams as the
child runs, or read the single output stream if you merge stderr or use a PTY.
Collect the exit status.

### macOS

For a confined launch, pass a nonempty [Seatbelt profile][unix-source]. For an
unconfined launch, pass `NULL` or an empty string for `profile`. Set
`proxy_port` and `inbound_port` to `0` in both modes. To use owner cleanup, record the owner
before launch. In the profile, allow lookup of the owner's global Mach service
name. Deny lookup of the same name with `.control` added. The mark is visible
before the child executes the requested program. Check that the recorded owner
is dead before you call `visjail_end_confined` with the service name. The
function scans for matching processes, including detached processes, and
sends `SIGKILL` to those it can stop. It does not wait for process exit. A
nonnegative result counts recorded stops, not confirmed exits. A negative errno means the scan did
not complete or the input is invalid. The function still sends `SIGKILL` to
processes it stopped before an error. Keep the owner record on error so a
later sweep can retry. Keep the mark format stable across upgrades.

### Linux

Linux requires glibc 2.35 or later on supported builds, trusted procfs and
executable sealed memfds for setup. The launcher must already have dumpability
1. Serialize dump policy changes with spawn. Other caller policies are refused before setup; never change a host's
security policy to enable a launch. Namespace setup also requires user, PID,
mount, IPC and network namespaces and the kernel mount API.

For a namespace launch, pass `visjail --die-with-parent --unshare-pid --proc /proc --dev /dev`,
optional `--new-session`, then the ordered live mounts and masks. Follow them with
optional `--unshare-net`, a `--remount-ro` for each mask directory in order,
and `--remount-ro / --chdir DIR -- COMMAND ARGS...`. Pass an empty profile.
The absolute `--chdir` path resolves in the final guest view. Both spawn calls
ignore `cwd` in namespace mode. Landlock and unconfined Linux launches use `cwd` instead.
Unknown options or missing isolation controls stop the launch.

`namespace_private_ipc` means each namespace launch gets its own IPC
namespace. System V queues, semaphore sets and shared memory are private
to that launch, including leaf and bridged jobs. Setup fails if the kernel
refuses the IPC namespace. All Landlock profiles instead block System V
IPC calls with `EPERM`. Unconfined launches keep the caller's IPC namespace.
This guarantee does not cover files or descriptors shared by the caller.

`namespace_leaf_no_tasks` means `visjail_spawn_v2` accepts
`VISJAIL_CONFINED | VISJAIL_LEAF_NO_TASKS`. Put `--leaf-no-tasks` just
before the mounts. Require `--unshare-net`, an absolute executable and
cwd, and no arguments, environment, PTY, ports, launch ops or extra file
descriptors. The principal cannot create processes or threads. The caller
still supplies the mount policy. This is not a general sandbox parity claim.
The capability describes the library, not kernel availability. If setup
fails, the executable does not run. Landlock and the legacy spawn entry
refuse this mode; do not retry without it.

Use `--deny-write PATH` after grants and before masks. This clones only
what the guest can see, recursively read-only. It never imports host files.
A missing target must remain absent under a read-only parent. A later
verified mask may hide the target. An optional read bind is a grant, not a deny.

Set `proxy_port` or `inbound_port` to `0` to disable forwarding in that
direction. Otherwise, use a port from `1` to `65535`. Nonzero ports require
`VISJAIL_CONFINED`. When either port is nonzero, omit `--unshare-net`. The
[bridge][bridge-source] creates the private network namespace. It forwards
IPv4 loopback TCP connections at `proxy_port` from the namespace to the host,
and at `inbound_port` from the host to the namespace.

For the Linux mode without user or mount namespaces, use a `landlock:off` or
`landlock:open` profile as described in the [header][header]. This mode grants
read, write, and execute by path. It cannot subtract an allowed subtree or
make a path invisible. There is no private PID view, mount tree, or `/tmp`.
The caller must supply a private scratch path. Stat and other metadata queries
can see paths that the process cannot open. The strict profiles block inode metadata writes and let a process read its own
`/proc/self/maps`, not other processes' maps. The shell profiles
`landlock:shell-off` and `landlock:shell-open` do not grant any `/proc` reads.
They allow mode and timestamp changes on files the user owns, even outside the
writable paths. Owner and extended attribute changes remain blocked.

This mode blocks creating pathname and abstract sockets. It permits private
stream socket pairs. Open mode permits outbound IPv4 and IPv6
but not explicit bind. Network bridge ports and keychain sockets are not
supported. On older kernels without `signal_scope`, signalling individual
processes is blocked. A child cannot leave its process group; stopping the
group or reaping the leader ends its remaining members.

The program profiles `landlock:program-off` and `landlock:program-open` run a
reviewed program such as a browser and its daemon. They have the shell
profile's mode and time changes, and the first process can read its own
`/proc/self/maps`. They also allow Unix sockets of every type: `socket`,
`bind`, `listen`, `connect` and `socketpair`. A socket file can only be made in
a writable path. Landlock does not mediate `connect` to an existing socket
path, so the program can reach any listening Unix socket it can name, such as
a container daemon socket. `setsid` and `setpgid` are allowed, so a
descendant can leave the process group, and stopping the group does not reach
it. Grant `/dev/shm` by path for POSIX shared memory. With Landlock ABI 4 or
later, binding a TCP port is refused; ABI 3 cannot refuse it.

### Windows

Call [`visjail_windows_create`][header] with the absolute path to an existing
empty directory on a fixed local drive. Use `visjail_windows_stage` to copy
the application files to relative paths under `app`. Call `visjail_windows_seal`
before launch. The child cannot write to `app`. Use `windows:<context-id>` as
the profile. Pass the absolute path to a staged executable, an executable
under the Windows System32 directory, under the native Program Files directory,
or under a read-only host grant. A writable grant does not allow launching its
executables. Use Program Files for an installed program such as PowerShell 7,
so that you do not copy it into each context. The library reads
the Program Files path from the OS. It trusts the access control of that tree:
by default, only administrators can change it. An installer that gives users
write access to a subdirectory also lets them change what the child runs. The
child needs read access to the program files; the default Program Files access
control gives it. Use an absolute working directory at
or below the context's `work` directory. The
[v0.4.0 implementation][windows-source] also accepts absolute paths at or
below `tmp` and `app`. The public header specifies `work`.

To let the child use a host directory in place, call
`visjail_windows_grant` before `visjail_windows_seal`. Use `write` `0` for
read and execute access, or `1` to also write and delete. The function adds an
inheritable access entry for the context's package to the directory tree.
A write grant also sets an inheritable low mandatory label, because the child
runs at low integrity. Windows applies the change to all existing children,
so a large tree takes more time. The function refuses a drive root, the
Windows directory, a directory that overlaps the context directory or another
grant, and reparse points. While the grant exists, nobody can rename or delete
the directory. The working directory of a launch can be at or below a granted
directory. `visjail_windows_destroy` removes the access entry and restores the
prior label. If the host process ends before destroy, the entry and the label
stay on the tree. No process holds that package after the host ends. The
label remains until the host removes it. A hard link in a granted tree shares
its security data with all other names of the same file.

The child runs as a full AppContainer, not a less privileged one, so it can
create sockets and use loopback inside its own container. The firewall still
refuses the host loopback, the LAN and the internet: it holds no network
capability. The NUL device stays closed to every AppContainer. The token holds
two capabilities: `registryRead`, for the system side-by-side registry key, and
`lpacInstrumentation`, for event tracing registration that .NET programs such
as PowerShell need at startup.

Process and stream IDs are not Windows handles. When `visjail_wait` returns 1
for the main process, no descendants remain in its job. When the host no
longer needs the context, call `visjail_windows_destroy`. This function stops
and waits for remaining context processes before it returns success. It leaves
the workspace files in place so the host can read the outputs.

[archive-script]: https://github.com/Blockether/vis-jail/blob/v0.4.0/archive.sh
[bridge-source]: https://github.com/Blockether/vis-jail/blob/v0.4.0/network_bridge.c
[capability-source]: https://github.com/Blockether/vis-jail/blob/v0.4.0/capabilities.c
[header]: https://github.com/Blockether/vis-jail/blob/v0.4.0/visjail.h
[makefile]: https://github.com/Blockether/vis-jail/blob/v0.4.0/Makefile
[unix-build]: https://github.com/Blockether/vis-jail/blob/v0.4.0/build.sh
[unix-source]: https://github.com/Blockether/vis-jail/blob/v0.4.0/visjail.c
[unix-tests]: https://github.com/Blockether/vis-jail/blob/v0.4.0/tests/unix.c
[windows-build]: https://github.com/Blockether/vis-jail/blob/v0.4.0/build.ps1
[windows-desktop]: https://github.com/Blockether/vis-jail/blob/v0.4.0/windows_ui.c
[windows-source]: https://github.com/Blockether/vis-jail/blob/v0.4.0/visjail_windows.c
[workflow]: https://github.com/Blockether/vis-jail/blob/v0.4.0/.github/workflows/build.yml
