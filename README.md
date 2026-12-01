# vis-jail

Use `vis-jail` to start and manage confined child processes from a C host.
The library does not use a JVM or Python at run time. The host must compile
its own policy and check the available profile before it starts a child.

## Build and test

| Platform | Requirements | Command |
| --- | --- | --- |
| macOS arm64 or x64 | Xcode command line tools | `make test` |
| Linux arm64 or x64 | C toolchain, Make, Meson, Ninja, pkg-config, curl, binutils, Python 3 for the build, and GNU archive tools | `make test` |
| Windows x64 | MSVC x64 developer prompt, Windows SDK, PowerShell 7.3 or later | `pwsh -NoProfile -File test.ps1` |

Use `make` on Unix or `pwsh -NoProfile -File build.ps1` on Windows to build
without tests. The build puts files in `build/`. Keep `visjail-ui.exe` beside
`visjail.dll`. The Windows build uses `/MT` and needs no separate Visual C++
Redistributable. Windows requires AppContainer, a window station that permits a
new private desktop, and a local volume for workspaces.

The Linux build verifies the pinned bubblewrap and libcap archives before it
compiles them into the library. It does not need a system bubblewrap or libcap
at run time. The tests need working user, PID, and network namespaces. The
Linux release archive contains the licenses and pinned dependency sources.

The workflow publishes build artifacts only after it tests the extracted files. Archives
contain the public header and the library. The Windows archive also contains
the helper and the MSVC import library. The
source tree contains the build rules to rebuild the archive or replace its
pinned dependencies. Use `bash archive.sh` after a Unix build to make an archive
locally.

## Select a profile

Call `visjail_abi_version()` before use. This release reports ABI 1. Call
`visjail_capabilities()` for a NUL-terminated UTF-8 JSON string. The library owns
this string. The object has a `platform`, a `profile`, and a `policy_fields`
array. The array lists provider inputs and guarantees, not a common policy
language. An item in the array does not replace a successful host check of the
selected profile.

| Platform | Profile | Policy fields |
| --- | --- | --- |
| `darwin` | `live-path` | `seatbelt_profile`, `owner_mark`, `unconfined` |
| `linux` | `live-path` | `bubblewrap_argv`, `proxy_port`, `inbound_port`, `unconfined`, and `signal_scope` if the kernel reports it |
| `windows` | `copy-in` | `staged_app`, `private_work`, `private_tmp`, `network_off` |

Refuse a request if the provider cannot enforce a required field. For example,
do not replace a Windows live host-path request with a staged copy. Do not
start a Linux child that requires `signal_scope` if the field is absent. Only
use `unconfined` for a launch that the host explicitly trusts. It still uses
the library's I/O and process-group operations. It does not apply on Windows.

## Start and stop a process

See `visjail.h` for the C interface. Pass NUL-separated UTF-8 arguments and the
complete environment. A single NUL byte specifies an empty environment. Use
the returned stream descriptors with `visjail_read`, `visjail_write`,
`visjail_poll`, and `visjail_close`. With a PTY, close the shared descriptor only
once. Close the other stream descriptors and collect the exit status with
`visjail_wait`.

- On macOS, supply a Seatbelt profile. If the host uses owner cleanup, first
  record the owner and include its Mach service mark in the profile. A child
  that can execute has already installed the mark. When the owner is dead,
  the host can use `visjail_end_confined` to stop the marked processes. Keep the
  record until cleanup completes. Keep the mark format stable across upgrades.
- On Linux, supply the complete bubblewrap argument list instead of a Seatbelt
  profile. Use a PID namespace with `--die-with-parent` for confined process
  trees. If you request bridge ports, leave out bubblewrap's separate network
  namespace flag because the bridge sets up the namespace.
- On Windows, create the context in an empty directory, copy in the app, and
  seal it. Use `windows:<context-id>` as the profile and a working directory
  under the context's `work` directory. Only use the staged app or an allowed
  System32 executable. The process and stream results are opaque IDs, not
  kernel handles. Reaping the main process stops its job descendants. Destroy
  the context when no further launch needs it. Destroy keeps the workspace
  files so that the host can collect outputs.
