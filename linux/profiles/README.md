# Private Linux profile tests

Not built into the library or archive. No launch API or capability offer.
Only the six fixed test invocations are in scope. Never pass guest code,
arguments, mounts or host handles to this harness. It does not confine
arbitrary interpreter input, executable memory or subsequent loader use.
No network, lifecycle or production security claim.

Run `bash test.sh MINIJAIL_SOURCE LIBRARY_DIR` as an ordinary user in an
isolated ARM64 test VM. Use the reviewed Minijail build at
`d2e47c2e9aaaa2b175162c31b6bb8976cc762e1a` with static libcap 2.75.
No preload. The script pins the header, library and system fixtures. These
are installed OS tools, not redistributed. Trust the build tools, host,
unchanged system packages and same UID throughout. No concurrent upgrade.

Debian 13 needs unprivileged user namespaces. Ubuntu 24.04 tests only the
known namespace refusal. Neither platform falls back. View masks use
projection of one file into a fresh tree, not live writable host mounts.
Each role has one exact set of rights per reviewed image. Shell PTY is
stdin only. Program IPC and runtime channel are fresh socket pairs.
Extension has no channel. The fixture host simulates two distinct owners,
projects and sessions. One-shot claims are process-local, not a durable
registry. Live admission and serialization remain host responsibilities.
