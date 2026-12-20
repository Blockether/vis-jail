# Private Linux supervision fixtures

Run `bash test.sh` as an ordinary user in a disposable, trusted ARM64
Ubuntu 24.04 or Debian 13 VM with the pinned OS runtime. No installation,
ambient network access, external service, library entry point or release.
The host, same UID, packages, build inputs and fixture programs are trusted.

The broker uses a fixed local catalog. Direct egress is unsupported: there
is no post-route enforcement boundary. Bridge requests require an isolated
network namespace. The two TCP directions use synthetic endpoints on its
loopback interface. Each test connects a private Unix path in its working
directory, verifies the same-process peer and removes the path. Only the
single-threaded fixture owns the four endpoints and supplies the binding.
The authorization check and nonblocking send are serialized. Revocation
discards queued bytes, not bytes already accepted by the kernel. No handle
transfer. This is not a cross-namespace relay or real peer registry.

The lifetime fixture uses a single-threaded supervisor, a release pipe,
parent death signal and pidfds. A separate observer reaps orphans and
checks pipe EOF. The PID namespace case adds a descendant in another
session. Without namespaces only a fixed non-forking worker runs. Ubuntu
must reject tree setup. The trusted worker never changes credentials,
clears its death signal or runs guest code. The tests do not qualify
untrusted launches, production cancellation or host integration.
