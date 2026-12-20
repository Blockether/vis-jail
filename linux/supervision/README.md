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
transfer. The second test relays bytes between two isolated loopback networks
using sockets retained by their single owner. Both sides use the same
port per direction; the broker checks network and socket cookies, peer,
job and generation before reads and writes. Revocation stops both lanes.
The single owner keeps one in-memory registry per job, with a single-use
slot per direction. A handle selects a live entry, never a cached grant.
The host owns the original sockets exclusively until teardown. Do not copy
registries or reuse job IDs, epochs or connections. Revocation of one slot
leaves the other usable. Retiring the job burns both slots.
The exit cases leave both directions buffered.
The child starts before socket setup and only waits for pipe EOF. The
trusted broker exclusively owns its pidfd and polls before enrollment
and each lookup. Observed exit or poll error retires both slots. This
is not atomic with worker exit: an operation already past the check can
complete. A terminal idle wait polls the pidfd alone. Exit, timeout or
error retires both slots before reaping, without another network step.
One test keeps the child alive through timeout. The supervisor still
owns child cleanup. This is not a general event loop. Only fixed test
endpoints participate. No gateway identity, durable grant store or real
service is connected.

The lifetime fixture uses a single-threaded supervisor, a release pipe,
parent death signal and pidfds. A separate observer reaps orphans and
checks pipe EOF. With death signals omitted before and after release,
the observer must kill and reap the adopted worker itself. Two more cases withhold observer intervention and require the worker to
exit on its own timer, including when it is PID 1. The PID namespace case adds a descendant in another
session. Without namespaces only a fixed non-forking worker runs. Ubuntu
must reject tree setup. The trusted worker never changes credentials,
clears its death signal or runs guest code. The tests do not qualify
untrusted launches, production cancellation or host integration.
