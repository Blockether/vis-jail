# Private launch gate experiments

Run `sh gate_test.sh` on macOS, `sh gate_linux.sh` on Linux. No public API,
real guest, executable loading, host authentication, or deployed sandbox.

Use a new private gate and registry for one direct root only. Origin and the live
binding come from a trusted local host, never guest arguments. Final use borrows
the seal. The host owns the job separately through teardown. Reserve outside the
lock. Inside the lock require bounded ready, clock, release, cancellation and
handoff callbacks. Successful release is a single irreversible nonblocking write;
no failure after release. The host routes every revocation through gate_revoke.
No external authority changes, reentry, thread cancellation or destruction with
callers active. Stop must terminate the registered job without waiting. The owner
must reap outside the lock. A failed reservation or release must leave no guest
entry and the owner must tear down setup. Never retry under a weaker policy.

The synthetic host tests both orderings, replay, one root, expired and stale
state and refusal of queued output and modeled checkpoints. Handoff is all or
nothing and shares one conservative byte budget. No actual durable checkpoint,
output transport, host credential or cross-process provenance is implemented.

The Linux observer runs fixed single-process and PID namespace fixtures. The
worker is a trusted test body, never arbitrary code. It cooperates with a native
absolute timer; no claim that untrusted code cannot disable it. The host owns a
pidfd, output reader and control pipe before release. The seal names that owner,
not a real executable or native confinement policy. Separate ack and witness
pipes are test instrumentation. The observer subreaps after host death. Tree
mode must refuse if user namespaces are unavailable. A refusal is not a pass
for tree support. No general descendant containment in single-process mode.
No real provider is qualified by these tests.

Release and handoff receive the pinned absolute deadline. Both sinks must reject
expiry at the effect, not merely trust the gate precheck. Tests advance a synthetic
clock inside each callback. The Linux probe also checks after receiving permission
and uses an independent kernel timer. A clock read and pipe write are not one atomic
operation: this fixture does not establish a hard real-time cut-off. Never advertise
that guarantee or use these callbacks for real jobs without independent enforcement.
