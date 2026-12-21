# Private preparation registry

Run `sh registry_test.sh` on macOS. This Unix harness has no public exports,
launch barrier or production adapter. Never pass a request from a guest directly.
The host admits direct roots only, supplies the authenticated current binding and
trusted catalog, and serializes revocation with final use. The provider owns one
registry per host instance. No recovery. Never share across fork. The owner must
stop callers before destruction; no thread cancellation during calls. Never block
or reenter from callbacks. All provider hooks must be thread safe.

Eight slots include preparation, active claims and cleanup. After 4096 issued IDs
refuse further preparations. Retain all issued IDs until shutdown. Across fresh
instances uniqueness relies on independent 128-bit OS randomness. Deadlines are
absolute monotonic milliseconds. Claim removes a live record before *any* semantic
comparison. A timer independently retires expired entries, not active claims.
Discard cancels unused IDs only. Host invalidation must discard unused affected IDs.
The host must keep caller buffers valid, disjoint and immutable for each call.

A native seal must hold the exact reviewed objects and private supervisor through
use. Its release hook owns disposal on every path. The claim callback borrows all
inputs and must never retain them. It must recheck authority and deadline at any
future irreversible release. It is not itself a release barrier. Real execution
needs independent lifetime ownership and cannot rely on this test callback.

The synthetic port pins a private directory, a five-byte image and a regular-file
stand-in for a channel. It checks vnode replacement and changed bytes, not shared
open descriptions, real IPC, executable integrity or platform sandbox guarantees.
The test uses fixed local paths and an artificial generation, not a real gateway,
checkpoint or native launcher. No production profile is qualified by this test.
