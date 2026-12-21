# Private policy checks

Run `sh test.sh` with Clang. Six compile-only record layout checks, one native test.
This directory is not linked into the library. It does not implement a public ABI,
read capability JSON, grant authority, prepare jobs or launch code.

The caller supplies valid, aligned, immutable objects and full readable extents for
the call. The typed catalog is trusted provider data, not guest input. A successful
copy owns the record contents, not any OS resource. Release it with `snapshot_free`.
The confined template has empty context. Count its owner and reserve another 32
bytes for the provider ID. Never retry a rejection with `solo_copy`: that path is
only for an explicit trusted local Unix operator, with its own profile zero offer.

This is a strict subset. Network off only. No overlapping mounts, ambient environment,
unreviewed keys, path globs, descriptor chains, or implicit channels. Windows paths
use an uppercase drive and lowercase ASCII components. No normalization on behalf
of callers. Other inputs require separate qualification, not silent rewriting.

A copy is not a ticket. Before any use, independently require host admission and
one direct root, digest and invocation review, active generations, a live deadline,
OS pins and identity checks (including aliases), immutable dependencies, staged
context ownership, effective access checks, resource ceilings, and handle/peer
verification. Check every requested feature against actual enforcement, including
signal scope, lifetime and output bounds. No such enforcement is present here.

An executable tree is an upper bound only. Use `snapshot_executable` for exact
manifest membership, never a recursive execute grant. Match the returned role,
class and digest against a pinned object or refuse the entire launch.
