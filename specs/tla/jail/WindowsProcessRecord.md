# Windows process record

## Scope

The host supplies an opaque process ID from `ManagedLaunch`. It does not
supply a PID or a process handle. The library allocates IDs without reuse
and publishes the record at launch (`visjail_windows.c:87-90,1314-1339`).
The model checks wait results and record ownership during concurrent waits,
context destruction, and reclamation during another launch.

## Code map

| Model step | C code |
| --- | --- |
| Look up the record. | `visjail_windows.c:843-847` |
| Complete a process exit or terminate the job. | `visjail_windows.c:1051-1069` |
| Return the cached code or duplicate the process handle under the lock. | `visjail_windows.c:1115-1129` |
| Return 0 for a poll timeout or read the exit code. Close the duplicate. | `visjail_windows.c:1130-1137` |
| Recheck the record. If necessary, finish the job, save the exit code, and close the original handles. | `visjail_windows.c:1138-1156` |
| Destroy the context. Retain the exit record and hold it across the lock gap. | `visjail_windows.c:1159-1172,1029-1060` |
| Reclaim the record during another launch. | `visjail_windows.c:1412-1418` |

## Bounds and assumptions

The model starts after a single piped launch. There are two wait calls, one
context destroy operation, and one sweep of this record. A call that does
not wait for exit can return 0 while the process runs. A wait with a
duplicate can read the exit code even after the library closes the original
handle. A call with no record at lookup returns an invalid-handle error.
There are two symbolic exit codes, for exit and job termination. The model
assumes the OS calls succeed when the code uses valid handles. In the model,
process and job handle closure occur in one locked step.

The job drain finishes before the destructor updates this record. The model
omits stream references, ConPTY, and retry after an OS error. It includes the
destructor's lock gap even when there is no console to drain. The C code
releases the lock before `drain_console`, which returns at once without a
console output handle (`visjail_windows.c:1079-1083,1047-1054`).

## Results

The baseline passes an exhaustive check. `FinishUsesOpenJob` checks that wait
does not finish a closed job. `KeepUnreadExit` checks that a sweep does not
remove an exit record before a wait consumes its code. `KeepCleaningRecord`
checks that a sweep does not remove a record during the destructor lock gap.
`CacheMatchesExit` and `WaitResults` check the exit code and its ownership.
`TypeOK` checks the state bounds.

| Mutant suffix | Removed check | Expected violation |
| --- | --- | --- |
| `ReapAgain` | `!p->reaped` in wait, `visjail_windows.c:1139` | `FinishUsesOpenJob` |
| `SweepUnread` | `old->waited`, `visjail_windows.c:1415` | `KeepUnreadExit` |
| `SweepCleaning` | `!old->cleaning`, `visjail_windows.c:1415` | `KeepCleaningRecord` |
