# Library spawn policy

## Scope

`ManagedLaunch` supplies the native spawn request. The host selects the
`PolicyProfile` and compiles the platform policy. The native capability list is
in `capabilities.c:10-24`. The model checks admission to process creation. It
does not check policy compilation or what the kernel enforces.

## Code map

| Model step | C code |
| --- | --- |
| Check Unix flags and port range. | `visjail.c:290-297` |
| Refuse ports on macOS and refuse Seatbelt text on an unconfined launch. | `visjail.c:298-302` |
| Refuse Seatbelt text on Linux and require confinement for bridge ports. | `visjail.c:303-307` |
| Require Windows confinement, zero ports, and a valid context ID string. | `visjail_windows.c:1339-1348` |
| Check that the Windows context exists, has a seal, and is not poisoned. | `visjail_windows.c:1354-1356` |
| Set a seal or mark a context as poisoned. | `visjail_windows.c:685-699`, `visjail_windows.c:1162-1169` |
| Create the process after the checks. | `visjail.c:335-339`, `visjail_windows.c:1468-1483` |

## Bounds and assumptions

The model considers one request at a time on each of three platforms. It
combines all values of the confinement bit, flag validity, three port classes,
the profile text class, and four context classes. On Unix, `text` means a
nonempty profile. On Windows, `text` means a valid context ID string.
`poisoned` represents a sealed context after a failed destroy. The model also
checks an unsealed context. The C code holds the context lock during launch. The model separates lookup
from the read of the seal state. The missing-context guard refuses the request
before it reads the seal state.

The result buffer and the argument and environment lists are valid. Other
setup steps can fail in C. The model assumes those steps succeed to isolate
the listed checks. `create` means admission to the process creation call,
not successful execution. On confined macOS, the child checks and installs
its Seatbelt profile after `fork` (`visjail.c:374-396`).

## Results

The baseline passes an exhaustive check. `KnownFlags`, `PortsInRange`,
`PlatformPorts`, `PlatformText`, and `WindowsContextReady` check the policy
inputs admitted to process creation. `NoMissingContextRead` checks that the
library does not read the fields of a missing context. `TypeOK` checks the
state bounds.

| Mutant suffix | Removed check | Expected violation |
| --- | --- | --- |
| `UnknownFlags` | Unknown spawn flags, `visjail.c:294-295` | `KnownFlags` |
| `PortRange` | Unix port range, `visjail.c:296-297` | `PortsInRange` |
| `LinuxUnconfinedBridge` | Linux bridge confinement, `visjail.c:306-307` | `PlatformPorts` |
| `LinuxProfileText` | Linux Seatbelt text refusal, `visjail.c:304-305` | `PlatformText` |
| `WindowsMissing` | `!c`, `visjail_windows.c:1356` | `NoMissingContextRead` |
| `WindowsUnsealed` | `!c->sealed`, `visjail_windows.c:1356` | `WindowsContextReady` |
| `WindowsPoisoned` | `c->poisoned`, `visjail_windows.c:1356` | `WindowsContextReady` |
