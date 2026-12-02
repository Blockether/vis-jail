---- MODULE LibrarySpawnPolicy ----
EXTENDS FiniteSets

\* Input: one C spawn request from a ManagedLaunch. The host selects the
\* PolicyProfile and supplies the platform policy. This model checks C admission.
VARIABLES request, phase

Platforms == {"darwin", "linux", "windows"}
PolicyProfile(p) == IF p = "windows" THEN "copy-in" ELSE "live-path"
Requests == [platform : Platforms, confined : BOOLEAN, knownFlags : BOOLEAN,
             ports : {"zero", "in-range", "out-of-range"}, text : BOOLEAN,
             context : {"missing", "unsealed", "sealed", "poisoned"}]

Init == /\ request \in Requests /\ phase = "request"

\* visjail.c:294-307; visjail_windows.c:1192-1200.
Checks == [knownFlags |-> request.knownFlags,
           portRange |-> request.platform = "windows" \/ request.ports # "out-of-range",
           darwinPorts |-> request.platform # "darwin" \/ request.ports = "zero",
           darwinText |-> request.platform # "darwin" \/ request.confined \/ ~request.text,
           linuxText |-> request.platform # "linux" \/ ~request.text,
           linuxBridge |-> request.platform # "linux" \/ request.confined \/ request.ports = "zero",
           windowsPorts |-> request.platform # "windows" \/ request.ports = "zero",
           windowsConfined |-> request.platform # "windows" \/ request.confined,
           windowsText |-> request.platform # "windows" \/ request.text]

\* The first OS process creation is after these checks (fork or CreateProcessW).
\* Text means nonempty Seatbelt text on Unix or a valid context ID string on Windows.
Decide(omit) ==
    /\ phase = "request"
    /\ phase' = IF \A check \in DOMAIN Checks \ {omit} : Checks[check]
                 THEN IF request.platform = "windows" THEN "lookup-context" ELSE "create"
                 ELSE "refuse"
    /\ UNCHANGED request

\* visjail_windows.c:1206-1208: look up the context under the lock.
\* The first operand of the C condition stops the read when lookup fails.
LookupContext(omit) ==
    /\ phase = "lookup-context"
    /\ phase' = IF request.context = "missing" /\ omit # "windowsContext"
                 THEN "refuse" ELSE "read-context"
    /\ UNCHANGED request

ReadContext(omit) ==
    /\ phase = "read-context"
    /\ phase' = CASE request.context = "missing" -> "invalid-context-read"
                   [] request.context = "unsealed" /\ omit # "windowsSealed" -> "refuse"
                   [] request.context = "poisoned" /\ omit # "windowsHealthy" -> "refuse"
                   [] OTHER -> "create"
    /\ UNCHANGED request

Terminal == {"create", "refuse", "invalid-context-read"}
Steps(omit) == Decide(omit) \/ LookupContext(omit) \/ ReadContext(omit)
               \/ (phase \in Terminal /\ UNCHANGED <<request, phase>>)
Next == Steps("none")

TypeOK == request \in Requests /\ phase \in {"request", "lookup-context", "read-context"} \cup Terminal
NoMissingContextRead == phase # "invalid-context-read"
KnownFlags == phase = "create" => request.knownFlags
PortsInRange == phase = "create" => request.ports # "out-of-range"
PlatformPorts == phase = "create" /\ request.ports # "zero" =>
    request.platform = "linux" /\ request.confined
PlatformText == phase = "create" /\ request.text =>
    \/ request.platform = "darwin" /\ request.confined
    \/ PolicyProfile(request.platform) = "copy-in"
WindowsContextReady == phase = "create" /\ PolicyProfile(request.platform) = "copy-in" =>
    request.confined /\ request.text /\ request.context = "sealed"
====
