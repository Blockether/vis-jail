---- MODULE WindowsUiTransfer ----
\* Input: the Windows PolicyProfile creates a context before ManagedLaunch.
\* OS handle duplication is abstract. The helper is found beside the loaded DLL.
VARIABLE s

Headers == {"ok", "version", "shape"}
Objects == {"ok", "station", "desktop"}
Exits == {"none", "zero", "error"}
Phases == {"load", "request", "ready", "duplicated", "ack", "exit", "done", "refuse"}
Init ==
    s = [phase |-> "load", header |-> "ok", handles |-> FALSE, objects |-> "ok",
         helperExit |-> "none"]
TypeOK ==
    /\ s.phase \in Phases /\ s.header \in Headers /\ s.handles \in BOOLEAN
    /\ s.objects \in Objects /\ s.helperExit \in Exits

\* visjail_windows.c:359-381,393-405 and windows_ui_protocol.h:7-16.
\* On success the library pins the sibling executable and sends the request.
SendRequest ==
    /\ s.phase = "load"
    /\ s' = [s EXCEPT !.phase = "request"]

\* windows_ui.c:37-56; visjail_windows.c:404-424.
\* A boundary fault can give the host incompatible reply metadata. On a
\* helper error or a wait failure the host refuses the transfer.
Ready(header) ==
    /\ s.phase = "request"
    /\ s' = [s EXCEPT !.phase = "ready", !.header = header]
Duplicate(checkVersion, objects) ==
    /\ s.phase = "ready"
    /\ s.header # "shape" /\ (s.header # "version" \/ ~checkVersion)
    /\ s' = [s EXCEPT !.phase = "duplicated", !.handles = TRUE, !.objects = objects]

\* visjail_windows.c:425-431: verify object identity and desktop security first.
Ack(checkDesktop) ==
    /\ s.phase = "duplicated"
    /\ s.objects # "station" /\ (s.objects # "desktop" \/ ~checkDesktop)
    /\ s' = [s EXCEPT !.phase = "ack"]

\* windows_ui.c:55-66 and visjail_windows.c:432-439.
\* A valid ack is not a successful exit. Closing the helper handles can fail.
HelperExit(code) ==
    /\ s.phase = "ack"
    /\ s' = [s EXCEPT !.phase = "exit", !.helperExit = code]
Accept(checkExit) ==
    /\ s.phase = "exit"
    /\ (s.helperExit = "zero" \/ ~checkExit)
    /\ s' = [s EXCEPT !.phase = "done"]
Refuse ==
    /\ s.phase \notin {"done", "refuse"}
    /\ s' = [s EXCEPT !.phase = "refuse"]
Next ==
    \/ SendRequest \/ (\E header \in Headers : Ready(header))
    \/ (\E objects \in Objects : Duplicate(TRUE, objects)) \/ Ack(TRUE)
    \/ (\E code \in Exits \ {"none"} : HelperExit(code)) \/ Accept(TRUE)
    \/ Refuse \/ (s.phase \in {"done", "refuse"} /\ UNCHANGED s)

HeaderBeforeDuplicate == s.handles => s.header = "ok"
ValidateBeforeAck == s.phase \in {"ack", "exit", "done"} => s.handles /\ s.objects = "ok"
RequireCleanExit == s.phase = "done" => s.helperExit = "zero"
====
