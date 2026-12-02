---- MODULE WindowsProcessRecord ----
\* Input: an opaque process ID from a completed ManagedLaunch. No PID reuse.
\* The host keeps the process ID for wait; the library owns its record and job.
VARIABLE s

Waiters == {"first", "second"}
Codes == {"exit", "killed"}
Phases == {"idle", "duplicate", "observed", "timeout", "invalid", "returned", "finish-error"}
Init ==
    s = [alive |-> TRUE, code |-> "none", cached |-> "none", present |-> TRUE,
         handles |-> TRUE, waited |-> FALSE, cleaning |-> FALSE, destroyed |-> FALSE,
         invalidJobUse |-> FALSE, calls |-> [w \in Waiters |-> "idle"],
         result |-> [w \in Waiters |-> "none"]]

TypeOK ==
    /\ s.alive \in BOOLEAN /\ s.code \in Codes \cup {"none"}
    /\ s.cached \in Codes \cup {"none"}
    /\ s.present \in BOOLEAN /\ s.handles \in BOOLEAN /\ s.waited \in BOOLEAN
    /\ s.cleaning \in BOOLEAN /\ s.destroyed \in BOOLEAN /\ s.invalidJobUse \in BOOLEAN
    /\ s.calls \in [Waiters -> Phases] /\ s.result \in [Waiters -> Codes \cup {"none"}]

\* Natural exit or completion of job termination (visjail_windows.c:898-915).
Exit(code) ==
    /\ s.alive
    /\ s' = [s EXCEPT !.alive = FALSE, !.code = code]

\* visjail_windows.c:966-975: the first lock covers lookup and duplication.
BeginWait(w) ==
    /\ s.calls[w] = "idle"
    /\ s' = IF ~s.present THEN [s EXCEPT !.calls[w] = "invalid"]
            ELSE IF s.cached # "none" THEN
                [s EXCEPT !.calls[w] = "returned", !.result[w] = s.cached, !.waited = TRUE]
            ELSE [s EXCEPT !.calls[w] = "duplicate"]

\* visjail_windows.c:976-983: wait outside the lock using a duplicate.
\* Leaving the duplicate state closes that handle on either modeled path.
Poll(w) ==
    /\ s.calls[w] = "duplicate" /\ s.alive
    /\ s' = [s EXCEPT !.calls[w] = "timeout"]
Observe(w) ==
    /\ s.calls[w] = "duplicate" /\ ~s.alive
    /\ s' = [s EXCEPT !.calls[w] = "observed", !.result[w] = s.code]

\* visjail_windows.c:984-1002: recheck the record after reading the exit code.
Settle(w, checkReaped) ==
    /\ s.calls[w] = "observed"
    /\ LET finish == s.present /\ (s.cached = "none" \/ ~checkReaped)
       IN s' = [s EXCEPT !.calls[w] = IF finish /\ ~s.handles THEN "finish-error" ELSE "returned",
                         !.waited = @ \/ s.present,
                         !.invalidJobUse = @ \/ (finish /\ ~s.handles),
                         !.cached = IF finish /\ s.handles THEN s.result[w] ELSE @,
                         !.handles = @ /\ ~finish]

\* visjail_windows.c:1005-1018,1029-1060: one destroy operation, with a lock gap.
\* The exit and job drain before this step; omit streams and console handles.
BeginDestroy ==
    /\ s.present /\ ~s.alive /\ ~s.cleaning /\ ~s.destroyed
    /\ s' = [s EXCEPT !.cached = s.code, !.handles = FALSE, !.cleaning = TRUE]
EndDestroy ==
    /\ s.cleaning /\ s.present
    /\ s' = [s EXCEPT !.cleaning = FALSE, !.destroyed = TRUE]

\* visjail_windows.c:1257-1263: a launch in another context sweeps old records.
\* This record has no ConPTY output, console or closer to block the sweep.
Sweep(checkWaited, checkCleaning) ==
    /\ s.present /\ s.cached # "none"
    /\ (s.waited \/ ~checkWaited) /\ (~s.cleaning \/ ~checkCleaning)
    /\ s' = [s EXCEPT !.present = FALSE]

Steps(checkReaped) ==
    \/ (\E code \in Codes : Exit(code))
    \/ (\E w \in Waiters : BeginWait(w) \/ Poll(w) \/ Observe(w) \/ Settle(w, checkReaped))
    \/ BeginDestroy \/ EndDestroy \/ Sweep(TRUE, TRUE) \/ UNCHANGED s
Next == Steps(TRUE)

FinishUsesOpenJob == ~s.invalidJobUse
KeepUnreadExit == s.cached # "none" /\ ~s.waited => s.present
KeepCleaningRecord == s.cleaning => s.present
CacheMatchesExit == s.cached # "none" => ~s.alive /\ s.cached = s.code /\ ~s.handles
WaitResults == \A w \in Waiters :
    /\ s.calls[w] = "returned" => s.result[w] \in Codes /\ s.result[w] = s.code
    /\ s.calls[w] \in {"invalid", "timeout"} => s.result[w] = "none"
====
