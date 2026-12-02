---- MODULE WindowsProcessRecord_SweepUnread ----
EXTENDS WindowsProcessRecord

MutantNext == Next \/ (Sweep(FALSE, TRUE))
====
