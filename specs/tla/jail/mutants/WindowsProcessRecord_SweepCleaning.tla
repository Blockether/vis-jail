---- MODULE WindowsProcessRecord_SweepCleaning ----
EXTENDS WindowsProcessRecord

MutantNext == Next \/ (Sweep(TRUE, FALSE))
====
