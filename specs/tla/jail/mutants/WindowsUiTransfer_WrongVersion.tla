---- MODULE WindowsUiTransfer_WrongVersion ----
EXTENDS WindowsUiTransfer

MutantNext == Next \/ (\E objects \in Objects : Duplicate(FALSE, objects))
====
