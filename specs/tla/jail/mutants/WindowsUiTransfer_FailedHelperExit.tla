---- MODULE WindowsUiTransfer_FailedHelperExit ----
EXTENDS WindowsUiTransfer

MutantNext == Next \/ (Accept(FALSE))
====
