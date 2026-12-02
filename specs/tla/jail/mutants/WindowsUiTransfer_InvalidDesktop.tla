---- MODULE WindowsUiTransfer_InvalidDesktop ----
EXTENDS WindowsUiTransfer

MutantNext == Next \/ (Ack(FALSE))
====
