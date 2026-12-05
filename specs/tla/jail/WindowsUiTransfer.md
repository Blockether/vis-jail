# Windows UI transfer

## Scope

The Windows `PolicyProfile` needs a private desktop before the library
publishes a context for `ManagedLaunch` (`visjail_windows.c:531-546`).
The model checks the success path and refusal of the handle transfer. It
checks when the DLL can duplicate handles, send an acknowledgement, and
accept the transfer.

## Code map

| Model step | C code |
| --- | --- |
| Find and pin `visjail-ui.exe` beside the loaded DLL. | `visjail_windows.c:370-383` |
| Write the request and start the helper with the mapping, ready event, and acknowledgement event. | `visjail_windows.c:384-416`, `windows_ui_protocol.h:7-16` |
| Copy and check the request. Report handles or an error. Signal ready and wait for acknowledgement. | `windows_ui.c:30-56` |
| Read the ready reply. Check its fields and duplicate the handles. | `visjail_windows.c:415-435` |
| Check the station and desktop. Signal acknowledgement only after the checks. | `visjail_windows.c:436-442` |
| Close the helper handles. Check helper exit and finish cleanup. | `windows_ui.c:55-66`, `visjail_windows.c:443-460` |

## Bounds and assumptions

There is one request, one helper, and one reply. The DLL selects its sibling
helper by path. The model does not check the file contents or authenticate
the helper. The Windows archive puts the executable and DLL together and
runs the native test with files from the extracted archive
(`.github/workflows/build.yml:68-75`, `test.ps1:23-27`).

The ready reply can have valid metadata, an incorrect version, or another
invalid field. The model supplies incorrect metadata at the reply boundary
to check the DLL's refusal. It does not claim that the current paired helper
writes incorrect metadata. The duplicated pair can pass validation or fail
the station or desktop check. The helper can exit with code zero or with an
error after acknowledgement. Timeouts, helper errors before acknowledgement,
and OS call failures can end the transfer without acceptance. The model
does not check individual OS error codes, object access masks, or cleanup
progress.

## Results

The baseline passes an exhaustive check. `HeaderBeforeDuplicate` checks the
reply metadata at duplication. `ValidateBeforeAck` checks that the DLL
verifies the duplicated objects before acknowledgement. `RequireCleanExit`
checks that the DLL accepts only a zero helper exit code. `TypeOK` checks
the state bounds.

| Mutant suffix | Removed check | Expected violation |
| --- | --- | --- |
| `WrongVersion` | `reply.version != VISJAIL_UI_VERSION`, `visjail_windows.c:425` | `HeaderBeforeDuplicate` |
| `InvalidDesktop` | `!ui_desktop_valid(...)`, `visjail_windows.c:438` | `ValidateBeforeAck` |
| `FailedHelperExit` | `if (code)`, `visjail_windows.c:446` | `RequireCleanExit` |
