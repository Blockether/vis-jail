#requires -Version 7.3
# Build the Windows x64 or arm64 private-workspace process jail with the Windows SDK.
[CmdletBinding()]
param(
    [string] $OutputDirectory = (Join-Path $PSScriptRoot "build")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

# Build for the host architecture with the matching native tools, so that the tests run the build.
$arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
    'X64' { 'x64' }
    'Arm64' { 'arm64' }
    default { $null }
}
$target = "$env:VSCMD_ARG_TGT_ARCH" -replace '^amd64$', 'x64'
$tools = "$env:VSCMD_ARG_HOST_ARCH" -replace '^amd64$', 'x64'
if (-not $IsWindows -or -not $arch -or $target -ne $arch -or $tools -ne $arch) {
    throw 'This build requires Windows x64 or arm64 and the Visual Studio native tools environment of that architecture.'
}
$null = Get-Command cl.exe -ErrorAction Stop
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
$out = (Resolve-Path -LiteralPath $OutputDirectory).Path
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ('windows-jail-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $stage
$exports = @(
    'abi_version', 'capabilities', 'spawn', 'spawn_v2', 'read', 'write', 'close', 'poll', 'wait', 'kill',
    'windows_create', 'windows_stage', 'windows_seal', 'windows_grant', 'windows_destroy', 'windows_pid'
) | ForEach-Object { "/EXPORT:visjail_$_" }
try {
    $helper = Join-Path $out 'visjail-ui.exe'
    & cl.exe /nologo /std:c11 /MT /O2 /W4 /WX /D_CRT_SECURE_NO_WARNINGS `
        "/Fo$stage/windows-ui.obj" "/Fe$helper" (Join-Path $PSScriptRoot 'windows_ui.c') `
        /link advapi32.lib userenv.lib user32.lib ws2_32.lib
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'MSVC produced no visjail-ui.exe' }
    Write-Output $helper
    $library = Join-Path $out 'visjail.dll'
    & cl.exe /nologo /std:c11 /LD /MT /O2 /W4 /WX /D_CRT_SECURE_NO_WARNINGS `
        "/Fo$stage/" "/Fe$library" (Join-Path $PSScriptRoot 'visjail_windows.c') `
        (Join-Path $PSScriptRoot 'capabilities.c') `
        /link "/IMPLIB:$out/visjail.lib" @exports advapi32.lib userenv.lib user32.lib bcrypt.lib shell32.lib ole32.lib uuid.lib onecoreuap.lib ws2_32.lib
    if (-not (Test-Path -LiteralPath $library -PathType Leaf)) { throw 'MSVC produced no visjail.dll' }
    Write-Output $library
}
finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
