#requires -Version 7.3
[CmdletBinding()]
param(
    [string] $BuildDirectory = (Join-Path $PSScriptRoot 'build'),
    [string] $ArtifactDirectory = $BuildDirectory,
    [switch] $SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

if (-not $SkipBuild) { & "$PSScriptRoot/build.ps1" -OutputDirectory $BuildDirectory }
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$artifact = (Resolve-Path -LiteralPath $ArtifactDirectory).Path
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('vj-' + [guid]::NewGuid().ToString('N').Substring(0, 16))
$work = Join-Path $temp 'jail'
$null = New-Item -ItemType Directory -Path $work
try {
    $guest = Join-Path $build 'windows_probe.exe'
    & cl.exe /nologo /std:c11 /O2 /W4 /WX /MT "/Fo$build/windows_probe.obj" "/Fe$guest" `
        "$PSScriptRoot/windows_probe.c" /link advapi32.lib ws2_32.lib userenv.lib user32.lib ole32.lib onecoreuap.lib
    $driver = Join-Path $build 'test-windows.exe'
    & cl.exe /nologo /std:c11 /O2 /W4 /WX /MT /I "$PSScriptRoot" "/Fo$build/test-windows.obj" "/Fe$driver" `
        "$PSScriptRoot/tests/windows.c" /link "$artifact/visjail.lib" advapi32.lib shell32.lib ole32.lib uuid.lib ws2_32.lib
    $driver = Copy-Item -LiteralPath $driver -Destination $temp -PassThru
    Copy-Item -LiteralPath (Join-Path $artifact 'visjail.dll'), (Join-Path $artifact 'visjail-ui.exe') -Destination $temp
    $fixture = Join-Path $temp 'host-only.txt'
    Set-Content -LiteralPath $fixture -Value 'host fixture'
    & $guest protect $fixture
    & $driver.FullName $work $guest $fixture
    $app = Join-Path $work 'app'
    & $guest sealed-metadata "$app/guest.exe" "$app/data/input.txt" $app
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
