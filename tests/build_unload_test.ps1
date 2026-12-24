# Builds and runs the DLL unloading test: DLLs of every kind are loaded into a small busy "game" and unloaded
# again, over and over (unload_test.cpp has the cases, unload_dlls.cpp the DLLs).
#
#   .\tests\build_unload_test.ps1                      # build + run everything
#   .\tests\build_unload_test.ps1 -NoRun               # build only
#   .\tests\build_unload_test.ps1 -Cases hooks,waits   # only these
#
# Output goes to obj\tests\unload_test.exe and obj\tests\unload_dlls. -Src / -Out build another copy of the
# sources (to compare with an older version).
param([switch]$NoRun, [string[]]$Cases = @(), [string]$Src = '', [string]$Out = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if (-not $Src) { $Src = Join-Path $root 'src' }
if (-not $Out) { $Out = Join-Path $root 'obj\tests' }
$dlls = Join-Path $Out 'unload_dlls'
New-Item -ItemType Directory -Force $dlls | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvars)) { throw 'vcvarsall.bat not found' }

$common = '/nologo /std:c++20 /EHsc /W3 /MT /utf-8 /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX'
$scripts = 'hooks', 'loopmain', 'spinmain', 'threads', 'waits', 'global', 'slowhook', 'hanghook',
    'stuckhook', 'join', 'enableloop', 'self', 'locks', 'print'
$plain = 'plain', 'tidy', 'looping', 'forgotten', 'export1', 'export2'
$eject = if (Test-Path "$Src\code\eject.cpp") { "`"$Src\code\eject.cpp`"" } else { '' }
$bat = Join-Path $Out 'build_unload_x64.bat'
$lines = @(
    "@set `"PATH=$(Split-Path $vswhere);%PATH%`"",
    "@call `"$vcvars`" x64 >nul",
    "@cd /d `"$Out`"",
    "@cl $common /O2 /I`"$Src`" `"$PSScriptRoot\unload_test.cpp`" `"$Src\code\embedded.cpp`" $eject /Fo:unload_dlls\ /Fe:unload_test.exe /link user32.lib advapi32.lib shell32.lib || exit /b 1",
    "@.\unload_test.exe sites > unload_dlls\memhook_sites.h || exit /b 1",
    "@copy /y `"$Src\code\memhook.h`" unload_dlls >nul && copy /y `"$Src\code\cpphook_ipc.h`" unload_dlls >nul",
    "@cd unload_dlls",
    "@del /q *.dll *.log 2>nul"
)
# The DLLs side by side, each in its own cl.
Set-Content -Encoding ascii (Join-Path $dlls 'dll.bat') @"
@cl $common /O1 /LD /I. /DMEMHOOK_CHANNEL=0 /D%2 "$PSScriptRoot\unload_dlls.cpp" /Fo:%1.obj /Fe:%1.dll /link /INCREMENTAL:NO %3 user32.lib > %1.txt 2>&1
@echo done > %1.done
@exit
"@
foreach ($c in $scripts) { $lines += "@start /b cmd /c .\dll.bat t_$c T_$($c.ToUpper()) /ENTRY:memhook_Entry" }
foreach ($c in $plain) { $lines += "@start /b cmd /c .\dll.bat p_$c P_$($c.ToUpper())" }
Remove-Item (Join-Path $dlls '*.done') -ErrorAction SilentlyContinue
$lines -join "`r`n" | Set-Content -Encoding ascii $bat
$ErrorActionPreference = 'Continue'
& cmd.exe /c $bat 2>&1 | ForEach-Object { "$_" }
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { throw 'build failed' }
$all = @($scripts | ForEach-Object { "t_$_" }) + @($plain | ForEach-Object { "p_$_" })
$until = (Get-Date).AddSeconds(90)
while (($all | Where-Object { -not (Test-Path (Join-Path $dlls "$_.done")) }) -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 100 }
foreach ($n in $all) {
    if (-not (Test-Path (Join-Path $dlls "$n.dll"))) { Get-Content (Join-Path $dlls "$n.txt"); throw "$n.dll didn't build" }
}

if (-not $NoRun) {
    & (Join-Path $Out 'unload_test.exe') @Cases
    exit $LASTEXITCODE
}
