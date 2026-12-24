# Builds the packet sniffer test (tests\netsniff_test.cpp) and its agent, and optionally runs it.
#
#   .\tests\build_netsniff_test.ps1                    # build only
#   .\tests\build_netsniff_test.ps1 -TargetPid 1234 -Seconds 15
#
# Output goes to obj\tests\: netsniff_test.exe and net_agent.dll next to it.
param([int]$TargetPid = 0, [int]$Seconds = 10, [switch]$Quiet)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = Join-Path $root 'obj\tests'
New-Item -ItemType Directory -Force $out | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvarsall.bat'
$msbuild = & $vswhere -latest -prerelease -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1

# The agent, built into obj\tests (not bin\, so a running x90 doesn't matter).
$ErrorActionPreference = 'Continue'
& $msbuild (Join-Path $root 'agent\NetAgent.vcxproj') -p:Configuration=Release -p:Platform=x64 "-p:SolutionDir=$root\" "-p:OutDir=$out\" -v:m -nologo 2>&1 | ForEach-Object { "$_" }
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { throw 'agent build failed' }

$common = '/nologo /std:c++20 /O2 /EHsc /W3 /MT /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX /DWIN32_LEAN_AND_MEAN /DCURL_STATICLIB'
$inc = "/I`"$root\src`" /I`"$root\third_party\netcpp\include`" /I`"$root\third_party\netcpp\curl\include`""
$src = @('tests\netsniff_test.cpp', 'src\code\netsniff.cpp', 'src\code\embedded.cpp', 'src\code\eject.cpp', 'src\core\target.cpp',
         'src\core\values.cpp', 'src\core\symbols.cpp') + (Get-ChildItem (Join-Path $root 'third_party\netcpp\src') -Filter *.cpp | ForEach-Object { "third_party\netcpp\src\$($_.Name)" })
$src = $src | ForEach-Object { "`"$(Join-Path $root $_)`"" }
$libs = "`"$root\third_party\netcpp\curl\lib\Release\libcurl.lib`" ws2_32.lib iphlpapi.lib crypt32.lib secur32.lib bcrypt.lib advapi32.lib user32.lib dbghelp.lib"
$bat = Join-Path $out 'build_netsniff.bat'
"@set `"PATH=$(Split-Path $vswhere);%PATH%`"`r`n@call `"$vcvars`" x64 >nul`r`ncd /d `"$out`" && cl $common $inc $($src -join ' ') /Fe:netsniff_test.exe /link $libs`r`n" |
    Set-Content -Encoding ascii $bat
$ErrorActionPreference = 'Continue'
& cmd.exe /c $bat 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^\S+\.cpp$' }
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { throw 'build failed' }

if ($TargetPid) {
    $a = @("$TargetPid", "$Seconds")
    if ($Quiet) { $a += '-q' }
    & (Join-Path $out 'netsniff_test.exe') @a
    exit $LASTEXITCODE
}
