# Builds and runs the value scanner edge-case test (it scans its own memory).
#
#   .\tests\build_scanner_test.ps1          # build + run
#   .\tests\build_scanner_test.ps1 -NoRun   # build only
#
# Output goes to obj\tests\scanner_test.exe.
param([switch]$NoRun)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = Join-Path $root 'obj\tests'
New-Item -ItemType Directory -Force $out | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvars)) { throw 'vcvarsall.bat not found' }

$common = '/nologo /std:c++20 /O2 /EHsc /W3 /MT /utf-8 /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX'
# symbols.cpp downloads PDBs with netcpp: its sources, headers and the static libcurl come along.
$netSrc = Get-ChildItem (Join-Path $root 'third_party\netcpp\src') -Filter *.cpp | ForEach-Object { "third_party\netcpp\src\$($_.Name)" }
$net = "/DCURL_STATICLIB /DWIN32_LEAN_AND_MEAN /I`"$root\third_party\netcpp\include`" /I`"$root\third_party\netcpp\curl\include`""
$netLibs = "`"$root\third_party\netcpp\curl\lib\Release\libcurl.lib`" ws2_32.lib iphlpapi.lib crypt32.lib secur32.lib bcrypt.lib"
$src = @('tests\scanner_test.cpp', 'src\scan\scanner.cpp', 'src\core\target.cpp', 'src\core\values.cpp', 'src\core\symbols.cpp', 'src\code\bpexpr.cpp') + $netSrc |
    ForEach-Object { "`"$(Join-Path $root $_)`"" }
$bat = Join-Path $out 'build_scanner_x64.bat'
# vcvarsall runs vswhere by name: put its folder on PATH, or it prints "'vswhere.exe' is not recognized".
"@set `"PATH=$(Split-Path $vswhere);%PATH%`"`r`n@call `"$vcvars`" x64 >nul`r`ncd /d `"$out`" && cl $common $net /I`"$root\src`" $($src -join ' ') /Fe:scanner_test.exe /link user32.lib advapi32.lib $netLibs`r`n" |
    Set-Content -Encoding ascii $bat
# Judge the build by its exit code: with 'Stop', any line on stderr would abort the script here.
$ErrorActionPreference = 'Continue'
& cmd.exe /c $bat 2>&1 | ForEach-Object { "$_" }
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { throw 'build failed' }

if (-not $NoRun) {
    & (Join-Path $out 'scanner_test.exe')
    exit $LASTEXITCODE
}
