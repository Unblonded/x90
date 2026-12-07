# Builds and runs the pointer scanner test against TestTarget (64-bit and 32-bit).
#
#   .\tests\build_pointerscan_test.ps1          # build + run
#   .\tests\build_pointerscan_test.ps1 -NoRun   # build only
#
# Output goes to obj\tests\: pointerscan_test.exe, TestTarget64.exe, TestTarget32.exe.
param([switch]$NoRun)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = Join-Path $root 'obj\tests'
New-Item -ItemType Directory -Force $out | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvars)) { throw 'vcvarsall.bat not found' }

function Invoke-Cl($arch, $cmd) {
    $bat = Join-Path $out "build_$arch.bat"
    # vcvarsall runs vswhere by name: put its folder on PATH, or it prints "'vswhere.exe' is not recognized".
    "@set `"PATH=$(Split-Path $vswhere);%PATH%`"`r`n@call `"$vcvars`" $arch >nul`r`n$cmd`r`n" | Set-Content -Encoding ascii $bat
    # Judge the build by its exit code: with 'Stop', any line on stderr would abort the script here.
    $ErrorActionPreference = 'Continue'
    & cmd.exe /c $bat 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "build failed ($arch)" }
}

$common = '/nologo /std:c++20 /O2 /EHsc /W3 /MT /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX'
# symbols.cpp downloads PDBs with netcpp: its sources, headers and the static libcurl come along.
$netSrc = Get-ChildItem (Join-Path $root 'third_party\netcpp\src') -Filter *.cpp | ForEach-Object { "third_party\netcpp\src\$($_.Name)" }
$net = "/DCURL_STATICLIB /DWIN32_LEAN_AND_MEAN /I`"$root\third_party\netcpp\include`" /I`"$root\third_party\netcpp\curl\include`""
$netLibs = "`"$root\third_party\netcpp\curl\lib\Release\libcurl.lib`" ws2_32.lib iphlpapi.lib crypt32.lib secur32.lib bcrypt.lib"
$src = @('tests\pointerscan_test.cpp', 'src\scan\pointerscan.cpp', 'src\core\target.cpp', 'src\core\values.cpp', 'src\core\symbols.cpp') + $netSrc |
    ForEach-Object { "`"$(Join-Path $root $_)`"" }
Invoke-Cl 'x64' "cd /d `"$out`" && cl $common $net /I`"$root\src`" $($src -join ' ') /Fe:pointerscan_test.exe /link user32.lib advapi32.lib $netLibs"
$tt = "`"$(Join-Path $root 'testtarget\main.cpp')`""
Invoke-Cl 'x64' "cd /d `"$out`" && cl $common $tt /Fo:tt64.obj /Fe:TestTarget64.exe /link user32.lib"
Invoke-Cl 'x86' "cd /d `"$out`" && cl $common $tt /Fo:tt32.obj /Fe:TestTarget32.exe /link user32.lib"

if (-not $NoRun) {
    & (Join-Path $out 'pointerscan_test.exe') (Join-Path $out 'TestTarget64.exe') (Join-Path $out 'TestTarget32.exe')
    exit $LASTEXITCODE
}
