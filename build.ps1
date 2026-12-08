# Builds x90 and its helper DLLs. Output: bin\<Configuration>\x90.exe
#
#   .\build.ps1                # Release
#   .\build.ps1 -Debug         # Debug
#   .\build.ps1 -Clean         # rebuild from scratch
#   .\build.ps1 -Run           # build, then start x90
#   .\build.ps1 -NoCompiler    # leave out the built-in C++ compiler (x90.exe ~60 MB smaller; needs Visual C++)
param(
    [switch]$Debug,
    [switch]$Clean,
    [switch]$Run,
    [switch]$NoCompiler
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$config = if ($Debug) { 'Debug' } else { 'Release' }

# Find MSBuild: any Visual Studio install (including previews) with the C++ tools.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$msbuild = $null
if (Test-Path $vswhere) {
    $msbuild = & $vswhere -latest -prerelease -products * -requires Microsoft.Component.MSBuild `
        -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
}
if (-not $msbuild) { $msbuild = (Get-Command MSBuild.exe -ErrorAction SilentlyContinue).Source }
if (-not $msbuild) { throw 'MSBuild not found. Install Visual Studio with "Desktop development with C++".' }

$exe = Join-Path $root "bin\$config\x90.exe"
$running = Get-Process x90 -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }
if ($running) { Write-Warning "x90 is running from bin\${config}: close it first or the link step fails (LNK1104)." }

# The built-in C++ compiler (clang-cl + lld-link), packed into x90.exe: downloaded from the LLVM release
# and packed once (tools\pack_llvm.py, Python 3.14+), then reused.
$pack = Join-Path $root 'third_party\llvm\llvm.pack'
$packed = (Test-Path $pack) -and (Get-Item $pack).Length -gt 0
if ($NoCompiler) {
    if ($packed) { Write-Host 'Leaving out the built-in compiler (-NoCompiler)' -ForegroundColor Yellow }
    & python (Join-Path $root 'tools\pack_llvm.py') --stub
} elseif (-not $packed) {
    Write-Host 'Packing the built-in C++ compiler (once)' -ForegroundColor Cyan
    & python (Join-Path $root 'tools\pack_llvm.py')
    if ($LASTEXITCODE -ne 0) { throw 'Packing the compiler failed: see above, or build with -NoCompiler.' }
}

$target = if ($Clean) { 'Rebuild' } else { 'Build' }
Write-Host "Building $config with $msbuild" -ForegroundColor Cyan
& $msbuild (Join-Path $root 'x90.sln') "-t:$target" "-p:Configuration=$config" '-p:Platform=x64' -m -v:m -nologo
if ($LASTEXITCODE -ne 0) {
    Write-Host "Build failed ($LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}
Write-Host "Built $exe" -ForegroundColor Green
if ($Run) { Start-Process $exe -WorkingDirectory (Split-Path $exe) }
