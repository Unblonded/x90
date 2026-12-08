# Builds x90 and its helper DLLs. Output: bin\<Configuration>\x90.exe
#
#   .\build.ps1                # Release
#   .\build.ps1 -Debug         # Debug
#   .\build.ps1 -Clean         # rebuild from scratch
#   .\build.ps1 -Run           # build, then start x90
param(
    [switch]$Debug,
    [switch]$Clean,
    [switch]$Run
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

$target = if ($Clean) { 'Rebuild' } else { 'Build' }
Write-Host "Building $config with $msbuild" -ForegroundColor Cyan
& $msbuild (Join-Path $root 'x90.sln') "-t:$target" "-p:Configuration=$config" '-p:Platform=x64' -m -v:m -nologo
if ($LASTEXITCODE -ne 0) {
    Write-Host "Build failed ($LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}
Write-Host "Built $exe" -ForegroundColor Green
if ($Run) { Start-Process $exe -WorkingDirectory (Split-Path $exe) }
