# Builds the static libcurl that netcpp needs, so x90 stays one .exe (no netcpp.dll / libcurl.dll next to it).
# The output is committed, so a normal build never runs this; rerun it only to change the curl version or options.
#
#   .\third_party\netcpp\build_libcurl.ps1
#
# Writes third_party\netcpp\curl\include\curl\*.h, curl\lib\Release\libcurl.lib (/MT, as x90 Release)
# and curl\lib\Debug\libcurl.lib (/MDd, as x90 Debug). Same options as netcpp's cmake\FetchCurl.cmake: Schannel TLS,
# no zlib/brotli/zstd/nghttp2/psl/ssh/ldap/idn.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$version = '8.11.1'
$sha256 = 'c7ca7db48b0909743eaef34250da02c19bc61d4f1dcedd6603f109409536ab56'
$work = Join-Path ([IO.Path]::GetTempPath()) "x90-libcurl-$version"
New-Item -ItemType Directory -Force $work | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$cmake = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
if (-not (Test-Path $cmake)) { $cmake = (Get-Command cmake.exe -ErrorAction SilentlyContinue).Source }
if (-not $cmake) { throw 'cmake not found (install the "C++ CMake tools" Visual Studio component)' }

$tarball = Join-Path $work "curl-$version.tar.xz"
if (-not (Test-Path $tarball)) {
    Invoke-WebRequest "https://github.com/curl/curl/releases/download/curl-$($version -replace '\.', '_')/curl-$version.tar.xz" -OutFile $tarball
}
if ((Get-FileHash $tarball -Algorithm SHA256).Hash -ne $sha256) { Remove-Item $tarball; throw 'curl download: SHA-256 mismatch' }
$srcDir = Join-Path $work "curl-$version"
if (-not (Test-Path $srcDir)) { tar -xf $tarball -C $work; if ($LASTEXITCODE) { throw 'could not unpack curl' } }

$opts = @(
    '-DBUILD_SHARED_LIBS=OFF', '-DBUILD_STATIC_LIBS=ON', '-DBUILD_CURL_EXE=OFF', '-DBUILD_TESTING=OFF',
    '-DBUILD_LIBCURL_DOCS=OFF', '-DBUILD_MISC_DOCS=OFF', '-DENABLE_CURL_MANUAL=OFF', '-DCURL_DISABLE_INSTALL=ON',
    '-DCURL_USE_LIBPSL=OFF', '-DCURL_USE_LIBSSH2=OFF', '-DCURL_USE_LIBSSH=OFF', '-DCURL_USE_GSSAPI=OFF',
    '-DCURL_ZLIB=OFF', '-DCURL_BROTLI=OFF', '-DCURL_ZSTD=OFF', '-DUSE_NGHTTP2=OFF', '-DUSE_LIBIDN2=OFF',
    '-DUSE_WIN32_IDN=OFF', '-DCURL_DISABLE_LDAP=ON', '-DCURL_DISABLE_LDAPS=ON', '-DENABLE_UNICODE=OFF',
    '-DCURL_USE_SCHANNEL=ON', '-DCURL_USE_OPENSSL=OFF', '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW', '-A', 'x64')

# cmake writes warnings to stderr: judge each step by its exit code instead.
$ErrorActionPreference = 'Continue'
foreach ($cfg in @(@{ Name = 'Release'; Crt = 'MultiThreaded' }, @{ Name = 'Debug'; Crt = 'MultiThreadedDebugDLL' })) {
    $bld = Join-Path $work "build-$($cfg.Name)"
    & $cmake -S $srcDir -B $bld @opts "-DCMAKE_MSVC_RUNTIME_LIBRARY=$($cfg.Crt)"
    if ($LASTEXITCODE) { throw "cmake configure failed ($($cfg.Name))" }
    & $cmake --build $bld --config $cfg.Name --target libcurl_static
    if ($LASTEXITCODE) { throw "cmake build failed ($($cfg.Name))" }
    $lib = Get-ChildItem (Join-Path $bld "lib\$($cfg.Name)") -Filter 'libcurl*.lib' | Select-Object -First 1
    if (-not $lib) { throw "libcurl.lib not found ($($cfg.Name))" }
    $dest = Join-Path $here "curl\lib\$($cfg.Name)"
    New-Item -ItemType Directory -Force $dest | Out-Null
    Copy-Item $lib.FullName (Join-Path $dest 'libcurl.lib') -Force
}
$inc = Join-Path $here 'curl\include\curl'
New-Item -ItemType Directory -Force $inc | Out-Null
Copy-Item (Join-Path $srcDir 'include\curl\*.h') $inc -Force
Copy-Item (Join-Path $srcDir 'COPYING') (Join-Path $here 'curl\COPYING') -Force
Write-Host "libcurl $version built into $here\curl" -ForegroundColor Green
