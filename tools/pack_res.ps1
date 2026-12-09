# Compresses the files res/app.rc embeds into <Dest>\<name>.lz, with cabinet.dll's LZMS (the codec x90
# unpacks them with, see ResourceBytes in src/code/embedded.cpp). Run by x90.vcxproj before the
# resource compiler. Format: "X90Z", u64 original size, one LZMS buffer. Skips files already up to date.
# -Files: paths separated by ';' (an MSBuild item list).
param([Parameter(Mandatory)][string]$Dest, [Parameter(Mandatory)][string]$Files)
$ErrorActionPreference = 'Stop'
$Dest = $Dest.TrimEnd('\')
# Add-Type compiles with csc, which reads LIB; under MSBuild that can list folders that don't exist
# (CI runners), and csc's warning about them fails the compile. The P/Invoke needs no LIB.
$env:LIB = $null
Add-Type -Namespace X90 -Name Lzms -IgnoreWarnings -MemberDefinition @'
[DllImport("cabinet.dll", SetLastError = true)] public static extern bool CreateCompressor(uint alg, System.IntPtr routines, out System.IntPtr h);
[DllImport("cabinet.dll", SetLastError = true)] public static extern bool Compress(System.IntPtr h, byte[] src, System.UIntPtr srcSize, byte[] dst, System.UIntPtr dstSize, out System.UIntPtr outSize);
[DllImport("cabinet.dll")] public static extern bool CloseCompressor(System.IntPtr h);
'@
New-Item -ItemType Directory -Force $Dest | Out-Null
foreach ($f in $Files -split ';' | Where-Object { $_ }) {
    $src = Get-Item -LiteralPath $f
    $out = Join-Path $Dest ($src.Name + '.lz')
    if ((Test-Path -LiteralPath $out) -and (Get-Item -LiteralPath $out).LastWriteTimeUtc -ge $src.LastWriteTimeUtc) { continue }
    $data = [IO.File]::ReadAllBytes($src.FullName)
    $h = [IntPtr]::Zero
    if (-not [X90.Lzms]::CreateCompressor(5, [IntPtr]::Zero, [ref]$h)) { throw "CreateCompressor failed" }
    $buf = New-Object byte[] ($data.Length + 65536)
    $n = [UIntPtr]::Zero
    $ok = [X90.Lzms]::Compress($h, $data, [UIntPtr][uint64]$data.Length, $buf, [UIntPtr][uint64]$buf.Length, [ref]$n)
    [void][X90.Lzms]::CloseCompressor($h)
    if (-not $ok) { throw "Compress failed for $f" }
    $ms = New-Object IO.MemoryStream
    $ms.Write([Text.Encoding]::ASCII.GetBytes('X90Z'), 0, 4)
    $ms.Write([BitConverter]::GetBytes([uint64]$data.Length), 0, 8)
    $ms.Write($buf, 0, [int]$n.ToUInt64())
    [IO.File]::WriteAllBytes($out, $ms.ToArray())
    "pack_res: $($src.Name) $([math]::Round($data.Length / 1KB)) KB -> $([math]::Round($ms.Length / 1KB)) KB"
}
