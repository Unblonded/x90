"""Packs the C++ compiler x90 carries inside x90.exe (third_party/llvm/llvm.pack, resource 108).

x90 compiles C++ scripts with Visual C++ when it is installed. Without it, x90 uses this: clang-cl +
lld-link and clang's own headers, from the official LLVM release (Apache-2.0 WITH LLVM-exception, so it
may ship inside x90). Microsoft's C/C++ runtime and the Windows SDK are not in it: x90 downloads those
from Microsoft once, when it first needs them (src/code/toolchain.cpp).

    python tools/pack_llvm.py            # download the release (once, ~275 MB) and pack it
    python tools/pack_llvm.py --stub     # an empty pack: a build without the compiler

Needs Python 3.14+ (compression.zstd) and Windows (cabinet.dll's LZMS compressor, the same codec x90
decompresses with).

Pack format, little-endian:
    "X90LLVM1"  u32 version-string length, version string (the LLVM version)
    u32 file count, then per file:
        u16 path length, path (UTF-8, '/'-separated, relative to the toolchain folder)
        u64 size, u64 packed size, packed bytes (one cabinet.dll LZMS buffer, its own header included)
An empty file means no compiler is packed.
"""
import ctypes
import hashlib
import os
import struct
import sys
import tarfile
import urllib.request
from ctypes import wintypes

VERSION = "23.1.7"
ARCHIVE = f"clang+llvm-{VERSION}-x86_64-pc-windows-msvc.tar.zst"
URL = f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{VERSION}/{ARCHIVE}"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "third_party", "llvm")
OUT = os.path.join(OUT_DIR, "llvm.pack")

# Headers clang has for other targets (GPUs, ARM, RISC-V, PowerPC, ...): never used for x64 Windows.
SKIP_DIRS = ("cuda_wrappers/", "ppc_wrappers/", "openmp_wrappers/", "llvm_libc_wrappers/",
             "llvm_offload_wrappers/", "orc_rt/", "sanitizer/", "fuzzer/", "profile/", "xray/")
SKIP_PREFIXES = ("arm_", "arm64", "riscv_", "sifive_", "andes_", "hexagon", "hvx_", "__clang_cuda",
                 "__clang_hip", "__clang_spirv", "__clang_gpu", "gpuintrin", "nvptxintrin", "amdgpuintrin",
                 "spirvintrin", "lasx", "lsx", "larchintrin", "msa.h", "altivec.h", "htmintrin", "htmxlintrin",
                 "vecintrin.h", "s390", "velintrin", "wasm_", "opencl-c", "__wmmintrin_aes.h.unused")


def wanted(rel):
    """Path inside the release -> path in the pack, or None."""
    if rel in ("bin/clang-cl.exe", "bin/lld-link.exe", "LICENSE.TXT"):
        return rel
    if rel.startswith("lib/clang/"):
        parts = rel.split("/")  # lib clang <major> include ...
        if len(parts) >= 5 and parts[3] == "include":
            inner = "/".join(parts[4:])
            if inner.startswith(SKIP_DIRS) or parts[-1].startswith(SKIP_PREFIXES):
                return None
            return rel
    return None


# ------------------------------------------------------------------------------- LZMS (cabinet.dll)
COMPRESS_ALGORITHM_LZMS = 5
cabinet = ctypes.WinDLL("cabinet.dll") if os.name == "nt" else None


def lzms(data):
    h = ctypes.c_void_p()
    if not cabinet.CreateCompressor(COMPRESS_ALGORITHM_LZMS, None, ctypes.byref(h)):
        raise OSError(ctypes.GetLastError(), "CreateCompressor")
    try:
        cap = len(data) + len(data) // 8 + 65536
        buf = ctypes.create_string_buffer(cap)
        n = ctypes.c_size_t()
        cabinet.Compress.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p,
                                     ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        if not cabinet.Compress(h, data, len(data), buf, cap, ctypes.byref(n)):
            raise OSError(ctypes.GetLastError(), "Compress")
        return buf.raw[:n.value]
    finally:
        cabinet.CloseCompressor(h)


# ------------------------------------------------------------------------------------------- main
def download(dest):
    if os.path.exists(dest):
        return
    print(f"Downloading {URL}")
    tmp = dest + ".part"
    with urllib.request.urlopen(URL) as r, open(tmp, "wb") as f:
        total = int(r.headers.get("Content-Length", 0))
        got = 0
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
            got += len(chunk)
            if total:
                print(f"\r  {got >> 20} / {total >> 20} MB", end="", flush=True)
    print()
    os.replace(tmp, dest)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    if "--stub" in sys.argv:
        open(OUT, "wb").close()
        print(f"Wrote an empty {OUT} (no compiler packed)")
        return
    if sys.version_info < (3, 14):
        sys.exit("pack_llvm.py needs Python 3.14 or newer (compression.zstd)")
    from compression import zstd

    archive = os.path.join(OUT_DIR, ARCHIVE)
    download(archive)

    files = {}
    opts = {zstd.DecompressionParameter.window_log_max: 31}  # the release uses long-distance matching
    with zstd.open(archive, "rb", options=opts) as z, tarfile.open(fileobj=z, mode="r|") as t:
        for m in t:
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            dest = wanted(rel)
            if dest and m.isfile():
                files[dest] = t.extractfile(m).read()
    for need in ("bin/clang-cl.exe", "bin/lld-link.exe"):
        if need not in files:
            sys.exit(f"{need} is not in {ARCHIVE}")

    out = bytearray(b"X90LLVM1")
    v = VERSION.encode()
    out += struct.pack("<I", len(v)) + v
    out += struct.pack("<I", len(files))
    raw_total = 0
    for i, (path, data) in enumerate(sorted(files.items())):
        packed = lzms(data)
        p = path.encode()
        out += struct.pack("<H", len(p)) + p + struct.pack("<QQ", len(data), len(packed)) + packed
        raw_total += len(data)
        if len(data) > 1 << 20:
            print(f"  {path}: {len(data) >> 20} MB -> {len(packed) >> 20} MB")
    tmp = OUT + ".tmp"
    with open(tmp, "wb") as f:
        f.write(out)
    os.replace(tmp, OUT)
    print(f"Packed {len(files)} files, {raw_total >> 20} MB -> {len(out) >> 20} MB: {OUT}")
    print(f"sha256 {hashlib.sha256(out).hexdigest()}")


if __name__ == "__main__":
    main()
