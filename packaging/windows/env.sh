# sourced by who builds for Windows on Linux: mingw's compilers (Ubuntu: g++-mingw-w64-x86-64-posix, nasm), and what OpenVPN's core wants
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# this machine's nasm and NSIS may be unpacked there, with nothing installed
export PATH="$HOME/.cargo/bin:$root/build/windows/nasm/usr/bin:$root/build/windows/nsis/usr/bin:$PATH"
[ ! -d "$root/build/windows/nsis/usr/share/nsis" ] || export NSISDIR="$root/build/windows/nsis/usr/share/nsis"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-posix
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-posix CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++-posix
export CXXFLAGS_x86_64_pc_windows_gnu="-I$root/packaging/windows/include -Wa,-mbig-obj"
export BINDGEN_EXTRA_CLANG_ARGS_x86_64_pc_windows_gnu="--sysroot=/usr/x86_64-w64-mingw32 -I/usr/x86_64-w64-mingw32/include"
# C++'s and the threads' libraries inside the programs, as Windows has neither: rustc asks for them as DLLs, and the linker takes what the first
# folder has, which is one with nothing but the archives
archives="$root/target/windows-archives"
mkdir -p "$archives"
for lib in stdc++ winpthread pthread; do ln -sf "$(x86_64-w64-mingw32-g++-posix -print-file-name="lib$lib.a")" "$archives/lib$lib.a"; done
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C target-feature=+crt-static -L native=$archives"
target=x86_64-pc-windows-gnu

# Fails for a program that wants a library of the compiler's, which only a computer with that compiler has
alone() {
  for program in "$@"; do
    if x86_64-w64-mingw32-objdump -p "$program" | grep -iE 'DLL Name: lib(stdc|gcc|winpthread|ssp)'; then echo "$program: not a DLL of Windows'" >&2; return 1; fi
  done
}
