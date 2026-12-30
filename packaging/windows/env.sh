# sourced by who builds for Windows on Linux: mingw's compilers (Ubuntu: g++-mingw-w64-x86-64-posix, nasm), and what OpenVPN's core wants
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# this machine's nasm and NSIS may be unpacked there, with nothing installed
export PATH="$HOME/.cargo/bin:$root/build/windows/nasm/usr/bin:$root/build/windows/nsis/usr/bin:$PATH"
[ ! -d "$root/build/windows/nsis/usr/share/nsis" ] || export NSISDIR="$root/build/windows/nsis/usr/share/nsis"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-posix
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-posix CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++-posix
export CXXFLAGS_x86_64_pc_windows_gnu="-I$root/packaging/windows/include -Wa,-mbig-obj"
export BINDGEN_EXTRA_CLANG_ARGS_x86_64_pc_windows_gnu="--sysroot=/usr/x86_64-w64-mingw32 -I/usr/x86_64-w64-mingw32/include"
# C++'s and the threads' libraries inside the programs: Windows has neither
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-static"
target=x86_64-pc-windows-gnu
