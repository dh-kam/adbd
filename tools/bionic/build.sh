#!/bin/sh
# Build Bionic-linked (dynamic, /system/bin/linker64) aarch64 Android binaries of adbd/minadbd
# WITHOUT the Android NDK:
#   - Bionic libraries (libc/libm/libdl/liblog) are pulled from a connected device as link stubs;
#   - crtbegin/crtend/_Unwind stubs are compiled from tools/bionic/*.c with the host aarch64 gcc;
#   - Rust's bundled rust-lld links (panic=abort; the platform has no libunwind.so).
# Usage: tools/bionic/build.sh [-s SERIAL]   (default: the only adb device)
set -eu
cd "$(dirname "$0")/../.."
ADB_SERIAL_ARGS=""
if [ "${1:-}" = "-s" ]; then ADB_SERIAL_ARGS="-s $2"; fi

TARGET=aarch64-linux-android
OUT=target/bionic-sysroot/$TARGET
mkdir -p "$OUT/lib" "$OUT/obj"

for lib in /apex/com.android.runtime/lib64/bionic/libc.so \
           /apex/com.android.runtime/lib64/bionic/libm.so \
           /apex/com.android.runtime/lib64/bionic/libdl.so \
           /system/lib64/liblog.so; do
  name=$(basename "$lib")
  [ -s "$OUT/lib/$name" ] || adb $ADB_SERIAL_ARGS pull "$lib" "$OUT/lib/$name" >/dev/null
done

for f in crtbegin crtend unwind_stubs; do
  gcc -c -O2 -fPIC -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables \
      -o "$OUT/obj/$f.o" "tools/bionic/$f.c"
done
# std links `-lunwind` (the NDK's static LLVM libunwind): satisfy it with the stubs.
rm -f "$OUT/lib/libunwind.a"
ar rcs "$OUT/lib/libunwind.a" "$OUT/obj/unwind_stubs.o"

LLD="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld"
ABS_OUT="$(pwd)/$OUT"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LLD"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C linker-flavor=ld.lld -C panic=abort \
 -C link-arg=--dynamic-linker=/system/bin/linker64 -C link-arg=-L$ABS_OUT/lib \
 -C link-arg=$ABS_OUT/obj/crtbegin.o \
 -C link-arg=$ABS_OUT/obj/crtend.o -C link-arg=-z -C link-arg=max-page-size=16384"
cargo build --release --target "$TARGET" -p adbd --bins
ls -l "target/$TARGET/release/adbd" "target/$TARGET/release/minadbd"
