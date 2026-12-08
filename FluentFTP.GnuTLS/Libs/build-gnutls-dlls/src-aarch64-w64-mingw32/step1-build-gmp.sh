#!/bin/bash
set -euo pipefail

THOME=$HOME

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
TBUILD=x86_64-pc-linux-gnu

# Target ARM64/Win64
THOST=aarch64-w64-mingw32
TCC=$THOST-clang
TCPP=$THOST-clang++
TAR=$THOST-ar
TSTRIP=$THOST-strip
TRANLIB=$THOST-ranlib

# TCC=$THOST-gcc (i.e. aarch64-w64-mingw32-gcc) is not provided by
# Debian trixie's mingw-w64/gcc-mingw-w64 package — that package only
# ships i686 and x86-64 targets (confirmed via packages.debian.org).
# apt install mingw-w64 will not give you an ARM64 cross-compiler.
# You'll need a separate toolchain such as llvm-mingw (which does
# provide aarch64-w64-mingw32-gcc/-ar/-ranlib etc. as clang-based wrapper
# binaries) installed and on PATH before this script will work.

# Paths
TBASE=$THOME/build-gnutls-dlls/src-$THOST
PATH="$TBASE/llvm-mingw/bin:$PATH"
TPREFIX=$TBASE/compiled

command -v $TCC || { echo "Missing $TCC - llvm-mingw not found"; exit 1; }

export TBUILD=$TBUILD
export THOST=$THOST
export TPREFIX=$TPREFIX
export PKG_CONFIG_PATH="$TPREFIX/lib/pkgconfig"
export PKG_CONFIG_LIBDIR="$TPREFIX/lib/pkgconfig"
export CC=$TCC

TVER=gmp-6.3.0

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm -f $TVER.tar.lz
rm -rf $TVER

wget https://ftp.gnu.org/gnu/gmp/$TVER.tar.lz
tar xvf $TVER.tar.lz

cd $TVER

#--enable-fat is correctly omitted here (unlike the x86_64 script).
# GMP's fat-binary runtime CPU dispatch isn't supported for aarch64.
#--disable-assembly is required for aarch64 builds, as GMP's assembly
# code is not compatible with the ARM64 architecture.

./configure \
--build=$TBUILD \
--host=$THOST \
--prefix="$TPREFIX" \
--enable-shared \
--disable-static \
--disable-assembly \
CFLAGS="-Wno-attributes"

make -j$(nproc)
make install

ls -l "$TPREFIX/bin/"libgmp-10.dll || { echo "Error: libgmp-10.dll not found in $TPREFIX/bin"; exit 1; }

cd $TBASE/downloads

rm $TVER.tar.lz
rm -rf $TVER

cd $TBASE

exit
