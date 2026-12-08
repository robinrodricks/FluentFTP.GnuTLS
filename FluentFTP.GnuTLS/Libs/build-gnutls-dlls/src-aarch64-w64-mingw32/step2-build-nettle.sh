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
export CPPFLAGS="-I$TPREFIX/include"
export LDFLAGS="-L$TPREFIX/lib"
export CC=$TCC

TVER=nettle-4.0

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm -f $TVER.tar.gz
rm -rf $TVER

wget https://ftp.gnu.org/gnu/nettle/$TVER.tar.gz
tar xvf $TVER.tar.gz

cd $TVER

./configure \
--build=$TBUILD \
--host=$THOST \
--prefix="$TPREFIX" \
--enable-shared \
--disable-static

make -j$(nproc)
make install

ls -l "$TPREFIX/bin/"libhogweed-7.dll || { echo "Error: libhogweed-7.dll not found in $TPREFIX/bin"; exit 1; }
ls -l "$TPREFIX/bin/"libnettle-9.dll || { echo "Error: libnettle-9.dll not found in $TPREFIX/bin"; exit 1; }

cd $TBASE/downloads

rm $TVER.tar.gz
rm -rf $TVER

cd $TBASE

exit

