#!/bin/bash
set -euo pipefail

THOME=$HOME

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
# apt install mingw-w64
TBUILD=x86_64-pc-linux-gnu

# Target x86_64/Win64
THOST=x86_64-w64-mingw32
TCC=gcc # = x86_64-w64-mingw32-gcc
TCPP=$THOST-g++
TAR=$THOST-ar
TSTRIP=$THOST-strip
TRANLIB=$THOST-ranlib

# Paths
TBASE=$THOME/build-gnutls-dlls/src-$THOST
TPREFIX=$TBASE/compiled

export TBUILD=$TBUILD
export THOST=$THOST
export TPREFIX=$TPREFIX
export PATH="$TPREFIX/bin:$PATH"
export LDFLAGS="-L$TPREFIX/lib"
export LD_LIBRARY_PATH="$TPREFIX/lib"
export CPPFLAGS="-I$TPREFIX/include"
export PKG_CONFIG_PATH="$TPREFIX/lib/pkgconfig"

echo "Current Environment:"
echo "===================="
echo -e "\r\n"
echo "BUILD:  $TBUILD"
echo "HOST: $THOST"
echo "PFX:  $TPREFIX"
echo ""
echo "LDFLAGS=$LDFLAGS"
echo "LD_LIBRARY_PATH=$LD_LIBRARY_PATH"
echo "CPPFLAGS=$CPPFLAGS"
echo "PKG_CONFIG_PATH=$PKG_CONFIG_PATH"
echo -e "\r\n"

TVER=nettle-3.10.2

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
--disable-static \
--enable-fat

make -j$(nproc)
make install

ls -l "$TPREFIX/bin/"libhogweed-6.dll || { echo "Error: libhogweed-6.dll not found in $TPREFIX/bin"; exit 1; }
ls -l "$TPREFIX/bin/"libnettle-8.dll || { echo "Error: libnettle-8.dll not found in $TPREFIX/bin"; exit 1; }

cd $TBASE/downloads

rm $TVER.tar.gz
rm -rf $TVER

cd $TBASE

exit

