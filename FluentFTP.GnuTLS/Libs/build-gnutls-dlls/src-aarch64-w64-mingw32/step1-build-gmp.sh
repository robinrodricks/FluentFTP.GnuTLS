#!/bin/bash

THOME=/root

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
# dpkg --add-architecture i386
# apt install build-essential mingw-64 pkg-config automake autoconf libtool make gettext lzip xz-utils
TBUILD=x86_64-pc-linux-gnu

# Target ARM64/Win64
# https://github.com/Windows-on-ARM-Experiments/msys2-woarm64-build
# https://www.phoronix.com/news/GCC-aarch64-w64-mingw32
THOST=aarch64-w64-mingw32
TCC=gcc # = aarch64-w64-mingw32-gcc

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

TVER=gmp-6.3.0

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm $TVER.tar.lz
rm -rf $TVER

wget https://ftp.gnu.org/gnu/gmp/$TVER.tar.lz
tar xvf $TVER.tar.lz

cd $TVER

CC_FOR_BUILD=$TCC ./configure \
--build=$TBUILD \
--host=$THOST \
--prefix="$TPREFIX" \
--enable-shared \
--disable-static \
--enable-fat \
CFLAGS="-Wno-attributes"

exit

make -j
make install

cd $TBASE/downloads

rm $TVER.tar.lz
rm -rf $TVER

cd $TBASE

exit

