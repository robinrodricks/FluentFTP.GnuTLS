#!/bin/bash

THOME=/root

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
# dpkg --add-architecture i386
# apt install build-essential mingw-64 pkg-config automake autoconf libtool make gettext lzip xz-utils
TBUILD=x86_64-pc-linux-gnu

# Target ARM64/Win64
# https://github.com/Windows-on-ARM-Experiments/msys2-woarm64-build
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

TVER=nettle-3.9.1

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm $TVER.tar.gz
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

make -j
make install

cd $TBASE/downloads

rm $TVER.tar.gz
rm -rf $TVER

cd $TBASE

exit

