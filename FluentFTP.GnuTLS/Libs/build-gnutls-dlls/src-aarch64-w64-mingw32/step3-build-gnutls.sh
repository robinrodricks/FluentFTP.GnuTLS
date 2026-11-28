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

TVER=gnutls-3.8.10

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm $TVER.tar.xz
rm -rf $TVER

wget https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/$TVER.tar.xz
tar xvf $TVER.tar.xz

cd $TVER

./configure \
--build=$TBUILD \
--host=$THOST \
--prefix="$TPREFIX" \
--enable-shared \
--disable-static \
--without-p11-kit \
--with-included-libtasn1 \
--with-included-unistring \
--disable-srp-authentication \
--disable-dtls-srtp-support \
--disable-heartbeat-support \
--disable-psk-authentication \
--disable-anon-authentication \
--disable-openssl-compatibility \
--without-tpm \
--without-brotli \
--disable-cxx \
--disable-doc \
--enable-threads=windows \
--disable-tools

make -j
make install

cd $TBASE/downloads

rm $TVER.tar.xz
rm -rf $TVER

cd $TBASE

exit
