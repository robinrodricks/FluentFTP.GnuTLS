#!/bin/bash
set -euo pipefail

THOME=$HOME

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
# apt install mingw-w64 libz-mingw-w64-dev
TBUILD=x86_64-pc-linux-gnu

# Target x86_64/Win64
THOST=x86_64-w64-mingw32
TCC=$THOST-gcc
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

TVER=gnutls-3.8.12

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm -f $TVER.tar.xz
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

make -j$(nproc)
make install

ls -l "$TPREFIX/bin/"libgnutls-30.dll || { echo "Error: libgnutls-30.dll not found in $TPREFIX/bin"; exit 1; }

x86_64-w64-mingw32-g++ --print-file-name=libgcc_s_seh-1.dll
x86_64-w64-mingw32-g++ --print-file-name=libwinpthread-1.dll

cp "$(x86_64-w64-mingw32-g++ --print-file-name=libgcc_s_seh-1.dll)" /$TBASE/compiled/bin/libgcc_s_seh-1.dll
cp "$(x86_64-w64-mingw32-g++ --print-file-name=libwinpthread-1.dll)" /$TBASE/compiled/bin/libwinpthread-1.dll

cd $TBASE/downloads

rm $TVER.tar.xz
rm -rf $TVER

cd $TBASE

exit
