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

TVER=gnutls-3.8.13

cd $TBASE

mkdir -p compiled
mkdir -p downloads

cd downloads

rm -f $TVER.tar.xz
rm -rf $TVER

wget https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/$TVER.tar.xz
tar xvf $TVER.tar.xz

cd $TVER

# --disable-hardware-acceleration is required to avoid a build error on aarch64-w64-mingw32 (ARM64) target,
# as the build system may not support certain CPU features on this architecture.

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
--disable-hardware-acceleration \
--without-tpm \
--without-brotli \
--disable-cxx \
--disable-doc \
--enable-threads=windows \
--disable-tools

make clean
#make -j$(nproc)
make
make install

ls -l "$TPREFIX/bin/"libgnutls-30.dll || { echo "Error: libgnutls-30.dll not found in $TPREFIX/bin"; exit 1; }

cp $TBASE/llvm-mingw/$THOST/bin/libwinpthread-1.dll /$TBASE/compiled/bin/libwinpthread-1.dll

cd $TBASE/downloads

rm $TVER.tar.xz
rm -rf $TVER

cd $TBASE

exit
