#!/bin/bash

THOME=/home/user

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
TBUILD=x86_64-pc-linux-gnu

# Target ARM64/Win64
THOST=aarch64-w64-mingw32
TCC=$THOST-gcc
TSTRIP=$THOST-strip

# Paths
TBASE=$THOME/build-gnutls-dlls/src-$THOST
TPREFIX=$TBASE/compiled

export TBUILD=$TBUILD
export THOST=$THOST
export TCC=$TCC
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

"$TSTRIP" $TPREFIX/bin/*.dll

cd $TBASE

exit
