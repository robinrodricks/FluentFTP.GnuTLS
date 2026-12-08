#!/bin/bash
set -euo pipefail

THOME=$HOME

# We are building on this arch, typically Win11 -> WSL2: debian(trixie)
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
PATH="$TBASE/llvm-mingw/bin:$PATH"

export TBUILD=$TBUILD
export THOST=$THOST
export TPREFIX=$TPREFIX

"$TSTRIP" $TPREFIX/bin/*.dll

cd $TBASE

exit
