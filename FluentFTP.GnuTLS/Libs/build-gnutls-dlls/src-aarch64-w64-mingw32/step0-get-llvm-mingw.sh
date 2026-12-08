#!/bin/bash
set -euo pipefail

THOME=$HOME
THOST=aarch64-w64-mingw32
TBASE=$THOME/build-gnutls-dlls/src-$THOST
TARCHIVE=llvm-mingw-20261202-ucrt-ubuntu-22.04-x86_64.tar.xz

mkdir -p "$TBASE"
cd "$TBASE"

wget -O "$TARCHIVE" "https://github.com/mstorsjo/llvm-mingw/releases/download/20261202/$TARCHIVE"
mkdir -p llvm-mingw
tar -xf "$TARCHIVE" --directory=llvm-mingw --strip-components=1
rm -f "$TARCHIVE"
