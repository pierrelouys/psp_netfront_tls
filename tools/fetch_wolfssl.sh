#!/bin/sh
# Download the pinned wolfSSL release and unpack it into build/wolfssl/src.
# Same upstream URL form as the psp-packages recipe; our own build settings.
# Every source and header is checked against third_party/wolfssl.sha256.
# Offline or mirror: WOLFSSL_URL=file:///path/to/tarball.tar.gz ./build.sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VER=5.9.4-stable
URL=${WOLFSSL_URL:-https://github.com/wolfSSL/wolfssl/archive/refs/tags/v$VER.tar.gz}
TARBALL=$ROOT/dl/wolfssl-$VER.tar.gz
SRC=$ROOT/build/wolfssl/src

verify() {
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$1" && sha256sum -c "$ROOT/third_party/wolfssl.sha256" >/dev/null)
    else
        (cd "$1" && shasum -a 256 -c "$ROOT/third_party/wolfssl.sha256" >/dev/null)
    fi
}

if [ -d "$SRC" ] && verify "$SRC" 2>/dev/null; then exit 0; fi

if [ ! -f "$TARBALL" ]; then
    mkdir -p "$ROOT/dl"
    echo "Fetching $URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fL -o "$TARBALL.part" "$URL"
    else
        wget -O "$TARBALL.part" "$URL"
    fi
    mv "$TARBALL.part" "$TARBALL"
fi

rm -rf "$SRC"
mkdir -p "$SRC"
tar -xzf "$TARBALL" -C "$SRC" --strip-components=1
if ! verify "$SRC"; then
    rm -rf "$SRC" "$TARBALL"
    echo "wolfSSL sources do not match third_party/wolfssl.sha256" >&2
    exit 1
fi
