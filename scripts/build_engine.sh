#!/bin/bash
# Собирает движок ByeDPI как универсальный бинарник (x86_64 + arm64) для macOS 11+.
set -euo pipefail
cd "$(dirname "$0")/.."

SRC="engine/byedpi"
OUT_DIR="build/engine"
mkdir -p "$OUT_DIR"

SOURCES="packets.c request.c main.c conev.c proxy.c desync.c mpool.c extend.c"
COMMON_FLAGS="-std=c99 -O2 -Wall -Wno-unused -Wextra -Wno-unused-parameter -pedantic -D_DEFAULT_SOURCE"

build_arch() {
    local arch="$1"
    local dir="build/engine-$arch"
    echo "==> Сборка движка для $arch"
    rm -rf "$dir"
    mkdir -p "$dir"
    # shellcheck disable=SC2086
    clang -I"$SRC" $COMMON_FLAGS \
        -arch "$arch" -mmacosx-version-min=11.0 \
        -o "$dir/byedpi" \
        $(for f in $SOURCES; do echo "$SRC/$f"; done)
}

build_arch x86_64
build_arch arm64

lipo -create \
    build/engine-x86_64/byedpi \
    build/engine-arm64/byedpi \
    -output "$OUT_DIR/byedpi"
chmod 755 "$OUT_DIR/byedpi"

echo "==> Универсальный бинарник:"
lipo -info "$OUT_DIR/byedpi"
