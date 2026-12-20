#!/bin/bash
# Собирает приложение RU_YOUT.app (требуется macOS + Xcode Command Line Tools).
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${RU_YOUT_VERSION:-0.0.1}"
APP_NAME="RU_YOUT"
APP="build/${APP_NAME}.app"

echo "==> Версия: $VERSION"

./scripts/build_engine.sh

echo "==> Сборка SwiftUI-приложения (universal, macOS 11+)"
export MACOSX_DEPLOYMENT_TARGET=11.0
swift build -c release --package-path App --arch arm64 --arch x86_64

APP_BIN=""
for candidate in \
    "App/.build/apple/Products/Release/${APP_NAME}" \
    "App/.build/release/${APP_NAME}"; do
    if [ -f "$candidate" ]; then
        APP_BIN="$candidate"
        break
    fi
done
if [ -z "$APP_BIN" ]; then
    APP_BIN=$(find App/.build -type f -name "$APP_NAME" -perm -u+x | head -1)
fi
if [ -z "$APP_BIN" ] || [ ! -f "$APP_BIN" ]; then
    echo "ОШИБКА: не найден собранный бинарник приложения" >&2
    exit 1
fi
echo "==> Бинарник приложения: $APP_BIN"

echo "==> Сборка ${APP_NAME}.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"

cp "$APP_BIN" "$APP/Contents/MacOS/$APP_NAME"
cp build/engine/byedpi "$APP/Contents/Resources/bin/byedpi"
chmod 755 "$APP/Contents/MacOS/$APP_NAME" "$APP/Contents/Resources/bin/byedpi"

for binary in "$APP/Contents/MacOS/$APP_NAME" "$APP/Contents/Resources/bin/byedpi"; do
    lipo -verify_arch arm64 x86_64 "$binary"
    for arch in arm64 x86_64; do
        metadata=$(otool -arch "$arch" -l "$binary")
        if ! printf '%s\n' "$metadata" | awk '
            $1 == "cmd" { command = $2 }
            (command == "LC_BUILD_VERSION" && $1 == "minos") ||
            (command == "LC_VERSION_MIN_MACOSX" && $1 == "version") {
                split($2, v, ".")
                print "Minimum macOS: " $2
                if (v[1] < 11 || (v[1] == 11 && v[2]+0 == 0 && v[3]+0 == 0)) ok = 1
            }
            END { exit !ok }
        '; then
            echo "ОШИБКА: $binary ($arch) не подтверждает совместимость с macOS 11.0" >&2
            exit 1
        fi
    done
done

sed -e "s/__VERSION__/${VERSION}/g" packaging/Info.plist > "$APP/Contents/Info.plist"

if [ -f Resources/icon.png ]; then
    ./scripts/make_icns.sh Resources/icon.png "$APP/Contents/Resources/AppIcon.icns"
fi

echo "==> Подпись (ad-hoc)"
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

echo "==> Готово: $APP"
