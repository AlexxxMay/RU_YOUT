#!/bin/bash
# Собирает RU_YOUT.app (Rust, universal x86_64+arm64, macOS 11+).
# Требуется macOS с Xcode Command Line Tools и rustup.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${RU_YOUT_VERSION:-0.1.0}"
APP_NAME="RU_YOUT"
APP="build/${APP_NAME}.app"

echo "==> Версия: $VERSION"

./scripts/build_engine.sh

echo "==> Сборка приложения (cargo, universal, macOS 11+)"
export MACOSX_DEPLOYMENT_TARGET=11.0
export RU_YOUT_VERSION="$VERSION"

# Архитектура macOS (arm64) → цель Rust (aarch64).
for arch in x86_64 arm64; do
    case "$arch" in
        x86_64) rust_target="x86_64-apple-darwin" ;;
        arm64) rust_target="aarch64-apple-darwin" ;;
    esac
    if command -v rustup >/dev/null 2>&1; then
        rustup target list --installed 2>/dev/null | grep -q "^${rust_target}$" \
            || rustup target add "$rust_target"
    fi
    echo "==> cargo build --release --target $rust_target"
    cargo build --release --locked --target "$rust_target"
done

mkdir -p build/universal
lipo -create \
    target/x86_64-apple-darwin/release/"$APP_NAME" \
    target/aarch64-apple-darwin/release/"$APP_NAME" \
    -output "build/universal/$APP_NAME"
APP_BIN="build/universal/$APP_NAME"
chmod 755 "$APP_BIN"
echo "==> Бинарник приложения: $APP_BIN"

echo "==> Сборка ${APP_NAME}.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"

cp "$APP_BIN" "$APP/Contents/MacOS/$APP_NAME"
cp build/engine/byedpi "$APP/Contents/Resources/bin/byedpi"
chmod 755 "$APP/Contents/MacOS/$APP_NAME" "$APP/Contents/Resources/bin/byedpi"

# Обе архитектуры и минимальная версия macOS 11.0 — проверяем явно.
for binary in "$APP/Contents/MacOS/$APP_NAME" "$APP/Contents/Resources/bin/byedpi"; do
    lipo "$binary" -verify_arch arm64 x86_64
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
