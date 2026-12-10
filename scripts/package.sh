#!/bin/bash
# Упаковывает RU_YOUT.app в zip и dmg для релиза.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${RU_YOUT_VERSION:-0.0.1}"
APP="build/RU_YOUT.app"

if [ ! -d "$APP" ]; then
    echo "ОШИБКА: $APP не найден — сначала выполните scripts/build_app.sh" >&2
    exit 1
fi

mkdir -p dist
rm -f dist/RU_YOUT-*.zip dist/RU_YOUT-*.dmg

ZIP="dist/RU_YOUT-${VERSION}-macos-universal.zip"
DMG="dist/RU_YOUT-${VERSION}-macos-universal.dmg"

echo "==> $ZIP"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"

echo "==> $DMG"
hdiutil create -volname "RU_YOUT ${VERSION}" -srcfolder "$APP" -ov -format UDZO "$DMG"

ls -la dist
