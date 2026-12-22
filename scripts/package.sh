#!/bin/bash
# Упаковывает RU_YOUT.app в zip и dmg для релиза.
# Образы обязательно проверяются: hdiutil на CI-раннерах macOS нестабилен
# и может создать повреждённый DMG — в этом случае создаём заново.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${RU_YOUT_VERSION:-0.1.1}"
APP="build/RU_YOUT.app"

if [ ! -d "$APP" ]; then
    echo "ОШИБКА: $APP не найден — сначала выполните scripts/build_app.sh" >&2
    exit 1
fi

mkdir -p dist
rm -f dist/RU_YOUT-*.zip dist/RU_YOUT-*.dmg dist/RU_YOUT-*.sha256

ZIP="dist/RU_YOUT-${VERSION}-macos-universal.zip"
DMG="dist/RU_YOUT-${VERSION}-macos-universal.dmg"

echo "==> $ZIP"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
echo "==> Проверка zip"
unzip -t "$ZIP" >/dev/null
ZIP_CHECK=$(mktemp -d)
trap 'rm -rf "$ZIP_CHECK"' EXIT
ditto -x -k "$ZIP" "$ZIP_CHECK"
codesign --verify --deep --strict "$ZIP_CHECK/RU_YOUT.app"
rm -rf "$ZIP_CHECK"
trap - EXIT
echo "    zip в порядке"

# Каталог-заготовка: в образе будет сам .app и ярлык на «Программы»
STAGING="build/dmg-root"
rm -rf "$STAGING"
mkdir -p "$STAGING"
ditto "$APP" "$STAGING/RU_YOUT.app"
ln -s /Applications "$STAGING/Applications"

verify_dmg() {
    local dmg="$1"
    hdiutil verify "$dmg" >/dev/null 2>&1 || return 1
    local mnt="build/dmg-mnt"
    rm -rf "$mnt"
    mkdir -p "$mnt"
    hdiutil attach -nobrowse -readonly -mountpoint "$mnt" "$dmg" >/dev/null 2>&1 || return 1
    local ok=0
    if [ -d "$mnt/RU_YOUT.app" ] && [ -f "$mnt/RU_YOUT.app/Contents/Info.plist" ]; then
        if codesign --verify --deep --strict "$mnt/RU_YOUT.app" 2>/dev/null; then
            ok=1
        fi
    fi
    hdiutil detach "$mnt" >/dev/null 2>&1 || true
    rm -rf "$mnt"
    return $((1 - ok))
}

echo "==> $DMG (с проверкой, до 4 попыток)"
DMG_OK=0
for attempt in 1 2 3 4; do
    echo "    попытка $attempt"
    rm -f "$DMG"
    if hdiutil create -volname "RU_YOUT ${VERSION}" -fs HFS+ \
        -srcfolder "$STAGING" -ov -format UDZO "$DMG" >/dev/null 2>&1; then
        if verify_dmg "$DMG"; then
            echo "    образ проверен: в порядке"
            DMG_OK=1
            break
        fi
        echo "    образ повреждён, создаю заново"
    else
        echo "    hdiutil create не удался, повторяю"
    fi
    sleep 3
done

rm -rf "$STAGING"

if [ "$DMG_OK" -ne 1 ]; then
    echo "ОШИБКА: не удалось создать проверенный DMG за 4 попытки" >&2
    exit 1
fi

echo "==> Контрольные суммы SHA256"
# Записываем имена без пути: файл .sha256 лежит рядом с архивом и
# проверяется командой `shasum -a 256 -c <файл>.sha256` в любой папке.
for f in "$ZIP" "$DMG"; do
    base="$(basename "$f")"
    ( cd dist && shasum -a 256 "$base" > "$base.sha256" )
    cat "dist/$base.sha256"
done

ls -la dist
