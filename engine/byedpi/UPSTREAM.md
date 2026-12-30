# ByeDPI (ядро обхода DPI)

Исходный код движка **ByeDPI** (локальный SOCKS5/HTTP-прокси с методами
десинхронизации протокола в духе zapret) включён в состав RU_YOUT. Базовая
версия не изменена; локальные исправления разбора и буферизации первого
запроса задокументированы в `../../docs/ZAPRET2.md`.

- Репозиторий: https://github.com/hufrea/byedpi
- Версия: 17.3
- Commit: `97bdf6b4735ae0d004bed76aee4af0372cd55ab7`
- Лицензия: MIT (см. LICENSE в этой папке)

Движок собирается при выпуске релиза на macOS (scripts/build_engine.sh)
и вкладывается в приложение как `RU_YOUT.app/Contents/Resources/bin/byedpi`.
