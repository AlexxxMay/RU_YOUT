# Блокировки из России и обходы: технический аудит

**Дата анализа:** 2026-12-21

**Объект:** блокировки сетевых сервисов, бесплатные и условно бесплатные методы, каталог стратегий RU_YOUT.

## Короткий вывод

Блокировка — не одна операция «DPI». Провайдер может по очереди или одновременно
фильтровать DNS, IP/TCP, TLS ClientHello/SNI, HTTP, QUIC/UDP и скорость передачи.
Поэтому DoH, ECH, отключение QUIC, `split`, VPN и Tor решают разные задачи и не
являются взаимозаменяемыми. Ни один метод не гарантирует доступ для всех
провайдеров, регионов и видов трафика.

RU_YOUT — локальный TCP/SOCKS/HTTP proxy на ByeDPI, а не VPN и не Tor. После
аудита стандартный каталог содержит только бесплатные user-space методы `split`
и `tlsrec`, host-scoped варианты YouTube и консервативный auto-fallback. Fake/root,
OOB/disorder, `tlsminor` и длинные «всё сразу» пресеты удалены из стандартного
каталога. Их можно вручную использовать через «Пользовательскую», но без обещания
работоспособности.

**Ограничение проверки:** sandbox не является независимой точкой входа из России.
Локальные parser/smoke-тесты доказывают разбор аргументов и сохранность TLS/HTTP-
потока, но не доказывают обход блокировки на конкретном российском провайдере.

## 1. Что именно блокируется

| Слой | Типичный симптом | Что может помочь | Что метод не решает |
|---|---|---|---|
| DNS/NSDI | `NXDOMAIN`, block-page IP, неожиданный адрес, таймаут resolver | DoH/DoT, другой resolver, VPN/Tor; прямой IP — только для диагностики | TLS SNI, IP-фильтр и throttling; DoH сам может быть заблокирован |
| IP/TCP | `connect` timeout/RST, недоступен диапазон адресов | VPN/другой outbound route, другой IP/CDN, иногда IPv6 при рабочей маршрутизации | DNS и TLS-фильтр остаются; локальный `split` не меняет destination IP |
| TLS | TCP connect успешен, но после ClientHello timeout/RST/alert | `split`, `tlsrec`, ECH при поддержке клиента и сайта, VPN/Tor; fake — отдельный root-метод | DNS/IP и throttling; ECH не работает без ECHConfig и поддерживаемого клиента |
| HTTP | запрос обрывается после TLS, block page, redirect | VPN/Tor, другой маршрут; HTTP modification — только для специального фильтра | HTTPS-содержимое зашифровано; modification Host не универсален |
| QUIC/UDP (HTTP/3) | UDP Initial drop/reset/timeout, HTTP/3 не работает, TCP/TLS может работать | VPN/Tor, отдельный QUIC-aware engine; QUICv2 упомянут в исследовании FOCI 2026 как эксперимент | Обычный локальный TCP proxy не перехватывает браузерный UDP QUIC; отключение QUIC лишь пробует TCP fallback |
| Throttling | соединение открывается, но скорость низкая или передача обрывается после небольшого объёма | другой маршрут/VPN, проверка video/CDN и range-запросов; desync помогает только при DPI-triggered блокировке | rate limiting по объёму или провайдеру не гарантированно устраняется изменением ClientHello |
| Allowlisting/полная изоляция | доступны только избранные российские ресурсы | смена сети, ожидание снятия ограничения; Tor прямо предупреждает о whitelist | Большинство методов не работает при полном allowlist |

OONI в отчёте за апрель 2026 по Bluesky наблюдал преимущественно TLS interference
после ClientHello, а часть блокировок подтверждала DNS block-page ответами. Это
наблюдения по конкретным AS и датам, а не универсальная модель каждого сбоя:
[OONI, «Russia blocked Bluesky»](https://explorer.ooni.org/findings/2026-russia-blocked-bluesky),
[общий отчёт OONI по России](https://ooni.org/post/2024-russia-report/).

### QUIC: почему совет «отключить QUIC» недостаточен

FOCI 2026 описывает переход российского TSPU от broad QUIC blocking к
SNI-dependent filtering между маем 2022 и июлем 2023. В измерениях март–апрель
2026 фильтр анализировал QUIC Initial, удалял нежелательные домены и применял
residual censorship; в их тестах QUICv2 не фильтровался, а QUICv1 — да. Это
исследование, а не обещание, что QUICv2 будет доступен в браузере или на каждом
провайдере: [Heitmann et al., FOCI 2026](https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf).

Cloudflare отдельно описал throttling сайтов, защищённых Cloudflare, из России с
июня 2025: примерно первые 16 KiB, обрывы/таймауты и влияние на HTTP/1.1, HTTP/2
и HTTP/3. Это данные именно по Cloudflare, не доказательство одинакового
поведения для YouTube или всех сайтов:
[Cloudflare, 26.06.2025](https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/).

Поэтому RU_YOUT не должен автоматически советовать отключить QUIC: сначала нужно
различить DNS, TCP connect, TLS handshake, HTTP response и видео-host. Отключение
QUIC может быть диагностической опцией, но не доказанным исправлением.

### ECH: полезно, но не universal-кнопка

ECH шифрует внутреннюю часть ClientHello и скрывает реальное имя от on-path
наблюдателя. Для него нужны поддержка браузера/TLS stack, ECHConfig на сайте и
dоступ к HTTPS DNS record; часто требуется DoH. Cloudflare описывает outer
public name и возможность resolver отключить ECH, удаляя HTTPS records или
отвечая NXDOMAIN: [Cloudflare ECH](https://developers.cloudflare.com/ssl/edge-certificates/ech/).
Mozilla сообщает, что Firefox включает ECH с версии 119 и рекомендует DoH для
получения конфигурации: [Mozilla ECH FAQ](https://support.mozilla.org/en-US/kb/faq-encrypted-client-hello).

При этом исследование FOCI 2025 и OONI зафиксировали блокировку ECH в России;
ECH не следует представлять как гарантированный обход: [FOCI 2025](https://www.petsymposium.org/foci/2025/foci-2025-0016.php),
[OONI, 2026 trends](https://ooni.org/post/2026-measuring-internet-censorship-trends-challenges-impact/).
Fake SNI в поддельном TCP-пакете — не то же самое, что ECH: он не шифрует
реальный ClientHello и не отменяет проверку сертификата.

## 2. Бесплатные и условно бесплатные методы

«Бесплатно» означает отсутствие обязательной подписки на момент проверки
официальной страницы, а не гарантированную доступность, скорость или приватность.
Маркетинг вендоров не заменяет измерение из России.

| Метод | Стоимость и ограничение | Что он меняет | Ограничения и статус для RU_YOUT |
|---|---|---|---|
| Локальный ByeDPI/zapret-style desync | Открытый код, без подписки; часть методов требует root | Разбиение TCP, TLS record, OOB/fake и другие packet tricks | Бесплатный и локальный, но работоспособность зависит от DPI. В RU_YOUT оставлены только conservative `split`/`tlsrec`; fake/root нет в стандартном каталоге |
| DoH/DoT и другой DNS resolver | Публичные resolver обычно бесплатны; доступность варьируется | DNS layer и, для ECH, получение ECHConfig | Не обходит IP/TLS/QUIC/throttling сам по себе. RU_YOUT уже имеет `off/cloudflare/google/yandex`, DoH и fallback |
| ECH в браузере | Обычно встроен в современный браузер; поддержка сайта варьируется | Скрывает реальное SNI внутри TLS | Не standalone proxy; зависит от браузера, сайта, DNS и блокировки ECH. Не добавляется как ByeDPI preset |
| Tor Browser + Connection Assist / bridges | Бесплатно; bridges/WebTunnel/Snowflake/obfs4/meek | Outbound Tor route через pluggable transports | Tor official (октябрь 2026): direct Tor часто блокируется в России; WebTunnel, obfs4, Snowflake работают с вариативностью; во время mobile whitelist ни один bridge не гарантирован. Tor Browser не является системным ByeDPI proxy |
| Proton VPN Free + Stealth | Free account, 1 device; official page заявляет отсутствие data/time limit; Stealth включен | VPN route; Stealth использует обфусцированный TLS tunneling over TCP | Поддерживает macOS согласно official page, но real reachability из России не измерена в sandbox. Внешний lifecycle/routing не встроен в RU_YOUT |
| Psiphon Basic | Free, no account согласно официальному сайту; automatic connection methods | Multiple VPN/obfuscation routes и автоматический fallback | Актуальная официальная download page говорит, что native macOS app — «Coming soon»; для macOS не recommend как готовый вариант. Android/iOS/Windows отдельно |
| Windscribe Free | 2 GB/month без email, 10 GB с email согласно официальной странице | VPN route; 10 countries, unlimited devices на free account | Quota делает его непригодным как безусловное долгосрочное видео-решение; доказательства доступности из России нет |
| hide.me Free | Free plan согласно официальной странице; там указаны 8 locations и 1 device | VPN route | Заявления вендор не являются независимыми измерениями доступности; optional external option, не integrated |
| Lantern Free | Официальная pricing page lists Free $0 forever с daily data allowance | Community/VPN route | Daily allowance и фактическая доступность route нужно тестировать; не integrated |
| Self-hosted VLESS/Reality, Shadowsocks, Trojan/Xray | Server/VPS или доверенный существующий server требует денег; клиентское ПО может быть бесплатным | Encrypted tunnel с obfuscation | Не zero-cost standalone solution. Не использовать случайные public config lists; нужен отдельный доверенный сервер и routing |
| Public HTTP/SOCKS proxies | Могут быть бесплатны | Only application-level proxy | Неизвестны владелец, logging, TLS/DNS behavior и reliability; не recommend как готовое решение |

### Tor: конкретные ограничения

Официальный Tor guide для России (обновлён октябрь 2026) сообщает, что Connection
Assist пробует Snowflake → WebTunnel → obfs4. WebTunnel описан как наиболее
универсальный вариант для мобильной связи и других типов соединений, но эффективность
зависит от provider/region; bridges на major hosting providers часто блокируются. Tor
Browser доступен для macOS согласно GetTor instructions, но это отдельное
приложение с собственным Tor lifecycle:
[Tor Russia guide](https://support.torproject.org/tor-browser/circumvention/connecting-from-censored-regions/).

### VPN: почему это не args-preset ByeDPI

VPN/Tor/Psiphon меняют outbound route и обычно используют собственный
VPN/tunnel lifecycle. В RU_YOUT сейчас нет интеграции с их приложениями, системным
VPN route или SOCKS upstream. Добавлять строку `--vpn`, `--tor` или `--psiphon` в
ByeDPI было бы технически неправильно. Такие методы документируются здесь как
внешние alternatives, а не как работающие аргументы двигателя.

### Self-hosted protocols

VLESS/Reality, Shadowsocks, Trojan и Xray — это клиенты/протоколы, а не бесплатный
сервер. Реальность обхода зависит от server, transport, fronting/obfuscation и
blocklist. Не стоит добавлять непроверенные public credentials или утверждать
«100% работает» на основании SEO-материалов.

## 3. Аудит каталога RU_YOUT

Проверялись не только названия опций, но и фактический `getopt_long` в
`engine/byedpi/main.c`, grouping в `extend.c`, platform guards в `params.h`,
а также локальные TLS/HTTP smoke-тесты. `--auto-mode=o,s` и `--auto=t,r,s`
являются валидными именами режимов parser'а; старый README с описанием `0–3`
был неточным. `--buf-size` задаёт размер receive/send buffer, а не гарантирует
IP fragmentation.

| ID | Решение | Основание |
|---|---|---|
| `auto` | **Оставлен, упрощён** | Parser valid; без fake/root. Убраны длинные OOB/disorder-цепочки без доказательства преимущества; оставлены два conservative split/tlsrec набора и fallback |
| `baseline` | **Добавлен** | Минимальный combined preset `--proto=t,h --split 1+s --tlsrec 1+s`; без auto/root/OOB/tlsminor. Это conservative candidate, не guaranteed Russia bypass |
| `youtube` | **Оставлен, исправлен** | Host list для YouTube/видео; исправлена потеря `--hosts` и `--proto` после `--auto` |
| `youtube-video` | **Оставлен, сужен** | Host list только `googlevideo.com` и `youtubei.googleapis.com`; область действия повторена в fallback |
| `mts` | **Удалён из стандартного каталога** | fake/TTL + foreign fake-sni + tlsminor; root raw socket, реальная работа на macOS не подтверждена. Не использовать как provider-specific guarantee |
| `tspu` | **Удалён** | Длинная цепочка split/OOB/disorder/tlsrec была provider-specific и не имела подтверждённого преимущества; parser valid, но это не доказательство working strategy |
| `tspu-fake` | **Удалён** | То же plus fake/root/foreign fake-sni; предыдущие наблюдения на macOS не доказывают исправление |
| `tlsrec` | **Оставлен, упрощён** | Parser valid; только `tlsrec 1+s`; fragmented/multi-record local tests проверяют engine, реальный провайдер не тестировался |
| `packets` | **Удалён** | `--buf-size 1500` — receive/send buffer size, не fragmentation method; название было misleading. Реальные split methods остаются в других presets/custom |
| `soft` | **Оставлен, упрощён** | Только `--proto=t,h --split 1+s`; минимальное user-space вмешательство |
| `max` | **Удалён** | «Все методы сразу» с tlsminor/OOB/disorder и длинными offsets не имели evidence of benefit и могли дестабилизировать TLS |
| `custom` | **Оставлен** | Advanced manual arguments; пользователь отвечает за platform/root и проверку в реальной сети |

### Найденный дефект group scoping

В ByeDPI `--auto` создаёт новую `desync_params` group. Опции `--proto` и
`--hosts` не наследуются автоматически. Прежние `youtube` и `youtube-video`
указывали их только в первой group; fallback мог применять desync ко всем
протоколам/доменам. Теперь каждый group получает оба ограничения явно, а Rust
test проверяет количество `--hosts`/`--proto` относительно числа `--auto`.

### Что не добавлено

- Tor, Psiphon, Proton, Windscribe, hide.me, Lantern — не ByeDPI args-presets;
  нужен отдельный external tunnel lifecycle и маршрутизация.
- QUICv2/QUIC desync — не реализован локальным TCP proxy; результат исследования
  не является готовой стратегией RU_YOUT.
- `--md5sig` — Linux-only path; не стандартный macOS preset.
- `--mod-http` — не универсален для HTTPS YouTube; оставлен только custom.
- `--udp-fake` — не перехватывает браузерный QUIC через этот TCP proxy.
- Случайные public VPN/proxy configurations — не доверенный default.

## 4. Как проверять реальную сеть

1. Сначала проверить DNS: direct и через локальный DoH, без раскрытия private
   URL-параметров в отчёте.
2. Проверить TCP connect к `youtube.com` и `googlevideo.com`; затем TLS
   handshake и HTTP response. Отдельно проверить video range request, а не только
   `generate_204` или главную страницу.
3. Сравнить direct и proxy. Timeout после ClientHello может указывать на TLS
   interference, но не доказывает конкретный preset; RST/alert/certificate и
   timeout — разные симптомы.
4. Проверить HTTP/3 и TCP отдельно. Не делать вывод «QUIC обязательно отключить»:
   иногда TCP fallback уже работает, иногда QUIC и TCP оба отфильтрованы.
5. Если сайт открывается, но видео зависает, проверить `googlevideo.com`, CDN/route,
   throttling и IPv4/IPv6. Host-scoped preset не заменяет проверку video host.
6. Для внешнего VPN/Tor тестировать официальное приложение и bridge/VPN route
   отдельно; не вставлять неизвестные public configs в RU_YOUT.

## 5. Проверки изменений

- `make -C engine/byedpi clean all test` — C engine build и request parser tests.
- `python3 scripts/check_strategy_presets.py engine/byedpi/ciadpi` — все 7
  presets проходят actual `getopt_long` через `--help` без listeners/root.
- `python3 scripts/smoke_proxy.py engine/byedpi/ciadpi` — local HTTPS CONNECT/SOCKS.
- `python3 scripts/smoke_fragmented.py engine/byedpi/ciadpi` — fragmented and
  multi-record TLS/HTTP.
- `cargo test --locked` — выполняется в CI; в этом sandbox Rust toolchain не
  установлен.
- `git diff --check` — whitespace/error check.

Эти проверки не заменяют тест на реальном российском подключении. Обновлённые
CI и release workflow вызывают `check_strategy_presets.py` на Linux, macOS и
при сборке release candidate.

## 6. Источники

- [OONI: Russia blocked Bluesky, April 2026](https://explorer.ooni.org/findings/2026-russia-blocked-bluesky)
- [OONI: Russia media censorship report, 2024](https://ooni.org/post/2024-russia-report/)
- [OONI: measuring censorship trends, May 2026](https://ooni.org/post/2026-measuring-internet-censorship-trends-challenges-impact/)
- [FOCI 2026: Russia QUIC SNI censorship](https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf)
- [FOCI 2025: ECH in censorship circumvention](https://www.petsymposium.org/foci/2025/foci-2025-0016.php)
- [Cloudflare: ECH protocol](https://developers.cloudflare.com/ssl/edge-certificates/ech/)
- [Cloudflare: Russian throttling report, June 2025](https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/)
- [Tor Project: connecting from censored regions, October 2026](https://support.torproject.org/tor-browser/circumvention/connecting-from-censored-regions/)
- [Mozilla: ECH FAQ](https://support.mozilla.org/en-US/kb/faq-encrypted-client-hello)
- [Proton VPN Free](https://protonvpn.com/free-vpn) и [Stealth protocol](https://protonvpn.com/blog/stealth-vpn-protocol)
- [Psiphon: why](https://psiphon.ca/en/why-psiphon.html) и [download platforms](https://psiphon.ca/en/download.html)
- [Windscribe Free](https://www.windscribe.com/features/use-for-free)
- [hide.me Free](https://hide.me/en/free-vpn)
- [Lantern pricing](https://vpn.lantern.io/pricing)
- [ByeDPI upstream README](https://github.com/hufrea/byedpi/blob/main/README.md) — для семантики опций; локальный parser является источником истины для этого checkout
