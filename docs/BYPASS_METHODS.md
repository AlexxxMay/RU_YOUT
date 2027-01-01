# Методы обхода DPI в RU_YOUT

RU_YOUT поднимает локальный ByeDPI proxy и настраивает системный HTTP/SOCKS
proxy. Это не VPN и не Tor. Подробный анализ блокировок, бесплатных внешних
методов и критериев аудита находится в
[CIRCUMVENTION_ANALYSIS.md](CIRCUMVENTION_ANALYSIS.md).

## Текущий каталог

| ID | Назначение | Аргументы presets |
|---|---|---|
| `auto` | Два консервативных набора и fallback при timeout/TLS error | `--split 1+s --tlsrec 1+s`, затем `--split 1+s --split 3+s`; `--auto=t,s --auto-mode=o,s` |
| `baseline` | Минимальный combined variant без root и auto | `--proto=t,h --split 1+s --tlsrec 1+s` |
| `youtube` | YouTube и связанные видеодоменов | Такие же два набора, но `--hosts` и `--proto` повторены в каждой auto-group |
| `youtube-video` | Только видеохосты/API плеера | `--hosts ':googlevideo.com youtubei.googleapis.com'` в каждой group |
| `tlsrec` | Только разделение первого ClientHello на TLS-record | `--tlsrec 1+s` |
| `soft` | Минимальное TCP split | `--split 1+s` |
| `custom` | Ручные аргументы для продвинутой отладки | Пользовательская строка; root/platform/реальная сеть — ответственность пользователя |

Все стандартные presets бесплатны в смысле отсутствия подписки и не добавляют
fake/root-требование движка. Отдельный DoH DNS relay на privileged port может
по-прежнему требовать root. Это не означает гарантированного обхода: реальная
работоспособность зависит от провайдера, региона и типа блокировки. Локальные
тесты проверяют parser и поток, а не российскую сеть.

## Семантика опций

- `--split 1+s` разбивает исходный TCP-поток в вычисленной позиции относительно
  SNI. Это user-space операция; она не гарантирует конкретный размер IP packet
  и не обходит DNS/IP/throttling.
- `--tlsrec 1+s` вставляет TLS record header в ClientHello. Это изменяет TLS
  framing, а не шифрует SNI. ECH — отдельный механизм браузера/сайта.
- `--auto=t,s` создаёт fallback group для timeout/reset и TLS error. `--auto-mode=o,s`
  в этом checkout — имена режимов parser'а (`o`, `s`), а не числовые `0–3`.
  Опции группы не наследуются: `--proto` и `--hosts` должны быть повторены.
- `--buf-size` задаёт размер receive/send buffer. Это не команда fragmentation;
  preset `packets`, который использовал его как обходной метод, удалён.
- `fake`, `fake-sni`, `ttl`, `oob`, `disorder`, `disoob` и `tlsminor` доступны
  в engine/custom для отладки, но не входят в стандартный каталог. Fake требует
  raw socket/root; foreign fake SNI не заменяет настоящий TLS SNI и не отменяет
  certificate validation.
- `--md5sig` реализован только для Linux. `--mod-http` не является универсальным
  методом для HTTPS YouTube. `--udp-fake` не перехватывает браузерный QUIC через
  этот TCP proxy.

## Удалённые пресеты

`mts`, `tspu`, `tspu-fake`, `packets` и `max` удалены из каталога. Причины:
root/fake и foreign fake-SNI без подтверждённой macOS-работоспособности;
provider-specific длинные цепочки без доказательства преимущества; misleading
`buf-size`; и «всё сразу» с `tlsminor`/OOB без подтверждённой пользы.
Сохранённые настройки с удалённым ID fall back на `auto`; старые аргументы можно
перенести в `custom` только после отдельной проверки.

## Внешние бесплатные методы

Tor Browser с WebTunnel/Snowflake/obfs4, Proton VPN Free со Stealth, Psiphon
Free, Windscribe Free, hide.me Free и Lantern Free описаны в
[анализе методов](CIRCUMVENTION_ANALYSIS.md#2-бесплатные-и-условно-бесплатные-методы).
Они меняют outbound route или используют отдельный tunnel lifecycle; их нельзя
превратить в обычный ByeDPI `args`-preset. Psiphon native macOS app на момент
проверки official download page ещё не выпущен.

## Диагностика

Если стратегия не помогает, запускайте диагностику и сравнивайте direct/proxy:
DNS, TCP connect, TLS handshake, HTTP response и отдельно `googlevideo.com`.
Не делайте вывод «отключить QUIC» без этих данных. Timeout после ClientHello,
RST, TLS alert, certificate error и throttling — разные симптомы. Для видео
нужен range request/скорость, а не только успешный `generate_204`.
