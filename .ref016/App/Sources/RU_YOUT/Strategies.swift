import Foundation

/// Стратегия обхода DPI — набор аргументов для движка ByeDPI.
///
/// Методы доступные в macOS: split / disorder / oob / disoob / tlsrec /
/// tlsminor / mod-http. Метод `fake` в macOS-сборке движка недоступен.
///
/// Пресеты построены на основе рабочих конфигураций сообщества (ntc.party,
/// ByeDPIAndroid, byebyedpi.org, 2026): длинные цепочки разбиения ClientHello,
/// приоритетная обработка доменов googlevideo, автоматическая эскалация.
struct Strategy: Identifiable, Hashable {
    let id: String
    let title: String
    let subtitle: String
    let args: String
}

enum StrategyCatalog {

    /// Общий пролог: быстрый триггер автоподбора + обрабатывать только TLS/HTTP.
    private static let prologue = "--auto-mode=o,s --tls-timeout 4 --proto=t,h"

    static let all: [Strategy] = [
        Strategy(
            id: "auto",
            title: "Авто (рекомендуется)",
            subtitle: "Мягкий старт, автоматическая эскалация методов при блокировке",
            args: prologue +
                " --disorder 1 --split 1+s --oob 2+s --tlsrec 1+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --split 1+s --disorder 3+s --split 6+s --oob 9+s --tlsrec 3+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --split 1+s --oob 2+s --disoob 3+s --split 6+s --tlsrec 1+s"
        ),
        Strategy(
            id: "youtube",
            title: "YouTube",
            subtitle: "Для сайта и плеера: цепочки разбиения + повторные попытки",
            args: prologue +
                " --oob 2+s --split 1+s --tlsrec 1+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --disorder 1 --split 1+s --oob 3+s --split 6+s --tlsrec 3+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --split 1+s --disoob 3+s --split 6+s --oob 9+s --tlsrec 1+s"
        ),
        Strategy(
            id: "youtube-video",
            title: "YouTube Видео (googlevideo)",
            subtitle: "Если сайт открыт, а видео висят: усиленная обработка именно видеодоменов",
            args: prologue +
                " --hosts ':youtube.com googlevideo.com youtu.be ytimg.com ggpht.com youtubei.googleapis.com'" +
                " --split 1+s --split 3+s --split 6+s --split 9+s --split 12+s --oob 15+s --tlsrec 1+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --disorder 1 --split 1+s --oob 3+s --split 6+s --tlsrec 3+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --split 1+s --disoob 3+s --split 6+s --oob 9+s --split 12+s --tlsrec 1+s"
        ),
        Strategy(
            id: "mts",
            title: "МТС (домашний)",
            subtitle: "Для домашнего МТС/МГТС: fake-пакеты с чужим SNI + OOB-цепочки (запуск движка от root)",
            args: prologue +
                " --ttl 5 --fake 1+s --split 4+s --disorder 8+s --oob 12+s --tlsrec 1+s --tlsrec 3+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --fake-sni www.microsoft.com --fake-tls-mod orig --fake 1+s --split 3+s --oob 6+s --tlsrec 1+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --oob 2+s --disoob 5+s --split 9+s --disorder 15+s --tlsrec 25+s --tlsminor 1"
        ),
        Strategy(
            id: "tspu",
            title: "ТСПУ (глубокая фрагментация)",
            subtitle: "Длинные цепочки разбиения из конфигураций сообщества 2026",
            args: prologue +
                " --disorder 1 --split 1+s --disorder 3+s --split 6+s --oob 9+s" +
                " --split 12+s --split 15+s --split 20+s --tlsrec 1+s --tlsrec 25+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --split 1+s --oob 3+s --split 6+s --split 9+s --split 12+s --disoob 15+s --tlsrec 3+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --oob 2+s --split 1+s --split 3+s --split 6+s --disoob 9+s"
        ),
        Strategy(
            id: "tlsrec",
            title: "TLS-записи (разделение)",
            subtitle: "Дробление ClientHello на несколько TLS-записей внутри SNI",
            args: prologue +
                " --tlsrec 1+s --tlsrec 3+s --split 1+s --oob 2+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --tlsrec 1+s --split 1+s --disorder 3+s --split 6+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --tlsrec 3+s --split 1+s --split 6+s --oob 9+s"
        ),
        Strategy(
            id: "packets",
            title: "Мелкие пакеты (экспериментальная)",
            subtitle: "Отправка малыми сегментами — для DPI со склейкой пакетов",
            args: prologue + " --buf-size 1500" +
                " --split 1+s --oob 2+s --split 3+s --tlsrec 1+s" +
                " --auto=t,r,s --auto-mode=o,s --buf-size 1500" +
                " --disorder 1 --split 1+s --split 3+s --oob 6+s" +
                " --auto=t,s --auto-mode=o,s --buf-size 1500" +
                " --split 1+s --disoob 3+s --tlsrec 3+s"
        ),
        Strategy(
            id: "soft",
            title: "Мягкая",
            subtitle: "Минимум вмешательства в трафик, максимальная совместимость",
            args: prologue +
                " --split 1+s --disorder 3+s" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --disorder 1 --tlsrec 1+s --split 1+s"
        ),
        Strategy(
            id: "max",
            title: "Максимальная",
            subtitle: "Все методы сразу — если остальные стратегии не помогают",
            args: prologue +
                " --split 1+s --oob 2+s --disorder 3+s --split 6+s --oob 9+s" +
                " --disoob 12+s --tlsrec 1+s --tlsrec 3+s --tlsminor 1" +
                " --auto=t,r,s --auto-mode=o,s" +
                " --disorder 1 --split 1+s --split 3+s --oob 6+s --split 9+s" +
                " --split 12+s --disoob 15+s --tlsrec 1+s --tlsrec 25+s" +
                " --auto=t,s --auto-mode=o,s" +
                " --split 1+s --oob 2+s --split 6+s --disorder 9+s --tlsrec 3+s"
        ),
        Strategy(
            id: "custom",
            title: "Пользовательская",
            subtitle: "Свои аргументы для движка ByeDPI (в кавычках — значения с пробелами)",
            args: ""
        ),
    ]

    static func strategy(id: String) -> Strategy {
        return all.first(where: { $0.id == id }) ?? all[0]
    }

    /// Итоговые аргументы движка: базовый приёмник (SOCKS + HTTP) + аргументы стратегии.
    static func engineArguments(settings: AppSettings) -> [String] {
        let strategy = strategy(id: settings.strategyID)
        let line = (strategy.id == "custom") ? settings.customArgs : strategy.args
        var args = [
            "-i", "socks://127.0.0.1",
            "-i", "http://127.0.0.1",
            "-p", String(settings.proxyPort),
        ]
        if settings.ipv4Only {
            // Только IPv4: частый рецепт для проблем с загрузкой видео,
            // когда часть трафика уходит по IPv6 мимо обхода.
            args.append("-X")
        }
        args.append(contentsOf: splitArguments(line))
        return args
    }

    /// Разбор строки аргументов с поддержкой одинарных и двойных кавычек:
    /// `--hosts ':youtube.com googlevideo.com'` попадёт в один аргумент.
    static func splitArguments(_ line: String) -> [String] {
        var result: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var hasToken = false

        for ch in line {
            if ch == "'" && !inDouble {
                inSingle.toggle()
                hasToken = true
                continue
            }
            if ch == "\"" && !inSingle {
                inDouble.toggle()
                hasToken = true
                continue
            }
            if ch == " " || ch == "\t" || ch == "\n" || ch == "\r" {
                if inSingle || inDouble {
                    current.append(ch)
                } else if hasToken {
                    if !current.isEmpty {
                        result.append(current)
                    }
                    current = ""
                    hasToken = false
                }
                continue
            }
            current.append(ch)
            hasToken = true
        }
        if hasToken && !current.isEmpty {
            result.append(current)
        }
        return result
    }
}
