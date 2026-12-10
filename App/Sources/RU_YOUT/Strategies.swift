import Foundation

/// Стратегия обхода DPI — набор аргументов для движка ByeDPI.
///
/// Все пресеты используют только методы, доступные в macOS:
/// split / disorder / oob / disoob / tlsrec (метод `fake` в macOS-сборке
/// движка недоступен, поэтому в пресеты не входит).
struct Strategy: Identifiable, Hashable {
    let id: String
    let title: String
    let subtitle: String
    let args: String
}

enum StrategyCatalog {

    static let all: [Strategy] = [
        Strategy(
            id: "auto",
            title: "Авто (рекомендуется)",
            subtitle: "Сначала мягкие методы, при обнаружении блокировки — более агрессивные",
            args: "--auto-mode=o,s --disorder 1 --auto=t,r,s " +
                  "--auto-mode=o,s --tlsrec 1+s --oob 2+s --auto=t,s " +
                  "--auto-mode=o,s --split 1+s --disorder 3+s"
        ),
        Strategy(
            id: "youtube",
            title: "YouTube",
            subtitle: "Оптимизирован для просмотра видео в браузере",
            args: "--auto-mode=o,s --oob 2+s --auto=t,r,s " +
                  "--auto-mode=o,s --tlsrec 1+s --disorder 1 --auto=t,s " +
                  "--auto-mode=o,s --split 1+s --disoob 3+s"
        ),
        Strategy(
            id: "soft",
            title: "Мягкая",
            subtitle: "Минимум вмешательства в трафик, максимальная совместимость",
            args: "--auto-mode=o,s --split 1+s --disorder 3+s --auto=t,r,s " +
                  "--auto-mode=o,s --disorder 1 --tlsrec 1+s"
        ),
        Strategy(
            id: "max",
            title: "Максимальная",
            subtitle: "Все доступные методы сразу — если остальные стратегии не помогают",
            args: "--auto-mode=o,s --split 1+s --oob 2+s --disorder 3+s --auto=t,r,s " +
                  "--auto-mode=o,s --tlsrec 3+s --disoob 3+s --auto=t,s " +
                  "--auto-mode=o,s --tlsrec 1+s --disorder 1"
        ),
        Strategy(
            id: "custom",
            title: "Пользовательская",
            subtitle: "Свои аргументы для движка ByeDPI (разделяются пробелами)",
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
        let extra = line.split(whereSeparator: { $0 == " " || $0 == "\n" || $0 == "\t" || $0 == "\r" })
        args.append(contentsOf: extra.map(String.init))
        return args
    }
}
