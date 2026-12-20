import Foundation

/// Настройка системного прокси и DNS macOS через networksetup.
///
/// Сначала команда выполняется от текущего пользователя; если macOS требует
/// права администратора — используется запрос пароля через AppleScript.
enum ProxyConfigurator {

    static let networksetupPath = "/usr/sbin/networksetup"

    /// Список DNS-серверов по режиму. Пустой массив — не менять DNS.
    static func dnsServers(mode: String) -> [String] {
        switch mode {
        case "cloudflare":
            return ["1.1.1.1", "1.0.0.1"]
        case "google":
            return ["8.8.8.8", "8.8.4.4"]
        case "yandex":
            return ["77.88.8.8", "77.88.8.1"]
        default:
            return []
        }
    }

    /// HTTPS-эндпоинт DNS-over-HTTPS по режиму (nil — DoH недоступен).
    static func dohEndpoint(mode: String) -> URL? {
        switch mode {
        case "cloudflare":
            return URL(string: "https://cloudflare-dns.com/dns-query")
        case "google":
            return URL(string: "https://dns.google/dns-query")
        case "yandex":
            return URL(string: "https://common.dot.dns.yandex.net/dns-query")
        default:
            return nil
        }
    }

    /// Запасные DoH-эндпоинты: если провайдер блокирует выбранный DoH-сервис
    /// (так делает, например, МТС), запросы уходят другим.
    static func dohFallbackEndpoints(mode: String) -> [URL] {
        let all = ["cloudflare", "google", "yandex"]
        return all
            .filter { $0 != mode }
            .compactMap { dohEndpoint(mode: $0) }
    }

    /// Домены, запросы к которым идут через локальный DoH-резолвер
    /// (файлы /etc/resolver/<домен>). Именно их подменяет провайдер.
    static let dohDomains = [
        "google.com", "googleapis.com", "googlevideo.com", "googleusercontent.com",
        "ggpht.com", "gstatic.com", "ytimg.com", "youtube.com",
        "youtube-nocookie.com", "youtu.be",
    ]

    /// Маркер в файлах /etc/resolver: удаляются только наши файлы.
    private static let dohMarker = "RU_YOUT-DOH"

    /// Список сетевых сервисов (Wi-Fi, Ethernet и т.д.).
    static func listServices() -> [String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: networksetupPath)
        p.arguments = ["-listallnetworkservices"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = Pipe()
        do {
            try p.run()
        } catch {
            return []
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return [] }
        var lines = String(data: data, encoding: .utf8)?
            .components(separatedBy: .newlines) ?? []
        if !lines.isEmpty {
            lines.removeFirst() // служебная строка
        }
        return lines
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .map { $0.hasPrefix("*") ? String($0.dropFirst()) : $0 }
            .filter { !$0.isEmpty }
    }

    /// Включает системный прокси (HTTP, HTTPS, SOCKS) на 127.0.0.1:port,
    /// (по режиму) настраивает DNS-серверы, при doh=true направляет
    /// запросы к доменам Google/YouTube на локальный DoH-резолвер
    /// (файлы /etc/resolver → 127.0.0.1:5300) и, если передан
    /// engineCommand, запускает движок от root (одним запросом пароля:
    /// движку нужны права root для fake-пакетов через raw-сокет).
    static func enable(port: Int, dnsMode: String, doh: Bool = false,
                       engineCommand: String? = nil) -> Bool {
        let services = listServices()
        guard !services.isEmpty else { return false }
        let dns = dnsServers(mode: dnsMode)
        var commands: [String] = []
        for svc in services {
            let name = shellQuote(svc)
            commands.append("\(networksetupPath) -setwebproxy \(name) 127.0.0.1 \(port)")
            commands.append("\(networksetupPath) -setsecurewebproxy \(name) 127.0.0.1 \(port)")
            commands.append("\(networksetupPath) -setsocksfirewallproxy \(name) 127.0.0.1 \(port)")
            commands.append("\(networksetupPath) -setproxybypassdomains \(name) localhost 127.0.0.1 '*.local' 169.254/16 cloudflare-dns.com dns.google common.dot.dns.yandex.net")
            commands.append("\(networksetupPath) -setwebproxystate \(name) on")
            commands.append("\(networksetupPath) -setsecurewebproxystate \(name) on")
            commands.append("\(networksetupPath) -setsocksfirewallproxystate \(name) on")
            if !dns.isEmpty {
                let list = dns.map(shellQuote).joined(separator: " ")
                commands.append("\(networksetupPath) -setdnsservers \(name) \(list)")
            }
        }
        if doh && !dns.isEmpty {
            commands.append("mkdir -p /etc/resolver")
            for d in dohDomains {
                // Классический формат без port: запросы на 127.0.0.1:53
                // перехватывает DNS-релей движка и пересылает DoH-резолверу.
                commands.append(
                    "{ echo '# \(dohMarker)'; echo 'nameserver 127.0.0.1'; } > /etc/resolver/\(d)"
                )
                commands.append("chmod 644 /etc/resolver/\(d) || true")
            }
            commands.append("dscacheutil -flushcache || true")
            commands.append("killall -HUP mDNSResponder || true")
            commands.append("killall mDNSResponder || true")
        }
        if let engineCommand = engineCommand {
            // Сначала останавливаем прежний движок (в т.ч. от старой версии),
            // иначе новый не сможет занять порт и в сети останется старый бинарь.
            commands.append(engineKillCommand)
            commands.append(engineCommand)
        }
        return run(commands.joined(separator: "\n"))
    }

    // MARK: - Движок от root

    static let enginePidFile = "/tmp/ru_yout_engine.pid"
    static let engineLogFile = "/tmp/ru_yout_engine.log"

    /// Команда запуска движка от root: nohup + pidfile (для остановки).
    /// Права root нужны для fake-пакетов (raw-сокет) — их использует, в
    /// частности, стратегия «МТС (домашний)».
    static func engineLaunchCommand(engine: URL, args: [String]) -> String {
        let cmd = ([engine.path] + args).map(shellQuote).joined(separator: " ")
        return "nohup \(cmd) > \(engineLogFile) 2>&1 & echo $! > \(enginePidFile); chmod 644 \(engineLogFile) \(enginePidFile) || true"
    }

    /// Остановка движка, запущенного от root (по pidfile).
    static var engineKillCommand: String {
        return "if [ -f \(enginePidFile) ]; then kill $(cat \(enginePidFile)) 2>/dev/null || true; rm -f \(enginePidFile); fi"
    }

    /// Выключает системный прокси и (опционально) возвращает DNS на
    /// автоматическое получение, удаляя наши файлы /etc/resolver.
    static func disable(restoreDNS: Bool = true) -> Bool {
        let services = listServices()
        guard !services.isEmpty else { return false }
        var commands: [String] = []
        for svc in services {
            let name = shellQuote(svc)
            commands.append("\(networksetupPath) -setwebproxystate \(name) off")
            commands.append("\(networksetupPath) -setsecurewebproxystate \(name) off")
            commands.append("\(networksetupPath) -setsocksfirewallproxystate \(name) off")
            if restoreDNS {
                commands.append("\(networksetupPath) -setdnsservers \(name) Empty")
            }
        }
        if restoreDNS {
            for d in dohDomains {
                commands.append(
                    "if [ -f /etc/resolver/\(d) ] && grep -q '\(dohMarker)' /etc/resolver/\(d); then rm -f /etc/resolver/\(d); fi"
                )
            }
            commands.append("dscacheutil -flushcache || true")
            commands.append("killall -HUP mDNSResponder || true")
            commands.append("killall mDNSResponder || true")
        }
        // Останавливаем движок (в т.ч. запущенный от root)
        commands.append(engineKillCommand)
        return run(commands.joined(separator: "\n"))
    }

    // MARK: - Выполнение

    private static func run(_ script: String) -> Bool {
        // ВАЖНО: сначала — от администратора: скрипту нужны права root для
        // /etc/resolver, сброса DNS, raw-сокетов движка и DNS-релея на :53.
        // Запуск от пользователя «проходит» молча, но всё привилегированное
        // в нём тихо падает — остаётся полусостояние без обхода.
        if runAsAdmin(script) {
            return true
        }
        return runAsUser(script)
    }

    private static func runAsUser(_ script: String) -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", script]
        p.standardOutput = Pipe()
        p.standardError = Pipe()
        do {
            try p.run()
        } catch {
            return false
        }
        p.waitUntilExit()
        return p.terminationStatus == 0
    }

    private static func runAsAdmin(_ script: String) -> Bool {
        var escaped = script
        escaped = escaped.replacingOccurrences(of: "\\", with: "\\\\")
        escaped = escaped.replacingOccurrences(of: "\"", with: "\\\"")
        let osa = "do shell script \"\(escaped)\" with administrator privileges"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", osa]
        p.standardOutput = Pipe()
        p.standardError = Pipe()
        do {
            try p.run()
        } catch {
            return false
        }
        p.waitUntilExit()
        return p.terminationStatus == 0
    }

    private static func shellQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
