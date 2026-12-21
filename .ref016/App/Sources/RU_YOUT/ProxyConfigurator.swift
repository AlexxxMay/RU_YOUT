import Foundation

/// Настройка системного прокси и DNS macOS через networksetup.
///
/// Привилегированные команды выполняются через системный диалог AppleScript.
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
                       engineCommand: String? = nil) -> String? {
        let services = listServices()
        guard !services.isEmpty else { return "Не найдены сетевые службы macOS." }
        let dns = dnsServers(mode: dnsMode)
        var commands: [String] = []
        if let engineCommand {
            commands.append(engineKillCommand)
            commands.append("if [ \"$keep_pid\" -ne 0 ]; then echo RU_YOUT_STOP_FAILED; exit 0; fi")
            commands.append("""
                if /usr/sbin/lsof -nP -iTCP:\(port) -sTCP:LISTEN >/dev/null 2>&1; then
                    echo RU_YOUT_PORT_BUSY
                    exit 0
                fi
                """)
            commands.append(engineCommand)
            commands.append("""
                attempts=0
                while ! /usr/sbin/lsof -nP -a -p "$engine_pid" -iTCP:\(port) -sTCP:LISTEN >/dev/null 2>&1; do
                    if ! kill -0 "$engine_pid" 2>/dev/null || [ "$attempts" -ge 30 ]; then
                        kill "$engine_pid" 2>/dev/null || true
                        rm -f \(enginePidFile)
                        echo RU_YOUT_ENGINE_FAILED
                        exit 0
                    fi
                    attempts=$((attempts + 1))
                    sleep 0.2
                done
                """)
        }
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
        commands.append("echo RU_YOUT_READY")
        let result = runAsAdmin(commands.joined(separator: "\n"))
        guard result.ok else {
            return "Не удалось применить сетевые настройки: \(result.output)"
        }
        if result.output.contains("RU_YOUT_STOP_FAILED") {
            return "Прежний движок RU_YOUT не завершился. Прокси не перенастроен."
        }
        if result.output.contains("RU_YOUT_PORT_BUSY") {
            return "Порт \(port) уже занят. Закройте другой экземпляр RU_YOUT или укажите свободный порт в настройках."
        }
        if result.output.contains("RU_YOUT_ENGINE_FAILED") {
            return "Новый движок не открыл порт \(port). Проверьте хвост лога в диагностике."
        }
        return result.output.contains("RU_YOUT_READY") ? nil : "Запуск прокси не подтверждён."
    }

    // MARK: - Движок от root

    static let enginePidFile = "/tmp/ru_yout_engine.pid"
    static let engineLogFile = "/tmp/ru_yout_engine.log"

    /// Команда запуска движка от root: игнорирование HUP + pidfile (для остановки).
    /// Права root нужны для fake-пакетов (raw-сокет) — их использует, в
    /// частности, стратегия «МТС (домашний)».
    static func engineLaunchCommand(engine: URL, args: [String]) -> String {
        let cmd = ([engine.path] + args).map(shellQuote).joined(separator: " ")
        return "(trap '' HUP; exec \(cmd)) </dev/null > \(engineLogFile) 2>&1 & engine_pid=$!; echo \"$engine_pid\" > \(enginePidFile); chmod 644 \(engineLogFile) \(enginePidFile) || true"
    }

    /// Остановка движка, запущенного от root (по pidfile).
    static var engineKillCommand: String {
        return """
            keep_pid=0
            if [ -f \(enginePidFile) ]; then
                old_pid=$(/bin/cat \(enginePidFile))
                case "$old_pid" in
                    ''|*[!0-9]*|0|1) ;;
                    *)
                        old_command=$(/bin/ps -p "$old_pid" -o comm= 2>/dev/null)
                        case "$old_command" in
                            byedpi|*/byedpi|ciadpi|*/ciadpi)
                                identity=$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)
                                kill "$old_pid" 2>/dev/null || true
                                attempts=0
                                while kill -0 "$old_pid" 2>/dev/null && [ "$attempts" -lt 30 ]; do
                                    attempts=$((attempts + 1))
                                    sleep 0.1
                                done
                                if [ -n "$identity" ] && [ "$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; then
                                    kill -KILL "$old_pid" 2>/dev/null || true
                                    attempts=0
                                    while [ "$attempts" -lt 20 ] && [ "$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; do
                                        attempts=$((attempts + 1))
                                        sleep 0.1
                                    done
                                    if [ "$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; then keep_pid=1; fi
                                fi
                                ;;
                        esac
                        ;;
                esac
                if [ "$keep_pid" -eq 0 ]; then
                    rm -f \(enginePidFile)
                fi
            fi
            """
    }

    /// Выключает системный прокси и (опционально) возвращает DNS на
    /// автоматическое получение, удаляя наши файлы /etc/resolver.
    static func disable(restoreDNS: Bool = true) -> Bool {
        let services = listServices()
        guard !services.isEmpty else { return false }
        var commands: [String] = ["set -e"]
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
        commands.append("test \"$keep_pid\" -eq 0")
        return run(commands.joined(separator: "\n"))
    }

    // MARK: - Выполнение

    private static func run(_ script: String) -> Bool {
        // Не повторяем привилегированные операции без прав после отказа
        // или отмены системного диалога.
        return runAsAdmin(script).ok
    }

    private static func runAsAdmin(_ script: String) -> (ok: Bool, output: String) {
        var escaped = script
        escaped = escaped.replacingOccurrences(of: "\\", with: "\\\\")
        escaped = escaped.replacingOccurrences(of: "\"", with: "\\\"")
        let osa = "do shell script \"\(escaped)\" with administrator privileges"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", osa]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
        } catch {
            return (false, error.localizedDescription)
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let output = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return (p.terminationStatus == 0, output)
    }

    private static func shellQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
