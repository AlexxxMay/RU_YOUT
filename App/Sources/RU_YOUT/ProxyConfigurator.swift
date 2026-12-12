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

    /// Включает системный прокси (HTTP, HTTPS, SOCKS) на 127.0.0.1:port
    /// и (по режиму) настраивает DNS-серверы.
    static func enable(port: Int, dnsMode: String) -> Bool {
        let services = listServices()
        guard !services.isEmpty else { return false }
        let dns = dnsServers(mode: dnsMode)
        var commands: [String] = []
        for svc in services {
            let name = shellQuote(svc)
            commands.append("\(networksetupPath) -setwebproxy \(name) 127.0.0.1 \(port)")
            commands.append("\(networksetupPath) -setsecurewebproxy \(name) 127.0.0.1 \(port)")
            commands.append("\(networksetupPath) -setsocksfirewallproxy \(name) 127.0.0.1 \(port)")
            commands.append("\(networksetupPath) -setproxybypassdomains \(name) localhost 127.0.0.1 '*.local' 169.254/16")
            commands.append("\(networksetupPath) -setwebproxystate \(name) on")
            commands.append("\(networksetupPath) -setsecurewebproxystate \(name) on")
            commands.append("\(networksetupPath) -setsocksfirewallproxystate \(name) on")
            if !dns.isEmpty {
                let list = dns.map(shellQuote).joined(separator: " ")
                commands.append("\(networksetupPath) -setdnsservers \(name) \(list)")
            }
        }
        return run(commands.joined(separator: "\n"))
    }

    /// Выключает системный прокси и (опционально) возвращает DNS на
    /// автоматическое получение.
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
        return run(commands.joined(separator: "\n"))
    }

    // MARK: - Выполнение

    private static func run(_ script: String) -> Bool {
        if runAsUser(script) {
            return true
        }
        return runAsAdmin(script)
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
