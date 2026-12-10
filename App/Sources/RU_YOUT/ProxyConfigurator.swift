import Foundation

/// Настройка системного прокси macOS через networksetup.
///
/// Сначала команда выполняется от текущего пользователя; если macOS требует
/// права администратора — используется запрос пароля через AppleScript.
enum ProxyConfigurator {

    static let networksetupPath = "/usr/sbin/networksetup"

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

    /// Включает системный прокси (HTTP, HTTPS, SOCKS) на 127.0.0.1:port.
    static func enable(port: Int) -> Bool {
        let services = listServices()
        guard !services.isEmpty else { return false }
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
        }
        return run(commands.joined(separator: "\n"))
    }

    /// Выключает системный прокси.
    static func disable() -> Bool {
        let services = listServices()
        guard !services.isEmpty else { return false }
        var commands: [String] = []
        for svc in services {
            let name = shellQuote(svc)
            commands.append("\(networksetupPath) -setwebproxystate \(name) off")
            commands.append("\(networksetupPath) -setsecurewebproxystate \(name) off")
            commands.append("\(networksetupPath) -setsocksfirewallproxystate \(name) off")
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
