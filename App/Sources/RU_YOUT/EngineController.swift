import Foundation
import Darwin

/// Управление процессом движка (byedpi / ciadpi).
final class EngineController {

    private var process: Process?
    private let lock = NSLock()
    private var logBuffer: String = ""

    var isRunning: Bool {
        if let p = process, p.isRunning {
            return true
        }
        return false
    }

    func start(engine: URL, args: [String]) throws {
        stop()
        let p = Process()
        p.executableURL = engine
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty {
                return
            }
            if let text = String(data: data, encoding: .utf8) {
                self?.appendLog(text)
            }
        }
        appendLog("RU_YOUT: запуск \(engine.lastPathComponent): \(args.joined(separator: " "))")
        try p.run()
        process = p
    }

    func stop() {
        guard let p = process else { return }
        process = nil
        if p.isRunning {
            p.terminate()
            let deadline = Date().addingTimeInterval(3)
            while p.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if p.isRunning {
                kill(p.processIdentifier, SIGKILL)
            }
        }
    }

    private func appendLog(_ text: String) {
        lock.lock()
        logBuffer += text
        if logBuffer.count > 16384 {
            logBuffer = String(logBuffer.suffix(8192))
        }
        lock.unlock()
    }

    func tailLog() -> String {
        lock.lock()
        defer { lock.unlock() }
        return logBuffer
    }

    /// Ждёт, пока порт прокси начнёт принимать соединения.
    static func waitUntilListening(port: Int, timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if isPortOpen(port) {
                return true
            }
            Thread.sleep(forTimeInterval: 0.15)
        }
        return false
    }

    static func isPortOpen(_ port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 {
            return false
        }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let result = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr -> Int32 in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return result == 0
    }

    /// Проверка, что трафик реально проходит через прокси.
    static func healthCheck(port: Int) -> Bool {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 12
        config.connectionProxyDictionary = [
            "HTTPEnable": true,
            "HTTPProxy": "127.0.0.1",
            "HTTPPort": port,
            "HTTPSEnable": true,
            "HTTPSProxy": "127.0.0.1",
            "HTTPSPort": port,
        ]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: URL(string: "https://www.gstatic.com/generate_204")!)
        request.timeoutInterval = 8
        let semaphore = DispatchSemaphore(value: 0)
        var ok = false
        let task = session.dataTask(with: request) { _, response, _ in
            if let http = response as? HTTPURLResponse, http.statusCode == 204 {
                ok = true
            }
            semaphore.signal()
        }
        task.resume()
        _ = semaphore.wait(timeout: .now() + 12)
        return ok
    }
}
