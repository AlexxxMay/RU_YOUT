import Foundation
import Darwin

/// Локальный DNS-резолвер с пересылкой запросов через HTTPS (DNS-over-HTTPS).
///
/// Домашние провайдеры (МТС, Ростелеком и др.) перехватывают обычные DNS-запросы
/// на порту 53 и подменяют ответы — тогда YouTube показывает
/// «нет подключения к интернету», хотя остальной интернет работает.
/// Этот резолвер слушает 127.0.0.1:5300 и пересылает каждый запрос по HTTPS
/// выбранному DNS-серверу: провайдер видит только зашифрованный трафик и не
/// может подменить адреса. macOS направляет запросы сюда через файлы
/// /etc/resolver (см. ProxyConfigurator.dohDomains).
final class DNSServer {

    static let shared = DNSServer()

    /// Порт 5353 занят системным mDNSResponder — используем 5300.
    static let listenPort: Int32 = 5300

    private var udpFD: Int32 = -1
    private var tcpFD: Int32 = -1
    /// Поколение запуска: циклы старого поколения завершаются после
    /// перезапуска (номера дескрипторов ядром переиспользуются).
    private var generation = 0
    private let lock = NSLock()

    /// Цепочка DoH-провайдеров: выбранный пользователем и запасные —
    /// если провайдер (например, МТС) блокирует доступ к одному DoH-сервису,
    /// запросы уходят следующему.
    private var upstreams: [URL] = []
    private var preferredIndex = 0

    private let session: URLSession

    private init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 3
        cfg.timeoutIntervalForResource = 6
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        // DoH-запросы идут НАПРЯМУЮ, минуя системный прокси: иначе стаб
        // обращается к DoH через движок, а движок спрашивает стаб —
        // взаимоблокировка «стаб ↔ движок» и DNS встаёт колом.
        cfg.connectionProxyDictionary = [:]
        session = URLSession(configuration: cfg)
    }

    // MARK: - Запуск и остановка

    /// Запускает UDP- и TCP-слушатели на 127.0.0.1:5300.
    /// `fallbacks` — запасные DoH-провайдеры на случай блокировки основного.
    func start(dohURL: URL, fallbacks: [URL] = []) {
        lock.lock()
        defer { lock.unlock() }
        stopLocked()
        generation += 1
        let gen = generation
        upstreams = [dohURL] + fallbacks.filter { $0 != dohURL }
        preferredIndex = 0

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(DNSServer.listenPort).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        // UDP: обычные DNS-запросы
        let udp = socket(AF_INET, SOCK_DGRAM, 0)
        if udp >= 0 {
            var one: Int32 = 1
            setsockopt(udp, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 1, tv_usec: 0)
            setsockopt(udp, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            let ok = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(udp, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if ok == 0 {
                udpFD = udp
                let url = dohURL
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.udpLoop(udp, gen: gen, url: url)
                }
            } else {
                close(udp)
            }
        }

        // TCP: резервный канал для больших ответов (TC-бит)
        let tcp = socket(AF_INET, SOCK_STREAM, 0)
        if tcp >= 0 {
            var one: Int32 = 1
            setsockopt(tcp, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 1, tv_usec: 0)
            setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            let ok = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(tcp, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if ok == 0 && listen(tcp, 8) == 0 {
                tcpFD = tcp
                let url = dohURL
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.tcpAcceptLoop(tcp, gen: gen, url: url)
                }
            } else {
                close(tcp)
            }
        }
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        stopLocked()
    }

    private func stopLocked() {
        if udpFD >= 0 { close(udpFD); udpFD = -1 }
        if tcpFD >= 0 { close(tcpFD); tcpFD = -1 }
        generation += 1 // все циклы старого поколения завершаются
    }

    /// Жив ли цикл/обработчик данного поколения и дескриптора.
    private func isActive(_ gen: Int, _ fd: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return gen == generation && (fd == udpFD || fd == tcpFD)
    }

    // MARK: - UDP

    private func udpLoop(_ fd: Int32, gen: Int, url: URL) {
        var buf = [UInt8](repeating: 0, count: 65535)
        while isActive(gen, fd) {
            var client = sockaddr_storage()
            var clientLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &client) { ptr -> Int in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    buf.withUnsafeMutableBytes { raw in
                        recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &clientLen)
                    }
                }
            }
            if n <= 0 {
                continue // таймаут (SO_RCVTIMEO) или закрытие сокета
            }
            let query = Data(buf[0..<n])
            let clientCopy = client
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self, self.isActive(gen, fd) else { return }
                let response = self.exchange(query, url: url)
                self.sendUDP(fd: fd, gen: gen, data: response, to: clientCopy)
            }
        }
    }

    private func sendUDP(fd: Int32, gen: Int, data: Data, to client: sockaddr_storage) {
        lock.lock()
        defer { lock.unlock() }
        guard gen == generation && fd == udpFD else { return }
        var addr = client
        data.withUnsafeBytes { raw in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(fd, raw.baseAddress, raw.count, 0, sa,
                               socklen_t(MemoryLayout<sockaddr_storage>.size))
                }
            }
        }
    }

    // MARK: - TCP (формат с длиной в первых 2 байтах)

    private func tcpAcceptLoop(_ fd: Int32, gen: Int, url: URL) {
        while isActive(gen, fd) {
            let conn = accept(fd, nil, nil)
            if conn < 0 {
                continue // таймаут или закрытие слушателя
            }
            var tv = timeval(tv_sec: 5, tv_usec: 0)
            setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.serveTCP(conn, url: url)
            }
        }
    }

    private func serveTCP(_ fd: Int32, url: URL) {
        defer { close(fd) }
        while true {
            var lenBuf = [UInt8](repeating: 0, count: 2)
            guard readExact(fd, &lenBuf, 2) else { return }
            let len = Int(lenBuf[0]) << 8 | Int(lenBuf[1])
            if len == 0 || len > 65535 { return }
            var query = [UInt8](repeating: 0, count: len)
            guard readExact(fd, &query, len) else { return }
            let response = exchange(Data(query), url: url)
            var out = [UInt8](repeating: 0, count: 2 + response.count)
            out[0] = UInt8((response.count >> 8) & 0xFF)
            out[1] = UInt8(response.count & 0xFF)
            out.replaceSubrange(2..<(2 + response.count), with: response)
            guard writeAll(fd, out) else { return }
        }
    }

    private func readExact(_ fd: Int32, _ buf: inout [UInt8], _ count: Int) -> Bool {
        var got = 0
        while got < count {
            let n = buf.withUnsafeMutableBytes { raw in
                recv(fd, raw.baseAddress!.advanced(by: got), count - got, 0)
            }
            if n <= 0 { return false }
            got += n
        }
        return true
    }

    private func writeAll(_ fd: Int32, _ buf: [UInt8]) -> Bool {
        var sent = 0
        while sent < buf.count {
            let n = buf.withUnsafeBytes { raw in
                send(fd, raw.baseAddress!.advanced(by: sent), buf.count - sent, 0)
            }
            if n <= 0 { return false }
            sent += n
        }
        return true
    }

    // MARK: - Пересылка через DoH

    /// Пересылает запрос выбранному DoH-провайдеру; при неудаче — запасным.
    /// Удавшийся провайдер запоминается и опрашивается первым.
    private func exchange(_ query: Data, url: URL) -> Data {
        lock.lock()
        var chain = upstreams
        if chain.isEmpty { chain = [url] }
        let pref = chain.isEmpty ? 0 : min(preferredIndex, chain.count - 1)
        lock.unlock()
        let order = Array(chain[pref...]) + Array(chain[..<pref])
        for u in order {
            if let answer = dohQuery(query, to: u) {
                lock.lock()
                if let idx = upstreams.firstIndex(of: u) { preferredIndex = idx }
                lock.unlock()
                return answer
            }
        }
        // Ни один провайдер не ответил — SERVFAIL, чтобы резолвер не ждал.
        return DNSServer.servfail(for: query)
    }

    private func dohQuery(_ query: Data, to url: URL) -> Data? {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        req.httpBody = query
        let sem = DispatchSemaphore(value: 0)
        var result: Data?
        session.dataTask(with: req) { data, resp, _ in
            if let http = resp as? HTTPURLResponse,
               http.statusCode == 200,
               let d = data, !d.isEmpty {
                result = d
            }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 4)
        return result
    }

    /// SERVFAIL на основе запроса: QR=1, RCODE=2, нулевые счётчики ответов,
    /// только секция вопроса.
    static func servfail(for query: Data) -> Data {
        var msg = [UInt8](query)
        guard msg.count >= 12 else { return query }
        msg[2] = msg[2] | 0x80            // QR = 1
        msg[3] = (msg[3] & 0x10) | 0x82   // RA = 1, RCODE = SERVFAIL, CD сохраняем
        msg[6] = 0; msg[7] = 0            // ANCOUNT
        msg[8] = 0; msg[9] = 0            // NSCOUNT
        msg[10] = 0; msg[11] = 0          // ARCOUNT

        // Отрезаем всё после секции вопросов
        let qdcount = Int(msg[4]) << 8 | Int(msg[5])
        var i = 12
        var valid = true
        for _ in 0..<qdcount {
            while i < msg.count {
                let len = Int(msg[i])
                if len == 0 { i += 1; break }
                if len & 0xC0 == 0xC0 { i += 2; break }
                i += 1 + len
            }
            i += 4 // QTYPE + QCLASS
            if i > msg.count { valid = false; break }
        }
        if valid && i <= msg.count {
            return Data(msg[0..<i])
        }
        return Data(msg)
    }
}
