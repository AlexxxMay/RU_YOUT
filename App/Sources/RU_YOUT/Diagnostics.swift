import Foundation
import Darwin
import CFNetwork

/// Диагностика соединения: помогает понять, что именно блокирует провайдер —
/// подмена DNS, обрыв TLS по SNI, блокировка по IP или проблема в браузере.
enum Diagnostics {

    /// Запускает проверки в фоне и возвращает готовый текст отчёта.
    static func run(proxyPort: Int, strategy: String, completion: @escaping (String) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let text = runSync(proxyPort: proxyPort, strategy: strategy)
            DispatchQueue.main.async { completion(text) }
        }
    }

    private static func runSync(proxyPort: Int, strategy: String) -> String {
        var lines: [String] = []
        lines.append("== Диагностика RU_YOUT ==")
        lines.append("Стратегия: \(strategy)")

        // 1. Лог движка: версия движка и fake-пакеты
        let log = engineLogSummary()
        lines.append("1. Движок обхода (лог): " + log.detail)

        // 2. Файлы /etc/resolver
        let resolver = resolverFileCheck()
        lines.append("2. Файл /etc/resolver/youtube.com: " + resolver.detail)

        // 3. Прокси-порт слушает?
        let proxy = portListening(port: proxyPort)
        lines.append("3. Прокси RU_YOUT (127.0.0.1:\(proxyPort)): "
            + (proxy.ok ? "OK — слушает" : "ОШИБКА — не слушает"))

        // 4. DNS через локальный DoH-резолвер
        let dns = queryLocalDNS(name: "www.youtube.com")
        lines.append("4. DNS через DoH-резолвер (127.0.0.1:\(DNSServer.listenPort)): "
            + (dns.ok ? "OK — " : "ОШИБКА — ") + dns.detail)

        // 5. TCP к youtube напрямую (без прокси)
        let tcp = tcpCheck(host: "www.youtube.com", port: 443, timeout: 6)
        lines.append("5. TCP к www.youtube.com:443 напрямую: "
            + (tcp.ok ? "OK" : "ОШИБКА — " + tcp.detail))

        // 6. HTTPS через прокси обхода
        let viaProxy = httpCheck(
            url: URL(string: "https://www.youtube.com/generate_204")!,
            viaProxy: proxyPort, timeout: 8)
        lines.append("6. YouTube через прокси RU_YOUT: "
            + (viaProxy.ok ? "OK — " : "ОШИБКА — ") + viaProxy.detail)

        // 7. HTTPS к youtube напрямую
        let direct = httpCheck(
            url: URL(string: "https://www.youtube.com/generate_204")!,
            viaProxy: nil, timeout: 8)
        lines.append("7. YouTube напрямую (без прокси): "
            + (direct.ok ? "OK — " : "ОШИБКА — ") + direct.detail)

        // 8. Контрольный зарубежный хост напрямую
        let ctrl = httpCheck(
            url: URL(string: "https://example.com/")!,
            viaProxy: nil, timeout: 8)
        lines.append("8. Контрольный сайт example.com напрямую: "
            + (ctrl.ok ? "OK — " : "ОШИБКА — ") + ctrl.detail)

        lines.append("")
        lines.append("-- Хвост лога движка --")
        lines.append(engineLogTail())
        lines.append("")
        lines.append("-- Вывод --")
        lines.append(verdict(log: log, resolver: resolver, proxy: proxy, dns: dns,
                             tcp: tcp, viaProxy: viaProxy, direct: direct, control: ctrl))
        return lines.joined(separator: "\n")
    }

    /// Проверка файла /etc/resolver/youtube.com.
    private static func resolverFileCheck() -> (ok: Bool, detail: String) {
        let path = "/etc/resolver/youtube.com"
        guard let data = FileManager.default.contents(atPath: path),
              let text = String(data: data, encoding: .utf8) else {
            return (false, "файл отсутствует — системный DNS идёт провайдеру")
        }
        let lines = text.split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        return (true, "есть, строки: \(lines.joined(separator: " | "))")
    }

    /// Слушает ли кто-нибудь прокси-порт (без него Safari выдаёт ошибку 310).
    private static func portListening(port: Int) -> (ok: Bool, detail: String) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return (false, "нет сокета") }
        defer { close(fd) }
        fcntl(fd, F_SETFL, O_NONBLOCK)
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let cr = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if cr == 0 { return (true, "") }
        guard errno == EINPROGRESS else { return (false, "нет") }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = poll(&pfd, 1, 2000)
        if pr <= 0 { return (false, "нет") }
        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len)
        return (soError == 0, soError == 0 ? "" : "нет")
    }

    /// Сводка по логу движка: версия движка, root/релей и fake-пакеты.
    private static func engineLogSummary() -> (ok: Bool, detail: String) {
        guard let data = FileManager.default.contents(atPath: ProxyConfigurator.engineLogFile),
              let text = String(data: data, encoding: .utf8) else {
            return (false, "лог не найден — движок ещё не запускался в этот сеанс")
        }
        let newEngine = text.contains("resolved via local") || text.contains("dns-relay:")
        let relayActive = text.contains("dns-relay: UDP")
        let fakeSent = text.components(separatedBy: "\n")
            .filter { $0.contains("fake:") && $0.contains("отправлен") }.count
        let fakeSkip = text.contains("probe не получил")
        let rawFail = text.contains("raw-сегмент не отправлен")
        let notResolved = text.components(separatedBy: "\n")
            .filter { $0.contains("not resolved") }.count
        var parts: [String] = []
        parts.append(newEngine ? "движок текущей версии" : "движок СТАРОЙ версии (переподключитесь!)")
        parts.append(relayActive
            ? "DNS-релей активен (root)"
            : "DNS-релей НЕ активен (нет root?)")
        if fakeSent > 0 {
            parts.append("fake-сегменты отправляются (\(fakeSent))")
        } else if fakeSkip {
            parts.append("probe не проходит — fake пропускается")
        } else if rawFail {
            parts.append("raw-отправка не удалась (нужен root)")
        } else {
            parts.append("fake-сегментов в логе нет (соединений с TLS не было или стратегия без fake)")
        }
        if notResolved > 0 {
            parts.append("ошибок резолвинга: \(notResolved)")
        }
        return (newEngine && relayActive && (fakeSent > 0 || notResolved == 0),
                parts.joined(separator: "; "))
    }

    /// Последние строки лога движка — для разбора неочевидных случаев.
    private static func engineLogTail(_ maxLines: Int = 12) -> String {
        guard let data = FileManager.default.contents(atPath: ProxyConfigurator.engineLogFile),
              let text = String(data: data, encoding: .utf8) else {
            return "(лог пуст)"
        }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: true)
        return lines.suffix(maxLines).joined(separator: "\n")
    }

    // MARK: - Вывод

    private static func verdict(log: (ok: Bool, detail: String),
                                resolver: (ok: Bool, detail: String),
                                proxy: (ok: Bool, detail: String),
                                dns: (ok: Bool, detail: String),
                                tcp: (ok: Bool, detail: String, dnsFail: Bool),
                                viaProxy: (ok: Bool, detail: String),
                                direct: (ok: Bool, detail: String),
                                control: (ok: Bool, detail: String)) -> String {
        if log.detail.contains("СТАРОЙ версии") {
            return "В сети работает движок СТАРОЙ версии (обновление не подхватилось) — "
                + "именно поэтому ничего не меняется. Выключите RU_YOUT (красная кнопка), "
                + "снова включите — движок перезапустится — и повторите проверку."
        }
        if !resolver.ok && log.detail.contains("НЕ активен") {
            return "Приложение работает БЕЗ прав администратора: /etc/resolver не создан, "
                + "DNS-релей и fake-пакеты недоступны — обход не может работать. "
                + "Выключите RU_YOUT и включите снова, ВВЕДЯ ПАРОЛЬ АДМИНИСТРАТОРА "
                + "(нажмите «Ввести пароль» в системном диалоге). Пароль нужен один раз "
                + "на каждое подключение."
        }
        if !proxy.ok {
            return "Движок не слушает прокси-порт — Safari именно поэтому показывает "
                + "«Не может подключиться к прокси-серверу (ошибка 310)». "
                + "Переподключитесь (Выкл → Вкл). Если не помогло — пришлите этот отчёт."
        }
        if !dns.ok {
            return "DNS-резолвер не отвечает: запросы уходят провайдеру и подменяются. "
                + "Переподключитесь; если не поможет — DNS-серверы → «Яндекс», DoH включён, "
                + "и напишите нам этот отчёт."
        }
        if !control.ok {
            return "Даже контрольный сайт недоступен напрямую — проверьте интернет-соединение "
                + "или отключите VPN/антивирус с фильтрацией трафика."
        }
        if tcp.dnsFail {
            return "Системный резолвер macOS не разрешает youtube.com — "
                + "смотрите пункт 2: файла нет или в нём не «nameserver 127.0.0.1». "
                + "Если в пункте 1 «DNS-релей НЕ активен» — переподключитесь, вводя "
                + "пароль администратора. DoH-резолвер при этом работает (пункт 4) — "
                + "это НЕ блокировка по IP."
        }
        if !tcp.ok {
            return "Провайдер блокирует YouTube по IP-адресам (TCP не устанавливается, "
                + "хотя DNS работает). Обход DPI тут не поможет — нужен туннель: "
                + "Cloudflare WARP (бесплатно) или VLESS/Reality на своём VPS."
        }
        if viaProxy.ok {
            return "Обход РАБОТАЕТ: YouTube доступен через прокси RU_YOUT (тест системы, как в Safari). "
                + "Если Яндекс Браузер всё равно не грузит YouTube — дело в браузере: "
                + "1) Настройки → Сеть → отключите «Турбо-режим» и «Защищённый DNS»; "
                + "2) в адресной строке введите chrome://flags → «QUIC» → Disabled; "
                + "3) проверьте, что в настройках прокси браузера стоит «Использовать системные»; "
                + "4) очистите кэш и ServiceWorker (Ctrl+Shift+Del / приватное окно). "
                + "Для проверки откройте YouTube в Safari — если там работает, диагноз подтверждён."
        }
        if direct.ok {
            return "YouTube доступен напрямую, но НЕ через обход — обход反而 мешает. "
                + "Попробуйте стратегию «Мягкая» и пришлите этот отчёт разработчикам."
        }
        var s = "Провайдер убивает TLS-соединения с YouTube по SNI (TCP есть, шифрование сбрасывается). "
        s += "Выберите стратегию «МТС (домашний)» (fake-пакеты) — в пункте 1 должно появиться "
        s += "«fake-сегменты отправляются». Затем «ТСПУ» → «Максимальная» "
        s += "(после каждой — переподключиться). Если fake отправляются, а пробоя нет — "
        s += "фильтр глубокий: остаётся туннель (WARP/VLESS)."
        return s
    }

    // MARK: - DNS-запрос к локальному резолверу

    private static func queryLocalDNS(name: String) -> (ok: Bool, detail: String) {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return (false, "не удалось создать сокет") }
        defer { close(fd) }
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(DNSServer.listenPort).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let query = dnsQuery(name: name, id: 0x4A55)
        let sent = query.withUnsafeBytes { raw -> Int in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, raw.baseAddress, raw.count, 0, $0,
                           socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return (false, "запрос не ушёл") }

        var buf = [UInt8](repeating: 0, count: 2048)
        let n = buf.withUnsafeMutableBytes { raw in
            recv(fd, raw.baseAddress, raw.count, 0)
        }
        guard n > 12 else {
            return (false, "резолвер не ответил за 5 с — DoH-провайдеры недоступны?")
        }
        let rcode = buf[3] & 0x0F
        guard rcode == 0 else { return (false, "DNS-ошибка rcode=\(rcode)") }
        let ips = parseARecords(msg: buf, count: n)
        guard !ips.isEmpty else { return (false, "ответ без адресов") }
        return (true, "\(name) → \(ips.joined(separator: ", "))")
    }

    private static func dnsQuery(name: String, id: UInt16) -> Data {
        var d = Data()
        d.append(UInt8(id >> 8)); d.append(UInt8(id & 0xFF))
        d.append(contentsOf: [0x01, 0x00])          // RD
        d.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in name.split(separator: ".") {
            d.append(UInt8(label.count))
            d.append(contentsOf: label.utf8)
        }
        d.append(0x00)
        d.append(contentsOf: [0x00, 0x01, 0x00, 0x01])   // A IN
        return d
    }

    /// Пропускает имя в DNS-сообщении (метки или указатель), возвращает новый индекс.
    private static func skipName(_ msg: [UInt8], _ i: Int, _ n: Int) -> Int {
        var i = i
        while i < n {
            let len = Int(msg[i])
            if len == 0 { return i + 1 }
            if len & 0xC0 == 0xC0 { return i + 2 }
            i += 1 + len
        }
        return n
    }

    private static func parseARecords(msg: [UInt8], count n: Int) -> [String] {
        guard n > 12 else { return [] }
        let qd = Int(msg[4]) << 8 | Int(msg[5])
        let an = Int(msg[6]) << 8 | Int(msg[7])
        var i = 12
        for _ in 0..<qd {
            i = skipName(msg, i, n)
            i += 4
        }
        var ips: [String] = []
        for _ in 0..<an where i + 12 <= n {
            i = skipName(msg, i, n)
            guard i + 10 <= n else { break }
            let type = Int(msg[i]) << 8 | Int(msg[i + 1])
            let rdlen = Int(msg[i + 8]) << 8 | Int(msg[i + 9])
            i += 10
            if type == 1 && rdlen == 4 && i + 4 <= n {
                ips.append("\(msg[i]).\(msg[i + 1]).\(msg[i + 2]).\(msg[i + 3])")
            }
            i += rdlen
        }
        return ips
    }

    // MARK: - TCP-проверка (устанавливается ли соединение вообще)

    private static func tcpCheck(host: String, port: Int, timeout: TimeInterval) -> (ok: Bool, detail: String, dnsFail: Bool) {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &res)
        guard rc == 0, let first = res else {
            return (false, "системный резолвер не разрешил имя (gai=\(rc))", true)
        }
        defer { freeaddrinfo(res) }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return (false, "не удалось создать сокет", false) }
        defer { close(fd) }
        fcntl(fd, F_SETFL, O_NONBLOCK)
        let cr = connect(fd, first.pointee.ai_addr, first.pointee.ai_addrlen)
        if cr != 0 {
            guard errno == EINPROGRESS else {
                return (false, "connect: \(String(cString: strerror(errno)))", false)
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&pfd, 1, Int32(timeout * 1000))
            guard pr > 0 else { return (false, "таймаут — адрес недоступен (IP заблокирован?)", false) }
            var soError: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len)
            guard soError == 0 else {
                return (false, "соединение сброшено (errno \(soError))", false)
            }
        }
        return (true, "", false)
    }

    // MARK: - HTTPS-проверка

    private static func httpCheck(url: URL, viaProxy port: Int?, timeout: TimeInterval) -> (ok: Bool, detail: String) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        if let port = port {
            cfg.connectionProxyDictionary = [
                kCFNetworkProxiesSOCKSEnable as String: true,
                kCFNetworkProxiesSOCKSProxy as String: "127.0.0.1",
                kCFNetworkProxiesSOCKSPort as String: port,
            ]
        } else {
            cfg.connectionProxyDictionary = [
                kCFNetworkProxiesHTTPEnable as String: false,
                kCFNetworkProxiesHTTPSEnable as String: false,
                kCFNetworkProxiesSOCKSEnable as String: false,
            ]
        }
        let sem = DispatchSemaphore(value: 0)
        var result: (ok: Bool, detail: String) = (false, "нет ответа")
        let task = URLSession(configuration: cfg).dataTask(with: url) { _, resp, err in
            if let err = err {
                result = (false, shortError(err))
            } else if let http = resp as? HTTPURLResponse {
                result = (true, "HTTP \(http.statusCode)")
            } else {
                result = (true, "ответ получен")
            }
            sem.signal()
        }
        task.resume()
        _ = sem.wait(timeout: .now() + timeout + 3)
        return result
    }

    private static func shortError(_ err: Error) -> String {
        let ns = err as NSError
        switch ns.code {
        case NSURLErrorTimedOut:
            return "таймаут"
        case NSURLErrorCannotConnectToHost, NSURLErrorNetworkConnectionLost:
            return "соединение сброшено"
        case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted,
             NSURLErrorServerCertificateHasBadDate, NSURLErrorServerCertificateHasUnknownRoot,
             NSURLErrorClientCertificateRejected, NSURLErrorClientCertificateRequired:
            return "TLS-ошибка (фильтр сбрасывает шифрование?)"
        case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
            return "DNS не нашёл хост"
        default:
            return ns.localizedDescription
        }
    }
}
