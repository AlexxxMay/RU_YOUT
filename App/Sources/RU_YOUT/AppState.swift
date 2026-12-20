import Foundation

enum EngineState: Equatable {
    case off
    case starting
    case on
}

/// Состояние приложения: настройки + управление движком и прокси.
final class AppState: ObservableObject {

    @Published var settings: AppSettings {
        didSet { settings.save() }
    }
    @Published var engineState: EngineState = .off
    @Published var statusMessage: String = "Обход DPI выключен"
    @Published var warningMessage: String?
    @Published var errorMessage: String?

    private let engine = EngineController()
    private var proxyConfigured = false

    private enum Keys {
        static let engineWasOn = "engineWasOn"
        static let dnsWasSet = "dnsWasSet"
    }

    init() {
        settings = AppSettings.load()
    }

    /// Вызывается при появлении окна: восстановление после сбоя + автоподключение.
    func onAppear() {
        let wasOn = UserDefaults.standard.bool(forKey: Keys.engineWasOn)
        if wasOn {
            // Прошлый сеанс не был корректно завершён — восстанавливаем настройки сети.
            let restoreDNS = UserDefaults.standard.bool(forKey: Keys.dnsWasSet)
            if ProxyConfigurator.disable(restoreDNS: restoreDNS) {
                UserDefaults.standard.set(false, forKey: Keys.engineWasOn)
                UserDefaults.standard.set(false, forKey: Keys.dnsWasSet)
            } else {
                warningMessage = "Сетевые настройки не были сброшены после прошлого сеанса. Перезапустите приложение и подтвердите системный запрос."
                return
            }
        }
        if settings.autoConnect && engineState == .off {
            start()
        }
    }

    func toggle() {
        switch engineState {
        case .off:
            start()
        case .on:
            stop()
        case .starting:
            break
        }
    }

    // MARK: - Включение

    func start() {
        guard engineState == .off else { return }
        engineState = .starting
        warningMessage = nil
        errorMessage = nil
        statusMessage = "Запуск движка…"
        let settings = self.settings

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            guard let engineURL = Self.locateEngine() else {
                self.finishStart(error: "Движок обхода DPI не найден внутри приложения")
                return
            }

            let args = StrategyCatalog.engineArguments(settings: settings)
            let useDoH = settings.dnsOverHTTPS
                && !ProxyConfigurator.dnsServers(mode: settings.dnsMode).isEmpty

            if settings.configureSystemProxy {
                // Движок запускается от root одним запросом пароля вместе с
                // настройкой сети: права root нужны для fake-пакетов через
                // raw-сокет (их использует стратегия «МТС (домашний)»).
                DispatchQueue.main.async { self.statusMessage = "Настройка сети (прокси, DNS, движок)…" }
                if useDoH, let dohURL = ProxyConfigurator.dohEndpoint(mode: settings.dnsMode) {
                    DNSServer.shared.start(
                        dohURL: dohURL,
                        fallbacks: ProxyConfigurator.dohFallbackEndpoints(mode: settings.dnsMode)
                    )
                }
                let engineCmd = ProxyConfigurator.engineLaunchCommand(engine: engineURL, args: args)
                if let startError = ProxyConfigurator.enable(port: settings.proxyPort, dnsMode: settings.dnsMode,
                                             doh: useDoH, engineCommand: engineCmd) {
                    self.finishStart(error: startError)
                    return
                }
                self.proxyConfigured = true
                let dnsChanged = !ProxyConfigurator.dnsServers(mode: settings.dnsMode).isEmpty
                UserDefaults.standard.set(true, forKey: Keys.engineWasOn)
                UserDefaults.standard.set(dnsChanged, forKey: Keys.dnsWasSet)

                DispatchQueue.main.async { self.statusMessage = "Ожидание запуска прокси…" }
                guard EngineController.waitUntilListening(port: settings.proxyPort, timeout: 10) else {
                    guard self.restoreSystemNetwork() else {
                        DispatchQueue.main.async {
                            self.engineState = .on
                            self.statusMessage = "Отключение не завершено"
                            self.warningMessage = "Прокси не отвечает. Повторите отключение, чтобы восстановить настройки сети."
                        }
                        return
                    }
                    self.finishStart(error: "Движок не открыл порт 127.0.0.1:\(settings.proxyPort)")
                    return
                }
            } else {
                // Без системного прокси движок запускается от пользователя
                // (fake-пакеты в этом режиме недоступны — для них нужен root).
                do {
                    try self.engine.start(engine: engineURL, args: args)
                } catch {
                    self.finishStart(error: "Не удалось запустить движок: \(error.localizedDescription)")
                    return
                }
                DispatchQueue.main.async { self.statusMessage = "Ожидание запуска прокси…" }
                guard EngineController.waitUntilListening(port: settings.proxyPort, timeout: 6) else {
                    self.engine.stop()
                    self.finishStart(error: "Движок не открыл порт 127.0.0.1:\(settings.proxyPort)")
                    return
                }
            }

            DispatchQueue.main.async { self.statusMessage = "Проверка соединения…" }
            let check = Diagnostics.youtubeProxyCheck(port: settings.proxyPort)

            DispatchQueue.main.async {
                self.engineState = .on
                self.statusMessage = check.ok
                    ? "YouTube ответил через прокси · 127.0.0.1:\(settings.proxyPort)"
                    : "Прокси запущен · доступ к YouTube не подтверждён"
                if !check.ok {
                    self.warningMessage = "Прокси запущен, но проверка YouTube не пройдена: \(check.detail). Запустите диагностику в настройках."
                }
            }
        }
    }

    private func finishStart(error: String) {
        DNSServer.shared.stop()
        DispatchQueue.main.async {
            self.engineState = .off
            self.statusMessage = "Обход DPI выключен"
            self.errorMessage = error
        }
    }

    // MARK: - Выключение

    func stop() {
        guard engineState == .on else { return }
        engineState = .starting
        warningMessage = nil
        errorMessage = nil
        statusMessage = "Отключение…"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let restored = self.restoreSystemNetwork()
            if restored {
                self.engine.stop()
                DNSServer.shared.stop()
            }
            DispatchQueue.main.async {
                self.engineState = restored ? .off : .on
                self.statusMessage = restored ? "Обход DPI выключен" : "Отключение не завершено"
                if !restored {
                    self.warningMessage = "Не удалось восстановить настройки сети. Повторите отключение и подтвердите системный запрос."
                }
            }
        }
    }

    private func restoreSystemNetwork() -> Bool {
        guard proxyConfigured else { return true }
        let restoreDNS = UserDefaults.standard.bool(forKey: Keys.dnsWasSet)
        guard ProxyConfigurator.disable(restoreDNS: restoreDNS) else { return false }
        proxyConfigured = false
        UserDefaults.standard.set(false, forKey: Keys.engineWasOn)
        UserDefaults.standard.set(false, forKey: Keys.dnsWasSet)
        return true
    }

    func shutdownForQuit() -> Bool {
        guard engineState != .starting, restoreSystemNetwork() else { return false }
        engine.stop()
        DNSServer.shared.stop()
        return true
    }

    // MARK: - Движок

    static func locateEngine() -> URL? {
        if let env = ProcessInfo.processInfo.environment["RU_YOUT_ENGINE"], !env.isEmpty {
            let url = URL(fileURLWithPath: env)
            if FileManager.default.isExecutableFile(atPath: url.path) {
                return url
            }
        }
        if let bundled = Bundle.main.url(forResource: "byedpi", withExtension: nil, subdirectory: "bin") {
            if FileManager.default.isExecutableFile(atPath: bundled.path) {
                return bundled
            }
        }
        // Запуск из каталога сборки (для разработки)
        if let exe = Bundle.main.executableURL {
            let candidates = [
                exe.deletingLastPathComponent().appendingPathComponent("byedpi"),
                exe.deletingLastPathComponent().appendingPathComponent("engine/byedpi"),
            ]
            for url in candidates {
                if FileManager.default.isExecutableFile(atPath: url.path) {
                    return url
                }
            }
        }
        return nil
    }
}
