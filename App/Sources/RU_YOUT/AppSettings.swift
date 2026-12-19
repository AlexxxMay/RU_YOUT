import Foundation

/// Настройки приложения, хранимые в UserDefaults.
struct AppSettings: Equatable {
    var strategyID: String = "auto"
    var customArgs: String = ""
    var proxyPort: Int = 2080
    var configureSystemProxy: Bool = true
    var launchAtLogin: Bool = false
    var autoConnect: Bool = false
    /// DNS-серверы: "off" (не менять), "cloudflare", "google", "yandex".
    var dnsMode: String = "cloudflare"
    /// DNS over HTTPS: запросы к DNS идут по HTTPS — провайдер не может
    /// подменить ответы (лечит «нет подключения к интернету» на МТС/Ростелеком).
    var dnsOverHTTPS: Bool = true
    /// Принудительно IPv4 (для движка: --no-ipv6).
    var ipv4Only: Bool = true

    static func load() -> AppSettings {
        let d = UserDefaults.standard
        var s = AppSettings()
        if let id = d.string(forKey: Keys.strategyID), !id.isEmpty {
            s.strategyID = id
        }
        if let args = d.string(forKey: Keys.customArgs) {
            s.customArgs = args
        }
        let port = d.integer(forKey: Keys.proxyPort)
        if port > 0 && port < 65536 {
            s.proxyPort = port
        }
        if d.object(forKey: Keys.configureSystemProxy) != nil {
            s.configureSystemProxy = d.bool(forKey: Keys.configureSystemProxy)
        }
        s.launchAtLogin = d.bool(forKey: Keys.launchAtLogin)
        s.autoConnect = d.bool(forKey: Keys.autoConnect)
        if let dns = d.string(forKey: Keys.dnsMode), !dns.isEmpty {
            s.dnsMode = dns
        }
        if d.object(forKey: Keys.dnsOverHTTPS) != nil {
            s.dnsOverHTTPS = d.bool(forKey: Keys.dnsOverHTTPS)
        }
        if d.object(forKey: Keys.ipv4Only) != nil {
            s.ipv4Only = d.bool(forKey: Keys.ipv4Only)
        }
        return s
    }

    func save() {
        let d = UserDefaults.standard
        d.set(strategyID, forKey: Keys.strategyID)
        d.set(customArgs, forKey: Keys.customArgs)
        d.set(proxyPort, forKey: Keys.proxyPort)
        d.set(configureSystemProxy, forKey: Keys.configureSystemProxy)
        d.set(launchAtLogin, forKey: Keys.launchAtLogin)
        d.set(autoConnect, forKey: Keys.autoConnect)
        d.set(dnsMode, forKey: Keys.dnsMode)
        d.set(dnsOverHTTPS, forKey: Keys.dnsOverHTTPS)
        d.set(ipv4Only, forKey: Keys.ipv4Only)
    }

    private enum Keys {
        static let strategyID = "strategyID"
        static let customArgs = "customArgs"
        static let proxyPort = "proxyPort"
        static let configureSystemProxy = "configureSystemProxy"
        static let launchAtLogin = "launchAtLogin"
        static let autoConnect = "autoConnect"
        static let dnsMode = "dnsMode"
        static let dnsOverHTTPS = "dnsOverHTTPS"
        static let ipv4Only = "ipv4Only"
    }
}
