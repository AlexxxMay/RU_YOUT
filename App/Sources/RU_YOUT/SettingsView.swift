import SwiftUI
import AppKit

struct SettingsView: View {
    @Binding var settings: AppSettings
    @Environment(\.presentationMode) private var presentationMode

    @State private var showDiagnostics = false
    @State private var diagReport = ""
    @State private var diagRunning = false

    private static let portFormatter: NumberFormatter = {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.minimum = NSNumber(value: 1)
        f.maximum = NSNumber(value: 65535)
        return f
    }()

    private var selectedStrategy: Strategy {
        StrategyCatalog.strategy(id: settings.strategyID)
    }

    var body: some View {
        Group {
            if showDiagnostics {
                diagnosticsPanel
            } else {
                settingsPanel
            }
        }
        .frame(width: 388, height: 460)
    }

    private var settingsPanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Настройки")
                    .font(.system(size: 16, weight: .semibold))
                Spacer()
                Button("Готово") {
                    presentationMode.wrappedValue.dismiss()
                }
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    strategySection
                    Divider()
                    connectionSection
                    Divider()
                    argsSection
                    Divider()
                    infoSection
                }
            }
        }
        .padding(16)
    }

    // MARK: - Стратегия

    private var strategySection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Стратегия обхода DPI")
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(.secondary)

            Picker("", selection: $settings.strategyID) {
                ForEach(StrategyCatalog.all) { strategy in
                    Text(strategy.title).tag(strategy.id)
                }
            }
            .labelsHidden()

            Text(selectedStrategy.subtitle)
                .font(.system(size: 11))
                .foregroundColor(.secondary.opacity(0.8))
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Соединение

    private var connectionSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Соединение")
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(.secondary)

            HStack {
                Text("Порт прокси")
                    .font(.system(size: 13))
                Spacer()
                TextField("", value: $settings.proxyPort, formatter: Self.portFormatter)
                    .frame(width: 80)
                    .multilineTextAlignment(.trailing)
            }

            Toggle(isOn: $settings.configureSystemProxy) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Настраивать системный прокси")
                        .font(.system(size: 13))
                    Text("Потребуется пароль администратора")
                        .font(.system(size: 10))
                        .foregroundColor(.secondary.opacity(0.8))
                }
            }

            Toggle(isOn: $settings.ipv4Only) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Только IPv4")
                        .font(.system(size: 13))
                    Text("Часто помогает, когда видео не грузятся по IPv6")
                        .font(.system(size: 10))
                        .foregroundColor(.secondary.opacity(0.8))
                }
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text("DNS-серверы")
                        .font(.system(size: 13))
                    Spacer()
                    Picker("", selection: $settings.dnsMode) {
                        Text("Не менять").tag("off")
                        Text("Cloudflare 1.1.1.1").tag("cloudflare")
                        Text("Google 8.8.8.8").tag("google")
                        Text("Яндекс 77.88.8.8").tag("yandex")
                    }
                    .labelsHidden()
                    .frame(width: 190)
                }
                Text("Помогает, если провайдер подменяет адреса серверов видео")
                    .font(.system(size: 10))
                    .foregroundColor(.secondary.opacity(0.8))
            }

            if settings.dnsMode != "off" {
                Toggle(isOn: $settings.dnsOverHTTPS) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("DNS over HTTPS (защита от подмены)")
                            .font(.system(size: 13))
                        Text("Запросы идут по HTTPS — провайдер не подменит адреса. Помогает на домашнем интернете (МТС, Ростелеком)")
                            .font(.system(size: 10))
                            .foregroundColor(.secondary.opacity(0.8))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            Toggle(isOn: $settings.autoConnect) {
                Text("Автоматически подключаться при запуске")
                    .font(.system(size: 13))
            }

            Toggle(isOn: $settings.launchAtLogin) {
                Text("Запускать RU_YOUT при входе в macOS")
                    .font(.system(size: 13))
            }
            .onChange(of: settings.launchAtLogin) { newValue in
                LaunchAtLogin.setEnabled(newValue)
            }
        }
    }

    // MARK: - Аргументы движка

    private var argsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Аргументы движка (ВНУТРЕННЕЕ)")
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(.secondary)

            TextEditor(text: $settings.customArgs)
                .font(.system(size: 11, design: .monospaced))
                .frame(height: 72)
                .border(Color.secondary.opacity(0.35))

            Text("Изменение аргументов переключает стратегию на «Пользовательская». Значения с пробелами указывайте в кавычках: --hosts ':youtube.com googlevideo.com'.")
                .font(.system(size: 10))
                .foregroundColor(.secondary.opacity(0.8))
                .fixedSize(horizontal: false, vertical: true)
        }
        .onChange(of: settings.customArgs) { newValue in
            // «Пользовательская» — только при реальной правке аргументов.
            // Обновление поля при выборе пресета (args == args пресета)
            // правкой не считается — иначе выбор стратегии сразу превращался
            // в «Пользовательскую».
            if settings.strategyID != "custom",
               newValue != StrategyCatalog.strategy(id: settings.strategyID).args {
                settings.strategyID = "custom"
            }
        }
        .onChange(of: settings.strategyID) { newID in
            if newID != "custom" {
                settings.customArgs = StrategyCatalog.strategy(id: newID).args
            }
        }
    }

    // MARK: - Информация

    private var infoSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("RU_YOUT \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")")
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(.secondary)
            Text("Обход глубокой инспекции пакетов (DPI). Движок: ByeDPI (MIT), адаптирован для macOS.")
                .font(.system(size: 10))
                .foregroundColor(.secondary.opacity(0.8))
                .fixedSize(horizontal: false, vertical: true)
            Link("github.com/AlexxxMay/RU_YOUT", destination: URL(string: "https://github.com/AlexxxMay/RU_YOUT")!)
                .font(.system(size: 10))
            Button("Диагностика соединения…") {
                showDiagnostics = true
            }
            .font(.system(size: 11))
        }
    }

    // MARK: - Диагностика (панель внутри окна настроек)

    private var diagnosticsPanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button("← Настройки") {
                    showDiagnostics = false
                }
                .font(.system(size: 11))
                Spacer()
                Button("Готово") {
                    presentationMode.wrappedValue.dismiss()
                }
            }

            Text("Диагностика соединения")
                .font(.system(size: 14, weight: .semibold))
            Text("Проверяет DNS, движок обхода и соединение с YouTube — напрямую и через прокси. Результат приложите к обращению.")
                .font(.system(size: 10))
                .foregroundColor(.secondary.opacity(0.9))
                .fixedSize(horizontal: false, vertical: true)

            ScrollView {
                Text(diagReport.isEmpty ? "Нажмите «Запустить проверку»." : diagReport)
                    .font(.system(size: 10, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
            }
            .background(Color(NSColor.textBackgroundColor))
            .border(Color.secondary.opacity(0.35))

            HStack {
                Button("Запустить проверку") {
                    diagRunning = true
                    diagReport = "Проверка…"
                    Diagnostics.run(proxyPort: settings.proxyPort,
                                    strategy: StrategyCatalog.strategy(id: settings.strategyID).title) { text in
                        diagReport = text
                        diagRunning = false
                    }
                }
                .disabled(diagRunning)
                Spacer()
                Button("Скопировать") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(DiagnosticText.forClipboard(diagReport), forType: .string)
                }
                .disabled(diagRunning || diagReport.isEmpty)
            }
        }
        .padding(16)
    }
}
