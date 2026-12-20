import SwiftUI
import AppKit

struct ContentView: View {
    @EnvironmentObject var app: AppState
    @State private var showSettings = false

    private let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")

    var body: some View {
        ZStack {
            Color(NSColor.windowBackgroundColor)

            VStack(spacing: 14) {
                header
                Spacer()
                powerButton
                statusBlock
                Spacer()
                footer
            }
            .padding(18)
        }
        .sheet(isPresented: $showSettings) {
            SettingsView(settings: $app.settings)
        }
    }

    // MARK: - Шапка

    private var header: some View {
        HStack(alignment: .center) {
            Text("RU_YOUT")
                .font(.system(size: 15, weight: .semibold))
                .foregroundColor(.secondary)
            Spacer()
            Button(action: {
                showSettings = true
            }) {
                Image(systemName: "gearshape.fill")
                    .font(.system(size: 18))
                    .foregroundColor(.secondary)
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(PlainButtonStyle())
            .help("Настройки")
        }
    }

    // MARK: - Кнопка питания

    private var buttonTitle: String {
        switch app.engineState {
        case .off:
            return "ВКЛЮЧИТЬ"
        case .starting:
            return "ПОДКЛЮЧЕНИЕ…"
        case .on:
            return app.warningMessage == nil ? "ВЫ В СЕТИ" : "ОТКЛЮЧИТЬ"
        }
    }

    private var buttonColor: Color {
        switch app.engineState {
        case .off:
            return Color(red: 0.82, green: 0.16, blue: 0.19)
        case .starting:
            return Color(red: 0.78, green: 0.42, blue: 0.12)
        case .on:
            return app.warningMessage == nil
                ? Color(red: 0.13, green: 0.62, blue: 0.28)
                : Color(red: 0.78, green: 0.42, blue: 0.12)
        }
    }

    private var powerButton: some View {
        Button(action: {
            app.toggle()
        }) {
            Text(buttonTitle)
                .font(.system(size: 26, weight: .bold))
                .foregroundColor(.white)
                .frame(maxWidth: .infinity)
                .frame(height: 100)
                .background(buttonColor)
                .cornerRadius(20)
                .shadow(color: buttonColor.opacity(0.45), radius: 14, x: 0, y: 8)
        }
        .buttonStyle(PlainButtonStyle())
        .disabled(app.engineState == .starting)
        .padding(.horizontal, 10)
    }

    // MARK: - Статус

    private var statusBlock: some View {
        VStack(spacing: 6) {
            Text(app.statusMessage)
                .font(.system(size: 13))
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
            if let warning = app.warningMessage {
                Text(warning)
                    .font(.system(size: 11))
                    .foregroundColor(Color(red: 0.85, green: 0.55, blue: 0.1))
                    .multilineTextAlignment(.center)
            }
            if let error = app.errorMessage {
                Text(error)
                    .font(.system(size: 11))
                    .foregroundColor(Color(red: 0.82, green: 0.16, blue: 0.19))
                    .multilineTextAlignment(.center)
            }
        }
        .frame(minHeight: 40)
        .padding(.horizontal, 12)
    }

    // MARK: - Подвал

    private var footer: some View {
        HStack {
            Text("Версия \(version)")
                .font(.system(size: 10))
                .foregroundColor(.secondary.opacity(0.7))
            Spacer()
            Link("github.com/AlexxxMay/RU_YOUT", destination: URL(string: "https://github.com/AlexxxMay/RU_YOUT")!)
                .font(.system(size: 10))
        }
    }
}
