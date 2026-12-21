import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    static weak var shared: AppDelegate?
    weak var appState: AppState?

    override init() {
        super.init()
        AppDelegate.shared = self
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard appState?.shutdownForQuit() != false else {
            let alert = NSAlert()
            alert.messageText = "RU_YOUT пока не может завершить работу"
            alert.informativeText = "Дождитесь завершения операции или отключите прокси с подтверждением системного запроса, затем снова выйдите из приложения."
            alert.runModal()
            return .terminateCancel
        }
        return .terminateNow
    }
}

@main
struct RU_YOUTApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var appState = AppState()

    var body: some Scene {
        WindowGroup("RU_YOUT") {
            ContentView()
                .environmentObject(appState)
                .frame(width: 420, height: 340)
                .fixedSize()
                .onAppear {
                    AppDelegate.shared?.appState = appState
                    configureWindow()
                    appState.onAppear()
                }
        }
    }

    private func configureWindow() {
        DispatchQueue.main.async {
            guard let window = NSApp.windows.first else { return }
            window.styleMask.remove(.resizable)
            window.setContentSize(NSSize(width: 420, height: 340))
            window.title = "RU_YOUT"
            window.center()
        }
    }
}
