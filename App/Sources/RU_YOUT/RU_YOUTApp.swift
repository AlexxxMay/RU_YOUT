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

    func applicationWillTerminate(_ notification: Notification) {
        appState?.shutdownForQuit()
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
