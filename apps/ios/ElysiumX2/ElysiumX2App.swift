import SwiftUI

extension Notification.Name {
    static let elysiumOpenExternalURL = Notification.Name("elysiumOpenExternalURL")
}

@main
struct ElysiumX2App: App {
    @Environment(\.scenePhase) private var scenePhase

    init() {
        #if canImport(BackgroundTasks) && canImport(UIKit)
        InAppDnisDaemon.shared.registerBackgroundTasks()
        #endif
        DispatchQueue.global(qos: .userInitiated).async {
            _ = InAppDnisDaemon.shared.start()
        }
    }

    var body: some Scene {
        WindowGroup {
            BrowserView()
                .onOpenURL { url in
                    NotificationCenter.default.post(name: .elysiumOpenExternalURL, object: url.absoluteString)
                }
        }
        .onChange(of: scenePhase) { newPhase in
            #if canImport(BackgroundTasks) && canImport(UIKit)
            if newPhase == .background {
                InAppDnisDaemon.shared.handleEnterBackground()
            } else if newPhase == .active {
                InAppDnisDaemon.shared.endBackgroundKeepAlive()
                if !InAppDnisDaemon.shared.isRunning {
                    DispatchQueue.global(qos: .userInitiated).async {
                        _ = InAppDnisDaemon.shared.start()
                    }
                }
            }
            #endif
        }
    }
}
