import AppKit
import Combine
import Sparkle

/// Checks the GitHub releases feed once a day. A new version appears in the panel instead of interrupting with a window.
@MainActor final class Updates: NSObject, ObservableObject, SPUStandardUserDriverDelegate {
    @Published private(set) var available: String?
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    private lazy var controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: nil, userDriverDelegate: self)

    func start() {
        // Another app could have stored a different address in Lookout's preferences.
        controller.updater.clearFeedURLFromUserDefaults()
        controller.startUpdater()
    }

    /// Also brings up an update that was found in the background.
    func check() {
        NSApp.activate()
        controller.checkForUpdates(nil)
    }

    nonisolated var supportsGentleScheduledUpdateReminders: Bool { true }

    nonisolated func standardUserDriverShouldHandleShowingScheduledUpdate(_ update: SUAppcastItem, andInImmediateFocus immediateFocus: Bool) -> Bool { false }

    // Sparkle calls its user driver delegate on the main thread.
    nonisolated func standardUserDriverWillHandleShowingUpdate(_ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state: SPUUserUpdateState) {
        let found = update.displayVersionString
        MainActor.assumeIsolated { available = found }
    }

    nonisolated func standardUserDriverWillFinishUpdateSession() {
        MainActor.assumeIsolated { available = nil }
    }
}
