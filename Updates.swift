import AppKit
import Combine
import Sparkle

/// Checks the GitHub releases feed once a day. A new version appears in the panel instead of interrupting with a window.
@MainActor final class Updates: NSObject, ObservableObject, SPUStandardUserDriverDelegate {
    @Published private(set) var available: String?
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    private lazy var driver = UpdateDriver(hostBundle: .main, delegate: self)
    private lazy var updater = SPUUpdater(hostBundle: .main, applicationBundle: .main, userDriver: driver, delegate: nil)
    private var comparing = false

    func start() {
        driver.resumed = { [weak self] offer, show in self?.replace(offer, otherwise: show) }
        // Another app could have stored a different address in Lookout's preferences.
        updater.clearFeedURLFromUserDefaults()
        do { try updater.start() } catch { NSLog("Updates can't start: %@", error.localizedDescription) }
    }

    /// Also brings up an update that was found or downloaded earlier, unless there is a newer one by now.
    func check() {
        NSApp.activate()
        guard let offer = driver.offer else { return updater.checkForUpdates() }
        replace(offer) { [updater] in updater.checkForUpdates() }
    }

    /// Sparkle keeps offering an update it has already found without looking at the feed again.
    private func replace(_ offer: UpdateDriver.Offer, otherwise show: @escaping () -> Void) {
        guard !comparing else { return }
        comparing = true
        Task {
            defer { comparing = false }
            let latest = await Self.latestBuild()
            // The offer may have been answered in the meantime.
            guard driver.offer?.id == offer.id else { return }
            guard let latest, SUStandardVersionComparator.default.compareVersion(offer.build, toVersion: latest) == .orderedAscending else {
                return show()
            }
            offer.discard()
            // Sparkle would pick up the old installer again if it hasn't quit yet.
            for _ in 0..<20 {
                try? await Task.sleep(for: .seconds(offer.installing ? 1 : 0.2))
                if !updater.sessionInProgress { return updater.checkForUpdates() }
            }
        }
    }

    /// Only decides whether to check again. Sparkle then verifies the feed and the update itself.
    private static func latestBuild() async -> String? {
        guard let address = Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") as? String, let url = URL(string: address) else { return nil }
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 5)
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200, let feed = try? XMLDocument(data: data),
              let builds = try? feed.nodes(forXPath: "/rss/channel/item/*[name()='sparkle:version']") else { return nil }
        return builds.compactMap(\.stringValue).max { SUStandardVersionComparator.default.compareVersion($0, toVersion: $1) == .orderedAscending }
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

/// Sparkle's standard windows, but remembers the update waiting for an answer so that a newer one can replace it.
@MainActor final class UpdateDriver: SPUStandardUserDriver {
    struct Offer {
        let id = UUID()
        let build: String
        var installing = false
        let discard: () -> Void
    }
    private(set) var offer: Offer?
    /// Decides whether an update downloaded earlier is still worth showing.
    var resumed: ((Offer, @escaping () -> Void) -> Void)?
    private var build = ""

    override func showUpdateFound(with item: SUAppcastItem, state: SPUUserUpdateState, reply: @escaping (SPUUserUpdateChoice) -> Void) {
        build = item.versionString
        let answer: (SPUUserUpdateChoice) -> Void = { [weak self] choice in
            self?.offer = nil
            reply(choice)
        }
        // Skipping also deletes the download. The next check by the user clears the skipped version.
        let found = Offer(build: build, installing: state.stage == .installing) { answer(state.stage == .notDownloaded ? .dismiss : .skip) }
        offer = found
        let show = { super.showUpdateFound(with: item, state: state, reply: answer) }
        if state.userInitiated, state.stage != .notDownloaded, let resumed { resumed(found, show) } else { show() }
    }

    override func showReady(toInstallAndRelaunch reply: @escaping (SPUUserUpdateChoice) -> Void) {
        let answer: (SPUUserUpdateChoice) -> Void = { [weak self] choice in
            self?.offer = nil
            reply(choice)
        }
        offer = Offer(build: build, installing: true) { answer(.skip) }
        super.showReady(toInstallAndRelaunch: answer)
    }

    override func dismissUpdateInstallation() {
        offer = nil
        super.dismissUpdateInstallation()
    }
}
