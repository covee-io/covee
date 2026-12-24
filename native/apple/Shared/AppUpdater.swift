import Foundation
import Combine

#if os(macOS)
import AppKit
import Sparkle

/// Check for Updates… on the Mac: Sparkle downloads the newest release, checks
/// its EdDSA signature against the key in Info.plist, installs it over this app
/// and relaunches. Nobody has to fetch a disk image and drag an app again.
///
/// The feed is the `appcast.xml` asset of the newest GitHub release, so the
/// address never changes and the release pipeline only has to sign that file.
@MainActor final class AppUpdater: NSObject, ObservableObject {
    static let shared = AppUpdater()

    /// Sparkle's own state, mirrored for SwiftUI. The controller must outlive
    /// every view that watches it, hence the singleton.
    @Published private(set) var canCheck = false
    @Published var automaticallyChecks = false {
        didSet {
            guard !applying, automaticallyChecks != oldValue else { return }
            updater.automaticallyChecksForUpdates = automaticallyChecks
        }
    }
    @Published private(set) var lastCheck: Date?

    private var applying = false
    private var observations: [NSKeyValueObservation] = []
    private let controller: SPUStandardUpdaterController
    private var updater: SPUUpdater { controller.updater }

    var currentVersion: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0" }
    var currentBuild: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0" }

    private override init() {
        // startingUpdater: true honours the schedule the person chose; the first
        // check only happens because Info.plist enables it or they turned it on.
        controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
        super.init()
        automaticallyChecks = updater.automaticallyChecksForUpdates
        canCheck = updater.canCheckForUpdates
        lastCheck = updater.lastUpdateCheckDate
        observations = [
            updater.observe(\.canCheckForUpdates, options: [.new]) { [weak self] _, change in
                let value = change.newValue ?? false
                Task { @MainActor in self?.canCheck = value }
            },
            updater.observe(\.automaticallyChecksForUpdates, options: [.new]) { [weak self] _, change in
                let value = change.newValue ?? false
                Task { @MainActor in self?.applyAutomaticChecks(value) }
            },
            updater.observe(\.lastUpdateCheckDate, options: [.new]) { [weak self] _, change in
                let value = change.newValue ?? nil
                Task { @MainActor in self?.lastCheck = value }
            },
        ]
    }

    /// Sparkle changed the setting itself (the person answered its opt-in
    /// prompt, or turned it on in Sparkle's own window).
    private func applyAutomaticChecks(_ value: Bool) {
        applying = true
        automaticallyChecks = value
        applying = false
    }

    func check() {
        guard canCheck else { return }
        // From the menu bar Covee may have no window; Sparkle's panels need the
        // app in front to be seen.
        NSApp.activate()
        controller.checkForUpdates(nil)
    }
}
#endif