import SwiftUI
#if os(macOS)
import AppKit
import ServiceManagement
#endif

@main
struct CoveeApp: App {
    @StateObject private var controller = TunnelController()
    @StateObject private var navigation = ClientNavigation()
    #if os(macOS)
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    #endif

    var body: some Scene {
        #if os(macOS)
        // One window: opening Covee again brings it forward.
        Window("Covee", id: "main") {
            ClientRootView(controller: controller, navigation: navigation)
                .frame(minWidth: 760, minHeight: 600)
        }
        .defaultSize(width: 900, height: 680)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { UpdateChecker.shared.check() }
            }
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .appSettings) { SettingsCommand(navigation: navigation) }
        }
        MenuBarExtra {
            MenuStatusView(controller: controller, navigation: navigation)
        } label: {
            // The Covee mark, full when connected and faded otherwise (template images follow the menu bar's colour).
            Image(controller.connected ? "MenuBarOn" : "MenuBarOff")
                .renderingMode(.template)
                .accessibilityLabel("Covee: \(controller.statusTitle)")
        }
        WindowGroup("Terminal", id: "terminal", for: RemoteTarget.self) { $target in
            if let target {
                TerminalWindow(target: target, localName: controller.configuration.hostname)
            }
        }
        .defaultSize(width: 820, height: 520)
        #else
        WindowGroup {
            ClientRootView(controller: controller, navigation: navigation)
        }
        #endif
    }
}

#if os(macOS)
/// Covee keeps running in the menu bar after its window closes. It starts as a menu bar app
/// (`LSUIElement`), is in the Dock and the app switcher while one of its windows is open, and leaves
/// them when the last one closes.
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var observers: [NSObjectProtocol] = []

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // The Mac keeps listening for its iPhone between uses, even while it
        // lives only in the menu bar.
        ControlHost.shared.restore()
        let center = NotificationCenter.default
        for name in [NSWindow.didBecomeKeyNotification, NSWindow.didDeminiaturizeNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { AppDelegate.updateActivationPolicy(closing: nil) }
            })
        }
        observers.append(center.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { note in
            let closing = note.object as? NSWindow
            MainActor.assumeIsolated { AppDelegate.updateActivationPolicy(closing: closing) }
        })
        Self.updateActivationPolicy(closing: nil)
    }

    /// Windows people open: titled ones, not the menu bar's or an alert's panel.
    @MainActor private static func updateActivationPolicy(closing: NSWindow?) {
        let open = NSApp.windows.contains { window in
            window !== closing && !(window is NSPanel) && window.styleMask.contains(.titled)
                && (window.isVisible || window.isMiniaturized)
        }
        let policy: NSApplication.ActivationPolicy = open ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        NSApp.setActivationPolicy(policy)
        // Becoming a regular app does not bring up its menu bar until it is activated again.
        if open { NSApp.activate() }
    }
}

/// Check for Updates…: compares this app with the newest Covee release on GitHub and offers its disk image.
@MainActor final class UpdateChecker {
    static let shared = UpdateChecker()
    private var checking = false

    func check() {
        guard !checking else { return }
        checking = true
        let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        Task {
            defer { checking = false }
            do {
                show(try await AppUpdateResult.check(current: current))
            } catch {
                alert("Covee could not check for updates", error.localizedDescription, buttons: ["OK"])
            }
        }
    }

    private func show(_ result: AppUpdateResult) {
        switch result {
        case .upToDate(let current):
            alert("Covee is up to date", "Version \(current) is the newest release.", buttons: ["OK"])
        case .available(let release, let current):
            let answer = alert("Covee \(release.version) is available",
                               "You have version \(current). Download the new disk image, quit Covee and drag the new app into Applications."
                                + " If you installed Covee with Homebrew, run brew upgrade --cask covee instead.",
                               buttons: ["Download", "Release Notes", "Later"])
            switch answer {
            case .alertFirstButtonReturn: NSWorkspace.shared.open(release.downloadURL ?? release.pageURL)
            case .alertSecondButtonReturn: NSWorkspace.shared.open(release.pageURL)
            default: break
            }
        }
    }

    @discardableResult
    private func alert(_ title: String, _ message: String, buttons: [String]) -> NSApplication.ModalResponse {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        buttons.forEach { alert.addButton(withTitle: $0) }
        // From the menu bar Covee may have no window, so bring the alert to the front.
        NSApp.activate()
        return alert.runModal()
    }
}

/// Settings… opens the Settings page of the one window.
private struct SettingsCommand: View {
    @ObservedObject var navigation: ClientNavigation
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Settings…") {
            navigation.page = .settings
            openWindow(id: "main")
            NSApplication.shared.activate()
        }.keyboardShortcut(",", modifiers: .command)
    }
}

/// The menu under the Covee mark in the menu bar, like Tailscale's.
private struct MenuStatusView: View {
    @ObservedObject var controller: TunnelController
    @ObservedObject var navigation: ClientNavigation
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openURL) private var openURL
    @State private var startsAtLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        let connections = controller.connections
        let running = connections.running
        Text(controller.statusTitle)
        if connections.isEmpty {
            if let host = URL(string: controller.configuration.controlURL)?.host(), !host.isEmpty {
                Text(host).foregroundStyle(.secondary)
            }
        } else {
            ForEach(connections) { connection in
                Text(connections.count > 1 ? "\(connection.host): \(controller.statusTitle(of: connection.controlURL))" : connection.host)
                    .foregroundStyle(.secondary)
            }
        }
        if controller.connected {
            Divider()
            ForEach(running) { connection in
                let name = controller.hostname(on: connection.controlURL)
                Button(running.count > 1 ? "This device on \(connection.host): \(name)" : "This device: \(name)") { copy(connection.status.ips.first) }
                if let ip = connection.status.ips.first {
                    Button("\(ip)  (click to copy)") { copy(ip) }
                }
            }
        }
        Divider()
        if controller.active {
            Button(connections.count > 1 ? "Disconnect from all" : "Disconnect") { Task { await controller.disconnect() } }.disabled(controller.isBusy)
        } else {
            Button("Connect") {
                if (try? controller.configuration.validated()) == nil { show() }
                else { Task { await controller.reconnect() } }
            }.disabled(controller.isBusy)
        }
        // Each network is on or off by itself; several can be on at once.
        let networks = controller.listedNetworks
        if !networks.isEmpty {
            Menu("Networks") {
                ForEach(networks) { network in
                    Toggle(network.host, isOn: Binding(get: { controller.carries(network.controlURL) }, set: { on in
                        Task {
                            if on { await controller.connect(to: network) } else { await controller.leave(network.controlURL) }
                        }
                    }))
                }
            }.disabled(controller.isBusy)
        }
        Button("Add network…") {
            navigation.addingNetwork = true
            show()
        }.disabled(controller.isBusy)
        ForEach(controller.signIns) { signIn in
            Button(connections.count > 1 ? "Complete sign in to \(signIn.network.host)…" : "Complete sign in…") { openURL(signIn.url) }
        }
        ForEach(running) { connection in
            if let console = connection.status.consoleURL {
                Button(running.count > 1 ? "Manage \(connection.host)…" : "Manage network…") { openURL(console) }
            }
        }
        if controller.connected {
            Menu("Devices") {
                if running.allSatisfy({ $0.status.peers.isEmpty }) {
                    Text("No other devices you can reach")
                }
                ForEach(running) { connection in
                    // Each network's devices under its name, when there are several.
                    if running.count > 1 {
                        Menu(connection.host) { devices(connection) }
                    } else {
                        devices(connection)
                    }
                }
            }
            Menu("Exit node") {
                let inUse = running.exitNodeInUse
                let choices = running.exitNodeChoices
                Picker("Exit node", selection: exitNodeSelection) {
                    Text("None").tag("")
                    ForEach(choices) { choice in
                        Text(choice.peer.online ? choice.label : "\(choice.label) (offline)").tag(choice.id)
                    }
                }.pickerStyle(.inline).labelsHidden().disabled(running.offeringExitNode)
                if choices.isEmpty {
                    Text(running.count > 1 ? "No device in your networks offers one" : "No device in this network offers one")
                }
                Divider()
                Toggle("Allow local network access", isOn: Binding(get: { inUse?.network.status.allowsLANWithExitNode ?? false }, set: { allow in
                    guard let inUse else { return }
                    Task { await controller.setExitNode(id: inUse.id, allowLAN: allow, network: inUse.network.controlURL) }
                })).disabled(inUse == nil)
                ForEach(running) { connection in
                    Divider()
                    Toggle(running.count > 1 ? "Offer this Mac as an exit node on \(connection.host)" : "Offer this Mac as an exit node",
                           isOn: Binding(get: { connection.status.isOfferingExitNode }, set: { offer in
                        Task { await controller.setOfferExitNode(offer, network: connection.controlURL) }
                    })).disabled(inUse != nil && !connection.status.isOfferingExitNode)
                    if connection.status.isOfferingExitNode {
                        Text(connection.status.isServingAsExitNode ? "Approved: other devices can use this Mac" : "Waiting for approval in the admin console")
                    }
                }
            }.disabled(controller.changingExitNode)
        }
        Toggle("Use the network’s gateway", isOn: Binding(get: { controller.usesGatewayRoutes }, set: { accept in
            Task { await controller.setAcceptRoutes(accept) }
        })).disabled(controller.changingExitNode)
        Divider()
        Toggle("Start at login", isOn: Binding(get: { startsAtLogin }, set: { setStartsAtLogin($0) }))
        Button("Open Covee") { show() }
        Button("Check for Updates…") { UpdateChecker.shared.check() }
        Divider()
        Button("Quit Covee") { NSApplication.shared.terminate(nil) }
    }

    /// One network's devices, by name, each with what can be opened on it.
    @ViewBuilder private func devices(_ connection: NetworkConnection) -> some View {
        ForEach(connection.status.peers.sorted { $0.displayName < $1.displayName }) { peer in
            let target = RemoteTarget(peer: peer, network: connection.controlURL)
            Menu("\(peer.online ? "●" : "○")  \(peer.displayName)  \(peer.ips.first ?? "")") {
                if target.canBeReached {
                    Button("Open Terminal") {
                        openWindow(id: "terminal", value: target)
                        NSApplication.shared.activate()
                    }.disabled(!peer.online)
                    Button("Share Screen") {
                        if let url = URL(string: "vnc://" + target.address) { NSWorkspace.shared.open(url) }
                    }.disabled(!peer.online)
                    Divider()
                }
                Button("Copy Address") { copy(peer.ips.first) }
            }
        }
    }

    private func show() {
        openWindow(id: "main")
        NSApplication.shared.activate()
    }

    private func copy(_ text: String?) {
        guard let text, !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private var exitNodeSelection: Binding<String> {
        Binding(get: {
            controller.connections.exitNodeInUse.map { ExitNodeChoice.id(network: $0.network.controlURL, peer: $0.id) } ?? ""
        }, set: { id in
            let running = controller.connections.running
            let inUse = running.exitNodeInUse
            let allowLAN = inUse?.network.status.allowsLANWithExitNode ?? false
            if let choice = running.exitNodeChoices.first(where: { $0.id == id }) {
                Task { await controller.setExitNode(id: choice.peer.id, allowLAN: allowLAN, network: choice.network) }
            } else if let inUse {
                Task { await controller.setExitNode(id: nil, allowLAN: allowLAN, network: inUse.network.controlURL) }
            }
        })
    }

    private func setStartsAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            // macOS may ask for approval in System Settings > General > Login Items; reflect the real state.
        }
        startsAtLogin = SMAppService.mainApp.status == .enabled
    }
}
#endif
