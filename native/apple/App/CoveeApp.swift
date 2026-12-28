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
                .frame(minWidth: 880, minHeight: 620)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1140, height: 740)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { AppUpdater.shared.check() }
                    .disabled(!AppUpdater.shared.canCheck)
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
    // Actions go to the controller; the drawing comes only from the menu's
    // snapshot, so a status poll that changes nothing the menu shows never
    // rebuilds these lists.
    let controller: TunnelController
    @ObservedObject private var menu: MenuModel
    @ObservedObject var navigation: ClientNavigation

    init(controller: TunnelController, navigation: ClientNavigation) {
        self.controller = controller
        self.menu = controller.menu
        self.navigation = navigation
    }
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openURL) private var openURL
    @State private var startsAtLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        let state = menu.snapshot
        Text(state.title)
        if state.connections.isEmpty {
            if let host = state.hostHint {
                Text(host).foregroundStyle(.secondary)
            }
        } else {
            ForEach(state.connections, id: \.controlURL) { connection in
                Text(state.connections.count > 1 ? "\(connection.host): \(connection.title)" : connection.host)
                    .foregroundStyle(.secondary)
            }
        }
        if state.connected {
            Divider()
            ForEach(state.thisDevice, id: \.controlURL) { device in
                Button(state.plural ? "This device on \(device.host): \(device.name)" : "This device: \(device.name)") { copy(device.ip) }
                if let ip = device.ip {
                    Button("\(ip)  (click to copy)") { copy(ip) }
                }
            }
        }
        Divider()
        if state.active {
            Button(state.connections.count > 1 ? "Disconnect from all" : "Disconnect") { Task { await controller.disconnect() } }.disabled(state.busy)
        } else {
            Button("Connect") {
                if (try? controller.configuration.validated()) == nil { show() }
                else { Task { await controller.reconnect() } }
            }.disabled(state.busy)
        }
        // Each network is on or off by itself; several can be on at once.
        if !state.networks.isEmpty {
            Menu("Networks") {
                ForEach(state.networks, id: \.controlURL) { network in
                    Toggle(network.host, isOn: Binding(get: { network.on }, set: { on in
                        Task {
                            if on {
                                if let saved = controller.listedNetworks.first(where: { $0.controlURL == network.controlURL }) {
                                    await controller.connect(to: saved)
                                }
                            } else { await controller.leave(network.controlURL) }
                        }
                    }))
                }
            }.disabled(state.busy)
        }
        Button("Add network…") {
            navigation.addingNetwork = true
            show()
        }.disabled(state.busy)
        ForEach(state.signIns, id: \.controlURL) { signIn in
            Button(state.connections.count > 1 ? "Complete sign in to \(signIn.host)…" : "Complete sign in…") { openURL(signIn.url) }
        }
        ForEach(state.manage, id: \.controlURL) { manage in
            Button(state.plural ? "Manage \(manage.host)…" : "Manage network…") { openURL(manage.url) }
        }
        if state.connected {
            Menu("Devices") {
                if state.noDevices {
                    Text("No other devices you can reach")
                }
                ForEach(state.deviceGroups, id: \.controlURL) { group in
                    // Each network's devices under its name, when there are several.
                    if let host = group.host {
                        Menu(host) { devices(group.devices) }
                    } else {
                        devices(group.devices)
                    }
                }
            }
            Menu("Exit node") {
                Picker("Exit node", selection: exitNodeSelection) {
                    Text("None").tag("")
                    ForEach(state.exitChoices, id: \.id) { choice in
                        Text(choice.online ? choice.label : "\(choice.label) (offline)").tag(choice.id)
                    }
                }.pickerStyle(.inline).labelsHidden().disabled(state.offeringExitNode)
                if state.exitChoices.isEmpty {
                    Text(state.plural ? "No device in your networks offers one" : "No device in this network offers one")
                }
                Divider()
                Toggle("Allow local network access", isOn: Binding(get: { state.exitInUse?.allowLAN ?? false }, set: { allow in
                    guard let inUse = state.exitInUse else { return }
                    let running = controller.connections.running
                    guard let current = running.exitNodeInUse else { return }
                    Task { await controller.setExitNode(id: current.id, allowLAN: allow, network: inUse.controlURL) }
                })).disabled(state.exitInUse == nil)
                ForEach(state.exitOffers, id: \.controlURL) { offer in
                    Divider()
                    Toggle(state.plural ? "Offer this Mac as an exit node on \(offer.host)" : "Offer this Mac as an exit node",
                           isOn: Binding(get: { offer.offering }, set: { on in
                        Task { await controller.setOfferExitNode(on, network: offer.controlURL) }
                    })).disabled(offer.disabled)
                    if offer.offering {
                        Text(offer.serving ? "Approved: other devices can use this Mac" : "Waiting for approval in the admin console")
                    }
                }
            }.disabled(state.changingExitNode)
        }
        Toggle("Use the network’s gateway", isOn: Binding(get: { state.gateway }, set: { accept in
            Task { await controller.setAcceptRoutes(accept) }
        })).disabled(state.changingExitNode)
        Divider()
        Toggle("Start at login", isOn: Binding(get: { startsAtLogin }, set: { setStartsAtLogin($0) }))
        Button("Open Covee") { show() }
        Button("Check for Updates…") { AppUpdater.shared.check() }
            .disabled(!AppUpdater.shared.canCheck)
        Divider()
        Button("Quit Covee") { NSApplication.shared.terminate(nil) }
    }

    /// One network's devices, by name, each with what can be opened on it.
    @ViewBuilder private func devices(_ lines: [MenuSnapshot.DeviceLine]) -> some View {
        ForEach(lines, id: \.target.id) { line in
            let target = line.target
            Menu(line.label) {
                if target.canBeReached {
                    Button("Open Terminal") {
                        openWindow(id: "terminal", value: target)
                        NSApplication.shared.activate()
                    }.disabled(!line.online)
                    Button("Share Screen") {
                        if let url = URL(string: "vnc://" + target.address) { NSWorkspace.shared.open(url) }
                    }.disabled(!line.online)
                    Divider()
                }
                Button("Copy Address") { copy(target.address) }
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
