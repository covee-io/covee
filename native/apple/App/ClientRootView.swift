import SwiftUI

enum ClientPage: String, CaseIterable, Identifiable {
    case network = "Network", devices = "Devices", settings = "Settings"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .network: return "network"
        case .devices: return "desktopcomputer"
        case .settings: return "gearshape"
        }
    }
}

/// What the app's window shows, so the menu bar and menus can change it.
@MainActor final class ClientNavigation: ObservableObject {
    @Published var page: ClientPage? = .network
    @Published var addingNetwork = false
}

struct ClientRootView: View {
    @ObservedObject var controller: TunnelController
    @ObservedObject var navigation: ClientNavigation
    @State private var enrollmentKey = ""

    var body: some View {
        pages.sheet(isPresented: $navigation.addingNetwork) {
            NetworkSheet(controller: controller, editing: nil) { navigation.page = .network }
        }
    }

    @ViewBuilder private var pages: some View {
        #if os(macOS)
        NavigationSplitView {
            List(ClientPage.allCases, selection: $navigation.page) { page in
                Label(page.rawValue, systemImage: page.symbol).tag(page)
            }
            .navigationTitle("Covee")
            .navigationSplitViewColumnWidth(min: 170, ideal: 190)
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 8) {
                    Circle().fill(controller.connected ? Color.green : Color.secondary).frame(width: 7, height: 7)
                    Text(controller.statusTitle).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                }.padding()
            }
        } detail: {
            page(navigation.page ?? .network)
        }
        #else
        TabView(selection: $navigation.page) {
            ForEach(ClientPage.allCases) { item in
                NavigationStack { page(item) }
                    .tabItem { Label(item.rawValue, systemImage: item.symbol) }
                    .tag(Optional(item))
            }
        }
        #endif
    }

    @ViewBuilder private func page(_ page: ClientPage) -> some View {
        switch page {
        case .network:
            NetworkView(controller: controller, navigation: navigation, enrollmentKey: $enrollmentKey)
        case .devices:
            #if os(macOS)
            NavigationStack { DevicesView(controller: controller) }
            #else
            DevicesView(controller: controller)
            #endif
        case .settings:
            SettingsView(controller: controller)
        }
    }
}

private struct NetworkView: View {
    @ObservedObject var controller: TunnelController
    @ObservedObject var navigation: ClientNavigation
    @Binding var enrollmentKey: String

    /// The first network is entered right here; after that they are listed.
    private var firstNetwork: Bool { !controller.active && controller.savedNetworks.networks.isEmpty }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack(alignment: .top, spacing: 16) {
                    Image(systemName: controller.connected ? "checkmark.shield.fill" : "network")
                        .font(.system(size: 36, weight: .medium))
                        .foregroundStyle(controller.connected ? Color.green : Color.accentColor)
                        .frame(width: 64, height: 64)
                        .background(.quaternary, in: RoundedRectangle(cornerRadius: 16))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(controller.statusTitle).font(.largeTitle.bold())
                        Text(statusDetail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
                if firstNetwork {
                    ConfigurationFields(address: $controller.configuration.controlURL, hostname: $controller.configuration.hostname, enrollmentKey: $enrollmentKey)
                        .disabled(controller.isBusy)
                } else {
                    NetworksSection(controller: controller, navigation: navigation)
                }
                HStack {
                    if controller.active {
                        Button(controller.connections.count > 1 ? "Disconnect from all" : "Disconnect", systemImage: "stop.circle") { Task { await controller.disconnect() } }
                            .buttonStyle(.bordered).disabled(controller.isBusy)
                    } else if firstNetwork {
                        Button("Connect", systemImage: "arrow.right.circle") { startConnection() }
                            .buttonStyle(.borderedProminent).disabled(controller.isBusy)
                    }
                    if controller.isBusy { ProgressView().controlSize(.small).accessibilityLabel("Preparing connection") }
                }.controlSize(.large)
                let several = controller.connections.count > 1
                ForEach(controller.signIns) { signIn in
                    GroupBox {
                        VStack(alignment: .leading, spacing: 10) {
                            Label(several ? "Complete sign in to \(signIn.network.host)" : "Complete sign in", systemImage: "person.crop.circle.badge.checkmark").font(.headline)
                            Text("Your coordinator needs you to approve this device. Return here after signing in.")
                                .foregroundStyle(.secondary)
                            Link("Open coordinator sign in", destination: signIn.url).buttonStyle(.borderedProminent).controlSize(.large)
                        }.frame(maxWidth: .infinity, alignment: .leading).padding(8)
                    }
                }
                OperationFeedback(controller: controller)
                if controller.connected {
                    ForEach(controller.connections.running) { connection in
                        GroupBox(several ? "This device on \(connection.host)" : "This device") {
                            VStack(alignment: .leading, spacing: 14) {
                                LabeledContent("Name", value: controller.hostname(on: connection.controlURL))
                                ForEach(connection.status.ips, id: \.self) { ip in
                                    LabeledContent("Overlay address") { Text(ip).font(.system(.body, design: .monospaced)).textSelection(.enabled) }
                                }
                                LabeledContent("Visible devices", value: "\(connection.status.peers.count)")
                                if connection.standIns == true {
                                    Text("Some of this network's devices have addresses that another network you are connected to also uses. This device reaches them at other addresses, shown under Devices; their names work as always.")
                                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                }
                            }.padding(8)
                        }
                    }
                    ExitNodeSection(controller: controller)
                    ForEach(controller.connections.running) { connection in
                        if let console = connection.status.consoleURL {
                            GroupBox {
                                VStack(alignment: .leading, spacing: 10) {
                                    Label(several ? "Manage \(connection.host)" : "Manage network", systemImage: "slider.horizontal.3").font(.headline)
                                    Text("Open this network's admin console. Only devices connected to the network can reach it.")
                                        .foregroundStyle(.secondary)
                                    Link("Manage network", destination: console).buttonStyle(.borderedProminent).controlSize(.large)
                                }.frame(maxWidth: .infinity, alignment: .leading).padding(8)
                            }
                        }
                    }
                }
            }.padding(24).frame(maxWidth: 720, alignment: .leading).frame(maxWidth: .infinity)
        }
        .navigationTitle("Network")
    }

    private var statusDetail: String {
        let connections = controller.connections
        let host = connections.first?.host ?? "your coordinator"
        if controller.connected {
            let running = connections.running
            if running.count > 1 { return "Your \(running.count) encrypted networks are ready." }
            return "Your encrypted network on \(running.first?.host ?? host) is ready."
        }
        if controller.active { return "Waiting for the network extension and \(host)." }
        return firstNetwork ? "Connect this device to your own coordinator." : "Choose a network to connect to."
    }
    private func startConnection() {
        let transientKey = enrollmentKey
        enrollmentKey = ""
        Task { await controller.connect(authKey: transientKey) }
    }
}

/// Every network this device has used. It can be connected to several at the
/// same time: each has its own Connect and Leave.
private struct NetworksSection: View {
    @ObservedObject var controller: TunnelController
    @ObservedObject var navigation: ClientNavigation
    @State private var editing: SavedNetworks.Network?

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 4) {
                Label("Your networks", systemImage: "list.bullet").font(.headline).padding(.bottom, 6)
                ForEach(controller.listedNetworks) { network in
                    let inUse = controller.carries(network.controlURL)
                    let title = controller.statusTitle(of: network.controlURL)
                    let running = controller.connection(network.controlURL)?.status.engineRunning == true
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(network.host).font(.body.weight(.semibold)).foregroundStyle(.primary)
                            Text([network.suffix, "as " + network.hostname].compactMap { $0 }.joined(separator: " · "))
                                .font(.caption).foregroundStyle(.secondary)
                            if inUse, !running, let problem = controller.connection(network.controlURL)?.status.error, !problem.isEmpty {
                                Text(problem).font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Spacer(minLength: 0)
                        if inUse {
                            Label(title, systemImage: running ? "checkmark.circle.fill" : "clock")
                                .font(.caption).foregroundStyle(running ? Color.green : Color.secondary)
                            Button("Leave") { Task { await controller.leave(network.controlURL) } }
                                .buttonStyle(.bordered).controlSize(.small)
                                .accessibilityLabel("Leave \(network.host)")
                        } else {
                            Button("Connect") { Task { await controller.connect(to: network) } }
                                .buttonStyle(.bordered).controlSize(.small)
                                .accessibilityLabel("Connect to \(network.host)")
                        }
                    }
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                    .disabled(controller.isBusy)
                    .contextMenu {
                        if !inUse {
                            if controller.savedNetworks.networks.contains(network) {
                                Button("Change device name", systemImage: "pencil") { editing = network }
                            }
                            Button("Forget", systemImage: "trash", role: .destructive) { controller.forget(network) }
                        }
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityLabel(inUse ? "\(network.host), \(title)" : network.host)
                }
                Divider().padding(.vertical, 6)
                Button("Add network", systemImage: "plus") { navigation.addingNetwork = true }
                    .disabled(controller.isBusy)
                #if os(macOS)
                Text("Covee can be connected to several networks at the same time. Control-click a network you are not connected to, to change this device's name on it or to forget it.")
                    .font(.caption).foregroundStyle(.secondary).padding(.top, 6)
                #else
                Text("Covee can be connected to \(ClientConfiguration.connectedLimit) networks at the same time on this device. Touch and hold a network you are not connected to, to change this device's name on it or to forget it.")
                    .font(.caption).foregroundStyle(.secondary).padding(.top, 6)
                #endif
            }.frame(maxWidth: .infinity, alignment: .leading).padding(8)
        }
        .sheet(item: $editing) { network in
            NetworkSheet(controller: controller, editing: network) {}
        }
    }
}

/// Adds a network and connects to it, as well as those already connected.
/// With editing, changes the device name of a saved network.
private struct NetworkSheet: View {
    @ObservedObject var controller: TunnelController
    let editing: SavedNetworks.Network?
    let done: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var address = ""
    @State private var hostname = ""
    @State private var enrollmentKey = ""
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text(editing == nil ? "Add a network" : "Change device name").font(.title2.bold())
            if let editing {
                Text("How this device appears on \(editing.host), from the next time it connects.").foregroundStyle(.secondary)
                ConfigurationFields(hostname: $hostname)
            } else {
                Text(controller.active ? "Enter the address your network's admin gave you. The networks you are connected to stay connected." : "Enter the address your network's admin gave you.")
                    .foregroundStyle(.secondary)
                ConfigurationFields(address: $address, hostname: $hostname, enrollmentKey: $enrollmentKey)
            }
            if let problem {
                Text(problem).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(editing == nil ? "Connect" : "Save") { submit() }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }.controlSize(.large)
        }
        .padding(24)
        #if os(macOS)
        .frame(width: 480)
        #endif
        .onAppear {
            hostname = editing?.hostname ?? controller.configuration.hostname
        }
    }

    private func submit() {
        do {
            if let editing {
                try controller.setHostname(hostname, for: editing)
            } else {
                let checked = try ClientConfiguration(controlURL: address, hostname: hostname).validated()
                let key = try EnrollmentKey.validated(enrollmentKey)
                Task { await controller.connect(controlURL: checked.controlURL, hostname: checked.hostname, authKey: key) }
            }
            done()
            dismiss()
        } catch { problem = error.localizedDescription }
    }
}

/// The exit node: one for the device, chosen among those of every connected
/// network.
private struct ExitNodeSection: View {
    @ObservedObject var controller: TunnelController

    var body: some View {
        let connections = controller.connections.running
        let choices = connections.exitNodeChoices
        let inUse = connections.exitNodeInUse
        let offering = connections.offeringExitNode
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                Label("Exit node", systemImage: "globe").font(.headline)
                Text(inUse == nil
                     ? "Internet traffic leaves through this device’s own connection."
                     : "Internet traffic goes through the chosen device. Covee devices stay reachable.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Picker("Exit node", selection: selection) {
                        Text("None").tag("")
                        ForEach(choices) { choice in
                            Text(choice.peer.online ? choice.label : "\(choice.label) (offline)").tag(choice.id)
                        }
                    }
                    .disabled(controller.changingExitNode || offering || (choices.isEmpty && inUse == nil))
                    if controller.changingExitNode { ProgressView().controlSize(.small).accessibilityLabel("Changing exit node") }
                }
                if offering {
                    Text("This Mac is an exit node for other devices, so it cannot use another one.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else if choices.isEmpty {
                    Text(connections.count > 1 ? "No device in your networks offers an exit node. An admin approves exit nodes in the admin console."
                                               : "No device in this network offers an exit node. An admin approves exit nodes in the admin console.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Toggle("Allow local network access", isOn: allowLAN)
                    .disabled(controller.changingExitNode || inUse == nil)
                Text("While using an exit node, keep reaching printers and other devices on this device’s local network.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                #if os(macOS)
                ForEach(connections) { connection in
                    Divider()
                    Toggle(connections.count > 1 ? "Offer this Mac as an exit node on \(connection.host)" : "Offer this Mac as an exit node",
                           isOn: Binding(get: { connection.status.isOfferingExitNode }, set: { offer in
                        Task { await controller.setOfferExitNode(offer, network: connection.controlURL) }
                    }))
                    .disabled(controller.changingExitNode || (inUse != nil && !connection.status.isOfferingExitNode))
                    Text(connection.status.exitNodeOfferExplanation(usingExitNode: inUse != nil))
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                #endif
            }.frame(maxWidth: .infinity, alignment: .leading).padding(8)
        }
    }

    private var selection: Binding<String> {
        Binding(get: {
            controller.connections.exitNodeInUse.map { ExitNodeChoice.id(network: $0.network.controlURL, peer: $0.id) } ?? ""
        }, set: { id in
            let connections = controller.connections.running
            let inUse = connections.exitNodeInUse
            let allowLAN = inUse?.network.status.allowsLANWithExitNode ?? false
            if let choice = connections.exitNodeChoices.first(where: { $0.id == id }) {
                Task { await controller.setExitNode(id: choice.peer.id, allowLAN: allowLAN, network: choice.network) }
            } else if let inUse {
                Task { await controller.setExitNode(id: nil, allowLAN: allowLAN, network: inUse.network.controlURL) }
            }
        })
    }
    private var allowLAN: Binding<Bool> {
        Binding(get: { controller.connections.exitNodeInUse?.network.status.allowsLANWithExitNode ?? false }, set: { allow in
            guard let inUse = controller.connections.exitNodeInUse else { return }
            Task { await controller.setExitNode(id: inUse.id, allowLAN: allow, network: inUse.network.controlURL) }
        })
    }
}

private struct ConfigurationFields: View {
    var address: Binding<String>? = nil
    let hostname: Binding<String>
    var enrollmentKey: Binding<String>? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let address {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Coordinator").font(.headline)
                    TextField("https://network.example.com", text: address)
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never).keyboardType(.URL)
                        #endif
                        .textFieldStyle(.roundedBorder)
                        .frame(minHeight: 44)
                        .accessibilityLabel("Coordinator HTTPS address")
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Device name").font(.headline)
                TextField("my-device", text: hostname)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .textFieldStyle(.roundedBorder)
                    .frame(minHeight: 44)
                    .accessibilityLabel("Device name")
            }
            if let enrollmentKey {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Enrollment key").font(.headline)
                    SecureField("Optional for a device already enrolled", text: enrollmentKey)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .textFieldStyle(.roundedBorder)
                        .frame(minHeight: 44)
                        .accessibilityLabel("Optional enrollment key")
                    Text("Passed to the extension for this connection, then cleared from this form.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct SettingsView: View {
    @ObservedObject var controller: TunnelController
    @State private var showsAcknowledgements = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                OperationFeedback(controller: controller)
                VStack(alignment: .leading, spacing: 8) {
                    Label("Connection settings", systemImage: "lock.shield").font(.headline)
                    Text("Add networks and change this device's name on the Network page. Only coordinator addresses and device names are saved here. The network extension keeps this device’s network identity in its own Keychain.")
                        .foregroundStyle(.secondary)
                    Toggle("Use the network’s gateway", isOn: Binding(get: { controller.usesGatewayRoutes }, set: { accept in
                        Task { await controller.setAcceptRoutes(accept) }
                    })).disabled(controller.changingExitNode)
                    Text("On: reach what your network’s admin sends through its gateway, such as private cloud networks, and local networks other devices share. Off: only the devices in your network. The setting is the same for every network you connect to. Choose an internet exit node on the Network page while connected.")
                        .font(.callout).foregroundStyle(.secondary)
                    Text("Covee stays connected. If the connection stops for any reason but Disconnect, it starts again by itself.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                ConnectionHistoryView(status: controller.providerStatus)
                Divider()
                #if os(macOS)
                ControlSettings()
                Divider()
                #endif
                RemoteAccessSettings(hostname: controller.configuration.hostname)
                Divider()
                Button("Open-source software") { showsAcknowledgements = true }
                    .buttonStyle(.borderless)
            }.padding(24).frame(maxWidth: 720, alignment: .leading).frame(maxWidth: .infinity)
        }
        .navigationTitle("Settings")
        .sheet(isPresented: $showsAcknowledgements) { AcknowledgementsView { showsAcknowledgements = false } }
    }
}

#if os(macOS)
/// Let this Mac be viewed and steered from an iPhone or iPad on the network.
/// The toggle keeps the Mac listening; the pairing code is what the phone
/// types the first time. Accessibility and Screen Recording permissions are
/// asked for on demand, the way the system requires.
private struct ControlSettings: View {
    @ObservedObject private var host = ControlHost.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Remote control of this Mac", systemImage: "iphone").font(.headline)
            Toggle("Let my iPhone or iPad control this Mac", isOn: Binding(
                get: { host.enabled },
                set: { host.setEnabled($0) }
            ))
            Text("On: this Mac's screen streams to your phone over the network, and your phone's taps, drags and typing steer it — with scrolling momentum, Unicode text and the Mac's own cursor. One controller at a time. The Mac stays awake while a phone is viewing it.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if host.enabled {
                switch host.state {
                case .off:
                    EmptyView()
                case .waitingForController:
                    Label("Waiting for your phone to connect.", systemImage: "antenna.radiowaves.left.and.right")
                        .font(.callout).foregroundStyle(.secondary)
                case .controlled(let who):
                    Label("Controlled by \(who). Local keyboard and pointer input takes over while you use the Mac.", systemImage: "iphone.gen3")
                        .font(.callout).foregroundStyle(.secondary)
                }
                HStack(spacing: 8) {
                    Text("Pairing code:").font(.callout)
                    Text(host.pairingCode).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    Button("Copy", systemImage: "doc.on.doc") { host.copyPairingCode() }
                        .buttonStyle(.borderless)
                }
                Button("New pairing code", systemImage: "arrow.triangle.2.circlepath") { host.regeneratePairingCode() }
                    .buttonStyle(.bordered)
                Text("Type this code into Covee on the phone, once, the first time you control the Mac. It is stored on both devices.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button("Allow Accessibility access…", systemImage: "hand.raised") { ControlInputInjector.requestTrust() }
                    .buttonStyle(.bordered)
                Text("This Mac needs Screen Recording to show its screen, and Accessibility to move its pointer and type: grant both once in System Settings → Privacy & Security.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let notice = host.notice {
                    Label(notice, systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(.orange)
                }
            }
        }
    }
}
#endif

/// Covee's SSH key, for adding it to a device by hand.
private struct RemoteAccessSettings: View {
    let hostname: String
    @State private var copied = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Terminal and screen sharing", systemImage: "terminal").font(.headline)
            Text("Open a device under Devices to start a terminal on it or share its screen. Covee signs in over SSH with a key made on this device and kept in its Secure Enclave, where it has one. Servers running Tailscale SSH let you in with your network identity instead.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Button(copied ? "Copied" : "Copy Covee's SSH key", systemImage: "key") { copyKey() }
                .buttonStyle(.bordered)
            Text("Add it to ~/.ssh/authorized_keys on a device to sign in without a password. Covee can also install it for you after you sign in once with a password.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let problem { Text(problem).font(.caption).foregroundStyle(.red) }
        }
    }

    private func copyKey() {
        do {
            let line = try SSHIdentity.authorizedKeysLine(deviceName: hostname.isEmpty ? "device" : hostname)
            #if os(iOS)
            UIPasteboard.general.string = line
            #else
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(line, forType: .string)
            #endif
            copied = true
            problem = nil
        } catch {
            problem = error.localizedDescription
        }
    }
}

/// The licenses of the open-source software in Covee.
private struct AcknowledgementsView: View {
    var close: () -> Void
    private let text: String = {
        guard let url = Bundle.main.url(forResource: "Acknowledgements", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return "The license list is missing from this build." }
        return text
    }()

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(text)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .navigationTitle("Open-source software")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done", action: close) } }
        }
        #if os(macOS)
        .frame(minWidth: 620, minHeight: 520)
        #endif
    }
}

/// How recent connections started and ended, newest first, while the network
/// extension runs and can tell.
private struct ConnectionHistoryView: View {
    let status: ProviderStatus

    var body: some View {
        if let history = status.history, !history.isEmpty {
            Divider()
            VStack(alignment: .leading, spacing: 10) {
                Label("Connection history", systemImage: "clock.arrow.circlepath").font(.headline)
                ForEach(history.reversed()) { event in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(event.date?.formatted(date: .abbreviated, time: .shortened) ?? event.at)
                            .font(.caption).foregroundStyle(.secondary)
                        Text(event.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let memory = status.memoryMB {
                    Text("Covee’s network extension uses \(memory) MB of memory now.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct OperationFeedback: View {
    @ObservedObject var controller: TunnelController
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let message = controller.operationMessage {
                Label(message, systemImage: "info.circle").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let error = controller.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel("Error: \(error)")
            }
        }
    }
}

private struct DevicesView: View {
    @ObservedObject var controller: TunnelController
    var body: some View {
        let networks = controller.connections.running
        Group {
            if !controller.connected {
                ContentUnavailableView("Connect to see devices", systemImage: "network", description: Text("Devices appear after the network extension has connected to your coordinator."))
            } else if networks.allSatisfy({ $0.status.peers.isEmpty }) {
                ContentUnavailableView("No visible devices", systemImage: "desktopcomputer", description: Text("Your coordinator has not shared any other devices with this device."))
            } else {
                List {
                    ForEach(networks) { network in
                        // Each network's devices under its name, when there are several.
                        if networks.count > 1 {
                            Section(network.host) { rows(network) }
                        } else {
                            rows(network)
                        }
                    }
                }
                .refreshable { await controller.refreshStatus() }
            }
        }.navigationTitle("Devices")
    }

    @ViewBuilder private func rows(_ network: NetworkConnection) -> some View {
        if network.status.peers.isEmpty {
            Text("No visible devices").foregroundStyle(.secondary)
        }
        ForEach(network.status.peers) { peer in
            NavigationLink { DeviceDetailView(network: network.controlURL, peerID: peer.id, controller: controller) } label: { DeviceRow(peer: peer) }
        }
    }
}

private struct DeviceRow: View {
    let peer: PeerStatus
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: peer.os?.lowercased() == "ios" ? "iphone" : "desktopcomputer").foregroundStyle(.secondary).frame(width: 28)
            VStack(alignment: .leading, spacing: 5) {
                Text(peer.name).font(.headline)
                Text(peer.ips.joined(separator: " · ")).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                if !peer.subnetRoutes.isEmpty {
                    Text("Local networks: " + peer.subnetRoutes.joined(separator: " · ")).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                }
                if peer.exitNode == true {
                    Label("Exit node in use", systemImage: "globe").font(.caption).foregroundStyle(.secondary)
                } else if peer.offersExitNode {
                    Label("Offers an exit node", systemImage: "globe").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 3) {
                Label(peer.online ? "Online" : "Offline", systemImage: peer.online ? "circle.fill" : "circle")
                    .font(.caption).foregroundStyle(peer.online ? Color.green : Color.secondary)
                if peer.online, peer.isRelayed {
                    Text("Relayed").font(.caption2).foregroundStyle(.secondary)
                }
            }
        }.padding(.vertical, 8)
    }
}
