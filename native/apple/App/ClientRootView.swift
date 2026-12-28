import SwiftUI

enum ClientPage: String, CaseIterable, Identifiable {
    case devices = "Connections", network = "Network", settings = "Settings"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .devices: return "desktopcomputer"
        case .network: return "network"
        case .settings: return "gearshape"
        }
    }
}

/// What the app's window shows, so the menu bar and menus can change it.
@MainActor final class ClientNavigation: ObservableObject {
    @Published var page: ClientPage? = .devices
    @Published var addingNetwork = false
}

struct ClientRootView: View {
    @ObservedObject var controller: TunnelController
    @ObservedObject var navigation: ClientNavigation
    @AppStorage("covee.wallpaper") private var wallpaperRaw = CoveeWallpaper.dusk.rawValue
    @State private var enrollmentKey = ""
    @State private var routedFirstRun = false

    private var wallpaper: CoveeWallpaper { CoveeWallpaper(rawValue: wallpaperRaw) ?? .dusk }
    private var activePage: ClientPage { navigation.page ?? .devices }

    var body: some View {
        ZStack {
            CoveeBackdrop(quiet: activePage != .devices)
            shell
        }
        .preferredColorScheme(wallpaper.colorScheme)
        .tint(Color.coveeAccent)
        .onAppear {
            if !routedFirstRun {
                routedFirstRun = true
                if !controller.active && controller.savedNetworks.networks.isEmpty {
                    navigation.page = .network
                }
            }
        }
        .sheet(isPresented: $navigation.addingNetwork) {
            NetworkSheet(controller: controller, editing: nil) { navigation.page = .network }
                .preferredColorScheme(wallpaper.colorScheme)
        }
    }

    // MARK: - Platform Shells

    @ViewBuilder private var shell: some View {
        #if os(macOS)
        VStack(spacing: 0) {
            macTopBar
            HStack(alignment: .top, spacing: 18) {
                macFloatingRail
                    .padding(.leading, 16)
                    .padding(.top, 4)
                    .padding(.bottom, 18)
                pageContent(activePage)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .padding(.trailing, 20)
            }
        }
        .ignoresSafeArea(.container, edges: .top)
        #else
        ZStack(alignment: .bottom) {
            NavigationStack {
                pageContent(activePage)
                    .toolbar(.hidden, for: .navigationBar)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            iosFloatingTabBar
                .padding(.horizontal, 20)
                .padding(.bottom, 8)
        }
        #endif
    }

    #if os(macOS)
    private var macTopBar: some View {
        HStack(spacing: 10) {
            // Leave room for the native macOS traffic lights.
            HStack(spacing: 7) {
                CoveeMarkIcon(size: 16)
                    .foregroundStyle(Color.coveeInk)
                Text("Covee")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.coveeInk)
            }
            .padding(.leading, 78)

            Spacer()

            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    CoveeStatusDot(
                        state: controller.connected ? .online : (controller.active ? .pending : .offline),
                        size: 7
                    )
                    Text(controller.connections.running.first?.host ?? controller.statusTitle)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Color.coveeInk.opacity(0.9))
                        .lineLimit(1)
                }

                Rectangle()
                    .fill(Color.coveeInk.opacity(0.22))
                    .frame(width: 1, height: 11)

                TimelineView(.periodic(from: .now, by: 30)) { context in
                    Text(context.date.formatted(date: .omitted, time: .shortened))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(Color.coveeMuted)
                }
            }
            .padding(.trailing, 20)
        }
        .frame(height: 44)
    }

    private var macFloatingRail: some View {
        let dark = wallpaper.colorScheme == .dark
        let consoleURL = controller.connections.running.compactMap(\.status.consoleURL).first
        return VStack(spacing: 8) {
            ForEach(ClientPage.allCases) { item in
                let selected = activePage == item
                Button {
                    navigation.page = item
                } label: {
                    Image(systemName: item.symbol)
                        .font(.system(size: 15, weight: selected ? .semibold : .regular))
                        .foregroundStyle(selected ? Color.coveeInk : Color.coveeInk.opacity(0.68))
                        .frame(width: 36, height: 36)
                        .background {
                            if selected {
                                Circle()
                                    .fill(dark ? Color.white.opacity(0.22) : Color.coveeAccent.opacity(0.16))
                                    .overlay(Circle().stroke(.white.opacity(dark ? 0.25 : 0.6), lineWidth: 0.8))
                            }
                        }
                        .contentShape(Circle())
                }
                .buttonStyle(CoveePress())
                .help(item.rawValue)
                .accessibilityLabel(item.rawValue)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }

            Rectangle()
                .fill(Color.coveeInk.opacity(0.15))
                .frame(width: 22, height: 1)
                .padding(.vertical, 4)

            Button {
                Task { await controller.refreshStatus() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(Color.coveeInk.opacity(0.68))
                    .frame(width: 36, height: 36)
                    .contentShape(Circle())
            }
            .buttonStyle(CoveePress())
            .help("Refresh status")
            .accessibilityLabel("Refresh status")

            Button {
                navigation.addingNetwork = true
            } label: {
                Image(systemName: "plus")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(Color.coveeInk.opacity(0.68))
                    .frame(width: 36, height: 36)
                    .contentShape(Circle())
            }
            .buttonStyle(CoveePress())
            .help("Add network")
            .accessibilityLabel("Add network")

            if let consoleURL {
                Link(destination: consoleURL) {
                    Image(systemName: "arrow.up.right.square")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(Color.coveeInk.opacity(0.68))
                        .frame(width: 36, height: 36)
                        .contentShape(Circle())
                }
                .buttonStyle(CoveePress())
                .help("Open admin console")
                .accessibilityLabel("Open admin console")
            }

            Spacer(minLength: 0)

            CoveeStatusDot(
                state: controller.connected ? .online : (controller.active ? .pending : .offline),
                size: 8
            )
            .padding(.bottom, 10)
            .help(controller.statusTitle)
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 7)
        .frame(width: 50)
        .coveeGlass(Capsule())
    }
    #else
    private var iosFloatingTabBar: some View {
        let dark = wallpaper.colorScheme == .dark
        return HStack(spacing: 4) {
            ForEach(ClientPage.allCases) { item in
                let selected = activePage == item
                Button {
                    navigation.page = item
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: item.symbol)
                            .font(.system(size: 16, weight: selected ? .semibold : .medium))
                        Text(item.rawValue)
                            .font(.system(size: 10.5, weight: selected ? .semibold : .medium))
                    }
                    .foregroundStyle(selected ? Color.coveeInk : Color.coveeInk.opacity(0.65))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background {
                        if selected {
                            Capsule()
                                .fill(dark ? Color.white.opacity(0.20) : Color.coveeAccent.opacity(0.15))
                                .overlay(Capsule().stroke(.white.opacity(dark ? 0.25 : 0.55), lineWidth: 0.75))
                        }
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(CoveePress())
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(5)
        .coveeGlass(Capsule())
        .frame(maxWidth: 380)
    }
    #endif

    @ViewBuilder private func pageContent(_ page: ClientPage) -> some View {
        switch page {
        case .devices:
            DevicesView(
                controller: controller,
                onOpenNetwork: { navigation.page = .network },
                onOpenSettings: { navigation.page = .settings },
                onAddNetwork: { navigation.addingNetwork = true }
            )
        case .network:
            NetworkView(controller: controller, navigation: navigation, enrollmentKey: $enrollmentKey)
        case .settings:
            SettingsView(controller: controller)
        }
    }
}

// MARK: - Network Page

private struct NetworkView: View {
    @ObservedObject var controller: TunnelController
    @ObservedObject var navigation: ClientNavigation
    @Binding var enrollmentKey: String
    @State private var copiedIP: String?
    @State private var copiedTask: Task<Void, Never>?

    private var firstNetwork: Bool { !controller.active && controller.savedNetworks.networks.isEmpty }

    var body: some View {
        CoveePage {
            VStack(alignment: .leading, spacing: 4) {
                Text("Network")
                    .font(.system(size: 30, weight: .bold))
                    .foregroundStyle(Color.coveeInk)
                Text(statusDetail)
                    .font(.subheadline)
                    .foregroundStyle(Color.coveeMuted)
            }
            .padding(.bottom, 4)

            heroCard

            if firstNetwork {
                CoveeCard("Your network", systemImage: "network") {
                    ConfigurationFields(address: $controller.configuration.controlURL, hostname: $controller.configuration.hostname, enrollmentKey: $enrollmentKey)
                        .disabled(controller.isBusy)
                    HStack(spacing: 12) {
                        Button("Connect", systemImage: "arrow.right.circle.fill") { startConnection() }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                            .disabled(controller.isBusy)
                            .coveeTouchTarget()
                        if controller.isBusy {
                            ProgressView().controlSize(.small).accessibilityLabel("Preparing connection")
                        }
                    }
                }
            } else {
                NetworksSection(controller: controller, navigation: navigation)
            }

            let several = controller.connections.count > 1
            ForEach(controller.signIns) { signIn in
                CoveeCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 10) {
                            CoveeServiceBadge(style: .shield, size: 34)
                            Text(several ? "Complete sign in to \(signIn.network.host)" : "Complete sign in")
                                .font(.headline)
                                .foregroundStyle(Color.coveeInk)
                        }
                        Text("Your coordinator needs you to approve this device. Return here after signing in.")
                            .coveeDetail()
                        Link("Open coordinator sign in", destination: signIn.url)
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                            .coveeTouchTarget()
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
                .overlay(RoundedRectangle(cornerRadius: CoveeTheme.cardRadius, style: .continuous).strokeBorder(Color.coveeAccent.opacity(0.6), lineWidth: 1.5))
            }

            OperationFeedback(controller: controller)

            if controller.connected {
                ForEach(controller.connections.running) { connection in
                    thisDeviceCard(connection, several: several)
                }
                ExitNodeSection(controller: controller)
                ForEach(controller.connections.running) { connection in
                    if let console = connection.status.consoleURL {
                        CoveeCard(several ? "Manage \(connection.host)" : "Manage network", systemImage: "slider.horizontal.3") {
                            Text("Open this network's admin console. Only devices connected to the network can reach it.")
                                .coveeDetail()
                            Link("Manage network", destination: console)
                                .buttonStyle(.borderedProminent)
                                .controlSize(.large)
                                .coveeTouchTarget()
                        }
                    }
                }
            }
        }
    }

    private var heroCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center, spacing: 16) {
                CoveeServiceBadge(style: controller.connected ? .connected : .network, size: 54)
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 8) {
                        Text(controller.statusTitle)
                            .font(.title2.bold())
                            .foregroundStyle(Color.coveeInk)
                        CoveePill(
                            text: controller.connected ? "Encrypted" : (controller.active ? "Starting" : "Offline"),
                            symbol: controller.connected ? "lock.fill" : "circle.fill",
                            color: controller.connected ? .coveeSuccess : (controller.active ? .orange : .coveeMuted)
                        )
                    }
                    Text(statusDetail).coveeDetail()
                }
                Spacer(minLength: 0)
            }

            if controller.active {
                HStack(spacing: 12) {
                    Button(
                        controller.connections.count > 1 ? "Disconnect from all" : "Disconnect",
                        systemImage: "stop.circle"
                    ) {
                        Task { await controller.disconnect() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(controller.isBusy)
                    .coveeTouchTarget()

                    if controller.connected {
                        let counts = DeviceCatalog.counts(in: controller.connections.running)
                        Button {
                            navigation.page = .devices
                        } label: {
                            Label(
                                counts.total == 1 ? "1 device" : "\(counts.online) of \(counts.total) online",
                                systemImage: "desktopcomputer"
                            )
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                        .coveeTouchTarget()
                    }

                    if controller.isBusy {
                        ProgressView().controlSize(.small).accessibilityLabel("Preparing connection")
                    }
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .coveePanel(24)
    }

    private func thisDeviceCard(_ connection: NetworkConnection, several: Bool) -> some View {
        CoveeCard(several ? "This device on \(connection.host)" : "This device", systemImage: "desktopcomputer") {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text(controller.hostname(on: connection.controlURL))
                        .font(.body.weight(.semibold))
                        .foregroundStyle(Color.coveeInk)
                    Spacer()
                    CoveePill(
                        text: "\(connection.status.peers.count) visible",
                        symbol: "desktopcomputer",
                        color: .coveeAccent
                    )
                }
                VStack(spacing: 0) {
                    ForEach(Array(connection.status.ips.enumerated()), id: \.element) { index, ip in
                        if index > 0 { Divider().padding(.leading, 12) }
                        let justCopied = copiedIP == ip
                        Button { copyIP(ip) } label: {
                            HStack(spacing: 10) {
                                Text(connection.status.ips.count > 1 ? (ip.contains(":") ? "Overlay IPv6" : "Overlay IPv4") : "Overlay address")
                                    .font(.subheadline)
                                    .foregroundStyle(Color.coveeMuted)
                                Spacer()
                                Text(ip)
                                    .font(.system(.subheadline, design: .monospaced))
                                    .foregroundStyle(Color.coveeInk)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Image(systemName: justCopied ? "checkmark.circle.fill" : "doc.on.doc")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(justCopied ? Color.coveeSuccess : Color.coveeMuted.opacity(0.8))
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Overlay address \(ip)")
                        .accessibilityHint("Copies to clipboard")
                    }
                }
                .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                if connection.standIns == true {
                    Text("Some of this network's devices have addresses that another network you are connected to also uses. This device reaches them at other addresses, shown under Connections; their names work as always.")
                        .coveeNote()
                }
            }
        }
    }

    private func copyIP(_ ip: String) {
        CoveeClipboard.copy(ip)
        copiedIP = ip
        copiedTask?.cancel()
        copiedTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            if !Task.isCancelled { copiedIP = nil }
        }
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
        CoveeCard("Your networks", systemImage: "list.bullet") {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(controller.listedNetworks.enumerated()), id: \.element.id) { index, network in
                    let inUse = controller.carries(network.controlURL)
                    let title = controller.statusTitle(of: network.controlURL)
                    let running = controller.connection(network.controlURL)?.status.engineRunning == true
                    HStack(spacing: 12) {
                        CoveeStatusDot(state: inUse ? (running ? .online : .pending) : .offline, size: 8)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(network.host).font(.body.weight(.semibold)).foregroundStyle(Color.coveeInk)
                            Text([network.suffix, "as " + network.hostname].compactMap { $0 }.joined(separator: " · "))
                                .font(.caption).foregroundStyle(Color.coveeMuted)
                            if inUse, !running, let problem = controller.connection(network.controlURL)?.status.error, !problem.isEmpty {
                                Text(problem).font(.caption).foregroundStyle(Color.coveeError).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Spacer(minLength: 0)
                        if inUse {
                            CoveePill(text: title, symbol: running ? "checkmark.circle.fill" : "clock",
                                      color: running ? .coveeSuccess : .coveeMuted)
                            Button("Leave") { Task { await controller.leave(network.controlURL) } }
                                .buttonStyle(.bordered)
                                .accessibilityLabel("Leave \(network.host)")
                                .coveeTouchTarget()
                        } else {
                            Button("Connect") { Task { await controller.connect(to: network) } }
                                .buttonStyle(.borderedProminent)
                                .accessibilityLabel("Connect to \(network.host)")
                                .coveeTouchTarget()
                        }
                    }
                    .padding(.vertical, 10)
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
                    if index < controller.listedNetworks.count - 1 {
                        Divider()
                    }
                }
                Divider().padding(.top, 4)
                VStack(alignment: .leading, spacing: 6) {
                    Button("Add network", systemImage: "plus") { navigation.addingNetwork = true }
                        .disabled(controller.isBusy)
                        .coveeTouchTarget()
                    #if os(macOS)
                    Text("Covee can be connected to several networks at the same time. Control-click a network you are not connected to, to change this device's name on it or to forget it.")
                        .coveeNote()
                    #else
                    Text("Covee can be connected to \(ClientConfiguration.connectedLimit) networks at the same time on this device. Touch and hold a network you are not connected to, to change this device's name on it or to forget it.")
                        .coveeNote()
                    #endif
                }.padding(.top, 6)
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(item: $editing) { network in
            NetworkSheet(controller: controller, editing: network) {}
        }
    }
}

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
        ZStack {
            CoveeBackdrop(quiet: true)
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 12) {
                    CoveeServiceBadge(style: .network, size: 42)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(editing == nil ? "Add a network" : "Change device name")
                            .font(.title2.bold())
                            .foregroundStyle(Color.coveeInk)
                        if let editing {
                            Text("How this device appears on \(editing.host), from the next time it connects.").coveeDetail()
                        } else {
                            Text(controller.active
                                 ? "Enter the address your network's admin gave you. The networks you are connected to stay connected."
                                 : "Enter the address your network's admin gave you.")
                                .coveeDetail()
                        }
                    }
                }
                if editing != nil {
                    ConfigurationFields(hostname: $hostname)
                } else {
                    ConfigurationFields(address: $address, hostname: $hostname, enrollmentKey: $enrollmentKey)
                }
                if let problem {
                    Text(problem).font(.callout).foregroundStyle(Color.coveeError).fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                    Button(editing == nil ? "Connect" : "Save") { submit() }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                }.controlSize(.large)
            }
            .padding(24)
        }
        .tint(Color.coveeAccent)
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

private struct ExitNodeSection: View {
    @ObservedObject var controller: TunnelController

    var body: some View {
        let connections = controller.connections.running
        let choices = connections.exitNodeChoices
        let inUse = connections.exitNodeInUse
        let offering = connections.offeringExitNode
        CoveeCard("Exit node", systemImage: "globe") {
            VStack(alignment: .leading, spacing: 12) {
                Text(inUse == nil
                     ? "Internet traffic leaves through this device’s own connection."
                     : "Internet traffic goes through the chosen device. Covee devices stay reachable.")
                    .coveeDetail()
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
                        .coveeDetail()
                } else if choices.isEmpty {
                    Text(connections.count > 1 ? "No device in your networks offers an exit node. An admin approves exit nodes in the admin console."
                                               : "No device in this network offers an exit node. An admin approves exit nodes in the admin console.")
                        .coveeDetail()
                }
                Toggle("Allow local network access", isOn: allowLAN)
                    .disabled(controller.changingExitNode || inUse == nil)
                Text("While using an exit node, keep reaching printers and other devices on this device’s local network.")
                    .coveeNote()
                #if os(macOS)
                ForEach(connections) { connection in
                    Divider()
                    Toggle(connections.count > 1 ? "Offer this Mac as an exit node on \(connection.host)" : "Offer this Mac as an exit node",
                           isOn: Binding(get: { connection.status.isOfferingExitNode }, set: { offer in
                        Task { await controller.setOfferExitNode(offer, network: connection.controlURL) }
                    }))
                    .disabled(controller.changingExitNode || (inUse != nil && !connection.status.isOfferingExitNode))
                    Text(connection.status.exitNodeOfferExplanation(usingExitNode: inUse != nil))
                        .coveeNote()
                }
                #endif
            }.frame(maxWidth: .infinity, alignment: .leading)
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
                    Text("Coordinator").font(.subheadline.weight(.semibold)).foregroundStyle(Color.coveeInk2)
                    TextField("https://network.example.com", text: address,
                              prompt: Text(verbatim: "https://network.example.com").foregroundStyle(Color.coveeMuted))
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never).keyboardType(.URL)
                        #endif
                        .textFieldStyle(.roundedBorder)
                        .foregroundStyle(Color.coveeInk)
                        .frame(minHeight: 44)
                        .accessibilityLabel("Coordinator HTTPS address")
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Device name").font(.subheadline.weight(.semibold)).foregroundStyle(Color.coveeInk2)
                TextField("my-device", text: hostname,
                          prompt: Text("my-device").foregroundStyle(Color.coveeMuted))
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .textFieldStyle(.roundedBorder)
                    .foregroundStyle(Color.coveeInk)
                    .frame(minHeight: 44)
                    .accessibilityLabel("Device name")
            }
            if let enrollmentKey {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Enrollment key").font(.subheadline.weight(.semibold)).foregroundStyle(Color.coveeInk2)
                    SecureField("Optional for a device already enrolled", text: enrollmentKey,
                                prompt: Text("Optional for a device already enrolled").foregroundStyle(Color.coveeMuted))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .textFieldStyle(.roundedBorder)
                        .foregroundStyle(Color.coveeInk)
                        .frame(minHeight: 44)
                        .accessibilityLabel("Optional enrollment key")
                    Text("Passed to the extension for this connection, then cleared from this form.")
                        .coveeNote()
                }
            }
        }
    }
}

// MARK: - Settings Page

private struct SettingsView: View {
    @ObservedObject var controller: TunnelController
    @AppStorage("covee.wallpaper") private var wallpaperRaw = CoveeWallpaper.dusk.rawValue
    @State private var showsAcknowledgements = false

    var body: some View {
        CoveePage {
            VStack(alignment: .leading, spacing: 4) {
                Text("Settings")
                    .font(.system(size: 30, weight: .bold))
                    .foregroundStyle(Color.coveeInk)
                Text("Appearance, gateway routing, remote control and keys")
                    .font(.subheadline)
                    .foregroundStyle(Color.coveeMuted)
            }
            .padding(.bottom, 4)

            OperationFeedback(controller: controller)

            CoveeCard("Backdrop", systemImage: "paintpalette") {
                HStack(spacing: 12) {
                    ForEach(CoveeWallpaper.allCases) { option in
                        let selected = wallpaperRaw == option.rawValue
                        Button {
                            wallpaperRaw = option.rawValue
                        } label: {
                            VStack(spacing: 6) {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(LinearGradient(colors: option.swatchColors, startPoint: .topLeading, endPoint: .bottomTrailing))
                                    .frame(height: 44)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                                            .stroke(selected ? Color.white : Color.white.opacity(0.25), lineWidth: selected ? 2 : 1)
                                    )
                                Text(option.title)
                                    .font(.caption.weight(selected ? .semibold : .regular))
                                    .foregroundStyle(selected ? Color.coveeInk : Color.coveeMuted)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(CoveePress())
                    }
                }
            }

            CoveeCard("Connection settings", systemImage: "lock.shield") {
                Text("Add networks and change this device's name on the Network page. Only coordinator addresses and device names are saved here. The network extension keeps this device’s network identity in its own Keychain.")
                    .coveeDetail()
                Toggle("Use the network’s gateway", isOn: Binding(get: { controller.usesGatewayRoutes }, set: { accept in
                    Task { await controller.setAcceptRoutes(accept) }
                })).disabled(controller.changingExitNode)
                VStack(alignment: .leading, spacing: 8) {
                    Text("On: reach what your network’s admin sends through its gateway, such as private cloud networks, and local networks other devices share. Off: only the devices in your network. The setting is the same for every network you connect to. Choose an internet exit node on the Network page while connected.")
                        .coveeDetail()
                    Text("Covee stays connected. If the connection stops for any reason but Disconnect, it starts again by itself.")
                        .coveeDetail()
                }
            }
            ConnectionHistoryView(status: controller.providerStatus)
            #if os(macOS)
            UpdateSettings()
            ControlSettings()
            #endif
            RemoteAccessSettings(hostname: controller.configuration.hostname)
            Button {
                showsAcknowledgements = true
            } label: {
                HStack {
                    Label("Open-source software", systemImage: "doc.text")
                        .font(.body.weight(.medium))
                        .foregroundStyle(Color.coveeInk)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(Color.coveeMuted)
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 14)
                .contentShape(Rectangle())
            }
            .buttonStyle(CoveePress())
            .coveePanel(20)
        }
        .sheet(isPresented: $showsAcknowledgements) { AcknowledgementsView { showsAcknowledgements = false } }
    }
}

#if os(macOS)
private struct UpdateSettings: View {
    @ObservedObject private var updater = AppUpdater.shared

    var body: some View {
        CoveeCard("Updates", systemImage: "arrow.down.circle") {
            VStack(alignment: .leading, spacing: 2) {
                Text("Covee \(updater.currentVersion)").font(.body.weight(.semibold)).foregroundStyle(Color.coveeInk)
                Text("Build \(updater.currentBuild)").font(.caption.monospaced()).foregroundStyle(Color.coveeMuted)
            }
            Text("Covee updates itself in place. Nothing to download or drag into Applications.")
                .coveeDetail()
            Toggle("Check for updates automatically", isOn: $updater.automaticallyChecks)
            Button("Check for Updates…") { updater.check() }
                .buttonStyle(.bordered)
                .disabled(!updater.canCheck)
            if let last = updater.lastCheck {
                Text("Last checked \(last.formatted(date: .abbreviated, time: .shortened))").coveeNote()
            }
        }
    }
}

private struct ControlSettings: View {
    @ObservedObject private var host = ControlHost.shared
    @State private var showsPairingCode = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if host.enabled, let asking = host.pairingRequest {
                CoveeCard {
                    HStack(spacing: 12) {
                        CoveeServiceBadge(style: .control, size: 36)
                        Text("\(asking) wants to control this Mac.")
                            .font(.headline)
                            .foregroundStyle(Color.coveeInk)
                    }
                    HStack(spacing: 10) {
                        Button("Allow") { host.allowPairing() }
                            .buttonStyle(.borderedProminent).controlSize(.large)
                        Button("Not now") { host.denyPairing() }
                            .buttonStyle(.bordered).controlSize(.large)
                    }
                    Text("Allowing hands this phone the pairing key over the network; nothing to type.")
                        .coveeNote()
                }
                .overlay(RoundedRectangle(cornerRadius: CoveeTheme.cardRadius, style: .continuous).strokeBorder(Color.coveeAccent, lineWidth: 2))
            }
            CoveeCard("Remote control of this Mac", systemImage: "iphone") {
                Toggle("Let my iPhone or iPad control this Mac", isOn: Binding(
                    get: { host.enabled },
                    set: { host.setEnabled($0) }
                ))
                Text("On: this Mac's screen streams to your phone over the network, and your phone's taps, drags and typing steer it — with scrolling momentum, Unicode text and the Mac's own cursor. One controller at a time. The Mac stays awake while a phone is viewing it.")
                    .coveeDetail()
                if host.enabled {
                    switch host.state {
                    case .off:
                        EmptyView()
                    case .waitingForController:
                        Label("Waiting for your phone to connect.", systemImage: "antenna.radiowaves.left.and.right")
                            .font(.callout).foregroundStyle(Color.coveeMuted)
                    case .controlled(let who):
                        Label("Controlled by \(who). Local keyboard and pointer input takes over while you use the Mac.", systemImage: "iphone.gen3")
                            .font(.callout).foregroundStyle(Color.coveeSuccess)
                    }
                    DisclosureGroup("Pairing code (optional)", isExpanded: $showsPairingCode) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(host.pairingCode)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(10)
                                .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: CoveeTheme.innerRadius))
                                .overlay(RoundedRectangle(cornerRadius: CoveeTheme.innerRadius).strokeBorder(.white.opacity(0.14), lineWidth: 1))
                            HStack(spacing: 10) {
                                Button("Copy", systemImage: "doc.on.doc") { host.copyPairingCode() }
                                    .buttonStyle(.bordered)
                                Button("New pairing code", systemImage: "arrow.triangle.2.circlepath") { host.regeneratePairingCode() }
                                    .buttonStyle(.bordered)
                            }
                            Text("The phone normally signs in with this Mac's user name and password — that works from anywhere, with no one at the Mac. At the Mac, tap Allow above instead. The code is a spare key for pairing by hand; it is stored on both devices.")
                                .coveeNote()
                        }.padding(.top, 6)
                    }
                    .tint(Color.coveeInk2)
                    Button("Allow Accessibility access…", systemImage: "hand.raised") { ControlInputInjector.requestTrust() }
                        .buttonStyle(.bordered)
                    Text("This Mac needs Screen Recording to show its screen, and Accessibility to move its pointer and type: grant both once in System Settings → Privacy & Security.")
                        .coveeNote()
                    if let notice = host.notice {
                        Label(notice, systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(.orange)
                    }
                }
            }
        }
    }
}
#endif

private struct RemoteAccessSettings: View {
    let hostname: String
    @State private var copied = false
    @State private var problem: String?

    var body: some View {
        CoveeCard("Terminal and screen sharing", systemImage: "terminal") {
            Text("Open a device under Connections to start a terminal on it or share its screen. Covee signs in over SSH with a key made on this device and kept in its Secure Enclave, where it has one. Servers running Tailscale SSH let you in with your network identity instead.")
                .coveeDetail()
            Button(copied ? "Copied" : "Copy Covee's SSH key", systemImage: copied ? "checkmark" : "key") { copyKey() }
                .buttonStyle(.bordered)
                .coveeTouchTarget()
            Text("Add it to ~/.ssh/authorized_keys on a device to sign in without a password. Covee can also install it for you after you sign in once with a password.")
                .coveeNote()
            if let problem { Text(problem).font(.caption).foregroundStyle(Color.coveeError) }
        }
    }

    private func copyKey() {
        do {
            let line = try SSHIdentity.authorizedKeysLine(deviceName: hostname.isEmpty ? "device" : hostname)
            CoveeClipboard.copy(line)
            copied = true
            problem = nil
        } catch {
            problem = error.localizedDescription
        }
    }
}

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

private struct ConnectionHistoryView: View {
    let status: ProviderStatus

    var body: some View {
        if let history = status.history, !history.isEmpty {
            CoveeCard("Connection history", systemImage: "clock.arrow.circlepath") {
                VStack(alignment: .leading, spacing: 10) {
                    if let memory = status.memoryMB {
                        CoveePill(text: "\(memory) MB memory", symbol: "memorychip", color: .coveeMuted)
                    }
                    ForEach(history.reversed()) { event in
                        HStack(alignment: .top, spacing: 10) {
                            Circle()
                                .fill(Color.coveeAccent.opacity(0.85))
                                .frame(width: 6, height: 6)
                                .padding(.top, 6)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(event.date?.formatted(date: .abbreviated, time: .shortened) ?? event.at)
                                    .font(.caption).foregroundStyle(Color.coveeMuted)
                                Text(event.text).font(.callout).foregroundStyle(Color.coveeInk2).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
            }
        }
    }
}

private struct OperationFeedback: View {
    @ObservedObject var controller: TunnelController
    var body: some View {
        if controller.operationMessage != nil || controller.errorMessage != nil {
            VStack(alignment: .leading, spacing: 10) {
                if let message = controller.operationMessage {
                    Label(message, systemImage: "info.circle").foregroundStyle(Color.coveeMuted).fixedSize(horizontal: false, vertical: true)
                }
                if let error = controller.errorMessage {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(Color.coveeError).fixedSize(horizontal: false, vertical: true)
                        .accessibilityLabel("Error: \(error)")
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .coveePanel(20)
        }
    }
}
