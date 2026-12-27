import SwiftUI
#if os(macOS)
import AppKit
#endif

/// Orbit-inspired optical glass gallery for viewing and connecting to devices
/// across Covee networks on Mac, iPhone and iPad.
struct DevicesView: View {
    @ObservedObject var controller: TunnelController
    var onOpenNetwork: () -> Void = {}

    @AppStorage("covee.devices.layout") private var layoutRaw = DeviceLayout.grid.rawValue
    @AppStorage("covee.devices.sort") private var sortRaw = DeviceSort.status.rawValue
    @State private var filter: DeviceFilter = .all
    @State private var selectedNetwork: String?
    @State private var query = ""
    @State private var selectedDevice: DeviceEntry?
    @State private var copiedAddress: String?
    @State private var copiedClearTask: Task<Void, Never>?
    @State private var refreshing = false

    @Environment(\.accessibilityReduceMotion) private var reduced
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @State private var terminalSession: TerminalSession?
    @State private var screenSession: ScreenShareSession?
    @State private var controlSession: ControlSession?
    #else
    @Environment(\.openWindow) private var openWindow
    #endif

    private var layout: DeviceLayout {
        DeviceLayout(rawValue: layoutRaw) ?? .grid
    }

    private var sort: DeviceSort {
        DeviceSort(rawValue: sortRaw) ?? .status
    }

    private var runningNetworks: [NetworkConnection] {
        controller.connections.running
    }

    private var fleetCounts: (online: Int, total: Int) {
        DeviceCatalog.counts(in: runningNetworks)
    }

    private var sections: [DeviceSection] {
        let activeNetwork = runningNetworks.contains(where: { $0.controlURL == selectedNetwork }) ? selectedNetwork : nil
        return DeviceCatalog.sections(
            from: runningNetworks,
            query: query,
            filter: filter,
            sort: sort,
            selectedNetwork: activeNetwork
        )
    }

    var body: some View {
        ZStack {
            CoveeBackdrop()
            content
        }
        .navigationTitle("Devices")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.hidden, for: .navigationBar)
        #endif
        .toolbar { toolbarContent }
        .overlay(alignment: .bottom) {
            if let copiedAddress {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(Color.coveeSuccess)
                    Text("Copied \(copiedAddress)")
                        .font(.subheadline.weight(.medium))
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .coveeGlass(Capsule())
                .padding(.bottom, 16)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(reduced ? nil : .spring(duration: 0.32, bounce: 0.16), value: copiedAddress)
        .sheet(item: $selectedDevice) { entry in
            DeviceDetailView(
                network: entry.networkControlURL,
                peerID: entry.peer.id,
                controller: controller,
                showsCloseButton: true
            )
            #if os(macOS)
            .frame(minWidth: 460, idealWidth: 480, minHeight: 500, idealHeight: 580)
            #endif
        }
        #if os(iOS)
        .fullScreenCover(item: $terminalSession) { session in
            NavigationStack { TerminalScreen(session: session) { terminalSession = nil } }
        }
        .fullScreenCover(item: $screenSession) { session in
            NavigationStack { ScreenShareView(session: session) { screenSession = nil } }
        }
        .fullScreenCover(item: $controlSession) { session in
            NavigationStack { ControlView(session: session) { controlSession = nil } }
        }
        #endif
    }

    @ViewBuilder private var content: some View {
        if !controller.connected {
            emptyState(
                badge: .network,
                title: "Connect to see devices",
                message: "Devices appear after the network extension has connected to your coordinator.",
                actionTitle: "Go to Network",
                action: onOpenNetwork
            )
        } else if fleetCounts.total == 0 {
            emptyState(
                badge: .screen,
                title: "No visible devices",
                message: "Your coordinator has not shared any other devices with this device.",
                actionTitle: "Refresh",
                action: { Task { await refresh() } }
            )
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    headerArea
                    if sections.isEmpty {
                        filteredEmptyCard
                    } else {
                        ForEach(sections) { section in
                            sectionView(section)
                        }
                    }
                }
                .padding(.horizontal, horizontalPadding)
                .padding(.top, topPadding)
                .padding(.bottom, 32)
            }
            #if os(iOS)
            .scrollDismissesKeyboard(.immediately)
            .refreshable { await refresh() }
            #endif
            .animation(reduced ? nil : .spring(duration: 0.34, bounce: 0.14), value: layout)
            .animation(reduced ? nil : .spring(duration: 0.34, bounce: 0.14), value: filter)
            .animation(reduced ? nil : .spring(duration: 0.34, bounce: 0.14), value: selectedNetwork)
        }
    }

    private var horizontalPadding: CGFloat {
        #if os(macOS)
        return 24
        #else
        return 18
        #endif
    }

    private var topPadding: CGFloat {
        #if os(macOS)
        return 18
        #else
        return 8
        #endif
    }

    // MARK: - Header, Search & Filter Controls

    private var headerArea: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text("Devices")
                    .font(.title.bold())
                    .foregroundStyle(Color.coveeInk)
                    .accessibilityAddTraits(.isHeader)
                CoveePill(
                    text: "\(fleetCounts.online) of \(fleetCounts.total) online",
                    symbol: "circle.fill",
                    color: fleetCounts.online > 0 ? .coveeSuccess : .coveeMuted
                )
                Spacer(minLength: 0)
            }

            HStack(spacing: 10) {
                searchField
                #if os(macOS)
                filterChips
                #endif
            }

            #if os(iOS)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    filterChips
                    if runningNetworks.count > 1 {
                        networkChips
                    }
                }
            }
            #else
            if runningNetworks.count > 1 {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        networkChips
                    }
                }
            }
            #endif
        }
    }

    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Color.coveeMuted)
            TextField("Filter devices, IPs, or OS", text: $query)
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .submitLabel(.search)
                #endif
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(Color.coveeMuted)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear filter")
            }
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 40)
        .frame(maxWidth: 420)
        .coveeGlass(Capsule())
    }

    @ViewBuilder private var filterChips: some View {
        HStack(spacing: 6) {
            ForEach(DeviceFilter.allCases) { item in
                let active = filter == item
                Button {
                    filter = item
                } label: {
                    HStack(spacing: 5) {
                        if item == .online {
                            Circle()
                                .fill(active ? Color.white : Color.green)
                                .frame(width: 6, height: 6)
                        }
                        Text(item == .all ? "All (\(fleetCounts.total))" : "Online (\(fleetCounts.online))")
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(active ? Color.white : Color.primary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .coveeGlass(Capsule(), interactive: true, tint: active ? .coveeBlue : nil)
                }
                .buttonStyle(CoveePress())
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
    }

    @ViewBuilder private var networkChips: some View {
        let allActive = selectedNetwork == nil
        Button {
            selectedNetwork = nil
        } label: {
            Text("All networks")
                .font(.caption.weight(.medium))
                .foregroundStyle(allActive ? Color.coveeAccent : Color.coveeMuted)
                .padding(.horizontal, 11)
                .padding(.vertical, 6)
                .coveeGlass(Capsule(), interactive: true)
        }
        .buttonStyle(CoveePress())

        ForEach(runningNetworks) { network in
            let active = selectedNetwork == network.controlURL
            Button {
                selectedNetwork = active ? nil : network.controlURL
            } label: {
                Label(network.host, systemImage: "network")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(active ? Color.white : Color.primary)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .coveeGlass(Capsule(), interactive: true, tint: active ? .coveeBlue : nil)
            }
            .buttonStyle(CoveePress())
        }
    }

    // MARK: - Section & Grid / List Presentation

    private var gridColumns: [GridItem] {
        #if os(macOS)
        return [GridItem(.adaptive(minimum: 188, maximum: 240), spacing: 14)]
        #else
        if horizontalSizeClass == .regular {
            return [GridItem(.adaptive(minimum: 185, maximum: 230), spacing: 14)]
        }
        return [
            GridItem(.flexible(), spacing: 12),
            GridItem(.flexible(), spacing: 12)
        ]
        #endif
    }

    @ViewBuilder private func sectionView(_ section: DeviceSection) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if runningNetworks.count > 1 {
                HStack(spacing: 8) {
                    Image(systemName: "network")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.coveeAccent)
                    Text(section.host)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.coveeInk)
                    Text("\(section.onlineCount) of \(section.totalCount) online")
                        .font(.caption)
                        .foregroundStyle(Color.coveeMuted)
                    Spacer()
                }
                .padding(.top, 4)
            }

            if section.entries.isEmpty {
                Text("No visible devices")
                    .font(.callout)
                    .foregroundStyle(Color.coveeMuted)
                    .padding(18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .coveePanel(20)
            } else if layout == .list {
                LazyVStack(spacing: 10) {
                    ForEach(section.entries) { entry in
                        DeviceListRow(
                            entry: entry,
                            open: { selectedDevice = entry },
                            actions: { deviceMenuActions(entry) }
                        )
                    }
                }
            } else {
                LazyVGrid(columns: gridColumns, spacing: 13) {
                    ForEach(section.entries) { entry in
                        DeviceTile(
                            entry: entry,
                            open: { selectedDevice = entry },
                            actions: { deviceMenuActions(entry) }
                        )
                    }
                }
            }
        }
    }

    // MARK: - Toolbar

    @ToolbarContentBuilder private var toolbarContent: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button {
                layoutRaw = (layout == .grid ? DeviceLayout.list : .grid).rawValue
            } label: {
                Label(layout == .grid ? "List View" : "Grid View",
                      systemImage: layout == .grid ? "list.bullet" : "square.grid.2x2")
            }
            .help(layout == .grid ? "Switch to list view" : "Switch to grid view")

            Menu {
                Picker("Layout", selection: $layoutRaw) {
                    ForEach(DeviceLayout.allCases) { mode in
                        Label(mode.rawValue, systemImage: mode.symbol).tag(mode.rawValue)
                    }
                }
                Section("Sort by") {
                    Picker("Sort", selection: $sortRaw) {
                        ForEach(DeviceSort.allCases) { item in
                            Text(item.rawValue).tag(item.rawValue)
                        }
                    }
                }
                Divider()
                Button("Refresh", systemImage: "arrow.clockwise") {
                    Task { await refresh() }
                }
            } label: {
                Label("Display options", systemImage: "ellipsis.circle")
            }
        }
    }

    // MARK: - Quick Actions & Empty States

    @ViewBuilder private func deviceMenuActions(_ entry: DeviceEntry) -> some View {
        let target = RemoteTarget(peer: entry.peer, network: entry.networkControlURL)
        Button("Device Details", systemImage: "info.circle") {
            selectedDevice = entry
        }
        if target.canBeReached {
            Divider()
            #if os(iOS)
            if target.isMac {
                Button("Control Mac", systemImage: "iphone") {
                    controlSession = ControlSession(target: target)
                }
                .disabled(!entry.peer.online)
            }
            #endif
            Button("Open Terminal", systemImage: "terminal") {
                openTerminal(target)
            }
            .disabled(!entry.peer.online)

            Button("Share Screen", systemImage: "display") {
                shareScreen(target)
            }
            .disabled(!entry.peer.online)
        }
        if !entry.primaryIP.isEmpty {
            Divider()
            Button("Copy Address (\(entry.primaryIP))", systemImage: "doc.on.doc") {
                copyAddress(entry.primaryIP)
            }
        }
    }

    private func emptyState(
        badge: CoveeServiceBadge.Style,
        title: String,
        message: String,
        actionTitle: String,
        action: @escaping () -> Void
    ) -> some View {
        VStack(spacing: 16) {
            CoveeServiceBadge(style: badge, size: 58)
            VStack(spacing: 6) {
                Text(title)
                    .font(.title3.bold())
                    .foregroundStyle(Color.coveeInk)
                    .multilineTextAlignment(.center)
                Text(message)
                    .font(.callout)
                    .foregroundStyle(Color.coveeMuted)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button(actionTitle, action: action)
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .coveeTouchTarget()
                .padding(.top, 4)
        }
        .padding(28)
        .frame(maxWidth: 400)
        .coveePanel(28)
        .padding(24)
    }

    private var filteredEmptyCard: some View {
        VStack(spacing: 12) {
            Image(systemName: "magnifyingglass")
                .font(.title2.weight(.medium))
                .foregroundStyle(Color.coveeMuted)
            Text("No matching devices")
                .font(.headline)
                .foregroundStyle(Color.coveeInk)
            Text(filter == .online && query.isEmpty
                 ? "None of the visible devices are online right now."
                 : "Try another name, IP address, or clear your filters.")
                .font(.callout)
                .foregroundStyle(Color.coveeMuted)
                .multilineTextAlignment(.center)
            Button("Reset filters") {
                query = ""
                filter = .all
                selectedNetwork = nil
            }
            .buttonStyle(.bordered)
            .coveeTouchTarget()
            .padding(.top, 4)
        }
        .padding(28)
        .frame(maxWidth: .infinity)
        .coveePanel(24)
    }

    private func openTerminal(_ target: RemoteTarget) {
        #if os(iOS)
        terminalSession = TerminalSession(target: target, localName: controller.configuration.hostname)
        #else
        openWindow(id: "terminal", value: target)
        NSApplication.shared.activate()
        #endif
    }

    private func shareScreen(_ target: RemoteTarget) {
        #if os(iOS)
        screenSession = ScreenShareSession(target: target)
        #else
        if let url = URL(string: "vnc://" + target.address) {
            NSWorkspace.shared.open(url)
        }
        #endif
    }

    private func copyAddress(_ address: String) {
        CoveeClipboard.copy(address)
        copiedAddress = address
        copiedClearTask?.cancel()
        copiedClearTask = Task {
            try? await Task.sleep(for: .seconds(1.8))
            if !Task.isCancelled { copiedAddress = nil }
        }
    }

    private func refresh() async {
        guard !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        await controller.refreshStatus()
    }
}

// MARK: - Glass Device Tile (Grid)

private struct DeviceTile<Actions: View>: View {
    let entry: DeviceEntry
    let open: () -> Void
    @ViewBuilder let actions: () -> Actions

    @State private var hovering = false
    @Environment(\.accessibilityReduceMotion) private var reduced

    private var shape: RoundedRectangle {
        RoundedRectangle(cornerRadius: 23, style: .continuous)
    }

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            Button(action: open) {
                VStack(alignment: .leading, spacing: 6) {
                    Color.clear
                        .aspectRatio(1.58, contentMode: .fit)
                        .overlay {
                            DeviceArtworkView(kind: entry.kind, online: entry.peer.online)
                                .padding(.horizontal, 14)
                                .padding(.top, 10)
                        }
                        .padding(.top, 8)

                    VStack(alignment: .leading, spacing: 3) {
                        Text(entry.peer.displayName)
                            .font(.callout.weight(.semibold))
                            .foregroundStyle(.primary.opacity(entry.peer.online ? 1 : 0.52))
                            .lineLimit(1)
                            .truncationMode(.middle)

                        HStack(spacing: 5) {
                            Image(systemName: subtitleSymbol)
                                .font(.caption2.weight(.semibold))
                            Text(subtitleText)
                                .font(.system(.caption, design: entry.primaryIP.isEmpty ? .default : .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .foregroundStyle(.primary.opacity(entry.peer.online ? 0.68 : 0.45))
                    }
                    .padding(.leading, 14)
                    .padding(.trailing, 38)
                    .padding(.bottom, 13)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(shape)
                .coveeTileSurface(shape, interactive: true)
                .overlay(alignment: .topLeading) {
                    CoveeStatusDot(state: entry.peer.online ? .online : .offline, size: 10)
                        .padding(13)
                        .allowsHitTesting(false)
                }
                .overlay(alignment: .topTrailing) {
                    if let badge = topBadge {
                        CoveePill(text: badge.text, symbol: badge.symbol, color: badge.color)
                            .padding(10)
                            .allowsHitTesting(false)
                    }
                }
                .scaleEffect(!reduced && hovering ? 1.015 : 1)
                .animation(reduced ? nil : .spring(duration: 0.24, bounce: 0.16), value: hovering)
                #if os(iOS)
                .contentShape(.contextMenuPreview, shape)
                #endif
            }
            .buttonStyle(CoveePress())
            .contextMenu(menuItems: actions)
            #if os(macOS)
            .onHover { hovering = $0 }
            #endif
            .accessibilityLabel("\(entry.peer.displayName), \(entry.peer.online ? "Online" : "Offline")")
            .accessibilityValue(entry.primaryIP)

            Menu(content: actions) {
                Image(systemName: "ellipsis")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.primary.opacity(0.68))
                    #if os(iOS)
                    .frame(width: 44, height: 44)
                    #else
                    .frame(width: 34, height: 34)
                    #endif
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .padding(.bottom, 5)
            .padding(.trailing, 4)
            .accessibilityLabel("Options for \(entry.peer.displayName)")
        }
    }

    private var subtitleSymbol: String {
        if entry.peer.exitNode == true { return "globe" }
        return "point.3.connected.trianglepath.dotted"
    }

    private var subtitleText: String {
        if !entry.primaryIP.isEmpty { return entry.primaryIP }
        return entry.peer.online ? "Online" : "Offline"
    }

    private var topBadge: (text: String, symbol: String, color: Color)? {
        if entry.peer.exitNode == true {
            return ("Exit", "globe", .coveeAccent)
        }
        if entry.peer.offersExitNode {
            return ("Exit", "globe", .coveeMuted)
        }
        if !entry.peer.subnetRoutes.isEmpty {
            return ("Routes", "arrow.triangle.branch", .coveeAccent)
        }
        if entry.isRelayed {
            return ("Relayed", "arrow.triangle.swap", .orange)
        }
        if entry.hasNetworkSSH {
            return ("SSH", "key.fill", .coveeMuted)
        }
        return nil
    }
}

// MARK: - Frosted Device Row (List)

private struct DeviceListRow<Actions: View>: View {
    let entry: DeviceEntry
    let open: () -> Void
    @ViewBuilder let actions: () -> Actions

    @State private var hovering = false

    var body: some View {
        HStack(spacing: 8) {
            Button(action: open) {
                HStack(spacing: 14) {
                    ZStack(alignment: .topLeading) {
                        DeviceArtworkView(kind: entry.kind, online: entry.peer.online)
                            .frame(width: 64, height: 44)
                        CoveeStatusDot(state: entry.peer.online ? .online : .offline, size: 9)
                            .offset(x: -2, y: -2)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(entry.peer.displayName)
                                .font(.headline)
                                .foregroundStyle(.primary.opacity(entry.peer.online ? 1 : 0.52))
                                .lineLimit(1)
                            if let os = entry.peer.os, !os.isEmpty {
                                Text(os)
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(Color.coveeMuted)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(.primary.opacity(0.06), in: Capsule())
                            }
                        }
                        HStack(spacing: 8) {
                            if !entry.primaryIP.isEmpty {
                                Text(entry.primaryIP)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(Color.coveeMuted)
                                    .lineLimit(1)
                            }
                            if let role = entry.roleBadge {
                                CoveePill(
                                    text: role,
                                    symbol: entry.peer.exitNode == true || entry.peer.offersExitNode ? "globe" : "arrow.triangle.branch",
                                    color: entry.peer.exitNode == true ? .coveeAccent : .coveeMuted
                                )
                            }
                        }
                    }

                    Spacer(minLength: 0)

                    VStack(alignment: .trailing, spacing: 3) {
                        CoveePill(
                            text: entry.peer.online ? "Online" : "Offline",
                            symbol: entry.peer.online ? "circle.fill" : "circle",
                            color: entry.peer.online ? .coveeSuccess : .coveeMuted
                        )
                        if entry.isRelayed {
                            Text("Relayed")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.orange)
                        }
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(CoveePress())
            .contextMenu(menuItems: actions)

            Menu(content: actions) {
                Image(systemName: "ellipsis")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.coveeMuted)
                    .frame(width: 36, height: 36)
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .accessibilityLabel("Options for \(entry.peer.displayName)")
        }
        .padding(.vertical, 10)
        .padding(.leading, 14)
        .padding(.trailing, 8)
        .coveePanel(20)
        #if os(macOS)
        .brightness(hovering ? 0.02 : 0)
        .onHover { hovering = $0 }
        #endif
    }
}
