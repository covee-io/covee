import SwiftUI
#if os(macOS)
import AppKit
#endif

/// Full-bleed smoked-glass Connections gallery with studio hardware renders
/// and a live right-hand Covee network telemetry column on Mac.
struct DevicesView: View {
    @ObservedObject var controller: TunnelController
    var onOpenNetwork: () -> Void = {}
    var onOpenSettings: () -> Void = {}
    var onAddNetwork: () -> Void = {}

    @AppStorage("covee.wallpaper") private var wallpaperRaw = CoveeWallpaper.dusk.rawValue
    @AppStorage("covee.devices.layout") private var layoutRaw = DeviceLayout.grid.rawValue
    @AppStorage("covee.devices.sort") private var sortRaw = DeviceSort.status.rawValue
    @State private var filter: DeviceFilter = .all
    @State private var selectedNetwork: String?
    @State private var showsSearch = false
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
    @ObservedObject private var controlHost = ControlHost.shared
    @Environment(\.openWindow) private var openWindow
    #endif

    private var wallpaper: CoveeWallpaper { CoveeWallpaper(rawValue: wallpaperRaw) ?? .dusk }
    private var layout: DeviceLayout { DeviceLayout(rawValue: layoutRaw) ?? .grid }
    private var sort: DeviceSort { DeviceSort(rawValue: sortRaw) ?? .status }
    private var runningNetworks: [NetworkConnection] { controller.connections.running }
    private var fleetCounts: (online: Int, total: Int) { DeviceCatalog.counts(in: runningNetworks) }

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

    private var allFilteredEntries: [DeviceEntry] {
        sections.flatMap(\.entries)
    }

    var body: some View {
        GeometryReader { proxy in
            #if os(macOS)
            let showRightRail = proxy.size.width >= 820 && controller.connected
            #else
            let showRightRail = false
            #endif

            VStack(alignment: .leading, spacing: 14) {
                headerRow
                    .padding(.horizontal, horizontalPadding)
                    .padding(.top, topPadding)

                if showsSearch && controller.connected && fleetCounts.total > 0 {
                    searchAndFilterBar
                        .padding(.horizontal, horizontalPadding)
                        .transition(.move(edge: .top).combined(with: .opacity))
                }

                if !controller.connected {
                    disconnectedState
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        #if os(macOS)
                        if showRightRail {
                            HStack(alignment: .top, spacing: 18) {
                                mainDeviceGrid(wide: proxy.size.width >= 1060)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                macTelemetryColumn
                                    .frame(width: 288)
                            }
                            .padding(.horizontal, horizontalPadding)
                            .padding(.bottom, 28)
                        } else {
                            mainDeviceGrid(wide: false)
                                .padding(.horizontal, horizontalPadding)
                                .padding(.bottom, bottomPadding)
                        }
                        #else
                        VStack(alignment: .leading, spacing: 16) {
                            iosNetworkSummaryBanner
                            mainDeviceGrid(wide: false)
                        }
                        .padding(.horizontal, horizontalPadding)
                        .padding(.bottom, bottomPadding)
                        #endif
                    }
                    .scrollContentBackground(.hidden)
                    #if os(iOS)
                    .scrollDismissesKeyboard(.immediately)
                    .refreshable { await refresh() }
                    #endif
                }
            }
            .animation(reduced ? nil : .spring(duration: 0.30, bounce: 0.14), value: showsSearch)
            .animation(reduced ? nil : .spring(duration: 0.30, bounce: 0.14), value: layout)
            .animation(reduced ? nil : .spring(duration: 0.30, bounce: 0.14), value: filter)
        }
        .overlay(alignment: .bottom) {
            if let copiedAddress {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(Color.coveeMint)
                    Text("Copied \(copiedAddress)")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Color.coveeInk)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .coveeGlass(Capsule())
                .padding(.bottom, toastBottomPadding)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(reduced ? nil : .spring(duration: 0.3, bounce: 0.16), value: copiedAddress)
        .sheet(item: $selectedDevice) { entry in
            DeviceDetailView(
                network: entry.networkControlURL,
                peerID: entry.peer.id,
                controller: controller,
                showsCloseButton: true
            )
            .preferredColorScheme(wallpaper.colorScheme)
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

    private var horizontalPadding: CGFloat {
        #if os(macOS)
        return 4
        #else
        return 18
        #endif
    }

    private var topPadding: CGFloat {
        #if os(macOS)
        return 4
        #else
        return 14
        #endif
    }

    private var bottomPadding: CGFloat {
        #if os(macOS)
        return 28
        #else
        return 104
        #endif
    }

    private var toastBottomPadding: CGFloat {
        #if os(macOS)
        return 18
        #else
        return 92
        #endif
    }

    // MARK: - Editorial Header + Circular Glass Actions

    private var headerRow: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Connections")
                    .font(.system(size: 30, weight: .bold))
                    .foregroundStyle(Color.coveeInk)
                    .accessibilityAddTraits(.isHeader)
                Text(headerSubtitle)
                    .font(.subheadline)
                    .foregroundStyle(Color.coveeMuted)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            HStack(spacing: 10) {
                // Palette / Wallpaper & View Menu
                Menu {
                    Section("Backdrop") {
                        ForEach(CoveeWallpaper.allCases) { option in
                            Button {
                                wallpaperRaw = option.rawValue
                            } label: {
                                Label(option.title, systemImage: wallpaperRaw == option.rawValue ? "checkmark" : "photo")
                            }
                        }
                    }
                    Divider()
                    Picker("Layout", selection: $layoutRaw) {
                        ForEach(DeviceLayout.allCases) { mode in
                            Label(mode.rawValue, systemImage: mode.symbol).tag(mode.rawValue)
                        }
                    }
                    Picker("Sort by", selection: $sortRaw) {
                        ForEach(DeviceSort.allCases) { item in
                            Text(item.rawValue).tag(item.rawValue)
                        }
                    }
                    Divider()
                    Button("Refresh", systemImage: "arrow.clockwise") {
                        Task { await refresh() }
                    }
                } label: {
                    Image(systemName: "paintpalette")
                        .font(.system(size: 15, weight: .medium))
                        .foregroundStyle(Color.coveeInk)
                        .frame(width: 38, height: 38)
                        .coveeGlass(Circle(), interactive: true)
                        .contentShape(Circle())
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .buttonStyle(.plain)
                .help("Backdrop and display options")
                .accessibilityLabel("Backdrop and display options")

                // Search toggle
                CoveeGlassCircleButton(action: {
                    showsSearch.toggle()
                    if !showsSearch {
                        query = ""
                        filter = .all
                    }
                }) {
                    Image(systemName: showsSearch ? "xmark" : "magnifyingglass")
                        .font(.system(size: 15, weight: .medium))
                }
                .help("Search devices")
                .accessibilityLabel("Search devices")

                // Prominent white "+" circle
                CoveeGlassCircleButton(action: onAddNetwork, prominent: true) {
                    Image(systemName: "plus")
                        .font(.system(size: 16, weight: .bold))
                }
                .help("Add network")
                .accessibilityLabel("Add network")
            }
        }
    }

    private var headerSubtitle: String {
        #if os(macOS)
        let local = "This Mac"
        #else
        let local = "This iPhone"
        #endif
        if !controller.connected {
            return "\(local) and your private Covee network"
        }
        if runningNetworks.count > 1 {
            return "\(local) across \(runningNetworks.count) encrypted networks"
        }
        if let host = runningNetworks.first?.host {
            return "\(local), \(host) and your private network"
        }
        return "\(local), Covee and your private network"
    }

    // MARK: - Expandable Smoked-Glass Search & Filter Bar

    private var searchAndFilterBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.subheadline)
                    .foregroundStyle(Color.coveeMuted)
                TextField("Filter devices, IPs, or OS", text: $query)
                    .textFieldStyle(.plain)
                    .foregroundStyle(Color.coveeInk)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .submitLabel(.search)
                    #endif
                if !query.isEmpty {
                    Button { query = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(Color.coveeMuted)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 14)
            .frame(height: 36)
            .coveeGlass(Capsule())

            ForEach(DeviceFilter.allCases) { item in
                let active = filter == item
                Button { filter = item } label: {
                    HStack(spacing: 5) {
                        if item == .online {
                            CoveeStatusDot(state: .online, size: 6)
                        }
                        Text(item == .all ? "All (\(fleetCounts.total))" : "Online (\(fleetCounts.online))")
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(active ? (wallpaper.colorScheme == .dark ? Color.black : Color.white) : Color.coveeInk)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background {
                        if active {
                            Capsule().fill(wallpaper.colorScheme == .dark ? Color.white : Color.coveeInk)
                        } else {
                            Capsule().fill(.clear).coveeGlass(Capsule(), interactive: true)
                        }
                    }
                }
                .buttonStyle(CoveePress())
            }
        }
    }

    // MARK: - Main Device Grid / List

    private func gridColumns(wide: Bool) -> [GridItem] {
        #if os(macOS)
        let count = wide ? 3 : 2
        return Array(repeating: GridItem(.flexible(), spacing: 15), count: count)
        #else
        if horizontalSizeClass == .regular {
            return [GridItem(.adaptive(minimum: 195, maximum: 260), spacing: 14)]
        }
        return [
            GridItem(.flexible(), spacing: 12),
            GridItem(.flexible(), spacing: 12)
        ]
        #endif
    }

    @ViewBuilder private func mainDeviceGrid(wide: Bool) -> some View {
        let showLocalCard = query.isEmpty && filter == .all && selectedNetwork == nil
        if allFilteredEntries.isEmpty && !showLocalCard {
            filteredEmptyCard
        } else if layout == .list {
            LazyVStack(spacing: 10) {
                if showLocalCard, let primary = runningNetworks.first {
                    localDeviceRow(primary)
                }
                ForEach(sections) { section in
                    if runningNetworks.count > 1 {
                        networkSectionLabel(section)
                    }
                    ForEach(section.entries) { entry in
                        DeviceListRow(
                            entry: entry,
                            open: { selectedDevice = entry },
                            actions: { deviceMenuActions(entry) }
                        )
                    }
                }
            }
        } else {
            LazyVStack(alignment: .leading, spacing: 18) {
                if runningNetworks.count <= 1 {
                    LazyVGrid(columns: gridColumns(wide: wide), spacing: 15) {
                        if showLocalCard, let primary = runningNetworks.first {
                            localDeviceCard(primary)
                        }
                        ForEach(allFilteredEntries) { entry in
                            DeviceCard(
                                entry: entry,
                                open: { selectedDevice = entry },
                                actions: { deviceMenuActions(entry) }
                            )
                        }
                    }
                } else {
                    ForEach(Array(sections.enumerated()), id: \.element.id) { idx, section in
                        VStack(alignment: .leading, spacing: 12) {
                            networkSectionLabel(section)
                            LazyVGrid(columns: gridColumns(wide: wide), spacing: 15) {
                                if idx == 0, showLocalCard, let primary = runningNetworks.first {
                                    localDeviceCard(primary)
                                }
                                ForEach(section.entries) { entry in
                                    DeviceCard(
                                        entry: entry,
                                        open: { selectedDevice = entry },
                                        actions: { deviceMenuActions(entry) }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func networkSectionLabel(_ section: DeviceSection) -> some View {
        HStack(spacing: 8) {
            CoveeStatusDot(state: section.onlineCount > 0 ? .online : .offline, size: 7)
            Text(section.host)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Color.coveeInk)
            Text("· \(section.onlineCount) of \(section.totalCount) online")
                .font(.caption)
                .foregroundStyle(Color.coveeMuted)
            Spacer()
        }
        .padding(.top, 2)
    }

    // MARK: - "This Mac" / "This iPhone" Hero Card

    private func localDeviceCard(_ connection: NetworkConnection) -> some View {
        #if os(macOS)
        let statusTag = "This Mac"
        let kind: DeviceKind = .macBook
        let footerIcon = controlHost.enabled ? "iphone.gen3.radiowaves.left.and.right" : "lock.shield"
        let footerText = controlHost.enabled ? "Remote control ready" : "\(fleetCounts.online) of \(fleetCounts.total) online"
        #else
        let statusTag = "This iPhone"
        let kind: DeviceKind = .iPhone
        let footerIcon = "lock.shield"
        let footerText = "\(fleetCounts.online) of \(fleetCounts.total) online"
        #endif
        let localName = controller.hostname(on: connection.controlURL)
        let localIP = connection.status.ips.first { !$0.contains(":") } ?? connection.status.ips.first ?? ""
        let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)

        return ZStack(alignment: .topTrailing) {
            Button(action: onOpenNetwork) {
                VStack(alignment: .leading, spacing: 0) {
                    // Top status row
                    HStack(spacing: 6) {
                        CoveeStatusDot(state: .online, size: 8)
                        Text(statusTag)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Color.coveeInk.opacity(0.92))
                        Spacer(minLength: 28)
                    }
                    .padding(.bottom, 8)

                    // Studio hardware hero
                    DeviceArtworkView(kind: kind, online: true)
                        .frame(maxWidth: .infinity)
                        .frame(height: 112)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)

                    Spacer(minLength: 10)

                    // Editorial 3-line footer
                    VStack(alignment: .leading, spacing: 3) {
                        Text(localName.isEmpty ? statusTag : localName)
                            .font(.system(size: 16, weight: .bold))
                            .foregroundStyle(Color.coveeInk)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(localIP.isEmpty ? connection.host : "\(localIP) · \(connection.host)")
                            .font(.caption)
                            .foregroundStyle(Color.coveeMuted)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        HStack(spacing: 5) {
                            Image(systemName: footerIcon)
                                .font(.caption2)
                            Text(footerText)
                                .font(.caption)
                                .lineLimit(1)
                        }
                        .foregroundStyle(Color.coveeInk.opacity(0.72))
                        .padding(.top, 2)
                    }
                }
                .padding(16)
                .frame(maxWidth: .infinity, minHeight: 242, alignment: .leading)
                .coveeTileSurface(shape, interactive: true)
            }
            .buttonStyle(CoveePress())

            Menu {
                if !localIP.isEmpty {
                    Button("Copy Address (\(localIP))", systemImage: "doc.on.doc") { copyAddress(localIP) }
                }
                Button("Network Settings", systemImage: "network", action: onOpenNetwork)
                Button("Settings", systemImage: "gearshape", action: onOpenSettings)
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Color.coveeInk.opacity(0.78))
                    .frame(width: 34, height: 34)
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .padding(.top, 8)
            .padding(.trailing, 8)
        }
    }

    private func localDeviceRow(_ connection: NetworkConnection) -> some View {
        #if os(macOS)
        let label = "This Mac"
        let kind: DeviceKind = .macBook
        #else
        let label = "This iPhone"
        let kind: DeviceKind = .iPhone
        #endif
        let localName = controller.hostname(on: connection.controlURL)
        let localIP = connection.status.ips.first { !$0.contains(":") } ?? connection.status.ips.first ?? ""

        return Button(action: onOpenNetwork) {
            HStack(spacing: 14) {
                DeviceArtworkView(kind: kind, online: true)
                    .frame(width: 58, height: 42)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        CoveeStatusDot(state: .online, size: 7)
                        Text(localName.isEmpty ? label : localName)
                            .font(.headline)
                            .foregroundStyle(Color.coveeInk)
                        Text(label)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(Color.coveeMuted)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(.white.opacity(0.10), in: Capsule())
                    }
                    Text(localIP)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(Color.coveeMuted)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.coveeMuted)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .coveePanel(20)
        }
        .buttonStyle(CoveePress())
    }

    // MARK: - Right-Side Live Telemetry Column (macOS)

    #if os(macOS)
    private var macTelemetryColumn: some View {
        let primary = runningNetworks.first
        let primaryIP = primary?.status.ips.first { !$0.contains(":") } ?? primary?.status.ips.first ?? ""
        let consoleURL = runningNetworks.compactMap(\.status.consoleURL).first
        let onlinePeers = runningNetworks.flatMap { net in
            net.status.peers.filter(\.online).map { DeviceEntry(networkControlURL: net.controlURL, networkHost: net.host, peer: $0) }
        }
        let offlinePeers = runningNetworks.flatMap { $0.status.peers.filter { !$0.online } }
        let exitInUse = runningNetworks.exitNodeInUse

        return VStack(spacing: 14) {
            // Main Covee Network Telemetry Card
            VStack(alignment: .leading, spacing: 14) {
                // Header
                HStack(spacing: 8) {
                    CoveeMarkIcon(size: 16)
                        .foregroundStyle(Color.coveeInk)
                        .frame(width: 26, height: 26)
                        .background(.white.opacity(0.12), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    Text("Covee")
                        .font(.headline.bold())
                        .foregroundStyle(Color.coveeInk)
                    Spacer()

                    Button {
                        Task { await refresh() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(Color.coveeInk)
                            .frame(width: 28, height: 28)
                            .background(.white.opacity(0.10), in: Circle())
                            .overlay(Circle().stroke(.white.opacity(0.18), lineWidth: 0.75))
                    }
                    .buttonStyle(CoveePress())
                    .help("Refresh")

                    if let consoleURL {
                        Link(destination: consoleURL) {
                            HStack(spacing: 4) {
                                Text("Open")
                                Image(systemName: "arrow.up.right")
                                    .font(.caption2.weight(.semibold))
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color.coveeInk)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 6)
                            .background(.white.opacity(0.10), in: Capsule())
                            .overlay(Capsule().stroke(.white.opacity(0.20), lineWidth: 0.75))
                        }
                        .buttonStyle(CoveePress())
                    } else {
                        Button(action: onOpenNetwork) {
                            HStack(spacing: 4) {
                                Text("Open")
                                Image(systemName: "arrow.up.right")
                                    .font(.caption2.weight(.semibold))
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color.coveeInk)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 6)
                            .background(.white.opacity(0.10), in: Capsule())
                            .overlay(Capsule().stroke(.white.opacity(0.20), lineWidth: 0.75))
                        }
                        .buttonStyle(CoveePress())
                    }
                }

                // Sub-header telemetry line
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    let parts = [
                        primaryIP.isEmpty ? nil : primaryIP,
                        "Running",
                        context.date.formatted(date: .omitted, time: .shortened)
                    ].compactMap { $0 }
                    Text(parts.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(Color.coveeMuted)
                }

                if onlinePeers.isEmpty {
                    Text("No other devices online right now.")
                        .font(.caption)
                        .foregroundStyle(Color.coveeMuted)
                        .padding(.vertical, 8)
                } else {
                    VStack(alignment: .leading, spacing: 14) {
                        ForEach(onlinePeers.prefix(4)) { entry in
                            telemetryPeerRow(entry)
                        }
                        if onlinePeers.count > 4 {
                            Text("+\(onlinePeers.count - 4) more online devices")
                                .font(.caption)
                                .foregroundStyle(Color.coveeMuted)
                        }
                    }
                }

                Divider().overlay(Color.white.opacity(0.12))

                VStack(alignment: .leading, spacing: 3) {
                    if !offlinePeers.isEmpty {
                        let names = offlinePeers.prefix(2).map(\.displayName).joined(separator: ", ")
                        let suffix = offlinePeers.count > 2 ? " +\(offlinePeers.count - 2)" : ""
                        Text("Offline · \(names)\(suffix)")
                            .font(.caption)
                            .foregroundStyle(Color.coveeMuted)
                            .lineLimit(1)
                    } else {
                        Text("All \(fleetCounts.total) visible devices are online.")
                            .font(.caption)
                            .foregroundStyle(Color.coveeMuted)
                    }
                    if let memory = controller.providerStatus.memoryMB {
                        Text("Encrypted mesh · \(memory) MB extension memory")
                            .font(.caption2)
                            .foregroundStyle(Color.coveeMuted.opacity(0.8))
                    } else if let host = primary?.host {
                        Text("Encrypted mesh on \(host)")
                            .font(.caption2)
                            .foregroundStyle(Color.coveeMuted.opacity(0.8))
                    }
                }
            }
            .padding(18)
            .coveePanel(24)

            // Quick-Action Card 1: Remote Control of this Mac
            quickActionCard(
                badge: .control,
                title: "Remote control",
                subtitle: controlHost.enabled
                    ? (controlHost.pairingRequest != nil ? "Pairing request waiting" : "Listening for iPhone & iPad")
                    : "Off · Turn on in Settings",
                action: onOpenSettings
            )

            // Quick-Action Card 2: Exit Node
            quickActionCard(
                badge: .exitNode,
                title: "Exit node",
                subtitle: exitInUse.flatMap { inUse in
                    inUse.network.status.peers.first(where: { $0.id == inUse.id })?.displayName
                } ?? "Direct internet",
                action: onOpenNetwork
            )
        }
    }

    private func telemetryPeerRow(_ entry: DeviceEntry) -> some View {
        let pathText = entry.isRelayed ? "Relayed" : (entry.peer.currentPath == .direct ? "Direct" : "Online")
        let roleText = entry.roleBadge ?? (entry.peer.os?.isEmpty == false ? entry.peer.os! : entry.kind.label)
        return Button {
            selectedDevice = entry
        } label: {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 6) {
                    CoveeStatusDot(state: entry.isRelayed ? .pending : .online, size: 7)
                    Text(entry.peer.displayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.coveeInk)
                        .lineLimit(1)
                    Spacer()
                    Text(pathText)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(entry.isRelayed ? Color.orange : Color.coveeMuted)
                }

                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Address")
                            .font(.caption2)
                            .foregroundStyle(Color.coveeMuted)
                        Text(entry.primaryIP)
                            .font(.system(.caption, design: .monospaced).weight(.semibold))
                            .foregroundStyle(Color.coveeInk)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 4)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Type")
                            .font(.caption2)
                            .foregroundStyle(Color.coveeMuted)
                        Text(roleText)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color.coveeInk)
                            .lineLimit(1)
                    }
                }

                // Subtle live link path line (green for direct/online, amber for relayed)
                LinkTraceLine(relayed: entry.isRelayed, seed: entry.peer.id.hashValue)
                    .frame(height: 14)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func quickActionCard(
        badge: CoveeServiceBadge.Style,
        title: String,
        subtitle: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                CoveeServiceBadge(style: badge, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.coveeInk)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(Color.coveeMuted)
                        .lineLimit(1)
                }
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.coveeMuted)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 13)
            .contentShape(Rectangle())
            .coveePanel(20)
        }
        .buttonStyle(CoveePress())
    }
    #endif

    // MARK: - iOS Compact Live Network Strip

    #if os(iOS)
    private var iosNetworkSummaryBanner: some View {
        let primary = runningNetworks.first
        let primaryIP = primary?.status.ips.first { !$0.contains(":") } ?? primary?.status.ips.first ?? ""
        let consoleURL = runningNetworks.compactMap(\.status.consoleURL).first
        return HStack(spacing: 12) {
            CoveeMarkIcon(size: 16)
                .foregroundStyle(Color.coveeInk)
                .frame(width: 32, height: 32)
                .background(.white.opacity(0.12), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    CoveeStatusDot(state: .online, size: 7)
                    Text(primary?.host ?? "Covee")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.coveeInk)
                        .lineLimit(1)
                }
                Text("\(primaryIP) · \(fleetCounts.online) of \(fleetCounts.total) online")
                    .font(.caption)
                    .foregroundStyle(Color.coveeMuted)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            if let consoleURL {
                Link(destination: consoleURL) {
                    HStack(spacing: 4) {
                        Text("Open")
                        Image(systemName: "arrow.up.right").font(.caption2.weight(.semibold))
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.coveeInk)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(.white.opacity(0.12), in: Capsule())
                    .overlay(Capsule().stroke(.white.opacity(0.22), lineWidth: 0.75))
                }
            }
        }
        .padding(.horizontal, 15)
        .padding(.vertical, 12)
        .coveePanel(20)
    }
    #endif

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

    private var disconnectedState: some View {
        VStack(spacing: 16) {
            CoveeServiceBadge(style: .network, size: 58)
            VStack(spacing: 6) {
                Text("Connect to see devices")
                    .font(.title3.bold())
                    .foregroundStyle(Color.coveeInk)
                Text("Devices appear once Covee connects to your private network coordinator.")
                    .font(.callout)
                    .foregroundStyle(Color.coveeMuted)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button("Go to Network", action: onOpenNetwork)
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .coveeTouchTarget()
                .padding(.top, 4)
        }
        .padding(30)
        .frame(maxWidth: 400)
        .coveePanel(26)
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

// MARK: - Editorial Smoked-Glass Device Card

private struct DeviceCard<Actions: View>: View {
    let entry: DeviceEntry
    let open: () -> Void
    @ViewBuilder let actions: () -> Actions

    @State private var hovering = false
    @Environment(\.accessibilityReduceMotion) private var reduced

    private var shape: RoundedRectangle {
        RoundedRectangle(cornerRadius: 24, style: .continuous)
    }

    private var statusState: CoveeStatusDot.State {
        if !entry.peer.online { return .offline }
        if entry.isRelayed { return .pending }
        return .online
    }

    private var statusText: String {
        if !entry.peer.online { return "Offline" }
        if entry.isRelayed { return "Relayed" }
        if entry.peer.currentPath == .direct { return "Direct" }
        return "Online"
    }

    private var metadataSubtitle: String {
        let os = entry.peer.os?.trimmingCharacters(in: .whitespacesAndNewlines)
        let left = (os?.isEmpty == false) ? os! : entry.kind.label
        if !entry.primaryIP.isEmpty {
            return "\(left) · \(entry.primaryIP)"
        }
        return left
    }

    private var capabilityLine: (symbol: String, text: String) {
        if !entry.peer.online {
            return ("moon.zzz", "Offline")
        }
        if entry.peer.exitNode == true {
            return ("globe", "Exit node in use")
        }
        if entry.peer.offersExitNode {
            return ("globe", "Offers exit node")
        }
        if !entry.peer.subnetRoutes.isEmpty {
            let count = entry.peer.subnetRoutes.count
            return ("arrow.triangle.branch", count == 1 ? "1 local subnet" : "\(count) local subnets")
        }
        if entry.hasNetworkSSH {
            return ("key", "Network SSH ready")
        }
        if entry.canBeReached {
            return ("terminal", "Terminal & Screen")
        }
        return ("iphone", "Mobile device")
    }

    var body: some View {
        ZStack(alignment: .topTrailing) {
            Button(action: open) {
                VStack(alignment: .leading, spacing: 0) {
                    // Top status row (● Direct / ● Relayed / ● Offline)
                    HStack(spacing: 6) {
                        CoveeStatusDot(state: statusState, size: 8)
                        Text(statusText)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Color.coveeInk.opacity(entry.peer.online ? 0.92 : 0.62))
                        Spacer(minLength: 28)
                    }
                    .padding(.bottom, 8)

                    // Centered studio hardware render
                    DeviceArtworkView(kind: entry.kind, online: entry.peer.online)
                        .frame(maxWidth: .infinity)
                        .frame(height: 112)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)

                    Spacer(minLength: 10)

                    // Editorial 3-line footer
                    VStack(alignment: .leading, spacing: 3) {
                        Text(entry.peer.displayName)
                            .font(.system(size: 16, weight: .bold))
                            .foregroundStyle(Color.coveeInk.opacity(entry.peer.online ? 1 : 0.62))
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Text(metadataSubtitle)
                            .font(.caption)
                            .foregroundStyle(Color.coveeMuted)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        let cap = capabilityLine
                        HStack(spacing: 5) {
                            Image(systemName: cap.symbol)
                                .font(.caption2)
                            Text(cap.text)
                                .font(.caption)
                                .lineLimit(1)
                        }
                        .foregroundStyle(Color.coveeInk.opacity(entry.peer.online ? 0.72 : 0.45))
                        .padding(.top, 2)
                    }
                }
                .padding(16)
                .frame(maxWidth: .infinity, minHeight: 242, alignment: .leading)
                .contentShape(shape)
                .coveeTileSurface(shape, interactive: true)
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
            .accessibilityLabel("\(entry.peer.displayName), \(statusText)")
            .accessibilityValue(entry.primaryIP)

            Menu(content: actions) {
                Image(systemName: "ellipsis")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Color.coveeInk.opacity(0.78))
                    #if os(iOS)
                    .frame(width: 40, height: 40)
                    #else
                    .frame(width: 34, height: 34)
                    #endif
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .padding(.top, 8)
            .padding(.trailing, 8)
            .accessibilityLabel("Options for \(entry.peer.displayName)")
        }
    }
}

// MARK: - Subtle Live Link Trace (Right Panel)

private struct LinkTraceLine: View {
    let relayed: Bool
    let seed: Int

    var body: some View {
        Canvas { context, size in
            let midY = size.height * 0.76
            let color = relayed ? Color.orange.opacity(0.85) : Color.coveeMint.opacity(0.92)
            var path = Path()
            path.move(to: CGPoint(x: 0, y: midY))
            if relayed {
                path.addLine(to: CGPoint(x: size.width, y: midY))
                context.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [4, 4]))
            } else {
                // Clean pulse baseline indicating active direct/encrypted path
                let offset = CGFloat(abs(seed) % 3) * 0.12
                let p1 = size.width * (0.36 + offset)
                let p2 = p1 + 8
                let p3 = p2 + 7
                let p4 = p3 + 9
                let p5 = p4 + 7
                path.addLine(to: CGPoint(x: p1, y: midY))
                path.addLine(to: CGPoint(x: p2, y: size.height * 0.22))
                path.addLine(to: CGPoint(x: p3, y: midY))
                path.addLine(to: CGPoint(x: p4, y: size.height * 0.36))
                path.addLine(to: CGPoint(x: p5, y: midY))
                path.addLine(to: CGPoint(x: size.width, y: midY))
                context.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
            }
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Smoked-Glass Device Row (List Mode)

private struct DeviceListRow<Actions: View>: View {
    let entry: DeviceEntry
    let open: () -> Void
    @ViewBuilder let actions: () -> Actions

    @State private var hovering = false

    var body: some View {
        HStack(spacing: 8) {
            Button(action: open) {
                HStack(spacing: 14) {
                    DeviceArtworkView(kind: entry.kind, online: entry.peer.online)
                        .frame(width: 58, height: 42)

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            CoveeStatusDot(state: entry.peer.online ? (entry.isRelayed ? .pending : .online) : .offline, size: 7)
                            Text(entry.peer.displayName)
                                .font(.headline)
                                .foregroundStyle(Color.coveeInk.opacity(entry.peer.online ? 1 : 0.6))
                                .lineLimit(1)
                            if let os = entry.peer.os, !os.isEmpty {
                                Text(os)
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(Color.coveeMuted)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(.white.opacity(0.10), in: Capsule())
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

                    Text(entry.peer.online ? (entry.isRelayed ? "Relayed" : (entry.peer.currentPath == .direct ? "Direct" : "Online")) : "Offline")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(entry.peer.online ? (entry.isRelayed ? Color.orange : Color.coveeMint) : Color.coveeMuted)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(CoveePress())
            .contextMenu(menuItems: actions)

            Menu(content: actions) {
                Image(systemName: "ellipsis")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Color.coveeMuted)
                    .frame(width: 34, height: 34)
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
        .brightness(hovering ? 0.03 : 0)
        .onHover { hovering = $0 }
        #endif
    }
}
