import Foundation

/// Hardware category inferred from a peer's reported OS, name and role.
enum DeviceKind: String, CaseIterable, Equatable, Hashable {
    case macBook
    case macStudio
    case macMini
    case iMac
    case macPro
    case iPhone
    case iPad
    case server
    case workstation

    /// Human-readable hardware label for accessibility and search.
    var label: String {
        switch self {
        case .macBook: return "MacBook"
        case .macStudio: return "Mac Studio"
        case .macMini: return "Mac mini"
        case .iMac: return "iMac"
        case .macPro: return "Mac Pro"
        case .iPhone: return "iPhone"
        case .iPad: return "iPad"
        case .server: return "Server"
        case .workstation: return "Computer"
        }
    }

    var symbol: String {
        switch self {
        case .macBook: return "laptopcomputer"
        case .macStudio: return "macstudio"
        case .macMini: return "macmini"
        case .iMac: return "desktopcomputer"
        case .macPro: return "macpro.gen3"
        case .iPhone: return "iphone"
        case .iPad: return "ipad.landscape"
        case .server: return "server.rack"
        case .workstation: return "display"
        }
    }

    /// Picks the closest hardware illustration for a peer based on its OS, name and network role.
    static func infer(peer: PeerStatus) -> DeviceKind {
        let os = (peer.os ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let name = peer.displayName.lowercased()

        if os == "ipados" || name.contains("ipad") { return .iPad }
        if os == "ios" || name.contains("iphone") { return .iPhone }

        if os == "macos" || os == "darwin" || name.contains("mac") || name.contains("mbp") || name.contains("mba") {
            if name.contains("studio") { return .macStudio }
            if name.contains("mini") { return .macMini }
            if name.contains("imac") { return .iMac }
            if name.contains("macpro") || name.contains("mac-pro") { return .macPro }
            return .macBook
        }

        if os == "linux" || os == "freebsd" || os == "openbsd" || os == "netbsd"
            || name == "console" || name == "gateway" || name == "hosts"
            || name.contains("server") || name.contains("nas") || name.contains("router")
            || name.contains("build") || name.contains("node") || name.contains("spark")
            || !peer.subnetRoutes.isEmpty {
            return .server
        }

        if os == "windows" { return .workstation }
        if peer.offersExitNode { return .server }
        return .workstation
    }
}

enum DeviceLayout: String, CaseIterable, Identifiable {
    case grid = "Grid"
    case list = "List"

    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .grid: return "square.grid.2x2"
        case .list: return "list.bullet"
        }
    }
}

enum DeviceSort: String, CaseIterable, Identifiable {
    case status = "Online first"
    case name = "Name"

    var id: String { rawValue }
}

enum DeviceFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case online = "Online"

    var id: String { rawValue }
}

/// One device entry paired with the network it belongs to.
struct DeviceEntry: Equatable, Identifiable {
    let networkControlURL: String
    let networkHost: String
    let peer: PeerStatus

    var id: String { networkControlURL + " " + peer.id }
    var kind: DeviceKind { DeviceKind.infer(peer: peer) }

    /// Preferred overlay address: IPv4 when present, otherwise the first reported address.
    var primaryIP: String {
        peer.ips.first { !$0.contains(":") } ?? peer.ips.first ?? ""
    }

    /// Short role caption when the device plays a special role in the network.
    var roleBadge: String? {
        if peer.exitNode == true { return "Exit node" }
        if peer.offersExitNode { return "Exit available" }
        if !peer.subnetRoutes.isEmpty {
            let count = peer.subnetRoutes.count
            return count == 1 ? "1 subnet" : "\(count) subnets"
        }
        return nil
    }

    var isRelayed: Bool { peer.online && peer.isRelayed }
    var hasNetworkSSH: Bool { !(peer.sshHostKeys ?? []).isEmpty }

    var canBeReached: Bool {
        !["ios", "ipados", "tvos", "watchos"].contains((peer.os ?? "").lowercased())
    }
}

/// A network section ready for display in the Devices gallery.
struct DeviceSection: Equatable, Identifiable {
    let controlURL: String
    let host: String
    let entries: [DeviceEntry]
    let totalCount: Int
    let onlineCount: Int

    var id: String { controlURL }
}

/// Pure filtering, sorting, and counting helpers for the Devices screen.
enum DeviceCatalog {
    static func counts(in connections: [NetworkConnection]) -> (online: Int, total: Int) {
        var online = 0
        var total = 0
        for connection in connections {
            total += connection.status.peers.count
            online += connection.status.peers.filter(\.online).count
        }
        return (online, total)
    }

    static func sections(
        from connections: [NetworkConnection],
        query: String,
        filter: DeviceFilter,
        sort: DeviceSort,
        selectedNetwork: String? = nil
    ) -> [DeviceSection] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filteredConnections = selectedNetwork.map { selected in
            connections.filter { $0.controlURL == selected }
        } ?? connections

        return filteredConnections.compactMap { connection in
            let allPeers = connection.status.peers
            let onlineCount = allPeers.filter(\.online).count
            let matching = allPeers.compactMap { peer -> DeviceEntry? in
                if filter == .online && !peer.online { return nil }
                if !needle.isEmpty && !matches(peer: peer, host: connection.host, needle: needle) {
                    return nil
                }
                return DeviceEntry(networkControlURL: connection.controlURL, networkHost: connection.host, peer: peer)
            }
            let ordered = sortEntries(matching, by: sort)
            if ordered.isEmpty && (!needle.isEmpty || filter == .online) {
                return nil
            }
            return DeviceSection(
                controlURL: connection.controlURL,
                host: connection.host,
                entries: ordered,
                totalCount: allPeers.count,
                onlineCount: onlineCount
            )
        }
    }

    private static func matches(peer: PeerStatus, host: String, needle: String) -> Bool {
        if peer.displayName.lowercased().contains(needle) { return true }
        if peer.name.lowercased().contains(needle) { return true }
        if host.lowercased().contains(needle) { return true }
        if (peer.os ?? "").lowercased().contains(needle) { return true }
        if DeviceKind.infer(peer: peer).label.lowercased().contains(needle) { return true }
        if peer.ips.contains(where: { $0.lowercased().contains(needle) }) { return true }
        if peer.subnetRoutes.contains(where: { $0.lowercased().contains(needle) }) { return true }
        if (peer.exitNode == true || peer.offersExitNode) && "exit node".contains(needle) { return true }
        if peer.online && peer.isRelayed && "relayed".contains(needle) { return true }
        return false
    }

    private static func sortEntries(_ entries: [DeviceEntry], by sort: DeviceSort) -> [DeviceEntry] {
        entries.sorted { lhs, rhs in
            switch sort {
            case .status:
                if lhs.peer.online != rhs.peer.online { return lhs.peer.online }
                let lhsExit = lhs.peer.exitNode == true
                let rhsExit = rhs.peer.exitNode == true
                if lhsExit != rhsExit { return lhsExit }
            case .name:
                break
            }
            let byName = lhs.peer.displayName.localizedStandardCompare(rhs.peer.displayName)
            if byName != .orderedSame { return byName == .orderedAscending }
            return lhs.peer.id < rhs.peer.id
        }
    }
}
