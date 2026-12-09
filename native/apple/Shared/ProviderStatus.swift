import Foundation

struct PeerStatus: Codable, Equatable, Identifiable {
    let id: String
    let name: String
    let ips: [String]
    let online: Bool
    /// The peer offers an exit node that the coordinator approved.
    var exitNodeOption: Bool? = nil
    /// This device currently sends its internet traffic through the peer.
    var exitNode: Bool? = nil
    /// Local networks the peer serves as subnet router.
    var routes: [String]? = nil
    /// The peer's operating system as it reports it, such as macOS or linux.
    var os: String? = nil
    /// SSH host keys a peer running Tailscale SSH publishes, in OpenSSH form.
    /// Such a peer lets network members in without a key or password.
    var sshHostKeys: [String]? = nil
    /// The peer's addresses in its own network, when this device reaches it
    /// under others (ips): another network this device is connected to uses
    /// the same addresses for one of its devices.
    var networkIPs: [String]? = nil
    /// How this device's traffic reaches the peer right now, a PeerPath by
    /// its name. Nil while nothing was sent to the peer lately, since a route
    /// is looked for only around traffic, and from an extension that does
    /// not report it.
    var path: String? = nil

    /// "iphone.mesh.example.com." -> "iphone"
    var displayName: String { name.split(separator: ".").first.map(String.init) ?? name }
    var offersExitNode: Bool { exitNodeOption == true }
    /// Local networks reachable through the peer, without its exit routes.
    var subnetRoutes: [String] { (routes ?? []).filter { $0 != "0.0.0.0/0" && $0 != "::/0" } }
    /// The path in use, when the extension names one this app knows.
    var currentPath: PeerPath? { path.flatMap(PeerPath.init(rawValue:)) }
    /// Traffic to the peer goes through the network's relay.
    var isRelayed: Bool { currentPath == .relay }
}

/// How this device's traffic reaches another.
enum PeerPath: String {
    /// Straight between the two devices.
    case direct
    /// Through the network's server, because the two devices found no route
    /// to each other.
    case relay

    /// For the device's page.
    var label: String {
        switch self {
        case .direct: "Direct"
        case .relay: "Through the network's relay"
        }
    }

    /// What a relayed connection means to the person using it.
    static let relayedExplanation = "This device and that one found no direct route to each other, so everything between them goes through your network's server. That works, but it is slower and can stall. If it stays this way, ask your network's administrator to check the network with covee status."
}

/// One start or end of a connection, or a problem it kept running through, as
/// the network extension recorded it.
struct ConnectionEvent: Codable, Equatable, Identifiable {
    /// When, as an ISO 8601 time.
    let at: String
    let text: String

    var id: String { at + " " + text }
    var date: Date? { try? Date(at, strategy: .iso8601) }
}

/// One of the networks this device is connected to, with its status. A device
/// can be connected to several at the same time.
struct NetworkConnection: Codable, Equatable, Identifiable {
    /// The network's coordinator.
    let controlURL: String
    let status: ProviderStatus
    /// This device reaches some of the network's devices under stand-in
    /// addresses (PeerStatus.networkIPs has their own).
    var standIns: Bool? = nil

    var id: String { controlURL }
    /// The coordinator's host name, such as control.example.com.
    var host: String { URLComponents(string: controlURL)?.host ?? controlURL }

    init(controlURL: String, status: ProviderStatus, standIns: Bool? = nil) {
        self.controlURL = controlURL
        self.status = status
        self.standIns = standIns
    }

    // The extension reports a network's status and its coordinator in one object.
    private enum CodingKeys: String, CodingKey { case controlURL, standIns }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        controlURL = try values.decode(String.self, forKey: .controlURL)
        standIns = try values.decodeIfPresent(Bool.self, forKey: .standIns)
        status = try ProviderStatus(from: decoder)
    }
    func encode(to encoder: Encoder) throws {
        try status.encode(to: encoder)
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(controlURL, forKey: .controlURL)
        try values.encodeIfPresent(standIns, forKey: .standIns)
    }
}

/// A device that can be this device's exit node, and the network it is in.
struct ExitNodeChoice: Equatable, Identifiable {
    let network: String
    let peer: PeerStatus
    /// The device's name, with its network's when several are connected.
    let label: String

    var id: String { Self.id(network: network, peer: peer.id) }
    /// Two networks number their devices alike, so a device is its network and its ID.
    static func id(network: String, peer: String) -> String { network + " " + peer }
}

extension Array where Element == NetworkConnection {
    /// The networks that are connected, not those still starting or signing in.
    var running: [NetworkConnection] { filter { $0.status.engineRunning } }

    /// The network whose exit node this device uses, with the node's ID. A
    /// device has one way out to the internet, whichever network offers it.
    var exitNodeInUse: (network: NetworkConnection, id: String)? {
        for connection in self {
            if let id = connection.status.currentExitNodeID { return (connection, id) }
        }
        return nil
    }

    /// Devices to offer as exit node across the networks, each network's by name.
    var exitNodeChoices: [ExitNodeChoice] {
        flatMap { connection in
            connection.status.exitNodeChoices.map { peer in
                ExitNodeChoice(network: connection.controlURL, peer: peer,
                               label: count > 1 ? "\(peer.displayName) · \(connection.host)" : peer.displayName)
            }
        }
    }

    /// This device offers itself as an exit node to one of the networks.
    var offeringExitNode: Bool { contains { $0.status.isOfferingExitNode } }
}

struct ProviderStatus: Codable, Equatable {
    let backendState: String
    let ips: [String]
    let peers: [PeerStatus]
    let authURL: String?
    let error: String?
    /// The network's device name suffix, such as mesh.example.com.
    var magicDNSSuffix: String? = nil
    /// The chosen exit node's peer ID; empty or missing when there is none.
    var exitNodeID: String? = nil
    var exitNodeAllowLANAccess: Bool? = nil
    /// This device offers itself as an exit node; others can use it once approved.
    var offersExitNode: Bool? = nil
    var exitNodeApproved: Bool? = nil
    /// This device uses the routes other devices offer, such as the gateway's.
    var acceptRoutes: Bool? = nil
    /// How recent connections started and ended, oldest first.
    var history: [ConnectionEvent]? = nil
    /// The memory the network extension uses now, in MB.
    var memoryMB: Int? = nil
    /// The coordinators this device has a saved sign-in for.
    var networks: [KnownNetwork]? = nil
    /// Each network the extension is connected to, in the order it lists
    /// them. The fields above are then those of the whole connection: with
    /// one network that network's, with several a summary without devices.
    /// An extension from before it connected to several reports none.
    var connections: [NetworkConnection]? = nil

    static let empty = ProviderStatus(backendState: "Stopped", ips: [], peers: [], authURL: nil, error: nil)

    /// The admin console inside the network, https://console.<suffix>/, offered
    /// only while a device of that name is on the network.
    var consoleURL: URL? {
        guard let suffix = magicDNSSuffix?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")),
              suffix.count <= 200,
              suffix.range(of: #"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"#, options: .regularExpression) != nil else { return nil }
        let host = "console." + suffix
        guard peers.contains(where: { $0.name.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) == host }) else { return nil }
        return URL(string: "https://" + host + "/")
    }
    /// Each network's status: as reported, or this status as the one network
    /// (at controlURL) of an extension that reports none.
    func links(to controlURL: String?) -> [NetworkConnection] {
        if let connections { return connections }
        guard let controlURL, self != .empty else { return [] }
        return [NetworkConnection(controlURL: controlURL, status: self)]
    }
    /// Others can route through this device in one of its networks.
    var servesAsExitNode: Bool { (connections?.map(\.status) ?? [self]).contains { $0.isServingAsExitNode } }
    var currentExitNodeID: String? { exitNodeID.flatMap { $0.isEmpty ? nil : $0 } }
    /// Peers to offer as exit node, by name: those offering one, and the
    /// current choice even if it no longer does.
    var exitNodeChoices: [PeerStatus] {
        peers.filter { $0.offersExitNode || $0.id == currentExitNodeID }.sorted { $0.displayName < $1.displayName }
    }
    var allowsLANWithExitNode: Bool { exitNodeAllowLANAccess == true }
    var isOfferingExitNode: Bool { offersExitNode == true }
    /// Others can route through this device: it offers an exit node and an admin approved it.
    var isServingAsExitNode: Bool { isOfferingExitNode && exitNodeApproved == true }
    /// What offering this Mac as an exit node means right now.
    var exitNodeOfferExplanation: String { exitNodeOfferExplanation(usingExitNode: currentExitNodeID != nil) }
    /// The same for one network of several: usingExitNode says whether this
    /// device uses an exit node, of this network or another.
    func exitNodeOfferExplanation(usingExitNode: Bool) -> String {
        if isServingAsExitNode {
            return "Other devices can now send their internet traffic through this Mac. It stays awake while Covee is open; keep it connected. Its own local network is not shared."
        }
        if isOfferingExitNode {
            return "Waiting for approval: an admin approves it in the admin console, under Devices → Manage."
        }
        if usingExitNode {
            return "Stop using an exit node to offer this Mac as one."
        }
        return "Let other devices send their internet traffic through this Mac, after an admin approves it."
    }
    var engineRunning: Bool { backendState == "Running" }
    func isConnected(systemConnected: Bool) -> Bool { systemConnected && engineRunning }
}
