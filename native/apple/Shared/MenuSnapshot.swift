import Foundation
import Combine

/// Everything the Mac's menu bar shows, as one comparable value. The menu
/// renders from this instead of the controller's status, which the network
/// extension refreshes every couple of seconds: memory use and the route to
/// a peer change constantly while traffic flows, and republishing them made
/// SwiftUI rebuild all the menu's lists on every poll — a rebuild loop that
/// can crash the app. None of those fields appear in the menu, so none are
/// here: the snapshot only changes when something the menu shows changes.
struct MenuSnapshot: Equatable {
    struct ConnectionLine: Equatable {
        let controlURL: String
        let host: String
        let title: String
    }
    struct ThisDeviceLine: Equatable {
        let controlURL: String
        let host: String
        let name: String
        let ip: String?
    }
    struct NetworkChoice: Equatable {
        let host: String
        let controlURL: String
        let on: Bool
    }
    struct SignInLine: Equatable {
        let controlURL: String
        let host: String
        let url: URL
    }
    struct ManageLine: Equatable {
        let controlURL: String
        let host: String
        let url: URL
    }
    struct DeviceLine: Equatable {
        let target: RemoteTarget
        let online: Bool
        /// "●  name  ip", ready to show.
        let label: String
    }
    struct DeviceGroup: Equatable {
        let controlURL: String
        /// The network's name, when several are connected.
        let host: String?
        let devices: [DeviceLine]
    }
    struct ExitChoiceLine: Equatable {
        let id: String
        let peerID: String
        let network: String
        let label: String
        let online: Bool
    }
    struct ExitInUse: Equatable {
        let controlURL: String
        let allowLAN: Bool
    }
    struct ExitOfferLine: Equatable {
        let controlURL: String
        let host: String
        let offering: Bool
        let serving: Bool
        let disabled: Bool
    }

    var title = "Disconnected"
    /// The coordinator's host while no network is connected.
    var hostHint: String?
    var connected = false
    var active = false
    var busy = false
    var changingExitNode = false
    var gateway = false
    var connections: [ConnectionLine] = []
    var runningCount = 0
    var thisDevice: [ThisDeviceLine] = []
    var networks: [NetworkChoice] = []
    var signIns: [SignInLine] = []
    var manage: [ManageLine] = []
    var deviceGroups: [DeviceGroup] = []
    var noDevices = false
    var exitSelection = ""
    var exitChoices: [ExitChoiceLine] = []
    var exitInUse: ExitInUse?
    var exitOffers: [ExitOfferLine] = []

    /// Several connected networks put each item's network in its label.
    var plural: Bool { runningCount > 1 }
    /// This Mac offers itself as an exit node to one of the networks.
    var offeringExitNode: Bool { exitOffers.contains { $0.offering } }

    init() {}

    init(title: String, hostHint: String?, connected: Bool, active: Bool, busy: Bool,
         changingExitNode: Bool, gateway: Bool, connections: [NetworkConnection],
         deviceNames: [String: String], networks: [NetworkChoice],
         signIns: [(network: String, host: String, url: URL)], connectionTitles: [String: String]) {
        self.title = title
        self.hostHint = hostHint
        self.connected = connected
        self.active = active
        self.busy = busy
        self.changingExitNode = changingExitNode
        self.gateway = gateway
        self.connections = connections.map {
            ConnectionLine(controlURL: $0.controlURL, host: $0.host, title: connectionTitles[$0.controlURL] ?? "Connecting")
        }
        let running = connections.running
        self.runningCount = running.count
        let plural = running.count > 1
        self.thisDevice = running.map {
            ThisDeviceLine(controlURL: $0.controlURL, host: $0.host, name: deviceNames[$0.controlURL] ?? "", ip: $0.status.ips.first)
        }
        self.networks = networks
        self.signIns = signIns.map { SignInLine(controlURL: $0.network, host: $0.host, url: $0.url) }
        self.manage = running.compactMap { connection in
            connection.status.consoleURL.map { ManageLine(controlURL: connection.controlURL, host: connection.host, url: $0) }
        }
        self.noDevices = running.allSatisfy { $0.status.peers.isEmpty }
        self.deviceGroups = running.map { connection in
            DeviceGroup(controlURL: connection.controlURL, host: plural ? connection.host : nil,
                        devices: connection.status.peers.sorted { $0.displayName < $1.displayName }.map { peer in
                DeviceLine(target: RemoteTarget(peer: peer, network: connection.controlURL),
                           online: peer.online,
                           label: "\(peer.online ? "●" : "○")  \(peer.displayName)  \(peer.ips.first ?? "")")
            })
        }
        let inUse = running.exitNodeInUse
        self.exitSelection = inUse.map { ExitNodeChoice.id(network: $0.network.controlURL, peer: $0.id) } ?? ""
        self.exitChoices = running.exitNodeChoices.map {
            ExitChoiceLine(id: $0.id, peerID: $0.peer.id, network: $0.network, label: $0.label, online: $0.peer.online)
        }
        self.exitInUse = inUse.map { ExitInUse(controlURL: $0.network.controlURL, allowLAN: $0.network.status.allowsLANWithExitNode) }
        self.exitOffers = running.map { connection in
            let offering = connection.status.isOfferingExitNode
            return ExitOfferLine(controlURL: connection.controlURL, host: connection.host,
                                 offering: offering, serving: connection.status.isServingAsExitNode,
                                 disabled: inUse != nil && !offering)
        }
    }
}

/// The menu bar's state, kept fresh by the controller and changed only when
/// what the menu shows changes.
@MainActor
final class MenuModel: ObservableObject {
    @Published private(set) var snapshot = MenuSnapshot()

    /// Assigns only a different snapshot, so equal polls never announce.
    func update(_ fresh: MenuSnapshot) {
        guard fresh != snapshot else { return }
        snapshot = fresh
    }
}

extension ProviderStatus {
    /// Assigns only a changed status. The extension answers every poll, but
    /// usually with the same status; republishing an identical one makes every
    /// observer rebuild for nothing. Kept here beside the menu's guard so both
    /// are tested together.
    static func assignStatus(_ current: inout ProviderStatus, to fresh: ProviderStatus) {
        guard fresh != current else { return }
        current = fresh
    }
}