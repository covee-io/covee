import XCTest
@testable import CoveeRemoteTests

/// The Mac's menu bar renders from MenuSnapshot so a status poll cannot
/// rebuild its lists unless something it shows actually changed: the
/// extension answers every two seconds with fresh memory figures and peer
/// routes, and republishing those made SwiftUI rebuild every menu list on
/// every poll — a loop that can crash the app while a phone is controlling.
final class MenuSnapshotTests: XCTestCase {
    private let network = "https://mesh.example.com"

    private func peer(_ id: String, name: String, path: String? = nil, exitNode: Bool? = nil) -> PeerStatus {
        PeerStatus(id: id, name: name, ips: ["100.64.0.9"], online: true,
                   exitNodeOption: exitNode, path: path)
    }

    private func status(memory: Int, history: [ConnectionEvent], peers: [PeerStatus]) -> ProviderStatus {
        ProviderStatus(backendState: "Running", ips: ["100.64.0.12"], peers: peers, authURL: nil, error: nil,
                       history: history, memoryMB: memory)
    }

    private func connection(_ status: ProviderStatus) -> NetworkConnection {
        NetworkConnection(controlURL: network, status: status)
    }

    private func snapshot(_ connections: [NetworkConnection]) -> MenuSnapshot {
        MenuSnapshot(title: "Connected", hostHint: nil, connected: true, active: true, busy: false,
                     changingExitNode: false, gateway: true, connections: connections,
                     deviceNames: [network: "Studio iPhone"],
                     networks: [MenuSnapshot.NetworkChoice(host: "mesh.example.com", controlURL: network, on: true)],
                     signIns: [], connectionTitles: [network: "Connected"])
    }

    func testMemoryAndRouteChurnDoNotChangeTheMenu() {
        let peers = [peer("p1", name: "iphone.mesh.example.com", path: "direct")]
        let before = snapshot([connection(status(memory: 41, history: [], peers: peers))])
        // The next poll: memory ticked up, the route to the phone flapped to
        // the relay and back, history grew a line. The menu shows none of it.
        let flapped = [peer("p1", name: "iphone.mesh.example.com", path: "relay")]
        let after = snapshot([connection(status(memory: 44, history: [ConnectionEvent(at: "now", text: "Kept going")], peers: flapped))])
        XCTAssertEqual(before, after)
    }

    func testAPeerComingOnlineChangesTheMenu() {
        let offline = PeerStatus(id: "p1", name: "iphone.mesh.example.com", ips: ["100.64.0.9"], online: false)
        let before = snapshot([connection(status(memory: 41, history: [], peers: [offline]))])
        let after = snapshot([connection(status(memory: 41, history: [], peers: [peer("p1", name: "iphone.mesh.example.com")]))])
        XCTAssertNotEqual(before, after)
    }

    func testAssignmentKeepsAnEqualStatusQuiet() {
        let peers = [peer("p1", name: "iphone.mesh.example.com")]
        var current = status(memory: 41, history: [], peers: peers)
        let unchanged = status(memory: 41, history: [], peers: peers)
        ProviderStatus.assignStatus(&current, to: unchanged)
        XCTAssertEqual(current, unchanged)
        let fresh = status(memory: 44, history: [], peers: peers)
        ProviderStatus.assignStatus(&current, to: fresh)
        XCTAssertEqual(current.memoryMB, 44)
    }

    /// The menu model announces only real changes, the same guard the view
    /// graph relies on.
    @MainActor
    func testMenuModelDeliversOnlyWhatDiffers() {
        let model = MenuModel()
        let connections = [connection(status(memory: 41, history: [], peers: [peer("p1", name: "iphone.mesh.example.com")]))]
        let first = snapshot(connections)
        var announcements = 0
        let subscription = model.objectWillChange.sink { _ in announcements += 1 }
        defer { subscription.cancel() }
        model.update(first)
        XCTAssertEqual(announcements, 1)
        // Same menu, new telemetry: silence.
        let churned = [connection(status(memory: 49, history: [], peers: [peer("p1", name: "iphone.mesh.example.com", path: "relay")]))]
        model.update(snapshot(churned))
        XCTAssertEqual(announcements, 1)
        // A different title: one announcement.
        var renamed = first
        renamed.title = "Reconnecting"
        model.update(renamed)
        XCTAssertEqual(announcements, 2)
    }
}