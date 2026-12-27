import XCTest
import Foundation

final class DevicePresentationTests: XCTestCase {
    private func peer(
        id: String,
        name: String,
        ips: [String] = ["100.64.0.10"],
        online: Bool = true,
        os: String? = nil,
        exitNodeOption: Bool? = nil,
        exitNode: Bool? = nil,
        routes: [String]? = nil,
        sshHostKeys: [String]? = nil,
        path: String? = nil
    ) -> PeerStatus {
        PeerStatus(
            id: id,
            name: name,
            ips: ips,
            online: online,
            exitNodeOption: exitNodeOption,
            exitNode: exitNode,
            routes: routes,
            os: os,
            sshHostKeys: sshHostKeys,
            path: path
        )
    }

    func testDeviceKindInferredFromOSNameAndNetworkRole() {
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "1", name: "mac-studio.mesh.example.com.", os: "macOS")), .macStudio)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "2", name: "office-mini.mesh.example.com.", os: "macOS")), .macMini)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "3", name: "desk-imac.mesh.example.com.", os: "macOS")), .iMac)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "4", name: "mac-pro.mesh.example.com.", os: "macOS")), .macPro)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "5", name: "alexs-macbook.mesh.example.com.", os: "macOS")), .macBook)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "6", name: "workstation.mesh.example.com.", os: "macOS")), .macBook)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "7", name: "alexs-iphone.mesh.example.com.", os: "iOS")), .iPhone)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "8", name: "ipad-pro.mesh.example.com.", os: "iPadOS")), .iPad)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "9", name: "build-01.mesh.example.com.", os: "linux")), .server)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "10", name: "console.mesh.example.com.")), .server)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "11", name: "edge.mesh.example.com.", routes: ["192.168.1.0/24"])), .server)
        XCTAssertEqual(DeviceKind.infer(peer: peer(id: "12", name: "gaming-pc.mesh.example.com.", os: "windows")), .workstation)
    }

    func testDeviceEntryPrefersIPv4FormatsRolesAndTracksRelay() {
        let dualStack = DeviceEntry(
            networkControlURL: "https://control.example.com",
            networkHost: "control.example.com",
            peer: peer(
                id: "1",
                name: "studio.mesh.example.com.",
                ips: ["fd7a:115c:a1e0::1", "100.64.0.5"],
                os: "macOS",
                exitNodeOption: true,
                exitNode: true,
                sshHostKeys: ["ssh-ed25519 AAAA"],
                path: "relay"
            )
        )
        XCTAssertEqual(dualStack.primaryIP, "100.64.0.5")
        XCTAssertEqual(dualStack.roleBadge, "Exit node")
        XCTAssertTrue(dualStack.hasNetworkSSH)
        XCTAssertTrue(dualStack.canBeReached)
        XCTAssertTrue(dualStack.isRelayed)

        let offlineRelayed = DeviceEntry(
            networkControlURL: "https://control.example.com",
            networkHost: "control.example.com",
            peer: peer(id: "2", name: "mac.mesh.example.com.", online: false, os: "macOS", path: "relay")
        )
        XCTAssertFalse(offlineRelayed.isRelayed)

        let router = DeviceEntry(
            networkControlURL: "https://control.example.com",
            networkHost: "control.example.com",
            peer: peer(id: "3", name: "gateway.mesh.example.com.", ips: ["fd7a:115c:a1e0::2"], os: "linux", routes: ["10.0.0.0/24", "192.168.1.0/24"])
        )
        XCTAssertEqual(router.primaryIP, "fd7a:115c:a1e0::2")
        XCTAssertEqual(router.roleBadge, "2 subnets")

        let phone = DeviceEntry(
            networkControlURL: "https://control.example.com",
            networkHost: "control.example.com",
            peer: peer(id: "4", name: "phone.mesh.example.com.", os: "iOS")
        )
        XCTAssertFalse(phone.canBeReached)
        XCTAssertNil(phone.roleBadge)
    }

    func testCatalogCountsFiltersAndSortsAcrossNetworks() {
        let home = NetworkConnection(
            controlURL: "https://home.example.com",
            status: ProviderStatus(
                backendState: "Running",
                ips: ["100.64.0.1"],
                peers: [
                    peer(id: "1", name: "zebra.home.example.com.", ips: ["100.64.0.11"], online: true, os: "macOS", path: "relay"),
                    peer(id: "2", name: "alpha.home.example.com.", ips: ["100.64.0.12"], online: false, os: "linux"),
                    peer(id: "3", name: "studio.home.example.com.", ips: ["100.64.0.13"], online: true, os: "macOS", exitNodeOption: true, exitNode: true, path: "direct")
                ],
                authURL: nil,
                error: nil
            )
        )
        let office = NetworkConnection(
            controlURL: "https://office.example.org",
            status: ProviderStatus(
                backendState: "Running",
                ips: ["100.64.0.2"],
                peers: [
                    peer(id: "1", name: "build.office.example.org.", ips: ["100.64.0.20"], online: true, os: "linux", routes: ["10.20.0.0/16"])
                ],
                authURL: nil,
                error: nil
            )
        )

        let counts = DeviceCatalog.counts(in: [home, office])
        XCTAssertEqual(counts.online, 3)
        XCTAssertEqual(counts.total, 4)

        let byStatus = DeviceCatalog.sections(from: [home, office], query: "", filter: .all, sort: .status)
        XCTAssertEqual(byStatus.count, 2)
        XCTAssertEqual(byStatus[0].entries.map(\.peer.displayName), ["studio", "zebra", "alpha"])

        let byName = DeviceCatalog.sections(from: [home], query: "", filter: .all, sort: .name)
        XCTAssertEqual(byName[0].entries.map(\.peer.displayName), ["alpha", "studio", "zebra"])

        let onlineOnly = DeviceCatalog.sections(from: [home], query: "", filter: .online, sort: .status)
        XCTAssertEqual(onlineOnly[0].entries.map(\.peer.displayName), ["studio", "zebra"])

        XCTAssertEqual(
            DeviceCatalog.sections(from: [home, office], query: "10.20.0", filter: .all, sort: .status).flatMap(\.entries).map(\.peer.displayName),
            ["build"]
        )
        XCTAssertEqual(
            DeviceCatalog.sections(from: [home, office], query: "mac studio", filter: .all, sort: .status).flatMap(\.entries).map(\.peer.displayName),
            ["studio"]
        )
        XCTAssertEqual(
            DeviceCatalog.sections(from: [home, office], query: "relayed", filter: .all, sort: .status).flatMap(\.entries).map(\.peer.displayName),
            ["zebra"]
        )

        let officeOnly = DeviceCatalog.sections(from: [home, office], query: "", filter: .all, sort: .status, selectedNetwork: office.controlURL)
        XCTAssertEqual(officeOnly.map(\.host), ["office.example.org"])
    }
}
