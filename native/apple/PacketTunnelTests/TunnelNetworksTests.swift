import XCTest
import Foundation

final class TunnelNetworksTests: XCTestCase {
    private func item(_ controlURL: String, _ hostname: String = "mac", routes: Bool? = nil) -> [String: Any] {
        var item: [String: Any] = ["controlURL": controlURL, "hostname": hostname]
        if let routes { item["acceptRoutes"] = routes }
        return item
    }

    func testAProfileFromBeforeSeveralNetworksIsOneNetwork() throws {
        let networks = try XCTUnwrap(TunnelNetworks(providerConfiguration: item("https://control.example.com", "phone", routes: false)))
        XCTAssertEqual(networks.networks.map(\.controlURL), ["https://control.example.com"])
        XCTAssertEqual(networks.networks.first?.hostname, "phone")
        XCTAssertEqual(networks.networks.first?.acceptRoutes, false)
        XCTAssertEqual(TunnelNetworks(providerConfiguration: item("https://control.example.com"))?.networks.first?.acceptRoutes, true, "routes are used unless turned off")
    }

    func testTheListOfNetworksWinsOverTheFieldsKeptForAnOlderCovee() throws {
        var stored = item("https://control.example.com")
        stored["networks"] = [item("https://control.example.com"), item("https://office.example.org", "work-mac", routes: false),
                              item("https://CONTROL.example.com/")]
        let networks = try XCTUnwrap(TunnelNetworks(providerConfiguration: stored))
        XCTAssertEqual(networks.networks.map(\.controlURL), ["https://control.example.com", "https://office.example.org"], "a network listed twice counts once")
        XCTAssertEqual(networks.networks.last?.hostname, "work-mac")
        XCTAssertEqual(networks.networks.last?.acceptRoutes, false)

        let many = (0..<(TunnelNetworks.limit + 3)).map { item("https://n\($0).example.com") }
        XCTAssertEqual(TunnelNetworks(providerConfiguration: ["networks": many])?.networks.count, TunnelNetworks.limit, "no more than the engine carries")
    }

    func testNetworksThatAreNotSafeStopTheStart() {
        for bad in ["http://control.example.com", "https://user:secret@control.example.com", "https://control.example.com/path",
                    "https://control.example.com?key=secret", "https://control.example.com#x", "https://", "file:///etc/passwd", ""] {
            XCTAssertNil(TunnelNetworks(providerConfiguration: item(bad)), bad)
            XCTAssertNil(TunnelNetworks(providerConfiguration: ["networks": [item("https://control.example.com"), item(bad)]]), bad)
        }
        XCTAssertNil(TunnelNetworks(providerConfiguration: item("https://control.example.com", "")))
        XCTAssertNil(TunnelNetworks(providerConfiguration: item("https://control.example.com", "two\nlines")))
        XCTAssertNil(TunnelNetworks(providerConfiguration: item("https://control.example.com", String(repeating: "a", count: 101))))
        XCTAssertNil(TunnelNetworks(providerConfiguration: [:]))
        XCTAssertNil(TunnelNetworks(providerConfiguration: ["networks": [[String: Any]]()]))
        XCTAssertNil(TunnelNetworks(providerConfiguration: ["networks": "https://control.example.com"]))
    }

    func testAnEnrollmentKeyReachesOnlyTheNetworkItIsFor() throws {
        let networks = try XCTUnwrap(TunnelNetworks(providerConfiguration: ["networks": [item("https://control.example.com"), item("https://office.example.org", "work-mac", routes: false)]]))
        func keys(_ authKey: String?, for network: String?) -> [String?] {
            let configuration = networks.engineConfiguration(interfaceName: "utun7", authKey: authKey, authKeyNetwork: network)
            XCTAssertEqual(configuration["tunnelInterfaceName"] as? String, "utun7")
            XCTAssertEqual(configuration["requireNetworkAck"] as? Bool, true)
            XCTAssertNil(configuration["controlURL"], "the engine takes a list of networks")
            let list = configuration["networks"] as? [[String: Any]] ?? []
            XCTAssertEqual(list.map { $0["controlURL"] as? String }, ["https://control.example.com", "https://office.example.org"])
            XCTAssertEqual(list.map { $0["hostname"] as? String }, ["mac", "work-mac"])
            XCTAssertEqual(list.map { $0["acceptRoutes"] as? Bool }, [true, false])
            return list.map { $0["authKey"] as? String }
        }
        XCTAssertEqual(keys(nil, for: nil), [nil, nil])
        XCTAssertEqual(keys("", for: "https://office.example.org"), [nil, nil])
        XCTAssertEqual(keys("hskey-example", for: nil), ["hskey-example", nil], "a start that names no network means the first")
        XCTAssertEqual(keys("hskey-example", for: "https://office.example.org"), [nil, "hskey-example"])
        XCTAssertEqual(keys("hskey-example", for: "https://OFFICE.example.org/"), [nil, "hskey-example"])
        XCTAssertEqual(keys("hskey-example", for: "https://elsewhere.example.net"), [nil, nil], "a key for a network that is not listed goes to no coordinator")
    }
}
