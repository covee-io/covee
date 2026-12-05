import Foundation

/// The networks the VPN profile tells this extension to connect to, checked,
/// and the configuration the engine starts them with. One device can be
/// connected to several networks at the same time; they share the one tunnel
/// Apple gives an app.
struct TunnelNetworks: Equatable {
    struct Network: Equatable {
        let controlURL: String
        let hostname: String
        let acceptRoutes: Bool

        /// nil unless the coordinator is an HTTPS root address and the device
        /// name is usable.
        init?(controlURL: Any?, hostname: Any?, acceptRoutes: Any?) {
            guard let control = controlURL as? String, control.utf8.count <= 2048,
                  let url = URLComponents(string: control), url.scheme == "https",
                  url.host?.isEmpty == false, url.user == nil, url.password == nil,
                  url.query == nil, url.fragment == nil,
                  url.path.isEmpty || url.path == "/",
                  let name = hostname as? String, !name.isEmpty,
                  name.utf8.count <= 100, !name.contains("\n") else { return nil }
            self.controlURL = control
            self.hostname = name
            self.acceptRoutes = acceptRoutes as? Bool ?? true
        }

        var request: [String: Any] { ["controlURL": controlURL, "hostname": hostname, "acceptRoutes": acceptRoutes] }
    }

    /// How many networks the engine carries at the same time (maxNetworks in
    /// native/engine): an iPhone's network extension has little memory.
    #if os(iOS)
    static let limit = 2
    #else
    static let limit = 8
    #endif

    let networks: [Network]

    /// The profile's list of networks, or the one network of a profile saved
    /// before Covee connected to several. nil when a network is not valid or
    /// there is none. A network listed twice counts once, and networks past
    /// the limit are left out.
    init?(providerConfiguration stored: [String: Any]) {
        var found: [Network] = []
        if let listed = stored["networks"] {
            guard let listed = listed as? [[String: Any]] else { return nil }
            for item in listed {
                guard let network = Network(controlURL: item["controlURL"], hostname: item["hostname"], acceptRoutes: item["acceptRoutes"]) else { return nil }
                if !found.contains(where: { Self.same($0.controlURL, network.controlURL) }) { found.append(network) }
            }
        } else {
            guard let network = Network(controlURL: stored["controlURL"], hostname: stored["hostname"], acceptRoutes: stored["acceptRoutes"]) else { return nil }
            found = [network]
        }
        guard !found.isEmpty else { return nil }
        networks = Array(found.prefix(Self.limit))
    }

    /// The engine's configuration. An enrollment key is for one network: the
    /// one named, or the first when none is named. A key for a network that
    /// is not listed goes nowhere, so that no other coordinator sees it.
    func engineConfiguration(interfaceName: String, authKey: String?, authKeyNetwork: String?) -> [String: Any] {
        let keyed: Int?
        if let named = authKeyNetwork {
            keyed = networks.firstIndex { Self.same($0.controlURL, named) }
        } else {
            keyed = 0
        }
        let list = networks.enumerated().map { index, network -> [String: Any] in
            var item = network.request
            if let authKey, !authKey.isEmpty, index == keyed { item["authKey"] = authKey }
            return item
        }
        return ["networks": list, "tunnelInterfaceName": interfaceName, "requireNetworkAck": true]
    }

    static func same(_ a: String, _ b: String) -> Bool {
        func plain(_ address: String) -> String {
            let lowered = address.lowercased()
            return lowered.hasSuffix("/") ? String(lowered.dropLast()) : lowered
        }
        return plain(a) == plain(b)
    }
}
