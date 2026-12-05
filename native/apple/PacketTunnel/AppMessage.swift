import Foundation

/// A request from the Covee app to its network extension: a small JSON object
/// with exactly the keys its command uses.
enum AppMessage: Equatable {
    case status
    /// An empty id means no exit node. network is the coordinator of the
    /// network the request is for; with one network connected it may be left out.
    case setExitNode(id: String, allowLAN: Bool, network: String? = nil)
    /// Offer this device to a network as an exit node, or stop offering it.
    case setOfferExitNode(offer: Bool, network: String? = nil)
    /// Use the routes other devices offer, such as the network gateway's.
    case setAcceptRoutes(accept: Bool, network: String? = nil)
    /// Connect to another network as well, while the tunnel runs. The
    /// enrollment key is used once and kept nowhere.
    case connect(TunnelNetworks.Network, authKey: String? = nil)
    /// Leave one network; the others stay connected.
    case disconnect(controlURL: String)

    /// An enrollment key may be 4,096 bytes.
    static let maximumBytes = 8192

    init?(_ data: Data) {
        guard data.count <= Self.maximumBytes,
              let request = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let command = request["command"] as? String else { return nil }
        // Which network a request is for is optional; the other keys are exact.
        var keys = Set(request.keys)
        var network: String?
        if ["setExitNode", "setOfferExitNode", "setAcceptRoutes"].contains(command), let named = request["network"] {
            guard let named = Self.address(named) else { return nil }
            network = named
            keys.remove("network")
        }
        switch command {
        case "status" where request.count == 1:
            self = .status
        case "setExitNode" where keys == ["command", "id", "allowLAN"]:
            guard let id = request["id"] as? String, id.utf8.count <= 256,
                  id.unicodeScalars.allSatisfy({ $0.value > 32 && $0.value < 127 }),
                  let allowLAN = Self.flag(request["allowLAN"]) else { return nil }
            self = .setExitNode(id: id, allowLAN: allowLAN, network: network)
        case "setOfferExitNode" where keys == ["command", "offer"]:
            guard let offer = Self.flag(request["offer"]) else { return nil }
            self = .setOfferExitNode(offer: offer, network: network)
        case "setAcceptRoutes" where keys == ["command", "accept"]:
            guard let accept = Self.flag(request["accept"]) else { return nil }
            self = .setAcceptRoutes(accept: accept, network: network)
        case "connect" where keys == ["command", "controlURL", "hostname", "acceptRoutes"] || keys == ["command", "controlURL", "hostname", "acceptRoutes", "authKey"]:
            guard let accept = Self.flag(request["acceptRoutes"]),
                  let added = TunnelNetworks.Network(controlURL: request["controlURL"], hostname: request["hostname"], acceptRoutes: accept) else { return nil }
            var authKey: String?
            if let key = request["authKey"] {
                guard let key = key as? String, !key.isEmpty, key.utf8.count <= 4096,
                      key.unicodeScalars.allSatisfy({ $0.value > 32 && $0.value != 127 }) else { return nil }
                authKey = key
            }
            self = .connect(added, authKey: authKey)
        case "disconnect" where keys == ["command", "controlURL"]:
            guard let controlURL = Self.address(request["controlURL"]) else { return nil }
            self = .disconnect(controlURL: controlURL)
        default:
            return nil
        }
    }

    /// A real JSON boolean, not a number or a string.
    private static func flag(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }

    /// A coordinator's address as a request names it: printable, bounded.
    private static func address(_ value: Any?) -> String? {
        guard let text = value as? String, !text.isEmpty, text.utf8.count <= 2048,
              text.unicodeScalars.allSatisfy({ $0.value > 32 && $0.value < 127 }) else { return nil }
        return text
    }
}
