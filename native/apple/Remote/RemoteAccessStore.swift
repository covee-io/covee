import Foundation
import NIOSSH

/// What Covee remembers per device for SSH and screen sharing: the SSH identity
/// it accepted, and the user names last used. Devices are known by their
/// network and their stable ID in it, so a renamed device keeps its record.
/// (UserDefaults is safe to use from any thread, hence the unchecked Sendable.)
struct RemoteAccessStore: @unchecked Sendable {
    static let key = "covee.remote-access.v1"
    static let inheritsKey = "covee.remote-access.inherits"

    /// A device's name in these records: its network's coordinator and its ID
    /// there. Two networks number their devices alike, so an ID alone would
    /// hand one network's device the other's record: the SSH identity
    /// accepted for it, its user names and its saved screen sharing password.
    static func device(_ id: String, network: String) -> String { network.isEmpty ? id : network + " " + id }

    /// Records from before devices were kept per network name no network.
    /// They stay with the devices of one network: the one this device used
    /// last when a Covee that keeps them per network first ran. Called at
    /// every launch, this decides once.
    func adoptEarlierRecords(for network: String) {
        if defaults.object(forKey: Self.inheritsKey) == nil { defaults.set(network, forKey: Self.inheritsKey) }
    }

    /// The name a device's record had before records were per network, when
    /// the device is in the network that keeps those.
    func earlierName(of device: String) -> String? {
        guard let network = defaults.string(forKey: Self.inheritsKey), !network.isEmpty,
              device.hasPrefix(network + " ") else { return nil }
        return String(device.dropFirst(network.count + 1))
    }

    private func value(_ records: [String: String], _ device: String) -> String? {
        records[device] ?? earlierName(of: device).flatMap { records[$0] }
    }

    private struct Record: Codable {
        var hostKeys: [String: String] = [:]
        var sshUsers: [String: String] = [:]
        var screenUsers: [String: String] = [:]
    }

    let defaults: UserDefaults
    init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    func hostKey(for device: String) -> NIOSSHPublicKey? {
        value(load().hostKeys, device).flatMap { try? NIOSSHPublicKey(openSSHPublicKey: $0) }
    }

    func rememberHostKey(_ key: NIOSSHPublicKey, for device: String) {
        update { $0.hostKeys[device] = String(openSSHPublicKey: key) }
    }

    /// For a device that was reinstalled and has a new SSH identity.
    func forgetHostKey(for device: String) {
        let earlier = earlierName(of: device)
        update {
            $0.hostKeys[device] = nil
            if let earlier { $0.hostKeys[earlier] = nil }
        }
    }

    func sshUser(for device: String) -> String? { value(load().sshUsers, device) }
    func rememberSSHUser(_ user: String, for device: String) { update { $0.sshUsers[device] = user } }
    func screenUser(for device: String) -> String? { value(load().screenUsers, device) }
    func rememberScreenUser(_ user: String, for device: String) { update { $0.screenUsers[device] = user } }

    private func load() -> Record {
        guard let data = defaults.data(forKey: Self.key), let record = try? JSONDecoder().decode(Record.self, from: data) else { return Record() }
        return record
    }

    private func update(_ change: (inout Record) -> Void) {
        var record = load()
        change(&record)
        if let data = try? JSONEncoder().encode(record) { defaults.set(data, forKey: Self.key) }
    }
}
