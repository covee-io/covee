import Foundation
import Combine
import NetworkExtension

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var providerStatus: ProviderStatus = .empty {
        didSet {
            #if os(macOS)
            sleepGuard.hold(providerStatus.servesAsExitNode)
            #endif
        }
    }
    @Published private(set) var isBusy = false
    @Published private(set) var errorMessage: String?
    @Published private(set) var operationMessage: String?
    @Published private(set) var changingExitNode = false
    /// The network connected to last, which the form for a first network
    /// shows, and the gateway setting, which is one for every network.
    @Published var configuration: ClientConfiguration
    /// The networks this device has connected to, for connecting without typing.
    @Published private(set) var savedNetworks: SavedNetworks
    /// What the Mac's menu bar shows. It follows the state above but only
    /// announces real changes: the menu must not rebuild on every status
    /// poll, or SwiftUI's list machinery can crash during a rebuild storm.
    let menu = MenuModel()
    private var menuFollowers: [AnyCancellable] = []

    #if os(macOS)
    static let providerIdentifier = "io.covee.macos.tunnel"
    private let extensionActivator = SystemExtensionActivator()
    private let sleepGuard = SleepGuard()
    #else
    static let providerIdentifier = "io.covee.ios.tunnel"
    #endif
    /// Marks a start from this app; the extension records other starts as the
    /// system reconnecting by itself (PacketTunnelProvider's startedByAppOption).
    static let startedByAppOption = "coveeStartedByApp"
    /// Names the network a start's enrollment key is for (PacketTunnelProvider's
    /// authKeyNetworkOption), so that no other coordinator sees the key.
    static let authKeyNetworkOption = "authKeyNetwork"
    private let store: ConfigurationStore
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var polling: Task<Void, Never>?
    private var refreshInProgress = false
    private var connectionGeneration: UInt64 = 0
    private var disconnectRequested = false
    private var failedStatusReplies = 0
    private var changingOnDemand = false
    /// Whether this connection already tried to turn on reconnecting by itself.
    private var onDemandTried = false
    /// The warning the status checks last put in errorMessage, which they take
    /// away again once it no longer applies.
    private var statusWarning: String?

    /// Connected to at least one network.
    var connected: Bool { providerStatus.isConnected(systemConnected: status == .connected) }
    var active: Bool { [.connecting, .connected, .reasserting, .disconnecting].contains(status) }
    /// The first sign-in a coordinator is waiting for.
    var authenticationURL: URL? { signIns.first?.url }

    /// The networks the VPN profile connects: those of the running
    /// connection, or of the last one.
    private var profileNetworks: [ClientConfiguration] {
        guard let protocolConfiguration = manager?.protocolConfiguration as? NETunnelProviderProtocol,
              let values = protocolConfiguration.providerConfiguration else { return [] }
        return ClientConfiguration.networks(in: values)
    }
    private var profileConfiguration: ClientConfiguration? { profileNetworks.first }

    /// Each network of the running connection, with its status.
    var connections: [NetworkConnection] {
        active ? providerStatus.links(to: profileConfiguration?.controlURL) : []
    }
    func connection(_ controlURL: String) -> NetworkConnection? { connections.first { $0.controlURL == controlURL } }
    /// Whether the running connection includes the network, connected or still on its way.
    func carries(_ controlURL: String) -> Bool {
        active && (profileNetworks.contains { $0.controlURL == controlURL } || connection(controlURL) != nil)
    }

    /// A coordinator's sign-in page that this device waits for.
    struct SignIn: Identifiable {
        let network: NetworkConnection
        let url: URL
        var id: String { network.controlURL }
    }
    /// The sign-ins the networks wait for, each checked against its own
    /// coordinator's address.
    var signIns: [SignIn] {
        connections.compactMap { connection in
            trustedSignIn(connection).map { SignIn(network: connection, url: $0) }
        }
    }
    private func trustedSignIn(_ connection: NetworkConnection) -> URL? {
        // The device name plays no part in the check.
        ClientConfiguration(controlURL: connection.controlURL, hostname: "device").trustedAuthenticationURL(connection.status.authURL)
    }

    /// This device's name on a network of the running connection.
    func hostname(on controlURL: String) -> String {
        profileNetworks.first { $0.controlURL == controlURL }?.hostname ?? configuration.hostname
    }

    /// One network's part of the status title.
    func statusTitle(of controlURL: String) -> String {
        guard let connection = connection(controlURL) else { return "Connecting" }
        if connection.status.engineRunning { return status == .connected ? "Connected" : "Connecting" }
        if trustedSignIn(connection) != nil { return "Sign in required" }
        if connection.status.backendState == "Stopped", connection.status.error?.isEmpty == false { return "Trying again" }
        return "Connecting"
    }
    var statusTitle: String {
        if connected { return "Connected" }
        switch status {
        case .connecting: return authenticationURL == nil ? "Connecting" : "Sign in required"
        case .connected: return authenticationURL == nil ? "Starting network" : "Sign in required"
        case .reasserting: return "Reconnecting"
        case .disconnecting: return "Disconnecting"
        case .invalid, .disconnected: return "Disconnected"
        @unknown default: return "Unknown status"
        }
    }

    /// How many networks a device is connected to at the same time.
    static var limitMessage: String {
        #if os(iOS)
        return "This device can be connected to \(ClientConfiguration.connectedLimit) networks at the same time. Leave one first."
        #else
        return "This Mac can be connected to \(ClientConfiguration.connectedLimit) networks at the same time. Leave one first."
        #endif
    }

    init(store: ConfigurationStore = ConfigurationStore()) {
        self.store = store
        configuration = store.load()
        savedNetworks = store.loadNetworks()
        // What Covee remembered about devices before it kept that per network
        // belongs to the network used last.
        RemoteAccessStore().adoptEarlierRecords(for: (try? configuration.validated())?.controlURL ?? "")
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in await self?.refreshStatus() }
        }
        Task { await loadExistingProfile() }
        polling = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard !Task.isCancelled else { break }
                await self?.refreshStatus()
            }
        }
        // Anything the menu draws is drawn from the snapshot, refreshed when
        // the state it depends on changes, kept only when it really differs.
        let changes = objectWillChange.receive(on: DispatchQueue.main)
        menuFollowers = [changes.sink { [weak self] _ in self?.refreshMenu() }]
    }

    /// Recomputes the menu's snapshot; assigns it only when it differs, so the
    /// menu's view graph is left alone while status telemetry churns.
    private func refreshMenu() {
        let networks = listedNetworks.map {
            MenuSnapshot.NetworkChoice(host: $0.host, controlURL: $0.controlURL, on: carries($0.controlURL))
        }
        let connections = self.connections
        let titles = Dictionary(uniqueKeysWithValues: connections.map { ($0.controlURL, statusTitle(of: $0.controlURL)) })
        let names = Dictionary(uniqueKeysWithValues: connections.map { ($0.controlURL, hostname(on: $0.controlURL)) })
        let signIns = signIns.map { (network: $0.network.controlURL, host: $0.network.host, url: $0.url) }
        let hint = connections.isEmpty ? URL(string: configuration.controlURL)?.host().flatMap { $0.isEmpty ? nil : $0 } : nil
        let snapshot = MenuSnapshot(title: statusTitle, hostHint: hint, connected: connected, active: active,
                                    busy: isBusy, changingExitNode: changingExitNode, gateway: usesGatewayRoutes,
                                    connections: connections, deviceNames: names, networks: networks,
                                    signIns: signIns, connectionTitles: titles)
        menu.update(snapshot)
    }

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        polling?.cancel()
    }

    /// Connects to the network in the form: a device's first network.
    func connect(authKey: String) async {
        await start([configuration], authKey: authKey)
    }

    /// Connects again to the networks of the last connection.
    func reconnect() async {
        let last = profileNetworks.map { network in
            ClientConfiguration(controlURL: network.controlURL, hostname: savedNetworks.hostname(for: network.controlURL) ?? network.hostname)
        }
        await start(last.isEmpty ? [configuration] : last, authKey: "")
    }

    /// Starts the tunnel with these networks. An enrollment key is for the
    /// first of them.
    private func start(_ networks: [ClientConfiguration], authKey: String) async {
        guard !isBusy, !active else { return }
        isBusy = true
        errorMessage = nil
        operationMessage = nil
        defer { isBusy = false }
        do {
            var checked: [ClientConfiguration] = []
            for var network in networks.prefix(ClientConfiguration.connectedLimit) {
                network.acceptRoutes = configuration.acceptRoutes
                let valid = try network.validated()
                if !checked.contains(where: { $0.controlURL == valid.controlURL }) { checked.append(valid) }
            }
            guard let first = checked.first else { throw ClientValidationError.invalidCoordinator }
            let key = try EnrollmentKey.validated(authKey)
            configuration = first
            try store.save(first)
            #if os(macOS)
            operationMessage = "Starting the Covee network extension."
            try await extensionActivator.activate(identifier: Self.providerIdentifier) { [weak self] in
                self?.operationMessage = "Allow Covee in System Settings → General → Login Items & Extensions → Network Extensions. Covee continues once it is allowed."
            }
            #endif
            let profiles = try await Self.loadProfiles()
            let chosen = profiles.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.providerIdentifier } ?? NETunnelProviderManager()
            if [.connecting, .connected, .reasserting, .disconnecting].contains(chosen.connection.status) {
                replaceManager(chosen)
                if let saved = profileConfiguration { configuration = saved }
                operationMessage = nil
                await refreshStatus()
                return
            }
            connectionGeneration &+= 1
            providerStatus = .empty
            disconnectRequested = false
            let tunnelProtocol = NETunnelProviderProtocol()
            tunnelProtocol.providerBundleIdentifier = Self.providerIdentifier
            tunnelProtocol.serverAddress = first.controlURL
            tunnelProtocol.providerConfiguration = ClientConfiguration.providerConfiguration(checked)
            chosen.protocolConfiguration = tunnelProtocol
            chosen.localizedDescription = "Covee"
            chosen.isEnabled = true
            // Reconnecting by itself stays off for this start, the only one that
            // carries an enrollment key; it comes on once the connection runs
            // (matchOnDemandToConnection).
            chosen.isOnDemandEnabled = false
            try await Self.save(chosen)
            try await Self.reload(chosen)
            replaceManager(chosen)
            // Enrollment credentials are transient start options only. Do not add them to settings or protocolConfiguration.
            var options: [String: NSObject] = [Self.startedByAppOption: NSNumber(value: true)]
            if !key.isEmpty {
                options["authKey"] = key as NSString
                options[Self.authKeyNetworkOption] = first.controlURL as NSString
            }
            try chosen.connection.startVPNTunnel(options: options)
            operationMessage = nil
            await refreshStatus()
        } catch {
            operationMessage = nil
            errorMessage = "Could not connect: \(error.localizedDescription)"
        }
    }

    /// While VPN On Demand starts a tunnel, the system holds back other apps'
    /// traffic until it connects, Safari's too, so the coordinator's sign-in
    /// page could never load while reconnecting by itself is on and the
    /// tunnel waits for that sign-in. It comes on once a connection runs and
    /// is paused while the coordinator asks for a sign-in; the connection
    /// that follows the sign-in turns it on again.
    private func matchOnDemandToConnection() async {
        guard !changingOnDemand, !disconnectRequested, let manager else { return }
        // A sign-in one network waits for holds nothing back while another
        // network is connected.
        let signingIn = authenticationURL != nil && !providerStatus.engineRunning
        guard signingIn ? manager.isOnDemandEnabled : (connected && !manager.isOnDemandEnabled && !onDemandTried) else { return }
        changingOnDemand = true
        defer { changingOnDemand = false }
        if signingIn {
            do {
                try await Self.reload(manager)
                guard manager.isOnDemandEnabled else { return }
                manager.isOnDemandEnabled = false
                try await Self.save(manager)
            } catch {
                errorMessage = "Covee could not pause reconnecting by itself for the sign-in: \(error.localizedDescription)"
            }
        } else {
            // Once per connection, so a refused change is not retried every poll.
            onDemandTried = true
            await stayConnected(manager)
        }
    }

    /// Keeps a started tunnel running: the system starts it again whenever it
    /// stops for any reason but Disconnect, for example when the extension
    /// ends or the network changes.
    private func stayConnected(_ chosen: NETunnelProviderManager) async {
        let always = NEOnDemandRuleConnect()
        always.interfaceTypeMatch = .any
        chosen.onDemandRules = [always]
        chosen.isOnDemandEnabled = true
        do {
            try await Self.save(chosen)
            try await Self.reload(chosen)
        } catch {
            errorMessage = "Connected, but Covee could not turn on reconnecting by itself: \(error.localizedDescription)"
        }
    }

    func disconnect() async {
        guard !isBusy, let manager else { return }
        isBusy = true
        defer { isBusy = false }
        disconnectRequested = true
        // Otherwise the system would start the tunnel again at once.
        do {
            try await Self.reload(manager)
            if manager.isOnDemandEnabled {
                manager.isOnDemandEnabled = false
                try await Self.save(manager)
            }
        } catch {
            errorMessage = "Covee may connect again by itself: \(error.localizedDescription)"
        }
        connectionGeneration &+= 1
        manager.connection.stopVPNTunnel()
        providerStatus = .empty
        status = manager.connection.status
        operationMessage = nil
        setStatusWarning(nil)
    }

    /// Connects to a saved network as well as those already connected.
    func connect(to network: SavedNetworks.Network) async {
        await connect(controlURL: network.controlURL, hostname: network.hostname, authKey: "")
    }

    /// Connects to a network by its address: as well as those connected, or
    /// as the only one when none is. The caller has checked the address, name
    /// and key.
    func connect(controlURL: String, hostname: String, authKey: String) async {
        guard !isBusy else { return }
        let network = ClientConfiguration(controlURL: controlURL, hostname: hostname, acceptRoutes: configuration.acceptRoutes)
        guard active else {
            await start([network], authKey: authKey)
            return
        }
        if providerStatus != .empty, providerStatus.connections == nil {
            // An extension from before Covee connected to several networks is
            // still running: leave its network and start again with this one.
            await switchTo(network, authKey: authKey)
            return
        }
        await add(network, authKey: authKey)
    }

    /// Adds a network to the running connection.
    private func add(_ network: ClientConfiguration, authKey: String) async {
        errorMessage = nil
        do {
            let checked = try network.validated()
            let key = try EnrollmentKey.validated(authKey)
            let carried = profileNetworks
            guard !carried.contains(where: { $0.controlURL == checked.controlURL }) else { return }
            guard carried.count < ClientConfiguration.connectedLimit else {
                errorMessage = Self.limitMessage
                return
            }
            isBusy = true
            defer { isBusy = false }
            // The key goes to the extension for this one connection; it is in no setting.
            var request: [String: Any] = ["command": "connect", "controlURL": checked.controlURL,
                                          "hostname": checked.hostname, "acceptRoutes": checked.acceptRoutes]
            if !key.isEmpty { request["authKey"] = key }
            let host = URLComponents(string: checked.controlURL)?.host ?? checked.controlURL
            guard await ask(request, failure: "Covee could not connect to \(host)") else { return }
            // From here the profile lists it, so that it comes back with the others.
            try await saveProfile(carried + [checked])
            configuration.controlURL = checked.controlURL
            configuration.hostname = checked.hostname
            try store.save(configuration)
            await refreshStatus()
        } catch {
            errorMessage = "Could not connect: \(error.localizedDescription)"
        }
    }

    /// Leaves one network; the others stay connected. Leaving the only one
    /// disconnects.
    func leave(_ controlURL: String) async {
        guard !isBusy, active else { return }
        let carried = profileNetworks
        guard carried.contains(where: { $0.controlURL == controlURL }) else { return }
        guard carried.count > 1 else {
            await disconnect()
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            // The profile first: a connection the system starts again meanwhile
            // starts without this network.
            try await saveProfile(carried.filter { $0.controlURL != controlURL })
        } catch {
            errorMessage = "Covee could not leave the network: \(error.localizedDescription)"
            return
        }
        let host = URLComponents(string: controlURL)?.host ?? controlURL
        _ = await ask(["command": "disconnect", "controlURL": controlURL], failure: "Covee could not leave \(host)")
        await refreshStatus()
    }

    /// Leaves the running network and starts again with another one.
    private func switchTo(_ network: ClientConfiguration, authKey: String) async {
        await disconnect()
        // The system refuses a new start until the old connection has stopped.
        for _ in 0..<80 where active {
            try? await Task.sleep(nanoseconds: 250_000_000)
            await refreshStatus()
        }
        guard !active else {
            errorMessage = "Covee could not leave the current network. Try again."
            return
        }
        await start([network], authKey: authKey)
    }

    /// Records the networks the running connection has in the VPN profile,
    /// which starts them again with the connection.
    private func saveProfile(_ networks: [ClientConfiguration]) async throws {
        guard let manager, let tunnelProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol,
              !networks.isEmpty else { return }
        tunnelProtocol.providerConfiguration = ClientConfiguration.providerConfiguration(networks)
        manager.protocolConfiguration = tunnelProtocol
        try await Self.save(manager)
        objectWillChange.send()
    }

    /// Removes a network from the list; connecting to its address adds it again.
    func forget(_ network: SavedNetworks.Network) {
        savedNetworks.forget(network)
        store.saveNetworks(savedNetworks)
    }

    /// The networks to show, including those that have not connected yet.
    var listedNetworks: [SavedNetworks.Network] {
        let inUse = profileNetworks
        return savedNetworks.including(inUse.isEmpty ? [configuration] : inUse)
    }

    /// Changes the device name a network connects with, from its next connection.
    func setHostname(_ hostname: String, for network: SavedNetworks.Network) throws {
        try savedNetworks.setHostname(hostname, for: network)
        store.saveNetworks(savedNetworks)
        if configuration.controlURL == network.controlURL {
            configuration.hostname = try ClientConfiguration(controlURL: network.controlURL, hostname: hostname).validated().hostname
            try store.save(configuration)
        }
    }

    /// Records the connected networks first in the list, with those the
    /// extension has a saved sign-in for, once its status shows them.
    private func noteNetworks() {
        var updated = savedNetworks
        if status == .connected {
            let carried = profileNetworks
            // The last remembered comes first, so the list keeps the connection's order.
            for connection in connections.running.reversed() {
                let current = carried.first { $0.controlURL == connection.controlURL }
                    ?? ClientConfiguration(controlURL: connection.controlURL, hostname: configuration.hostname)
                updated.remember(current, suffix: connection.status.magicDNSSuffix)
            }
        }
        if let known = providerStatus.networks {
            updated.add(known, hostname: (profileConfiguration ?? configuration).hostname)
        }
        guard updated != savedNetworks else { return }
        savedNetworks = updated
        store.saveNetworks(updated)
    }

    /// Sends this device's internet traffic through an exit node of the
    /// network, or directly when id is nil. A device uses one exit node:
    /// choosing one ends the use of another network's.
    func setExitNode(id: String?, allowLAN: Bool, network: String) async {
        await exitNodeRequest(["command": "setExitNode", "id": id ?? "", "allowLAN": allowLAN], network: network, failure: "The exit node could not be changed")
    }

    /// Whether this device uses the network gateway's routes: what the running
    /// engine reports while connected, otherwise the saved setting.
    var usesGatewayRoutes: Bool {
        if connected, let current = providerStatus.acceptRoutes { return current }
        return configuration.acceptRoutes
    }

    /// Turns the use of the networks' gateway routes (and other devices' local
    /// networks) on or off, for every network: saved for the next connection,
    /// and applied at once while connected.
    func setAcceptRoutes(_ accept: Bool) async {
        configuration.acceptRoutes = accept
        do {
            try store.save(configuration)
            try await saveProfile(profileNetworks.map { network in
                var changed = network
                changed.acceptRoutes = accept
                return changed
            })
        } catch {
            errorMessage = error.localizedDescription
            return
        }
        if connected {
            for connection in connections {
                await exitNodeRequest(["command": "setAcceptRoutes", "accept": accept], network: connection.controlURL, failure: "The gateway setting could not be changed")
            }
        }
    }

    /// Offers this Mac to the network as an exit node, or stops offering it.
    func setOfferExitNode(_ offer: Bool, network: String) async {
        await exitNodeRequest(["command": "setOfferExitNode", "offer": offer], network: network, failure: "The exit node offer could not be changed")
    }

    /// One setting of one network, while connected.
    private func exitNodeRequest(_ request: [String: Any], network: String, failure: String) async {
        guard connected, !changingExitNode else { return }
        changingExitNode = true
        errorMessage = nil
        defer { changingExitNode = false }
        var named = request
        // An extension from before Covee connected to several networks has
        // one network and takes no name for it.
        if providerStatus.connections != nil { named["network"] = network }
        _ = await ask(named, failure: failure)
        await refreshStatus()
    }

    /// Asks the network extension to do something and reports whether it
    /// did. What it refuses, and why, goes to errorMessage.
    private func ask(_ request: [String: Any], failure: String) async -> Bool {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let message = try? JSONSerialization.data(withJSONObject: request) else {
            errorMessage = failure + "."
            return false
        }
        do {
            let response: Data? = try await withCheckedThrowingContinuation { continuation in
                let reply = ProviderReply(continuation)
                // The engine may wait for Apple to apply the new routes.
                DispatchQueue.main.asyncAfter(deadline: .now() + 20) {
                    reply.finish(.failure(ProviderStatusError.noResponse))
                }
                do {
                    try session.sendProviderMessage(message) { response in reply.finish(.success(response)) }
                } catch { reply.finish(.failure(error)) }
            }
            let answer = response.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
            if answer?["ok"] as? Bool == true { return true }
            errorMessage = (answer?["error"] as? String) ?? failure + "."
        } catch {
            errorMessage = failure + ": the network extension did not answer."
        }
        return false
    }

    func refreshStatus() async {
        let currentStatus = manager?.connection.status ?? .invalid
        if currentStatus != status {
            connectionGeneration &+= 1
            providerStatus = .empty
            failedStatusReplies = 0
            onDemandTried = false
            let previous = status
            status = currentStatus
            if currentStatus == .connected { disconnectRequested = false }
            if currentStatus == .disconnected, [.connecting, .connected, .reasserting].contains(previous), !disconnectRequested {
                explainDisconnect()
            } else {
                setStatusWarning(nil)
            }
        }
        guard !refreshInProgress else { return }
        guard [.connecting, .connected, .reasserting].contains(status),
              let session = manager?.connection as? NETunnelProviderSession else {
            providerStatus = .empty
            return
        }
        let requestedManager = manager
        let requestedGeneration = connectionGeneration
        func requestIsCurrent() -> Bool {
            connectionGeneration == requestedGeneration && manager === requestedManager && manager?.connection === session
        }
        refreshInProgress = true
        defer { refreshInProgress = false }
        do {
            let message = Data("{\"command\":\"status\"}".utf8)
            let response: Data? = try await withCheckedThrowingContinuation { continuation in
                let reply = ProviderReply(continuation)
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
                    reply.finish(.failure(ProviderStatusError.noResponse))
                }
                do {
                    try session.sendProviderMessage(message) { response in reply.finish(.success(response)) }
                } catch { reply.finish(.failure(error)) }
            }
            guard requestIsCurrent() else { return }
            guard let response, response.count <= 2_000_000 else { throw ProviderStatusError.noResponse }
            guard [.connecting, .connected, .reasserting].contains(manager?.connection.status ?? .invalid) else {
                providerStatus = .empty
                return
            }
            let fresh = try JSONDecoder().decode(ProviderStatus.self, from: response)
            // The extension answers every poll, but usually with the same
            // status. @Published announces every assignment, and the menu
            // bar rebuilds all its ForEach containers on each announcement —
            // on some macOS versions that rebuild can crash. Only a real
            // change republishes.
            ProviderStatus.assignStatus(&providerStatus, to: fresh)
            failedStatusReplies = 0
            noteNetworks()
            await matchOnDemandToConnection()
            if let odd = connections.first(where: { $0.status.authURL?.isEmpty == false && trustedSignIn($0) == nil }) {
                setStatusWarning("The coordinator \(odd.host) returned a sign-in address outside its HTTPS origin. Check the coordinator’s public URL configuration.")
            } else {
                setStatusWarning(providerStatus.error.flatMap { $0.isEmpty ? nil : $0 })
            }
        } catch {
            guard requestIsCurrent() else { return }
            // One slow answer is normal, as when the app returns to the
            // foreground. Keep the last status until several in a row are
            // missing; then retain no stale claim that the engine is running.
            failedStatusReplies += 1
            guard failedStatusReplies >= 3 else { return }
            providerStatus = .empty
            if status == .connected { setStatusWarning("The VPN is on, but Covee’s network extension is not answering.") }
        }
    }

    /// Shows a status problem in errorMessage, or takes the last one away
    /// without touching other messages.
    private func setStatusWarning(_ message: String?) {
        if let message {
            errorMessage = message
        } else if let shown = statusWarning, errorMessage == shown {
            errorMessage = nil
        }
        statusWarning = message
    }

    /// Says why the system ended a connection that the person did not end.
    /// Usually the system starts it again at once, which clears this.
    private func explainDisconnect() {
        guard let connection = manager?.connection else { return }
        let generation = connectionGeneration
        connection.fetchLastDisconnectError { [weak self] error in
            guard let reason = error?.localizedDescription else { return }
            Task { @MainActor in
                guard let self, self.connectionGeneration == generation, self.status == .disconnected else { return }
                self.setStatusWarning("The connection ended: \(reason)")
            }
        }
    }

    private func loadExistingProfile() async {
        do {
            let existing = try await Self.loadProfiles().first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.providerIdentifier
            }
            guard manager == nil, !isBusy else { return }
            replaceManager(existing)
            if let saved = profileConfiguration,
               [.connecting, .connected, .reasserting, .disconnecting].contains(existing?.connection.status ?? .invalid) {
                configuration = saved
            }
            // A running connection without reconnecting by itself (one started
            // by an earlier Covee, or from Settings) gets it from this status
            // check, and one waiting for a sign-in has it paused.
            await refreshStatus()
        } catch {
            if !isBusy { errorMessage = "Could not read VPN settings: \(error.localizedDescription)" }
        }
    }

    private func replaceManager(_ replacement: NETunnelProviderManager?) {
        connectionGeneration &+= 1
        providerStatus = .empty
        manager = replacement
    }

    private static func loadProfiles() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: managers ?? []) }
            }
        }
    }
    private static func save(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
    }
    private static func reload(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
    }
}

// A provider can disappear while a status request is pending. The timeout and callback must resolve the continuation only once.
private final class ProviderReply {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Error>?
    init(_ continuation: CheckedContinuation<Data?, Error>) { self.continuation = continuation }
    func finish(_ result: Result<Data?, Error>) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(with: result)
    }
}

private enum ProviderStatusError: Error { case noResponse }
