import Foundation

/// The connections waiting to prove they may hold the screen. Several can
/// knock at once — a phone mid-sign-in and a port probe arriving on its
/// heels — and each keeps its own place: a late arrival never takes over an
/// earlier one's sign-in, and the Allow tap belongs to the connection that
/// asked, not to whoever arrived last. Bounded, because probes that never
/// pair must not accumulate.
@MainActor
final class ControlAdmission {
    /// How many waiting connections are kept. A probe holds a place for its
    /// minute and a phone needs one; four leaves room for retry overlap.
    static let maxWaiting = 4

    private struct Entry {
        let wire: ControlWire
        var since: TimeInterval
        /// Set when this connection asked for an Allow tap at the Mac.
        var askedAt: TimeInterval?
    }

    private var entries: [ObjectIdentifier: Entry] = [:]
    /// Arrival order, for capacity eviction.
    private var order: [ObjectIdentifier] = []
    private var requestedID: ObjectIdentifier?
    /// The asking device's name while a decision is pending, else nil.
    private(set) var requestName: String?
    /// Published by the host so Settings shows or hides the banner.
    var onRequestChanged: ((String?) -> Void)?
    private let now: () -> TimeInterval

    init(now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.now = now
    }

    /// The connection whose Allow tap is pending; the key goes to it alone.
    var requester: ControlWire? {
        requestedID.flatMap { entries[$0]?.wire }
    }

    func owns(_ wire: ControlWire) -> Bool {
        entries[ObjectIdentifier(wire)] != nil
    }

    /// A new arrival takes a free place. When all are taken the oldest
    /// connection not waiting for a decision is turned away; only when every
    /// place is a pending request does the oldest of those lose its place.
    func add(_ wire: ControlWire) {
        let id = ObjectIdentifier(wire)
        guard entries[id] == nil else { return }
        if entries.count >= Self.maxWaiting {
            let victim = order.first { $0 != requestedID } ?? order.first
            if let victim {
                entries[victim]?.wire.close()
                drop(victim)
            }
        }
        entries[id] = Entry(wire: wire, since: now(), askedAt: nil)
        order.append(id)
    }

    /// The wire closed (its peer left or it was turned away): give up its
    /// place, and the banner with it if it was the one asking.
    func remove(_ wire: ControlWire) {
        drop(ObjectIdentifier(wire))
    }

    /// This connection asked its person for an Allow tap. The banner and
    /// the key both belong to it until answered, expired, or gone.
    func receivedRequest(from wire: ControlWire, name: String) {
        let id = ObjectIdentifier(wire)
        guard entries[id] != nil else { return }
        entries[id]?.askedAt = now()
        requestedID = id
        setRequest(name)
    }

    /// A sign-in is being checked by the directory: the connection keeps
    /// its place and earns a fresh window while the answer is pending.
    func keepAlive(_ wire: ControlWire) {
        entries[ObjectIdentifier(wire)]?.since = now()
    }

    /// The decision was made — allowed, denied, signed in, or the session
    /// began. Nobody is waiting for a tap any more.
    func clearRequest() {
        if let id = requestedID {
            entries[id]?.askedAt = nil
            entries[id]?.since = now()
        }
        requestedID = nil
        setRequest(nil)
    }

    /// Adopting a controller turns the other knockers away; the survivor
    /// leaves the waiting set through `remove`, not through a close.
    func closeAll(except survivor: ControlWire? = nil) {
        for id in order {
            guard let entry = entries[id] else { continue }
            if entry.wire !== survivor { entry.wire.close() }
            drop(id)
        }
    }

    /// The watchdog's turn: each waiting connection keeps its own window —
    /// the longer one once it has asked, because a person may be walking to
    /// the Mac. An expired asker hears why; a silent probe just goes.
    func expireStale() {
        let time = now()
        for id in order {
            guard let entry = entries[id] else { continue }
            let since = entry.askedAt ?? entry.since
            let limit = entry.askedAt == nil
                ? ControlPolicy.pairingTimeoutSeconds
                : ControlPolicy.pairingRequestSeconds
            guard time - since >= limit else { continue }
            if entry.askedAt != nil {
                entry.wire.send(ControlMessage.make("notice") {
                    $0.notice = "The request timed out on the Mac."
                })
            }
            entry.wire.close()
            drop(id)
        }
    }

    private func drop(_ id: ObjectIdentifier) {
        guard entries.removeValue(forKey: id) != nil else { return }
        order.removeAll { $0 == id }
        if requestedID == id {
            requestedID = nil
            setRequest(nil)
        }
    }

    private func setRequest(_ name: String?) {
        guard requestName != name else { return }
        requestName = name
        onRequestChanged?(name)
    }
}