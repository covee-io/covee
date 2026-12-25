import Foundation
import Network

/// One control connection: framed messages over TCP (NWConnection), with
/// TCP_NODELAY so a small input event or a frame receipt is never held back
/// by Nagle's algorithm. The encrypted network is the confidentiality
/// layer; the pairing key in the session message decides who may control
/// this screen.
final class ControlWire {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "io.covee.control.wire", qos: .userInteractive)
    private var buffer = Data()
    private var receiveInFlight = false
    private var lastReadAt = ProcessInfo.processInfo.systemUptime
    var onMessage: ((ControlMessage) -> Void)?
    var onClosed: ((Error?) -> Void)?

    /// Seconds since bytes last arrived. A controller whose connection went
    /// silent — a dead radio the keepalives haven't noticed yet — is noticed
    /// by the age of its silence, not by an error that may never come.
    var secondsSinceRead: TimeInterval {
        ProcessInfo.processInfo.systemUptime - lastReadAt
    }

    init(_ connection: NWConnection) {
        self.connection = connection
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let error): self?.closed(error)
            case .cancelled: self?.closed(nil)
            default: break
            }
        }
        connection.start(queue: queue)
    }

    /// Begins receiving. Called once the handlers are set: bytes that arrive
    /// before then would otherwise be delivered to nobody (the Mac's hello
    /// goes out the instant it accepts).
    func start() {
        receive()
    }

    static func tunedTCP() -> NWProtocolTCP.Options {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 10
        tcp.keepaliveInterval = 5
        tcp.keepaliveCount = 3
        return tcp
    }

    /// Messages go out in the order NWConnection processes them: one framed
    /// write each, never held back by Nagle.
    func send(_ message: ControlMessage) {
        guard let payload = try? ControlMessage.encode(message) else { return }
        connection.send(content: payload, completion: .contentProcessed { [weak self] error in
            if let error { self?.closed(error) }
        })
    }

    /// A message already framed by ControlMessage.encode (the video path
    /// builds payloads once and gates them; pumping must not re-encode).
    func sendRaw(_ framed: Data) {
        connection.send(content: framed, completion: .contentProcessed { [weak self] error in
            if let error { self?.closed(error) }
        })
    }

    func close() {
        connection.cancel()
    }

    private func closed(_ error: Error?) {
        // Release the socket too: a peer that sent FIN leaves our side in
        // CLOSE_WAIT until we cancel, and a half-closed control connection is
        // done — it cannot carry the rest of a session. Closing here is why a
        // disconnecting phone stops leaking sockets on the Mac.
        connection.cancel()
        // The handlers capture this wire; clearing them breaks the cycle so
        // the NWConnection (and its socket) is actually released.
        let notify = onClosed
        onClosed = nil
        onMessage = nil
        notify?(error)
    }

    private func receive() {
        guard !receiveInFlight else { return }
        receiveInFlight = true
        connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.receiveInFlight = false
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.lastReadAt = ProcessInfo.processInfo.systemUptime
            }
            // Report the peer's end-of-stream (or error), but only after every
            // whole frame in this chunk has been delivered.
            var finish: Error??
            do {
                while let payload = try ControlFrame.next(buffer: &self.buffer) {
                    let message = try ControlMessage.decode(payload)
                    self.onMessage?(message)
                }
            } catch {
                finish = .some(error)
            }
            if finish == nil && (isComplete || error != nil) {
                finish = .some(error)
            }
            if let finish {
                self.closed(finish)
            } else {
                self.receive()
            }
        }
    }
}