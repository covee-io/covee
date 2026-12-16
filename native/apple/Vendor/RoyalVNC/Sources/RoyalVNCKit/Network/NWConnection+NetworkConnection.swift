#if canImport(Network)
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

import Dispatch
import Network

extension NWConnection: NetworkConnection {
    convenience init(settings: NetworkConnectionSettings) {
        self.init(settings: settings, tls: nil)
    }

    convenience init(settings: NetworkConnectionSettings, tls: NWProtocolTLS.Options?) {
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = settings.connectionTimeout

        let connectionParameters = NWParameters(tls: tls,
                                                tcp: tcpOptions)

        connectionParameters.expiredDNSBehavior = .allow
        connectionParameters.serviceClass = .interactiveVideo

        self.init(host: .init(settings.host),
                  port: .init(rawValue: settings.port)!,
                  using: connectionParameters)
    }

    var status: NetworkConnectionStatus {
        switch state {
        case .setup: .setup
        case .waiting(let error): .waiting(error)
        case .preparing: .preparing
        case .ready: .ready
        case .failed(let error): .failed(error)
        case .cancelled: .cancelled

        @unknown default:
            .unknown(self)
        }
    }

    func setStatusUpdateHandler(_ statusUpdateHandler: NetworkConnectionStatusUpdateHandler?) {
        guard let statusUpdateHandler else {
            stateUpdateHandler = nil

            return
        }

        stateUpdateHandler = { state in
            switch state {
            case .setup:
                statusUpdateHandler(.setup)
            case .waiting(let error):
                statusUpdateHandler(.waiting(error))
            case .preparing:
                statusUpdateHandler(.preparing)
            case .ready:
                statusUpdateHandler(.ready)
            case .failed(let error):
                statusUpdateHandler(.failed(error))
            case .cancelled:
                statusUpdateHandler(.cancelled)

            @unknown default:
                statusUpdateHandler(.unknown(self))
            }
        }
    }

    var isReady: Bool {
        state == .ready
    }
}

extension NWConnection: NetworkConnectionReading {
	func read(minimumLength: Int,
              maximumLength: Int) async throws -> Data {
		return try await withCheckedThrowingContinuation { continuation in
			receive(minimumIncompleteLength: minimumLength, maximumLength: maximumLength) { content, _, isComplete, error in
				guard !isComplete else {
					continuation.resume(throwing: VNCError.connection(.closed))

					return
				}

				guard error == nil else {
					continuation.resume(throwing: error!)

					return
				}

				guard let content else {
					continuation.resume(throwing: VNCError.protocol(.noData))

					return
				}

				let receivedLength = content.count

				guard receivedLength >= minimumLength,
					  receivedLength <= maximumLength else {
					continuation.resume(throwing: VNCError.protocol(.invalidData))

					return
				}

				continuation.resume(returning: content)
			}
		}
	}
}

extension NWConnection: NetworkConnectionWriting {
	func write(data: Data) async throws {
		return try await withCheckedThrowingContinuation { continuation in
			send(content: data, completion: .contentProcessed({ error in
				if let error = error {
					continuation.resume(throwing: error)
				} else {
					continuation.resume()
				}
			}))
		}
	}
}
#endif

#if canImport(Network)
/// RFB parses headers field by field on a single receive task. Fetch the
/// available TCP bytes once and satisfy small reads from the same packet.
/// Never wait to fill the buffer. Only the requested minimum is required.
final class BufferedDesktopConnection: NetworkConnection {
    private let socket: NWConnection
    private var pending = Data()
    private var offset = 0

    convenience init(settings: NetworkConnectionSettings) { self.init(settings: settings, tls: nil) }
    init(settings: NetworkConnectionSettings, tls: NWProtocolTLS.Options?) {
        socket = NWConnection(settings: settings, tls: tls)
    }
    var status: NetworkConnectionStatus { socket.status }
    var isReady: Bool { socket.isReady }
    func start(queue: DispatchQueue) { socket.start(queue: queue) }
    func cancel() { socket.cancel() }
    func setStatusUpdateHandler(_ handler: NetworkConnectionStatusUpdateHandler?) {
        socket.setStatusUpdateHandler(handler)
    }
    func write(data: Data) async throws { try await socket.write(data: data) }

    func read(minimumLength: Int, maximumLength: Int) async throws -> Data {
        guard minimumLength > 0, maximumLength >= minimumLength else { throw VNCError.protocol(.invalidData) }
        if offset == pending.count {
            pending = try await socket.read(minimumLength: minimumLength, maximumLength: max(65536, minimumLength))
            offset = 0
        }
        let end = min(pending.count, offset + maximumLength)
        if offset == 0 && end == pending.count {
            offset = end
            return pending
        }
        var result = pending.subdata(in: offset..<end)
        offset = end
        if result.count < minimumLength {
            result.append(try await socket.read(minimumLength: minimumLength - result.count,
                                                maximumLength: maximumLength - result.count))
        }
        return result
    }
}
#endif
