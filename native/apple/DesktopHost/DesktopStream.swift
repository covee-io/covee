import Foundation
import Network
import CoreVideo

/// One paired TLS connection. The viewer requests another update after decode.
/// Allow two pictures in flight so capture can overlap the return trip.
actor DesktopStream {
    enum Failure: Error { case protocolMismatch, disconnected }
    enum Input: Equatable {
        case pointer(UInt8, UInt16, UInt16)
        case key(UInt32, Bool)
    }
    private let socket: NWConnection
    private var width, height: UInt16
    private var encoder: DesktopVideoEncoder
    private let control: Bool
    private let input: @MainActor (Input) -> Void
    private var credits = 0
    private var started = false
    private var latest: CVPixelBuffer?
    typealias Resize = @MainActor (CGSize) async throws -> CGSize?
    private let resize: Resize?
    private var resizing = false
    private var transmission: Task<Void, Never>?
    private var index: Int64 = 0

    init(socket: NWConnection, width: UInt16, height: UInt16, control: Bool, resize: Resize? = nil, input: @escaping @MainActor (Input) -> Void) throws {
        self.socket = socket
        self.width = width
        self.height = height
        self.control = control
        self.resize = control ? resize : nil
        self.input = input
        encoder = try DesktopVideoEncoder(width: Int32(width), height: Int32(height))
    }

    private func read(_ count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            socket.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, _ in
                guard let data, data.count == count else {
                    continuation.resume(throwing: Failure.disconnected)
                    return
                }
                continuation.resume(returning: data)
            }
        }
    }

    private func write(_ bytes: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            socket.send(content: bytes, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            })
        }
    }

    func run() async throws {
        defer { socket.cancel() }
        let version = Data("RFB 003.008\n".utf8)
        try await write(version)
        guard try await read(12) == version else { throw Failure.protocolMismatch }
        // The outer TLS handshake has already authenticated both endpoints.
        try await write(Data([1, 1]))
        guard try await read(1).first == 1 else { throw Failure.protocolMismatch }
        try await write(Data(repeating: 0, count: 4))
        _ = try await read(1)
        var header = Data()
        header.put(width)
        header.put(height)
        header.append(contentsOf: [32,24,0,1,0,255,0,255,0,255,16,8,0,0,0,0])
        let name = control ? "Covee" : "Covee View Only"
        header.put(UInt32(name.utf8.count))
        header.append(contentsOf: name.utf8)
        try await write(header)
        var video = false
        var extended = false
        while !Task.isCancelled {
            switch try await read(1).first {
            case 0: _ = try await read(19)
            case 2:
                let count = Int(try await read(3).word(1))
                guard (1...256).contains(count) else { throw Failure.protocolMismatch }
                let list = try await read(count * 4)
                video = (0..<count).contains { list.long($0 * 4) == 50 }
                extended = resize != nil && (0..<count).contains { list.long($0 * 4) == UInt32(bitPattern: -308) }
                guard video else { throw Failure.protocolMismatch }
            case 251:
                guard extended, started, let resize else { throw Failure.protocolMismatch }
                let body = try await read(23)
                let w = body.word(1), h = body.word(3)
                guard body[body.startIndex + 5] == 1, body.long(7) == 1, body.long(11) == 0,
                      body.word(15) == w, body.word(17) == h, body.long(19) == 0 else {
                    throw Failure.protocolMismatch
                }
                resizing = true
                await transmission?.value
                let proposed = CGSize(width: Int(w), height: Int(h))
                let result = try await resize(proposed)
                if let result, result.width != CGFloat(width) || result.height != CGFloat(height) {
                    guard let nextWidth = UInt16(exactly: result.width), let nextHeight = UInt16(exactly: result.height),
                          (2...2304).contains(nextWidth), (2...2304).contains(nextHeight) else { throw Failure.protocolMismatch }
                    width = nextWidth
                    height = nextHeight
                    encoder = try DesktopVideoEncoder(width: Int32(width), height: Int32(height))
                    index = 0
                }
                try await layout(reason: 1, status: result == nil ? 1 : 0)
                resizing = false
                schedule()
            case 3:
                _ = try await read(9)
                guard video else { throw Failure.protocolMismatch }
                if !started && extended { try await layout(reason: 0, status: 0) }
                credits = started ? min(2, credits + 1) : 2
                started = true
                schedule()
            case 4:
                let bytes = try await read(7)
                guard control else { continue }
                await input(.key(bytes.long(3), bytes.first == 1))
            case 5:
                let bytes = try await read(5)
                guard control else { continue }
                await input(.pointer(bytes[bytes.startIndex], min(bytes.word(1), width - 1), min(bytes.word(3), height - 1)))
            default: throw Failure.protocolMismatch
            }
        }
    }

    private func layout(reason: UInt16, status: UInt16) async throws {
        var packet = Data([0, 0, 0, 1])
        for field in [reason, status, width, height] { packet.put(field) }
        packet.put(Int32(-308))
        packet.append(contentsOf: [1, 0, 0, 0])
        packet.put(UInt32(1))
        packet.put(UInt32(0))
        packet.put(width)
        packet.put(height)
        packet.put(UInt32(0))
        try await write(packet)
    }

    func offer(_ frame: CVPixelBuffer) {
        latest = frame
        schedule()
    }

    private func schedule() {
        guard credits > 0, !resizing, transmission == nil, let frame = latest else { return }
        // ScreenCaptureKit may still deliver old-sized buffers while its
        // configuration changes. Never feed those to the new encoder.
        guard CVPixelBufferGetWidth(frame) == Int(width), CVPixelBufferGetHeight(frame) == Int(height) else {
            latest = nil
            return
        }
        latest = nil
        credits -= 1
        transmission = Task {
            do {
                let bytes = try await encoder.encode(frame, index: index)
                var packet = Data([0,0,0,1,0,0,0,0])
                packet.put(width)
                packet.put(height)
                packet.put(UInt32(50))
                packet.put(UInt32(bytes.count))
                packet.put(UInt32(index == 0 ? 2 : 0))
                packet.append(bytes)
                try await write(packet)
                index += 1
                transmission = nil
                schedule()
            } catch { socket.cancel() }
        }
    }
}

private extension Data {
    mutating func put<T: FixedWidthInteger>(_ value: T) {
        Swift.withUnsafeBytes(of: value.bigEndian) { append(contentsOf: $0) }
    }
    func word(_ offset: Int) -> UInt16 {
        withUnsafeBytes { UInt16(bigEndian: $0.loadUnaligned(fromByteOffset: offset, as: UInt16.self)) }
    }
    func long(_ offset: Int) -> UInt32 {
        withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self)) }
    }
}
