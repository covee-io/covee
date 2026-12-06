import NIOCore
import NIOPosix
import RoyalVNCKit
import XCTest

@MainActor
final class ScreenShareTests: XCTestCase {
    /// Touches and typing on a shared screen must arrive at the device. They
    /// did not: the connection was opened in the library's view-only mode.
    func testTouchesAndTypingReachTheSharedScreen() async throws {
        let server = try TestScreenServer(width: 800, height: 600)
        defer { server.stop() }
        let target = RemoteTarget(id: "n1", name: "server", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 where display.framebufferSize == .zero { try await Task.sleep(nanoseconds: 50_000_000) }
        XCTAssertEqual(display.framebufferSize, CGSize(width: 800, height: 600), "the screen did not arrive: \(session.phase)")
        XCTAssertEqual(session.phase, .connected)

        var expected: [TestScreenServer.Event] = []
        // One finger moves the pointer.
        session.move(to: CGPoint(x: 10, y: 20))
        expected += [.pointer(buttons: 0, x: 10, y: 20)]
        // A tap is a click with the left button, a two-finger tap one with the right.
        session.click(at: CGPoint(x: 40, y: 30))
        expected += [.pointer(buttons: 0, x: 40, y: 30), .pointer(buttons: 1, x: 40, y: 30), .pointer(buttons: 0, x: 40, y: 30)]
        session.click(at: CGPoint(x: 40, y: 30), button: .right)
        expected += [.pointer(buttons: 0, x: 40, y: 30), .pointer(buttons: 4, x: 40, y: 30), .pointer(buttons: 0, x: 40, y: 30)]
        // Touch and hold, then move: a drag with the button down all the way.
        session.press(at: CGPoint(x: 100, y: 100))
        session.move(to: CGPoint(x: 150, y: 120))
        session.release(at: CGPoint(x: 150, y: 120))
        expected += [.pointer(buttons: 1, x: 100, y: 100), .pointer(buttons: 1, x: 150, y: 120), .pointer(buttons: 0, x: 150, y: 120)]
        // Each step of the wheel is a press and a release of its button.
        session.scroll(at: CGPoint(x: 200, y: 200), up: false, steps: 2)
        expected += [.pointer(buttons: 16, x: 200, y: 200), .pointer(buttons: 0, x: 200, y: 200),
                     .pointer(buttons: 16, x: 200, y: 200), .pointer(buttons: 0, x: 200, y: 200)]
        session.scroll(at: CGPoint(x: 200, y: 200), up: true, steps: 1)
        expected += [.pointer(buttons: 8, x: 200, y: 200), .pointer(buttons: 0, x: 200, y: 200)]
        // A touch outside the screen stays on it.
        session.move(to: CGPoint(x: 5000, y: -5))
        expected += [.pointer(buttons: 0, x: 799, y: 0)]
        // Typing: a letter, Return, a key of the row above the keyboard, and a
        // letter with a modifier key held.
        session.type("a")
        expected += [.key(0x61, down: true), .key(0x61, down: false)]
        session.type("\n")
        expected += [.key(0xff0d, down: true), .key(0xff0d, down: false)]
        session.press(.escape)
        expected += [.key(0xff1b, down: true), .key(0xff1b, down: false)]
        session.type("c", modifiers: [.control])
        expected += [.key(0xffe3, down: true), .key(0x63, down: true), .key(0x63, down: false), .key(0xffe3, down: false)]
        // A capital and a symbol come with the Shift key a keyboard with keys
        // would send, once when Shift is already held.
        session.type("A!")
        expected += [.key(0xffe1, down: true), .key(0x41, down: true), .key(0x41, down: false), .key(0xffe1, down: false),
                     .key(0xffe1, down: true), .key(0x21, down: true), .key(0x21, down: false), .key(0xffe1, down: false)]
        session.type("B", modifiers: [.shift])
        expected += [.key(0xffe1, down: true), .key(0x42, down: true), .key(0x42, down: false), .key(0xffe1, down: false)]
        session.type("1-")
        expected += [.key(0x31, down: true), .key(0x31, down: false), .key(0x2d, down: true), .key(0x2d, down: false)]

        for _ in 0..<100 where server.events.count < expected.count { try await Task.sleep(nanoseconds: 50_000_000) }
        XCTAssertEqual(server.events, expected)
    }
}

@MainActor
private final class TestDisplay: ScreenShareDisplay {
    private(set) var framebufferSize: CGSize = .zero
    func show(_ framebuffer: VNCFramebuffer) { framebufferSize = framebuffer.cgSize }
}

/// A screen sharing (RFB 3.8) server on 127.0.0.1 that asks for no sign-in,
/// offers a screen of the given size and keeps the key and pointer events it
/// is sent.
private final class TestScreenServer {
    enum Event: Equatable {
        case key(UInt32, down: Bool)
        case pointer(buttons: UInt8, x: UInt16, y: UInt16)
    }

    let port: UInt16
    private let channel: Channel
    private let received: Received

    init(width: UInt16, height: UInt16) throws {
        let received = Received()
        self.received = received
        channel = try ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .childChannelInitializer { child in
                child.eventLoop.makeCompletedFuture {
                    try child.pipeline.syncOperations.addHandler(Conversation(width: width, height: height, received: received))
                }
            }
            .bind(host: "127.0.0.1", port: 0).wait()
        port = UInt16(channel.localAddress?.port ?? 0)
    }

    var events: [Event] { received.all }

    func stop() { channel.close(promise: nil) }

    private final class Received: @unchecked Sendable {
        private let lock = NSLock()
        private var events: [Event] = []
        func add(_ event: Event) { lock.lock(); events.append(event); lock.unlock() }
        var all: [Event] { lock.lock(); defer { lock.unlock() }; return events }
    }

    /// The server's side of one connection.
    private final class Conversation: ChannelInboundHandler {
        typealias InboundIn = ByteBuffer
        typealias OutboundOut = ByteBuffer

        private enum Step { case version, signIn, clientInit, messages, closed }

        private let width: UInt16
        private let height: UInt16
        private let received: Received
        private var step = Step.version
        private var pending = ByteBuffer()

        init(width: UInt16, height: UInt16, received: Received) {
            self.width = width
            self.height = height
            self.received = received
        }

        func channelActive(context: ChannelHandlerContext) {
            send(Array("RFB 003.008\n".utf8), context)
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            var more = unwrapInboundIn(data)
            pending.writeBuffer(&more)
            while advance(context) {}
        }

        /// Takes the next whole message of what has arrived. False when it has
        /// not all arrived yet, or the connection is closed.
        private func advance(_ context: ChannelHandlerContext) -> Bool {
            switch step {
            case .version:
                guard let version = pending.readBytes(length: 12) else { return false }
                // Anything but a screen sharing client is turned away.
                guard version.starts(with: Array("RFB ".utf8)) else { return close(context) }
                send([1, 1], context) // one way to sign in: none
                step = .signIn
            case .signIn:
                guard let chosen = pending.readInteger(as: UInt8.self) else { return false }
                guard chosen == 1 else { return close(context) }
                send([0, 0, 0, 0], context) // signed in
                step = .clientInit
            case .clientInit:
                guard pending.readInteger(as: UInt8.self) != nil else { return false }
                var screen = context.channel.allocator.buffer(capacity: 32)
                screen.writeInteger(width)
                screen.writeInteger(height)
                // 32 bits a pixel of which 24 are colour, little-endian, true
                // colour, 255 levels each of red, green and blue at bits 16, 8, 0.
                screen.writeBytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0])
                screen.writeInteger(UInt32(4))
                screen.writeString("test")
                context.writeAndFlush(wrapOutboundOut(screen), promise: nil)
                step = .messages
            case .messages:
                let at = pending.readerIndex
                guard let type = pending.getInteger(at: at, as: UInt8.self) else { return false }
                switch type {
                case 0: // the pixel format
                    return skip(20)
                case 2: // the encodings
                    guard let count = pending.getInteger(at: at + 2, as: UInt16.self) else { return false }
                    return skip(4 + 4 * Int(count))
                case 3, 150: // a request for the screen's pixels, once or continuously
                    return skip(10)
                case 4: // a key
                    guard let down = pending.getInteger(at: at + 1, as: UInt8.self),
                          let key = pending.getInteger(at: at + 4, as: UInt32.self) else { return false }
                    received.add(.key(key, down: down != 0))
                    return skip(8)
                case 5: // the pointer
                    guard let buttons = pending.getInteger(at: at + 1, as: UInt8.self),
                          let x = pending.getInteger(at: at + 2, as: UInt16.self),
                          let y = pending.getInteger(at: at + 4, as: UInt16.self) else { return false }
                    received.add(.pointer(buttons: buttons, x: x, y: y))
                    return skip(6)
                case 6: // the clipboard
                    guard let length = pending.getInteger(at: at + 4, as: UInt32.self) else { return false }
                    return skip(8 + Int(length))
                default:
                    return close(context)
                }
            case .closed:
                return false
            }
            return true
        }

        private func skip(_ length: Int) -> Bool {
            guard pending.readableBytes >= length else { return false }
            pending.moveReaderIndex(forwardBy: length)
            return true
        }

        private func send(_ bytes: [UInt8], _ context: ChannelHandlerContext) {
            var buffer = context.channel.allocator.buffer(capacity: bytes.count)
            buffer.writeBytes(bytes)
            context.writeAndFlush(wrapOutboundOut(buffer), promise: nil)
        }

        private func close(_ context: ChannelHandlerContext) -> Bool {
            step = .closed
            context.close(promise: nil)
            return false
        }
    }
}
