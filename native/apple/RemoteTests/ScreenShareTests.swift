import Network
import CoreVideo
import NIOCore
import NIOPosix
import RoyalVNCKit
import XCTest

@MainActor
final class ScreenShareTests: XCTestCase {
    func testPackedDesktopUpdatesCrossReadBoundaries() async throws {
        // A busy desktop can contain hundreds of tiny rectangles in one update.
        // Each header has five fields, often already in the same TCP segment.
        var packet = ByteBuffer()
        packet.writeInteger(UInt16(0))
        packet.writeInteger(UInt16(1024))
        for index in 0..<1024 {
            for value: UInt16 in [UInt16(index % 32 * 4), UInt16(index / 32 * 4), 4, 4] {
                packet.writeInteger(value)
            }
            packet.writeInteger(Int32(0))
            packet.writeBytes(Array(repeating: UInt8(index % 251), count: 64))
        }
        let server = try TestScreenServer(width: 128, height: 128, video: Array(packet.readableBytesView))
        defer { server.stop() }
        let target = RemoteTarget(id: "packed", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<500 {
            if session.changes.take() { break }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        let buffer = try XCTUnwrap(display.framebuffer)
        buffer.allocator.lockReadOnly()
        defer { buffer.allocator.unlockReadOnly() }
        for index in [1, 511, 863, 1023] {
            let pixel = (index / 32 * 4 * 128 + index % 32 * 4) * 4
            XCTAssertEqual(buffer.surfaceAddress.load(fromByteOffset: pixel, as: UInt8.self), UInt8(index % 251))
        }
    }

    func testTwoFingerScrollingKeepsFractionalMotionAndDirection() {
        var scroll = DesktopScroll()
        XCTAssertNil(scroll.consume(CGPoint(x: 2, y: 6)))
        let first = scroll.consume(CGPoint(x: 1, y: 10))
        XCTAssertEqual(first?.direction, .up)
        XCTAssertEqual(first?.steps, 1)
        XCTAssertEqual(scroll.consume(CGPoint(x: 50, y: 4))?.direction, .up)
        XCTAssertEqual(scroll.consume(CGPoint(x: 0, y: -10))?.direction, .down)
        scroll = DesktopScroll()
        XCTAssertEqual(scroll.consume(CGPoint(x: -15, y: 2))?.direction, .right)
        XCTAssertEqual(scroll.consume(CGPoint(x: 15, y: 0))?.direction, .left)
    }

    func testResizeMatchesViewportOnlyWhenAdvertised() async throws {
        var packet = ByteBuffer()
        for value: UInt16 in [0, 1, 0, 0, 800, 600] { packet.writeInteger(value) }
        packet.writeInteger(Int32(-308))
        packet.writeInteger(UInt32(1 << 24))
        packet.writeInteger(UInt32(7))
        for value: UInt16 in [0, 0, 800, 600] { packet.writeInteger(value) }
        packet.writeInteger(UInt32(3))
        let server = try TestScreenServer(width: 800, height: 600, video: Array(packet.readableBytesView))
        defer { server.stop() }
        let target = RemoteTarget(id: "resize", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 where !session.canResize { try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertTrue(session.canResize)
        let size = DesktopViewport.requestedSize(CGSize(width: 750, height: 500))
        XCTAssertEqual(size, CGSize(width: 1500, height: 1000))
        session.resize(to: size)
        for _ in 0..<100 where session.desktopSize != size { try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertEqual(session.desktopSize, size)
        XCTAssertEqual(session.originalSize, CGSize(width: 800, height: 600))
        XCTAssertEqual(server.events, [.resize(width: 1500, height: 1000, screen: 7, flags: 3)])
        session.resize(to: CGSize(width: 1024, height: 768))
        for _ in 0..<100 where session.connectionMessage == nil { try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertNotNil(session.connectionMessage)
        XCTAssertEqual(session.desktopSize, size)
        XCTAssertEqual(session.phase, .connected)
    }

    func testPointerBurstEndsAtLatestPositionBeforeClick() async throws {
        let server = try TestScreenServer(width: 800, height: 600)
        defer { server.stop() }
        let target = RemoteTarget(id: "motion", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 where session.phase != .connected { try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertFalse(session.canResize)
        session.followIfNeeded(CGSize(width: 512, height: 200))
        XCTAssertNil(session.pendingResize)
        session.followIfNeeded(CGSize(width: 800, height: 600))
        for x in 0..<800 { session.hover(at: CGPoint(x: x, y: 50)) }
        session.click(at: CGPoint(x: 77, y: 20))
        session.scroll(at: session.pointer, direction: .right, steps: 1)
        session.scroll(at: session.pointer, direction: .left, steps: 1)
        session.press(.escape)
        for _ in 0..<100 where server.events.last != .key(0xff1b, down: false) {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        let tail: [TestScreenServer.Event] = [
            .pointer(buttons: 0, x: 799, y: 50), .pointer(buttons: 0, x: 77, y: 20),
            .pointer(buttons: 1, x: 77, y: 20), .pointer(buttons: 0, x: 77, y: 20),
            .pointer(buttons: 64, x: 77, y: 20), .pointer(buttons: 0, x: 77, y: 20),
            .pointer(buttons: 32, x: 77, y: 20), .pointer(buttons: 0, x: 77, y: 20),
            .key(0xff1b, down: true), .key(0xff1b, down: false)]
        XCTAssertEqual(Array(server.events.suffix(tail.count)), tail)
        XCTAssertFalse(server.events.contains { if case .resize = $0 { return true }; return false })
    }

    func testDesktopFocusAndKeyboardResize() {
        let desktop = CGSize(width: 1920, height: 1080)
        let center = CGPoint(x: 960, y: 540)
        let tall = CGSize(width: 390, height: 520)
        let focus = DesktopViewport(desktop: desktop, viewport: tall, anchor: center, focus: true)
        XCTAssertEqual(focus.zoom * 1080, 520, accuracy: 0.001)
        XCTAssertEqual(focus.offset.x + 195, center.x * focus.zoom, accuracy: 0.001)
        let fit = DesktopViewport(desktop: desktop, viewport: tall, anchor: center, focus: false)
        XCTAssertEqual(fit.zoom * 1920, 390, accuracy: 0.001)
        XCTAssertLessThan(fit.offset.y, 0)
        let resized = DesktopViewport(desktop: desktop, viewport: CGSize(width: 390, height: 260),
            anchor: CGPoint(x: 1210, y: 705), focus: true, customZoom: 0.9)
        XCTAssertEqual(resized.zoom, 0.9)
        XCTAssertEqual(resized.offset.x, 894, accuracy: 0.001)
        XCTAssertEqual(resized.offset.y, 504.5, accuracy: 0.001)
        let edge = DesktopViewport(desktop: desktop, viewport: tall,
            anchor: CGPoint(x: 1920, y: 0), focus: true, customZoom: 1)
        XCTAssertEqual(edge.offset, CGPoint(x: 1530, y: 0))
    }

    func testLivePicturePreferences() async throws {
        let server = try TestScreenServer(width: 800, height: 600)
        defer { server.stop() }
        let target = RemoteTarget(id: "quality", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 where session.phase != .connected { try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertEqual(session.phase, .connected)
        session.prefer(.text)
        session.prefer(.lowBandwidth)
        session.prefer(.balanced)
        for _ in 0..<100 where server.offers.count < 4 { try await Task.sleep(nanoseconds: 20_000_000) }
        let offers = server.offers
        guard offers.count == 4 else { return XCTFail("Expected four encoding requests, got \(offers)") }
        XCTAssertTrue(offers[0].contains(50))
        XCTAssertFalse(offers[1].contains(50))
        XCTAssertFalse(offers[1].contains(7))
        XCTAssertTrue(offers[1].contains(16))
        XCTAssertTrue(offers[2].contains(7))
        XCTAssertTrue(offers[2].contains(-29))
        XCTAssertFalse(offers[2].contains(50))
        XCTAssertEqual(offers[3], offers[0])
        XCTAssertTrue(offers.allSatisfy { $0.contains(0) })
    }

    func testInvalidVideoFallsBackWithoutDisconnecting() async throws {
        var updates = ByteBuffer()
        for _ in 0..<3 {
            for value: UInt16 in [0, 1, 0, 0, 64, 64] { updates.writeInteger(value) }
            for value: UInt32 in [50, 1, 0] { updates.writeInteger(value) }
            updates.writeInteger(UInt8(0))
        }
        let server = try TestScreenServer(width: 64, height: 64, video: Array(updates.readableBytesView))
        defer { server.stop() }
        let target = RemoteTarget(id: "fallback", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 where server.offers.count < 2 { try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertEqual(session.phase, .connected)
        XCTAssertEqual(server.offers.count, 2)
        XCTAssertEqual(server.offers.last?.contains(50), false)
        XCTAssertEqual(server.offers.last?.contains(7), true)
    }

    func testDesktopKeyLayout() {
        for (symbol, code) in [(0x61, 0), (0x43, 8), (0x76, 9), (0x31, 18), (0x21, 18),
                               (0x40, 19), (0x2f, 44), (0x20, 49), (0xffed, 55), (0xff51, 123)] {
            XCTAssertEqual(DesktopInput.codes[UInt32(symbol)], CGKeyCode(code))
        }
    }

    func testTemporaryMacResolutionRestoresOnlyItsOwnChanges() {
        let main = DesktopMode(id: 1, width: 1800, height: 1125, retina: true, refresh: 60)
        let small = DesktopMode(id: 2, width: 1280, height: 800, retina: true, refresh: 60)
        let low = DesktopMode(id: 3, width: 1152, height: 720, retina: false, refresh: 60)
        var active: Int32 = 1
        var fail = false
        let original = CGSize(width: 2304, height: 1440)
        let modes = DesktopModes(original: main, pixels: original, choices: [main, low, small],
            current: { active }, apply: { if fail { return false }; active = $0; return true })
        let requested = CGSize(width: 1536, height: 1024)
        XCTAssertEqual(modes.resize(requested), CGSize(width: 1536, height: 960))
        XCTAssertEqual(active, 2)
        fail = true
        XCTAssertEqual(modes.resize(requested), CGSize(width: 1536, height: 960))
        fail = false
        XCTAssertEqual(modes.resize(original), original)
        XCTAssertEqual(active, 1)
        XCTAssertNotNil(modes.resize(requested))
        fail = true
        XCTAssertFalse(modes.restore())
        fail = false
        XCTAssertTrue(modes.restore())
        XCTAssertEqual(active, 1)
        XCTAssertNotNil(modes.resize(requested))
        active = 3
        XCTAssertNil(modes.resize(original))
        XCTAssertTrue(modes.restore())
        XCTAssertEqual(active, 3)
    }

    func testPairedMacStream() async throws {
        let code = DesktopPairing.makeCode()
        XCTAssertEqual(DesktopPairing.normalized(code.uppercased()), code)
        XCTAssertNil(DesktopPairing.normalized(""))
        let params = NWParameters(tls: DesktopPairing.tls(code), tcp: NWProtocolTCP.Options())
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params)
        defer { listener.cancel() }
        var events: [DesktopStream.Input] = []
        var connectedHost: DesktopStream?

        listener.newConnectionHandler = { socket in
            socket.stateUpdateHandler = { state in
                guard case .ready = state else {
                    if case .failed = state { socket.cancel() }
                    return
                }
                socket.stateUpdateHandler = nil
                Task { @MainActor in
                    guard let host = try? DesktopStream(socket: socket, width: 640, height: 360, control: true,
                        resize: { size in
                            if size.width == 640 { return CGSize(width: 640, height: 360) }
                            if size.width == 1024 { return CGSize(width: 1024, height: 640) }
                            return nil
                        }, input: { events.append($0) }) else {
                        XCTFail("Could not start encoder")
                        return
                    }
                    connectedHost = host
                    await Self.sendFrame(host, width: 640, height: 360)
                    try? await host.run()
                }
            }
            socket.start(queue: .main)
        }
        listener.start(queue: .main)
        for _ in 0..<100 where (listener.port?.rawValue ?? 0) == 0 { try await Task.sleep(for: .milliseconds(10)) }
        let port = try XCTUnwrap(listener.port?.rawValue)
        let target = RemoteTarget(id: "paired", name: "test", address: "127.0.0.1", os: "macos", publishedHostKeys: [])
        let wrong = ScreenShareSession(target: target, port: port, pairingCode: DesktopPairing.makeCode())
        wrong.connect()
        for _ in 0..<100 {
            if case .ended = wrong.phase { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        if case .ended = wrong.phase {} else { XCTFail("Invalid code was not rejected") }
        wrong.disconnect()
        let session = ScreenShareSession(target: target, port: port, pairingCode: code)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 where display.framebuffer?.latestFrameEncoding != .openH264 {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(display.framebuffer?.latestFrameEncoding, .openH264, "\(session.phase)")
        session.click(at: CGPoint(x: 10, y: 20))
        session.type("a")
        for _ in 0..<100 where events.count < 5 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(events, [.pointer(0,10,20), .pointer(1,10,20), .pointer(0,10,20), .key(97,true), .key(97,false)])
        let host = try XCTUnwrap(connectedHost)
        XCTAssertTrue(session.canResize)
        session.matchViewer(CGSize(width: 512, height: 384), follow: true)
        XCTAssertTrue(session.followsViewer)
        for _ in 0..<100 where session.desktopSize.width != 1024 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(session.desktopSize, CGSize(width: 1024, height: 640))
        XCTAssertEqual(session.pointer.x, 16, accuracy: 0.01)
        XCTAssertEqual(session.pointer.y, 20 * 640 / 360.0, accuracy: 0.01)
        XCTAssertEqual(session.originalSize, CGSize(width: 640, height: 360))
        await Self.sendFrame(host, width: 640, height: 360)
        await Self.sendFrame(host, width: 1024, height: 640)
        for _ in 0..<100 where display.framebuffer?.latestFrameEncoding != .openH264 {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(display.framebuffer?.latestFrameEncoding, .openH264)
        session.followIfNeeded(CGSize(width: 512, height: 200))
        XCTAssertNil(session.pendingResize)
        session.followIfNeeded(CGSize(width: 800, height: 600))
        for _ in 0..<100 where session.connectionMessage == nil { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNotNil(session.connectionMessage)
        XCTAssertEqual(session.desktopSize.width, 1024)
        XCTAssertFalse(session.followsViewer)
        session.resize(to: try XCTUnwrap(session.originalSize))
        for _ in 0..<100 where session.desktopSize.width != 640 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNil(session.originalSize)
        XCTAssertEqual(session.desktopSize, CGSize(width: 640, height: 360))
        await Self.sendFrame(host, width: 640, height: 360)
        for _ in 0..<100 where display.framebuffer?.latestFrameEncoding != .openH264 {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(display.framebuffer?.latestFrameEncoding, .openH264)
    }

    private static func sendFrame(_ host: DesktopStream, width: Int, height: Int) async {
        var result: CVPixelBuffer?
        let attrs = [kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary] as CFDictionary
        CVPixelBufferCreate(nil, width, height, kCVPixelFormatType_32BGRA, attrs, &result)
        guard let pixels = result else { XCTFail("Missing frame"); return }
        CVPixelBufferLockBaseAddress(pixels, [])
        memset(CVPixelBufferGetBaseAddress(pixels), 255, CVPixelBufferGetDataSize(pixels))
        CVPixelBufferUnlockBaseAddress(pixels, [])
        await host.offer(pixels)
    }

    func testAppleVideoRoundTrip() async throws {
        let encoder = try DesktopVideoEncoder(width: 640, height: 360)
        var updates = ByteBuffer()
        for index in 0..<3 {
            var result: CVPixelBuffer?
            let attrs = [kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary] as CFDictionary
            XCTAssertEqual(CVPixelBufferCreate(nil, 640, 360, kCVPixelFormatType_32BGRA, attrs, &result), kCVReturnSuccess)
            let pixels = try XCTUnwrap(result)
            CVPixelBufferLockBaseAddress(pixels, [])
            let base = try XCTUnwrap(CVPixelBufferGetBaseAddress(pixels))
            let stride = CVPixelBufferGetBytesPerRow(pixels)
            let color: UInt32 = [0xffff0000, 0xff0000ff, 0xff00ff00][index]
            for row in 0..<360 {
                base.advanced(by: row * stride).initializeMemory(as: UInt32.self, repeating: color, count: 640)
            }
            CVPixelBufferUnlockBaseAddress(pixels, [])
            let encoded = try await encoder.encode(pixels, index: Int64(index))
            updates.writeInteger(UInt16(0))
            updates.writeInteger(UInt16(1))
            for value: UInt16 in [0, 0, 640, 360] { updates.writeInteger(value) }
            updates.writeInteger(Int32(50))
            updates.writeInteger(UInt32(encoded.count))
            updates.writeInteger(UInt32(index == 0 ? 2 : 0))
            updates.writeBytes(encoded)
        }
        let server = try TestScreenServer(width: 640, height: 360, video: Array(updates.readableBytesView))
        defer { server.stop() }
        let target = RemoteTarget(id: "apple-video", name: "test", address: "127.0.0.1", os: "macos", publishedHostKeys: [])
        let session = ScreenShareSession(target: target, port: server.port)
        let display = TestDisplay()
        session.display = display
        session.connect()
        defer { session.disconnect() }
        for _ in 0..<100 {
            if session.changes.take(), let buffer = display.framebuffer {
                buffer.allocator.lockReadOnly()
                let pixel = buffer.surfaceAddress.load(fromByteOffset: (180 * 640 + 320) * 4, as: UInt32.self)
                buffer.allocator.unlockReadOnly()
                if (pixel >> 8) & 255 > 200 && pixel & 255 < 35 && (pixel >> 16) & 255 < 35 { return }
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTFail("The green picture did not arrive: \(session.phase)")
    }

    func testOpenVideoUpdatesThroughScreenServer() async throws {
        // Two 64x64 Baseline pictures generated from solid red and blue with
        // libx264, scenecut=0, SEI removed. The second depends on the first.
        let pictures = try XCTUnwrap(Data(base64Encoded: "AAAAAWdCwArZBCbARAAAAwAEAAADAAg8SJkgAAAAAWjLg8sgAAABZYiEBXxGKAALjMcAAToY4AA2DScnJ1111111111114AAAAABQZo4CvxuKAAOoMcAAbBo4AAjQ4nxPifP5/P5/P5/P5/P5/P5/A=="))
        for split in [false, true] {
            var updates = ByteBuffer()
            func rectangle(_ payload: Data, flags: UInt32 = 0) {
                updates.writeInteger(UInt16(0))
                updates.writeInteger(UInt16(1))
                for value: UInt16 in [8, 8, 48, 48] { updates.writeInteger(value) }
                updates.writeInteger(Int32(50))
                updates.writeInteger(UInt32(payload.count))
                updates.writeInteger(flags)
                updates.writeBytes(payload)
            }
            rectangle(Data(), flags: 2)
            rectangle(Data([1, 2, 3])) // damaged frame followed by a keyframe
            if split {
                rectangle(pictures.prefix(71), flags: 1)
                rectangle(pictures.suffix(from: 71))
            } else {
                rectangle(pictures)
            }
            let server = try TestScreenServer(width: 64, height: 64, video: Array(updates.readableBytesView))
            defer { server.stop() }
            let target = RemoteTarget(id: "video", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
            let session = ScreenShareSession(target: target, port: server.port)
            let display = TestDisplay()
            session.display = display
            session.connect()
            defer { session.disconnect() }
            for _ in 0..<100 {
                if session.changes.take(), let framebuffer = display.framebuffer {
                    framebuffer.allocator.lockReadOnly()
                    let pixel = framebuffer.surfaceAddress.load(fromByteOffset: (32 * 64 + 32) * 4, as: UInt32.self)
                    framebuffer.allocator.unlockReadOnly()
                    if pixel & 255 > 200 && (pixel >> 16) & 255 < 35 { break }
                }
                try await Task.sleep(nanoseconds: 20_000_000)
            }
            XCTAssertEqual(session.phase, .connected)
            let buffer = try XCTUnwrap(display.framebuffer)
            XCTAssertEqual(buffer.latestFrameEncoding, .openH264)
            buffer.allocator.lockReadOnly()
            defer { buffer.allocator.unlockReadOnly() }
            let center = buffer.surfaceAddress.load(fromByteOffset: (32 * 64 + 32) * 4, as: UInt32.self)
            XCTAssertGreaterThan(center & 255, 200, "Expected blue after the dependent frame")
            XCTAssertLessThan((center >> 16) & 255, 35)
            XCTAssertEqual(buffer.surfaceAddress.load(as: UInt32.self), 0, "Pixels outside the crop changed")
        }
    }

    func testTrackpadPrecisionBoundsAndDirectTouchHandoff() {
        let target = RemoteTarget(id: "test", name: "test", address: "127.0.0.1", os: "linux", publishedHostKeys: [])
        let session = ScreenShareSession(target: target)
        let display = TestDisplay()
        display.framebufferSize = CGSize(width: 800, height: 600)
        session.display = display
        XCTAssertEqual(session.pointer, CGPoint(x: 400, y: 300))
        session.move(to: CGPoint(x: 10, y: 40))
        for _ in 0..<10 { session.track(delta: CGPoint(x: 1, y: 0), speed: 0, padWidth: 320) }
        XCTAssertEqual(session.pointer.x, 15.5, accuracy: 0.001)
        session.track(delta: CGPoint(x: -400, y: 400), speed: 1000, padWidth: 320)
        XCTAssertEqual(display.indicator, CGPoint(x: 0, y: 599))
        session.track(delta: CGPoint(x: 2, y: -2), speed: 0, padWidth: 320)
        XCTAssertEqual(session.pointer.x, 1.1, accuracy: 0.001)
        display.framebufferSize = CGSize(width: 100, height: 100)
        XCTAssertEqual(session.pointer.y, 99)
    }

    func testIndependentFrameUpdates() {
        let first = ScreenChanges(), second = ScreenChanges()
        first.mark()
        first.mark()
        XCTAssertFalse(second.take())
        XCTAssertTrue(first.take())
        XCTAssertFalse(first.take())
    }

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
        session.press(at: session.pointer)
        session.track(delta: CGPoint(x: 20, y: 0), speed: 0, padWidth: 320)
        session.finishDrag()
        session.finishDrag()
        expected += [.pointer(buttons: 1, x: 150, y: 120), .pointer(buttons: 1, x: 161, y: 120), .pointer(buttons: 0, x: 161, y: 120)]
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

        // Bursts across the async sender must keep their ordering, including
        // the final button release and key-up after the sender was idle.
        try await Task.sleep(nanoseconds: 30_000_000)
        for x in 0..<256 {
            session.move(to: CGPoint(x: x, y: 42))
            expected.append(.pointer(buttons: 0, x: UInt16(x), y: 42))
        }
        session.press(.f12)
        expected += [.key(0xffc9, down: true), .key(0xffc9, down: false)]
        for _ in 0..<100 where server.events.count < expected.count { try await Task.sleep(nanoseconds: 50_000_000) }
        XCTAssertEqual(server.events, expected)
    }
}

@MainActor
private final class TestDisplay: ScreenShareDisplay {
    func cursor(_ cursor: VNCCursor) {}
    var indicator: CGPoint?
    func indicate(_ point: CGPoint) { indicator = point }
    var framebufferSize: CGSize = .zero
    var framebuffer: VNCFramebuffer?
    func show(_ framebuffer: VNCFramebuffer) {
        self.framebuffer = framebuffer
        framebufferSize = framebuffer.cgSize
    }
}

/// A screen sharing (RFB 3.8) server on 127.0.0.1 that asks for no sign-in,
/// offers a screen of the given size and keeps the key and pointer events it
/// is sent.
private final class TestScreenServer {
    enum Event: Equatable {
        case resize(width: UInt16, height: UInt16, screen: UInt32, flags: UInt32)
        case key(UInt32, down: Bool)
        case pointer(buttons: UInt8, x: UInt16, y: UInt16)
    }

    let port: UInt16
    private let channel: Channel
    private let received: Received

    init(width: UInt16, height: UInt16, video: [UInt8] = []) throws {
        let received = Received()
        self.received = received
        channel = try ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .childChannelInitializer { child in
                child.eventLoop.makeCompletedFuture {
                    try child.pipeline.syncOperations.addHandler(Conversation(width: width, height: height, received: received, video: video))
                }
            }
            .bind(host: "127.0.0.1", port: 0).wait()
        port = UInt16(channel.localAddress?.port ?? 0)
    }

    var events: [Event] { received.all }
    var offers: [[Int32]] { received.offers }

    func stop() { channel.close(promise: nil) }

    private final class Received: @unchecked Sendable {
        private let lock = NSLock()
        private var events: [Event] = []
        private var requests: [[Int32]] = []
        func offer(_ list: [Int32]) { lock.lock(); requests.append(list); lock.unlock() }
        var offers: [[Int32]] { lock.lock(); defer { lock.unlock() }; return requests }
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

        private var video: [UInt8]
        private var supportsVideo = false

        init(width: UInt16, height: UInt16, received: Received, video: [UInt8]) {
            self.video = video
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
                    guard pending.readableBytes >= 4 + 4 * Int(count) else { return false }
                    let types = (0..<Int(count)).compactMap {
                        pending.getInteger(at: at + 4 + 4 * $0, as: Int32.self)
                    }
                    received.offer(types)
                    supportsVideo = types.contains(50)
                    return skip(4 + 4 * Int(count))
                case 3, 150: // a request for the screen's pixels, once or continuously
                    guard skip(10) else { return false }
                    if supportsVideo && !video.isEmpty {
                        send(video, context)
                        video = []
                    }
                    return true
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
                case 251:
                    guard let w = pending.getInteger(at: at + 2, as: UInt16.self),
                          let h = pending.getInteger(at: at + 4, as: UInt16.self),
                          let screen = pending.getInteger(at: at + 8, as: UInt32.self),
                          let flags = pending.getInteger(at: at + 20, as: UInt32.self),
                          let screens = pending.getBytes(at: at + 6, length: 18) else { return false }
                    received.add(.resize(width: w, height: h, screen: screen, flags: flags))
                    var response = ByteBuffer()
                    for value: UInt16 in [0, 1, 1, w == 1024 ? 1 : 0, w, h] { response.writeInteger(value) }
                    response.writeInteger(Int32(-308))
                    response.writeBytes(screens.prefix(2))
                    response.writeInteger(UInt16(0))
                    response.writeBytes(screens.dropFirst(2))
                    send(Array(response.readableBytesView), context)
                    return skip(24)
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
