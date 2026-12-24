#if os(macOS)
import AppKit
import CryptoKit
import Foundation

/// The Mac's cursor as its own stream: the current system cursor's shape,
/// rendered once to PNG with its hotspot, sent only when the shape changes.
/// Identity comes from the image bytes and hotspot; scanned on a timer
/// because AppKit posts no notification for cursor changes, so an unchanged
/// shape costs one string compare.
final class ControlCursorStream {
    private var lastShape: String?
    private let timerInterval = 0.1
    private var timer: Timer?
    /// Runs where the timer fires (main queue).
    var onShape: ((ControlMessage) -> Void)?

    func start() {
        let timer = Timer(timeInterval: timerInterval, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.poll() }
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func stop() {
        timer?.invalidate()
        timer = nil
    }

    private func poll() {
        guard let cursor = NSCursor.currentSystem else { return }
        let identity = shapeID(for: cursor)
        guard identity != lastShape else { return }
        guard let message = render(cursor, identity: identity) else { return }
        lastShape = identity
        onShape?(message)
    }

    /// A stable name for the shape: the pixels are the truth, hashed once per
    /// change. Two cursors with the same pixels are the same shape to draw,
    /// and the digest must hold across launches, so it is SHA-256 — not the
    /// process-local hashValue.
    private func shapeID(for cursor: NSCursor) -> String {
        guard let tiff = cursor.image.tiffRepresentation else { return "unknown" }
        let digest = SHA256.hash(data: tiff)
        return "c" + digest.compactMap { String(format: "%02x", $0) }.joined().prefix(16)
    }

    private func render(_ cursor: NSCursor, identity: String) -> ControlMessage? {
        let image = cursor.image
        let maxSize = CGFloat(ControlPolicy.cursorPNGMaxSide)
        let scale = min(1, maxSize / max(image.size.width, image.size.height))
        let size = NSSize(width: max(image.size.width * scale, 1), height: max(image.size.height * scale, 1))
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width), pixelsHigh: Int(size.height),
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        rep.size = size
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        image.draw(in: NSRect(origin: .zero, size: size))
        NSGraphicsContext.restoreGraphicsState()
        guard let png = rep.representation(using: .png, properties: [:]) else { return nil }
        return ControlMessage.make("cursorShape") { message in
            message.shapeID = identity
            message.png = png.base64EncodedString()
            message.hotspotX = Double(cursor.hotSpot.x * scale)
            message.hotspotY = Double(cursor.hotSpot.y * scale)
        }
    }
}
#endif