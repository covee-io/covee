#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

#if canImport(CoreGraphics)
import CoreGraphics
#endif

// MARK: - Queue Management
extension VNCConnection {
	func enqueueKeyEvent(key: VNCKeyCode,
						 isDown: Bool) {
		guard settings.inputMode != .none else { return }

		let isARD = state.isAppleRemoteDesktop
		let keyCode = key.rawValue(forAppleRemoteDesktop: isARD)

		let keyEvent = VNCProtocol.KeyEvent(isDown: isDown,
											key: keyCode)

		logger.logDebug("Enqueuing Key \(keyEvent.description)")

		enqueueClientToServerMessage(keyEvent)
	}

    func enqueueMouseEvent(nonNormalizedX: UInt16,
                           nonNormalizedY: UInt16) {
        guard settings.inputMode != .none else { return }

        let normalizedPosition = normalizedMousePosition(x: nonNormalizedX,
                                                         y: nonNormalizedY)

        enqueueMouseEvent(buttons: mouseButtonState,
                          position: normalizedPosition)
    }

    func enqueueMouseEvent(buttons: VNCProtocol.MousePointerButton,
                           nonNormalizedX: UInt16,
                           nonNormalizedY: UInt16) {
        guard settings.inputMode != .none else { return }

        let normalizedPosition = normalizedMousePosition(x: nonNormalizedX,
                                                         y: nonNormalizedY)

        enqueueMouseEvent(buttons: buttons,
                          position: normalizedPosition)
    }

	func enqueueMouseEvent(buttons: VNCProtocol.MousePointerButton,
						   position: VNCProtocol.MousePosition) {
		guard settings.inputMode != .none else { return }

		let pointerEvent = VNCProtocol.PointerEvent(buttons: buttons,
													position: position)

		enqueueClientToServerMessage(pointerEvent)
	}

	func enqueueClientCutTextMessage(_ text: String) {
		let clientCutTextMessage = VNCProtocol.ClientCutText(text: text)

		enqueueClientToServerMessage(clientCutTextMessage)
	}

	func enqueueClientToServerMessage(_ message: VNCSendableMessage) {
		outbound.enqueue(message)
	}

    func normalizedMousePosition(x: UInt16,
                                 y: UInt16) -> VNCProtocol.MousePosition {
        var normalizedX = x
        var normalizedY = y

        let framebufferWidth = framebuffer?.size.width ?? 0
        let framebufferHeight = framebuffer?.size.height ?? 0

        if normalizedY > framebufferHeight {
            normalizedY = framebufferHeight
        }

        if normalizedX > framebufferWidth {
            normalizedX = framebufferWidth
        }

        let normalizedPosition = VNCProtocol.MousePosition(x: normalizedX,
                                                           y: normalizedY)

        return normalizedPosition
    }
}

/// Replace only consecutive unsent hover samples. Button transitions,
/// drag paths, wheel releases and keys always form ordering barriers.
final class OutboundMessages {
    final class Entry {
        fileprivate var message: any VNCSendableMessage
        fileprivate init(_ message: any VNCSendableMessage) { self.message = message }
    }

    private let lock = NSLock()
    private let channel = AsyncStream<Entry>.makeStream()
    private var motion: Entry?
    var stream: AsyncStream<Entry> { channel.stream }

    func enqueue(_ message: any VNCSendableMessage, hover: Bool = false) {
        lock.lock()
        defer { lock.unlock() }
        if hover, let motion {
            motion.message = message
            return
        }
        let entry = Entry(message)
        motion = hover ? entry : nil
        channel.continuation.yield(entry)
    }

    func take(_ entry: Entry) -> any VNCSendableMessage {
        lock.lock()
        defer { lock.unlock() }
        if entry === motion { motion = nil }
        return entry.message
    }

    func finish() { channel.continuation.finish() }
}

public extension VNCConnection {
    func hover(x: UInt16, y: UInt16) {
        guard settings.inputMode != .none else { return }
        let position = normalizedMousePosition(x: x, y: y)
        let event = VNCProtocol.PointerEvent(buttons: mouseButtonState, position: position)
        outbound.enqueue(event, hover: event.buttonMask == 0)
    }
}
