import Foundation

/// One frame in flight, newest pending frame wins.
///
/// Back-pressure: a single pending slot plus a draining flag.
/// The encoder can run ahead of the network, so
/// the queue of encoded frames must never grow — when a new frame arrives
/// while one is still unacknowledged, it replaces the pending frame. Receipts
/// open the way for the next send; a silent stream resynchronizes with a key
/// frame instead of queueing deltas the receiver cannot decode.
///
/// Thread-safe: the encoder thread offers frames, the connection's receive
/// queue acknowledges them.
final class ControlFrameGate {
    struct Frame {
        let payload: Data
        let sequence: UInt64
        let isKeyFrame: Bool
    }

    private let lock = NSLock()
    private var pending: Frame?
    private var awaitingReceipt = false
    private var lastReceiptTime: TimeInterval = 0
    private var lastSentSequence: UInt64 = 0

    var lastReceiptAt: TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return lastReceiptTime
    }

    /// Offer an encoded frame. If one is already in flight this becomes the
    /// single pending frame; an older pending frame is dropped. A pending key
    /// frame is not replaced by a delta: after a key frame the receiver needs
    /// that key frame before any delta makes sense. The sequence is the
    /// caller's, already inside the payload; offers come from one encoder
    /// thread, so they arrive in order.
    @discardableResult
    func offer(_ payload: Data, isKeyFrame: Bool, sequence: UInt64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if let existing = pending, existing.isKeyFrame && !isKeyFrame {
            return false
        }
        pending = Frame(payload: payload, sequence: sequence, isKeyFrame: isKeyFrame)
        return true
    }

    /// Take the frame to send, if sending is allowed. At most one frame may
    /// be awaiting its receipt; only a stall may break that rule, and only
    /// with a key frame, so the receiver can resynchronize.
    func nextFrame(now: TimeInterval) -> Frame? {
        lock.lock(); defer { lock.unlock() }
        if awaitingReceipt {
            guard now - lastReceiptTime >= ControlPolicy.receiptTimeoutSeconds,
                  let frame = pending, frame.isKeyFrame else { return nil }
            pending = nil
            return take(frame)
        }
        guard let frame = pending else { return nil }
        pending = nil
        return take(frame)
    }

    private func take(_ frame: Frame) -> Frame {
        awaitingReceipt = true
        lastSentSequence = frame.sequence
        return frame
    }

    /// A receipt for `sequence`. Returns false when it is stale: a duplicate
    /// or an older sequence, whose timing says nothing about the frame in
    /// flight.
    @discardableResult
    func acknowledge(sequence: UInt64, now: TimeInterval) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard awaitingReceipt, sequence == lastSentSequence else { return false }
        awaitingReceipt = false
        lastReceiptTime = now
        return true
    }

    /// Whether the encoder should force a key frame: nothing sent yet, or
    /// receipts went silent while frames are waiting.
    func wantsKeyFrame(now: TimeInterval) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if lastSentSequence == 0 { return true }
        if pending == nil && !awaitingReceipt { return false }
        if lastReceiptTime == 0 { return true }
        return now - lastReceiptTime >= ControlPolicy.receiptTimeoutSeconds
    }

    /// The receiver joined or reset: forget everything in flight. Sequence
    /// numbers keep climbing; they are the caller's.
    func reset() {
        lock.lock(); defer { lock.unlock() }
        pending = nil
        awaitingReceipt = false
        lastReceiptTime = 0
        lastSentSequence = 0
    }
}