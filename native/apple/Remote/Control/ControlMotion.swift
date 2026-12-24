import CoreGraphics
import Foundation

/// Keeps only the newest sample; anything older has already lost its point.
/// Applied to pointer motion from the phone: the Mac must act on where the
/// finger is now, not replay a trail of past positions (the latest-frame-wins
/// rule of the send gate, on the input side).
final class ControlLatest<T> {
    private let lock = NSLock()
    private var slot: T?
    private var version: UInt64 = 0

    func offer(_ value: T) {
        lock.lock(); defer { lock.unlock() }
        slot = value
        version &+= 1
    }

    /// Take the newest sample, if one is waiting.
    func take() -> T? {
        lock.lock(); defer { lock.unlock() }
        let value = slot
        slot = nil
        return value
    }
}

/// A scroll that keeps moving after the finger lifts, synthesized on the Mac
/// so the phone only reports the gesture it saw: phases
/// began/changed/ended, then coast, then stop. The physics runs here, the
/// events are posted by the injector one tick at a time.
final class ControlCoaster {
    struct Output {
        let phase: ControlScrollPhase
        /// Movement this tick, as fractions of the screen width and height.
        let dx: Double
        let dy: Double
    }

    private let lock = NSLock()
    private var velocityX = 0.0
    private var velocityY = 0.0
    private var lastTick: TimeInterval = 0
    private var running = false

    var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return running
    }

    /// A scroll sample arrived (finger down). Motion continues under the
    /// finger; nothing to coast from yet.
    func begin() {
        lock.lock(); defer { lock.unlock() }
        velocityX = 0
        velocityY = 0
        running = false
    }

    /// The finger lifted with speed, in screen-widths and -heights per second.
    func launch(velocityX vx: Double, velocityY vy: Double, now: TimeInterval) {
        lock.lock(); defer { lock.unlock() }
        velocityX = vx
        velocityY = vy
        lastTick = now
        running = hypot(vx, vy) > ControlPolicy.coastStopVelocity()
    }

    /// Cancel the coast (new touch, explicit stop).
    func stop() {
        lock.lock(); defer { lock.unlock() }
        running = false
        velocityX = 0
        velocityY = 0
    }

    /// Advance by one tick. Returns the movement to post, or nil when the
    /// coast is done (the caller posts the final stop phase itself).
    func tick(now: TimeInterval) -> Output? {
        lock.lock(); defer { lock.unlock() }
        guard running else { return nil }
        let elapsed = min(max(now - lastTick, 0), 0.1)
        lastTick = now
        let decay = exp(-ControlPolicy.coastDecayPerSecond() * elapsed)
        // Integrate the decaying speed over the tick instead of sampling it,
        // so slow ticks don't lose distance.
        let factor = ControlPolicy.coastDecayPerSecond() > 0
            ? (1 - decay) / ControlPolicy.coastDecayPerSecond()
            : elapsed
        let dx = velocityX * factor
        let dy = velocityY * factor
        velocityX *= decay
        velocityY *= decay
        if hypot(velocityX, velocityY) < ControlPolicy.coastStopVelocity() {
            running = false
        }
        return Output(phase: running ? .coast : .ended, dx: dx, dy: dy)
    }
}

/// A pointer position on the screen, in points, clamped inside the display
/// so an absolute move can never leave it.
func controlClamp(point: (x: Double, y: Double), to rect: CGRect) -> (x: Double, y: Double) {
    guard rect.width > 0, rect.height > 0 else { return point }
    let x = min(max(point.x, rect.minX), rect.maxX - 1)
    let y = min(max(point.y, rect.minY), rect.maxY - 1)
    return (x, y)
}

/// Normalized phone coordinates (0–1 across the display) to screen points.
func controlPointToScreen(x: Double, y: Double, display: CGRect) -> (x: Double, y: Double) {
    controlClamp(point: (display.minX + x * display.width, display.minY + y * display.height), to: display)
}