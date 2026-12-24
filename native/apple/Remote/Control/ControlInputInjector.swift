#if os(macOS)
import AppKit
import ApplicationServices
import Carbon.HIToolbox
import Foundation

/// Turns the phone's gestures into real Mac input: CGEvents posted at the
/// HID tap. Accessibility trust is required and checked before anything is
/// posted; a hardware input tap watches for the person at the Mac and yields
/// to them.
@MainActor
final class ControlInputInjector {
    /// Names the phone may hold with a click or key.
    enum Modifier: String {
        case shift, control, option, command

        var flag: CGEventFlags {
            switch self {
            case .shift: return .maskShift
            case .control: return .maskControl
            case .option: return .maskAlternate
            case .command: return .maskCommand
            }
        }

        var keyCode: CGKeyCode {
            switch self {
            case .shift: return CGKeyCode(kVK_Shift)
            case .control: return CGKeyCode(kVK_Control)
            case .option: return CGKeyCode(kVK_Option)
            case .command: return CGKeyCode(kVK_Command)
            }
        }
    }

    /// The Mac may not be steered: no trust, or the user is typing locally.
    private(set) var lastRefusal: String?

    private let source = CGEventSource(stateID: .hidSystemState)
    private var heldKeys: Set<Int> = []
    private var localActivityTap: CFMachPort?
    private var localActivityUntil: TimeInterval = 0
    private var dragButton: CGMouseButton = .left
    private var scrollActive = false

    init() {
        watchLocalInput()
    }

    deinit {
        if let tap = localActivityTap { CGEvent.tapEnable(tap: tap, enable: false) }
    }

    static var trusted: Bool { AXIsProcessTrusted() }

    static func requestTrust() {
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        AXIsProcessTrustedWithOptions(options)
    }

    /// A listen-only tap on local input: when the person at the Mac moves or
    /// types, remote input stands down for a moment.
    private func watchLocalInput() {
        let mask: CGEventMask = (1 << CGEventType.mouseMoved.rawValue)
            | (1 << CGEventType.leftMouseDown.rawValue)
            | (1 << CGEventType.rightMouseDown.rawValue)
            | (1 << CGEventType.keyDown.rawValue)
            | (1 << CGEventType.scrollWheel.rawValue)
        guard let tap = CGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap,
                                          options: .listenOnly, eventsOfInterest: mask,
                                          callback: { _, _, event, context in
            guard let context else { return Unmanaged.passUnretained(event) }
            let injector = Unmanaged<ControlInputInjector>.fromOpaque(context).takeUnretainedValue()
            // Physical events carry the private flags source; events Covee
            // posted itself do not count as local activity.
            if event.getIntegerValueField(.eventSourceUserData) == 0 {
                injector.localActivityUntil = ProcessInfo.processInfo.systemUptime + 1.0
            }
            return Unmanaged.passUnretained(event)
        }, userInfo: Unmanaged.passUnretained(self).toOpaque()) else { return }
        localActivityTap = tap
        let runLoopSource = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
        CFRunLoopAddSource(CFRunLoopGetMain(), runLoopSource, .commonModes)
        CGEvent.tapEnable(tap: tap, enable: true)
    }

    private func allowed() -> Bool {
        guard Self.trusted else {
            lastRefusal = "Covee needs Accessibility access to move the pointer: System Settings → Privacy & Security → Accessibility."
            return false
        }
        if ProcessInfo.processInfo.systemUptime < localActivityUntil {
            lastRefusal = "Someone is using the Mac; remote input paused."
            return false
        }
        if IsSecureEventInputEnabled() {
            lastRefusal = "The Mac is showing a secure input field; remote input paused."
            return false
        }
        lastRefusal = nil
        return true
    }

    private func post(_ event: CGEvent?, flags: CGEventFlags = []) {
        guard let event else { return }
        // Ourselves as the source, so the local-input tap can tell remote
        // events from physical ones.
        event.setIntegerValueField(.eventSourceUserData, value: 1)
        if !flags.isEmpty { event.flags = flags }
        event.post(tap: .cghidEventTap)
    }

    // MARK: Pointer (screen points)

    func move(to point: CGPoint) {
        guard allowed() else { return }
        let event = CGEvent(mouseEventSource: source, mouseType: .mouseMoved,
                            mouseCursorPosition: point, mouseButton: .left)
        event?.setIntegerValueField(.mouseEventDeltaX, value: 0)
        event?.setIntegerValueField(.mouseEventDeltaY, value: 0)
        event?.setIntegerValueField(.mouseEventClickState, value: 0)
        event?.setDoubleValueField(.mouseEventPressure, value: 0)
        post(event)
    }

    /// A whole click with no drag: down/up pairs with click state 1, then 2.
    /// Two pairs inside the system's double-click interval are a double-click.
    func pressed(_ button: CGMouseButton, at point: CGPoint, count: Int, flags: CGEventFlags = []) {
        for step in 1...max(count, 1) {
            buttonDown(button, at: point, count: step, flags: flags)
            buttonUp(button, at: point, count: step, flags: flags)
        }
    }

    func buttonDown(_ button: CGMouseButton, at point: CGPoint, count: Int, flags: CGEventFlags) {
        guard allowed() else { return }
        dragButton = button
        let type: CGEventType = button == .left ? .leftMouseDown : button == .right ? .rightMouseDown : .otherMouseDown
        let event = CGEvent(mouseEventSource: source, mouseType: type,
                            mouseCursorPosition: point, mouseButton: button)
        event?.setIntegerValueField(.mouseEventClickState, value: Int64(max(count, 1)))
        post(event, flags: flags)
    }

    func buttonUp(_ button: CGMouseButton, at point: CGPoint, count: Int, flags: CGEventFlags) {
        // No gate on a release: a held button must always come back up, even
        // while local input has remote steering paused.
        let type: CGEventType = button == .left ? .leftMouseUp : button == .right ? .rightMouseUp : .otherMouseUp
        let event = CGEvent(mouseEventSource: source, mouseType: type,
                            mouseCursorPosition: point, mouseButton: button)
        event?.setIntegerValueField(.mouseEventClickState, value: Int64(max(count, 1)))
        post(event, flags: flags)
    }

    func dragged(to point: CGPoint, button: CGMouseButton, flags: CGEventFlags) {
        guard allowed() else { return }
        let type: CGEventType = button == .left ? .leftMouseDragged : button == .right ? .rightMouseDragged : .otherMouseDragged
        post(CGEvent(mouseEventSource: source, mouseType: type,
                     mouseCursorPosition: point, mouseButton: button), flags: flags)
    }

    // MARK: Scroll (pixel deltas, in screen points)

    /// One continuous scroll event, the way a trackpad sends them: pixel
    /// units, IsContinuous set, the gesture phase carried, momentum phase
    /// left to the coaster.
    func scroll(dx: Double, dy: Double, phase: ControlScrollPhase, momentum: Bool = false) {
        guard allowed() else { return }
        guard let event = CGEvent(scrollWheelEvent2Source: source, units: .pixel,
                                  wheelCount: 2, wheel1: Int32(dy.rounded()),
                                  wheel2: Int32(dx.rounded()), wheel3: 0) else { return }
        event.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
        event.setIntegerValueField(.scrollWheelEventPointDeltaAxis1, value: Int64(dy.rounded()))
        event.setIntegerValueField(.scrollWheelEventPointDeltaAxis2, value: Int64(dx.rounded()))
        let phaseValue: Int64
        if momentum {
            event.setIntegerValueField(.scrollWheelEventScrollPhase, value: 0)
            phaseValue = phase == .ended
                ? Int64(CGMomentumScrollPhase.end.rawValue)
                : Int64(CGMomentumScrollPhase.continuous.rawValue)
            event.setIntegerValueField(.scrollWheelEventMomentumPhase, value: phaseValue)
        } else {
            switch phase {
            case .began: phaseValue = Int64(CGScrollPhase.began.rawValue)
            case .changed: phaseValue = Int64(CGScrollPhase.changed.rawValue)
            case .ended, .coast, .stop: phaseValue = Int64(CGScrollPhase.ended.rawValue)
            }
            event.setIntegerValueField(.scrollWheelEventScrollPhase, value: phaseValue)
            event.setIntegerValueField(.scrollWheelEventMomentumPhase, value: 0)
        }
        post(event)
    }

    /// A zero-delta event closes a gesture whose last sample was a began or
    /// changed, so apps don't wait for more.
    func endScroll() {
        scroll(dx: 0, dy: 0, phase: .ended)
        scrollActive = false
    }

    func markScrollBegan() { scrollActive = true }

    // MARK: Text and keys

    /// Types text as Unicode, no layout guessing:
    /// CGEventKeyboardSetUnicodeString on both the down and the up event.
    func type(_ text: String, modifiers: [Modifier]) {
        guard allowed(), !text.isEmpty else { return }
        let flags = modifiers.reduce(CGEventFlags()) { $0.union($1.flag) }
        // UTF-16, in chunks the event accepts (20 units is the documented safe
        // size; longer strings go in several events).
        let units = Array(text.utf16)
        for chunk in stride(from: 0, to: units.count, by: 20) {
            let piece = Array(units[chunk..<min(chunk + 20, units.count)])
            guard let down = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true),
                  let up = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false) else { continue }
            down.keyboardSetUnicodeString(stringLength: piece.count, unicodeString: piece)
            up.keyboardSetUnicodeString(stringLength: piece.count, unicodeString: piece)
            post(down, flags: flags)
            post(up, flags: flags)
        }
    }

    func key(code: Int, down: Bool, modifiers: [Modifier]) {
        // A key that is going down waits for the gate; its release must
        // always reach the Mac, or a held key would stay down forever.
        if down { guard allowed() else { return } }
        if down { heldKeys.insert(code) } else { heldKeys.remove(code) }
        let flags = modifiers.reduce(CGEventFlags()) { $0.union($1.flag) }
        post(CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(code), keyDown: down), flags: flags)
    }

    /// Let go of everything remote input still holds (a dropped connection
    /// must not strand a held key or button).
    func releaseHeld() {
        for code in heldKeys.sorted() {
            post(CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(code), keyDown: false))
        }
        heldKeys.removeAll()
        if scrollActive { endScroll() }
    }
}

#endif