import CoreGraphics
import Foundation

@MainActor
final class DesktopInput {
    let bounds: CGRect
    private let width, height: CGFloat
    private var point = CGPoint.zero
    private var buttons: UInt8 = 0
    private var held = Set<UInt32>()
    private var flags: CGEventFlags = []
    private var lastDown: (UInt8, CGPoint, TimeInterval, Int64)?

    init(bounds: CGRect, width: Int, height: Int) {
        self.bounds = bounds
        self.width = CGFloat(width)
        self.height = CGFloat(height)
    }

    func receive(_ input: DesktopStream.Input) {
        switch input {
        case let .pointer(mask, x, y):
            point = CGPoint(x: bounds.minX + CGFloat(x) * bounds.width / width,
                            y: bounds.minY + CGFloat(y) * bounds.height / height)
            mouse(mask)
        case let .key(symbol, down): key(symbol, down: down)
        }
    }

    func release() {
        if buttons != 0 { mouse(0) }
        for symbol in Array(held) { key(symbol, down: false) }
    }

    private func post(_ event: CGEvent?) {
        event?.flags = flags
        event?.post(tap: .cghidEventTap)
    }

    private func mouse(_ mask: UInt8) {
        let changed = (buttons ^ mask) & 7
        let kinds: [(UInt8, CGMouseButton, CGEventType, CGEventType, CGEventType)] = [
            (1, .left, .leftMouseDown, .leftMouseUp, .leftMouseDragged),
            (2, .center, .otherMouseDown, .otherMouseUp, .otherMouseDragged),
            (4, .right, .rightMouseDown, .rightMouseUp, .rightMouseDragged)
        ]
        for (bit, button, down, up, _) in kinds where changed & bit != 0 {
            let pressed = mask & bit != 0
            let event = CGEvent(mouseEventSource: nil, mouseType: pressed ? down : up, mouseCursorPosition: point, mouseButton: button)
            if pressed {
                let now = ProcessInfo.processInfo.systemUptime
                var count: Int64 = 1
                if let lastDown, lastDown.0 == bit, now - lastDown.2 < 0.45,
                   hypot(point.x - lastDown.1.x, point.y - lastDown.1.y) < 4 { count = min(3, lastDown.3 + 1) }
                lastDown = (bit, point, now, count)
            }
            event?.setIntegerValueField(.mouseEventClickState, value: lastDown?.3 ?? 1)
            post(event)
        }
        if changed == 0 {
            let drag = kinds.first { mask & $0.0 != 0 }
            post(CGEvent(mouseEventSource: nil, mouseType: drag?.4 ?? .mouseMoved, mouseCursorPosition: point, mouseButton: drag?.1 ?? .left))
        }
        let wheel = mask & ~buttons
        if wheel & 120 != 0 {
            let vertical: Int32 = wheel & 8 != 0 ? 1 : wheel & 16 != 0 ? -1 : 0
            let horizontal: Int32 = wheel & 32 != 0 ? 1 : wheel & 64 != 0 ? -1 : 0
            let event = CGEvent(scrollWheelEvent2Source: nil, units: .line, wheelCount: 2, wheel1: vertical, wheel2: horizontal, wheel3: 0)
            event?.location = point
            post(event)
        }
        buttons = mask
    }

    private static let modifiers: [UInt32: CGEventFlags] = [
        0xffe1: .maskShift, 0xffe3: .maskControl, 0xffe7: .maskAlternate,
        0xffe9: .maskAlternate, 0xffeb: .maskCommand, 0xffed: .maskCommand
    ]

    static let codes: [UInt32: CGKeyCode] = {
        var map: [UInt32: CGKeyCode] = [
            0xff08:51, 0xff09:48, 0xff0d:36, 0xff1b:53, 0xffff:117, 0xff50:115,
            0xff51:123, 0xff52:126, 0xff53:124, 0xff54:125, 0xff55:116, 0xff56:121,
            0xff57:119, 0xffe1:56, 0xffe3:59, 0xffe7:58, 0xffe9:58, 0xffeb:55, 0xffed:55,
            32:49, 96:50, 126:50
        ]
        for (i, value) in [122,120,99,118,96,97,98,100,101,109,103,111].enumerated() {
            map[0xffbe + UInt32(i)] = CGKeyCode(value)
        }
        // US keyboard layout, spaces mark non-printing physical keys.
        for row in [#"asdfhgzxcv bqweryt123465=97-80]ou[ip lj'k;\,/nm."#,
                    #"ASDFHGZXCV BQWERYT!@#$^%+(&_*)}OU{IP LJ"K:|<?NM>"#] {
            for (i, byte) in row.utf8.enumerated() where byte != 32 { map[UInt32(byte)] = CGKeyCode(i) }
        }
        return map
    }()

    private func key(_ symbol: UInt32, down: Bool) {
        if let code = Self.codes[symbol] {
            if down { held.insert(symbol) } else if held.remove(symbol) == nil { return }
            if let flag = Self.modifiers[symbol] {
                if down { flags.insert(flag) } else { flags.remove(flag) }
            }
            post(CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down))
        } else if down, symbol >= 0x01000000 || (0xa0...0xff).contains(symbol),
                  let scalar = Unicode.Scalar(symbol & 0x00ffffff) {
            let text = Array(String(scalar).utf16)
            for pressed in [true, false] {
                let event = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: pressed)
                event?.keyboardSetUnicodeString(stringLength: text.count, unicodeString: text)
                post(event)
            }
        }
    }
}
