import Foundation
import Security

/// The live-control protocol between a Covee Mac and an iPhone or iPad: the
/// screen arrives as a real-time HEVC stream, the cursor as its own small
/// stream, and input goes back as raw gestures the Mac turns into system
/// events. It is Covee's own protocol, carried inside the encrypted network.
///
/// The stream is shaped for latency above all: one frame in flight,
/// latest-frame-wins coalescing, receipts on decode, key frames on demand,
/// pixel-continuous scrolling whose momentum the Mac synthesizes, and
/// Unicode text injection.
/// The wire messages and tuning constants here are Covee's own design.
enum ControlProtocol {
    static let port: UInt16 = 48730
    static let pairingLength = 32
    static let magic: [UInt8] = [0x43, 0x56, 0x43, 0x31]  // "CVC1"
    static let maxMessageBytes = 32 << 20
}

/// Messages start with the four magic bytes, then a little-endian UInt32
/// payload length, then the JSON payload. Video data travels base64 inside
/// the JSON, like every other field.
enum ControlFrame {
    static func wrap(_ payload: Data) -> Data {
        var out = Data(capacity: payload.count + 8)
        out.append(contentsOf: ControlProtocol.magic)
        var length = UInt32(payload.count).littleEndian
        withUnsafeBytes(of: &length) { out.append(contentsOf: $0) }
        out.append(payload)
        return out
    }

    /// Takes complete messages out of received bytes; the rest stays in the
    /// buffer for the next read. Call again until it returns nil.
    static func next(buffer: inout Data) throws -> Data? {
        guard buffer.count >= 8 else { return nil }
        guard Array(buffer.prefix(4)) == ControlProtocol.magic else {
            throw ControlError.badFrame
        }
        let length = Int(buffer.subdata(in: 4..<8).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian)
        guard length <= ControlProtocol.maxMessageBytes else { throw ControlError.badFrame }
        guard buffer.count >= 8 + length else { return nil }
        let payload = buffer.subdata(in: 8..<(8 + length))
        buffer.removeSubrange(0..<(8 + length))
        return payload
    }
}

/// One message per line of traffic. `type` dispatches; the other fields carry
/// that type's payload. Optional fields are absent, never null, on the wire.
struct ControlMessage: Codable {
    let type: String

    // hello (Mac → phone): whether a controller holds the session already.
    var busy: Bool?
    var name: String?
    var displays: [ControlDisplay]?
    /// The phone may type text as Unicode; buttons and keys carry key codes.
    var unicodeTextAvailable: Bool?
    var scrollMomentumAvailable: Bool?
    var appFitAvailable: Bool?
    /// The Mac can check an account's password, so a phone can pair without
    /// anyone at the Mac and without the code.
    var passwordAuthAvailable: Bool?

    // session (phone → Mac): the pinned pairing key, as hex.
    var key: String?
    /// Reading this screen while someone else already does, instead of being
    /// turned away. The Mac still requires the pairing key; the current
    /// controller is told it lost the session.
    var takeOver: Bool?

    // signIn (phone → Mac): pair by proving knowledge of a Mac account's
    // password instead of the code. The Mac checks it against its directory
    // and, on success, hands back the pairing key like an Allow tap. This is
    // how a phone pairs from away, where nobody can tap Allow.
    var user: String?
    var password: String?

    // notice (Mac → phone): something the user should read; authFailed marks
    // a rejected pairing so the phone asks for the code again.
    var notice: String?
    var authFailed: Bool?
    /// Another controller took the session; this one stops without retrying.
    var takenOver: Bool?
    /// The key was right but someone else is steering: this phone may take
    /// over, and the connection stays open so it can.
    var sessionBusy: Bool?

    // selectDisplay (phone → Mac)
    var displayID: UInt32?

    // setDisplayFit (phone → Mac) / setFit (Mac → phone): whether the stream
    // is the frontmost app's window instead of the whole display; `name`
    // carries that app's window title.
    var fit: Bool?

    // videoFrame (Mac → phone)
    var seq: UInt64?
    var isKeyFrame: Bool?
    /// HEVC parameter sets in AVCC form, base64, sent with key frames only.
    var parameterSets: String?
    /// One access unit in AVCC (length-prefixed) form, base64, ready to decode.
    var data: String?
    var width: Int?
    var height: Int?
    /// The pointer's place on the selected display, normalized 0–1, sent with
    /// each frame so the cursor drawn on the phone lands where it clicked.
    var pointerX: Double?
    var pointerY: Double?

    // frameReceipt (phone → Mac)
    var decodedAt: Double?

    // cursorShape (Mac → phone)
    var shapeID: String?
    var png: String?
    var hotspotX: Double?
    var hotspotY: Double?

    // input (phone → Mac)
    var kind: String?
    /// Normalized screen coordinates, 0–1 across the selected display.
    var x: Double?
    var y: Double?
    /// Fraction of the screen scrolled this sample, in the fingers' direction
    /// (positive dy: fingers moved down). Passed through to the scroll event
    /// unchanged, so the Mac's natural-scrolling setting applies as it does
    /// to a trackpad.
    var dx: Double?
    var dy: Double?
    /// Finger speed at lift-off, screen-widths and -heights per second, so the
    /// Mac can coast from it.
    var vx: Double?
    var vy: Double?
    var phase: String?
    var button: String?
    var count: Int?
    var text: String?
    /// A virtual key code (kVK_* layout), not a character.
    var code: Int?
    var down: Bool?
    /// Modifier names held with the event: shift, control, option, command.
    var mods: [String]?
}

extension ControlMessage {
    static func make(_ type: String, configure: (inout ControlMessage) -> Void = { _ in }) -> ControlMessage {
        var message = ControlMessage(type: type)
        configure(&message)
        return message
    }

    static func encode(_ message: ControlMessage) throws -> Data {
        let encoder = JSONEncoder()
        encoder.nonConformingFloatEncodingStrategy = .throw
        return ControlFrame.wrap(try encoder.encode(message))
    }

    static func decode(_ payload: Data) throws -> ControlMessage {
        try JSONDecoder().decode(ControlMessage.self, from: payload)
    }
}

struct ControlDisplay: Codable, Equatable {
    let id: UInt32
    let width: Int
    let height: Int
    let main: Bool
}

enum ControlInputKind: String, Codable {
    /// A whole click: down/up pairs with click state climbing to `count`;
    /// count 2 is a double-click, distinct from a press held for a drag.
    case pressed
    case move
    case down
    case up
    case scroll
    /// Finger lifted with speed: the Mac coasts from here.
    case scrollEnded
    case scrollStop
    case text
    case key
    case releaseKeys
}

enum ControlScrollPhase: String, Codable {
    case began, changed, ended, coast, stop
}

enum ControlError: Error, LocalizedError {
    case badFrame

    var errorDescription: String? {
        switch self {
        case .badFrame: return "The other side sent bytes that are not control messages."
        }
    }
}

/// The choices the control stream lives by, with the reasons they are what
/// they are.
enum ControlPolicy {
    /// Frames per second the Mac asks ScreenCaptureKit for, after clamping
    /// to 1–60; an unset or automatic rate becomes 30.
    static func captureFrameRate(requested: Int) -> Int {
        min(max(requested <= 0 ? 30 : requested, 1), 60)
    }

    /// Captured frames beyond the one encoding are dropped, so the queue
    /// never grows; a small cushion covers capture jitter (fps + 1).
    static func captureQueueDepth(frameRate: Int) -> Int {
        captureFrameRate(requested: frameRate) + 1
    }

    /// The average bitrate for a display, and the burst allowance around it:
    /// 1.5 times the average over a one-second window.
    static func bitrate(width: Int, height: Int, frameRate: Int) -> (average: Int, burstBytesPerSecond: Int) {
        let pixels = max(width, 1) * max(height, 1)
        // About 0.1 bit per pixel per frame at 30 fps, floored and capped.
        let scaled = Double(pixels) * Double(max(frameRate, 1)) * 0.1
        let average = min(max(Int(scaled), 2_000_000), 40_000_000)
        return (average, average / 8 * 3 / 2)
    }

    /// Turns receipt timing into the next bitrate: slow decoding or late
    /// arrivals ease off, fast receipts climb toward the starting point.
    static func adaptBitrate(current: Int, averageReceiptMilliseconds: Double, ceiling: Int) -> Int {
        let floor = 1_000_000
        if averageReceiptMilliseconds > 80 {
            return max(Int(Double(current) * 0.75), floor)
        }
        if averageReceiptMilliseconds < 25 {
            return min(Int(Double(current) * 1.1) + 100_000, ceiling)
        }
        return current
    }

    /// Exponential decay of scroll speed between coaster ticks.
    static func coastDecayPerSecond() -> Double { 5.0 }

    /// Below this many screen-widths per second the coast stops; subpixel
    /// events would only cost wakeups.
    static func coastStopVelocity() -> Double { 0.01 }

    /// Steps per second of the momentum tick.
    static let coasterTickRate = 60.0

    /// Pixels of cursor shape map, rendered once per shape and sent as PNG
    /// so a shape stays small on the wire.
    static let cursorPNGMaxSide = 64

    /// How long a receipt may stay silent before the sender asks for a key
    /// frame again instead of trusting the stream.
    static let receiptTimeoutSeconds = 2.0

    /// A phone pings this often while it is viewing or waiting to pair, so a
    /// half-open connection is noticed by silence rather than by nothing.
    static let heartbeatSeconds = 5.0

    /// Bytes must arrive at least this often. Twice the heartbeat leaves room
    /// for a missed ping; past it the controller is gone, whatever TCP thinks.
    static let controllerSilenceSeconds = 15.0

    /// A connection that has not paired holds no session, but its candidate
    /// slot stays open long enough to type a user name and password into it.
    /// A newer arrival replaces it, so lingering costs nothing to the owner.
    static let pairingTimeoutSeconds = 120.0

    /// A pending request to let a phone in without typing the code lasts
    /// longer than typing credentials: the decision may come after the
    /// person walks to the Mac, not while standing at it.
    static let pairingRequestSeconds = 180.0

    /// A rejected sign-in answers after a beat, so a run of guesses cannot
    /// outrun the directory it is guessing against. The third failure in a
    /// row also turns the attempts after it away outright, for longer; a
    /// typo costs one second, not a lecture.
    static func signInPunishment(failures: Int) -> (answerDelay: TimeInterval, lockout: TimeInterval) {
        (1, failures >= 3 ? 15 : 0)
    }

    /// Both ends pinging and the Mac waiting out a dead controller.
    static func controllerIsSilent(seconds: Double) -> Bool {
        seconds >= controllerSilenceSeconds
    }

    /// The pixel canvas for a fitted window: the window at the
    /// display's own capture scale, shrunk proportionally when it exceeds
    /// the caps so a phone-sized stream stays cheap. The window's aspect
    /// ratio survives; dimensions come out even for the encoder.
    static func fitCanvasSize(window: CGSize, captureScale: CGFloat) -> CGSize {
        let scale = max(captureScale, 1)
        let width = max(window.width * scale, 2)
        let height = max(window.height * scale, 2)
        let maxWidth: CGFloat = 2560
        let maxHeight: CGFloat = 1600
        let ratio = min(1, maxWidth / width, maxHeight / height)
        return CGSize(width: CGFloat(max(Int(width * ratio) & ~1, 2)),
                      height: CGFloat(max(Int(height * ratio) & ~1, 2)))
    }
}

/// Key codes of the row above the keyboard, by the names both ends share.
/// The phone sends these numbers (US ANSI kVK_* layout); the Mac posts them
/// as virtual key codes, so a key means the same on every keyboard layout.
enum ControlNamedKeyCodes {
    static func code(for name: String) -> Int? {
        switch name {
        case "esc": return 53
        case "tab": return 48
        case "delete": return 51
        case "return": return 36
        case "space": return 49
        case "left": return 123
        case "right": return 124
        case "down": return 125
        case "up": return 126
        case "home": return 115
        case "end": return 119
        case "pageup": return 116
        case "pagedown": return 121
        default: return nil
        }
    }
}

/// Pairing keys in the Keychain. The Mac keeps one for itself; the phone
/// keeps one per Mac it controls. The encrypted network already keeps
/// strangers out; the key decides which of the devices inside it may see and
/// steer this screen.
enum ControlKeychain {
    static func read(service: String, account: String) -> Data? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: account,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    static func save(_ data: Data, service: String, account: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: service,
                                   kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var item = base
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(item as CFDictionary, nil)
    }

    static func forget(service: String, account: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: service,
                       kSecAttrAccount as String: account] as CFDictionary)
    }
}

extension Data {
    var controlHex: String { map { String(format: "%02x", $0) }.joined() }

    init?(controlHex hex: String) {
        let digits = Array(hex.utf8)
        guard digits.count % 2 == 0 else { return nil }
        var bytes = Data(capacity: digits.count / 2)
        var index = 0
        while index < digits.count {
            guard let high = Self.controlNibble(digits[index]),
                  let low = Self.controlNibble(digits[index + 1]) else { return nil }
            bytes.append(high << 4 | low)
            index += 2
        }
        self = bytes
    }

    private static func controlNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x61...0x66: return byte - 0x61 + 10
        case 0x41...0x46: return byte - 0x41 + 10
        default: return nil
        }
    }
}