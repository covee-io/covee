#if os(iOS)
import Foundation
import Network
import UIKit

/// The iPhone side of a control session: it connects to the Mac's control
/// port over the encrypted network, presents the pairing key, and then trades
/// frames for input: one frame in flight, receipts, key frames on demand.
@MainActor
final class ControlSession: ObservableObject {
    enum Phase: Equatable {
        case connecting
        /// Waiting for a tap on the Mac's Allow button.
        case waitingForApproval
        /// Another device holds this screen; this phone may take it over.
        case busy
        case needsPairingCode
        /// Pairing from away: prove a Mac account's password, get the key.
        case needsSignIn
        case connected
        case ended(String?)
    }

    let target: RemoteTarget
    @Published private(set) var phase: Phase = .connecting
    @Published private(set) var notice: String?
    @Published private(set) var displays: [ControlDisplay] = []
    /// Set when a frame is decoded and ready to draw.
    weak var display: (any ControlDisplaySurface)?
    @Published private(set) var cursorImage: UIImage?
    @Published private(set) var cursorHotspot: CGPoint = .zero
    @Published private(set) var cursorShapeID: String?
    /// Where the Mac's pointer is, in remote-screen pixels.
    @Published private(set) var pointerPosition: CGPoint = .zero
    /// Whether the Mac supports app fit (Accessibility granted there).
    @Published private(set) var appFitAvailable = false
    /// The Mac checks account passwords, so pairing needs no one at it.
    @Published private(set) var passwordAuthAvailable = false
    /// The Mac already has a controller; this session may take over.
    @Published private(set) var macBusy = false
    /// Whether the Mac is currently streaming the frontmost app's window
    /// rather than the whole display.
    @Published private(set) var appFitActive = false
    /// The fitted window's title, shown so the user knows what they see.
    @Published private(set) var fittedWindow: String?
    /// The phone's preference; survives a reconnect within the session.
    @Published private(set) var wantsAppFit = false
    private(set) var remoteSize: CGSize = .zero

    private var wire: ControlWire?
    private var decoder: ControlVideoDecoder?
    private var pairingCode: String?
    private var authenticated = false
    private var askedForKeyFrame = false
    /// A connection expecting a key from the Mac, not one typed here.
    private var wantsApproval = false
    private var approvalRequested = false
    private var approvalTakeOver = false
    /// Credentials waiting to pair with, sent once hello proves the Mac reads.
    private var signInUser: String?
    private var signInPassword: String?
    private var heartbeat: Timer?
    private var dragging = false
    private var draggingButton = "left"
    private var scrollBegan = false

    init(target: RemoteTarget) {
        self.target = target
        self.decoder = ControlVideoDecoder { [weak self] frame in
            Task { @MainActor in self?.decoded(frame) }
        }
    }

    // MARK: Connection

    func connect(pairingCode code: String? = nil, approval: Bool = false) {
        wire?.close()
        wire = nil
        authenticated = false
        askedForKeyFrame = false
        macBusy = false
        pairingCode = code
        wantsApproval = approval
        approvalRequested = false
        phase = approval ? .waitingForApproval : .connecting
        let parameters = NWParameters(tls: nil, tcp: ControlWire.tunedTCP())
        let connection = NWConnection(host: NWEndpoint.Host(target.address),
                                      port: NWEndpoint.Port(rawValue: ControlProtocol.port)!,
                                      using: parameters)
        let wire = ControlWire(connection)
        wire.onMessage = { [weak self] message in
            Task { @MainActor in
                // A reconnect leaves the old wire's callbacks queued; only
                // the current connection may move this session forward.
                guard let self, self.wire === wire else { return }
                self.received(message)
            }
        }
        wire.onClosed = { [weak self] error in
            Task { @MainActor in
                guard let self, self.wire === wire else { return }
                self.wire = nil
                self.heartbeat?.invalidate()
                self.heartbeat = nil
                self.decoder?.invalidate()
                self.phase = .ended(error?.localizedDescription ?? self.notice)
            }
        }
        self.wire = wire
        wire.start()
        // Bytes flow while connected or while asking to pair: a dead radio
        // shows up as silence on the Mac, instead of a session nobody ends.
        // One timer per session: a reconnect must not stack another.
        heartbeat?.invalidate()
        let timer = Timer(timeInterval: ControlPolicy.heartbeatSeconds, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.wire?.send(ControlMessage.make("ping")) }
        }
        RunLoop.main.add(timer, forMode: .common)
        heartbeat = timer
    }

    /// Asks the Mac to let this phone in without typing the code. The
    /// person at the Mac allows it; the key arrives on this connection.
    func requestApproval(takeOver: Bool = false) {
        approvalTakeOver = takeOver
        signInUser = nil
        signInPassword = nil
        connect(pairingCode: nil, approval: true)
    }

    /// Pairs from away: the Mac checks this account's password against its
    /// own directory and hands back the remembered key. No one at the Mac,
    /// no 64-character code to carry.
    func signIn(user: String, password: String) {
        signInUser = user
        signInPassword = password
        wantsApproval = false
        if wire != nil {
            sendSignIn()
            phase = .connecting
            notice = nil
        } else {
            connect()
        }
    }

    private func sendSignIn() {
        guard let user = signInUser, let password = signInPassword else { return }
        wire?.send(ControlMessage.make("signIn") {
            $0.user = user
            $0.password = password
        })
        signInUser = nil
        signInPassword = nil
    }

    /// Switches the panel between pairing paths. On the first hello nobody
    /// knows yet whether the Mac checks passwords, so start with a connect;
    /// its hello decides the panel.
    func showSignInEntry() {
        notice = nil
        if passwordAuthAvailable {
            phase = .needsSignIn
        } else if wire == nil {
            connect()
        }
    }

    func showPairingCodeEntry() {
        notice = nil
        phase = .needsPairingCode
    }

    /// Sends the request once the connection is up; hello is the Mac's
    /// proof it is reading, so the request cannot race an unopened socket.
    private func sendApprovalRequest() {
        guard wantsApproval, !approvalRequested else { return }
        approvalRequested = true
        wire?.send(ControlMessage.make("requestPairing") {
            $0.name = UIDevice.current.name
            $0.takeOver = approvalTakeOver
        })
    }

    /// Streams the frontmost app's window instead of the whole display, so
    /// text is phone-sized rather than a shrunken desktop.
    func setAppFit(_ on: Bool) {
        guard phase == .connected else { return }
        wantsAppFit = on
        wire?.send(ControlMessage.make("setDisplayFit") { $0.fit = on })
    }

    func disconnect() {
        releaseEverything()
        appFitActive = false
        fittedWindow = nil
        wire?.close()
        wire = nil
        heartbeat?.invalidate()
        heartbeat = nil
        decoder?.invalidate()
        phase = .ended(notice)
    }

    func submit(pairingCode code: String, takeOver: Bool = false) {
        approvalTakeOver = takeOver
        signInUser = nil
        signInPassword = nil
        connect(pairingCode: code)
    }

    /// Take the screen from the device using it now. The key is already
    /// paired, so this re-presents it on the open connection with the
    /// take-over flag rather than reconnecting.
    func takeOver() {
        guard let code = pairingCode, !code.isEmpty else {
            requestApproval(takeOver: true)
            return
        }
        phase = .connecting
        notice = nil
        wire?.send(ControlMessage.make("session") {
            $0.key = code
            $0.takeOver = true
        })
    }

    private func received(_ message: ControlMessage) {
        switch message.type {
        case "hello":
            displays = message.displays ?? []
            appFitAvailable = message.appFitAvailable ?? false
            passwordAuthAvailable = message.passwordAuthAvailable ?? false
            macBusy = message.busy ?? false
            if let code = pairingCode, !code.isEmpty {
                wire?.send(ControlMessage.make("session") {
                    $0.key = code
                    // The person tapped Take over; a valid key may displace
                    // the controller already holding this screen.
                    if approvalTakeOver { $0.takeOver = true; approvalTakeOver = false }
                })
            } else if wantsApproval {
                sendApprovalRequest()
            } else if signInUser != nil {
                sendSignIn()
            } else {
                phase = passwordAuthAvailable ? .needsSignIn : .needsPairingCode
            }
        case "pairingApproved":
            // The person at the Mac said yes; the key arrives here and is
            // used exactly like a typed one, and remembered for next time.
            if let key = message.key {
                wantsApproval = false
                pairingCode = key
                phase = .connecting
                notice = nil
                wire?.send(ControlMessage.make("session") { $0.key = key })
            }
        case "setFit":
            appFitActive = message.fit ?? false
            fittedWindow = appFitActive ? message.name : nil
        case "viewport":
            remoteSize = CGSize(width: message.width ?? 0, height: message.height ?? 0)
            authenticated = true
            phase = .connected
            // It worked: keep it for the next visit.
            if let code = pairingCode { ControlPairingCodes.save(code, for: target.id) }
            // A new receiver starts without a reference frame.
            wire?.send(ControlMessage.make("requestKeyFrame"))
            askedForKeyFrame = true
            // A reconnect resets the Mac's fit; restate the preference then,
            // but not on every viewport change — turning fit on changes the
            // viewport itself, and re-asserting would loop.
            if wantsAppFit, !appFitActive {
                wire?.send(ControlMessage.make("setDisplayFit") { $0.fit = true })
            }
        case "videoFrame":
            if let px = message.pointerX, let py = message.pointerY, remoteSize.width > 0 {
                pointerPosition = CGPoint(x: px * remoteSize.width, y: py * remoteSize.height)
            }
            decoder?.accept(message)
            if decoder?.needsKeyFrame == true && !askedForKeyFrame {
                wire?.send(ControlMessage.make("requestKeyFrame"))
                askedForKeyFrame = true
            }
        case "cursorShape":
            if let png = message.png, let data = Data(base64Encoded: png), let image = UIImage(data: data) {
                cursorImage = image
                cursorShapeID = message.shapeID
                cursorHotspot = CGPoint(x: message.hotspotX ?? 0, y: message.hotspotY ?? 0)
            }
        case "notice":
            if message.takenOver == true {
                // Another device took the session: stop, don't retry.
                notice = message.notice
                wire?.close()
                wire = nil
                heartbeat?.invalidate()
                heartbeat = nil
                decoder?.invalidate()
                phase = .ended(message.notice)
            } else if message.sessionBusy == true {
                // The key is valid but someone else is using the Mac. Offer
                // to take over rather than leaving this phone connecting.
                macBusy = true
                notice = message.notice
                phase = .busy
            } else if message.authFailed == true {
                notice = message.notice
                wire?.close()
                wire = nil
                phase = passwordAuthAvailable ? .needsSignIn : .needsPairingCode
                ControlPairingCodes.forget(target.id)
            } else {
                notice = message.notice
            }
        case "pong":
            break
        default:
            break
        }
    }

    private func decoded(_ frame: ControlVideoDecoder.DecodedFrame) {
        display?.show(frame.image)
        if askedForKeyFrame, decoder?.needsKeyFrame == false { askedForKeyFrame = false }
        // The receipt goes out right after decoding, so the Mac never sends
        // the next frame into a pipe this phone hasn't emptied yet.
        wire?.send(ControlMessage.make("frameReceipt") { $0.seq = frame.sequence })
    }

    private func send(_ message: ControlMessage) {
        wire?.send(message)
    }

    private func sendInput(_ configure: @escaping (inout ControlMessage) -> Void) {
        send(ControlMessage.make("input", configure: configure))
    }

    private func releaseEverything() {
        sendInput { $0.kind = ControlInputKind.releaseKeys.rawValue }
    }

    // MARK: Pointer

    /// The normalized point (0...1 each axis) of the shared screen.
    func move(to point: CGPoint) {
        guard remoteSize.width > 0, remoteSize.height > 0 else { return }
        let p = normalize(point)
        sendInput {
            $0.kind = ControlInputKind.move.rawValue
            $0.x = p.x; $0.y = p.y
        }
    }

    func press(at point: CGPoint, button: String = "left") {
        let p = normalize(point)
        dragging = true
        draggingButton = button
        sendInput {
            $0.kind = ControlInputKind.down.rawValue
            $0.x = p.x; $0.y = p.y
            $0.button = button
        }
    }

    func drag(to point: CGPoint) {
        guard dragging else { return }
        let p = normalize(point)
        sendInput {
            $0.kind = ControlInputKind.move.rawValue
            $0.x = p.x; $0.y = p.y
        }
    }

    func release(at point: CGPoint) {
        guard dragging else { return }
        dragging = false
        let p = normalize(point)
        let button = draggingButton
        sendInput {
            $0.kind = ControlInputKind.up.rawValue
            $0.x = p.x; $0.y = p.y
            $0.button = button
        }
    }

    /// A tap is a click; a double tap clicks twice (count 2). One message:
    /// the Mac pairs the down/up events itself, inside the click interval.
    func click(at point: CGPoint, button: String = "left", count: Int = 1) {
        let p = normalize(point)
        sendInput {
            $0.kind = ControlInputKind.pressed.rawValue
            $0.x = p.x; $0.y = p.y
            $0.button = button
            $0.count = count
        }
    }

    private func normalize(_ point: CGPoint) -> CGPoint {
        guard remoteSize.width > 0, remoteSize.height > 0 else { return .zero }
        return CGPoint(x: min(max(point.x / remoteSize.width, 0), 1),
                       y: min(max(point.y / remoteSize.height, 0), 1))
    }

    // MARK: Scrolling

    /// Two fingers on the phone scroll the screen under them. Deltas arrive
    /// in pixels of the remote screen; a gesture reports `began` once, then
    /// `changed`, then `ended` with the lift velocity, and the Mac coasts.
    func scroll(at point: CGPoint, dx: CGFloat, dy: CGFloat, phase: ControlScrollPhase,
                velocityX: CGFloat = 0, velocityY: CGFloat = 0) {
        switch phase {
        case .began:
            scrollBegan = true
            sendInput {
                $0.kind = ControlInputKind.scroll.rawValue
                $0.phase = ControlScrollPhase.began.rawValue
                $0.dx = 0; $0.dy = 0
            }
        case .changed:
            let deltaX = Double(dx / max(remoteSize.width, 1))
            let deltaY = Double(dy / max(remoteSize.height, 1))
            sendInput {
                $0.kind = ControlInputKind.scroll.rawValue
                $0.phase = ControlScrollPhase.changed.rawValue
                $0.dx = deltaX
                $0.dy = deltaY
            }
        case .ended:
            guard scrollBegan else { return }
            scrollBegan = false
            let liftX = Double(velocityX / max(remoteSize.width, 1))
            let liftY = Double(velocityY / max(remoteSize.height, 1))
            sendInput {
                $0.kind = ControlInputKind.scrollEnded.rawValue
                $0.vx = liftX
                $0.vy = liftY
            }
        case .stop:
            scrollBegan = false
            sendInput { $0.kind = ControlInputKind.scrollStop.rawValue }
        case .coast:
            break
        }
    }

    // MARK: Keyboard

    func type(_ text: String, modifiers: [String] = []) {
        sendInput {
            $0.kind = ControlInputKind.text.rawValue
            $0.text = text
            $0.mods = modifiers
        }
    }

    func key(_ named: String, modifiers: [String] = []) {
        // Named keys travel as their key code so the Mac maps it to the event
        // the keyboard would make.
        if let code = ControlNamedKeyCodes.code(for: named) {
            sendInput {
                $0.kind = ControlInputKind.key.rawValue
                $0.code = code
                $0.down = true
                $0.mods = modifiers
            }
            sendInput {
                $0.kind = ControlInputKind.key.rawValue
                $0.code = code
                $0.down = false
                $0.mods = modifiers
            }
        }
    }
}

/// Where decoded images are drawn: the UIView in ControlView.
@MainActor
protocol ControlDisplaySurface: AnyObject {
    func show(_ image: CGImage)
}

/// Pairing codes the person typed, kept per Mac so the next visit connects
/// without asking again.
enum ControlPairingCodes {
    private static let service = "io.covee.control.pairing"

    static func read(for device: String) -> String? {
        ControlKeychain.read(service: service, account: device).flatMap { String(data: $0, encoding: .utf8) }
    }

    static func save(_ code: String, for device: String) {
        if let data = code.data(using: .utf8) {
            ControlKeychain.save(data, service: service, account: device)
        }
    }

    static func forget(_ device: String) {
        ControlKeychain.forget(service: service, account: device)
    }
}

extension ControlSession: Identifiable {
    var id: String { target.id }
}
#endif