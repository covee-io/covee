#if os(macOS)
import AppKit
import Foundation
import IOKit.pwr_mgt
import Network
import Security

/// The Mac side of a control session: it listens on the network, and once a
/// phone presents the pairing key it captures the selected display, sends the
/// frames with the newest-wins gate, and turns the phone's input into system
/// events. One controller at a time; a valid pairing takes over and tells the
/// other phone. Connections wait as candidates until they pair — a probe or
/// an abandoned attempt never becomes "being controlled".
///
/// The pairing key is 32 random bytes in this Mac's Keychain, shown in
/// Settings so the user can type it into the phone once. The encrypted
/// network keeps strangers out; the key keeps other members of the network
/// out of this screen.
@MainActor
final class ControlHost: ObservableObject {
    static let shared = ControlHost()
    private static let enabledKey = "covee.control.enabled"
    private static let keychainService = "io.covee.control.pairing"
    private static let keychainAccount = "this-mac"

    enum State: Equatable {
        case off
        case waitingForController
        case controlled(by: String)
    }

    @Published private(set) var state: State = .off
    @Published private(set) var notice: String?
    @Published private(set) var pairingCode: String = ""
    /// A phone asking to be let in without the code; the person at the Mac
    /// allows or denies it. Nil when nobody is asking.
    @Published private(set) var pairingRequest: String?
    private var pairingRequestedAt: TimeInterval = 0
    /// App fit: stream only the frontmost app's window. The phone
    /// turns it on; the Mac follows the front app until it is turned off.
    @Published private(set) var appFit = false

    var enabled: Bool { state != .off }

    private var listener: NWListener?
    private var wire: ControlWire?
    /// A connection that has said hello but not yet paired. It holds no
    /// session; the watchdog gives it a deadline.
    private var candidate: ControlWire?
    private var candidateSince: TimeInterval = 0
    private var capture: ControlCaptureSession?
    private var cursors: ControlCursorStream?
    private var injector: ControlInputInjector?
    private let gate = ControlFrameGate()
    private let coast = ControlCoaster()
    private let moves = ControlLatest<CGPoint>()
    private var coasterTimer: Timer?
    private var motionTimer: Timer?
    private var watchdog: Timer?
    private var authenticated = false
    private var sequence: UInt64 = 0
    private let frameRate = 30
    private var displayRect = CGRect.zero
    private var displayPixels = CGSize.zero
    private var displayID: CGDirectDisplayID = CGMainDisplayID()
    private var pointerPoint = CGPoint.zero
    private var pointerButtonDown = false
    private var pointerButton: CGMouseButton = .left
    private var dragFlags: CGEventFlags = []
    private var receiptTimes: [TimeInterval] = []
    private var lastSendAt: TimeInterval = 0
    private var currentBitRate = 0
    private var ceilingBitRate = 0
    private var sleepAssertion: IOPMAssertionID = 0
    private var holdingSleepAssertion = false
    private var fitTimer: Timer?
    private var fitWindow: ControlWindowFit.Front?
    /// Retained while the front-app subscription is live: NSWorkspace
    /// observers must be removed on the same object that registered them.
    private var fitActivationObserver: NSObjectProtocol?
    private var fitSpaceObserver: NSObjectProtocol?
    private var applyingFit = false

    // MARK: Lifecycle

    /// Runs at launch; the toggle's state survives relaunch, so the Mac
    /// stays ready for the iPhone between uses.
    func restore() {
        if UserDefaults.standard.bool(forKey: Self.enabledKey) { start() }
    }

    func setEnabled(_ on: Bool) {
        UserDefaults.standard.set(on, forKey: Self.enabledKey)
        if on { start() } else { stop() }
    }

    func start() {
        guard listener == nil else { return }
        pairingCode = loadOrCreateKey().controlHex
        do {
            let parameters = NWParameters(tls: nil, tcp: ControlWire.tunedTCP())
            parameters.allowLocalEndpointReuse = true
            // No Bonjour advertisement: phones find this Mac by its mesh
            // address, already authenticated by the network.
            let listener = try NWListener(using: parameters, on: NWEndpoint.Port(rawValue: ControlProtocol.port)!)
            listener.newConnectionHandler = { [weak self] connection in
                Task { @MainActor in self?.accepted(connection) }
            }
            listener.stateUpdateHandler = { [weak self] state in
                Task { @MainActor in
                    if case .failed(let error) = state {
                        self?.notice = "Control listener failed: \(error.localizedDescription)"
                    }
                }
            }
            listener.start(queue: .global(qos: .userInitiated))
            self.listener = listener
            state = .waitingForController
            startWatchdog()
        } catch {
            notice = "Could not listen for control connections: \(error.localizedDescription)"
        }
    }

    func stop() {
        endSession(reason: nil)
        candidate?.close()
        candidate = nil
        pairingRequest = nil
        listener?.cancel()
        listener = nil
        watchdog?.invalidate()
        watchdog = nil
        state = .off
    }

    /// The person at the Mac lets the asking phone in: it receives the key
    /// on its own connection and pairs with it, like a typed code.
    func allowPairing() {
        guard pairingRequest != nil, let candidate else { return }
        pairingRequest = nil
        let key = loadOrCreateKey()
        pairingCode = key.controlHex
        candidate.send(ControlMessage.make("pairingApproved") { $0.key = key.controlHex })
    }

    func denyPairing() {
        guard pairingRequest != nil else { return }
        pairingRequest = nil
        candidate?.send(ControlMessage.make("notice") {
            $0.notice = "The request was declined on the Mac."
        })
        candidate?.close()
    }

    /// A new code turns away anyone using the old one — including a phone
    /// still waiting for approval, which asked under the old code.
    func regeneratePairingCode() {
        let key = Self.randomKey()
        ControlKeychain.save(key, service: Self.keychainService, account: Self.keychainAccount)
        pairingCode = key.controlHex
        endSession(reason: "The pairing code changed on the Mac.")
        // The pending request was made under the old code; it is void.
        candidate?.close()
        candidate = nil
        pairingRequest = nil
    }

    func copyPairingCode() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(pairingCode, forType: .string)
    }

    private func loadOrCreateKey() -> Data {
        if let existing = ControlKeychain.read(service: Self.keychainService, account: Self.keychainAccount),
           existing.count == ControlProtocol.pairingLength {
            return existing
        }
        let key = Self.randomKey()
        ControlKeychain.save(key, service: Self.keychainService, account: Self.keychainAccount)
        return key
    }

    private static func randomKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: ControlProtocol.pairingLength)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes)
    }

    // MARK: Connections

    private func accepted(_ connection: NWConnection) {
        // A candidate holds no session: only a valid pairing promotes it.
        // The newest arrival replaces a candidate still waiting to pair.
        candidate?.close()
        let candidate = ControlWire(connection)
        self.candidate = candidate
        candidateSince = ProcessInfo.processInfo.systemUptime
        candidate.onMessage = { [weak self] message in
            Task { @MainActor in
                guard let self, self.candidate === candidate else { return }
                self.received(message, from: candidate)
            }
        }
        candidate.onClosed = { [weak self] _ in
            Task { @MainActor in
                guard let self, self.candidate === candidate else { return }
                self.candidate = nil
                self.pairingRequest = nil
            }
        }
        candidate.start()
        candidate.send(ControlMessage.make("hello") {
            $0.busy = self.authenticated
            $0.name = Host.current().localizedName ?? "Mac"
            $0.displays = Self.displays()
            $0.unicodeTextAvailable = true
            $0.scrollMomentumAvailable = true
            $0.appFitAvailable = ControlInputInjector.trusted
            $0.passwordAuthAvailable = true
        })
    }

    /// The paired connection becomes the controller, with the session
    /// callbacks the old controller had.
    private func adopt(_ adopted: ControlWire) {
        wire = adopted
        adopted.onMessage = { [weak self] message in
            Task { @MainActor in
                // Late messages from a previous controller must not steer
                // this one's session.
                guard let self, self.wire === adopted else { return }
                self.received(message, from: adopted)
            }
        }
        adopted.onClosed = { [weak self] error in
            Task { @MainActor in
                guard let self, self.wire === adopted else { return }
                self.endSession(reason: error?.localizedDescription ?? "The controller disconnected.")
            }
        }
    }

    private func received(_ message: ControlMessage, from source: ControlWire) {
        switch message.type {
        case "session":
            guard let candidate else { return }
            guard let hex = message.key, let key = Data(controlHex: hex),
                  key.count == ControlProtocol.pairingLength,
                  key == ControlKeychain.read(service: Self.keychainService, account: Self.keychainAccount) else {
                candidate.send(ControlMessage.make("notice") {
                    $0.notice = "That pairing code didn't match."
                    $0.authFailed = true
                })
                return
            }
            // A valid key is full authority over this screen. Displacing a
            // controller already using it takes an explicit request, so a
            // second paired phone cannot cut in by simply opening the page.
            if authenticated, message.takeOver != true {
                candidate.send(ControlMessage.make("notice") {
                    $0.notice = "This Mac is already being controlled. Take over to use it from here."
                    $0.sessionBusy = true
                })
                return
            }
            pairingRequest = nil
            if authenticated {
                wire?.send(ControlMessage.make("notice") {
                    $0.notice = "Another device started controlling this Mac."
                    $0.takenOver = true
                })
            }
            endSession(reason: nil)
            self.candidate = nil
            adopt(candidate)
            beginSession()
        case "requestPairing":
            pairingRequest = message.name ?? "An iPhone or iPad"
            pairingRequestedAt = ProcessInfo.processInfo.systemUptime
            candidate?.send(ControlMessage.make("notice") {
                $0.notice = "Waiting for you to allow this on the Mac."
            })
        case "signIn":
            // Pairing from away: prove a Mac account's password and receive
            // the key, the same authority an Allow tap carries. While the
            // directory checks, this candidate is answering to the phone,
            // not waiting for a decision at the Mac, so it keeps its window.
            candidateSince = ProcessInfo.processInfo.systemUptime
            guard let candidate, let user = message.user, !user.isEmpty,
                  let password = message.password, !password.isEmpty else { return }
            MacAccountAuthenticator.shared.verify(user: user, password: password) { [weak self] result in
                guard let self, self.candidate === candidate else { return }
                switch result {
                case .success:
                    let key = self.loadOrCreateKey()
                    self.pairingCode = key.controlHex
                    self.pairingRequest = nil
                    candidate.send(ControlMessage.make("pairingApproved") { $0.key = key.controlHex })
                case .failure(let error):
                    candidate.send(ControlMessage.make("notice") {
                        $0.notice = error.localizedDescription
                        $0.authFailed = true
                    })
                }
            }
        case "selectDisplay":
            guard authenticated, let id = message.displayID else { return }
            selectDisplay(displayID: id)
        case "setDisplayFit":
            guard authenticated else { return }
            setAppFit(message.fit ?? false)
        case "frameReceipt":
            guard authenticated, let seq = message.seq else { return }
            receivedReceipt(sequence: seq)
        case "requestKeyFrame":
            guard authenticated else { return }
            capture?.requestKeyFrame()
        case "input":
            guard authenticated else { return }
            handleInput(message)
        case "ping":
            // Answer whoever asked: during a takeover the candidate and the
            // controller are both connected, and neither should hear the
            // other's traffic.
            source.send(ControlMessage.make("pong"))
        default:
            break
        }
    }

    private func beginSession() {
        authenticated = true
        injector = ControlInputInjector()
        state = .controlled(by: "an iPhone")
        startSleepAssertion()
        selectDisplay(displayID: CGMainDisplayID())
        cursors = ControlCursorStream()
        cursors?.onShape = { [weak self] shape in self?.wire?.send(shape) }
        cursors?.start()
    }

    private static func displays() -> [ControlDisplay] {
        var count: UInt32 = 0
        guard CGGetActiveDisplayList(0, nil, &count) == .success, count > 0 else { return [] }
        var ids = [CGDirectDisplayID](repeating: 0, count: Int(count))
        guard CGGetActiveDisplayList(count, &ids, &count) == .success else { return [] }
        return ids.prefix(Int(count)).map { id in
            let bounds = CGDisplayBounds(id)
            let mode = CGDisplayCopyDisplayMode(id)
            return ControlDisplay(id: id,
                                  width: mode?.pixelWidth ?? Int(bounds.width),
                                  height: mode?.pixelHeight ?? Int(bounds.height),
                                  main: CGDisplayIsMain(id) != 0)
        }
    }

    private func selectDisplay(displayID id: CGDirectDisplayID) {
        fitWindow = nil
        displayID = id
        displayRect = CGDisplayBounds(id)
        let mode = CGDisplayCopyDisplayMode(id)
        displayPixels = CGSize(width: CGFloat(mode?.pixelWidth ?? Int(displayRect.width)),
                               height: CGFloat(mode?.pixelHeight ?? Int(displayRect.height)))
        pointerPoint = CGPoint(x: displayRect.midX, y: displayRect.midY)
        let rates = ControlPolicy.bitrate(width: Int(displayPixels.width), height: Int(displayPixels.height), frameRate: frameRate)
        currentBitRate = rates.average
        ceilingBitRate = rates.average
        startMotionTimer()
        // The phone's preference survives a display change.
        if appFit { refreshFitWindow() }
        startCapture()
    }

    /// Pixels per point of the selected display's mode — the scale a fitted
    /// window is captured at before it is shrunk to a phone-sized canvas.
    private var captureScale: CGFloat {
        guard displayRect.width > 0 else { return 1 }
        return max(displayPixels.width / displayRect.width, 1)
    }

    /// A window rect from Accessibility is in global points; SCStream's
    /// sourceRect is relative to the display's top-left.
    private func displayLocal(_ rect: CGRect) -> CGRect {
        rect.offsetBy(dx: -displayRect.minX, dy: -displayRect.minY)
    }

    private func startCapture() {
        applyingFit = true
        capture?.stop()
        capture = nil
        gate.reset()
        sequence = 0
        let localRect = fitWindow.map { displayLocal($0.rect) }
        let capture = ControlCaptureSession(displayID: displayID, frameRate: frameRate,
                                            sourceRect: localRect,
                                            canvasSize: localRect.map {
            ControlPolicy.fitCanvasSize(window: $0.size, captureScale: captureScale)
        }, onFrame: { [weak self] output in
            Task { @MainActor in self?.encoded(output) }
        }, onError: { [weak self] error in
            Task { @MainActor in self?.streamProblem("Encoding failed: \(error.localizedDescription)") }
        })
        self.capture = capture
        Task {
            do {
                try await capture.start()
                // The first frame announces the viewport: the encoder's size
                // is only known once it has been created from real pixels.
                if let front = self.fitWindow {
                    self.wire?.send(ControlMessage.make("setFit") {
                        $0.fit = true
                        $0.name = front.title
                    })
                }
            } catch {
                // The phone must hear this too: a silent failure here is a
                // phone stuck on Connecting with no idea what to do.
                self.streamProblem("Screen capture failed: \(error.localizedDescription). Allow Covee in System Settings → Privacy & Security → Screen Recording.")
            }
            self.applyingFit = false
            // Front-app changes that arrived while the stream was starting
            // get applied now, not lost.
            if self.appFit { self.refreshFitWindow() }
        }
    }

    /// A capture or encoding problem is shown here and told to the phone.
    /// The session stays open: granting Screen Recording may take a relaunch
    /// of Covee, and the phone can ask for a key frame once it has.
    private func streamProblem(_ text: String) {
        notice = text
        wire?.send(ControlMessage.make("notice") { $0.notice = text })
    }
    // MARK: App fit

    func setAppFit(_ on: Bool) {
        guard authenticated else { return }
        appFit = on
        if on {
            startFitTracking()
        } else {
            stopFitTracking()
        }
        refreshFitWindow()
        if on, fitWindow == nil {
            // Enabled, but there is no app window to fit yet: stay on the
            // whole display and say so. The poll catches a window later.
            wire?.send(ControlMessage.make("setFit") { $0.fit = false })
            notice = "No app window on this display — showing the whole screen."
            wire?.send(ControlMessage.make("notice") { $0.notice = notice })
        } else if !on {
            wire?.send(ControlMessage.make("setFit") { $0.fit = false })
        }
    }

    /// Follows the front app and its window: activation switches the app,
    /// a quarter-second poll catches moves, resizes and Space changes, and
    /// only a meaningful geometry change restarts the stream.
    private func startFitTracking() {
        guard fitTimer == nil else { return }
        let center = NSWorkspace.shared.notificationCenter
        fitActivationObserver = center.addObserver(forName: NSWorkspace.didActivateApplicationNotification,
                                                   object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.refreshFitWindow() }
        }
        fitSpaceObserver = center.addObserver(forName: NSWorkspace.activeSpaceDidChangeNotification,
                                              object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.refreshFitWindow() }
        }
        let timer = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refreshFitWindow() }
        }
        RunLoop.main.add(timer, forMode: .common)
        fitTimer = timer
    }

    private func stopFitTracking() {
        if let fitActivationObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(fitActivationObserver)
        }
        if let fitSpaceObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(fitSpaceObserver)
        }
        fitActivationObserver = nil
        fitSpaceObserver = nil
        fitTimer?.invalidate()
        fitTimer = nil
        fitWindow = nil
    }

    /// Picks the front window (or nil → whole display) and restarts capture
    /// only when the visible geometry actually changed.
    private func refreshFitWindow() {
        guard appFit, authenticated, !applyingFit else { return }
        let front = ControlWindowFit.front(on: displayRect)
        if let front, let current = fitWindow {
            let movedEnough = abs(front.rect.minX - current.rect.minX) > 2
                || abs(front.rect.minY - current.rect.minY) > 2
                || abs(front.rect.width - current.rect.width) > 2
                || abs(front.rect.height - current.rect.height) > 2
            if !movedEnough {
                if front.title != current.title {
                    fitWindow = front
                    wire?.send(ControlMessage.make("setFit") {
                        $0.fit = true
                        $0.name = front.title
                    })
                }
                return
            }
        } else if front == nil, fitWindow == nil {
            return
        }
        fitWindow = front
        if front == nil {
            wire?.send(ControlMessage.make("setFit") { $0.fit = false })
            notice = "No app window on this display — showing the whole screen."
            wire?.send(ControlMessage.make("notice") { $0.notice = notice })
        }
        startCapture()
    }

    // MARK: Sending frames

    private func encoded(_ output: ControlVideoEncoder.Output) {
        sequence &+= 1
        let seq = sequence
        // The encoder rounds dimensions down to even numbers; the viewer's
        // coordinate space is what was actually encoded, not the display mode.
        let size = capture?.encodedSize ?? displayPixels
        if seq == 1 {
            wire?.send(ControlMessage.make("viewport") {
                $0.displayID = displayID
                $0.width = Int(size.width)
                $0.height = Int(size.height)
            })
        }
        let message = ControlMessage.make("videoFrame") {
            $0.seq = seq
            $0.isKeyFrame = output.isKeyFrame
            $0.parameterSets = output.parameterSets?.base64EncodedString()
            $0.data = output.data.base64EncodedString()
            $0.width = Int(size.width)
            $0.height = Int(size.height)
            // Where the pointer is on the selected display, so the phone can
            // draw the cursor there without a second round trip.
            let region = fitWindow?.rect ?? displayRect
            if region.width > 0, region.height > 0 {
                $0.pointerX = (pointerPoint.x - region.minX) / region.width
                $0.pointerY = (pointerPoint.y - region.minY) / region.height
            }
        }
        guard let payload = try? ControlMessage.encode(message) else { return }
        gate.offer(payload, isKeyFrame: output.isKeyFrame, sequence: seq)
        pump()
    }

    private func pump() {
        // The gate allows one frame per receipt, so this sends at most one
        // frame; it exists to catch a frame offered during the write.
        while let wire, let frame = gate.nextFrame(now: ProcessInfo.processInfo.systemUptime) {
            lastSendAt = ProcessInfo.processInfo.systemUptime
            wire.sendRaw(frame.payload)
        }
    }

    private func receivedReceipt(sequence seq: UInt64) {
        let now = ProcessInfo.processInfo.systemUptime
        guard gate.acknowledge(sequence: seq, now: now) else { return }
        let elapsed = (now - lastSendAt) * 1000
        receiptTimes.append(elapsed)
        if receiptTimes.count > 8 { receiptTimes.removeFirst(receiptTimes.count - 8) }
        if receiptTimes.count >= 4 {
            let average = receiptTimes.reduce(0, +) / Double(receiptTimes.count)
            let next = ControlPolicy.adaptBitrate(current: currentBitRate, averageReceiptMilliseconds: average, ceiling: ceilingBitRate)
            if next != currentBitRate {
                currentBitRate = next
                capture?.setEncoderBitRate(next)
            }
        }
        pump()
    }

    // MARK: Input

    private func handleInput(_ message: ControlMessage) {
        guard let injector else { return }
        let modifiers = (message.mods ?? []).compactMap { ControlInputInjector.Modifier(rawValue: $0) }
        switch message.kind.flatMap(ControlInputKind.init(rawValue:)) {
        case .pressed:
            guard let point = screenPoint(message) else { return }
            injector.pressed(message.button == "right" ? .right : .left, at: point,
                             count: message.count ?? 1,
                             flags: modifiers.reduce(CGEventFlags()) { $0.union($1.flag) })
        case .move:
            guard let point = screenPoint(message) else { return }
            // Newest-wins: a burst of finger samples posts only the last one,
            // and a coast under way dies the moment the finger starts again.
            cancelCoast()
            moves.offer(point)
        case .down:
            guard let point = screenPoint(message) else { return }
            pointerButtonDown = true
            pointerButton = message.button == "right" ? .right : .left
            dragFlags = modifiers.reduce(CGEventFlags()) { $0.union($1.flag) }
            injector.buttonDown(pointerButton, at: point, count: message.count ?? 1, flags: dragFlags)
        case .up:
            guard let point = screenPoint(message) else { return }
            pointerButtonDown = false
            injector.buttonUp(message.button == "right" ? .right : .left, at: point, count: message.count ?? 1, flags: dragFlags)
        case .scroll:
            guard let dx = message.dx, let dy = message.dy else { return }
            cancelCoast()
            let phase = message.phase.flatMap(ControlScrollPhase.init(rawValue:)) ?? .changed
            if phase == .began { injector.markScrollBegan() }
            let region = fitWindow?.rect ?? displayRect
            injector.scroll(dx: dx * region.width, dy: dy * region.height, phase: phase)
        case .scrollEnded:
            let vx = message.vx ?? 0, vy = message.vy ?? 0
            // The last changed sample of the gesture already moved the screen;
            // closing the gesture takes no motion of its own.
            injector.endScroll()
            // The coast keeps the fingers' direction, exactly as the gesture
            // samples did; the Mac carries it on after the lift.
            coast.launch(velocityX: vx, velocityY: vy, now: ProcessInfo.processInfo.systemUptime)
            startCoaster()
        case .scrollStop:
            cancelCoast()
            injector.endScroll()
        case .text:
            if let text = message.text { injector.type(text, modifiers: modifiers) }
        case .key:
            if let code = message.code { injector.key(code: code, down: message.down ?? true, modifiers: modifiers) }
        case .releaseKeys:
            injector.releaseHeld()
            if pointerButtonDown {
                pointerButtonDown = false
                injector.buttonUp(pointerButton, at: pointerPoint, count: 1, flags: dragFlags)
            }
        case nil:
            break
        }
        if let refusal = injector.lastRefusal, refusal != notice {
            notice = refusal
            wire?.send(ControlMessage.make("notice") { $0.notice = refusal })
        }
    }

    /// A message's normalized point in display coordinates, with the pointer
    /// state it leaves behind.
    private func screenPoint(_ message: ControlMessage) -> CGPoint? {
        guard let x = message.x, let y = message.y else { return nil }
        let point = controlPointToScreen(x: x, y: y, display: fitWindow?.rect ?? displayRect)
        pointerPoint = CGPoint(x: point.x, y: point.y)
        return pointerPoint
    }

    /// Posts the newest offered position at display rate; a held button turns
    /// the move into a drag so the button travels with the finger.
    private func startMotionTimer() {
        guard motionTimer == nil else { return }
        let timer = Timer(timeInterval: 1.0 / 60.0, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.motionTick() }
        }
        RunLoop.main.add(timer, forMode: .common)
        motionTimer = timer
    }

    private func motionTick() {
        guard let injector, let point = moves.take() else { return }
        if pointerButtonDown {
            injector.dragged(to: point, button: pointerButton, flags: dragFlags)
        } else {
            injector.move(to: point)
        }
    }

    private func startCoaster() {
        guard coast.isRunning else { return }
        guard coasterTimer == nil else { return }
        let timer = Timer(timeInterval: 1 / ControlPolicy.coasterTickRate, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.coastTick() }
        }
        RunLoop.main.add(timer, forMode: .common)
        coasterTimer = timer
    }

    private func stopCoaster() {
        coasterTimer?.invalidate()
        coasterTimer = nil
    }

    /// A new touch or an explicit stop ends a coast in progress; apps need
    /// the momentum-ended event or they keep the momentum phase open.
    private func cancelCoast() {
        let wasRunning = coast.isRunning
        coast.stop()
        stopCoaster()
        if wasRunning { injector?.scroll(dx: 0, dy: 0, phase: .ended, momentum: true) }
    }

    private func coastTick() {
        guard let injector else { return }
        let now = ProcessInfo.processInfo.systemUptime
        guard let output = coast.tick(now: now) else {
            stopCoaster()
            injector.scroll(dx: 0, dy: 0, phase: .ended, momentum: true)
            return
        }
        let region = fitWindow?.rect ?? displayRect
        injector.scroll(dx: output.dx * region.width, dy: output.dy * region.height,
                        phase: output.phase, momentum: true)
    }

    // MARK: Health

    private func startWatchdog() {
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.watchdogTick() }
        }
        RunLoop.main.add(timer, forMode: .common)
        watchdog = timer
    }

    private func watchdogTick() {
        let now = ProcessInfo.processInfo.systemUptime
        // A candidate that never pairs — a scanner, a mistaken tap, a phone
        // that gave up — must not linger, and an asking phone gets its minute.
        if let candidate {
            let asking = pairingRequest != nil
            let since = asking ? pairingRequestedAt : candidateSince
            let limit = asking ? ControlPolicy.pairingRequestSeconds : ControlPolicy.pairingTimeoutSeconds
            if now - since >= limit {
                if asking {
                    candidate.send(ControlMessage.make("notice") {
                        $0.notice = "The request timed out on the Mac."
                    })
                }
                candidate.close()
                self.candidate = nil
                pairingRequest = nil
            }
        }
        guard authenticated, let wire, let capture else { return }
        // A phone whose radio died mid-session sends no FIN; TCP keepalive
        // can take minutes to notice. Its silence is the signal.
        if ControlPolicy.controllerIsSilent(seconds: wire.secondsSinceRead) {
            endSession(reason: "The phone stopped responding.")
            return
        }
        if capture.encoderStalled(now: now) {
            capture.resetEncoder()
        }
        if gate.wantsKeyFrame(now: now) {
            capture.requestKeyFrame()
            pump()
        }
    }

    // MARK: Power

    private func startSleepAssertion() {
        guard !holdingSleepAssertion else { return }
        // Keep the display awake while a phone is viewing it; sleeping mid-
        // session would cut the stream the person is looking at.
        holdingSleepAssertion = IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleDisplaySleep as CFString,
            IOPMAssertionLevel(kIOPMAssertionLevelOn),
            "Covee: a phone is viewing and controlling this Mac's screen" as CFString,
            &sleepAssertion) == kIOReturnSuccess
    }

    private func endSession(reason: String?) {
        injector?.releaseHeld()
        if pointerButtonDown {
            injector?.buttonUp(pointerButton, at: pointerPoint, count: 1, flags: dragFlags)
        }
        injector = nil
        capture?.stop()
        capture = nil
        cursors?.stop()
        cursors = nil
        coast.stop()
        stopCoaster()
        motionTimer?.invalidate()
        motionTimer = nil
        stopFitTracking()
        appFit = false
        gate.reset()
        receiptTimes.removeAll()
        pointerButtonDown = false
        authenticated = false
        if let reason {
            wire?.send(ControlMessage.make("notice") { $0.notice = reason })
        }
        wire?.close()
        wire = nil
        if holdingSleepAssertion {
            IOPMAssertionRelease(sleepAssertion)
            holdingSleepAssertion = false
        }
        if state != .off { state = .waitingForController }
        if let reason { notice = reason }
    }
}
#endif