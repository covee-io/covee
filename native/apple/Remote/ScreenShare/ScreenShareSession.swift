import Foundation
@preconcurrency import RoyalVNCKit
import Security
import LocalAuthentication

/// Screen sharing with one device through the Covee network (iPhone and iPad;
/// a Mac uses macOS Screen Sharing instead).
@MainActor
final class ScreenShareSession: NSObject, ObservableObject {
    enum Phase: Equatable {
        case connecting
        case needsCredentials(needsUser: Bool)
        case connected
        case ended(String?)
    }

    let target: RemoteTarget
    @Published private(set) var phase: Phase = .connecting
    @Published var user: String
    @Published var remembersPassword: Bool
    @Published var protectPassword = true
    @Published var connectionMessage: String?
    @Published private(set) var canResize = false
    @Published private(set) var originalSize: CGSize?
    @Published var pointerSpeed: Double = 1
    @Published private(set) var pendingResize: CGSize?
    @Published private(set) var followsViewer = false
    private var matchedWidth: CGFloat?

    func matchViewer(_ viewport: CGSize, follow: Bool) {
        guard canResize, pendingResize == nil, phase == .connected, viewport.width > 0, viewport.height > 0 else { return }
        followsViewer = isNativeStream && follow
        matchedWidth = viewport.width
        resize(to: DesktopViewport.requestedSize(viewport))
    }

    func followIfNeeded(_ viewport: CGSize) {
        guard followsViewer, let matchedWidth,
              abs(viewport.width - matchedWidth) >= max(60, matchedWidth * 0.12) else { return }
        matchViewer(viewport, follow: true)
    }

    func stopFollowing() {
        followsViewer = false
        matchedWidth = nil
    }

    private var resizeTimeout: Task<Void, Never>?
    private var authentication: LAContext?
    var hasBiometry: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    @Published private(set) var notice: String?
    /// Where the device's screen is drawn.
    weak var display: (any ScreenShareDisplay)?
    /// A Mac (Apple Remote Desktop sign-in) maps Command and Option differently.
    private(set) var isMac = false

    private let pairingCode: String?
    @Published private(set) var viewOnly = false
    var isNativeStream: Bool { pairingCode != nil }
    private let port: UInt16
    private let store = RemoteAccessStore()
    private var connection: VNCConnection?
    private var credentialReply: ((VNCCredential?) -> Void)?
    private var triedSavedPassword = false

    init(target: RemoteTarget, port: UInt16 = 5900, pairingCode: String? = nil) {
        self.pairingCode = pairingCode
        self.target = target
        self.port = port
        user = store.screenUser(for: target.id) ?? ""
        remembersPassword = ScreenSharePasswords.contains(target.id)
        isMac = target.isMac
        super.init()
    }

    @Published private(set) var imagePreference: VNCConnection.ImagePreference = .balanced

    func prefer(_ preference: VNCConnection.ImagePreference) {
        guard let connection, phase == .connected, imagePreference != preference else { return }
        do {
            try connection.requestImagePreference(preference)
            imagePreference = preference
        } catch {
            notice = "Could not change picture quality."
        }
    }

    func resize(to size: CGSize) {
        guard canResize, pendingResize == nil, size != desktopSize,
              let w = UInt16(exactly: size.width), let h = UInt16(exactly: size.height) else { return }
        finishDrag()
        guard connection?.requestDesktopSize(width: w, height: h) == true else { return }
        if !isNativeStream && originalSize == nil { originalSize = desktopSize }
        pendingResize = size
        resizeTimeout?.cancel()
        resizeTimeout = Task { [weak self] in
            try? await Task.sleep(for: .seconds(5))
            guard !Task.isCancelled, let self, self.pendingResize != nil else { return }
            self.pendingResize = nil
            self.stopFollowing()
            self.connectionMessage = "The host did not confirm a new desktop size. Use Fit or Fill instead."
        }
    }

    func connect() {
        let previousReply = credentialReply
        credentialReply = nil
        previousReply?(nil)
        canResize = false
        stopFollowing()
        pendingResize = nil
        originalSize = nil
        resizeTimeout?.cancel()
        authentication?.invalidate()
        authentication = nil
        connectionMessage = nil
        imagePreference = .balanced
        display?.cursor(.empty)
        position = nil
        desktopSize = .zero
        dragging = false
        connection?.delegate = nil
        connection?.disconnect()
        // The input mode must not be .none: with it the library sends the device
        // no key or pointer event at all. The other modes differ only in which
        // keyboard shortcuts the library's own Mac view takes, which Covee
        // doesn't use.
        let settings = VNCConnection.Settings(isDebugLoggingEnabled: false, hostname: target.address, port: port,
                                              isShared: true, isScalingEnabled: false, useDisplayLink: false,
                                              inputMode: .forwardKeyboardShortcutsIfNotInUseLocally,
                                              isClipboardRedirectionEnabled: false,
                                              colorDepth: .depth24Bit, frameEncodings: [.openH264] + VNCFrameEncodingType.defaultFrameEncodings)
        let connection = VNCConnection(settings: settings)
        if let pairingCode {
            connection.desktopTLS = DesktopPairing.tls(pairingCode)
        }
        connection.layoutChanged = { [weak self, weak connection] allowed, status in
            DispatchQueue.main.async {
                guard let self, let connection, self.connection === connection else { return }
                self.canResize = allowed
                if let status, status != 4 {
                    self.pendingResize = nil
                    self.resizeTimeout?.cancel()
                    if status != 0 {
                        self.stopFollowing()
                        if self.desktopSize == self.originalSize { self.originalSize = nil }
                        self.connectionMessage = self.isNativeStream
                            ? "No new display mode was available. Use Fit or Fill to adjust the view."
                            : "The host declined the resize. Its display is unchanged."
                    }
                }
            }
        }
        connection.delegate = self
        self.connection = connection
        triedSavedPassword = false
        notice = nil
        phase = .connecting
        connection.connect()
    }

    func disconnect() {
        stopFollowing()
        resizeTimeout?.cancel()
        authentication?.invalidate()
        authentication = nil
        finishDrag()
        let reply = credentialReply
        credentialReply = nil
        reply?(nil)
        connection?.disconnect()
    }

    func submit(password: String) {
        let name = user.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let reply = credentialReply, !password.isEmpty else { return }
        credentialReply = nil
        if case .needsCredentials(let needsUser) = phase, needsUser {
            store.rememberScreenUser(name, for: target.id)
            reply(VNCUsernamePasswordCredential(username: name, password: password))
        } else {
            reply(VNCPasswordCredential(password: password))
        }
        if remembersPassword {
            if !ScreenSharePasswords.save(password, for: target.id, protected: protectPassword) {
                remembersPassword = false
                connectionMessage = "Could not store this password in Keychain. Enter it again next time."
            }
        } else { ScreenSharePasswords.forget(target.id) }
        phase = .connecting
    }

    // MARK: Input, in framebuffer pixels

    @Published private(set) var desktopSize: CGSize = .zero
    nonisolated let changes = ScreenChanges()
    private var position: CGPoint?
    private var dragging = false

    var pointer: CGPoint {
        let size = display?.framebufferSize ?? .zero
        let point = position ?? CGPoint(x: size.width / 2, y: size.height / 2)
        return bounded(point, in: size)
    }

    private func bounded(_ point: CGPoint, in size: CGSize) -> CGPoint {
        CGPoint(x: max(0, min(point.x, size.width - 1)), y: max(0, min(point.y, size.height - 1)))
    }

    // Keep fractional pixels between samples. Slow strokes allow fine placement,
    // while a quick stroke can cross a wide desktop without lifting a finger.
    func track(delta: CGPoint, speed: CGFloat, padWidth: CGFloat) {
        guard padWidth > 0, let size = display?.framebufferSize, size.width > 0 else { return }
        let gain = pointerSpeed * (0.55 + min(max(speed, 0) / 900, 1) * max(1, size.width / padWidth * 1.6))
        let start = pointer
        hover(at: CGPoint(x: start.x + delta.x * gain, y: start.y + delta.y * gain))
    }

    func hover(at point: CGPoint) {
        guard let (x, y) = locate(point) else { return }
        connection?.hover(x: x, y: y)
    }

    func finishDrag() {
        if dragging { release(at: pointer) }
    }

    private func locate(_ point: CGPoint) -> (UInt16, UInt16)? {
        guard !viewOnly, let size = display?.framebufferSize, size.width > 0, size.height > 0 else { return nil }
        let location = bounded(point, in: size)
        position = location
        display?.indicate(location)
        return (UInt16(location.x), UInt16(location.y))
    }

    func move(to point: CGPoint) {
        guard let (x, y) = locate(point) else { return }
        connection?.mouseMove(x: x, y: y)
    }

    func click(at point: CGPoint, button: VNCMouseButton = .left, count: Int = 1) {
        guard let (x, y) = locate(point) else { return }
        connection?.mouseMove(x: x, y: y)
        for _ in 0..<count {
            connection?.mouseButtonDown(button, x: x, y: y)
            connection?.mouseButtonUp(button, x: x, y: y)
        }
    }

    func press(at point: CGPoint) {
        guard let (x, y) = locate(point) else { return }
        dragging = true
        connection?.mouseButtonDown(.left, x: x, y: y)
    }

    func release(at point: CGPoint) {
        guard let (x, y) = locate(point) else { return }
        dragging = false
        connection?.mouseButtonUp(.left, x: x, y: y)
    }

    func scroll(at point: CGPoint, up: Bool, steps: Int) {
        scroll(at: point, direction: up ? .up : .down, steps: steps)
    }

    func scroll(at point: CGPoint, direction: VNCMouseWheel, steps: Int) {
        guard let (x, y) = locate(point), steps > 0 else { return }
        // A step of the wheel is a press and a release of the wheel's button.
        // The library sends the press; the pointer event after it carries the
        // release.
        for _ in 0..<min(steps, 20) {
            connection?.mouseWheel(direction, x: x, y: y, steps: 1)
            connection?.mouseMove(x: x, y: y)
        }
    }

    /// Types text, holding the given modifier keys.
    func type(_ text: String, modifiers: [VNCKeyCode] = []) {
        guard !viewOnly, let connection else { return }
        modifiers.forEach { connection.keyDown($0) }
        for character in text {
            let keys: [VNCKeyCode]
            switch character {
            case "\n", "\r": keys = [.return]
            case "\t": keys = [.tab]
            default: keys = VNCKeyCode.keyCodesFrom(characters: String(character))
            }
            // The iPhone keyboard gives a capital or a symbol with no Shift key.
            // A keyboard with keys sends Shift around it, and a Mac goes by that
            // Shift: without it, A arrives as a and ! as 1.
            let shift = Self.takesShift(character) && !modifiers.contains(.shift)
            if shift { connection.keyDown(.shift) }
            keys.forEach { connection.keyDown($0) }
            keys.reversed().forEach { connection.keyUp($0) }
            if shift { connection.keyUp(.shift) }
        }
        modifiers.reversed().forEach { connection.keyUp($0) }
    }

    /// Whether a US keyboard types the character with Shift held.
    static func takesShift(_ character: Character) -> Bool {
        guard let ascii = character.asciiValue else { return false }
        return (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(ascii) || "~!@#$%^&*()_+{}|:\"<>?".utf8.contains(ascii)
    }

    func press(_ key: VNCKeyCode, modifiers: [VNCKeyCode] = []) {
        guard !viewOnly, let connection else { return }
        modifiers.forEach { connection.keyDown($0) }
        connection.keyDown(key)
        connection.keyUp(key)
        modifiers.reversed().forEach { connection.keyUp($0) }
    }

    var commandKey: VNCKeyCode { isMac ? .commandForARD : .command }
    var optionKey: VNCKeyCode { isMac ? .optionForARD : .option }

    private func changed(to status: VNCConnection.Status, error: Error?) {
        switch status {
        case .connecting:
            if case .needsCredentials = phase { return }
            phase = .connecting
        case .connected:
            if display?.framebufferSize == .zero { phase = .connecting } else { phase = .connected }
        case .disconnecting:
            break
        case .disconnected:
            authentication?.invalidate()
            authentication = nil
            credentialReply = nil
            if pairingCode == nil, let vnc = error as? VNCError, vnc.isAuthenticationError {
                notice = "\(target.name) did not accept that sign-in."
                ScreenSharePasswords.forget(target.id)
                remembersPassword = false
            }
            let why = (error as? VNCError).flatMap { $0.shouldDisplayToUser ? $0.localizedDescription : nil } ?? error?.localizedDescription
            phase = .ended(why ?? notice)
        }
    }

    private func asked(for type: VNCAuthenticationType, reply: @escaping (VNCCredential?) -> Void) {
        guard pairingCode == nil else { reply(nil); return }
        if type == .appleRemoteDesktop { isMac = true }
        credentialReply = reply
        let needsUser = type.requiresUsername
        guard !triedSavedPassword, type.requiresPassword, !needsUser || !user.isEmpty, remembersPassword else {
            protectPassword = hasBiometry
            phase = .needsCredentials(needsUser: needsUser)
            return
        }
        triedSavedPassword = true
        let context = LAContext()
        context.localizedReason = "Sign in to " + target.name + " for screen sharing"
        authentication = context
        let device = target.id
        Task { [weak self] in
            let password = await Task.detached {
                ScreenSharePasswords.read(for: device, context: context)
            }.value
            guard let self, self.authentication === context, let send = self.credentialReply else { return }
            self.authentication = nil
            if let password {
                self.credentialReply = nil
                send(needsUser ? VNCUsernamePasswordCredential(username: self.user, password: password) :
                     VNCPasswordCredential(password: password))
            } else {
                self.protectPassword = true
                self.phase = .needsCredentials(needsUser: needsUser)
                self.notice = "Saved sign-in unavailable. Enter your password to continue."
            }
        }
    }
}

extension ScreenShareSession: VNCConnectionDelegate {
    nonisolated func connection(_ connection: VNCConnection, stateDidChange connectionState: VNCConnection.ConnectionState) {
        let status = connectionState.status
        let error = connectionState.error
        DispatchQueue.main.async { if self.connection === connection { self.changed(to: status, error: error) } }
    }

    nonisolated func connection(_ connection: VNCConnection, credentialFor authenticationType: VNCAuthenticationType,
                                completion: @escaping (VNCCredential?) -> Void) {
        let reply = CredentialReply(completion)
        DispatchQueue.main.async {
            guard self.connection === connection else { reply.send(nil); return }
            self.asked(for: authenticationType, reply: reply.send)
        }
    }

    private func present(_ framebuffer: VNCFramebuffer) {
        let previous = desktopSize
        desktopSize = framebuffer.cgSize
        if previous.width > 0, previous.height > 0, previous != desktopSize {
            if isNativeStream && originalSize == nil { originalSize = previous }
            if let position {
                self.position = bounded(CGPoint(x: position.x * desktopSize.width / previous.width,
                                                y: position.y * desktopSize.height / previous.height), in: desktopSize)
            }
        }
        if pendingResize == nil, originalSize == desktopSize { originalSize = nil }
        display?.show(framebuffer)
        display?.indicate(pointer)
    }

    nonisolated func connection(_ connection: VNCConnection, didCreateFramebuffer framebuffer: VNCFramebuffer) {
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                guard self.connection === connection else { return }
                self.viewOnly = self.isNativeStream && connection.remoteDesktopName == "Covee View Only"
                self.present(framebuffer)
                self.phase = .connected
            }
        }
    }

    nonisolated func connection(_ connection: VNCConnection, didResizeFramebuffer framebuffer: VNCFramebuffer) {
        DispatchQueue.main.async { if self.connection === connection { self.present(framebuffer) } }
    }

    nonisolated func connection(_ connection: VNCConnection, didUpdateFramebuffer framebuffer: VNCFramebuffer,
                                x: UInt16, y: UInt16, width: UInt16, height: UInt16) {
        changes.mark()
    }

    nonisolated func connection(_ connection: VNCConnection, didUpdateCursor cursor: VNCCursor) {
        DispatchQueue.main.async { [weak self] in
            guard let self, self.connection === connection else { return }
            self.display?.cursor(cursor)
        }
    }
}

/// Where a session's screen is drawn: FramebufferDisplay in the app.
@MainActor
protocol ScreenShareDisplay: AnyObject {
    /// The screen's size in pixels; zero until there is a screen to draw.
    var framebufferSize: CGSize { get }
    func show(_ framebuffer: VNCFramebuffer)
    func cursor(_ cursor: VNCCursor)
    func indicate(_ point: CGPoint)
}

/// Whether the screen's pixels changed since it was last drawn. The library
/// reports changes from its own threads; the display takes them when it draws.
final class ScreenChanges: @unchecked Sendable {
    private let lock = NSLock()
    private var changed = false

    func mark() { lock.lock(); changed = true; lock.unlock() }

    func take() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let was = changed
        changed = false
        return was
    }
}

/// RoyalVNCKit's answer callback, which it accepts from any thread.
private final class CredentialReply: @unchecked Sendable {
    let send: (VNCCredential?) -> Void
    init(_ send: @escaping (VNCCredential?) -> Void) { self.send = send }
}

/// Screen sharing passwords the person chose to keep, in this device's Keychain.
enum ScreenSharePasswords {
    private static let service = "io.covee.screen-sharing"

    private static func query(_ device: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: device, kSecUseDataProtectionKeychain as String: true]
    }

    private static func storedAccount(_ device: String) -> String? {
        for account in [device, RemoteAccessStore().earlierName(of: device)].compactMap({ $0 }) {
            var request = query(account)
            let context = LAContext()
            context.interactionNotAllowed = true
            request[kSecUseAuthenticationContext as String] = context
            let status = SecItemCopyMatching(request as CFDictionary, nil)
            if status == errSecSuccess || status == errSecInteractionNotAllowed { return account }
        }
        return nil
    }

    static func contains(_ device: String) -> Bool { storedAccount(device) != nil }

    static func read(for device: String, context: LAContext) -> String? {
        guard let account = storedAccount(device) else { return nil }
        var request = query(account)
        request[kSecUseAuthenticationContext as String] = context
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func save(_ password: String, for device: String, protected: Bool) -> Bool {
        var item = query(device)
        item[kSecValueData as String] = Data(password.utf8)
        if protected {
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                               .biometryCurrentSet, nil) else { return false }
            item[kSecAttrAccessControl as String] = access
        } else {
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        forget(device)
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    static func forget(_ device: String) {
        SecItemDelete(query(device) as CFDictionary)
        if let earlier = RemoteAccessStore().earlierName(of: device) { SecItemDelete(query(earlier) as CFDictionary) }
    }
}

/// Geometry shared by rotation, keyboard resizing and the draggable divider.
/// Keep the point the person is reading onscreen across viewport changes.
struct DesktopViewport {
    static func requestedSize(_ viewport: CGSize) -> CGSize {
        let aspect = min(2.4, max(0.625, viewport.width / max(1, viewport.height)))
        let width = min(1920, max(800, viewport.width * 2))
        return CGSize(width: (width / 2).rounded() * 2, height: (min(1440, max(600, width / aspect)) / 2).rounded() * 2)
    }

    let minimum: CGFloat
    let maximum: CGFloat
    let zoom: CGFloat
    let offset: CGPoint

    init(desktop: CGSize, viewport: CGSize, anchor: CGPoint, focus: Bool, customZoom: CGFloat? = nil) {
        let horizontal = viewport.width / desktop.width
        let vertical = viewport.height / desktop.height
        let fit = min(horizontal, vertical)
        minimum = fit
        maximum = max(2, fit * 6)
        let target = focus ? min(max(horizontal, vertical), fit * 3) : fit
        let scale = max(fit, min(customZoom ?? target, maximum))
        zoom = scale
        func origin(_ point: CGFloat, _ full: CGFloat, _ visible: CGFloat) -> CGFloat {
            let limit = full * scale - visible
            if limit <= 0 { return limit / 2 }
            return min(max(point * scale - visible / 2, 0), limit)
        }
        offset = CGPoint(x: origin(anchor.x, desktop.width, viewport.width),
                         y: origin(anchor.y, desktop.height, viewport.height))
    }
}

/// Keep sub-step motion and axis lock for the duration of one scroll gesture.
struct DesktopScroll {
    private var travel = CGPoint.zero
    private var horizontal: Bool?

    mutating func consume(_ delta: CGPoint) -> (direction: VNCMouseWheel, steps: Int)? {
        travel.x += delta.x
        travel.y += delta.y
        guard max(abs(travel.x), abs(travel.y)) >= 10 else { return nil }
        if horizontal == nil { horizontal = abs(travel.x) > abs(travel.y) }
        let sideways = horizontal == true
        let distance = sideways ? travel.x : travel.y
        let steps = Int(distance / 10)
        guard steps != 0 else { return nil }
        travel = sideways ? CGPoint(x: distance.truncatingRemainder(dividingBy: 10), y: 0)
                          : CGPoint(x: 0, y: distance.truncatingRemainder(dividingBy: 10))
        let direction: VNCMouseWheel = sideways ? (steps > 0 ? .left : .right) : (steps > 0 ? .up : .down)
        return (direction, min(abs(steps), 8))
    }
}
