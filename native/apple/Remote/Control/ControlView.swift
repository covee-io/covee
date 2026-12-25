#if os(iOS)
import SwiftUI
import UIKit

/// A Mac's screen on iPhone or iPad: tap to click, two-finger tap for a right
/// click, touch and hold then move to drag, one finger alone moves the
/// pointer. Pinch to zoom; two fingers move around a zoomed screen, or
/// scroll when it is not zoomed —
/// with momentum, because the Mac coasts the scroll after the fingers lift.
/// The keyboard button types, with Esc, Tab, arrows and modifier keys above
/// the keyboard, and typing arrives as Unicode, not key presses.
struct ControlView: View {
    @ObservedObject var session: ControlSession
    var close: () -> Void
    @State private var code = ""
    @State private var user = ""
    @State private var password = ""
    @State private var keyboard = false

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            ControlContainer(session: session, keyboard: $keyboard)
                .ignoresSafeArea()
                .opacity(session.phase == .connected ? 1 : 0.2)
            if session.phase != .connected {
                ScrollView { panel.frame(maxWidth: .infinity, alignment: .leading) }
                    .frame(maxHeight: 520)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(20)
                    .frame(maxWidth: 440)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                    .padding(24)
            }
        }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Done") {
                    session.disconnect()
                    close()
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    keyboard.toggle()
                } label: {
                    Label("Keyboard", systemImage: keyboard ? "keyboard.chevron.compact.down" : "keyboard")
                }
                .disabled(session.phase != .connected)
            }
            if session.appFitAvailable {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        session.setAppFit(!session.wantsAppFit)
                    } label: {
                        // Filled when the front app's window is what's on
                        // screen; outline when the whole desktop is.
                        Label("Fit app", systemImage: session.wantsAppFit ? "rectangle.inset.filled" : "rectangle")
                    }
                    .disabled(session.phase != .connected)
                    .help("Show only the app you're using on the Mac, at a readable size.")
                }
            }
        }
        .navigationTitle(session.appFitActive ? (session.fittedWindow ?? session.target.name) : session.target.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .tint(Color.coveeAccent)
        .onAppear {
            connectFresh()
        }
        .onDisappear { session.disconnect() }
    }

    @ViewBuilder private var panel: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch session.phase {
            case .connecting:
                HStack(spacing: 12) {
                    ProgressView().tint(Color.coveeAccent)
                    Text("Connecting to \(session.target.name)…")
                        .font(.callout).foregroundStyle(Color.coveeMuted)
                }
            case .busy:
                Label {
                    Text("Control \(session.target.name)").font(.headline).foregroundStyle(Color.coveeInk)
                } icon: {
                    Image(systemName: "iphone.gen3").foregroundStyle(Color.coveeAccent)
                }
                Text("Another device is controlling this Mac. Take over to move the session here; the other device will let go.")
                    .coveeDetail()
                Button("Take over") { session.takeOver() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .coveeTouchTarget()
                Button("Cancel") { session.disconnect(); close() }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .coveeTouchTarget()
            case .waitingForApproval:
                Label {
                    Text("Control \(session.target.name)").font(.headline).foregroundStyle(Color.coveeInk)
                } icon: {
                    Image(systemName: "iphone.gen3.radiowaves.left.and.right").foregroundStyle(Color.coveeAccent)
                }
                HStack(spacing: 12) {
                    ProgressView().tint(Color.coveeAccent)
                    Text("On the Mac, open Covee → Settings and tap Allow.")
                        .coveeDetail()
                }
                Button("Ask again") { session.requestApproval(takeOver: session.macBusy) }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .coveeTouchTarget()
            case .needsSignIn:
                Label {
                    Text("Sign in to \(session.target.name)").font(.headline).foregroundStyle(Color.coveeInk)
                } icon: {
                    Image(systemName: "person.badge.key").foregroundStyle(Color.coveeAccent)
                }
                Text("Use an account on the Mac — the same user name and password as its login window. Covee checks them on the Mac and remembers this phone; next time it connects by itself, from anywhere.")
                    .coveeDetail()
                TextField("User name", text: $user,
                          prompt: Text("User name").foregroundStyle(Color.coveeMuted))
                    .textFieldStyle(.roundedBorder)
                    .foregroundStyle(Color.coveeInk)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 44)
                SecureField("Password", text: $password,
                            prompt: Text("Password").foregroundStyle(Color.coveeMuted))
                    .textFieldStyle(.roundedBorder)
                    .foregroundStyle(Color.coveeInk)
                    .onSubmit(signIn)
                    .frame(minHeight: 44)
                Button("Sign in", action: signIn)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .coveeTouchTarget()
                    .disabled(user.isEmpty || password.isEmpty)
                Divider()
                Text("At the Mac right now? Tap Allow there instead.")
                    .coveeNote()
                Button("Ask the Mac") { session.requestApproval(takeOver: session.macBusy) }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .coveeTouchTarget()
                Button("Use the pairing code instead") { session.showPairingCodeEntry() }
                    .font(.callout)
            case .needsPairingCode:
                Label {
                    Text("Control \(session.target.name)").font(.headline).foregroundStyle(Color.coveeInk)
                } icon: {
                    Image(systemName: "iphone.gen3").foregroundStyle(Color.coveeAccent)
                }
                Text("You are on the same network, so this Mac only needs to know it's you. Ask it, and tap Allow on the Mac — no code to type.")
                    .coveeDetail()
                if session.passwordAuthAvailable {
                    Button("Sign in with the Mac account instead") { session.showSignInEntry() }
                        .font(.callout)
                }
                Button(session.macBusy ? "Ask to take over" : "Ask the Mac") {
                    session.requestApproval(takeOver: session.macBusy)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .coveeTouchTarget()
                Divider()
                Text("Or type the pairing code from Covee → Settings on the Mac.")
                    .coveeNote()
                TextField("Pairing code", text: $code,
                          prompt: Text("Pairing code").foregroundStyle(Color.coveeMuted))
                    .textFieldStyle(.roundedBorder)
                    .foregroundStyle(Color.coveeInk)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onSubmit(pair)
                    .frame(minHeight: 44)
                Button("Pair", action: pair)
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .coveeTouchTarget()
                if session.macBusy {
                    Text("This Mac is already being controlled. Pairing asks you to take over.")
                        .coveeNote()
                }
            case .ended(let why):
                Text("Not connected").font(.headline).foregroundStyle(Color.coveeInk)
                Text(why ?? "The control session ended.")
                    .font(.callout).foregroundStyle(Color.coveeError).fixedSize(horizontal: false, vertical: true)
                Text("On the Mac, “Let my iPhone control this Mac” must be on in Covee's Settings.")
                    .coveeNote()
                Button("Connect again") { connectFresh() }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .coveeTouchTarget()
            case .connected:
                EmptyView()
            }
            if let notice = session.notice {
                Label(notice, systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(.orange)
            }
        }
    }

    private func pair() {
        let entered = code.trimmingCharacters(in: .whitespacesAndNewlines)
        code = ""
        guard !entered.isEmpty else { return }
        session.submit(pairingCode: entered)
    }

    private func signIn() {
        let name = user.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !password.isEmpty else { return }
        session.signIn(user: name, password: password)
        password = ""
    }

    /// A remembered key connects straight away; otherwise let the Mac's
    /// hello pick the panel — sign-in when it checks account passwords,
    /// asking for a tap when it does not.
    private func connectFresh() {
        if let saved = ControlPairingCodes.read(for: session.target.id) {
            session.connect(pairingCode: saved)
        } else {
            session.showSignInEntry()
        }
    }
}

/// Draws decoded frames: its bounds are the remote screen's pixels, so touch
/// locations in it are remote coordinates. The link ticks at the phone's
/// refresh rate and draws only what the newest frame replaced.
final class ControlDisplayView: UIView, ControlDisplaySurface {
    private var image: CGImage?
    private var link: CADisplayLink?
    private let changed = ControlChangedFlag()
    private(set) var remoteSize: CGSize = .zero
    var onSizeChange: ((CGSize) -> Void)?

    func show(_ image: CGImage) {
        self.image = image
        let size = CGSize(width: image.width, height: image.height)
        if remoteSize != size {
            remoteSize = size
            onSizeChange?(size)
        }
        changed.mark()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        link?.invalidate()
        link = nil
        guard window != nil else { return }
        let link = CADisplayLink(target: self, selector: #selector(tick))
        link.preferredFrameRateRange = CAFrameRateRange(minimum: 30, maximum: 120, preferred: 60)
        link.add(to: .main, forMode: .common)
        self.link = link
    }

    @objc private func tick() {
        guard changed.take(), let image else { return }
        layer.contents = image
    }

    private final class ControlChangedFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        func mark() { lock.lock(); value = true; lock.unlock() }
        func take() -> Bool { lock.lock(); defer { lock.unlock() }; let was = value; value = false; return was }
    }
}

private struct ControlContainer: UIViewRepresentable {
    let session: ControlSession
    @Binding var keyboard: Bool

    func makeCoordinator() -> Coordinator { Coordinator(session: session) }

    func makeUIView(context: Context) -> UIScrollView {
        let coordinator = context.coordinator
        let scroll = UIScrollView()
        scroll.backgroundColor = .black
        scroll.delegate = coordinator
        scroll.bouncesZoom = true
        scroll.showsVerticalScrollIndicator = false
        scroll.showsHorizontalScrollIndicator = false
        scroll.contentInsetAdjustmentBehavior = .never
        // One finger is the pointer; two fingers move around a zoomed screen.
        scroll.panGestureRecognizer.minimumNumberOfTouches = 2
        let display = ControlDisplayView()
        display.layer.contentsGravity = .resize
        display.layer.magnificationFilter = .linear
        display.isUserInteractionEnabled = true
        scroll.addSubview(display)
        let cursorLayer = CALayer()
        cursorLayer.contentsGravity = .resizeAspect
        display.layer.addSublayer(cursorLayer)
        coordinator.scroll = scroll
        coordinator.display = display
        coordinator.cursorLayer = cursorLayer
        session.display = display
        display.onSizeChange = { [weak coordinator] size in coordinator?.fit(size) }
        coordinator.addGestures(to: display)
        let keys = ControlKeyInputView(session: session)
        scroll.addSubview(keys)
        coordinator.keys = keys
        return scroll
    }

    func updateUIView(_ scroll: UIScrollView, context: Context) {
        let keys = context.coordinator.keys
        if keyboard, keys?.isFirstResponder == false { _ = keys?.becomeFirstResponder() }
        if !keyboard, keys?.isFirstResponder == true { _ = keys?.resignFirstResponder() }
        context.coordinator.fitIfNeeded()
        context.coordinator.showCursor(session.cursorImage, shapeID: session.cursorShapeID,
                                       hotspot: session.cursorHotspot, at: session.pointerPosition)
    }

    final class Coordinator: NSObject, UIScrollViewDelegate, UIGestureRecognizerDelegate {
        let session: ControlSession
        weak var scroll: UIScrollView?
        weak var display: ControlDisplayView?
        weak var cursorLayer: CALayer?
        weak var keys: ControlKeyInputView?
        private var fittedFor: CGSize = .zero
        private var lastScrollTranslation: CGPoint = .zero
        private var lastCursorShape: String?
        private var wheel: UIPanGestureRecognizer?

        init(session: ControlSession) { self.session = session }

        func viewForZooming(in scrollView: UIScrollView) -> UIView? { display }

        func scrollViewDidZoom(_ scrollView: UIScrollView) { center() }

        /// Fits the whole screen in view; zooming in goes up to six times its pixels.
        func fit(_ size: CGSize) {
            guard let scroll, let display, size.width > 0, size.height > 0, scroll.bounds.width > 0 else { return }
            fittedFor = scroll.bounds.size
            scroll.zoomScale = 1
            display.frame = CGRect(origin: .zero, size: size)
            scroll.contentSize = size
            let fitScale = min(scroll.bounds.width / size.width, scroll.bounds.height / size.height)
            scroll.minimumZoomScale = fitScale
            scroll.maximumZoomScale = max(fitScale * 6, 2)
            scroll.zoomScale = fitScale
            center()
        }

        func fitIfNeeded() {
            guard let scroll, let display, scroll.bounds.size != fittedFor else { return }
            fit(display.remoteSize)
        }

        private func center() {
            guard let scroll, let display else { return }
            let x = max((scroll.bounds.width - display.frame.width) / 2, 0)
            let y = max((scroll.bounds.height - display.frame.height) / 2, 0)
            scroll.contentInset = UIEdgeInsets(top: y, left: x, bottom: y, right: x)
        }

        /// The Mac's cursor at the pointer's place. The shape is decoded once
        /// per shape ID; the position arrives with every frame. Both are in
        /// the display's pixels, which is what this view's bounds measure in.
        func showCursor(_ image: UIImage?, shapeID: String?, hotspot: CGPoint, at pointer: CGPoint) {
            guard let cursorLayer else { return }
            guard let image, let pixels = image.cgImage else {
                cursorLayer.isHidden = true
                return
            }
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            cursorLayer.isHidden = false
            if lastCursorShape != shapeID || cursorLayer.contents == nil {
                lastCursorShape = shapeID
                cursorLayer.contents = pixels
                cursorLayer.bounds = CGRect(x: 0, y: 0, width: pixels.width, height: pixels.height)
            }
            // Offset by the hotspot so the arrow's tip lands on the click.
            cursorLayer.position = CGPoint(x: pointer.x - hotspot.x + CGFloat(pixels.width) / 2,
                                           y: pointer.y - hotspot.y + CGFloat(pixels.height) / 2)
            CATransaction.commit()
        }

        func addGestures(to display: UIView) {
            let tap = UITapGestureRecognizer(target: self, action: #selector(tapped(_:)))
            let doubleTap = UITapGestureRecognizer(target: self, action: #selector(doubleTapped(_:)))
            doubleTap.numberOfTapsRequired = 2
            tap.require(toFail: doubleTap)
            let rightClick = UITapGestureRecognizer(target: self, action: #selector(rightClicked(_:)))
            rightClick.numberOfTouchesRequired = 2
            // A two-finger tap must not wait on a second tap that never
            // comes (that requirement is for the one-finger tap only).
            let drag = UILongPressGestureRecognizer(target: self, action: #selector(dragged(_:)))
            drag.minimumPressDuration = 0.35
            let point = UIPanGestureRecognizer(target: self, action: #selector(pointed(_:)))
            point.maximumNumberOfTouches = 1
            point.require(toFail: drag)
            let wheel = UIPanGestureRecognizer(target: self, action: #selector(scrolled(_:)))
            wheel.minimumNumberOfTouches = 2
            wheel.maximumNumberOfTouches = 2
            wheel.delegate = self
            self.wheel = wheel
            // Two fingers either scroll the remote screen or move the view;
            // never both. Zoomed in, the scroll view pans instead (the wheel
            // fails itself below, so the pan starts with the same fingers).
            scroll?.panGestureRecognizer.require(toFail: wheel)
            [tap, doubleTap, rightClick, drag, point, wheel].forEach(display.addGestureRecognizer)
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            // Only the remote-scroll gesture runs alongside anything else
            // (the scroll view must stay exclusive, or one motion would be
            // applied twice — remote scroll and view scroll together).
            gestureRecognizer === wheel || other === wheel
        }

        @objc private func tapped(_ recognizer: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: recognizer.location(in: display)) }
        }

        @objc private func doubleTapped(_ recognizer: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: recognizer.location(in: display), count: 2) }
        }

        @objc private func rightClicked(_ recognizer: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: recognizer.location(in: display), button: "right") }
        }

        @objc private func dragged(_ recognizer: UILongPressGestureRecognizer) {
            guard let display else { return }
            let location = recognizer.location(in: display)
            MainActor.assumeIsolated {
                switch recognizer.state {
                case .began:
                    session.move(to: location)
                    session.press(at: location)
                case .changed:
                    session.drag(to: location)
                case .ended, .cancelled, .failed:
                    session.release(at: location)
                default:
                    break
                }
            }
        }

        @objc private func pointed(_ recognizer: UIPanGestureRecognizer) {
            guard let display else { return }
            let location = recognizer.location(in: display)
            MainActor.assumeIsolated { session.move(to: location) }
        }

        /// Two fingers scroll the Mac's screen while it is not zoomed in, with
        /// real phases: began, changed with pixel deltas, ended with the lift
        /// velocity so the Mac can coast.
        @objc private func scrolled(_ recognizer: UIPanGestureRecognizer) {
            guard let display, let scroll else { return }
            // Zoomed in, two fingers belong to the scroll view, not the Mac.
            // Failing here lets the waiting pan start with the same fingers.
            if scroll.zoomScale > scroll.minimumZoomScale + 0.001 {
                recognizer.state = .failed
                return
            }
            let translation = recognizer.translation(in: display)
            let velocity = recognizer.velocity(in: display)
            MainActor.assumeIsolated {
                switch recognizer.state {
                case .began:
                    lastScrollTranslation = .zero
                    session.scroll(at: .zero, dx: 0, dy: 0, phase: .began)
                case .changed:
                    let dx = translation.x - lastScrollTranslation.x
                    let dy = translation.y - lastScrollTranslation.y
                    lastScrollTranslation = translation
                    session.scroll(at: .zero, dx: dx, dy: dy, phase: .changed)
                case .ended:
                    session.scroll(at: .zero, dx: 0, dy: 0, phase: .ended,
                                   velocityX: velocity.x, velocityY: velocity.y)
                case .cancelled, .failed:
                    session.scroll(at: .zero, dx: 0, dy: 0, phase: .stop)
                default:
                    break
                }
            }
        }
    }
}

/// Takes keyboard input for the Mac, with a row of keys the iPhone keyboard
/// lacks. Modifier keys stay down for the next key.
final class ControlKeyInputView: UIView, UIKeyInput {
    private let session: ControlSession
    private var held: Set<String> = []
    private lazy var keyRow = makeKeyRow()

    init(session: ControlSession) {
        self.session = session
        super.init(frame: CGRect(x: 0, y: 0, width: 1, height: 1))
        alpha = 0.01
    }

    required init?(coder: NSCoder) { nil }

    override var canBecomeFirstResponder: Bool { true }
    override var inputAccessoryView: UIView? { keyRow }
    var hasText: Bool { true }
    var autocorrectionType: UITextAutocorrectionType { get { .no } set {} }
    var autocapitalizationType: UITextAutocapitalizationType { get { .none } set {} }
    var smartQuotesType: UITextSmartQuotesType { get { .no } set {} }
    var smartDashesType: UITextSmartDashesType { get { .no } set {} }
    var keyboardType: UIKeyboardType { get { .asciiCapable } set {} }

    func insertText(_ text: String) {
        MainActor.assumeIsolated { session.type(text, modifiers: takeModifiers()) }
    }

    func deleteBackward() {
        MainActor.assumeIsolated { session.key("delete", modifiers: takeModifiers()) }
    }

    private func takeModifiers() -> [String] {
        var keys: [String] = []
        if held.contains("ctrl") { keys.append("control") }
        if held.contains("opt") { keys.append("option") }
        if held.contains("cmd") { keys.append("command") }
        if held.contains("shift") { keys.append("shift") }
        held.removeAll()
        refreshModifierButtons()
        return keys
    }

    private func makeKeyRow() -> UIView {
        let row = UIInputView(frame: CGRect(x: 0, y: 0, width: 320, height: 44), inputViewStyle: .keyboard)
        let stack = UIStackView()
        stack.axis = .horizontal
        stack.distribution = .fillEqually
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        let keys: [(String, String)] = [("esc", "Esc"), ("tab", "Tab"), ("ctrl", "⌃"), ("opt", "⌥"), ("cmd", "⌘"),
                                        ("shift", "⇧"), ("left", "←"), ("up", "↑"), ("down", "↓"), ("right", "→")]
        for (id, title) in keys {
            let button = UIButton(type: .system)
            button.setTitle(title, for: .normal)
            button.titleLabel?.font = .systemFont(ofSize: 15, weight: .medium)
            button.backgroundColor = .secondarySystemBackground
            button.layer.cornerRadius = 6
            button.accessibilityIdentifier = id
            button.addAction(UIAction { [weak self] _ in self?.tapped(id) }, for: .touchUpInside)
            stack.addArrangedSubview(button)
        }
        row.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: row.leadingAnchor, constant: 6),
            stack.trailingAnchor.constraint(equalTo: row.trailingAnchor, constant: -6),
            stack.topAnchor.constraint(equalTo: row.topAnchor, constant: 5),
            stack.bottomAnchor.constraint(equalTo: row.bottomAnchor, constant: -5),
        ])
        return row
    }

    private func tapped(_ id: String) {
        switch id {
        case "ctrl", "opt", "cmd", "shift":
            if held.contains(id) { held.remove(id) } else { held.insert(id) }
            refreshModifierButtons()
        default:
            MainActor.assumeIsolated { session.key(id, modifiers: takeModifiers()) }
        }
    }

    private func refreshModifierButtons() {
        guard let stack = keyRow.subviews.first as? UIStackView else { return }
        for case let button as UIButton in stack.arrangedSubviews {
            let on = held.contains(button.accessibilityIdentifier ?? "")
            button.backgroundColor = on ? .tintColor : .secondarySystemBackground
            button.setTitleColor(on ? .white : .tintColor, for: .normal)
        }
    }
}
#endif