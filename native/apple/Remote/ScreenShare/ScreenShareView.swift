@preconcurrency import RoyalVNCKit
import SwiftUI
import UIKit
import CoreImage
import Metal

/// Another device's screen on iPhone or iPad.
///
/// Tap to click, two-finger tap for a right click, touch and hold then move to
/// drag, one finger alone moves the pointer. Pinch to zoom. Two fingers
/// scroll the host and three pan a zoomed desktop. The keyboard button
/// types, with Esc, Tab, arrows and the modifier keys above the keyboard.
struct ScreenShareView: View {
    @ObservedObject var session: ScreenShareSession
    var close: () -> Void
    @State private var password = ""
    @State private var keyboard = false
    @State private var desktopKeys = false

    @Environment(\.scenePhase) private var scenePhase
    @State private var wantsPad: Bool?
    @State private var fitRequest = 0
    @State private var focusOverride: Bool?
    @State private var dragStart: Double?
    @State private var fitPadFraction: Double?
    @AppStorage("screenShare.padFraction") private var padFraction: Double = 0.285
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    @State private var immersive = false
    @State private var expanded = false
    @State private var returnToBar = false
    @State private var viewport: CGSize = .zero
    @State private var confirmSize = false
    @State private var askForget = false
    @State private var dockRequest = 0
    @AppStorage("screenShare.screenAsPad") private var screenAsPad = true
    @State private var help = false
    @State private var showStats = false
    @State private var stats = ""

    var body: some View {
        GeometryReader { geometry in
            let connected = session.phase == .connected
            let size = geometry.size
            // Keyboard avoidance changes geometry.height, even in portrait.
            let portrait = verticalSizeClass != .compact && (size.height > size.width || (keyboard && size.width < 600))
            let wide = !portrait || size.width >= 600
            let collapsed = connected && (immersive || (wide && !expanded && !keyboard && !desktopKeys))
            let focused = focusOverride ?? (!collapsed && (desktopKeys || (portrait && size.width < 600)))
            let showKeys = connected && desktopKeys && !immersive && size.height >= 340
            let showPad = connected && !session.viewOnly && !collapsed && (wantsPad ?? (!wide && !showKeys)) && size.height >= (showKeys ? 510 : 320)
            let relative = connected && !session.viewOnly && !showPad && screenAsPad
            let keyHeight = min(336, size.height * (wide ? 0.385 : 0.33))
            let fullHeight = size.width * session.desktopSize.height / max(1, session.desktopSize.width)
            let available = max(0, size.height - fullHeight - 76)
            let autoFit = min(0.62, max(0.18, available / max(1, size.height)))
            let fraction = focused ? padFraction : (fitPadFraction ?? autoFit)
            let padHeight = min(size.height * 0.62, max(96, size.height * fraction))
            ZStack {
                VStack(spacing: 0) {
                    FramebufferContainer(session: session, keyboard: $keyboard, fitRequest: fitRequest, dockRequest: dockRequest,
                                         focused: focused, relative: relative, showPointer: showPad || relative, showStats: showStats, stats: $stats)
                        .onGeometryChange(for: CGSize.self) { $0.size } action: { viewport = $0 }
                        .overlay(alignment: .topLeading) {
                            if connected && showStats && !stats.isEmpty {
                                Text(stats).font(.caption2.monospacedDigit()).foregroundStyle(.white)
                                    .padding(7).background(.black.opacity(0.75), in: Capsule())
                                    .padding(6).allowsHitTesting(false)
                            }
                        }
                        .opacity(connected ? 1 : 0)
                        .allowsHitTesting(connected)
                    if connected && session.viewOnly {
                        HStack {
                            Label("View only", systemImage: "eye").font(.caption)
                            Spacer()
                            Button(focused ? "Fit" : "Fill") {
                                focusOverride = !focused
                                fitRequest += 1
                            }
                            Spacer()
                            Button("Done", action: end)
                        }
                        .padding(.horizontal, 18).frame(height: 44)
                    } else if collapsed {
                        pullBar(height: size.height)
                    } else if connected {
                        if showPad && !showKeys { divider(height: size.height, focused: focused, fraction: fraction) }
                        controls(showPad: showPad, focused: focused, height: size.height)
                            .padding(.bottom, 4)
                            .simultaneousGesture(keyboardSwipe(height: size.height))
                    }
                    if showPad {
                        pad.frame(height: showKeys ? min(112, size.height * 0.135) : padHeight).padding(.horizontal, 9).padding(.bottom, 8)
                    }
                    if showKeys {
                        DesktopKeys(session: session, wide: size.width >= 580).frame(height: keyHeight).padding(.bottom, 4)
                    }
                }
                if !connected {
                    ScrollView {
                        panel.padding(20).frame(maxWidth: 440)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 20))
                            .padding(20)
                    }
                    .scrollBounceBehavior(.basedOnSize)
                    .defaultScrollAnchor(.center)
                }
            }
        }
        .background(Color(white: 0.045).ignoresSafeArea())
        .preferredColorScheme(.dark)
        .toolbar(session.phase == .connected ? .hidden : .visible, for: .navigationBar)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Done", action: end) }
        }
        .navigationTitle(session.target.name)
        .navigationBarTitleDisplayMode(.inline)
        .statusBarHidden(session.phase == .connected && (immersive || verticalSizeClass == .compact))
        .alert("Screen sharing", isPresented: Binding(get: { session.connectionMessage != nil && session.phase == .connected },
            set: { if !$0 { session.connectionMessage = nil } })) {
            Button("OK") { session.connectionMessage = nil }
        } message: { Text(session.connectionMessage ?? "") }
        .task(id: session.followsViewer && session.pendingResize == nil ? viewport.width : 0) {
            guard session.followsViewer, session.pendingResize == nil else { return }
            try? await Task.sleep(for: .milliseconds(650))
            guard !Task.isCancelled else { return }
            session.followIfNeeded(viewport)
        }
        .confirmationDialog("Resize the remote display? This can move windows for everyone using this computer.",
                            isPresented: $confirmSize, titleVisibility: .visible) {
            Button("Match this view") {
                focusOverride = false
                session.matchViewer(viewport, follow: false)
            }
            if session.isNativeStream {
                Button("Keep matching when the view width changes") {
                    focusOverride = false
                    session.matchViewer(viewport, follow: true)
                }
            }
        }
        .confirmationDialog("Forget the saved screen sharing password?", isPresented: $askForget, titleVisibility: .visible) {
            Button("Forget password", role: .destructive) {
                ScreenSharePasswords.forget(session.target.id)
                session.remembersPassword = false
            }
        }
        .onAppear { session.connect() }
        .onDisappear { session.disconnect() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { session.finishDrag() }
        }
        .onChange(of: session.phase) { _, phase in
            if phase != .connected { keyboard = false; desktopKeys = false; immersive = false }
        }
        .alert("Control the desktop", isPresented: $help) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("Swipe up on the controls to type and down to hide the keys. Slide to aim, tap to click, tap with two fingers to right-click, or hold to drag. Scroll with two fingers in either direction. Pinch to zoom and pan with three fingers.")
        }
    }

    private func keyboardSwipe(height: CGFloat) -> some Gesture {
        DragGesture(minimumDistance: 14).onEnded { value in
            let delta = value.translation
            guard abs(delta.height) > max(26, abs(delta.width) * 1.4) else { return }
            withAnimation(.easeOut(duration: 0.19)) {
                if delta.height < 0 {
                    returnToBar = immersive || !expanded
                    expanded = true
                    immersive = false
                    if height >= 340 { desktopKeys = true; keyboard = false }
                    else { keyboard = true }
                } else if desktopKeys || keyboard {
                    if returnToBar { expanded = false; returnToBar = false }
                    desktopKeys = false
                    keyboard = false
                } else {
                    immersive = true
                }
            }
        }
    }

    private func pullBar(height: CGFloat) -> some View {
        ZStack {
            Capsule().fill(.white.opacity(0.42)).frame(width: 46, height: 4)
            HStack {
                Button { immersive = false; expanded = true } label: {
                    Image(systemName: "slider.horizontal.3").frame(width: 44, height: 36)
                }.accessibilityLabel("Show controls")
                Spacer()
                if session.isMac {
                    Button { dockRequest += 1 } label: {
                        Image(systemName: "dock.rectangle").frame(width: 44, height: 36)
                    }.accessibilityLabel("Show Mac Dock")
                }
                Button {
                    returnToBar = immersive || !expanded
                    expanded = true
                    immersive = false
                    if height >= 340 { desktopKeys = true } else { keyboard = true }
                } label: { Image(systemName: "keyboard").frame(width: 44, height: 36) }
                .accessibilityLabel("Show keyboard")
            }
        }
        .frame(height: 36).padding(.horizontal, 8)
        .contentShape(Rectangle())
        .simultaneousGesture(keyboardSwipe(height: height))
        .buttonStyle(.plain).foregroundStyle(.white)
        .background(.ultraThinMaterial, in: Capsule())
    }

    private func end() {
        session.disconnect()
        close()
    }

    private func control(_ title: String, _ symbol: String, active: Bool = false,
                         action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).font(.system(size: 17, weight: .medium))
                .frame(width: 44, height: 44)
                .foregroundStyle(active ? Color.mint : Color.white)
                .background(active ? Color.mint.opacity(0.13) : .clear, in: RoundedRectangle(cornerRadius: 11)).padding(2)
                .contentShape(Circle())
        }
        .accessibilityLabel(title)
    }

    private func controls(showPad: Bool, focused: Bool, height: CGFloat) -> some View {
        HStack(spacing: 0) {
            Menu {
                Section(session.target.name) {
                    Button(keyboard ? "Hide system keyboard" : "System keyboard", systemImage: "keyboard") {
                        desktopKeys = false
                        keyboard.toggle()
                    }
                    Toggle("Use screen as trackpad when pad is hidden", isOn: $screenAsPad)
                    Picker("Pointer speed", selection: $session.pointerSpeed) {
                        Text("Precise").tag(0.6)
                        Text("Normal").tag(1.0)
                        Text("Fast").tag(1.5)
                    }.pickerStyle(.menu)
                    if session.isMac {
                        Button("Show Mac Dock", systemImage: "dock.rectangle") { dockRequest += 1 }
                    }
                    if !session.isNativeStream && session.remembersPassword {
                        Button("Forget saved password", systemImage: "key") { askForget = true }
                    }
                    Button("Gesture guide", systemImage: "hand.draw") { help = true }
                    Button("Right click", systemImage: "computermouse") { session.click(at: session.pointer, button: .right) }
                    Button("Disconnect", systemImage: "xmark.circle", role: .destructive, action: end)
                }
                Menu("Picture") {
                    if !session.isNativeStream {
                        Picker("Preference", selection: Binding(get: { session.imagePreference }, set: { session.prefer($0) })) {
                            Text("Balanced").tag(VNCConnection.ImagePreference.balanced)
                            Text("Sharp text").tag(VNCConnection.ImagePreference.text)
                            Text("Data saver").tag(VNCConnection.ImagePreference.lowBandwidth)
                        }
                    }
                    if session.canResize {
                        if session.followsViewer {
                            Button("Stop matching view width") { session.stopFollowing() }
                        } else {
                            Button("Match remote display to view") { confirmSize = true }
                                .disabled(session.pendingResize != nil)
                        }
                        if let original = session.originalSize {
                            Button("Restore original display size") {
                                session.stopFollowing()
                                session.resize(to: original)
                            }.disabled(session.pendingResize != nil)
                        }
                    }
                    Toggle("Show session stats", isOn: $showStats)
                }
                Menu("Function keys") {
                    ForEach(0..<12, id: \.self) { index in
                        Button("F\(index + 1)") {
                            let keys: [VNCKeyCode] = [.f1, .f2, .f3, .f4, .f5, .f6, .f7, .f8, .f9, .f10, .f11, .f12]
                            session.press(keys[index])
                        }
                    }
                }
                Button("Hide controls", systemImage: "viewfinder") { keyboard = false; desktopKeys = false; immersive = true }
            } label: {
                Image(systemName: "ellipsis.circle").font(.title3).frame(width: 44, height: 44)
            }.accessibilityLabel("More controls for " + session.target.name)
            Divider().frame(height: 20)
            ScrollView(.horizontal) {
                HStack(spacing: 3) {
                    let modifier = session.isMac ? "⌘" : "⌃"
                    shortcut("esc", "Escape") { session.press(.escape) }
                    ForEach([("C", "Copy"), ("V", "Paste"), ("Z", "Undo"), ("A", "Select all"), ("X", "Cut")], id: \.0) { key, title in
                        shortcut(modifier + key, title) {
                            session.type(key.lowercased(), modifiers: [session.isMac ? session.commandKey : .control])
                        }
                    }
                    shortcut("⇥", "Tab") { session.press(.tab) }
                    shortcut("⌃C", "Control C") { session.type("c", modifiers: [.control]) }
                    shortcut("space", "Space") { session.press(.space) }
                    shortcut("↵", "Return") { session.press(.return) }
                }.padding(.horizontal, 5)
            }
            .scrollIndicators(.hidden)
            .scrollBounceBehavior(.basedOnSize)
            Divider().frame(height: 20)
            Button(focused ? "Fit" : "Fill") {
                focusOverride = !focused
                fitRequest += 1
            }
            .font(.subheadline.weight(.semibold)).frame(width: 44, height: 44)
            .accessibilityLabel(focused ? "Fit desktop" : "Fill view")
            control("Trackpad", "rectangle.and.hand.point.up.left", active: showPad) {
                if !showPad && height < 510 { desktopKeys = false }
                if !showPad && height < 320 { keyboard = false }
                wantsPad = !showPad
            }
            control("Keyboard", "keyboard", active: keyboard || desktopKeys) {
                if keyboard || desktopKeys {
                    keyboard = false
                    desktopKeys = false
                    if returnToBar { expanded = false; returnToBar = false }
                }
                else if height < 340 { keyboard = true }
                else { desktopKeys = true }
            }
        }
        .buttonStyle(.plain).foregroundStyle(.white)
        .frame(maxWidth: 760).padding(.horizontal, 6)
    }

    private func shortcut(_ key: String, _ label: String, send: @escaping () -> Void) -> some View {
        Button {
            send()
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
        } label: {
            Text(key).font(.system(size: 14, weight: .medium, design: .rounded))
                .padding(.horizontal, 6).frame(minWidth: 44, minHeight: 32)
                .background(.white.opacity(0.075), in: RoundedRectangle(cornerRadius: 8))
                .frame(height: 44).contentShape(Rectangle())
        }.accessibilityLabel(label)
    }

    private func divider(height: CGFloat, focused: Bool, fraction: Double) -> some View {
        func resize(_ proposed: Double) {
            let next = min(0.62, max(0.16, proposed))
            if focused { padFraction = next } else { fitPadFraction = next }
        }
        return Capsule().fill(.white.opacity(0.32)).frame(width: 42, height: 4)
            .frame(maxWidth: .infinity, minHeight: 20)
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 2, coordinateSpace: .global)
                .onChanged { drag in
                    if dragStart == nil { dragStart = fraction }
                    resize((dragStart ?? fraction) - drag.translation.height / height)
                }.onEnded { _ in dragStart = nil })
            .accessibilityLabel("Trackpad size")
            .accessibilityAdjustableAction { direction in
                resize(fraction + (direction == .increment ? 0.05 : -0.05))
            }
    }

    private var pad: some View {
        Trackpad(session: session)
            .background(LinearGradient(colors: [Color(white: 0.16), Color(white: 0.115)],
                                       startPoint: .top, endPoint: .bottom))
            .clipShape(RoundedRectangle(cornerRadius: 19))
            .overlay(RoundedRectangle(cornerRadius: 19).stroke(.white.opacity(0.15)))
            .overlay(alignment: .bottom) {
                Capsule().fill(.white.opacity(0.16)).frame(width: 1, height: 18)
                    .padding(.bottom, 8).allowsHitTesting(false)
            }
            .accessibilityElement()
            .accessibilityLabel("Trackpad")
            .accessibilityHint("Slide to move the pointer. Tap with two fingers for a right click.")
            .accessibilityAction { session.click(at: session.pointer) }
            .accessibilityAction(named: "Right click") { session.click(at: session.pointer, button: .right) }
    }

    @ViewBuilder private var panel: some View {
        VStack(alignment: .leading, spacing: 14) {
            switch session.phase {
            case .connecting:
                HStack(spacing: 10) {
                    ProgressView()
                    Text("Connecting to \(session.target.name)…")
                }
            case .needsCredentials(let needsUser):
                Text(needsUser ? "Sign in to \(session.target.name)" : "Screen sharing password").font(.headline)
                Text(needsUser ? "Use an account on the device that may share its screen." : "The password set for screen sharing on the device.")
                    .font(.callout).foregroundStyle(.secondary)
                if needsUser {
                    TextField("User name", text: $session.user)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                SecureField("Password", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(signIn)
                Toggle("Remember the password on this device", isOn: $session.remembersPassword)
                if session.remembersPassword && session.hasBiometry {
                    Toggle("Require Face ID or Touch ID", isOn: $session.protectPassword)
                }
                Button("Sign in", action: signIn).buttonStyle(.borderedProminent)
            case .ended(let why):
                Text("Not connected").font(.headline)
                Text(why ?? "The screen sharing session ended.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if session.isNativeStream {
                    Text("Close this view and use a fresh code from Share this Mac in Covee.")
                } else if session.target.isMac {
                    Text("On the Mac, Screen Sharing must be on: System Settings → General → Sharing.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if !session.isNativeStream { Button("Connect again") { session.connect() }.buttonStyle(.borderedProminent) }
            case .connected:
                EmptyView()
            }
            if let notice = session.notice {
                Label(notice, systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(.orange)
            }
        }
    }

    private func signIn() {
        let entered = password
        password = ""
        session.submit(password: entered)
    }
}

/// Compact desktop keys share the available height with the trackpad.
/// Modifiers apply to one keystroke so cancellation never leaves a key down.
private struct DesktopKeys: View {
    let session: ScreenShareSession
    let wide: Bool
    @State private var held: Set<String> = []
    @State private var symbols = false
    private static let shifted = Dictionary(uniqueKeysWithValues: zip("1234567890-=[]\\;',./`", "!@#$%^&*()_+{}|:\"<>?~"))
    private let modifiers = ["⇧", "⌃", "⌥", "⌘"]
    private let special: [String: VNCKeyCode] = ["esc": .escape, "⌫": .delete, "⇥": .tab, "↵": .return, "space": .space,
                                                "←": .leftArrow, "↑": .upArrow, "↓": .downArrow, "→": .rightArrow]
    private let names = ["⇧": "Shift", "⌃": "Control", "⌥": "Option", "⌘": "Command", "⌫": "Delete",
                         "⇥": "Tab", "↵": "Return", "←": "Left", "↑": "Up", "↓": "Down", "→": "Right"]

    var body: some View {
        VStack(spacing: 5) {
            if wide {
                row(Array("`1234567890-=").map(String.init) + ["⌫"])
                row(["⇥"] + Array("qwertyuiop[]\\").map(String.init))
                row(["esc"] + Array("asdfghjkl;'").map(String.init) + ["↵"])
                row(["⇧"] + Array("zxcvbnm,./").map(String.init) + ["↑"])
                row(["⌃", "⌥", "⌘", "space", "←", "↓", "→"])
            } else {
                row(Array("1234567890").map(String.init))
                row(Array(symbols ? "-=[]\\;',./" : "qwertyuiop").map(String.init))
                row(Array(symbols ? "_+{}|:\"<>" : "asdfghjkl").map(String.init) + ["⌫"])
                row(["⇧"] + Array(symbols ? "`~?!@#$" : "zxcvbnm").map(String.init) + ["↵"])
                row([symbols ? "abc" : "#+=", "⌃", "⌥", "⌘", "space", "←", "↑", "↓", "→"])
            }
        }.padding(.horizontal, 5)
    }

    private func row(_ keys: [String]) -> some View {
        HStack(spacing: 3) {
            ForEach(keys, id: \.self) { key in
                let active = held.contains(key)
                let title = label(key)
                Button { send(key) } label: {
                    Text(title)
                        .font(.system(size: title.count > 1 ? 12 : 17, weight: .medium, design: .rounded))
                        .lineLimit(1).minimumScaleFactor(0.7)
                        .foregroundStyle(active ? Color.black : Color.white)
                        .frame(minWidth: key == "space" ? (wide ? 200 : 66) : nil, maxWidth: .infinity, maxHeight: .infinity)
                        .background(active ? Color.mint : Color(white: special[key] == nil && !modifiers.contains(key) ? 0.24 : 0.155),
                                    in: RoundedRectangle(cornerRadius: 7))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(names[key] ?? title)
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
    }

    private func label(_ key: String) -> String {
        guard held.contains("⇧"), key.count == 1 else { return key }
        let shifted = Self.shifted
        if let first = key.first, let value = shifted[first] { return String(value) }
        return key.uppercased()
    }

    private func send(_ key: String) {
        UIImpactFeedbackGenerator(style: .light).impactOccurred(intensity: 0.45)
        if modifiers.contains(key) {
            if !held.insert(key).inserted { held.remove(key) }
        } else if key == "#+=" || key == "abc" {
            symbols.toggle()
        } else {
            var codes: [VNCKeyCode] = []
            if held.contains("⌃") { codes.append(.control) }
            if held.contains("⌥") { codes.append(session.optionKey) }
            if held.contains("⌘") { codes.append(session.commandKey) }
            if held.contains("⇧") { codes.append(.shift) }
            if let code = special[key] { session.press(code, modifiers: codes) }
            else { session.type(label(key), modifiers: codes) }
            held.removeAll()
        }
    }
}

private struct Trackpad: UIViewRepresentable {
    let session: ScreenShareSession
    func makeUIView(context: Context) -> PadView { PadView(session: session) }
    func updateUIView(_ view: PadView, context: Context) {}
    static func dismantleUIView(_ view: PadView, coordinator: ()) { view.session.finishDrag() }

    final class PadView: UIView {
        let session: ScreenShareSession
        private var last = CGPoint.zero
        private var wheelMotion = DesktopScroll()
        private let feedback = UIImpactFeedbackGenerator(style: .light)

        init(session: ScreenShareSession) {
            self.session = session
            super.init(frame: .zero)
            isMultipleTouchEnabled = true
            let click = UITapGestureRecognizer(target: self, action: #selector(tap(_:)))
            let right = UITapGestureRecognizer(target: self, action: #selector(tap(_:)))
            right.numberOfTouchesRequired = 2
            let hold = UILongPressGestureRecognizer(target: self, action: #selector(drag(_:)))
            hold.minimumPressDuration = 0.32
            let move = UIPanGestureRecognizer(target: self, action: #selector(pan(_:)))
            move.maximumNumberOfTouches = 1
            move.require(toFail: hold)
            let wheel = UIPanGestureRecognizer(target: self, action: #selector(scroll(_:)))
            wheel.minimumNumberOfTouches = 2
            wheel.maximumNumberOfTouches = 2
            [click, right, hold, move, wheel].forEach(addGestureRecognizer)
        }

        required init?(coder: NSCoder) { nil }

        @objc private func tap(_ gesture: UITapGestureRecognizer) {
            session.click(at: session.pointer, button: gesture.numberOfTouchesRequired == 2 ? .right : .left)
            feedback.impactOccurred()
        }

        @objc private func pan(_ gesture: UIPanGestureRecognizer) {
            guard gesture.state == .began || gesture.state == .changed else { return }
            let velocity = gesture.velocity(in: self)
            session.track(delta: gesture.translation(in: self), speed: hypot(velocity.x, velocity.y), padWidth: bounds.width)
            gesture.setTranslation(.zero, in: self)
        }

        @objc private func drag(_ gesture: UILongPressGestureRecognizer) {
            let point = gesture.location(in: self)
            switch gesture.state {
            case .began:
                feedback.impactOccurred()
                session.press(at: session.pointer)
            case .changed:
                let delta = CGPoint(x: point.x - last.x, y: point.y - last.y)
                session.track(delta: delta, speed: 450, padWidth: bounds.width)
            default:
                session.finishDrag()
            }
            last = point
        }

        @objc private func scroll(_ gesture: UIPanGestureRecognizer) {
            if gesture.state == .began { wheelMotion = DesktopScroll() }
            guard gesture.state == .began || gesture.state == .changed else { return }
            let delta = gesture.translation(in: self)
            gesture.setTranslation(.zero, in: self)
            if let tick = wheelMotion.consume(delta) {
                session.scroll(at: session.pointer, direction: tick.direction, steps: tick.steps)
            }
        }
    }
}

/// Core Image reads RoyalVNC's IOSurface directly. Keep a single command in
/// flight; a newer update supersedes any frames missed while the GPU is busy.
@MainActor
private final class DesktopRenderer {
    let surface = CAMetalLayer()
    private let queue: MTLCommandQueue
    private let context: CIContext
    private let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
    private(set) var busy = false

    init?() {
        guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue() else { return nil }
        self.queue = queue
        context = CIContext(mtlCommandQueue: queue, options: [.cacheIntermediates: false])
        surface.device = device
        surface.pixelFormat = .bgra8Unorm
        surface.framebufferOnly = false
        surface.colorspace = colorSpace
        surface.isOpaque = true
        surface.actions = ["bounds": NSNull(), "position": NSNull(), "contents": NSNull()]
    }

    func render(_ image: CIImage, completion: @escaping @MainActor @Sendable (Bool) -> Void) -> Bool {
        let size = image.extent.size
        guard size.width > 0, size.height > 0, size.width <= 8192, size.height <= 8192,
              size.width * size.height <= 4096 * 2304 else { return false }
        if surface.drawableSize != size { surface.drawableSize = size }
        guard let command = queue.makeCommandBuffer(), let drawable = surface.nextDrawable() else { return false }
        busy = true
        context.render(image, to: drawable.texture, commandBuffer: command, bounds: image.extent, colorSpace: colorSpace)
        command.present(drawable)
        command.addCompletedHandler { [self] buffer in
            let ok = buffer.status == .completed
            DispatchQueue.main.async {
                self.busy = false
                completion(ok)
            }
        }
        command.commit()
        return true
    }
}

/// Present only changed frames, at most once per display refresh.
final class FramebufferDisplay: UIView, ScreenShareDisplay {
    private var renderer = DesktopRenderer()
    private let cursorImage = UIImageView()
    private var hotspot = CGPoint.zero
    private var lastPoint = CGPoint.zero
    var changes: ScreenChanges?

    func cursor(_ cursor: VNCCursor) {
        let size = cursor.cgSize
        if size.width > 0, size.height > 0, size.width <= 256, size.height <= 256,
           cursor.cgHotspot.x < size.width, cursor.cgHotspot.y < size.height, let image = cursor.cgImage {
            let ratio = min(1, 32 / max(size.width, size.height))
            cursorImage.image = UIImage(cgImage: image)
            cursorImage.bounds.size = CGSize(width: size.width * ratio, height: size.height * ratio)
            hotspot = CGPoint(x: cursor.cgHotspot.x * ratio, y: cursor.cgHotspot.y * ratio)
            if cursorImage.superview == nil { addSubview(cursorImage) }
        } else {
            cursorImage.image = nil
        }
        scaleMarker()
    }

    private let marker = UIView(frame: CGRect(x: 0, y: 0, width: 18, height: 18))
    var followPointer = false

    func indicate(_ point: CGPoint) {
        guard followPointer, let scroll = superview as? UIScrollView else { return }
        if marker.superview == nil {
            marker.isUserInteractionEnabled = false
            marker.layer.cornerRadius = 9
            marker.layer.borderWidth = 2
            marker.layer.borderColor = UIColor.white.cgColor
            marker.layer.shadowOpacity = 0.9
            marker.layer.shadowRadius = 2
            marker.layer.shadowOffset = .zero
            marker.backgroundColor = UIColor.systemMint.withAlphaComponent(0.3)
            addSubview(marker)
        }
        lastPoint = point
        marker.center = point
        scaleMarker()
        if scroll.zoomScale > scroll.minimumZoomScale && !scroll.isZooming {
            let location = convert(point, to: scroll)
            let margin = min(60, min(scroll.bounds.width, scroll.bounds.height) * 0.18)
            let target = CGRect(x: location.x - margin, y: location.y - margin, width: 2 * margin, height: 2 * margin)
            if !scroll.bounds.contains(target) { scroll.scrollRectToVisible(target, animated: false) }
        }
    }

    func scaleMarker() {
        let scale = 1 / max(0.001, (superview as? UIScrollView)?.zoomScale ?? 1)
        marker.transform = CGAffineTransform(scaleX: scale, y: scale)
        marker.isHidden = !followPointer || cursorImage.image != nil
        cursorImage.isHidden = !followPointer
        cursorImage.transform = marker.transform
        cursorImage.center = CGPoint(x: lastPoint.x + (cursorImage.bounds.midX - hotspot.x) * scale,
                                     y: lastPoint.y + (cursorImage.bounds.midY - hotspot.y) * scale)
    }

    private var framebuffer: VNCFramebuffer?
    private var link: CADisplayLink?
    private(set) var framebufferSize: CGSize = .zero
    var onSizeChange: ((CGSize) -> Void)?

    func show(_ framebuffer: VNCFramebuffer) {
        self.framebuffer = framebuffer
        if framebufferSize != framebuffer.cgSize {
            framebufferSize = framebuffer.cgSize
            onSizeChange?(framebufferSize)
        }
        changes?.mark()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        link?.invalidate()
        link = nil
        guard window != nil else { return }
        changes?.mark()
        let link = CADisplayLink(target: self, selector: #selector(tick))
        link.preferredFrameRateRange = CAFrameRateRange(minimum: 15, maximum: 60, preferred: 60)
        link.add(to: .main, forMode: .common)
        self.link = link
    }

    var report: ((String) -> Void)?
    private var sampleStart = CACurrentMediaTime()
    private var draws = 0

    @objc private func tick() {
        if let report, let framebuffer {
            let now = CACurrentMediaTime()
            let elapsed = now - sampleStart
            if elapsed >= 1 {
                let rate = Int((Double(draws) / elapsed).rounded())
                let encoding = framebuffer.latestFrameEncoding?.description ?? "Waiting"
                let path = renderer == nil ? "Core Graphics" : "Metal"
                report("\(Int(framebufferSize.width))×\(Int(framebufferSize.height)) · \(encoding) · \(path) · \(rate) fps")
                draws = 0
                sampleStart = now
            }
        } else {
            draws = 0
            sampleStart = CACurrentMediaTime()
        }
        guard renderer?.busy != true, changes?.take() == true, let framebuffer else { return }
        if let renderer, let image = framebuffer.ciImage {
            if renderer.surface.superlayer == nil { layer.insertSublayer(renderer.surface, at: 0) }
            renderer.surface.frame = bounds
            if renderer.render(image, completion: { [weak self] ok in
                if ok { self?.draws += 1 } else { self?.useFallback() }
            }) { return }
        }
        useFallback()
    }

    private func useFallback() {
        guard let image = framebuffer?.cgImage else { return }
        renderer?.surface.removeFromSuperlayer()
        renderer = nil
        layer.contents = image
        draws += 1
    }
}

/// SwiftUI can resize the viewport after updateUIView (keyboard, rotation,
/// trackpad). Fit only once the scroll view has its actual bounds.
private final class DesktopScrollView: UIScrollView {
    var onLayout: (() -> Void)?

    override func layoutSubviews() {
        super.layoutSubviews()
        onLayout?()
    }
}

private struct FramebufferContainer: UIViewRepresentable {
    let session: ScreenShareSession
    @Binding var keyboard: Bool
    let fitRequest: Int
    let dockRequest: Int
    let focused: Bool
    let relative: Bool
    let showPointer: Bool
    let showStats: Bool
    @Binding var stats: String

    func makeCoordinator() -> Coordinator { Coordinator(session: session) }

    func makeUIView(context: Context) -> UIScrollView {
        let coordinator = context.coordinator
        coordinator.focused = focused
        let scroll = DesktopScrollView()
        scroll.contentInsetAdjustmentBehavior = .never
        scroll.onLayout = { [weak coordinator] in coordinator?.fitIfNeeded() }
        scroll.backgroundColor = .black
        scroll.delegate = coordinator
        scroll.bouncesZoom = true
        scroll.showsVerticalScrollIndicator = false
        scroll.showsHorizontalScrollIndicator = false
        // Reserve two fingers for remote scrolling at every zoom level.
        scroll.panGestureRecognizer.allowedScrollTypesMask = []
        scroll.panGestureRecognizer.minimumNumberOfTouches = 3
        let display = FramebufferDisplay()
        display.changes = session.changes
        display.layer.contentsGravity = .resize
        display.layer.magnificationFilter = .linear
        display.isUserInteractionEnabled = true
        scroll.addSubview(display)
        coordinator.scroll = scroll
        coordinator.display = display
        session.display = display
        display.onSizeChange = { [weak coordinator] size in coordinator?.fit(size) }
        coordinator.addGestures(to: display)
        let keys = KeyInputView(session: session)
        scroll.addSubview(keys)
        coordinator.keys = keys
        return scroll
    }

    func updateUIView(_ scroll: UIScrollView, context: Context) {
        let keys = context.coordinator.keys
        if keyboard, keys?.isFirstResponder == false { _ = keys?.becomeFirstResponder() }
        if !keyboard, keys?.isFirstResponder == true { _ = keys?.resignFirstResponder() }
        let coordinator = context.coordinator
        coordinator.display?.report = showStats ? { [binding = $stats] value in binding.wrappedValue = value } : nil
        if coordinator.dockRequest != dockRequest {
            coordinator.dockRequest = dockRequest
            let size = session.desktopSize
            let point = CGPoint(x: size.width / 2, y: max(0, size.height - 1))
            session.move(to: point)
            coordinator.revealDock()
        }
        coordinator.relative = relative
        if let display = coordinator.display, display.followPointer != showPointer {
            display.followPointer = showPointer
            display.scaleMarker()
            if showPointer { display.indicate(session.pointer) }
        }
        if coordinator.fitRequest != fitRequest || coordinator.focused != focused {
            coordinator.focused = focused
            coordinator.fitRequest = fitRequest
            coordinator.fit(session.desktopSize)
        }
        scroll.setNeedsLayout()
    }

    final class Coordinator: NSObject, UIScrollViewDelegate, UIGestureRecognizerDelegate {
        let session: ScreenShareSession
        weak var scroll: UIScrollView?
        weak var display: FramebufferDisplay?
        weak var keys: KeyInputView?
        var fitRequest = 0
        var dockRequest = 0
        var focused = false
        var relative = false
        private var lastDrag = CGPoint.zero
        private var customZoom: CGFloat?
        private var fittedFor: CGSize = .zero
        private var scrollOrigin: CGPoint = .zero
        private var wheelMotion = DesktopScroll()

        init(session: ScreenShareSession) { self.session = session }

        func viewForZooming(in scrollView: UIScrollView) -> UIView? { display }

        func scrollViewDidZoom(_ scrollView: UIScrollView) { center(); display?.scaleMarker() }

        func scrollViewDidEndZooming(_ scrollView: UIScrollView, with view: UIView?, atScale scale: CGFloat) {
            customZoom = scale
        }

        func revealDock() {
            guard let scroll, let display, display.bounds.height > 0 else { return }
            let edge = display.convert(CGPoint(x: display.bounds.midX, y: display.bounds.maxY), to: scroll)
            let width = min(scroll.bounds.width, display.frame.width)
            scroll.scrollRectToVisible(CGRect(x: edge.x - width / 2, y: edge.y - 1, width: width, height: 1), animated: false)
        }

        func fit(_ size: CGSize) {
            customZoom = nil
            apply(size, anchor: session.pointer)
        }

        func fitIfNeeded() {
            guard let scroll, let display, scroll.bounds.size != fittedFor else { return }
            let anchor = fittedFor == .zero ? session.pointer : CGPoint(
                x: (scroll.contentOffset.x + fittedFor.width / 2) / scroll.zoomScale,
                y: (scroll.contentOffset.y + fittedFor.height / 2) / scroll.zoomScale)
            apply(display.framebufferSize, anchor: anchor)
        }

        private func apply(_ size: CGSize, anchor: CGPoint) {
            guard let scroll, let display, size.width > 0, size.height > 0,
                  scroll.bounds.width > 0, scroll.bounds.height > 0 else { return }
            fittedFor = scroll.bounds.size
            let layout = DesktopViewport(desktop: size, viewport: fittedFor, anchor: anchor,
                                         focus: focused, customZoom: customZoom)
            if display.bounds.size != size {
                scroll.minimumZoomScale = min(scroll.minimumZoomScale, 1)
                scroll.zoomScale = 1
                display.frame = CGRect(origin: .zero, size: size)
                scroll.contentSize = size
            }
            scroll.maximumZoomScale = layout.maximum
            scroll.minimumZoomScale = layout.minimum
            scroll.zoomScale = layout.zoom
            center()
            scroll.contentOffset = layout.offset
            display.scaleMarker()
        }

        private func center() {
            guard let scroll, let display else { return }
            let x = max((scroll.bounds.width - display.frame.width) / 2, 0)
            let y = max((scroll.bounds.height - display.frame.height) / 2, 0)
            scroll.contentInset = UIEdgeInsets(top: y, left: x, bottom: y, right: x)
        }

        func addGestures(to display: UIView) {
            let tap = UITapGestureRecognizer(target: self, action: #selector(tapped(_:)))
            // Send both taps immediately. The remote OS decides double-click timing.
            let rightClick = UITapGestureRecognizer(target: self, action: #selector(rightClicked(_:)))
            rightClick.numberOfTouchesRequired = 2
            let drag = UILongPressGestureRecognizer(target: self, action: #selector(dragged(_:)))
            drag.minimumPressDuration = 0.35
            let point = UIPanGestureRecognizer(target: self, action: #selector(pointed(_:)))
            point.maximumNumberOfTouches = 1
            point.require(toFail: drag)
            let wheel = UIPanGestureRecognizer(target: self, action: #selector(scrolled(_:)))
            wheel.minimumNumberOfTouches = 2
            wheel.maximumNumberOfTouches = 2
            wheel.delegate = self
            let hover = UIHoverGestureRecognizer(target: self, action: #selector(hovered(_:)))
            let externalWheel = UIPanGestureRecognizer(target: self, action: #selector(scrolled(_:)))
            externalWheel.allowedScrollTypesMask = .all
            externalWheel.allowedTouchTypes = []
            let secondary = UITapGestureRecognizer(target: self, action: #selector(secondaryClicked(_:)))
            secondary.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.indirectPointer.rawValue)]
            secondary.buttonMaskRequired = .secondary
            let mouseClick = UITapGestureRecognizer(target: self, action: #selector(mouseClicked(_:)))
            let mouseDrag = UIPanGestureRecognizer(target: self, action: #selector(mouseDragged(_:)))
            for gesture in [mouseClick, mouseDrag] as [UIGestureRecognizer] {
                gesture.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.indirectPointer.rawValue)]
            }
            for gesture in [tap, rightClick, drag, point, wheel] as [UIGestureRecognizer] {
                gesture.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.direct.rawValue),
                                             NSNumber(value: UITouch.TouchType.pencil.rawValue)]
            }
            [tap, rightClick, drag, point, wheel, hover, externalWheel, secondary, mouseClick, mouseDrag]
                .forEach(display.addGestureRecognizer)
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            true
        }

        @objc private func tapped(_ recognizer: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: relative ? session.pointer : recognizer.location(in: display)) }
        }

        @objc private func rightClicked(_ recognizer: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: relative ? session.pointer : recognizer.location(in: display), button: .right) }
        }

        @objc private func dragged(_ recognizer: UILongPressGestureRecognizer) {
            guard let display else { return }
            if relative, let scroll {
                let point = recognizer.location(in: scroll.window)
                MainActor.assumeIsolated {
                    switch recognizer.state {
                    case .began: session.press(at: session.pointer)
                    case .changed:
                        session.track(delta: CGPoint(x: point.x - lastDrag.x, y: point.y - lastDrag.y),
                                      speed: 450, padWidth: scroll.bounds.width)
                    default: session.finishDrag()
                    }
                }
                lastDrag = point
                return
            }
            let location = recognizer.location(in: display)
            MainActor.assumeIsolated {
                switch recognizer.state {
                case .began:
                    session.move(to: location)
                    session.press(at: location)
                case .changed:
                    session.move(to: location)
                case .ended, .cancelled, .failed:
                    session.release(at: location)
                default:
                    break
                }
            }
        }

        @objc private func pointed(_ recognizer: UIPanGestureRecognizer) {
            guard let display else { return }
            if relative, let scroll {
                guard recognizer.state == .began || recognizer.state == .changed else { return }
                let velocity = recognizer.velocity(in: scroll.window)
                let delta = recognizer.translation(in: scroll.window)
                MainActor.assumeIsolated {
                    session.track(delta: delta, speed: hypot(velocity.x, velocity.y), padWidth: scroll.bounds.width)
                }
                recognizer.setTranslation(.zero, in: scroll.window)
            } else {
                MainActor.assumeIsolated { session.hover(at: recognizer.location(in: display)) }
            }
        }

        @objc private func hovered(_ gesture: UIHoverGestureRecognizer) {
            guard let display, gesture.state == .began || gesture.state == .changed else { return }
            MainActor.assumeIsolated { session.hover(at: gesture.location(in: display)) }
        }

        @objc private func mouseClicked(_ gesture: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: gesture.location(in: display)) }
        }

        @objc private func mouseDragged(_ gesture: UIPanGestureRecognizer) {
            guard let display else { return }
            let point = gesture.location(in: display)
            MainActor.assumeIsolated {
                switch gesture.state {
                case .began:
                    let delta = gesture.translation(in: display)
                    session.press(at: CGPoint(x: point.x - delta.x, y: point.y - delta.y))
                    session.move(to: point)
                case .changed: session.move(to: point)
                case .ended, .cancelled, .failed: session.release(at: point)
                default: break
                }
            }
        }

        @objc private func secondaryClicked(_ gesture: UITapGestureRecognizer) {
            guard let display else { return }
            MainActor.assumeIsolated { session.click(at: gesture.location(in: display), button: .right) }
        }

        @objc private func scrolled(_ recognizer: UIPanGestureRecognizer) {
            guard let display, let scroll else { return }
            if recognizer.state == .began {
                scrollOrigin = relative ? MainActor.assumeIsolated { session.pointer } : recognizer.location(in: display)
                wheelMotion = DesktopScroll()
            }
            let delta = recognizer.translation(in: scroll.window)
            recognizer.setTranslation(.zero, in: scroll.window)
            guard !scroll.isZooming, recognizer.state == .began || recognizer.state == .changed,
                  let tick = wheelMotion.consume(delta) else { return }
            MainActor.assumeIsolated { session.scroll(at: scrollOrigin, direction: tick.direction, steps: tick.steps) }
        }
    }
}

/// Takes keyboard input for the shared screen, with a row of keys the iPhone
/// keyboard lacks. Modifier keys stay down for the next key.
final class KeyInputView: UIView, UIKeyInput {
    private let session: ScreenShareSession
    private var held: Set<String> = []
    private lazy var keyRow = makeKeyRow()

    init(session: ScreenShareSession) {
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
        MainActor.assumeIsolated { session.press(.delete, modifiers: takeModifiers()) }
    }

    override func resignFirstResponder() -> Bool {
        let resigned = super.resignFirstResponder()
        if resigned { held.removeAll(); refreshModifierButtons() }
        return resigned
    }

    private func takeModifiers() -> [VNCKeyCode] {
        let keys = MainActor.assumeIsolated { () -> [VNCKeyCode] in
            var keys: [VNCKeyCode] = []
            if held.contains("ctrl") { keys.append(.control) }
            if held.contains("opt") { keys.append(session.optionKey) }
            if held.contains("cmd") { keys.append(session.commandKey) }
            if held.contains("shift") { keys.append(.shift) }
            return keys
        }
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
            let key: VNCKeyCode
            switch id {
            case "esc": key = .escape
            case "tab": key = .tab
            case "left": key = .leftArrow
            case "right": key = .rightArrow
            case "up": key = .upArrow
            default: key = .downArrow
            }
            let modifiers = takeModifiers()
            MainActor.assumeIsolated { session.press(key, modifiers: modifiers) }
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
