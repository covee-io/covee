import SwiftUI
#if os(macOS)
import AppKit
#endif

/// One device in a network: Orbit-inspired action sheet with hardware hero,
/// live service readiness, direct/relayed path indicator, and tap-to-copy addresses.
struct DeviceDetailView: View {
    /// The coordinator of the device's network.
    let network: String
    let peerID: String
    @ObservedObject var controller: TunnelController
    var showsCloseButton: Bool = false

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var opaque
    @State private var sshAnswers: Bool?
    @State private var screenAnswers: Bool?
    @State private var probing = false
    @State private var copiedValue: String?
    @State private var copiedTask: Task<Void, Never>?
    /// The path last seen while this page is open. The extension names one
    /// only around traffic, and the row should stay once it is known.
    @State private var lastPath: PeerPath?

    #if os(iOS)
    @State private var controlAnswers: Bool?
    @State private var control: ControlSession?
    @State private var terminal: TerminalSession?
    @State private var screen: ScreenShareSession?
    #else
    @Environment(\.openWindow) private var openWindow
    #endif

    private var connection: NetworkConnection? { controller.connection(network) }
    private var peer: PeerStatus? { connection?.status.peers.first { $0.id == peerID } }

    var body: some View {
        ZStack(alignment: .topTrailing) {
            sheetBackground
            Group {
                if let peer {
                    details(peer)
                } else {
                    ContentUnavailableView(
                        "Not visible",
                        systemImage: "desktopcomputer",
                        description: Text("This device is not visible from here right now.")
                    )
                }
            }

            if showsCloseButton {
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(.primary)
                        .frame(width: 34, height: 34)
                        .coveeGlass(Circle(), interactive: true)
                        .frame(width: 44, height: 44)
                        .contentShape(Circle())
                }
                .buttonStyle(CoveePress())
                .keyboardShortcut(.cancelAction)
                .padding(12)
                .accessibilityLabel("Close")
            }
        }
        .tint(Color.coveeAccent)
        #if os(iOS)
        .presentationDetents([.large])
        .presentationDragIndicator(.visible)
        .toolbar(showsCloseButton ? .hidden : .visible, for: .navigationBar)
        #endif
        .task(id: network + " " + peerID) {
            lastPath = peer?.currentPath
            await probe()
        }
        .onChange(of: peer?.currentPath) { _, path in
            if let path { lastPath = path }
        }
        #if os(iOS)
        .fullScreenCover(item: $terminal) { session in
            NavigationStack { TerminalScreen(session: session) { terminal = nil } }
        }
        .fullScreenCover(item: $screen) { session in
            NavigationStack { ScreenShareView(session: session) { screen = nil } }
        }
        .fullScreenCover(item: $control) { session in
            NavigationStack { ControlView(session: session) { control = nil } }
        }
        #endif
    }

    private var sheetBackground: some View {
        ZStack(alignment: .top) {
            Color.coveePaper.ignoresSafeArea()
            if !opaque {
                LinearGradient(
                    colors: [
                        Color.coveeAqua.opacity(scheme == .dark ? 0.24 : 0.22),
                        Color.coveeBlue.opacity(scheme == .dark ? 0.16 : 0.10),
                        .clear
                    ],
                    startPoint: .top,
                    endPoint: .center
                )
                .ignoresSafeArea()
            }
        }
        .allowsHitTesting(false)
    }

    private func details(_ peer: PeerStatus) -> some View {
        let target = RemoteTarget(peer: peer, network: network)
        let kind = DeviceKind.infer(peer: peer)
        let path = peer.online ? peer.currentPath ?? lastPath : nil

        return ScrollView {
            VStack(spacing: 18) {
                // Hero hardware presentation
                VStack(spacing: 8) {
                    DeviceArtworkView(kind: kind, online: peer.online)
                        .frame(width: 168, height: 112)
                        .padding(.top, showsCloseButton ? 16 : 8)

                    Text(peer.displayName)
                        .font(.title2.bold())
                        .foregroundStyle(Color.coveeInk)
                        .multilineTextAlignment(.center)

                    HStack(spacing: 8) {
                        CoveePill(
                            text: peer.online ? "Online" : "Offline",
                            symbol: peer.online ? "circle.fill" : "circle",
                            color: peer.online ? .coveeSuccess : .coveeMuted
                        )
                        if let os = peer.os, !os.isEmpty {
                            CoveePill(text: os, color: .coveeMuted)
                        }
                        if controller.connections.count > 1, let host = connection?.host {
                            CoveePill(text: host, symbol: "network", color: .coveeAccent)
                        }
                    }
                }
                .frame(maxWidth: .infinity)

                // Connect actions card
                if target.canBeReached {
                    VStack(spacing: 0) {
                        #if os(iOS)
                        if target.isMac {
                            actionRow(
                                badge: .control,
                                title: "Control Mac",
                                caption: controlCaption(target),
                                statusBadge: controlStatusBadge(online: peer.online),
                                disabled: !peer.online
                            ) {
                                controlMac(target)
                            }
                            Divider().padding(.leading, 68)
                        }
                        #endif

                        actionRow(
                            badge: .terminal,
                            title: "Open Terminal",
                            caption: sshCaption(target),
                            statusBadge: sshStatusBadge(target: target, online: peer.online),
                            disabled: !peer.online
                        ) {
                            openTerminal(target)
                        }

                        Divider().padding(.leading, 68)

                        actionRow(
                            badge: .screen,
                            title: "Share Screen",
                            caption: screenCaption(target),
                            statusBadge: screenStatusBadge(online: peer.online),
                            disabled: !peer.online
                        ) {
                            shareScreen(target)
                        }
                    }
                    .padding(.vertical, 4)
                    .coveePanel(24)
                } else {
                    HStack(spacing: 12) {
                        Image(systemName: "iphone")
                            .font(.title3)
                            .foregroundStyle(Color.coveeMuted)
                        Text("An iPhone or iPad can't be reached with a terminal or screen sharing.")
                            .font(.callout)
                            .foregroundStyle(Color.coveeMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .coveePanel(22)
                }

                // Addresses & connection metadata card
                VStack(spacing: 0) {
                    if let path {
                        detailRow(label: "Connection") {
                            CoveePill(
                                text: path.label,
                                symbol: path == .direct ? "bolt.horizontal.fill" : "arrow.triangle.swap",
                                color: path == .direct ? .coveeSuccess : .orange
                            )
                        }
                        Divider().padding(.leading, 16)
                    }

                    ForEach(Array(peer.ips.enumerated()), id: \.element) { index, ip in
                        if index > 0 { Divider().padding(.leading, 16) }
                        copyableRow(
                            label: peer.ips.count > 1 ? (ip.contains(":") ? "IPv6" : "IPv4") : "Address",
                            value: ip,
                            monospaced: true
                        )
                    }

                    Divider().padding(.leading, 16)
                    copyableRow(label: "Name", value: peer.name, monospaced: false)

                    if !peer.subnetRoutes.isEmpty {
                        Divider().padding(.leading, 16)
                        detailRow(label: "Local networks") {
                            Text(peer.subnetRoutes.joined(separator: " · "))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(Color.coveeMuted)
                                .multilineTextAlignment(.trailing)
                        }
                    }

                    if peer.exitNode == true || peer.offersExitNode {
                        Divider().padding(.leading, 16)
                        detailRow(label: "Exit node") {
                            CoveePill(
                                text: peer.exitNode == true ? "In use" : "Available",
                                symbol: "globe",
                                color: peer.exitNode == true ? .coveeAccent : .coveeMuted
                            )
                        }
                    }
                }
                .padding(.vertical, 4)
                .coveePanel(24)

                if path == .relay {
                    Label {
                        Text(PeerPath.relayedExplanation)
                            .coveeNote()
                    } icon: {
                        Image(systemName: "arrow.triangle.swap")
                            .foregroundStyle(.orange)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 6)
                }

                if let own = peer.networkIPs, !own.isEmpty {
                    Label {
                        Text("Another network you are connected to uses this device's address there (\(own.joined(separator: ", "))), so this device reaches it at the address above.")
                            .coveeNote()
                    } icon: {
                        Image(systemName: "info.circle")
                            .foregroundStyle(Color.coveeAccent)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 6)
                }

                if target.canBeReached && peer.online {
                    Label(
                        target.hasNetworkSSH
                            ? "Signs in with your Covee network identity"
                            : "Protected over your encrypted Covee network",
                        systemImage: "lock.shield"
                    )
                    .font(.footnote)
                    .foregroundStyle(Color.coveeMuted)
                    .padding(.top, 2)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 14)
            .padding(.bottom, 24)
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .navigationTitle(peer.displayName)
    }

    // MARK: - Row Builders

    private func actionRow(
        badge: CoveeServiceBadge.Style,
        title: String,
        caption: String,
        statusBadge: (text: String, color: Color)? = nil,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(alignment: .center, spacing: 13) {
                CoveeServiceBadge(style: badge, size: 38)
                    .opacity(disabled ? 0.5 : 1)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.body.weight(.semibold))
                            .foregroundStyle(disabled ? Color.coveeMuted : Color.coveeInk)
                        if let statusBadge {
                            CoveePill(text: statusBadge.text, color: statusBadge.color)
                        }
                    }
                    Text(caption)
                        .font(.caption)
                        .foregroundStyle(Color.coveeMuted)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(CoveePress())
        .disabled(disabled)
        .coveeTouchTarget()
    }

    private func copyableRow(label: String, value: String, monospaced: Bool) -> some View {
        let justCopied = copiedValue == value
        return Button {
            copy(value)
        } label: {
            HStack(spacing: 12) {
                Text(label)
                    .font(.subheadline)
                    .foregroundStyle(Color.coveeMuted)
                Spacer(minLength: 8)
                Text(value)
                    .font(monospaced ? .system(.subheadline, design: .monospaced) : .subheadline)
                    .foregroundStyle(Color.coveeInk)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Image(systemName: justCopied ? "checkmark.circle.fill" : "doc.on.doc")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(justCopied ? Color.coveeSuccess : Color.coveeMuted.opacity(0.75))
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(label): \(value)")
        .accessibilityHint("Copies to clipboard")
    }

    private func detailRow<Trailing: View>(label: String, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(Color.coveeMuted)
            Spacer(minLength: 8)
            trailing()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func sshStatusBadge(target: RemoteTarget, online: Bool) -> (String, Color)? {
        guard online else { return nil }
        if target.hasNetworkSSH { return ("Network SSH", .coveeAccent) }
        if let sshAnswers {
            return sshAnswers ? ("Ready", .coveeSuccess) : ("Off", .orange)
        }
        return probing ? ("Checking", .coveeMuted) : nil
    }

    private func screenStatusBadge(online: Bool) -> (String, Color)? {
        guard online else { return nil }
        if let screenAnswers {
            return screenAnswers ? ("Ready", .coveeSuccess) : ("Off", .orange)
        }
        return probing ? ("Checking", .coveeMuted) : nil
    }

    #if os(iOS)
    private func controlStatusBadge(online: Bool) -> (String, Color)? {
        guard online else { return nil }
        if let controlAnswers {
            return controlAnswers ? ("Ready", .coveeSuccess) : ("Off", .orange)
        }
        return probing ? ("Checking", .coveeMuted) : nil
    }
    #endif

    private func copy(_ value: String) {
        CoveeClipboard.copy(value)
        copiedValue = value
        copiedTask?.cancel()
        copiedTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            if !Task.isCancelled { copiedValue = nil }
        }
    }

    private func sshCaption(_ target: RemoteTarget) -> String {
        if target.hasNetworkSSH { return "Signs in with your network identity: no key or password." }
        if sshAnswers == false {
            return target.isMac ? "SSH is off. On the Mac, turn on Remote Login: System Settings → General → Sharing."
                                : "Nothing answers on the SSH port (22)."
        }
        return "Signs in with Covee's key, or with a password the first time."
    }

    private func screenCaption(_ target: RemoteTarget) -> String {
        if screenAnswers == false {
            return target.isMac ? "Screen sharing is off. On the Mac, turn on Screen Sharing: System Settings → General → Sharing."
                                : "Nothing answers on the screen sharing port (5900)."
        }
        #if os(macOS)
        return "Opens in macOS Screen Sharing."
        #else
        return "Opens here, full screen."
        #endif
    }

    private func probe() async {
        guard let peer, peer.online else { return }
        let target = RemoteTarget(peer: peer, network: network)
        guard target.canBeReached else { return }
        probing = true
        defer { probing = false }
        async let ssh = PortProbe.isOpen(host: target.address, port: 22)
        async let screen = PortProbe.isOpen(host: target.address, port: 5900)
        #if os(iOS)
        async let controlPort = PortProbe.isOpen(host: target.address, port: ControlProtocol.port)
        let (sshOpen, screenOpen, controlOpen) = await (ssh, screen, controlPort)
        sshAnswers = sshOpen
        screenAnswers = screenOpen
        controlAnswers = controlOpen
        #else
        let (sshOpen, screenOpen) = await (ssh, screen)
        sshAnswers = sshOpen
        screenAnswers = screenOpen
        #endif
    }

    #if os(iOS)
    private func controlCaption(_ target: RemoteTarget) -> String {
        if controlAnswers == false {
            return "Covee's remote control is off on the Mac. Turn on “Let my iPhone or iPad control this Mac” in its Covee Settings."
        }
        return "Stream the Mac's screen here and steer it: taps, drags, scrolling with momentum and typing."
    }

    private func controlMac(_ target: RemoteTarget) {
        control = ControlSession(target: target)
    }
    #endif

    private func openTerminal(_ target: RemoteTarget) {
        #if os(iOS)
        terminal = TerminalSession(target: target, localName: controller.configuration.hostname)
        #else
        openWindow(id: "terminal", value: target)
        NSApplication.shared.activate()
        #endif
    }

    private func shareScreen(_ target: RemoteTarget) {
        #if os(iOS)
        screen = ScreenShareSession(target: target)
        #else
        if let url = URL(string: "vnc://" + target.address) { NSWorkspace.shared.open(url) }
        #endif
    }
}

extension TerminalSession: Identifiable {}

#if os(iOS)
extension ScreenShareSession: Identifiable {}
#else
/// A terminal window on a Mac.
struct TerminalWindow: View {
    @StateObject private var session: TerminalSession
    @Environment(\.dismissWindow) private var dismissWindow

    init(target: RemoteTarget, localName: String) {
        _session = StateObject(wrappedValue: TerminalSession(target: target, localName: localName))
    }

    var body: some View {
        NavigationStack {
            TerminalScreen(session: session) { dismissWindow() }
        }
        .frame(minWidth: 520, minHeight: 320)
        .onDisappear { session.close() }
    }
}
#endif
