import SwiftUI
#if os(macOS)
import AppKit
#endif

/// One device in a network: its addresses, a terminal on it, and its screen.
struct DeviceDetailView: View {
    /// The coordinator of the device's network.
    let network: String
    let peerID: String
    @ObservedObject var controller: TunnelController
    @State private var sshAnswers: Bool?
    @State private var screenAnswers: Bool?
    #if os(iOS)
    @State private var controlAnswers: Bool?
    @State private var control: ControlSession?
    #endif
    /// The path last seen while this page is open. The extension names one
    /// only around traffic, and the row should stay once it is known.
    @State private var lastPath: PeerPath?
    #if os(iOS)
    @State private var terminal: TerminalSession?
    @State private var screen: ScreenShareSession?
    #else
    @Environment(\.openWindow) private var openWindow
    #endif

    private var peer: PeerStatus? { controller.connection(network)?.status.peers.first { $0.id == peerID } }

    var body: some View {
        Group {
            if let peer {
                details(peer)
            } else {
                ContentUnavailableView("Not visible", systemImage: "desktopcomputer",
                                       description: Text("This device is not visible from here right now."))
            }
        }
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

    private func details(_ peer: PeerStatus) -> some View {
        let target = RemoteTarget(peer: peer, network: network)
        let path = peer.online ? peer.currentPath ?? lastPath : nil
        return Form {
            Section {
                LabeledContent("Status") {
                    CoveePill(text: peer.online ? "Online" : "Offline",
                              symbol: peer.online ? "circle.fill" : "circle",
                              color: peer.online ? .coveeSuccess : .coveeMuted)
                }
                if let path { LabeledContent("Connection", value: path.label) }
                if let os = peer.os, !os.isEmpty { LabeledContent("System", value: os) }
                LabeledContent("Name") { Text(peer.name).textSelection(.enabled) }
                if controller.connections.count > 1, let host = controller.connection(network)?.host {
                    LabeledContent("Network", value: host)
                }
                ForEach(peer.ips, id: \.self) { ip in
                    LabeledContent("Address") { Text(ip).font(.system(.body, design: .monospaced)).textSelection(.enabled) }
                }
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    if path == .relay { Text(PeerPath.relayedExplanation) }
                    if let own = peer.networkIPs, !own.isEmpty {
                        Text("Another network you are connected to uses this device's address there (\(own.joined(separator: ", "))), so this device reaches it at the address above.")
                    }
                }
            }
            if target.canBeReached {
                Section("Connect") {
                    VStack(alignment: .leading, spacing: 4) {
                        Button { openTerminal(target) } label: {
                            Label("Open terminal", systemImage: "terminal").foregroundStyle(Color.coveeAccent)
                        }
                        .disabled(!peer.online)
                        .coveeTouchTarget()
                        Text(sshCaption(target)).coveeNote()
                    }
                    #if os(iOS)
                    if target.isMac {
                        VStack(alignment: .leading, spacing: 4) {
                            Button { controlMac(target) } label: {
                                Label("Control Mac", systemImage: "iphone").foregroundStyle(Color.coveeAccent)
                            }
                            .disabled(!peer.online)
                            .coveeTouchTarget()
                            Text(controlCaption(target)).coveeNote()
                        }
                    }
                    #endif
                    VStack(alignment: .leading, spacing: 4) {
                        Button { shareScreen(target) } label: {
                            Label("Share screen", systemImage: "display").foregroundStyle(Color.coveeAccent)
                        }
                        .disabled(!peer.online)
                        .coveeTouchTarget()
                        Text(screenCaption(target)).coveeNote()
                    }
                }
            } else {
                Section {
                    Text("An iPhone or iPad can't be reached with a terminal or screen sharing.").foregroundStyle(Color.coveeMuted)
                }
            }
        }
        .formStyle(.grouped)
        .tint(Color.coveeAccent)
        .navigationTitle(peer.displayName)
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
