import SwiftUI
import Network
import ScreenCaptureKit

struct MacDesktopSharing: View {
    let address: String
    @StateObject private var host = MacDesktopHost()
    @State private var control = false
    @State private var allowResize = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if host.active {
                HStack {
                    Label(host.status, systemImage: "rectangle.inset.filled.and.person.filled")
                    Spacer()
                    Button("Stop sharing", role: .destructive) { host.stop() }
                }
                if let code = host.code {
                    Text(code).font(.body.monospaced()).textSelection(.enabled).privacySensitive()
                    Text("Use this code in Connect to Mac stream within two minutes. Anyone on this network with the code can connect once.")
                        .font(.caption)
                }
            } else {
                HStack {
                    Button("Share this Mac") { host.start(address: address, control: control, allowResize: control && allowResize) }
                    Toggle("Allow keyboard and mouse", isOn: $control)
                }
                if control {
                    Toggle("Allow temporary display resolution changes", isOn: $allowResize)
                    if allowResize {
                        Text("This may move windows. Covee will try to restore the resolution when sharing ends.").font(.caption)
                    }
                }
                Text(host.status).font(.caption).foregroundStyle(.secondary)
            }
        }
        .onDisappear { host.stop() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in host.stop() }
        .onChange(of: address) { host.stop() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in host.stop() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.screensDidSleepNotification)) { _ in host.stop() }
        .onReceive(DistributedNotificationCenter.default().publisher(for: Notification.Name("com.apple.screenIsLocked"))) { _ in host.stop() }
    }
}

@MainActor
private final class MacDesktopHost: ObservableObject {
    @Published var status = "Stream the main display while this page stays open. Screen Recording permission is required."
    @Published var active = false
    @Published var code: String?
    private var listener: NWListener?
    private var client: NWConnection?
    private var capture: SCStream?
    private var input: DesktopInput?
    private var modes: DesktopModes?
    private var timeout: Task<Void, Never>?
    private var session: Task<Void, Never>?

    func start(address: String, control: Bool, allowResize: Bool) {
        guard !active, let ip = IPv4Address(address), ip != .any else { return }
        guard CGPreflightScreenCaptureAccess() || CGRequestScreenCaptureAccess() else {
            status = "Allow Covee in Privacy & Security → Screen & System Audio Recording, then reopen Covee."
            return
        }
        if control && !AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": true] as CFDictionary) {
            status = "Allow Covee in Privacy & Security → Accessibility or start without keyboard and mouse."
            return
        }
        let secret = DesktopPairing.makeCode()
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 10
        tcp.keepaliveInterval = 3
        tcp.keepaliveCount = 3
        let params = NWParameters(tls: DesktopPairing.tls(secret), tcp: tcp)
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(ip), port: NWEndpoint.Port(rawValue: DesktopPairing.port)!)
        do {
            let server = try NWListener(using: params)
            listener = server
            active = true
            status = "Preparing invitation…"
            server.stateUpdateHandler = { [weak self, weak server] state in
                Task { @MainActor in
                    guard let self, let server, self.listener === server else { return }
                    switch state {
                    case .ready:
                        self.code = secret
                        self.status = control ? "Waiting for remote control" : "Waiting for viewer"
                    case .failed, .waiting: self.stop("Cannot listen on this network. Check TCP port 5901.")
                    default: break
                    }
                }
            }
            server.newConnectionHandler = { [weak self, weak server] socket in
                Task { @MainActor in
                    guard let self, let server, self.listener === server, self.client == nil else {
                        socket.cancel()
                        return
                    }
                    self.accept(socket, control: control, allowResize: allowResize)
                }
            }
            server.start(queue: .main)
            timeout = Task { [weak self] in
                try? await Task.sleep(for: .seconds(120))
                if !Task.isCancelled { self?.stop("Invitation expired.") }
            }
        } catch { stop("Unable to start sharing.") }
    }

    private func accept(_ socket: NWConnection, control: Bool, allowResize: Bool) {
        client = socket
        socket.stateUpdateHandler = { [weak self, weak socket] state in
            Task { @MainActor in
                guard let self, let socket, self.client === socket else { return }
                switch state {
                case .ready:
                    self.timeout?.cancel()
                    self.listener?.cancel()
                    self.listener = nil
                    self.code = nil
                    self.status = control ? "Sharing with remote control" : "Sharing view only"
                    self.session = Task { await self.stream(socket, control: control, allowResize: allowResize) }
                case .failed, .cancelled, .waiting: self.stop("Connection ended. Create a new invitation to reconnect.")
                default: break
                }
            }
        }
        socket.start(queue: .main)
    }

    private func stream(_ socket: NWConnection, control: Bool, allowResize: Bool) async {
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            guard client === socket else { return }
            guard let display = content.displays.first(where: { $0.displayID == CGMainDisplayID() }) else {
                stop("Main display unavailable.")
                return
            }
            let filter = SCContentFilter(display: display, excludingWindows: [])
            let scale = min(CGFloat(filter.pointPixelScale), 2304 / CGFloat(max(display.width, display.height)))
            let config = SCStreamConfiguration()
            config.width = max(2, Int(CGFloat(display.width) * scale) / 2 * 2)
            config.height = max(2, Int(CGFloat(display.height) * scale) / 2 * 2)
            config.minimumFrameInterval = CMTime(value: 1, timescale: 60)
            config.queueDepth = 4
            config.pixelFormat = kCVPixelFormatType_32BGRA
            config.showsCursor = !control
            if control {
                input = DesktopInput(bounds: CGDisplayBounds(display.displayID), width: config.width, height: config.height)
            }
            var handler: DesktopStream.Resize?
            if control && allowResize, let modes = DesktopModes(display: display.displayID,
                    pixels: CGSize(width: config.width, height: config.height)) {
                self.modes = modes
                handler = { [weak self, weak socket] request in
                    guard let self, let socket, self.client === socket, let capture = self.capture,
                          CGMainDisplayID() == display.displayID, CGDisplayIsInMirrorSet(display.displayID) == 0 else { return nil }
                    guard let pixels = modes.resize(request) else { return nil }
                    let bounds = CGDisplayBounds(display.displayID)
                    if pixels == CGSize(width: config.width, height: config.height), self.input?.bounds == bounds {
                        return pixels
                    }
                    self.input?.release()
                    config.width = Int(pixels.width)
                    config.height = Int(pixels.height)
                    try await capture.updateConfiguration(config)
                    guard self.client === socket else { throw CancellationError() }
                    self.input = DesktopInput(bounds: CGDisplayBounds(display.displayID), width: config.width, height: config.height)
                    return pixels
                }
            }
            let host = try DesktopStream(socket: socket, width: UInt16(config.width), height: UInt16(config.height),
                                         control: control, resize: handler) {
                [weak self, weak socket] event in
                guard let self, let socket, self.client === socket else { return }
                self.input?.receive(event)
            }
            let output = DesktopCapture(host: host, socket: socket)
            let stream = SCStream(filter: filter, configuration: config, delegate: output)
            capture = stream
            try stream.addStreamOutput(output, type: .screen, sampleHandlerQueue: DispatchQueue(label: "io.covee.capture", qos: .userInteractive))
            try await stream.startCapture()
            guard client === socket else { try? await stream.stopCapture(); return }
            defer { withExtendedLifetime(output) {} }
            try await host.run()
        } catch {
            if client === socket { stop("Stream ended. Check screen recording access and reconnect with a new code.") }
        }
    }

    func stop(_ message: String = "Sharing stopped.") {
        timeout?.cancel()
        session?.cancel()
        session = nil
        listener?.cancel()
        listener = nil
        client?.cancel()
        client = nil
        input?.release()
        input = nil
        if let capture { Task { try? await capture.stopCapture() } }
        capture = nil
        active = false
        code = nil
        let restored = modes?.restore() ?? true
        modes = nil
        status = restored ? message : "Could not restore the resolution. Check System Settings → Displays."
    }
}

private final class DesktopCapture: NSObject, SCStreamOutput, SCStreamDelegate {
    let socket: NWConnection
    private let frames: AsyncStream<CVPixelBuffer>.Continuation

    init(host: DesktopStream, socket: NWConnection) {
        self.socket = socket
        let pipe = AsyncStream<CVPixelBuffer>.makeStream(bufferingPolicy: .bufferingNewest(1))
        frames = pipe.continuation
        super.init()
        Task {
            for await frame in pipe.stream { await host.offer(frame) }
        }
    }

    deinit { frames.finish() }
    func stream(_ stream: SCStream, didStopWithError error: Error) { socket.cancel() }
    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, sampleBuffer.isValid, let frame = sampleBuffer.imageBuffer,
              let info = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let value = info.first?[.status] as? Int, SCFrameStatus(rawValue: value) == .complete else { return }
        frames.yield(frame)
    }
}
