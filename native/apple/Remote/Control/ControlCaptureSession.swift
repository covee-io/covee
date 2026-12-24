#if os(macOS)
import AppKit
import AVFoundation
import CoreMedia
import Foundation
import ScreenCaptureKit

/// Captures one display with ScreenCaptureKit and encodes it in real time.
/// Capture runs at the best available resolution, a clamped frame rate,
/// minimumFrameInterval 1/fps, a queue of fps + 1 frames, BGRA pixels, no
/// audio, and the cursor left out of the video — it travels as its own
/// stream.
///
/// Only one frame encodes at a time: while the encoder is busy, newer
/// sample buffers are dropped, not queued, and a timestamp marks progress so
/// a stalled encoder can be noticed.
final class ControlCaptureSession: NSObject, SCStreamOutput, @unchecked Sendable {
    private let displayID: CGDirectDisplayID
    private let queue = DispatchQueue(label: "io.covee.control.capture", qos: .userInteractive)
    private let stateLock = NSLock()
    private var stream: SCStream?
    private var encoder: ControlVideoEncoder?
    private var encoding = false
    private var encodingProgressAt: TimeInterval = 0
    private var active = false
    private var frameCount = 0
    private var startedAt = CMTime.zero
    private let frameRate: Int
    /// A region of the display in display points, with the canvas to encode
    /// it into; nil captures the whole display at its mode resolution.
    /// App fit sets this to the front window's rect.
    let sourceRect: CGRect?
    let canvasSize: CGSize?
    private let onFrame: (ControlVideoEncoder.Output) -> Void
    private let onError: (Error) -> Void

    /// The size the encoder actually works in (even dimensions), which the
    /// viewer must use as its coordinate space. Valid after the first frame.
    var encodedSize: CGSize {
        stateLock.lock(); defer { stateLock.unlock() }
        if let encoder { return CGSize(width: encoder.width, height: encoder.height) }
        return .zero
    }

    init(displayID: CGDirectDisplayID, frameRate: Int,
         sourceRect: CGRect? = nil, canvasSize: CGSize? = nil,
         onFrame: @escaping (ControlVideoEncoder.Output) -> Void,
         onError: @escaping (Error) -> Void) {
        self.displayID = displayID
        self.sourceRect = sourceRect
        self.canvasSize = canvasSize
        self.frameRate = ControlPolicy.captureFrameRate(requested: frameRate)
        self.onFrame = onFrame
        self.onError = onError
        super.init()
    }

    /// The capture size configured below; the encoder rounds it to even
    /// dimensions and the viewer uses that as its coordinate space.
    var pixelSize: CGSize {
        let bounds = CGDisplayBounds(displayID)
        let mode = CGDisplayCopyDisplayMode(displayID)
        let width = CGFloat(mode?.pixelWidth ?? Int(bounds.width) * 2)
        let height = CGFloat(mode?.pixelHeight ?? Int(bounds.height) * 2)
        return CGSize(width: width, height: height)
    }

    func start() async throws {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let display = content.displays.first(where: { $0.displayID == displayID }) else {
            throw ControlCaptureError.displayNotFound
        }
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let configuration = SCStreamConfiguration()
        configuration.captureResolution = .best
        let size: CGSize
        if let sourceRect, let canvasSize {
            // sourceRect aims the capture at one region; app fit puts it on
            // the frontmost window.
            configuration.sourceRect = sourceRect
            size = canvasSize
        } else {
            size = pixelSize
        }
        configuration.width = Int(size.width)
        configuration.height = Int(size.height)
        configuration.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(frameRate))
        configuration.queueDepth = ControlPolicy.captureQueueDepth(frameRate: frameRate)
        configuration.pixelFormat = kCVPixelFormatType_32BGRA
        configuration.showsCursor = false
        configuration.capturesAudio = false
        let stream = SCStream(filter: filter, configuration: configuration, delegate: nil)
        try stream.addStreamOutput(self, type: .screen, sampleHandlerQueue: queue)
        self.stream = stream
        try await stream.startCapture()
        // Scoped so the NSLock calls happen outside the async context.
        queue.sync { self.markActive() }
    }

    private func markActive() {
        stateLock.lock()
        active = true
        encodingProgressAt = ProcessInfo.processInfo.systemUptime
        stateLock.unlock()
    }

    func stop() {
        stateLock.lock()
        active = false
        stateLock.unlock()
        stream?.stopCapture(completionHandler: nil)
        stream = nil
        // Dropping the encoder invalidates its compression session in deinit.
        stateLock.lock()
        encoder = nil
        encoding = false
        stateLock.unlock()
    }

    /// Receipts asked for a different bitrate; pass it to the encoder.
    func setEncoderBitRate(_ bitRate: Int) {
        stateLock.lock()
        let encoder = self.encoder
        stateLock.unlock()
        encoder?.setBitRate(bitRate)
    }

    /// Force the next frame to be a key frame; the receiver asks for one when
    /// it joins or loses the stream (no periodic IDR).
    func requestKeyFrame() {
        stateLock.lock()
        frameCount = 0
        stateLock.unlock()
    }

    /// The encoder has made no progress for too long: rebuild it.
    func encoderStalled(now: TimeInterval) -> Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return encoding && now - encodingProgressAt > 2
    }

    func resetEncoder() {
        stateLock.lock()
        encoder = nil
        encoding = false
        stateLock.unlock()
    }

    // MARK: SCStreamOutput

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen else { return }
        stateLock.lock()
        // One encode in flight; anything newer waits for the drop, not a queue.
        guard active, !encoding, let pixelBuffer = sampleBuffer.imageBuffer else {
            stateLock.unlock()
            return
        }
        encoding = true
        encodingProgressAt = ProcessInfo.processInfo.systemUptime
        let first = frameCount == 0
        frameCount += 1
        stateLock.unlock()

        let encoder: ControlVideoEncoder
        stateLock.lock()
        if let existing = self.encoder {
            encoder = existing
        } else {
            do {
                let size = pixelSize
                let created = try ControlVideoEncoder(width: Int(size.width), height: Int(size.height),
                                                      frameRate: frameRate) { [weak self] result in
                    self?.encoderFinished(result)
                }
                self.encoder = created
                encoder = created
            } catch {
                encoding = false
                stateLock.unlock()
                onError(error)
                return
            }
        }
        stateLock.unlock()

        if startedAt == .zero {
            startedAt = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        }
        let time = CMSampleBufferGetPresentationTimeStamp(sampleBuffer) - startedAt
        encoder.encode(pixelBuffer, presentation: time, forceKeyFrame: first)
    }

    private func encoderFinished(_ result: Result<ControlVideoEncoder.Output, Error>) {
        stateLock.lock()
        encoding = false
        encodingProgressAt = ProcessInfo.processInfo.systemUptime
        stateLock.unlock()
        switch result {
        case .success(let output): onFrame(output)
        case .failure(let error): onError(error)
        }
    }
}

enum ControlCaptureError: Error, LocalizedError {
    case displayNotFound

    var errorDescription: String? {
        switch self {
        case .displayNotFound: return "The display to share is no longer connected."
        }
    }
}
#endif