#if os(iOS)
import AVFoundation
import CoreGraphics
import CoreMedia
import Foundation
import VideoToolbox

/// Decodes the Mac's HEVC stream into images the view can draw. Parameter
/// sets arrive with key frames, so a receiver that joins mid-stream
/// asks for a key frame and builds its format description from what arrives
/// — no periodic IDR, no guessing.
///
/// Each frame's completion handler carries that frame's sequence, so a
/// receipt can never be stamped with another frame's number however the
/// decoder schedules its work.
final class ControlVideoDecoder {
    struct DecodedFrame {
        let image: CGImage
        let sequence: UInt64
    }

    private var session: VTDecompressionSession?
    private var formatDescription: CMVideoFormatDescription?
    private let onFrame: (DecodedFrame) -> Void
    private let stateLock = NSLock()
    private var keyFrameNeeded = true
    private let queue = DispatchQueue(label: "io.covee.control.decode")

    /// True until a key frame has been parsed; read from the main thread,
    /// written on the decode queue.
    var needsKeyFrame: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return keyFrameNeeded
    }

    private func setNeedsKeyFrame(_ needed: Bool) {
        stateLock.lock(); keyFrameNeeded = needed; stateLock.unlock()
    }

    init(onFrame: @escaping (DecodedFrame) -> Void) {
        self.onFrame = onFrame
    }

    deinit {
        if let session { VTDecompressionSessionInvalidate(session) }
    }

    /// Stops decoding and waits for in-flight frames, so the stream is quiet
    /// before the owner lets the session go.
    func invalidate() {
        queue.sync {
            if let session {
                VTDecompressionSessionWaitForAsynchronousFrames(session)
                VTDecompressionSessionInvalidate(session)
            }
            session = nil
            formatDescription = nil
        }
    }

    /// A frame from the wire: base64 access unit plus, on key frames, the
    /// parameter sets to build the format description from. Submissions run
    /// on one queue; VideoToolbox calls each frame's handler with its result.
    func accept(_ message: ControlMessage) {
        queue.async { [weak self] in
            self?.decode(message)
        }
    }

    private func decode(_ message: ControlMessage) {
        guard let encoded = message.data, let accessUnit = Data(base64Encoded: encoded),
              let sequence = message.seq else { return }
        let isKeyFrame = message.isKeyFrame ?? false
        if isKeyFrame, let sets = message.parameterSets, let parameterSets = Data(base64Encoded: sets) {
            rebuildFormatDescription(parameterSets: parameterSets)
        }
        guard let description = formatDescription else {
            // No key frame yet; deltas can't decode. Ask once the viewer
            // checks needsKeyFrame.
            setNeedsKeyFrame(true)
            return
        }
        if isKeyFrame { setNeedsKeyFrame(false) }
        guard let decodeSession = session else { return }

        // CoreMedia owns the block's memory; the access unit is copied in,
        // so no lifetime is shared with Swift allocations.
        var blockBuffer: CMBlockBuffer?
        let status = CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault,
                                                        memoryBlock: nil,
                                                        blockLength: accessUnit.count,
                                                        blockAllocator: kCFAllocatorDefault,
                                                        customBlockSource: nil,
                                                        offsetToData: 0,
                                                        dataLength: accessUnit.count,
                                                        flags: 0,
                                                        blockBufferOut: &blockBuffer)
        guard status == noErr, let blockBuffer else { return }
        let copyStatus = accessUnit.withUnsafeBytes { bytes in
            CMBlockBufferReplaceDataBytes(with: bytes.baseAddress!, blockBuffer: blockBuffer,
                                          offsetIntoDestination: 0, dataLength: accessUnit.count)
        }
        guard copyStatus == noErr else { return }

        var sampleBuffer: CMSampleBuffer?
        var size = accessUnit.count
        let sampleStatus = CMSampleBufferCreateReady(allocator: kCFAllocatorDefault,
                                                     dataBuffer: blockBuffer,
                                                     formatDescription: description,
                                                     sampleCount: 1,
                                                     sampleTimingEntryCount: 0,
                                                     sampleTimingArray: nil,
                                                     sampleSizeEntryCount: 1,
                                                     sampleSizeArray: &size,
                                                     sampleBufferOut: &sampleBuffer)
        guard sampleStatus == noErr, let sampleBuffer else { return }
        let deliver = onFrame
        let decodeStatus = VTDecompressionSessionDecodeFrame(decodeSession, sampleBuffer: sampleBuffer,
                                                             flags: [], infoFlagsOut: nil) { status, _, imageBuffer, _, _, _ in
            guard status == noErr, let imageBuffer,
                  let image = ControlVideoDecoder.image(from: imageBuffer) else { return }
            deliver(DecodedFrame(image: image, sequence: sequence))
        }
        if decodeStatus != noErr {
            // Submit failed: a broken stream (resolution change, lost
            // reference) needs a fresh key frame to recover.
            recover()
        }
    }

    private func recover() {
        setNeedsKeyFrame(true)
        if let session {
            VTDecompressionSessionWaitForAsynchronousFrames(session)
            VTDecompressionSessionInvalidate(session)
        }
        session = nil
        formatDescription = nil
    }

    /// Builds a format description from AVCC parameter sets (each NAL with a
    /// 4-byte length prefix; VPS, SPS, PPS in order).
    private func rebuildFormatDescription(parameterSets: Data) {
        var units: [Data] = []
        var offset = 0
        let bytes = [UInt8](parameterSets)
        while offset + 4 <= bytes.count {
            let length = Int(bytes[offset]) << 24 | Int(bytes[offset + 1]) << 16
                | Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3])
            offset += 4
            guard length > 0, offset + length <= bytes.count else { break }
            units.append(parameterSets.subdata(in: offset..<(offset + length)))
            offset += length
        }
        guard units.count >= 3 else { return }
        let pointers: [UnsafePointer<UInt8>] = units.map { data in
            let pointer = UnsafeMutablePointer<UInt8>.allocate(capacity: data.count)
            data.copyBytes(to: pointer, count: data.count)
            return UnsafePointer(pointer)
        }
        defer { pointers.forEach { $0.deallocate() } }
        var sizes = units.map { $0.count }
        var description: CMVideoFormatDescription?
        let status = pointers.withUnsafeBufferPointer { parameterPointers in
            sizes.withUnsafeBufferPointer { parameterSizes in
                CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                    allocator: kCFAllocatorDefault,
                    parameterSetCount: parameterPointers.count,
                    parameterSetPointers: parameterPointers.baseAddress!,
                    parameterSetSizes: parameterSizes.baseAddress!,
                    nalUnitHeaderLength: 4,
                    extensions: nil,
                    formatDescriptionOut: &description)
            }
        }
        guard status == noErr, let description else { return }
        formatDescription = description
        rebuildSession(for: description)
    }

    private func rebuildSession(for description: CMVideoFormatDescription) {
        if let session {
            VTDecompressionSessionWaitForAsynchronousFrames(session)
            VTDecompressionSessionInvalidate(session)
        }
        session = nil
        let attributes: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA,
            kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary,
        ]
        var newSession: VTDecompressionSession?
        let status = VTDecompressionSessionCreate(allocator: kCFAllocatorDefault,
                                                  formatDescription: description,
                                                  decoderSpecification: nil,
                                                  imageBufferAttributes: attributes as CFDictionary,
                                                  decompressionSessionOut: &newSession)
        guard status == noErr, let newSession else { return }
        VTSessionSetProperty(newSession, key: kVTDecompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        session = newSession
    }

    private static func image(from pixelBuffer: CVPixelBuffer) -> CGImage? {
        var image: CGImage?
        let status = VTCreateCGImageFromCVPixelBuffer(pixelBuffer, options: nil, imageOut: &image)
        return status == noErr ? image : nil
    }
}
#endif