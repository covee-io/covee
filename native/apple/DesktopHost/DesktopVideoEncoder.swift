import Foundation
import VideoToolbox

/// Encodes BGRA screen frames as low-latency H.264 for the Covee viewer.
final class DesktopVideoEncoder {
    enum Failure: Error { case setup, compression, missingData, malformedSample }
    private let session: VTCompressionSession

    init(width: Int32, height: Int32) throws {
        var result: VTCompressionSession?
        guard VTCompressionSessionCreate(allocator: nil, width: width, height: height, codecType: kCMVideoCodecType_H264,
                encoderSpecification: nil, imageBufferAttributes: nil, compressedDataAllocator: nil, outputCallback: nil,
                refcon: nil, compressionSessionOut: &result) == noErr, let result else { throw Failure.setup }
        session = result
        let properties: [CFString: Any] = [
            kVTCompressionPropertyKey_RealTime: true,
            kVTCompressionPropertyKey_AverageBitRate: min(24_000_000, max(2_000_000, Int(width) * Int(height) * 6)),
            kVTCompressionPropertyKey_AllowFrameReordering: false,
            kVTCompressionPropertyKey_ProfileLevel: kVTProfileLevel_H264_Baseline_AutoLevel,
            kVTCompressionPropertyKey_MaxKeyFrameInterval: 60,
            kVTCompressionPropertyKey_ExpectedFrameRate: 60
        ]
        guard VTSessionSetProperties(session, propertyDictionary: properties as CFDictionary) == noErr,
              VTCompressionSessionPrepareToEncodeFrames(session) == noErr else { throw Failure.setup }
    }

    deinit { VTCompressionSessionInvalidate(session) }

    func encode(_ pixels: CVPixelBuffer, index: Int64) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let status = VTCompressionSessionEncodeFrame(session, imageBuffer: pixels,
                presentationTimeStamp: CMTime(value: index, timescale: 60), duration: CMTime(value: 1, timescale: 60),
                frameProperties: nil, infoFlagsOut: nil) { status, _, sample in
                guard status == noErr, let sample else {
                    continuation.resume(throwing: Failure.compression)
                    return
                }
                continuation.resume(with: Result { try Self.annexB(sample) })
            }
            if status != noErr { continuation.resume(throwing: Failure.compression) }
            else { VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid) }
        }
    }

    /// Convert VideoToolbox's length-prefixed samples to Annex B. Supply SPS
    /// and PPS on each sync picture so the viewer can reset its decoder.
    private static func annexB(_ sample: CMSampleBuffer) throws -> Data {
        guard let format = sample.formatDescription, let block = sample.dataBuffer else { throw Failure.missingData }
        var output = Data()
        let prefix: [UInt8] = [0, 0, 0, 1]
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[CFString: Any]]
        if attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool != true {
            for index in 0...1 {
                var pointer: UnsafePointer<UInt8>?
                var length = 0
                var header: Int32 = 0
                guard CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: index,
                        parameterSetPointerOut: &pointer, parameterSetSizeOut: &length, parameterSetCountOut: nil,
                        nalUnitHeaderLengthOut: &header) == noErr, let pointer, header == 4 else { throw Failure.missingData }
                output.append(contentsOf: prefix)
                output.append(pointer, count: length)
            }
        }
        var offset = 0
        let total = CMBlockBufferGetDataLength(block)
        while offset < total {
            var length: UInt32 = 0
            guard total - offset >= 4, CMBlockBufferCopyDataBytes(block, atOffset: offset, dataLength: 4,
                  destination: &length) == noErr else { throw Failure.malformedSample }
            offset += 4
            let size = Int(UInt32(bigEndian: length))
            guard size > 0, size <= total - offset else { throw Failure.malformedSample }
            output.append(contentsOf: prefix)
            var bytes = Data(count: size)
            let status = bytes.withUnsafeMutableBytes {
                CMBlockBufferCopyDataBytes(block, atOffset: offset, dataLength: size, destination: $0.baseAddress!)
            }
            guard status == noErr else { throw Failure.malformedSample }
            output.append(bytes)
            offset += size
        }
        return output
    }
}
