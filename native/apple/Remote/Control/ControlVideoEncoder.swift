#if os(macOS)
import AVFoundation
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// Real-time HEVC, one frame at a time:
/// RealTime on, frame reordering off (no B-frames to wait for), Main profile
/// at automatic level, BT.709 color tags, and a one-second burst allowance of
/// 1.5× the average bitrate so a busy screen doesn't back up.
final class ControlVideoEncoder {
    struct Output {
        let data: Data
        let isKeyFrame: Bool
        /// HEVC parameter sets in AVCC form; present on key frames.
        let parameterSets: Data?
    }

    private var session: VTCompressionSession?
    private(set) var width = 0
    private(set) var height = 0
    private var averageBitRate = 0
    private let onOutput: (Result<Output, Error>) -> Void

    /// `onOutput` runs on VideoToolbox's queue. The frames are newest-wins:
    /// the receiver only offers them into a one-slot gate.
    init(width: Int, height: Int, frameRate: Int, onOutput: @escaping (Result<Output, Error>) -> Void) throws {
        self.onOutput = onOutput
        self.width = max(width & ~1, 2)
        self.height = max(height & ~1, 2)
        let rates = ControlPolicy.bitrate(width: self.width, height: self.height, frameRate: frameRate)
        averageBitRate = rates.average

        let spec: [CFString: Any] = [
            kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: true,
        ]
        var newSession: VTCompressionSession?
        let status = VTCompressionSessionCreate(allocator: kCFAllocatorDefault,
                                                width: Int32(self.width), height: Int32(self.height),
                                                codecType: kCMVideoCodecType_HEVC,
                                                encoderSpecification: spec as CFDictionary,
                                                imageBufferAttributes: nil,
                                                compressedDataAllocator: nil,
                                                outputCallback: ControlVideoEncoder.outputCallback,
                                                refcon: Unmanaged.passUnretained(self).toOpaque(),
                                                compressionSessionOut: &newSession)
        guard status == noErr, let newSession else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        session = newSession

        let properties: [(CFString, Any)] = [
            (kVTCompressionPropertyKey_RealTime, true),
            (kVTCompressionPropertyKey_AllowFrameReordering, false),
            (kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_HEVC_Main_AutoLevel),
            (kVTCompressionPropertyKey_ExpectedFrameRate, frameRate),
            (kVTCompressionPropertyKey_AverageBitRate, averageBitRate),
            (kVTCompressionPropertyKey_DataRateLimits, [rates.burstBytesPerSecond, 1]),
            (kVTCompressionPropertyKey_ColorPrimaries, kCVImageBufferColorPrimaries_ITU_R_709_2),
            (kVTCompressionPropertyKey_TransferFunction, kCVImageBufferTransferFunction_ITU_R_709_2),
            (kVTCompressionPropertyKey_YCbCrMatrix, kCVImageBufferYCbCrMatrix_ITU_R_709_2),
        ]
        for (key, value) in properties {
            VTSessionSetProperty(newSession, key: key, value: value as CFTypeRef)
        }
        VTCompressionSessionPrepareToEncodeFrames(newSession)
    }

    deinit {
        if let session {
            VTCompressionSessionInvalidate(session)
        }
    }

    /// Change the bitrate the receipts asked for; takes effect on the next
    /// frame.
    func setBitRate(_ bitRate: Int) {
        guard let session, bitRate != averageBitRate else { return }
        averageBitRate = bitRate
        VTSessionSetProperty(session, key: kVTCompressionPropertyKey_AverageBitRate, value: bitRate as CFTypeRef)
        VTSessionSetProperty(session, key: kVTCompressionPropertyKey_DataRateLimits,
                             value: [bitRate / 8 * 3 / 2, 1] as CFTypeRef)
    }

    func encode(_ pixelBuffer: CVPixelBuffer, presentation: CMTime, forceKeyFrame: Bool) {
        guard let session else { return }
        var flags: VTEncodeInfoFlags = []
        let properties: [CFString: Any]? = forceKeyFrame
            ? [kVTEncodeFrameOptionKey_ForceKeyFrame: true]
            : nil
        let status = VTCompressionSessionEncodeFrame(session, imageBuffer: pixelBuffer,
                                                     presentationTimeStamp: presentation,
                                                     duration: .invalid,
                                                     frameProperties: properties as CFDictionary?,
                                                     sourceFrameRefcon: nil, infoFlagsOut: &flags)
        if status != noErr {
            onOutput(.failure(NSError(domain: NSOSStatusErrorDomain, code: Int(status))))
        }
    }

    private static let outputCallback: VTCompressionOutputCallback = { refcon, _, status, _, sampleBuffer in
        guard let refcon else { return }
        let encoder = Unmanaged<ControlVideoEncoder>.fromOpaque(refcon).takeUnretainedValue()
        guard status == noErr, let sampleBuffer else {
            encoder.onOutput(.failure(NSError(domain: NSOSStatusErrorDomain, code: Int(status))))
            return
        }
        // An unconvertible sample is still an answer: dropping it silently
        // would leave the capture loop believing an encode is in flight
        // forever, and no further frame would ever be encoded.
        guard let output = ControlVideoEncoder.convert(sampleBuffer) else {
            encoder.onOutput(.failure(NSError(domain: "io.covee.control.encoder", code: -1,
                                              userInfo: [NSLocalizedDescriptionKey: "The encoder returned a frame Covee could not read."])))
            return
        }
        encoder.onOutput(.success(output))
    }

    /// CMSampleBuffer → one AVCC access unit (+ parameter sets on key frames),
    /// the form VideoToolbox on the phone decodes without reformatting.
    static func convert(_ sampleBuffer: CMSampleBuffer) -> Output? {
        guard let block = CMSampleBufferGetDataBuffer(sampleBuffer) else { return nil }
        var total = 0
        var dataPointer: UnsafeMutablePointer<Int8>?
        guard CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: nil,
                                          totalLengthOut: &total, dataPointerOut: &dataPointer) == noErr,
              let dataPointer, total > 0 else { return nil }
        let raw = Data(bytes: dataPointer, count: total)

        let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false)
        let isKeyFrame: Bool
        if let array = attachments as? [[CFString: Any]], let first = array.first,
           let notSync = first[kCMSampleAttachmentKey_NotSync] as? Bool {
            isKeyFrame = !notSync
        } else {
            isKeyFrame = true
        }

        // VideoToolbox hands back either framing: Annex-B start codes, or —
        // on some hosts, e.g. headless Macs using a virtual display — AVCC
        // length prefixes with the parameter sets only in the format
        // description. The wire is always AVCC, so a joining receiver can
        // build its format description from key frames alone.
        // Decide the framing by which parse tiles the whole buffer, not by
        // sniffing a prefix: an AVCC NAL of 256–511 bytes starts with 00 00 01
        // and looks like an Annex-B start code, and an Annex-B parse of AVCC
        // still returns one bogus unit. Length prefixes, however, only tile
        // the buffer exactly when the data really is AVCC, so that is the
        // test; an Annex-B stream falls through to the start-code parse.
        let avccUnits = splitLengthPrefixed(raw)
        let tiled = !avccUnits.isEmpty && avccUnits.reduce(0) { $0 + 4 + $1.count } == total
        let units = tiled ? avccUnits : splitAnnexB(raw)
        var accessUnit = Data(capacity: total)
        var inlineSets: Data?
        for nal in units {
            guard let firstByte = nal.first else { continue }
            let type = (firstByte >> 1) & 0x3F
            if type >= 32 && type <= 34 {  // VPS, SPS, PPS
                inlineSets = (inlineSets ?? Data()) + lengthPrefixed(nal)
                continue
            }
            accessUnit.append(lengthPrefixed(nal))
        }
        guard !accessUnit.isEmpty else { return nil }
        var parameterSets = inlineSets
        if isKeyFrame, parameterSets == nil,
           let description = CMSampleBufferGetFormatDescription(sampleBuffer) {
            parameterSets = formatDescriptionParameterSets(description)
        }
        return Output(data: accessUnit, isKeyFrame: isKeyFrame,
                      parameterSets: isKeyFrame ? parameterSets : nil)
    }

    /// NAL units from a buffer of 4-byte big-endian length prefixes, the
    /// AVCC framing VideoToolbox uses when it does not emit start codes.
    static func splitLengthPrefixed(_ data: Data) -> [Data] {
        var units: [Data] = []
        var offset = 0
        let bytes = [UInt8](data)
        while offset + 4 <= bytes.count {
            let length = Int(bytes[offset]) << 24 | Int(bytes[offset + 1]) << 16
                | Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3])
            offset += 4
            guard length > 0, offset + length <= bytes.count else { break }
            units.append(data.subdata(in: offset..<(offset + length)))
            offset += length
        }
        return units
    }

    /// VPS, SPS, PPS from the format description, length-prefixed in order:
    /// where the parameter sets live when the encoder emits AVCC.
    private static func formatDescriptionParameterSets(_ description: CMFormatDescription) -> Data? {
        var count = 0
        guard CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(description, parameterSetIndex: 0,
                                                                 parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                                                                 parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil) == noErr,
              count > 0 else { return nil }
        var sets = Data()
        for index in 0..<count {
            var pointer: UnsafePointer<UInt8>?
            var size = 0
            guard CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(description, parameterSetIndex: index,
                                                                     parameterSetPointerOut: &pointer, parameterSetSizeOut: &size,
                                                                     parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil) == noErr,
                  let pointer, size > 0 else { continue }
            sets.append(lengthPrefixed(Data(bytes: pointer, count: size)))
        }
        return sets.isEmpty ? nil : sets
    }

    private static func lengthPrefixed(_ nal: Data) -> Data {
        var out = Data(capacity: nal.count + 4)
        var length = UInt32(nal.count).bigEndian
        withUnsafeBytes(of: &length) { out.append(contentsOf: $0) }
        out.append(nal)
        return out
    }

    /// NAL units without their start codes.
    static func splitAnnexB(_ data: Data) -> [Data] {
        var units: [Data] = []
        var start: Int?
        var index = 0
        let bytes = [UInt8](data)
        while index + 2 < bytes.count {
            if bytes[index] == 0 && bytes[index + 1] == 0 &&
                (bytes[index + 2] == 1 || (index + 3 < bytes.count && bytes[index + 2] == 0 && bytes[index + 3] == 1)) {
                let codeLength = bytes[index + 2] == 1 ? 3 : 4
                if let s = start, index > s { units.append(data.subdata(in: s..<index)) }
                index += codeLength
                start = index
            } else {
                index += 1
            }
        }
        if let s = start, s < bytes.count { units.append(data.subdata(in: s..<bytes.count)) }
        return units
    }
}
#endif