import Foundation
import VideoToolbox

/// RFB Open H.264 (50). Each rectangle owns a baseline stream. The connection
/// reads rectangles serially, so decoding order also preserves CopyRect sources.
final class OpenH264Encoding: VNCFrameEncoding {
    let encodingType = VNCFrameEncodingType.openH264.rawValue
    private struct Key: Equatable {
        let x, y, width, height: UInt16
    }
    private var contexts: [(Key, VideoContext)] = []
    private var failures = 0
    private let fallback: () -> Void

    init(fallback: @escaping () -> Void) { self.fallback = fallback }

    func decodeRectangle(_ rect: VNCProtocol.Rectangle, framebuffer: VNCFramebuffer,
                         connection: NetworkConnectionReading, logger: VNCLogger) async throws {
        let length = Int(try await connection.readUInt32())
        let flags = try await connection.readUInt32()
        let key = Key(x: rect.xPosition, y: rect.yPosition, width: rect.width, height: rect.height)
        if flags & 2 != 0 { contexts.removeAll() }
        if flags & 1 != 0 { contexts.removeAll { $0.0 == key } }
        guard length > 0 else { return }
        guard length <= 16 * 1024 * 1024, rect.width > 0, rect.height > 0,
              Int(key.x) + Int(key.width) <= Int(framebuffer.size.width),
              Int(key.y) + Int(key.height) <= Int(framebuffer.size.height) else {
            throw VNCError.protocol(.invalidData)
        }
        let data = try await connection.readBuffered(length: length, minimumChunkSize: 1, maximumChunkSize: 16384)
        guard data.count == length else { throw VNCError.protocol(.invalidData) }
        let decoder: VideoContext
        if let existing = contexts.first(where: { $0.0 == key }) {
            decoder = existing.1
        } else {
            if contexts.count == 64 { contexts.removeFirst() }
            decoder = VideoContext()
            contexts.append((key, decoder))
        }
        do {
            if let image = try decoder.decode(data, width: Int(key.width), height: Int(key.height)) {
                try framebuffer.updateVideo(image, region: rect.region)
                framebuffer.recordEncoding(encodingType)
                framebuffer.didUpdate(region: rect.region)
                failures = 0
            }
        } catch {
            contexts.removeAll { $0.0 == key }
            failures += 1
            if failures == 3 {
                contexts.removeAll()
                logger.logDebug("Repeated H.264 errors, requesting conventional framebuffer updates")
                fallback()
            } else {
                logger.logDebug("Discarded invalid H.264 update, waiting for a new keyframe")
            }
        }
    }
}

private final class VideoContext {
    private var sps: Data?
    private var pps: Data?
    private var format: CMVideoFormatDescription?
    private var session: VTDecompressionSession?

    deinit { invalidate() }

    private func invalidate() {
        if let session { VTDecompressionSessionInvalidate(session) }
        session = nil
        format = nil
    }

    // Annex B start codes are either three or four bytes. Emulation-prevention
    // bytes keep them distinct from the encoded slice payload.
    private static func units(_ data: Data) throws -> [Data] {
        var result: [Data] = []
        try data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            var zeros = 0
            var start = 0
            for i in bytes.indices {
                if bytes[i] == 0 { zeros += 1; continue }
                if bytes[i] == 1 && zeros >= 2 {
                    if start > 0, i - zeros > start { result.append(Data(bytes[start..<(i - zeros)])) }
                    guard result.count < 2048 else { throw VNCError.protocol(.invalidData) }
                    start = i + 1
                }
                zeros = 0
            }
            if start > 0, start < bytes.count - zeros {
                result.append(Data(bytes[start..<(bytes.count - zeros)]))
            }
        }
        guard !result.isEmpty else { throw VNCError.protocol(.invalidData) }
        return result
    }

    func decode(_ data: Data, width: Int, height: Int) throws -> CVPixelBuffer? {
        var frame = Data()
        var last: CVPixelBuffer?
        var count = 0
        func finish() throws {
            guard !frame.isEmpty else { return }
            count += 1
            guard count <= 60 else { throw VNCError.protocol(.invalidData) }
            last = try decompress(frame, width: width, height: height)
            frame.removeAll(keepingCapacity: true)
        }
        for unit in try Self.units(data) {
            let type = unit[0] & 31
            switch type {
            case 7, 8, 9:
                try finish()
                guard unit.count <= 65535 else { throw VNCError.protocol(.invalidData) }
                if type == 7 && sps != unit { invalidate(); sps = unit }
                if type == 8 && pps != unit { invalidate(); pps = unit }
            case 1, 5:
                // first_mb_in_slice is Exp-Golomb coded. A leading 1 means
                // zero, hence a new picture even without an access delimiter.
                guard unit.count > 1 else { throw VNCError.protocol(.invalidData) }
                if unit[1] & 0x80 != 0 { try finish() }
                var size = UInt32(unit.count).bigEndian
                withUnsafeBytes(of: &size) { frame.append(contentsOf: $0) }
                frame.append(unit)
            default: continue
            }
        }
        try finish()
        return last
    }

    private func configure(width: Int, height: Int) throws {
        guard let sps, let pps else { throw VNCError.protocol(.invalidData) }
        var description: CMVideoFormatDescription?
        let status = sps.withUnsafeBytes { (a: UnsafeRawBufferPointer) in
            pps.withUnsafeBytes { (b: UnsafeRawBufferPointer) in
                CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: nil, parameterSetCount: 2,
                    parameterSetPointers: [a.bindMemory(to: UInt8.self).baseAddress!, b.bindMemory(to: UInt8.self).baseAddress!],
                    parameterSetSizes: [a.count, b.count], nalUnitHeaderLength: 4, formatDescriptionOut: &description)
            }
        }
        guard status == noErr, let description else { throw VNCError.protocol(.invalidData) }
        let dimensions = CMVideoFormatDescriptionGetDimensions(description)
        guard dimensions.width >= width, dimensions.height >= height,
              dimensions.width <= 8192, dimensions.height <= 8192,
              Int(dimensions.width) * Int(dimensions.height) <= 4096 * 2304 else {
            throw VNCError.protocol(.invalidData)
        }
        let attrs = [kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA] as CFDictionary
        guard VTDecompressionSessionCreate(allocator: nil, formatDescription: description,
                decoderSpecification: nil, imageBufferAttributes: attrs, outputCallback: nil,
                decompressionSessionOut: &session) == noErr else { throw VNCError.protocol(.invalidData) }
        format = description
    }

    private func decompress(_ data: Data, width: Int, height: Int) throws -> CVPixelBuffer {
        if session == nil { try configure(width: width, height: height) }
        var block: CMBlockBuffer?
        var sample: CMSampleBuffer?
        guard let session, let format,
              CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: data.count,
                blockAllocator: nil, customBlockSource: nil, offsetToData: 0, dataLength: data.count,
                flags: 0, blockBufferOut: &block) == noErr, let block,
              data.withUnsafeBytes({ CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: block,
                offsetIntoDestination: 0, dataLength: $0.count) }) == noErr,
              CMSampleBufferCreateReady(allocator: nil, dataBuffer: block, formatDescription: format,
                sampleCount: 1, sampleTimingEntryCount: 0, sampleTimingArray: nil,
                sampleSizeEntryCount: 1, sampleSizeArray: [data.count], sampleBufferOut: &sample) == noErr,
              let sample else { throw VNCError.protocol(.invalidData) }
        // No asynchronous or temporal processing flags. The baseline picture
        // must be available before the next rectangle can be applied.
        var decoded: CVPixelBuffer?
        let status = VTDecompressionSessionDecodeFrame(session, sampleBuffer: sample, flags: [], infoFlagsOut: nil) {
            status, _, image, _, _ in
            if status == noErr { decoded = image }
        }
        guard status == noErr, let decoded else { throw VNCError.protocol(.invalidData) }
        return decoded
    }
}
