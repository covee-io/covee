import CoreMedia
import Network
import VideoToolbox
import XCTest

/// The control pipeline's promises, checked without a screen: the newest
/// frame wins and only a receipt opens the pipe again, a stalled stream
/// resynchronizes with a key frame, the coast decays and stops, coordinates
/// stay on the display, and messages survive the framing byte for byte.
final class ControlTests: XCTestCase {
    // MARK: Frame gate

    func testNewestPendingFrameWinsAndKeyFrameIsNotReplaced() {
        let gate = ControlFrameGate()
        gate.offer(Data([1]), isKeyFrame: true, sequence: 1)
        XCTAssertEqual(gate.nextFrame(now: 0)?.sequence, 1)
        // A key frame arrives while the first is in flight…
        gate.offer(Data([2]), isKeyFrame: true, sequence: 2)
        // …then deltas. The key frame must survive them, because the receiver
        // cannot use a delta before it.
        XCTAssertFalse(gate.offer(Data([3]), isKeyFrame: false, sequence: 3))
        XCTAssertTrue(gate.offer(Data([4]), isKeyFrame: false, sequence: 4) == false)
        XCTAssertTrue(gate.acknowledge(sequence: 1, now: 0.02))
        let next = gate.nextFrame(now: 0.03)
        XCTAssertEqual(next?.sequence, 2)
        XCTAssertTrue(next?.isKeyFrame == true)
    }

    func testNewerDeltaReplacesOlderPendingDelta() {
        let gate = ControlFrameGate()
        gate.offer(Data([1]), isKeyFrame: true, sequence: 1)
        XCTAssertEqual(gate.nextFrame(now: 0)?.sequence, 1)
        gate.offer(Data([2]), isKeyFrame: false, sequence: 2)
        gate.offer(Data([3]), isKeyFrame: false, sequence: 3)
        XCTAssertTrue(gate.acknowledge(sequence: 1, now: 0.02))
        XCTAssertEqual(gate.nextFrame(now: 0.03)?.sequence, 3)
    }

    func testOnlyOneFrameInFlightUntilItsExactReceipt() {
        let gate = ControlFrameGate()
        gate.offer(Data([1]), isKeyFrame: true, sequence: 1)
        XCTAssertEqual(gate.nextFrame(now: 0)?.sequence, 1)
        gate.offer(Data([2]), isKeyFrame: false, sequence: 2)
        // No second send while a receipt is owed, no matter how fresh.
        XCTAssertNil(gate.nextFrame(now: 0.1))
        // A stale or duplicate receipt opens nothing.
        XCTAssertFalse(gate.acknowledge(sequence: 99, now: 0.11))
        XCTAssertNil(gate.nextFrame(now: 0.12))
        XCTAssertTrue(gate.acknowledge(sequence: 1, now: 0.13))
        XCTAssertFalse(gate.acknowledge(sequence: 1, now: 0.14))
        XCTAssertEqual(gate.nextFrame(now: 0.15)?.sequence, 2)
    }

    func testSilentStreamResynchronizesWithAKeyFrameOnly() {
        let gate = ControlFrameGate()
        gate.offer(Data([1]), isKeyFrame: true, sequence: 1)
        _ = gate.nextFrame(now: 0)
        gate.offer(Data([2]), isKeyFrame: false, sequence: 2)
        // Before the stall a delta still cannot overtake the missing receipt.
        XCTAssertNil(gate.nextFrame(now: 1.0))
        XCTAssertTrue(gate.wantsKeyFrame(now: 0.5))
        gate.offer(Data([3]), isKeyFrame: true, sequence: 3)
        let stalled = gate.nextFrame(now: ControlPolicy.receiptTimeoutSeconds + 0.1)
        XCTAssertEqual(stalled?.sequence, 3)
        XCTAssertTrue(stalled?.isKeyFrame == true)
    }

    func testResetForgetsTheFrameInFlight() {
        let gate = ControlFrameGate()
        gate.offer(Data([1]), isKeyFrame: true, sequence: 1)
        _ = gate.nextFrame(now: 0)
        gate.offer(Data([2]), isKeyFrame: false, sequence: 2)
        gate.reset()
        // An old receipt after a reset is stale; the next offer goes out.
        XCTAssertFalse(gate.acknowledge(sequence: 1, now: 0.5))
        gate.offer(Data([5]), isKeyFrame: true, sequence: 5)
        XCTAssertEqual(gate.nextFrame(now: 0.6)?.sequence, 5)
        XCTAssertTrue(gate.wantsKeyFrame(now: 0.1))
    }

    // MARK: Coaster

    func testCoastMovesDecayAndEndWithTheEndedPhase() {
        let coaster = ControlCoaster()
        coaster.launch(velocityX: 2, velocityY: -1, now: 0)
        XCTAssertTrue(coaster.isRunning)
        var t = 0.0
        var lastDX = Double.infinity
        var distance = 0.0
        var phases: [ControlScrollPhase] = []
        for _ in 0..<600 {
            t += 1 / ControlPolicy.coasterTickRate
            guard let output = coaster.tick(now: t) else { break }
            phases.append(output.phase)
            // Momentum keeps the lift-off direction and slows every tick.
            XCTAssertGreaterThanOrEqual(output.dx, 0)
            XCTAssertLessThanOrEqual(output.dy, 0)
            XCTAssertLessThan(output.dx, lastDX)
            lastDX = output.dx
            distance += output.dx
        }
        XCTAssertFalse(coaster.isRunning)
        XCTAssertEqual(phases.last, .ended)
        XCTAssertTrue(phases.dropLast().allSatisfy { $0 == .coast })
        // Exponential decay over five-per-second loses everything but ~e^-∞:
        // the total travel is speed / decay (2 / 5), within one tick of slop.
        XCTAssertEqual(distance, 2 / ControlPolicy.coastDecayPerSecond(), accuracy: 0.01)
    }

    func testTinyLiftDoesNotCoastAndStopCancels() {
        let coaster = ControlCoaster()
        coaster.launch(velocityX: 0.001, velocityY: 0, now: 0)
        XCTAssertFalse(coaster.isRunning)
        XCTAssertNil(coaster.tick(now: 0.02))
        coaster.launch(velocityX: 3, velocityY: 0, now: 0)
        coaster.stop()
        XCTAssertNil(coaster.tick(now: 0.02))
        XCTAssertFalse(coaster.isRunning)
    }

    func testSlowTickKeepsItsDistance() {
        // One long tick must travel about as far as many short ones: the
        // decay is integrated, not sampled.
        let slow = ControlCoaster()
        slow.launch(velocityX: 1, velocityY: 0, now: 0)
        let oneTick = slow.tick(now: 0.05)!
        let fast = ControlCoaster()
        fast.launch(velocityX: 1, velocityY: 0, now: 0)
        var many = 0.0
        for step in 1...3 { many += fast.tick(now: Double(step) * 0.05 / 3)!.dx }
        XCTAssertEqual(oneTick.dx, many, accuracy: 0.000_001)
    }

    func testLatestPositionWins() {
        let latest = ControlLatest<Int>()
        latest.offer(1)
        latest.offer(2)
        latest.offer(3)
        XCTAssertEqual(latest.take(), 3)
        XCTAssertNil(latest.take())
    }

    // MARK: Coordinates

    func testNormalizedPointMapsIntoTheDisplayAndStaysInside() {
        let display = CGRect(x: -1440, y: 0, width: 1440, height: 900)
        let middle = controlPointToScreen(x: 0.5, y: 0.5, display: display)
        XCTAssertEqual(middle.x, -720, accuracy: 0.001)
        XCTAssertEqual(middle.y, 450, accuracy: 0.001)
        let corner = controlPointToScreen(x: 1, y: 1, display: display)
        XCTAssertEqual(corner.x, display.maxX - 1)
        XCTAssertEqual(corner.y, display.maxY - 1)
        let beyond = controlPointToScreen(x: 4, y: -3, display: display)
        XCTAssertEqual(beyond.x, display.maxX - 1)
        XCTAssertEqual(beyond.y, display.minY)
    }

    func testClampOnEmptyRectLeavesThePointAlone() {
        let point = controlClamp(point: (5, 5), to: .zero)
        XCTAssertEqual(point.x, 5)
        XCTAssertEqual(point.y, 5)
    }

    // MARK: Framing

    func testFramesRoundTripAcrossPartialReads() throws {
        let first = Data("hello".utf8)
        let second = Data("world, again".utf8)
        var buffer = ControlFrame.wrap(first) + ControlFrame.wrap(second)
        // Only the first three bytes have arrived: nothing is taken, nothing
        // is lost.
        var partial = buffer.prefix(3)
        var partialBuffer = Data(partial)
        XCTAssertNil(try ControlFrame.next(buffer: &partialBuffer))
        XCTAssertEqual(partialBuffer.count, 3)
        // A header but not the payload: still waiting.
        var half = buffer.prefix(10)
        var halfBuffer = Data(half)
        XCTAssertNil(try ControlFrame.next(buffer: &halfBuffer))
        XCTAssertEqual(halfBuffer.count, 10)
        // The partial reads consumed nothing from the full buffer.
        XCTAssertEqual(try ControlFrame.next(buffer: &buffer), first)
        XCTAssertEqual(try ControlFrame.next(buffer: &buffer), second)
        XCTAssertNil(try ControlFrame.next(buffer: &buffer))
        XCTAssertTrue(buffer.isEmpty)
    }

    func testBadMagicAndOversizedFramesAreRejected() {
        var wrong = ControlFrame.wrap(Data([1]))
        wrong[0] ^= 0xFF
        XCTAssertThrowsError(try ControlFrame.next(buffer: &wrong))
        var big = Data(ControlProtocol.magic)
        var length = UInt32(ControlProtocol.maxMessageBytes + 1).littleEndian
        withUnsafeBytes(of: &length) { big.append(contentsOf: $0) }
        XCTAssertThrowsError(try ControlFrame.next(buffer: &big))
    }

    func testMessagesSurviveEncodingAndOmitEmptyFields() throws {
        let message = ControlMessage.make("videoFrame") {
            $0.seq = 7
            $0.isKeyFrame = true
            $0.data = Data([0, 1, 2, 255]).base64EncodedString()
            $0.width = 1920
            $0.height = 1080
        }
        let framed = try ControlMessage.encode(message)
        var buffer = framed
        let payload = try XCTUnwrap(ControlFrame.next(buffer: &buffer))
        let text = try XCTUnwrap(String(data: payload, encoding: .utf8))
        XCTAssertFalse(text.contains("null"), "empty fields stay off the wire")
        let decoded = try ControlMessage.decode(payload)
        XCTAssertEqual(decoded.type, "videoFrame")
        XCTAssertEqual(decoded.seq, 7)
        XCTAssertEqual(decoded.isKeyFrame, true)
        XCTAssertEqual(decoded.data, message.data)
        XCTAssertNil(decoded.kind)
    }

    func testPairingCodesRoundTripAsHex() {
        let key = Data((0..<32).map { UInt8($0 * 7 % 256) })
        XCTAssertEqual(Data(controlHex: key.controlHex), key)
        XCTAssertNil(Data(controlHex: "abc"))
        XCTAssertNil(Data(controlHex: "zz"))
    }

    // MARK: Tuning policy

    func testCaptureAndBitrateChoicesFollowTheRecoveredRules() {
        XCTAssertEqual(ControlPolicy.captureFrameRate(requested: 0), 30)
        XCTAssertEqual(ControlPolicy.captureFrameRate(requested: -4), 30)
        XCTAssertEqual(ControlPolicy.captureFrameRate(requested: 240), 60)
        XCTAssertEqual(ControlPolicy.captureQueueDepth(frameRate: 30), 31)
        let rates = ControlPolicy.bitrate(width: 1920, height: 1080, frameRate: 30)
        XCTAssertEqual(rates.burstBytesPerSecond, rates.average / 8 * 3 / 2)
        // Late receipts ease off, quick ones climb, and neither escapes its
        // floor or ceiling.
        XCTAssertEqual(ControlPolicy.adaptBitrate(current: 8_000_000, averageReceiptMilliseconds: 120, ceiling: 20_000_000), 6_000_000)
        XCTAssertEqual(ControlPolicy.adaptBitrate(current: 1_100_000, averageReceiptMilliseconds: 120, ceiling: 20_000_000), 1_000_000)
        XCTAssertEqual(ControlPolicy.adaptBitrate(current: 8_000_000, averageReceiptMilliseconds: 10, ceiling: 8_500_000), 8_500_000)
        XCTAssertEqual(ControlPolicy.adaptBitrate(current: 8_000_000, averageReceiptMilliseconds: 50, ceiling: 20_000_000), 8_000_000)
    }

    func testAnnexBSplitsBothStartCodeLengths() {
        // VPS, SPS, PPS then slice data: a four-byte start code, then a
        // three-byte one, with 00 00 bytes inside a payload not mistaken for
        // a start code on their own.
        let vps: [UInt8] = [0x40, 0x01, 0x0C]
        let sps: [UInt8] = [0x42, 0x01, 0x01, 0x00, 0x00, 0x1F]
        let slice: [UInt8] = [0x26, 0x01, 0xAF, 0x00, 0x00, 0x03, 0x01]
        var stream: [UInt8] = [0, 0, 0, 1]
        stream += vps
        stream += [0, 0, 1]
        stream += sps
        stream += [0, 0, 0, 1]
        stream += slice
        let units = ControlVideoEncoder.splitAnnexB(Data(stream))
        XCTAssertEqual(units, [Data(vps), Data(sps), Data(slice)])
    }

    /// The encoder's two framings. On a headless Mac's virtual display the
    /// hardware encoder hands back AVCC length prefixes with the parameter
    /// sets only in the format description; reading that as Annex-B found no
    /// NALs, dropped the frame without an answer, and the stream never began.
    func testLengthPrefixedSplitsAVCCUnits() {
        let vps: [UInt8] = [0x40, 0x01, 0x0C]
        let sps: [UInt8] = [0x42, 0x01, 0x01, 0x00, 0x00, 0x1F]
        let slice: [UInt8] = [0x26, 0x01, 0xAF, 0x00, 0x00, 0x03, 0x01]
        var stream: [UInt8] = []
        for unit in [vps, sps, slice] {
            stream += [0, 0, 0, UInt8(unit.count)]
            stream += unit
        }
        XCTAssertEqual(ControlVideoEncoder.splitLengthPrefixed(Data(stream)),
                       [Data(vps), Data(sps), Data(slice)])
        // A length that runs past the buffer ends the parse, not the app.
        XCTAssertEqual(ControlVideoEncoder.splitLengthPrefixed(Data([0, 0, 0, 9, 0x26])), [])
    }

    /// An AVCC key frame converts to the wire form: slice data length-prefixed
    /// and the VPS/SPS/PPS pulled from the format description. Real parameter
    /// sets come from encoding one frame — fabricated ones CoreMedia rejects.
    func testAVCCKeyFrameConvertsWithParameterSetsFromTheFormat() throws {
        let description = try makeRealFormatDescription()
        let expected = try parameterSetNALs(from: description)
        let slice: [UInt8] = [0x26, 0x01, 0xAF, 0x09, 0x20, 0x40]
        let raw: [UInt8] = [0, 0, 0, UInt8(slice.count)] + slice
        let sample = try makeSample(raw: Data(raw), format: description, keyFrame: true)
        let output = try XCTUnwrap(ControlVideoEncoder.convert(sample))
        XCTAssertTrue(output.isKeyFrame)
        XCTAssertEqual(output.data, Data([0, 0, 0, UInt8(slice.count)] + slice))
        let sets = try XCTUnwrap(output.parameterSets)
        XCTAssertEqual(ControlVideoEncoder.splitLengthPrefixed(sets), expected)
    }

    /// Annex-B input still converts to the same wire form it always did.
    func testAnnexBKeyFrameStillConverts() throws {
        let vps: [UInt8] = [0x40, 0x01, 0x0C]
        let sps: [UInt8] = [0x42, 0x01, 0x01, 0x00, 0x00, 0x1F]
        let pps: [UInt8] = [0x44, 0x01, 0xC1]
        let slice: [UInt8] = [0x26, 0x01, 0xAF, 0x00, 0x00, 0x03, 0x01]
        let raw: [UInt8] = [0, 0, 0, 1] + vps + [0, 0, 1] + sps + [0, 0, 0, 1] + pps + [0, 0, 0, 1] + slice
        let sample = try makeSample(raw: Data(raw), format: nil, keyFrame: true)
        let output = try XCTUnwrap(ControlVideoEncoder.convert(sample))
        XCTAssertTrue(output.isKeyFrame)
        XCTAssertEqual(output.data, Data([0, 0, 0, UInt8(slice.count)] + slice))
        XCTAssertEqual(ControlVideoEncoder.splitLengthPrefixed(try XCTUnwrap(output.parameterSets)),
                       [Data(vps), Data(sps), Data(pps)])
    }

    /// A 256–511 byte AVCC slice begins 00 00 01 — exactly an Annex-B start
    /// code. The converter must read it as AVCC (it tiles the buffer), not
    /// mis-split it into one bogus Annex-B unit; otherwise small key frames
    /// are malformed and the receiver never decodes.
    func testAVCCSliceThatLooksLikeAStartCodeStillConverts() throws {
        let description = try makeRealFormatDescription()
        // NAL body 298 bytes → AVCC length prefix 00 00 01 2A.
        var body: [UInt8] = [0x26, 0x01]  // IDR slice header
        body += [UInt8](repeating: 0x55, count: 296)
        let length = body.count
        let raw: [UInt8] = [0, 0, UInt8(length >> 8), UInt8(length & 0xFF)] + body
        XCTAssertEqual(Array(raw.prefix(3)), [0, 0, 1]) // the ambiguity
        let sample = try makeSample(raw: Data(raw), format: description, keyFrame: true)
        let output = try XCTUnwrap(ControlVideoEncoder.convert(sample))
        XCTAssertTrue(output.isKeyFrame)
        XCTAssertEqual(output.data, Data(raw)) // one intact AVCC slice
        XCTAssertNotNil(output.parameterSets)
    }
    /// Encodes one frame to obtain a genuine HEVC format description whose
    /// VPS/SPS/PPS CoreMedia accepts. The encoder is healthy on every host;
    /// this only borrows its parameter sets, not its framing.
    private func makeRealFormatDescription() throws -> CMFormatDescription {
        let box = FormatBox()
        var session: VTCompressionSession?
        let spec: [CFString: Any] = [kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: true]
        XCTAssertEqual(VTCompressionSessionCreate(allocator: kCFAllocatorDefault, width: 64, height: 64,
                                                  codecType: kCMVideoCodecType_HEVC,
                                                  encoderSpecification: spec as CFDictionary,
                                                  imageBufferAttributes: nil, compressedDataAllocator: nil,
                                                  outputCallback: { refcon, _, status, _, sample in
            guard let refcon else { return }
            let box = Unmanaged<FormatBox>.fromOpaque(refcon).takeUnretainedValue()
            if status == noErr, let sample { box.format = CMSampleBufferGetFormatDescription(sample) }
            box.done.signal()
        }, refcon: Unmanaged.passUnretained(box).toOpaque(), compressionSessionOut: &session), noErr)
        let compression = try XCTUnwrap(session)
        VTSessionSetProperty(compression, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTCompressionSessionPrepareToEncodeFrames(compression)
        var pixel: CVPixelBuffer?
        XCTAssertEqual(CVPixelBufferCreate(kCFAllocatorDefault, 64, 64, kCVPixelFormatType_32BGRA, nil, &pixel), noErr)
        let buffer = try XCTUnwrap(pixel)
        XCTAssertEqual(VTCompressionSessionEncodeFrame(compression, imageBuffer: buffer,
                                                       presentationTimeStamp: .zero, duration: .invalid,
                                                       frameProperties: [kVTEncodeFrameOptionKey_ForceKeyFrame: true] as CFDictionary,
                                                       sourceFrameRefcon: nil, infoFlagsOut: nil), noErr)
        XCTAssertEqual(box.done.wait(timeout: .now() + 8), .success, "encoder produced no format description")
        VTCompressionSessionInvalidate(compression)
        return try XCTUnwrap(box.format)
    }

    /// Carries the one encoded frame's format description out of the
    /// C callback; lives until the wait returns.
    private final class FormatBox: @unchecked Sendable {
        var format: CMFormatDescription?
        let done = DispatchSemaphore(value: 0)
    }

    /// The format description's VPS/SPS/PPS as raw NAL units, in order.
    private func parameterSetNALs(from description: CMFormatDescription) throws -> [Data] {
        var count = 0
        XCTAssertEqual(CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(description, parameterSetIndex: 0,
                                                                          parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                                                                          parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil), noErr)
        XCTAssertGreaterThanOrEqual(count, 3)
        var units: [Data] = []
        for index in 0..<count {
            var pointer: UnsafePointer<UInt8>?
            var size = 0
            XCTAssertEqual(CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(description, parameterSetIndex: index,
                                                                              parameterSetPointerOut: &pointer, parameterSetSizeOut: &size,
                                                                              parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil), noErr)
            let start = try XCTUnwrap(pointer)
            units.append(Data(bytes: start, count: size))
        }
        return units
    }

    /// Builds a CMSampleBuffer exactly as VideoToolbox delivers one: a block
    /// buffer of NAL bytes plus an HEVC format description.
    private func makeSample(raw: Data, format: CMFormatDescription?, keyFrame: Bool) throws -> CMSampleBuffer {
        var block: CMBlockBuffer?
        XCTAssertEqual(CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil,
                                                          blockLength: raw.count, blockAllocator: kCFAllocatorDefault,
                                                          customBlockSource: nil, offsetToData: 0,
                                                          dataLength: raw.count, flags: 0, blockBufferOut: &block), noErr)
        let unwrappedBlock = try XCTUnwrap(block)
        XCTAssertEqual(raw.withUnsafeBytes { bytes in
            CMBlockBufferReplaceDataBytes(with: bytes.baseAddress!, blockBuffer: unwrappedBlock,
                                          offsetIntoDestination: 0, dataLength: raw.count)
        }, noErr)
        var sample: CMSampleBuffer?
        var size = raw.count
        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
        XCTAssertEqual(CMSampleBufferCreate(allocator: kCFAllocatorDefault, dataBuffer: unwrappedBlock,
                                            dataReady: true, makeDataReadyCallback: nil, refcon: nil,
                                            formatDescription: format, sampleCount: 1,
                                            sampleTimingEntryCount: 1, sampleTimingArray: &timing,
                                            sampleSizeEntryCount: 1, sampleSizeArray: &size,
                                            sampleBufferOut: &sample), noErr)
        let wrapper = try XCTUnwrap(sample)
        if !keyFrame, let array = CMSampleBufferGetSampleAttachmentsArray(wrapper, createIfNecessary: true),
           CFArrayGetCount(array) > 0 {
            let first = unsafeBitCast(CFArrayGetValueAtIndex(array, 0), to: CFMutableDictionary.self)
            CFDictionarySetValue(first, Unmanaged.passUnretained(kCMSampleAttachmentKey_NotSync).toOpaque(),
                                 Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
        }
        return wrapper
    }

    func testNamedKeyCodesAreTheSameOnBothEnds() {
        XCTAssertEqual(ControlNamedKeyCodes.code(for: "esc"), 53)
        XCTAssertEqual(ControlNamedKeyCodes.code(for: "left"), 123)
        XCTAssertNil(ControlNamedKeyCodes.code(for: "not-a-key"))
    }

    // MARK: App fit

    func testFitCanvasKeepsAspectAndEvenPixels() {
        // A Retina terminal window: 900×600 points at 2× stays 1800×1200.
        XCTAssertEqual(ControlPolicy.fitCanvasSize(window: CGSize(width: 900, height: 600), captureScale: 2),
                       CGSize(width: 1800, height: 1200))
        // Aspect survives the cap: a 3:2 window stays 3:2 and both sides even.
        let capped = ControlPolicy.fitCanvasSize(window: CGSize(width: 2000, height: 1500), captureScale: 2)
        XCTAssertLessThanOrEqual(capped.width, 2560)
        XCTAssertLessThanOrEqual(capped.height, 1600)
        XCTAssertEqual(Int(capped.width) % 2, 0)
        XCTAssertEqual(Int(capped.height) % 2, 0)
        XCTAssertEqual(capped.width / capped.height, 4 / 3, accuracy: 0.01)
        // A tiny window still encodes (the encoder needs at least 2×2).
        let tiny = ControlPolicy.fitCanvasSize(window: CGSize(width: 1, height: 1), captureScale: 1)
        XCTAssertGreaterThanOrEqual(tiny.width, 2)
        XCTAssertGreaterThanOrEqual(tiny.height, 2)
        // An unknown scale is treated as 1× rather than shrinking the window.
        XCTAssertEqual(ControlPolicy.fitCanvasSize(window: CGSize(width: 800, height: 500), captureScale: 0),
                       CGSize(width: 800, height: 500))
    }

    func testFitPreferenceSurvivesTheFraming() throws {
        var buffer = try ControlMessage.encode(ControlMessage.make("setDisplayFit") { $0.fit = true })
        let on = try ControlMessage.decode(ControlFrame.next(buffer: &buffer)!)
        XCTAssertEqual(on.type, "setDisplayFit")
        XCTAssertEqual(on.fit, true)
        var back = try ControlMessage.encode(ControlMessage.make("setFit") {
            $0.fit = false
            $0.name = "Terminal — ssh"
        })
        let off = try ControlMessage.decode(ControlFrame.next(buffer: &back)!)
        XCTAssertEqual(off.fit, false)
        XCTAssertEqual(off.name, "Terminal — ssh")
    }

    // MARK: Session admission

    /// A controller is dropped on silence, not on a TCP error that a dead
    /// radio may never deliver. Three missed pings is the boundary.
    func testControllerSilenceIsMeasuredInMissedHeartbeats() {
        let limit = ControlPolicy.controllerSilenceSeconds
        XCTAssertGreaterThanOrEqual(limit, ControlPolicy.heartbeatSeconds * 3)
        XCTAssertFalse(ControlPolicy.controllerIsSilent(seconds: ControlPolicy.heartbeatSeconds))
        // Two missed pings must not be enough to end a live session.
        XCTAssertFalse(ControlPolicy.controllerIsSilent(seconds: limit - 0.001))
        XCTAssertTrue(ControlPolicy.controllerIsSilent(seconds: limit))
        XCTAssertTrue(ControlPolicy.controllerIsSilent(seconds: limit * 10))
        // An unpaired connection gets longer than a working session needs —
        // a user name and password take real time to type — and waiting for
        // a decision at the Mac lasts longer still.
        XCTAssertGreaterThan(ControlPolicy.pairingTimeoutSeconds, limit)
        XCTAssertGreaterThan(ControlPolicy.pairingTimeoutSeconds, ControlPolicy.heartbeatSeconds * 3)
        XCTAssertGreaterThan(ControlPolicy.pairingRequestSeconds, ControlPolicy.pairingTimeoutSeconds)
    }

    /// The fields that decide admission survive the framing, and an absent
    /// flag stays absent — an old peer's message must not read as a claim.
    func testAdmissionFlagsSurviveTheFraming() throws {
        let key = String(repeating: "ab", count: ControlProtocol.pairingLength)
        func roundTrip(_ message: ControlMessage) throws -> ControlMessage {
            var buffer = try ControlMessage.encode(message)
            return try ControlMessage.decode(ControlFrame.next(buffer: &buffer)!)
        }

        let hello = try roundTrip(ControlMessage.make("hello") {
            $0.busy = true
            $0.name = "Studio"
        })
        XCTAssertEqual(hello.busy, true)
        XCTAssertEqual(hello.name, "Studio")

        let ask = try roundTrip(ControlMessage.make("requestPairing") {
            $0.name = "Studio iPhone"
            $0.takeOver = true
        })
        XCTAssertEqual(ask.type, "requestPairing")
        XCTAssertEqual(ask.name, "Studio iPhone")
        XCTAssertEqual(ask.takeOver, true)

        let approved = try roundTrip(ControlMessage.make("pairingApproved") { $0.key = key })
        XCTAssertEqual(approved.type, "pairingApproved")
        XCTAssertEqual(approved.key, key)
        XCTAssertEqual(Data(controlHex: approved.key!)?.count, ControlProtocol.pairingLength)

        let takeover = try roundTrip(ControlMessage.make("session") {
            $0.key = key
            $0.takeOver = true
        })
        XCTAssertEqual(takeover.takeOver, true)
        XCTAssertEqual(Data(controlHex: takeover.key!)?.count, ControlProtocol.pairingLength)

        let busy = try roundTrip(ControlMessage.make("notice") {
            $0.notice = "Already controlled."
            $0.sessionBusy = true
        })
        XCTAssertEqual(busy.sessionBusy, true)
        XCTAssertNil(busy.takenOver)

        let lost = try roundTrip(ControlMessage.make("notice") {
            $0.notice = "Another device took over."
            $0.takenOver = true
        })
        XCTAssertEqual(lost.takenOver, true)
        XCTAssertNil(lost.authFailed)

        // A plain session from an older build carries no admission claim.
        var plain = try ControlMessage.encode(ControlMessage.make("session") { $0.key = key })
        let decodedPlain = try ControlMessage.decode(ControlFrame.next(buffer: &plain)!)
        XCTAssertNil(decodedPlain.takeOver)
        XCTAssertNil(decodedPlain.sessionBusy)
        XCTAssertNil(decodedPlain.busy)
        XCTAssertNil(decodedPlain.takenOver)
    }

    /// Pairing from away rides the same framing: the Mac advertises that it
    /// checks account passwords, and the phone's reply crosses byte for byte.
    /// An older build's hello carries neither claim.
    func testSignInSurvivesTheFraming() throws {
        func roundTrip(_ message: ControlMessage) throws -> ControlMessage {
            var buffer = try ControlMessage.encode(message)
            return try ControlMessage.decode(ControlFrame.next(buffer: &buffer)!)
        }

        let hello = try roundTrip(ControlMessage.make("hello") { $0.passwordAuthAvailable = true })
        XCTAssertEqual(hello.passwordAuthAvailable, true)

        let signIn = try roundTrip(ControlMessage.make("signIn") {
            $0.user = "studio"
            $0.password = "not-a-real-password"
        })
        XCTAssertEqual(signIn.type, "signIn")
        XCTAssertEqual(signIn.user, "studio")
        XCTAssertEqual(signIn.password, "not-a-real-password")
        XCTAssertNil(signIn.key)

        let oldHello = try roundTrip(ControlMessage.make("hello"))
        XCTAssertNil(oldHello.passwordAuthAvailable)
        XCTAssertNil(oldHello.user)
        XCTAssertNil(oldHello.password)
    }

    /// Guessing a password must cost time: every rejection answers after a
    /// beat, a typo locks nothing, and the third failure in a row turns the
    /// attempts after it away.
    func testRepeatedSignInFailuresLockTheNextAttempts() {
        let first = ControlPolicy.signInPunishment(failures: 1)
        let second = ControlPolicy.signInPunishment(failures: 2)
        let third = ControlPolicy.signInPunishment(failures: 3)
        XCTAssertGreaterThan(first.answerDelay, 0)
        XCTAssertEqual(first.lockout, 0)
        XCTAssertEqual(second.lockout, 0)
        XCTAssertGreaterThan(third.lockout, 0)
    }

    /// Receiving bytes resets the silence clock. This is the line the
    /// dead-radio recovery depends on: without it a live phone that simply
    /// hasn't been steered looks idle and the Mac drops it.
    func testReceivingBytesResetsSilenceClock() {
        let ready = expectation(description: "listener ready")
        let gotPing = expectation(description: "client received a ping")
        let listener = try! NWListener(using: .tcp)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.fulfill() }
        }
        listener.newConnectionHandler = { connection in
            let wire = ControlWire(connection)
            wire.start()
            // Hold the connection open past the silence gap, then speak, so
            // a reset that never happened would show as aged.
            DispatchQueue.global().asyncAfter(deadline: .now() + 1.2) {
                wire.send(ControlMessage.make("ping"))
            }
        }
        listener.start(queue: .global())
        wait(for: [ready], timeout: 5)
        let client = ControlWire(NWConnection(host: "127.0.0.1", port: listener.port!,
                                              using: NWParameters(tls: nil, tcp: ControlWire.tunedTCP())))
        client.onMessage = { _ in gotPing.fulfill() }
        client.start()
        wait(for: [gotPing], timeout: 5)
        // Bytes just arrived even though the socket sat idle over a second.
        XCTAssertLessThan(client.secondsSinceRead, 1)
        client.close()
        listener.cancel()
    }

    // MARK: Wire

    /// Messages cross a real TCP connection in order, including payloads
    /// larger than one receive chunk, and both sides agree on the framing.
    func testWireDeliversEveryMessageInOrder() {
        let ready = expectation(description: "listener ready")
        let receivedAll = expectation(description: "all messages received")
        let listener = try! NWListener(using: .tcp)
        let collected = OrderedBox()
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.fulfill() }
        }
        var serverWire: ControlWire?
        listener.newConnectionHandler = { connection in
            let wire = ControlWire(connection)
            wire.onMessage = { message in
                collected.append(message.seq ?? 0)
                if collected.count == 50 { receivedAll.fulfill() }
            }
            wire.start()
            serverWire = wire
        }
        listener.start(queue: .global())
        wait(for: [ready], timeout: 5)
        let client = ControlWire(NWConnection(host: "127.0.0.1", port: listener.port!,
                                              using: NWParameters(tls: nil, tcp: ControlWire.tunedTCP())))
        client.start()
        for index in 1...50 {
            client.send(ControlMessage.make("input") {
                $0.seq = UInt64(index)
                // The last one carries a payload bigger than one read chunk.
                $0.text = index == 50 ? String(repeating: "x", count: 600_000) : "tap"
            })
        }
        wait(for: [receivedAll], timeout: 10)
        XCTAssertEqual(collected.values, Array(1...50).map(UInt64.init))
        client.close()
        serverWire?.close()
        listener.cancel()
    }

    // MARK: Waiting connections

    /// A late arrival must not take the place of a phone already asking for
    /// an Allow tap: the tap belongs to the asker, whatever knocks after it.
    @MainActor func testLateArrivalCannotStealTheAllowTap() {
        var clock: TimeInterval = 0
        let admission = ControlAdmission(now: { clock })
        let phone = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        let probe = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        admission.add(phone)
        admission.receivedRequest(from: phone, name: "Studio iPhone")
        clock += 64 // a loopback scanner arriving mid-request
        admission.add(probe)
        XCTAssertTrue(admission.owns(phone))
        XCTAssertTrue(admission.requester === phone)
        XCTAssertEqual(admission.requestName, "Studio iPhone")
        phone.close()
        probe.close()
    }

    /// A sign-in being checked by the directory keeps its own connection:
    /// a probe arriving during the check cannot void the answer's recipient.
    @MainActor func testSignInKeepsItsConnectionThroughALaterArrival() {
        var clock: TimeInterval = 0
        let admission = ControlAdmission(now: { clock })
        let phone = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        admission.add(phone)
        clock += 119 // the directory check outlasts the plain window
        admission.keepAlive(phone)
        admission.add(ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp)))
        admission.expireStale()
        XCTAssertTrue(admission.owns(phone))
        phone.close()
    }

    /// The banner clears when the asking phone leaves before anyone answers.
    @MainActor func testBannerFollowsTheAsker() {
        let admission = ControlAdmission(now: { 0 })
        let phone = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        admission.add(phone)
        admission.receivedRequest(from: phone, name: "iPhone")
        XCTAssertEqual(admission.requestName, "iPhone")
        admission.remove(phone)
        XCTAssertNil(admission.requestName)
        XCTAssertNil(admission.requester)
        phone.close()
    }

    /// An asking phone keeps its longer window; a connection that only said
    /// hello is turned away after its minute, banner and place alike.
    @MainActor func testEachConnectionKeepsItsOwnWindow() {
        var clock: TimeInterval = 0
        let admission = ControlAdmission(now: { clock })
        let asker = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        let quiet = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        admission.add(asker)
        admission.receivedRequest(from: asker, name: "iPhone")
        admission.add(quiet)
        clock += ControlPolicy.pairingTimeoutSeconds + 1
        admission.expireStale()
        XCTAssertTrue(admission.owns(asker))
        XCTAssertFalse(admission.owns(quiet))
        XCTAssertEqual(admission.requestName, "iPhone")
        clock += ControlPolicy.pairingRequestSeconds + 1
        admission.expireStale()
        XCTAssertFalse(admission.owns(asker))
        XCTAssertNil(admission.requestName)
        asker.close()
        quiet.close()
    }

    /// Capacity turns away the oldest idle knock first, never the phone
    /// waiting for a decision at the Mac.
    @MainActor func testCapacityEvictsIdleKnocksBeforeTheAsker() {
        let admission = ControlAdmission(now: { 0 })
        let asker = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
        admission.add(asker)
        admission.receivedRequest(from: asker, name: "iPhone")
        var extras: [ControlWire] = []
        for _ in 0..<(ControlAdmission.maxWaiting + 2) {
            let wire = ControlWire(NWConnection(host: "127.0.0.1", port: 48730, using: .tcp))
            extras.append(wire)
            admission.add(wire)
        }
        XCTAssertTrue(admission.owns(asker))
        XCTAssertTrue(admission.requester === asker)
        asker.close()
        extras.forEach { $0.close() }
    }

    // MARK: Ended connections

    /// A peer's FIN must end the wire (and release the socket) once its last
    /// frame is delivered; a half-closed connection cannot carry a session.
    func testPeerEndOfStreamClosesTheWireAfterItsLastMessage() {
        let ready = expectation(description: "listener ready")
        let gotMessage = expectation(description: "last message delivered")
        let closedNotice = expectation(description: "wire reported the close")
        let listener = try! NWListener(using: .tcp)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.fulfill() }
        }
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            let payload = try! ControlMessage.encode(ControlMessage.make("ping"))
            // The frame, then the FIN: delivery first, then the peer's end.
            connection.send(content: payload, completion: .contentProcessed { _ in
                connection.send(content: nil, contentContext: .finalMessage,
                                isComplete: true, completion: .contentProcessed { _ in })
            })
        }
        listener.start(queue: .global())
        wait(for: [ready], timeout: 5)
        let client = ControlWire(NWConnection(host: "127.0.0.1", port: listener.port!,
                                              using: NWParameters(tls: nil, tcp: ControlWire.tunedTCP())))
        client.onMessage = { message in
            if message.type == "ping" { gotMessage.fulfill() }
        }
        client.onClosed = { _ in closedNotice.fulfill() }
        client.start()
        wait(for: [gotMessage, closedNotice], timeout: 5, enforceOrder: true)
        listener.cancel()
    }
    private final class OrderedBox: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [UInt64] = []
        func append(_ value: UInt64) { lock.lock(); items.append(value); lock.unlock() }
        var values: [UInt64] { lock.lock(); defer { lock.unlock() }; return items }
        var count: Int { lock.lock(); defer { lock.unlock() }; return items.count }
    }
}