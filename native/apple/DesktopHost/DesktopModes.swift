import CoreGraphics
import Foundation

/// Logical display modes and encoded pixels have different sizes on Retina.
struct DesktopMode: Equatable {
    let id: Int32
    let width: Int
    let height: Int
    let retina: Bool
    let refresh: Double

    static func closest(to request: CGSize, original: Self, in modes: [Self]) -> Self? {
        // Reserve some of the requested pixels for text antialiasing. Avoid
        // switching to low-resolution duplicates of a HiDPI display mode.
        let target = max(1024, request.width * 0.75)
        let ratio = request.width / max(1, request.height)
        func score(_ mode: Self) -> Double {
            abs(log(Double(mode.width) / target))
                + abs(log(Double(mode.width) / Double(mode.height) / ratio))
                + min(0.1, abs(original.refresh - mode.refresh) / 1000)
        }
        return modes.filter {
            $0.width >= 1024 && $0.height >= 600 && $0.retina == original.retina &&
            ($0.refresh == 0 || $0.refresh >= min(50, original.refresh))
        }.min { score($0) < score($1) }
    }
}

@MainActor
final class DesktopModes {
    private let original: DesktopMode
    private let initialPixels: CGSize
    private let choices: [DesktopMode]
    private let current: () -> Int32?
    private let apply: (Int32) -> Bool
    private var installed: Int32?

    init(original: DesktopMode, pixels: CGSize, choices: [DesktopMode],
         current: @escaping () -> Int32?, apply: @escaping (Int32) -> Bool) {
        self.original = original
        initialPixels = pixels
        self.choices = choices
        self.current = current
        self.apply = apply
    }

    convenience init?(display: CGDirectDisplayID, pixels: CGSize) {
        guard CGDisplayIsInMirrorSet(display) == 0,
              let original = CGDisplayCopyDisplayMode(display),
              let modes = CGDisplayCopyAllDisplayModes(display, nil) as? [CGDisplayMode] else { return nil }
        func describe(_ mode: CGDisplayMode) -> DesktopMode {
            DesktopMode(id: mode.ioDisplayModeID, width: mode.width, height: mode.height,
                        retina: mode.pixelWidth > mode.width, refresh: mode.refreshRate)
        }
        let candidates = modes.filter { $0.isUsableForDesktopGUI() }
        self.init(original: describe(original), pixels: pixels, choices: candidates.map(describe), current: {
            CGDisplayCopyDisplayMode(display)?.ioDisplayModeID
        }, apply: { id in
            guard let mode = ([original] + candidates).first(where: { $0.ioDisplayModeID == id }) else { return false }
            return CGDisplaySetDisplayMode(display, mode, nil) == .success
        })
    }

    func resize(_ request: CGSize) -> CGSize? {
        guard current() == (installed ?? original.id) else { return nil }
        if request == initialPixels { return restore() ? initialPixels : nil }
        guard (800...2304).contains(request.width), (600...2304).contains(request.height),
              let selected = DesktopMode.closest(to: request, original: original, in: choices) else { return nil }
        if selected.id == original.id { return restore() ? initialPixels : nil }
        let factor = min(2304 / CGFloat(max(selected.width, selected.height)), selected.retina ? 2 : 1,
                         max(1, request.width / CGFloat(selected.width)))
        let pixels = CGSize(width: Int(CGFloat(selected.width) * factor / 2) * 2,
                            height: Int(CGFloat(selected.height) * factor / 2) * 2)
        guard pixels != initialPixels, selected.id == installed || apply(selected.id) else { return nil }
        installed = selected.id
        return pixels
    }

    /// A local display change during sharing wins over automatic restoration.
    func restore() -> Bool {
        guard let installed else { return true }
        guard current() == installed else { return true }
        guard apply(original.id) else { return false }
        self.installed = nil
        return true
    }
}
