import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// Studio-lit photorealistic hardware artwork for Covee's smoked-glass device cards.
/// Loads crisp transparent PNG cutouts from Assets.xcassets, with an SF Symbol fallback
/// when rendered outside the app bundle.
struct DeviceArtworkView: View {
    let kind: DeviceKind
    var online: Bool = true

    private var assetName: String {
        switch kind {
        case .macBook: return "HardwareMacBook"
        case .macStudio: return "HardwareMacStudio"
        case .macMini: return "HardwareMacMini"
        case .iMac: return "HardwareIMac"
        case .macPro, .server, .workstation: return "HardwareServer"
        case .iPhone: return "HardwareIPhone"
        case .iPad: return "HardwareIPad"
        }
    }

    var body: some View {
        hardwareImage
            .saturation(online ? 1 : 0.25)
            .opacity(online ? 1 : 0.62)
            .shadow(color: .black.opacity(online ? 0.38 : 0.18), radius: 14, y: 10)
            .accessibilityHidden(true)
    }

    @ViewBuilder private var hardwareImage: some View {
        #if os(macOS)
        if let nsImage = NSImage(named: assetName) {
            Image(nsImage: nsImage)
                .resizable()
                .interpolation(.high)
                .scaledToFit()
        } else {
            fallbackSymbol
        }
        #else
        if let uiImage = UIImage(named: assetName) {
            Image(uiImage: uiImage)
                .resizable()
                .interpolation(.high)
                .scaledToFit()
        } else {
            fallbackSymbol
        }
        #endif
    }

    private var fallbackSymbol: some View {
        Image(systemName: kind.symbol)
            .resizable()
            .scaledToFit()
            .symbolRenderingMode(.hierarchical)
            .foregroundStyle(.white.opacity(0.8))
            .padding(14)
    }
}
