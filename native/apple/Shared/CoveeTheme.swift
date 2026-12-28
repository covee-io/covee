import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

// MARK: - Selectable Atmospheric Wallpapers

enum CoveeWallpaper: String, CaseIterable, Identifiable {
    case dusk = "dusk"
    case bay = "bay"
    case dawn = "dawn"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .dusk: return "Sunset Dusk"
        case .bay: return "Covee Bay"
        case .dawn: return "Alpine Dawn"
        }
    }

    var assetName: String {
        switch self {
        case .dusk: return "BackdropDusk"
        case .bay: return "BackdropBay"
        case .dawn: return "BackdropDawn"
        }
    }

    var colorScheme: ColorScheme {
        switch self {
        case .dusk, .bay: return .dark
        case .dawn: return .light
        }
    }

    var swatchColors: [Color] {
        switch self {
        case .dusk:
            return [Color(red: 0.20, green: 0.14, blue: 0.29), Color(red: 0.78, green: 0.49, blue: 0.47), Color(red: 0.94, green: 0.75, blue: 0.56)]
        case .bay:
            return [Color(red: 0.05, green: 0.09, blue: 0.22), Color(red: 0.14, green: 0.38, blue: 0.80), Color(red: 0.22, green: 0.78, blue: 0.86)]
        case .dawn:
            return [Color(red: 0.78, green: 0.88, blue: 0.96), Color(red: 0.95, green: 0.93, blue: 0.90), Color(red: 0.62, green: 0.72, blue: 0.82)]
        }
    }

    /// Subtle smoked-glass base tint harmonized with each atmospheric backdrop.
    var cardFill: Color {
        switch self {
        case .dusk: return Color(red: 0.10, green: 0.07, blue: 0.14).opacity(0.30)
        case .bay:  return Color(red: 0.05, green: 0.09, blue: 0.18).opacity(0.34)
        case .dawn: return Color.white.opacity(0.56)
        }
    }

    var panelFill: Color {
        switch self {
        case .dusk: return Color(red: 0.09, green: 0.06, blue: 0.13).opacity(0.38)
        case .bay:  return Color(red: 0.05, green: 0.09, blue: 0.18).opacity(0.42)
        case .dawn: return Color.white.opacity(0.64)
        }
    }

    var borderColors: [Color] {
        switch self {
        case .dusk, .bay:
            return [.white.opacity(0.30), .white.opacity(0.12), .white.opacity(0.22)]
        case .dawn:
            return [.white.opacity(0.92), .white.opacity(0.45), .white.opacity(0.75)]
        }
    }
}

// MARK: - Covee Color Tokens (Backward-compatible with Remote/ & ScreenShare/ views)

extension Color {
    static let coveeAqua = Color(red: 0.133, green: 0.765, blue: 0.839)     // #22C3D6
    static let coveeBlue = Color(red: 0.145, green: 0.388, blue: 0.922)     // #2563EB
    static let coveeCobalt = Color(red: 0.165, green: 0.247, blue: 0.788)   // #2A3FC9
    static let coveeMint = Color(red: 0.45, green: 0.89, blue: 0.68)        // crisp live status green

    /// Light oklch(54.6% 0.215 263), dark oklch(70.5% 0.155 264) — --color-accent.
    static let coveeAccent = coveeColor(light: (0.148111, 0.387774, 0.920977),
                                        dark: (0.430331, 0.682372, 1.0))
    /// Light oklch(48% 0.2 264), dark oklch(76% 0.13 264) — --color-accent-2.
    static let coveeAccent2 = coveeColor(light: (0.120824, 0.310876, 0.799438),
                                         dark: (0.528164, 0.727397, 1.0))
    /// Light oklch(46% 0.1 165), dark oklch(82% 0.11 165) — --color-ok.
    static let coveeSuccess = coveeColor(light: (0.0, 0.46, 0.31),
                                         dark: (0.45, 0.90, 0.69))
    /// Light oklch(94.5% 0.035 165), dark oklch(28% 0.05 165) — --color-ok-soft.
    static let coveeSuccessSoft = coveeColor(light: (0.848063, 0.959886, 0.905863),
                                             dark: (0.040759, 0.190305, 0.135733))
    /// oklch(52% 0.19 27) — --color-error; dark variant lifted for dark glass.
    static let coveeError = coveeColor(light: (0.745081, 0.138081, 0.137774),
                                       dark: (0.98, 0.48, 0.44))
    /// Primary ink — pure crisp white on atmospheric dark glass, deep ink on Dawn.
    static let coveeInk = coveeColor(light: (0.10, 0.13, 0.22),
                                     dark: (0.98, 0.985, 0.995))
    /// Secondary ink.
    static let coveeInk2 = coveeColor(light: (0.20, 0.24, 0.34),
                                      dark: (0.84, 0.86, 0.90))
    /// Muted caption ink — tuned for high legibility over smoked glass.
    static let coveeMuted = coveeColor(light: (0.34, 0.38, 0.46),
                                       dark: (0.74, 0.76, 0.82))
    /// Hairline dividers.
    static let coveeRule = coveeColor(light: (0.82, 0.85, 0.90),
                                      dark: (0.26, 0.28, 0.35))
    static let coveeRuleStrong = coveeColor(light: (0.70, 0.74, 0.81),
                                            dark: (0.36, 0.39, 0.48))
    static let coveePaper = coveeColor(light: (0.965, 0.978, 0.992),
                                       dark: (0.06, 0.06, 0.11))
    static let coveePaper2 = coveeColor(light: (0.925, 0.948, 0.975),
                                        dark: (0.10, 0.09, 0.16))
}

private func coveeColor(light: (Double, Double, Double), dark: (Double, Double, Double)) -> Color {
    let lightColor = Color(.sRGB, red: light.0, green: light.1, blue: light.2)
    let darkColor = Color(.sRGB, red: dark.0, green: dark.1, blue: dark.2)
    #if os(macOS)
    return Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? NSColor(darkColor) : NSColor(lightColor)
    })
    #else
    return Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark ? UIColor(darkColor) : UIColor(lightColor)
    })
    #endif
}

enum CoveeTheme {
    static let cardRadius: CGFloat = 24
    static let innerRadius: CGFloat = 14
    static let chipRadius: CGFloat = 10
}

// MARK: - Full-Bleed Atmospheric Wallpaper Backdrop

struct CoveeBackdrop: View {
    var quiet = false
    @AppStorage("covee.wallpaper") private var wallpaperRaw = CoveeWallpaper.dusk.rawValue
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    private var wallpaper: CoveeWallpaper { CoveeWallpaper(rawValue: wallpaperRaw) ?? .dusk }
    private var solid: Bool { reduceTransparency || contrast == .increased }

    var body: some View {
        ZStack {
            Color.coveePaper
            if !solid {
                GeometryReader { proxy in
                    wallpaperImage
                        .scaledToFill()
                        .frame(width: proxy.size.width, height: proxy.size.height)
                        .clipped()
                }
                if quiet {
                    (wallpaper.colorScheme == .dark ? Color.black.opacity(0.24) : Color.white.opacity(0.20))
                } else {
                    // Subtle top vignette so top bar text and headers always have high contrast
                    LinearGradient(
                        colors: wallpaper.colorScheme == .dark
                            ? [Color.black.opacity(0.32), .clear, Color.black.opacity(0.26)]
                            : [Color.white.opacity(0.22), .clear, Color.black.opacity(0.06)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                }
            }
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }

    @ViewBuilder private var wallpaperImage: some View {
        #if os(macOS)
        if let nsImage = NSImage(named: wallpaper.assetName) {
            Image(nsImage: nsImage).resizable().interpolation(.high)
        } else {
            fallbackGradient
        }
        #else
        if let uiImage = UIImage(named: wallpaper.assetName) {
            Image(uiImage: uiImage).resizable().interpolation(.high)
        } else {
            fallbackGradient
        }
        #endif
    }

    private var fallbackGradient: some View {
        LinearGradient(colors: wallpaper.swatchColors, startPoint: .topLeading, endPoint: .bottomTrailing)
    }
}

// MARK: - Crystal Smoked-Glass Surfaces

/// Delicate translucent smoked glass with a crisp 1pt luminous hairline stroke
/// so the atmospheric dusk/bay landscape glows smoothly right through every card.
private struct CoveeSmokedGlassModifier<S: Shape>: ViewModifier {
    let shape: S
    let panel: Bool
    let interactive: Bool
    let tint: Color?

    @AppStorage("covee.wallpaper") private var wallpaperRaw = CoveeWallpaper.dusk.rawValue
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    private var wallpaper: CoveeWallpaper { CoveeWallpaper(rawValue: wallpaperRaw) ?? .dusk }

    @ViewBuilder func body(content: Content) -> some View {
        let solid = reduceTransparency || contrast == .increased
        if solid {
            content
                .background(tint ?? Color.coveePaper2, in: shape)
                .overlay(shape.stroke(Color.coveeRuleStrong, lineWidth: 1).allowsHitTesting(false))
        } else {
            let dark = wallpaper.colorScheme == .dark
            let base = tint ?? (panel ? wallpaper.panelFill : wallpaper.cardFill)
            let gloss = LinearGradient(
                colors: dark
                    ? [.white.opacity(0.085), .white.opacity(0.015), .clear]
                    : [.white.opacity(0.32), .white.opacity(0.06), .clear],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            content
                .background(base, in: shape)
                .background(gloss, in: shape)
                .overlay {
                    shape.stroke(
                        LinearGradient(
                            colors: wallpaper.borderColors,
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 1
                    )
                    .allowsHitTesting(false)
                }
                .shadow(color: .black.opacity(dark ? 0.22 : 0.08), radius: 14, y: 6)
        }
    }
}

/// Circular glass chrome button (used for Palette, Search, Refresh, Close).
struct CoveeGlassCircleButton<Label: View>: View {
    let action: () -> Void
    var size: CGFloat = 38
    var prominent: Bool = false
    @ViewBuilder let label: () -> Label
    @AppStorage("covee.wallpaper") private var wallpaperRaw = CoveeWallpaper.dusk.rawValue

    private var wallpaper: CoveeWallpaper { CoveeWallpaper(rawValue: wallpaperRaw) ?? .dusk }

    var body: some View {
        Button(action: action) {
            label()
                .frame(width: size, height: size)
                .foregroundStyle(prominent
                                 ? (wallpaper.colorScheme == .dark ? Color.black : Color.white)
                                 : Color.coveeInk)
                .background {
                    if prominent {
                        Circle()
                            .fill(wallpaper.colorScheme == .dark ? Color.white : Color.coveeInk)
                            .shadow(color: .black.opacity(0.24), radius: 10, y: 4)
                    } else {
                        Circle().fill(.clear).coveeGlass(Circle(), interactive: true)
                    }
                }
                .contentShape(Circle())
        }
        .buttonStyle(CoveePress())
    }
}

// MARK: - Covee Geometric Ring Mark (matching scripts/make_brand.swift)

struct CoveeMarkIcon: View {
    var size: CGFloat = 18

    var body: some View {
        Canvas { context, sz in
            let s = min(sz.width, sz.height)
            let center = CGPoint(x: sz.width / 2, y: sz.height / 2)
            let r = s * 0.34
            let lw = s * 0.13
            var ring = Path()
            ring.addArc(center: center, radius: r,
                        startAngle: .degrees(55), endAngle: .degrees(305), clockwise: false)
            context.stroke(ring, with: .foreground, style: StrokeStyle(lineWidth: lw, lineCap: .round))
            for deg in [31.0, -31.0] {
                let rad = deg * .pi / 180
                let pt = CGPoint(x: center.x + r * cos(rad), y: center.y + r * sin(rad))
                let dotR = s * 0.08
                context.fill(Path(ellipseIn: CGRect(x: pt.x - dotR, y: pt.y - dotR, width: dotR * 2, height: dotR * 2)), with: .foreground)
            }
            let hubR = s * 0.095
            context.fill(Path(ellipseIn: CGRect(x: center.x - hubR, y: center.y - hubR, width: hubR * 2, height: hubR * 2)), with: .foreground)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

// MARK: - Core Layout Components

/// One frosted smoked-glass section card on Network and Settings pages.
struct CoveeCard<Content: View>: View {
    private let title: String?
    private let symbol: String?
    private let content: Content

    init(_ title: String, systemImage: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.symbol = systemImage
        self.content = content()
    }

    init(@ViewBuilder content: () -> Content) {
        self.title = nil
        self.symbol = nil
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let title, let symbol {
                HStack(spacing: 10) {
                    Image(systemName: symbol)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(Color.coveeInk)
                        .frame(width: 28, height: 28)
                        .background(.white.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(.white.opacity(0.18), lineWidth: 0.75))
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(Color.coveeInk)
                }
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(20)
        .coveePanel(CoveeTheme.cardRadius)
    }
}

/// Scrolling page container used by Network and Settings (transparent over the full-bleed shell).
struct CoveePage<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) { content }
                .padding(.horizontal, horizontalPadding)
                .padding(.top, topPadding)
                .padding(.bottom, bottomPadding)
                .frame(maxWidth: 760, alignment: .leading)
                .frame(maxWidth: .infinity)
        }
        .scrollContentBackground(.hidden)
        .tint(Color.coveeAccent)
    }

    private var horizontalPadding: CGFloat {
        #if os(macOS)
        return 8
        #else
        return 18
        #endif
    }

    private var topPadding: CGFloat {
        #if os(macOS)
        return 8
        #else
        return 12
        #endif
    }

    private var bottomPadding: CGFloat {
        #if os(macOS)
        return 28
        #else
        return 104
        #endif
    }
}

/// Status as colour and text: a small tinted capsule with an optional symbol.
struct CoveePill: View {
    let text: String
    var symbol: String? = nil
    var color: Color = .coveeSuccess

    var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.caption2.weight(.semibold))
            }
            Text(text)
                .font(.caption.weight(.semibold))
        }
        .foregroundStyle(color)
        .padding(.horizontal, 8.5)
        .padding(.vertical, 3.5)
        .background(color.opacity(0.16), in: Capsule())
        .overlay(Capsule().stroke(color.opacity(0.28), lineWidth: 0.7))
    }
}

/// Tactile spring press button style.
struct CoveePress: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduced

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.84 : 1)
            .scaleEffect(!reduced && configuration.isPressed ? 0.972 : 1)
            .animation(reduced ? nil : .spring(duration: 0.24, bounce: 0.18), value: configuration.isPressed)
    }
}

/// Crisp status dot (glowing mint green online, warm amber pending/relayed, muted offline).
struct CoveeStatusDot: View {
    enum State { case online, offline, pending }
    let state: State
    var size: CGFloat = 8

    private var fill: Color {
        switch state {
        case .online: return Color.coveeMint
        case .offline: return Color.coveeMuted.opacity(0.65)
        case .pending: return Color(red: 0.98, green: 0.78, blue: 0.42)
        }
    }

    var body: some View {
        Circle()
            .fill(fill)
            .frame(width: size, height: size)
            .shadow(color: state == .online ? fill.opacity(0.55) : .clear, radius: 4)
    }
}

/// Vibrant app-style rounded squircle badge used in action sheets and quick-action cards.
struct CoveeServiceBadge: View {
    enum Style {
        case terminal
        case screen
        case control
        case network
        case connected
        case exitNode
        case console
        case key
        case history
        case shield
        case updates

        var symbol: String {
            switch self {
            case .terminal: return "terminal.fill"
            case .screen: return "display"
            case .control: return "iphone.gen3.radiowaves.left.and.right"
            case .network: return "network"
            case .connected: return "checkmark.shield.fill"
            case .exitNode: return "globe"
            case .console: return "slider.horizontal.3"
            case .key: return "key.fill"
            case .history: return "clock.arrow.circlepath"
            case .shield: return "lock.shield.fill"
            case .updates: return "arrow.down.circle.fill"
            }
        }

        var colors: [Color] {
            switch self {
            case .terminal: return [Color(red: 0.16, green: 0.18, blue: 0.24), Color(red: 0.08, green: 0.09, blue: 0.13)]
            case .screen: return [.coveeAqua, .coveeBlue]
            case .control: return [Color(red: 0.26, green: 0.52, blue: 0.98), .coveeCobalt]
            case .network: return [.coveeAqua, .coveeBlue]
            case .connected: return [Color(red: 0.16, green: 0.78, blue: 0.52), Color(red: 0.07, green: 0.56, blue: 0.36)]
            case .exitNode: return [Color(red: 0.42, green: 0.44, blue: 0.96), .coveeCobalt]
            case .console: return [Color(red: 0.15, green: 0.65, blue: 0.78), .coveeBlue]
            case .key: return [Color(red: 0.95, green: 0.62, blue: 0.18), Color(red: 0.84, green: 0.42, blue: 0.12)]
            case .history: return [Color(red: 0.42, green: 0.48, blue: 0.62), Color(red: 0.28, green: 0.33, blue: 0.45)]
            case .shield: return [.coveeBlue, .coveeCobalt]
            case .updates: return [.coveeAqua, .coveeCobalt]
            }
        }
    }

    let style: Style
    var size: CGFloat = 38

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
        Image(systemName: style.symbol)
            .font(.system(size: size * 0.46, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(
                LinearGradient(colors: style.colors, startPoint: .topLeading, endPoint: .bottomTrailing),
                in: shape
            )
            .overlay(shape.stroke(.white.opacity(0.24), lineWidth: 0.75))
            .shadow(color: style.colors.last?.opacity(0.28) ?? .clear, radius: 5, y: 2)
            .accessibilityHidden(true)
    }
}

/// Cross-platform clipboard helper.
enum CoveeClipboard {
    static func copy(_ text: String?) {
        guard let text, !text.isEmpty else { return }
        #if os(iOS)
        UIPasteboard.general.string = text
        #else
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }
}

extension View {
    func coveeGlass<S: Shape>(_ shape: S, interactive: Bool = false, tint: Color? = nil) -> some View {
        modifier(CoveeSmokedGlassModifier(shape: shape, panel: false, interactive: interactive, tint: tint))
    }

    func coveeTileSurface<S: Shape>(_ shape: S, interactive: Bool = true) -> some View {
        modifier(CoveeSmokedGlassModifier(shape: shape, panel: false, interactive: interactive, tint: nil))
    }

    func coveePanel(_ radius: CGFloat = CoveeTheme.cardRadius) -> some View {
        modifier(CoveeSmokedGlassModifier(
            shape: RoundedRectangle(cornerRadius: radius, style: .continuous),
            panel: true,
            interactive: false,
            tint: nil
        ))
    }

    func coveeDetail() -> some View {
        font(.callout)
            .foregroundStyle(Color.coveeMuted)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: 540, alignment: .leading)
    }

    func coveeNote() -> some View {
        font(.caption)
            .foregroundStyle(Color.coveeMuted)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder func coveeTouchTarget() -> some View {
        #if os(iOS)
        frame(minHeight: 44).contentShape(Rectangle())
        #else
        self
        #endif
    }
}
