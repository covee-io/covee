import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

// Covee's tokens, carried from website/style.css and extended with an
// Orbit-inspired optical glass surface system tuned to Covee's sheltered-bay
// aqua-to-cobalt identity. Each token below keeps full compatibility with
// existing app and remote-control views.
extension Color {
    /// Covee's sheltered-bay palette (matching scripts/make_brand.swift).
    static let coveeAqua = Color(red: 0.133, green: 0.765, blue: 0.839)     // #22C3D6
    static let coveeBlue = Color(red: 0.145, green: 0.388, blue: 0.922)     // #2563EB
    static let coveeCobalt = Color(red: 0.165, green: 0.247, blue: 0.788)   // #2A3FC9

    /// Light oklch(54.6% 0.215 263), dark oklch(70.5% 0.155 264) — --color-accent.
    static let coveeAccent = coveeColor(light: (0.148111, 0.387774, 0.920977),
                                        dark: (0.430331, 0.612372, 1.0))
    /// Light oklch(48% 0.2 264), dark oklch(76% 0.13 264) — --color-accent-2.
    static let coveeAccent2 = coveeColor(light: (0.120824, 0.310876, 0.799438),
                                         dark: (0.528164, 0.687397, 1.0))
    /// Light oklch(46% 0.1 165), dark oklch(82% 0.11 165) — --color-ok.
    static let coveeSuccess = coveeColor(light: (0.0, 0.411873, 0.289375),
                                         dark: (0.476184, 0.858416, 0.699555))
    /// Light oklch(94.5% 0.035 165), dark oklch(28% 0.05 165) — --color-ok-soft.
    static let coveeSuccessSoft = coveeColor(light: (0.848063, 0.959886, 0.905863),
                                             dark: (0.040759, 0.190305, 0.135733))
    /// oklch(52% 0.19 27) — --color-error; dark variant lifted for dark surfaces.
    static let coveeError = coveeColor(light: (0.745081, 0.138081, 0.137774),
                                       dark: (0.947069, 0.444705, 0.400827))
    /// Light oklch(26% 0.05 268), dark oklch(94% 0.012 260) — --color-ink.
    static let coveeInk = coveeColor(light: (0.100204, 0.1359, 0.23623),
                                     dark: (0.90397, 0.923362, 0.954635))
    /// Light oklch(38% 0.045 266), dark oklch(85% 0.02 260) — --color-ink-2.
    static let coveeInk2 = coveeColor(light: (0.215861, 0.258515, 0.355763),
                                      dark: (0.777474, 0.808926, 0.859648))
    /// Light oklch(48% 0.035 262), dark oklch(73% 0.03 260) — --color-muted.
    static let coveeMuted = coveeColor(light: (0.325008, 0.368625, 0.446492),
                                       dark: (0.615337, 0.660608, 0.733667))
    /// Light oklch(89.5% 0.016 255), dark oklch(30% 0.04 264) — --color-rule.
    static let coveeRule = coveeColor(light: (0.837105, 0.86711, 0.906277),
                                      dark: (0.139271, 0.178773, 0.259235))
    /// Light oklch(80% 0.025 258), dark oklch(40% 0.045 263) — --color-rule-strong.
    static let coveeRuleStrong = coveeColor(light: (0.705906, 0.747383, 0.808617),
                                            dark: (0.23073, 0.281329, 0.377756))
    /// Light oklch(98.2% 0.006 250), dark oklch(16.5% 0.03 266) — --color-paper.
    static let coveePaper = coveeColor(light: (0.965165, 0.978293, 0.992479),
                                       dark: (0.032382, 0.054123, 0.107111))
    /// Light oklch(95.8% 0.011 252), dark oklch(20.5% 0.035 266) — --color-paper-2.
    static let coveePaper2 = coveeColor(light: (0.925324, 0.948101, 0.974588),
                                        dark: (0.061072, 0.088537, 0.153696))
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
    /// --radius-card / --radius-inner / --radius-chip from style.css.
    static let cardRadius: CGFloat = 22
    static let innerRadius: CGFloat = 12
    static let chipRadius: CGFloat = 8
}

// MARK: - Atmospheric Bay Backdrop

/// Serene coastal-sky (light) and twilight-bay (dark) atmospheric canvas inspired
/// by Orbit and tuned to Covee's aqua-to-cobalt brand mark. Falls back cleanly to
/// solid Covee paper when Reduce Transparency or Increased Contrast is active.
struct CoveeBackdrop: View {
    var quiet = false
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    private var solid: Bool { reduceTransparency || contrast == .increased }

    var body: some View {
        ZStack {
            Color.coveePaper
            if !solid {
                atmosphere
                    .opacity(quiet ? (scheme == .dark ? 0.62 : 0.56) : 1)
            }
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }

    private var atmosphere: some View {
        let dark = scheme == .dark
        return GeometryReader { proxy in
            let w = max(proxy.size.width, 320)
            let h = max(proxy.size.height, 480)
            ZStack {
                LinearGradient(
                    colors: dark
                        ? [
                            Color(red: 0.045, green: 0.075, blue: 0.145),
                            Color(red: 0.055, green: 0.105, blue: 0.215),
                            Color(red: 0.075, green: 0.125, blue: 0.255),
                            Color(red: 0.04, green: 0.065, blue: 0.125)
                        ]
                        : [
                            Color(red: 0.87, green: 0.94, blue: 0.98),
                            Color(red: 0.82, green: 0.90, blue: 0.98),
                            Color(red: 0.89, green: 0.94, blue: 0.99),
                            Color(red: 0.94, green: 0.96, blue: 0.99)
                        ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )

                RadialGradient(
                    colors: [
                        Color.coveeAqua.opacity(dark ? 0.28 : 0.26),
                        Color.coveeBlue.opacity(dark ? 0.16 : 0.12),
                        .clear
                    ],
                    center: .init(x: 0.82, y: 0.12),
                    startRadius: 10,
                    endRadius: max(w, h) * 0.65
                )

                RadialGradient(
                    colors: [
                        Color.coveeBlue.opacity(dark ? 0.34 : 0.18),
                        Color.coveeCobalt.opacity(dark ? 0.22 : 0.10),
                        .clear
                    ],
                    center: .init(x: 0.16, y: 0.86),
                    startRadius: 20,
                    endRadius: max(w, h) * 0.72
                )

                Canvas { context, size in
                    let stroke = dark ? Color.white.opacity(0.055) : Color.coveeBlue.opacity(0.075)
                    let center = CGPoint(x: size.width * 0.86, y: size.height * 0.18)
                    let base = max(size.width, size.height) * 0.42
                    for multiplier in [0.72, 1.05, 1.38] {
                        let radius = base * multiplier
                        let rect = CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)
                        context.stroke(Path(ellipseIn: rect), with: .color(stroke), lineWidth: 1)
                    }
                }
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
        }
    }
}

// MARK: - Optical Glass & Frosted Panel Surfaces

private struct CoveeGlassModifier<S: Shape>: ViewModifier {
    let shape: S
    let interactive: Bool
    let tint: Color?
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    @ViewBuilder func body(content: Content) -> some View {
        let solid = reduceTransparency || contrast == .increased
        if solid {
            content
                .background(tint ?? Color.coveePaper2, in: shape)
                .overlay(shape.stroke(Color.coveeRuleStrong, lineWidth: 1).allowsHitTesting(false))
        } else {
            #if os(iOS)
            if #available(iOS 26.0, *) {
                content.glassEffect(.regular.tint(tint).interactive(interactive), in: shape)
            } else {
                fallbackGlass(content)
            }
            #else
            fallbackGlass(content)
            #endif
        }
    }

    private func fallbackGlass(_ content: Content) -> some View {
        let dark = scheme == .dark
        let baseFill: Color = tint ?? (dark ? Color(red: 0.11, green: 0.18, blue: 0.34) : Color.white)
        let fillOpacity: Double = tint == nil ? (dark ? 0.44 : 0.62) : 0.84
        return content
            .background(baseFill.opacity(fillOpacity), in: shape)
            .background(.ultraThinMaterial, in: shape)
            .overlay {
                shape.stroke(
                    LinearGradient(
                        colors: [
                            .white.opacity(dark ? 0.28 : 0.88),
                            .white.opacity(0.03),
                            .white.opacity(dark ? 0.16 : 0.34)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 0.85
                ).allowsHitTesting(false)
            }
            .shadow(color: .black.opacity(dark ? 0.26 : 0.065), radius: 10, y: 4)
    }
}

private struct CoveeTileSurfaceModifier<S: Shape>: ViewModifier {
    let shape: S
    let interactive: Bool
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        let solid = reduceTransparency || contrast == .increased
        let dark = scheme == .dark
        content
            .coveeGlass(shape, interactive: interactive)
            .overlay {
                if !solid {
                    shape.stroke(
                        LinearGradient(
                            colors: [
                                .white.opacity(dark ? 0.24 : 0.78),
                                .white.opacity(0.02),
                                .white.opacity(dark ? 0.18 : 0.26)
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 0.8
                    ).allowsHitTesting(false)
                }
            }
    }
}

private struct CoveePanelModifier: ViewModifier {
    let radius: CGFloat
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        let solid = reduceTransparency || contrast == .increased
        let dark = scheme == .dark
        let fill: Color = solid
            ? .coveePaper2
            : (dark ? Color(red: 0.10, green: 0.15, blue: 0.25).opacity(0.76) : Color.white.opacity(0.76))
        content
            .background(fill, in: shape)
            .background {
                if !solid {
                    shape.fill(.ultraThinMaterial)
                }
            }
            .overlay {
                shape.strokeBorder(
                    solid ? Color.coveeRuleStrong : Color.white.opacity(dark ? 0.11 : 0.65),
                    lineWidth: 0.85
                ).allowsHitTesting(false)
            }
            .shadow(color: .black.opacity(solid ? 0 : (dark ? 0.22 : 0.055)), radius: 10, y: 4)
    }
}

// MARK: - Core Layout Components

/// One frosted section card on a page, with optional header title & symbol badge.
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
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Color.coveeAccent)
                        .frame(width: 28, height: 28)
                        .background(Color.coveeAccent.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(Color.coveeInk)
                }
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .coveePanel(CoveeTheme.cardRadius)
    }
}

/// The scrolling page every tab uses: atmospheric bay backdrop, comfortable
/// reading measure, and consistent margins on macOS, iPhone and iPad.
struct CoveePage<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        ZStack {
            CoveeBackdrop(quiet: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 18) { content }
                    .padding(horizontalPadding)
                    .frame(maxWidth: 740, alignment: .leading)
                    .frame(maxWidth: .infinity)
            }
        }
        .tint(Color.coveeAccent)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.hidden, for: .navigationBar)
        #endif
    }

    private var horizontalPadding: CGFloat {
        #if os(macOS)
        return 24
        #else
        return 18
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
        .background(color.opacity(0.14), in: Capsule())
        .overlay(Capsule().stroke(color.opacity(0.22), lineWidth: 0.6))
    }
}

/// Tactile spring press button style matching Orbit's tile feel.
struct CoveePress: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduced

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.84 : 1)
            .scaleEffect(!reduced && configuration.isPressed ? 0.968 : 1)
            .animation(reduced ? nil : .spring(duration: 0.26, bounce: 0.20), value: configuration.isPressed)
    }
}

/// Crisp status dot with a subtle halo ring so it reads cleanly over glass and wallpaper.
struct CoveeStatusDot: View {
    enum State { case online, offline, pending }
    let state: State
    var size: CGFloat = 10

    private var fill: Color {
        switch state {
        case .online: return .green
        case .offline: return Color.secondary.opacity(0.62)
        case .pending: return .orange
        }
    }

    var body: some View {
        Circle()
            .fill(fill)
            .frame(width: size, height: size)
            .overlay(Circle().stroke(.white.opacity(0.92), lineWidth: size >= 10 ? 1.5 : 1.1))
            .shadow(color: .black.opacity(0.18), radius: 2, y: 1)
    }
}

/// Vibrant app-style rounded squircle badge used in action sheets and headers.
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
            case .control: return [.coveeBlue, .coveeCobalt]
            case .network: return [.coveeAqua, .coveeBlue]
            case .connected: return [Color(red: 0.14, green: 0.76, blue: 0.48), Color(red: 0.06, green: 0.56, blue: 0.36)]
            case .exitNode: return [Color(red: 0.34, green: 0.45, blue: 0.96), .coveeCobalt]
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
            .shadow(color: style.colors.last?.opacity(0.25) ?? .clear, radius: 5, y: 2)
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
        modifier(CoveeGlassModifier(shape: shape, interactive: interactive, tint: tint))
    }

    func coveeTileSurface<S: Shape>(_ shape: S, interactive: Bool = true) -> some View {
        modifier(CoveeTileSurfaceModifier(shape: shape, interactive: interactive))
    }

    func coveePanel(_ radius: CGFloat = CoveeTheme.cardRadius) -> some View {
        modifier(CoveePanelModifier(radius: radius))
    }

    /// Supporting prose: callout, muted, a readable measure, wraps vertically.
    func coveeDetail() -> some View {
        font(.callout)
            .foregroundStyle(Color.coveeMuted)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: 540, alignment: .leading)
    }

    /// Fine print under a control.
    func coveeNote() -> some View {
        font(.caption)
            .foregroundStyle(Color.coveeMuted)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// 44pt touch targets on iPhone and iPad; native sizing on the Mac.
    @ViewBuilder func coveeTouchTarget() -> some View {
        #if os(iOS)
        frame(minHeight: 44).contentShape(Rectangle())
        #else
        self
        #endif
    }
}
