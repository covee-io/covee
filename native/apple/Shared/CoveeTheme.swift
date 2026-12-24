import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

// Covee's tokens, carried from website/style.css: covee.io, the admin console
// and the apps share one face (the system sans) and one palette. The design is
// hairline-and-paper — no drop shadows. Each constant below is the oklch →
// oklab → linear sRGB → gamma conversion of the CSS value in its comment.
extension Color {
    /// Light oklch(54.6% 0.215 263), dark oklch(70.5% 0.155 264) — --color-accent.
    static let coveeAccent = coveeColor(light: (0.148111, 0.387774, 0.920977),
                                        dark: (0.430331, 0.612372, 1.0))
    /// Light oklch(48% 0.2 264), dark oklch(76% 0.13 264) — --color-accent-2.
    static let coveeAccent2 = coveeColor(light: (0.120824, 0.310876, 0.799438),
                                         dark: (0.528164, 0.687397, 1.0))
    /// Light oklch(46% 0.1 165), dark oklch(82% 0.11 165) — --color-ok, the
    /// success green (the site's --color-success, oklch(50% 0.12 150), has no
    /// dark pair; --color-ok is its dark-aware form). Light red clamps to 0.
    static let coveeSuccess = coveeColor(light: (0.0, 0.411873, 0.289375),
                                         dark: (0.476184, 0.858416, 0.699555))
    /// Light oklch(94.5% 0.035 165), dark oklch(28% 0.05 165) — --color-ok-soft.
    static let coveeSuccessSoft = coveeColor(light: (0.848063, 0.959886, 0.905863),
                                             dark: (0.040759, 0.190305, 0.135733))
    /// oklch(52% 0.19 27) — --color-error; the dark variant is the same hue
    /// lifted to oklch(70% 0.16 27) so it reads on dark paper.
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
    static let cardRadius: CGFloat = 12
    static let innerRadius: CGFloat = 8
    static let chipRadius: CGFloat = 6
}

/// One section of a page: paper-2 fill, 1pt hairline, no shadow. Optional
/// title with an accent symbol, the same header everywhere.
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
                Label {
                    Text(title).font(.headline).foregroundStyle(Color.coveeInk)
                } icon: {
                    Image(systemName: symbol).foregroundStyle(Color.coveeAccent)
                }
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color.coveePaper2, in: RoundedRectangle(cornerRadius: CoveeTheme.cardRadius))
        .overlay(RoundedRectangle(cornerRadius: CoveeTheme.cardRadius).strokeBorder(Color.coveeRule, lineWidth: 1))
    }
}

/// The scrolling page every tab uses: paper background, one comfortable
/// measure, the same margins on macOS, iPhone and iPad.
struct CoveePage<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) { content }
                .padding(24)
                .frame(maxWidth: 720, alignment: .leading)
                .frame(maxWidth: .infinity)
        }
        .background(Color.coveePaper)
        .tint(Color.coveeAccent)
    }
}

/// Status as colour and text: a small tinted capsule with a symbol.
struct CoveePill: View {
    let text: String
    let symbol: String
    var color: Color = .coveeSuccess

    var body: some View {
        Label(text, systemImage: symbol)
            .font(.caption.weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color.opacity(0.12), in: Capsule())
    }
}

extension View {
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