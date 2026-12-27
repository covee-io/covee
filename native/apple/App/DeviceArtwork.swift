import SwiftUI

/// Original procedural vector hardware artwork for Covee's glass device tiles and sheets.
/// Renders cleanly at any Retina scale without third-party assets.
struct DeviceArtworkView: View {
    let kind: DeviceKind
    var online: Bool = true

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        GeometryReader { proxy in
            let w = proxy.size.width
            let h = proxy.size.height
            let scale = min(w / 150, h / 100)
            ZStack {
                switch kind {
                case .macBook: macBook
                case .macStudio: macStudio
                case .macMini: macMini
                case .iMac: iMac
                case .macPro: macPro
                case .iPhone: iPhone
                case .iPad: iPad
                case .server: server
                case .workstation: workstation
                }
            }
            .frame(width: 150, height: 100)
            .scaleEffect(scale)
            .frame(width: w, height: h)
        }
        .aspectRatio(1.5, contentMode: .fit)
        .saturation(online ? 1 : 0.35)
        .opacity(online ? 1 : 0.68)
        .shadow(color: .black.opacity(scheme == .dark ? 0.34 : 0.14), radius: 7, y: 5)
        .accessibilityHidden(true)
    }

    // MARK: - Shared Material Finishes

    private var aluminumBody: LinearGradient {
        LinearGradient(
            colors: [
                Color(white: 0.94),
                Color(white: 0.85),
                Color(white: 0.77),
                Color(white: 0.86)
            ],
            startPoint: .leading,
            endPoint: .trailing
        )
    }

    private var aluminumTop: LinearGradient {
        LinearGradient(
            colors: [Color(white: 0.97), Color(white: 0.84)],
            startPoint: .top,
            endPoint: .bottom
        )
    }

    private var darkChassis: LinearGradient {
        LinearGradient(
            colors: [
                Color(red: 0.24, green: 0.27, blue: 0.34),
                Color(red: 0.14, green: 0.16, blue: 0.22)
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    private var screenWallpaper: some View {
        ZStack {
            LinearGradient(
                colors: online
                    ? [
                        Color(red: 0.08, green: 0.14, blue: 0.34),
                        Color(red: 0.14, green: 0.39, blue: 0.86),
                        Color(red: 0.13, green: 0.76, blue: 0.84)
                    ]
                    : [
                        Color(white: 0.20),
                        Color(white: 0.14)
                    ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            if online {
                Circle()
                    .fill(Color.coveeAqua.opacity(0.45))
                    .frame(width: 48, height: 48)
                    .blur(radius: 10)
                    .offset(x: 20, y: -12)
                Circle()
                    .fill(Color.white.opacity(0.16))
                    .frame(width: 66, height: 66)
                    .blur(radius: 14)
                    .offset(x: -18, y: 20)
            }
        }
    }

    private var ledColor: Color {
        online ? Color(red: 0.22, green: 0.90, blue: 0.50) : Color(white: 0.45)
    }

    // MARK: - Hardware Illustrations (150 x 100 design canvas)

    private var macBook: some View {
        VStack(spacing: 0) {
            ZStack(alignment: .top) {
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(Color(white: 0.10))
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .stroke(Color(white: 0.65).opacity(0.55), lineWidth: 1)
                    )
                screenWallpaper
                    .clipShape(RoundedRectangle(cornerRadius: 4.5, style: .continuous))
                    .padding(4.5)
                UnevenRoundedRectangle(bottomLeadingRadius: 2.5, bottomTrailingRadius: 2.5)
                    .fill(Color(white: 0.08))
                    .frame(width: 14, height: 4.5)
                    .padding(.top, 4)
            }
            .frame(width: 104, height: 68)

            ZStack(alignment: .top) {
                UnevenRoundedRectangle(topLeadingRadius: 1.5, bottomLeadingRadius: 5, bottomTrailingRadius: 5, topTrailingRadius: 1.5)
                    .fill(aluminumBody)
                    .overlay(
                        LinearGradient(colors: [.white.opacity(0.55), .clear], startPoint: .top, endPoint: .bottom)
                            .clipShape(UnevenRoundedRectangle(topLeadingRadius: 1.5, bottomLeadingRadius: 5, bottomTrailingRadius: 5, topTrailingRadius: 1.5))
                    )
                    .frame(width: 124, height: 7.5)
                Capsule()
                    .fill(Color(white: 0.58))
                    .frame(width: 18, height: 2.4)
                    .offset(y: 0.5)
            }
            HStack {
                Capsule().fill(Color(white: 0.22)).frame(width: 10, height: 1.8)
                Spacer()
                Capsule().fill(Color(white: 0.22)).frame(width: 10, height: 1.8)
            }
            .frame(width: 102)
        }
        .offset(y: 4)
    }

    private var macStudio: some View {
        VStack(spacing: 0) {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(aluminumBody)
                .overlay(alignment: .top) {
                    LinearGradient(colors: [.white.opacity(0.68), .clear], startPoint: .top, endPoint: .bottom)
                        .frame(height: 15)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .overlay(alignment: .bottom) {
                    HStack(spacing: 5.5) {
                        Capsule().fill(Color(white: 0.16)).frame(width: 2.8, height: 7.5)
                        Capsule().fill(Color(white: 0.16)).frame(width: 2.8, height: 7.5)
                        Capsule().fill(Color(white: 0.22)).frame(width: 13, height: 2.2)
                            .padding(.leading, 3)
                        Spacer(minLength: 0)
                        Circle()
                            .fill(online ? Color.white : Color(white: 0.55))
                            .frame(width: 3.2, height: 3.2)
                            .shadow(color: online ? .white.opacity(0.9) : .clear, radius: 2)
                    }
                    .padding(.horizontal, 13)
                    .padding(.bottom, 10)
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(.white.opacity(0.72), lineWidth: 0.9)
                )
                .frame(width: 98, height: 54)

            UnevenRoundedRectangle(bottomLeadingRadius: 6, bottomTrailingRadius: 6)
                .fill(LinearGradient(colors: [Color(white: 0.24), Color(white: 0.10)], startPoint: .top, endPoint: .bottom))
                .frame(width: 82, height: 4.5)
        }
        .offset(y: 4)
    }

    private var macMini: some View {
        VStack(spacing: 0) {
            RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                .fill(aluminumBody)
                .overlay(alignment: .top) {
                    LinearGradient(colors: [.white.opacity(0.68), .clear], startPoint: .top, endPoint: .bottom)
                        .frame(height: 12)
                        .clipShape(RoundedRectangle(cornerRadius: 9.5, style: .continuous))
                }
                .overlay(alignment: .bottom) {
                    HStack(spacing: 5.5) {
                        Capsule().fill(Color(white: 0.16)).frame(width: 2.6, height: 6.5)
                        Capsule().fill(Color(white: 0.16)).frame(width: 2.6, height: 6.5)
                        Circle().fill(Color(white: 0.20)).frame(width: 3.2, height: 3.2)
                            .padding(.leading, 2)
                        Spacer(minLength: 0)
                        Circle()
                            .fill(online ? Color.white : Color(white: 0.55))
                            .frame(width: 3, height: 3)
                            .shadow(color: online ? .white.opacity(0.9) : .clear, radius: 2)
                    }
                    .padding(.horizontal, 13)
                    .padding(.bottom, 8)
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                        .stroke(.white.opacity(0.74), lineWidth: 0.9)
                )
                .frame(width: 94, height: 35)

            UnevenRoundedRectangle(bottomLeadingRadius: 5, bottomTrailingRadius: 5)
                .fill(Color(white: 0.14))
                .frame(width: 78, height: 4)
        }
        .offset(y: 6)
    }

    private var iMac: some View {
        VStack(spacing: 0) {
            VStack(spacing: 0) {
                ZStack {
                    Color(white: 0.96)
                    screenWallpaper
                        .clipShape(RoundedRectangle(cornerRadius: 2.5, style: .continuous))
                        .padding(3.5)
                }
                .frame(width: 102, height: 59)

                LinearGradient(colors: [Color(red: 0.80, green: 0.88, blue: 0.95), Color(red: 0.72, green: 0.82, blue: 0.92)], startPoint: .leading, endPoint: .trailing)
                    .frame(width: 102, height: 11)
            }
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .stroke(.white.opacity(0.65), lineWidth: 0.8)
            )

            Rectangle()
                .fill(LinearGradient(colors: [Color(white: 0.72), Color(white: 0.88)], startPoint: .top, endPoint: .bottom))
                .frame(width: 22, height: 13)
            Capsule()
                .fill(aluminumTop)
                .frame(width: 38, height: 3.5)
        }
        .offset(y: 2)
    }

    private var macPro: some View {
        VStack(spacing: 0) {
            HStack(spacing: 32) {
                Capsule().stroke(Color(white: 0.82), lineWidth: 3).frame(width: 10, height: 8)
                Capsule().stroke(Color(white: 0.82), lineWidth: 3).frame(width: 10, height: 8)
            }
            .offset(y: 3)

            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(aluminumBody)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(.white.opacity(0.65), lineWidth: 0.9)
                    )
                VStack(spacing: 5.5) {
                    ForEach(0..<7, id: \.self) { row in
                        HStack(spacing: 5.5) {
                            ForEach(0..<(row.isMultiple(of: 2) ? 5 : 4), id: \.self) { _ in
                                Circle()
                                    .fill(Color(white: 0.36).opacity(0.55))
                                    .frame(width: 4.5, height: 4.5)
                            }
                        }
                    }
                }
                .padding(.vertical, 8)
            }
            .frame(width: 58, height: 68)

            HStack(spacing: 30) {
                Capsule().fill(Color(white: 0.76)).frame(width: 5, height: 7)
                Capsule().fill(Color(white: 0.76)).frame(width: 5, height: 7)
            }
            .offset(y: -2)
        }
        .offset(y: 1)
    }

    private var iPhone: some View {
        ZStack(alignment: .top) {
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(Color(white: 0.14))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .stroke(Color(white: 0.72).opacity(0.75), lineWidth: 1.4)
                )
            screenWallpaper
                .clipShape(RoundedRectangle(cornerRadius: 8.5, style: .continuous))
                .padding(3.2)
            Capsule()
                .fill(Color.black)
                .frame(width: 14, height: 4)
                .padding(.top, 6.5)
            VStack {
                Spacer()
                Capsule()
                    .fill(.white.opacity(0.7))
                    .frame(width: 16, height: 2)
                    .padding(.bottom, 6)
            }
        }
        .frame(width: 42, height: 82)
        .offset(y: 1)
    }

    private var iPad: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Color(white: 0.12))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .stroke(Color(white: 0.72).opacity(0.7), lineWidth: 1.3)
                )
            screenWallpaper
                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                .padding(4.5)
            VStack {
                Spacer()
                Capsule()
                    .fill(.white.opacity(0.65))
                    .frame(width: 28, height: 2.2)
                    .padding(.bottom, 7.5)
            }
        }
        .frame(width: 96, height: 68)
        .offset(y: 2)
    }

    private var server: some View {
        VStack(spacing: 5) {
            ForEach(0..<2, id: \.self) { unit in
                ZStack {
                    RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                        .fill(darkChassis)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                .stroke(.white.opacity(0.20), lineWidth: 0.85)
                        )
                    HStack(spacing: 8) {
                        HStack(spacing: 3) {
                            ForEach(0..<6, id: \.self) { _ in
                                Capsule()
                                    .fill(Color.white.opacity(0.14))
                                    .frame(width: 2.2, height: 11)
                            }
                        }
                        Spacer()
                        RoundedRectangle(cornerRadius: 2)
                            .fill(Color.coveeAqua.opacity(online ? (unit == 0 ? 0.65 : 0.30) : 0.12))
                            .frame(width: 16, height: 3.5)
                        Circle()
                            .fill(unit == 0 ? ledColor : (online ? Color.coveeAqua : Color(white: 0.40)))
                            .frame(width: 4.5, height: 4.5)
                            .shadow(color: online ? ledColor.opacity(0.7) : .clear, radius: 3)
                    }
                    .padding(.horizontal, 12)
                }
                .frame(width: 104, height: 25)
            }
        }
        .offset(y: 3)
    }

    private var workstation: some View {
        VStack(spacing: 0) {
            ZStack {
                RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                    .fill(Color(white: 0.13))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                            .stroke(Color(white: 0.55).opacity(0.45), lineWidth: 1)
                    )
                screenWallpaper
                    .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                    .padding(4.5)
            }
            .frame(width: 104, height: 64)

            Rectangle()
                .fill(Color(white: 0.32))
                .frame(width: 14, height: 12)
            Capsule()
                .fill(Color(white: 0.42))
                .frame(width: 42, height: 3.5)
        }
        .offset(y: 2)
    }
}
