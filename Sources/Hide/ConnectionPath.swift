import SwiftUI

/// The configured default route. The globe separately shows observed locations.
struct ConnectionPath: View {
    let policy: Policy
    var vpnName: String?
    var udpName: String?
    var animating = false
    @State private var started = Date.now
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        let count = policy.tcp == .chained ? 4 : 3
        VStack(spacing: 8) {
            HStack(alignment: .top, spacing: 0) {
                node("laptopcomputer", tr("This Mac"))
                if policy.tcp != .tor { node("shield", vpnName ?? "VPN", fallback: "VPN") }
                if policy.tcp.usesTor { node("point.3.connected.trianglepath.dotted", "Tor") }
                node("globe", tr("Internet"))
            }
            .background(alignment: .top) {
                if animating && !reduceMotion {
                    TimelineView(.animation(minimumInterval: 1.0 / 30)) { tick in
                        let seconds = max(0, tick.date.timeIntervalSince(started))
                        links(count: count, progress: seconds.truncatingRemainder(dividingBy: 1.8) / 1.8)
                    }
                    .onAppear { started = .now }
                } else {
                    links(count: count, progress: nil)
                }
            }
            if !policy.udp {
                Label(tr("UDP blocked"), systemImage: "lock")
                    .font(.callout).foregroundStyle(.secondary)
            } else if policy.tcp.usesTor || udpName != nil {
                Label("UDP → " + (udpName ?? "VPN"), systemImage: "arrow.up.arrow.down")
                    .font(.callout).lineLimit(1).help(udpName ?? "VPN")
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint(tr("Configured route"))
    }

    private func node(_ icon: String, _ name: String, fallback: String? = nil) -> some View {
        VStack(spacing: 4) {
            Image(systemName: icon).font(.system(size: 17, weight: .medium))
                .foregroundStyle(.tint).frame(width: 34, height: 34)
                .background(.tint.opacity(0.12), in: Circle()).accessibilityHidden(true)
            ViewThatFits(in: .horizontal) {
                Text(name).fixedSize()
                Text(fallback ?? name).minimumScaleFactor(0.85)
            }
            .font(.callout.weight(.medium)).lineLimit(1)
            .help(name).accessibilityLabel(name)
        }
        .frame(maxWidth: .infinity)
    }

    private func links(count: Int, progress: Double?) -> some View {
        Canvas { context, size in
            let step = size.width / CGFloat(count)
            for index in 0..<(count - 1) {
                let start = (CGFloat(index) + 0.5) * step + 22
                let end = start + step - 44
                guard end > start + 6 else { continue }
                var path = Path()
                path.move(to: CGPoint(x: start, y: 17))
                path.addLine(to: CGPoint(x: end, y: 17))
                path.move(to: CGPoint(x: end - 4, y: 13))
                path.addLine(to: CGPoint(x: end, y: 17))
                path.addLine(to: CGPoint(x: end - 4, y: 21))
                context.stroke(path, with: .color(.secondary.opacity(contrast == .increased ? 1 : 0.65)),
                               style: StrokeStyle(lineWidth: 1.25, lineCap: .round, lineJoin: .round))
                if let progress {
                    let t = progress * Double(count - 1) - Double(index)
                    if t >= 0 && t < 1 {
                        let x = start + (end - start) * t
                        var trail = Path()
                        trail.move(to: CGPoint(x: max(start, x - 18), y: 17))
                        trail.addLine(to: CGPoint(x: x, y: 17))
                        context.stroke(trail, with: .style(.tint.opacity(0.6)),
                                       style: StrokeStyle(lineWidth: 2, lineCap: .round))
                        context.fill(Path(ellipseIn: CGRect(x: x - 3.5, y: 13.5, width: 7, height: 7)),
                                     with: .style(.tint))
                    }
                }
            }
        }.frame(height: 34).accessibilityHidden(true)
    }
}
