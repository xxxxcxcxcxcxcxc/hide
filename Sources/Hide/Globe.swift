import SwiftUI

struct Globe: View {
    let cities: [String]
    let accent: Color
    var live = false
    var blocked = false
    private static let pins = ["London": (-0.12,51.5), "Frankfurt": (8.68,50.11),
                               "Stockholm": (18.07,59.33), "Paris": (2.35,48.86)]
    // Orthographic projection showing the Atlantic and Europe, using Natural Earth 1:50m land.
    static func project(_ longitude: Double, _ latitude: Double) -> CGPoint {
        let d = Double.pi / 180
        let lat = latitude * d, lon = (longitude - 10) * d, center = 4 * d
        return CGPoint(x: cos(lat) * sin(lon),
                       y: sin(center) * cos(lat) * cos(lon) - cos(center) * sin(lat))
    }
    static let land: Path = {
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle.main
        #endif
        guard let url = bundle.url(forResource: "coast", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let rings = try? JSONDecoder().decode([[[Double]]].self, from: data) else { return Path() }
        var result = Path()
        for ring in rings {
            result.addLines(ring.map { project($0[0], $0[1]) })
            result.closeSubpath()
        }
        return result
    }()

    var body: some View {
        Canvas { context, size in
            let radius = min(max(size.width * 0.56, 295), 590)
            let center = CGPoint(x: size.width / 2, y: radius + 24)
            let sphere = Path(ellipseIn: CGRect(x: center.x - radius, y: 24,
                                                width: 2 * radius, height: 2 * radius))
            let transform = CGAffineTransform(translationX: center.x, y: center.y)
                .scaledBy(x: radius, y: radius)
            let area = Self.land.applying(transform)
            var geography = context
            geography.clip(to: sphere)
            geography.fill(sphere, with: .radialGradient(
                Gradient(colors: [.primary.opacity(0.17), .primary.opacity(0.035), .primary.opacity(0.02)]),
                center: CGPoint(x: center.x - radius * 0.22, y: 16),
                startRadius: 0,
                endRadius: radius * 1.18
            ))
            geography.fill(area, with: .linearGradient(
                Gradient(colors: [.primary.opacity(0.18), .primary.opacity(0.07)]),
                startPoint: CGPoint(x: center.x, y: 24),
                endPoint: CGPoint(x: center.x, y: size.height)
            ))
            geography.stroke(area, with: .color(.primary.opacity(0.32)), lineWidth: 0.65)
            context.stroke(sphere, with: .linearGradient(
                Gradient(colors: [.primary.opacity(0.57), .primary.opacity(0.19), .clear]),
                startPoint: CGPoint(x: center.x, y: 24),
                endPoint: CGPoint(x: center.x, y: size.height)
            ), lineWidth: 1.15)
            let tint = accent
            var previous: CGPoint?
            for city in cities {
                guard let (lon, lat) = Self.pins[city] else { continue }
                let point = Self.project(lon, lat).applying(transform)
                if let previous {
                    var path = Path()
                    path.move(to: previous)
                    path.addQuadCurve(to: point, control: CGPoint(x: (previous.x + point.x)/2,
                                                                 y: min(point.y, previous.y) - 36))
                    context.stroke(path, with: .color(tint.opacity(0.18)), lineWidth: 5)
                    context.stroke(path, with: .color(tint), style: StrokeStyle(lineWidth: 1.7, lineCap: .round))
                }
                previous = point
                context.fill(Path(ellipseIn: CGRect(x: point.x-9,y: point.y-9,width: 18,height: 18)),
                             with: .color(tint.opacity(0.25)))
                context.fill(Path(ellipseIn: CGRect(x: point.x-5,y: point.y-5,width: 10,height: 10)), with: .color(tint))
                context.fill(Path(ellipseIn: CGRect(x: point.x-3,y: point.y-3,width: 6,height: 6)), with: .color(.white))
                let left = city == "London" || city == "Paris"
                let offset: CGFloat = left ? -17 : 17
                var leader = Path()
                leader.move(to: CGPoint(x: point.x + (left ? -5 : 5), y: point.y - 4))
                leader.addLine(to: CGPoint(x: point.x + offset, y: point.y - 15))
                context.stroke(leader, with: .color(.primary.opacity(0.7)), lineWidth: 1)
                context.draw(Text(city).font(.system(size: 12, weight: .medium)), at: CGPoint(x: point.x + offset, y: point.y - 18),
                             anchor: left ? .trailing : .leading)
            }
        }
        .background(.primary.opacity(0.035))
        .overlay {
            if cities.isEmpty {
                Text(live && !blocked ? "Geographic route unavailable" : "Blocked by profile")
                    .padding().background(.regularMaterial, in: Capsule())
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .accessibilityLabel(live ? (blocked ? "Blocked by profile" : "Geographic route unavailable") :
            (cities.isEmpty ? "Illustrative route, blocked by profile" : "Illustrative route, " + cities.joined(separator: " to ")))
    }
}
