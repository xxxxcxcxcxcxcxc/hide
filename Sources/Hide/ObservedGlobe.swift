import SwiftUI

struct ObservedRoute: Equatable {
    let title: String
    let places: [GeoPlace?]
    var summary: String {
        places.map { $0?.title ?? "Unknown" }.joined(separator: " → ")
    }
}

/// A rotatable orthographic globe for observed, approximate endpoint locations.
struct ObservedGlobe: View {
    let routes: [ObservedRoute]
    let accent: Color
    @State private var rotation = CGSize.zero
    @GestureState private var drag = CGSize.zero

    private static let coast: [[[Double]]] = {
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle.main
        #endif
        guard let url = bundle.url(forResource: "world-coast", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let rings = try? JSONDecoder().decode([[[Double]]].self, from: data) else { return [] }
        return rings
    }()

    private var center: (Double, Double) {
        let places = routes.flatMap(\.places).compactMap { $0 }
        let scale = Double.pi / 180
        var (x, y, z) = (0.0, 0.0, 0.0)
        for place in places {
            let lon = place.longitude * scale, lat = place.latitude * scale
            x += cos(lat) * cos(lon); y += cos(lat) * sin(lon); z += sin(lat)
        }
        if hypot(hypot(x, y), z) < 0.01 { return (places.first?.longitude ?? 10, places.first?.latitude ?? 4) }
        return (atan2(y, x) / scale, atan2(z, hypot(x, y)) / scale)
    }

    var body: some View {
        VStack(spacing: 8) {
            Canvas { context, size in
                let radius = min(size.width * 0.43, size.height * 0.45)
                let origin = CGPoint(x: size.width / 2, y: size.height / 2)
                let lon0 = center.0 - (rotation.width + drag.width) * 0.7
                let lat0 = min(89, max(-89, center.1 + (rotation.height + drag.height) * 0.7))
                let scale = Double.pi / 180
                func project(_ lon: Double, _ lat: Double) -> CGPoint? {
                    let longitude = (lon - lon0) * scale
                    let latitude = lat * scale, base = lat0 * scale
                    let visible = sin(base) * sin(latitude) + cos(base) * cos(latitude) * cos(longitude)
                    guard visible >= 0 else { return nil }
                    return CGPoint(x: origin.x + radius * cos(latitude) * sin(longitude),
                        y: origin.y - radius * (cos(base) * sin(latitude) - sin(base) * cos(latitude) * cos(longitude)))
                }
                let sphere = Path(ellipseIn: CGRect(x: origin.x - radius, y: origin.y - radius,
                                                     width: 2 * radius, height: 2 * radius))
                var geography = context
                geography.clip(to: sphere)
                geography.fill(sphere, with: .radialGradient(
                    Gradient(colors: [.primary.opacity(0.16), .primary.opacity(0.035)]),
                    center: CGPoint(x: origin.x - radius/3, y: origin.y - radius/2),
                    startRadius: 0, endRadius: radius * 1.4))
                var coastline = Path()
                for ring in Self.coast {
                    var visible = false
                    for pair in ring {
                        guard pair.count == 2, let point = project(pair[0], pair[1]) else {
                            visible = false
                            continue
                        }
                        if visible { coastline.addLine(to: point) }
                        else { coastline.move(to: point); visible = true }
                    }
                }
                geography.stroke(coastline, with: .color(.primary.opacity(0.43)), lineWidth: 0.65)
                context.stroke(sphere, with: .color(.primary.opacity(0.37)), lineWidth: 1)
                var labelIndex = 0
                for route in routes {
                    var prior: CGPoint?
                    for place in route.places {
                        guard let place, let point = project(place.longitude, place.latitude) else {
                            prior = nil
                            continue
                        }
                        if let prior {
                            var path = Path()
                            path.move(to: prior)
                            path.addQuadCurve(to: point, control: CGPoint(x: (prior.x + point.x)/2,
                                                                         y: min(prior.y, point.y) - 20))
                            context.stroke(path, with: .color(accent.opacity(0.2)), lineWidth: 4)
                            context.stroke(path, with: .color(accent), lineWidth: 1.5)
                        }
                        prior = point
                        context.fill(Path(ellipseIn: CGRect(x: point.x-7, y: point.y-7, width: 14, height: 14)),
                                     with: .color(accent.opacity(0.24)))
                        context.fill(Path(ellipseIn: CGRect(x: point.x-3, y: point.y-3, width: 6, height: 6)),
                                     with: .color(accent))
                        let offset: CGFloat = (labelIndex.isMultiple(of: 2) ? -17 : 17)
                        labelIndex += 1
                        let label = CGPoint(x: min(size.width - 50, max(50, point.x)), y: min(size.height - 12, max(12, point.y + offset)))
                        context.draw(Text(place.title).font(.system(size: 11, weight: .medium)), at: label)
                    }
                }
            }
            .frame(height: 264)
            .gesture(DragGesture().updating($drag) { gesture, value, _ in value = gesture.translation }
                .onEnded { value in
                    rotation.width = (rotation.width + value.translation.width).truncatingRemainder(dividingBy: 514)
                    rotation.height = min(240, max(-240, rotation.height + value.translation.height))
                })
            .onChange(of: routes) { rotation = .zero }
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(routes.enumerated()), id: \.offset) { _, route in
                        Text(route.title).font(.caption.weight(.semibold))
                        if !route.places.isEmpty {
                            Text(route.summary).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                Spacer()
                GeolocationAttribution()
            }
            .padding(.horizontal, 12).padding(.bottom, 10)
        }
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .accessibilityLabel(routes.map { $0.title + " " + $0.summary }.joined(separator: ". "))
    }
}

struct GeolocationAttribution: View {
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button {
            openURL(URL(string: "https://db-ip.com")!)
        } label: {
            Text(GeoLocation.attribution).font(.caption2).foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
        .help("Open DB-IP data attribution")
    }
}
