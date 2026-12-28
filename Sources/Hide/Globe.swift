import SwiftUI

/// The same cropped orthographic globe is used before and during a connection.
/// Each branch starts at the same origin. Links show estimated logical hops.
struct Globe: View {
    let routes: [ObservedRoute]
    let accent: Color
    let emptyMessage: String
    @State private var manualCamera: Camera?
    @GestureState private var drag = CGSize.zero

    private struct Camera: Equatable {
        var longitude: Double = 10
        var latitude: Double = 4

        func shifted(_ offset: CGSize) -> Self {
            .init(longitude: (longitude - offset.width * 0.22).truncatingRemainder(dividingBy: 360),
                  latitude: min(89, max(-135, latitude + offset.height * 0.22)))
        }

        func project(_ longitude: Double, _ latitude: Double) -> Projection {
            let degrees = Double.pi / 180
            let lon = (longitude - self.longitude) * degrees
            let lat = latitude * degrees, base = self.latitude * degrees
            return .init(x: cos(lat) * sin(lon),
                         y: sin(base) * cos(lat) * cos(lon) - cos(base) * sin(lat),
                         z: sin(base) * sin(lat) + cos(base) * cos(lat) * cos(lon))
        }
    }

    private struct Projection {
        var x, y, z: Double
        var point: CGPoint { CGPoint(x: x, y: y) }
        var visible: Bool { z >= 0 }
        var angle: Double { atan2(y, x) }
        func crossing(to other: Self) -> Double {
            let t = z / (z - other.z)
            return atan2(y + t * (other.y - y), x + t * (other.x - x))
        }
    }

    private static func rings(_ resource: String) -> [[[Double]]] {
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle.main
        #endif
        guard let url = bundle.url(forResource: resource, withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let rings = try? JSONDecoder().decode([[[Double]]].self, from: data) else { return [] }
        return rings
    }

    private static let defaultLand: Path = {
        var result = Path()
        for ring in rings("coast") {
            let points = ring.compactMap { coordinates in
                coordinates.count == 2 ? Camera().project(coordinates[0], coordinates[1]).point : nil
            }
            guard !points.isEmpty else { continue }
            result.addLines(points)
            result.closeSubpath()
        }
        return result
    }()
    private static let worldLand = rings("world-coast")

    private var automaticCamera: Camera {
        let places = routes.flatMap(\.places).compactMap { $0 }
        let original = Camera()
        // Preserve the original crop before a connection.
        if places.isEmpty { return original }
        guard let first = places.first else { return original }
        let d = Double.pi / 180
        let sum = places.reduce((x: 0.0, y: 0.0, z: 0.0)) { result, place in
            let lon = place.longitude * d, lat = place.latitude * d
            return (result.x + cos(lat) * cos(lon), result.y + cos(lat) * sin(lon), result.z + sin(lat))
        }
        let length = hypot(hypot(sum.x, sum.y), sum.z)
        let longitude = length > 0.01 ? atan2(sum.y, sum.x) / d : first.longitude
        let latitude = length > 0.01 ? atan2(sum.z, hypot(sum.x, sum.y)) / d : first.latitude
        return .init(longitude: longitude, latitude: latitude)
    }

    private var camera: Camera { (manualCamera ?? automaticCamera).shifted(drag) }

    private func land(camera: Camera) -> Path {
        if camera == Camera() { return Self.defaultLand }
        var path = Path()
        for ring in Self.worldLand {
            let points = ring.compactMap { coordinates in
                coordinates.count == 2 ? camera.project(coordinates[0], coordinates[1]) : nil
            }
            guard points.contains(where: \.visible), let previous = points.last else { continue }
            func horizonPoint(_ angle: Double) -> CGPoint { CGPoint(x: cos(angle), y: sin(angle)) }
            func arc(from: Double, to: Double) {
                let delta = atan2(sin(to - from), cos(to - from))
                let steps = max(1, Int(ceil(abs(delta) * 24)))
                for step in 1...steps {
                    path.addLine(to: horizonPoint(from + delta * Double(step) / Double(steps)))
                }
            }
            path.move(to: previous.visible ? previous.point : horizonPoint(previous.angle))
            var prior = previous
            for point in points {
                if prior.visible && point.visible { path.addLine(to: point.point) }
                else if prior.visible {
                    let crossing = prior.crossing(to: point)
                    path.addLine(to: horizonPoint(crossing))
                    arc(from: crossing, to: point.angle)
                } else if point.visible {
                    let crossing = prior.crossing(to: point)
                    arc(from: prior.angle, to: crossing)
                    path.addLine(to: point.point)
                } else { arc(from: prior.angle, to: point.angle) }
                prior = point
            }
            path.closeSubpath()
        }
        return path
    }

    private struct LabelPin {
        let place: GeoPlace
        let point: CGPoint
        let exit: Bool
    }

    private func graticule(_ camera: Camera) -> Path {
        var path = Path()
        func line(_ points: [Projection]) {
            var drawing = false
            for point in points {
                if point.visible {
                    if drawing { path.addLine(to: point.point) }
                    else { path.move(to: point.point) }
                }
                drawing = point.visible
            }
        }
        for longitude in stride(from: -180, to: 180, by: 15) {
            line(stride(from: -90, through: 90, by: 2).map { camera.project(Double(longitude), Double($0)) })
        }
        for latitude in stride(from: -75, through: 75, by: 15) {
            line(stride(from: -180, through: 180, by: 2).map { camera.project(Double($0), Double(latitude)) })
        }
        return path
    }

    var body: some View {
        Canvas { context, size in
            let camera = camera
            let focus = automaticCamera
            let points = routes.flatMap(\.places).compactMap { $0 }.map { focus.project($0.longitude, $0.latitude) }
            let dx = points.map { abs($0.x) }.max() ?? 0
            let dy = points.map { abs($0.y) }.max() ?? 0
            let fit = min(1500, max(1, size.width / 2 - 84) / max(dx, 0.01),
                          max(1, size.height / 2 - 65) / max(dy, 0.01))
            let radius = points.isEmpty ? min(max(size.width * 0.56, 295), 590) : fit
            let center = CGPoint(x: size.width / 2, y: points.isEmpty ? radius + 24 : size.height / 2 + 10)
            let sphere = Path(ellipseIn: CGRect(x: center.x - radius, y: center.y - radius,
                                                width: 2 * radius, height: 2 * radius))
            let transform = CGAffineTransform(translationX: center.x, y: center.y)
                .scaledBy(x: radius, y: radius)
            let area = land(camera: camera).applying(transform)
            var geography = context
            geography.clip(to: sphere)
            geography.fill(sphere, with: .radialGradient(
                Gradient(colors: [accent.opacity(0.10), .primary.opacity(0.025), .primary.opacity(0.01)]),
                center: CGPoint(x: center.x - radius * 0.22, y: 16), startRadius: 0, endRadius: radius * 1.18))
            geography.fill(area, with: .linearGradient(
                Gradient(colors: [.primary.opacity(0.13), .primary.opacity(0.035)]),
                startPoint: CGPoint(x: center.x, y: 24), endPoint: CGPoint(x: center.x, y: size.height)))
            geography.stroke(graticule(camera).applying(transform), with: .color(.primary.opacity(0.15)), lineWidth: 0.6)
            geography.stroke(area, with: .color(.primary.opacity(0.47)), lineWidth: 0.7)
            var hatching = Path()
            for y in stride(from: 0.0, through: size.height, by: 4) {
                hatching.move(to: CGPoint(x: 0, y: y))
                hatching.addLine(to: CGPoint(x: size.width, y: y))
            }
            var landLayer = geography
            landLayer.clip(to: area)
            landLayer.stroke(hatching, with: .color(.primary.opacity(0.09)), lineWidth: 1)
            context.stroke(sphere, with: .linearGradient(
                Gradient(colors: [accent.opacity(0.70), .primary.opacity(0.19), .clear]),
                startPoint: CGPoint(x: center.x, y: 24), endPoint: CGPoint(x: center.x, y: size.height)), lineWidth: 1.15)

            var pins = [LabelPin]()
            var occupied = [CGRect(x: 0, y: 0, width: 126, height: 52)]
            var origin: CGPoint?
            for route in routes {
                var previous = origin
                var gap = false
                for location in route.places {
                    guard let place = location else { gap = true; continue }
                    let projection = camera.project(place.longitude, place.latitude)
                    guard projection.visible else { previous = nil; continue }
                    let point = projection.point.applying(transform)
                    if route.kind == .origin { origin = point }
                    if let previous, hypot(point.x - previous.x, point.y - previous.y) > 2 {
                        var path = Path()
                        path.move(to: previous)
                        let control = CGPoint(x: (previous.x + point.x) / 2, y: min(point.y, previous.y) - 36)
                        path.addQuadCurve(to: point, control: control)
                        for i in 1..<32 {
                            let t = CGFloat(i) / 32
                            let u = 1 - t
                            let x = u * u * previous.x + 2 * t * u * control.x + t * t * point.x
                            let y = u * u * previous.y + 2 * t * u * control.y + t * t * point.y
                            occupied.append(CGRect(x: x - 4, y: y - 4, width: 8, height: 8))
                        }
                        geography.stroke(path, with: .color(accent.opacity(0.18)), lineWidth: 5)
                        geography.stroke(path, with: .color(accent), style: StrokeStyle(lineWidth: 1.7, lineCap: .round, dash: gap ? [4, 5] : []))
                    }
                    gap = false
                    previous = point
                    guard point.x >= 6, point.x <= size.width - 6, point.y >= 6, point.y <= size.height - 6 else { continue }
                    if !pins.contains(where: { hypot($0.point.x - point.x, $0.point.y - point.y) < 5 }) {
                        pins.append(.init(place: place, point: point, exit: route.kind == .exit))
                    }
                }
            }
            occupied += pins.map { CGRect(x: $0.point.x - 10, y: $0.point.y - 10, width: 20, height: 20) }
            for pin in pins {
                let point = pin.point
                context.fill(Path(ellipseIn: CGRect(x: point.x - 9, y: point.y - 9, width: 18, height: 18)),
                             with: .color(accent.opacity(0.25)))
                let marker = Path(ellipseIn: CGRect(x: point.x - 5, y: point.y - 5, width: 10, height: 10))
                if pin.exit { context.stroke(marker, with: .color(accent), lineWidth: 2) }
                else { context.fill(marker, with: .color(accent)) }
                context.fill(Path(ellipseIn: CGRect(x: point.x - 2, y: point.y - 2, width: 4, height: 4)), with: .color(.white))
                let label = context.resolve(Text(pin.place.title).font(.system(size: 12, weight: .medium, design: .monospaced)))
                let labelSize = label.measure(in: CGSize(width: 175, height: 24))
                let leftFirst = point.x > size.width * 0.55
                let sides = leftFirst ? [-1.0, 1.0] : [1.0, -1.0]
                for offsetY in [-18.0, 18.0, -38.0, 38.0] {
                    var found = false
                    for side in sides {
                        let anchor = CGPoint(x: point.x + side * 17, y: point.y + offsetY)
                        let rect = CGRect(x: side < 0 ? anchor.x - labelSize.width : anchor.x,
                                          y: anchor.y - labelSize.height / 2, width: labelSize.width, height: labelSize.height)
                        guard CGRect(x: 5, y: 5, width: size.width - 10, height: size.height - 10).contains(rect),
                              !occupied.contains(where: { $0.intersects(rect) }) else { continue }
                        var leader = Path()
                        leader.move(to: CGPoint(x: point.x + side * 5, y: point.y + (offsetY < 0 ? -4 : 4)))
                        leader.addLine(to: anchor)
                        context.stroke(leader, with: .color(.primary.opacity(0.7)), lineWidth: 1)
                        context.draw(label, at: anchor, anchor: side < 0 ? .trailing : .leading)
                        occupied.append(rect.insetBy(dx: -4, dy: -3))
                        found = true
                        break
                    }
                    if found { break }
                }
            }
        }
        .onChange(of: routes) { manualCamera = nil }
        .frame(height: 300)
        .background(.primary.opacity(0.035))
        .contentShape(Rectangle())
        .gesture(DragGesture().updating($drag) { value, state, _ in state = value.translation }
            .onEnded { value in manualCamera = (manualCamera ?? automaticCamera).shifted(value.translation) })
        .overlay(alignment: .bottomTrailing) {
            if routes.isEmpty {
                Text(emptyMessage)
                    .font(.callout)
                    .padding(.horizontal, 10).padding(.vertical, 5)
                    .background(.regularMaterial, in: CutPanel(cut: 5))
                    .padding(12)
                    .allowsHitTesting(false)
            }
        }
        .overlay(alignment: .topTrailing) {
            if manualCamera != nil {
                Button { manualCamera = nil } label: {
                    Image(systemName: "location.viewfinder")
                        .frame(width: 30, height: 30)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain).padding(12)
                .help("Recenter globe")
                .accessibilityLabel("Recenter globe")
            }
        }
        .clipShape(CutPanel())
        .overlay {
            CutPanel().stroke(.primary.opacity(0.18), lineWidth: 1).allowsHitTesting(false)
        }
        .accessibilityLabel(routes.isEmpty ? emptyMessage : routes.map { $0.title + " " + $0.summary }.joined(separator: ". "))
    }
}
