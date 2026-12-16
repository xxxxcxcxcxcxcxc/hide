import SwiftUI

struct NavigationIcon: View {
    let destination: Destination

    var body: some View {
        Canvas { context, size in
            var path = Path()
            func line(_ points: [(CGFloat, CGFloat)], close: Bool = false) {
                guard let first = points.first else { return }
                path.move(to: CGPoint(x: first.0, y: first.1))
                for point in points.dropFirst() { path.addLine(to: CGPoint(x: point.0, y: point.1)) }
                if close { path.closeSubpath() }
            }
            func circle(_ x: CGFloat, _ y: CGFloat, _ radius: CGFloat) {
                path.addEllipse(in: CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2))
            }
            switch destination {
            case .overview:
                line([(3, 10), (12, 3), (21, 10), (21, 21), (3, 21)], close: true)
            case .identities:
                circle(12, 7, 4)
                path.move(to: CGPoint(x: 4, y: 22))
                path.addCurve(to: CGPoint(x: 20, y: 22), control1: CGPoint(x: 4, y: 12), control2: CGPoint(x: 20, y: 12))
            case .profiles:
                line([(2, 8), (12, 3), (22, 8), (12, 13)], close: true)
                line([(2, 13), (12, 18), (22, 13)])
                line([(2, 18), (12, 23), (22, 18)])
            case .servers:
                path.addRoundedRect(in: CGRect(x: 3, y: 3, width: 18, height: 18), cornerSize: CGSize(width: 2, height: 2))
                line([(3, 12), (21, 12)])
                circle(7, 7.5, 0.8)
                circle(7, 16.5, 0.8)
            case .routing:
                line([(5, 19), (11, 12), (12, 5)])
                line([(11, 12), (19, 15)])
                circle(5, 19, 2.2)
                circle(12, 5, 2.2)
                circle(19, 15, 2.2)
            case .bridges:
                path.move(to: CGPoint(x: 12, y: 2))
                path.addCurve(to: CGPoint(x: 12, y: 22), control1: CGPoint(x: 23, y: 9), control2: CGPoint(x: 24, y: 21))
                path.addCurve(to: CGPoint(x: 12, y: 2), control1: CGPoint(x: 0, y: 21), control2: CGPoint(x: 1, y: 9))
                path.move(to: CGPoint(x: 12, y: 3))
                path.addCurve(to: CGPoint(x: 12, y: 22), control1: CGPoint(x: 7, y: 10), control2: CGPoint(x: 7, y: 19))
                path.move(to: CGPoint(x: 12, y: 3))
                path.addCurve(to: CGPoint(x: 12, y: 22), control1: CGPoint(x: 17, y: 10), control2: CGPoint(x: 17, y: 19))
            case .inspector:
                circle(10, 10, 7)
                line([(15, 15), (22, 22)])
            case .settings:
                circle(12, 12, 8)
                circle(12, 12, 3)
                for angle in stride(from: 0.0, to: Double.pi * 2, by: Double.pi / 4) {
                    let x = CGFloat(cos(angle)), y = CGFloat(sin(angle))
                    line([(12 + 8 * x, 12 + 8 * y), (12 + 10 * x, 12 + 10 * y)])
                }
            }
            let scale = min(size.width, size.height) / 24
            context.stroke(path.applying(CGAffineTransform(scaleX: scale, y: scale)),
                           with: .foreground, style: StrokeStyle(lineWidth: 1.6 * scale, lineCap: .round, lineJoin: .round))
        }
        .frame(width: 22, height: 22)
        .accessibilityHidden(true)
    }
}
