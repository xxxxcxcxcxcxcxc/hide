import SwiftUI

/// A decorative strip outside the map, controls and observed network data.
struct SeasonalLandscape: View {
    let season: Appearance
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let paused = reduceMotion || phase != .active
        TimelineView(.animation(minimumInterval: 1.0 / 15, paused: paused)) { timeline in
            let time = reduceMotion ? 0 : timeline.date.timeIntervalSinceReferenceDate
            Canvas { context, size in
                guard size.height > 0 else { return }
                let scale = size.height / 120
                context.scaleBy(x: scale, y: scale)
                let scene = Landscape(width: size.width / scale, time: time, context: context)
                switch season {
                case .winter: scene.winter()
                case .spring: scene.spring()
                case .summer: scene.summer()
                case .autumn: scene.autumn()
                default: break
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

private struct Landscape {
    let width: CGFloat
    let time: Double
    let context: GraphicsContext

    // Stable positions keep the particles on continuous paths across frames.
    func unit(_ index: Int) -> CGFloat {
        let value = sin(Double(index) * 124.42 + 7.1) * 813.77
        return value - floor(value)
    }

    func cycle(_ i: Int, speed: Double) -> Double {
        (time * speed + unit(i)).truncatingRemainder(dividingBy: 1)
    }

    func sky(_ tint: Color) {
        context.fill(Path(CGRect(x: 0, y: 0, width: width, height: 120)),
                     with: .linearGradient(Gradient(colors: [.clear, tint]),
                                           startPoint: .zero, endPoint: CGPoint(x: 0, y: 95)))
    }

    func dot(_ x: CGFloat, _ y: CGFloat, _ radius: CGFloat, _ color: Color) {
        context.fill(Path(ellipseIn: CGRect(x: x-radius, y: y-radius, width: 2*radius, height: 2*radius)), with: .color(color))
    }

    func line(_ x: CGFloat, _ y: CGFloat, _ endX: CGFloat, _ endY: CGFloat, _ color: Color, _ weight: CGFloat = 1) {
        var path = Path()
        path.move(to: CGPoint(x: x, y: y))
        path.addLine(to: CGPoint(x: endX, y: endY))
        context.stroke(path, with: .color(color), lineWidth: weight)
    }

    func hill(_ y: CGFloat, _ crest: CGFloat, _ color: Color) {
        var path = Path()
        path.move(to: CGPoint(x: 0, y: y))
        path.addCurve(to: CGPoint(x: width, y: y-4),
                      control1: CGPoint(x: width * 0.4, y: y+crest),
                      control2: CGPoint(x: width * 0.65, y: y-crest))
        path.addLine(to: CGPoint(x: width, y: 120))
        path.addLine(to: CGPoint(x: 0, y: 120))
        path.closeSubpath()
        context.fill(path, with: .color(color))
    }

    func winter() {
        sky(.blue.opacity(0.35))
        let ice = Color(red: 0.71, green: 0.86, blue: 1)
        dot(width * 0.26, 44, 13, ice)
        dot(width * 0.26+5, 40, 12, Color(red: 0.06, green: 0.17, blue: 0.31))
        hill(84, 31, ice.opacity(0.38))
        for i in 0..<Int(width / 15) {
            pine(x: unit(i) * width, height: 14 + unit(i+5)*27, decorated: false)
        }
        hill(94, -21, ice.opacity(0.73))
        pine(x: width * 0.69, height: 62, decorated: true)
        hill(107, 18, ice)
        for i in 0..<Int(width / 3) {
            let y = cycle(i, speed: 0.048 + unit(i+8)*0.07)
            let x = width * unit(i+14) + sin(time * 0.7 + Double(i) + y*4)*6
            dot(x, y*120, 0.5 + unit(i+4), .white.opacity(min(0.9, y*6)))
        }
    }

    func pine(x: CGFloat, height: CGFloat, decorated: Bool) {
        let base: CGFloat = decorated ? 108 : 96
        let top = base-height
        let green = Color(red: 0.025, green: 0.17, blue: 0.21)
        for j in 0...2 {
            let half = height * (0.18 + CGFloat(j)*0.06)
            let y = top + CGFloat(j)*height*0.25
            var triangle = Path()
            triangle.move(to: CGPoint(x: x, y: y))
            triangle.addLine(to: CGPoint(x: x+half, y: y+height*0.49))
            triangle.addLine(to: CGPoint(x: x-half, y: y+height*0.49))
            triangle.closeSubpath()
            context.fill(triangle, with: .color(green.opacity(decorated ? 1 : 0.62)))
            if decorated {
                for k in -2...2 {
                    let light: Color = (k+j).isMultiple(of: 2) ? .yellow : .orange
                    let intensity = 0.7 + 0.3*sin(time*1.6 + Double(k*2+j))
                    dot(x + CGFloat(k)*half*0.34, y + height*0.38 - CGFloat(k*k), 1.5, light.opacity(intensity))
                }
            }
        }
        if decorated {
            dot(x, top, 7, .yellow.opacity(0.19))
            for j in 0..<5 {
                let angle = Double(j)*2 * .pi / 5
                line(x, top, x+sin(angle)*5, top-cos(angle)*5, .yellow, 2)
            }
        }
    }

    func summer() {
        sky(.cyan.opacity(0.34))
        let x = width * 0.71
        for i in 0..<12 {
            let a = Double(i) * .pi / 6 + time*0.07
            line(x+22*cos(a), 51+22*sin(a), x+28*cos(a), 51+28*sin(a), .yellow.opacity(0.7), 1.6)
        }
        dot(x, 51, 35, .yellow.opacity(0.08))
        dot(x, 51, 16, .yellow)
        hill(76, -34, Color(red: 0.31, green: 0.58, blue: 0.37))
        hill(90, 38, Color(red: 0.08, green: 0.37, blue: 0.25))
        hill(108, -23, Color(red: 0.04, green: 0.23, blue: 0.14))
        for i in 0..<Int(width / 1.7) {
            let start = unit(i)*width
            let end = start + sin(time * 1.4 + start/35)*4 + unit(i+4)*8-4
            let y = 116 - unit(i+3)*22
            line(start, 120, end, y, .green.opacity(0.24 + unit(i+1)*0.5), 1.6)
            if i.isMultiple(of: 8) { dot(end, y, 1.6, i.isMultiple(of: 16) ? .yellow : .white) }
        }
    }

    func spring() {
        sky(.mint.opacity(0.35))
        hill(71, -18, .teal.opacity(0.72))
        for i in 0..<Int(width / 17) {
            let t = cycle(i, speed: 0.23)
            let x = width * unit(i+17)
            let y = 78 + unit(i+11)*40
            let ring = CGRect(x: x-22*t, y: y-5*t, width: 44*t, height: 10*t)
            context.stroke(Path(ellipseIn: ring), with: .color(.white.opacity(0.55*(1-t))), lineWidth: 1)
        }
        let bark = Color(red: 0.28, green: 0.2, blue: 0.24)
        let reach = min(width * 0.6, 160)
        line(0, 67, reach*0.43, 42, bark, 4)
        line(reach*0.43, 42, reach, 33, bark, 2.8)
        for i in 0..<16 {
            let x = reach * CGFloat(i)/16
            let y = max(67-58*x/reach, 49-16*x/reach)
            let tip = y + (i.isMultiple(of: 2) ? -1.0 : 1.0) * (5+unit(i)*17)
            let end = x + 5 + unit(i+5)*17
            line(x, y, end, tip, bark, 1.6)
            for k in 0..<5 {
                let a = Double(k)*2 * .pi / 5
                dot(end+cos(a)*4, tip+sin(a)*4, 3.4, Color(red: 1, green: 0.72, blue: 0.81))
            }
            dot(end, tip, 2, .yellow)
            let t = cycle(i, speed: 0.09)
            dot(end+t*54 + sin(time+Double(i))*4, tip+(92-tip)*t, 2, .white.opacity(1-t))
        }
    }

    func autumn() {
        sky(.orange.opacity(0.24))
        hill(91, 23, .brown.opacity(0.65))
        hill(106, -22, .black.opacity(0.55))
        for i in 0..<Int(width / 2.5) {
            let y = cycle(i, speed: 0.75 + unit(i+1)*0.42)
            let x = unit(i+41)*(width+22)-22*y
            line(x, y*120, x-1.6, y*120+9, .white.opacity(0.16 * min(1,y*6)), 0.8)
        }
        for i in 0..<Int(width / 11) {
            let t = cycle(i, speed: 0.064 + unit(i+19)*0.09)
            let angle = time*0.94 + Double(i*2)
            var c = context
            c.translateBy(x: unit(i+3)*width + sin(angle)*13, y: t*133-5)
            c.rotate(by: .radians(sin(angle)*1.3+0.6))
            c.scaleBy(x: 0.65+0.31*cos(angle), y: 1)
            var leaf = Path()
            leaf.move(to: CGPoint(x: 0, y: -8))
            leaf.addQuadCurve(to: CGPoint(x: 0, y: 7), control: CGPoint(x: -10, y: 2))
            leaf.addQuadCurve(to: CGPoint(x: 0, y: -8), control: CGPoint(x: 10, y: 1))
            let colors: [Color] = [.brown, .orange, Color(red: 0.43, green: 0.13, blue: 0.05)]
            c.fill(leaf, with: .color(colors[i % colors.count].opacity(min(0.94,t*8))))
            c.stroke(Path(CGRect(x: 0, y: -4, width: 0.4, height: 13)), with: .color(.black.opacity(0.48)))
        }
    }
}
