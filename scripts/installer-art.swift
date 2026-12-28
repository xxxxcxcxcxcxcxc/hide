import AppKit

let canvas = NSSize(width: 680, height: 420)
let cream = NSColor(srgbRed: 0.95, green: 0.93, blue: 0.85, alpha: 1)
let coral = NSColor(srgbRed: 1, green: 0.33, blue: 0.22, alpha: 1)
let brand = NSImage(contentsOfFile: "Sources/Hide/Resources/Wordmark.svg")!
func draw(_ scale: Int, preview: Bool = false) throws {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 680 * scale, pixelsHigh: 420 * scale,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    bitmap.size = canvas
    NSGraphicsContext.saveGraphicsState()
    defer { NSGraphicsContext.restoreGraphicsState() }
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)!
    let bounds = NSRect(origin: .zero, size: canvas)
    NSColor(white: 0.062, alpha: 1).setFill()
    bounds.fill()
    for i in 0..<26 {
        let radius = CGFloat(28 + i * 9)
        let ring = NSBezierPath(ovalIn: NSRect(x: 623 - radius, y: 398 - radius * 1.12,
                                               width: radius * 2, height: radius * 2.24))
        ring.lineWidth = 1.2
        coral.withAlphaComponent(0.30 - CGFloat(i) * 0.011).setStroke()
        ring.stroke()
    }
    func label(_ text: String, in rect: NSRect, size: CGFloat, color: NSColor, center: Bool = false) {
        let style = NSMutableParagraphStyle()
        style.alignment = center ? .center : .left
        (text as NSString).draw(in: rect, withAttributes: [.paragraphStyle: style, .foregroundColor: color,
            .font: NSFont.systemFont(ofSize: size, weight: .medium)])
    }
    brand.draw(in: NSRect(x: 44, y: 338, width: 156, height: 52))
    label("Drag Hide! to Applications", in: NSRect(x: 46, y: 287, width: 550, height: 36), size: 25, color: cream)
    for x in [CGFloat(165), 515] {
        let panel = NSRect(x: x - 107, y: 84, width: 214, height: 193)
        cream.setFill()
        NSBezierPath(roundedRect: panel, xRadius: 24, yRadius: 24).fill()
        if preview {
            let app = x == 165
            let file = app ? ".build/packaged/Hide.app" : "/Applications"
            let icon = NSWorkspace.shared.icon(forFile: URL(fileURLWithPath: file).path)
            icon.draw(in: NSRect(x: x - 54, y: 141, width: 108, height: 108))
            label(app ? "Hide" : "Applications", in: NSRect(x: x - 102, y: 112, width: 204, height: 24),
                  size: 13, color: .black, center: true)
        }
    }
    let arrow = NSBezierPath()
    arrow.move(to: NSPoint(x: 306, y: 195))
    arrow.line(to: NSPoint(x: 374, y: 195))
    arrow.move(to: NSPoint(x: 353, y: 216))
    arrow.line(to: NSPoint(x: 374, y: 195))
    arrow.line(to: NSPoint(x: 353, y: 174))
    coral.setStroke()
    arrow.lineCapStyle = .round
    arrow.lineJoinStyle = .round
    arrow.lineWidth = 6
    arrow.stroke()
    label("Then open Hide! from your Applications folder.", in: NSRect(x: 0, y: 24, width: 680, height: 26),
          size: 15, color: cream.withAlphaComponent(0.82), center: true)
    let path = preview ? ".build/installer/Preview.png" : ".build/installer/Art-\(scale).tiff"
    try bitmap.representation(using: preview ? .png : .tiff, properties: [:])!.write(to: URL(fileURLWithPath: path))
}
try draw(1)
try draw(2)
try draw(2, preview: true)
