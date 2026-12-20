import AppKit

enum MenuIcon {
    static let normal = make(false)
    static let warning = make(true)

    private static func make(_ alert: Bool) -> NSImage {
        let size = NSSize(width: alert ? 25 : 20, height: 18)
        let image = NSImage(size: size, flipped: true) { _ in
            NSColor.black.set()

            // Both waves share a centre and angle, keeping the gap even at the tips.
            for radius: CGFloat in [12.5, 9.25] {
                let arc = NSBezierPath()
                arc.appendArc(withCenter: NSPoint(x: 10, y: 14), radius: radius,
                              startAngle: -130, endAngle: -50)
                arc.lineCapStyle = .round
                arc.lineWidth = 1.6
                arc.stroke()
            }

            // Leave a clear ring around the pupil at menu bar scale.
            let eye = NSBezierPath()
            eye.move(to: NSPoint(x: 2, y: 12.25))
            eye.curve(to: NSPoint(x: 18, y: 12.25),
                      controlPoint1: NSPoint(x: 6.25, y: 6.55),
                      controlPoint2: NSPoint(x: 13.75, y: 6.55))
            eye.curve(to: NSPoint(x: 2, y: 12.25),
                      controlPoint1: NSPoint(x: 13.75, y: 17.95),
                      controlPoint2: NSPoint(x: 6.25, y: 17.95))
            eye.close()
            eye.lineJoinStyle = .round
            eye.lineWidth = 1.5
            eye.stroke()
            NSBezierPath(ovalIn: NSRect(x: 8, y: 10.25, width: 4, height: 4)).fill()

            if alert {
                NSBezierPath(roundedRect: NSRect(x: 21.5, y: 2, width: 2, height: 10),
                             xRadius: 1, yRadius: 1).fill()
                NSBezierPath(ovalIn: NSRect(x: 21.25, y: 14, width: 2.5, height: 2.5)).fill()
            }
            return true
        }
        image.isTemplate = true
        return image
    }
}
