import AppKit

enum MenuIcon {
    static let normal = make(false)
    static let warning = make(true)

    private static func make(_ alert: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: alert ? 24 : 20, height: 18), flipped: true) { _ in
            NSColor.black.set()
            func wave(_ inset: CGFloat, _ top: CGFloat, _ drop: CGFloat) {
                let path = NSBezierPath()
                path.move(to: NSPoint(x: inset, y: top + drop))
                path.curve(to: NSPoint(x: 20 - inset, y: top + drop),
                           controlPoint1: NSPoint(x: inset + (10-inset)*0.58, y: top-drop/3),
                           controlPoint2: NSPoint(x: 20-inset-(10-inset)*0.58, y: top-drop/3))
                path.lineWidth = 1.65
                path.lineCapStyle = .round
                path.stroke()
            }
            wave(1.5, 1.5, 3)
            wave(4.5, 5, 1.9)
            let eye = NSBezierPath()
            eye.move(to: NSPoint(x: 2.5,y: 12.5))
            eye.curve(to: NSPoint(x: 17.5,y: 12.5), controlPoint1: NSPoint(x: 6.5,y: 7.1), controlPoint2: NSPoint(x: 13.5,y: 7.1))
            eye.curve(to: NSPoint(x: 2.5,y: 12.5), controlPoint1: NSPoint(x: 13.5,y: 17.9), controlPoint2: NSPoint(x: 6.5,y: 17.9))
            eye.close()
            eye.lineJoinStyle = .round
            eye.lineWidth = 1.55
            eye.stroke()
            NSBezierPath(ovalIn: NSRect(x: 8,y: 10.5,width: 4,height: 4)).fill()
            if alert {
                NSBezierPath(roundedRect: NSRect(x: 20.5,y: 3,width: 2.5,height: 9),xRadius: 1.25,yRadius: 1.25).fill()
                NSBezierPath(ovalIn: NSRect(x: 20.25,y: 13.5,width: 3,height: 3)).fill()
            }
            return true
        }
        image.isTemplate = true
        return image
    }
}
