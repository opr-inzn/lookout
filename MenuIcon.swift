import AppKit

enum MenuIcon {
    static let normal = make(false)
    static let warning = make(true)

    private static func make(_ alert: Bool) -> NSImage {
        let size = NSSize(width: 20, height: 18)
        let image = NSImage(size: size, flipped: true) { _ in
            NSColor.black.set()

            // A continuous rim keeps the two open quadrants visible on either menu bar tint.
            let disc = NSBezierPath(ovalIn: NSRect(x: 2, y: 1, width: 16, height: 16))
            NSGraphicsContext.saveGraphicsState()
            disc.addClip()
            NSRect(x: 2, y: 1, width: 8, height: 8).fill()
            NSRect(x: 10, y: 9, width: 8, height: 8).fill()
            disc.lineWidth = 3
            disc.stroke()
            NSGraphicsContext.restoreGraphicsState()

            if alert {
                let context = NSGraphicsContext.current!.cgContext
                context.saveGState()
                context.setBlendMode(.clear)
                context.fillEllipse(in: CGRect(x: 6, y: 5, width: 8, height: 8))
                context.restoreGState()
                context.fillEllipse(in: CGRect(x: 7.5, y: 6.5, width: 5, height: 5))
            }
            return true
        }
        image.isTemplate = true
        return image
    }
}
