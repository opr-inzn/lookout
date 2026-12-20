import AppKit

enum MenuIcon {
    static let normal = make(false)
    static let warning = make(true)

    private static func make(_ alert: Bool) -> NSImage {
        let size = NSSize(width: alert ? 25 : 20, height: 18)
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
