#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
app="$stage/Lookout.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Lookout</string>
<key>CFBundleExecutable</key><string>Lookout</string>
<key>CFBundleIdentifier</key><string>local.inzn.Lookout</string>
<key>CFBundleVersion</key><string>2</string>
<key>CFBundleShortVersionString</key><string>0.2.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>LSMinimumSystemVersion</key><string>15.0</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST

iconset="$stage/AppIcon.iconset"
mkdir -p "$iconset"
swift - "$iconset" <<'SWIFT'
import AppKit
let out = CommandLine.arguments[1]
let entries: [(String, Int)] = [
    ("icon_16x16.png", 16), ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32), ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128), ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256), ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512), ("icon_512x512@2x.png", 1024)
]
for (name, px) in entries {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px,
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px)
    let inset = s * 0.08
    let tile = NSRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    NSColor(calibratedRed: 0.12, green: 0.12, blue: 0.145, alpha: 1).setFill()
    NSBezierPath(roundedRect: tile, xRadius: tile.width * 0.22, yRadius: tile.height * 0.22).fill()

    let d = s * 0.56
    let o = (s - d) / 2
    let disc = NSBezierPath(ovalIn: NSRect(x: o, y: o, width: d, height: d))
    NSColor(calibratedRed: 0.63, green: 0.62, blue: 1.0, alpha: 1).set()
    NSGraphicsContext.saveGraphicsState()
    disc.addClip()
    NSRect(x: o, y: o + d / 2, width: d / 2, height: d / 2).fill()
    NSRect(x: o + d / 2, y: o, width: d / 2, height: d / 2).fill()
    disc.lineWidth = max(2, d * 0.17)
    disc.stroke()
    NSGraphicsContext.restoreGraphicsState()
    NSGraphicsContext.restoreGraphicsState()
    let data = rep.representation(using: .png, properties: [:])!
    try data.write(to: URL(fileURLWithPath: out + "/" + name))
}
SWIFT
iconutil -c icns "$iconset" -o "$app/Resources/AppIcon.icns"

sources=(Network.swift Audit.swift Checks.swift MenuIcon.swift Lookout.swift)
swiftc -O -strict-concurrency=complete -target arm64-apple-macosx15.0 "${sources[@]}" -o "$stage/Lookout-arm64"
swiftc -O -strict-concurrency=complete -target x86_64-apple-macosx15.0 "${sources[@]}" -o "$stage/Lookout-x86_64"
lipo -create "$stage/Lookout-arm64" "$stage/Lookout-x86_64" -output "$app/MacOS/Lookout"

if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$stage/Lookout.app"
else
    codesign --force --sign - "$stage/Lookout.app"
fi
codesign --verify --strict "$stage/Lookout.app"
if [[ -d Lookout.app ]]; then mv Lookout.app "$stage/previous.app"; fi
mv "$stage/Lookout.app" Lookout.app
codesign --verify --strict Lookout.app
