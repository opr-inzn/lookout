#!/bin/bash
set -eu
cd "$(dirname "$0")"
stage=$(mktemp -d)
app="$stage/Lookout.app/Contents"
mkdir -p "$app/MacOS"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Lookout</string>
<key>CFBundleExecutable</key><string>Lookout</string>
<key>CFBundleIdentifier</key><string>local.inzn.Lookout</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
swiftc -O Network.swift Audit.swift MenuIcon.swift Lookout.swift -o "$app/MacOS/Lookout"
codesign --force --sign - "$stage/Lookout.app"
ditto "$stage/Lookout.app" Lookout.app
codesign --verify Lookout.app
