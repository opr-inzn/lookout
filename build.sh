#!/bin/bash
set -eu
cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
app="$stage/Lookout.app/Contents"
mkdir -p "$app/MacOS"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Lookout</string>
<key>CFBundleExecutable</key><string>Lookout</string>
<key>CFBundleIdentifier</key><string>local.inzn.Lookout</string>
<key>CFBundleVersion</key><string>2</string>
<key>CFBundleShortVersionString</key><string>0.2.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
swiftc -O Network.swift Audit.swift Checks.swift MenuIcon.swift Lookout.swift -o "$app/MacOS/Lookout"
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$stage/Lookout.app"
else
    codesign --force --sign - "$stage/Lookout.app"
fi
codesign --verify --strict "$stage/Lookout.app"
if [[ -d Lookout.app ]]; then mv Lookout.app "$stage/previous.app"; fi
mv "$stage/Lookout.app" Lookout.app
codesign --verify --strict Lookout.app
