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
<key>CFBundleIconName</key><string>AppIcon</string>
<key>LSMinimumSystemVersion</key><string>26.0</string>
<key>LSUIElement</key><true/>
<key>NSCameraUsageDescription</key><string>Lookout takes a photo when your Mac is unlocked. It stays on this Mac unless you choose to send it with ntfy.</string>
<key>NSCameraUseContinuityCameraDeviceType</key><true/>
</dict></plist>
PLIST

# Compile the Liquid Glass icon (Assets.car) plus an AppIcon.icns fallback. actool needs absolute paths.
xcrun actool "$PWD/AppIcon.icon" --compile "$app/Resources" \
    --platform macosx --minimum-deployment-target 26.0 --app-icon AppIcon \
    --output-partial-info-plist "$stage/icon.plist" >/dev/null

sources=(Network.swift Audit.swift Checks.swift Notify.swift Activity.swift MenuIcon.swift Lookout.swift)
swiftc -O -strict-concurrency=complete -target arm64-apple-macosx26.0 "${sources[@]}" -o "$stage/Lookout-arm64"
swiftc -O -strict-concurrency=complete -target x86_64-apple-macosx26.0 "${sources[@]}" -o "$stage/Lookout-x86_64"
lipo -create "$stage/Lookout-arm64" "$stage/Lookout-x86_64" -output "$app/MacOS/Lookout"

if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    codesign --force --options runtime --timestamp --entitlements Lookout.entitlements --sign "$SIGN_IDENTITY" "$stage/Lookout.app"
else
    codesign --force --sign - "$stage/Lookout.app"
fi
codesign --verify --strict "$stage/Lookout.app"
if [[ -d Lookout.app ]]; then mv Lookout.app "$stage/previous.app"; fi
mv "$stage/Lookout.app" Lookout.app
codesign --verify --strict Lookout.app
