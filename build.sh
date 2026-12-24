#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
app="$stage/Lookout.app/Contents"
sparkle=$(./sparkle.sh)
mkdir -p "$app/MacOS" "$app/Resources" "$app/Frameworks"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Lookout</string>
<key>CFBundleExecutable</key><string>Lookout</string>
<key>CFBundleIdentifier</key><string>local.inzn.Lookout</string>
<key>CFBundleVersion</key><string>11</string>
<key>CFBundleShortVersionString</key><string>0.4.7</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleIconName</key><string>AppIcon</string>
<key>LSMinimumSystemVersion</key><string>26.0</string>
<key>LSUIElement</key><true/>
<key>NSCameraUsageDescription</key><string>Lookout takes a photo when your Mac is unlocked. It stays on this Mac unless you choose to send it with ntfy.</string>
<key>NSCameraUseContinuityCameraDeviceType</key><true/>
<key>SUFeedURL</key><string>https://github.com/opr-inzn/lookout/releases/latest/download/appcast.xml</string>
<key>SUPublicEDKey</key><string>rQ95U3hqz0sn3FJvGIpKpKFUQmVKJm4YVfjoVd/uOFw=</string>
<key>SURequireSignedFeed</key><true/>
<key>SURequireFeedBundleIdentifier</key><true/>
<key>SUAllowsPackageUpdates</key><false/>
<key>SUVerifyUpdateBeforeExtraction</key><true/>
<key>SUEnableAutomaticChecks</key><true/>
<key>SUEnableSystemProfiling</key><false/>
</dict></plist>
PLIST

# Compile the Liquid Glass icon (Assets.car) plus an AppIcon.icns fallback. actool needs absolute paths.
xcrun actool "$PWD/AppIcon.icon" --compile "$app/Resources" \
    --platform macosx --minimum-deployment-target 26.0 --app-icon AppIcon \
    --output-partial-info-plist "$stage/icon.plist" >/dev/null

sources=(Network.swift Audit.swift Checks.swift Notify.swift Activity.swift Updates.swift MenuIcon.swift Lookout.swift)
compile() {
    swiftc -O -strict-concurrency=complete -target "$1-apple-macosx26.0" -F "$sparkle" \
        -Xlinker -rpath -Xlinker @executable_path/../Frameworks "${sources[@]}" -o "$stage/Lookout-$1"
}
compile arm64 & arm=$!
compile x86_64
wait "$arm"
lipo -create "$stage/Lookout-arm64" "$stage/Lookout-x86_64" -output "$app/MacOS/Lookout"

framework="$app/Frameworks/Sparkle.framework"
ditto "$sparkle/Sparkle.framework" "$framework"
# Only sandboxed apps need the XPC services.
rm -rf "${framework:?}/XPCServices" "${framework:?}/Versions/B/XPCServices"
cp "$sparkle/LICENSE" "$app/Resources/Sparkle-LICENSE.txt"

# Nested code first. The hardened runtime only loads a framework signed by the same team.
signing=(--force --sign -)
entitled=()
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    signing=(--force --options runtime --timestamp --sign "$SIGN_IDENTITY")
    entitled=(--entitlements Lookout.entitlements)
fi
for code in "$framework/Versions/B/Autoupdate" "$framework/Versions/B/Updater.app" "$framework"; do
    codesign "${signing[@]}" "$code"
done
codesign "${signing[@]}" ${entitled[@]+"${entitled[@]}"} "$stage/Lookout.app"
codesign --verify --deep --strict "$stage/Lookout.app"
if [[ -d Lookout.app ]]; then mv Lookout.app "$stage/previous.app"; fi
mv "$stage/Lookout.app" Lookout.app
codesign --verify --deep --strict Lookout.app
