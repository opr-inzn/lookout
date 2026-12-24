#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
: "${NOTARY_PROFILE:?Set NOTARY_PROFILE to your notarytool Keychain profile}"
app=Lookout.app
keychain=(${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"})
codesign --verify --deep --strict "$app"
codesign -dv --verbose=4 "$app" 2>&1 | grep '^Authority=Developer ID Application:'
mkdir -p .build
archive=.build/Lookout.zip
ditto -c -k --keepParent "$app" "$archive"
xcrun notarytool submit "$archive" --keychain-profile "$NOTARY_PROFILE" ${keychain[@]+"${keychain[@]}"} --wait
xcrun stapler staple "$app"
xcrun stapler validate "$app"
spctl -a -vv --type execute "$app"
ditto -c -k --keepParent "$app" "$archive"
