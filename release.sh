#!/bin/bash
# Tests, builds, notarizes and publishes the version set in build.sh as a GitHub release.
# Usage: ./release.sh [notes.md]
set -euo pipefail
notes=""
if [[ $# -gt 0 ]]; then notes=$(cat "$1"); fi
cd "$(dirname "$0")"
: "${SIGN_IDENTITY:?Set SIGN_IDENTITY to your Developer ID Application identity}"
: "${NOTARY_PROFILE:?Set NOTARY_PROFILE to your notarytool Keychain profile}"
fail() { echo "$1" >&2; exit 1; }

version=$(sed -n 's:.*<key>CFBundleShortVersionString</key><string>\(.*\)</string>.*:\1:p' build.sh)
tag="v$version"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "No version found in build.sh"
[[ "$(git branch --show-current)" == main ]] || fail "Release from main"
[[ -z "$(git status --porcelain)" ]] || fail "Commit or stash your changes first"
git fetch --quiet --tags origin
commit=$(git rev-parse HEAD)
[[ "$commit" == "$(git rev-parse origin/main)" ]] || fail "Push or pull first, main differs from origin/main"
[[ -z "$(git tag --list "$tag")" ]] || fail "$tag already exists. Raise both versions in build.sh"
previous=$(git describe --tags --abbrev=0 2>/dev/null || true)
[[ -n "$notes" ]] || notes=$(git log --reverse --format='- %s' ${previous:+"$previous.."}HEAD)

# Checks the notary credentials before spending time on a build.
keychain=(${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"})
xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" ${keychain[@]+"${keychain[@]}"} >/dev/null

mkdir -p .build
(
    swiftc -strict-concurrency=complete Network.swift Audit.swift Checks.swift Notify.swift Activity.swift Tests.swift -o .build/tests
    .build/tests
) & tests=$!
built=0; ./build.sh || built=$?
wait "$tests" || fail "Tests failed"
[[ $built == 0 ]] || fail "Build failed"

./notarize.sh
archive=".build/Lookout-$version.zip"
mv .build/Lookout.zip "$archive"
[[ -z "$(git status --porcelain)" && "$(git rev-parse HEAD)" == "$commit" ]] || fail "The repository changed during the build"
gh release create "$tag" "$archive" --target "$commit" --title "Lookout $version" --notes "$notes"
git fetch --quiet --tags origin
