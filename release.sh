#!/bin/bash
# Tests, builds, notarizes and publishes the version set in build.sh as a GitHub release.
# Usage: ./release.sh [--replace] [notes.md]
# --replace swaps the files of the latest release for a higher build of the same version.
set -euo pipefail
replace=0
if [[ "${1:-}" == --replace ]]; then replace=1; shift; fi
if [[ $# -gt 1 || "${1:-}" == -* ]]; then echo "Usage: ./release.sh [--replace] [notes.md]" >&2; exit 1; fi
notes=""
if [[ $# -gt 0 ]]; then notes=$(cat "$1"); fi
cd "$(dirname "$0")"
: "${SIGN_IDENTITY:?Set SIGN_IDENTITY to your Developer ID Application identity}"
: "${NOTARY_PROFILE:?Set NOTARY_PROFILE to your notarytool Keychain profile}"
fail() { echo "$1" >&2; exit 1; }

version=$(sed -n 's:.*<key>CFBundleShortVersionString</key><string>\(.*\)</string>.*:\1:p' build.sh)
build=$(sed -n 's:.*<key>CFBundleVersion</key><string>\(.*\)</string>.*:\1:p' build.sh)
tag="v$version"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "No version found in build.sh"
[[ "$build" =~ ^[1-9][0-9]*$ ]] || fail "No build number found in build.sh"
[[ "$(git branch --show-current)" == main ]] || fail "Release from main"
[[ -z "$(git status --porcelain)" ]] || fail "Commit or stash your changes first"
git fetch --quiet --tags origin
commit=$(git rev-parse HEAD)
[[ "$commit" == "$(git rev-parse origin/main)" ]] || fail "Push or pull first, main differs from origin/main"
if [[ $replace == 1 ]]; then
    [[ "$(gh release view --json tagName --jq .tagName)" == "$tag" ]] || fail "$tag isn’t the latest release, so it can’t be replaced"
    # Installed copies only see a new build of the same version if its number is higher.
    published=$(git show "$tag:build.sh" | sed -n 's:.*<key>CFBundleVersion</key><string>\(.*\)</string>.*:\1:p')
    [[ "$published" =~ ^[1-9][0-9]*$ ]] || fail "No build number found in $tag"
    (( build > published )) || fail "$tag is already build $published. Raise CFBundleVersion in build.sh"
    [[ -n "$notes" ]] || notes=$(gh release view "$tag" --json body --jq .body)
else
    [[ -z "$(git tag --list "$tag")" ]] || fail "$tag already exists. Raise both versions in build.sh, or only the build number and use --replace"
    previous=$(git describe --tags --abbrev=0 2>/dev/null || true)
    [[ -n "$notes" ]] || notes=$(git log --reverse --format='- %s' ${previous:+"$previous.."}HEAD)
fi

# Checks the notary credentials before spending time on a build.
keychain=(${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"})
xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" ${keychain[@]+"${keychain[@]}"} >/dev/null


# Installed copies only accept updates signed with the key they were built with.
sparkle=$(./sparkle.sh)
key=$(sed -n 's:.*<key>SUPublicEDKey</key><string>\(.*\)</string>.*:\1:p' build.sh)
[[ "$("$sparkle/bin/generate_keys" --account lookout -p)" == "$key" ]] || fail "The update key in the keychain doesn’t match build.sh"

mkdir -p .build
(
    swiftc -strict-concurrency=complete Network.swift Audit.swift Checks.swift Notify.swift Activity.swift Tests.swift -o .build/tests
    .build/tests
) & tests=$!
built=0; ./build.sh || built=$?
wait "$tests" || fail "Tests failed"
[[ $built == 0 ]] || fail "Build failed"

./notarize.sh
feed=$(mktemp -d "$PWD/.build/feed.XXXXXX")
archive="$feed/Lookout-$version.zip"
mv .build/Lookout.zip "$archive"
printf '%s\n' "$notes" > "$feed/Lookout-$version.md"
"$sparkle/bin/generate_appcast" --account lookout --embed-release-notes --maximum-deltas 0 \
    --download-url-prefix "https://github.com/opr-inzn/lookout/releases/download/$tag/" -o "$feed/appcast.xml" "$feed"
grep -q 'sparkle:edSignature=' "$feed/appcast.xml" || fail "The update isn’t signed"
grep -q '<!-- sparkle-signatures:' "$feed/appcast.xml" || fail "The update feed isn’t signed"
grep -q '<sparkle:bundleIdentifier>local.inzn.Lookout<' "$feed/appcast.xml" || fail "The update feed doesn’t name Lookout"
# Keeps the update from being offered to Intel Macs that still run 0.4.7 or earlier.
grep -q '<sparkle:hardwareRequirements>arm64<' "$feed/appcast.xml" || fail "The update feed doesn’t require Apple silicon"
[[ -z "$(git status --porcelain)" && "$(git rev-parse HEAD)" == "$commit" ]] || fail "The repository changed during the build"
if [[ $replace == 1 ]]; then
    gh release upload "$tag" "$archive" "$feed/appcast.xml" --clobber
    gh release edit "$tag" --notes "$notes"
    # Last, so that a failed upload can be repeated with the same build number.
    git push --quiet --force origin "$commit:refs/tags/$tag"
    git tag -f "$tag" "$commit"
else
    gh release create "$tag" "$archive" "$feed/appcast.xml" --target "$commit" --title "Lookout $version" --notes "$notes"
fi
git fetch --quiet --tags origin
