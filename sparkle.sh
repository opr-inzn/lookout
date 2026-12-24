#!/bin/bash
# Downloads the pinned Sparkle release once and prints its folder. Checks the archive and unpacks it again every time,
# because its tools sign releases and its framework ships with the app.
set -euo pipefail
cd "$(dirname "$0")"
version=2.11.1
checksum=d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98
folder="$PWD/.build/sparkle-$version"
archive="$folder.tar.xz"
mkdir -p .build
work=$(mktemp -d "$PWD/.build/sparkle-unpack.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT
if [[ ! -f "$archive" ]]; then
    curl -fsSL --retry 3 -o "$work/sparkle.tar.xz" \
        "https://github.com/sparkle-project/Sparkle/releases/download/$version/Sparkle-$version.tar.xz"
    mv "$work/sparkle.tar.xz" "$archive"
fi
if ! echo "$checksum  $archive" | shasum -a 256 -c - >&2; then
    echo "Delete $archive to download it again" >&2
    exit 1
fi
mkdir "$work/files"
tar -xJf "$archive" -C "$work/files"
if [[ -e "$folder" ]]; then mv "$folder" "$work/old"; fi
mv "$work/files" "$folder"
echo "$folder"
