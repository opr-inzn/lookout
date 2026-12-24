#!/bin/bash
# Downloads the pinned Sparkle release once, checks it and prints its folder.
set -euo pipefail
cd "$(dirname "$0")"
version=2.11.1
checksum=d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98
folder="$PWD/.build/sparkle-$version"
if [[ ! -d "$folder" ]]; then
    mkdir -p .build
    download=$(mktemp -d "$PWD/.build/sparkle-download.XXXXXX")
    trap 'rm -rf "${download:?}"' EXIT
    curl -fsSL --retry 3 -o "$download/sparkle.tar.xz" \
        "https://github.com/sparkle-project/Sparkle/releases/download/$version/Sparkle-$version.tar.xz"
    echo "$checksum  $download/sparkle.tar.xz" | shasum -a 256 -c - >&2
    mkdir "$download/files"
    tar -xJf "$download/sparkle.tar.xz" -C "$download/files"
    mv "$download/files" "$folder"
fi
echo "$folder"
