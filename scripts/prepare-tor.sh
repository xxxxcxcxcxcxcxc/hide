#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
cache="$PWD/.build/tor-expert-check"
version=16.0.4
digest=cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8
mkdir -p "$cache"
archive="$cache/tor.tar.gz"
matches() {
    [[ -f "$1" && ! -L "$1" && "$(/usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}')" == "$digest" ]]
}
if ! matches "$archive"; then
    temporary="$(mktemp "$cache/tor.XXXXXX")"
    trap 'rm -f "$temporary"' EXIT
    /usr/bin/curl -fLsS --proto '=https' --max-time 120 --retry 2 \
        "https://dist.torproject.org/torbrowser/$version/tor-expert-bundle-macos-aarch64-$version.tar.gz" \
        -o "$temporary"
    matches "$temporary"
    /bin/mv "$temporary" "$archive"
fi
print "Verified official Tor Expert Bundle $version Apple Silicon archive SHA-256."
