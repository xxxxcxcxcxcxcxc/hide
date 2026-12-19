#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
[[ "$(uname -m)" == arm64 ]] || { print -u2 'The pinned preview engine requires Apple Silicon.'; exit 1; }
cache="$PWD/.build/mihomo-check"
version=v1.19.35
engine_hash=059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05
archive_hash=82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7
license_hash=3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
mkdir -p "$cache"
matches() {
    [[ -f "$1" && ! -L "$1" && "$(/usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}')" == "$2" ]]
}
temporary="$(mktemp -d "$cache/fetch.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
if ! matches "$cache/mihomo" "$engine_hash"; then
    /usr/bin/curl -fLsS --proto '=https' --max-time 120 --retry 2 \
        "https://github.com/MetaCubeX/mihomo/releases/download/$version/mihomo-darwin-arm64-$version.gz" \
        -o "$temporary/mihomo.gz"
    matches "$temporary/mihomo.gz" "$archive_hash"
    /usr/bin/gzip -dc "$temporary/mihomo.gz" > "$temporary/mihomo"
    matches "$temporary/mihomo" "$engine_hash"
    /bin/chmod 700 "$temporary/mihomo"
    /bin/mv "$temporary/mihomo" "$cache/mihomo"
fi
if ! matches "$cache/LICENSE" "$license_hash"; then
    /usr/bin/curl -fLsS --proto '=https' --max-time 30 --retry 2 \
        "https://raw.githubusercontent.com/MetaCubeX/mihomo/$version/LICENSE" -o "$temporary/LICENSE"
    matches "$temporary/LICENSE" "$license_hash"
    /bin/mv "$temporary/LICENSE" "$cache/LICENSE"
fi
print "Verified Mihomo $version Apple Silicon and upstream license."
