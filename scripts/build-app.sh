#!/bin/zsh
set -euo pipefail

cd "${0:A:h:h}"
configuration="${HIDE_CONFIGURATION:-debug}"
swift build -c "$configuration"
./scripts/prepare-mihomo.sh
./scripts/prepare-tor.sh
./scripts/prepare-city-db.sh
products="$(swift build -c "$configuration" --show-bin-path)"
if [[ ${1:-} == --package-only ]]; then
    bundle="$PWD/.build/packaged/Hide.app"
else
    bundle="$PWD/.build/Hide.app"
    ps -ax -o pid=,comm= | while read -r pid executable; do
        if [[ "$executable" == "$bundle/Contents/MacOS/Hide" ]]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
fi
mkdir -p "$bundle/Contents/"{MacOS,Resources,Helpers}
mkdir -p "$bundle/Contents/Resources/Engines" "$bundle/Contents/Resources/Geo"
install -m 644 .build/geo-check/dbip-city-lite.mmdb "$bundle/Contents/Resources/Geo/city.mmdb"
cat > "$bundle/Contents/Resources/Geo/DB-IP-NOTICE.txt" <<'GEONOTICE'
IP Geolocation by DB-IP · December 2026 City Lite
https://db-ip.com/db/download/ip-to-city-lite
Creative Commons Attribution 4.0 International
https://creativecommons.org/licenses/by/4.0/
Data is an approximation of location, not a physical route guarantee.
GEONOTICE
install -m 644 Sources/HideGeo/LICENSE "$bundle/Contents/Resources/Geo/libmaxminddb-LICENSE.txt"
install -m 644 Sources/HideGeo/NOTICE "$bundle/Contents/Resources/Geo/libmaxminddb-NOTICE.txt"
# Preserve the exact upstream bytes. The runtime stages an executable copy
# after checking its SHA-256 digest.
install -m 644 .build/mihomo-check/mihomo "$bundle/Contents/Resources/Engines/mihomo"
install -m 644 .build/mihomo-check/LICENSE "$bundle/Contents/Resources/Engines/Mihomo-LICENSE.txt"
cat > "$bundle/Contents/Resources/Engines/Mihomo-SOURCE.txt" <<'NOTICE'
Mihomo v1.19.35, unmodified upstream Apple Silicon binary
License: GNU GPL version 3 (included alongside this file).
Release: https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35
Corresponding source: https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.35.tar.gz
NOTICE
tor_bundle="$bundle/Contents/Resources/Engines/Tor"
# The archive is pinned before extracting. Upstream linker signatures are not
# valid after packaging, so sign the local preview copies.
mkdir -p "$tor_bundle"
tar -xzf .build/tor-expert-check/tor.tar.gz -C "$tor_bundle"
for executable in "$tor_bundle"/tor/{tor,libevent-2.1.7.dylib,pluggable_transports/lyrebird,pluggable_transports/conjure-client}; do
    /usr/bin/codesign --force --sign - "$executable"
done
cat > "$tor_bundle/SOURCE.txt" <<'TORNOTICE'
Tor Expert Bundle 16.0.4, Tor 0.4.9.18
Release and signatures: https://dist.torproject.org/torbrowser/16.0.4/
Tor Browser build sources: https://gitlab.torproject.org/tpo/applications/tor-browser-build
Tor source: https://dist.torproject.org/tor-0.4.9.18.tar.gz
Component license notices are included in docs/.
The local preview re-signs Mach-O files without modifying source code.
TORNOTICE
cp "$products/HideTUNWorker" "$bundle/Contents/Helpers/HideTUNWorker"
codesign --force --sign - "$bundle/Contents/Helpers/HideTUNWorker"

cp "$products/Hide" "$bundle/Contents/MacOS/Hide"
# ditto merges directories. Do not mix flat and Contents/Resources layouts.
rm -rf "$bundle/Contents/Resources/Hide_Hide.bundle"
ditto "$products/Hide_Hide.bundle" "$bundle/Contents/Resources/Hide_Hide.bundle"
./scripts/make-app-icon.sh "$bundle/Contents/Resources/HideAppIcon.icns"
cat > "$bundle/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Hide</string>
  <key>CFBundleDisplayName</key><string>Hide!</string>
  <key>CFBundleIdentifier</key><string>org.hideclient.preview</string>
  <key>CFBundleIconFile</key><string>HideAppIcon</string>
  <key>CFBundleExecutable</key><string>Hide</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.5.0</string>
  <key>CFBundleVersion</key><string>8</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
</dict>
</plist>
PLIST

plutil -lint "$bundle/Contents/Info.plist"
codesign --force --sign - "$bundle"
codesign --verify --deep --strict "$bundle"
if [[ ${1:-} != --package-only ]]; then open -n "$bundle"; fi
