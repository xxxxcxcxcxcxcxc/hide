#!/bin/zsh
set -euo pipefail

cd "${0:A:h:h}"
swift build
products="$(swift build --show-bin-path)"
if [[ ${1:-} == --package-only ]]; then
    bundle="$PWD/.build/packaged/Hide Preview.app"
else
    bundle="$PWD/.build/Hide Preview.app"
    ps -ax -o pid=,comm= | while read -r pid executable; do
        if [[ "$executable" == "$bundle/Contents/MacOS/Hide" ]]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
fi
mkdir -p "$bundle/Contents/"{MacOS,Resources,Helpers}
cp "$products/HideTUNWorker" "$bundle/Contents/Helpers/HideTUNWorker"
codesign --force --sign - "$bundle/Contents/Helpers/HideTUNWorker"

cp "$products/Hide" "$bundle/Contents/MacOS/Hide"
ditto "$products/Hide_Hide.bundle" "$bundle/Contents/Resources/Hide_Hide.bundle"
./scripts/make-app-icon.sh "$bundle/Contents/Resources/HideAppIcon.icns"
cat > "$bundle/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Hide Preview</string>
  <key>CFBundleDisplayName</key><string>Hide! Preview</string>
  <key>CFBundleIdentifier</key><string>org.hideclient.preview</string>
  <key>CFBundleIconFile</key><string>HideAppIcon</string>
  <key>CFBundleExecutable</key><string>Hide</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.4.0</string>
  <key>CFBundleVersion</key><string>4</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
</dict>
</plist>
PLIST

plutil -lint "$bundle/Contents/Info.plist"
codesign --force --sign - "$bundle"
codesign --verify --deep --strict "$bundle"
if [[ ${1:-} != --package-only ]]; then open -n "$bundle"; fi
