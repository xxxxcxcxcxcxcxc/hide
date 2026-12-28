#!/bin/zsh
set -euo pipefail

output="${1:?Pass an output .icns path}"
icon="${2:-Alias}"
case "$icon" in
    Alias|Ink|Ember|Frost|Mono) ;;
    *) print -u2 'Expected Alias, Ink, Ember, Frost or Mono.'; exit 2 ;;
esac
source="${0:A:h:h}/Sources/Hide/Resources/AppIcons/$icon.svg"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
iconset="$scratch/HideAppIcon.iconset"
mkdir -p "$iconset" "${output:h}"

for size in 16 32 128 256 512; do
    sips -s format png -z "$size" "$size" "$source" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -s format png -z "$((size * 2))" "$((size * 2))" "$source" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$output"
