#!/bin/zsh
set -euo pipefail

output="${1:?Pass an output .icns path}"
source="${0:A:h:h}/.design/brand/hide-icon.png"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
iconset="$scratch/HideAppIcon.iconset"
mkdir -p "$iconset" "${output:h}"

for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$source" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size * 2))" "$((size * 2))" "$source" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$output"
