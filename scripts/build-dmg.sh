#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
dmg=.build/packaged/Hide-macOS-arm64.dmg
codesign --verify --deep --strict .build/packaged/Hide.app
mkdir -p .build/installer
if [[ ! -x .build/dmg-env/bin/python ]]; then
    /usr/bin/python3 -m venv .build/dmg-env
fi
.build/dmg-env/bin/python -m pip install --disable-pip-version-check dmgbuild==1.6.5
# CI has no interactive desktop. Regenerate the artwork on a Mac only when it changes.
if [[ ${HIDE_UPDATE_ARTWORK:-0} == 1 ]]; then
    swift scripts/installer-art.swift
    tiffutil -cathidpicheck .build/installer/Art-{1,2}.tiff -out .design/brand/installer.tiff
fi
cp .design/brand/installer.tiff .build/installer/Background.tiff
.build/dmg-env/bin/dmgbuild -s scripts/dmg-settings.py 'Install Hide!' "$dmg"
hdiutil verify "$dmg"
volume=$(mktemp -d)
trap 'if [[ -f "$volume/.DS_Store" || -d "$volume/Hide.app" ]]; then hdiutil detach "$volume"; fi; rmdir "$volume"' EXIT
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$volume" "$dmg"
codesign --verify --deep --strict "$volume/Hide.app"
[[ $(readlink "$volume/Applications") = /Applications ]]
[[ -s "$volume/.DS_Store" && -s "$volume/.background.tiff" ]]
(cd .build/packaged && shasum -a 256 Hide-macOS-arm64.dmg > Hide-macOS-arm64.dmg.sha256)
