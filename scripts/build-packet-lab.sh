#!/bin/zsh
set -euo pipefail

cd "${0:A:h:h}"
if ! command -v xcodegen >/dev/null; then
    print -u2 'Install XcodeGen to build the packet lab.'
    exit 1
fi

if [[ "${1:-}" == "--signed" ]]; then
    identities="$(security find-identity -v -p codesigning)"
    if [[ "$identities" != *'"Developer ID Application:'* ]]; then
        print -u2 'No usable Developer ID Application signing identity was found. Install the existing certificate and its private key in Keychain first.'
        exit 1
    fi
    : "${HIDE_TEAM_ID:?Set the Apple Developer team ID.}"
    : "${HIDE_APP_PROFILE:?Set the installed Developer ID app profile name.}"
    : "${HIDE_PROVIDER_PROFILE:?Set the installed Developer ID provider profile name.}"
    signing=(
        "DEVELOPMENT_TEAM=$HIDE_TEAM_ID"
        "HIDE_APP_PROFILE=$HIDE_APP_PROFILE"
        "HIDE_PROVIDER_PROFILE=$HIDE_PROVIDER_PROFILE"
    )
elif [[ $# == 0 ]]; then
    signing=(CODE_SIGNING_ALLOWED=NO)
else
    print -u2 'Usage: scripts/build-packet-lab.sh [--signed]'
    exit 2
fi

xcodegen generate --spec project.yml
xcodebuild -project Hide.xcodeproj -scheme HidePacketLab -configuration Release \
  -derivedDataPath "$PWD/.build/packet-lab" -destination 'platform=macOS' "${signing[@]}" build
