#!/bin/zsh
# One entry point for the local suite and the administrator test session.
set -euo pipefail
cd "${0:A:h:h}"
mode="${1:---offline}"
if (( EUID == 0 || $# > 1 )) || [[ "$mode" != --offline && "$mode" != --live ]]; then
    print -u2 'Run as your ordinary account with --offline or --live.'
    exit 2
fi

print "Hide acceptance — $(git rev-parse --short HEAD)"
print "macOS $(sw_vers -productVersion) · $(uname -m)"
./scripts/build-app.sh --package-only
bundle="$PWD/.build/packaged/Hide.app"
worker="$bundle/Contents/Helpers/HideTUNWorker"
"$bundle/Contents/MacOS/Hide" --check-resources
if [[ "$mode" == --live ]]; then
    "$worker" --check-system-host
fi

export HIDE_TEST_MIHOMO="$PWD/.build/mihomo-check/mihomo"
export HIDE_TEST_PINNED_MIHOMO="$HIDE_TEST_MIHOMO"
export HIDE_TEST_TOR="$bundle/Contents/Resources/Engines/Tor/tor/tor"
export HIDE_TEST_GEO_DB="$PWD/.build/geo-check/dbip-city-lite.mmdb"
export HIDE_TEST_SYSTEM_ROUTE=1
if [[ -x "$PWD/.build/tun2socks-check/tun2socks-darwin-arm64" ]]; then
    export HIDE_TEST_TUN2SOCKS="$PWD/.build/tun2socks-check/tun2socks-darwin-arm64"
fi
# A locked login Keychain may prompt. Exercise it in the maintainer's
# explicit live session; the ordinary test run leaves it unchanged.
if [[ "$mode" == --live ]]; then
    export HIDE_TEST_KEYCHAIN=1
fi
# The integration fixtures launch independent copies of Mihomo and Tor.
# Run them sequentially so startup deadlines measure each fixture in isolation.
swift test --no-parallel
/usr/bin/codesign --verify --deep --strict "$bundle"
if [[ "$mode" == --offline ]]; then
    for suite in pf_lab_check_tests pf_route_preflight_tests system_observe_test; do
        /usr/bin/python3 -B "Tests/Fixtures/$suite.py"
    done
    ./scripts/check-tun-worker.sh --offline
    print 'Offline acceptance passed. No privileged routes or firewall rules were installed.'
    exit 0
fi

print 'The application will open after the scoped administrator check.'
print 'Follow docs/ACCEPTANCE.md in this same test session.'
exec ./scripts/system-lab.sh --launch-prepared
