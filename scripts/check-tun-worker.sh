#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
if (( EUID == 0 )) || [[ $# != 1 || ( $1 != --offline && $1 != --interface-only ) ]]; then
    print -u2 'Run as a normal user with --offline or --interface-only.'
    exit 2
fi
swift build --product HideTUNWorker
/usr/bin/python3 -B Tests/Fixtures/tun_worker_test.py
/usr/bin/python3 -B Tests/Fixtures/native_tun_targets.py
.build/debug/HideTUNWorker --check .build/mihomo-check/mihomo
[[ $1 == --interface-only ]] || exit 0

# Only this explicit mode installs a temporary, non-setuid worker.
lab=/Library/PrivilegedHelperTools/org.hideclient.lab
/usr/bin/sudo -v
/usr/bin/sudo -n /bin/mkdir -m 700 "$lab"
cleanup() {
    /usr/bin/sudo -n /bin/rm -f "$lab/HideTUNWorker" "$lab/mihomo" &&
        /usr/bin/sudo -n /bin/rmdir "$lab" || {
            print -u2 "Temporary worker cleanup failed. Inspect $lab."
            exit 1
        }
}
trap cleanup EXIT
/usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 600 .build/mihomo-check/mihomo "$lab/mihomo"
/usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 700 .build/debug/HideTUNWorker "$lab/HideTUNWorker"
/usr/bin/python3 -B scripts/native-tun-lab.py --run --interface-only --skip-system-ipv6-check
