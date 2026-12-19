#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
lab_args=(--run)
if (( EUID != 0 && $# == 1 )) && [[ $1 == --interface-only || $1 == --offline || $1 == --scoped || $1 == --scoped-live-only || $1 == --scoped-system || $1 == --scoped-system-live-only || $1 == --handoff ]]; then
    if [[ $1 == --interface-only ]]; then
        lab_args+=(--interface-only)
    elif [[ $1 == --scoped-system || $1 == --scoped-system-live-only ]]; then
        lab_args+=(--system-check)
    fi
elif (( EUID != 0 && $# == 3 )) && [[ $1 == --scoped && $2 == --probe-family && ( $3 == ipv4 || $3 == ipv6 ) ]]; then
    lab_args+=(--probe-family "$3")
else
    print -u2 'Run as a normal user with --offline, --handoff, --interface-only, --scoped-live-only, --scoped-system, --scoped-system-live-only or --scoped [--probe-family ipv4|ipv6].'
    exit 2
fi
swift build --product HideTUNWorker
if [[ $1 != --scoped-live-only && $1 != --scoped-system-live-only ]]; then
    .build/debug/HideTUNWorker --check-system-guard
    /usr/bin/python3 -B Tests/Fixtures/tun_worker_test.py
    /usr/bin/python3 -B Tests/Fixtures/native_tun_targets.py
    .build/debug/HideTUNWorker --check .build/mihomo-check/mihomo
fi
[[ $1 != --offline ]] || exit 0

# Only this explicit mode installs a temporary, non-setuid worker.
lab=/Library/PrivilegedHelperTools/org.hideclient.lab
/usr/bin/sudo -v
/usr/bin/sudo -n /bin/mkdir -m 700 "$lab"
cleanup() {
    /usr/bin/sudo -n /bin/rm -f "$lab/HideTUNWorker" &&
        /usr/bin/sudo -n /bin/rmdir "$lab" || {
            print -u2 "Temporary worker cleanup failed. Inspect $lab."
            exit 1
        }
}
trap cleanup EXIT
/usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 700 .build/debug/HideTUNWorker "$lab/HideTUNWorker"
.build/debug/HideTUNWorker --verify-handoff .build/mihomo-check/mihomo
[[ $1 != --handoff ]] || exit 0
/usr/bin/python3 -B scripts/native-tun-lab.py "${lab_args[@]}"
