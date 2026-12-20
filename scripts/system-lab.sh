#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
directory=/Library/PrivilegedHelperTools/org.hideclient.system
helper="$directory/HideTUNWorker"
if (( EUID == 0 || $# == 0 )) || [[ "$1" != --acceptance && $# != 1 ]]; then
    print -u2 'Run as your ordinary user with --launch, --launch-prepared, --retry, --resume, --acceptance or --recover.'
    exit 2
fi
check_owner() {
    local item="$1"
    [[ ! -L "$item" && "$(/usr/bin/stat -f %u "$item")" == 0 ]] &&
        (( (8#$(/usr/bin/stat -f %Lp "$item") & 8#6022) == 0 )) || {
        print -u2 "Unsafe or missing helper path: $item"
        exit 1
    }
}
update_helper() {
    local worker="$1" staged
    staged="$(/usr/bin/sudo -n /usr/bin/mktemp "$directory/HideTUNWorker.update.XXXXXX")"
    trap '/usr/bin/sudo -n /bin/rm -f "$staged" 2>/dev/null || true' EXIT
    /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 755 "$worker" "$staged"
    check_owner "$staged"
    /usr/bin/cmp -s "$worker" "$staged"
    # The same-directory rename preserves a running helper's inode and directory lock.
    # Existing PF rules and DNS recovery state belong to that session.
    /usr/bin/sudo -n /bin/mv -f "$staged" "$helper"
    trap - EXIT
    check_owner "$helper"
    /usr/bin/cmp -s "$worker" "$helper"
    print 'Updated the installed system helper.'
}
case "$1" in
    --recover)
        # Leave the helper installed for recovery even after a crash.
        check_owner /Library/PrivilegedHelperTools
        check_owner "$directory"
        check_owner "$helper"
        /usr/bin/sudo "$helper" --recover-system
        print 'The Hide system anchor is empty.'
        ;;
    --launch|--launch-prepared|--retry|--resume|--acceptance)
        if [[ "$1" == --acceptance ]] && /usr/bin/pgrep -x Hide >/dev/null; then
            print -u2 'Quit the existing Hide app before starting acceptance.'
            exit 1
        fi
        if [[ "$1" == --launch || "$1" == --retry || "$1" == --acceptance ]]; then ./scripts/run-preview.sh --package-only; fi
        bundle="$PWD/.build/packaged/Hide Preview.app"
        worker="$bundle/Contents/Helpers/HideTUNWorker"
        /usr/bin/codesign --verify --deep --strict "$bundle"
        if [[ "$1" == --resume ]]; then
            if ! "$worker" --check-system-host; then
                print 'The preview can open for imports and connection checks. System activation requires a compatible default route.'
            fi
        else
            "$worker" --check-system-host
        fi
        print 'Experimental VPN session. Quit other copies of Hide first.'
        print 'To release a stranded block after the tunnel stops, run ./scripts/system-lab.sh --recover.'
        check_owner /Library/PrivilegedHelperTools
        if [[ "$1" == --resume || ( "$1" == --acceptance && -e "$helper" ) ]]; then
            check_owner "$directory"
            check_owner "$helper"
            print 'Resuming with the previously installed system helper.'
        elif [[ "$1" == --retry ]]; then
            ./scripts/check-tun-worker.sh --scoped-system-live-only
        else
            ./scripts/check-tun-worker.sh --scoped-system
        fi
        if [[ "$1" != --resume ]]; then "$worker" --check-system-host; fi
        /usr/bin/sudo -v
        if [[ ! -e "$directory" && ! -L "$directory" ]]; then
            /usr/bin/sudo -n /bin/mkdir -m 755 "$directory"
            /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 755 "$worker" "$helper"
        fi
        check_owner "$directory"
        check_owner "$helper"
        if ! /usr/bin/cmp -s "$worker" "$helper"; then
            update_helper "$worker"
        fi
        if ! /usr/bin/sudo -n "$helper" --diagnose-system; then
            print 'The app can open for connection checks. Resolve the reported system prerequisite before activating the tunnel.'
        fi
        print 'Administrator authorization remains active in this terminal while Hide is running.'
        (
            while /bin/sleep 45; do
                /usr/bin/sudo -n -v </dev/null >/dev/null 2>&1 || break
            done
        ) &
        refresh_pid=$!
        trap 'kill "$refresh_pid" 2>/dev/null || true' EXIT
        if [[ "$1" == --acceptance ]]; then
            "$bundle/Contents/MacOS/Hide" --system-lab </dev/null &
            app_pid=$!
            result=0
            /usr/bin/python3 -B scripts/system-observe.py "${@:2}" || result=$?
            print 'Observer finished. Close Hide to return to this terminal. Recovery remains available if needed.'
            wait "$app_pid" || true
            exit "$result"
        else
            "$bundle/Contents/MacOS/Hide" --system-lab
        fi
        ;;
    *) print -u2 'Expected --launch, --launch-prepared, --retry, --resume, --acceptance or --recover.'; exit 2 ;;
esac
