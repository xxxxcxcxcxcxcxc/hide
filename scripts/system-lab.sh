#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
directory=/Library/PrivilegedHelperTools/org.hideclient.system
helper="$directory/HideTUNWorker"
if (( EUID == 0 || $# != 1 )); then
    print -u2 'Run as your ordinary user with --launch, --launch-prepared, --retry, --resume or --recover.'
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
case "$1" in
    --recover)
        # Leave the helper installed for recovery even after a crash.
        check_owner /Library/PrivilegedHelperTools
        check_owner "$directory"
        check_owner "$helper"
        /usr/bin/sudo "$helper" --recover-system
        print 'The Hide system anchor is empty.'
        ;;
    --launch|--launch-prepared|--retry|--resume)
        if [[ "$1" == --launch || "$1" == --retry ]]; then ./scripts/run-preview.sh --package-only; fi
        bundle="$PWD/.build/packaged/Hide Preview.app"
        worker="$bundle/Contents/Helpers/HideTUNWorker"
        /usr/bin/codesign --verify --deep --strict "$bundle"
        "$worker" --check-system-host
        print 'Experimental VPN session. Quit other copies of Hide first.'
        print 'To release a stranded block after the tunnel stops, run ./scripts/system-lab.sh --recover.'
        check_owner /Library/PrivilegedHelperTools
        if [[ "$1" == --resume ]]; then
            check_owner "$directory"
            check_owner "$helper"
            print 'Resuming with the previously installed system helper.'
        elif [[ "$1" == --retry ]]; then
            ./scripts/check-tun-worker.sh --scoped-system-live-only
        else
            ./scripts/check-tun-worker.sh --scoped-system
        fi
        "$worker" --check-system-host
        /usr/bin/sudo -v
        if [[ ! -e "$directory" && ! -L "$directory" ]]; then
            /usr/bin/sudo -n /bin/mkdir -m 755 "$directory"
            /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 755 "$worker" "$helper"
        fi
        check_owner "$directory"
        check_owner "$helper"
        if ! /usr/bin/cmp -s "$worker" "$helper"; then
            print -u2 'Installed helper differs. Stop the old session and recover its anchor before replacing it.'
            exit 1
        fi
        exec "$bundle/Contents/MacOS/Hide" --system-lab
        ;;
    *) print -u2 'Expected --launch, --launch-prepared, --retry, --resume or --recover.'; exit 2 ;;
esac
