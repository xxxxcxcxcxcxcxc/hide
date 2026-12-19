#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
cache="$PWD/.build/geo-check"
month=2026-12
archive_hash=9d04994aff5295a26485012de9ef78510b62d2855f23b770f6934235afc12ae4
database_hash=dc396b232a99182db699de768ac8348556b8c6a4c7c5b2bd50620c521560a9dd
mkdir -p "$cache"
database="$cache/dbip-city-lite.mmdb"
matches() {
    [[ -f "$1" && ! -L "$1" && "$(/usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}')" == "$2" ]]
}
if ! matches "$database" "$database_hash"; then
    temporary="$(mktemp -d "$cache/fetch.XXXXXX")"
    trap 'rm -rf "$temporary"' EXIT
    archive="$cache/dbip-city-lite.mmdb.gz"
    if ! matches "$archive" "$archive_hash"; then
        /usr/bin/curl -fLsS --proto '=https' --max-time 120 --retry 2 \
            "https://download.db-ip.com/free/dbip-city-lite-$month.mmdb.gz" -o "$temporary/city.gz"
        matches "$temporary/city.gz" "$archive_hash"
        /bin/mv "$temporary/city.gz" "$archive"
    fi
    gzip -dc "$archive" > "$temporary/city.mmdb"
    matches "$temporary/city.mmdb" "$database_hash"
    /bin/mv "$temporary/city.mmdb" "$database"
fi
print "Verified DB-IP City Lite $month."
