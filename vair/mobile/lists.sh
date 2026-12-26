#!/bin/sh
# Puts the lists of the routing modes where internal/rules takes them into the
# library. The desktop program's scripts/download-engines has loaded them; an
# archive of the source (release.sh) has them in place.
set -eu
cd "$(dirname "$0")"
from=../bin to=internal/rules/files
[ -d "$from" ] || [ ! -f "$to/date" ] || exit 0
oldest=
for list in geosite-ru geosite-cn geosite-ir geoip-ru geoip-cn geoip-ir geoip-kz geosite-ru-blocked geoip-ru-blocked gfw; do
	for file in "$from/$list.srs" "$from/$list.txt"; do
		[ -f "$file" ] || continue
		cp "$file" "$to/"
		at=$(stat -c %Y "$file")
		if [ -z "$oldest" ] || [ "$at" -lt "$oldest" ]; then oldest=$at; fi
		continue 2
	done
	echo "no $list in $from: run the desktop's scripts/download-engines" >&2
	exit 1
done
echo "$oldest" >"$to/date"
