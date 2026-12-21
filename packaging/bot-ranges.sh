#!/usr/bin/env bash
# Refresh internal/bots/ranges/*.txt from each vendor's published list. Run at release time, never at runtime;
# commit the result so builds are offline and reproducible. Needs curl and jq.
set -euo pipefail
out="$(dirname "$0")/../internal/bots/ranges"
mkdir -p "$out"

json() { # name url: a {"prefixes":[{"ipv4Prefix"|"ipv6Prefix": ...}]} list
	curl -fsSL --max-time 60 "$2" | jq -r '.prefixes[] | (.ipv4Prefix // .ipv6Prefix)' | sort -u >"$out/$1.txt.new"
}
text() { # name url...: one address or CIDR per line
	name=$1
	shift
	for u in "$@"; do curl -fsSL --max-time 60 "$u"; echo; done | tr -d '\r' | grep -E '^[0-9a-fA-F:.]+(/[0-9]+)?$' | sort -u >"$out/$name.txt.new"
}

json googlebot https://developers.google.com/static/search/apis/ipranges/googlebot.json
json bingbot https://www.bing.com/toolbox/bingbot.json
json applebot https://search.developer.apple.com/applebot.json
json duckduckbot https://duckduckgo.com/duckduckbot.json
text uptimerobot https://uptimerobot.com/inc/files/ips/IPv4andIPv6.txt
text pingdom https://my.pingdom.com/probes/ipv4 https://my.pingdom.com/probes/ipv6

for f in "$out"/*.txt.new; do
	[ -s "$f" ] || { echo "empty list: $f" >&2; exit 1; }
	mv "$f" "${f%.new}"
done
