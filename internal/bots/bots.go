// Package bots recognises well-known crawlers and monitors by their User-Agent and the networks
// their vendors publish. The ranges are embedded (ranges/*.txt, refreshed at release time by
// packaging/bot-ranges.sh): nothing is downloaded at runtime, so they are as old as the release.
// A stale range makes a real crawler "claimed but not verified", which the default per-site action
// (log) tolerates.
package bots

import (
	"embed"
	"net/netip"
	"strings"
	"sync"
)

//go:embed ranges/*.txt
var rangeFS embed.FS

// known lists the bots: the lowercase User-Agent token and the ranges file (without .txt).
var known = []struct{ name, token string }{
	{"googlebot", "googlebot"},
	{"bingbot", "bingbot"},
	{"applebot", "applebot"},
	{"duckduckbot", "duckduckbot"},
	{"uptimerobot", "uptimerobot"},
	{"pingdom", "pingdom"},
}

var (
	once     sync.Once
	prefixes map[string][]netip.Prefix
)

func load() {
	prefixes = map[string][]netip.Prefix{}
	for _, b := range known {
		data, err := rangeFS.ReadFile("ranges/" + b.name + ".txt")
		if err != nil {
			continue
		}
		for _, l := range strings.Fields(string(data)) {
			if p, err := netip.ParsePrefix(l); err == nil {
				prefixes[b.name] = append(prefixes[b.name], p)
			} else if a, err := netip.ParseAddr(l); err == nil {
				prefixes[b.name] = append(prefixes[b.name], netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		}
	}
}

// Names are the recognised bots.
func Names() []string {
	out := make([]string, len(known))
	for i, b := range known {
		out[i] = b.name
	}
	return out
}

// Count is the number of published prefixes loaded for a bot (0 for an unknown name).
func Count(name string) int {
	once.Do(load)
	return len(prefixes[name])
}

// Classify reports which bot the User-Agent claims to be (empty name: none) and whether addr is inside
// that bot's published networks. verified implies claimed. An invalid addr is never verified.
func Classify(ua string, addr netip.Addr) (name string, claimed, verified bool) {
	low := strings.ToLower(ua)
	for _, b := range known {
		if !strings.Contains(low, b.token) {
			continue
		}
		once.Do(load)
		if addr.IsValid() {
			a := addr.Unmap()
			for _, p := range prefixes[b.name] {
				if p.Contains(a) {
					return b.name, true, true
				}
			}
		}
		return b.name, true, false
	}
	return "", false, false
}
