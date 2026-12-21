// Package exception holds the request-time half of security exceptions: the feature skips
// (challenge, under attack, queue, rate limit, auto-ban). The WAF skips are rendered into the
// Coraza config instead (internal/caddywaf). The package is pure so every handler can use it.
package exception

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Mask is the set of features one request is exempt from.
type Mask uint8

const (
	Challenge Mask = 1 << iota
	UnderAttack
	Queue
	RateLimit
	AutoBan
)

// Kinds maps the exceptions.skip value of a feature skip to its bit; WAF skips and unknown values give 0.
var kinds = map[string]Mask{
	"challenge": Challenge, "underattack": UnderAttack, "queue": Queue, "ratelimit": RateLimit, "autoban": AutoBan,
}

// MaskOf is the bit of one skip value (0 for a WAF skip or an unknown value).
func MaskOf(skip string) Mask { return kinds[skip] }

// IsFeature reports whether skip is one of the request-time skips.
func IsFeature(skip string) bool { return kinds[skip] != 0 }

// Row is one feature exception as the renderer passes it to a handler.
type Row struct {
	Skip      string `json:"skip"`
	Hosts     string `json:"hosts,omitempty"`   // space-separated; "" = every host
	Path      string `json:"path,omitempty"`    // prefix; "" = any
	Methods   string `json:"methods,omitempty"` // space-separated; "" = any
	Clients   string `json:"clients,omitempty"` // space-separated addresses or CIDRs; "" = any
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

type rule struct {
	mask    Mask
	hosts   []string
	path    string
	methods []string
	clients []netip.Prefix
	scoped  bool // clients was set: an unknown client address never matches
	expires int64
}

// Set is a site's feature exceptions. The zero value and nil skip nothing.
type Set struct{ rules []rule }

// New compiles rows. A row with a client entry that does not parse is dropped, so a bad scope
// never widens into "any client": it fails closed and the feature keeps running.
func New(rows []Row) *Set {
	s := &Set{}
	for _, r := range rows {
		m := MaskOf(r.Skip)
		if m == 0 || Protected(r.Path) {
			continue
		}
		ru := rule{mask: m, path: r.Path, expires: r.ExpiresAt, scoped: strings.TrimSpace(r.Clients) != ""}
		for _, h := range strings.Fields(r.Hosts) {
			ru.hosts = append(ru.hosts, strings.ToLower(h))
		}
		for _, mt := range strings.Fields(r.Methods) {
			ru.methods = append(ru.methods, strings.ToUpper(mt))
		}
		ok := true
		for _, c := range strings.Fields(r.Clients) {
			p, err := ParsePrefix(c)
			if err != nil {
				ok = false
				break
			}
			ru.clients = append(ru.clients, p)
		}
		if ok {
			s.rules = append(s.rules, ru)
		}
	}
	return s
}

// ParsePrefix reads an address or a CIDR.
func ParsePrefix(c string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(c); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(c)
	if err != nil {
		return netip.Prefix{}, errors.New("not an address or CIDR: " + c)
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// Skips returns the features this request is exempt from. addr is the client address Caddy trusted
// (the zero Addr when unknown, which never matches a client scope).
func (s *Set) Skips(host, path, method string, addr netip.Addr, now time.Time) Mask {
	if s == nil || Protected(path) {
		return 0
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	var out Mask
	for _, r := range s.rules {
		if r.expires != 0 && now.Unix() >= r.expires {
			continue
		}
		if r.path != "" && !strings.HasPrefix(path, r.path) {
			continue
		}
		if len(r.hosts) > 0 && !has(r.hosts, host) {
			continue
		}
		if len(r.methods) > 0 && !has(r.methods, method) {
			continue
		}
		if r.scoped && !(addr.IsValid() && inAny(r.clients, addr)) {
			continue
		}
		out |= r.mask
	}
	return out
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func inAny(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// Protected is the part of a site no exception reaches: the panel's own paths (login, challenge
// solve) and ACME. A skip never applies to them and a row naming them is refused at save.
func Protected(path string) bool {
	return strings.HasPrefix(path, "/__servanago/") || strings.HasPrefix(path, "/.well-known/")
}

// Validate is the save-time check of one row's scope: it refuses a path under a protected prefix
// and a client entry that is not an address or CIDR.
func Validate(r Row) error {
	if r.Path != "" && !strings.HasPrefix(r.Path, "/") {
		return errors.New("path must start with /")
	}
	if Protected(r.Path) {
		return errors.New("path reaches the panel or ACME paths, which no exception can skip")
	}
	for _, c := range strings.Fields(r.Clients) {
		if _, err := ParsePrefix(c); err != nil {
			return err
		}
	}
	return nil
}
