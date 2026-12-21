package exception

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_000_000, 0)

func TestSkips(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.9")
	cases := []struct {
		name   string
		row    Row
		host   string
		path   string
		method string
		addr   netip.Addr
		want   Mask
	}{
		{"site-wide", Row{Skip: "challenge"}, "a.test", "/x", "GET", ip, Challenge},
		{"path prefix hit", Row{Skip: "queue", Path: "/api"}, "a.test", "/api/v1", "GET", ip, Queue},
		{"path prefix miss", Row{Skip: "queue", Path: "/api"}, "a.test", "/other", "GET", ip, 0},
		{"host hit with port and case", Row{Skip: "ratelimit", Hosts: "a.test"}, "A.Test:443", "/", "GET", ip, RateLimit},
		{"host miss", Row{Skip: "ratelimit", Hosts: "b.test"}, "a.test", "/", "GET", ip, 0},
		{"method miss", Row{Skip: "autoban", Methods: "POST"}, "a.test", "/", "GET", ip, 0},
		{"method hit", Row{Skip: "autoban", Methods: "get post"}, "a.test", "/", "GET", ip, AutoBan},
		{"client cidr hit", Row{Skip: "underattack", Clients: "203.0.113.0/24"}, "a.test", "/", "GET", ip, UnderAttack},
		{"client miss", Row{Skip: "underattack", Clients: "198.51.100.1"}, "a.test", "/", "GET", ip, 0},
		{"unknown client never matches a client scope", Row{Skip: "challenge", Clients: "203.0.113.0/24"}, "a.test", "/", "GET", netip.Addr{}, 0},
		{"expired", Row{Skip: "challenge", ExpiresAt: now.Unix() - 1}, "a.test", "/", "GET", ip, 0},
		{"not yet expired", Row{Skip: "challenge", ExpiresAt: now.Unix() + 60}, "a.test", "/", "GET", ip, Challenge},
		{"waf skip is not a feature", Row{Skip: "waf-rule"}, "a.test", "/", "GET", ip, 0},
		{"bad client entry fails closed", Row{Skip: "challenge", Clients: "nonsense"}, "a.test", "/", "GET", ip, 0},
		{"panel path is never skipped", Row{Skip: "challenge"}, "a.test", "/__servanago/challenge", "POST", ip, 0},
		{"acme path is never skipped", Row{Skip: "challenge"}, "a.test", "/.well-known/acme-challenge/x", "GET", ip, 0},
	}
	for _, c := range cases {
		if got := New([]Row{c.row}).Skips(c.host, c.path, c.method, c.addr, now); got != c.want {
			t.Errorf("%s: got %b want %b", c.name, got, c.want)
		}
	}
	var nilSet *Set
	if nilSet.Skips("a.test", "/", "GET", ip, now) != 0 {
		t.Error("nil set must skip nothing")
	}
}

func TestSkipsCombine(t *testing.T) {
	s := New([]Row{{Skip: "challenge"}, {Skip: "queue", Path: "/a"}})
	if got := s.Skips("h.test", "/a/b", "GET", netip.Addr{}, now); got != Challenge|Queue {
		t.Errorf("got %b", got)
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []struct {
		row  Row
		want string
	}{
		{Row{Path: "/__servanago/login"}, "panel"},
		{Row{Path: "/.well-known/x"}, "panel"},
		{Row{Path: "api"}, "start with /"},
		{Row{Clients: "10.0.0.0/33"}, "not an address"},
	} {
		err := Validate(c.row)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err %v, want %q", c.row, err, c.want)
		}
	}
	if err := Validate(Row{Path: "/", Clients: "10.0.0.1 2001:db8::/32"}); err != nil {
		t.Errorf("valid row refused: %v", err)
	}
}
