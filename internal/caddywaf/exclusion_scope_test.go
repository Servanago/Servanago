package caddywaf

import (
	"strings"
	"testing"
	"time"
)

// probe runs one request through a compiled engine and reports whether the CRS blocked it.
func probe(t *testing.T, directives, method, host, remote, uri string) bool {
	t.Helper()
	m := &Middleware{LoadOWASPCRS: true, Directives: directives}
	waf, err := m.buildWAF()
	if err != nil {
		t.Fatalf("directives do not compile: %v\n%s", err, directives)
	}
	t.Cleanup(func() { _ = waf.(interface{ Close() error }).Close() })
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(remote, 4000, "", 0)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.SetServerName(host)
	tx.AddRequestHeader("Host", host)
	tx.AddRequestHeader("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
	tx.AddRequestHeader("Accept", "text/html")
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	return it != nil
}

const (
	sqli = "/?q=1%27%20or%201%3D1--%20-"
	xss  = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
)

func blockingDirectives(xs ...Exclusion) string { return DirectivesFor("", "", "block", xs) }

// A scoped exclusion skips its rule only where the scope matches; other categories on the same
// request still run, and everything outside the scope is inspected as before.
func TestScopedExclusionsThroughTheEngine(t *testing.T) {
	sqliTag := Exclusion{Kind: "remove", RuleID: "attack-sqli"}
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	for _, tc := range []struct {
		name             string
		x                Exclusion
		method, host, ip string
		uri              string
		blocked          bool
	}{
		{"no exclusion blocks the probe", Exclusion{}, "GET", "a.test", "198.51.100.7", sqli, true},
		{"site-wide tag removal", sqliTag, "GET", "a.test", "198.51.100.7", sqli, false},
		{"path scope: inside", with(sqliTag, func(x *Exclusion) { x.Path = "/shop" }), "GET", "a.test", "198.51.100.7", "/shop/cart" + sqli[1:], false},
		{"path scope: outside", with(sqliTag, func(x *Exclusion) { x.Path = "/shop" }), "GET", "a.test", "198.51.100.7", "/blog" + sqli, true},
		{"another category in scope still blocks", with(sqliTag, func(x *Exclusion) { x.Path = "/shop" }), "GET", "a.test", "198.51.100.7", "/shop/cart" + xss[1:], true},
		{"method scope: inside", with(sqliTag, func(x *Exclusion) { x.Methods = "GET HEAD" }), "GET", "a.test", "198.51.100.7", sqli, false},
		{"method scope: outside", with(sqliTag, func(x *Exclusion) { x.Methods = "POST" }), "GET", "a.test", "198.51.100.7", sqli, true},
		{"client scope: inside", with(sqliTag, func(x *Exclusion) { x.Clients = "10.0.0.0/8 198.51.100.7" }), "GET", "a.test", "198.51.100.7", sqli, false},
		{"client scope: outside", with(sqliTag, func(x *Exclusion) { x.Clients = "10.0.0.0/8" }), "GET", "a.test", "198.51.100.7", sqli, true},
		{"host scope: inside (any case)", with(sqliTag, func(x *Exclusion) { x.Hosts = "a.test" }), "GET", "A.Test", "198.51.100.7", sqli, false},
		{"host scope: outside", with(sqliTag, func(x *Exclusion) { x.Hosts = "a.test" }), "GET", "b.test", "198.51.100.7", sqli, true},
		{"all scopes at once, all match", with(sqliTag, func(x *Exclusion) {
			x.Hosts, x.Path, x.Methods, x.Clients = "a.test", "/shop", "GET", "198.51.100.0/24"
		}), "GET", "a.test", "198.51.100.7", "/shop" + sqli, false},
		{"all scopes, one misses", with(sqliTag, func(x *Exclusion) {
			x.Hosts, x.Path, x.Methods, x.Clients = "a.test", "/shop", "GET", "203.0.113.0/24"
		}), "GET", "a.test", "198.51.100.7", "/shop" + sqli, true},
		{"expiry in the future applies", with(sqliTag, func(x *Exclusion) { x.ExpiresAt = future }), "GET", "a.test", "198.51.100.7", sqli, false},
		{"expiry in the past does not", with(sqliTag, func(x *Exclusion) { x.ExpiresAt = past }), "GET", "a.test", "198.51.100.7", sqli, true},
		{"an unusable scope fails closed", with(sqliTag, func(x *Exclusion) { x.Clients = "not-an-address" }), "GET", "a.test", "198.51.100.7", sqli, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var xs []Exclusion
			if tc.x.Kind != "" {
				xs = []Exclusion{tc.x}
			}
			if got := probe(t, blockingDirectives(xs...), tc.method, tc.host, tc.ip, tc.uri); got != tc.blocked {
				t.Errorf("blocked = %v, want %v\n%s", got, tc.blocked, ExclusionLines(xs))
			}
		})
	}
}

func with(x Exclusion, f func(*Exclusion)) Exclusion { f(&x); return x }

// A scoped rule removal by id and a scoped narrowing compile and render as ctl actions; the
// unscoped legacy lines stay exactly what they were.
func TestExclusionLineShapes(t *testing.T) {
	got := ExclusionLines([]Exclusion{
		{Kind: "remove", RuleID: "942100"},
		{Kind: "narrow", RuleID: "942330", Target: "!ARGS:address_1"},
		{Kind: "remove", RuleID: "942100", Path: "/shop"},
		{Kind: "narrow", RuleID: "942330", Target: "!ARGS:address_1", Path: "/shop", Methods: "POST"},
	})
	for _, want := range []string{
		"SecRuleRemoveById 942100\n",
		"SecRuleUpdateTargetById 942330 \"!ARGS:address_1\"\n",
		`ctl:ruleRemoveById=942100`,
		`ctl:ruleRemoveTargetById=942330;ARGS:address_1`,
		`REQUEST_FILENAME "@beginsWith /shop"`,
		`REQUEST_METHOD "@within POST"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, id := range []string{"9600001", "9600002"} {
		if !strings.Contains(got, "id:"+id) {
			t.Errorf("scoped rules need distinct panel ids, missing %s:\n%s", id, got)
		}
	}
	for _, bad := range []Exclusion{
		{Kind: "remove", RuleID: "942100", Path: "/a\" ctl:ruleEngine=Off"},
		{Kind: "remove", RuleID: "942100", Path: "/a\nSecRuleEngine Off"},
		{Kind: "remove", RuleID: "942100", Hosts: "a.test\" x"},
		{Kind: "remove", RuleID: "942100", Methods: "GET;POST"},
	} {
		if l := ExclusionLines([]Exclusion{bad}); l != "" {
			t.Errorf("an unsafe scope must render nothing, got %q", l)
		}
	}
}
