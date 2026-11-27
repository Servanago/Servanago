package caddycfg

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/servanago/servanago/internal/caddygeoip"
	"github.com/servanago/servanago/internal/caddytest"
	"github.com/servanago/servanago/internal/store"
)

// TestPHPRouteLoads: the rendered php config parses and loads in-process Caddy (the pool socket
// does not need to exist for the config to load; a dial failure is a per-request 502).
func TestPHPRouteLoads(t *testing.T) {
	storage := caddytest.TempDir(t) // before Cleanup so it is removed after Caddy stops
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	site := asPHP(store.Site{ID: 2, Hostnames: []string{"php.test"}, Enabled: true}, "phpt", "8.2")
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the php config: %v", err)
	}
}

// TestExtraRoutesServe: a proxy site's extra route answers on its own upstream while everything
// else still reaches the site's main upstream.
func TestExtraRoutesServe(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	main, extra := caddytest.Upstream(t, "main"), caddytest.Upstream(t, "ws")
	_, mainPort, _ := net.SplitHostPort(main)
	siteR := store.Site{ID: 2, Hostnames: []string{"extra.test"}, Scheme: "http", UpstreamHost: "127.0.0.1", Enabled: true}
	n, _ := strconv.Atoi(mainPort)
	siteR.UpstreamPort = n
	site := with(siteR, func(r *store.Site) {
		r.ExtraRoutes = "/cryptpad_websocket=" + extra
	})
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the config: %v", err)
	}
	status, body := caddytest.GetPath(t, o.HTTPSPort, site.Hostnames[0], "/")
	if status != 200 || body != "main" {
		t.Fatalf("GET / = %d %q; want 200 main", status, body)
	}
	status, body = caddytest.GetPath(t, o.HTTPSPort, site.Hostnames[0], "/cryptpad_websocket/other?x=1")
	if status != 200 || body != "ws" {
		t.Fatalf("GET /cryptpad_websocket/other = %d %q; want 200 ws", status, body)
	}
}

// TestSnippetsServe: block_sensitive answers 404 for dotfiles and lockfiles, /.well-known/ bypasses snippets,
// and the encode snippet compresses what passes.
func TestSnippetsServe(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	up := caddytest.Upstream(t, strings.Repeat("hello ", 200))
	_, upPort, _ := net.SplitHostPort(up)
	n, _ := strconv.Atoi(upPort)
	site := store.Site{ID: 2, Hostnames: []string{"snip.test"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: n, Enabled: true,
		Snippets: []string{"block_sensitive", "compress"}}
	o := snipOpts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the config: %v", err)
	}
	for path, want := range map[string]int{
		"/": 200, "/index.html": 200, "/.env": 404, "/.git/config": 404, "/composer.lock": 404, "/go.sum": 404,
		"/.well-known/security.txt": 200, "/sub/composer.lock": 200, // snippet paths are anchored at the root
	} {
		if status, _ := caddytest.GetPath(t, o.HTTPSPort, "snip.test", path); status != want {
			t.Errorf("GET %s = %d; want %d", path, status, want)
		}
	}
	for path, want := range map[string]string{"/": "zstd", "/.well-known/security.txt": ""} {
		if got := encodingOf(t, o.HTTPSPort, "snip.test", path); got != want {
			t.Errorf("GET %s Content-Encoding = %q; want %q", path, got, want)
		}
	}
}

// encodingOf requests path asking for zstd and returns the Content-Encoding the server chose.
func encodingOf(t *testing.T, httpsPort int, host, path string) string {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(httpsPort)))
		},
	}}
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
	req.Header.Set("Accept-Encoding", "zstd")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.Header.Get("Content-Encoding")
}

// TestGeoRouteLoads proves the rendered country rule is a JSON Caddy loads (the module comes
// with the caddygeoip import) and that local traffic still reaches the site: the rules only
// judge public addresses, so the blocking logic itself lives in caddygeoip's own tests.
func TestGeoRouteLoads(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	upstream := caddytest.Upstream(t, "geo")
	_, port, _ := net.SplitHostPort(upstream)
	n, _ := strconv.Atoi(port)
	site := store.Site{ID: 2, Hostnames: []string{"geo.test"}, Scheme: "http", UpstreamHost: "127.0.0.1",
		UpstreamPort: n, Enabled: true, CountryMode: "deny", Countries: "DE FR"}
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the geo config: %v", err)
	}
	// the site answers its upstream for a local client (the geo rule judges public addresses only)
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "geo.test", "/"); status != 200 {
		t.Errorf("local GET: %d", status)
	}
}

// TestWafPresetServesNormally: the CRS preset renders DetectionOnly, so the site serves its
// upstream unchanged while the engine compiles the ruleset (a CRS syntax error would fail
// the load, not the request).
func TestWafPresetServesNormally(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	up := caddytest.Upstream(t, "ok")
	upPort, _ := strconv.Atoi(strings.TrimPrefix(up, "127.0.0.1:"))
	site := with(store.Site{ID: 2, Hostnames: []string{"wafcrs.test"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: upPort, Enabled: true},
		func(r *store.Site) { r.Waf = "crs" })
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the WAF config: %v", err)
	}
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "wafcrs.test", "/"); status != 200 {
		t.Errorf("GET with CRS enabled (DetectionOnly): %d; want 200", status)
	}
}

// TestWafBlocksTraversal: a site that turned the engine on with custom directives gets the CRS
// verdict on an OS-file probe and still serves a clean request.
func TestWafBlocksTraversal(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	up := caddytest.Upstream(t, "ok")
	upPort, _ := strconv.Atoi(strings.TrimPrefix(up, "127.0.0.1:"))
	site := with(store.Site{ID: 2, Hostnames: []string{"wafon.test"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: upPort, Enabled: true},
		func(r *store.Site) { r.Waf, r.WafMode = "custom", "block" })
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the WAF config: %v", err)
	}
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "wafon.test", "/"); status != 200 {
		t.Errorf("clean GET: %d; want 200", status)
	}
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "wafon.test", "/?p=/etc/passwd"); status != 403 {
		t.Errorf("traversal probe: %d; want 403", status)
	}
}

// TestRateLimitServesAndBlocks: a limit-only site (no ruleset, engine off) refuses the
// over-the-window address with 429 + Retry-After while every other address is unaffected;
// the path scope exempts paths outside the prefixes.
func TestRateLimitServesAndBlocks(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	up := caddytest.Upstream(t, "ok")
	upPort, _ := strconv.Atoi(strings.TrimPrefix(up, "127.0.0.1:"))
	site := with(store.Site{ID: 2, Hostnames: []string{"rl.test"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: upPort, Enabled: true},
		func(r *store.Site) { r.RLRequests, r.RLWindow, r.RLPaths = 2, "1h", "/login\n/cart/checkout" })
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the rate limit config: %v", err)
	}
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "rl.test", "/"); status != 200 {
		t.Errorf("unscoped path limited: %d; want 200", status)
	}
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "rl.test", "/login"); status != 200 {
		t.Errorf("first scoped request refused: %d", status)
	}
	if status, _ := caddytest.GetPath(t, o.HTTPSPort, "rl.test", "/login"); status != 200 {
		t.Errorf("second scoped request refused: %d", status)
	}
	status, _ := caddytest.GetPath(t, o.HTTPSPort, "rl.test", "/login/2fa") // a scoped child shares the budget
	if status != 429 {
		t.Errorf("third scoped request: %d; want 429", status)
	}
}

// TestPHPDirRedirectStaysSameOrigin: the trailing-slash redirect for a directory with an index.php
// never answers with a Location a browser resolves to another host (Caddy 2.11.8 #8285).
func TestPHPDirRedirectStaysSameOrigin(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "index.php"), []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}
	site := asPHP(store.Site{ID: 2, Hostnames: []string{"php.test"}, Enabled: true}, "phpt", "8.2")
	site.StaticRoot = root
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the php config: %v", err)
	}
	caddytest.WaitCert(t, o.HTTPSPort, "php.test")
	c := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "php.test"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+strconv.Itoa(o.HTTPSPort))
			},
		},
	}
	for _, path := range []string{"/sub", "/%2Fevil.com%2F..%2Fsub"} {
		resp, err := c.Get("https://php.test" + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if resp.StatusCode != 308 || loc == "" || strings.HasPrefix(loc, "//") || strings.Contains(loc, "://") {
			t.Errorf("GET %s = %d Location %q; want a 308 to a same-origin reference", path, resp.StatusCode, loc)
		}
	}
}

// TestSlowUpstreamIsDeliveredIntact: a response the upstream holds for several seconds passes through a proxy site
// untouched. It guards against anyone adding a default response timeout later; Caddy's idle_timeout (5 minutes by
// default) applies between requests, not during one, so a long poll survives.
func TestSlowUpstreamIsDeliveredIntact(t *testing.T) {
	storage := caddytest.TempDir(t)
	caddytest.Cleanup(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		_, _ = w.Write([]byte("held"))
	}))
	t.Cleanup(up.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	n, _ := strconv.Atoi(port)
	site := store.Site{ID: 3, Hostnames: []string{"slow.test"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: n, Enabled: true}
	o := opts()
	o.Issuer = Internal
	o.HTTPPort, o.HTTPSPort = caddytest.FreePort(t), caddytest.FreePort(t)
	o.StoragePath = storage
	b, err := Render(State{[]store.Domain{}, []store.Site{site}}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, false); err != nil {
		t.Fatalf("caddy rejected the config: %v", err)
	}
	if status, body := caddytest.GetPath(t, o.HTTPSPort, "slow.test", "/"); status != 200 || body != "held" {
		t.Fatalf("GET / = %d %q; want 200 held", status, body)
	}
}
