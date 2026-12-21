package caddycfg

import (
	"context"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/servanago/servanago/internal/bots"
	"github.com/servanago/servanago/internal/caddyguard"
	"github.com/servanago/servanago/internal/caddytest"
	"github.com/servanago/servanago/internal/store"
	"github.com/servanago/servanago/internal/trafficdb"
)

const googleUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

// botRig lets a test choose the client address per request with the X-Test-Client header.
func botRig(t *testing.T, mut func(*store.Site)) (*guardRig, *trafficdb.DB, string) {
	t.Helper()
	up := caddytest.Upstream(t, "page")
	rig := newRig(t, proxySite(t, "bot.test", "bot", up, mut))
	caddyguard.SetClientOf(func(r *http.Request) (netip.Addr, bool) {
		a, err := netip.ParseAddr(r.Header.Get("X-Test-Client"))
		return a, err == nil
	})
	db, err := trafficdb.Open(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rig.svc.UseDB(db)
	return rig, db, realGoogleAddr(t)
}

func realGoogleAddr(t *testing.T) string {
	t.Helper()
	_, _, v := bots.Classify(googleUA, netip.MustParseAddr("66.249.66.1")) // a well-known Googlebot address; the published list moves
	if v {
		return "66.249.66.1"
	}
	// fall back to the first published range of the embedded file
	for _, a := range []string{"192.178.4.1", "66.249.64.1", "66.249.65.1", "66.249.66.1", "66.249.70.1", "66.249.72.1", "66.249.73.1"} {
		if _, _, v := bots.Classify(googleUA, netip.MustParseAddr(a)); v {
			return a
		}
	}
	t.Skip("no known Googlebot address inside the embedded ranges")
	return ""
}

func (g *guardRig) as(client, ua, path string) reply {
	return g.do("GET", "bot.test", path, "", map[string]string{"X-Test-Client": client, "User-Agent": ua})
}

func outcomeOf(t *testing.T, rig *guardRig, db *trafficdb.DB, r reply) string {
	t.Helper()
	rig.svc.Flush()
	got, err := db.List(context.Background(), trafficdb.Filter{Ref: r.Header.Get("X-Request-Ref")})
	if err != nil || len(got) != 1 {
		t.Fatalf("log row: %+v %v", got, err)
	}
	return got[0].Outcome
}

func TestSpoofedBotIsLoggedByDefaultAndPasses(t *testing.T) {
	rig, db, real := botRig(t, nil)
	if r := rig.as("203.0.113.9", googleUA, "/"); r.Code != 200 || outcomeOf(t, rig, db, r) != "spoofbot" {
		t.Errorf("spoofed Googlebot, default log: %d", r.Code)
	}
	if r := rig.as(real, googleUA, "/"); r.Code != 200 || outcomeOf(t, rig, db, r) != "pass" {
		t.Errorf("a real Googlebot address must be an ordinary pass")
	}
	if r := rig.as("203.0.113.9", "Mozilla/5.0 Firefox/130", "/"); outcomeOf(t, rig, db, r) != "pass" {
		t.Errorf("a browser must not be marked")
	}
}

func TestSpoofedBotBlockAnswers403WithReference(t *testing.T) {
	rig, db, real := botRig(t, func(s *store.Site) { s.Guard.BotSpoof = "block" })
	r := rig.as("203.0.113.9", googleUA, "/")
	if r.Code != 403 || !strings.HasPrefix(r.Body, "Forbidden\n") || !strings.Contains(r.Body, "Reference: ") || outcomeOf(t, rig, db, r) != "spoofbot" {
		t.Errorf("spoofed bot, block: %d %q", r.Code, r.Body)
	}
	if r := rig.as(real, googleUA, "/"); r.Code != 200 {
		t.Errorf("the real crawler must pass: %d", r.Code)
	}
	if r := rig.as("203.0.113.9", googleUA, "/.well-known/acme-challenge/x"); r.Code == 403 && strings.HasPrefix(r.Body, "Forbidden\nReference") {
		t.Error("ACME paths are never blocked by the bot check")
	}
}

func TestVerifiedBotSkipsTheChallengeAndSpoofCanBeChallenged(t *testing.T) {
	rig, _, real := botRig(t, func(s *store.Site) {
		s.Guard.UAMode, s.Guard.CHDifficulty, s.Guard.CHTTLMin = "on", "low", 5
	})
	if r := rig.as(real, googleUA, "/page"); r.Code != 200 || r.Body != "page" {
		t.Errorf("a verified crawler must skip the under-attack challenge: %d %q", r.Code, r.Body)
	}
	if r := rig.as("203.0.113.9", googleUA, "/page"); r.Code != 403 || r.Header.Get("X-ServanaGo-Challenge") == "" {
		t.Errorf("a spoofed crawler is challenged like any visitor: %d", r.Code)
	}
	if r := rig.as(real, "Mozilla/5.0 Firefox/130", "/page"); r.Code != 403 {
		t.Errorf("the crawler's address alone earns nothing: %d", r.Code)
	}
}

func TestSpoofChallengeModeChallengesOnlyTheClaim(t *testing.T) {
	rig, _, _ := botRig(t, func(s *store.Site) {
		s.Guard.UAMode, s.Guard.CHDifficulty, s.Guard.CHTTLMin = "auto", "low", 5 // challenge handler present, not active
		s.Guard.UAAutoRPS = 1000
		s.Guard.BotSpoof = "challenge"
	})
	if r := rig.as("203.0.113.9", "Mozilla/5.0 Firefox/130", "/page"); r.Code != 200 {
		t.Errorf("an ordinary visitor must not be challenged: %d", r.Code)
	}
	if r := rig.as("203.0.113.9", googleUA, "/page"); r.Code != 403 || r.Header.Get("X-ServanaGo-Challenge") == "" {
		t.Errorf("a spoofed crawler must be challenged: %d", r.Code)
	}
}

func TestAllowlistedClientIsNeverTreatedAsASpoof(t *testing.T) {
	rig, _, _ := botRig(t, func(s *store.Site) {
		s.Guard.BotSpoof = "block"
		s.Allowlist = "127.0.0.0/8" // the test peer: Caddy's own allowlist lets it in
	})
	if r := rig.as("127.0.0.1", googleUA, "/"); r.Code != 200 {
		t.Errorf("allowlisted address: %d", r.Code)
	}
}

// A peer outside Cloudflare cannot lend itself a crawler's address with a forged CF-Connecting-IP header: the check
// reads Caddy's own client_ip, so the claim stays unverified and the site's choice (block here) applies.
func TestForgedCFHeaderDoesNotVerifyABot(t *testing.T) {
	rig, _, real := botRig(t, func(s *store.Site) { s.Guard.BotSpoof = "block" })
	caddyguard.SetClientOf(nil) // the real resolver
	r := rig.do("GET", "bot.test", "/", "", map[string]string{"CF-Connecting-IP": real, "X-Forwarded-For": real, "User-Agent": googleUA})
	if r.Code != 403 || !strings.HasPrefix(r.Body, "Forbidden\n") {
		t.Errorf("a forged client header must not verify a crawler: %d %q", r.Code, r.Body)
	}
}
