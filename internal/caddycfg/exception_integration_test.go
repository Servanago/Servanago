package caddycfg

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/servanago/servanago/internal/caddytest"
	"github.com/servanago/servanago/internal/exception"
	"github.com/servanago/servanago/internal/guard"
	"github.com/servanago/servanago/internal/store"
)

// The rig's client is always 203.0.113.9.
const rigClient = "203.0.113.9"

func TestChallengeSkippedByException(t *testing.T) {
	up := caddytest.Upstream(t, "secret")
	rig := newRig(t, proxySite(t, "ex.test", "ex", up, func(s *store.Site) {
		s.Guard.UAMode, s.Guard.CHDifficulty, s.Guard.CHTTLMin = "on", "low", 5
		s.Skips = []exception.Row{
			{Skip: "challenge", Path: "/open", Clients: rigClient},
			{Skip: "underattack", Path: "/other-client", Clients: "198.51.100.1"},
			{Skip: "challenge", Path: "/expired", ExpiresAt: time.Now().Add(-time.Minute).Unix()},
		}
	}))
	if r := rig.get("/open/page"); r.Code != 200 || r.Body != "secret" {
		t.Errorf("matching client and path must skip the challenge: %d %q", r.Code, r.Body)
	}
	if r := rig.get("/closed"); r.Code != 403 || r.Header.Get("X-ServanaGo-Challenge") == "" {
		t.Errorf("outside the path the challenge must stay: %d", r.Code)
	}
	if r := rig.get("/other-client"); r.Code != 403 {
		t.Errorf("a different client's exception must not apply: %d", r.Code)
	}
	if r := rig.get("/expired"); r.Code != 403 {
		t.Errorf("an expired exception must not apply: %d", r.Code)
	}
	// the solve endpoint is the panel's own: an exception never reaches it
	if r := rig.do("GET", "ex.test", guard.ChallengePath, "", nil); r.Code != 405 {
		t.Errorf("challenge endpoint must still be served by the challenge: %d", r.Code)
	}
}

func TestQueueSkippedByException(t *testing.T) {
	up := caddytest.Upstream(t, "inside")
	rig := newRig(t, proxySite(t, "qx.test", "qx", up, func(s *store.Site) {
		s.Guard.QOn, s.Guard.QCapacity = true, 1
		s.Skips = []exception.Row{{Skip: "queue", Path: "/api"}}
	}))
	if r := rig.do("GET", "qx.test", "/api/x", "", map[string]string{"Accept": "text/html"}); r.Code != 200 || r.Body != "inside" {
		t.Errorf("excepted path must skip the queue: %d %q", r.Code, r.Body)
	}
	if r := rig.do("GET", "qx.test", "/", "", map[string]string{"Accept": "text/html"}); r.Code != 302 {
		t.Errorf("other paths must still be queued: %d", r.Code)
	}
}

func TestAutoBanSkippedByException(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }))
	defer bad.Close()
	site := proxySite(t, "bx.test", "bx", strings.TrimPrefix(bad.URL, "http://"), func(s *store.Site) {
		s.Guard.BanOn = true
		s.Skips = []exception.Row{{Skip: "autoban", Path: "/noisy"}}
	})
	rig := newRig(t, site)
	rig.svc.SetSettings(store.GuardSettings{BanCodes: "403", BanThreshold: 3, BanWindowS: 60, BanStepsMin: "15 60"})
	for i := 0; i < 6; i++ {
		rig.get("/noisy")
	}
	if r := rig.get("/noisy"); strings.HasPrefix(r.Body, "Forbidden\n") {
		t.Fatal("responses on an excepted path must not count toward a ban")
	}
	for i := 0; i < 3; i++ {
		rig.get("/other")
	}
	if r := rig.get("/other"); !strings.HasPrefix(r.Body, "Forbidden\n") {
		t.Errorf("the same client on another path must still be banned: %d %q", r.Code, r.Body)
	}
}

func TestRateLimitSkippedByException(t *testing.T) {
	up := caddytest.Upstream(t, "ok")
	rig := newRig(t, proxySite(t, "rx.test", "rx", up, func(s *store.Site) {
		s.RLRequests, s.RLWindow = 2, "1h"
		s.Skips = []exception.Row{{Skip: "ratelimit", Path: "/feed"}}
	}))
	for i := 0; i < 6; i++ {
		if r := rig.get("/feed"); r.Code != 200 {
			t.Fatalf("excepted path request %d limited: %d", i, r.Code)
		}
	}
	rig.get("/a")
	rig.get("/a")
	if r := rig.get("/a"); r.Code != 429 {
		t.Errorf("other paths must still be limited: %d", r.Code)
	}
}
