package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	scopedToken  = "scoped0123456789abcdef0123456789ab"
	scopedPrefix = "managed by postmark2jmap @ "
)

// scopedServer has both tokens configured; the returned sessions use the full and the scoped token.
func scopedServer(t *testing.T) (s *Server, full, scoped *mcp.ClientSession) {
	t.Helper()
	s, _ = runtimeServer(t)
	s.deps.Cfg.MCPToken, s.deps.Cfg.MCPScopedToken, s.deps.Cfg.MCPScopePrefix = mcpToken, scopedToken, scopedPrefix
	return s, mcpSession(t, s, mcpToken), mcpSession(t, s, scopedToken)
}

func toolNames(t *testing.T, sess *mcp.ClientSession) []string {
	t.Helper()
	res, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tl := range res.Tools {
		out = append(out, tl.Name)
	}
	sort.Strings(out)
	return out
}

func proxyArgs(host, notes string) map[string]any {
	return map[string]any{"hostnames": []string{host}, "kind": "proxy", "scheme": "http", "upstream_host": "127.0.0.1", "upstream_port": 8080, "notes": notes}
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

// The scoped token sees exactly its own tools; every other tool of the full server is unknown to it.
func TestScopedTokenToolMatrix(t *testing.T) {
	s, full, scoped := scopedServer(t)
	want := []string{"create_site", "delete_site", "get_site", "get_version", "list_sites", "resync_dns", "update_site"}
	got := toolNames(t, scoped)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("scoped tools = %v", got)
	}
	in := map[string]bool{}
	for _, n := range want {
		in[n] = true
	}
	fullTools := toolNames(t, full)
	if len(fullTools) <= len(want) {
		t.Fatalf("full tools = %v", fullTools)
	}
	for _, n := range fullTools {
		if in[n] {
			continue
		}
		if err := call(t, mcpSession(t, s, scopedToken), n, map[string]any{}, nil); err == nil { // an unknown tool closes the session: one each
			t.Errorf("scoped token ran full-only tool %s", n)
		}
	}
	var fv, sv versionView
	if err := call(t, full, "get_version", nil, &fv); err != nil || fv.Scope != "full" {
		t.Fatalf("%+v %v", fv, err)
	}
	if err := call(t, scoped, "get_version", nil, &sv); err != nil || sv.Scope != "scoped" || sv.API != mcpAPI {
		t.Fatalf("%+v %v", sv, err)
	}
}

func TestScopedCreateRules(t *testing.T) {
	s, _, scoped := scopedServer(t)
	s.deps.Cfg.MCPScopedDomains = []string{"example.com"}
	ok := scopedPrefix + "mail"
	for name, tc := range map[string]struct {
		mut  func(map[string]any)
		want string
	}{
		"no notes":          {func(a map[string]any) { delete(a, "notes") }, "notes are required"},
		"unmarked notes":    {func(a map[string]any) { a["notes"] = "mine" }, "must start with"},
		"static kind":       {func(a map[string]any) { a["kind"] = "static" }, "proxy only"},
		"public upstream":   {func(a map[string]any) { a["upstream_host"] = "10.0.0.5" }, "loopback only"},
		"outside domains":   {func(a map[string]any) { a["hostnames"] = []string{"x.other.org"} }, "outside the allowed domains"},
		"extra field waf":   {func(a map[string]any) { a["waf"] = "crs" }, ""},
		"extra field route": {func(a map[string]any) { a["extra_routes"] = "/a=127.0.0.1:1" }, ""},
		"extra static root": {func(a map[string]any) { a["static_root"] = "/etc" }, ""},
	} {
		a := proxyArgs("m.example.com", ok)
		tc.mut(a)
		err := call(t, scoped, "create_site", a, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
	var made changed
	a := proxyArgs("m.example.com", ok)
	a["cert_export"] = true
	if err := call(t, scoped, "create_site", a, &made); err != nil || made.ID == 0 {
		t.Fatalf("valid create: %+v %v", made, err)
	}
	if v := getSite(t, scoped, made.ID); !v.CertExport || v.Notes != ok {
		t.Fatalf("%+v", v)
	}
	wantErr(t, call(t, scoped, "create_site", proxyArgs("m.example.com", ok), nil), "already") // the usual validation still applies
}

// Out-of-scope sites are invisible and unchangeable, and look exactly like a missing id.
func TestScopedTokenCannotTouchOtherSites(t *testing.T) {
	s, full, scoped := scopedServer(t)
	var foreign, mine changed
	if err := call(t, full, "create_site", proxyArgs("own.example.com", "an admin's site"), &foreign); err != nil {
		t.Fatal(err)
	}
	if err := call(t, scoped, "create_site", proxyArgs("mail.example.com", scopedPrefix+"x"), &mine); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Sites []siteView `json:"sites"`
	}
	if err := call(t, scoped, "list_sites", nil, &list); err != nil || len(list.Sites) != 1 || list.Sites[0].ID != mine.ID {
		t.Fatalf("scoped list: %+v %v", list, err)
	}
	missing := call(t, scoped, "get_site", map[string]any{"id": 9999}, nil)
	if missing == nil {
		t.Fatal("missing site found")
	}
	for tool, args := range map[string]map[string]any{
		"get_site":    {"id": foreign.ID},
		"update_site": {"id": foreign.ID, "notes": scopedPrefix + "grab"},
		"delete_site": {"id": foreign.ID},
		"resync_dns":  {"id": foreign.ID},
	} {
		err := call(t, scoped, tool, args, nil)
		if err == nil || !strings.Contains(err.Error(), "site "+itoa(foreign.ID)+" not found") {
			t.Errorf("%s on a foreign site: %v", tool, err)
		}
	}
	if st, err := s.deps.Store.GetSite(context.Background(), foreign.ID); err != nil || st.Notes != "an admin's site" {
		t.Fatal("the foreign site changed")
	}

	// Own site: notes must keep the prefix, kind cannot change, other fields are not accepted.
	wantErr(t, call(t, scoped, "update_site", map[string]any{"id": mine.ID, "notes": "released"}, nil), "must start with")
	wantErr(t, call(t, scoped, "update_site", map[string]any{"id": mine.ID, "notes": ""}, nil), "must start with")
	wantErr(t, call(t, scoped, "update_site", map[string]any{"id": mine.ID, "kind": "static"}, nil), "kind")
	wantErr(t, call(t, scoped, "update_site", map[string]any{"id": mine.ID, "upstream_host": "192.168.1.9"}, nil), "loopback")
	if err := call(t, scoped, "update_site", map[string]any{"id": mine.ID, "upstream_port": 9090}, nil); err != nil {
		t.Fatal(err)
	}
	if v := getSite(t, scoped, mine.ID); v.Upstream != "127.0.0.1:9090" || !strings.HasPrefix(v.Notes, scopedPrefix) {
		t.Fatalf("%+v", v)
	}
	if err := call(t, scoped, "resync_dns", map[string]any{"id": mine.ID}, nil); err != nil && strings.Contains(err.Error(), "site "+itoa(mine.ID)+" not found") {
		t.Fatalf("own site not found for resync: %v", err)
	}
	if err := call(t, scoped, "delete_site", map[string]any{"id": mine.ID}, nil); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.deps.Store.ListAudit(context.Background(), 50)
	var scopedRows, plain int
	for _, a := range rows {
		switch a.Actor {
		case "mcp token (scoped)":
			scopedRows++
		case "mcp token":
			plain++
		}
	}
	if scopedRows < 3 || plain < 1 {
		t.Fatalf("audit actors: scoped %d, full %d: %+v", scopedRows, plain, rows)
	}
}

// The scoped token shares the sign-in throttle, and with only it configured the full token is not accepted.
func TestScopedTokenThrottleAndAlone(t *testing.T) {
	s, _ := runtimeServer(t)
	s.deps.Cfg.MCPScopedToken, s.deps.Cfg.MCPScopePrefix = scopedToken, scopedPrefix
	post := func(tok string) int {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{}`))
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if c := post(mcpToken); c != http.StatusUnauthorized { // no full token is configured: it must not match
		t.Fatalf("full-token value answered %d", c)
	}
	for i := 0; i < 4; i++ {
		post("wrong-token-wrong-token-wrong-token")
	}
	if c := post("wrong-token-wrong-token-wrong-token"); c != http.StatusTooManyRequests {
		t.Fatalf("throttle did not trigger: %d", c)
	}
	if c := post(""); c == http.StatusNotFound {
		t.Fatal("endpoint off although the scoped token is set")
	}
}
