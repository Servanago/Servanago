package web

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/servanago/servanago/internal/store"
)

func excSite(t *testing.T) (*Server, int64, req) {
	t.Helper()
	s, id, ck := signedWith(t, store.Site{Hostnames: []string{"exc.example.com"}, Kind: "static", StaticRoot: "/srv/www/exc", Enabled: true, Waf: "crs"})
	return s, id, req{method: "POST", path: fmt.Sprintf("/sites/%d/exceptions", id), cookies: ck, hdr: htmxPost}
}

func postExc(s *Server, base req, kv url.Values) (int, string) {
	base.body = kv.Encode()
	w := s.do(base)
	return w.Code, w.Body.String()
}

func auditActions(t *testing.T, s *Server) []string {
	t.Helper()
	rows, err := s.deps.Store.ListAudit(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Action+" "+r.Target)
	}
	return out
}

func TestExceptionNarrowRowSavesWithoutPasswordAndIsAudited(t *testing.T) {
	s, id, base := excSite(t)
	code, body := postExc(s, base, url.Values{"skip": {"challenge"}, "path": {"/api"}, "clients": {"203.0.113.7"}, "reason": {"mobile app"}, "expires": {"7d"}})
	if code != 204 {
		t.Fatalf("narrow row: %d %s", code, body)
	}
	rows, _ := s.deps.Store.ListExceptions(context.Background(), id)
	if len(rows) != 1 || rows[0].Skip != "challenge" || rows[0].ExpiresAt <= time.Now().Unix() || rows[0].AddedBy != "admin" {
		t.Fatalf("stored: %+v", rows)
	}
	if log := strings.Join(auditActions(t, s), "\n"); !strings.Contains(log, "exception.added") || !strings.Contains(log, "Challenge") {
		t.Errorf("audit: %s", log)
	}
}

func TestExceptionBroadRowNeedsThePassword(t *testing.T) {
	s, id, base := excSite(t)
	form := url.Values{"skip": {"ratelimit"}, "reason": {"load test"}}
	if code, body := postExc(s, base, form); code != 401 || !strings.Contains(body, "Wrong password") {
		t.Fatalf("broad row without a password: %d %q", code, body)
	}
	if rows, _ := s.deps.Store.ListExceptions(context.Background(), id); len(rows) != 0 {
		t.Fatalf("refused row was stored: %+v", rows)
	}
	form.Set("password", "pw")
	if code, body := postExc(s, base, form); code != 204 {
		t.Fatalf("broad row with the password: %d %q", code, body)
	}
}

func TestExceptionRefusalsSayWhy(t *testing.T) {
	s, id, base := excSite(t)
	for _, c := range []struct {
		name string
		kv   url.Values
		want string
	}{
		{"no reason", url.Values{"skip": {"challenge"}, "path": {"/a"}}, "reason"},
		{"panel path", url.Values{"skip": {"challenge"}, "path": {"/__servanago/login"}, "reason": {"x"}}, "panel"},
		{"bad client", url.Values{"skip": {"queue"}, "path": {"/a"}, "clients": {"lots"}, "reason": {"x"}}, "address or CIDR"},
		{"foreign host", url.Values{"skip": {"queue"}, "path": {"/a"}, "hosts": {"evil.test"}, "reason": {"x"}}, "is not one of this site"},
		{"past date", url.Values{"skip": {"queue"}, "path": {"/a"}, "expires": {"2020-01-01"}, "reason": {"x"}}, "in the past"},
		{"bad expiry", url.Values{"skip": {"queue"}, "path": {"/a"}, "expires": {"soon"}, "reason": {"x"}}, "expiry"},
		{"tag as rule id", url.Values{"skip": {"waf-rule"}, "rule": {"attack-sqli"}, "path": {"/a"}, "reason": {"x"}}, "rule id"},
		{"id as tag", url.Values{"skip": {"waf-tag"}, "rule": {"942100"}, "path": {"/a"}, "reason": {"x"}}, "CRS tag"},
		{"unsafe waf path", url.Values{"skip": {"waf-rule"}, "rule": {"942100"}, "path": {`/a" b`}, "reason": {"x"}}, "cannot be used"},
		{"ban is not a skip", url.Values{"skip": {"ban"}, "path": {"/a"}, "reason": {"x"}}, "unknown skip"},
	} {
		code, body := postExc(s, base, c.kv)
		if code != 422 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %q, want 422 containing %q", c.name, code, body, c.want)
		}
	}
	if rows, _ := s.deps.Store.ListExceptions(context.Background(), id); len(rows) != 0 {
		t.Errorf("refused rows were stored: %+v", rows)
	}
}

func TestExceptionTabListsAndRemovesRows(t *testing.T) {
	s, id, base := excSite(t)
	if code, body := postExc(s, base, url.Values{"skip": {"waf-rule"}, "rule": {"942100"}, "path": {"/search"}, "reason": {"search box"}}); code != 204 {
		t.Fatalf("add: %d %s", code, body)
	}
	tab := s.do(req{path: fmt.Sprintf("/sites/%d/exceptions", id), cookies: base.cookies}).Body.String()
	for _, want := range []string{"panel-exceptions", "WAF rule 942100", "path /search", "search box", "Add exception", "</form>"} {
		if !strings.Contains(tab, want) {
			t.Errorf("tab missing %q", want)
		}
	}
	rows, _ := s.deps.Store.ListExceptions(context.Background(), id)
	del := base
	del.path += "/delete"
	if code, body := postExc(s, del, url.Values{"id": {fmt.Sprint(rows[0].ID)}}); code != 204 {
		t.Fatalf("remove: %d %s", code, body)
	}
	if rows, _ := s.deps.Store.ListExceptions(context.Background(), id); len(rows) != 0 {
		t.Errorf("row survived: %+v", rows)
	}
	if code, _ := postExc(s, del, url.Values{"id": {"999"}}); code != 404 {
		t.Errorf("unknown id: %d", code)
	}
	log := strings.Join(auditActions(t, s), "\n")
	if !strings.Contains(log, "exception.removed") {
		t.Errorf("audit: %s", log)
	}
}

func TestExceptionSweepRemovesExpiredRowsAndAudits(t *testing.T) {
	s, id, _ := excSite(t)
	ctx := context.Background()
	old := store.Exception{SiteID: id, Skip: "challenge", Path: "/a", Reason: "old", AddedBy: "admin", AddedAt: 1, ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	live := store.Exception{SiteID: id, Skip: "queue", Path: "/a", Reason: "live", AddedBy: "admin", AddedAt: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	for _, e := range []store.Exception{old, live} {
		if _, err := s.deps.Store.AddException(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	s.SweepExceptions(ctx)
	rows, _ := s.deps.Store.ListExceptions(ctx, id)
	if len(rows) != 1 || rows[0].Reason != "live" {
		t.Fatalf("after the sweep: %+v", rows)
	}
	entries, _ := s.deps.Store.ListAudit(ctx, 10)
	found := false
	for _, e := range entries {
		if e.Action == "exception.expired" && e.Actor == "system" {
			found = true
		}
	}
	if !found {
		t.Errorf("no exception.expired audit row: %+v", entries)
	}
}

func TestMCPExceptionTools(t *testing.T) {
	s, _, scoped := scopedServer(t)
	full := mcpSession(t, s, mcpToken)
	site, err := s.deps.Store.CreateSite(context.Background(), store.Site{Hostnames: []string{"mcpexc.example.com"}, Kind: "static", StaticRoot: "/srv/www/mcpexc", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Exceptions []exceptionOut `json:"exceptions"`
	}
	// no password exists for a token, so even a broad row goes through; the audit row names the token
	args := map[string]any{"site_id": site.ID, "skip": "ratelimit", "reason": "load test", "expires": "1h"}
	if err := call(t, full, "create_exception", args, &out); err != nil || len(out.Exceptions) != 1 || out.Exceptions[0].Expires == "" {
		t.Fatalf("create: %+v %v", out, err)
	}
	wantErr(t, call(t, full, "create_exception", map[string]any{"site_id": site.ID, "skip": "challenge", "path": "/__servanago/x", "reason": "x"}, nil), "panel")
	if err := call(t, full, "list_exceptions", map[string]any{"site_id": site.ID}, &out); err != nil || len(out.Exceptions) != 1 {
		t.Fatalf("list: %+v %v", out, err)
	}
	if log := strings.Join(auditActions(t, s), "\n"); !strings.Contains(log, "exception.added") {
		t.Errorf("audit: %s", log)
	}
	if err := call(t, full, "delete_exception", map[string]any{"site_id": site.ID, "id": out.Exceptions[0].ID}, &out); err != nil || len(out.Exceptions) != 0 {
		t.Fatalf("delete: %+v %v", out, err)
	}
	// the scoped token never sees the tools
	for _, tool := range []string{"list_exceptions", "create_exception", "delete_exception"} {
		if err := call(t, scoped, tool, map[string]any{"site_id": site.ID, "skip": "challenge", "reason": "x"}, nil); err == nil {
			t.Errorf("scoped token reached %s", tool)
		}
	}
	for _, n := range toolNames(t, scoped) {
		if strings.HasSuffix(n, "_exception") || n == "list_exceptions" {
			t.Errorf("scoped token lists %s", n)
		}
	}
}
