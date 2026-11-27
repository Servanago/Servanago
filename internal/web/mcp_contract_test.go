package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/servanago/servanago/internal/store"
)

// The contract test pins what the postmark2jmap client depends on: the shape (field names and JSON types) of the
// scoped token's tool results, the error texts it matches on and the SSE framing. The fixtures in docs/contract are
// copied by the client's mock. Changing a fixture means bumping mcpAPI. Regenerate with UPDATE_CONTRACT=1.

const contractDir = "../../docs/contract"

func kindOf(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	}
	return "null"
}

// covers reports every place where got lacks a field of want or has it with another type; extra fields in got are fine.
func covers(want, got any, path string, bad *[]string) {
	if kindOf(want) == "null" {
		return
	}
	if kindOf(want) != kindOf(got) {
		*bad = append(*bad, path+": want "+kindOf(want)+", got "+kindOf(got))
		return
	}
	switch w := want.(type) {
	case map[string]any:
		g := got.(map[string]any)
		for k, wv := range w {
			gv, ok := g[k]
			if !ok {
				*bad = append(*bad, path+"."+k+": missing")
				continue
			}
			covers(wv, gv, path+"."+k, bad)
		}
	case []any:
		if g := got.([]any); len(w) > 0 {
			if len(g) == 0 {
				*bad = append(*bad, path+": empty, fixture has an element")
			} else {
				covers(w[0], g[0], path+"[0]", bad)
			}
		}
	}
}

func checkContract(t *testing.T, name string, real any) {
	t.Helper()
	b, _ := json.Marshal(real)
	var got any
	_ = json.Unmarshal(b, &got) // normalise to generic JSON
	path := filepath.Join(contractDir, name+".json")
	if os.Getenv("UPDATE_CONTRACT") != "" {
		pretty, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(path, append(pretty, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("fixture %s: %v (UPDATE_CONTRACT=1 writes it)", name, err)
	}
	var want any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	var bad []string
	covers(want, got, name, &bad)
	if len(bad) > 0 {
		t.Errorf("the %s result no longer matches docs/contract/%s.json (bump mcpAPI and update the fixture if this is intended):\n  %s", name, name, strings.Join(bad, "\n  "))
	}
}

// raw returns a tool's structured result as generic JSON.
func raw(t *testing.T, call func(out any) error) any {
	t.Helper()
	var out any
	if err := call(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMCPScopedContract(t *testing.T) {
	s, _, scoped := scopedServer(t)
	s.deps.Cfg.CertExportDir = t.TempDir()
	call2 := func(name string, args map[string]any) any {
		return raw(t, func(out any) error { return call(t, scoped, name, args, out) })
	}

	checkContract(t, "get_version", call2("get_version", nil))

	a := proxyArgs("mail.example.com", scopedPrefix+"mail.example.com")
	a["cert_export"] = true
	made := call2("create_site", a)
	checkContract(t, "create_site", made)
	id := int64(made.(map[string]any)["id"].(float64))

	if err := s.deps.Store.UpsertDNS(context.Background(), store.DNSRecord{Hostname: "mail.example.com", SiteID: id, Family: "A", CFRecordID: "cf1", Content: "192.0.2.10", Owned: true, State: "synced"}); err != nil {
		t.Fatal(err)
	}
	checkContract(t, "list_sites", call2("list_sites", nil))
	got := call2("get_site", map[string]any{"id": id})
	checkContract(t, "get_site", got)
	if m := got.(map[string]any); m["cert_export"] != true || m["cert_export_state"] != "pending" {
		t.Fatalf("get_site cert fields: %v", m)
	}
	call2("update_site", map[string]any{"id": id, "upstream_port": 9090})
	_ = call(t, scoped, "resync_dns", map[string]any{"id": id}, nil) // no Cloudflare here: the call may fail, the contract is its shape with one
	call2("delete_site", map[string]any{"id": id})

	// The error texts the client matches on.
	var errs map[string]string
	b, err := os.ReadFile(filepath.Join(contractDir, "errors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &errs); err != nil {
		t.Fatal(err)
	}
	dup := proxyArgs("dup.example.com", scopedPrefix+"x")
	if err := call(t, scoped, "create_site", dup, nil); err != nil {
		t.Fatal(err)
	}
	cases := map[string]error{
		"duplicate_hostname":    call(t, scoped, "create_site", dup, nil),
		"unmarked_notes":        call(t, scoped, "create_site", proxyArgs("u.example.com", "plain"), nil),
		"non_loopback_upstream": call(t, scoped, "create_site", func() map[string]any { x := proxyArgs("n.example.com", scopedPrefix+"x"); x["upstream_host"] = "10.1.1.1"; return x }(), nil),
		"non_proxy_kind":        call(t, scoped, "create_site", func() map[string]any { x := proxyArgs("k.example.com", scopedPrefix+"x"); x["kind"] = "static"; return x }(), nil),
		"extra_field":           call(t, scoped, "create_site", func() map[string]any { x := proxyArgs("e.example.com", scopedPrefix+"x"); x["waf"] = "crs"; return x }(), nil),
		"site_not_found":        call(t, scoped, "get_site", map[string]any{"id": 987654}, nil),
		"unknown_tool":          call(t, mcpSession(t, s, scopedToken), "list_domains", nil, nil),
	}
	for name, sub := range errs {
		if err := cases[name]; err == nil || !strings.Contains(err.Error(), sub) {
			t.Errorf("error case %s: got %v, want it to contain %q", name, err, sub)
		}
	}
	if len(errs) != len(cases) {
		t.Errorf("errors.json lists %d cases, the test checks %d", len(errs), len(cases))
	}

	// Framing: with both Accept types the server answers one SSE message frame carrying the JSON-RPC response.
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	r := httptest.NewRequest("POST", ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_version","arguments":{}}}`))
	r.RequestURI = ""
	r.Header.Set("Authorization", "Bearer "+scopedToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := ts.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") || !strings.HasPrefix(string(body), "event: message\ndata: {") {
		t.Errorf("framing changed: %s %q", resp.Header.Get("Content-Type"), body)
	}
}
