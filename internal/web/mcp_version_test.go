package web

import "testing"

func TestMCPGetVersion(t *testing.T) {
	s, _ := runtimeServer(t)
	s.deps.Cfg.MCPToken = mcpToken
	sess := mcpSession(t, s, mcpToken)
	var v versionView
	if err := call(t, sess, "get_version", nil, &v); err != nil {
		t.Fatal(err)
	}
	if v.Version != "dev" || v.Scope != "full" || v.API != mcpAPI || v.Capabilities == nil {
		t.Fatalf("get_version = %+v", v)
	}
}
