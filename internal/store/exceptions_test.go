package store

import (
	"context"
	"strings"
	"testing"
)

func TestExceptionValidateRefusesWithReason(t *testing.T) {
	ok := Exception{Skip: "challenge", Path: "/api", Reason: "mobile app"}
	for _, c := range []struct {
		name string
		mut  func(*Exception)
		want string
	}{
		{"no reason", func(e *Exception) { e.Reason = " " }, "reason"},
		{"unknown skip", func(e *Exception) { e.Skip = "ban" }, "unknown skip"},
		{"panel path", func(e *Exception) { e.Path = "/__servanago/login" }, "panel"},
		{"acme path", func(e *Exception) { e.Path = "/.well-known/acme-challenge/x" }, "panel"},
		{"bad client", func(e *Exception) { e.Clients = "not-an-ip" }, "address or CIDR"},
		{"feature with rule", func(e *Exception) { e.Rule = "942100" }, "no rule"},
		{"waf skip without rule", func(e *Exception) { e.Skip, e.Rule = "waf-rule", "" }, "name the rule"},
		{"narrow without target", func(e *Exception) { e.Skip, e.Rule = "waf-narrow", "942100" }, "name the target"},
	} {
		e := ok
		c.mut(&e)
		if err := e.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", c.name, err, c.want)
		}
	}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid row refused: %v", err)
	}
}

func TestFeatureSkipsRideSitesAndWafRowsDoNot(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	id := newScanSite(t, s, "skips.example.com")
	for _, e := range []Exception{
		{SiteID: id, Skip: "challenge", Path: "/api", Reason: "app", AddedBy: "admin", AddedAt: 1},
		{SiteID: id, Skip: "waf-rule", Rule: "920280", Reason: "probe", AddedBy: "admin", AddedAt: 2},
	} {
		if _, err := s.AddException(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	site, err := s.GetSite(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(site.Skips) != 1 || site.Skips[0].Skip != "challenge" || site.Skips[0].Path != "/api" {
		t.Errorf("site carries %+v, want the one feature skip", site.Skips)
	}
	if len(site.Exclusions) != 1 || site.Exclusions[0].RuleID != "920280" {
		t.Errorf("waf row must stay an exclusion: %+v", site.Exclusions)
	}
	list, _ := s.ListExceptions(ctx, id)
	if len(list) != 2 {
		t.Fatalf("list: %+v", list)
	}
	if gone, err := s.DeleteException(ctx, id+99, list[0].ID); err != nil || gone {
		t.Errorf("a row of another site must not be deleted: %v %v", gone, err)
	}
	if gone, err := s.DeleteException(ctx, id, list[0].ID); err != nil || !gone {
		t.Errorf("delete: %v %v", gone, err)
	}
}
