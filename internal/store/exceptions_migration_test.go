package store

import (
	"context"
	"path/filepath"
	"testing"
)

// Migration 015 copies every waf_exclusions row into exceptions and leaves the old table in place
// (a rollback to 0.24.0 still finds its rows; 0.26.0 drops it). The site then carries the same
// exclusions as before, read through the new table.
func TestMigration015CopiesWafExclusions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pre015.db")
	db := seedThrough(t, path, 14)
	for _, q := range []string{
		`INSERT INTO sites (id, slug, kind, static_root, fpm_version, enabled) VALUES (2, 'wp', 'php', '/srv/www/wp', '8.4', 1)`,
		`INSERT INTO site_hostnames (site_id, hostname, is_primary) VALUES (2, 'wp.example.test', 1)`,
		`INSERT INTO waf_exclusions (site_id, kind, rule_id, target, note, added_by, added_at) VALUES
		 (2, 'remove', '942100', '', 'login form', 'admin', 100),
		 (2, 'remove', 'attack-rce', '', '', 'admin', 200),
		 (2, 'narrow', '942330', '!ARGS:address_1', 'checkout', 'admin', 300)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if got := count(t, s.db, "waf_exclusions"); got != 3 {
		t.Errorf("the old table must keep its %d rows, has %d", 3, got)
	}
	type row struct{ skip, rule, target, reason, by string }
	want := map[string]row{
		"942100":     {"waf-rule", "942100", "", "login form", "admin"},
		"attack-rce": {"waf-tag", "attack-rce", "", "migrated exclusion", "admin"},
		"942330":     {"waf-narrow", "942330", "!ARGS:address_1", "checkout", "admin"},
	}
	rows, err := s.db.Query(`SELECT skip, rule, target, reason, added_by, hosts, path, methods, clients, expires_at FROM exceptions WHERE site_id = 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var r row
		var hosts, p, methods, clients string
		var exp int64
		if err := rows.Scan(&r.skip, &r.rule, &r.target, &r.reason, &r.by, &hosts, &p, &methods, &clients, &exp); err != nil {
			t.Fatal(err)
		}
		if w, ok := want[r.rule]; !ok || w != r {
			t.Errorf("exceptions row %+v, want %+v", r, w)
		}
		if hosts+p+methods+clients != "" || exp != 0 {
			t.Errorf("a migrated row must stay site-wide and permanent: %+v", r)
		}
		n++
	}
	if n != 3 {
		t.Fatalf("%d rows copied, want 3", n)
	}

	site, err := s.GetSite(context.Background(), 2)
	if err != nil || len(site.Exclusions) != 3 {
		t.Fatalf("the site must still carry its 3 exclusions: %d %v", len(site.Exclusions), err)
	}
	if x := site.Exclusions[0]; x.Kind != "remove" || x.RuleID != "942100" || x.Note != "login form" {
		t.Errorf("first exclusion %+v", x)
	}
}
