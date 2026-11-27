package store

import (
	"path/filepath"
	"testing"
)

// Migration 014 adds cert_export and retires the Postmark mail bridge: its tables and settings columns go, every
// other table keeps its rows, and no foreign key is left dangling.
func TestMigration014RetiresMailAndKeepsRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pre014.db")
	db := seedThrough(t, path, 13)
	for _, q := range []string{
		`INSERT INTO sites (id, slug, kind, scheme, upstream_host, upstream_port, enabled) VALUES (1, 'probe', 'proxy', 'http', '127.0.0.1', 65002, 1)`,
		`INSERT INTO site_hostnames (site_id, hostname, is_primary) VALUES (1, 'probe.example.test', 1)`,
		`INSERT INTO dns_records (hostname, site_id, family, cf_record_id) VALUES ('probe.example.test', 1, 'A', 'cf1')`,
		`INSERT INTO mail_domains (id, name, created_at) VALUES (1, 'mail.example.test', 1)`,
		`INSERT INTO mail_events (domain_id, record_type, payload, created_at) VALUES (1, 'Bounce', '{}', 1)`,
		`INSERT INTO mail_delivered (key, domain_id, created_at) VALUES ('k', 1, 1)`,
		`UPDATE settings SET smtp_host = 'smtp.example.test', mail_from = 'a@example.test', mail_lmtp = '127.0.0.1:24', mail_lmtp_tls = 'starttls', mail_lmtp_user = 'u', mail_pm_token = x'01', mail_lmtp_pass = x'02' WHERE id = 1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	before := map[string]int{}
	for _, tb := range []string{"sites", "site_hostnames", "dns_records", "settings", "users", "audit_log"} {
		before[tb] = count(t, db, tb)
	}
	_ = db.Close()

	s, err := Open(path) // applies 014
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for tb, n := range before {
		if got := count(t, s.db, tb); got != n {
			t.Errorf("%s: %d rows before, %d after 014", tb, n, got)
		}
	}
	for _, tb := range []string{"mail_domains", "mail_events", "mail_delivered"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = ?`, tb).Scan(&n); err != nil || n != 0 {
			t.Errorf("table %s still exists after 014", tb)
		}
	}
	for _, col := range []string{"mail_pm_token", "mail_lmtp", "mail_lmtp_tls", "mail_lmtp_user", "mail_lmtp_pass"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('settings') WHERE name = ?`, col).Scan(&n); err != nil || n != 0 {
			t.Errorf("settings.%s still exists after 014", col)
		}
	}
	st, err := s.GetSettings(t.Context())
	if err != nil || st.SMTPHost != "smtp.example.test" || st.MailFrom != "a@example.test" {
		t.Errorf("SMTP settings lost: %+v %v", st, err)
	}
	var ce int
	if err := s.db.QueryRow(`SELECT cert_export FROM sites WHERE id = 1`).Scan(&ce); err != nil || ce != 0 {
		t.Errorf("cert_export: %d %v", ce, err)
	}
	rows, err := s.db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Error("foreign_key_check reports a violation after 014")
	}
	_ = rows.Close()
	var ic string
	if err := s.db.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil || ic != "ok" {
		t.Errorf("integrity_check: %q %v", ic, err)
	}
}
