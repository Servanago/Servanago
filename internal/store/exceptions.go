package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/servanago/servanago/internal/exception"
)

// Exception is one row of the exceptions table: what to skip, where, why, until when.
// WAF skips (waf-rule, waf-tag, waf-narrow) name a rule; feature skips (challenge, underattack,
// queue, ratelimit, autoban) are enforced at request time by internal/exception.
type Exception struct {
	ID        int64
	SiteID    int64
	Skip      string
	Rule      string
	Target    string
	Hosts     string
	Path      string
	Methods   string
	Clients   string
	Reason    string
	ExpiresAt int64 // unix seconds, 0 = never
	AddedBy   string
	AddedAt   int64
}

// Row is the request-time shape of a feature exception.
func (e Exception) Row() exception.Row {
	return exception.Row{Skip: e.Skip, Hosts: e.Hosts, Path: e.Path, Methods: e.Methods, Clients: e.Clients, ExpiresAt: e.ExpiresAt}
}

// Broad reports whether the row opens a large hole: no path and no client limit. The UI asks for the
// password before saving one.
func (e Exception) Broad() bool {
	return strings.TrimSpace(e.Path) == "" && strings.TrimSpace(e.Clients) == ""
}

var wafSkips = map[string]bool{"waf-rule": true, "waf-tag": true, "waf-narrow": true}

// Validate checks a row before it is saved: a known skip, the fields that skip needs, a reason and a scope
// that cannot reach the panel or ACME paths.
func (e Exception) Validate() error {
	switch {
	case wafSkips[e.Skip]:
		if strings.TrimSpace(e.Rule) == "" {
			return errors.New("name the rule or category to skip")
		}
		if e.Skip == "waf-narrow" && strings.TrimSpace(e.Target) == "" {
			return errors.New("name the target to stop inspecting")
		}
	case exception.IsFeature(e.Skip):
		if e.Rule != "" || e.Target != "" {
			return errors.New("a feature skip takes no rule or target")
		}
	default:
		return fmt.Errorf("unknown skip %q", e.Skip)
	}
	if strings.TrimSpace(e.Reason) == "" {
		return errors.New("a reason is required")
	}
	return exception.Validate(e.Row())
}

// AddException saves one exception for a site and returns its id.
func (s *Store) AddException(ctx context.Context, e Exception) (int64, error) {
	if err := e.Validate(); err != nil {
		return 0, fmt.Errorf("add exception: %w", err)
	}
	res, err := s.q.ExecContext(ctx, `INSERT OR REPLACE INTO exceptions (site_id, skip, rule, target, hosts, path, methods, clients, reason, expires_at, added_by, added_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, e.SiteID, e.Skip, e.Rule, e.Target, e.Hosts, e.Path, e.Methods, e.Clients, e.Reason, e.ExpiresAt, e.AddedBy, e.AddedAt)
	if err != nil {
		return 0, fmt.Errorf("add exception: %w", err)
	}
	return res.LastInsertId()
}

// DeleteException removes one row of a site; it reports whether a row went.
func (s *Store) DeleteException(ctx context.Context, siteID, id int64) (bool, error) {
	res, err := s.q.ExecContext(ctx, `DELETE FROM exceptions WHERE site_id=? AND id=?`, siteID, id)
	if err != nil {
		return false, fmt.Errorf("delete exception: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListExceptions returns a site's rows, newest first.
func (s *Store) ListExceptions(ctx context.Context, siteID int64) ([]Exception, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id, site_id, skip, rule, target, hosts, path, methods, clients, reason, expires_at, added_by, added_at
		FROM exceptions WHERE site_id=? ORDER BY id DESC`, siteID)
	if err != nil {
		return nil, fmt.Errorf("list exceptions: %w", err)
	}
	defer rows.Close()
	var out []Exception
	for rows.Next() {
		var e Exception
		if err := rows.Scan(&e.ID, &e.SiteID, &e.Skip, &e.Rule, &e.Target, &e.Hosts, &e.Path, &e.Methods, &e.Clients, &e.Reason, &e.ExpiresAt, &e.AddedBy, &e.AddedAt); err != nil {
			return nil, fmt.Errorf("list exceptions: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ExpiredExceptions returns the rows whose expiry has passed at now, oldest first.
func (s *Store) ExpiredExceptions(ctx context.Context, now int64) ([]Exception, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id, site_id, skip, rule, target, hosts, path, methods, clients, reason, expires_at, added_by, added_at
		FROM exceptions WHERE expires_at > 0 AND expires_at <= ? ORDER BY id`, now)
	if err != nil {
		return nil, fmt.Errorf("list expired exceptions: %w", err)
	}
	defer rows.Close()
	var out []Exception
	for rows.Next() {
		var e Exception
		if err := rows.Scan(&e.ID, &e.SiteID, &e.Skip, &e.Rule, &e.Target, &e.Hosts, &e.Path, &e.Methods, &e.Clients, &e.Reason, &e.ExpiresAt, &e.AddedBy, &e.AddedAt); err != nil {
			return nil, fmt.Errorf("list expired exceptions: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Scoped reports whether the exclusion has a scope or an expiry; the WAF tab's list keeps to site-wide rows.
func (x WafExclusion) Scoped() bool {
	return x.Hosts != "" || x.Path != "" || x.Methods != "" || x.Clients != "" || x.ExpiresAt != 0
}

// siteSkips returns every site's feature exceptions keyed by site id; the renderer hands them to the guard handlers.
func (s *Store) siteSkips(ctx context.Context) (map[int64][]exception.Row, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT site_id, skip, hosts, path, methods, clients, expires_at FROM exceptions
		WHERE skip IN ('challenge','underattack','queue','ratelimit','autoban') ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list feature skips: %w", err)
	}
	defer rows.Close()
	out := map[int64][]exception.Row{}
	for rows.Next() {
		var id int64
		var r exception.Row
		if err := rows.Scan(&id, &r.Skip, &r.Hosts, &r.Path, &r.Methods, &r.Clients, &r.ExpiresAt); err != nil {
			return nil, fmt.Errorf("list feature skips: %w", err)
		}
		out[id] = append(out[id], r)
	}
	return out, rows.Err()
}
