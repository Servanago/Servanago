package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/servanago/servanago/internal/store"
)

// The Exceptions tab: per-site "skip this, here" rows (migration 015). WAF skips are rendered into the Coraza
// config, feature skips are request-time checks (internal/exception). Every change is audited, a broad row
// asks for the password, and a row can expire.

// excRow is one row of the tab.
type excRow struct {
	store.Exception
	What    string // what is skipped, in words
	Scope   string
	Until   string
	Expired bool
	Broad   bool
}

// excPrefill carries an event row's rule, path and client into the add form.
type excPrefill struct{ Skip, Rule, Path, Client string }

var skipLabel = map[string]string{
	"waf-rule": "WAF rule", "waf-tag": "WAF category", "waf-narrow": "WAF rule, one target",
	"challenge": "Challenge", "underattack": "Under-attack mode", "queue": "Access queue", "ratelimit": "Rate limit", "autoban": "Auto-ban",
}

func scopeText(e store.Exception) string {
	var p []string
	if e.Hosts != "" {
		p = append(p, "hosts "+e.Hosts)
	} else {
		p = append(p, "all hosts")
	}
	if e.Path != "" {
		p = append(p, "path "+e.Path+"…")
	} else {
		p = append(p, "any path")
	}
	if e.Methods != "" {
		p = append(p, e.Methods)
	}
	if e.Clients != "" {
		p = append(p, "from "+e.Clients)
	} else {
		p = append(p, "any client")
	}
	return strings.Join(p, ", ")
}

func excRows(xs []store.Exception, now time.Time) []excRow {
	out := make([]excRow, 0, len(xs))
	for _, e := range xs {
		r := excRow{Exception: e, What: skipLabel[e.Skip], Scope: scopeText(e), Broad: e.Broad()}
		if e.Rule != "" {
			r.What += " " + e.Rule
		}
		if e.Target != "" {
			r.What += " (" + e.Target + ")"
		}
		switch {
		case e.ExpiresAt == 0:
			r.Until = "never"
		default:
			r.Until = time.Unix(e.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC")
			r.Expired = e.ExpiresAt <= now.Unix()
		}
		out = append(out, r)
	}
	return out
}

// parseExpiry reads the expiry field: empty = never; a duration (30m, 12h, 7d); or a date (2026-12-31, end of that day UTC).
func parseExpiry(v string, now time.Time) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	if d, err := time.Parse("2006-01-02", v); err == nil {
		t := d.Add(24*time.Hour - time.Second)
		if !t.After(now) {
			return 0, fmt.Errorf("expiry %s is in the past", v)
		}
		return t.Unix(), nil
	}
	n, unit := v[:len(v)-1], v[len(v)-1]
	if unit == 'd' {
		days, err := strconv.Atoi(n)
		if err != nil || days < 1 || days > 3650 {
			return 0, fmt.Errorf("expiry %q: use 30m, 12h, 7d or a date like 2026-12-31", v)
		}
		return now.Add(time.Duration(days) * 24 * time.Hour).Unix(), nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("expiry %q: use 30m, 12h, 7d or a date like 2026-12-31", v)
	}
	return now.Add(d).Unix(), nil
}

func fieldsOf(v string) string { return strings.Join(strings.Fields(v), " ") }

// fromMCP: a change made with the MCP token. It has no password to give; the token is the credential.
func fromMCP(r *http.Request) bool {
	u, _ := currentUser(r)
	return u.Username == mcpActor.Username
}

// exceptionFromForm builds and checks one row; the error is the user-facing reason.
func (s *Server) exceptionFromForm(r *http.Request, rt store.Site, now time.Time) (store.Exception, error) {
	e := store.Exception{
		SiteID: rt.ID, Skip: r.PostFormValue("skip"), Rule: strings.TrimSpace(r.PostFormValue("rule")), Target: strings.TrimSpace(r.PostFormValue("target")),
		Hosts: strings.ToLower(fieldsOf(r.PostFormValue("hosts"))), Path: strings.TrimSpace(r.PostFormValue("path")),
		Methods: strings.ToUpper(fieldsOf(r.PostFormValue("methods"))), Clients: fieldsOf(r.PostFormValue("clients")),
		Reason: strings.TrimSpace(r.PostFormValue("reason")), AddedAt: now.Unix(), AddedBy: "admin",
	}
	if u, _ := currentUser(r); u.Username != "" {
		e.AddedBy = u.Username
	}
	if len(e.Reason) > 200 {
		e.Reason = e.Reason[:200]
	}
	var err error
	if e.ExpiresAt, err = parseExpiry(r.PostFormValue("expires"), now); err != nil {
		return e, err
	}
	for _, h := range strings.Fields(e.Hosts) {
		if !slices.ContainsFunc(rt.Hostnames, func(x string) bool { return strings.EqualFold(x, h) }) {
			return e, fmt.Errorf("host %q is not one of this site's hostnames", h)
		}
	}
	if err := e.Validate(); err != nil {
		return e, err
	}
	switch e.Skip {
	case "waf-rule", "waf-tag", "waf-narrow":
		kind := "remove"
		if e.Skip == "waf-narrow" {
			kind = "narrow"
		}
		x := store.WafExclusion{Kind: kind, RuleID: e.Rule, Target: e.Target, Hosts: e.Hosts, Path: e.Path, Methods: e.Methods, Clients: e.Clients, ExpiresAt: e.ExpiresAt}
		if err := validateExclusionShape(x); err != nil {
			return e, err
		}
		switch {
		case e.Skip == "waf-tag" && isUintRule(e.Rule):
			return e, fmt.Errorf("WAF category takes a CRS tag such as attack-sqli, not a rule id")
		case e.Skip != "waf-tag" && !isUintRule(e.Rule):
			return e, fmt.Errorf("%s takes a rule id (digits)", skipLabel[e.Skip])
		}
		if err := validateExclusion(x); err != nil {
			return e, err
		}
	}
	return e, nil
}

// addException saves one exception and re-applies the site (WAF rows are baked into the config).
func (s *Server) addException(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.gateSite(w, r)
	if !ok {
		return
	}
	e, err := s.exceptionFromForm(r, rt, s.auth.now())
	if err != nil {
		failErr(w, userError{http.StatusUnprocessableEntity, err.Error()})
		return
	}
	if e.Broad() && !fromMCP(r) && !s.confirm(w, r) { // a hole with no path or client limit: ask for the password
		return
	}
	if err := s.deps.Apply.Mutate(r.Context(), func(tx *store.Store) error {
		if _, err := tx.GetSite(r.Context(), rt.ID); err != nil {
			return userError{http.StatusNotFound, "site not found"}
		}
		_, err := tx.AddException(r.Context(), e)
		return err
	}); err != nil {
		failErr(w, err)
		return
	}
	s.audit(r, "exception.added", fmt.Sprintf("%s: %s, %s, until %s", rt.Slug, skipLabel[e.Skip], scopeText(e), untilText(e.ExpiresAt)))
	hxRedirect(w, "/sites/"+strconv.FormatInt(rt.ID, 10)+"/exceptions")
}

func untilText(at int64) string {
	if at == 0 {
		return "never"
	}
	return time.Unix(at, 0).UTC().Format("2006-01-02 15:04")
}

// deleteException removes one row (form field id) and re-applies the site.
func (s *Server) deleteException(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.gateSite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil {
		failErr(w, userError{http.StatusUnprocessableEntity, "bad exception id"})
		return
	}
	var gone store.Exception
	if err := s.deps.Apply.Mutate(r.Context(), func(tx *store.Store) error {
		rows, err := tx.ListExceptions(r.Context(), rt.ID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(rows, func(x store.Exception) bool { return x.ID == id })
		if i < 0 {
			return userError{http.StatusNotFound, "exception not found"}
		}
		gone = rows[i]
		_, err = tx.DeleteException(r.Context(), rt.ID, id)
		return err
	}); err != nil {
		failErr(w, err)
		return
	}
	s.audit(r, "exception.removed", fmt.Sprintf("%s: %s, %s", rt.Slug, skipLabel[gone.Skip], scopeText(gone)))
	hxRedirect(w, "/sites/"+strconv.FormatInt(rt.ID, 10)+"/exceptions")
}

// SweepExceptions deletes the rows whose expiry has passed, one audit row each (actor system). Feature skips already stop
// applying at request time and WAF rows carry their own expiry in the rule, so this is housekeeping: the table and the
// config lose the dead rows.
func (s *Server) SweepExceptions(ctx context.Context) {
	dead, err := s.deps.Store.ExpiredExceptions(ctx, s.auth.now().Unix())
	if err != nil || len(dead) == 0 {
		if err != nil {
			slog.Error("exception sweep", "error", err)
		}
		return
	}
	for _, e := range dead {
		var slug string
		err := s.deps.Apply.Mutate(ctx, func(tx *store.Store) error {
			site, err := tx.GetSite(ctx, e.SiteID)
			if err == nil {
				slug = site.Slug
			}
			_, err = tx.DeleteException(ctx, e.SiteID, e.ID)
			return err
		})
		if err != nil {
			slog.Error("exception sweep", "id", e.ID, "error", err)
			continue
		}
		_ = s.deps.Store.AddAudit(context.WithoutCancel(ctx), store.AuditEntry{At: time.Now().UTC().Format(time.RFC3339), Actor: "system",
			Action: "exception.expired", Target: tidy(fmt.Sprintf("%s: %s, %s", slug, skipLabel[e.Skip], scopeText(e)), 200)})
	}
}

// RunExceptionSweep runs SweepExceptions every minute until ctx ends.
func (s *Server) RunExceptionSweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.SweepExceptions(ctx)
		}
	}
}
