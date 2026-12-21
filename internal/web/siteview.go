package web

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"regexp"

	"github.com/servanago/servanago/internal/caddywaf"
	"github.com/servanago/servanago/internal/config"
	"github.com/servanago/servanago/internal/helper"
	"github.com/servanago/servanago/internal/probe"
	"github.com/servanago/servanago/internal/store"
	"github.com/servanago/servanago/internal/wafval"
)

// siteview.go: the per-site control view. One server-rendered page per tab at /sites/<id>/<tab>;
// the full editor (Settings) stays at /sites/<id>. Tabs show what the site has and reuse the same
// store rows and endpoints the lists use; their forms send back= so an action lands on the tab
// that called it (backOf in auth.go).

// siteTabs are the tab paths under /sites/<id>/; the rail lists Settings first (that path redirects here).
var siteTabs = []string{"dns", "ssl", "scan", "backups", "mail", "snippets", "runtime", "gate", "routes", "countries", "waf", "protection", "exceptions"}

var siteTabTitle = map[string]string{
	"dns": "DNS", "ssl": "SSL", "scan": "Virus scanning", "backups": "Backups", "mail": "Gate mail",
	"snippets": "Snippets", "runtime": "Runtime", "gate": "Gate", "routes": "Routes", "countries": "Countries", "waf": "WAF", "protection": "Protection", "exceptions": "Exceptions",
}

// siteTabPage serves one tab of the site view.
func (s *Server) siteTabPage(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tab := r.PathValue("tab")
	if tab == "settings" {
		http.Redirect(w, r, "/sites/"+fmt.Sprint(id), http.StatusSeeOther)
		return
	}
	if !slices.Contains(siteTabs, tab) {
		http.NotFound(w, r)
		return
	}
	rt, err := s.deps.Store.GetSite(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.siteViewPage(w, r, rt, tab)
}

// certFacts is one hostname's certificate as the SSL tab reports it.
type certFacts struct {
	Host string
	probe.CertStatus
}

// routeRow is one parsed extra-route line (path=dial) on the Routes tab.
type routeRow struct{ Path, Dial string }

type siteViewData struct {
	Site   store.Site
	Active string
	Title  string
	DNSOn  bool // Cloudflare is configured
	MailOK bool // gate mail can work: session key and Cloudflare
	GeoOn  bool
	ScanOn bool
	// Row carries the probe and DNS state the lists compute (nil when the store failed).
	Row         *siteRow
	Certs       []certFacts // one per hostname, probed only while the site is served
	Scans       []scanRunRow
	Unit        *unitPanel
	Grants      []store.Grant
	Snips       []snippetOpt
	Backup      scopeView
	BackHas     bool // a backup scope view really was built (GetSiteBackup and GetBackupSettings succeed)
	BackRuns    []runView
	SetSched    string // the backups page's default schedule, quoted on the tab
	CountryText string
	Routes      []routeRow
	WafEvents   []store.WafEvent     // the WAF tab's newest matches, newest first
	WafAggs     []store.WafEventRule // per-rule counts of the last 24 hours, loudest first
	WafExcl     []store.WafExclusion // the site's exclusion rows, removes before narrows
	X402Text    string               // the protection tab: paywall rows as the textarea shows them
	Dests       []destOpt            // alert destinations, with this site's picks ticked
	Excs        []excRow             // the exceptions tab's rows, newest first
	Pre         excPrefill           // the add form's starting values (from a WAF event row)
}

func (s *Server) siteViewPage(w http.ResponseWriter, r *http.Request, rt store.Site, tab string) {
	d := siteViewData{Site: rt, Active: tab, Title: siteTabTitle[tab],
		DNSOn: s.dnsOn(), MailOK: s.gateUsable(),
		CountryText: strings.Join(strings.Fields(rt.Countries), ", ")}
	if tab == "waf" { // the events table reads the store directly; failures leave an empty tab
		if evs, err := s.deps.Store.ListWafEvents(r.Context(), rt.ID, 20); err == nil {
			d.WafEvents = evs
		}
		if ags, err := s.deps.Store.WafEventAggregates(r.Context(), rt.ID); err == nil {
			d.WafAggs = ags
		}
		d.WafExcl = rt.Exclusions
	}
	if tab == "exceptions" {
		if xs, err := s.deps.Store.ListExceptions(r.Context(), rt.ID); err == nil {
			d.Excs = excRows(xs, s.auth.now())
		}
		q := r.URL.Query()
		d.Pre = excPrefill{Skip: q.Get("skip"), Rule: q.Get("rule"), Path: q.Get("path"), Client: q.Get("client")}
	}
	if tab == "protection" {
		d.X402Text = x402Text(rt.X402)
		d.Dests = s.destOptions(r.Context(), rt.AlertDests)
	}
	if st, err := s.deps.Store.GetSettings(r.Context()); err == nil {
		d.GeoOn, d.ScanOn = st.GeoDB != "", st.ScanSocket != ""
	}
	if set, err := s.deps.Store.GetBackupSettings(r.Context()); err == nil {
		d.SetSched = set.Sched
		if sb, err := s.deps.Store.GetSiteBackup(r.Context(), rt.ID); err == nil {
			last, lastOK, _ := s.deps.Store.LastRuns(r.Context())
			d.Backup = s.scopeOf(s.auth.now(), set, last, lastOK, rt.Slug, rt.Hostnames[0], rt.ID, sb, false, rt.Kind != "" && rt.Kind != "proxy" && rt.Kind != "page")
			d.BackHas = true
		}
		if rs, err := s.deps.Store.ListRuns(r.Context(), rt.Slug, 10); err == nil {
			for _, x := range rs {
				rv := runView{When: when(x.Finished), Scope: x.Scope, Trigger: x.Trigger, Status: x.Status, Archive: x.Archive, Error: x.Error, Actor: x.Actor}
				if x.Bytes > 0 {
					rv.Size = humanBytes(x.Bytes)
				}
				d.BackRuns = append(d.BackRuns, rv)
			}
		}
	}
	if rows, err := s.buildRows(r, []store.Site{rt}); err == nil && len(rows) == 1 {
		d.Row = &rows[0]
	}
	// The row probe covers the primary hostname; the tab asks every host while the site is served.
	if d.Row != nil && d.Row.Probed && s.deps.Probe != nil {
		cs := make([]certFacts, len(rt.Hostnames))
		probe.Parallel(len(cs), func(i int) {
			cs[i] = certFacts{Host: rt.Hostnames[i], CertStatus: s.deps.Probe.Cert(r.Context(), rt.Hostnames[i])}
		})
		d.Certs = cs
	}
	if d.ScanOn {
		if runs, err := s.deps.Store.ListScanRuns(r.Context(), rt.ID, 10); err == nil && len(runs) > 0 {
			ids := make([]int64, 0, len(runs))
			for _, run := range runs {
				ids = append(ids, run.ID)
			}
			hits, _ := s.deps.Store.ListRunsHits(r.Context(), ids)
			d.Scans = make([]scanRunRow, len(runs))
			for i, run := range runs {
				d.Scans[i] = scanRunRow{ScanRun: run, SiteName: rt.Hostnames[0], Hits: hits[run.ID]}
			}
		}
	}
	d.Unit = s.unitPanelFor(r, rt)
	if gs, err := s.deps.Store.Grants(r.Context(), rt.ID); err == nil {
		d.Grants = gs
	}
	if all, err := s.deps.Store.ListSnippets(r.Context()); err == nil {
		for _, x := range all {
			d.Snips = append(d.Snips, snippetOpt{x.Name, slices.Contains(rt.Snippets, x.Name)})
		}
	}
	for _, line := range strings.Split(rt.ExtraRoutes, "\n") {
		if path, dial, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			d.Routes = append(d.Routes, routeRow{Path: path, Dial: dial})
		}
	}
	s.render(w, "siteview", http.StatusOK, page{Title: d.Title + " · " + rt.Hostnames[0], Nav: "dashboard", Data: d})
}

// inplace answers an in-place save the way updateSite does: 200 with a short status line that
// htmx swaps into the form's message target.
func inplace(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, msg)
}

// mutateSite opens the apply transaction, lets fn change the stored site, and reports the result:
// every scoped save shares it.
func (s *Server) mutateSite(w http.ResponseWriter, r *http.Request, action string, fn func(*store.Site) error) bool {
	rt, ok := s.gateSite(w, r) // parses the form and loads the site; has answered when !ok
	if !ok {
		return false
	}
	if err := s.deps.Apply.Mutate(r.Context(), func(tx *store.Store) error {
		cur, err := tx.GetSite(r.Context(), rt.ID)
		if err != nil {
			return userError{http.StatusNotFound, "site not found"}
		}
		if err := fn(&cur); err != nil {
			return userError{http.StatusUnprocessableEntity, err.Error()}
		}
		return tx.UpdateSite(r.Context(), cur)
	}); err != nil {
		failErr(w, err)
		return false
	}
	s.audit(r, action, rt.Hostnames[0])
	return true
}

// saveSiteGate writes the Gate tab's mode and mail block in place; grants keep their own rows.
func (s *Server) saveSiteGate(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.gate", func(rt *store.Site) error {
		mode := strings.TrimSpace(r.PostFormValue("gate_mode"))
		switch mode {
		case "", "acl", "open":
		default:
			return fmt.Errorf("access mode %q is unknown: use none, acl or open", mode)
		}
		rt.GateMode = mode
		if err := s.applyGateMail(rt, r.PostForm); err != nil {
			return err
		}
		if _, err := s.parseGate(r.Context(), *rt, r.PostForm); err != nil { // refuses a gate the app cannot honor
			return err
		}
		return nil
	}) {
		return
	}
	inplace(w, "Saved and applied. The gate covers every hostname; the first link takes a minute.")
}

// saveSiteAccess writes the IP allowlist and basic auth of the Gate tab in place.
func (s *Server) saveSiteAccess(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.access", func(rt *store.Site) error {
		if _, ok := r.PostForm["allowlist"]; ok {
			a, err := parseAllowlist(r.PostFormValue("allowlist"))
			if err != nil {
				return err
			}
			rt.Allowlist = a
		}
		if _, ok := r.PostForm["basic_user"]; ok {
			return applyBasicAuth(rt, strings.TrimSpace(r.PostFormValue("basic_user")), r.PostFormValue("basic_password"))
		}
		return nil
	}) {
		return
	}
	inplace(w, "Saved and applied.")
}

// saveSiteMail writes the mail provider block of the Mail tab in place. A blank credential keeps
// the stored one; the gate-mode checks only run for a site that actually gates.
func (s *Server) saveSiteMail(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.mail", func(rt *store.Site) error {
		if err := s.applyGateMail(rt, r.PostForm); err != nil {
			return err
		}
		if rt.GateMode != "" {
			if _, err := s.parseGate(r.Context(), *rt, r.PostForm); err != nil {
				return err
			}
		}
		return nil
	}) {
		return
	}
	inplace(w, "Saved and applied. A test mail goes out without saving.")
}

// saveSiteSnippets replaces the site's attached snippets in place; the store refuses unknown names.
func (s *Server) saveSiteSnippets(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.snippets", func(rt *store.Site) error {
		rt.Snippets = nil
		for _, n := range r.PostForm["snippets"] {
			if n != "" {
				rt.Snippets = append(rt.Snippets, n)
			}
		}
		return nil
	}) {
		return
	}
	inplace(w, "Saved and applied.")
}

// saveSiteRoutes writes the extra routes box and (a proxy site's) tuning in place.
func (s *Server) saveSiteRoutes(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.routes", func(rt *store.Site) error {
		text, err := extraRoutesText(r.PostFormValue("extra_routes"))
		if err != nil {
			return err
		}
		rt.ExtraRoutes = text
		if _, ok := r.PostForm["tls_skip_verify"]; ok {
			rt.TLSSkipVerify = r.PostFormValue("tls_skip_verify") != ""
		}
		if _, ok := r.PostForm["stream"]; ok {
			rt.Stream = r.PostFormValue("stream") != ""
		}
		if _, ok := r.PostForm["max_body"]; ok {
			rt.MaxBody = 0
			if v := strings.TrimSpace(r.PostFormValue("max_body")); v != "" {
				n, err := config.ParseSize(v)
				if err != nil {
					return fmt.Errorf("upload limit: %w", err)
				}
				rt.MaxBody = n
			}
		}
		return nil
	}) {
		return
	}
	inplace(w, "Saved and applied.")
}

// saveSiteGeo writes the country rule in place.
func (s *Server) saveSiteGeo(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.geo", func(rt *store.Site) error {
		mode := r.PostFormValue("country_mode")
		if mode == "deny" || mode == "allow" {
			codes, err := config.ValidateCountryList(r.PostFormValue("countries"))
			if err != nil {
				return fmt.Errorf("country list: %w", err)
			}
			rt.Countries = strings.Join(codes, " ")
		} else if mode != "" {
			return fmt.Errorf("country mode %q must be deny, allow or empty (off)", mode)
		}
		rt.CountryMode = mode
		return nil
	}) {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	fresh, ok := s.freshSite(w, r, id)
	if !ok {
		return
	}
	s.oobLine(w, "Saved and applied — the rule is live immediately; Caddy did not restart.",
		[]string{"geostatus"}, siteViewData{Site: fresh, Active: "countries", Title: siteTabTitle["countries"],
			CountryText: strings.Join(strings.Fields(fresh.Countries), ", ")})
}

// saveSiteWaf writes the site's WAF preset, engine mode and rate limit in place. The custom
// preset's tail is appended to the CRS bootstrap by the renderer; it validates twice, here
// by wafval and again in the engine at Caddy load.
func (s *Server) saveSiteWaf(w http.ResponseWriter, r *http.Request) {
	if !s.mutateSite(w, r, "site.waf", func(rt *store.Site) error {
		preset, directives := r.PostFormValue("waf"), strings.ReplaceAll(strings.TrimSpace(r.PostFormValue("waf_directives")), "\r\n", "\n")
		switch preset {
		case "crs", "php", "wordpress", "shop", "goapi", "node":
			if directives != "" {
				return fmt.Errorf("the %s preset carries its own rules; switch to custom to write more, or leave the box empty", preset)
			}
		case "custom":
			if err := wafval.Validate(directives); err != nil {
				return fmt.Errorf("custom directives: %w", err)
			}
		case "":
			if directives != "" {
				return fmt.Errorf("custom directives need the custom preset")
			}
		default:
			return fmt.Errorf("WAF ruleset %q must be off, a preset or custom", preset)
		}
		rt.Waf, rt.WafDirectives = preset, directives
		mode := r.PostFormValue("waf_mode")
		switch mode {
		case "", "detect", "block":
			rt.WafMode = mode
		default:
			return fmt.Errorf("engine mode %q must be empty (detection only) or block", mode)
		}
		rl, err := parseRL(r.PostForm)
		if err != nil {
			return err
		}
		if rl != nil {
			if rt.Waf == "" && rl.requests > 0 { // a limit without a ruleset runs the handler engine-off
				rt.Waf = ""
			}
			rt.RLRequests, rt.RLWindow, rt.RLPaths = rl.requests, rl.window, rl.paths
		}
		return nil
	}) {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	fresh, ok := s.freshSite(w, r, id)
	if !ok {
		return
	}
	s.oobLine(w, "Saved and applied — the WAF and the rate limit are live immediately; Caddy did not restart.",
		[]string{"wafstatus", "wafexcl"}, siteViewData{Site: fresh, Active: "waf", Title: siteTabTitle["waf"], WafExcl: fresh.Exclusions})
}

// saveWafExclusion adds exclusion rows — one form submission, an event row's Disable, or
// the category boxes (one row per ticked tag) — inside one Apply.Mutate.
func (s *Server) saveWafExclusion(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.gateSite(w, r)
	if !ok {
		return
	}
	who := "admin"
	if u, _ := currentUser(r); u.Username != "" {
		who = u.Username
	}
	now := time.Now().Unix()
	var rows []store.WafExclusion
	if tags := r.PostForm["tag"]; len(tags) > 0 { // the category boxes
		for _, tag := range tags {
			rows = append(rows, store.WafExclusion{SiteID: rt.ID, Kind: "remove", RuleID: strings.TrimSpace(tag), Note: "category box", AddedBy: who, AddedAt: now})
		}
	} else { // the add form (or an event row's button, which posts the same fields)
		x := store.WafExclusion{
			SiteID: rt.ID,
			Kind:   r.PostFormValue("kind"),
			RuleID: strings.TrimSpace(r.PostFormValue("rule_id")),
			Target: strings.TrimSpace(r.PostFormValue("target")),
			Note:   strings.TrimSpace(r.PostFormValue("note")),
		}
		if x.Note == "" && r.PostFormValue("event_note") != "" {
			x.Note = strings.TrimSpace(r.PostFormValue("event_note"))
		}
		if len(x.Note) > 200 {
			x.Note = x.Note[:200]
		}
		rows = append(rows, x)
	}
	for i := range rows {
		if err := validateExclusion(rows[i]); err != nil {
			failErr(w, userError{http.StatusUnprocessableEntity, err.Error()})
			return
		}
	}
	if err := s.deps.Apply.Mutate(r.Context(), func(tx *store.Store) error {
		if _, err := tx.GetSite(r.Context(), rt.ID); err != nil {
			return userError{http.StatusNotFound, "site not found"}
		}
		for _, x := range rows {
			if err := tx.AddWafExclusion(r.Context(), x); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		failErr(w, err)
		return
	}
	s.audit(r, "site.waf.exclusion", rt.Hostnames[0])
	fresh, ok := s.freshSite(w, r, rt.ID)
	if !ok {
		return
	}
	s.oobLine(w, "Exclusion saved and applied — the rule stops matching on this site immediately; Caddy did not restart.",
		[]string{"wafstatus", "wafexcl"}, siteViewData{Site: fresh, Active: "waf", Title: siteTabTitle["waf"], WafExcl: fresh.Exclusions})
}

// undoWafExclusion deletes one exclusion row and re-applies the site's config: the
// exclusion's undo, back to the preset behavior.
func (s *Server) undoWafExclusion(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.gateSite(w, r)
	if !ok {
		return
	}
	x := store.WafExclusion{SiteID: rt.ID, Kind: r.PostFormValue("kind"),
		RuleID: strings.TrimSpace(r.PostFormValue("rule_id")), Target: strings.TrimSpace(r.PostFormValue("target"))}
	if err := validateExclusionShape(x); err != nil {
		failErr(w, userError{http.StatusUnprocessableEntity, err.Error()})
		return
	}
	if err := s.deps.Apply.Mutate(r.Context(), func(tx *store.Store) error {
		if _, err := tx.GetSite(r.Context(), rt.ID); err != nil {
			return userError{http.StatusNotFound, "site not found"}
		}
		return tx.RemoveWafExclusion(r.Context(), rt.ID, x.Kind, x.RuleID, x.Target)
	}); err != nil {
		failErr(w, err)
		return
	}
	s.audit(r, "site.waf.exclusion.undo", rt.Hostnames[0])
	fresh, ok := s.freshSite(w, r, rt.ID)
	if !ok {
		return
	}
	s.oobLine(w, "Exclusion removed and applied — the rule matches again immediately; Caddy did not restart.",
		[]string{"wafstatus", "wafexcl"}, siteViewData{Site: fresh, Active: "waf", Title: siteTabTitle["waf"], WafExcl: fresh.Exclusions})
}

// validateExclusion checks one new exclusion row and pre-compiles its line so a narrow
// row naming a rule the CRS does not ship fails at save, not at Caddy load.
func validateExclusion(x store.WafExclusion) error {
	if err := validateExclusionShape(x); err != nil {
		return err
	}
	lines := exclusionsLinesForTest(x)
	if lines == "" { // a scope the renderer refuses renders nothing: the row would save and do nothing
		return fmt.Errorf("the scope contains characters that cannot be used in a WAF exclusion (check the path, hosts, methods and clients)")
	}
	if err := wafval.Validate(lines); err != nil {
		return fmt.Errorf("exclusion does not compile against the current CRS: %w", err)
	}
	return nil
}

func validateExclusionShape(x store.WafExclusion) error {
	switch x.Kind {
	case "remove":
		if x.RuleID == "" {
			return fmt.Errorf("a remove exclusion needs a rule id or a CRS category tag")
		}
	case "narrow":
		if x.RuleID == "" {
			return fmt.Errorf("a narrow exclusion needs a rule id")
		}
		if !strings.HasPrefix(x.Target, "!") || !strings.Contains(x.Target, ":") || strings.ContainsAny(x.Target, "\"\\\n") {
			return fmt.Errorf("narrow target %q must be a negated target such as !ARGS:checkout", x.Target)
		}
	default:
		return fmt.Errorf("exclusion kind %q must be remove or narrow", x.Kind)
	}
	if x.RuleID != "" && !isUintRule(x.RuleID) && !regexpTag(x.RuleID) {
		return fmt.Errorf("rule %q must be a CRS rule id (digits) or a CRS tag such as attack-sqli", x.RuleID)
	}
	return nil
}

func isUintRule(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

var tagRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

func regexpTag(s string) bool { return tagRE.MatchString(s) }

// exclusionsLinesForTest composes one row's line with the CRS bootstrap for the compile check.
func exclusionsLinesForTest(x store.WafExclusion) string {
	return caddywaf.ExclusionLines([]caddywaf.Exclusion{{Kind: x.Kind, RuleID: x.RuleID, Target: x.Target,
		Hosts: x.Hosts, Path: x.Path, Methods: x.Methods, Clients: x.Clients, ExpiresAt: x.ExpiresAt}})
}

// siteRuntimeAction starts, stops or restarts the site's supervised unit through the helper,
// then answers the runtime tab's unit panel again (the page's fragment, no reload).
func (s *Server) siteRuntimeAction(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	do := r.PathValue("do")
	switch do {
	case "start", "stop", "restart":
	default:
		http.NotFound(w, r)
		return
	}
	rt, err := s.deps.Store.GetSite(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !rt.IsRuntime() {
		fail(w, http.StatusUnprocessableEntity, fmt.Sprintf("%s is a %s site: no supervised unit to %s.", rt.Hostnames[0], rt.Kind, do))
		return
	}
	hc := s.helperClient()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	spec := helper.Spec{Slug: rt.Slug}
	do1 := helper.ActionUnitStop
	do2 := ""
	switch do {
	case "start":
		do1 = helper.ActionUnitStart
	case "restart":
		do2 = helper.ActionUnitStart
	}
	if _, err := hc.Call(ctx, do1, spec); err != nil {
		fail(w, http.StatusBadGateway, "systemd would not "+strings.TrimPrefix(do1, "unit-")+": "+err.Error())
		return
	}
	if do2 != "" {
		if _, err := hc.Call(ctx, do2, spec); err != nil {
			fail(w, http.StatusBadGateway, "systemd would not start: "+err.Error())
			return
		}
	}
	words := map[string]string{"start": "started", "stop": "stopped", "restart": "restarted"}
	s.audit(r, "site.unit_"+words[do], rt.Hostnames[0])
	panel := struct {
		Site store.Site
		Unit *unitPanel
	}{rt, s.unitPanelFor(r, rt)}
	s.renderPart(w, "siteview", "unitpanel", panel)
}

// renderPart renders one define of a registered page to the wire for an in-place update.
func (s *Server) renderPart(w http.ResponseWriter, pageName, def string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var buf bytes.Buffer
	if err := s.pages[pageName].ExecuteTemplate(&buf, def, data); err != nil {
		slog.Error("render fragment", "define", def, "error", err)
		http.Error(w, "This update failed to render; the error is in the ServanaGo log.", http.StatusInternalServerError)
		return
	}
	_, _ = buf.WriteTo(w)
}

// freshSite re-reads the site a save just changed; the save then answers its state from
// the row as committed, never from the parsed form.
func (s *Server) freshSite(w http.ResponseWriter, r *http.Request, id int64) (store.Site, bool) {
	rt, err := s.deps.Store.GetSite(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return store.Site{}, false
	}
	return rt, true
}

// oobLine answers a scoped save the way inplace does — the status line into the form's
// message target — plus the tab's saved-state fragments (chips, tables) rendered from
// the data as htmx out-of-band swaps, so the visible page never keeps pre-save values.
// Fragments render before anything is written: a template error is a clean 500.
func (s *Server) oobLine(w http.ResponseWriter, msg string, defs []string, d siteViewData) {
	parts := make([]bytes.Buffer, len(defs))
	for i, def := range defs {
		if err := s.pages["siteview"].ExecuteTemplate(&parts[i], def, d); err != nil {
			slog.Error("render fragment", "define", def, "error", err)
			fail(w, http.StatusInternalServerError, "This update failed to render; the error is in the ServanaGo log.")
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, msg)
	for i := range parts {
		_, _ = parts[i].WriteTo(w)
	}
}

// saveSiteDNSIP writes the DNS record IP overrides in place.
func (s *Server) saveSiteDNSIP(w http.ResponseWriter, r *http.Request) {
	idParsed, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if !s.mutateSite(w, r, "site.dns_ip", func(rt *store.Site) error {
		if _, ok := r.PostForm["record_ip"]; ok {
			ip := strings.TrimSpace(r.PostFormValue("record_ip"))
			if ip != "" {
				if _, err := config.ValidateIP(ip); err != nil {
					return fmt.Errorf("record IP: %w", err)
				}
			}
			rt.RecordIP = ip
		}
		if _, ok := r.PostForm["record_ip6"]; ok {
			ip6 := strings.TrimSpace(r.PostFormValue("record_ip6"))
			if ip6 != "" {
				if _, err := config.ValidateIP6(ip6); err != nil {
					return fmt.Errorf("record IPv6: %w", err)
				}
			}
			rt.RecordIP6 = ip6
		}
		return nil
	}) {
		return
	}
	s.reconcile(r, idParsed) // the record's content changes with the override; the row updates detached
	inplace(w, "Saved and applied. The record updates in Cloudflare on the next sync.")
}
