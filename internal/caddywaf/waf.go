// Package caddywaf owns the http.handlers.waf Caddy module (internal/caddywaf/middleware.go)
// and its configuration: the per-site directives composition, the preset profiles and the
// in-module rate limiter. Package-level helpers stay engine-free so the renderer is pure.
package caddywaf

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// isNumeric reports whether s is a plain decimal row id (digits only).
func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	_, err := strconv.Atoi(s)
	return err == nil
}

// EngineOff is the directives string of a site that runs the handler only for its rate
// limiter (waf off, rl_requests set): no rules are loaded or evaluated.
const EngineOff = "SecRuleEngine Off\n"

// Preset is the CRS bootstrap every inspected site loads: the OWASP CRS v4 plus its
// recommended setup, resolved from the ruleset compiled into the binary (@-paths are not
// files on disk). It names no SecRuleEngine directive — the renderer composes exactly one
// engine line, last, from the site's waf_mode (DirectivesFor).
const Preset = "Include @coraza.conf-recommended\n" +
	"Include @crs-setup.conf.example\n" +
	"Include @owasp_crs/*.conf\n"

// Exclusion is one per-site exclusion row in the composition: a rule that stops running
// here (remove) or one that stops looking at a target (narrow). RuleID holds a numeric CRS
// id or a CRS category tag (attack-sqli) for tag removals.
//
// The scope fields narrow where the exclusion applies; all empty means the whole site. A row
// with a scope (or an expiry) renders as a phase-1 rule that runs a ctl action when every
// condition holds, so the CRS rule stays active everywhere else. A scope that cannot be
// rendered safely renders nothing: the exclusion fails closed and the rule keeps running.
type Exclusion struct {
	Kind      string // remove | narrow
	RuleID    string
	Target    string // narrow only, with its negation: "!ARGS:checkout"
	Hosts     string // space-separated hostnames; "" = every host of the site
	Path      string // path prefix; "" = any
	Methods   string // space-separated HTTP methods; "" = any
	Clients   string // space-separated addresses or CIDRs; "" = any
	ExpiresAt int64  // unix seconds; 0 = never. The engine compares TIME_EPOCH, so no re-apply is needed.
}

// scopedRuleBase is the first panel id of the generated scope rules: clear of the CRS space and
// of the profile ids that start at 9500001.
const scopedRuleBase = 9600000

func (x Exclusion) scoped() bool {
	return x.Hosts != "" || x.Path != "" || x.Methods != "" || x.Clients != "" || x.ExpiresAt != 0
}

var (
	pathRE   = regexp.MustCompile(`^/[A-Za-z0-9/._~%:@+=,-]*$`)
	hostRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	methodRE = regexp.MustCompile(`^[A-Z]{3,10}$`)
)

// condition is one link of a scope chain: variable, operator and argument, plus the actions
// that belong on that link.
type condition struct{ variable, operator, actions string }

// conditions returns the chain for the row's scope, or ok=false when a field cannot be rendered
// safely (the exclusion then renders nothing).
func (x Exclusion) conditions() (cs []condition, ok bool) {
	if x.Hosts != "" {
		hs := strings.Fields(x.Hosts)
		for _, h := range hs {
			if !hostRE.MatchString(h) {
				return nil, false
			}
		}
		cs = append(cs, condition{"SERVER_NAME", "@within " + strings.ToLower(strings.Join(hs, " ")), "t:lowercase"})
	}
	if x.Path != "" {
		if !pathRE.MatchString(x.Path) {
			return nil, false
		}
		cs = append(cs, condition{"REQUEST_FILENAME", "@beginsWith " + x.Path, ""})
	}
	if x.Methods != "" {
		ms := strings.Fields(x.Methods)
		for _, m := range ms {
			if !methodRE.MatchString(m) {
				return nil, false
			}
		}
		cs = append(cs, condition{"REQUEST_METHOD", "@within " + strings.Join(ms, " "), ""})
	}
	if x.Clients != "" {
		cl := strings.Fields(x.Clients)
		for _, c := range cl {
			if _, err := netip.ParsePrefix(c); err != nil {
				if _, err := netip.ParseAddr(c); err != nil {
					return nil, false
				}
			}
		}
		cs = append(cs, condition{"REMOTE_ADDR", "@ipMatch " + strings.Join(cl, ","), ""})
	}
	if x.ExpiresAt != 0 {
		cs = append(cs, condition{"TIME_EPOCH", "@lt " + strconv.FormatInt(x.ExpiresAt, 10), ""})
	}
	return cs, true
}

// ctl is the action that does what the row's kind says, for the scoped form.
func (x Exclusion) ctl() string {
	switch {
	case x.Kind == "remove" && isNumeric(x.RuleID):
		return "ctl:ruleRemoveById=" + x.RuleID
	case x.Kind == "remove" && x.RuleID != "":
		return "ctl:ruleRemoveByTag=" + x.RuleID
	case x.Kind == "narrow" && x.RuleID != "" && x.Target != "":
		return "ctl:ruleRemoveTargetById=" + x.RuleID + ";" + strings.TrimPrefix(x.Target, "!")
	}
	return ""
}

// scopedLines renders the chain with panel rule id n.
func (x Exclusion) scopedLines(n int) string {
	cs, ok := x.conditions()
	act := x.ctl()
	if !ok || act == "" {
		return ""
	}
	var out strings.Builder
	for i, c := range cs {
		actions := []string{}
		if i == 0 {
			actions = append(actions, "id:"+strconv.Itoa(n), "phase:1", "pass", "nolog")
		}
		if c.actions != "" {
			actions = append(actions, c.actions)
		}
		if i < len(cs)-1 {
			actions = append(actions, "chain")
		} else {
			// the action rides the last link: Coraza runs a chain starter's actions as soon as the
			// starter matches (pinned by TestScopedExclusionsThroughTheEngine, "one misses")
			actions = append(actions, act)
		}
		out.WriteString(`SecRule ` + c.variable + ` "` + c.operator + `" "` + strings.Join(actions, ",") + "\"\n")
	}
	return out.String()
}

// Line renders the row as one SecLang directive; unknown shapes return "" and let the
// validator's saved-text check catch them earlier.
func (x Exclusion) Line() string {
	switch x.Kind {
	case "remove":
		if x.RuleID == "" {
			return ""
		}
		if isNumeric(x.RuleID) {
			return "SecRuleRemoveById " + x.RuleID + "\n"
		}
		return "SecRuleRemoveByTag " + x.RuleID + "\n"
	case "narrow":
		if x.RuleID == "" || x.Target == "" {
			return ""
		}
		return `SecRuleUpdateTargetById ` + x.RuleID + ` "` + x.Target + `"` + "\n"
	default:
		return ""
	}
}

// ExclusionLines renders the rows in order; blanks skipped.
func ExclusionLines(xs []Exclusion) string {
	var out strings.Builder
	n := scopedRuleBase
	for _, x := range xs {
		if !x.scoped() {
			out.WriteString(x.Line())
			continue
		}
		if l := x.scopedLines(n + 1); l != "" {
			n++
			out.WriteString(l)
		}
	}
	return out.String()
}

// Profiles is the extra SecLang each panel profile ships under its waf value, on top of
// the CRS preset. Panel-owned ids start at 9500001, clear of the CRS id space. Each entry
// is deliberately small: profiles are structural starting points (PL1 as CRS ships it, the
// health-check false positives every app hits), never a claim to have tuned your app — the
// site's own Events and exclusion rows do that, per site. A CRS bump re-reads and retunes
// these lines at release time.
//
// 920320 Missing User Agent Header: health checks, CLI tools and monitoring scripts omit it.
// 920420 Request content type is not allowed by policy (shop only): e-commerce integrations
// and payment callbacks post everything under the sun.
var Profiles = map[string]string{
	"php":       "SecRuleRemoveById 920320\n",
	"wordpress": "SecRuleRemoveById 920320\n",
	"goapi":     "SecRuleRemoveById 920320\n",
	"node":      "SecRuleRemoveById 920320\n",
	"shop":      "SecRuleRemoveById 920320\nSecRuleRemoveById 920420\n",
}

// DirectivesFor composes the site's rule text: the CRS preset, the profile's own lines or
// the custom preset's extra SecLang, the site's exclusion rows, then the one SecRuleEngine
// line the mode owns ("", "detect" = DetectionOnly; "block" = On), so a profile and an
// admin tail can never fight over the engine. Trailing newlines are normalized for a
// golden test.
func DirectivesFor(preset, custom, mode string, excl []Exclusion) string {
	var out strings.Builder
	out.WriteString(Preset)
	if tail, ok := Profiles[preset]; ok {
		out.WriteString(tail)
	}
	if preset == "custom" && strings.TrimSpace(custom) != "" {
		out.WriteString(strings.TrimSpace(custom))
		out.WriteString("\n")
	}
	out.WriteString(ExclusionLines(excl))
	switch mode {
	case "block":
		out.WriteString("SecRuleEngine On\n")
	case "", "detect":
		out.WriteString("SecRuleEngine DetectionOnly\n")
	default: // unknown mode: stay safe at detection only
		out.WriteString("SecRuleEngine DetectionOnly\n")
	}
	return out.String()
}
