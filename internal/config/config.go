// Package config parses and validates environment configuration. Secrets live here only.
package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// cfToken mirrors caddy-dns/cloudflare's own check, which otherwise makes the whole Caddy config unloadable.
var cfToken = regexp.MustCompile(`^([A-Za-z0-9_-]{35,50}|cf(ut|at)_[A-Za-z0-9_-]{32,256})$`)

type Config struct {
	CloudflareToken    string
	Host               string
	HostIP             string // A record target for Host; IPv4
	HostIP6            string // optional AAAA record target for Host; IPv6 (dual-stack, never instead of HostIP)
	HostZone           string // optional Cloudflare zone name for Host; empty = walk up labels
	ACMEEmail          string
	AdminUser          string // name of the first admin created from AdminPassword; default "admin"
	AdminPassword      string // seeds the first admin once; ignored when users exist
	Staging            bool
	PropagationDelay   time.Duration // 0 = unset
	PropagationTimeout time.Duration // 0 = unset
	Resolvers          []string
	StaticRoots        []string // optional allowlist of prefixes a static site root must sit under; empty = any outside the denied trees
	UIListen           string
	DataDir            string
	CFBaseURL          string // test hook: point cloudflare-go at a mock (e2e); empty = real API
	HTTPPort           int    // Caddy listen ports; default 80/443, overridable for unprivileged runs
	HTTPSPort          int
	SecretKey          string         // seals TOTP seeds at rest; empty = TOTP enrollment off
	MCPToken           string         // bearer token for /mcp; empty = the MCP endpoint is off
	MCPScopedToken     string         // SERVANAGO_MCP_SCOPED_TOKEN: second bearer token limited to sites whose notes start with MCPScopePrefix
	MCPScopePrefix     string         // SERVANAGO_MCP_SCOPE_PREFIX: the notes marker of the scoped token's sites
	MCPScopedDomains   []string       // SERVANAGO_MCP_SCOPED_DOMAINS: optional; scoped hostnames must equal or sit under one of these
	CertExportDir      string         // SERVANAGO_CERT_EXPORT_DIR: where opted-in sites' certificates are copied; empty = export off
	MCPPublic          bool           // SERVANAGO_MCP_PUBLIC: /mcp also answers via Caddy / non-loopback peers; off = the local stdio relay only
	MCPAllowlist       []netip.Prefix // SERVANAGO_MCP_ALLOWLIST: public /mcp callers must sit in one of these; empty = any address
	Require2FA         bool
	UpdateCheck        bool   // SERVANAGO_UPDATE_CHECK=false: never ask GitHub for a newer release
	TurnstileSiteKey   string // both set = Turnstile on the password step
	TurnstileSecret    string
	TurnstileBaseURL   string // test hook: siteverify endpoint override; empty = Cloudflare
	// Site access gate (§18). Email delivery lives in the Settings page in SQLite, password
	// secretbox-sealed; no SMTP_* env vars are read. SecretKey stays env-only.
	// ACME_ISSUER=internal switches the whole render to Caddy's internal CA (self-signed):
	// used by e2e and offline setups; default "acme" is the production path.
	Issuer string
}

// DNSEnabled reports whether Cloudflare is configured: DNS-01 certificates and A-record sync are on.
// Without a token ServanaGo uses the default ACME challenges and manages no DNS.
func (c Config) DNSEnabled() bool { return c.CloudflareToken != "" }

// Load reads configuration through getenv (os.Getenv in production) and reports every problem at once.
func Load(getenv func(string) string) (Config, error) {
	var errs []error
	req := func(k string) string {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", k))
		}
		return v
	}
	opt := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	dur := func(k string) time.Duration {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			return 0
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%s: %q is not a positive duration", k, v))
			return 0
		}
		return d
	}

	port := func(k string, def int) int {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			errs = append(errs, fmt.Errorf("%s: %q is not a port", k, v))
			return def
		}
		return n
	}

	c := Config{
		Require2FA:         true, // REQUIRE_2FA=false opts out
		UpdateCheck:        true,
		CFBaseURL:          strings.TrimSpace(getenv("CLOUDFLARE_BASE_URL")),
		HTTPPort:           port("HTTP_PORT", 80),
		HTTPSPort:          port("HTTPS_PORT", 443),
		CloudflareToken:    strings.TrimSpace(getenv("CLOUDFLARE_API_TOKEN")), // optional: unset = no DNS management, default ACME challenges
		Host:               req("SERVANAGO_HOST"),
		HostIP:             strings.TrimSpace(getenv("SERVANAGO_HOST_IP")),
		HostIP6:            strings.TrimSpace(getenv("SERVANAGO_HOST_IP6")),
		HostZone:           strings.ToLower(strings.TrimSpace(getenv("SERVANAGO_HOST_ZONE"))),
		ACMEEmail:          req("ACME_EMAIL"),
		AdminUser:          strings.ToLower(opt("ADMIN_USER", "admin")),
		AdminPassword:      getenv("ADMIN_PASSWORD"),
		PropagationDelay:   dur("ACME_PROPAGATION_DELAY"),
		PropagationTimeout: dur("ACME_PROPAGATION_TIMEOUT"),
		UIListen:           opt("UI_LISTEN", "127.0.0.1:8080"),
		DataDir:            opt("DATA_DIR", "/var/lib/servanago"),
	}
	for _, r := range strings.Split(opt("ACME_RESOLVERS", "1.1.1.1,8.8.8.8"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			c.Resolvers = append(c.Resolvers, r)
		}
	}
	if v := strings.TrimSpace(getenv("ACME_STAGING")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("ACME_STAGING: %q is not a boolean", v))
		}
		c.Staging = b
	}
	for _, r := range strings.Split(getenv("SERVANAGO_STATIC_ROOTS"), ":") { // colon-separated, like PATH
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if !strings.HasPrefix(r, "/") {
			errs = append(errs, fmt.Errorf("SERVANAGO_STATIC_ROOTS: %q is not an absolute path", r))
			continue
		}
		c.StaticRoots = append(c.StaticRoots, r)
	}
	c.SecretKey = getenv("SERVANAGO_SECRET_KEY")
	c.MCPToken = getenv("SERVANAGO_MCP_TOKEN")
	c.MCPScopedToken = getenv("SERVANAGO_MCP_SCOPED_TOKEN")
	c.MCPScopePrefix = opt("SERVANAGO_MCP_SCOPE_PREFIX", "managed by postmark2jmap @ ")
	for _, d := range strings.Split(getenv("SERVANAGO_MCP_SCOPED_DOMAINS"), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			c.MCPScopedDomains = append(c.MCPScopedDomains, strings.TrimPrefix(d, "."))
		}
	}
	// The default is on; "off" turns it off (an empty variable cannot be told from an unset one).
	switch d := strings.TrimSpace(getenv("SERVANAGO_CERT_EXPORT_DIR")); d {
	case "off":
	case "":
		c.CertExportDir = "/var/lib/servanago-certs"
	default:
		c.CertExportDir = d
	}
	if err := validateExportDir(c.CertExportDir, c.DataDir); err != nil {
		errs = append(errs, fmt.Errorf("SERVANAGO_CERT_EXPORT_DIR: %w", err))
	}
	if v := strings.TrimSpace(getenv("SERVANAGO_MCP_PUBLIC")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("SERVANAGO_MCP_PUBLIC: %q is not a boolean", v))
		}
		c.MCPPublic = b
	}
	for _, e := range strings.Split(getenv("SERVANAGO_MCP_ALLOWLIST"), ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		p, err := netip.ParsePrefix(e)
		if err != nil {
			a, aerr := netip.ParseAddr(e)
			if aerr != nil {
				errs = append(errs, fmt.Errorf("SERVANAGO_MCP_ALLOWLIST: %q is not an IP or CIDR", e))
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.MCPAllowlist = append(c.MCPAllowlist, p.Masked())
	}
	c.TurnstileSiteKey = strings.TrimSpace(getenv("TURNSTILE_SITE_KEY"))
	c.TurnstileSecret = strings.TrimSpace(getenv("TURNSTILE_SECRET"))
	c.TurnstileBaseURL = strings.TrimSpace(getenv("TURNSTILE_BASE_URL"))
	c.Issuer = strings.ToLower(strings.TrimSpace(getenv("ACME_ISSUER")))
	if v := strings.TrimSpace(getenv("REQUIRE_2FA")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("REQUIRE_2FA: %q is not a boolean", v))
		}
		c.Require2FA = b
	}
	if v := strings.TrimSpace(getenv("SERVANAGO_UPDATE_CHECK")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("SERVANAGO_UPDATE_CHECK: %q is not a boolean", v))
		}
		c.UpdateCheck = b
	}
	if c.SecretKey != "" && len(c.SecretKey) < 32 {
		errs = append(errs, errors.New("SERVANAGO_SECRET_KEY: must be at least 32 characters (try: openssl rand -hex 32)"))
	}
	if c.MCPToken != "" && len(c.MCPToken) < 32 {
		errs = append(errs, errors.New("SERVANAGO_MCP_TOKEN: must be at least 32 characters (try: openssl rand -hex 32)"))
	}
	if c.MCPScopedToken != "" {
		switch {
		case len(c.MCPScopedToken) < 32:
			errs = append(errs, errors.New("SERVANAGO_MCP_SCOPED_TOKEN: must be at least 32 characters (try: openssl rand -hex 32)"))
		case c.MCPScopedToken == c.MCPToken:
			errs = append(errs, errors.New("SERVANAGO_MCP_SCOPED_TOKEN: must differ from SERVANAGO_MCP_TOKEN"))
		}
		if len(c.MCPScopePrefix) < 8 || strings.ContainsAny(c.MCPScopePrefix, "\r\n") {
			errs = append(errs, errors.New("SERVANAGO_MCP_SCOPE_PREFIX: at least 8 characters, no line breaks"))
		}
	}
	if c.AdminPassword != "" {
		if err := ValidateUsername(c.AdminUser); err != nil {
			errs = append(errs, fmt.Errorf("ADMIN_USER: %w", err))
		}
	}
	if (c.TurnstileSiteKey == "") != (c.TurnstileSecret == "") {
		if c.TurnstileSiteKey == "" {
			errs = append(errs, errors.New("TURNSTILE_SITE_KEY is required when TURNSTILE_SECRET is set"))
		} else {
			errs = append(errs, errors.New("TURNSTILE_SECRET is required when TURNSTILE_SITE_KEY is set"))
		}
	}
	if c.CloudflareToken != "" && c.HostIP == "" {
		errs = append(errs, errors.New("SERVANAGO_HOST_IP is required when CLOUDFLARE_API_TOKEN is set (the A record ServanaGo manages for SERVANAGO_HOST points at it)"))
	}
	if c.CloudflareToken != "" && !cfToken.MatchString(c.CloudflareToken) {
		errs = append(errs, errors.New("CLOUDFLARE_API_TOKEN: not a valid Cloudflare API token format (no quotes or braces)"))
	}
	if c.Host != "" {
		if err := ValidateDomain(c.Host); err != nil {
			errs = append(errs, fmt.Errorf("SERVANAGO_HOST: %w", err))
		}
	}
	if c.HostIP != "" {
		if _, err := ValidateIP(c.HostIP); err != nil {
			errs = append(errs, fmt.Errorf("SERVANAGO_HOST_IP: %w", err))
		}
	}
	if c.HostIP6 != "" {
		if _, err := ValidateIP6(c.HostIP6); err != nil {
			errs = append(errs, fmt.Errorf("SERVANAGO_HOST_IP6: %w", err))
		}
	}
	if c.HostZone != "" && c.Host != "" && c.Host != c.HostZone && !strings.HasSuffix(c.Host, "."+c.HostZone) || c.HostZone != "" && !strings.Contains(c.HostZone, ".") {
		errs = append(errs, fmt.Errorf("SERVANAGO_HOST_ZONE: %q must be a zone containing %q (at least two labels)", c.HostZone, c.Host))
	}
	if c.ACMEEmail != "" {
		// Bare address only: ParseAddress also accepts "Name <a@b>", which Caddy would pass through verbatim.
		if a, err := mail.ParseAddress(c.ACMEEmail); err != nil || a.Address != c.ACMEEmail {
			errs = append(errs, fmt.Errorf("ACME_EMAIL: %q is not a bare email address", c.ACMEEmail))
		}
	}
	if c.Issuer != "" && c.Issuer != "acme" && c.Issuer != "internal" {
		errs = append(errs, fmt.Errorf("ACME_ISSUER: %q is acme or internal", c.Issuer))
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("invalid configuration: %w", err)
	}
	return c, nil
}

// MCPAllowed reports whether a public /mcp caller at ip passes SERVANAGO_MCP_ALLOWLIST; an empty list allows any.
func (c Config) MCPAllowed(ip string) bool {
	if len(c.MCPAllowlist) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range c.MCPAllowlist {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
