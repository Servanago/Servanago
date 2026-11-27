package web

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/servanago/servanago/internal/store"
)

// mcp_scoped.go: the tool set of SERVANAGO_MCP_SCOPED_TOKEN. Only sites whose notes start with the scope prefix are
// visible or changeable, and only proxy sites to a loopback upstream can be made. Nothing else is registered, so any
// other tool answers "unknown tool". Every write runs the UI's own handlers, audited as "mcp token (scoped)".

// scopedSiteArgs is the whitelist: a field outside it fails schema validation before any handler runs.
type scopedSiteArgs struct {
	Hostnames    []string `json:"hostnames,omitempty" jsonschema:"the first is the main address"`
	Kind         string   `json:"kind,omitempty" jsonschema:"proxy (the only kind this token may use)"`
	Scheme       string   `json:"scheme,omitempty" jsonschema:"http or https"`
	UpstreamHost string   `json:"upstream_host,omitempty" jsonschema:"loopback only: 127.0.0.0/8, ::1 or localhost"`
	UpstreamPort int      `json:"upstream_port,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
	RecordIP     string   `json:"record_ip,omitempty"`
	RecordIPv6   string   `json:"record_ip6,omitempty"`
	Notes        *string  `json:"notes,omitempty" jsonschema:"must start with the scope prefix; required on create"`
	CertExport   *bool    `json:"cert_export,omitempty"`
}

type scopedUpdateArgs struct {
	ID int64 `json:"id"`
	scopedSiteArgs
}

func (a scopedSiteArgs) siteArgs() siteArgs {
	return siteArgs{Kind: a.Kind, Hostnames: a.Hostnames, Scheme: a.Scheme, UpstreamHost: a.UpstreamHost, UpstreamPort: a.UpstreamPort,
		Enabled: a.Enabled, RecordIP: a.RecordIP, RecordIPv6: a.RecordIPv6, Notes: a.Notes, CertExport: a.CertExport}
}

func (s *Server) inScope(x store.Site) bool {
	p := s.deps.Cfg.MCPScopePrefix
	return p != "" && strings.HasPrefix(x.Notes, p)
}

// scopedCheck validates what a scoped write may carry; create also needs the notes marker, update only when it
// passes notes (so the token cannot release a site from its own scope).
func (s *Server) scopedCheck(a scopedSiteArgs, create bool) error {
	cfg := s.deps.Cfg
	if a.Kind != "" && a.Kind != "proxy" {
		return fmt.Errorf("kind %q is not permitted for this token (proxy only)", a.Kind)
	}
	if a.UpstreamHost != "" && !loopbackHost(a.UpstreamHost) {
		return fmt.Errorf("upstream_host %q is not permitted for this token (loopback only)", a.UpstreamHost)
	}
	if a.Notes == nil && create {
		return fmt.Errorf("notes are required: they must start with %q", cfg.MCPScopePrefix)
	}
	if a.Notes != nil && !strings.HasPrefix(*a.Notes, cfg.MCPScopePrefix) {
		return fmt.Errorf("notes must start with %q", cfg.MCPScopePrefix)
	}
	if len(cfg.MCPScopedDomains) > 0 {
		for _, h := range a.Hostnames {
			if !underAny(strings.ToLower(strings.TrimSpace(h)), cfg.MCPScopedDomains) {
				return fmt.Errorf("hostname %q is not permitted for this token (outside the allowed domains)", h)
			}
		}
	}
	return nil
}

func underAny(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil && a.IsLoopback()
}

func (s *Server) mcpScopedServer(ip string) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "servanago", Version: "v1"}, nil)
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	s.addVersionTool(srv, "scoped", ro)
	// site is the one door to a stored site: out of scope and missing look the same, so ids cannot be probed.
	site := func(ctx context.Context, id int64) (store.Site, error) {
		x, err := s.deps.Store.GetSite(ctx, id)
		if err != nil || !s.inScope(x) {
			return store.Site{}, fmt.Errorf("site %d not found", id)
		}
		return x, nil
	}

	mcp.AddTool(srv, &mcp.Tool{Name: "list_sites", Description: "List this token's sites (notes start with the scope prefix).", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, struct {
			Sites []siteView `json:"sites"`
		}, error) {
			var out struct {
				Sites []siteView `json:"sites"`
			}
			rs, err := s.deps.Store.ListSites(ctx)
			for _, x := range rs {
				if s.inScope(x) {
					out.Sites = append(out.Sites, viewOf(x))
				}
			}
			return nil, out, err
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "get_site", Description: "One of this token's sites by id, including its record IPs, DNS rows and certificate export state.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in idArgs) (*mcp.CallToolResult, siteView, error) {
			x, err := site(ctx, in.ID)
			if err != nil {
				return nil, siteView{}, err
			}
			v := viewOf(x)
			v.CertState, v.CertNotAfter = s.certMCPState(x)
			rows, rerr := s.deps.Store.ListSiteDNS(ctx, in.ID)
			for _, r := range rows {
				v.DNS = append(v.DNS, dnsViewOf(r))
			}
			return nil, v, rerr
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "create_site", Description: "Create a proxy site to a loopback upstream. notes are required and must start with the scope prefix. Audited as 'mcp token (scoped)'."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in scopedSiteArgs) (*mcp.CallToolResult, changed, error) {
			ctx = context.WithValue(ctx, scopedKey{}, true)
			if err := s.scopedCheck(in, true); err != nil {
				return nil, changed{}, err
			}
			a := in.siteArgs()
			a.Kind = "proxy"
			v := url.Values{"enabled": {"on"}}
			a.overlay(v)
			if in.Enabled != nil && !*in.Enabled {
				v.Del("enabled")
			}
			warn, err := s.mcpRun(ctx, ip, s.createSite, "POST", "/sites", 0, v)
			if err != nil {
				return nil, changed{}, err
			}
			out := changed{Hostnames: in.Hostnames, Warnings: warn}
			if rs, err := s.deps.Store.ListSites(ctx); err == nil && len(in.Hostnames) > 0 {
				for _, x := range rs {
					if x.Hostnames[0] == strings.ToLower(in.Hostnames[0]) && s.inScope(x) {
						out.ID = x.ID
					}
				}
			}
			return nil, out, nil
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "update_site", Description: "Change one of this token's sites: only the fields you pass change. notes, when passed, must keep the scope prefix; kind cannot change."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in scopedUpdateArgs) (*mcp.CallToolResult, changed, error) {
			ctx = context.WithValue(ctx, scopedKey{}, true)
			x, err := site(ctx, in.ID)
			if err != nil {
				return nil, changed{}, err
			}
			if in.Kind != "" && in.Kind != x.Kind {
				return nil, changed{}, fmt.Errorf("kind cannot change")
			}
			if err := s.scopedCheck(in.scopedSiteArgs, false); err != nil {
				return nil, changed{}, err
			}
			v := s.formOf(ctx, x)
			in.siteArgs().overlay(v)
			warn, err := s.mcpRun(ctx, ip, s.updateSite, "PUT", "/sites/"+strconv.FormatInt(in.ID, 10), in.ID, v)
			return nil, changed{ID: in.ID, Hostnames: strings.Fields(v.Get("hostnames")), Warnings: warn}, err
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "delete_site", Description: "Delete one of this token's sites. Its DNS records are kept unless delete_dns is true."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
			ID        int64 `json:"id"`
			DeleteDNS bool  `json:"delete_dns,omitempty"`
		}) (*mcp.CallToolResult, changed, error) {
			ctx = context.WithValue(ctx, scopedKey{}, true)
			x, err := site(ctx, in.ID)
			if err != nil {
				return nil, changed{}, err
			}
			target := "/sites/" + strconv.FormatInt(in.ID, 10)
			if in.DeleteDNS {
				target += "?delete_dns=1"
			}
			warn, err := s.mcpRun(ctx, ip, s.deleteSite, "DELETE", target, in.ID, nil)
			return nil, changed{ID: in.ID, Hostnames: x.Hostnames, Warnings: warn}, err
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "resync_dns", Description: "Sync one of this token's sites' DNS records: create missing, point owned ones at the wanted IP, adopt matching ones. A conflicting record is left alone."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in idArgs) (*mcp.CallToolResult, dnsDone, error) {
			ctx = context.WithValue(ctx, scopedKey{}, true)
			if _, err := site(ctx, in.ID); err != nil {
				return nil, dnsDone{}, err
			}
			if _, err := s.mcpRun(ctx, ip, s.resyncDNS, "POST", "/sites/"+strconv.FormatInt(in.ID, 10)+"/dns/resync", in.ID, nil); err != nil {
				return nil, dnsDone{}, err
			}
			rows, rerr := s.deps.Store.ListSiteDNS(ctx, in.ID)
			out := dnsDone{ID: in.ID}
			for _, r := range rows {
				out.Rows = append(out.Rows, dnsViewOf(r))
			}
			return nil, out, rerr
		})
	return srv
}
