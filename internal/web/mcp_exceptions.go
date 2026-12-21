package web

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// exceptionOut is one exception as the MCP tools return it (since 0.25.0).
type exceptionOut struct {
	ID      int64  `json:"id"`
	Skip    string `json:"skip"`
	Rule    string `json:"rule,omitempty"`
	Target  string `json:"target,omitempty"`
	Hosts   string `json:"hosts,omitempty"`
	Path    string `json:"path,omitempty"`
	Methods string `json:"methods,omitempty"`
	Clients string `json:"clients,omitempty"`
	Reason  string `json:"reason"`
	Expires string `json:"expires,omitempty"`
	AddedBy string `json:"added_by"`
	Expired bool   `json:"expired,omitempty"`
}

type exceptionArgs struct {
	SiteID  int64  `json:"site_id" jsonschema:"the site's id (list_sites)"`
	Skip    string `json:"skip" jsonschema:"waf-rule (rule = CRS rule id), waf-tag (rule = CRS tag such as attack-sqli), waf-narrow (rule + target such as !ARGS:q), challenge, underattack, queue, ratelimit or autoban"`
	Rule    string `json:"rule,omitempty"`
	Target  string `json:"target,omitempty"`
	Hosts   string `json:"hosts,omitempty" jsonschema:"space-separated hostnames of the site; empty = all"`
	Path    string `json:"path,omitempty" jsonschema:"path prefix; empty = any"`
	Methods string `json:"methods,omitempty" jsonschema:"space-separated HTTP methods; empty = any"`
	Clients string `json:"clients,omitempty" jsonschema:"space-separated addresses or CIDRs; empty = any"`
	Expires string `json:"expires,omitempty" jsonschema:"30m, 12h, 7d or a date like 2026-12-31; empty = never"`
	Reason  string `json:"reason" jsonschema:"why skipping is safe; required"`
}

func (s *Server) addExceptionTools(srv *mcp.Server, ip string, ro *mcp.ToolAnnotations) {
	list := func(ctx context.Context, siteID int64) ([]exceptionOut, error) {
		if _, err := s.deps.Store.GetSite(ctx, siteID); err != nil {
			return nil, fmt.Errorf("site %d not found", siteID)
		}
		xs, err := s.deps.Store.ListExceptions(ctx, siteID)
		out := []exceptionOut{}
		for _, r := range excRows(xs, time.Now()) {
			o := exceptionOut{ID: r.ID, Skip: r.Skip, Rule: r.Rule, Target: r.Target, Hosts: r.Hosts, Path: r.Path, Methods: r.Methods, Clients: r.Clients,
				Reason: r.Reason, AddedBy: r.AddedBy, Expired: r.Expired}
			if r.ExpiresAt != 0 {
				o.Expires = time.Unix(r.ExpiresAt, 0).UTC().Format(time.RFC3339)
			}
			out = append(out, o)
		}
		return out, err
	}
	type listed struct {
		Exceptions []exceptionOut `json:"exceptions"`
	}
	mcp.AddTool(srv, &mcp.Tool{Name: "list_exceptions", Description: "A site's security exceptions: what is skipped (a WAF rule or category, the challenge, under-attack mode, the queue, the rate limit, auto-ban), where, why and until when.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
			SiteID int64 `json:"site_id"`
		}) (*mcp.CallToolResult, listed, error) {
			xs, err := list(ctx, in.SiteID)
			return nil, listed{xs}, err
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "create_exception", Description: "Tell one defence to stand down on a site, within a scope (hosts, path, methods, client addresses) and optionally until a time. A reason is required. Bans, deny lists and the panel's own paths cannot be skipped. Audited as 'mcp token'."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in exceptionArgs) (*mcp.CallToolResult, listed, error) {
			f := url.Values{"skip": {in.Skip}, "rule": {in.Rule}, "target": {in.Target}, "hosts": {in.Hosts}, "path": {in.Path},
				"methods": {in.Methods}, "clients": {in.Clients}, "expires": {in.Expires}, "reason": {in.Reason}}
			if _, err := s.mcpRun(ctx, ip, s.addException, "POST", "/sites/exceptions", in.SiteID, f); err != nil {
				return nil, listed{}, err
			}
			xs, err := list(ctx, in.SiteID)
			return nil, listed{xs}, err
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "delete_exception", Description: "Remove one exception by id (list_exceptions); the defence applies again at once."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
			SiteID int64 `json:"site_id"`
			ID     int64 `json:"id"`
		}) (*mcp.CallToolResult, listed, error) {
			if _, err := s.mcpRun(ctx, ip, s.deleteException, "POST", "/sites/exceptions/delete", in.SiteID, url.Values{"id": {fmt.Sprint(in.ID)}}); err != nil {
				return nil, listed{}, err
			}
			xs, err := list(ctx, in.SiteID)
			return nil, listed{xs}, err
		})
}
