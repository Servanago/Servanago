package web

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// mcp_version.go: get_version, readable with either token. A client gates on capabilities, not on parsing version strings.

// mcpAPI is bumped only when a tool field or semantic an external client depends on changes (docs/contract fixtures).
const mcpAPI = 1

// mcpCapabilities lists what this build ships; each feature adds its name in the commit that adds the feature.
var mcpCapabilities = []string{"scoped_token", "cert_export"}

type versionView struct {
	Version      string   `json:"version"`
	Scope        string   `json:"scope"` // full | scoped
	API          int      `json:"api"`
	Capabilities []string `json:"capabilities"`
}

func (s *Server) addVersionTool(srv *mcp.Server, scope string, ro *mcp.ToolAnnotations) {
	mcp.AddTool(srv, &mcp.Tool{Name: "get_version", Description: "The running ServanaGo version, the token's scope (full | scoped), the contract api number and the capabilities this build has.", Annotations: ro},
		func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, versionView, error) {
			return nil, versionView{Version: s.runningVersion(), Scope: scope, API: mcpAPI, Capabilities: mcpCapabilities}, nil
		})
}
