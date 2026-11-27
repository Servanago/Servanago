# MCP contract fixtures

What the postmark2jmap client (scoped MCP token) depends on. `internal/web/mcp_contract_test.go` checks the real server against these files: every field in a fixture must exist in the result with the same JSON type (extra fields may appear). Changing or removing a field means bumping `mcpAPI` (`get_version.api`) and updating the fixture; regenerate with `UPDATE_CONTRACT=1 go test ./internal/web -run TestMCPScopedContract`, then review the diff.

- `get_version.json`, `list_sites.json`, `get_site.json`, `create_site.json`: structured results (`structuredContent` of the `tools/call` result). Values are samples; only names and types are contract.
- `errors.json`: substrings the client may match in a tool error, by case. Extra fields on `create_site`/`update_site` fail argument validation (`unexpected additional properties [...]`) before the tool runs.
- Framing: send `Accept: application/json, text/event-stream`. The server answers one SSE message and nothing else (no plain-JSON mode):

```
event: message
data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{...}"}],"structuredContent":{...}}}

```

A tool error is `result.isError: true` with the message in `content[0].text`. An unknown tool is a JSON-RPC protocol error (HTTP 400) and ends the stateless exchange.
- Capabilities (`get_version.capabilities`): `scoped_token`, `cert_export`. Gate features on these, not on the version string.
