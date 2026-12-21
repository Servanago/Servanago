# MCP, command line and agent skills

## MCP

Off unless `SERVANAGO_MCP_TOKEN` is set (see [Configuration](configuration.md#mcp)). Streamable HTTP (stateless) at `https://<SERVANAGO_HOST>/mcp` with `Authorization: Bearer <token>`. It is reachable from outside only with `SERVANAGO_MCP_PUBLIC=true`, optionally limited by `SERVANAGO_MCP_ALLOWLIST`.

Clients that only speak stdio run `servanago mcp`, which relays to the local endpoint and needs `SERVANAGO_MCP_TOKEN` in its environment (`SERVANAGO_MCP_URL` overrides the endpoint).

- Read tools: `get_traffic`, `list_requests`, `list_bans`, `list_alert_destinations`, `run_upstream_check`, `list_sites`, `get_site`, `list_domains`, `runtime_report`, `unit_status`, `audit_tail`, `list_snippets`, `backup_status`, `list_backups`, `plan_restore`, `list_dns_zones`, `list_dns_records`, `list_scan`, `check_update`, `list_exceptions`, `get_version`.
- `get_version` (0.24.0): `{version, scope: full|scoped, api, capabilities[]}`. `api` is an integer bumped only when a field or behaviour that external clients depend on changes; clients gate on `capabilities`, not on version strings.
- Write tools: `create_ban`, `delete_ban`, `set_under_attack`, `set_queue_release`, `create_alert_destination`, `delete_alert_destination`, `create_site`, `update_site`, `set_site_enabled`, `delete_site`, `resync_dns`, `take_dns`, `create_domain`, `update_domain`, `create_dns_record`, `update_dns_record`, `delete_dns_record`, `create_snippet`, `update_snippet`, `delete_snippet`, `run_backup`, `restore_site`, `run_scan`, `quarantine_hit`, `restore_hit`, `ignore_hit`, `create_exception`, `delete_exception`, `start_upgrade`.
- Upgrades (0.19.0): `check_update {refresh?}` reports the running and the latest signed release, whether it changes the database or is breaking, whether an upgrade is running and how the last one ended. `start_upgrade {version, ack_breaking?}` is the Upgrade button: `version` must be the latest release, `ack_breaking` must be true when the release changes the database or is breaking. See [Updating](install.md#updating).
- DNS records (0.12.0): the record tools are the [/dns pages](sites.md) for any zone the token sees, independent of the site model. `list_dns_records` marks rows `managed` that ServanaGo writes for sites; editing or deleting one works, and the next save of its site (or a startup) may write the site's value back. Writable types: A, AAAA, CNAME, TXT, MX, SRV, CAA, NS; rarer types are listed but refused (`type TLSA is read-only in ServanaGo`). Names post zone-relative (`www`, `_dmarc`, `*.static`, `@` = the apex).
- Virus scanning (0.13.0): `run_scan {id}` starts a site's scan in the background; `list_scan {site?, limit?}` reads runs with hits; the hit tools are the Scan page's buttons (`quarantine_hit`, `restore_hit`, `ignore_hit`). Scanning needs clamd running on the host (the Settings page holds its socket); backups stream their site files through clamd and skip infected ones from the archive.
- Country filter (0.14.0): `create_site`/`update_site` take `country_mode` (deny | allow; `""` off) and `countries` (ISO 3166-1 two-letter codes, space or comma separated); `get_site` returns both. The panel's own rule lives on the Settings page and has no MCP field: change it in the UI.
- Web application firewall (0.20.1): `create_site`/`update_site` take `waf` (`crs` | `php` | `wordpress` | `shop` | `goapi` | `node` | `custom`; `""` off) and `waf_directives` (the `custom` extras, SecLang, valid at save — file/DNS operators refused, and the engine mode is not a directive); `get_site` returns both. `""` on `waf` turns the WAF off and clears the directives.
- WAF engine mode and rate limit (0.20.1): `waf_mode` (`detect` | `block`; `""` = detect — the mode owns the `SecRuleEngine` line) and `rl_requests` + `rl_window` (`1m` | `5m` | `1h`) + `rl_paths` (one path prefix per line; `""` = the whole site) on `create_site`/`update_site`; `rl_requests` 0 turns the limit off. All ride the same preserve-if-absent rule as the other fields.
- The Postmark mail bridge and its six tools (`create_mail_domain`, `update_mail_domain`, `delete_mail_domain`, `get_mail_domain`, `list_mail_domains`, `list_mail_events`) were removed in 0.24.0; use postmark2jmap.
- `update_site` changes only the fields passed; the rest, including snippets, extra routes, notes and the access controls, keep their stored values. `get_site` returns snippets, extra routes, notes and the DNS rows.
- Writes run the UI's own handlers, so validation, the apply path, DNS and audit are the same. The audit actor is `mcp token`.

**The full token is one token, read and write, with no per-person audit.** (A second, [scoped token](#scoped-token) exists since 0.24.0.) A leaked token can create, change and delete sites: treat it like an administrator password. Gate credentials, basic-auth passwords and upload limits are UI-only. The panel is never restored over MCP.

### Claude Code

Two ways to connect; the token is the same `SERVANAGO_MCP_TOKEN`.

```sh
# Local relay: the packaged binary (a stdio relay to the local endpoint; SERVANAGO_MCP_URL picks another one)
claude mcp add servanago -s user -e SERVANAGO_MCP_TOKEN=<SERVANAGO_MCP_TOKEN> -- /usr/bin/servanago mcp

# Remote endpoint: needs SERVANAGO_MCP_PUBLIC=true (and the allowlist) to answer beyond the host
claude mcp add servanago -s user --transport http https://<SERVANAGO_HOST>/mcp \
  -H 'Authorization: Bearer ${SERVANAGO_MCP_TOKEN}'
```

- `-s user` makes the server available in every project of yours; without it, the scope is the current project. Remove with `claude mcp remove servanago -s user`; `claude mcp list` shows whether it connects.
- The HTTP form single-quotes the header on purpose: Claude Code stores the literal `${SERVANAGO_MCP_TOKEN}` and expands it from the environment at connect time. Quoting it double-quoted instead bakes the token itself into `~/.claude.json` — avoid, and treat that file as a secret either way.

### Scoped token

`SERVANAGO_MCP_SCOPED_TOKEN` (0.24.0, 32+ characters, different from `SERVANAGO_MCP_TOKEN`; either token alone turns `/mcp` on) is for an integration that provisions its own sites, such as postmark2jmap. It sees only sites whose **notes start with** `SERVANAGO_MCP_SCOPE_PREFIX` (default `managed by postmark2jmap @ `) and has seven tools: `get_version`, `list_sites`, `get_site`, `create_site`, `update_site`, `delete_site`, `resync_dns`. Every other tool answers "unknown tool".

- `create_site` takes only `hostnames`, `kind` (`proxy`), `scheme`, `upstream_host` (loopback only: `127.0.0.0/8`, `::1`, `localhost`), `upstream_port`, `enabled`, `record_ip`, `record_ip6`, `notes` (required, must start with the prefix) and `cert_export`; any other field is refused. `update_site` takes the same fields; `notes`, when passed, must keep the prefix, and the kind cannot change.
- An out-of-scope or missing site id gives the same `site N not found`.
- With `SERVANAGO_MCP_SCOPED_DOMAINS` set (recommended), its hostnames must equal or sit under one of those domains. Domains, DNS zones and records, snippets, backups, updates and every other tool are not available; `take_dns` is not exposed.
- Audit actor: `mcp token (scoped)`. A wrong token of either kind spends the same sign-in throttle.
- `get_version` returns `scope: "scoped"` and the `capabilities` (`scoped_token`, `cert_export`) a client should check.

## Command line

| Command | What it does |
|---|---|
| `servanago` | Runs the control plane. |
| `servanago user add NAME`, `user passwd NAME` | Create an administrator or set a password (reads the password from the terminal or stdin). Needs only `DATA_DIR`. |
| `servanago 2fa-reset NAME` | Removes that administrator's second factor. Needs only `DATA_DIR`. |
| `servanago import [-dry-run] Caddyfile` | Turns a Caddyfile's site blocks and `(name) {}` snippets into sites. Needs Cloudflare; stop the service first. |
| `servanago backup list\|verify\|run\|restore` | Works on backup archives; see [Backups](backups.md). |
| `servanago mcp` | Stdio relay to the MCP endpoint. |

`helper`, `php-job`, `backup-job` and `serve-static` are internal subcommands that the packaged systemd units run.

## Agent skills

Skills that teach an AI agent to set up a host and use the MCP tools live in [`skills/`](../skills): `servanago-setup`, `servanago-mcp`, `servanago-sites` (sites, DNS, scanning), `servanago-snippets`, `servanago-backups`. Install them with the [skills CLI](https://www.skills.sh/docs/cli):

```sh
npx skills add Servanago/Servanago                          # choose from all five
npx skills add Servanago/Servanago --skill servanago-sites  # one skill
```

The repo is also a Claude Code plugin (`.claude-plugin/plugin.json`). A test keeps the skills in step with the registered MCP tools.

### Protection and traffic (0.22.0)

`get_traffic {site?, range?}` and `list_requests {site?, client?, status?, outcome?, path?, errors_only?, limit?}` read the counters and the request log. `list_bans`, `create_ban {client, hours, reason?}` (an IPv4 address or an IPv6 /64; the caller's own address is refused through the UI, not here: take care), `delete_ban {client}`. `set_under_attack {id, mode}` (on | off | auto) and `set_queue_release {id}` are emergency valves. `create_site`/`update_site` take `ban_on`, `queue_on`, `queue_capacity`, `bot_spoof` (since 0.25.0: `log`, `challenge` or `block` for a request that claims to be Googlebot, Bingbot, Applebot, DuckDuckBot, UptimeRobot or Pingdom from outside its published networks; default `log`), `backends` (extra upstreams, `host:port` one per line), `x402_routes` (`path price all|bots request|token [seconds]` one per line), `alert_destinations` (ids) and, for kind `page`, `page_status`, `page_title`, `page_message`, `page_html`, `page_target`, `page_keep_path`; `get_site` returns them under `protection`; a field left out keeps its stored value. `list_alert_destinations`, `create_alert_destination {name, kind, target, secret?, events?}` and `delete_alert_destination {id}` manage alerts (addresses and secrets are sealed and never returned). `run_upstream_check {address, https?, skip_verify?}` tests an upstream without saving. The paywall wallet, the facilitator and the global ban rules are UI-only (Settings, Protection).

`list_exceptions {site_id}`, `create_exception {site_id, skip, reason, rule?, target?, hosts?, path?, methods?, clients?, expires?}` and `delete_exception {site_id, id}` manage a site's security exceptions (since 0.25.0, full token only; the scoped token does not get them). `skip` is `waf-rule`, `waf-tag`, `waf-narrow`, `challenge`, `underattack`, `queue`, `ratelimit` or `autoban`; `expires` is `30m`, `12h`, `7d` or a date. A token has no password to give, so a broad row (no path and no client limit) is saved without the confirmation the UI asks for; the audit row names the token. Bans, deny lists and the panel's own paths are refused.
