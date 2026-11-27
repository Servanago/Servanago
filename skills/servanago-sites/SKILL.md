---
name: servanago-sites
description: Create, inspect, update, disable and delete ServanaGo sites (proxy, static, Node.js, PHP-FPM, FrankenPHP, FastCGI, CGI), manage their DNS records, and work with the Postmark mail bridge, through the ServanaGo MCP tools. Use when asked to add a website, point a hostname at an app, change a site's upstream, folder, allowlist, snippets or notes, check a site's unit status, remove a site, manage a zone's records, or provision or inspect the inbound mail bridge on a ServanaGo host.
---

# ServanaGo sites over MCP

Requires ServanaGo 0.2.0 or newer.

Tools: `list_sites`, `get_site`, `list_domains`, `runtime_report`, `unit_status`, `audit_tail`, `create_site`, `update_site`, `set_site_enabled`, `delete_site`, and since 0.10.0 the DNS tools `resync_dns` and `take_dns` plus the domain tools `create_domain` and `update_domain`, since 0.12.0 the record tools `list_dns_zones`, `list_dns_records`, `create_dns_record`, `update_dns_record`, `delete_dns_record`, and since 0.13.0 the scan tools `run_scan`, `list_scan`, `quarantine_hit`, `restore_hit`, `ignore_hit`, and since 0.14.0 the site country filter is a `create_site`/`update_site` field (`country_mode` deny|allow, `countries` ISO codes), and since 0.15.0 the mail-bridge tools `list_mail_domains`, `get_mail_domain`, `create_mail_domain`, `update_mail_domain`, `delete_mail_domain` and `list_mail_events`, and since 0.20.1 the site WAF is a `create_site`/`update_site` field (`waf` crs|custom, `waf_directives` SecLang tail validated at save), and since 0.20.1 the WAF field covers the five panel profiles (`waf` crs|php|wordpress|shop|goapi|node|custom), the engine mode (`waf_mode` detect|block — the mode owns the SecRuleEngine line; a tail may not set it) and the per-site rate limit (`rl_requests` + `rl_window` 1m|5m|1h + `rl_paths` path prefixes; 0 turns it off). Connection and safety rules are in `servanago-mcp`.

## Domains and DNS records

A hostname's DNS record points at `record_ip`/`record_ip6` if the site sets one, else the domain's `default_ip`/`default_ip6` (`list_domains` shows them). Without a Cloudflare zone there is no DNS sync.

- `create_domain {name, default_ip, default_ip6?, cert_mode?}` adds a zone; the name must be visible to the Cloudflare token.
- `update_domain {id, default_ip, default_ip6?, cert_mode?}` changes only what you pass. Existing records are not touched: run `resync_dns {id}` on each site to converge.
- `get_site` returns per-hostname DNS rows (`state` synced | pending | conflict | error). A `conflict` row (Cloudflare already points elsewhere, unowned) is only resolved by `take_dns`, which overwrites the record and marks it managed; `resync_dns` leaves it alone. Both are idempotent on synced records.

## Create

`create_site` needs `kind`, `hostnames` and that kind's fields. The first hostname is the main address.

| kind | fields |
|---|---|
| `proxy` | `scheme` (http or https), `upstream_host`, `upstream_port`; `tls_skip_verify` for a self-signed https upstream |
| `static` | `static_root`: absolute folder |
| `node` | `static_root`, `start_command`, `port` (loopback, 1024-65535); `install_command` and `build_command` are shown to the admin and never run |
| `php` | `static_root`, `fpm_version` (a detected php-fpm, or a ServanaGo-built branch such as `8.4`) |
| `frankenphp` | `static_root`, `port` |
| `fastcgi` | `static_root`, `fcgi_addr`: absolute socket path or host:port |
| `cgi` | `static_root` (socket-activated fcgiwrap) |
| `page` | since 0.22.0: no folder or upstream; `page_status`, `page_title`, `page_message`, `page_html` or a redirect (`page_status` 301/302/303/307/308 + `page_target`) |

Common optional fields: `allowlist` (CIDRs or IPs, one per line), `enabled` (default true), `record_ip` / `record_ip6` (DNS record for this site), `snippets` (names), `extra_routes` (since 0.11.0; paths sent to another app, one `path=dial` per line, e.g. `/api=127.0.0.1:3303`; dial is host:port or an absolute socket path), `notes` (plain text, at most 10,000 characters; since 0.6.0).

Check `runtime_report` first: Node, php-fpm, frankenphp and fcgiwrap are detected, never installed by ServanaGo. Hostnames must be real FQDNs: `.local`, `.internal`, `.home.arpa`, IP literals and the panel's own hostname are rejected.

## Update

`update_site {id, ...}` changes only the fields you pass. Everything else keeps its stored value, including access controls: the magic-link gate, basic auth and upload limit are UI-only and are never touched or settable over MCP.

- `snippets`: `[]` detaches all; leaving it out keeps the stored ones.
- `extra_routes`: `""` clears; leaving it out keeps them. `get_site` returns them.
- `cert_export` (0.24.0): `true` copies the site's certificates (all hostnames) to the export directory; leaving it out keeps the stored setting. `get_site` returns `cert_export`, `cert_export_state` (`off` | `pending` | `exported`) and `cert_not_after`. Capability `cert_export` in `get_version`.
- `notes`: `""` clears; leaving it out keeps them.
- `allowlist`: empty keeps the stored list.

## Enable, disable, delete

- `set_site_enabled {id, enabled}`: a disabled site answers a 503 maintenance page and its supervised unit stops.
- `delete_site {id, delete_dns?}`: tears down the unit and user. Site files are never touched. The DNS record is kept unless `delete_dns` is true. Confirm with the user first.

## Diagnose

`unit_status {id}` returns state and recent journal lines for node, php, frankenphp and cgi sites. `get_site` shows the stored configuration. Runtime units are not re-applied at startup: after restoring a host, update each such site once to recreate its unit.

## Mail bridge (since 0.15.0)

For each provisioned domain, mail arrives at Postmark, Postmark calls the panel's webhook, and ServanaGo delivers the raw message over LMTP to the operator's mail server. ServanaGo stores no mailboxes; it is the bridge plus state.

- `create_mail_domain {domain, adopt?, lmtp_addr?, hook_user?, hook_pass?}`: writes the Postmark server and domain, the webhook configuration and the DNS rows. It stops and names whatever already exists in the Postmark account unless `adopt` is true; only adopt when the user says so.
- `update_mail_domain {domain, lmtp_addr?}`: re-provision with adopt — re-push the webhook configuration, reconcile the DNS rows, re-verify.
- The provisioning result carries the webhook credential in `warnings` only when ServanaGo generated it: show it once, never repeat it.
- DNS, inbound domain and verification are applied in the background: poll `get_mail_domain {name}` for `dns_notes` and the `dkim_state`/`return_path_state` states.
- `delete_mail_domain {domain}` forgets ServanaGo's state only: the Postmark server, the domain and the DNS records stay. Say so before removing.
- `list_mail_events {domain?, limit?}`: stored notifications — deliveries, bounces (with the DSN state), spam complaints.

## Protection, traffic and alerts (since 0.22.0)

Every site is recorded on the Traffic page (requests, status classes, latency, what the protection layers answered) and can switch layers on. Layer order per request: traffic recorder, ban, country filter, firewall, under-attack challenge, gate or allowlist, basic auth, x402 paywall, access queue, snippets, the site. Addresses on the site's allowlist skip the challenge, the paywall and the queue and are never banned.

- `get_traffic` (`site?`, `range?`: live|1h|24h|7d|90d) and `list_requests` (`site?`, `client?`, `status?`, `outcome?`, `path?`, `errors_only?`, `limit?`) read the counters and the request log (paths only, never query strings). `errors_only` lists failed upstream requests: use it to explain a 502 or 504.
- Bans: `list_bans`, `create_ban` (`client` an IPv4 address or an IPv6 /64, `hours`, `reason?`) and `delete_ban` (`client`). Auto-ban is the site field `ban_on`; its rules are UI-only (Settings, Protection). A ban of the caller's own address is refused.
- `set_under_attack` (`id`, `mode` on, off or auto) switches the challenge now; `set_queue_release` (`id`) admits everyone to a waiting room for ten minutes. Both are emergency valves: say what you did.
- Site fields on `create_site`/`update_site`: `ban_on`, `queue_on`, `queue_capacity`, `backends` (proxy: extra `host:port` upstreams, one per line, for failover), `x402_routes` (one paid path per line: `path price all|bots request|token [seconds]`), `alert_destinations` (ids), and for kind `page` the fields `page_status`, `page_title`, `page_message`, `page_html`, `page_target`, `page_keep_path` (a 301/302/303/307/308 status with a target redirects; any other status serves the page). Leaving a field out keeps the stored value.
- Alerts: `list_alert_destinations`, `create_alert_destination` (`name`, `kind`, `target`, `secret?`, `events?`; kind ntfy|webhook|email|pushover|twilio; addresses and secrets are sealed and never shown again), `delete_alert_destination` (`id`).
- `run_upstream_check` (`address`, `https?`, `skip_verify?`) tests DNS, TCP and TLS of an upstream and names the failing stage; it saves nothing.
- The x402 paywall moves real money on Base mainnet. Never switch the network or the wallet without the user saying so; the wallet and facilitator are set in the panel, not through MCP.

## Do not

- Expect ServanaGo to chown or chmod site files. The operator grants the `sg-<slug>` user access.
- Promise tenant isolation. Per-site Unix users are not a sandbox for mutually untrusted tenants.
