# Security exceptions, request references, verified bots

Status: requirements settled with Brian 2026-12-20, design v1, nothing built. Source of the ideas: the latest Corvus release notes (security exceptions #1028/#1027, request references #1028, verified bots #1041/#1040). Corvus's stream IP bans (#1034/#1032) are out: ServanaGo has no TCP/UDP streams (M13 deferred them).

Branch: new, off `main` (0.24.0 released 2026-12-20). Next migrations: `015_exceptions.sql` (main DB) and a `traffic.db` schema bump. Release as 0.25.0.

## 1. Settled decisions

| Item | Decision |
|---|---|
| Exceptions storage | One new `exceptions` table. Existing `waf_exclusions` rows are copied in; the Exclusions UI folds into the new Exceptions UI. |
| Old table | Left in place and unread for one release (rollback safety), dropped by a later migration. |
| Scope | Site (required), optional hostnames of that site, optional path prefix, optional methods, optional client address or IP list. |
| Skip targets | WAF rule id, WAF category tag, WAF narrow (drop one target), challenge, under-attack mode, access queue, rate limit, auto-ban. |
| Fields every row has | reason (required), optional expiry, added_by, added_at. |
| Confirm | Password re-auth (`reauth`) only when the row is broad: no path and no client limit, or a whole-feature skip (challenge, under-attack, queue, rate limit, auto-ban). A rule id plus a path needs no confirm. |
| Audit | `exception.added`, `exception.removed`, `exception.expired` (actor `system`), `exception.edited`. |
| Not skippable | Bans, deny lists, the panel prefix and the login page. |
| Ban/alert accounting | A skipped detection produces no block, so it feeds neither the ban engine nor alerts. Skipping the `auto-ban` target bypasses `Service.Feed` for matching requests. |
| Request references | Short per-request ID. Shown on block, challenge, queue and ban pages and in an `X-Request-Ref` response header. Stored in `traffic.db`. Traffic search finds it. |
| Verified bots | Googlebot, Bingbot, Applebot, DuckDuckBot, UptimeRobot, Pingdom. UA match plus published networks embedded in the binary, refreshed by a release-time generator. No runtime download. No reverse DNS. |
| Verified bot effect | Skip the under-attack challenge only. Everything else (WAF, rate limit, bans, queue, allowlist rules) still applies. |
| Spoofed bot (UA claims a bot, address not in its networks) | Per-site setting `log | challenge | block`, default `log`. |

## 2. What exists today (read 2026-12-20)

- `store.WafExclusion` (`internal/store/waf-exclusions.go`): per site, kind `remove|narrow`, `RuleID` (id or CRS tag), `Target`, `Note`, `AddedBy`, `AddedAt`. No scope, no expiry. `caddycfg.exclusionsOf` (`render.go:390`) turns rows into `caddywaf.Exclusion`, which compose to `SecRuleRemoveById` / `SecRuleUpdateTargetById` lines before the engine line. Static per render.
- Guard chain (`internal/caddycfg/guard.go`): observer `servanago_traffic` first, then `servanago_ban`, WAF, `servanago_challenge`, x402, `servanago_queue`. The site allowlist is passed to each handler as `allow` and skips them (`inPrefixes`). `Challenge` already bypasses `PanelPrefix` and `/.well-known/`.
- Rate limit lives in `internal/caddywaf/ratelimit.go` (`serveRateLimit`), not in `internal/guard`.
- `guard.Service.Observe` feeds the ban engine through `countsForBan(outcome)` and writes `trafficdb.Row` through a channel. `Row.Ref` is the HTTP referrer, not a request reference: the new column must be named `ReqRef`.
- `traffic.db` (`internal/trafficdb`) has its own `user_version` migration and `request_log(site_slug, ts, client, ...)`.
- Traffic filter (`web/traffic.go filterOf`): client, outcome, path, status, errors only.
- `waf_events` (main DB, migration 011) has no transaction or request id.

## 3. Security exceptions

### 3.1 Table (migration 015)

```
exceptions(
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  skip TEXT NOT NULL CHECK (skip IN ('waf-rule','waf-tag','waf-narrow','challenge','underattack','queue','ratelimit','autoban')),
  rule TEXT NOT NULL DEFAULT '',      -- waf-rule: id; waf-tag: category tag; waf-narrow: id
  target TEXT NOT NULL DEFAULT '',    -- waf-narrow only, e.g. !ARGS:checkout
  hosts TEXT NOT NULL DEFAULT '',     -- space-separated subset of the site's hostnames; '' = all
  path TEXT NOT NULL DEFAULT '',      -- prefix; '' = any
  methods TEXT NOT NULL DEFAULT '',   -- space-separated; '' = any
  clients TEXT NOT NULL DEFAULT '',   -- space-separated IPs/CIDRs; '' = any
  reason TEXT NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0,  -- 0 = never
  added_by TEXT NOT NULL, added_at INTEGER NOT NULL
)
```

The migration copies each `waf_exclusions` row (`remove` with an id -> `waf-rule`, `remove` with a tag -> `waf-tag`, `narrow` -> `waf-narrow`; `Note` -> `reason`, empty note -> `migrated exclusion`). Old rows had no scope, so they land as site-wide, which is what they did before. Rehearse through a real Store, never the `sqlite3` CLI (FK-off gotcha). `TestMigrationsIdempotent` hard-codes `user_version`: bump it.

### 3.2 Two enforcement paths

1. WAF skips (`waf-rule`, `waf-tag`, `waf-narrow`) are rendered into the Coraza config, because the engine owns rule execution. A scoped skip is the standard CRS exclusion shape: a phase-1 `SecRule` that matches the scope and runs `ctl:ruleRemoveById=` (or `ctl:ruleRemoveByTag=`, `ctl:ruleRemoveTargetById=`). Scope maps to `REQUEST_URI`/`REQUEST_METHOD`/`REMOTE_ADDR @ipMatch`/`SERVER_NAME`. Unscoped rows keep the current `SecRuleRemoveById` line so nothing changes for migrated rows.
2. Feature skips (`challenge`, `underattack`, `queue`, `ratelimit`, `autoban`) are request-time Go checks. New package `internal/exception`: a pure `Set` built from rows, `Set.Skips(req, clientAddr) -> bitmask`. The renderer passes each guard handler and the WAF rate limiter its site's feature rows as JSON (same way `allow` is passed today). `guard.Challenge`, `servanago_queue`, `serveRateLimit` and `Service.Feed` consult it.

### 3.3 Expiry

- Feature skips: compare `expires_at` to the clock at request time. No re-apply needed.
- WAF skips: the rendered config bakes the rule. Plan: add `SecRule TIME_EPOCH "@lt <expires_at>"` to the chain. **Spike first** that Coraza supports `TIME_EPOCH` in a chain with `ctl:`; if it does not, fall back to the sweeper below.
- Sweeper (fallback and housekeeping): a minute ticker deletes expired rows, audits `exception.expired` as actor `system`, and re-applies only if a WAF row was removed. Request-time checks stay authoritative for feature skips, so a late sweep never leaves an expired exception live.

### 3.4 Ban/alert accounting

- A skipped WAF rule yields no deny, so no 403 reaches `Observe`: nothing to suppress.
- `autoban` skip: `Observe` calls `Set.Skips` before `Feed`.
- "Skipping one category still detects the others in the same request": holds by construction, since `ctl:ruleRemoveByTag` removes only that tag's rules.
- WAF events for a skipped rule are not generated (the rule does not run), so the Disable/Narrow aggregates stay clean.

### 3.5 UI, audit, MCP

- Exceptions tab on the site edit page replaces the WAF Exclusions list. The WAF events table's Disable/Narrow buttons create an exception prefilled with the event's rule, path and client.
- Add form: skip target select, then only the fields that target needs; reason required; expiry as a duration or date; broad rows trigger the password-confirmed save.
- Every create, edit and delete goes through `s.audit(r, action, target)`; the target string carries site slug, skip target and scope summary (the log has no detail column).
- MCP: `list_exceptions`, `create_exception`, `delete_exception` through `mcpRun` onto the UI handlers. Verbs already match `TestAgentSkillsMatchTheMCPTools`. Update `skills/servanago-sites/SKILL.md`, `docs/mcp.md`, `llms.txt`, `docs/sites.md`. A site form field change must also go into `formOf` (`mcp.go`) or `update_site` resets it.
- `update_site` must not clear exceptions (same bug class as `extra_routes` in 0.11.0): exceptions live in their own table and the form does not post them, so rows stay untouched; add a test.

## 4. Request references

- The observer (first handler) mints the ref: 8 characters of crockford base32 from `crypto/rand` (40 bits; collisions are tolerable because search is by exact ref plus the log's own retention). It stores it in a Caddy request variable and sets `X-Request-Ref` on the response.
- Block page (WAF deny, panel `waf` handler), challenge page, queue page and ban refusal print the ref ("Reference: 7K3M9QXD"). Pages that are not HTML get only the header.
- `traffic.db`: bump `schemaVersion`, `ALTER TABLE request_log ADD COLUMN req_ref TEXT NOT NULL DEFAULT ''`, index `(req_ref)`. `trafficdb.Row` gets `ReqRef`.
- Traffic search: new `ref` filter; a query that looks like a ref (8 chars of the alphabet) is looked up across the whole retained log, ignoring the selected range ("also in older days"). Retention is `LogDays`; rollups hold no refs.
- WAF events: no link (decided 2026-12-20); `waf_events` is unchanged.
- CSV/JSON export (`web/traffic.go`) gets a `request_ref` field. Name it `request_ref`, never `ref`.

## 5. Verified bots

- New package `internal/bots`: `Classify(ua string, addr netip.Addr) (bot string, claimed, verified bool)`. UA patterns per bot plus prefixes from embedded files (`internal/bots/ranges/<bot>.txt`, `go:embed`).
- Generator `internal/bots/gen` (run by `packaging/` at release time, never at runtime) fetches each vendor's published list and rewrites the embedded files. **Vendor list URLs are unverified: confirm each one when building the generator** (Google, Bing, Apple and DuckDuckGo publish JSON lists; UptimeRobot and Pingdom publish IP lists). Commit the generated files so builds are offline and reproducible.
- Behaviour: `Challenge` returns false (no challenge) for a verified bot. It still passes through ban, WAF, rate limit, queue, x402 and the allowlist.
- Spoof handling: new column on the site guard table, `bot_spoof` in `log|challenge|block`, default `log`. `log` records outcome `spoofbot` in the request log; `challenge` forces the challenge for that request when the site has one; `block` answers 403 with a ref.
- Settings: none global. The six bots are fixed; adding bots is a code change plus generator entry.
- Cloudflare: the client address must be the real client (`client_ip` with `trusted_proxies`, done in M13 step 0), otherwise every request looks like it comes from a Cloudflare node and all bots look spoofed. Test with a Cloudflare-fronted request.
- Staleness: ranges are as old as the release. Document it in `docs/sites.md`; a stale range makes a real crawler "claimed but unverified", which with the default `log` action is harmless.

## 6. Stages

Each stage: failing test first, `make check` (one at a time, judge by `exit=`), commit on the branch.

1. **Request references.** Goal: every response carries `X-Request-Ref`; block/challenge/queue/ban pages show it; Traffic search finds it. Tests: ref minted once per request and stable across handlers; trafficdb migration adds the column on an existing file; search finds a row older than the selected range; page text contains the ref. Status: Complete (4c9da1d). WAF 403s carry the reference in the header only (no body to print it in). `traffic.db` upgrades 1 -> 2 in place.
2. **Exceptions table and migration.** Goal: `exceptions` table, copy of `waf_exclusions`, store CRUD, old UI reads/writes the new table with no behaviour change. Tests: migration copies each kind (rehearsal through a real Store with seeded pre-015 rows, guard stays red if the copy is removed); `update_site` leaves rows alone. Status: Complete (24a4436). The WAF exclusion store API is unchanged and now backed by `exceptions`.
3. **Scoped WAF skips.** Goal: scope and expiry on WAF rows. Spike `TIME_EPOCH` and `ctl:` in a chain first. Tests: golden JSON; real Coraza run: a SQLi probe on `/a` is denied, the same on the excluded `/b` is not, a different attack category on `/b` is still denied; expiry in the past does not exclude. Status: Complete (spike result: `TIME_EPOCH` and `ctl:ruleRemoveById/ByTag/TargetById` work in a chain on Coraza 3.8.2; no sweeper needed for WAF rows). Finding: Coraza runs a chain starter's actions as soon as the starter matches, so the `ctl` action sits on the LAST link of the chain; the "all scopes, one misses" case pins it. An unsafe scope value renders nothing (fails closed). Panel rule ids for scoped rules start at 9600001. Left for stage 5: the UI still shows scoped rows without their scope and its Undo only removes the site-wide row; the rules browser counts a scoped row as excluded.
4. **Feature skips.** Goal: `internal/exception` set; challenge, under-attack, queue, rate limit and auto-ban honour it; bans and the panel prefix cannot be skipped. Tests: table-driven `Skips`; a matching client skips the challenge, a non-matching one does not; skip on `autoban` stops `Feed`; a row naming a ban or the login path is refused at save. Status: Complete. `challenge` and `underattack` both exempt the challenge layer (one handler serves both modes). Rows reach handlers as a `skips` array; `exception.Set` ignores expired rows at request time and never applies to `/__servanago/` or `/.well-known/`. `store.Exception.Validate` refuses those paths, bad client entries, a missing reason and unknown skips; `AddException`/`ListExceptions`/`DeleteException` are the store API stage 5 builds on.
5. **UI, audit, confirm, MCP.** Goal: Exceptions tab, prefilled create from WAF events, re-auth on broad rows, three MCP tools, audit rows, docs and skills. Tests: broad row without password is refused, narrow row passes; each mutation writes an audit row; e2e spec for add, expire and delete. Status: Complete. The Exceptions tab (`/sites/{id}/exceptions`) is a new tab rather than a replacement: the WAF tab keeps its site-wide Disable/Narrow list (scoped rows hidden there, with a pointer) and the events table's **Except…** link pre-fills the new form. Re-auth (`confirm`) only for rows with no path and no client limit; an MCP call skips it (a token has no password) and the audit row names the token. `exception.expired` comes from a minute sweep (`RunExceptionSweep`). Fixed the stage 3 gaps: the rules browser no longer counts a scoped row as excluded.
6. **Verified bots.** Goal: `internal/bots`, generator, challenge skip, `bot_spoof`. Tests: verified address with matching UA skips the challenge, same UA from another address is `claimed` not `verified`, `block` returns 403 with a ref; the embedded range files parse and are non-empty for every bot. Status: Complete. Vendor list URLs verified 2026-12-21 (Google, Bing, Apple, DuckDuckGo JSON; UptimeRobot `IPv4andIPv6.txt`; Pingdom `probes/ipv4|ipv6`). The generator is `packaging/bot-ranges.sh` (curl + jq) instead of a Go program: lazier, same result; run it at release time and commit `internal/bots/ranges/*.txt`. Migration 016 adds `site_guard.bot_spoof` (default `log`). The observer classifies once and sets request var `sg_bot` (`verified` | `spoof`); the challenge handler skips verified bots and forces itself for `spoof` when the site's mode is `challenge`; `block` is answered by the observer. Allowlisted clients and `/__servanago/`, `/.well-known/` are never treated as spoofs. A forged `CF-Connecting-IP` from a non-Cloudflare peer does not verify a bot (integration test).

Release 0.25.0 after stage 6. Bumping the version, `make deb`, tag and release follow `docs/RELEASING.md`. The migration drops nothing, so `schema_change` yes, `--breaking` no.

## 7. Questions settled 2026-12-20

1. Exceptions are per site only (`site_id NOT NULL`); no global rows.
2. The scoped MCP token does not get the exception tools; the three tools are full-token only (add them to the scoped token's refusal list and test it).
3. `waf_exclusions` is copied in 0.25.0 and dropped by a migration in 0.26.0.
4. Request references go on the traffic log and pages only. `waf_events` gets no `req_ref`; ignore that line in section 4 and stage 1.
5. TCP/UDP streams: out. If streams are ever built, add the "apply IP bans" switch then, per Corvus.

No open questions left.

## 8. Risks

- High: a broad exception is a hole. The re-auth rule and the audit trail are the control; "Bans, deny lists and the login page cannot be skipped" must be tested, not trusted.
- Moderate: `ctl:` inside a phase-1 rule removing rules that run in later phases depends on Coraza's behaviour; the stage 3 spike decides it.
- Moderate: embedded bot ranges go stale; harmless under the default `log`.
- Low: ref collisions at 40 bits across a 10k-row log.
