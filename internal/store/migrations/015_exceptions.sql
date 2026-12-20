-- Security exceptions: one table for "here, don't do this". A row names a site, optionally narrows it
-- (hostnames, path prefix, methods, client addresses) and says what to skip: one WAF rule or category,
-- one WAF target, or a whole protection feature. Reason, expiry and author ride on every row.
--
-- waf_exclusions is copied in and left in place, unread: a rollback to 0.24.0 still finds its rows.
-- A later migration drops it.
CREATE TABLE exceptions (
  id         INTEGER PRIMARY KEY,
  site_id    INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  skip       TEXT NOT NULL CHECK (skip IN ('waf-rule', 'waf-tag', 'waf-narrow', 'challenge', 'underattack', 'queue', 'ratelimit', 'autoban')),
  rule       TEXT NOT NULL DEFAULT '',  -- waf-rule: the CRS rule id; waf-tag: the category tag; waf-narrow: the rule id
  target     TEXT NOT NULL DEFAULT '',  -- waf-narrow only: the target to drop, "!ARGS:checkout"
  hosts      TEXT NOT NULL DEFAULT '',  -- space-separated subset of the site's hostnames; '' = all
  path       TEXT NOT NULL DEFAULT '',  -- path prefix; '' = any
  methods    TEXT NOT NULL DEFAULT '',  -- space-separated; '' = any
  clients    TEXT NOT NULL DEFAULT '',  -- space-separated addresses or CIDRs; '' = any
  reason     TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL DEFAULT 0, -- unix seconds; 0 = never
  added_by   TEXT NOT NULL,
  added_at   INTEGER NOT NULL
);
-- the same exception twice is one exception (what waf_exclusions' primary key gave)
CREATE UNIQUE INDEX exceptions_unique ON exceptions (site_id, skip, rule, target, hosts, path, methods, clients);

INSERT INTO exceptions (site_id, skip, rule, target, reason, added_by, added_at)
SELECT site_id,
       CASE WHEN kind = 'narrow' THEN 'waf-narrow'
            WHEN rule_id GLOB '*[^0-9]*' THEN 'waf-tag'
            ELSE 'waf-rule' END,
       rule_id, target,
       CASE WHEN note = '' THEN 'migrated exclusion' ELSE note END,
       added_by, added_at
FROM waf_exclusions;
