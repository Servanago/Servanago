-- Certificate export (claudedocs/workflow_postmark2jmap_integration.md, C1): a site opts in to having its
-- certificates copied to the shared export directory. Per site: every hostname of the site is exported.
ALTER TABLE sites ADD COLUMN cert_export INTEGER NOT NULL DEFAULT 0 CHECK (cert_export IN (0,1));

-- The Postmark mail bridge is retired (claudedocs/workflow_postmark2jmap_integration.md, C4): its tables and the
-- five settings columns go. ALTER TABLE DROP COLUMN needs SQLite 3.35; mail_lmtp_tls's CHECK is on itself only.
DROP TABLE mail_delivered;
DROP TABLE mail_events;
DROP TABLE mail_domains;
ALTER TABLE settings DROP COLUMN mail_pm_token;
ALTER TABLE settings DROP COLUMN mail_lmtp;
ALTER TABLE settings DROP COLUMN mail_lmtp_tls;
ALTER TABLE settings DROP COLUMN mail_lmtp_user;
ALTER TABLE settings DROP COLUMN mail_lmtp_pass;
