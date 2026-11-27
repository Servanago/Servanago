-- Certificate export (claudedocs/workflow_postmark2jmap_integration.md, C1): a site opts in to having its
-- certificates copied to the shared export directory. Per site: every hostname of the site is exported.
ALTER TABLE sites ADD COLUMN cert_export INTEGER NOT NULL DEFAULT 0 CHECK (cert_export IN (0,1));
