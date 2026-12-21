-- What to do with a request whose User-Agent claims to be a known crawler or monitor (Googlebot, Bingbot,
-- Applebot, DuckDuckBot, UptimeRobot, Pingdom) but whose address is outside the networks that vendor publishes.
-- log keeps the request and marks it spoofbot in the request log; challenge forces the challenge for it;
-- block answers 403. Existing sites get log, which changes no response.
ALTER TABLE site_guard ADD COLUMN bot_spoof TEXT NOT NULL DEFAULT 'log' CHECK (bot_spoof IN ('log','challenge','block'));
