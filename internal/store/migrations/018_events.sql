-- The event feed for monitoring (FullZit, GET /api/v1/events): what the
-- panel noticed (a certificate not renewed, malware found, a service down),
-- written where the notices are sent. Only fixed text and names the panel
-- chose itself: no file paths or names from the websites, no secrets.
-- Kept 30 days and at most 10 000 rows.
CREATE TABLE events (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL,
    kind        text NOT NULL,
    customer_id bigint REFERENCES customers(id) ON DELETE SET NULL,
    account     text NOT NULL DEFAULT '',
    subject     text NOT NULL DEFAULT '',
    reason      text NOT NULL DEFAULT '',
    count       int NOT NULL DEFAULT 0,
    text        text NOT NULL,
    dedup_key   text NOT NULL
);
CREATE INDEX events_at ON events(at);
CREATE INDEX events_dedup ON events(dedup_key, at);
