-- Snapshots the panel makes by itself (before an update, before a push
-- from staging) are pruned to the newest few per install; the ones a
-- customer makes by hand are never deleted automatically.
ALTER TABLE wp_snapshots ADD COLUMN auto boolean NOT NULL DEFAULT false;
UPDATE wp_snapshots SET auto = true WHERE note IN ('before update', 'before push from staging');
