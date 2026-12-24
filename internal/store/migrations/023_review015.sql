-- A job that finished its work with problems (parts failed, listed in
-- error): an import whose databases did not all load, a move the target
-- finished that way (the source account is not suspended then).
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check CHECK (status IN ('queued', 'running', 'done', 'problems', 'failed'));
