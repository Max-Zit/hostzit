-- D2: the session passed a second factor that existed before this
-- sign-in (the code page, not the set-up of a new authenticator). Only
-- such a session lets the sign-in providers claim amr "otp": setting up a
-- new authenticator proves nothing but the password. Sessions from before
-- start without the mark (the customer signs in again once to get it).
ALTER TABLE sessions ADD COLUMN mfa_passed BOOLEAN NOT NULL DEFAULT false;
-- D3: the staff user behind a "log in as" session (and its one-time
-- link). The session ends when that user is disabled, can no longer
-- write, or is gone; acting_admin stays the name shown and audited.
ALTER TABLE sessions ADD COLUMN acting_user_id BIGINT REFERENCES users(id) ON DELETE CASCADE;
CREATE INDEX sessions_acting_user ON sessions (acting_user_id) WHERE acting_user_id IS NOT NULL;
ALTER TABLE sso_links ADD COLUMN acting_user_id BIGINT REFERENCES users(id) ON DELETE CASCADE;
-- "log in as" sessions and links from before name no user: they end
DELETE FROM sessions WHERE acting_admin <> '';
DELETE FROM sso_links WHERE created_by LIKE 'admin:%';
-- D8: codes tried on a password-verified sign-in waiting for its code;
-- after 5 wrong ones the sign-in ends.
ALTER TABLE sessions ADD COLUMN code_attempts INTEGER NOT NULL DEFAULT 0;
