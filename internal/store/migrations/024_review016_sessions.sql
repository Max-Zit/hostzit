-- D2: the session passed a second factor that existed before this
-- sign-in (the code page, not the set-up of a new authenticator). Only
-- such a session lets the sign-in providers claim amr "otp": setting up a
-- new authenticator proves nothing but the password. Sessions from before
-- start without the mark (the customer signs in again once to get it).
ALTER TABLE sessions ADD COLUMN mfa_passed BOOLEAN NOT NULL DEFAULT false;
