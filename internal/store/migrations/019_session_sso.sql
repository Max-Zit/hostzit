-- A session opened with a one-time sign-in link (billing system, portal):
-- the customer typed neither a password nor a code, so the panel's OIDC
-- provider claims no sign-in method for it and it does not count as a
-- recent sign-in.
ALTER TABLE sessions ADD COLUMN sso BOOLEAN NOT NULL DEFAULT false;
