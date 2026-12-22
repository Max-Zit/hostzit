-- A session made by the company sign-in (OIDC/SSO): the provider may
-- disable the account without HostZit knowing, so what such a session
-- approves for long (the tokens of a FullZit connection) gets a shorter
-- lifetime. A session made from it by the second factor keeps the mark.
ALTER TABLE sessions ADD COLUMN company BOOLEAN NOT NULL DEFAULT false;
