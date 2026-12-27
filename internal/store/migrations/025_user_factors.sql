-- M1 (0.17): several second factors per account. Every authenticator app
-- has a secret of its own, so one lost phone is removed alone.
--
-- users.totp_secret / totp_last_step stay filled with the oldest
-- authenticator app (kept in step by the store), so a rollback to 0.16
-- still signs in with that app. When an older version changed them (2FA
-- reset or set up again there), the store notices it on the next use and
-- takes the users columns over (Store.reconcileFactors).
CREATE TABLE user_factors (
    id           bigserial PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('totp', 'webauthn')),
    name         TEXT NOT NULL,
    -- sealed like users.totp_secret (same purpose), so the oldest one can
    -- be copied into users.totp_secret as it is
    secret       TEXT NOT NULL DEFAULT '',
    last_step    BIGINT NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    -- security keys and passkeys (WebAuthn): credential id (base64url),
    -- PKIX public key, COSE algorithm, signature counter, and the host
    -- name (relying party) the key was registered for
    cred_id      TEXT NOT NULL DEFAULT '',
    public_key   BYTEA,
    alg          INTEGER NOT NULL DEFAULT 0,
    sign_count   BIGINT NOT NULL DEFAULT 0,
    rp_id        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX user_factors_user ON user_factors (user_id, id);
CREATE UNIQUE INDEX user_factors_cred ON user_factors (cred_id) WHERE kind = 'webauthn';
-- the existing authenticator becomes the first entry: nobody sets it up again
INSERT INTO user_factors (user_id, kind, name, secret, last_step, created_at)
    SELECT id, 'totp', 'Authenticator app', totp_secret, totp_last_step, created_at
    FROM users WHERE totp_enabled AND totp_secret <> '';
-- an authenticator app being added in this session (sealed), not used yet
ALTER TABLE sessions ADD COLUMN pending_totp TEXT NOT NULL DEFAULT '';
