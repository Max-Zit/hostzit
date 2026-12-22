-- CONNECT v1: one-click connection of FullZit. An administrator allows it
-- on /connect; the browser carries a one-time code to FullZit, whose
-- server exchanges it (with the PKCE verifier) for API tokens.

-- One-time codes (stored hashed, 2 minutes, single use). A code keeps the
-- tokens it made, so that a second use within its 2 minutes revokes them.
CREATE TABLE connect_codes (
    code_hash       text PRIMARY KEY,
    redirect_uri    text NOT NULL,
    origin          text NOT NULL,
    challenge       text NOT NULL,
    access          text NOT NULL CHECK (access IN ('read', 'read_act')),
    user_id         bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            text NOT NULL DEFAULT '',
    valid_days      int NOT NULL,
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    used_at         timestamptz,
    reused          boolean NOT NULL DEFAULT false,
    read_token_id   bigint,
    action_token_id bigint
);

-- One connection per FullZit (the origin of its redirect URI): the tokens
-- it holds. A FullZit is "known" while it has a connection.
CREATE TABLE connect_links (
    id              bigserial PRIMARY KEY,
    origin          text NOT NULL UNIQUE,
    redirect_uri    text NOT NULL,
    name            text NOT NULL DEFAULT '',
    caller_ip       text NOT NULL DEFAULT '',
    read_token_id   bigint REFERENCES api_tokens(id) ON DELETE SET NULL,
    action_token_id bigint REFERENCES api_tokens(id) ON DELETE SET NULL,
    created_by      text NOT NULL,
    approved_by     text NOT NULL,
    created_at      timestamptz NOT NULL,
    approved_at     timestamptz NOT NULL
);

-- Tokens of a connection work only while their owner is an administrator.
ALTER TABLE api_tokens ADD COLUMN connect boolean NOT NULL DEFAULT false;
