-- Auth lifecycle: email verification + hashed one-time tokens for reset/verify.
ALTER TABLE users ADD COLUMN email_verified_at TEXT;

CREATE TABLE auth_tokens (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_auth_tokens_user_purpose ON auth_tokens (user_id, purpose);
CREATE INDEX idx_auth_tokens_hash ON auth_tokens (token_hash);
