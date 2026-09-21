-- TOTP second factor for the local password login path.
-- The shared secret is never stored in plaintext: `secret_enc` holds base64(nonce || AES-256-GCM
-- ciphertext) under the operator-provided THREAT_FORGE_ENCRYPTION_KEY.
CREATE TABLE user_mfa (
    user_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    secret_enc TEXT NOT NULL,
    confirmed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_user_mfa_org ON user_mfa (organization_id);

-- Recovery codes are stored as SHA-256 hashes only and are single-use.
CREATE TABLE user_mfa_recovery_codes (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_mfa_recovery_user ON user_mfa_recovery_codes (user_id, organization_id);

-- Short-lived second-factor challenge issued after a correct password. Only the token hash is
-- stored, matching the session-token handling.
CREATE TABLE mfa_challenges (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_mfa_challenges_user ON mfa_challenges (user_id, organization_id);
