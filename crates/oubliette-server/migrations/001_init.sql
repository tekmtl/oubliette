PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY NOT NULL,
    email TEXT UNIQUE NOT NULL,
    security_mode TEXT NOT NULL CHECK (security_mode IN ('e2ee', 'server_managed')),
    kdf_salt_hex TEXT NOT NULL,
    auth_hash TEXT NOT NULL,
    -- For server_managed mode: user DEK encrypted by SERVER_MASTER_KEY (NULL in e2ee mode)
    wrapped_dek_b64 TEXT,
    wrapped_dek_nonce_b64 TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_items (
    id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_type TEXT NOT NULL CHECK (item_type IN ('password', 'totp', 'passkey', 'note')),
    ciphertext_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, id)
);

CREATE INDEX IF NOT EXISTS idx_vault_items_user_updated
    ON vault_items (user_id, updated_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT,
    action TEXT NOT NULL,
    ip_addr TEXT,
    created_at TEXT NOT NULL
);
