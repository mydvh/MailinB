CREATE TABLE projects (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    slug              TEXT    NOT NULL UNIQUE,
    name              TEXT    NOT NULL,
    web_username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    web_password_hash TEXT    NOT NULL,
    disabled          INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
);

CREATE TABLE smtp_credentials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    label         TEXT    NOT NULL DEFAULT '',
    revoked       INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX idx_smtp_credentials_project ON smtp_credentials(project_id);

CREATE TABLE messages (
    id                 TEXT    PRIMARY KEY,
    project_id         INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    smtp_credential_id INTEGER REFERENCES smtp_credentials(id) ON DELETE SET NULL,
    message_id         TEXT    NOT NULL DEFAULT '',
    envelope_from      TEXT    NOT NULL DEFAULT '',
    from_header        TEXT    NOT NULL DEFAULT '',
    to_header          TEXT    NOT NULL DEFAULT '',
    cc_header          TEXT    NOT NULL DEFAULT '',
    subject            TEXT    NOT NULL DEFAULT '',
    snippet            TEXT    NOT NULL DEFAULT '',
    size               INTEGER NOT NULL,
    attachments        INTEGER NOT NULL DEFAULT 0,
    is_read            INTEGER NOT NULL DEFAULT 0,
    blob_path          TEXT    NOT NULL,
    remote_addr        TEXT    NOT NULL DEFAULT '',
    received_at        INTEGER NOT NULL
);
CREATE INDEX idx_messages_project_received ON messages(project_id, received_at DESC);
CREATE INDEX idx_messages_received ON messages(received_at);

-- One row per envelope recipient. A mailbox is a distinct address within a project.
CREATE TABLE message_recipients (
    message_id TEXT    NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    project_id INTEGER NOT NULL,
    address    TEXT    NOT NULL,
    PRIMARY KEY (message_id, address)
);
CREATE INDEX idx_message_recipients_project_address ON message_recipients(project_id, address);

CREATE TABLE sessions (
    token_hash TEXT    PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    csrf_token TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_sessions_project ON sessions(project_id);
