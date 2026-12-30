-- brill-brain schema v1: local SQLite memory ledger with audit log, sourced facts,
-- full supersession history, records, redactions, and FTS5 search index.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    parent_id   TEXT REFERENCES projects(id) ON DELETE SET NULL,
    status      TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'parked', 'done', 'archived')),
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sources (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL
                CHECK (kind IN ('user', 'agent', 'session', 'file', 'web')),
    author      TEXT NOT NULL,
    title       TEXT NOT NULL,
    content     TEXT NOT NULL,
    location    TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    redacted_at TEXT
);

CREATE TABLE IF NOT EXISTS facts (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    unit        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'current'
                CHECK (status IN ('current', 'forgotten')),
    confidence  TEXT NOT NULL DEFAULT 'agent_observed'
                CHECK (confidence IN ('user_confirmed', 'agent_observed')),
    project_id  TEXT NOT NULL DEFAULT 'general' REFERENCES projects(id),
    source_id   TEXT NOT NULL REFERENCES sources(id),
    quote       TEXT NOT NULL DEFAULT '',
    version     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fact_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fact_key    TEXT NOT NULL REFERENCES facts(key),
    version     INTEGER NOT NULL,
    old_value   TEXT NOT NULL,
    new_value   TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    source_id   TEXT NOT NULL REFERENCES sources(id),
    changed_by  TEXT NOT NULL,
    changed_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL
                CHECK (kind IN ('note', 'preference', 'decision', 'checkpoint', 'action')),
    title       TEXT NOT NULL,
    body        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'open', 'waiting', 'done', 'parked', 'forgotten')),
    confidence  TEXT NOT NULL DEFAULT 'agent_observed'
                CHECK (confidence IN ('user_confirmed', 'agent_observed')),
    project_id  TEXT NOT NULL DEFAULT 'general' REFERENCES projects(id),
    source_id   TEXT NOT NULL REFERENCES sources(id),
    next_step   TEXT NOT NULL DEFAULT '',
    due_date    TEXT NOT NULL DEFAULT '',
    owner       TEXT NOT NULL DEFAULT '',
    version     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS record_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id   TEXT NOT NULL REFERENCES records(id),
    version     INTEGER NOT NULL,
    old_title   TEXT NOT NULL,
    old_body    TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    source_id   TEXT NOT NULL REFERENCES sources(id),
    changed_by  TEXT NOT NULL,
    changed_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS redactions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type  TEXT NOT NULL CHECK (target_type IN ('fact', 'record', 'source', 'session')),
    target_id    TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    redacted_by  TEXT NOT NULL,
    redacted_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS write_log (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    change_id      TEXT NOT NULL UNIQUE,
    agent          TEXT NOT NULL,
    intent         TEXT NOT NULL,
    op             TEXT NOT NULL,
    target_type    TEXT NOT NULL,
    target_id      TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    receipt_json   TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_facts_project ON facts(project_id, status);
CREATE INDEX IF NOT EXISTS idx_facts_status ON facts(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_fact_history_key ON fact_history(fact_key, version DESC);
CREATE INDEX IF NOT EXISTS idx_records_project ON records(project_id, kind, status);
CREATE INDEX IF NOT EXISTS idx_records_status ON records(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_record_history_rec ON record_history(record_id, version DESC);
CREATE INDEX IF NOT EXISTS idx_redactions_target ON redactions(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_write_log_target ON write_log(target_type, target_id, seq DESC);

-- Unified FTS5 index across active facts, records, projects, and sources.
-- Forgotten/redacted rows are actively removed by the ledger and never indexed.
CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    entity UNINDEXED,
    ref_id UNINDEXED,
    project_id UNINDEXED,
    kind UNINDEXED,
    title,
    body,
    tokenize = 'unicode61'
);

CREATE TABLE IF NOT EXISTS maintenance_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

PRAGMA user_version = 1;
