"""SQLite storage, secret scrubbing (messages AND titles/metadata), FTS5 search,
and ledger-synced tombstoning for past sessions.
"""
from __future__ import annotations

import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from brill_brain import wording
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    ADAPTER_VERSION,
    SessionDescriptor,
    SessionRoots,
    discover_sources,
    load_messages,
    single_line,
)
from brill_brain.store import SESSIONS_FILENAME, connect_ro as connect_ledger_ro, utc_now

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{24,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b"),
)

_SESSIONS_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
    id                TEXT PRIMARY KEY,
    harness           TEXT NOT NULL,
    session_id        TEXT NOT NULL,
    native_session_id TEXT NOT NULL DEFAULT '',
    source_path       TEXT NOT NULL,
    fingerprint       TEXT NOT NULL,
    title             TEXT NOT NULL,
    cwd               TEXT NOT NULL DEFAULT '',
    started_at        REAL NOT NULL DEFAULT 0,
    updated_at        REAL NOT NULL DEFAULT 0,
    message_count     INTEGER NOT NULL DEFAULT 0,
    adapter_version   INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_fk TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    msg_key    TEXT NOT NULL,
    role       TEXT NOT NULL,
    content    TEXT NOT NULL,
    timestamp  REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS forgotten_sessions (
    id           TEXT PRIMARY KEY,
    forgotten_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_fk, seq);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    session_fk UNINDEXED,
    seq UNINDEXED,
    role UNINDEXED,
    content,
    tokenize = 'unicode61'
);

PRAGMA user_version = 2;
"""


def contains_secret(text: str) -> bool:
    return any(pat.search(text) for pat in _SECRET_PATTERNS)


def sessions_db_path(instance_dir: str | Path) -> Path:
    return Path(instance_dir).expanduser().resolve() / SESSIONS_FILENAME


def _connect_rw(instance_dir: str | Path) -> sqlite3.Connection:
    path = sessions_db_path(instance_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=5.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 5000")
    con.execute("PRAGMA journal_mode = WAL")
    con.executescript(_SESSIONS_SCHEMA)
    # Upgrade v1 databases cleanly if adapter_version column was absent
    cols = {r[1] for r in con.execute("PRAGMA table_info(sessions)").fetchall()}
    if "adapter_version" not in cols:
        con.execute("ALTER TABLE sessions ADD COLUMN adapter_version INTEGER NOT NULL DEFAULT 1")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return con


def _connect_ro(instance_dir: str | Path) -> sqlite3.Connection | None:
    path = sessions_db_path(instance_dir)
    if not path.is_file():
        return None
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 5000")
    con.execute("PRAGMA query_only = ON")
    return con


def _ledger_forgotten_sessions(instance_dir: str | Path) -> set[str]:
    """Read durable session tombstones from brain.sqlite3 so restored backups never re-import forgotten chats."""
    try:
        lcon = connect_ledger_ro(instance_dir)
    except Exception:
        return set()
    try:
        rows = lcon.execute("SELECT target_id FROM redactions WHERE target_type = 'session'").fetchall()
        return {r["target_id"] for r in rows}
    except sqlite3.Error:
        return set()
    finally:
        lcon.close()


def session_exists(instance_dir: str | Path, session_id: str) -> bool:
    sid = session_id.split("#", 1)[0].strip()
    con = _connect_ro(instance_dir)
    if con is None:
        return False
    try:
        row = con.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone()
        return row is not None
    finally:
        con.close()


def _roots_from_config(instance_dir: str | Path) -> SessionRoots:
    cfg = load_config(instance_dir)
    ov = {
        "claude_root": cfg.sessions.claude_root,
        "codex_root": cfg.sessions.codex_root,
        "grok_root": cfg.sessions.grok_root,
        "hermes_db": cfg.sessions.hermes_db,
        "antigravity_root": cfg.sessions.antigravity_root,
    }
    return SessionRoots.default(
        antigravity_profiles=cfg.sessions.antigravity_profiles,
        overrides={k: v for k, v in ov.items() if v},
    )


def _safe_title(desc: SessionDescriptor, kept_messages: list) -> str:
    """Derive a clean, secret-free session title strictly from retained dialogue or safe metadata."""
    # Prefer the raw adapter title ONLY if it contains no secret and no T3 wrapper tag and matches retained dialogue
    if (
        desc.title
        and not contains_secret(desc.title)
        and "<t3_code_instructions>" not in desc.title.lower()
        and any(m.role == "user" for m in kept_messages)
    ):
        # For Grok/Hermes explicit generated titles, keep if secret-free; for transcript-derived titles, derive from retained user turn!
        if desc.harness in ("grok", "hermes") and desc.title != desc.session_id:
            return single_line(desc.title)
    for m in kept_messages:
        if m.role == "user" and not contains_secret(m.content):
            return single_line(m.content)
    for m in kept_messages:
        if not contains_secret(m.content):
            return single_line(m.content)
    return f"{desc.harness} session"


def sync_sessions(
    instance_dir: str | Path,
    *,
    roots: SessionRoots | None = None,
    force: bool = False,
) -> dict:
    """Incrementally index local harness sessions with per-session caching, secret scrubbing, and atomic tombstone checks."""
    cfg = load_config(instance_dir)
    if not cfg.sessions.record and not force:
        return {"status": "disabled", "sessions_indexed": 0, "messages_indexed": 0, "skipped_secrets": 0}

    use_roots = roots or _roots_from_config(instance_dir)
    con = _connect_rw(instance_dir)
    try:
        # Mirror any durable tombstones from brain.sqlite3 (survives backup restore!)
        ledger_fgt = _ledger_forgotten_sessions(instance_dir)
        if ledger_fgt:
            now = utc_now()
            for fsid in ledger_fgt:
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (fsid, now))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (fsid,))
            con.commit()

        # Key cache by full_id (per-session!) AND by source_path for single-session transcript files.
        known_by_id: dict[str, SessionDescriptor] = {}
        known_by_path: dict[str, SessionDescriptor] = {}
        for row in con.execute("SELECT * FROM sessions").fetchall():
            d = SessionDescriptor(
                harness=row["harness"],
                session_id=row["session_id"],
                source_path=row["source_path"],
                fingerprint=row["fingerprint"],
                title=row["title"],
                cwd=row["cwd"],
                started_at=float(row["started_at"]),
                updated_at=float(row["updated_at"]),
                native_session_id=row["native_session_id"],
                adapter_version=int(row["adapter_version"]),
            )
            known_by_id[row["id"]] = d
            if row["harness"] != "hermes":
                known_by_path[row["source_path"]] = d

        descriptors, errors = discover_sources(use_roots, known=known_by_path)

        indexed_sessions = 0
        indexed_messages = 0
        skipped_secrets = 0

        for desc in descriptors:
            full_id = f"{desc.harness}:{desc.session_id}"
            prev = known_by_id.get(full_id)
            if (
                prev is not None
                and prev.fingerprint == desc.fingerprint
                and prev.adapter_version >= ADAPTER_VERSION
                and "<t3_code_instructions>" not in (prev.title or "").lower()
                and not contains_secret(prev.title or "")
            ):
                continue

            raw_msgs = load_messages(desc)
            kept = []
            for m in raw_msgs:
                if contains_secret(m.content):
                    skipped_secrets += 1
                    continue
                kept.append(m)

            safe_title = _safe_title(desc, kept)
            safe_cwd = "" if contains_secret(desc.cwd or "") else (desc.cwd or "")

            # Atomic re-check of tombstones inside BEGIN IMMEDIATE so an interleaved `forget` NEVER loses!
            con.execute("BEGIN IMMEDIATE")
            is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
            if not is_fgt and full_id in _ledger_forgotten_sessions(instance_dir):
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
                is_fgt = True
            if is_fgt:
                con.commit()
                continue

            con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
            con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
            con.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    id, harness, session_id, native_session_id, source_path, fingerprint,
                    title, cwd, started_at, updated_at, message_count, adapter_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    full_id, desc.harness, desc.session_id, desc.native_session_id,
                    desc.source_path, desc.fingerprint, safe_title, safe_cwd,
                    desc.started_at, desc.updated_at, len(kept), ADAPTER_VERSION,
                ),
            )
            for idx, m in enumerate(kept, start=1):
                con.execute(
                    "INSERT INTO messages (session_fk, seq, msg_key, role, content, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                    (full_id, idx, m.message_key, m.role, m.content, m.timestamp),
                )
                con.execute(
                    "INSERT INTO messages_fts (session_fk, seq, role, content) VALUES (?, ?, ?, ?)",
                    (full_id, idx, m.role, m.content),
                )
            con.commit()
            indexed_sessions += 1
            indexed_messages += len(kept)

        totals = sessions_status(instance_dir)
    finally:
        con.close()

    return {
        "status": "synced",
        "sessions_indexed": indexed_sessions,
        "messages_indexed": indexed_messages,
        "skipped_secrets": skipped_secrets,
        "totals": totals,
        "root_errors": errors,
    }


def sessions_status(instance_dir: str | Path) -> dict:
    con = _connect_ro(instance_dir)
    if con is None:
        return {"sessions": 0, "messages": 0, "forgotten": len(_ledger_forgotten_sessions(instance_dir)), "by_harness": {}}
    try:
        sess_n = int(con.execute("SELECT count(*) FROM sessions").fetchone()[0])
        msg_n = int(con.execute("SELECT count(*) FROM messages").fetchone()[0])
        fgt_n = int(con.execute("SELECT count(*) FROM forgotten_sessions").fetchone()[0])
        by_h = {
            r["harness"]: int(r["n"])
            for r in con.execute("SELECT harness, count(*) AS n FROM sessions GROUP BY harness").fetchall()
        }
    finally:
        con.close()
    return {"sessions": sess_n, "messages": msg_n, "forgotten": fgt_n, "by_harness": by_h}


def search_sessions(instance_dir: str | Path, query: str, *, limit: int = 5) -> list[dict]:
    con = _connect_ro(instance_dir)
    if con is None:
        return []
    groups = wording.query_groups(query, max_groups=6)
    if not groups:
        raw = [w for w in wording.words(query) if len(w) >= 2][:6]
        groups = [((w,), ()) for w in raw]
    if not groups:
        con.close()
        return []

    def _expr(req_all: bool) -> str:
        clauses = []
        for lit, syns in groups:
            terms = [f'"{t.replace(chr(34), "")}"' for t in (*lit[:4], *syns[:3]) if t]
            if terms:
                clauses.append("(" + " OR ".join(terms) + ")" if len(terms) > 1 else terms[0])
        return (" AND " if req_all else " OR ").join(clauses)

    grouped: dict[str, dict] = {}
    suppressed = _ledger_forgotten_sessions(instance_dir)
    try:
        passes = [True] + ([False] if len(groups) > 1 else [])
        for req_all in passes:
            if len(grouped) >= limit:
                break
            expr = _expr(req_all)
            if not expr:
                continue
            try:
                rows = con.execute(
                    """
                    SELECT m.session_fk, m.seq, m.role,
                           snippet(messages_fts, 3, '[', ']', '...', 28) AS text,
                           bm25(messages_fts) AS rank,
                           s.title, s.harness, s.updated_at
                    FROM messages_fts m
                    JOIN sessions s ON s.id = m.session_fk
                    WHERE messages_fts MATCH ?
                    ORDER BY rank LIMIT ?
                    """,
                    (expr, limit * 4),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
            for r in rows:
                sid = r["session_fk"]
                if sid in suppressed:
                    continue
                entry = grouped.get(sid)
                if entry is None:
                    if len(grouped) >= limit:
                        continue
                    dt = datetime.fromtimestamp(float(r["updated_at"] or 0), tz=timezone.utc).strftime("%Y-%m-%d")
                    entry = {
                        "id": f"{sid}#{r['seq']}",
                        "session_id": sid,
                        "harness": r["harness"],
                        "title": r["title"],
                        "date": dt,
                        "excerpts": [],
                    }
                    grouped[sid] = entry
                if len(entry["excerpts"]) < 3:
                    entry["excerpts"].append({"n": int(r["seq"]), "role": r["role"], "text": r["text"]})
    finally:
        con.close()
    return list(grouped.values())


def get_session(instance_dir: str | Path, session_id: str, *, max_messages: int = 100) -> dict:
    sid = session_id.split("#", 1)[0].strip()
    if sid in _ledger_forgotten_sessions(instance_dir):
        return {"entity": "session", "found": False, "item": None}
    con = _connect_ro(instance_dir)
    if con is None:
        return {"entity": "session", "found": False, "item": None}
    try:
        sess = con.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
        if sess is None:
            return {"entity": "session", "found": False, "item": None}
        msgs = con.execute(
            "SELECT seq, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq LIMIT ?",
            (sid, max_messages),
        ).fetchall()
    finally:
        con.close()
    return {
        "entity": "session",
        "found": True,
        "item": {**dict(sess), "messages": [dict(m) for m in msgs]},
    }


def forget_session(instance_dir: str | Path, session_id: str) -> dict:
    """Remove a session and tombstone it in sessions.sqlite3 (called after ledger tombstone commits)."""
    sid = session_id.split("#", 1)[0].strip()
    con = _connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        con.execute(
            "INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)",
            (sid, utc_now()),
        )
        con.commit()
    finally:
        con.close()
    return {"status": "forgotten", "id": sid}


def sessions_query(instance_dir: str | Path, sql: str, *, limit: int = 50) -> dict:
    q = str(sql or "").strip()
    if not q or not re.match(r"^(?:SELECT|WITH)\b", q, re.IGNORECASE) or ";" in q.rstrip(";"):
        raise ValueError("sessions_query allows a single read-only SELECT or WITH statement")
    con = _connect_ro(instance_dir)
    if con is None:
        return {"rows": [], "count": 0}
    suppressed = _ledger_forgotten_sessions(instance_dir)
    try:
        rows = [dict(r) for r in con.execute(q.rstrip(";")).fetchmany(max(1, min(int(limit), 200)))]
    finally:
        con.close()
    if suppressed:
        rows = [
            r for r in rows
            if r.get("id") not in suppressed and r.get("session_fk") not in suppressed
        ]
    return {"rows": rows, "count": len(rows)}
