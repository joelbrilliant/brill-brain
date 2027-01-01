"""SQLite storage, secret scrubbing (messages AND titles/metadata), FTS5 search,
and ledger-synced tombstoning for past sessions.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from brill_brain import wording
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    ADAPTER_VERSION,
    DIALOGUE_ROLES,
    MAX_LINE_BYTES,
    SECRET_PATTERNS as _SECRET_PATTERNS,
    UNSAFE_CWD_SENTINEL,
    RawMessage,
    SessionDescriptor,
    SessionRoots,
    _primary_cwd,
    _record_cwd,
    clean_message_content,
    contains_secret,
    discover_sources,
    load_messages,
    parse_timestamp,
    safe_title_line,
    single_line,
)
from brill_brain.store import (
    SESSIONS_FILENAME,
    StoreError,
    complete_pending_physical_scrub,
    connect_ro as connect_ledger_ro,
    has_pending_physical_scrub,
    mark_pending_physical_scrub_in_tx,
    utc_now,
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
    cwds_json         TEXT NOT NULL DEFAULT '[]',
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

CREATE TABLE IF NOT EXISTS maintenance_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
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


def sessions_db_path(instance_dir: str | Path) -> Path:
    return Path(instance_dir).expanduser().resolve() / SESSIONS_FILENAME


def _connect_rw(instance_dir: str | Path, *, timeout: float = 5.0) -> sqlite3.Connection:
    path = sessions_db_path(instance_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=timeout)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA secure_delete = ON")
    con.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
    con.execute("PRAGMA journal_mode = WAL")
    con.executescript(_SESSIONS_SCHEMA)
    # Upgrade v1/v2 databases cleanly if adapter_version or cwds_json columns were absent
    cols = {r[1] for r in con.execute("PRAGMA table_info(sessions)").fetchall()}
    if "adapter_version" not in cols:
        con.execute("ALTER TABLE sessions ADD COLUMN adapter_version INTEGER NOT NULL DEFAULT 1")
    if "cwds_json" not in cols:
        con.execute("ALTER TABLE sessions ADD COLUMN cwds_json TEXT NOT NULL DEFAULT '[]'")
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
    """Read durable session tombstones from brain.sqlite3.

    B1: Fails closed if brain.sqlite3 cannot be opened or queried so forgotten sessions can
    NEVER become readable or re-imported when the ledger is unreadable or corrupt.
    """
    try:
        lcon = connect_ledger_ro(instance_dir)
    except Exception as exc:
        raise StoreError(f"cannot verify session tombstones in brain.sqlite3: {exc}") from exc
    try:
        rows = lcon.execute("SELECT target_id FROM redactions WHERE target_type = 'session'").fetchall()
        return {r["target_id"] for r in rows}
    except sqlite3.Error as exc:
        raise StoreError(f"cannot read session tombstones from brain.sqlite3: {exc}") from exc
    finally:
        lcon.close()


def _scrub_sessions_fts_and_vacuum(con: sqlite3.Connection, *, rebuild_fts: bool = True) -> tuple[bool, str]:
    """Physically purge deleted tokens from FTS5 shadow tables (`messages_fts_data`) and WAL/DB pages.

    H1/H4 (crash-safe & CAS-guarded): Persists a unique `pending_physical_scrub` generation INSIDE the commit
    transaction BEFORE compaction, then clears ONLY that exact generation after verified VACUUM + checkpoint.
    """
    gen: str | None = None
    if rebuild_fts:
        gen = mark_pending_physical_scrub_in_tx(con, "pending session physical scrub")
        con.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")
        con.commit()
    elif con.in_transaction:
        con.commit()
    return complete_pending_physical_scrub(con, expected_gen=gen)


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


def _normalize_cwd_path(raw: str | None) -> Path | None:
    s = str(raw or "").strip()
    if not s:
        return None
    if s.lower().startswith("file://"):
        parsed = urlparse(s)
        s = unquote(parsed.path or "")
        if not s:
            return None
    try:
        return Path(s).expanduser().resolve()
    except OSError:
        return None


def _path_under_prefix(candidate: Path, prefix: Path) -> bool:
    if candidate == prefix or prefix in candidate.parents:
        return True
    c_low = str(candidate).lower().rstrip("/")
    p_low = str(prefix).lower().rstrip("/")
    return c_low == p_low or c_low.startswith(p_low + "/")


def _extract_cwds(cwd: str | None, cwds: tuple[str, ...] | list[str] = ()) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in (cwd, *cwds):
        s = str(raw or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return tuple(out)


def _decode_cwds_json(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    try:
        loaded = json.loads(raw)
        if isinstance(loaded, list):
            return tuple(str(x).strip() for x in loaded if isinstance(x, str) and x.strip())
    except ValueError:
        pass
    return ()


def _cwd_allowed(
    cwd_or_cwds: str | tuple[str, ...] | list[str] | None,
    *,
    include_prefixes: tuple[Path, ...],
    exclude_prefixes: tuple[Path, ...],
) -> bool:
    if not include_prefixes and not exclude_prefixes:
        return True
    if isinstance(cwd_or_cwds, str) or cwd_or_cwds is None:
        raw_list: tuple[str, ...] = (cwd_or_cwds,) if cwd_or_cwds else ()
    else:
        raw_list = tuple(cwd_or_cwds)
    if not raw_list:
        # Fail closed whenever workspace boundaries are configured and the session has no recorded cwd.
        return False
    paths: list[Path] = []
    for raw in raw_list:
        if raw == UNSAFE_CWD_SENTINEL:
            # A secret-shaped cwd could not be retained safely -> fail closed under workspace boundaries!
            return False
        cand = _normalize_cwd_path(raw)
        if cand is None:
            return False
        paths.append(cand)
    if exclude_prefixes and any(
        _path_under_prefix(cand, pref) for cand in paths for pref in exclude_prefixes
    ):
        return False
    if include_prefixes and any(
        not any(_path_under_prefix(cand, pref) for pref in include_prefixes) for cand in paths
    ):
        return False
    return True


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
        physical_scrub_ok = True
        physical_scrub_warning = ""
        purged_any = False
        if ledger_fgt:
            now = utc_now()
            for fsid in ledger_fgt:
                had_rows = (
                    con.execute("SELECT 1 FROM sessions WHERE id = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages_fts WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                )
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (fsid, now))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (fsid,))
                if had_rows:
                    purged_any = True
            if purged_any:
                physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
                if not physical_scrub_ok:
                    physical_scrub_warning = detail
            else:
                con.commit()
        if not purged_any and has_pending_physical_scrub(con) is not None:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        # Enforce configured workspace CWD boundaries: retroactively purge any pre-existing excluded sessions!
        include_prefixes = tuple(
            p for p in (_normalize_cwd_path(x) for x in cfg.sessions.include_cwd_prefixes) if p is not None
        )
        exclude_prefixes = tuple(
            p for p in (_normalize_cwd_path(x) for x in cfg.sessions.exclude_cwd_prefixes) if p is not None
        )
        purged_excluded = 0
        if include_prefixes or exclude_prefixes:
            violating: list[str] = []
            for r in con.execute("SELECT id, cwd, cwds_json, adapter_version, source_path FROM sessions").fetchall():
                cwds_all = _extract_cwds(r["cwd"], _decode_cwds_json(r["cwds_json"]))
                if not _cwd_allowed(cwds_all, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes):
                    violating.append(str(r["id"]))
                elif int(r["adapter_version"] or 0) < 5:
                    # Legacy pre-v5 rows only captured the first cwd; if the source transcript is gone,
                    # we cannot verify later cwds -> fail closed and purge.
                    sp = str(r["source_path"] or "")
                    if not sp or not Path(sp).is_file():
                        violating.append(str(r["id"]))
            if violating:
                con.execute("BEGIN IMMEDIATE")
                for sid in violating:
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
                    con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
                    con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
                purged_excluded = len(violating)
                mark_pending_physical_scrub_in_tx(con, f"purged {purged_excluded} excluded session(s)")
                con.commit()
                physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
                if not physical_scrub_ok:
                    physical_scrub_warning = detail

        # Key cache by full_id (per-session!) AND by source_path for single-session transcript files.
        known_by_id: dict[str, SessionDescriptor] = {}
        known_by_path: dict[str, SessionDescriptor] = {}
        for row in con.execute("SELECT * FROM sessions").fetchall():
            row_cwds = _extract_cwds(row["cwd"], _decode_cwds_json(row["cwds_json"]))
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
                cwds=row_cwds,
            )
            known_by_id[row["id"]] = d
            if row["harness"] != "hermes":
                known_by_path[row["source_path"]] = d

        descriptors, errors = discover_sources(use_roots, known=known_by_path)

        indexed_sessions = 0
        indexed_messages = 0
        skipped_secrets = 0
        skipped_excluded = 0
        purged_during_loop = False

        for desc in descriptors:
            full_id = f"{desc.harness}:{desc.session_id}"
            desc_cwds = _extract_cwds(desc.cwd, desc.cwds)
            if not _cwd_allowed(desc_cwds, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes):
                skipped_excluded += 1
                if full_id in known_by_id:
                    con.execute("BEGIN IMMEDIATE")
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                    purged_excluded += 1
                    purged_during_loop = True
                    mark_pending_physical_scrub_in_tx(con, f"purged newly excluded session {full_id}")
                    con.commit()
                    known_by_id.pop(full_id, None)
                continue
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
            safe_cwd = "" if (desc.cwd == UNSAFE_CWD_SENTINEL or contains_secret(desc.cwd or "")) else (desc.cwd or "")
            safe_cwds = [
                UNSAFE_CWD_SENTINEL if (c == UNSAFE_CWD_SENTINEL or contains_secret(c)) else c
                for c in desc_cwds
            ]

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
                    title, cwd, cwds_json, started_at, updated_at, message_count, adapter_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    full_id, desc.harness, desc.session_id, desc.native_session_id,
                    desc.source_path, desc.fingerprint, safe_title, safe_cwd,
                    json.dumps(safe_cwds),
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

        if purged_during_loop or has_pending_physical_scrub(con) is not None:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        totals = sessions_status(instance_dir)
    finally:
        con.close()
    if purged_any or purged_excluded or purged_during_loop or indexed_sessions:
        _invalidate_session_semantic_cache(instance_dir)

    return {
        "status": "synced",
        "sessions_indexed": indexed_sessions,
        "messages_indexed": indexed_messages,
        "skipped_secrets": skipped_secrets,
        "skipped_excluded": skipped_excluded,
        "purged_excluded": purged_excluded,
        "physical_scrub_complete": physical_scrub_ok,
        **({"physical_scrub_warning": physical_scrub_warning} if physical_scrub_warning else {}),
        "totals": totals,
        "root_errors": errors,
    }


_HARNESS_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _validate_harness_slug(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if not _HARNESS_SLUG_RE.fullmatch(s):
        raise ValueError(f"invalid harness slug {raw!r}; expected lowercase [a-z0-9][a-z0-9_-]{{0,31}}")
    return s


def _validate_session_id(raw: str) -> str:
    s = str(raw or "").strip()
    if not s or len(s) > 200 or "#" in s or _CONTROL_CHAR_RE.search(s):
        raise ValueError(f"invalid session_id {raw!r}")
    if contains_secret(s):
        raise ValueError("session_id appears to contain a secret and was rejected")
    return s


def _parse_jsonl_import_sessions(
    jsonl_path: Path,
    *,
    default_harness: str,
    default_cwd: str | None,
    default_session_id: str | None,
) -> list[dict]:
    """Parse generic session-per-line or message-per-line JSONL into normalized session payloads."""
    if not jsonl_path.is_file():
        raise FileNotFoundError(f"import file not found: {jsonl_path}")

    order: list[tuple[str, str]] = []
    buckets: dict[tuple[str, str], dict] = {}
    fallback_sid = default_session_id or jsonl_path.stem or "imported-session"

    def _ensure_bucket(harness: str, sid: str) -> dict:
        key = (harness, sid)
        if key not in buckets:
            order.append(key)
            buckets[key] = {
                "harness": harness,
                "session_id": sid,
                "title": "",
                "observed_cwds": [],
                "seen_cwds": set(),
                "started_at": 0.0,
                "updated_at": 0.0,
                "messages": [],
            }
        return buckets[key]

    def _ingest_cwds(bucket: dict, row: dict) -> None:
        raw_c = row.get("cwd")
        if raw_c:
            _record_cwd(raw_c, bucket["observed_cwds"], bucket["seen_cwds"])
        raw_list = row.get("cwds")
        if isinstance(raw_list, list):
            for item in raw_list:
                if item:
                    _record_cwd(item, bucket["observed_cwds"], bucket["seen_cwds"])

    with jsonl_path.open("rb") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if len(raw_line) > MAX_LINE_BYTES:
                raise ValueError(f"line {line_no} exceeds maximum size of {MAX_LINE_BYTES} bytes")
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                row = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError(f"invalid JSON on line {line_no}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"line {line_no} must be a JSON object")

            harness = _validate_harness_slug(row.get("harness") or default_harness)
            sid = _validate_session_id(row.get("session_id") or row.get("id") or fallback_sid)
            bucket = _ensure_bucket(harness, sid)
            _ingest_cwds(bucket, row)

            raw_title = row.get("title")
            if isinstance(raw_title, str) and raw_title.strip() and not bucket["title"]:
                bucket["title"] = raw_title.strip()

            st = parse_timestamp(row.get("started_at"))
            ut = parse_timestamp(row.get("updated_at"))
            if st and (not bucket["started_at"] or st < bucket["started_at"]):
                bucket["started_at"] = st
            if ut and ut > bucket["updated_at"]:
                bucket["updated_at"] = ut

            if isinstance(row.get("messages"), list):
                for idx, m in enumerate(row["messages"], start=1):
                    if not isinstance(m, dict):
                        raise ValueError(f"line {line_no} message #{idx} must be a JSON object")
                    role = str(m.get("role") or "").strip().lower()
                    if role not in DIALOGUE_ROLES:
                        continue
                    content = m.get("content")
                    if not isinstance(content, str):
                        continue
                    ts = parse_timestamp(m.get("timestamp") or m.get("created_at") or m.get("date"))
                    mkey = str(m.get("msg_key") or m.get("id") or f"{line_no}:{idx}")
                    bucket["messages"].append((mkey, role, content, ts))
            elif "role" in row and "content" in row:
                role = str(row.get("role") or "").strip().lower()
                if role in DIALOGUE_ROLES and isinstance(row.get("content"), str):
                    ts = parse_timestamp(row.get("timestamp") or row.get("created_at") or row.get("date"))
                    mkey = str(row.get("msg_key") or row.get("id") or str(line_no))
                    bucket["messages"].append((mkey, role, row["content"], ts))
            else:
                raise ValueError(
                    f"line {line_no} must contain either 'messages' (session-per-line) or 'role'+'content' (message-per-line)"
                )

    out: list[dict] = []
    for key in order:
        b = buckets[key]
        if default_cwd and not b["observed_cwds"]:
            _record_cwd(default_cwd, b["observed_cwds"], b["seen_cwds"])
        out.append(b)
    return out


def import_sessions_jsonl(
    instance_dir: str | Path,
    jsonl_path: str | Path,
    *,
    fmt: str = "jsonl",
    default_harness: str = "import",
    default_cwd: str | None = None,
    default_session_id: str | None = None,
) -> dict:
    """Public generic transcript importer with full workspace isolation, secret scrubbing, tombstones, and idempotency."""
    if str(fmt or "").strip().lower() != "jsonl":
        raise ValueError(f"unsupported import format {fmt!r}; supported formats: 'jsonl'")
    harness_default = _validate_harness_slug(default_harness)
    if default_session_id is not None:
        default_session_id = _validate_session_id(default_session_id)

    cfg = load_config(instance_dir)
    include_prefixes = tuple(
        p for p in (_normalize_cwd_path(x) for x in cfg.sessions.include_cwd_prefixes) if p is not None
    )
    exclude_prefixes = tuple(
        p for p in (_normalize_cwd_path(x) for x in cfg.sessions.exclude_cwd_prefixes) if p is not None
    )

    path_obj = Path(jsonl_path).expanduser().resolve()
    parsed_sessions = _parse_jsonl_import_sessions(
        path_obj,
        default_harness=harness_default,
        default_cwd=default_cwd,
        default_session_id=default_session_id,
    )
    source_tag = f"import:{path_obj.name}"

    con = _connect_rw(instance_dir)
    try:
        # Mirror durable session tombstones from brain.sqlite3 first (fails closed if unreadable).
        ledger_fgt = _ledger_forgotten_sessions(instance_dir)
        physical_scrub_ok = True
        physical_scrub_warning = ""
        purged_any = False
        if ledger_fgt:
            now = utc_now()
            for fsid in ledger_fgt:
                had_rows = (
                    con.execute("SELECT 1 FROM sessions WHERE id = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages_fts WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                )
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (fsid, now))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (fsid,))
                if had_rows:
                    purged_any = True
            if purged_any:
                physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
                if not physical_scrub_ok:
                    physical_scrub_warning = detail
            else:
                con.commit()

        existing: dict[str, tuple[str, int]] = {
            str(r["id"]): (str(r["fingerprint"]), int(r["adapter_version"]))
            for r in con.execute("SELECT id, fingerprint, adapter_version FROM sessions").fetchall()
        }

        sessions_imported = 0
        sessions_unchanged = 0
        messages_imported = 0
        skipped_secrets = 0
        skipped_excluded = 0
        skipped_forgotten = 0
        skipped_empty = 0
        purged_excluded = 0
        purged_during_loop = False
        imported_ids: list[str] = []

        for b in parsed_sessions:
            harness = b["harness"]
            sid = b["session_id"]
            full_id = f"{harness}:{sid}"
            observed_cwds = tuple(b["observed_cwds"])

            if not _cwd_allowed(observed_cwds, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes):
                skipped_excluded += 1
                if full_id in existing:
                    con.execute("BEGIN IMMEDIATE")
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                    purged_excluded += 1
                    purged_during_loop = True
                    mark_pending_physical_scrub_in_tx(con, f"purged newly excluded imported session {full_id}")
                    con.commit()
                    existing.pop(full_id, None)
                continue

            kept: list[RawMessage] = []
            started_at = float(b["started_at"] or 0.0)
            updated_at = float(b["updated_at"] or 0.0)
            for idx, (mkey, role, raw_content, ts) in enumerate(b["messages"], start=1):
                cleaned = clean_message_content(role, raw_content)
                if not cleaned:
                    continue
                if contains_secret(cleaned):
                    skipped_secrets += 1
                    continue
                eff_ts = ts or (started_at + idx / 1000.0 if started_at else float(idx))
                if eff_ts and (not started_at or (ts and ts < started_at)):
                    started_at = eff_ts
                if eff_ts > updated_at:
                    updated_at = eff_ts
                kept.append(RawMessage(mkey, role, cleaned, eff_ts))

            if not kept:
                skipped_empty += 1
                continue

            raw_title = safe_title_line(b["title"], fallback="")
            if not raw_title:
                for m in kept:
                    if m.role == "user":
                        raw_title = single_line(m.content)
                        break
            if not raw_title:
                raw_title = single_line(kept[0].content)
            safe_title = safe_title_line(raw_title, fallback=f"{harness} session")

            primary_cwd = _primary_cwd(list(observed_cwds))
            safe_cwd = "" if (primary_cwd == UNSAFE_CWD_SENTINEL or contains_secret(primary_cwd)) else primary_cwd
            safe_cwds = [
                UNSAFE_CWD_SENTINEL if (c == UNSAFE_CWD_SENTINEL or contains_secret(c)) else c
                for c in observed_cwds
            ]

            fp_payload = {
                "harness": harness,
                "session_id": sid,
                "title": safe_title,
                "cwds": safe_cwds,
                "started_at": started_at,
                "updated_at": updated_at,
                "messages": [(m.message_key, m.role, m.content, m.timestamp) for m in kept],
            }
            fp = "jsonl:" + hashlib.sha256(
                json.dumps(fp_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()[:24]

            prev = existing.get(full_id)
            if prev is not None and prev[0] == fp and prev[1] >= ADAPTER_VERSION:
                sessions_unchanged += 1
                continue

            con.execute("BEGIN IMMEDIATE")
            is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
            if not is_fgt and full_id in _ledger_forgotten_sessions(instance_dir):
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
                is_fgt = True
            if is_fgt:
                con.commit()
                skipped_forgotten += 1
                continue

            con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
            con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
            con.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    id, harness, session_id, native_session_id, source_path, fingerprint,
                    title, cwd, cwds_json, started_at, updated_at, message_count, adapter_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    full_id, harness, sid, sid, source_tag, fp, safe_title, safe_cwd,
                    json.dumps(safe_cwds), started_at, updated_at, len(kept), ADAPTER_VERSION,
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
            existing[full_id] = (fp, ADAPTER_VERSION)
            sessions_imported += 1
            messages_imported += len(kept)
            imported_ids.append(full_id)

        if purged_during_loop or has_pending_physical_scrub(con) is not None:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        totals = sessions_status(instance_dir)
    finally:
        con.close()
    if purged_any or purged_excluded or purged_during_loop or sessions_imported:
        _invalidate_session_semantic_cache(instance_dir)

    return {
        "status": "imported",
        "format": "jsonl",
        "sessions_imported": sessions_imported,
        "sessions_unchanged": sessions_unchanged,
        "messages_imported": messages_imported,
        "skipped_secrets": skipped_secrets,
        "skipped_excluded": skipped_excluded,
        "skipped_forgotten": skipped_forgotten,
        "skipped_empty": skipped_empty,
        "purged_excluded": purged_excluded,
        "imported_ids": imported_ids,
        "physical_scrub_complete": physical_scrub_ok,
        **({"physical_scrub_warning": physical_scrub_warning} if physical_scrub_warning else {}),
        "totals": totals,
    }


def sessions_status(instance_dir: str | Path, *, check_integrity: bool = False) -> dict:
    """Return fast O(1) session counts for TOC/status, with optional full PRAGMA integrity_check for doctor."""
    fgt_ledger = len(_ledger_forgotten_sessions(instance_dir))
    con = _connect_ro(instance_dir)
    if con is None:
        return {"sessions": 0, "messages": 0, "forgotten": fgt_ledger, "by_harness": {}, "integrity": "absent", "pending_physical_scrub": None}
    try:
        integ = str(con.execute("PRAGMA integrity_check").fetchone()[0]) if check_integrity else "skipped"
        sess_n = int(con.execute("SELECT count(*) FROM sessions").fetchone()[0])
        msg_n = int(con.execute("SELECT count(*) FROM messages").fetchone()[0])
        fgt_n = int(con.execute("SELECT count(*) FROM forgotten_sessions").fetchone()[0])
        by_h = {
            r["harness"]: int(r["n"])
            for r in con.execute("SELECT harness, count(*) AS n FROM sessions GROUP BY harness").fetchall()
        }
        pending_scrub = has_pending_physical_scrub(con)
    finally:
        con.close()
    return {
        "sessions": sess_n,
        "messages": msg_n,
        "forgotten": fgt_n,
        "by_harness": by_h,
        "integrity": integ,
        "pending_physical_scrub": pending_scrub,
    }


def _unpurged_forgotten_sessions(instance_dir: str | Path, con: sqlite3.Connection) -> list[str]:
    """Return any ledger-tombstoned session IDs still present anywhere in sessions.sqlite3."""
    suppressed = _ledger_forgotten_sessions(instance_dir)
    if not suppressed:
        return []
    pending: set[str] = set()
    ids = sorted(suppressed)
    marks = ",".join("?" for _ in ids)
    for sql in (
        f"SELECT id FROM sessions WHERE id IN ({marks})",
        f"SELECT DISTINCT session_fk FROM messages WHERE session_fk IN ({marks})",
        f"SELECT DISTINCT session_fk FROM messages_fts WHERE session_fk IN ({marks})",
    ):
        try:
            for row in con.execute(sql, ids).fetchall():
                pending.add(str(row[0]))
        except sqlite3.Error:
            # Fail closed if archive tables are unreadable while tombstones exist.
            return ids
    return sorted(pending)


def _match_terms_in(text: str, terms: tuple[str, ...]) -> bool:
    folded = f" {wording.phrase(text)} "
    return any(f" {p} " in folded for t in terms if (p := wording.phrase(t)))


_SESSION_DENSE_MAX_TURNS = 25000
_SESSION_RRF_K = 60.0


def _resolve_session_semantic_hook(instance_dir: str | Path, semantic_hook):
    """Return an embedder-capable semantic hook if explicitly passed or enabled in brain.toml (zero ML when disabled)."""
    if semantic_hook is not None:
        return semantic_hook if (hasattr(semantic_hook, "has_embedder") and semantic_hook.has_embedder()) else None
    cfg = load_config(instance_dir)
    if not cfg.semantic.enabled or cfg.semantic.embedder == "none":
        return None
    from brill_brain.semantic import load_semantic_hook

    hook = load_semantic_hook(cfg.semantic)
    return hook if (hook is not None and hook.has_embedder()) else None


def _invalidate_session_semantic_cache(instance_dir: str | Path) -> None:
    """Purge any cached session embeddings for this vault immediately upon forget/exclusion."""
    import sys

    mod = sys.modules.get("brill_brain.semantic")
    if mod is not None and hasattr(mod, "clear_semantic_cache"):
        vkey = f"sessions:{Path(instance_dir).expanduser().resolve()}"
        mod.clear_semantic_cache(vkey)


def _make_dense_excerpt(text: str, max_chars: int = 240) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= max_chars:
        return clean
    return clean[: max(1, max_chars - 3)].rstrip() + "..."


def search_sessions(
    instance_dir: str | Path,
    query: str,
    *,
    limit: int = 5,
    semantic_hook=None,
) -> list[dict]:
    # B1: verify ledger tombstones first (fails closed if brain.sqlite3 is inaccessible)
    suppressed = _ledger_forgotten_sessions(instance_dir)
    con = _connect_ro(instance_dir)
    if con is None:
        return []
    clean_query = str(query or "").strip()
    if not clean_query:
        con.close()
        return []
    groups = wording.query_groups(clean_query, max_groups=6)
    if not groups:
        raw = [w for w in wording.words(clean_query) if len(w) >= 2][:6]
        groups = [((w,), ()) for w in raw]
    hook = _resolve_session_semantic_hook(instance_dir, semantic_hook)
    if not groups and hook is None:
        con.close()
        return []

    def _expr(req_all: bool, *, literal_only: bool = False) -> str:
        clauses = []
        for lit, syns in groups:
            # M6: preserve full bounded forms & synonyms (do not slice away camel_split, deck, preserve, or organise!)
            pool = lit if literal_only else (*lit, *syns)
            terms = [f'"{t.replace(chr(34), "")}"' for t in pool if t]
            if terms:
                clauses.append("(" + " OR ".join(terms) + ")" if len(terms) > 1 else terms[0])
        return (" AND " if req_all else " OR ").join(clauses)

    grouped: dict[str, dict] = {}
    dense_grouped: dict[str, dict] = {}
    try:
        if groups:
            passes: list[tuple[bool, bool]] = [(True, True), (True, False)]
            if len(groups) > 1:
                passes.append((False, False))
            fetch_cap = max(limit * 8, 32)
            for req_all, lit_only in passes:
                expr = _expr(req_all, literal_only=lit_only)
                if not expr:
                    continue
                try:
                    rows = con.execute(
                        """
                        SELECT m.session_fk, m.seq, m.role, m.content AS raw_content,
                               snippet(messages_fts, 3, '[', ']', '...', 28) AS text,
                               bm25(messages_fts) AS rank,
                               s.title, s.harness, s.updated_at
                        FROM messages_fts m
                        JOIN sessions s ON s.id = m.session_fk
                        WHERE messages_fts MATCH ?
                        ORDER BY rank LIMIT ?
                        """,
                        (expr, fetch_cap),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
                for r in rows:
                    sid = r["session_fk"]
                    if sid in suppressed:
                        continue
                    combined = f"{r['title'] or ''} {r['raw_content'] or ''}"
                    lit_groups = sum(1 for lit, _syns in groups if _match_terms_in(combined, lit))
                    syn_groups = sum(
                        1
                        for lit, syns in groups
                        if not _match_terms_in(combined, lit) and _match_terms_in(combined, syns)
                    )
                    matched_groups = lit_groups + syn_groups
                    bm25_pos = max(0.0, -float(r["rank"]))
                    updated_ts = float(r["updated_at"] or 0.0)
                    score_key = (
                        1 if matched_groups >= len(groups) else 0,
                        matched_groups,
                        lit_groups,
                        bm25_pos,
                        updated_ts,
                    )
                    entry = grouped.get(sid)
                    if entry is None:
                        dt = datetime.fromtimestamp(updated_ts, tz=timezone.utc).strftime("%Y-%m-%d")
                        entry = {
                            "id": f"{sid}#{r['seq']}",
                            "session_id": sid,
                            "harness": r["harness"],
                            "title": r["title"],
                            "date": dt,
                            "excerpts": [],
                            "_score_key": score_key,
                            "_seen_seq": set(),
                        }
                        grouped[sid] = entry
                    elif score_key > entry["_score_key"]:
                        entry["_score_key"] = score_key
                        entry["id"] = f"{sid}#{r['seq']}"
                    seq_num = int(r["seq"])
                    if seq_num not in entry["_seen_seq"] and len(entry["excerpts"]) < 3:
                        entry["_seen_seq"].add(seq_num)
                        entry["excerpts"].append({"n": seq_num, "role": r["role"], "text": r["text"]})

        # Optional opt-in dense ranking (e.g. 31 MB local potion-base-8M), strictly post-tombstones!
        if hook is not None:
            meta_rows = con.execute(
                "SELECT id, harness, title, updated_at, fingerprint FROM sessions ORDER BY updated_at DESC"
            ).fetchall()
            sess_meta: dict[str, sqlite3.Row] = {}
            fp_hasher = hashlib.sha256()
            for sr in meta_rows:
                sid = str(sr["id"])
                if sid in suppressed:
                    continue
                sess_meta[sid] = sr
                fp_hasher.update(sid.encode("utf-8"))
                fp_hasher.update(b":")
                fp_hasher.update(str(sr["fingerprint"]).encode("utf-8"))
                fp_hasher.update(b"\n")

            if sess_meta:
                msg_rows = con.execute(
                    """
                    SELECT m.id, m.session_fk, m.seq, m.role, m.content
                    FROM messages m
                    JOIN sessions s ON s.id = m.session_fk
                    ORDER BY s.updated_at DESC, m.seq ASC
                    LIMIT ?
                    """,
                    (_SESSION_DENSE_MAX_TURNS,),
                ).fetchall()
                items: list[tuple[str, str]] = []
                msg_lookup: dict[str, tuple[str, int, str, str]] = {}
                max_msg_id = 0
                for mr in msg_rows:
                    sid = str(mr["session_fk"])
                    if sid not in sess_meta:
                        continue
                    mid = int(mr["id"])
                    if mid > max_msg_id:
                        max_msg_id = mid
                    key = f"{sid}#{mr['seq']}"
                    content = str(mr["content"] or "")
                    items.append((key, content))
                    msg_lookup[key] = (sid, int(mr["seq"]), str(mr["role"]), content)

                if items:
                    vkey = f"sessions:{Path(instance_dir).expanduser().resolve()}"
                    rev_tag = f"{fp_hasher.hexdigest()[:20]}:{len(items)}:{max_msg_id}"
                    dense_top_k = min(len(items), max(limit * 24, 96))
                    if hasattr(hook, "rank_candidates_scored"):
                        scored = hook.rank_candidates_scored(
                            vkey, max_msg_id, clean_query, items, dense_top_k, cache_tag=rev_tag
                        )
                    else:
                        rids = hook.rank_candidates(vkey, max_msg_id, clean_query, items, dense_top_k)
                        scored = [(cid, 1.0 / (idx + 1)) for idx, cid in enumerate(rids)]

                    for turn_key, sim in scored:
                        if isinstance(sim, bool) or not isinstance(sim, (int, float)) or not math.isfinite(float(sim)):
                            raise ValueError(f"semantic embedder returned non-finite score: {sim!r}")
                        info = msg_lookup.get(turn_key)
                        if info is None:
                            continue
                        sid, seq_num, role, content = info
                        if sid in suppressed or sid not in sess_meta:
                            continue
                        sr = sess_meta[sid]
                        updated_ts = float(sr["updated_at"] or 0.0)
                        dentry = dense_grouped.get(sid)
                        if dentry is None:
                            dt = datetime.fromtimestamp(updated_ts, tz=timezone.utc).strftime("%Y-%m-%d")
                            dentry = {
                                "id": f"{sid}#{seq_num}",
                                "session_id": sid,
                                "harness": sr["harness"],
                                "title": sr["title"],
                                "date": dt,
                                "excerpts": [],
                                "_dense_score": float(sim),
                                "_updated_ts": updated_ts,
                                "_seen_seq": set(),
                            }
                            dense_grouped[sid] = dentry
                        elif float(sim) > dentry["_dense_score"]:
                            dentry["_dense_score"] = float(sim)
                            dentry["id"] = f"{sid}#{seq_num}"
                        if seq_num not in dentry["_seen_seq"] and len(dentry["excerpts"]) < 3:
                            dentry["_seen_seq"].add(seq_num)
                            dentry["excerpts"].append(
                                {"n": seq_num, "role": role, "text": _make_dense_excerpt(content)}
                            )
    finally:
        con.close()

    if not dense_grouped:
        ranked = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)[:limit]
        return [
            {k: v for k, v in item.items() if not k.startswith("_")}
            for item in ranked
        ]

    # Parameter-free Reciprocal Rank Fusion (RRF, k=60) combining lexical FTS5 + dense best-turn rankings.
    fts_order = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)
    dense_order = sorted(
        dense_grouped.values(),
        key=lambda e: (e["_dense_score"], e["_updated_ts"]),
        reverse=True,
    )
    fts_rank = {e["session_id"]: idx + 1 for idx, e in enumerate(fts_order)}
    dense_rank = {e["session_id"]: idx + 1 for idx, e in enumerate(dense_order)}

    merged: list[tuple[tuple[float, float, float], dict]] = []
    for sid in set(fts_rank) | set(dense_rank):
        r_fts = fts_rank.get(sid)
        r_dense = dense_rank.get(sid)
        rrf = (1.0 / (_SESSION_RRF_K + r_fts) if r_fts is not None else 0.0) + (
            1.0 / (_SESSION_RRF_K + r_dense) if r_dense is not None else 0.0
        )
        f_ent = grouped.get(sid)
        d_ent = dense_grouped.get(sid)
        primary = f_ent if (f_ent is not None and (r_dense is None or (r_fts is not None and r_fts <= r_dense))) else d_ent
        assert primary is not None
        # Merge up to 3 distinct excerpts, preserving the best snippet from whichever path ranked higher.
        excerpts = list(primary["excerpts"])
        seen_seq = {int(ex["n"]) for ex in excerpts}
        other = d_ent if primary is f_ent else f_ent
        if other is not None:
            for ex in other["excerpts"]:
                if len(excerpts) >= 3:
                    break
                if int(ex["n"]) not in seen_seq:
                    seen_seq.add(int(ex["n"]))
                    excerpts.append(ex)
        out_item = {
            "id": primary["id"],
            "session_id": sid,
            "harness": primary["harness"],
            "title": primary["title"],
            "date": primary["date"],
            "excerpts": excerpts,
        }
        dense_tie = d_ent["_dense_score"] if d_ent is not None else -1.0
        ts_tie = d_ent["_updated_ts"] if d_ent is not None else (f_ent["_score_key"][-1] if f_ent is not None else 0.0)
        merged.append(((rrf, dense_tie, ts_tie), out_item))

    merged.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _, item in merged[:limit]]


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


def forget_session(instance_dir: str | Path, session_id: str, *, timeout: float = 5.0) -> dict:
    """Remove a session, tombstone it, and physically rebuild FTS5 + VACUUM + checkpoint, reporting honestly if a reader blocks compaction."""
    sid = session_id.split("#", 1)[0].strip()
    con = _connect_rw(instance_dir, timeout=timeout)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        con.execute(
            "INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)",
            (sid, utc_now()),
        )
        physical_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
    finally:
        con.close()
    _invalidate_session_semantic_cache(instance_dir)
    return {
        "status": "forgotten",
        "id": sid,
        "physical_scrub_complete": physical_ok,
        "physical_scrub_detail": detail,
    }


_ALLOWED_SESSION_TABLES = frozenset({"sessions", "messages", "messages_fts", "forgotten_sessions"})
_FTS_SHADOW_TABLES = frozenset({
    "messages_fts_config",
    "messages_fts_data",
    "messages_fts_idx",
    "messages_fts_content",
    "messages_fts_docsize",
})
_FORBIDDEN_SQL_IDENT_RE = re.compile(
    r"\b(?:messages_fts_(?:data|idx|content|docsize|config)|sqlite_(?:temp_)?(?:master|schema)|pragma_[A-Za-z0-9_]+)\b",
    re.IGNORECASE,
)


def _strip_sql_literals_and_comments(sql: str) -> str:
    """Replace single-quoted string literals and SQL comments with spaces for safe identifier scanning."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(" ")
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            out.append(" ")
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            out.append(" ")
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def sessions_query(instance_dir: str | Path, sql: str, *, limit: int = 50) -> dict:
    """Strictly read-only SQL query over approved logical session tables.

    B1: Fails closed if brain.sqlite3 tombstones cannot be read.
    H3: Performs ZERO writes (never mutates sessions.sqlite3 on MCP read).
    H4: Restricts SQL strictly to logical tables (`sessions`, `messages`, `messages_fts`, `forgotten_sessions`),
        blocking FTS5 shadow tables (`messages_fts_data`, etc.) and catalog tables.
    """
    q = str(sql or "").strip()
    if not q or not re.match(r"^(?:SELECT|WITH)\b", q, re.IGNORECASE) or ";" in q.rstrip(";"):
        raise ValueError("sessions_query allows a single read-only SELECT or WITH statement")

    stripped_sql = _strip_sql_literals_and_comments(q.rstrip(";"))
    if _FORBIDDEN_SQL_IDENT_RE.search(stripped_sql):
        raise ValueError(
            "sessions_query only allows logical tables (sessions, messages, messages_fts, forgotten_sessions); "
            "shadow and catalog tables are not permitted"
        )
    uses_fts = bool(re.search(r"\bmessages_fts\b", stripped_sql, re.IGNORECASE))

    # B1: verify ledger tombstones BEFORE touching archive (fails closed on unreadable brain.sqlite3)
    suppressed = _ledger_forgotten_sessions(instance_dir)

    con = _connect_ro(instance_dir)
    if con is None:
        return {"rows": [], "count": 0}
    try:
        if suppressed:
            pending = _unpurged_forgotten_sessions(instance_dir, con)
            if pending:
                raise RuntimeError(
                    "sessions_query is blocked while forgotten session purge is pending "
                    f"({len(pending)} session(s)); run `brill-brain sessions sync` or `brill-brain forget` to finish purging"
                )

        def _authorizer(action, arg1, arg2, dbname, source):
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_PRAGMA and arg1 == "data_version":
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                if arg1 in _ALLOWED_SESSION_TABLES:
                    return sqlite3.SQLITE_OK
                if uses_fts and arg1 in _FTS_SHADOW_TABLES:
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_DENY

        con.set_authorizer(_authorizer)
        rows = [dict(r) for r in con.execute(q.rstrip(";")).fetchmany(max(1, min(int(limit), 200)))]
    finally:
        con.close()
    return {"rows": rows, "count": len(rows)}
