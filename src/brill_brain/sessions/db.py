"""SQLite schema, connection helpers, and reconciled tombstone persistence for session archives."""
from __future__ import annotations
import json
import os
import sqlite3
import sys
from datetime import (
    datetime,
    timezone,
)
from pathlib import Path
from brill_brain import store as _core_store
from brill_brain.sessions.adapters import (
    SessionDescriptor,
    contains_secret,
    safe_title_line,
    single_line,
)
from brill_brain.store import (
    SESSIONS_FILENAME,
    complete_pending_physical_scrub,
    mark_pending_physical_scrub_in_tx,
    reject_vault_symlinks,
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
    adapter_version   INTEGER NOT NULL DEFAULT 1,
    workspace_version INTEGER NOT NULL DEFAULT 0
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

CREATE TABLE IF NOT EXISTS forgotten_messages (
    session_fk     TEXT NOT NULL,
    msg_key        TEXT NOT NULL,
    content_sha256 TEXT NOT NULL DEFAULT '',
    forgotten_at   TEXT NOT NULL,
    PRIMARY KEY (session_fk, msg_key)
);

CREATE TABLE IF NOT EXISTS reconciled_tombstones (
    session_fk        TEXT NOT NULL,
    tomb_key          TEXT NOT NULL,
    alias_h16s_json   TEXT NOT NULL DEFAULT '[]',
    sib_h8s_json      TEXT NOT NULL DEFAULT '[]',
    hashes_json       TEXT NOT NULL DEFAULT '[]',
    title_hashes_json TEXT NOT NULL DEFAULT '[]',
    ledger_synced     INTEGER NOT NULL DEFAULT 0,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (session_fk, tomb_key)
);

CREATE TABLE IF NOT EXISTS maintenance_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_feedback (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    query_text TEXT NOT NULL,
    session_fk TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_fk, seq);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_forgotten_messages_hash ON forgotten_messages(content_sha256) WHERE content_sha256 != '';
CREATE INDEX IF NOT EXISTS idx_session_feedback_session ON session_feedback(session_fk);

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


def _connect_rw(instance_dir: str | Path, *, timeout: float | None = None) -> sqlite3.Connection:
    eff_timeout = _core_store.DEFAULT_SQLITE_TIMEOUT if timeout is None else float(timeout)
    path = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=eff_timeout)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA secure_delete = ON")
    con.execute(f"PRAGMA busy_timeout = {int(eff_timeout * 1000)}")
    con.execute("PRAGMA journal_mode = WAL")
    con.executescript(_SESSIONS_SCHEMA)
    # Upgrade v1/v2 databases cleanly if adapter_version or cwds_json columns were absent
    cols = {r[1] for r in con.execute("PRAGMA table_info(sessions)").fetchall()}
    if "adapter_version" not in cols:
        con.execute("ALTER TABLE sessions ADD COLUMN adapter_version INTEGER NOT NULL DEFAULT 1")
    if "cwds_json" not in cols:
        con.execute("ALTER TABLE sessions ADD COLUMN cwds_json TEXT NOT NULL DEFAULT '[]'")
    if "workspace_version" not in cols:
        con.execute("ALTER TABLE sessions ADD COLUMN workspace_version INTEGER NOT NULL DEFAULT 0")
    rt_cols = {r[1] for r in con.execute("PRAGMA table_info(reconciled_tombstones)").fetchall()}
    if rt_cols and "hashes_json" not in rt_cols:
        con.execute("ALTER TABLE reconciled_tombstones ADD COLUMN hashes_json TEXT NOT NULL DEFAULT '[]'")
    if rt_cols and "title_hashes_json" not in rt_cols:
        con.execute("ALTER TABLE reconciled_tombstones ADD COLUMN title_hashes_json TEXT NOT NULL DEFAULT '[]'")
    if rt_cols and "ledger_synced" not in rt_cols:
        con.execute("ALTER TABLE reconciled_tombstones ADD COLUMN ledger_synced INTEGER NOT NULL DEFAULT 0")
    # Migrate session_feedback off ON DELETE CASCADE atomically (recovers cleanly from interrupted prior runs).
    fb_fks = con.execute("PRAGMA foreign_key_list(session_feedback)").fetchall()
    if fb_fks:
        con.execute("BEGIN IMMEDIATE")
        try:
            con.execute("DROP TABLE IF EXISTS session_feedback_new")
            con.execute(
                """
                CREATE TABLE session_feedback_new (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    query_text TEXT NOT NULL,
                    session_fk TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            con.execute(
                "INSERT INTO session_feedback_new (id, query_text, session_fk, created_at) "
                "SELECT id, query_text, session_fk, created_at FROM session_feedback"
            )
            con.execute("DROP TABLE session_feedback")
            con.execute("ALTER TABLE session_feedback_new RENAME TO session_feedback")
            con.execute("CREATE INDEX IF NOT EXISTS idx_session_feedback_session ON session_feedback(session_fk)")
            con.commit()
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return con


def _connect_ro(instance_dir: str | Path, *, timeout: float | None = None) -> sqlite3.Connection | None:
    eff_timeout = _core_store.DEFAULT_SQLITE_TIMEOUT if timeout is None else float(timeout)
    path = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    if not path.is_file():
        return None
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=eff_timeout)
    con.row_factory = sqlite3.Row
    con.execute(f"PRAGMA busy_timeout = {int(eff_timeout * 1000)}")
    con.execute("PRAGMA query_only = ON")
    return con


_ORIG_CONNECT_RW = _connect_rw
_ORIG_CONNECT_RO = _connect_ro


def _open_rw(instance_dir: str | Path, *, timeout: float | None = None) -> sqlite3.Connection:
    """Open sessions.sqlite3 RW while respecting monkeypatches on `sessions.db` or `sessions.store`."""
    fn = _connect_rw
    if fn is _ORIG_CONNECT_RW:
        smod = sys.modules.get("brill_brain.sessions.store")
        if smod is not None:
            sfn = getattr(smod, "_connect_rw", fn)
            if sfn is not _ORIG_CONNECT_RW:
                fn = sfn
    return fn(instance_dir) if timeout is None else fn(instance_dir, timeout=timeout)


def _open_ro(instance_dir: str | Path, *, timeout: float | None = None) -> sqlite3.Connection | None:
    """Open sessions.sqlite3 RO while respecting monkeypatches on `sessions.db` or `sessions.store`."""
    fn = _connect_ro
    if fn is _ORIG_CONNECT_RO:
        smod = sys.modules.get("brill_brain.sessions.store")
        if smod is not None:
            sfn = getattr(smod, "_connect_ro", fn)
            if sfn is not _ORIG_CONNECT_RO:
                fn = sfn
    return fn(instance_dir) if timeout is None else fn(instance_dir, timeout=timeout)


def _delete_session_rows_in_tx(
    con: sqlite3.Connection,
    sid: str,
    *,
    delete_feedback: bool = True,
) -> tuple[int, int]:
    """Delete all FTS, optional feedback, message, and session rows for `sid` inside an open transaction."""
    con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
    if delete_feedback:
        con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (sid,))
    cur_m = con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
    turns_removed = max(0, int(cur_m.rowcount or 0))
    cur_s = con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
    sess_removed = max(0, int(cur_s.rowcount or 0))
    return sess_removed, turns_removed


def _fallback_title_from_messages(
    messages: list,
    *,
    harness: str,
    skip_secrets: bool = False,
) -> str:
    """Derive a clean user-first fallback title from `RawMessage` objects or SQLite message rows."""
    first_any = ""
    for m in messages:
        role = str(m["role"] if isinstance(m, (dict, sqlite3.Row)) else m.role)
        content = str((m["content"] if isinstance(m, (dict, sqlite3.Row)) else m.content) or "")
        if skip_secrets and contains_secret(content):
            continue
        if not first_any:
            first_any = single_line(content)
        if role == "user":
            return safe_title_line(single_line(content), fallback=f"{harness} session")
    return safe_title_line(first_any, fallback=f"{harness} session")


def _load_reconciled_tombstones_map(
    sessions_con: sqlite3.Connection | None,
) -> dict[tuple[str, str], tuple[set[str], set[str], set[str]]]:
    """Load persisted (session_fk, tomb_key) -> (alias_h16s, sib_h8s, hashes) from sessions.sqlite3.reconciled_tombstones."""
    out: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = {}
    if sessions_con is None:
        return out
    try:
        cols = {str(r[1]) for r in sessions_con.execute("PRAGMA table_info(reconciled_tombstones)").fetchall()}
        if not cols:
            return out
        if "hashes_json" in cols:
            rows = sessions_con.execute(
                "SELECT session_fk, tomb_key, alias_h16s_json, sib_h8s_json, hashes_json FROM reconciled_tombstones"
            ).fetchall()
        else:
            rows = sessions_con.execute(
                "SELECT session_fk, tomb_key, alias_h16s_json, sib_h8s_json, '[]' AS hashes_json FROM reconciled_tombstones"
            ).fetchall()
    except sqlite3.OperationalError:
        return out
    for r in rows:
        sid = str(r["session_fk"] or "")
        tk = str(r["tomb_key"] or "")
        if not sid or not tk:
            continue
        aliases: set[str] = set()
        sibs: set[str] = set()
        hashes: set[str] = set()
        for raw_j, dst in (
            (r["alias_h16s_json"], aliases),
            (r["sib_h8s_json"], sibs),
            (r["hashes_json"], hashes),
        ):
            try:
                loaded = json.loads(str(raw_j or "[]"))
                if isinstance(loaded, list):
                    dst.update(str(x).strip() for x in loaded if str(x).strip())
            except ValueError:
                pass
        if aliases or sibs or hashes:
            out[(sid, tk)] = (aliases, sibs, hashes)
    return out


def _load_reconciled_title_hashes_map(
    sessions_con: sqlite3.Connection | None,
) -> dict[tuple[str, str], set[str]]:
    """Load persisted (session_fk, tomb_key) -> scrubbed title_hashes from sessions.sqlite3.reconciled_tombstones."""
    out: dict[tuple[str, str], set[str]] = {}
    if sessions_con is None:
        return out
    try:
        cols = {str(r[1]) for r in sessions_con.execute("PRAGMA table_info(reconciled_tombstones)").fetchall()}
        if "title_hashes_json" not in cols:
            return out
        rows = sessions_con.execute(
            "SELECT session_fk, tomb_key, title_hashes_json FROM reconciled_tombstones WHERE title_hashes_json != '[]'"
        ).fetchall()
    except sqlite3.OperationalError:
        return out
    for r in rows:
        sid = str(r["session_fk"] or "")
        tk = str(r["tomb_key"] or "")
        if not sid:
            continue
        try:
            loaded = json.loads(str(r["title_hashes_json"] or "[]"))
            if isinstance(loaded, list):
                ths = {str(x).strip() for x in loaded if str(x).strip()}
                if ths:
                    out[(sid, tk)] = ths
        except ValueError:
            pass
    return out


def _load_unsynced_reconciled_tombstones(
    con: sqlite3.Connection,
) -> tuple[
    dict[tuple[str, str], tuple[set[str], set[str], set[str]]],
    dict[tuple[str, str], str],
    dict[tuple[str, str], set[str]],
]:
    """Load all reconciled_tombstones rows with ledger_synced = 0 along with CAS updated_at timestamps & title_hashes."""
    updates: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = {}
    timestamps: dict[tuple[str, str], str] = {}
    title_hashes_out: dict[tuple[str, str], set[str]] = {}
    try:
        cols = {str(r[1]) for r in con.execute("PRAGMA table_info(reconciled_tombstones)").fetchall()}
        if not cols:
            return updates, timestamps, title_hashes_out
        has_hashes = "hashes_json" in cols
        has_th = "title_hashes_json" in cols
        has_synced = "ledger_synced" in cols
        h_expr = "hashes_json" if has_hashes else "'[]' AS hashes_json"
        th_expr = "title_hashes_json" if has_th else "'[]' AS title_hashes_json"
        where_clause = "WHERE ledger_synced = 0" if has_synced else ""
        rows = con.execute(
            f"SELECT session_fk, tomb_key, alias_h16s_json, sib_h8s_json, {h_expr}, {th_expr}, updated_at "
            f"FROM reconciled_tombstones {where_clause}"
        ).fetchall()
    except sqlite3.OperationalError:
        return updates, timestamps, title_hashes_out
    for r in rows:
        sid = str(r["session_fk"] or "")
        tk = str(r["tomb_key"] or "")
        if not sid:
            continue
        aliases: set[str] = set()
        sibs: set[str] = set()
        hashes: set[str] = set()
        ths: set[str] = set()
        for raw_j, dst in (
            (r["alias_h16s_json"], aliases),
            (r["sib_h8s_json"], sibs),
            (r["hashes_json"], hashes),
            (r["title_hashes_json"], ths),
        ):
            try:
                loaded = json.loads(str(raw_j or "[]"))
                if isinstance(loaded, list):
                    dst.update(str(x).strip() for x in loaded if str(x).strip())
            except ValueError:
                pass
        if tk == "__scrubbed_title__" and not aliases and not sibs and not hashes and ths:
            title_hashes_out.setdefault((sid, ""), set()).update(ths)
            timestamps[(sid, tk)] = str(r["updated_at"] or "")
            continue
        if tk and (aliases or sibs or hashes):
            updates[(sid, tk)] = (aliases, sibs, hashes)
        if ths:
            title_hashes_out.setdefault((sid, tk), set()).update(ths)
        if tk or ths:
            timestamps[(sid, tk)] = str(r["updated_at"] or "")
    return updates, timestamps, title_hashes_out


def _save_session_vault_hmac_key_in_tx(con: sqlite3.Connection, hmac_key: bytes | None) -> None:
    """Mirror the per-vault HMAC key into sessions.sqlite3.maintenance_state so pre-key ledger restores stay verifiable."""
    if not hmac_key:
        return
    try:
        if _has_keyed_session_tombstones(con):
            con.execute(
                "INSERT OR IGNORE INTO maintenance_state (key, value, updated_at) VALUES ('vault_hmac_key', ?, ?)",
                (hmac_key.hex(), utc_now()),
            )
        else:
            con.execute(
                "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('vault_hmac_key', ?, ?)",
                (hmac_key.hex(), utc_now()),
            )
    except sqlite3.OperationalError:
        pass


def _read_session_vault_hmac_key(con: sqlite3.Connection | None) -> bytes | None:
    if con is None:
        return None
    try:
        row = con.execute("SELECT value FROM maintenance_state WHERE key = 'vault_hmac_key'").fetchone()
        if row and row[0]:
            return bytes.fromhex(str(row[0]))
    except (sqlite3.OperationalError, ValueError):
        pass
    return None


def _has_keyed_session_tombstones(con: sqlite3.Connection | None) -> bool:
    """Return True if sessions.sqlite3 contains any keyed HMAC turn or title tombstones."""
    if con is None:
        return False
    try:
        if con.execute(
            "SELECT 1 FROM forgotten_messages WHERE substr(content_sha256, 1, 5) = 'hmac:' LIMIT 1"
        ).fetchone() is not None:
            return True
    except sqlite3.OperationalError:
        pass
    try:
        cols = {str(r[1]) for r in con.execute("PRAGMA table_info(reconciled_tombstones)").fetchall()}
        if "hashes_json" in cols and con.execute(
            "SELECT 1 FROM reconciled_tombstones WHERE instr(hashes_json, 'hmac:') > 0 LIMIT 1"
        ).fetchone() is not None:
            return True
        if "title_hashes_json" in cols and con.execute(
            "SELECT 1 FROM reconciled_tombstones WHERE title_hashes_json != '[]' AND title_hashes_json != '' LIMIT 1"
        ).fetchone() is not None:
            return True
    except sqlite3.OperationalError:
        pass
    return False


def _mark_reconciled_tombstones_synced(
    instance_dir: str | Path,
    synced_timestamps: dict[tuple[str, str], str],
) -> None:
    """CAS-mark reconciled_tombstones rows ledger_synced = 1 only when updated_at still matches the mirrored version."""
    if not synced_timestamps:
        return
    try:
        con = _open_rw(instance_dir, timeout=min(2.0, _core_store.DEFAULT_SQLITE_TIMEOUT))
    except Exception:
        return
    try:
        con.execute("BEGIN IMMEDIATE")
        for (sid, tk), ts_val in synced_timestamps.items():
            con.execute(
                "UPDATE reconciled_tombstones SET ledger_synced = 1 WHERE session_fk = ? AND tomb_key = ? AND updated_at = ?",
                (sid, tk, ts_val),
            )
        con.commit()
    except sqlite3.Error:
        if con.in_transaction:
            con.rollback()
    finally:
        con.close()


def _save_reconciled_tombstones_in_tx(
    con: sqlite3.Connection,
    *,
    sid: str,
    updates: dict[str, tuple[set[str], set[str], set[str]]],
    now: str,
    title_hashes: dict[str, set[str]] | None = None,
) -> None:
    """Merge discovered alias_h16s, sib_h8s, hashes, and scrubbed title_hashes into sessions.sqlite3.reconciled_tombstones."""
    all_tks = set(updates.keys()) | (set(title_hashes.keys()) if title_hashes else set())
    if not all_tks:
        return
    for tk in sorted(all_tks):
        add_aliases, add_sibs, add_hashes = updates.get(tk, (set(), set(), set()))
        add_ths = (title_hashes or {}).get(tk, set())
        if not tk:
            if not add_ths:
                continue
            add_aliases, add_sibs, add_hashes = set(), set(), set()
        elif not add_aliases and not add_sibs and not add_hashes and not add_ths:
            continue
        row = con.execute(
            "SELECT alias_h16s_json, sib_h8s_json, hashes_json, title_hashes_json FROM reconciled_tombstones WHERE session_fk = ? AND tomb_key = ?",
            (sid, tk),
        ).fetchone()
        ex_al: set[str] = set()
        ex_sb: set[str] = set()
        ex_hs: set[str] = set()
        ex_th: set[str] = set()
        if row is not None:
            for raw_j, dst in (
                (row["alias_h16s_json"], ex_al),
                (row["sib_h8s_json"], ex_sb),
                (row["hashes_json"], ex_hs),
                (row["title_hashes_json"], ex_th),
            ):
                try:
                    loaded = json.loads(str(raw_j or "[]"))
                    if isinstance(loaded, list):
                        dst.update(str(x).strip() for x in loaded if str(x).strip())
                except ValueError:
                    pass
        merged_al = sorted(ex_al | {str(x).strip() for x in add_aliases if str(x).strip()})
        merged_sb = sorted(ex_sb | {str(x).strip() for x in add_sibs if str(x).strip()})
        merged_hs = sorted(ex_hs | {str(x).strip() for x in add_hashes if str(x).strip()})
        merged_th = sorted(ex_th | {str(x).strip() for x in add_ths if str(x).strip()})
        con.execute(
            """
            INSERT OR REPLACE INTO reconciled_tombstones (
                session_fk, tomb_key, alias_h16s_json, sib_h8s_json, hashes_json, title_hashes_json, ledger_synced, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (sid, tk, json.dumps(merged_al), json.dumps(merged_sb), json.dumps(merged_hs), json.dumps(merged_th), now),
        )


def _sessions_table_cols(con: sqlite3.Connection) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute("PRAGMA table_info(sessions)").fetchall()}
    except sqlite3.OperationalError:
        return set()


def _format_session_date(ts: float) -> str:
    if not ts or ts <= 0.0:
        return "undated"
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "undated"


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
    con = _open_ro(instance_dir)
    if con is None:
        return False
    try:
        row = con.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone()
        return row is not None
    finally:
        con.close()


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


def _remove_vault_adapter_if_present(instance_dir: str | Path) -> None:
    """Remove `<vault>/potion_adapter.npy` safely (never following symlinks) after session purges."""
    from brill_brain.store import remove_vault_adapter

    remove_vault_adapter(instance_dir, lock_ledger=False, strict=False, clear_caches=False)


def _invalidate_session_semantic_cache(instance_dir: str | Path) -> None:
    """Purge any cached session embeddings for this vault immediately upon forget/exclusion."""
    import sys

    mod = sys.modules.get("brill_brain.semantic")
    if mod is not None and hasattr(mod, "clear_semantic_cache"):
        vkey = f"sessions:{Path(instance_dir).expanduser().resolve()}"
        mod.clear_semantic_cache(vkey)
