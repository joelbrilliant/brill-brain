"""SQLite storage, secret scrubbing (messages AND titles/metadata), FTS5 search,
and ledger-synced tombstoning for past sessions.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import posixpath
import re
import sqlite3
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from brill_brain import truth, wording
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    ADAPTER_VERSION,
    CURRENT_WORKSPACE_VERSION,
    DIALOGUE_ROLES,
    MAX_LINE_BYTES,
    SECRET_PATTERNS as _SECRET_PATTERNS,
    UNSAFE_CWD_SENTINEL,
    VERIFIED_ANTIGRAVITY_ADAPTER_VERSION,
    RawMessage,
    SessionDescriptor,
    SessionRoots,
    _is_valid_workspace_uri_or_path,
    _normalize_epoch_seconds,
    _primary_cwd,
    _record_cwd,
    clean_message_content,
    contains_secret,
    discover_sources,
    load_legacy_source_rows,
    load_messages,
    parse_timestamp,
    safe_title_line,
    single_line,
    text_parts,
)
from brill_brain.store import (
    _GENERIC_SLOT_LEAVES,
    SESSIONS_FILENAME,
    StoreError,
    complete_pending_physical_scrub,
    compute_content_hmac,
    compute_phrase_hmac,
    compute_substr_hmac,
    connect_ro as connect_ledger_ro,
    connect_rw as connect_ledger_rw,
    has_pending_physical_scrub,
    list_pending_session_scrubs,
    mark_pending_physical_scrub_in_tx,
    read_vault_hmac_key,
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


def _connect_rw(instance_dir: str | Path, *, timeout: float = 5.0) -> sqlite3.Connection:
    path = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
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


def _connect_ro(instance_dir: str | Path, *, timeout: float = 5.0) -> sqlite3.Connection | None:
    path = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    if not path.is_file():
        return None
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=timeout)
    con.row_factory = sqlite3.Row
    con.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
    con.execute("PRAGMA query_only = ON")
    return con


def _parse_key_spec(encoded_key_spec: str) -> tuple[str, str | None]:
    """Decode `#key:<quote(mk)>[@<h12>][|sib:...][|hmac:<hex>]` into `(msg_key, content_hash12_or_None)`."""
    raw = str(encoded_key_spec or "")
    if "|" in raw:
        raw = raw.split("|", 1)[0]
    if "@" in raw:
        enc_mk, h_part = raw.rsplit("@", 1)
        if len(h_part) == 12 and all(ch in "0123456789abcdef" for ch in h_part):
            return unquote(enc_mk), h_part
    return unquote(raw), None


def _parse_key_spec_meta(
    encoded_key_spec: str,
) -> tuple[tuple[str, str | None], str, frozenset[str], frozenset[str], frozenset[str]]:
    """Parse `#key:` spec into `(spec, 'hmac:<hex>' or '', sib_h8s, from_h8s, alias_h16s)`."""
    raw = str(encoded_key_spec or "")
    parts = raw.split("|")
    spec = _parse_key_spec(parts[0])
    hmac_val = ""
    sibs: set[str] = set()
    froms: set[str] = set()
    aliases: set[str] = set()
    for tag in parts[1:]:
        t = tag.strip()
        if t.startswith("hmac:"):
            mv = t[5:].strip()
            if mv:
                hmac_val = f"hmac:{mv}"
        elif t.startswith("sib:"):
            for sh in t[4:].split(","):
                sh_c = sh.strip()
                if sh_c:
                    sibs.add(sh_c)
        elif t.startswith("from:"):
            for fh in t[5:].split(","):
                fh_c = fh.strip()
                if fh_c:
                    froms.add(fh_c)
        elif t.startswith("akh:"):
            for ah in t[4:].split(","):
                ah_c = ah.strip()
                if ah_c:
                    aliases.add(ah_c)
    return spec, hmac_val, frozenset(sibs), frozenset(froms), frozenset(aliases)


def _parse_key_spec_title_hashes(encoded_key_spec: str) -> frozenset[str]:
    """Parse dedicated `|th:<hex24,...>` scrubbed-title HMAC tags from `#key:` target specs."""
    raw = str(encoded_key_spec or "")
    out: set[str] = set()
    for tag in raw.split("|")[1:]:
        t = tag.strip()
        if t.startswith("th:"):
            for th in t[3:].split(","):
                th_c = th.strip()
                if th_c:
                    out.add(th_c)
    return frozenset(out)


def _parse_key_spec_erased_seqs(encoded_key_spec: str) -> frozenset[int]:
    """Parse durable `|seq:<n,...>` erased 1-based sequence tags from `#key:` target specs."""
    raw = str(encoded_key_spec or "")
    out: set[int] = set()
    for tag in raw.split("|")[1:]:
        t = tag.strip()
        if t.startswith("seq:"):
            for sq in t[4:].split(","):
                sq_c = sq.strip()
                if sq_c.isdigit() and int(sq_c) >= 1:
                    out.add(int(sq_c))
    return frozenset(out)


def _parse_key_spec_ts_h12(encoded_key_spec: str) -> str:
    """Parse optional content-free `|ts:<12hex>` timestamp digest tag from `#key:` target specs."""
    for tag in str(encoded_key_spec or "").split("|")[1:]:
        t = tag.strip()
        if t.startswith("ts:"):
            v = t[3:].strip()
            if len(v) == 12 and all(ch in "0123456789abcdef" for ch in v):
                return v
    return ""


def _parse_key_spec_trim_hashes(encoded_key_spec: str) -> frozenset[str]:
    """Parse optional content-free `|pt:<16hex,...>` trailing-sentence-punctuation-trimmed digests."""
    out: set[str] = set()
    for tag in str(encoded_key_spec or "").split("|")[1:]:
        t = tag.strip()
        if t.startswith("pt:"):
            for item in t[3:].split(","):
                v = item.strip()
                if len(v) == 16 and all(ch in "0123456789abcdef" for ch in v):
                    out.add(v)
    return frozenset(out)


def _parse_key_spec_orig_legacy_h8(encoded_key_spec: str) -> str:
    """Parse optional content-free `|ok:<8hex>` hash of a pre-v7 raw numeric msg_key."""
    for tag in str(encoded_key_spec or "").split("|")[1:]:
        t = tag.strip()
        if t.startswith("ok:"):
            v = t[3:].strip()
            if len(v) == 8 and all(ch in "0123456789abcdef" for ch in v):
                return v
    return ""


def _strip_trailing_sentence_punct(text: str | None) -> str:
    """Collapse whitespace and strip ONLY trailing sentence punctuation (never touches +, #, -, $, or internal symbols)."""
    return " ".join(str(text or "").strip().split()).rstrip(".!?,;:")


def _turn_trim_hash16(text: str | None, hmac_key: bytes | None) -> str:
    """Compute a 64-bit keyed (or legacy normalized) digest of text with only trailing sentence punctuation trimmed."""
    s = _strip_trailing_sentence_punct(text)
    if not s or truth.is_trivial_scalar_value(s):
        return ""
    if hmac_key is not None:
        hm = compute_content_hmac(hmac_key, s)
        if hm.startswith("hmac:"):
            return hm[5:21]
    return truth.normalize_content_hash(s)[:16]


def _text_matches_trim_hashes(
    text: str | None,
    hmac_key: bytes | None,
    trim_hashes: frozenset[str] | set[str],
) -> bool:
    if not text or not trim_hashes:
        return False
    s = _strip_trailing_sentence_punct(text)
    if not s or truth.is_trivial_scalar_value(s):
        return False
    if truth.normalize_content_hash(s)[:16] in trim_hashes:
        return True
    if hmac_key is not None:
        hm = compute_content_hmac(hmac_key, s)
        if hm.startswith("hmac:") and hm[5:21] in trim_hashes:
            return True
    return False


def _ts_h12(role: str, ts_norm: float) -> str:
    return hashlib.sha256(f"{role}:{ts_norm:.6f}".encode("utf-8")).hexdigest()[:12]


def _ts_h16(role: str, ts_norm: float) -> str:
    return hashlib.sha256(f"{role}:{ts_norm:.6f}".encode("utf-8")).hexdigest()[:16]


def _row_explicit_ts(
    *,
    harness: str,
    msg_key: str,
    seq: int,
    stored_ts: float,
    started_at: float = 0.0,
) -> float:
    """Return normalized explicit timestamp in seconds for a v1+ stored message row, or 0.0 if synthetic/absent."""
    h = str(harness or "").strip().lower()
    if h == "grok":
        return 0.0
    ts_f = float(stored_ts or 0.0)
    if ts_f <= 0.0:
        return 0.0
    st_f = float(started_at or 0.0)
    if h not in ("claude", "codex", "hermes") and st_f > 0.0:
        if seq >= 1 and abs(ts_f - (st_f + seq / 1000.0)) < 1e-6:
            return 0.0
        if msg_key.isdigit() and abs(ts_f - (st_f + int(msg_key) / 1000.0)) < 1e-6:
            return 0.0
    return _normalize_epoch_seconds(ts_f)


def _is_legacy_positional_msg_key(
    *,
    harness: str,
    adapter_version: int,
    msg_key: str,
    seq: int = 0,
    role: str = "",
    content: str = "",
    source_rows: list[tuple[int, str, str, str, str, float]] | None = None,
    known_explicit_keys: set[str] | frozenset[str] = frozenset(),
) -> bool:
    """Return True iff `msg_key` in a pre-v7 session row was synthesized from a JSONL line number rather than an explicit ID."""
    if int(adapter_version or 1) >= 7:
        return False
    mk = str(msg_key or "").strip()
    if not mk.isdigit():
        return False
    h = str(harness or "").strip().lower()
    if h == "hermes":
        # Hermes messages.id is an autoincrement SQLite primary key, never a line number.
        return False
    if h == "grok":
        # Pre-v7 load_grok always synthesized str(line_no).
        return True
    if source_rows is not None:
        # 1. Exact seq-aligned row with matching role & content (handles identical twins and falsy 0 collisions).
        if 1 <= seq <= len(source_rows):
            r_ln, r_v036, _r_v1, r_role, r_content, _r_ts = source_rows[seq - 1]
            if role and content and r_role == role and r_content == content:
                if r_v036 == mk:
                    return False
                if not r_v036 and str(r_ln) == mk:
                    return True
        # 2. Authoritative seq-aligned row even when edited in place before forget (prevents `[0, 1]` twin #1
        #    edited on disk from borrowing explicit `"1"` from identical twin #2!).
        if 1 <= seq <= len(source_rows):
            r_ln, r_v036, _r_v1, r_role, _r_content, _r_ts = source_rows[seq - 1]
            if not role or r_role == role:
                if r_v036 == mk:
                    return False
                if not r_v036 and str(r_ln) == mk:
                    return True
        # 3. Exact (role, content) match anywhere in source_rows (covers shifted lines / deleted openers).
        if role and content:
            if any(r_v036 == mk and r_role == role and r_content == content for _ln, r_v036, _v1, r_role, r_content, _ts in source_rows):
                return False
            if any(not r_v036 and r_role == role and r_content == content for _ln, r_v036, _v1, r_role, r_content, _ts in source_rows):
                return True
        # 4. Remaining rows in the transcript.
        if any(r_v036 == mk for _ln, r_v036, _v1, _r, _c, _ts in source_rows):
            return False
        if source_rows:
            return any(not r_v036 for _ln, r_v036, _v1, _r, _c, _ts in source_rows)
    # Offline fallback when source transcript is genuinely absent from disk (renamed transcripts are found above!):
    # If an existing non-positional ledger tombstone already proved `mk` is an explicit ID (e.g. '401'), preserve it.
    if mk in known_explicit_keys:
        return False
    # Otherwise any 1-based line number >= seq on Claude/Codex/Antigravity (including after file-history-snapshot
    # or turn_context headers) must fail safe as positional so unrelated JSONL numeric IDs are never deleted!
    if h in ("claude", "codex", "antigravity"):
        return int(mk) >= max(1, seq)
    return False


def _legacy_v1_explicit_override(
    *,
    seq: int,
    role: str,
    content: str,
    msg_key: str,
    source_rows: list[tuple[int, str, str, str, str, float]] | None,
) -> str:
    """If a pre-v7 falsy explicit ID (e.g. numeric 0) fell back to line_no in v0.3.6, return its true v1 explicit ID ('0')."""
    if not source_rows:
        return ""
    if 1 <= seq <= len(source_rows):
        r_ln, r_v036, r_v1, r_role, _r_content, _r_ts = source_rows[seq - 1]
        if not r_v036 and str(r_ln) == msg_key and (not role or r_role == role):
            return r_v1
    if role and content:
        for _ln, r_v036, r_v1, r_role, r_content, _r_ts in source_rows:
            if not r_v036 and r_v1 and r_role == role and r_content == content:
                return r_v1
    return ""


def _legacy_explicit_ts_for_row(
    *,
    harness: str,
    seq: int,
    role: str,
    content: str,
    msg_key: str,
    stored_ts: float,
    started_at: float = 0.0,
    source_rows: list[tuple[int, str, str, str, str, float]] | None,
) -> float:
    """Return the v1-equivalent normalized explicit timestamp (seconds) for a pre-v7 session row, or 0.0 if synthetic/absent."""
    h = str(harness or "").strip().lower()
    if h in ("claude", "codex"):
        # Pre-v7 load_claude / load_codex stored parse_timestamp(row["timestamp"]) verbatim (never synthetic).
        # Using `stored_ts` directly keeps timestamp identity immune to external reordering of the transcript on disk!
        return _normalize_epoch_seconds(float(stored_ts or 0.0))
    if h == "antigravity":
        ts_f = float(stored_ts or 0.0)
        st_f = float(started_at or 0.0)
        if ts_f > 0.0:
            # v0.3.6 synthesized `descriptor.started_at + line_no / 1000.0` only when `created_at` was absent.
            if st_f > 0.0 and (
                (seq >= 1 and abs(ts_f - (st_f + seq / 1000.0)) < 1e-6)
                or (msg_key.isdigit() and abs(ts_f - (st_f + int(msg_key) / 1000.0)) < 1e-6)
            ):
                return 0.0
            return _normalize_epoch_seconds(ts_f)
        if source_rows is not None:
            if 1 <= seq <= len(source_rows):
                r_ln, _r_v036, _r_v1, r_role, r_content, r_ts = source_rows[seq - 1]
                if (not role or r_role == role) and (str(r_ln) == msg_key or (content and r_content == content)):
                    return float(r_ts or 0.0)
    return 0.0


def _canonicalize_session_rows_for_reconcile(
    s_msgs: list[sqlite3.Row],
    *,
    harness: str,
    adapter_version: int,
    source_path: str,
    session_id: str,
    started_at: float = 0.0,
    tombstones: list[TurnTombstone] = (),
) -> tuple[list[tuple[str, str, str]], dict[int, str], list[float]]:
    """Normalize pre-v7 positional and duplicate msg_keys in `s_msgs` to exact v1 keys (`0`, `ht:<ts>`, `dup~t<ts>`, `dup~<h12>`, or `h:<hex16>[~n]`).

    Returns `(tuples_for_reconcile, canon_by_idx, explicit_timestamps)`.
    """
    if not s_msgs:
        return [], {}, []
    if int(adapter_version or 1) >= 7:
        tups_v1: list[tuple[str, str, str]] = []
        ts_v1: list[float] = []
        for mr in s_msgs:
            mk = str(mr["msg_key"] or "")
            role = str(mr["role"] or "")
            content = str(mr["content"] or "")
            seq_i = int(mr["seq"] or 0)
            ts_raw = float(mr["timestamp"] or 0.0) if "timestamp" in mr.keys() else 0.0
            tups_v1.append((mk, role, content))
            ts_v1.append(
                _row_explicit_ts(
                    harness=harness,
                    msg_key=mk,
                    seq=seq_i,
                    stored_ts=ts_raw,
                    started_at=started_at,
                )
            )
        return tups_v1, {}, ts_v1
    source_rows = load_legacy_source_rows(harness, source_path, session_id)
    present_seqs = {int(mr["seq"] or 0) for mr in s_msgs}
    known_explicit_keys = {
        t.primary_spec[0]
        for t in tombstones
        if (not t.title_only)
        and (not t.positional_key)
        and t.primary_spec is not None
        and t.primary_spec[0].isdigit()
    }
    # Pre-seed `used` only with tombstones whose erased seqs are already absent from `s_msgs`
    # (preserves `#2 -> h:<hex16>~2` after `#1` was deleted, without shifting a restored pre-forget archive!).
    used: set[str] = {
        t.tomb_key
        for t in tombstones
        if (not t.title_only) and t.tomb_key and t.erased_seqs and not (t.erased_seqs & present_seqs)
    }

    # Pass 1: classify positional vs explicit rows (resolving falsy numeric 0 -> '0'), resolve explicit timestamps,
    # and compute exact `_dedupe_raw_messages`-equivalent base counts and timestamp uniqueness counts.
    norm_bases: list[str] = []
    exp_ts_list: list[float] = []
    was_pos_list: list[bool] = []
    counts: dict[str, int] = {}
    ts_counts: dict[tuple[str, str, float], int] = {}
    for mr in s_msgs:
        mk = str(mr["msg_key"] or "")
        role = str(mr["role"] or "")
        content = str(mr["content"] or "")
        seq_i = int(mr["seq"] or 0)
        ts_raw = float(mr["timestamp"] or 0.0) if "timestamp" in mr.keys() else 0.0
        exp_ts = _legacy_explicit_ts_for_row(
            harness=harness,
            seq=seq_i,
            role=role,
            content=content,
            msg_key=mk,
            stored_ts=ts_raw,
            started_at=started_at,
            source_rows=source_rows,
        )
        pos_flag = _is_legacy_positional_msg_key(
            harness=harness,
            adapter_version=adapter_version,
            msg_key=mk,
            seq=seq_i,
            role=role,
            content=content,
            source_rows=source_rows,
            known_explicit_keys=known_explicit_keys,
        )
        if pos_flag:
            ek = _legacy_v1_explicit_override(
                seq=seq_i, role=role, content=content, msg_key=mk, source_rows=source_rows
            )
        else:
            ek = mk
        if not ek:
            if exp_ts > 0.0:
                base = "ht:" + _ts_h16(role, exp_ts)
            else:
                base = "h:" + hashlib.sha256(f"{role}:{content}".encode("utf-8")).hexdigest()[:16]
        elif len(ek) > 128:
            base = f"{ek[:111]}:{hashlib.sha256(ek.encode('utf-8')).hexdigest()[:16]}"
        else:
            base = ek
        norm_bases.append(base)
        exp_ts_list.append(exp_ts)
        was_pos_list.append(not ek)
        counts[base] = counts.get(base, 0) + 1
        if exp_ts > 0.0:
            tk_ts = (base, role, exp_ts)
            ts_counts[tk_ts] = ts_counts.get(tk_ts, 0) + 1

    # Pass 2: assign exact v1 keys mirroring `_dedupe_raw_messages` bit-for-bit.
    tuples: list[tuple[str, str, str]] = []
    canon_by_idx: dict[int, str] = {}
    for idx, mr in enumerate(s_msgs):
        mk = str(mr["msg_key"] or "")
        role = str(mr["role"] or "")
        content = str(mr["content"] or "")
        base = norm_bases[idx]
        exp_ts = exp_ts_list[idx]
        if counts[base] > 1 and not base.startswith("h:"):
            if not base.startswith("ht:") and exp_ts > 0.0 and ts_counts.get((base, role, exp_ts), 0) == 1:
                suf_t = f"~t{_ts_h12(role, exp_ts)}"
                trimmed_t = base[: 128 - len(suf_t)] if len(base) + len(suf_t) > 128 else base
                cand_base = f"{trimmed_t}{suf_t}"
            else:
                ch = _turn_content_h12(role, content)
                suf_c = f"~{ch}"
                trimmed_c = base[: 128 - len(suf_c)] if len(base) + len(suf_c) > 128 else base
                cand_base = f"{trimmed_c}{suf_c}"
        else:
            cand_base = base
        cand = cand_base
        if cand in used:
            occ = 2
            while True:
                suf = f"~{occ}"
                trimmed = cand_base[: 128 - len(suf)] if len(cand_base) + len(suf) > 128 else cand_base
                cand = f"{trimmed}{suf}"
                if cand not in used:
                    break
                occ += 1
        used.add(cand)
        if cand != mk or was_pos_list[idx]:
            canon_by_idx[idx] = cand
        tuples.append((cand, role, content))
    return tuples, canon_by_idx, exp_ts_list


def _parse_key_spec_positional(encoded_key_spec: str) -> bool:
    """Return True when a `#key:` spec carries the content-free `|pos` tag (legacy pre-v7 line-number key)."""
    return any(tag.strip() == "pos" for tag in str(encoded_key_spec or "").split("|")[1:])


def _title_hmac24(title: str | None, hmac_key: bytes | None) -> str:
    """Compute a 96-bit keyed (or legacy normalized) digest exclusively for scrubbed session titles."""
    s = " ".join(str(title or "").strip().split())
    if not s or truth.is_trivial_scalar_value(s):
        return ""
    if hmac_key is not None:
        hm = compute_content_hmac(hmac_key, s)
        if hm.startswith("hmac:"):
            return hm[5:29]
    return truth.normalize_content_hash(s)[:24]


def format_turn_tombstone_target_id(
    sid: str,
    orig_mk: str,
    h12: str | None = None,
    *,
    alias_h16s: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    sib_h8s: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    from_h8s: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    title_hashes: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    erased_seqs: tuple[int, ...] | list[int] | set[int] | frozenset[int] = (),
    positional_key: bool = False,
    primary_ts_h12: str = "",
    trim_hashes: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    orig_legacy_h8: str = "",
) -> str:
    """Format the ONE canonical content_tombstones.target_id for a forgotten session turn (zero plaintext metadata)."""
    base = f"{sid}#key:{quote(orig_mk, safe=':_-.')}"
    if h12:
        base = f"{base}@{h12}"
    tags: list[str] = []
    al_s = sorted({str(x).strip() for x in alias_h16s if str(x).strip()})
    if al_s:
        tags.append("akh:" + ",".join(al_s))
    sb_s = sorted({str(x).strip() for x in sib_h8s if str(x).strip()})
    if sb_s:
        tags.append("sib:" + ",".join(sb_s))
    fr_s = sorted({str(x).strip() for x in from_h8s if str(x).strip()})
    if fr_s:
        tags.append("from:" + ",".join(fr_s))
    sq_s = sorted({int(x) for x in erased_seqs if isinstance(x, int) and not isinstance(x, bool) and int(x) >= 1})
    if sq_s:
        tags.append("seq:" + ",".join(str(x) for x in sq_s))
    if positional_key:
        tags.append("pos")
    ts_s = str(primary_ts_h12 or "").strip()
    if len(ts_s) == 12 and all(ch in "0123456789abcdef" for ch in ts_s):
        tags.append(f"ts:{ts_s}")
    pt_s = sorted({str(x).strip() for x in trim_hashes if len(str(x).strip()) == 16 and all(ch in "0123456789abcdef" for ch in str(x).strip())})
    if pt_s:
        tags.append("pt:" + ",".join(pt_s))
    ok_s = str(orig_legacy_h8 or "").strip()
    if len(ok_s) == 8 and all(ch in "0123456789abcdef" for ch in ok_s):
        tags.append(f"ok:{ok_s}")
    th_s = sorted({str(x).strip() for x in title_hashes if str(x).strip()})
    if th_s:
        tags.append("th:" + ",".join(th_s))
    return "|".join([base, *tags]) if tags else base


def _split_tomb_hashes(raw: str | None) -> list[str]:
    """Split comma-separated content_sha256 hashes (supports pre-edit + post-edit hashes on one turn row)."""
    out: list[str] = []
    for part in str(raw or "").split(","):
        p = part.strip()
        if p and p not in truth.TRIVIAL_SCALAR_HASHES and p not in out:
            out.append(p)
    return out


def _compile_canary_phrase_tokens(canary_values: list[str] | tuple[str, ...]) -> list[tuple[str, ...]]:
    """Compile tokenized canary sequences matching erased_phrase_tombstones parity (e.g. 0400 123 456 == 0400-123-456)."""
    out: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for raw in canary_values:
        s = str(raw or "").strip()
        if not s or s == "[redacted]" or truth.is_trivial_scalar_value(s):
            continue
        pt = tuple(truth.phrase_tokens(s))
        if not pt or (len(pt) == 1 and len(pt[0]) < 2):
            continue
        if pt not in seen:
            seen.add(pt)
            out.append(pt)
    return out


def _text_matches_canary_tokens(text: str | None, canary_tok_seqs: list[tuple[str, ...]]) -> bool:
    if not text or not canary_tok_seqs:
        return False
    txt_toks = truth.phrase_tokens(str(text))
    n_txt = len(txt_toks)
    if n_txt == 0:
        return False
    for tgt in canary_tok_seqs:
        n_t = len(tgt)
        if n_t <= n_txt:
            for i in range(n_txt - n_t + 1):
                if tuple(txt_toks[i : i + n_t]) == tgt:
                    return True
    return False


def _msg_key_h8(msg_key: str) -> str:
    return hashlib.sha256(str(msg_key or "").encode("utf-8")).hexdigest()[:8]


def _msg_key_h16(msg_key: str) -> str:
    return hashlib.sha256(str(msg_key or "").encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class TurnTombstone:
    """One canonical durable identity record per forgotten physical session turn (or title-only tombstone)."""

    session_fk: str
    tomb_key: str
    primary_spec: tuple[str, str | None] | None
    alias_h16s: frozenset[str] = frozenset()
    sib_h8s: frozenset[str] = frozenset()
    hashes: frozenset[str] = frozenset()
    from_h8s: frozenset[str] = frozenset()
    allow_h12_fallback: bool = False
    title_hashes: frozenset[str] = frozenset()
    erased_seqs: frozenset[int] = frozenset()
    positional_key: bool = False
    primary_ts_h12: str = ""
    trim_hashes: frozenset[str] = frozenset()
    orig_legacy_h8: str = ""
    title_only: bool = False


def _turn_content_h12(role: str, content: str) -> str:
    return hashlib.sha256(f"{role}:{content}".encode("utf-8")).hexdigest()[:12]


_DUP_TS_SUFFIX_RE = re.compile(r"~t([0-9a-f]{12})$")
_DUP_KEY_SUFFIX_RE = re.compile(r"~([0-9a-f]{12})(?:~\d+)?$")


def _sibling_h8_keys(msg_key: str) -> list[str]:
    """Return content-free h8 guard(s) for a surviving sibling msg_key.

    Timestamp-disambiguated duplicates (`dup~t<12hex>`) record ONLY their exact timestamped key hash so removing
    either twin distinguishes `#1` vs `#2` cleanly via `_is_protected_sibling`. Timeless content-disambiguated
    duplicates (`dup~<12hex>[~n]` or `ht:<ts>~<12hex>[~n]`) also guard their base key.
    """
    mk = str(msg_key or "").strip()
    if not mk:
        return []
    out = [_msg_key_h8(mk)]
    if mk.startswith(("h:", "ht:")) or _DUP_TS_SUFFIX_RE.search(mk):
        return out
    m = _DUP_KEY_SUFFIX_RE.search(mk)
    if m:
        base = mk[: m.start()]
        if base:
            bh8 = _msg_key_h8(base)
            if bh8 not in out:
                out.append(bh8)
    return out


def _dup_base_id(mk: str) -> str:
    """Return the explicit base message ID for a duplicate-disambiguated key (`dup~t<12>`, `dup~<12>[~n]`), or `mk`."""
    if not mk or mk.startswith(("h:", "ht:")):
        return ""
    m_ts = _DUP_TS_SUFFIX_RE.search(mk)
    if m_ts is not None:
        return mk[: m_ts.start()]
    m_k = _DUP_KEY_SUFFIX_RE.search(mk)
    if m_k is not None:
        return mk[: m_k.start()]
    return mk


def _ht_ts_prefix(mk: str) -> str:
    """Return the canonical 19-char `ht:<16hex>` timestamp anchor for any `ht:` key (collided or uncollided)."""
    if mk.startswith("ht:") and len(mk) >= 19:
        if len(mk) == 19 or mk[19] == "~":
            return mk[:19]
    return ""


def _at_primary_ts(t_obj: TurnTombstone, role_c: str, ts_c: float) -> bool:
    """True iff `(role_c, ts_c)` matches `t_obj`'s exact original timestamp anchor (collided or uncollided)."""
    if ts_c <= 0.0 or t_obj.primary_spec is None:
        return False
    pmk = t_obj.primary_spec[0]
    ht_p = _ht_ts_prefix(pmk)
    if ht_p:
        return _ts_h16(role_c, ts_c) == ht_p[3:]
    if not pmk.startswith("h:"):
        m_p = _DUP_TS_SUFFIX_RE.search(pmk)
        if m_p is not None:
            return _ts_h12(role_c, ts_c) == m_p.group(1)
        if t_obj.primary_ts_h12:
            return _ts_h12(role_c, ts_c) == t_obj.primary_ts_h12
    return False


def _same_ts_key_family(t_obj: TurnTombstone, cand_mk: str, *, allow_same_key: bool = False) -> bool:
    """True iff `cand_mk` belongs to `t_obj`'s timestamp-anchored key family (`ht:` or duplicate explicit base)."""
    if t_obj.primary_spec is None or not cand_mk:
        return False
    pmk = t_obj.primary_spec[0]
    if not allow_same_key and cand_mk == pmk:
        return False
    if _ht_ts_prefix(pmk):
        return bool(_ht_ts_prefix(cand_mk))
    if not pmk.startswith("h:"):
        if _DUP_TS_SUFFIX_RE.search(pmk) is None and not t_obj.primary_ts_h12:
            return False
        base_p = _dup_base_id(pmk)
        return bool(base_p and (cand_mk == base_p or cand_mk.startswith(f"{base_p}~")))
    return False


def _primary_ts_slot_key(t_obj: TurnTombstone) -> str:
    """Return the uncollided timestamped primary key (`ht:<16>` or `<base>~t<12>`) for `t_obj`, or `''`."""
    if t_obj.primary_spec is None:
        return ""
    pmk = t_obj.primary_spec[0]
    ht_p = _ht_ts_prefix(pmk)
    if ht_p:
        return ht_p
    if not pmk.startswith("h:"):
        if _DUP_TS_SUFFIX_RE.search(pmk) is not None:
            return pmk
        if t_obj.primary_ts_h12:
            base_p = _dup_base_id(pmk)
            if base_p:
                suf = f"~t{t_obj.primary_ts_h12}"
                trimmed = base_p[: 128 - len(suf)] if len(base_p) + len(suf) > 128 else base_p
                return f"{trimmed}{suf}"
    return ""


def _exact_same_ts_twin_keys(t: TurnTombstone) -> list[str]:
    """Return all protected surviving exact-twin keys in `t.sib_h8s` (`base`, `~2`..`~63`) in canonical order."""
    if not t.sib_h8s or t.primary_spec is None:
        return []
    pmk = t.primary_spec[0]
    m_occ = re.search(r"~(\d+)$", pmk)
    base_occ = pmk[: m_occ.start()] if m_occ is not None else pmk
    out: list[str] = []
    if base_occ != pmk and _msg_key_h8(base_occ) in t.sib_h8s:
        out.append(base_occ)
    for k in range(2, 64):
        cand = f"{base_occ}~{k}"
        if cand != pmk and _msg_key_h8(cand) in t.sib_h8s:
            out.append(cand)
    return out


def _has_exact_same_ts_twin(t: TurnTombstone) -> bool:
    """True iff `t.sib_h8s` records an exact-content twin at `t`'s own collided timestamp (`~2`..`~n` or base of `~<n>`)."""
    return bool(_exact_same_ts_twin_keys(t))


def _is_protected_sibling(
    mk: str,
    role: str,
    explicit_ts: float,
    t: TurnTombstone,
    *,
    exact_content_phase: bool = False,
) -> bool:
    """Return True if `(mk, role, explicit_ts)` matches a protected surviving sibling recorded on `t`."""
    if not t.sib_h8s or not mk:
        return False
    # If `t`'s own uncollided timestamp slot was guarded for an unrelated colliding/swapped turn OR a non-exact
    # punctuated sibling (NOT an exact-content same-timestamp twin!), allow exact content matches (Steps 1/2)
    # to suppress exact erased text returning alone to `slot_k`, while Step 3 still protects punctuated siblings!
    if exact_content_phase and t.primary_spec is not None:
        slot_k = _primary_ts_slot_key(t)
        only_slot_guard = bool(slot_k and t.sib_h8s == frozenset({_msg_key_h8(slot_k)}))
        allow_exact_on_slot = bool(
            slot_k
            and (
                (only_slot_guard and (bool(t.alias_h16s) or slot_k != t.primary_spec[0]))
                or (slot_k != t.primary_spec[0] and not _has_exact_same_ts_twin(t))
            )
        )
        if allow_exact_on_slot:
            if mk == slot_k:
                return False
            if explicit_ts > 0.0 and not mk.startswith(("h:", "ht:")) and _DUP_TS_SUFFIX_RE.search(mk) is None:
                suf_p = f"~t{_ts_h12(role, explicit_ts)}"
                trim_p = mk[: 128 - len(suf_p)] if len(mk) + len(suf_p) > 128 else mk
                if f"{trim_p}{suf_p}" == slot_k:
                    return False
    if _msg_key_h8(mk) in t.sib_h8s:
        return True
    if t.positional_key and explicit_ts > 0.0 and mk.isdigit():
        if not (t.orig_legacy_h8 and _msg_key_h8(mk) == t.orig_legacy_h8):
            cand_ht = "ht:" + _ts_h16(role, explicit_ts)
            if _msg_key_h8(cand_ht) in t.sib_h8s and (
                t.primary_spec is None or not t.primary_spec[0].startswith(cand_ht)
            ):
                return True
    if (
        explicit_ts > 0.0
        and not mk.startswith("h:")
        and not mk.startswith("ht:")
        and not _DUP_TS_SUFFIX_RE.search(mk)
    ):
        suf = f"~t{_ts_h12(role, explicit_ts)}"
        trimmed = mk[: 128 - len(suf)] if len(mk) + len(suf) > 128 else mk
        if _msg_key_h8(f"{trimmed}{suf}") in t.sib_h8s:
            return True
    return False


def _turn_matches_key_specs(
    msg_key: str,
    role: str,
    content: str,
    specs: set[tuple[str, str | None]],
    *,
    explicit_ts: float = 0.0,
    allow_dup_to_unique: bool = True,
    primary_ts_h12: str = "",
) -> bool:
    """Match a message against `(mk, h12)` turn specs across edits, unique<->duplicate ID transitions, and ID-less turns."""
    if not specs:
        return False
    h12_val: str | None = None
    in_ts_h12 = _ts_h12(role, explicit_ts) if explicit_ts > 0.0 else ""
    in_ts_m = _DUP_TS_SUFFIX_RE.search(msg_key) if not msg_key.startswith(("h:", "ht:")) else None
    for mk, want_h12 in specs:
        # 1. Exact msg_key match ALWAYS succeeds (handles in-place edits of unique IDs, ht: keys, and exact h: keys).
        if msg_key == mk:
            return True
        if mk.startswith("h:"):
            # Undated ID-less content-hash keys (~2/~3 mark distinct identical turns) match exact only.
            continue
        # 2. Timestamp-disambiguated Duplicate -> Unique transition (`dup~t<12hex>` -> `dup` when competing twin removed):
        #    Matches iff base matches AND incoming explicit timestamp equals the forgotten turn's exact timestamp!
        mk_ts_m = _DUP_TS_SUFFIX_RE.search(mk) if not mk.startswith("ht:") else None
        if mk_ts_m is not None:
            base_mk = mk[: mk_ts_m.start()]
            want_th12 = mk_ts_m.group(1)
            if in_ts_h12 and in_ts_h12 == want_th12:
                if msg_key == base_mk or (len(base_mk) == 128 - 14 and msg_key.startswith(base_mk)):
                    return True
            continue
        # 3. Unique -> Timestamp-disambiguated Duplicate transition (`dup` -> `dup~t<12hex>` when a colliding ID is appended):
        if in_ts_m is not None:
            in_base = msg_key[: in_ts_m.start()]
            in_th12 = in_ts_m.group(1)
            if in_base == mk or (len(mk) + 14 > 128 and mk.startswith(in_base)):
                if primary_ts_h12:
                    if in_th12 == primary_ts_h12:
                        return True
                elif want_h12:
                    if h12_val is None:
                        h12_val = _turn_content_h12(role, content)
                    if h12_val == want_h12:
                        return True
            continue
        if want_h12 is None:
            continue
        if h12_val is None:
            h12_val = _turn_content_h12(role, content)
        if h12_val != want_h12:
            continue
        # 4. Content-disambiguated Unique -> Duplicate transition (`dup` -> `dup~<h12>`, or `ht:<ts>` -> `ht:<ts>~<h12>`).
        if msg_key == f"{mk}~{want_h12}":
            return True
        if len(mk) + 1 + len(want_h12) > 128 and msg_key == f"{mk[: 128 - 1 - len(want_h12)]}~{want_h12}":
            return True
        # 5. Content-disambiguated Duplicate -> Unique transition (`dup~<h12>` -> `dup` when competing dup removed).
        #    Disabled when timeless identical surviving sibling(s) exist (`not allow_dup_to_unique`).
        if not allow_dup_to_unique:
            continue
        suf = f"~{want_h12}"
        if mk.endswith(suf):
            base_mk = mk[: -len(suf)]
            if msg_key == base_mk or (len(base_mk) == 128 - len(suf) and msg_key.startswith(base_mk)):
                return True
    return False


def _merge_session_hmacs(
    sid: str,
    hmacs_global: dict[int, set[str]],
    hmacs_by_session: dict[str, dict[int, set[str]]],
) -> dict[int, set[str]]:
    scoped = hmacs_by_session.get(sid)
    if not scoped:
        return hmacs_global
    if not hmacs_global:
        return scoped
    merged: dict[int, set[str]] = {k: set(v) for k, v in hmacs_global.items()}
    for k, v in scoped.items():
        merged.setdefault(k, set()).update(v)
    return merged


def _key_spec_already_forgotten(
    spec: tuple[str, str | None],
    forgotten_mkeys: set[str],
) -> bool:
    """Return True if a turn key spec `(mk, h12)` already appears in sessions.sqlite3.forgotten_messages."""
    if not forgotten_mkeys:
        return False
    mk, h12 = spec
    if mk in forgotten_mkeys:
        return True
    if h12 and not mk.startswith("h:"):
        if f"{mk}~{h12}" in forgotten_mkeys:
            return True
        if len(mk) + 1 + len(h12) > 128 and f"{mk[: 128 - 1 - len(h12)]}~{h12}" in forgotten_mkeys:
            return True
        suf = f"~{h12}"
        if mk.endswith(suf):
            base_mk = mk[: -len(suf)]
            if base_mk in forgotten_mkeys:
                return True
    return False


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
        con = _connect_rw(instance_dir, timeout=2.0)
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


def _mirror_reconciled_updates_to_ledger(
    instance_dir: str | Path,
    *,
    updates_by_sid: dict[tuple[str, str], tuple[set[str], set[str], set[str]]],
    legacy_folds: list[tuple[str, str, str]] = (),
    legacy_title_folds: list[tuple[str, str, list[str]]] = (),
    title_hashes_by_sid: dict[tuple[str, str], set[str]] | None = None,
    missing_keys: set[tuple[str, str]] | frozenset[tuple[str, str]] = frozenset(),
    positional_keys: set[tuple[str, str]] | frozenset[tuple[str, str]] = frozenset(),
    session_hmac_key: bytes | None = None,
    now: str | None = None,
) -> tuple[bool, str]:
    """Persist reconciled aliases, sibling guards, observed post-edit hashes, scrubbed title hashes, and legacy folds durably into brain.sqlite3.

    Returns `(True, "")` on durable commit (or when nothing needs mirroring) and `(False, reason)` on lock/write error.
    """
    th_map = title_hashes_by_sid or {}
    if not updates_by_sid and not legacy_folds and not legacy_title_folds and not th_map and not missing_keys and not positional_keys:
        return True, ""
    toml_path = Path(instance_dir).expanduser() / "brain.toml"
    cfg_scope = "personal"
    if toml_path.is_file():
        try:
            cfg = load_config(instance_dir)
        except Exception as exc:
            return False, str(exc)
        cfg_scope = str(getattr(cfg, "scope", "shared") or "shared").strip().lower()
        if cfg_scope not in ("personal", "work"):
            return True, ""
    from brill_brain.ledger import (
        _upsert_session_title_tombstone_in_tx,
        _upsert_session_turn_tombstone_in_tx,
    )
    from brill_brain.store import ensure_maintenance_table

    ts = now or utc_now()
    has_keyed_digests = bool(
        th_map
        or any(h.startswith("hmac:") for _al, _sb, hs in updates_by_sid.values() for h in hs)
    )
    try:
        lcon = connect_ledger_rw(instance_dir)
    except Exception as exc:
        return False, str(exc)
    try:
        lcon.execute("BEGIN IMMEDIATE")
        ledger_hmac_key = read_vault_hmac_key(lcon)
        if has_keyed_digests:
            if ledger_hmac_key is None:
                if session_hmac_key is not None:
                    ensure_maintenance_table(lcon)
                    lcon.execute(
                        "INSERT OR IGNORE INTO maintenance_state (key, value, updated_at) VALUES ('vault_hmac_key', ?, ?)",
                        (session_hmac_key.hex(), ts),
                    )
                else:
                    lcon.rollback()
                    return False, "target ledger is missing vault_hmac_key required to verify mirrored HMAC tombstones"
            elif session_hmac_key is not None and ledger_hmac_key != session_hmac_key:
                lcon.rollback()
                return False, "vault_hmac_key mismatch between brain.sqlite3 and sessions.sqlite3"
        for f_sid, parent_tk, bare_alias_mk in legacy_folds:
            p_base = f"{f_sid}#key:{quote(parent_tk, safe=':_-.')}"
            p_at = f"{p_base}@"
            p_pipe = f"{p_base}|"
            prow = lcon.execute(
                """
                SELECT space FROM content_tombstones
                WHERE target_type = 'session'
                  AND (target_id = ? OR substr(target_id, 1, length(?)) = ? OR substr(target_id, 1, length(?)) = ?)
                LIMIT 1
                """,
                (p_base, p_at, p_at, p_pipe, p_pipe),
            ).fetchone()
            if prow is None:
                continue
            p_space = str(prow["space"])
            b_tid = f"{f_sid}#key:{quote(bare_alias_mk, safe=':_-.')}"
            brow = lcon.execute(
                "SELECT id, content_sha256 FROM content_tombstones WHERE space = ? AND target_type = 'session' AND target_id = ?",
                (p_space, b_tid),
            ).fetchone()
            add_hs = _split_tomb_hashes(str(brow["content_sha256"] or "")) if brow is not None else []
            _upsert_session_turn_tombstone_in_tx(
                lcon,
                space=p_space,
                sid=f_sid,
                orig_mk=parent_tk,
                h12=None,
                add_hashes=add_hs,
                add_alias_h16s=[_msg_key_h16(bare_alias_mk)],
                reason_code="legacy_tombstone_migration",
                actor="system",
                now=ts,
                insert_if_missing=False,
            )
            if brow is not None:
                lcon.execute("DELETE FROM content_tombstones WHERE id = ?", (int(brow[0]),))

        for lt_sid, lt_old_tid, lt_ths in legacy_title_folds:
            if not lt_sid or not lt_old_tid or not lt_ths:
                continue
            lt_row = lcon.execute(
                "SELECT id, space FROM content_tombstones WHERE target_type = 'session' AND target_id = ?",
                (lt_old_tid,),
            ).fetchone()
            if lt_row is None:
                continue
            _upsert_session_title_tombstone_in_tx(
                lcon,
                space=str(lt_row["space"]),
                sid=lt_sid,
                add_title_hashes=lt_ths,
                reason_code="legacy_tombstone_migration",
                actor="system",
                now=ts,
            )
            lcon.execute("DELETE FROM content_tombstones WHERE id = ?", (int(lt_row["id"]),))

        all_mirror_keys = set(updates_by_sid.keys()) | set(th_map.keys()) | set(missing_keys) | set(positional_keys)
        for u_sid, u_tk in sorted(all_mirror_keys):
            if not u_sid:
                continue
            u_al, u_sb, u_hs = updates_by_sid.get((u_sid, u_tk), (set(), set(), set()))
            u_th = th_map.get((u_sid, u_tk), set())
            u_pos = (u_sid, u_tk) in positional_keys
            if not u_tk:
                if u_th:
                    _upsert_session_title_tombstone_in_tx(
                        lcon,
                        space=cfg_scope,
                        sid=u_sid,
                        add_title_hashes=sorted(u_th),
                        reason_code="turn_tombstone_reconcile",
                        actor="system",
                        now=ts,
                    )
                continue
            if not u_al and not u_sb and not u_hs and not u_th and not u_pos and (u_sid, u_tk) not in missing_keys:
                continue
            u_base = f"{u_sid}#key:{quote(u_tk, safe=':_-.')}"
            u_at = f"{u_base}@"
            u_pipe = f"{u_base}|"
            urow = lcon.execute(
                """
                SELECT space FROM content_tombstones
                WHERE target_type = 'session'
                  AND (target_id = ? OR substr(target_id, 1, length(?)) = ? OR substr(target_id, 1, length(?)) = ?)
                LIMIT 1
                """,
                (u_base, u_at, u_at, u_pipe, u_pipe),
            ).fetchone()
            target_space = str(urow["space"]) if urow is not None else cfg_scope
            _upsert_session_turn_tombstone_in_tx(
                lcon,
                space=target_space,
                sid=u_sid,
                orig_mk=u_tk,
                h12=None,
                add_hashes=sorted(u_hs),
                add_alias_h16s=sorted(u_al),
                add_sib_h8s=sorted(u_sb),
                add_title_hashes=sorted(u_th),
                positional_key=u_pos,
                reason_code="turn_tombstone_reconcile",
                actor="system",
                now=ts,
                insert_if_missing=True,
            )
        lcon.commit()
        return True, ""
    except sqlite3.Error as exc:
        if lcon.in_transaction:
            lcon.rollback()
        return False, str(exc)
    finally:
        lcon.close()


def _load_session_turn_tombstones_from_con(
    lcon: sqlite3.Connection,
    *,
    sessions_con: sqlite3.Connection | None = None,
    is_shared_vault: bool = False,
    hmac_key: bytes | None = None,
    collect_migrations: dict | None = None,
) -> dict[str, list[TurnTombstone]]:
    """Build the ONE canonical per-session list of TurnTombstone records from brain.sqlite3 + reconciled_tombstones.

    Explicitly migrates legacy Pass-9/10/11 duplicate alias rows and legacy empty-hash sibling tombstones.
    """
    recon_map = _load_reconciled_tombstones_map(sessions_con)
    recon_th_map = _load_reconciled_title_hashes_map(sessions_con)
    eff_hmac_key = hmac_key if hmac_key is not None else read_vault_hmac_key(lcon)
    acc_order: dict[str, list[str]] = {}
    acc: dict[str, dict[str, dict]] = {}
    title_only_hashes_by_sid: dict[str, set[str]] = {}

    def _add_entry(
        sid: str,
        tk: str,
        spec: tuple[str, str | None] | None,
        hashes: set[str],
        aliases: set[str],
        sibs: set[str],
        froms: set[str],
        forgotten_at: str = "",
        title_hashes: set[str] | frozenset[str] = frozenset(),
        erased_seqs: set[int] | frozenset[int] = frozenset(),
        positional_key: bool = False,
        primary_ts_h12: str = "",
        trim_hashes: set[str] | frozenset[str] = frozenset(),
        orig_legacy_h8: str = "",
    ) -> None:
        s_map = acc.setdefault(sid, {})
        if tk not in s_map:
            acc_order.setdefault(sid, []).append(tk)
            s_map[tk] = {
                "spec": spec,
                "hashes": set(hashes),
                "aliases": set(aliases),
                "sibs": set(sibs),
                "froms": set(froms),
                "title_hashes": set(title_hashes),
                "erased_seqs": set(erased_seqs),
                "positional_key": bool(positional_key),
                "primary_ts_h12": str(primary_ts_h12 or ""),
                "trim_hashes": set(trim_hashes),
                "orig_legacy_h8": str(orig_legacy_h8 or ""),
                "forgotten_ats": ({forgotten_at} if forgotten_at else set()),
                "has_h12": bool(spec is not None and spec[1]),
            }
        else:
            ent = s_map[tk]
            if ent["spec"] is None or (spec is not None and spec[1] and not ent["spec"][1]):
                ent["spec"] = spec
            if spec is not None and spec[1]:
                ent["has_h12"] = True
            ent["hashes"].update(hashes)
            ent["aliases"].update(aliases)
            ent["sibs"].update(sibs)
            ent["froms"].update(froms)
            ent["title_hashes"].update(title_hashes)
            ent["erased_seqs"].update(erased_seqs)
            if positional_key:
                ent["positional_key"] = True
            if primary_ts_h12 and not ent["primary_ts_h12"]:
                ent["primary_ts_h12"] = str(primary_ts_h12)
            ent["trim_hashes"].update(trim_hashes)
            if orig_legacy_h8 and not ent["orig_legacy_h8"]:
                ent["orig_legacy_h8"] = str(orig_legacy_h8)
            if forgotten_at:
                ent["forgotten_ats"].add(forgotten_at)

    try:
        trows = lcon.execute(
            "SELECT target_id, content_sha256, forgotten_at FROM content_tombstones WHERE target_type = 'session' ORDER BY id ASC"
        ).fetchall()
    except sqlite3.OperationalError:
        trows = []

    for tr in trows:
        tid = str(tr["target_id"] or "")
        ch_list = [] if is_shared_vault else _split_tomb_hashes(str(tr["content_sha256"] or ""))
        fgt_at = str(tr["forgotten_at"] or "")
        if "#key:" in tid:
            sid_k, key_part = tid.split("#key:", 1)
            if not sid_k:
                continue
            spec_k, _hm, sib_k, from_k, alias_k = _parse_key_spec_meta(key_part)
            th_k = frozenset() if is_shared_vault else _parse_key_spec_title_hashes(key_part)
            sq_k = _parse_key_spec_erased_seqs(key_part)
            pos_k = _parse_key_spec_positional(key_part)
            ts_k = _parse_key_spec_ts_h12(key_part)
            pt_k = frozenset() if is_shared_vault else _parse_key_spec_trim_hashes(key_part)
            ok_k = _parse_key_spec_orig_legacy_h8(key_part)
            if not spec_k[0]:
                continue
            # Migrate legacy Pass-15 (`a4a99ba`) `#key:__scrubbed_title__|th:...` title-only tombstones cleanly
            # into `#title|th:` so legitimate messages literally named `__scrubbed_title__` are never affected!
            if (
                spec_k[0] == "__scrubbed_title__"
                and spec_k[1] is None
                and not ch_list
                and not alias_k
                and not sib_k
                and not from_k
                and th_k
            ):
                title_only_hashes_by_sid.setdefault(sid_k, set()).update(th_k)
                if collect_migrations is not None:
                    collect_migrations.setdefault("title_folds", []).append((sid_k, tid, sorted(th_k)))
                continue
            _add_entry(
                sid_k,
                spec_k[0],
                spec_k,
                set(ch_list),
                set(alias_k),
                set(sib_k),
                set(from_k),
                fgt_at,
                title_hashes=th_k,
                erased_seqs=sq_k,
                positional_key=pos_k,
                primary_ts_h12=ts_k,
                trim_hashes=pt_k,
                orig_legacy_h8=ok_k,
            )
        elif "#title|" in tid:
            sid_t, title_part = tid.split("#title|", 1)
            th_t = frozenset() if is_shared_vault else _parse_key_spec_title_hashes(f"|{title_part}")
            if sid_t and th_t:
                title_only_hashes_by_sid.setdefault(sid_t, set()).update(th_t)
        else:
            sid_part = tid.split("#", 1)[0].strip() if "#" in tid else tid.strip()
            if sid_part and ch_list:
                tk_h = f"__hash__:{ch_list[0]}"
                _add_entry(sid_part, tk_h, None, set(ch_list), set(), set(), set(), fgt_at)

    # Read forgotten_messages once if sessions_con is available
    fm_rows: list[sqlite3.Row] = []
    fm_mkeys_by_sid: dict[str, set[str]] = {}
    fm_sib_kept_keys: set[tuple[str, str]] = set()
    fm_fgt_at_by_key: dict[tuple[str, str], str] = {}
    sess_meta_by_sid: dict[str, tuple[str, str, int, str]] = {}
    sess_src_cache: dict[str, list[tuple[int, str, str, str, str, float]] | None] = {}
    if sessions_con is not None:
        try:
            for s_arow in sessions_con.execute("SELECT id, harness, session_id, adapter_version, source_path FROM sessions").fetchall():
                sess_meta_by_sid[str(s_arow["id"] or "")] = (
                    str(s_arow["harness"] or ""),
                    str(s_arow["session_id"] or ""),
                    int(s_arow["adapter_version"] or 1),
                    str(s_arow["source_path"] or ""),
                )
        except sqlite3.OperationalError:
            pass
        try:
            fm_rows = sessions_con.execute(
                "SELECT session_fk, msg_key, content_sha256, forgotten_at FROM forgotten_messages"
            ).fetchall()
        except sqlite3.OperationalError:
            fm_rows = []
        for fr in fm_rows:
            sfk_f = str(fr["session_fk"] or "")
            fmk_f = str(fr["msg_key"] or "")
            fch_f = str(fr["content_sha256"] or "").strip()
            fat_f = str(fr["forgotten_at"] or "").strip()
            if sfk_f and fmk_f:
                fm_mkeys_by_sid.setdefault(sfk_f, set()).add(fmk_f)
                if fat_f:
                    fm_fgt_at_by_key[(sfk_f, fmk_f)] = fat_f
                if fch_f == "_sibling_kept_":
                    fm_sib_kept_keys.add((sfk_f, fmk_f))

    # 1. Fold legacy Pass-11 `new_mk|from:<h8(orig_mk)>` alias rows back into their parent orig_mk TurnTombstone
    for sid, s_map in acc.items():
        h8_to_tk = {_msg_key_h8(tk): tk for tk in s_map if not tk.startswith("__hash__:")}
        to_remove: list[str] = []
        for tk, ent in list(s_map.items()):
            if tk.startswith("__hash__:") or not ent["froms"]:
                continue
            parent_tk = next((h8_to_tk[fh] for fh in ent["froms"] if fh in h8_to_tk and h8_to_tk[fh] != tk), None)
            if parent_tk is not None:
                p_ent = s_map[parent_tk]
                p_ent["aliases"].add(_msg_key_h16(tk))
                p_ent["aliases"].update(ent["aliases"])
                p_ent["sibs"].update(ent["sibs"])
                p_ent["hashes"].update(ent["hashes"])
                to_remove.append(tk)
        for rtk in to_remove:
            s_map.pop(rtk, None)
            if sid in acc_order and rtk in acc_order[sid]:
                acc_order[sid].remove(rtk)

    # 2. Fold legacy Pass-9/10 (`115e9d2`, `a2c8931`) renamed-turn duplicate rows (`a@h12` + bare `b` with identical
    #    hashes and forgotten_at, where promoted `a` was not directly deleted from sessions.sqlite3) into ONE TurnTombstone!
    for sid, s_map in acc.items():
        fm_mkeys = fm_mkeys_by_sid.get(sid, set())
        to_remove_leg: list[str] = []
        for tk, ent in list(s_map.items()):
            if (
                tk.startswith("__hash__:")
                or ent["has_h12"]
                or ent["aliases"]
                or ent["sibs"]
                or ent["froms"]
                or not ent["hashes"]
                or not ent["forgotten_ats"]
            ):
                continue
            parent_tk = None
            for cand_tk, cand_ent in s_map.items():
                if cand_tk == tk or not cand_ent["has_h12"]:
                    continue
                if not (cand_ent["hashes"] & ent["hashes"]):
                    continue
                if not (cand_ent["forgotten_ats"] & ent["forgotten_ats"]):
                    continue
                if cand_tk in fm_mkeys:
                    continue
                if sessions_con is None and cand_ent["aliases"]:
                    continue
                parent_tk = cand_tk
                break
            if parent_tk is not None:
                p_ent = s_map[parent_tk]
                p_ent["aliases"].add(_msg_key_h16(tk))
                p_ent["hashes"].update(ent["hashes"])
                to_remove_leg.append(tk)
                if collect_migrations is not None:
                    collect_migrations.setdefault("folds", []).append((sid, parent_tk, tk))
        for rtk in to_remove_leg:
            s_map.pop(rtk, None)
            if sid in acc_order and rtk in acc_order[sid]:
                acc_order[sid].remove(rtk)

    # 3. Merge durable local reconciled_tombstones (alias_h16s, sib_h8s, observed post-edit hashes, title_hashes) into matching TurnTombstones,
    #    and queue any drift missing from brain.sqlite3 (covers 05f77ca upgrades, locked retries, and older-ledger restores).
    for (r_sid, r_tk), (r_al, r_sb, r_hs) in recon_map.items():
        s_map = acc.get(r_sid)
        if s_map and r_tk in s_map:
            missing_al = r_al - s_map[r_tk]["aliases"]
            missing_sb = r_sb - s_map[r_tk]["sibs"]
            missing_hs = (r_hs - s_map[r_tk]["hashes"]) if not is_shared_vault else set()
            if (missing_al or missing_sb or missing_hs) and collect_migrations is not None:
                upd_map = collect_migrations.setdefault("updates", {})
                slot = upd_map.setdefault((r_sid, r_tk), (set(), set(), set()))
                slot[0].update(missing_al)
                slot[1].update(missing_sb)
                slot[2].update(missing_hs)
            s_map[r_tk]["aliases"].update(r_al)
            s_map[r_tk]["sibs"].update(r_sb)
            if not is_shared_vault:
                s_map[r_tk]["hashes"].update(r_hs)
    if not is_shared_vault:
        for (r_sid, r_tk), r_th in recon_th_map.items():
            if not r_tk or (
                r_tk == "__scrubbed_title__"
                and r_tk not in acc.get(r_sid, {})
                and (r_sid, r_tk) not in recon_map
                and r_tk not in fm_mkeys_by_sid.get(r_sid, ())
            ):
                ledger_to = title_only_hashes_by_sid.get(r_sid, set())
                missing_to = r_th - ledger_to
                if missing_to and collect_migrations is not None:
                    collect_migrations.setdefault("title_hashes", {}).setdefault((r_sid, ""), set()).update(missing_to)
                title_only_hashes_by_sid.setdefault(r_sid, set()).update(r_th)
                continue
            s_map = acc.get(r_sid)
            if s_map and r_tk in s_map:
                missing_th = r_th - s_map[r_tk]["title_hashes"]
                if missing_th and collect_migrations is not None:
                    collect_migrations.setdefault("title_hashes", {}).setdefault((r_sid, r_tk), set()).update(missing_th)
                s_map[r_tk]["title_hashes"].update(r_th)

    # 4a. Promote reconciled_tombstones rows whose parent tombstone is missing from brain.sqlite3 FIRST
    #     (e.g. post-forget 05f77ca archive paired with pre-forget ledger), so Step 4b folds renamed
    #     forgotten_messages rows (e.g. `z`) INTO their canonical parent (`a` with `alias_h16s=[z], sib_h8s=[b]`)!
    for (r_sid, r_tk), (r_al, r_sb, r_hs) in recon_map.items():
        if not r_sid or not r_tk:
            continue
        s_map = acc.get(r_sid, {})
        if r_tk not in s_map:
            r_th = recon_th_map.get((r_sid, r_tk), set()) if not is_shared_vault else set()
            h_use = set() if is_shared_vault else set(r_hs)
            _add_entry(r_sid, r_tk, (r_tk, None), h_use, set(r_al), set(r_sb), set(), title_hashes=r_th)
            if not is_shared_vault and collect_migrations is not None:
                collect_migrations.setdefault("missing_keys", set()).add((r_sid, r_tk))
                if r_al or r_sb or h_use:
                    upd_map = collect_migrations.setdefault("updates", {})
                    slot = upd_map.setdefault((r_sid, r_tk), (set(), set(), set()))
                    slot[0].update(r_al)
                    slot[1].update(r_sb)
                    slot[2].update(h_use)
                if r_th:
                    collect_migrations.setdefault("title_hashes", {}).setdefault((r_sid, r_tk), set()).update(r_th)

    # 4b. Fold any standalone/legacy sessions.sqlite3.forgotten_messages rows into matching parents (or add if uncovered)
    for fr in fm_rows:
        sfk = str(fr["session_fk"] or "")
        fmk = str(fr["msg_key"] or "")
        fch = str(fr["content_sha256"] or "").strip()
        if not sfk or not fmk:
            continue
        fmk_h16 = _msg_key_h16(fmk)
        fmk_h8 = _msg_key_h8(fmk)
        s_map = acc.get(sfk, {})
        covered_tk = None
        covered_ent = None
        for tk, ent in s_map.items():
            sp = ent["spec"]
            if (
                (sp is not None and _key_spec_already_forgotten(sp, {fmk}))
                or fmk_h16 in ent["aliases"]
                or fmk_h8 in ent["froms"]
            ):
                covered_tk = tk
                covered_ent = ent
                break
        if covered_ent is not None and covered_tk is not None:
            if not is_shared_vault and fch and fch != "_sibling_kept_":
                add_fh = set(_split_tomb_hashes(fch)) - covered_ent["hashes"]
                if add_fh:
                    covered_ent["hashes"].update(add_fh)
                    if collect_migrations is not None:
                        upd_map = collect_migrations.setdefault("updates", {})
                        upd_map.setdefault((sfk, covered_tk), (set(), set(), set()))[2].update(add_fh)
        else:
            r_al, r_sb, r_hs = recon_map.get((sfk, fmk), (set(), set(), set()))
            r_th = recon_th_map.get((sfk, fmk), set()) if not is_shared_vault else set()
            h_set = set() if (is_shared_vault or not fch or fch == "_sibling_kept_") else set(_split_tomb_hashes(fch))
            if not is_shared_vault:
                h_set.update(r_hs)
            s_h, s_sid_raw, s_av, s_sp = sess_meta_by_sid.get(sfk, ("", "", 99, ""))
            pos_fm = False
            if s_av < 7 and fmk.isdigit():
                if sfk not in sess_src_cache:
                    sess_src_cache[sfk] = load_legacy_source_rows(s_h, s_sp, s_sid_raw)
                pos_fm = _is_legacy_positional_msg_key(
                    harness=s_h,
                    adapter_version=s_av,
                    msg_key=fmk,
                    source_rows=sess_src_cache[sfk],
                )
            _add_entry(
                sfk,
                fmk,
                (fmk, None),
                h_set,
                set(r_al),
                set(r_sb),
                set(),
                title_hashes=r_th,
                positional_key=pos_fm,
            )
            if not is_shared_vault and collect_migrations is not None:
                collect_migrations.setdefault("missing_keys", set()).add((sfk, fmk))
                if pos_fm:
                    collect_migrations.setdefault("positional_keys", set()).add((sfk, fmk))
                if r_al or r_sb or h_set:
                    upd_map = collect_migrations.setdefault("updates", {})
                    slot = upd_map.setdefault((sfk, fmk), (set(), set(), set()))
                    slot[0].update(r_al)
                    slot[1].update(r_sb)
                    slot[2].update(h_set)
                if r_th:
                    collect_migrations.setdefault("title_hashes", {}).setdefault((sfk, fmk), set()).update(r_th)

    # 5. Legacy sibling hash recovery (`115e9d2`, `a2c8931`, `c728d56`): those builds cleared content_sha256 to ''
    #    when identical surviving sibling(s) remained in sessions.sqlite3.messages! Always require exact `@h12`
    #    parity so edited siblings (`b:Y`) NEVER pollute `hashes`. On an UNTOUCHED live post-forget legacy archive
    #    (`_sibling_kept_` recorded, original key absent, and NOT re-imported after forget), protect surviving `h12`
    #    siblings (1, 2, or more!). If the session WAS re-imported after forget (e.g. `[z:X]` imported on legacy build)
    #    or is a pre-forget restored archive, never fabricate new sibling guards!
    if sessions_con is not None and not is_shared_vault and eff_hmac_key is not None:
        sids_needing_recovery: list[str] = []
        for sid, s_map in acc.items():
            if any(
                ent["has_h12"]
                and (
                    (not ent["hashes"])
                    or bool(ent["sibs"])
                    or (sid, (ent["spec"][0] if ent["spec"] is not None else tk)) in fm_sib_kept_keys
                )
                for tk, ent in s_map.items()
            ):
                sids_needing_recovery.append(sid)
        try:
            seq_row = sessions_con.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'messages'"
            ).fetchone()
            msg_seq_counter = int(seq_row[0]) if (seq_row is not None and seq_row[0] is not None) else 0
        except sqlite3.OperationalError:
            msg_seq_counter = 0
        for sid in sids_needing_recovery:
            try:
                srow_meta = sessions_con.execute(
                    "SELECT harness, session_id, fingerprint, title, cwds_json, started_at, updated_at FROM sessions WHERE id = ?",
                    (sid,),
                ).fetchone()
                surv_rows = sessions_con.execute(
                    "SELECT id, seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq ASC",
                    (sid,),
                ).fetchall()
            except sqlite3.OperationalError:
                continue
            if not surv_rows:
                continue
            # Detect whether this session row was freshly re-imported AFTER forget (as opposed to untouched since forget):
            # for jsonl: imports, `scrub_sessions_for_forget` deletes turns without recomputing `sessions.fingerprint`,
            # so `recomputed_fp == stored_fp` proves a post-forget re-import overwrote the session!
            jsonl_reimported = False
            if srow_meta is not None and str(srow_meta["fingerprint"] or "").startswith("jsonl:"):
                try:
                    cwds_l = json.loads(str(srow_meta["cwds_json"] or "[]"))
                    if not isinstance(cwds_l, list):
                        cwds_l = []
                except ValueError:
                    cwds_l = []
                fp_check = {
                    "harness": str(srow_meta["harness"] or ""),
                    "session_id": str(srow_meta["session_id"] or ""),
                    "title": str(srow_meta["title"] or ""),
                    "cwds": cwds_l,
                    "started_at": float(srow_meta["started_at"] or 0.0),
                    "updated_at": float(srow_meta["updated_at"] or 0.0),
                    "messages": [
                        (
                            str(r["msg_key"] or ""),
                            str(r["role"] or ""),
                            str(r["content"] or ""),
                            float(r["timestamp"] or 0.0),
                        )
                        for r in surv_rows
                    ],
                }
                recomp = "jsonl:" + hashlib.sha256(
                    json.dumps(fp_check, sort_keys=True, ensure_ascii=False).encode("utf-8")
                ).hexdigest()[:24]
                if recomp == str(srow_meta["fingerprint"]):
                    jsonl_reimported = True

            s_map = acc[sid]
            for tk, ent in s_map.items():
                sp = ent["spec"]
                h12_want = sp[1] if (sp is not None and sp[1]) else None
                orig_mk_want = sp[0] if sp is not None else tk
                if not h12_want:
                    continue
                orig_mk_present = any(str(sr["msg_key"] or "") == orig_mk_want for sr in surv_rows)
                matched_fm_key = (
                    orig_mk_want
                    if (sid, orig_mk_want) in fm_sib_kept_keys
                    else next(
                        (
                            fm_k
                            for fm_k in fm_mkeys_by_sid.get(sid, ())
                            if (sid, fm_k) in fm_sib_kept_keys and _msg_key_h16(fm_k) in ent["aliases"]
                        ),
                        None,
                    )
                )
                h12_matches: list[tuple[str, str]] = []
                for sr in surv_rows:
                    smk = str(sr["msg_key"] or "")
                    srole = str(sr["role"] or "")
                    scont = str(sr["content"] or "")
                    if not smk or smk == orig_mk_want or not scont or truth.is_trivial_scalar_value(scont):
                        continue
                    if any(_turn_content_h12(r_try, scont) == h12_want for r_try in (srole, "user", "assistant")):
                        h12_matches.append((_msg_key_h8(smk), scont))
                if not h12_matches:
                    continue

                non_jsonl_reimported = False
                if not jsonl_reimported and srow_meta is not None and matched_fm_key is not None:
                    fat_s = fm_fgt_at_by_key.get((sid, matched_fm_key), "")
                    if fat_s:
                        try:
                            fat_ts = truth.parse_iso_utc(fat_s)
                        except truth.TruthValidationError:
                            fat_ts = None
                        if fat_ts is not None and float(srow_meta["updated_at"] or 0.0) >= fat_ts + 1.0:
                            non_jsonl_reimported = True
                surv_mkeys_h8 = {_msg_key_h8(str(sr["msg_key"] or "")) for sr in surv_rows if sr["msg_key"]}
                known_sib_absent = bool(ent["sibs"] and not any(sh in surv_mkeys_h8 for sh in ent["sibs"]))
                has_seq_gap = [int(r["seq"]) for r in surv_rows] != list(range(1, len(surv_rows) + 1))
                max_msg_id = max(int(r["id"]) for r in surv_rows)
                has_deleted_tail = bool(not has_seq_gap and msg_seq_counter == max_msg_id + 1)
                was_deleted_in_place = has_seq_gap or has_deleted_tail
                is_untouched_legacy_post_forget = (
                    not orig_mk_present
                    and matched_fm_key is not None
                    and not jsonl_reimported
                    and not non_jsonl_reimported
                    and not known_sib_absent
                )
                rec_hs: set[str] = set()
                rec_sbs: set[str] = set()
                if is_untouched_legacy_post_forget and was_deleted_in_place:
                    for smk_h8, scont in h12_matches:
                        rh = compute_content_hmac(eff_hmac_key, scont)
                        if rh:
                            rec_hs.add(rh)
                        rec_sbs.add(smk_h8)
                elif ent["sibs"]:
                    for smk_h8, scont in h12_matches:
                        if smk_h8 in ent["sibs"]:
                            rh = compute_content_hmac(eff_hmac_key, scont)
                            if rh:
                                rec_hs.add(rh)
                else:
                    for smk_h8, scont in h12_matches:
                        rh = compute_content_hmac(eff_hmac_key, scont)
                        if rh:
                            rec_hs.add(rh)
                new_hs = rec_hs - ent["hashes"]
                new_sbs = rec_sbs - ent["sibs"]
                if new_hs or new_sbs:
                    ent["hashes"].update(new_hs)
                    ent["sibs"].update(new_sbs)
                    if collect_migrations is not None:
                        upd_map = collect_migrations.setdefault("updates", {})
                        slot = upd_map.setdefault((sid, tk), (set(), set(), set()))
                        slot[1].update(new_sbs)
                        slot[2].update(new_hs)

    result: dict[str, list[TurnTombstone]] = {}
    all_sids = list(acc_order.keys())
    for sid_to in title_only_hashes_by_sid:
        if sid_to not in acc_order:
            all_sids.append(sid_to)
    for sid in all_sids:
        s_map = acc.get(sid, {})
        tlist = [
            TurnTombstone(
                session_fk=sid,
                tomb_key=tk,
                primary_spec=s_map[tk]["spec"],
                alias_h16s=frozenset(s_map[tk]["aliases"]),
                sib_h8s=frozenset(s_map[tk]["sibs"]),
                hashes=frozenset(s_map[tk]["hashes"]),
                from_h8s=frozenset(s_map[tk]["froms"]),
                allow_h12_fallback=bool(
                    not is_shared_vault
                    and s_map[tk]["spec"] is not None
                    and s_map[tk]["spec"][1]
                ),
                title_hashes=frozenset(s_map[tk]["title_hashes"]),
                erased_seqs=frozenset(s_map[tk]["erased_seqs"]),
                positional_key=bool(s_map[tk]["positional_key"]),
                primary_ts_h12=str(s_map[tk]["primary_ts_h12"] or ""),
                trim_hashes=frozenset(s_map[tk]["trim_hashes"]),
                orig_legacy_h8=str(s_map[tk]["orig_legacy_h8"] or ""),
                title_only=False,
            )
            for tk in acc_order.get(sid, ())
            if tk in s_map
        ]
        if sid in title_only_hashes_by_sid:
            tlist.append(
                TurnTombstone(
                    session_fk=sid,
                    tomb_key="",
                    primary_spec=None,
                    title_hashes=frozenset(title_only_hashes_by_sid[sid]),
                    title_only=True,
                )
            )
        result[sid] = tlist
    return result


def reconcile_turn_tombstones(
    messages: list[tuple[str, str, str]],
    tombstones: list[TurnTombstone],
    hmac_key: bytes | None,
    *,
    legacy_archive: bool = False,
    explicit_timestamps: list[float] | None = None,
) -> tuple[set[int], dict[str, tuple[set[str], set[str], set[str]]], dict[int, str], set[str]]:
    """Pure, deterministic exact-identity turn reconciliation used identically across import, purge, scrub, and read guards.

    Returns `(suppressed_indices, discovered_updates, suppressed_by_tomb_key, satisfied_tkeys)` where
    `discovered_updates[tomb_key] = (new_alias_h16s, new_sib_h8s, new_hashes)`.
    """
    suppressed_indices: set[int] = set()
    discovered_updates: dict[str, tuple[set[str], set[str], set[str]]] = {}
    suppressed_by_tomb_key: dict[int, str] = {}
    satisfied_tkeys: set[str] = set()

    if not tombstones or not messages:
        return suppressed_indices, discovered_updates, suppressed_by_tomb_key, satisfied_tkeys

    body_tombs = [t for t in tombstones if not t.title_only]
    if not body_tombs:
        return suppressed_indices, discovered_updates, suppressed_by_tomb_key, satisfied_tkeys

    norm_ts: list[float] = [
        _normalize_epoch_seconds(float(explicit_timestamps[i] or 0.0))
        if (explicit_timestamps is not None and i < len(explicit_timestamps))
        else 0.0
        for i in range(len(messages))
    ]

    # Step 1: Direct primary_spec / alias / from_h8 / orig_legacy_h8 match WITH exact content hash (or exact h12).
    same_ts_family_satisfied: set[str] = set()
    primary_ts_suppressed: set[str] = set()
    orig_exact_satisfied: set[str] = set()

    # Exact-twin slot swap guard (`[X@t1, X@t1, ...] -> forget #1 -> [X.@t1, X@t1, ...]`):
    # When surviving exact same-timestamp twins (`~2`..`~n` in `sib_h8s`) shift down into `#1`'s primary key slot
    # after `#1` is edited to `X.@t1`, protect all unchanged surviving twins (up to `len(twin_mks)`) while letting
    # the edited `X.@t1` satisfy the tombstone in Step 3.
    twin_slot_protected: dict[str, set[int]] = {}
    for t in body_tombs:
        if not (t.trim_hashes and t.primary_spec is not None and t.primary_spec[1]):
            continue
        twin_mks = _exact_same_ts_twin_keys(t)
        if not twin_mks:
            continue
        exact_at_t1: list[int] = []
        edited_at_t1: list[int] = []
        for i_chk, (mk_c, role_c, cont_c) in enumerate(messages):
            if not _at_primary_ts(t, role_c, norm_ts[i_chk]):
                continue
            if not _same_ts_key_family(t, mk_c, allow_same_key=True):
                continue
            if _turn_content_h12(role_c, cont_c) == t.primary_spec[1]:
                exact_at_t1.append(i_chk)
            elif (
                not _is_protected_sibling(mk_c, role_c, norm_ts[i_chk], t, exact_content_phase=False)
                and _text_matches_trim_hashes(cont_c, hmac_key, t.trim_hashes)
            ):
                edited_at_t1.append(i_chk)
        if 1 <= len(exact_at_t1) <= len(twin_mks) and len(edited_at_t1) >= 1:
            twin_slot_protected[t.tomb_key] = set(exact_at_t1)

    for idx, (mk, role, content) in enumerate(messages):
        mk_h16 = _msg_key_h16(mk)
        mk_h8 = _msg_key_h8(mk)
        ts_i = norm_ts[idx]
        for t in body_tombs:
            if idx in twin_slot_protected.get(t.tomb_key, ()):
                continue
            if _is_protected_sibling(mk, role, ts_i, t, exact_content_phase=True):
                continue
            primary_hit = bool(
                t.primary_spec is not None
                and _turn_matches_key_specs(
                    mk,
                    role,
                    content,
                    {t.primary_spec},
                    explicit_ts=ts_i,
                    allow_dup_to_unique=(not bool(t.sib_h8s)),
                    primary_ts_h12=t.primary_ts_h12,
                )
            )
            legacy_ok_hit = bool(t.positional_key and t.orig_legacy_h8 and mk_h8 == t.orig_legacy_h8)
            alias_hit = bool((mk_h16 in t.alias_h16s) or (mk_h8 in t.from_h8s) or legacy_ok_hit)
            if not (primary_hit or alias_hit):
                continue
            if (t.positional_key and not alias_hit) or legacy_ok_hit:
                if t.hashes:
                    if not _text_matches_turn_hashes(content, hmac_key, set(t.hashes)):
                        continue
                elif t.primary_spec is not None and t.primary_spec[1]:
                    if _turn_content_h12(role, content) != t.primary_spec[1]:
                        continue
                else:
                    continue
            elif t.hashes and not _text_matches_turn_hashes(content, hmac_key, set(t.hashes)):
                continue
            suppressed_indices.add(idx)
            satisfied_tkeys.add(t.tomb_key)
            if t.primary_spec is None or not t.primary_spec[1] or _turn_content_h12(role, content) == t.primary_spec[1]:
                orig_exact_satisfied.add(t.tomb_key)
            if _at_primary_ts(t, role, ts_i):
                primary_ts_suppressed.add(t.tomb_key)
            if _same_ts_key_family(t, mk):
                same_ts_family_satisfied.add(t.tomb_key)
            if idx not in suppressed_by_tomb_key:
                suppressed_by_tomb_key[idx] = t.tomb_key
            if legacy_ok_hit and not legacy_archive and mk_h16 not in t.alias_h16s:
                discovered_updates.setdefault(t.tomb_key, (set(), set(), set()))[0].add(mk_h16)

    # Step 2: Bounded 1-turn EXACT content-hash AND original `@h12` fallback for UNSATISFIED tombstones.
    # Runs BEFORE key-only edit suppression (Step 3) so `[a:X., c:X, k]` and `[c:X, a:X., k]` both suppress
    # `c:X` here AND edited original `a:X.` in Step 3 without ever confusing distinct tokens like C++ vs C#!
    for t in body_tombs:
        if t.tomb_key in satisfied_tkeys:
            continue
        matched_step2 = False
        if t.hashes:
            t_hashes = set(t.hashes)
            for idx, (mk, role, content) in enumerate(messages):
                if idx in suppressed_indices:
                    continue
                if twin_slot_protected.get(t.tomb_key) == idx:
                    continue
                if _is_protected_sibling(mk, role, norm_ts[idx], t, exact_content_phase=True):
                    continue
                if _text_matches_turn_hashes(content, hmac_key, t_hashes):
                    suppressed_indices.add(idx)
                    satisfied_tkeys.add(t.tomb_key)
                    if t.primary_spec is None or not t.primary_spec[1] or _turn_content_h12(role, content) == t.primary_spec[1]:
                        orig_exact_satisfied.add(t.tomb_key)
                    if _at_primary_ts(t, role, norm_ts[idx]):
                        primary_ts_suppressed.add(t.tomb_key)
                    if _same_ts_key_family(t, mk):
                        same_ts_family_satisfied.add(t.tomb_key)
                    suppressed_by_tomb_key[idx] = t.tomb_key
                    mk_h16 = _msg_key_h16(mk)
                    if (
                        not (legacy_archive and mk.isdigit())
                        and mk_h16 not in t.alias_h16s
                        and (t.primary_spec is None or mk != t.primary_spec[0])
                    ):
                        upd = discovered_updates.setdefault(t.tomb_key, (set(), set(), set()))
                        upd[0].add(mk_h16)
                    matched_step2 = True
                    break
        if not matched_step2 and t.allow_h12_fallback and t.primary_spec is not None and t.primary_spec[1]:
            h12_want = t.primary_spec[1]
            for idx, (mk, role, content) in enumerate(messages):
                if idx in suppressed_indices:
                    continue
                if twin_slot_protected.get(t.tomb_key) == idx:
                    continue
                if _is_protected_sibling(mk, role, norm_ts[idx], t, exact_content_phase=True):
                    continue
                if not content or truth.is_trivial_scalar_value(content):
                    continue
                if any(_turn_content_h12(r_try, content) == h12_want for r_try in (role, "user", "assistant")):
                    suppressed_indices.add(idx)
                    satisfied_tkeys.add(t.tomb_key)
                    orig_exact_satisfied.add(t.tomb_key)
                    if _at_primary_ts(t, role, norm_ts[idx]):
                        primary_ts_suppressed.add(t.tomb_key)
                    if _same_ts_key_family(t, mk):
                        same_ts_family_satisfied.add(t.tomb_key)
                    suppressed_by_tomb_key[idx] = t.tomb_key
                    mk_h16 = _msg_key_h16(mk)
                    upd = discovered_updates.setdefault(t.tomb_key, (set(), set(), set()))
                    if not (legacy_archive and mk.isdigit()) and mk_h16 not in t.alias_h16s and mk != t.primary_spec[0]:
                        upd[0].add(mk_h16)
                    if hmac_key is not None:
                        rh = compute_content_hmac(hmac_key, content)
                        if rh and rh not in t.hashes:
                            upd[2].add(rh)
                    break

    # Step 2b: Bounded 1-turn trailing-punctuation match within the SAME timestamp key family (`dup~t` / `ht:` / `|ts:`)
    # for STILL-UNSATISFIED tombstones with NO pre-existing real sibling (`not has_real_sib`) BEFORE Step 3 runs key-only
    # suppression — catches edited timestamp swaps like `[Y@t1, X.@t2]` while preserving moved pre-existing `X.` siblings!
    for t in body_tombs:
        if t.tomb_key in satisfied_tkeys or not t.trim_hashes:
            continue
        slot_k_2b = _primary_ts_slot_key(t)
        only_slot_2b = bool(slot_k_2b and t.sib_h8s == frozenset({_msg_key_h8(slot_k_2b)}))
        if t.sib_h8s and not only_slot_2b:
            continue
        for idx, (mk, role, content) in enumerate(messages):
            if idx in suppressed_indices:
                continue
            if _is_protected_sibling(mk, role, norm_ts[idx], t, exact_content_phase=False):
                continue
            if not _same_ts_key_family(t, mk):
                continue
            if _text_matches_trim_hashes(content, hmac_key, t.trim_hashes):
                suppressed_indices.add(idx)
                satisfied_tkeys.add(t.tomb_key)
                if _at_primary_ts(t, role, norm_ts[idx]):
                    primary_ts_suppressed.add(t.tomb_key)
                same_ts_family_satisfied.add(t.tomb_key)
                suppressed_by_tomb_key[idx] = t.tomb_key
                mk_h16 = _msg_key_h16(mk)
                if (
                    not (legacy_archive and mk.isdigit())
                    and mk_h16 not in t.alias_h16s
                    and (t.primary_spec is None or mk != t.primary_spec[0])
                ):
                    discovered_updates.setdefault(t.tomb_key, (set(), set(), set()))[0].add(mk_h16)
                break

    # Step 3: Key-only direct edit suppression for non-positional explicit IDs, timestamp-anchored `ht:` keys,
    # unified idempotent timestamp-family trailing-punctuation edits, offline pre-v7 restores, and learned aliases.
    # Runs even when `t` was already satisfied in Step 1/2 so `[a:X., c:X, k]` and `[X@t1, X.@t2]` clear on first pass!
    for idx, (mk, role, content) in enumerate(messages):
        if idx in suppressed_indices:
            continue
        mk_h16 = _msg_key_h16(mk)
        mk_h8 = _msg_key_h8(mk)
        ts_i = norm_ts[idx]
        for t in body_tombs:
            if twin_slot_protected.get(t.tomb_key) == idx:
                continue
            is_prot_sib = _is_protected_sibling(mk, role, ts_i, t, exact_content_phase=False)
            slot_k = _primary_ts_slot_key(t)
            only_slot_guard = bool(slot_k and t.sib_h8s == frozenset({_msg_key_h8(slot_k)}))
            has_real_sib = bool(t.sib_h8s) and not only_slot_guard
            reassigned_primary_slot = bool(
                slot_k
                and (
                    mk == slot_k
                    or (
                        _at_primary_ts(t, role, ts_i)
                        and not mk.startswith(("h:", "ht:"))
                        and _DUP_TS_SUFFIX_RE.search(mk) is None
                        and _DUP_KEY_SUFFIX_RE.search(mk) is None
                        and mk == _dup_base_id(slot_k)
                    )
                )
            )
            # Unified idempotent timestamp-family trailing-punctuation rule:
            # - Preserves pre-existing siblings (`is_prot_sib`) and moved siblings when `has_real_sib` is True,
            #   while still suppressing an edited forgotten turn sitting right at `primary_ts` (`[X!@t1, X.@t1]`
            #   and `[X.@t1, X@t1]`) when `t` is not yet satisfied.
            # - Uses `orig_exact_satisfied` (exact original `@h12`, NOT mutated edited alias `X.`) so repeated
            #   shifted replays (`[X@t1, X.@t2] -> [X.@t2, X@t3]`) keep suppressing original `X` while still
            #   preserving an untouched exact twin when original `X@t1` was already matched!
            is_orig_exact_twin = bool(
                t.primary_spec is not None
                and t.primary_spec[1]
                and _turn_content_h12(role, content) == t.primary_spec[1]
            )
            can_trim_on_slot = (
                (not has_real_sib)
                and (
                    (not is_prot_sib)
                    or (
                        only_slot_guard
                        and reassigned_primary_slot
                        and t.tomb_key not in primary_ts_suppressed
                    )
                )
            ) or (
                has_real_sib
                and (not is_prot_sib)
                and _at_primary_ts(t, role, ts_i)
                and (not is_orig_exact_twin)
            )
            ts_family_trim_match = bool(
                can_trim_on_slot
                and t.trim_hashes
                and (t.tomb_key not in orig_exact_satisfied or not is_orig_exact_twin)
                and (
                    _same_ts_key_family(t, mk, allow_same_key=True)
                    or reassigned_primary_slot
                )
                and _text_matches_trim_hashes(content, hmac_key, t.trim_hashes)
            )
            if is_prot_sib and not ts_family_trim_match:
                continue
            key_match = bool(
                not is_prot_sib
                and not t.positional_key
                and t.tomb_key not in same_ts_family_satisfied
                and t.primary_spec is not None
                and _turn_matches_key_specs(
                    mk,
                    role,
                    content,
                    {t.primary_spec},
                    explicit_ts=ts_i,
                    allow_dup_to_unique=(not bool(t.sib_h8s)),
                    primary_ts_h12=t.primary_ts_h12,
                )
            )
            ht_exact_match = bool(
                not is_prot_sib
                and t.tomb_key not in same_ts_family_satisfied
                and t.primary_spec is not None
                and t.primary_spec[0].startswith("ht:")
                and mk == t.primary_spec[0]
            )
            offline_ts_numeric_match = bool(
                not is_prot_sib
                and t.positional_key
                and t.tomb_key not in satisfied_tkeys
                and t.primary_spec is not None
                and t.primary_spec[0].startswith("ht:")
                and len(t.primary_spec[0]) == 19
                and mk.isdigit()
                and ts_i > 0.0
                and _ts_h16(role, ts_i) == t.primary_spec[0][3:]
            )
            # Offline pre-v7 undated explicit numeric IDs (e.g. `401:X` forgotten offline, restored as `401:X.`):
            # requires BOTH the exact original pre-v7 numeric key (`orig_legacy_h8`) AND trailing-punct match (`trim_hashes`)
            # so unrelated turns imported under `"2"`/`"3"`/`"1"` are never touched!
            offline_legacy_key_trim_match = bool(
                not is_prot_sib
                and t.positional_key
                and t.tomb_key not in satisfied_tkeys
                and t.orig_legacy_h8
                and mk_h8 == t.orig_legacy_h8
                and t.trim_hashes
                and _text_matches_trim_hashes(content, hmac_key, t.trim_hashes)
            )
            is_ts_synth_key = bool(
                (mk.startswith("ht:") and len(mk) == 19)
                or (not mk.startswith(("h:", "ht:")) and _DUP_TS_SUFFIX_RE.search(mk) is not None)
            )
            alias_match = bool(
                not is_prot_sib
                and not (legacy_archive and mk.isdigit())
                and ((mk_h16 in t.alias_h16s) or (mk_h8 in t.from_h8s))
                and (
                    not is_ts_synth_key
                    or (t.primary_spec is not None and mk == t.primary_spec[0])
                    or (t.trim_hashes and _text_matches_trim_hashes(content, hmac_key, t.trim_hashes))
                )
            )
            if not (
                key_match
                or ts_family_trim_match
                or ht_exact_match
                or offline_ts_numeric_match
                or offline_legacy_key_trim_match
                or alias_match
            ):
                continue
            suppressed_indices.add(idx)
            satisfied_tkeys.add(t.tomb_key)
            if _at_primary_ts(t, role, ts_i):
                primary_ts_suppressed.add(t.tomb_key)
            if idx not in suppressed_by_tomb_key:
                suppressed_by_tomb_key[idx] = t.tomb_key
            if (
                (offline_ts_numeric_match or offline_legacy_key_trim_match or ts_family_trim_match)
                and not legacy_archive
                and mk_h16 not in t.alias_h16s
                and (t.primary_spec is None or mk != t.primary_spec[0])
            ):
                discovered_updates.setdefault(t.tomb_key, (set(), set(), set()))[0].add(mk_h16)

    # Step 4: Surviving sibling discovery for SATISFIED tombstones (exact content hash & exact `@h12`)
    for t in body_tombs:
        if t.tomb_key not in satisfied_tkeys:
            continue
        t_hashes = set(t.hashes) if t.hashes else set()
        h12_want = (
            t.primary_spec[1]
            if (t.allow_h12_fallback and t.primary_spec is not None and t.primary_spec[1])
            else None
        )
        if not t_hashes and not h12_want:
            continue
        primary_h8_excl = (
            _msg_key_h8(t.primary_spec[0])
            if (t.primary_spec is not None and _has_exact_same_ts_twin(t))
            else ""
        )
        for idx, (mk, role, content) in enumerate(messages):
            if idx in suppressed_indices:
                continue
            if idx in twin_slot_protected.get(t.tomb_key, ()):
                continue
            hit_sib = bool(t_hashes and _text_matches_turn_hashes(content, hmac_key, t_hashes))
            if not hit_sib and h12_want and content and not truth.is_trivial_scalar_value(content):
                hit_sib = any(_turn_content_h12(r_try, content) == h12_want for r_try in (role, "user", "assistant"))
            if hit_sib:
                for sh8 in _sibling_h8_keys(mk):
                    if primary_h8_excl and sh8 == primary_h8_excl:
                        continue
                    if sh8 not in t.sib_h8s:
                        upd = discovered_updates.setdefault(t.tomb_key, (set(), set(), set()))
                        upd[1].add(sh8)

    return suppressed_indices, discovered_updates, suppressed_by_tomb_key, satisfied_tkeys


def _title_backed_by_turn(title: str, turn_content: str) -> bool:
    """True ONLY when `title` matches the exact single-line text (or exact '...' prefix) of `turn_content`."""
    t_norm = " ".join(str(title or "").split())
    c_norm = " ".join(str(turn_content or "").split())
    if not t_norm or not c_norm:
        return False
    if t_norm == c_norm:
        return True
    if t_norm.endswith("..."):
        t_core = t_norm[:-3].rstrip()
        if len(t_core) >= 20 and c_norm.startswith(t_core):
            return True
    if t_norm == safe_title_line(c_norm, fallback=""):
        return True
    return False


_TITLE_PURE_STOPWORDS = frozenset({
    "a", "an", "the", "and", "or", "but", "if", "of", "to", "in", "on", "at", "by", "for", "from",
    "with", "into", "onto", "over", "under", "about", "as", "is", "are", "was", "were", "be", "been",
    "being", "am", "do", "does", "did", "has", "have", "had", "not", "no", "yes", "this", "that",
    "these", "those", "it", "its", "my", "our", "your", "his", "her", "their", "we", "you", "they",
    "he", "she", "me", "us", "them", "who", "what", "when", "where", "why", "how", "which",
})


def _title_has_scrubbed_only_token(
    title: str,
    hit_texts: list[str],
    rem_texts: list[str],
) -> bool:
    """True if any non-stopword token (>=2 chars, including names like Amy/May/Will) in title appears in scrubbed turns and NOT in surviving turns."""
    if not title or not hit_texts:
        return False
    t_toks = {
        w for w in wording.words(title)
        if len(w) >= 2 and w not in _TITLE_PURE_STOPWORDS
    }
    if not t_toks:
        return False
    hit_toks = set(wording.words(" ".join(hit_texts)))
    rem_toks = set(wording.words(" ".join(rem_texts)))
    return any(tok in hit_toks and tok not in rem_toks for tok in t_toks)


def _title_is_tombstoned_in_session(
    title: str,
    messages: list[tuple[str, str, str]],
    suppressed_indices: set[int],
    tombstones: list[TurnTombstone],
    hmac_key: bytes | None,
    sess_hmacs: dict[int, set[str]],
    *,
    harness: str = "",
) -> bool:
    """Return True if a session title leaks a forgotten turn or erased phrase without being backed verbatim by a surviving turn."""
    if not title:
        return False
    if _text_hits_erased_phrase(title, hmac_key, sess_hmacs):
        return True
    surviving = [messages[i] for i in range(len(messages)) if i not in suppressed_indices]
    if any(_title_backed_by_turn(title, s[2]) for s in surviving):
        return False
    # Whenever any turn in this session has been forgotten (suppressed now OR tombstoned in ledger/archive,
    # even if the linked turn was removed before forget ran) and the title is neither backed verbatim by a
    # surviving turn nor our safe fallback '<harness> session', rebuild it from surviving dialogue!
    if suppressed_indices:
        return True
    if tombstones and (not harness or title != f"{harness} session"):
        return True
    title_th24 = _title_hmac24(title, hmac_key)
    for t in tombstones:
        if title_th24 and title_th24 in t.title_hashes:
            return True
        if t.hashes and _text_matches_turn_hashes(title, hmac_key, set(t.hashes)):
            has_protected_sib = any(
                (_msg_key_h8(s[0]) in t.sib_h8s and _text_matches_turn_hashes(s[2], hmac_key, set(t.hashes)))
                for s in surviving
            )
            if not has_protected_sib:
                return True
    return False


def _load_session_guard_config(
    instance_dir: str | Path,
    *,
    cfg=None,
) -> tuple[bool, tuple[str, ...], tuple[str, ...]]:
    """Return `(is_shared_vault, include_prefix_keys, exclude_prefix_keys)`, failing closed on invalid brain.toml."""
    if cfg is None:
        toml_path = Path(instance_dir).expanduser() / "brain.toml"
        if not toml_path.is_file():
            return False, (), ()
        cfg = load_config(instance_dir)
    is_shared = (str(getattr(cfg, "scope", "shared") or "shared").strip().lower() == "shared")
    inc = _normalize_config_prefix_paths(cfg.sessions.include_cwd_prefixes, setting_name="include_cwd_prefixes")
    exc = _normalize_config_prefix_paths(cfg.sessions.exclude_cwd_prefixes, setting_name="exclude_cwd_prefixes")
    return is_shared, inc, exc


def _ledger_session_guards(
    instance_dir: str | Path,
    *,
    sessions_con: sqlite3.Connection | None = None,
    collect_migrations: dict | None = None,
    is_shared_vault: bool | None = None,
) -> tuple[
    set[str],
    dict[str, list[TurnTombstone]],
    bytes | None,
    dict[int, set[str]],
    dict[str, dict[int, set[str]]],
    list[dict],
]:
    """Read durable session tombstones, unified TurnTombstones, keyed phrase HMACs, and pending scrubs from brain.sqlite3.

    Fails closed if brain.toml is invalid or brain.sqlite3 cannot be opened or queried.
    """
    if is_shared_vault is None:
        is_shared_vault, _inc_p, _exc_p = _load_session_guard_config(instance_dir)

    try:
        lcon = connect_ledger_ro(instance_dir)
    except Exception as exc:
        raise StoreError(f"cannot verify session tombstones in brain.sqlite3: {exc}") from exc
    try:
        rows = lcon.execute("SELECT target_id FROM redactions WHERE target_type = 'session'").fetchall()
        fgt_sessions = {str(r["target_id"]) for r in rows if r["target_id"]}

        hmac_key = read_vault_hmac_key(lcon)
        if sessions_con is not None and not is_shared_vault:
            sess_hmac_key = _read_session_vault_hmac_key(sessions_con)
            if hmac_key is None:
                if sess_hmac_key is not None:
                    hmac_key = sess_hmac_key
                elif _has_keyed_session_tombstones(sessions_con):
                    raise StoreError(
                        "brain.sqlite3 is missing vault_hmac_key required to verify archive HMAC tombstones"
                    )
            elif sess_hmac_key is not None and hmac_key != sess_hmac_key and _has_keyed_session_tombstones(sessions_con):
                raise StoreError(
                    "vault_hmac_key mismatch between brain.sqlite3 and sessions.sqlite3; archive tombstones cannot be verified"
                )
        tombstones_by_sid = _load_session_turn_tombstones_from_con(
            lcon,
            sessions_con=sessions_con,
            is_shared_vault=is_shared_vault,
            hmac_key=hmac_key,
            collect_migrations=collect_migrations,
        )

        hmacs_global: dict[int, set[str]] = {}
        hmacs_by_session: dict[str, dict[int, set[str]]] = {}
        # Shared 3-space ledgers share one unscoped session archive: never apply space-scoped ledger
        # phrase tombstones globally across unrelated personal/work chats!
        if hmac_key is not None and not is_shared_vault:
            try:
                cols_ep = {str(r[1]) for r in lcon.execute("PRAGMA table_info(erased_phrase_tombstones)").fetchall()}
                if "session_fk" in cols_ep:
                    ep_rows = lcon.execute(
                        "SELECT session_fk, token_count, phrase_hmac FROM erased_phrase_tombstones"
                    ).fetchall()
                else:
                    ep_rows = [
                        {"session_fk": "", "token_count": r["token_count"], "phrase_hmac": r["phrase_hmac"]}
                        for r in lcon.execute("SELECT token_count, phrase_hmac FROM erased_phrase_tombstones").fetchall()
                    ]
                for er in ep_rows:
                    sfk = str(er["session_fk"] or "").strip()
                    tc = int(er["token_count"])
                    hm = str(er["phrase_hmac"] or "")
                    if tc >= 1 and hm:
                        if hm.startswith("exact:"):
                            eff_k = 0
                            eff_hm = hm[6:]
                        elif hm.startswith("sub:"):
                            eff_k = -tc
                            eff_hm = hm[4:]
                        else:
                            eff_k = tc
                            eff_hm = hm
                        if sfk:
                            hmacs_by_session.setdefault(sfk, {}).setdefault(eff_k, set()).add(eff_hm)
                        else:
                            hmacs_global.setdefault(eff_k, set()).add(eff_hm)
            except sqlite3.OperationalError:
                pass

        pending_scrubs = [] if is_shared_vault else list_pending_session_scrubs(lcon)
        return fgt_sessions, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs
    except sqlite3.Error as exc:
        raise StoreError(f"cannot read session tombstones from brain.sqlite3: {exc}") from exc
    finally:
        lcon.close()


def _text_matches_turn_hashes(
    text: str | None,
    hmac_key: bytes | None,
    turn_hashes: set[str],
) -> bool:
    if not text or not turn_hashes or truth.is_trivial_scalar_value(text):
        return False
    if truth.normalize_content_hash(text) in turn_hashes:
        return True
    if hmac_key is not None and compute_content_hmac(hmac_key, text) in turn_hashes:
        return True
    return False


def _dedupe_raw_messages(msgs: list[RawMessage]) -> list[RawMessage]:
    """Guarantee every message in a single session has a strictly unique, order-independent, exact msg_key.

    ID-less messages anchor on explicit `(role, timestamp)` (`ht:<hex16>`) when timestamped, or exact content
    (`h:<hex16>`) when undated. Duplicate explicit IDs anchor on unique explicit timestamps (`dup~t<hex12>`)
    before falling back to exact content hash (`dup~<hex12>[~n]`), preserving exact turn identity across edits
    and twin reordering without conflating distinct tokens like C++ vs C#.
    """
    norm_bases: list[str] = []
    ts_norms: list[float] = []
    counts: dict[str, int] = {}
    ts_counts: dict[tuple[str, str, float], int] = {}
    for m in msgs:
        base = str(m.message_key or "").strip()
        ts_n = _normalize_epoch_seconds(float(m.timestamp or 0.0)) if m.has_explicit_timestamp else 0.0
        if not base:
            if ts_n > 0.0:
                base = "ht:" + _ts_h16(m.role, ts_n)
            else:
                base = "h:" + hashlib.sha256(f"{m.role}:{m.content}".encode("utf-8")).hexdigest()[:16]
        elif len(base) > 128:
            base = f"{base[:111]}:{hashlib.sha256(base.encode('utf-8')).hexdigest()[:16]}"
        norm_bases.append(base)
        ts_norms.append(ts_n)
        counts[base] = counts.get(base, 0) + 1
        if ts_n > 0.0:
            tk_ts = (base, m.role, ts_n)
            ts_counts[tk_ts] = ts_counts.get(tk_ts, 0) + 1

    used: set[str] = set()
    out: list[RawMessage] = []
    for m, base, ts_n in zip(msgs, norm_bases, ts_norms):
        if counts[base] > 1 and not base.startswith("h:"):
            if not base.startswith("ht:") and ts_n > 0.0 and ts_counts.get((base, m.role, ts_n), 0) == 1:
                suf_t = f"~t{_ts_h12(m.role, ts_n)}"
                trimmed_t = base[: 128 - len(suf_t)] if len(base) + len(suf_t) > 128 else base
                cand_base = f"{trimmed_t}{suf_t}"
            else:
                ch = _turn_content_h12(m.role, m.content)
                suf_c = f"~{ch}"
                trimmed_c = base[: 128 - len(suf_c)] if len(base) + len(suf_c) > 128 else base
                cand_base = f"{trimmed_c}{suf_c}"
        else:
            cand_base = base
        cand = cand_base
        if cand in used:
            occ = 2
            while True:
                suf = f"~{occ}"
                trimmed = cand_base[: 128 - len(suf)] if len(cand_base) + len(suf) > 128 else cand_base
                cand = f"{trimmed}{suf}"
                if cand not in used:
                    break
                occ += 1
        used.add(cand)
        if cand == m.message_key:
            out.append(m)
        else:
            out.append(RawMessage(cand, m.role, m.content, m.timestamp, m.has_explicit_timestamp))
    return out


def _sessions_table_cols(con: sqlite3.Connection) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute("PRAGMA table_info(sessions)").fetchall()}
    except sqlite3.OperationalError:
        return set()


def _session_row_workspace_allowed(
    row: sqlite3.Row,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
    has_wver_col: bool = True,
    has_aver_col: bool = True,
    has_cwds_col: bool = True,
) -> bool:
    """Single source of truth for workspace eligibility across purge, search, get, recall, and sessions_query."""
    if not include_prefixes and not exclude_prefixes:
        return True
    wver = int(row["workspace_version"] or 0) if has_wver_col else 0
    if wver < CURRENT_WORKSPACE_VERSION:
        return False
    aver = int(row["adapter_version"] or 0) if has_aver_col else 1
    if str(row["harness"] or "") == "antigravity" and aver < VERIFIED_ANTIGRAVITY_ADAPTER_VERSION:
        return False
    cwds_raw = row["cwds_json"] if has_cwds_col else "[]"
    cwds_all = _extract_cwds(row["cwd"], _decode_cwds_json(cwds_raw))
    return _cwd_allowed(cwds_all, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes)


def _purge_excluded_sessions_in_archive(
    con: sqlite3.Connection,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
) -> int:
    """Retroactively purge any existing archived sessions violating configured workspace CWD boundaries or provenance."""
    if not include_prefixes and not exclude_prefixes:
        return 0
    scols = _sessions_table_cols(con)
    has_wver = "workspace_version" in scols
    has_aver = "adapter_version" in scols
    has_cwds = "cwds_json" in scols
    w_expr = "workspace_version" if has_wver else "0 AS workspace_version"
    a_expr = "adapter_version" if has_aver else "1 AS adapter_version"
    c_expr = "cwds_json" if has_cwds else "'[]' AS cwds_json"
    violating: list[str] = []
    for r in con.execute(
        f"SELECT id, harness, cwd, {c_expr}, {a_expr}, {w_expr}, source_path FROM sessions"
    ).fetchall():
        if not _session_row_workspace_allowed(
            r,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            has_wver_col=True,
            has_aver_col=True,
            has_cwds_col=True,
        ):
            violating.append(str(r["id"]))
        elif int(r["adapter_version"] or 0) < 5:
            sp = str(r["source_path"] or "")
            if not sp or not Path(sp).is_file():
                violating.append(str(r["id"]))
    if not violating:
        return 0
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")
    for sid in violating:
        con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
    mark_pending_physical_scrub_in_tx(con, f"purged {len(violating)} excluded session(s)")
    con.commit()
    return len(violating)


def _assign_stable_seqs_in_tx(
    con: sqlite3.Connection,
    full_id: str,
    kept_indexed: list[tuple[int, RawMessage]],
    *,
    had_guards: bool,
    reserved_seqs: set[int] | frozenset[int] = frozenset(),
) -> list[tuple[int, RawMessage]]:
    """Preserve original 1-based seq numbers across tombstoned turn drops and backup restores so pre-v1 bare #seq refs never shift onto later turns."""
    if not kept_indexed:
        return []
    prev_by_mkey: dict[str, int] = {}
    prev_by_rc: dict[tuple[str, str], int | None] = {}
    if had_guards:
        for pr in con.execute(
            "SELECT seq, msg_key, role, content FROM messages WHERE session_fk = ? ORDER BY seq ASC",
            (full_id,),
        ).fetchall():
            pseq = int(pr["seq"])
            pmk = str(pr["msg_key"] or "")
            if pmk and pmk not in prev_by_mkey:
                prev_by_mkey[pmk] = pseq
            rc_k = (str(pr["role"] or ""), str(pr["content"] or ""))
            if rc_k not in prev_by_rc:
                prev_by_rc[rc_k] = pseq
            else:
                prev_by_rc[rc_k] = None
    out: list[tuple[int, RawMessage]] = []
    last_seq = 0
    for orig_seq, m in kept_indexed:
        prev_s = 0
        if had_guards:
            if m.message_key in prev_by_mkey:
                prev_s = prev_by_mkey[m.message_key]
            else:
                rc_s = prev_by_rc.get((m.role, m.content))
                if rc_s is not None:
                    prev_s = rc_s
        eff_seq = max(orig_seq, prev_s, last_seq + 1)
        if reserved_seqs:
            while eff_seq in reserved_seqs:
                eff_seq += 1
        out.append((eff_seq, m))
        last_seq = eff_seq
    return out


def _filter_incoming_messages_against_tombstones(
    con: sqlite3.Connection,
    *,
    sid: str,
    msgs: list[RawMessage],
    tombstones: list[TurnTombstone],
    live_hmac_key: bytes | None,
    live_hmacs: dict[int, set[str]],
    now: str,
    session_echo_hmacs: dict[int, set[str]] | None = None,
) -> tuple[list[tuple[int, RawMessage]], dict[str, tuple[set[str], set[str], set[str]]], set[int]]:
    """Unified turn-identity reconciliation for incoming sync/import messages; preserves original 1-based seqs and returns unsatisfied erased seq slots."""
    if not msgs:
        return [], {}, set()
    if not tombstones and not live_hmacs:
        return [(idx + 1, m) for idx, m in enumerate(msgs)], {}, set()
    # If an upgraded legacy tombstone (`a2c8931`/`c728d56`) still has empty hashes after ledger-only restore,
    # recover its hash from an explicitly protected surviving sibling in `msgs` ONLY when `@h12` also matches
    # (so an edited sibling `b:Y` can NEVER pollute `t.hashes` with `H(Y)`!).
    eff_tombstones: list[TurnTombstone] = []
    recovered_updates: dict[str, tuple[set[str], set[str], set[str]]] = {}
    for t in tombstones:
        h12_want = t.primary_spec[1] if (t.primary_spec is not None and t.primary_spec[1]) else None
        if t.sib_h8s and h12_want and live_hmac_key is not None:
            rec_hs: set[str] = set()
            for m in msgs:
                if (
                    _msg_key_h8(m.message_key) in t.sib_h8s
                    and m.content
                    and not truth.is_trivial_scalar_value(m.content)
                    and any(_turn_content_h12(r_try, m.content) == h12_want for r_try in (m.role, "user", "assistant"))
                ):
                    rh = compute_content_hmac(live_hmac_key, m.content)
                    if rh and rh not in t.hashes:
                        rec_hs.add(rh)
            if rec_hs:
                t = TurnTombstone(
                    session_fk=t.session_fk,
                    tomb_key=t.tomb_key,
                    primary_spec=t.primary_spec,
                    alias_h16s=t.alias_h16s,
                    sib_h8s=t.sib_h8s,
                    hashes=frozenset(set(t.hashes) | rec_hs),
                    from_h8s=t.from_h8s,
                    allow_h12_fallback=t.allow_h12_fallback,
                    title_hashes=t.title_hashes,
                    erased_seqs=t.erased_seqs,
                    positional_key=t.positional_key,
                    primary_ts_h12=t.primary_ts_h12,
                    trim_hashes=t.trim_hashes,
                    orig_legacy_h8=t.orig_legacy_h8,
                )
                recovered_updates.setdefault(t.tomb_key, (set(), set(), set()))[2].update(rec_hs)
        eff_tombstones.append(t)

    msgs = list(msgs)
    exp_ts_in = [
        _normalize_epoch_seconds(float(m.timestamp or 0.0)) if m.has_explicit_timestamp else 0.0
        for m in msgs
    ]
    # Preserve surviving exact twins' canonical `~2`..`~n` keys when `#1` is edited in place (`[X., X, ...]`):
    # without this, surviving twins shift down into `#1`'s unsuffixed key during dedupe, hiding a survivor or polluting `sib_h8s`.
    for t in eff_tombstones:
        if t.title_only or not (t.trim_hashes and t.primary_spec is not None and t.primary_spec[1]):
            continue
        twin_mks = _exact_same_ts_twin_keys(t)
        if not twin_mks:
            continue
        exact_at_t1: list[int] = []
        edited_at_t1: list[int] = []
        for i_chk, m_chk in enumerate(msgs):
            if not _at_primary_ts(t, m_chk.role, exp_ts_in[i_chk]):
                continue
            if not _same_ts_key_family(t, m_chk.message_key, allow_same_key=True):
                continue
            if _turn_content_h12(m_chk.role, m_chk.content) == t.primary_spec[1]:
                exact_at_t1.append(i_chk)
            elif (
                not _is_protected_sibling(m_chk.message_key, m_chk.role, exp_ts_in[i_chk], t, exact_content_phase=False)
                and _text_matches_trim_hashes(m_chk.content, live_hmac_key, t.trim_hashes)
            ):
                edited_at_t1.append(i_chk)
        if 1 <= len(exact_at_t1) <= len(twin_mks) and len(edited_at_t1) >= 1:
            for e_idx, target_mk in zip(exact_at_t1, twin_mks):
                em = msgs[e_idx]
                if em.message_key != target_mk:
                    msgs[e_idx] = RawMessage(
                        message_key=target_mk,
                        role=em.role,
                        content=em.content,
                        timestamp=em.timestamp,
                        has_explicit_timestamp=em.has_explicit_timestamp,
                    )

    tuples = [(m.message_key, m.role, m.content) for m in msgs]
    sup_idx, discovered_updates, sup_by_tk, sat_tkeys = reconcile_turn_tombstones(
        tuples, eff_tombstones, live_hmac_key, explicit_timestamps=exp_ts_in
    )
    for tk_r, (al_r, sb_r, hs_r) in recovered_updates.items():
        slot = discovered_updates.setdefault(tk_r, (set(), set(), set()))
        slot[0].update(al_r)
        slot[1].update(sb_r)
        slot[2].update(hs_r)
    known_erased_seqs = {
        sq
        for t in eff_tombstones
        if not t.title_only
        for sq in t.erased_seqs
    }
    slotted_tombs = [
        t for t in eff_tombstones if (not t.title_only) and bool(t.erased_seqs)
    ]
    tomb_has_erased_seqs = {t.tomb_key for t in slotted_tombs}
    slotted_phrase_hmacs: set[str] = set()
    if tomb_has_erased_seqs and live_hmac_key is not None and live_hmacs:
        for idx_t, tk_t in sup_by_tk.items():
            if tk_t in tomb_has_erased_seqs:
                slotted_phrase_hmacs.update(
                    _matched_erased_phrase_hmacs(msgs[idx_t].content, live_hmac_key, live_hmacs)
                )
    echo_of_slotted_idx: set[int] = set()
    for idx, m in enumerate(msgs):
        if idx not in sup_idx and _text_hits_erased_phrase(m.content, live_hmac_key, live_hmacs):
            sup_idx.add(idx)
            if tomb_has_erased_seqs and (
                (session_echo_hmacs and _text_hits_erased_phrase(m.content, live_hmac_key, session_echo_hmacs))
                or (
                    slotted_phrase_hmacs
                    and bool(_matched_erased_phrase_hmacs(m.content, live_hmac_key, live_hmacs) & slotted_phrase_hmacs)
                )
                or any(
                    _text_matches_turn_hashes(m.content, live_hmac_key, set(t.hashes))
                    for t in slotted_tombs
                    if t.hashes
                )
            ):
                echo_of_slotted_idx.add(idx)
    unsatisfied_erased_seqs = {
        sq
        for t in eff_tombstones
        if (not t.title_only) and t.tomb_key not in sat_tkeys
        for sq in t.erased_seqs
    }
    # Universal sequence coordinate theorem: every tombstone with recorded `erased_seqs` reserves its exact
    # original 1-based sequence slot(s) directly in `known_erased_seqs`. Suppressed turns belonging to those
    # tombstones (and phrase-echo duplicates of those slotted tombstones) NEVER advance `cur_seq` (whether 0 copies,
    # 1 copy, prepended aliases/echoes like `[b:X., k, r, a:X]`, or interleaved copies!), so surviving turns always
    # land on their exact original `#seq` coordinates!
    unknown_tomb_used: set[str] = set()
    mapped_seqs: list[int] = []
    cur_seq = 0
    for idx in range(len(msgs)):
        if idx in sup_idx:
            tk_s = sup_by_tk.get(idx)
            if tk_s is not None and tk_s in tomb_has_erased_seqs:
                mapped_seqs.append(cur_seq)
                continue
            if tk_s is None and idx in echo_of_slotted_idx:
                mapped_seqs.append(cur_seq)
                continue
            if tk_s is not None:
                if tk_s in unknown_tomb_used:
                    mapped_seqs.append(cur_seq)
                    continue
                unknown_tomb_used.add(tk_s)
        cur_seq += 1
        while cur_seq in known_erased_seqs:
            cur_seq += 1
        mapped_seqs.append(cur_seq)
    remaining_indexed = [(mapped_seqs[idx], m) for idx, m in enumerate(msgs) if idx not in sup_idx]
    remaining_with_orig_idx = [(idx, m) for idx, m in enumerate(msgs) if idx not in sup_idx]
    tomb_by_tk = {t.tomb_key: t for t in eff_tombstones}
    if sup_idx:
        for idx_s in sorted(sup_idx):
            ms = msgs[idx_s]
            if not ms.content or truth.is_trivial_scalar_value(ms.content):
                continue
            post_h = compute_content_hmac(live_hmac_key, ms.content) if live_hmac_key is not None else truth.normalize_content_hash(ms.content)
            if not post_h:
                continue
            tk = sup_by_tk.get(idx_s)
            if tk is not None:
                t_obj = tomb_by_tk.get(tk)
                if t_obj is None or post_h not in t_obj.hashes:
                    discovered_updates.setdefault(tk, (set(), set(), set()))[2].add(post_h)
                slot_k = _primary_ts_slot_key(t_obj) if t_obj is not None else ""
                ms_at_pts = bool(
                    t_obj is not None
                    and slot_k
                    and ms.message_key != slot_k
                    and _at_primary_ts(t_obj, ms.role, exp_ts_in[idx_s])
                )
                t_all_h = (set(t_obj.hashes) | {post_h}) if t_obj is not None else {post_h}
                for rm_orig_idx, rm in remaining_with_orig_idx:
                    occ_reassigned = (
                        ms.message_key != tk
                        and not (t_obj is not None and _has_exact_same_ts_twin(t_obj) and rm.message_key == tk)
                        and (
                            rm.message_key == tk
                            or (slot_k and rm.message_key == slot_k)
                        )
                    )
                    if _text_matches_turn_hashes(rm.content, live_hmac_key, {post_h}) or occ_reassigned:
                        discovered_updates.setdefault(tk, (set(), set(), set()))[1].update(_sibling_h8_keys(rm.message_key))
                    elif (
                        ms_at_pts
                        and t_obj is not None
                        and _at_primary_ts(t_obj, rm.role, exp_ts_in[rm_orig_idx])
                        and _same_ts_key_family(t_obj, rm.message_key, allow_same_key=True)
                        and not _text_matches_turn_hashes(rm.content, live_hmac_key, t_all_h)
                    ):
                        discovered_updates.setdefault(tk, (set(), set(), set()))[1].add(_msg_key_h8(slot_k))
    if discovered_updates:
        _save_reconciled_tombstones_in_tx(con, sid=sid, updates=discovered_updates, now=now)
    return remaining_indexed, discovered_updates, known_erased_seqs


def _scrub_feedback_rows_in_tx(
    con: sqlite3.Connection,
    *,
    purged_sids: list[str] | tuple[str, ...] = (),
    purged_texts: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    hmacs_global: dict[int, set[str]] | None = None,
    hmacs_by_session: dict[str, dict[int, set[str]]] | None = None,
) -> bool:
    """Delete any session_feedback rows referencing purged sessions or matching erased phrases/texts."""
    has_fb = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_feedback'"
    ).fetchone()
    if has_fb is None:
        return False
    purged_sid_set = {str(s) for s in purged_sids if s}
    clean_texts = [str(t) for t in purged_texts if t and not truth.is_trivial_scalar_value(str(t))]
    exact_norms = {" ".join(str(t).strip().lower().split()) for t in purged_texts if str(t or "").strip()}
    fb_matchers = _compile_canary_matchers(clean_texts) if clean_texts else []
    fb_tok_seqs = _compile_canary_phrase_tokens(clean_texts) if clean_texts else []
    fb_global_hm = (
        _merge_session_hmacs("__feedback__", hmacs_global or {}, hmacs_by_session or {})
        if hmac_key is not None
        else {}
    )
    if not (purged_sid_set or exact_norms or fb_matchers or fb_tok_seqs or fb_global_hm or (hmac_key is not None and hmacs_by_session)):
        return False
    deleted_any = False
    for fb_row in con.execute("SELECT id, session_fk, query_text FROM session_feedback").fetchall():
        fb_id = int(fb_row["id"])
        fb_sid = str(fb_row["session_fk"] or "")
        fb_q = str(fb_row["query_text"] or "")
        hit = fb_sid in purged_sid_set
        if not hit and fb_q:
            fb_q_norm = " ".join(fb_q.strip().lower().split())
            if (
                (exact_norms and fb_q_norm in exact_norms)
                or (fb_matchers and any(rx.search(fb_q) for rx in fb_matchers))
                or (fb_tok_seqs and _text_matches_canary_tokens(fb_q, fb_tok_seqs))
                or (fb_global_hm and _text_hits_erased_phrase(fb_q, hmac_key, fb_global_hm))
            ):
                hit = True
            elif hmac_key is not None and hmacs_by_session:
                sid_hm = hmacs_by_session.get(fb_sid)
                if sid_hm and _text_hits_erased_phrase(fb_q, hmac_key, sid_hm):
                    hit = True
        if hit:
            con.execute("DELETE FROM session_feedback WHERE id = ?", (fb_id,))
            deleted_any = True
    return deleted_any


def _purge_unpurged_session_turns_in_archive(
    con: sqlite3.Connection,
    *,
    tombstones_by_sid: dict[str, list[TurnTombstone]],
    hmac_key: bytes | None,
    hmacs_global: dict[int, set[str]],
    hmacs_by_session: dict[str, dict[int, set[str]]],
    now: str,
    skip_sids: set[str] | frozenset[str] = frozenset(),
) -> tuple[bool, dict[tuple[str, str], tuple[set[str], set[str], set[str]]]]:
    """Purge any stale messages/titles/feedback in sessions.sqlite3 already tombstoned in brain.sqlite3."""
    all_discovered: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = {}
    if not (tombstones_by_sid or hmacs_global or hmacs_by_session):
        return False, all_discovered
    sess_rows = con.execute(
        "SELECT id, harness, session_id, title, adapter_version, source_path, started_at FROM sessions"
    ).fetchall()
    msgs_by_sess: dict[str, list[sqlite3.Row]] = {}
    if sess_rows:
        for mr in con.execute("SELECT id, session_fk, seq, msg_key, role, content, timestamp FROM messages ORDER BY seq ASC").fetchall():
            msgs_by_sess.setdefault(str(mr["session_fk"]), []).append(mr)

    purged_any = False
    purged_fb_sids: list[str] = []
    purged_fb_texts: list[str] = []
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")
    try:
        for srow in sess_rows:
            sid = str(srow["id"])
            if sid in skip_sids:
                continue
            harness = str(srow["harness"] or "import")
            raw_sid = str(srow["session_id"] or "")
            title = str(srow["title"] or "")
            s_aver = int(srow["adapter_version"] or 1)
            s_src = str(srow["source_path"] or "")
            s_started = float(srow["started_at"] or 0.0)
            s_msgs = msgs_by_sess.get(sid, [])
            s_tombs = tombstones_by_sid.get(sid, [])
            sess_hmacs = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
            if not s_tombs and not sess_hmacs:
                continue

            tuples, canon_by_idx, exp_ts_p = _canonicalize_session_rows_for_reconcile(
                s_msgs,
                harness=harness,
                adapter_version=s_aver,
                source_path=s_src,
                session_id=raw_sid,
                started_at=s_started,
                tombstones=s_tombs,
            )
            sup_idx, discovered_updates, sup_by_tk, _sat = reconcile_turn_tombstones(
                tuples, s_tombs, hmac_key, legacy_archive=(s_aver < 7), explicit_timestamps=exp_ts_p
            )
            for idx, mr in enumerate(s_msgs):
                if idx not in sup_idx and _text_hits_erased_phrase(str(mr["content"] or ""), hmac_key, sess_hmacs):
                    sup_idx.add(idx)

            hit_msgs = [s_msgs[i] for i in sorted(sup_idx)]
            remaining = [s_msgs[i] for i in range(len(s_msgs)) if i not in sup_idx]
            remaining_with_idx = [(i, s_msgs[i]) for i in range(len(s_msgs)) if i not in sup_idx]
            tomb_by_tk = {t.tomb_key: t for t in s_tombs}
            if sup_idx:
                for idx_s in sorted(sup_idx):
                    mr_s = s_msgs[idx_s]
                    rc_s = str(mr_s["content"] or "")
                    if not rc_s or truth.is_trivial_scalar_value(rc_s):
                        continue
                    post_h = compute_content_hmac(hmac_key, rc_s) if hmac_key is not None else truth.normalize_content_hash(rc_s)
                    if not post_h:
                        continue
                    tk = sup_by_tk.get(idx_s)
                    if tk is not None:
                        t_obj = tomb_by_tk.get(tk)
                        if t_obj is None or post_h not in t_obj.hashes:
                            discovered_updates.setdefault(tk, (set(), set(), set()))[2].add(post_h)
                        ms_eff_mk = canon_by_idx.get(idx_s, str(mr_s["msg_key"] or ""))
                        slot_k_p = _primary_ts_slot_key(t_obj) if t_obj is not None else ""
                        ms_at_pts_p = bool(
                            t_obj is not None
                            and slot_k_p
                            and ms_eff_mk != slot_k_p
                            and _at_primary_ts(t_obj, str(mr_s["role"] or ""), exp_ts_p[idx_s])
                        )
                        t_all_h_p = (set(t_obj.hashes) | {post_h}) if t_obj is not None else {post_h}
                        for rm_idx, rm in remaining_with_idx:
                            rm_eff_mk = canon_by_idx.get(rm_idx, str(rm["msg_key"] or ""))
                            occ_reassigned_p = (
                                ms_eff_mk != tk
                                and (
                                    rm_eff_mk == tk
                                    or (slot_k_p and rm_eff_mk == slot_k_p)
                                )
                            )
                            if rm_eff_mk and (
                                _text_matches_turn_hashes(str(rm["content"] or ""), hmac_key, {post_h})
                                or occ_reassigned_p
                            ):
                                discovered_updates.setdefault(tk, (set(), set(), set()))[1].update(_sibling_h8_keys(rm_eff_mk))
                            elif (
                                ms_at_pts_p
                                and rm_eff_mk
                                and t_obj is not None
                                and _at_primary_ts(t_obj, str(rm["role"] or ""), exp_ts_p[rm_idx])
                                and _same_ts_key_family(t_obj, rm_eff_mk, allow_same_key=True)
                                and not _text_matches_turn_hashes(str(rm["content"] or ""), hmac_key, t_all_h_p)
                            ):
                                discovered_updates.setdefault(tk, (set(), set(), set()))[1].add(_msg_key_h8(slot_k_p))
            title_bad = _title_is_tombstoned_in_session(
                title, tuples, sup_idx, s_tombs, hmac_key, sess_hmacs, harness=harness
            )
            disc_th: dict[str, set[str]] = {}
            if title_bad and title and title != f"{harness} session":
                th24 = _title_hmac24(title, hmac_key)
                if th24:
                    th_tk = next(iter(sup_by_tk.values()), None) or next(
                        (t.tomb_key for t in s_tombs if not t.title_only and t.tomb_key), None
                    )
                    if th_tk is not None:
                        t_th_obj = tomb_by_tk.get(th_tk)
                        if t_th_obj is None or th24 not in t_th_obj.title_hashes:
                            disc_th.setdefault(th_tk, set()).add(th24)
            if discovered_updates or disc_th:
                _save_reconciled_tombstones_in_tx(con, sid=sid, updates=discovered_updates, now=now, title_hashes=disc_th)
                for tk_d, (al_d, sb_d, hs_d) in discovered_updates.items():
                    slot = all_discovered.setdefault((sid, tk_d), (set(), set(), set()))
                    slot[0].update(al_d)
                    slot[1].update(sb_d)
                    slot[2].update(hs_d)
            if not hit_msgs and not title_bad:
                continue
            purged_any = True
            for mr in hit_msgs:
                mc_h = str(mr["content"] or "")
                if mc_h:
                    purged_fb_texts.append(mc_h)
            if title_bad and title:
                purged_fb_texts.append(title)
            for idx_h in sorted(sup_idx):
                mr = s_msgs[idx_h]
                mk = str(mr["msg_key"] or "")
                rc = str(mr["content"] or "")
                fm_mk = canon_by_idx.get(idx_h, mk)
                ch_m = ""
                if rc and not truth.is_trivial_scalar_value(rc):
                    ch_m = compute_content_hmac(hmac_key, rc) if hmac_key is not None else truth.normalize_content_hash(rc)
                con.execute(
                    "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES (?, ?, ?, ?)",
                    (sid, fm_mk, ch_m, now),
                )
            if not remaining:
                purged_fb_sids.append(sid)
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
            else:
                for mr in hit_msgs:
                    con.execute("DELETE FROM messages WHERE id = ?", (int(mr["id"]),))
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ? AND seq = ?", (sid, int(mr["seq"])))
                new_title = title
                if title_bad:
                    fb_t = next((single_line(str(mr["content"] or "")) for mr in remaining if str(mr["role"]) == "user"), single_line(str(remaining[0]["content"] or "")))
                    new_title = safe_title_line(fb_t, fallback=f"{harness} session")
                con.execute(
                    "UPDATE sessions SET title = ?, message_count = ?, fingerprint = '' WHERE id = ?",
                    (new_title, len(remaining), sid),
                )
        if _scrub_feedback_rows_in_tx(
            con,
            purged_sids=purged_fb_sids,
            purged_texts=purged_fb_texts,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
        ):
            purged_any = True
        if purged_any:
            mark_pending_physical_scrub_in_tx(con, "purged stale restored-archive forgotten turns")
        con.commit()
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    return purged_any, all_discovered


def _matched_erased_phrase_hmacs(
    text: str | None,
    hmac_key: bytes | None,
    hmacs_by_len: dict[int, set[str]],
) -> set[str]:
    """Return the exact phrase/substring HMAC tokens matched in `text` (zero plaintext)."""
    hits: set[str] = set()
    if not text or hmac_key is None or not hmacs_by_len:
        return hits
    raw_str = str(text)
    toks = truth.phrase_tokens(raw_str)
    n = len(toks)
    neg_items: list[tuple[int, set[str]]] = []
    for k, target_set in hmacs_by_len.items():
        if not target_set:
            continue
        if k == 0:
            ch = compute_content_hmac(hmac_key, raw_str)
            if ch and ch in target_set:
                hits.add(ch)
            continue
        if k < 0:
            neg_items.append((-k, target_set))
            continue
        if k > n:
            continue
        for i in range(0, n - k + 1):
            h = compute_phrase_hmac(hmac_key, toks[i : i + k])
            if h in target_set:
                hits.add(h)
    if neg_items:
        norm_cf = " ".join(raw_str.casefold().split())
        nlen = len(norm_cf)
        for sub_len, target_set in neg_items:
            if sub_len < 4 or nlen < sub_len:
                continue
            for i in range(0, nlen - sub_len + 1):
                h = compute_substr_hmac(hmac_key, norm_cf[i : i + sub_len])
                if h in target_set:
                    hits.add(h)
    return hits


def _text_hits_erased_phrase(
    text: str | None,
    hmac_key: bytes | None,
    hmacs_by_len: dict[int, set[str]],
) -> bool:
    """Sliding-window keyed HMAC check against erased_phrase_tombstones & >=12-char retry substrings (zero plaintext)."""
    if not text or hmac_key is None or not hmacs_by_len:
        return False
    raw_str = str(text)
    toks = truth.phrase_tokens(raw_str)
    n = len(toks)
    neg_items: list[tuple[int, set[str]]] = []
    for k, target_set in hmacs_by_len.items():
        if not target_set:
            continue
        if k == 0:
            ch = compute_content_hmac(hmac_key, raw_str)
            if ch and ch in target_set:
                return True
            continue
        if k < 0:
            neg_items.append((-k, target_set))
            continue
        if k > n:
            continue
        for i in range(0, n - k + 1):
            if compute_phrase_hmac(hmac_key, toks[i : i + k]) in target_set:
                return True
    if neg_items:
        norm_cf = " ".join(raw_str.casefold().split())
        nlen = len(norm_cf)
        for sub_len, target_set in neg_items:
            if sub_len < 4 or nlen < sub_len:
                continue
            for i in range(0, nlen - sub_len + 1):
                if compute_substr_hmac(hmac_key, norm_cf[i : i + sub_len]) in target_set:
                    return True
    return False


def _format_session_date(ts: float) -> str:
    if not ts or ts <= 0.0:
        return "undated"
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "undated"


def _ledger_forgotten_sessions(instance_dir: str | Path) -> set[str]:
    """Read durable session tombstones from brain.sqlite3 (fails closed)."""
    fgt_sessions, _tombs, _key, _hg, _hs, _pending = _ledger_session_guards(instance_dir)
    return fgt_sessions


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


def _normalize_workspace_path_key(raw: str | None) -> str | None:
    """Normalize a POSIX path, Windows drive path, or local file:// URI into a CWD-independent canonical key."""
    s = str(raw or "").strip()
    if not s or not _is_valid_workspace_uri_or_path(s):
        return None
    if s.lower().startswith("file:"):
        try:
            parsed = urlparse(s)
        except ValueError:
            return None
        s = unquote(parsed.path or "").strip()
        if not s:
            return None
    if len(s) >= 4 and s[0] == "/" and s[1].isalpha() and s[2] == ":" and s[3] in ("/", "\\"):
        s = s[1:]
    if len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\"):
        drive = s[0].lower() + ":"
        rest_raw = s[2:].replace("\\", "/")
        rest = posixpath.normpath("/" + rest_raw.lstrip("/"))
        rest_clean = rest.rstrip("/") or "/"
        return f"win:{drive}{rest_clean.lower()}"
    try:
        p = Path(s).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    p_clean = str(p).rstrip("/") or "/"
    return f"posix:{p_clean.lower()}"


def _path_key_under_prefix(cand_key: str, pref_key: str) -> bool:
    if cand_key.split(":", 1)[0] != pref_key.split(":", 1)[0]:
        return False
    if pref_key.endswith("/"):
        return cand_key.startswith(pref_key)
    return cand_key == pref_key or cand_key.startswith(pref_key + "/")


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


def _normalize_config_prefix_paths(
    raw_entries: tuple[str, ...] | list[str],
    *,
    setting_name: str,
) -> tuple[str, ...]:
    """Normalize user-configured brain.toml include/exclude_cwd_prefixes (strictly fail-closed on relative or invalid paths)."""
    out: list[str] = []
    for raw in raw_entries:
        s = str(raw or "").strip()
        key = _normalize_workspace_path_key(s)
        if key is None:
            raise StoreError(
                f"invalid path {raw!r} in sessions.{setting_name}; expected explicit absolute, ~/..., or local file:// path"
            )
        out.append(key)
    return tuple(out)


def _cwd_allowed(
    cwd_or_cwds: str | tuple[str, ...] | list[str] | None,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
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
    keys: list[str] = []
    for raw in raw_list:
        if raw == UNSAFE_CWD_SENTINEL:
            # A malformed or secret-shaped cwd could not be retained safely -> fail closed under workspace boundaries!
            return False
        cand = _normalize_workspace_path_key(raw)
        if cand is None:
            return False
        keys.append(cand)
    if exclude_prefixes and any(
        _path_key_under_prefix(cand, pref) for cand in keys for pref in exclude_prefixes
    ):
        return False
    if include_prefixes and any(
        not any(_path_key_under_prefix(cand, pref) for pref in include_prefixes) for cand in keys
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
    include_prefixes = _normalize_config_prefix_paths(cfg.sessions.include_cwd_prefixes, setting_name="include_cwd_prefixes")
    exclude_prefixes = _normalize_config_prefix_paths(cfg.sessions.exclude_cwd_prefixes, setting_name="exclude_cwd_prefixes")
    pending_ledger_updates: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = {}
    pending_ledger_folds: list[tuple[str, str, str]] = []
    pending_ledger_title_folds: list[tuple[str, str, list[str]]] = []

    def _queue_ledger_updates(sid_u: str, upd: dict[str, tuple[set[str], set[str], set[str]]]) -> None:
        for tk_u, (al_u, sb_u, hs_u) in upd.items():
            slot = pending_ledger_updates.setdefault((sid_u, tk_u), (set(), set(), set()))
            slot[0].update(al_u)
            slot[1].update(sb_u)
            slot[2].update(hs_u)

    con = _connect_rw(instance_dir)
    try:
        # Mirror durable session & partial-turn tombstones + keyed phrase HMACs from brain.sqlite3 (survives backup restore!)
        migrations_init: dict = {}
        ledger_fgt, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir, sessions_con=con, collect_migrations=migrations_init
        )
        for fold_item in migrations_init.get("folds") or ():
            pending_ledger_folds.append(fold_item)
        for tfold_item in migrations_init.get("title_folds") or ():
            pending_ledger_title_folds.append(tfold_item)
        for (m_sid, m_tk), (m_al, m_sb, m_hs) in (migrations_init.get("updates") or {}).items():
            slot = pending_ledger_updates.setdefault((m_sid, m_tk), (set(), set(), set()))
            slot[0].update(m_al)
            slot[1].update(m_sb)
            slot[2].update(m_hs)
        deferred_matching_sids = {
            str(pe.get("target_session_id") or "")
            for pe in pending_scrubs
            if str(pe.get("target_session_id") or "")
        }
        physical_scrub_ok = True
        physical_scrub_warning = ""
        purged_any = False
        now = utc_now()
        need_key_sync = hmac_key is not None and _read_session_vault_hmac_key(con) != hmac_key
        if migrations_init.get("updates") or need_key_sync:
            con.execute("BEGIN IMMEDIATE")
            if hmac_key is not None:
                _save_session_vault_hmac_key_in_tx(con, hmac_key)
            if migrations_init.get("updates"):
                by_sid_mig: dict[str, dict[str, tuple[set[str], set[str], set[str]]]] = {}
                for (m_sid, m_tk), triple in migrations_init["updates"].items():
                    by_sid_mig.setdefault(m_sid, {})[m_tk] = triple
                for m_sid, upd_m in by_sid_mig.items():
                    _save_reconciled_tombstones_in_tx(con, sid=m_sid, updates=upd_m, now=now)
            con.commit()
        if ledger_fgt:
            fgt_purged_sids: list[str] = []
            fgt_purged_texts: list[str] = []
            for fsid in ledger_fgt:
                if fsid in deferred_matching_sids:
                    # Preserve target session rows until pending forget retry can collect its canaries!
                    continue
                had_rows = (
                    con.execute("SELECT 1 FROM sessions WHERE id = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages_fts WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                )
                if had_rows:
                    sr_f = con.execute("SELECT title FROM sessions WHERE id = ?", (fsid,)).fetchone()
                    if sr_f is not None and sr_f["title"]:
                        fgt_purged_texts.append(str(sr_f["title"]))
                    for mr_f in con.execute("SELECT content FROM messages WHERE session_fk = ?", (fsid,)).fetchall():
                        if mr_f["content"]:
                            fgt_purged_texts.append(str(mr_f["content"]))
                fgt_purged_sids.append(fsid)
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (fsid, now))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (fsid,))
                if had_rows:
                    purged_any = True
            if _scrub_feedback_rows_in_tx(
                con,
                purged_sids=fgt_purged_sids,
                purged_texts=fgt_purged_texts,
                hmac_key=hmac_key,
                hmacs_global=hmacs_global,
                hmacs_by_session=hmacs_by_session,
            ):
                purged_any = True
            con.commit()
        purged_turns, purge_disc = _purge_unpurged_session_turns_in_archive(
            con,
            tombstones_by_sid=tombstones_by_sid,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
            now=now,
            skip_sids=deferred_matching_sids,
        )
        if purge_disc:
            for (p_sid, p_tk), (p_al, p_sb, p_hs) in purge_disc.items():
                slot = pending_ledger_updates.setdefault((p_sid, p_tk), (set(), set(), set()))
                slot[0].update(p_al)
                slot[1].update(p_sb)
                slot[2].update(p_hs)
        if purged_turns:
            purged_any = True
        if purged_any:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail
        if not purged_any and has_pending_physical_scrub(con) is not None:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        # Enforce configured workspace CWD boundaries: retroactively purge any pre-existing excluded sessions!
        purged_excluded = _purge_excluded_sessions_in_archive(
            con, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes
        )
        if purged_excluded:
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
                workspace_version=int(row["workspace_version"] or 0),
            )
            known_by_id[row["id"]] = d
            if row["harness"] != "hermes":
                known_by_path[row["source_path"]] = d

        descriptors, errors = discover_sources(use_roots, known=known_by_path)
        if descriptors:
            from brill_brain.ledger import upgrade_legacy_session_seq_refs

            upgrade_legacy_session_seq_refs(instance_dir, sessions_con=con)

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
                    con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                    purged_excluded += 1
                    purged_during_loop = True
                    mark_pending_physical_scrub_in_tx(con, f"purged newly excluded session {full_id}")
                    known_by_id.pop(full_id, None)
                    con.commit()
                continue
            if desc.skip_reindex:
                continue
            prev = known_by_id.get(full_id)
            if (
                prev is not None
                and prev.fingerprint == desc.fingerprint
                and prev.adapter_version >= ADAPTER_VERSION
                and prev.workspace_version >= CURRENT_WORKSPACE_VERSION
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
            kept = _dedupe_raw_messages(kept)

            safe_title = _safe_title(desc, kept)
            safe_cwd = "" if (desc.cwd == UNSAFE_CWD_SENTINEL or contains_secret(desc.cwd or "")) else (desc.cwd or "")
            safe_cwds = [
                UNSAFE_CWD_SENTINEL if (c == UNSAFE_CWD_SENTINEL or contains_secret(c)) else c
                for c in desc_cwds
            ]

            # Atomic re-check of tombstones inside BEGIN IMMEDIATE so an interleaved `forget` NEVER loses!
            con.execute("BEGIN IMMEDIATE")
            live_migs: dict = {}
            live_fgt, live_tombstones_by_sid, live_hmac_key, live_hmacs_g, live_hmacs_s, _live_pend = _ledger_session_guards(
                instance_dir, sessions_con=con, collect_migrations=live_migs
            )
            for fold_item in live_migs.get("folds") or ():
                pending_ledger_folds.append(fold_item)
            for (m_sid, m_tk), (m_al, m_sb, m_hs) in (live_migs.get("updates") or {}).items():
                slot = pending_ledger_updates.setdefault((m_sid, m_tk), (set(), set(), set()))
                slot[0].update(m_al)
                slot[1].update(m_sb)
                slot[2].update(m_hs)
            is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
            if not is_fgt and full_id in live_fgt:
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
                is_fgt = True
            if is_fgt:
                con.commit()
                continue

            live_tombs = list(live_tombstones_by_sid.get(full_id, []))
            live_hmacs = _merge_session_hmacs(full_id, live_hmacs_g, live_hmacs_s)
            before_cnt = len(kept)
            kept_indexed, filt_disc, missing_erased_seqs = _filter_incoming_messages_against_tombstones(
                con,
                sid=full_id,
                msgs=kept,
                tombstones=live_tombs,
                live_hmac_key=live_hmac_key,
                live_hmacs=live_hmacs,
                now=now,
                session_echo_hmacs=live_hmacs_s.get(full_id),
            )
            kept_msgs = [m for _orig_seq, m in kept_indexed]
            if filt_disc:
                _queue_ledger_updates(full_id, filt_disc)
            had_guards = bool(len(kept_msgs) < before_cnt or live_tombs or live_hmacs)
            if had_guards:
                if (len(kept_msgs) < before_cnt or live_tombs or _text_hits_erased_phrase(safe_title, live_hmac_key, live_hmacs)) and kept_msgs:
                    fallback_t = next((single_line(m.content) for m in kept_msgs if m.role == "user"), single_line(kept_msgs[0].content))
                    safe_title = safe_title_line(fallback_t, fallback=f"{desc.harness} session")
                else:
                    safe_title = _safe_title(desc, kept_msgs)

            stable_indexed = _assign_stable_seqs_in_tx(
                con, full_id, kept_indexed, had_guards=had_guards, reserved_seqs=missing_erased_seqs
            )
            con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
            con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
            if not stable_indexed and had_guards:
                con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (full_id,))
                con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                con.commit()
                continue
            con.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    id, harness, session_id, native_session_id, source_path, fingerprint,
                    title, cwd, cwds_json, started_at, updated_at, message_count, adapter_version, workspace_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    full_id, desc.harness, desc.session_id, desc.native_session_id,
                    desc.source_path, desc.fingerprint, safe_title, safe_cwd,
                    json.dumps(safe_cwds),
                    desc.started_at, desc.updated_at, len(stable_indexed), ADAPTER_VERSION, CURRENT_WORKSPACE_VERSION,
                ),
            )
            for eff_seq, m in stable_indexed:
                con.execute(
                    "INSERT INTO messages (session_fk, seq, msg_key, role, content, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                    (full_id, eff_seq, m.message_key, m.role, m.content, m.timestamp),
                )
                con.execute(
                    "INSERT INTO messages_fts (session_fk, seq, role, content) VALUES (?, ?, ?, ?)",
                    (full_id, eff_seq, m.role, m.content),
                )
            con.commit()
            indexed_sessions += 1
            indexed_messages += len(stable_indexed)

        if purged_during_loop or has_pending_physical_scrub(con) is not None:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        unsynced_updates, unsynced_ts, unsynced_th = _load_unsynced_reconciled_tombstones(con)
        for (u_sid, u_tk), (u_al, u_sb, u_hs) in unsynced_updates.items():
            slot = pending_ledger_updates.setdefault((u_sid, u_tk), (set(), set(), set()))
            slot[0].update(u_al)
            slot[1].update(u_sb)
            slot[2].update(u_hs)
        pending_ledger_th: dict[tuple[str, str], set[str]] = {}
        pending_missing_keys: set[tuple[str, str]] = set(migrations_init.get("missing_keys") or ())
        pending_pos_keys: set[tuple[str, str]] = set(migrations_init.get("positional_keys") or ())
        for (th_sid, th_tk), th_set in (migrations_init.get("title_hashes") or {}).items():
            pending_ledger_th.setdefault((th_sid, th_tk), set()).update(th_set)
        for (th_sid, th_tk), th_set in unsynced_th.items():
            pending_ledger_th.setdefault((th_sid, th_tk), set()).update(th_set)
        if hmac_key is not None and (_read_session_vault_hmac_key(con) is None or not _has_keyed_session_tombstones(con)):
            con.execute("BEGIN IMMEDIATE")
            _save_session_vault_hmac_key_in_tx(con, hmac_key)
            con.commit()
        session_hmac_key_saved = _read_session_vault_hmac_key(con)

        totals = sessions_status(instance_dir)
    finally:
        con.close()
    ledger_sync_ok = True
    ledger_sync_warning = ""
    if (
        pending_ledger_updates
        or pending_ledger_folds
        or pending_ledger_title_folds
        or pending_ledger_th
        or pending_missing_keys
        or pending_pos_keys
    ):
        ledger_sync_ok, ledger_sync_warning = _mirror_reconciled_updates_to_ledger(
            instance_dir,
            updates_by_sid=pending_ledger_updates,
            legacy_folds=pending_ledger_folds,
            legacy_title_folds=pending_ledger_title_folds,
            title_hashes_by_sid=pending_ledger_th,
            missing_keys=pending_missing_keys,
            positional_keys=pending_pos_keys,
            session_hmac_key=session_hmac_key_saved,
            now=now,
        )
        if ledger_sync_ok and unsynced_ts:
            _mark_reconciled_tombstones_synced(instance_dir, unsynced_ts)
    if purged_any or purged_excluded or purged_during_loop:
        _remove_vault_adapter_if_present(instance_dir)
    if purged_any or purged_excluded or purged_during_loop or indexed_sessions:
        _invalidate_session_semantic_cache(instance_dir)

    return {
        "status": "synced" if ledger_sync_ok else "partial",
        "sessions_indexed": indexed_sessions,
        "messages_indexed": indexed_messages,
        "skipped_secrets": skipped_secrets,
        "skipped_excluded": skipped_excluded,
        "purged_excluded": purged_excluded,
        "physical_scrub_complete": physical_scrub_ok,
        **({"physical_scrub_warning": physical_scrub_warning} if physical_scrub_warning else {}),
        "ledger_sync_complete": ledger_sync_ok,
        **({"ledger_sync_warning": ledger_sync_warning} if ledger_sync_warning else {}),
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


def _validate_session_id(raw: object) -> str:
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"invalid session_id {raw!r}")
    if isinstance(raw, float) and not math.isfinite(raw):
        raise ValueError(f"invalid session_id {raw!r}")
    s = str(raw).strip()
    if not s or len(s) > 200 or "#" in s or _CONTROL_CHAR_RE.search(s):
        raise ValueError(f"invalid session_id {raw!r}")
    if contains_secret(s):
        raise ValueError("session_id appears to contain a secret and was rejected")
    return s


def _pick_explicit_session_id(row: dict, *, allow_id: bool, fallback: str) -> object:
    """Return explicit session_id (or id on session-per-line rows), preserving numeric 0."""
    fields = ("session_id", "id") if allow_id else ("session_id",)
    for field in fields:
        val = row.get(field)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, str):
            if val.strip():
                return val.strip()
            continue
        if isinstance(val, (int, float)):
            if isinstance(val, float) and not math.isfinite(val):
                raise ValueError(f"invalid session_id {val!r}")
            return str(val)
        raise ValueError(f"invalid session_id {val!r}")
    return fallback


def _pick_explicit_jsonl_key(row: dict) -> object:
    """Return the first non-blank explicit msg_key/id in a JSONL row, preserving numeric 0."""
    for field in ("msg_key", "id"):
        val = row.get(field)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, str):
            if val.strip():
                return val.strip()
            continue
        if isinstance(val, (int, float)):
            return str(val)
    return None


def _sanitize_msg_key(
    raw_key: object,
    *,
    role: str,
    content: str,
    used_keys: set[str] | None = None,
    explicit_timestamp: float = 0.0,
) -> str:
    """Return a secret-free normalized message key (collision disambiguation runs order-independently in _dedupe_raw_messages)."""
    raw = str(raw_key).strip() if (raw_key is not None and not isinstance(raw_key, bool)) else ""
    if raw:
        if contains_secret(raw):
            return "k:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        if len(raw) > 128:
            return f"{raw[:111]}:{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"
        return raw
    ts_val = _normalize_epoch_seconds(float(explicit_timestamp or 0.0))
    if ts_val > 0.0:
        return "ht:" + _ts_h16(role, ts_val)
    return "h:" + hashlib.sha256(f"{role}:{content}".encode("utf-8")).hexdigest()[:16]


def _extract_import_text(raw_content: object) -> str | None:
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        parts = text_parts(raw_content, {"text", "input_text", "output_text"})
        joined = "\n".join(parts).strip()
        return joined if joined else None
    return None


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
    fallback_sid = (
        str(default_session_id).strip()
        if (default_session_id is not None and not isinstance(default_session_id, bool) and str(default_session_id).strip())
        else (jsonl_path.stem or "imported-session")
    )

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
                "used_keys": set(),
            }
        return buckets[key]

    def _ingest_cwds(bucket: dict, row: dict) -> None:
        if "cwd" in row and row["cwd"] is not None:
            _record_cwd(row["cwd"], bucket["observed_cwds"], bucket["seen_cwds"])
        if "cwds" in row and row["cwds"] is not None:
            raw_list = row["cwds"]
            if not isinstance(raw_list, list):
                _record_cwd(UNSAFE_CWD_SENTINEL, bucket["observed_cwds"], bucket["seen_cwds"])
            else:
                for item in raw_list:
                    if not isinstance(item, str) or not item.strip():
                        _record_cwd(UNSAFE_CWD_SENTINEL, bucket["observed_cwds"], bucket["seen_cwds"])
                    else:
                        _record_cwd(item, bucket["observed_cwds"], bucket["seen_cwds"])

    with jsonl_path.open("rb") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if len(raw_line) > MAX_LINE_BYTES:
                raise ValueError(f"line {line_no} exceeds maximum size of {MAX_LINE_BYTES} bytes")
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                row = json.loads(stripped.decode("utf-8-sig" if line_no == 1 else "utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError(f"invalid JSON on line {line_no}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"line {line_no} must be a JSON object")

            harness = _validate_harness_slug(row.get("harness") or default_harness)
            is_session_line = isinstance(row.get("messages"), list)
            is_msg_line = (not is_session_line) and ("role" in row and "content" in row)
            if not is_session_line and not is_msg_line:
                raise ValueError(
                    f"line {line_no} must contain either 'messages' (session-per-line) or 'role'+'content' (message-per-line)"
                )

            # For flat message-per-line JSONL, `id` is the message ID (NOT the session ID!).
            raw_sid = _pick_explicit_session_id(row, allow_id=is_session_line, fallback=fallback_sid)
            sid = _validate_session_id(raw_sid)
            bucket = _ensure_bucket(harness, sid)
            _ingest_cwds(bucket, row)

            raw_title = row.get("title")
            if isinstance(raw_title, str) and raw_title.strip() and not bucket["title"]:
                bucket["title"] = raw_title.strip()

            st = parse_timestamp(row.get("started_at") or row.get("date"))
            ut = parse_timestamp(row.get("updated_at"))
            if st and (not bucket["started_at"] or st < bucket["started_at"]):
                bucket["started_at"] = st
            if ut and ut > bucket["updated_at"]:
                bucket["updated_at"] = ut

            if is_session_line:
                for idx, m in enumerate(row["messages"], start=1):
                    if not isinstance(m, dict):
                        raise ValueError(f"line {line_no} message #{idx} must be a JSON object")
                    _ingest_cwds(bucket, m)
                    role = str(m.get("role") or "").strip().lower()
                    if role not in DIALOGUE_ROLES:
                        continue
                    content = _extract_import_text(m.get("content"))
                    if not content:
                        continue
                    explicit_ts = parse_timestamp(m.get("timestamp") or m.get("created_at") or m.get("date"))
                    ts = explicit_ts or st
                    raw_mkey = _pick_explicit_jsonl_key(m)
                    mkey = _sanitize_msg_key(
                        raw_mkey,
                        role=role,
                        content=content,
                        used_keys=bucket["used_keys"],
                        explicit_timestamp=explicit_ts,
                    )
                    bucket["messages"].append((mkey, role, content, ts, explicit_ts > 0.0))
            else:
                role = str(row.get("role") or "").strip().lower()
                if role in DIALOGUE_ROLES:
                    content = _extract_import_text(row.get("content"))
                    if content:
                        explicit_ts = parse_timestamp(row.get("timestamp") or row.get("created_at") or row.get("date"))
                        ts = explicit_ts or st
                        raw_mkey = _pick_explicit_jsonl_key(row)
                        mkey = _sanitize_msg_key(
                            raw_mkey,
                            role=role,
                            content=content,
                            used_keys=bucket["used_keys"],
                            explicit_timestamp=explicit_ts,
                        )
                        bucket["messages"].append((mkey, role, content, ts, explicit_ts > 0.0))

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
    include_prefixes = _normalize_config_prefix_paths(cfg.sessions.include_cwd_prefixes, setting_name="include_cwd_prefixes")
    exclude_prefixes = _normalize_config_prefix_paths(cfg.sessions.exclude_cwd_prefixes, setting_name="exclude_cwd_prefixes")

    path_obj = Path(jsonl_path).expanduser().resolve()
    parsed_sessions = _parse_jsonl_import_sessions(
        path_obj,
        default_harness=harness_default,
        default_cwd=default_cwd,
        default_session_id=default_session_id,
    )
    source_tag = "import:redacted" if contains_secret(path_obj.name) else f"import:{path_obj.name}"

    pending_ledger_updates: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = {}
    pending_ledger_folds: list[tuple[str, str, str]] = []
    pending_ledger_title_folds: list[tuple[str, str, list[str]]] = []

    def _queue_imp_ledger_updates(sid_u: str, upd: dict[str, tuple[set[str], set[str], set[str]]]) -> None:
        for tk_u, (al_u, sb_u, hs_u) in upd.items():
            slot = pending_ledger_updates.setdefault((sid_u, tk_u), (set(), set(), set()))
            slot[0].update(al_u)
            slot[1].update(sb_u)
            slot[2].update(hs_u)

    con = _connect_rw(instance_dir)
    try:
        # Mirror durable session & partial-turn tombstones + keyed phrase HMACs from brain.sqlite3 first (fails closed if unreadable).
        migrations_init: dict = {}
        ledger_fgt, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir, sessions_con=con, collect_migrations=migrations_init
        )
        for fold_item in migrations_init.get("folds") or ():
            pending_ledger_folds.append(fold_item)
        for tfold_item in migrations_init.get("title_folds") or ():
            pending_ledger_title_folds.append(tfold_item)
        for (m_sid, m_tk), (m_al, m_sb, m_hs) in (migrations_init.get("updates") or {}).items():
            slot = pending_ledger_updates.setdefault((m_sid, m_tk), (set(), set(), set()))
            slot[0].update(m_al)
            slot[1].update(m_sb)
            slot[2].update(m_hs)
        deferred_matching_sids = {
            str(pe.get("target_session_id") or "")
            for pe in pending_scrubs
            if str(pe.get("target_session_id") or "")
        }
        physical_scrub_ok = True
        physical_scrub_warning = ""
        purged_any = False
        now = utc_now()
        need_key_sync = hmac_key is not None and _read_session_vault_hmac_key(con) != hmac_key
        if migrations_init.get("updates") or need_key_sync:
            con.execute("BEGIN IMMEDIATE")
            if hmac_key is not None:
                _save_session_vault_hmac_key_in_tx(con, hmac_key)
            if migrations_init.get("updates"):
                by_sid_mig: dict[str, dict[str, tuple[set[str], set[str], set[str]]]] = {}
                for (m_sid, m_tk), triple in migrations_init["updates"].items():
                    by_sid_mig.setdefault(m_sid, {})[m_tk] = triple
                for m_sid, upd_m in by_sid_mig.items():
                    _save_reconciled_tombstones_in_tx(con, sid=m_sid, updates=upd_m, now=now)
            con.commit()
        if ledger_fgt:
            fgt_purged_sids: list[str] = []
            fgt_purged_texts: list[str] = []
            for fsid in ledger_fgt:
                if fsid in deferred_matching_sids:
                    # Preserve target session rows until pending forget retry can collect its canaries!
                    continue
                had_rows = (
                    con.execute("SELECT 1 FROM sessions WHERE id = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                    or con.execute("SELECT 1 FROM messages_fts WHERE session_fk = ? LIMIT 1", (fsid,)).fetchone() is not None
                )
                if had_rows:
                    sr_f = con.execute("SELECT title FROM sessions WHERE id = ?", (fsid,)).fetchone()
                    if sr_f is not None and sr_f["title"]:
                        fgt_purged_texts.append(str(sr_f["title"]))
                    for mr_f in con.execute("SELECT content FROM messages WHERE session_fk = ?", (fsid,)).fetchall():
                        if mr_f["content"]:
                            fgt_purged_texts.append(str(mr_f["content"]))
                fgt_purged_sids.append(fsid)
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (fsid, now))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (fsid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (fsid,))
                if had_rows:
                    purged_any = True
            if _scrub_feedback_rows_in_tx(
                con,
                purged_sids=fgt_purged_sids,
                purged_texts=fgt_purged_texts,
                hmac_key=hmac_key,
                hmacs_global=hmacs_global,
                hmacs_by_session=hmacs_by_session,
            ):
                purged_any = True
            con.commit()
        purged_turns, purge_disc = _purge_unpurged_session_turns_in_archive(
            con,
            tombstones_by_sid=tombstones_by_sid,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
            now=now,
            skip_sids=deferred_matching_sids,
        )
        if purge_disc:
            for (p_sid, p_tk), (p_al, p_sb, p_hs) in purge_disc.items():
                slot = pending_ledger_updates.setdefault((p_sid, p_tk), (set(), set(), set()))
                slot[0].update(p_al)
                slot[1].update(p_sb)
                slot[2].update(p_hs)
        if purged_turns:
            purged_any = True
        purged_excluded = _purge_excluded_sessions_in_archive(
            con, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes
        )
        if purged_excluded:
            purged_any = True
        if purged_any:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        existing: dict[str, tuple[str, int, int]] = {
            str(r["id"]): (str(r["fingerprint"]), int(r["adapter_version"]), int(r["workspace_version"] or 0))
            for r in con.execute("SELECT id, fingerprint, adapter_version, workspace_version FROM sessions").fetchall()
        }

        if parsed_sessions:
            from brill_brain.ledger import upgrade_legacy_session_seq_refs

            upgrade_legacy_session_seq_refs(instance_dir, sessions_con=con)

        sessions_imported = 0
        sessions_updated = 0
        sessions_unchanged = 0
        messages_imported = 0
        skipped_secrets = 0
        skipped_excluded = 0
        skipped_forgotten = 0
        skipped_empty = 0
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
                    con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (full_id,))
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
            for idx, (mkey, role, raw_content, ts, has_exp_ts) in enumerate(b["messages"], start=1):
                cleaned = clean_message_content(role, raw_content)
                if not cleaned:
                    continue
                if contains_secret(cleaned):
                    skipped_secrets += 1
                    continue
                eff_ts = ts if ts > 0.0 else (started_at + idx / 1000.0 if started_at > 0.0 else 0.0)
                if eff_ts > 0.0 and (not started_at or (ts > 0.0 and ts < started_at)):
                    started_at = eff_ts
                if eff_ts > updated_at:
                    updated_at = eff_ts
                kept.append(RawMessage(mkey, role, cleaned, eff_ts, has_explicit_timestamp=bool(has_exp_ts)))

            if not kept:
                skipped_empty += 1
                continue
            kept = _dedupe_raw_messages(kept)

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
            if prev is not None and prev[0] == fp and prev[1] >= ADAPTER_VERSION and prev[2] >= CURRENT_WORKSPACE_VERSION:
                sessions_unchanged += 1
                continue

            con.execute("BEGIN IMMEDIATE")
            live_migs: dict = {}
            live_fgt, live_tombstones_by_sid, live_hmac_key, live_hmacs_g, live_hmacs_s, _live_pend = _ledger_session_guards(
                instance_dir, sessions_con=con, collect_migrations=live_migs
            )
            for fold_item in live_migs.get("folds") or ():
                pending_ledger_folds.append(fold_item)
            for (m_sid, m_tk), (m_al, m_sb, m_hs) in (live_migs.get("updates") or {}).items():
                slot = pending_ledger_updates.setdefault((m_sid, m_tk), (set(), set(), set()))
                slot[0].update(m_al)
                slot[1].update(m_sb)
                slot[2].update(m_hs)
            is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
            if not is_fgt and full_id in live_fgt:
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
                is_fgt = True
            if is_fgt:
                con.commit()
                skipped_forgotten += 1
                continue

            live_tombs = live_tombstones_by_sid.get(full_id, [])
            live_hmacs = _merge_session_hmacs(full_id, live_hmacs_g, live_hmacs_s)
            before_cnt = len(kept)
            kept_indexed, filt_disc, missing_erased_seqs = _filter_incoming_messages_against_tombstones(
                con,
                sid=full_id,
                msgs=kept,
                tombstones=live_tombs,
                live_hmac_key=live_hmac_key,
                live_hmacs=live_hmacs,
                now=now,
                session_echo_hmacs=live_hmacs_s.get(full_id),
            )
            kept_msgs = [m for _orig_seq, m in kept_indexed]
            if filt_disc:
                _queue_imp_ledger_updates(full_id, filt_disc)
            had_imp_guards = bool(len(kept_msgs) < before_cnt or live_tombs or live_hmacs)
            if had_imp_guards:
                if not kept_msgs:
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                    con.commit()
                    skipped_forgotten += 1
                    continue
                if len(kept_msgs) < before_cnt or live_tombs or _text_hits_erased_phrase(safe_title, live_hmac_key, live_hmacs):
                    fallback_t = next((single_line(m.content) for m in kept_msgs if m.role == "user"), single_line(kept_msgs[0].content))
                    safe_title = safe_title_line(fallback_t, fallback=f"{harness} session")

            was_existing = full_id in existing
            stable_indexed = _assign_stable_seqs_in_tx(
                con, full_id, kept_indexed, had_guards=had_imp_guards, reserved_seqs=missing_erased_seqs
            )
            con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
            con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
            con.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    id, harness, session_id, native_session_id, source_path, fingerprint,
                    title, cwd, cwds_json, started_at, updated_at, message_count, adapter_version, workspace_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    full_id, harness, sid, sid, source_tag, fp, safe_title, safe_cwd,
                    json.dumps(safe_cwds), started_at, updated_at, len(stable_indexed), ADAPTER_VERSION, CURRENT_WORKSPACE_VERSION,
                ),
            )
            for eff_seq, m in stable_indexed:
                con.execute(
                    "INSERT INTO messages (session_fk, seq, msg_key, role, content, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                    (full_id, eff_seq, m.message_key, m.role, m.content, m.timestamp),
                )
                con.execute(
                    "INSERT INTO messages_fts (session_fk, seq, role, content) VALUES (?, ?, ?, ?)",
                    (full_id, eff_seq, m.role, m.content),
                )
            con.commit()
            existing[full_id] = (fp, ADAPTER_VERSION, CURRENT_WORKSPACE_VERSION)
            sessions_imported += 1
            if was_existing:
                sessions_updated += 1
            messages_imported += len(stable_indexed)
            imported_ids.append(full_id)

        if purged_during_loop or has_pending_physical_scrub(con) is not None:
            physical_scrub_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
            if not physical_scrub_ok:
                physical_scrub_warning = detail

        unsynced_updates, unsynced_ts, unsynced_th = _load_unsynced_reconciled_tombstones(con)
        for (u_sid, u_tk), (u_al, u_sb, u_hs) in unsynced_updates.items():
            slot = pending_ledger_updates.setdefault((u_sid, u_tk), (set(), set(), set()))
            slot[0].update(u_al)
            slot[1].update(u_sb)
            slot[2].update(u_hs)
        pending_ledger_th: dict[tuple[str, str], set[str]] = {}
        pending_missing_keys: set[tuple[str, str]] = set(migrations_init.get("missing_keys") or ())
        pending_pos_keys: set[tuple[str, str]] = set(migrations_init.get("positional_keys") or ())
        for (th_sid, th_tk), th_set in (migrations_init.get("title_hashes") or {}).items():
            pending_ledger_th.setdefault((th_sid, th_tk), set()).update(th_set)
        for (th_sid, th_tk), th_set in unsynced_th.items():
            pending_ledger_th.setdefault((th_sid, th_tk), set()).update(th_set)
        if hmac_key is not None and (_read_session_vault_hmac_key(con) is None or not _has_keyed_session_tombstones(con)):
            con.execute("BEGIN IMMEDIATE")
            _save_session_vault_hmac_key_in_tx(con, hmac_key)
            con.commit()
        session_hmac_key_saved = _read_session_vault_hmac_key(con)

        totals = sessions_status(instance_dir)
    finally:
        con.close()
    ledger_sync_ok = True
    ledger_sync_warning = ""
    if (
        pending_ledger_updates
        or pending_ledger_folds
        or pending_ledger_title_folds
        or pending_ledger_th
        or pending_missing_keys
        or pending_pos_keys
    ):
        ledger_sync_ok, ledger_sync_warning = _mirror_reconciled_updates_to_ledger(
            instance_dir,
            updates_by_sid=pending_ledger_updates,
            legacy_folds=pending_ledger_folds,
            legacy_title_folds=pending_ledger_title_folds,
            title_hashes_by_sid=pending_ledger_th,
            missing_keys=pending_missing_keys,
            positional_keys=pending_pos_keys,
            session_hmac_key=session_hmac_key_saved,
            now=now,
        )
        if ledger_sync_ok and unsynced_ts:
            _mark_reconciled_tombstones_synced(instance_dir, unsynced_ts)
    if purged_any or purged_excluded or purged_during_loop:
        _remove_vault_adapter_if_present(instance_dir)
    if purged_any or purged_excluded or purged_during_loop or sessions_imported:
        _invalidate_session_semantic_cache(instance_dir)

    return {
        "status": "imported" if ledger_sync_ok else "partial",
        "format": "jsonl",
        "sessions_imported": sessions_imported,
        "sessions_updated": sessions_updated,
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
        "ledger_sync_complete": ledger_sync_ok,
        **({"ledger_sync_warning": ledger_sync_warning} if ledger_sync_warning else {}),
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


_SESSION_DENSE_MAX_TURNS = 50000
_SESSION_RRF_K = 60.0


def _resolve_session_semantic_hook(instance_dir: str | Path, semantic_hook, *, cfg=None):
    """Return an embedder-capable semantic hook if explicitly passed or enabled in brain.toml (zero ML when disabled)."""
    if semantic_hook is not None:
        return semantic_hook if (hasattr(semantic_hook, "has_embedder") and semantic_hook.has_embedder()) else None
    loaded_cfg = cfg if cfg is not None else load_config(instance_dir)
    if not loaded_cfg.semantic.enabled or loaded_cfg.semantic.embedder == "none":
        return None
    from brill_brain.semantic import load_semantic_hook

    hook = load_semantic_hook(loaded_cfg.semantic, load_embedder=True, load_verifier=False)
    return hook if (hook is not None and hook.has_embedder()) else None


def _remove_vault_adapter_if_present(instance_dir: str | Path) -> None:
    """Remove `<vault>/potion_adapter.npy` safely (never following symlinks) after session purges."""
    root = Path(instance_dir).expanduser().resolve()
    ap = root / "potion_adapter.npy"
    try:
        if not ap.is_symlink() and ap.is_file():
            ap.unlink()
    except OSError:
        pass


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
    min_dense_score: float | None = None,
    max_timestamp: float | None = None,
    include_match_meta: bool = False,
    required_scope: str | None = None,
    expected_policy: tuple[str, tuple[str, ...], tuple[str, ...]] | None = None,
) -> list[dict]:
    # B1: verify live brain.toml, ledger tombstones, workspace boundaries & pending scrubs first.
    loaded_cfg = None
    toml_path = Path(instance_dir).expanduser() / "brain.toml"
    if toml_path.is_file() or toml_path.is_symlink():
        loaded_cfg = load_config(instance_dir)
    is_shared_s, include_prefixes, exclude_prefixes = _load_session_guard_config(instance_dir, cfg=loaded_cfg)
    live_scope = str(loaded_cfg.scope or "shared").strip().lower() if loaded_cfg is not None else "shared"
    if expected_policy is not None and (live_scope, include_prefixes, exclude_prefixes) != expected_policy:
        return []
    if required_scope is not None and (live_scope not in ("personal", "work") or live_scope != required_scope):
        return []
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir, is_shared_vault=is_shared_s)
        return []
    # Hold a single consistent MVCC read snapshot across guards, FTS5, sessions, messages, and deferred snippets.
    # Fail closed if BEGIN DEFERRED fails so concurrent writes can never split reads across snapshots.
    try:
        con.execute("BEGIN DEFERRED")
        suppressed, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir,
            sessions_con=con,
            is_shared_vault=is_shared_s,
        )
        if pending_scrubs:
            return []
        scols = _sessions_table_cols(con)
        c_expr = "s.cwds_json" if "cwds_json" in scols else "'[]' AS cwds_json"
        a_expr = "s.adapter_version" if "adapter_version" in scols else "1 AS adapter_version"
        w_expr = "s.workspace_version" if "workspace_version" in scols else "0 AS workspace_version"
        max_ts_expr = (
            "(SELECT MAX(m2.timestamp) FROM messages m2 WHERE m2.session_fk = s.id) AS max_msg_ts"
            if max_timestamp is not None
            else "0.0 AS max_msg_ts"
        )
        clean_query = str(query or "").strip()
        if not clean_query:
            return []
        groups = wording.query_groups(clean_query, max_groups=16)
        if not groups:
            raw = [w for w in wording.words(clean_query) if len(w) >= 2][:16]
            groups = [((w,), ()) for w in raw]
        try:
            hook = _resolve_session_semantic_hook(instance_dir, semantic_hook, cfg=loaded_cfg)
        except Exception as exc:
            if type(exc).__name__ == "SemanticPluginError":
                hook = None
            else:
                raise
        if not groups and hook is None:
            return []

        # Load allowed session metadata ONCE inside the MVCC read snapshot so FTS5 and dense paths
        # skip repeated JOINs, repeated workspace checks, and repeated row-dict allocations.
        meta_rows = con.execute(
            f"""
            SELECT s.id, s.harness, s.title, s.updated_at, s.fingerprint,
                   s.cwd, {c_expr}, {a_expr}, {w_expr},
                   {max_ts_expr}
            FROM sessions s
            ORDER BY s.updated_at DESC
            """
        ).fetchall()
        # sess_meta[sid] = (harness, title, updated_at, max_msg_ts)
        sess_meta: dict[str, tuple[str, str, float, float]] = {}
        fp_hasher = hashlib.sha256() if hook is not None else None
        for sr in meta_rows:
            sid_m = str(sr["id"])
            if sid_m in suppressed:
                continue
            if not _session_row_workspace_allowed(
                sr,
                include_prefixes=include_prefixes,
                exclude_prefixes=exclude_prefixes,
            ):
                continue
            sess_meta[sid_m] = (
                str(sr["harness"] or "import"),
                str(sr["title"] or ""),
                float(sr["updated_at"] or 0.0),
                float(sr["max_msg_ts"] or 0.0),
            )
            if fp_hasher is not None:
                fp_hasher.update(sid_m.encode("utf-8"))
                fp_hasher.update(b":")
                fp_hasher.update(str(sr["fingerprint"]).encode("utf-8"))
                fp_hasher.update(b"\n")
        if not sess_meta:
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

        # Compile single-pass C regexes with exact Unicode wording.phrase() equivalence ([^\W_]+ tokens).
        all_single_terms: set[str] = set()
        group_match_specs: list[tuple[frozenset[str], tuple[re.Pattern[str], ...], frozenset[str], tuple[re.Pattern[str], ...]]] = []
        for lit, syns in groups:
            lit_singles: set[str] = set()
            lit_multi: list[re.Pattern[str]] = []
            for t in lit:
                p = wording.phrase(t)
                if not p:
                    continue
                if " " in p:
                    lit_multi.append(re.compile(r"(?<![^\W_])" + r"[\W_]+".join(re.escape(w) for w in p.split()) + r"(?![^\W_])"))
                else:
                    lit_singles.add(p)
                    all_single_terms.add(p)
            syn_singles: set[str] = set()
            syn_multi: list[re.Pattern[str]] = []
            for t in syns:
                p = wording.phrase(t)
                if not p:
                    continue
                if " " in p:
                    syn_multi.append(re.compile(r"(?<![^\W_])" + r"[\W_]+".join(re.escape(w) for w in p.split()) + r"(?![^\W_])"))
                else:
                    syn_singles.add(p)
                    all_single_terms.add(p)
            group_match_specs.append((frozenset(lit_singles), tuple(lit_multi), frozenset(syn_singles), tuple(syn_multi)))
        single_terms_rx: re.Pattern[str] | None = (
            re.compile(r"(?<![^\W_])(?:" + "|".join(re.escape(w) for w in sorted(all_single_terms, key=len, reverse=True)) + r")(?![^\W_])")
            if all_single_terms
            else None
        )

        has_guards = bool(tombstones_by_sid or hmacs_global or hmacs_by_session)
        need_title_guard = has_guards or (max_timestamp is not None)
        grouped: dict[str, dict] = {}
        dense_grouped: dict[str, dict] = {}
        _recon_cache: dict[str, tuple[set[int], list[tuple[str, str, str]], set[int]]] = {}
        _sess_hm_cache: dict[str, dict[int, set[str]]] = {}
        _title_tomb_cache: dict[tuple[str, str], bool] = {}

        def _get_sess_hm(sid_h: str) -> dict[int, set[str]]:
            hm = _sess_hm_cache.get(sid_h)
            if hm is None:
                hm = _merge_session_hmacs(sid_h, hmacs_global, hmacs_by_session)
                _sess_hm_cache[sid_h] = hm
            return hm

        def _session_recon(sid_c: str) -> tuple[set[int], list[tuple[str, str, str]], set[int]]:
            cached = _recon_cache.get(sid_c)
            if cached is not None:
                return cached
            s_tombs = tombstones_by_sid.get(sid_c, [])
            sess_hm_c = _get_sess_hm(sid_c)
            if not s_tombs and not sess_hm_c:
                val: tuple[set[int], list[tuple[str, str, str]], set[int]] = (set(), [], set())
                _recon_cache[sid_c] = val
                return val
            hrows = con.execute(
                "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq ASC",
                (sid_c,),
            ).fetchall()
            s_meta_c = None
            try:
                s_meta_c = con.execute(
                    "SELECT harness, session_id, adapter_version, source_path, started_at FROM sessions WHERE id = ?",
                    (sid_c,),
                ).fetchone()
            except sqlite3.OperationalError:
                s_meta_c = None
            is_legacy_c = bool(s_meta_c is not None and int(s_meta_c["adapter_version"] or 1) < 7)
            if s_meta_c is not None:
                tups, _c_idx, exp_ts_c = _canonicalize_session_rows_for_reconcile(
                    hrows,
                    harness=str(s_meta_c["harness"] or ""),
                    adapter_version=int(s_meta_c["adapter_version"] or 1),
                    source_path=str(s_meta_c["source_path"] or ""),
                    session_id=str(s_meta_c["session_id"] or ""),
                    started_at=float(s_meta_c["started_at"] or 0.0),
                    tombstones=s_tombs,
                )
            else:
                tups = [(str(hr["msg_key"] or ""), str(hr["role"] or ""), str(hr["content"] or "")) for hr in hrows]
                exp_ts_c = [_normalize_epoch_seconds(float(hr["timestamp"] or 0.0)) for hr in hrows]
            sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
                tups, s_tombs, hmac_key, legacy_archive=is_legacy_c, explicit_timestamps=exp_ts_c
            )
            if sess_hm_c:
                for i_m, (_mk_m, _rl_m, c_m) in enumerate(tups):
                    if i_m not in sup_idx and _text_hits_erased_phrase(c_m, hmac_key, sess_hm_c):
                        sup_idx.add(i_m)
            sup_seqs = {int(hrows[i]["seq"]) for i in sup_idx}
            val = (sup_seqs, tups, sup_idx)
            _recon_cache[sid_c] = val
            return val

        def _safe_search_title(
            sid_t: str,
            harness_t: str,
            raw_t: str,
            fallback_c: str,
            sess_updated_ts: float = 0.0,
        ) -> str:
            # Never expose a session title updated after max_timestamp (prevents post-as_of leakage through titles!).
            if max_timestamp is not None and sess_updated_ts > 0.0 and sess_updated_ts > max_timestamp:
                return safe_title_line(single_line(fallback_c), fallback=f"{harness_t} session")
            t_str = raw_t
            if has_guards and t_str:
                sess_hm = _get_sess_hm(sid_t)
                s_tombs = tombstones_by_sid.get(sid_t, [])
                if s_tombs or sess_hm:
                    tkey = (sid_t, t_str)
                    is_tomb = _title_tomb_cache.get(tkey)
                    if is_tomb is None:
                        _sup_seqs, s_tups, s_sup_idx = _session_recon(sid_t)
                        is_tomb = _title_is_tombstoned_in_session(
                            t_str, s_tups, s_sup_idx, s_tombs, hmac_key, sess_hm, harness=harness_t
                        )
                        _title_tomb_cache[tkey] = is_tomb
                    if is_tomb:
                        return safe_title_line(single_line(fallback_c), fallback=f"{harness_t} session")
            return t_str

        # Plain tuple cursor for high-volume hot scans (avoids thousands of sqlite3.Row wrappers + dict key hashes).
        tuple_cur = con.cursor()
        tuple_cur.row_factory = None
        wording_fold = wording.fold
        n_groups = len(groups)

        if groups:
            passes: list[tuple[bool, bool]] = [(True, True), (True, False)]
            if n_groups > 1:
                passes.append((False, False))
            # Fixed internal FTS5 candidate pool + deterministic recency tie-breaker for strict prefix invariance across limits.
            fetch_cap = 2000 if limit <= 200 else limit * 10
            seen_exprs: set[str] = set()
            _unset = object()
            # Cache guard + group-match outcomes per (sid, seq) across passes while still applying improved later-pass BM25!
            fts_pair_cache: dict[tuple[str, int], tuple[int, int, float, str] | None] = {}
            for req_all, lit_only in passes:
                expr = _expr(req_all, literal_only=lit_only)
                if not expr or expr in seen_exprs:
                    continue
                seen_exprs.add(expr)
                try:
                    rows = tuple_cur.execute(
                        """
                        SELECT mf.rowid, mf.session_fk, mf.seq, mf.role, mf.content,
                               bm25(messages_fts) AS rank,
                               msg.timestamp
                        FROM messages_fts mf
                        JOIN sessions s ON s.id = mf.session_fk
                        LEFT JOIN messages msg ON msg.session_fk = mf.session_fk AND msg.seq = mf.seq
                        WHERE messages_fts MATCH ?
                        ORDER BY rank ASC, s.updated_at DESC, mf.session_fk ASC, mf.seq ASC LIMIT ?
                        """,
                        (expr, fetch_cap),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
                for fts_rowid, sid_raw, seq_raw, role_raw, content_raw, rank_raw, msg_ts_raw in rows:
                    sid = str(sid_raw)
                    smeta = sess_meta.get(sid)
                    if smeta is None:
                        continue
                    seq_num = int(seq_raw)
                    pair_key = (sid, seq_num)
                    cached_pair = fts_pair_cache.get(pair_key, _unset)
                    if cached_pair is None:
                        continue
                    raw_c = str(content_raw or "")
                    harness_s = smeta[0]
                    if cached_pair is _unset:
                        if has_guards:
                            sup_seqs, _s_tups, _s_sup_idx = _session_recon(sid)
                            if seq_num in sup_seqs:
                                fts_pair_cache[pair_key] = None
                                continue
                            sess_hm = _get_sess_hm(sid)
                            if sess_hm and _text_hits_erased_phrase(raw_c, hmac_key, sess_hm):
                                fts_pair_cache[pair_key] = None
                                continue
                        raw_title_s, sess_ts, max_m_ts = smeta[1], smeta[2], smeta[3]
                        msg_ts = float(msg_ts_raw or 0.0)
                        eff_ts = msg_ts if msg_ts > 0.0 else sess_ts
                        if max_timestamp is not None and eff_ts > 0.0 and eff_ts > max_timestamp:
                            fts_pair_cache[pair_key] = None
                            continue
                        eff_title = (
                            _safe_search_title(sid, harness_s, raw_title_s, raw_c, sess_updated_ts=max(sess_ts, max_m_ts))
                            if need_title_guard
                            else raw_title_s
                        )
                        folded_comb = wording_fold(f"{eff_title} {raw_c}")
                        found_singles = set(single_terms_rx.findall(folded_comb)) if single_terms_rx is not None else set()
                        lit_groups = 0
                        syn_groups = 0
                        for lit_s, lit_m, syn_s, syn_m in group_match_specs:
                            if (lit_s and not lit_s.isdisjoint(found_singles)) or (lit_m and any(rx.search(folded_comb) for rx in lit_m)):
                                lit_groups += 1
                            elif (syn_s and not syn_s.isdisjoint(found_singles)) or (syn_m and any(rx.search(folded_comb) for rx in syn_m)):
                                syn_groups += 1
                        matched_groups = lit_groups + syn_groups
                        fts_pair_cache[pair_key] = (matched_groups, lit_groups, eff_ts, eff_title)
                    else:
                        matched_groups, lit_groups, eff_ts, eff_title = cached_pair
                    bm25_pos = max(0.0, -float(rank_raw))
                    score_key = (
                        1 if matched_groups >= n_groups else 0,
                        matched_groups,
                        lit_groups,
                        bm25_pos,
                        eff_ts,
                    )
                    entry = grouped.get(sid)
                    if entry is None:
                        entry = {
                            "id": f"{sid}#{seq_num}",
                            "session_id": sid,
                            "harness": harness_s,
                            "title": eff_title,
                            "date": "",
                            "excerpts": [],
                            "_score_key": score_key,
                            "_matched_groups": matched_groups,
                            "_lit_groups": lit_groups,
                            "_total_groups": n_groups,
                            "_updated_ts": eff_ts,
                            "_seen_seq": set(),
                        }
                        grouped[sid] = entry
                    elif score_key > entry["_score_key"]:
                        entry["_score_key"] = score_key
                        entry["_matched_groups"] = max(entry["_matched_groups"], matched_groups)
                        entry["_lit_groups"] = max(entry["_lit_groups"], lit_groups)
                        entry["id"] = f"{sid}#{seq_num}"
                        entry["_updated_ts"] = eff_ts
                    if seq_num not in entry["_seen_seq"] and len(entry["excerpts"]) < 3:
                        entry["_seen_seq"].add(seq_num)
                        entry["excerpts"].append({
                            "n": seq_num,
                            "role": role_raw,
                            "text": "",
                            "_fts_rowid": int(fts_rowid),
                            "_fts_expr": expr,
                            "_raw_c": raw_c,
                            "_eff_ts": eff_ts,
                        })

        # Optional opt-in dense ranking (e.g. 31 MB local potion-base-8M), strictly post-tombstones & workspace boundaries!
        if hook is not None and fp_hasher is not None:
            total_msg_row = tuple_cur.execute("SELECT count(*) FROM messages").fetchone()
            total_msgs_in_db = int(total_msg_row[0] or 0) if total_msg_row is not None else 0
            needs_py_sort = total_msgs_in_db <= _SESSION_DENSE_MAX_TURNS
            if needs_py_sort:
                # PK scan avoids SQLite temp B-tree copies of bodies; we restore exact (updated_at DESC, seq ASC) via pointer sort.
                msg_rows = tuple_cur.execute(
                    "SELECT id, session_fk, seq, role, content, timestamp FROM messages"
                ).fetchall()
            else:
                msg_rows = tuple_cur.execute(
                    """
                    SELECT m.id, m.session_fk, m.seq, m.role, m.content, m.timestamp
                    FROM messages m
                    JOIN sessions s ON s.id = m.session_fk
                    ORDER BY s.updated_at DESC, m.seq ASC, m.session_fk ASC, m.id ASC
                    LIMIT ?
                    """,
                    (_SESSION_DENSE_MAX_TURNS,),
                ).fetchall()
            allowed_msgs: list[tuple[float, int, str, int, str, str, float]] = []
            max_msg_id = 0
            for mid_raw, sid_raw, seq_raw, role_raw, content_raw, msg_ts_raw in msg_rows:
                sid = str(sid_raw)
                smeta = sess_meta.get(sid)
                if smeta is None:
                    continue
                content = str(content_raw or "")
                seq_m = int(seq_raw)
                if has_guards:
                    sup_seqs, _s_tups, _s_sup_idx = _session_recon(sid)
                    if seq_m in sup_seqs:
                        continue
                    sess_hm = _get_sess_hm(sid)
                    if sess_hm and _text_hits_erased_phrase(content, hmac_key, sess_hm):
                        continue
                msg_ts = float(msg_ts_raw or 0.0)
                eff_ts = msg_ts if msg_ts > 0.0 else smeta[2]
                if max_timestamp is not None and eff_ts > 0.0 and eff_ts > max_timestamp:
                    continue
                mid = int(mid_raw)
                if mid > max_msg_id:
                    max_msg_id = mid
                allowed_msgs.append((-smeta[2], seq_m, sid, mid, str(role_raw), content, eff_ts))

            if needs_py_sort and len(allowed_msgs) > 1:
                # Exact (s.updated_at DESC, m.seq ASC, m.session_fk ASC, m.id ASC) order matching SQLite idx_messages_session scan.
                allowed_msgs.sort()

            items: list[tuple[str, str]] = []
            msg_lookup: dict[str, tuple[str, int, str, str, float]] = {}
            content_crc = 0
            crc32 = zlib.crc32
            for _neg_sess_ts, seq_m, sid, _mid, role_str, content, eff_ts in allowed_msgs:
                key = f"{sid}#{seq_m}"
                content_crc = crc32(f"{key}\x00{content}\n".encode("utf-8", errors="surrogatepass"), content_crc)
                items.append((key, content))
                msg_lookup[key] = (sid, seq_m, role_str, content, eff_ts)

            if items:
                vkey = f"sessions:{Path(instance_dir).expanduser().resolve()}"
                ts_tag = f":{int(max_timestamp)}" if max_timestamp is not None else ""
                rev_tag = f"{fp_hasher.hexdigest()[:20]}:{len(items)}:{max_msg_id}:{content_crc & 0xFFFFFFFF:08x}{ts_tag}"
                dense_top_k = min(len(items), 2000 if limit <= 200 else limit * 16)
                has_scored_api = hasattr(hook, "rank_candidates_scored")
                scored: list[tuple[str, float | None]] = []
                try:
                    if has_scored_api:
                        scored = hook.rank_candidates_scored(
                            vkey, max_msg_id, clean_query, items, dense_top_k, cache_tag=rev_tag
                        )
                    else:
                        rids = hook.rank_candidates(vkey, max_msg_id, clean_query, items, dense_top_k)
                        scored = [(cid, None) for cid in rids]
                except Exception as exc:
                    # Gracefully degrade to FTS5 if local dense service (e.g. Ollama) is unavailable.
                    if type(exc).__name__ == "SemanticPluginError":
                        scored = []
                    else:
                        raise

                for rank_idx, (turn_key, sim) in enumerate(scored):
                    if sim is not None:
                        if isinstance(sim, bool) or not isinstance(sim, (int, float)) or not math.isfinite(float(sim)):
                            raise ValueError(f"semantic embedder returned non-finite score: {sim!r}")
                        sim_val: float | None = float(sim)
                        if min_dense_score is not None and sim_val < min_dense_score:
                            continue
                        sort_dense = sim_val
                    else:
                        # Rank-only hook: never fabricate a fake cosine similarity to clear min_dense_score!
                        if min_dense_score is not None:
                            continue
                        sim_val = None
                        sort_dense = -float(rank_idx + 1)

                    info = msg_lookup.get(turn_key)
                    if info is None:
                        continue
                    sid, seq_num, role, content, eff_ts = info
                    smeta = sess_meta.get(sid)
                    if smeta is None:
                        continue
                    dentry = dense_grouped.get(sid)
                    if dentry is None:
                        harness_s, raw_title_s, sess_ts, max_m_ts = smeta
                        eff_dtitle = (
                            _safe_search_title(sid, harness_s, raw_title_s, content, sess_updated_ts=max(sess_ts, max_m_ts))
                            if need_title_guard
                            else raw_title_s
                        )
                        dentry = {
                            "id": f"{sid}#{seq_num}",
                            "session_id": sid,
                            "harness": harness_s,
                            "title": eff_dtitle,
                            "date": "",
                            "excerpts": [],
                            "_dense_score": sim_val,
                            "_dense_sort": sort_dense,
                            "_updated_ts": eff_ts,
                            "_seen_seq": set(),
                        }
                        dense_grouped[sid] = dentry
                    elif sort_dense > dentry["_dense_sort"]:
                        dentry["_dense_score"] = sim_val
                        dentry["_dense_sort"] = sort_dense
                        dentry["id"] = f"{sid}#{seq_num}"
                        dentry["_updated_ts"] = eff_ts
                    if seq_num not in dentry["_seen_seq"] and len(dentry["excerpts"]) < 3:
                        dentry["_seen_seq"].add(seq_num)
                        dentry["excerpts"].append({
                            "n": seq_num,
                            "role": role,
                            "text": "",
                            "_raw_c": content,
                            "_eff_ts": eff_ts,
                        })

        def _finalize_excerpts(raw_excerpts: list[dict]) -> list[dict]:
            # Fetch exact SQLite FTS5 snippets ONLY for final winning excerpts using O(log N) rowid IN lookup!
            by_expr: dict[str, list[int]] = {}
            for ex in raw_excerpts:
                rid_f = ex.get("_fts_rowid")
                expr_f = ex.get("_fts_expr")
                if rid_f is not None and expr_f:
                    by_expr.setdefault(str(expr_f), []).append(int(rid_f))
            snip_map: dict[tuple[str, int], str] = {}
            for expr_f, rids in by_expr.items():
                uniq_rids = sorted(set(rids))
                marks = ",".join("?" for _ in uniq_rids)
                try:
                    for sr_f in tuple_cur.execute(
                        f"SELECT rowid, snippet(messages_fts, 3, '[', ']', '...', 28) FROM messages_fts WHERE messages_fts MATCH ? AND rowid IN ({marks})",
                        (expr_f, *uniq_rids),
                    ).fetchall():
                        snip_map[(expr_f, int(sr_f[0]))] = str(sr_f[1])
                except sqlite3.OperationalError:
                    pass
            cleaned: list[dict] = []
            for ex in raw_excerpts:
                rid_f = ex.get("_fts_rowid")
                expr_f = ex.get("_fts_expr")
                raw_text = str(ex.get("_raw_c") or "")
                if rid_f is not None:
                    txt = snip_map.get((str(expr_f), int(rid_f)), _make_dense_excerpt(raw_text))
                else:
                    txt = ex.get("text") or _make_dense_excerpt(raw_text)
                out_ex: dict = {"n": int(ex["n"]), "role": ex["role"], "text": txt}
                if include_match_meta:
                    eff_ts_ex = float(ex.get("_eff_ts") or 0.0)
                    out_ex["raw_content"] = raw_text
                    out_ex["date"] = _format_session_date(eff_ts_ex)
                    out_ex["timestamp"] = eff_ts_ex
                cleaned.append(out_ex)
            return cleaned

        if not dense_grouped:
            ranked = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)[:limit]
            out_fts: list[dict] = []
            for item in ranked:
                clean = {k: v for k, v in item.items() if not k.startswith("_")}
                clean["date"] = _format_session_date(float(item.get("_updated_ts") or 0.0))
                clean["excerpts"] = _finalize_excerpts(item["excerpts"])
                if include_match_meta:
                    clean["_matched_groups"] = int(item.get("_matched_groups", 0))
                    clean["_lit_groups"] = int(item.get("_lit_groups", 0))
                    clean["_total_groups"] = int(item.get("_total_groups", len(groups)))
                    clean["_dense_score"] = None
                    clean["_updated_ts"] = float(item.get("_updated_ts", 0.0))
                out_fts.append(clean)
            return out_fts

        # Parameter-free Reciprocal Rank Fusion (RRF, k=60) combining lexical FTS5 + dense best-turn rankings.
        fts_order = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)
        dense_order = sorted(
            dense_grouped.values(),
            key=lambda e: (e["_dense_sort"], e["_updated_ts"]),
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
            dense_tie = d_ent["_dense_sort"] if d_ent is not None else -1e9
            ts_tie = d_ent["_updated_ts"] if d_ent is not None else (f_ent["_updated_ts"] if f_ent is not None else 0.0)
            out_item = {
                "id": primary["id"],
                "session_id": sid,
                "harness": primary["harness"],
                "title": primary["title"],
                "date": "",
                "excerpts": excerpts,
                "_primary_ts": float(primary.get("_updated_ts") or 0.0),
            }
            if include_match_meta:
                out_item["_matched_groups"] = int(f_ent.get("_matched_groups", 0)) if f_ent is not None else 0
                out_item["_lit_groups"] = int(f_ent.get("_lit_groups", 0)) if f_ent is not None else 0
                out_item["_total_groups"] = len(groups)
                out_item["_dense_score"] = d_ent["_dense_score"] if d_ent is not None else None
                out_item["_updated_ts"] = float(ts_tie)
            merged.append(((rrf, dense_tie, ts_tie), out_item))

        merged.sort(key=lambda pair: pair[0], reverse=True)
        winners = [item for _, item in merged[:limit]]
        for w in winners:
            w["date"] = _format_session_date(float(w.pop("_primary_ts", 0.0)))
            w["excerpts"] = _finalize_excerpts(w["excerpts"])
        return winners
    finally:
        if con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        con.close()


def get_session(instance_dir: str | Path, session_id: str, *, max_messages: int = 100) -> dict:
    sid = session_id.split("#", 1)[0].strip()
    is_shared_g, include_prefixes, exclude_prefixes = _load_session_guard_config(instance_dir)
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir, is_shared_vault=is_shared_g)
        return {"entity": "session", "found": False, "item": None}
    try:
        fgt_sessions, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir, sessions_con=con, is_shared_vault=is_shared_g
        )
        if pending_scrubs or sid in fgt_sessions:
            return {"entity": "session", "found": False, "item": None}
        sess = con.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
        if sess is None:
            return {"entity": "session", "found": False, "item": None}
        scols = _sessions_table_cols(con)
        if not _session_row_workspace_allowed(
            sess,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            has_wver_col=("workspace_version" in scols),
            has_aver_col=("adapter_version" in scols),
            has_cwds_col=("cwds_json" in scols),
        ):
            return {"entity": "session", "found": False, "item": None}
        s_tombs = tombstones_by_sid.get(sid, [])
        sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
        if s_tombs or sess_hm:
            msgs = con.execute(
                "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq",
                (sid,),
            ).fetchall()
        else:
            msgs = con.execute(
                "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq LIMIT ?",
                (sid, max_messages),
            ).fetchall()
    finally:
        con.close()
    sess_d = dict(sess)
    sess_aver_g = int(sess_d.get("adapter_version") or 1) if "adapter_version" in sess_d else 1
    if s_tombs or sess_hm:
        tuples, _c_idx_g, exp_ts_g = _canonicalize_session_rows_for_reconcile(
            msgs,
            harness=str(sess_d.get("harness") or ""),
            adapter_version=sess_aver_g,
            source_path=str(sess_d.get("source_path") or ""),
            session_id=str(sess_d.get("session_id") or ""),
            started_at=float(sess_d.get("started_at") or 0.0),
            tombstones=s_tombs,
        )
    else:
        tuples = [(str(m["msg_key"] or ""), str(m["role"] or ""), str(m["content"] or "")) for m in msgs]
        exp_ts_g = []
    sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
        tuples, s_tombs, hmac_key, legacy_archive=(sess_aver_g < 7), explicit_timestamps=exp_ts_g
    )
    for idx, m in enumerate(msgs):
        if idx not in sup_idx and _text_hits_erased_phrase(str(m["content"] or ""), hmac_key, sess_hm):
            sup_idx.add(idx)
    visible_msgs = [
        {"seq": msgs[i]["seq"], "role": msgs[i]["role"], "content": msgs[i]["content"], "timestamp": msgs[i]["timestamp"]}
        for i in range(len(msgs))
        if i not in sup_idx
    ][:max_messages]
    item_d = dict(sess)
    raw_title = str(item_d.get("title") or "")
    harness_g = str(item_d.get("harness") or "import")
    if _title_is_tombstoned_in_session(raw_title, tuples, sup_idx, s_tombs, hmac_key, sess_hm, harness=harness_g):
        if visible_msgs:
            fb_t = next((single_line(str(vm["content"] or "")) for vm in visible_msgs if str(vm["role"]) == "user"), single_line(str(visible_msgs[0]["content"] or "")))
            item_d["title"] = safe_title_line(fb_t, fallback=f"{harness_g} session")
        else:
            item_d["title"] = f"{harness_g} session"
    item_d["messages"] = visible_msgs
    return {
        "entity": "session",
        "found": True,
        "item": item_d,
    }


def forget_session(
    instance_dir: str | Path,
    session_id: str,
    *,
    extra_canaries: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    target_hmacs: dict[int, set[str]] | None = None,
    timeout: float = 5.0,
) -> dict:
    """Remove a session, tombstone it, scrub matching session_feedback rows, and physically rebuild FTS5 + VACUUM + checkpoint."""
    sid = session_id.split("#", 1)[0].strip()
    scrubbed_texts: list[str] = []
    con = _connect_rw(instance_dir, timeout=timeout)
    try:
        con.execute("BEGIN IMMEDIATE")
        srow_f = con.execute("SELECT title FROM sessions WHERE id = ?", (sid,)).fetchone()
        if srow_f is not None and srow_f["title"]:
            scrubbed_texts.append(str(srow_f["title"]))
        for mr_f in con.execute("SELECT content FROM messages WHERE session_fk = ? ORDER BY seq", (sid,)).fetchall():
            if mr_f["content"]:
                scrubbed_texts.append(str(mr_f["content"]))
        fb_canaries = [t for t in (*scrubbed_texts, *extra_canaries) if t and not truth.is_trivial_scalar_value(t)]
        fb_exact_norms = {" ".join(str(t).strip().lower().split()) for t in (*scrubbed_texts, *extra_canaries) if str(t or "").strip()}
        fb_matchers = _compile_canary_matchers(fb_canaries)
        fb_tok_seqs = _compile_canary_phrase_tokens(fb_canaries)
        has_fb_hmacs = bool(hmac_key is not None and target_hmacs)

        con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM session_feedback WHERE session_fk = ?", (sid,))
        if fb_exact_norms or fb_matchers or fb_tok_seqs or has_fb_hmacs:
            for fb_row in con.execute("SELECT id, query_text FROM session_feedback").fetchall():
                fb_q = str(fb_row["query_text"] or "")
                if not fb_q:
                    continue
                fb_q_norm = " ".join(fb_q.strip().lower().split())
                if (
                    (fb_exact_norms and fb_q_norm in fb_exact_norms)
                    or (fb_matchers and any(rx.search(fb_q) for rx in fb_matchers))
                    or (fb_tok_seqs and _text_matches_canary_tokens(fb_q, fb_tok_seqs))
                    or (has_fb_hmacs and _text_hits_erased_phrase(fb_q, hmac_key, target_hmacs or {}))
                ):
                    con.execute("DELETE FROM session_feedback WHERE id = ?", (int(fb_row["id"]),))
        cur_m = con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
        turns_removed = max(0, int(cur_m.rowcount or 0))
        cur_s = con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        sess_removed = max(0, int(cur_s.rowcount or 0))
        con.execute(
            "INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)",
            (sid, utc_now()),
        )
        physical_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
    finally:
        con.close()
    _remove_vault_adapter_if_present(instance_dir)
    _invalidate_session_semantic_cache(instance_dir)
    return {
        "status": "forgotten",
        "id": sid,
        "sessions_scrubbed": sess_removed,
        "turns_scrubbed": turns_removed,
        "scrubbed_texts": scrubbed_texts,
        "physical_scrub_complete": physical_ok,
        "physical_scrub_detail": detail,
    }


def collect_session_canaries(
    instance_dir: str | Path,
    session_id: str,
    *,
    max_canaries: int | None = None,
) -> list[str]:
    """Collect ALL non-trivial erased text values from a session BEFORE deletion for complete verification."""
    sid = session_id.split("#", 1)[0].strip()
    con = _connect_ro(instance_dir)
    if con is None:
        return []
    out: list[str] = []
    seen: set[str] = set()
    try:
        sess = con.execute("SELECT title FROM sessions WHERE id = ?", (sid,)).fetchone()
        if sess is not None:
            raw_t = str(sess["title"] or "").strip()
            if len(raw_t) >= 2 and not truth.is_trivial_scalar_value(raw_t):
                seen.add(raw_t.lower())
                out.append(raw_t)
        if max_canaries is not None:
            rows = con.execute(
                "SELECT content FROM messages WHERE session_fk = ? ORDER BY seq LIMIT ?",
                (sid, max_canaries * 2),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT content FROM messages WHERE session_fk = ? ORDER BY seq",
                (sid,),
            ).fetchall()
        for r in rows:
            if max_canaries is not None and len(out) >= max_canaries:
                break
            txt = str(r["content"] or "").strip()
            if len(txt) < 2 or truth.is_trivial_scalar_value(txt):
                continue
            low = txt.lower()
            if low in seen:
                continue
            seen.add(low)
            out.append(txt)
    finally:
        con.close()
    return out


_SESSION_REF_RE = re.compile(r"^([a-z0-9][a-z0-9_-]{0,31}:[^#\r\n]+?)(?:#(key:.+|\d+))?$")


def resolve_session_turn_ref_with_content(
    instance_dir: str | Path,
    raw_ref: str,
    *,
    con: sqlite3.Connection | None = None,
    timeout: float = 5.0,
) -> tuple[str, str | None]:
    """Resolve `harness:sid#seq` or `#key:<mk>` to a drift-proof ref plus the exact turn content (for pre-forget keyed HMAC)."""
    clean = str(raw_ref or "").strip()
    m = _SESSION_REF_RE.match(clean)
    if not m:
        return clean, None
    sid, suffix = m.group(1).strip(), m.group(2)
    if not suffix:
        return clean, None
    owns_con = con is None
    if owns_con:
        con = _connect_ro(instance_dir, timeout=timeout)
        if con is None:
            return clean, None
    try:
        row = None
        if suffix.startswith("key:"):
            mk_dec, _h12_dec = _parse_key_spec(suffix[4:])
            if mk_dec:
                row = con.execute(
                    "SELECT seq, msg_key, role, content FROM messages WHERE session_fk = ? AND msg_key = ? LIMIT 1",
                    (sid, mk_dec),
                ).fetchone()
        else:
            try:
                seq_num = int(suffix)
            except ValueError:
                return clean, None
            row = con.execute(
                "SELECT seq, msg_key, role, content FROM messages WHERE session_fk = ? AND seq = ?",
                (sid, seq_num),
            ).fetchone()
        if row and row["msg_key"]:
            mk = str(row["msg_key"]).strip()
            role_s = str(row["role"] or "")
            content = str(row["content"] or "")
            row_seq = int(row["seq"] or 0)
            if mk and not contains_secret(mk):
                h12 = _turn_content_h12(role_s, content)
                all_rows = con.execute(
                    "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq ASC",
                    (sid,),
                ).fetchall()
                s_arow = None
                try:
                    s_arow = con.execute(
                        "SELECT harness, session_id, adapter_version, source_path, started_at FROM sessions WHERE id = ?",
                        (sid,),
                    ).fetchone()
                except sqlite3.OperationalError:
                    s_arow = None
                canon_by_idx_r: dict[int, str] = {}
                exp_ts_r: list[float] = []
                if s_arow is not None:
                    _tups_r, canon_by_idx_r, exp_ts_r = _canonicalize_session_rows_for_reconcile(
                        all_rows,
                        harness=str(s_arow["harness"] or ""),
                        adapter_version=int(s_arow["adapter_version"] or 1),
                        source_path=str(s_arow["source_path"] or ""),
                        session_id=str(s_arow["session_id"] or ""),
                        started_at=float(s_arow["started_at"] or 0.0),
                    )
                target_idx = next(
                    (i for i, r in enumerate(all_rows) if int(r["seq"] or 0) == row_seq and str(r["msg_key"] or "").strip() == mk),
                    None,
                )
                eff_mk = mk
                pos_tag = ""
                ok_tag = ""
                if target_idx is not None and target_idx in canon_by_idx_r:
                    if content and not truth.is_trivial_scalar_value(content):
                        eff_mk = canon_by_idx_r[target_idx]
                        if eff_mk.startswith(("h:", "ht:")):
                            pos_tag = "|pos"
                            if mk.isdigit():
                                ok_tag = f"|ok:{_msg_key_h8(mk)}"
                    else:
                        pos_tag = "|pos"
                ts_tag = ""
                if (
                    target_idx is not None
                    and target_idx < len(exp_ts_r)
                    and exp_ts_r[target_idx] > 0.0
                    and not eff_mk.startswith(("h:", "ht:"))
                    and not _DUP_TS_SUFFIX_RE.search(eff_mk)
                ):
                    ts_tag = f"|ts:{_ts_h12(role_s, exp_ts_r[target_idx])}"
                # Record short content-free hashes of any pre-existing normalized-identical OR trailing-punct-equivalent
                # surviving sibling msg_keys so linked forget never hides or deletes unlinked same-session turns (e.g.
                # `[user:X@t1, assistant:X.@t2]`) on later reads or syncs!
                norm_target_h = truth.normalize_content_hash(content)
                trim_target_s = _strip_trailing_sentence_punct(content)
                trim_target_h = (
                    truth.normalize_content_hash(trim_target_s)
                    if (trim_target_s and not truth.is_trivial_scalar_value(trim_target_s))
                    else ""
                )
                sib_h8s_set: set[str] = set()
                target_slot_k = ""
                if _ht_ts_prefix(eff_mk):
                    target_slot_k = _ht_ts_prefix(eff_mk)
                elif target_idx is not None and target_idx < len(exp_ts_r) and exp_ts_r[target_idx] > 0.0 and not eff_mk.startswith("h:"):
                    base_e = _dup_base_id(eff_mk)
                    if base_e:
                        suf_e = f"~t{_ts_h12(role_s, exp_ts_r[target_idx])}"
                        trim_e = base_e[: 128 - len(suf_e)] if len(base_e) + len(suf_e) > 128 else base_e
                        target_slot_k = f"{trim_e}{suf_e}"
                for i, r in enumerate(all_rows):
                    if i == target_idx:
                        continue
                    raw_r_mk = str(r["msg_key"] or "").strip()
                    r_mk = canon_by_idx_r.get(i, raw_r_mk)
                    r_c = str(r["content"] or "")
                    if not r_mk:
                        continue
                    r_trim_s = _strip_trailing_sentence_punct(r_c)
                    is_sib_match = truth.normalize_content_hash(r_c) == norm_target_h or bool(
                        trim_target_h and r_trim_s and truth.normalize_content_hash(r_trim_s) == trim_target_h
                    )
                    if is_sib_match:
                        sib_h8s_set.update(_sibling_h8_keys(r_mk))
                        if i in canon_by_idx_r and raw_r_mk and raw_r_mk != mk:
                            sib_h8s_set.add(_msg_key_h8(raw_r_mk))
                        # If this pre-existing sibling shares target's exact timestamp (e.g. `[X@t1, X.@t1]`),
                        # also guard the uncollided slot `target_slot_k` so `#2` survives when `#1` is absent!
                        if (
                            target_slot_k
                            and r_mk != target_slot_k
                            and (
                                _ht_ts_prefix(r_mk) == target_slot_k
                                or (
                                    i < len(exp_ts_r)
                                    and exp_ts_r[i] > 0.0
                                    and target_idx is not None
                                    and target_idx < len(exp_ts_r)
                                    and exp_ts_r[target_idx] > 0.0
                                    and str(r["role"] or "") == role_s
                                    and exp_ts_r[i] == exp_ts_r[target_idx]
                                    and _dup_base_id(r_mk) == _dup_base_id(eff_mk)
                                )
                            )
                        ):
                            sib_h8s_set.add(_msg_key_h8(target_slot_k))
                sib_h8s = sorted(sib_h8s_set)
                sib_tag = f"|sib:{','.join(sib_h8s)}" if sib_h8s else ""
                return f"{sid}#key:{quote(eff_mk, safe=':_-.')}@{h12}{sib_tag}{pos_tag}{ts_tag}{ok_tag}", (content or None)
    except sqlite3.Error:
        pass
    finally:
        if owns_con and con is not None:
            con.close()
    return clean, None


def resolve_session_turn_ref(instance_dir: str | Path, raw_ref: str) -> str:
    """Resolve a positional `harness:sid#seq` link to a drift-proof `harness:sid#key:<msg_key>` ref if present."""
    resolved, _content = resolve_session_turn_ref_with_content(instance_dir, raw_ref)
    return resolved


def _compile_canary_matchers(canary_values: list[str] | tuple[str, ...]) -> list[truth.CanaryMatcher]:
    """Compile whitespace-flexible matchers enforcing unified `truth.canary_boundary_ok` numeric/operator boundaries."""
    patterns: list[truth.CanaryMatcher] = []
    seen: set[str] = set()
    for raw in canary_values:
        s = str(raw or "").strip()
        if not s or s == "[redacted]" or truth.is_trivial_scalar_value(s):
            continue
        parts = s.split()
        if not parts:
            continue
        collapsed = " ".join(parts)
        if len(collapsed) < 2:
            continue
        key = collapsed.lower()
        if key in seen:
            continue
        seen.add(key)
        body_rx = r"\s+".join(re.escape(p) for p in parts)
        use_bounds = not truth.is_long_unbounded_identifier(collapsed)
        patterns.append(truth.CanaryMatcher(re.compile(f"(?i){body_rx}"), collapsed, use_bounds))
    return patterns


def scan_sessions_decoded_for_canaries(
    instance_dir: str | Path,
    canary_values: list[str] | tuple[str, ...],
    *,
    hmac_key: bytes | None = None,
    canary_hmacs: dict[int, set[str]] | None = None,
) -> tuple[int, list[str]]:
    """Scan decoded SQLite rows in sessions.sqlite3 (catches >4KB overflow pages and keyed retry HMACs)."""
    matchers = _compile_canary_matchers(canary_values)
    canary_tok_seqs = _compile_canary_phrase_tokens(canary_values)
    has_hmacs = bool(hmac_key is not None and canary_hmacs)
    if not matchers and not canary_tok_seqs and not has_hmacs:
        return 0, []
    con = _connect_ro(instance_dir)
    if con is None:
        return 0, []
    hits = 0
    matched_ids: list[str] = []
    seen_ids: set[str] = set()
    try:
        for sr in con.execute("SELECT id, title, cwd, cwds_json, source_path FROM sessions").fetchall():
            decoded_cwds = _decode_cwds_json(sr["cwds_json"])
            for field_val in (
                str(sr["id"] or ""),
                str(sr["title"] or ""),
                str(sr["cwd"] or ""),
                str(sr["cwds_json"] or ""),
                str(sr["source_path"] or ""),
                *decoded_cwds,
            ):
                if not field_val:
                    continue
                if (
                    (matchers and any(rx.search(field_val) for rx in matchers))
                    or (canary_tok_seqs and _text_matches_canary_tokens(field_val, canary_tok_seqs))
                    or (has_hmacs and _text_hits_erased_phrase(field_val, hmac_key, canary_hmacs or {}))
                ):
                    hits += 1
                    sid = str(sr["id"])
                    if sid not in seen_ids:
                        seen_ids.add(sid)
                        matched_ids.append(sid)
        for mr in con.execute("SELECT session_fk, seq, msg_key, content FROM messages").fetchall():
            for field_val in (str(mr["msg_key"] or ""), str(mr["content"] or "")):
                if not field_val:
                    continue
                if (
                    (matchers and any(rx.search(field_val) for rx in matchers))
                    or (canary_tok_seqs and _text_matches_canary_tokens(field_val, canary_tok_seqs))
                    or (has_hmacs and _text_hits_erased_phrase(field_val, hmac_key, canary_hmacs or {}))
                ):
                    hits += 1
                    tid = f"{mr['session_fk']}#{mr['seq']}"
                    if tid not in seen_ids:
                        seen_ids.add(tid)
                        matched_ids.append(tid)
        for fmr in con.execute("SELECT session_fk, msg_key FROM forgotten_messages").fetchall():
            mk_f = str(fmr["msg_key"] or "")
            if not mk_f:
                continue
            if (
                (matchers and any(rx.search(mk_f) for rx in matchers))
                or (canary_tok_seqs and _text_matches_canary_tokens(mk_f, canary_tok_seqs))
                or (has_hmacs and _text_hits_erased_phrase(mk_f, hmac_key, canary_hmacs or {}))
            ):
                hits += 1
                tid_f = f"{fmr['session_fk']}#key:{mk_f}"
                if tid_f not in seen_ids:
                    seen_ids.add(tid_f)
                    matched_ids.append(tid_f)
        for fsr in con.execute("SELECT id FROM forgotten_sessions").fetchall():
            fid_s = str(fsr["id"] or "")
            if not fid_s:
                continue
            if (
                (matchers and any(rx.search(fid_s) for rx in matchers))
                or (canary_tok_seqs and _text_matches_canary_tokens(fid_s, canary_tok_seqs))
                or (has_hmacs and _text_hits_erased_phrase(fid_s, hmac_key, canary_hmacs or {}))
            ):
                hits += 1
                if fid_s not in seen_ids:
                    seen_ids.add(fid_s)
                    matched_ids.append(fid_s)
        try:
            for ft_r in con.execute("SELECT session_fk, seq, content FROM messages_fts").fetchall():
                ft_c = str(ft_r["content"] or "")
                if not ft_c:
                    continue
                if (
                    (matchers and any(rx.search(ft_c) for rx in matchers))
                    or (canary_tok_seqs and _text_matches_canary_tokens(ft_c, canary_tok_seqs))
                    or (has_hmacs and _text_hits_erased_phrase(ft_c, hmac_key, canary_hmacs or {}))
                ):
                    hits += 1
                    ft_id = f"{ft_r['session_fk']}#fts:{ft_r['seq']}"
                    if ft_id not in seen_ids:
                        seen_ids.add(ft_id)
                        matched_ids.append(ft_id)
        except sqlite3.OperationalError:
            pass
        try:
            for fb_r in con.execute("SELECT id, session_fk, query_text FROM session_feedback").fetchall():
                fb_q = str(fb_r["query_text"] or "")
                if not fb_q:
                    continue
                if (
                    (matchers and any(rx.search(fb_q) for rx in matchers))
                    or (canary_tok_seqs and _text_matches_canary_tokens(fb_q, canary_tok_seqs))
                    or (has_hmacs and _text_hits_erased_phrase(fb_q, hmac_key, canary_hmacs or {}))
                ):
                    hits += 1
                    fb_id = f"{fb_r['session_fk']}#feedback:{fb_r['id']}"
                    if fb_id not in seen_ids:
                        seen_ids.add(fb_id)
                        matched_ids.append(fb_id)
        except sqlite3.OperationalError:
            pass
    finally:
        con.close()
    return hits, matched_ids


def _title_reflects_turn(title: str, turn_content: str) -> bool:
    """True if a session title was clearly derived from or contains a significant span of the scrubbed turn."""
    t_norm = " ".join(wording.fold(str(title or "")).split())
    c_norm = " ".join(wording.fold(str(turn_content or "")).split())
    if not t_norm or not c_norm:
        return False
    t_core = t_norm[:-3].rstrip() if t_norm.endswith("...") else t_norm
    if len(t_core) >= 8 and (t_core in c_norm or c_norm in t_core):
        return True
    return False


def session_has_surviving_match(
    instance_dir: str | Path,
    session_id: str,
    *,
    canaries: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    hmac_pairs: list[list[object]] | tuple[list[object], ...] = (),
) -> bool:
    """Return True if any surviving message or title in `session_id` matches the given canaries or HMACs."""
    con = _connect_ro(instance_dir)
    if con is None:
        return False
    try:
        srow = con.execute("SELECT title FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if srow is None:
            return False
        texts = [str(srow["title"] or "")]
        for r in con.execute("SELECT content FROM messages WHERE session_fk = ?", (session_id,)).fetchall():
            texts.append(str(r["content"] or ""))
    finally:
        con.close()
    matchers = _compile_canary_matchers(canaries) if canaries else []
    phrase_tok_targets: list[tuple[str, ...]] = []
    for c_val in canaries:
        pt = truth.phrase_tokens(c_val)
        if pt and not truth.is_trivial_scalar_value(c_val):
            phrase_tok_targets.append(tuple(pt))
    hmap: dict[int, set[str]] = {}
    if hmac_key is not None and hmac_pairs:
        for p in hmac_pairs:
            if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) >= 1 and str(p[1] or ""):
                hmap.setdefault(int(p[0]), set()).add(str(p[1]))
    for txt in texts:
        if not txt:
            continue
        if matchers and any(rx.search(txt) for rx in matchers):
            return True
        if phrase_tok_targets:
            txt_toks = truth.phrase_tokens(txt)
            if txt_toks:
                for tgt in phrase_tok_targets:
                    n_t = len(tgt)
                    if n_t <= len(txt_toks):
                        for i in range(len(txt_toks) - n_t + 1):
                            if tuple(txt_toks[i : i + n_t]) == tgt:
                                return True
        if hmap and _text_hits_erased_phrase(txt, hmac_key, hmap):
            return True
    return False


def scrub_sessions_for_forget(
    instance_dir: str | Path,
    *,
    linked_refs: list[str] | tuple[str, ...] = (),
    canary_values: list[str] | tuple[str, ...] = (),
    purge_mode: str = "linked",
    hmac_key: bytes | None = None,
    target_hmacs: dict[int, set[str]] | None = None,
    whole_link_canaries_by_sid: dict[str, list[str]] | None = None,
    whole_link_hmacs_by_sid: dict[str, dict[int, set[str]]] | None = None,
    legacy_seq_canaries_by_ref: dict[str, list[str]] | None = None,
    legacy_seq_hmacs_by_ref: dict[str, dict[int, set[str]]] | None = None,
    timeout: float = 5.0,
) -> dict:
    """Purge promoted session links (and optionally matching/all turns) from same-vault sessions.sqlite3.

    purge_mode:
      - 'linked' (default): purge ONLY explicitly promoted linked turns; list any unlinked canary matches without destroying unrelated chats.
      - 'matching': purge promoted linked turns AND all canary-matching turns/sessions.
      - 'all': purge every archived session/turn in this dedicated vault (for forget_all_in_space).
    """
    path = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    mode = str(purge_mode or "linked").strip().lower()
    if mode not in ("linked", "matching", "all"):
        raise ValueError(f"invalid purge_mode {purge_mode!r}; expected 'linked', 'matching', or 'all'")

    whole_targets: set[str] = set()
    seq_targets: dict[str, set[int]] = {}
    # Deduplicate target key specs per (sid, orig_mk) so repeated facts pointing to the same turn share ONE TurnTombstone!
    key_meta_by_sid: dict[str, dict[str, dict]] = {}
    for ref in linked_refs:
        raw_ref_s = str(ref or "").strip()
        m = _SESSION_REF_RE.match(raw_ref_s)
        if not m:
            continue
        sid, suffix = m.group(1).strip(), m.group(2)
        if suffix is None:
            whole_targets.add(sid)
        elif suffix.startswith("key:"):
            raw_kspec = suffix[4:]
            parsed_spec, parsed_hmac, parsed_sibs, parsed_from, parsed_aliases = _parse_key_spec_meta(raw_kspec)
            parsed_pos = _parse_key_spec_positional(raw_kspec)
            parsed_ts = _parse_key_spec_ts_h12(raw_kspec)
            parsed_pt = _parse_key_spec_trim_hashes(raw_kspec)
            parsed_ok = _parse_key_spec_orig_legacy_h8(raw_kspec)
            orig_mk = parsed_spec[0]
            if not orig_mk:
                continue
            s_map = key_meta_by_sid.setdefault(sid, {})
            ent = s_map.get(orig_mk)
            if ent is None:
                ent = {
                    "spec": parsed_spec,
                    "hashes": set(),
                    "sibs": set(),
                    "froms": set(),
                    "aliases": set(),
                    "positional": bool(parsed_pos),
                    "ts_h12": parsed_ts,
                    "trim_hashes": set(parsed_pt),
                    "orig_legacy_h8": parsed_ok,
                }
                s_map[orig_mk] = ent
            elif parsed_spec[1] and not ent["spec"][1]:
                ent["spec"] = parsed_spec
            if parsed_hmac:
                ent["hashes"].add(parsed_hmac)
            ent["sibs"].update(parsed_sibs)
            ent["froms"].update(parsed_from)
            ent["aliases"].update(parsed_aliases)
            ent["trim_hashes"].update(parsed_pt)
            if parsed_pos:
                ent["positional"] = True
            if parsed_ts and not ent.get("ts_h12"):
                ent["ts_h12"] = parsed_ts
            if parsed_ok and not ent.get("orig_legacy_h8"):
                ent["orig_legacy_h8"] = parsed_ok
        else:
            seq_targets.setdefault(sid, set()).add(int(suffix))

    if not path.is_file():
        return {
            "sessions_scrubbed": 0,
            "turns_scrubbed": 0,
            "scrubbed_session_ids": [],
            "scrubbed_turn_ids": [],
            "purged_session_ids": [],
            "title_scrubbed_session_ids": [],
            "tombstone_updates": [],
            "scrubbed_title_updates": [],
            "scrubbed_seq_updates": [],
            "scrubbed_pos_updates": [],
            "scrubbed_trim_updates": [],
            "scrubbed_ok_updates": [],
            "legacy_positional_unverified": bool(mode != "all" and seq_targets),
            "unlinked_session_matches": [],
            "scrubbed_texts": [],
            "scrubbed_texts_by_session": [],
            "remaining_messages": 0,
            "physical_scrub_complete": True,
            "physical_scrub_detail": "absent",
        }

    matchers = _compile_canary_matchers(canary_values)
    canary_tok_seqs = _compile_canary_phrase_tokens(canary_values)
    has_target_hmacs = bool(hmac_key is not None and target_hmacs)
    whole_matchers_by_sid: dict[str, list[re.Pattern[str]]] = {}
    whole_toks_by_sid: dict[str, list[tuple[str, ...]]] = {}
    if whole_link_canaries_by_sid:
        for wsid, wcans in whole_link_canaries_by_sid.items():
            whole_matchers_by_sid[wsid] = _compile_canary_matchers(wcans)
            whole_toks_by_sid[wsid] = _compile_canary_phrase_tokens(wcans)
    legacy_seq_matchers_by_ref: dict[str, list[re.Pattern[str]]] = {}
    legacy_seq_toks_by_ref: dict[str, list[tuple[str, ...]]] = {}
    if legacy_seq_canaries_by_ref:
        for lref, lcans in legacy_seq_canaries_by_ref.items():
            legacy_seq_matchers_by_ref[lref] = _compile_canary_matchers(lcans)
            legacy_seq_toks_by_ref[lref] = _compile_canary_phrase_tokens(lcans)
    has_whole_scoped = bool(whole_matchers_by_sid or (hmac_key is not None and whole_link_hmacs_by_sid))
    if (
        mode != "all"
        and not whole_targets
        and not seq_targets
        and not key_meta_by_sid
        and not matchers
        and not canary_tok_seqs
        and not has_target_hmacs
        and not has_whole_scoped
    ):
        con_cnt = _connect_ro(instance_dir)
        rem_cnt = 0
        if con_cnt is not None:
            try:
                rem_cnt = int(con_cnt.execute("SELECT count(*) FROM messages").fetchone()[0])
            finally:
                con_cnt.close()
        return {
            "sessions_scrubbed": 0,
            "turns_scrubbed": 0,
            "scrubbed_session_ids": [],
            "scrubbed_turn_ids": [],
            "purged_session_ids": [],
            "title_scrubbed_session_ids": [],
            "tombstone_updates": [],
            "scrubbed_title_updates": [],
            "scrubbed_seq_updates": [],
            "scrubbed_pos_updates": [],
            "scrubbed_trim_updates": [],
            "scrubbed_ok_updates": [],
            "legacy_positional_unverified": False,
            "unlinked_session_matches": [],
            "scrubbed_texts": [],
            "scrubbed_texts_by_session": [],
            "remaining_messages": rem_cnt,
            "physical_scrub_complete": True,
            "physical_scrub_detail": "no_targets",
        }

    now = utc_now()
    touched_sessions: set[str] = set()
    scrubbed_turn_ids: list[str] = []
    purged_session_ids: list[str] = []
    title_scrubbed_session_ids: list[str] = []
    # Each item: (sid, orig_mk, h12_or_None, hashes_list, alias_h16s_list, sib_h8s_list)
    tombstone_updates: list[tuple[str, str, str | None, list[str], list[str], list[str]]] = []
    # Each item: (sid, tomb_key, th24)
    scrubbed_title_updates: list[tuple[str, str, str]] = []
    scrubbed_seq_updates: list[tuple[str, str, int]] = []
    scrubbed_pos_updates: list[tuple[str, str]] = []
    scrubbed_trim_updates: list[tuple[str, str, str]] = []
    scrubbed_ok_updates: list[tuple[str, str, str]] = []
    legacy_positional_unverified = False
    unlinked_matches: list[str] = []
    scrubbed_texts: list[str] = []
    scrubbed_texts_by_session: list[tuple[str, str]] = []
    turns_scrubbed = 0
    phys_ok = True
    detail = "unchanged"
    remaining_messages = 0

    eff_hmac_key = hmac_key
    is_shared_l = False
    existing_tombs_by_sid: dict[str, dict[str, TurnTombstone]] = {}
    try:
        lcon_k = connect_ledger_ro(instance_dir)
        try:
            if eff_hmac_key is None:
                eff_hmac_key = read_vault_hmac_key(lcon_k)
            try:
                cfg_l = load_config(instance_dir)
                is_shared_l = str(getattr(cfg_l, "scope", "shared") or "shared").strip().lower() == "shared"
            except Exception:
                is_shared_l = False
            raw_existing = _load_session_turn_tombstones_from_con(lcon_k, sessions_con=None, is_shared_vault=is_shared_l)
            for esid, elist in raw_existing.items():
                existing_tombs_by_sid[esid] = {t.tomb_key: t for t in elist}
        finally:
            lcon_k.close()
    except Exception:
        pass

    con = _connect_rw(instance_dir, timeout=timeout)
    try:
        con.execute("BEGIN IMMEDIATE")
        if eff_hmac_key is not None:
            _save_session_vault_hmac_key_in_tx(con, eff_hmac_key)
        recon_local_map = _load_reconciled_tombstones_map(con)
        sess_rows = con.execute(
            "SELECT id, harness, session_id, title, adapter_version, source_path, started_at FROM sessions"
        ).fetchall()
        msgs_by_sess: dict[str, list[sqlite3.Row]] = {}
        for mrow in con.execute("SELECT id, session_fk, seq, msg_key, role, content, timestamp FROM messages ORDER BY seq ASC").fetchall():
            msgs_by_sess.setdefault(str(mrow["session_fk"]), []).append(mrow)

        for srow in sess_rows:
            sid = str(srow["id"])
            harness = str(srow["harness"] or "import")
            raw_sid = str(srow["session_id"] or "")
            title = str(srow["title"] or "")
            s_aver = int(srow["adapter_version"] or 1)
            s_src = str(srow["source_path"] or "")
            s_started = float(srow["started_at"] or 0.0)
            s_msgs = msgs_by_sess.get(sid, [])

            if mode == "all":
                touched_sessions.add(sid)
                if title:
                    scrubbed_texts.append(title)
                    scrubbed_texts_by_session.append((sid, title))
                for mr in s_msgs:
                    scrubbed_turn_ids.append(f"{sid}#{mr['seq']}")
                    if mr["content"]:
                        scrubbed_texts.append(str(mr["content"]))
                        scrubbed_texts_by_session.append((sid, str(mr["content"])))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (sid, now))
                purged_session_ids.append(sid)
                title_scrubbed_session_ids.append(sid)
                turns_scrubbed += len(s_msgs)
                continue

            is_whole_link = sid in whole_targets
            s_seqs = seq_targets.get(sid, set())
            s_key_meta = key_meta_by_sid.get(sid, {})

            # Per-session scoped matchers/HMACs for whole-session links prevent batch cross-deletion!
            # NEVER fall back to global matchers/target_hmacs when per-session maps were omitted (e.g. upgraded
            # pre-Pass-7 pending scrubs); require explicit per-session maps so unrelated turns are never deleted!
            if is_whole_link and whole_link_canaries_by_sid is None and whole_link_hmacs_by_sid is None and mode == "linked":
                legacy_positional_unverified = True
            sid_whole_matchers = (
                whole_matchers_by_sid.get(sid, [])
                if whole_link_canaries_by_sid is not None
                else []
            )
            sid_whole_toks = (
                whole_toks_by_sid.get(sid, [])
                if whole_link_canaries_by_sid is not None
                else []
            )
            sid_whole_hmacs = (
                whole_link_hmacs_by_sid.get(sid, {})
                if whole_link_hmacs_by_sid is not None
                else {}
            )
            has_sid_whole_hmacs = bool(eff_hmac_key is not None and sid_whole_hmacs)

            # Build target TurnTombstones strictly for THIS call's #key: links, inheriting any previously reconciled
            # alias_h16s & sib_h8s for the exact same (sid, orig_mk) so separate/queued forgets never double-consume!
            target_tombs: list[TurnTombstone] = []
            target_tomb_by_tk: dict[str, TurnTombstone] = {}
            ex_for_sid = existing_tombs_by_sid.get(sid, {})
            for orig_mk, meta in s_key_meta.items():
                ex_t = ex_for_sid.get(orig_mk)
                r_al, r_sb, r_hs = recon_local_map.get((sid, orig_mk), (set(), set(), set()))
                merged_sp = meta["spec"]
                if not merged_sp[1] and ex_t is not None and ex_t.primary_spec is not None and ex_t.primary_spec[1]:
                    merged_sp = ex_t.primary_spec
                merged_al = set(meta["aliases"]) | set(r_al) | (set(ex_t.alias_h16s) if ex_t else set())
                merged_sb = set(meta["sibs"]) | set(r_sb) | (set(ex_t.sib_h8s) if ex_t else set())
                merged_fr = set(meta["froms"]) | (set(ex_t.from_h8s) if ex_t else set())
                merged_hs = set(meta["hashes"]) | set(r_hs) | (set(ex_t.hashes) if ex_t else set())
                t_obj = TurnTombstone(
                    session_fk=sid,
                    tomb_key=orig_mk,
                    primary_spec=merged_sp,
                    alias_h16s=frozenset(merged_al),
                    sib_h8s=frozenset(merged_sb),
                    hashes=frozenset(merged_hs),
                    from_h8s=frozenset(merged_fr),
                    allow_h12_fallback=bool(not is_shared_l and merged_sp is not None and merged_sp[1]),
                    title_hashes=(ex_t.title_hashes if ex_t is not None else frozenset()),
                    positional_key=bool(meta.get("positional") or (ex_t.positional_key if ex_t is not None else False)),
                    primary_ts_h12=str(meta.get("ts_h12") or (ex_t.primary_ts_h12 if ex_t is not None else "")),
                    trim_hashes=frozenset(set(meta.get("trim_hashes") or ()) | (set(ex_t.trim_hashes) if ex_t else set())),
                    orig_legacy_h8=str(meta.get("orig_legacy_h8") or (ex_t.orig_legacy_h8 if ex_t is not None else "")),
                )
                target_tombs.append(t_obj)
                target_tomb_by_tk[orig_mk] = t_obj

            s_tuples, canon_by_idx_s, exp_ts_s = _canonicalize_session_rows_for_reconcile(
                s_msgs,
                harness=harness,
                adapter_version=s_aver,
                source_path=s_src,
                session_id=raw_sid,
                started_at=s_started,
                tombstones=list(ex_for_sid.values()),
            )
            exact_key_hit_indices, disc_upd, sup_by_tk, _sat = reconcile_turn_tombstones(
                s_tuples, target_tombs, eff_hmac_key, explicit_timestamps=exp_ts_s
            )

            hit_indices: list[int] = []
            matched_legacy_seqs: set[int] = set()
            for idx_m, mr in enumerate(s_msgs):
                raw_c = str(mr["content"] or "")
                in_canary = bool(
                    (matchers and any(rx.search(raw_c) for rx in matchers))
                    or (canary_tok_seqs and _text_matches_canary_tokens(raw_c, canary_tok_seqs))
                    or (has_target_hmacs and _text_hits_erased_phrase(raw_c, eff_hmac_key, target_hmacs or {}))
                )
                in_exact_key_link = idx_m in exact_key_hit_indices
                seq_i = int(mr["seq"])
                in_legacy_seq = seq_i in s_seqs
                if in_legacy_seq:
                    ref_k = f"{sid}#{seq_i}"
                    # NEVER fall back to global batch matchers/target_hmacs for bare legacy #seq links:
                    # require explicit per-ref matchers or HMACs so upgraded pending scrubs never delete unrelated turns!
                    seq_m = legacy_seq_matchers_by_ref.get(ref_k, []) if legacy_seq_canaries_by_ref is not None else []
                    seq_t = legacy_seq_toks_by_ref.get(ref_k, []) if legacy_seq_canaries_by_ref is not None else []
                    seq_hm = legacy_seq_hmacs_by_ref.get(ref_k, {}) if legacy_seq_hmacs_by_ref is not None else {}
                    in_seq_canary = bool(
                        (seq_m and any(rx.search(raw_c) for rx in seq_m))
                        or (seq_t and _text_matches_canary_tokens(raw_c, seq_t))
                        or (eff_hmac_key is not None and seq_hm and _text_hits_erased_phrase(raw_c, eff_hmac_key, seq_hm))
                    )
                else:
                    in_seq_canary = False
                if in_legacy_seq and in_seq_canary:
                    matched_legacy_seqs.add(seq_i)
                in_link = in_exact_key_link or (in_legacy_seq and in_seq_canary)
                if in_link:
                    # Explicit turn links ALWAYS take precedence even if the same session also has a whole-session link!
                    hit_indices.append(idx_m)
                elif is_whole_link:
                    # A session-level link without turn ref purges ONLY turns matching THIS session's own linked canaries.
                    in_whole_canary = bool(
                        (sid_whole_matchers and any(rx.search(raw_c) for rx in sid_whole_matchers))
                        or (sid_whole_toks and _text_matches_canary_tokens(raw_c, sid_whole_toks))
                        or (has_sid_whole_hmacs and _text_hits_erased_phrase(raw_c, eff_hmac_key, sid_whole_hmacs or {}))
                    )
                    if in_whole_canary:
                        hit_indices.append(idx_m)
                    elif in_canary:
                        if mode == "matching":
                            hit_indices.append(idx_m)
                        else:
                            unlinked_matches.append(f"{sid}#{mr['seq']}")
                elif in_canary:
                    if mode == "matching":
                        hit_indices.append(idx_m)
                    else:
                        unlinked_matches.append(f"{sid}#{mr['seq']}")
            if s_seqs - matched_legacy_seqs:
                # Missing or shifted pre-v1 bare #seq ref: never falsely verify!
                legacy_positional_unverified = True

            hit_idx_set = set(hit_indices)
            hit_msgs = [s_msgs[i] for i in hit_indices]
            rem_msgs = [s_msgs[i] for i in range(len(s_msgs)) if i not in hit_idx_set]

            title_whole_canary_hit = bool(
                is_whole_link
                and (
                    (sid_whole_matchers and any(rx.search(title) for rx in sid_whole_matchers))
                    or (sid_whole_toks and _text_matches_canary_tokens(title, sid_whole_toks))
                    or (has_sid_whole_hmacs and _text_hits_erased_phrase(title, eff_hmac_key, sid_whole_hmacs or {}))
                )
            )
            title_canary_hit = bool(
                (matchers and any(rx.search(title) for rx in matchers))
                or (canary_tok_seqs and _text_matches_canary_tokens(title, canary_tok_seqs))
                or (has_target_hmacs and _text_hits_erased_phrase(title, eff_hmac_key, target_hmacs or {}))
            )
            title_backed_by_survivor = any(
                _title_backed_by_turn(title, str(rm["content"] or "")) for rm in rem_msgs
            )
            title_derived_hit = any(_title_reflects_turn(title, str(mr["content"] or "")) for mr in hit_msgs)
            title_token_hit = False
            if hit_msgs and title and not (title_canary_hit or title_derived_hit):
                title_token_hit = _title_has_scrubbed_only_token(
                    title,
                    [str(mr["content"] or "") for mr in hit_msgs],
                    [str(mr["content"] or "") for mr in rem_msgs],
                )
            session_targeted_for_forget = bool(hit_msgs or s_key_meta or s_seqs or is_whole_link)
            title_unbacked_on_scrub = bool(
                session_targeted_for_forget
                and title
                and title != f"{harness} session"
                and not title_backed_by_survivor
            )
            should_scrub_title = (
                title_unbacked_on_scrub
                or title_whole_canary_hit
                or (title_canary_hit and (mode == "matching" or (bool(hit_msgs) and not is_whole_link)))
            )
            title_matches_erased = bool(
                title_whole_canary_hit
                or title_canary_hit
                or (title_unbacked_on_scrub and (title_derived_hit or title_token_hit))
            )
            if title_canary_hit and not should_scrub_title and mode == "linked":
                unlinked_matches.append(sid)

            if not hit_msgs and not should_scrub_title:
                continue

            touched_sessions.add(sid)
            recon_updates_for_sid: dict[str, tuple[set[str], set[str], set[str]]] = {}
            recon_th_for_sid: dict[str, set[str]] = {}
            scrubbed_tks_for_sid: list[str] = []
            rem_with_idx = [(i, s_msgs[i]) for i in range(len(s_msgs)) if i not in hit_idx_set]

            for idx_m in hit_indices:
                mr = s_msgs[idx_m]
                raw_c = str(mr["content"] or "")
                role_m = str(mr["role"] or "")
                mkey = str(mr["msg_key"] or "")
                is_pos_mkey = idx_m in canon_by_idx_s
                eff_mkey = canon_by_idx_s.get(idx_m, mkey)
                scrubbed_turn_ids.append(f"{sid}#{mr['seq']}")
                if raw_c:
                    scrubbed_texts.append(raw_c)
                    scrubbed_texts_by_session.append((sid, raw_c))
                if truth.is_trivial_scalar_value(raw_c):
                    post_chash = ""
                elif eff_hmac_key is not None:
                    post_chash = compute_content_hmac(eff_hmac_key, raw_c)
                else:
                    post_chash = truth.normalize_content_hash(raw_c)

                # Update the ONE canonical TurnTombstone for this physical turn (preserving all pre-edit + post-edit
                # hashes, discovered renamed aliases, and ALL surviving identical sibling msg_keys!).
                # Pre-v7 positional line-number keys map onto their exact v1 `ht:` / `h:` key via `canon_by_idx_s`!
                tk = sup_by_tk.get(idx_m) or eff_mkey
                t_ref = target_tomb_by_tk.get(tk)
                if is_pos_mkey and (t_ref is not None and t_ref.positional_key):
                    tk = eff_mkey
                fm_key = eff_mkey if is_pos_mkey else mkey
                con.execute(
                    """
                    INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (sid, fm_key, post_chash, now),
                )
                if tk and tk not in scrubbed_tks_for_sid:
                    scrubbed_tks_for_sid.append(tk)
                h12_tk = (
                    t_ref.primary_spec[1]
                    if (t_ref is not None and t_ref.primary_spec is not None and t_ref.primary_spec[1])
                    else _turn_content_h12(role_m, raw_c)
                )
                all_hashes_tk: set[str] = set(t_ref.hashes) if t_ref is not None else set()
                if post_chash:
                    all_hashes_tk.add(post_chash)
                aliases_tk: set[str] = set(t_ref.alias_h16s) if t_ref is not None else set()
                sibs_tk: set[str] = set(t_ref.sib_h8s) if t_ref is not None else set()
                if tk in disc_upd:
                    aliases_tk.update(disc_upd[tk][0])
                    sibs_tk.update(disc_upd[tk][1])
                    all_hashes_tk.update(disc_upd[tk][2])
                if eff_mkey and eff_mkey != tk and not is_pos_mkey:
                    aliases_tk.add(_msg_key_h16(eff_mkey))
                if is_pos_mkey and mkey:
                    aliases_tk.discard(_msg_key_h16(mkey))
                slot_k_s = _primary_ts_slot_key(t_ref) if t_ref is not None else ""
                ms_at_pts_s = bool(
                    t_ref is not None
                    and slot_k_s
                    and eff_mkey != slot_k_s
                    and _at_primary_ts(t_ref, role_m, exp_ts_s[idx_m])
                )
                trim_hashes_tk: set[str] = set(t_ref.trim_hashes) if t_ref is not None else set()
                if raw_c and not is_shared_l:
                    pt16_cur = _turn_trim_hash16(raw_c, eff_hmac_key)
                    if pt16_cur:
                        trim_hashes_tk.add(pt16_cur)
                for rm_idx, rm in rem_with_idx:
                    raw_rm_mk = str(rm["msg_key"] or "").strip()
                    rm_mk = canon_by_idx_s.get(rm_idx, raw_rm_mk)
                    rm_c = str(rm["content"] or "")
                    if not rm_mk:
                        continue
                    occ_reassigned_s = (
                        eff_mkey != tk
                        and (
                            rm_mk == tk
                            or (slot_k_s and rm_mk == slot_k_s)
                        )
                    )
                    is_same_content_sib = bool(
                        (all_hashes_tk and _text_matches_turn_hashes(rm_c, eff_hmac_key, all_hashes_tk))
                        or (trim_hashes_tk and _text_matches_trim_hashes(rm_c, eff_hmac_key, trim_hashes_tk))
                    )
                    if is_same_content_sib or occ_reassigned_s:
                        sibs_tk.update(_sibling_h8_keys(rm_mk))
                        if is_same_content_sib and rm_idx in canon_by_idx_s and raw_rm_mk and raw_rm_mk != mkey:
                            sibs_tk.add(_msg_key_h8(raw_rm_mk))
                        if (
                            is_same_content_sib
                            and ms_at_pts_s
                            and t_ref is not None
                            and _at_primary_ts(t_ref, str(rm["role"] or ""), exp_ts_s[rm_idx])
                            and _same_ts_key_family(t_ref, rm_mk, allow_same_key=True)
                        ):
                            sibs_tk.add(_msg_key_h8(slot_k_s))
                    elif (
                        ms_at_pts_s
                        and t_ref is not None
                        and _at_primary_ts(t_ref, str(rm["role"] or ""), exp_ts_s[rm_idx])
                        and _same_ts_key_family(t_ref, rm_mk, allow_same_key=True)
                        and not is_same_content_sib
                    ):
                        sibs_tk.add(_msg_key_h8(slot_k_s))
                if aliases_tk or sibs_tk or all_hashes_tk:
                    upd_slot = recon_updates_for_sid.setdefault(tk, (set(), set(), set()))
                    upd_slot[0].update(aliases_tk)
                    upd_slot[1].update(sibs_tk)
                    upd_slot[2].update(all_hashes_tk)
                tombstone_updates.append(
                    (sid, tk, h12_tk, sorted(all_hashes_tk), sorted(aliases_tk), sorted(sibs_tk))
                )
                if tk and int(mr["seq"]) >= 1:
                    scrubbed_seq_updates.append((sid, tk, int(mr["seq"])))
                if tk and is_pos_mkey and eff_mkey.startswith(("h:", "ht:")):
                    scrubbed_pos_updates.append((sid, tk))
                    if mkey.isdigit():
                        scrubbed_ok_updates.append((sid, tk, _msg_key_h8(mkey)))
                if tk and raw_c and not is_shared_l:
                    pt16_s = _turn_trim_hash16(raw_c, eff_hmac_key)
                    if pt16_s:
                        scrubbed_trim_updates.append((sid, tk, pt16_s))
                turns_scrubbed += 1

            # Persist dedicated scrubbed-title HMAC (`|th:` on turn row, or `#title|th:` when no turn was hit)
            # so restored archives missing the linked turn still detect and scrub the custom title cleanly
            # without ever reserving any user msg_key string!
            if (
                not is_shared_l
                and should_scrub_title
                and title
                and title != f"{harness} session"
                and not title_backed_by_survivor
            ):
                th24_s = _title_hmac24(title, eff_hmac_key)
                if th24_s:
                    if scrubbed_tks_for_sid:
                        for th_tk in scrubbed_tks_for_sid:
                            recon_th_for_sid.setdefault(th_tk, set()).add(th24_s)
                            scrubbed_title_updates.append((sid, th_tk, th24_s))
                    else:
                        recon_th_for_sid.setdefault("", set()).add(th24_s)
                        scrubbed_title_updates.append((sid, "", th24_s))

            if recon_updates_for_sid or recon_th_for_sid:
                _save_reconciled_tombstones_in_tx(
                    con, sid=sid, updates=recon_updates_for_sid, now=now, title_hashes=recon_th_for_sid
                )

            if not rem_msgs:
                # Remove the empty session row cleanly so 0 bytes remain on disk, WITHOUT adding sid to
                # forgotten_sessions — future unrelated turns in this conversation can still sync cleanly!
                title_scrubbed_session_ids.append(sid)
                if title_matches_erased and title:
                    scrubbed_texts.append(title)
                    scrubbed_texts_by_session.append((sid, title))
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
                con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
            else:
                for mr in hit_msgs:
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ? AND seq = ?", (sid, int(mr["seq"])))
                    con.execute("DELETE FROM messages WHERE id = ?", (int(mr["id"]),))
                new_title = title
                if should_scrub_title:
                    title_scrubbed_session_ids.append(sid)
                    if title_matches_erased and title:
                        scrubbed_texts.append(title)
                        scrubbed_texts_by_session.append((sid, title))
                    replacement = ""
                    for mr in rem_msgs:
                        if str(mr["role"]) == "user" and not contains_secret(str(mr["content"] or "")):
                            replacement = single_line(str(mr["content"] or ""))
                            break
                    if not replacement:
                        for mr in rem_msgs:
                            if not contains_secret(str(mr["content"] or "")):
                                replacement = single_line(str(mr["content"] or ""))
                                break
                    new_title = safe_title_line(replacement, fallback=f"{harness} session")
                con.execute(
                    "UPDATE sessions SET title = ?, message_count = ? WHERE id = ?",
                    (new_title, len(rem_msgs), sid),
                )

        if mode != "all" and seq_targets:
            present_sids = {str(sr["id"]) for sr in sess_rows}
            for l_sid, l_seqs in seq_targets.items():
                if l_seqs and l_sid not in present_sids:
                    legacy_positional_unverified = True

        # Purge any session_feedback pairs referencing scrubbed sessions OR mentioning erased canaries/HMACs/scrubbed turns
        # so erased phrasing never survives in SQLite or leaks into future per-user potion adapter training.
        feedback_scrubbed = False
        if mode == "all":
            cur_fb = con.execute("DELETE FROM session_feedback")
            if int(cur_fb.rowcount or 0) > 0:
                feedback_scrubbed = True
        else:
            fb_scrub_cands = [t for t in scrubbed_texts if t and not truth.is_trivial_scalar_value(t)]
            fb_exact_norms = {" ".join(str(t).strip().lower().split()) for t in (*scrubbed_texts, *canary_values) if str(t or "").strip()}
            fb_scrub_matchers = _compile_canary_matchers(fb_scrub_cands)
            fb_scrub_tok_seqs = _compile_canary_phrase_tokens(fb_scrub_cands)
            for fb_row in con.execute("SELECT id, session_fk, query_text FROM session_feedback").fetchall():
                fb_id = int(fb_row["id"])
                fb_sid = str(fb_row["session_fk"] or "")
                fb_q = str(fb_row["query_text"] or "")
                hit_fb = fb_sid in touched_sessions
                if not hit_fb and fb_q:
                    fb_q_norm = " ".join(fb_q.strip().lower().split())
                    if (
                        (fb_exact_norms and fb_q_norm in fb_exact_norms)
                        or (matchers and any(rx.search(fb_q) for rx in matchers))
                        or (canary_tok_seqs and _text_matches_canary_tokens(fb_q, canary_tok_seqs))
                        or (fb_scrub_matchers and any(rx.search(fb_q) for rx in fb_scrub_matchers))
                        or (fb_scrub_tok_seqs and _text_matches_canary_tokens(fb_q, fb_scrub_tok_seqs))
                        or (has_target_hmacs and _text_hits_erased_phrase(fb_q, eff_hmac_key, target_hmacs or {}))
                    ):
                        hit_fb = True
                if hit_fb:
                    con.execute("DELETE FROM session_feedback WHERE id = ?", (fb_id,))
                    feedback_scrubbed = True

        remaining_messages = int(con.execute("SELECT count(*) FROM messages").fetchone()[0])
        if touched_sessions or feedback_scrubbed:
            phys_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
        else:
            con.commit()
            if has_pending_physical_scrub(con) is not None:
                phys_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
    finally:
        con.close()

    if touched_sessions or feedback_scrubbed:
        _invalidate_session_semantic_cache(instance_dir)
    return {
        "sessions_scrubbed": len(touched_sessions),
        "turns_scrubbed": turns_scrubbed,
        "scrubbed_session_ids": sorted(touched_sessions),
        "scrubbed_turn_ids": scrubbed_turn_ids,
        "purged_session_ids": sorted(purged_session_ids),
        "title_scrubbed_session_ids": sorted(set(title_scrubbed_session_ids)),
        "tombstone_updates": tombstone_updates,
        "scrubbed_title_updates": scrubbed_title_updates,
        "scrubbed_seq_updates": scrubbed_seq_updates,
        "scrubbed_pos_updates": scrubbed_pos_updates,
        "scrubbed_trim_updates": scrubbed_trim_updates,
        "scrubbed_ok_updates": scrubbed_ok_updates,
        "legacy_positional_unverified": legacy_positional_unverified,
        "unlinked_session_matches": unlinked_matches,
        "scrubbed_texts": scrubbed_texts,
        "scrubbed_texts_by_session": scrubbed_texts_by_session,
        "remaining_messages": remaining_messages,
        "physical_scrub_complete": phys_ok,
        "physical_scrub_detail": detail,
    }


_DOTTED_QUERY_TOKEN_RE = re.compile(r"\b[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)+\b")
_FIRST_PERSON_RE = re.compile(r"\b(?:my|mine|me|i|myself|our|ours)\b", re.IGNORECASE)
_SELF_SLOT_PREFIXES = frozenset({"user", "personal", "self", "my", "prefs", "pref", "profile", "contact"})
_SUPPRESSED_NOT_LOADED_KEYS = frozenset({
    "forgotten",
    "superseded",
    "expired",
    "retracted",
    "disputed",
    "support_invalidated",
    "orphaned_override",
    "not_yet_valid",
})
_SESSION_FALLBACK_MIN_DENSE_SCORE = 0.50
_SESSION_FALLBACK_HYBRID_DENSE_FLOOR = 0.35


def _part_matches_query_forms(part: str, q_forms: set[str], *, has_first_person: bool = False) -> bool:
    pf = wording.fold(part)
    if not pf:
        return False
    if has_first_person and pf in _SELF_SLOT_PREFIXES:
        return True
    if pf in q_forms:
        return True
    for f in wording.forms(pf):
        if f in q_forms:
            return True
    if len(pf) >= 5:
        for qt in q_forms:
            if len(qt) >= 5 and (pf.startswith(qt) or qt.startswith(pf)):
                return True
    return False


def _slot_matches_query(
    slot_key: str,
    q_dotted: set[str],
    q_forms: set[str],
    *,
    has_first_person: bool = False,
) -> bool:
    sk = str(slot_key or "").strip().lower()
    if not sk:
        return False
    if sk in q_dotted:
        return True
    parts = [p for p in re.split(r"[._-]+", sk) if len(p) >= 2 and p not in wording.ASKING]
    if not parts:
        return False
    return all(_part_matches_query_forms(p, q_forms, has_first_person=has_first_person) for p in parts)


def _check_ledger_lifecycle_suppression(
    instance_dir: str | Path,
    query: str,
    *,
    space_filter: str | None,
    now_ts: float,
    ledger_not_loaded: dict[str, int] | None,
) -> tuple[bool, set[str], dict[str, set[str]], bytes | None, dict[int, set[str]], dict[str, dict[int, set[str]]]]:
    """Return (blocked_by_lifecycle, global_tomb_hashes, session_tomb_hashes, hmac_key, hmacs_global, hmacs_by_session).

    Ensures explicit-recall session fallback NEVER fills a forgotten, superseded,
    expired, retracted, or disputed slot/claim from raw chat history while avoiding
    false over-silencing from unrelated retracted notes or sibling sessions.
    """
    if ledger_not_loaded and any(int(ledger_not_loaded.get(k, 0)) > 0 for k in _SUPPRESSED_NOT_LOADED_KEYS):
        return True, set(), {}, None, {}, {}

    has_first_person = bool(_FIRST_PERSON_RE.search(query))
    q_groups = wording.query_groups(query, max_groups=12)
    active_groups = [g for g in q_groups if g[0] and g[0][0] not in wording.FAINT] or q_groups
    q_forms: set[str] = set()
    q_ordered_tokens: list[str] = []
    for lit, syns in q_groups:
        for t in (*lit, *syns):
            for w in wording.words(t):
                if len(w) >= 2:
                    q_forms.add(w)
                    q_forms.update(wording.forms(w))
    for w in wording.words(wording.camel_split(query)):
        if len(w) >= 2 and w not in wording.ASKING:
            q_forms.add(w)
            q_forms.update(wording.forms(w))
            if w not in q_ordered_tokens:
                q_ordered_tokens.append(w)
    q_dotted = {m.group(0).lower() for m in _DOTTED_QUERY_TOKEN_RE.finditer(query.lower())}

    con = connect_ledger_ro(instance_dir)
    tomb_hashes: set[str] = set()
    tomb_hashes_by_session: dict[str, set[str]] = {}
    hmac_key = read_vault_hmac_key(con)
    hmacs_global: dict[int, set[str]] = {}
    hmacs_by_session: dict[str, dict[int, set[str]]] = {}
    try:
        sp_clause = "space = ?" if space_filter else "1=1"
        sp_params: tuple = (space_filter,) if space_filter else ()

        if hmac_key is not None:
            try:
                cols_ep = {str(r[1]) for r in con.execute("PRAGMA table_info(erased_phrase_tombstones)").fetchall()}
                if "session_fk" in cols_ep:
                    ep_rows = con.execute(
                        f"SELECT session_fk, token_count, phrase_hmac FROM erased_phrase_tombstones WHERE {sp_clause}",
                        sp_params,
                    ).fetchall()
                else:
                    ep_rows = [
                        {"session_fk": "", "token_count": r["token_count"], "phrase_hmac": r["phrase_hmac"]}
                        for r in con.execute(
                            f"SELECT token_count, phrase_hmac FROM erased_phrase_tombstones WHERE {sp_clause}",
                            sp_params,
                        ).fetchall()
                    ]
                for er in ep_rows:
                    sfk = str(er["session_fk"] or "").strip()
                    tc = int(er["token_count"])
                    hm = str(er["phrase_hmac"] or "")
                    if tc >= 1 and hm:
                        if hm.startswith("exact:"):
                            eff_k = 0
                            eff_hm = hm[6:]
                        elif hm.startswith("sub:"):
                            eff_k = -tc
                            eff_hm = hm[4:]
                        else:
                            eff_k = tc
                            eff_hm = hm
                        if sfk:
                            hmacs_by_session.setdefault(sfk, {}).setdefault(eff_k, set()).add(eff_hm)
                        else:
                            hmacs_global.setdefault(eff_k, set()).add(eff_hm)
            except sqlite3.OperationalError:
                pass

        # 1. Suppressed or expired facts (slot-targeted matching!)
        fact_rows = con.execute(
            f"""
            SELECT key, project_id, value, quote, status, expires_at
            FROM facts
            WHERE {sp_clause}
              AND (status IN ('forgotten', 'superseded', 'expired', 'retracted', 'disputed')
                   OR (expires_at IS NOT NULL AND expires_at != ''))
            """,
            sp_params,
        ).fetchall()
        for f in fact_rows:
            st = str(f["status"])
            is_sup = st in ("forgotten", "superseded", "expired", "retracted", "disputed")
            if not is_sup and f["expires_at"]:
                try:
                    ex_ts = truth.parse_iso_utc(str(f["expires_at"]))
                    is_sup = ex_ts is not None and now_ts >= ex_ts
                except truth.TruthValidationError:
                    is_sup = True
            if not is_sup:
                continue
            fkey = str(f["key"] or "")
            if _slot_matches_query(fkey, q_dotted, q_forms, has_first_person=has_first_person):
                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
            if st != "forgotten" and len(active_groups) >= 2:
                surf = f"{fkey.replace('.', ' ').replace('_', ' ')} {f['value'] or ''} {f['quote'] or ''}"
                hits = sum(1 for lit, _syns in active_groups if _match_terms_in(surf, lit))
                need = len(active_groups) if len(active_groups) <= 3 else max(3, math.ceil(0.85 * len(active_groups)))
                if hits >= need:
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        # 2. Suppressed, expired, reversed, retracted, or disputed records
        rec_rows = con.execute(
            f"""
            SELECT id, project_id, slot, subject, title, body, status, expires_at
            FROM records
            WHERE {sp_clause}
              AND (status IN ('superseded', 'reversed', 'expired', 'retracted', 'disputed')
                   OR (expires_at IS NOT NULL AND expires_at != ''))
            """,
            sp_params,
        ).fetchall()
        for r in rec_rows:
            st = str(r["status"])
            is_sup = st in ("superseded", "reversed", "expired", "retracted", "disputed")
            if not is_sup and r["expires_at"]:
                try:
                    ex_ts = truth.parse_iso_utc(str(r["expires_at"]))
                    is_sup = ex_ts is not None and now_ts >= ex_ts
                except truth.TruthValidationError:
                    is_sup = True
            if not is_sup:
                continue
            slot_val = str(r["slot"] or "")
            if slot_val and _slot_matches_query(slot_val, q_dotted, q_forms, has_first_person=has_first_person):
                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        # 3. Content tombstones & forgotten slot hashes (covers forgotten facts AND forgotten dotted-slot note() records!)
        tomb_rows = con.execute(
            f"SELECT target_type, target_id, content_sha256, subject_hash FROM content_tombstones WHERE {sp_clause}",
            sp_params,
        ).fetchall()
        tomb_subj_hashes: set[str] = set()
        tomb_slot_mac_sets: list[frozenset[str]] = []
        for tr in tomb_rows:
            ttype = str(tr["target_type"] or "")
            raw_tid = str(tr["target_id"] or "")
            ch = str(tr["content_sha256"] or "")
            if ch and ttype != "session":
                # Session turn tombstones are enforced accurately by search_sessions via reconcile_turn_tombstones
                # (respecting protected surviving siblings); keep non-session fact/record hashes here.
                for h_t in _split_tomb_hashes(ch):
                    tomb_hashes.add(h_t)
            sh = str(tr["subject_hash"] or "")
            if sh:
                if sh.startswith("sm:"):
                    sm_parts = frozenset(x for x in sh[3:].split(",") if x)
                    if len(sm_parts) >= 2:
                        tomb_slot_mac_sets.append(sm_parts)
                else:
                    tomb_subj_hashes.add(sh)
            tid = raw_tid
            for prefix in ("__retired__:", "__hist__:", "__slotbag__:", "__slotmacs__:", "__slotmacs_stem__:"):
                if tid.startswith(prefix):
                    tid = tid[len(prefix):]
            if ttype == "fact" and "." in tid and _slot_matches_query(tid, q_dotted, q_forms, has_first_person=has_first_person):
                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        is_who_q = bool(re.search(r"\bwho\b", query, re.IGNORECASE))
        is_status_q = bool(
            re.search(r"\b(?:going|progress|update|standing|stand|doing)\b", query, re.IGNORECASE)
            and re.search(r"\b(?:how|where|what)\b", query, re.IGNORECASE)
        )

        # Exact O(N) keyed token-MAC set check: handles arbitrary slot lengths (6+ tokens), stopwords like 'on' in
        # 'on-call', and arbitrary query lengths (20+ tokens with scattered slot terms) with zero combinatorics!
        if tomb_slot_mac_sets and hmac_key is not None:
            q_all_norm: set[str] = set()
            for raw_pt in (*truth.phrase_tokens(query), *q_ordered_tokens):
                if len(raw_pt) >= 2:
                    q_all_norm.add(truth.normalize_slot_bag_token(raw_pt))
                    q_all_norm.add(raw_pt.lower())
            if has_first_person:
                for pref in _SELF_SLOT_PREFIXES:
                    q_all_norm.add(truth.normalize_slot_bag_token(pref))
            if is_who_q:
                for leaf_w in ("name", "owner", "lead"):
                    q_all_norm.add(leaf_w)
                    q_all_norm.add(truth.normalize_slot_bag_token(leaf_w))
            if is_status_q:
                q_all_norm.add("status")
                q_all_norm.add(truth.normalize_slot_bag_token("status"))
            q_slot_macs = {
                hmac.new(hmac_key, f"slottok:{t}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]
                for t in q_all_norm
            }
            for sm_set in tomb_slot_mac_sets:
                if sm_set.issubset(q_slot_macs):
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        if tomb_subj_hashes:
            proj_ids = {"general"}
            for pr in con.execute(f"SELECT id FROM projects WHERE {sp_clause}", sp_params).fetchall():
                proj_ids.add(str(pr[0]))
            cand_slots: set[str] = set(q_dotted)
            # Construct 2-, 3-, and 4-segment candidate dotted/underscored slots + order-independent slot-bag subsets!
            from itertools import combinations as _iter_combinations, product as _iter_product

            # Check order-independent slot-bag subsets across sliding windows covering start, middle, and end of long queries!
            # Keep short prepositions like 'on' (e.g. engineering.on_call.rotation.manager.name) for pre-Pass-10 tombstones!
            _SLOT_Q_NOISE = frozenset({
                "what", "who", "where", "when", "why", "how", "is", "are", "was", "were",
                "the", "this", "that", "does", "did", "do", "can", "could", "would", "should",
                "tell", "me", "you", "please", "about", "our", "my", "your", "their", "his", "her",
                "going", "now", "currently", "today", "right", "still", "yet", "doing",
            })
            q_phrase_kept = [
                t for t in truth.phrase_tokens(query)
                if len(t) >= 2 and t not in _SLOT_Q_NOISE
            ]
            q_hyphen_kept = [
                t for t in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", wording.fold(query))
                if len(t) >= 2 and t not in _SLOT_Q_NOISE
            ]
            q_bag_source = q_phrase_kept if q_phrase_kept else q_ordered_tokens
            bag_sources = [q_bag_source]
            if q_hyphen_kept and q_hyphen_kept != q_bag_source:
                bag_sources.append(q_hyphen_kept)
            inferred_leaves: list[str] = []
            if is_who_q and "name" not in q_bag_source:
                bag_sources.append([*q_bag_source, "name"])
                if q_hyphen_kept and q_hyphen_kept != q_bag_source and "name" not in q_hyphen_kept:
                    bag_sources.append([*q_hyphen_kept, "name"])
                inferred_leaves.append("name")
            if is_status_q and "status" not in q_bag_source:
                bag_sources.append([*q_bag_source, "status"])
                if q_hyphen_kept and q_hyphen_kept != q_bag_source and "status" not in q_hyphen_kept:
                    bag_sources.append([*q_hyphen_kept, "status"])
                inferred_leaves.append("status")
            leaf_candidates: list[str] = list(inferred_leaves)
            for qt_l in q_bag_source:
                ql_low = qt_l.lower()
                ql_norm = truth.normalize_slot_bag_token(qt_l)
                if ql_low in _GENERIC_SLOT_LEAVES and ql_low not in leaf_candidates:
                    leaf_candidates.append(ql_low)
                elif ql_norm in _GENERIC_SLOT_LEAVES and ql_norm not in leaf_candidates:
                    leaf_candidates.append(ql_norm)
            for src_toks in bag_sources:
                n_q_ord = len(src_toks)
                bag_windows: list[list[str]] = []
                if n_q_ord <= 12:
                    bag_windows.append(src_toks)
                else:
                    for start_w in range(0, n_q_ord - 11, 6):
                        bag_windows.append(src_toks[start_w : start_w + 12])
                    if src_toks[-12:] != bag_windows[-1]:
                        bag_windows.append(src_toks[-12:])
                for w_slice in bag_windows:
                    bag_norm_toks = sorted({truth.normalize_slot_bag_token(t) for t in w_slice if len(t) >= 2})
                    max_bag_r = min(len(bag_norm_toks), 8 if len(bag_norm_toks) <= 10 else 6)
                    for r_len in range(2, max_bag_r + 1):
                        for subset in _iter_combinations(bag_norm_toks, r_len):
                            bsh = truth.normalize_content_hash("slotbag:" + "|".join(subset))
                            if bsh in tomb_subj_hashes:
                                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                    if has_first_person:
                        max_fp_r = min(len(bag_norm_toks), 5)
                        for pref in _SELF_SLOT_PREFIXES:
                            p_norm = truth.normalize_slot_bag_token(pref)
                            for r_len in range(1, max_fp_r + 1):
                                for subset in _iter_combinations(bag_norm_toks, r_len):
                                    b_with_p = sorted({p_norm, *subset})
                                    if len(b_with_p) >= 2:
                                        bsh = truth.normalize_content_hash("slotbag:" + "|".join(b_with_p))
                                        if bsh in tomb_subj_hashes:
                                            return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                # Contiguous 2..6-token `.`/`_`/`-` slot reconstruction for pre-v1 (50e7ef3) slot_tombstone_hash tombstones!
                # Also appends any generic leaf token found anywhere in the query (e.g. "What is the status of ...?").
                n_s = len(src_toks)
                for span_len in range(2, min(n_s, 6) + 1):
                    for st_i in range(0, n_s - span_len + 1):
                        span = src_toks[st_i : st_i + span_len]
                        span_sing = [
                            t[:-1] if (len(t) > 3 and t.endswith("s") and not t.endswith("ss")) else t
                            for t in span
                        ]
                        base_spans = [span, span_sing] if span_sing != span else [span]
                        spans_to_join = list(base_spans)
                        if span_len <= 5:
                            for bsp in base_spans:
                                for cand_leaf in leaf_candidates:
                                    if cand_leaf not in bsp:
                                        spans_to_join.append([*bsp, cand_leaf])
                        for sp_cur in spans_to_join:
                            sep_choices = (".", "_", "-") if len(sp_cur) <= 5 else (".", "_", "-")
                            for seps in _iter_product(sep_choices, repeat=len(sp_cur) - 1):
                                if "." not in seps:
                                    continue
                                if len(sp_cur) >= 6 and seps.count("-") > 2:
                                    continue
                                joined = sp_cur[0] + "".join(sep + tok for sep, tok in zip(seps, sp_cur[1:]))
                                cand_slots.add(joined)
                                if has_first_person and len(sp_cur) <= 5:
                                    for pref in _SELF_SLOT_PREFIXES:
                                        cand_slots.add(f"{pref}.{joined}")

            raw_small = q_ordered_tokens[-8:] if len(q_ordered_tokens) > 8 else q_ordered_tokens

            per_tok_forms = [
                (t, t[:-1]) if (len(t) > 3 and t.endswith("s") and not t.endswith("ss")) else (t,)
                for t in raw_small
            ]
            n_toks = len(raw_small)
            for i in range(n_toks):
                if has_first_person:
                    for ti in per_tok_forms[i]:
                        for pref in _SELF_SLOT_PREFIXES:
                            cand_slots.add(f"{pref}.{ti}")
                for j in range(n_toks):
                    if i == j:
                        continue
                    for ti, tj in _iter_product(per_tok_forms[i], per_tok_forms[j]):
                        cand_slots.add(f"{ti}.{tj}")
                        if has_first_person:
                            for pref in _SELF_SLOT_PREFIXES:
                                cand_slots.add(f"{pref}.{ti}.{tj}")
                                cand_slots.add(f"{pref}.{ti}_{tj}")
                                cand_slots.add(f"{pref}.{ti}-{tj}")
                    for k in range(n_toks):
                        if k == i or k == j:
                            continue
                        for ti, tj, tk in _iter_product(per_tok_forms[i], per_tok_forms[j], per_tok_forms[k]):
                            for s1 in (".", "_", "-"):
                                for s2 in (".", "_", "-"):
                                    if "." in (s1, s2):
                                        cand_slots.add(f"{ti}{s1}{tj}{s2}{tk}")
            quad_indices: set[tuple[int, int, int, int]] = set()
            for start_i in range(max(0, n_toks - 3)):
                quad_indices.add((start_i, start_i + 1, start_i + 2, start_i + 3))
            for b1 in range(max(0, n_toks - 1)):
                for b2 in range(b1 + 2, max(0, n_toks - 1)):
                    quad_indices.add((b1, b1 + 1, b2, b2 + 1))
                    quad_indices.add((b2, b2 + 1, b1, b1 + 1))
            for ia, ib, ic, id_ in quad_indices:
                for a, b, c, d in _iter_product(per_tok_forms[ia], per_tok_forms[ib], per_tok_forms[ic], per_tok_forms[id_]):
                    for s1 in (".", "_", "-"):
                        for s2 in (".", "_", "-"):
                            for s3 in (".", "_", "-"):
                                if "." in (s1, s2, s3) and (s1, s2, s3).count("-") <= 2:
                                    cand_slots.add(f"{a}{s1}{b}{s2}{c}{s3}{d}")
            for dtok in cand_slots:
                fsh = truth.fact_slot_tombstone_hash(dtok)
                if fsh and fsh in tomb_subj_hashes:
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                lsh = truth.normalize_content_hash(dtok)
                if lsh and lsh in tomb_subj_hashes:
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                for pid in proj_ids:
                    sh = truth.slot_tombstone_hash(pid, dtok)
                    if sh and sh in tomb_subj_hashes:
                        return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
    finally:
        con.close()
    return False, tomb_hashes, tomb_hashes_by_session, hmac_key, hmacs_global, hmacs_by_session


def _center_excerpt(raw_text: str, query_terms: list[str], max_chars: int) -> str:
    """Return a clean, wide passage centered around the most specific query-term hit (no FTS brackets)."""
    clean = " ".join(str(raw_text or "").split())
    if len(clean) <= max_chars:
        return clean
    low = clean.lower()
    # Prefer the rarest/longest matching query term so long preambles center on the actual answer.
    best_pos = -1
    best_rank: tuple[int, int] = (-1, 10**9)
    for t in query_terms:
        tl = t.lower()
        idx = low.find(tl)
        if idx == -1:
            continue
        occ = low.count(tl)
        rank = (len(tl) - min(occ, 5), -idx)
        if best_pos == -1 or rank > best_rank:
            best_rank = rank
            best_pos = idx
    if best_pos == -1 or best_pos < max_chars // 2:
        return clean[: max(16, max_chars - 3)].rstrip() + "..."
    start = max(0, best_pos - max_chars // 3)
    end = min(len(clean), start + max_chars - 6)
    chunk = clean[start:end].strip()
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(clean) else ""
    return f"{prefix}{chunk}{suffix}"


def explicit_recall_session_fallback(
    instance_dir: str | Path,
    query: str,
    *,
    scope: str,
    space_filter: str | None,
    requested_scope_raw: str | None,
    as_of_iso: str,
    as_of_explicit: bool = False,
    max_tokens: int = 400,
    max_items: int | None = None,
    label_scope: bool = False,
    ledger_abstain_reason: str = "",
    ledger_not_loaded: dict[str, int] | None = None,
    semantic_hook=None,
    initial_cfg=None,
) -> dict | None:
    """Explicit-recall ledger -> session fallback with strict lifecycle & dedicated-vault scope guards.

    Returns a non-abstained recall dict with `source_tier="session_excerpt"` when safe dated
    session excerpts answer an explicit query that had no settled ledger truth, or None to stay abstained.
    """
    if ledger_abstain_reason not in ("below_gate", "no_admitted_items", "empty_vault"):
        return None
    clean_q = str(query or "").strip()
    if not clean_q:
        return None
    try:
        sess_file = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    except StoreError:
        return None
    if not sess_file.is_file():
        return None

    loaded_cfg = load_config(instance_dir)
    cfg_scope = str(loaded_cfg.scope or "shared").strip().lower()
    # Strictly restrict explicit-recall session fallback to dedicated physical vaults ('personal' | 'work').
    # Shared 3-space ledgers have unscoped sessions.sqlite3 and MUST stay closed so work/personal chats never bleed into 'general'.
    if cfg_scope not in ("personal", "work"):
        return None
    if scope not in (cfg_scope, "both"):
        return None
    if space_filter is not None and space_filter != cfg_scope:
        return None
    _is_sh_fb, inc_fb, exc_fb = _load_session_guard_config(instance_dir, cfg=loaded_cfg)
    policy_sig = (cfg_scope, inc_fb, exc_fb)
    if initial_cfg is not None:
        init_scope = str(initial_cfg.scope or "shared").strip().lower()
        _is_sh_init, inc_init, exc_init = _load_session_guard_config(instance_dir, cfg=initial_cfg)
        if (init_scope, inc_init, exc_init) != policy_sig:
            return None

    if ledger_abstain_reason == "empty_vault":
        from brill_brain import gate

        _is_util, util_kind = gate.is_utility_task(clean_q)
        if util_kind == "hard" and not gate._MEMORY_CUE_RE.search(clean_q):
            return None

    now_ts = truth.parse_iso_utc(as_of_iso)
    assert now_ts is not None
    blocked, tomb_hashes, tomb_hashes_by_session, hmac_key, hmacs_global, hmacs_by_session = _check_ledger_lifecycle_suppression(
        instance_dir,
        clean_q,
        space_filter=space_filter,
        now_ts=now_ts,
        ledger_not_loaded=ledger_not_loaded,
    )
    if blocked:
        return None

    eff_cap = 3 if max_items is None else max(1, min(int(max_items), 5))
    raw_hits = search_sessions(
        instance_dir,
        clean_q,
        limit=max(eff_cap * 2, 6),
        semantic_hook=semantic_hook,
        min_dense_score=_SESSION_FALLBACK_HYBRID_DENSE_FLOOR,
        max_timestamp=(now_ts if as_of_explicit else None),
        include_match_meta=True,
        required_scope=cfg_scope,
        expected_policy=policy_sig,
    )
    if not raw_hits:
        return None

    header = "Nothing settled in ledger. Related past session excerpts:"
    header_toks = truth.estimate_tokens(header + "\n")
    if header_toks >= max_tokens:
        return None

    q_anchor_terms = [w for w in wording.words(clean_q) if len(w) >= 3 and w not in wording.ASKING]
    scope_tag = f"[{scope}] " if label_scope else ""
    items_out: list[dict] = []
    lines_out: list[str] = [header]
    used_tokens = header_toks

    for hit in raw_hits:
        if len(items_out) >= eff_cap:
            break
        total_g = int(hit.get("_total_groups") or 0)
        matched_g = int(hit.get("_matched_groups") or 0)
        lit_g = int(hit.get("_lit_groups") or 0)
        dense_sc = hit.get("_dense_score")
        dense_strong = dense_sc is not None and float(dense_sc) >= _SESSION_FALLBACK_MIN_DENSE_SCORE
        dense_hybrid = dense_sc is not None and float(dense_sc) >= _SESSION_FALLBACK_HYBRID_DENSE_FLOOR
        lexical_ok = False
        if total_g > 0 and matched_g > 0:
            if total_g == 1:
                lexical_ok = lit_g >= 1 or dense_hybrid
            elif total_g == 2:
                lexical_ok = (matched_g >= 2 and lit_g >= 1) or (matched_g >= 1 and dense_hybrid)
            else:
                min_req = max(2, math.ceil(0.65 * total_g))
                lexical_ok = (matched_g >= min_req and lit_g >= 1) or (matched_g >= 2 and dense_hybrid)
        if not lexical_ok and not dense_strong:
            continue

        excerpts = list(hit.get("excerpts") or [])
        if not excerpts:
            continue
        hit_sid = str(hit.get("session_id") or "")
        hit_hmacs = _merge_session_hmacs(hit_sid, hmacs_global, hmacs_by_session)
        hit_tomb_hashes = tomb_hashes | tomb_hashes_by_session.get(hit_sid, set())
        chosen_ex = None
        for ex in excerpts:
            # Always check full raw message content (never bracketed FTS snippets!) against tombstones & keyed HMACs!
            full_raw = str(ex.get("raw_content") or ex.get("text") or "").strip()
            if not full_raw:
                continue
            if hit_tomb_hashes and not truth.is_trivial_scalar_value(full_raw):
                if truth.normalize_content_hash(full_raw) in hit_tomb_hashes:
                    continue
                if hmac_key is not None and compute_content_hmac(hmac_key, full_raw) in hit_tomb_hashes:
                    continue
            if _text_hits_erased_phrase(full_raw, hmac_key, hit_hmacs):
                continue
            chosen_ex = (ex, full_raw)
            break
        if chosen_ex is None:
            continue
        ex_obj, full_raw = chosen_ex
        role = str(ex_obj.get("role") or "user")
        date = str(ex_obj.get("date") or hit.get("date") or "undated")
        hit_id = f"{hit['session_id']}#{ex_obj.get('n', 1)}"
        prefix = f"- {scope_tag}[session {date} {hit_id}] ({role}): "

        rem_tokens = max_tokens - used_tokens
        prefix_toks = truth.estimate_tokens(prefix + "\n")
        if rem_tokens <= prefix_toks + 4:
            break
        # Give each item a generous passage width so answers aren't clipped while respecting total max_tokens.
        per_item_toks = max(48, (max_tokens - header_toks) // max(1, eff_cap))
        target_toks = min(rem_tokens, per_item_toks) if len(items_out) + 1 < eff_cap else rem_tokens
        avail_chars = max(40, (target_toks - prefix_toks) * 4 - 4)
        clipped = _center_excerpt(full_raw, q_anchor_terms, min(avail_chars, 900))
        while clipped and truth.estimate_tokens(prefix + clipped + "\n") > rem_tokens:
            clipped = clipped[:-12].rstrip() + "..."
            if len(clipped) <= 12:
                clipped = ""
                break
        if not clipped:
            break

        line = prefix + clipped
        cand_text = "\n".join([*lines_out, line])
        cand_tokens = truth.estimate_tokens(cand_text)
        if cand_tokens > max_tokens:
            break
        lines_out.append(line)
        used_tokens = cand_tokens
        raw_hit_title = str(hit.get("title") or "")
        safe_hit_title = raw_hit_title
        if raw_hit_title:
            title_tomb_hit = False
            if hit_tomb_hashes and not truth.is_trivial_scalar_value(raw_hit_title):
                if truth.normalize_content_hash(raw_hit_title) in hit_tomb_hashes:
                    title_tomb_hit = True
                elif hmac_key is not None and compute_content_hmac(hmac_key, raw_hit_title) in hit_tomb_hashes:
                    title_tomb_hit = True
            if title_tomb_hit or _text_hits_erased_phrase(raw_hit_title, hmac_key, hit_hmacs):
                safe_hit_title = f"{str(hit.get('harness') or 'session')} session"
        items_out.append({
            "id": hit_id,
            "entity": "session",
            "kind": "session_excerpt",
            "source_tier": "session_excerpt",
            "scope": scope,
            "session_id": str(hit["session_id"]),
            "harness": str(hit.get("harness") or ""),
            "date": date,
            "title": safe_hit_title,
            "role": role,
            "text": clipped,
            "line": line,
            "reason_code": "session_fallback",
            "match_reason": f"dated past conversation excerpt from {date} (no settled ledger truth)",
        })

    if not items_out:
        return None

    # Re-verify live vault scope & workspace boundaries before emitting scoped session excerpts.
    post_cfg = load_config(instance_dir)
    post_scope = str(post_cfg.scope or "shared").strip().lower()
    _is_sh_post, inc_post, exc_post = _load_session_guard_config(instance_dir, cfg=post_cfg)
    if (post_scope, inc_post, exc_post) != policy_sig:
        return None

    injected = "\n".join(lines_out)
    return {
        "abstained": False,
        "abstain_reason": "",
        "source_tier": "session_excerpt",
        "items": items_out,
        "injected_text": injected,
        "tokens_injected": truth.estimate_tokens(injected),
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

    # B1: verify config boundaries, ledger tombstones & pending scrubs BEFORE touching archive (fails closed!)
    is_shared_q, include_prefixes, exclude_prefixes = _load_session_guard_config(instance_dir)
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir, is_shared_vault=is_shared_q)
        return {"rows": [], "count": 0}
    try:
        suppressed, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir, sessions_con=con, is_shared_vault=is_shared_q
        )
        if pending_scrubs:
            raise RuntimeError(
                "sessions_query is blocked while forgotten session/turn scrub is pending "
                f"({len(pending_scrubs)} pending scrub(s)); retry `brill-brain forget` to complete"
            )
        if include_prefixes or exclude_prefixes:
            scols = _sessions_table_cols(con)
            c_expr = "cwds_json" if "cwds_json" in scols else "'[]' AS cwds_json"
            a_expr = "adapter_version" if "adapter_version" in scols else "1 AS adapter_version"
            w_expr = "workspace_version" if "workspace_version" in scols else "0 AS workspace_version"
            allowed_sids: set[str] = set()
            for sr_w in con.execute(
                f"SELECT id, harness, cwd, {c_expr}, {a_expr}, {w_expr} FROM sessions"
            ).fetchall():
                if not _session_row_workspace_allowed(
                    sr_w,
                    include_prefixes=include_prefixes,
                    exclude_prefixes=exclude_prefixes,
                ):
                    raise RuntimeError(
                        "sessions_query is blocked while excluded or unverified workspace sessions remain in archive; "
                        "run `brill-brain sessions sync` or re-import to purge"
                    )
                allowed_sids.add(str(sr_w["id"]))
            for mr_w in con.execute("SELECT DISTINCT session_fk FROM messages").fetchall():
                if str(mr_w[0]) not in allowed_sids:
                    raise RuntimeError(
                        "sessions_query is blocked while orphan session messages remain under workspace boundaries; "
                        "run `brill-brain sessions sync` or re-import to purge"
                    )
            for mf_w in con.execute("SELECT DISTINCT session_fk FROM messages_fts").fetchall():
                if str(mf_w[0]) not in allowed_sids:
                    raise RuntimeError(
                        "sessions_query is blocked while orphan FTS session rows remain under workspace boundaries; "
                        "run `brill-brain sessions sync` or re-import to purge"
                    )
        if suppressed:
            pending = _unpurged_forgotten_sessions(instance_dir, con)
            if pending:
                raise RuntimeError(
                    "sessions_query is blocked while forgotten session purge is pending "
                    f"({len(pending)} session(s)); run `brill-brain sessions sync` or `brill-brain forget` to finish purging"
                )
        if tombstones_by_sid or hmacs_global or hmacs_by_session:
            msgs_rows_by_sid: dict[str, list[sqlite3.Row]] = {}
            for mr in con.execute(
                "SELECT session_fk, seq, msg_key, role, content, timestamp FROM messages ORDER BY session_fk ASC, seq ASC"
            ).fetchall():
                msgs_rows_by_sid.setdefault(str(mr["session_fk"]), []).append(mr)
            seen_sids: set[str] = set()
            scols_q = _sessions_table_cols(con)
            q_av_expr = "adapter_version" if "adapter_version" in scols_q else "1 AS adapter_version"
            for sr in con.execute(
                f"SELECT id, harness, session_id, title, {q_av_expr}, source_path, started_at FROM sessions"
            ).fetchall():
                sid_s = str(sr["id"])
                harness_s = str(sr["harness"] or "")
                seen_sids.add(sid_s)
                st = str(sr["title"] or "")
                s_raw_rows = msgs_rows_by_sid.get(sid_s, [])
                s_tombs = tombstones_by_sid.get(sid_s, [])
                s_hm = _merge_session_hmacs(sid_s, hmacs_global, hmacs_by_session)
                if not s_tombs and not s_hm:
                    continue
                s_av_q = int(sr["adapter_version"] or 1)
                s_msgs, _c_q, exp_ts_q = _canonicalize_session_rows_for_reconcile(
                    s_raw_rows,
                    harness=harness_s,
                    adapter_version=s_av_q,
                    source_path=str(sr["source_path"] or ""),
                    session_id=str(sr["session_id"] or ""),
                    started_at=float(sr["started_at"] or 0.0),
                    tombstones=s_tombs,
                )
                sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
                    s_msgs, s_tombs, hmac_key, legacy_archive=(s_av_q < 7), explicit_timestamps=exp_ts_q
                )
                if s_hm:
                    for idx_hm, m_hm in enumerate(s_msgs):
                        if idx_hm not in sup_idx and _text_hits_erased_phrase(m_hm[2], hmac_key, s_hm):
                            sup_idx.add(idx_hm)
                if sup_idx:
                    raise RuntimeError(
                        "sessions_query is blocked while forgotten turn purge is pending in restored archive; "
                        "run `brill-brain sessions sync` or re-import to finish purging"
                    )
                if _title_is_tombstoned_in_session(
                    st, s_msgs, sup_idx, s_tombs, hmac_key, s_hm, harness=harness_s
                ):
                    raise RuntimeError(
                        "sessions_query is blocked while forgotten turn title purge is pending in restored archive; "
                        "run `brill-brain sessions sync` or re-import to finish purging"
                    )
            for sid_o, o_raw_rows in msgs_rows_by_sid.items():
                if sid_o in seen_sids:
                    continue
                o_tombs = tombstones_by_sid.get(sid_o, [])
                o_hm = _merge_session_hmacs(sid_o, hmacs_global, hmacs_by_session)
                if not o_tombs and not o_hm:
                    continue
                o_msgs = [(str(mr["msg_key"] or ""), str(mr["role"] or ""), str(mr["content"] or "")) for mr in o_raw_rows]
                sup_idx_o, _upd_o, _by_tk_o, _sat_o = reconcile_turn_tombstones(o_msgs, o_tombs, hmac_key)
                if sup_idx_o or any(_text_hits_erased_phrase(m[2], hmac_key, o_hm) for m in o_msgs):
                    raise RuntimeError(
                        "sessions_query is blocked while forgotten turn purge is pending in restored archive; "
                        "run `brill-brain sessions sync` or re-import to finish purging"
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
