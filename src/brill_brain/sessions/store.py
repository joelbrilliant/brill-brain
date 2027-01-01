"""SQLite storage, secret scrubbing (messages AND titles/metadata), FTS5 search,
and ledger-synced tombstoning for past sessions.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from brill_brain import truth, wording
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
    _is_valid_workspace_uri_or_path,
    _primary_cwd,
    _record_cwd,
    clean_message_content,
    contains_secret,
    discover_sources,
    load_messages,
    parse_timestamp,
    safe_title_line,
    single_line,
    text_parts,
)
from brill_brain.store import (
    SESSIONS_FILENAME,
    StoreError,
    complete_pending_physical_scrub,
    compute_content_hmac,
    compute_phrase_hmac,
    compute_substr_hmac,
    connect_ro as connect_ledger_ro,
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

CREATE TABLE IF NOT EXISTS forgotten_messages (
    session_fk     TEXT NOT NULL,
    msg_key        TEXT NOT NULL,
    content_sha256 TEXT NOT NULL DEFAULT '',
    forgotten_at   TEXT NOT NULL,
    PRIMARY KEY (session_fk, msg_key)
);

CREATE TABLE IF NOT EXISTS maintenance_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_fk, seq);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_forgotten_messages_hash ON forgotten_messages(content_sha256) WHERE content_sha256 != '';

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
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return con


def _connect_ro(instance_dir: str | Path) -> sqlite3.Connection | None:
    path = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    if not path.is_file():
        return None
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 5000")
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


def _parse_key_spec_meta(encoded_key_spec: str) -> tuple[tuple[str, str | None], str, frozenset[str], frozenset[str]]:
    """Parse `#key:` spec into `(spec, 'hmac:<hex>' or '', frozenset(sibling_mk_h8), frozenset(alias_from_h8))`."""
    raw = str(encoded_key_spec or "")
    parts = raw.split("|")
    spec = _parse_key_spec(parts[0])
    hmac_val = ""
    sibs: set[str] = set()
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
                    aliases.add(fh_c)
    return spec, hmac_val, frozenset(sibs), frozenset(aliases)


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


def _turn_content_h12(role: str, content: str) -> str:
    return hashlib.sha256(f"{role}:{content}".encode("utf-8")).hexdigest()[:12]


def _turn_matches_key_specs(
    msg_key: str,
    role: str,
    content: str,
    specs: set[tuple[str, str | None]],
) -> bool:
    """Match a message against `(mk, h12)` turn specs across edits, unique<->duplicate ID transitions, and ID-less turns."""
    if not specs:
        return False
    h12_val: str | None = None
    for mk, want_h12 in specs:
        # 1. Exact msg_key match ALWAYS succeeds (handles in-place edits of unique IDs, reversed colliding IDs, and exact ID-less h: keys).
        if msg_key == mk:
            return True
        if want_h12 is None or mk.startswith("h:"):
            # Legacy bare specs or ID-less content-hash keys (~2/~3 mark distinct identical turns) match exact only.
            continue
        if h12_val is None:
            h12_val = _turn_content_h12(role, content)
        if h12_val != want_h12:
            continue
        # 2. Unique -> Duplicate transition: promoted while unique ('dup'), later colliding explicit ID appended -> 'dup~<h12>' (never matches '~2').
        if msg_key == f"{mk}~{want_h12}":
            return True
        if len(mk) + 1 + len(want_h12) > 128 and msg_key == f"{mk[: 128 - 1 - len(want_h12)]}~{want_h12}":
            return True
        # 3. Duplicate -> Unique transition: promoted while colliding ('dup~<h12>'), later competing dup removed -> reverted to 'dup'.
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


def _ledger_session_guards(
    instance_dir: str | Path,
    *,
    sessions_con: sqlite3.Connection | None = None,
) -> tuple[
    set[str],
    dict[str, set[tuple[str, str | None]]],
    dict[str, set[str]],
    bytes | None,
    dict[int, set[str]],
    dict[str, dict[int, set[str]]],
    list[dict],
]:
    """Read durable session tombstones, mirrored partial-turn specs + content hashes, global/session-scoped keyed phrase HMACs, and pending scrubs from brain.sqlite3.

    Fails closed if brain.sqlite3 cannot be opened or queried.
    """
    try:
        cfg = load_config(instance_dir)
    except Exception:
        cfg = None
    is_shared_vault = (str(getattr(cfg, "scope", "shared") or "shared").strip().lower() == "shared")

    cleared_fgt_mkeys: dict[str, set[str]] = {}
    if sessions_con is not None:
        try:
            for fr in sessions_con.execute(
                "SELECT session_fk, msg_key FROM forgotten_messages WHERE content_sha256 = '_sibling_kept_'"
            ).fetchall():
                sfk_c = str(fr["session_fk"] or "")
                mk_c = str(fr["msg_key"] or "")
                if sfk_c and mk_c:
                    cleared_fgt_mkeys.setdefault(sfk_c, set()).add(mk_c)
        except sqlite3.OperationalError:
            pass

    try:
        lcon = connect_ledger_ro(instance_dir)
    except Exception as exc:
        raise StoreError(f"cannot verify session tombstones in brain.sqlite3: {exc}") from exc
    try:
        rows = lcon.execute("SELECT target_id FROM redactions WHERE target_type = 'session'").fetchall()
        fgt_sessions = {str(r["target_id"]) for r in rows if r["target_id"]}

        fgt_turns: dict[str, set[tuple[str, str | None]]] = {}
        fgt_turn_hashes: dict[str, set[str]] = {}
        try:
            trows = lcon.execute(
                "SELECT target_id, content_sha256 FROM content_tombstones WHERE target_type = 'session'"
            ).fetchall()
            for tr in trows:
                tid = str(tr["target_id"] or "")
                ch = str(tr["content_sha256"] or "").strip()
                sid_part = tid.split("#", 1)[0].strip() if "#" in tid else tid.strip()
                spec_k: tuple[str, str | None] | None = None
                if "#key:" in tid:
                    sid_k, key_part = tid.split("#key:", 1)
                    decoded_key, h12 = _parse_key_spec(key_part)
                    if sid_k and decoded_key:
                        spec_k = (decoded_key, h12)
                        fgt_turns.setdefault(sid_k, set()).add(spec_k)
                if not is_shared_vault and sid_part and ch:
                    if not (spec_k is not None and _key_spec_already_forgotten(spec_k, cleared_fgt_mkeys.get(sid_part, set()))):
                        for h_item in _split_tomb_hashes(ch):
                            fgt_turn_hashes.setdefault(sid_part, set()).add(h_item)
        except sqlite3.OperationalError:
            pass

        hmac_key = read_vault_hmac_key(lcon)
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
                        if sfk:
                            hmacs_by_session.setdefault(sfk, {}).setdefault(tc, set()).add(hm)
                        else:
                            hmacs_global.setdefault(tc, set()).add(hm)
            except sqlite3.OperationalError:
                pass

        pending_scrubs = [] if is_shared_vault else list_pending_session_scrubs(lcon)
        return fgt_sessions, fgt_turns, fgt_turn_hashes, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs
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
    """Guarantee every message in a single session has a strictly unique, order-independent msg_key."""
    norm_bases: list[str] = []
    counts: dict[str, int] = {}
    for m in msgs:
        base = str(m.message_key or "").strip()
        if not base:
            base = "h:" + hashlib.sha256(f"{m.role}:{m.content}".encode("utf-8")).hexdigest()[:16]
        elif len(base) > 128:
            base = f"{base[:111]}:{hashlib.sha256(base.encode('utf-8')).hexdigest()[:16]}"
        norm_bases.append(base)
        counts[base] = counts.get(base, 0) + 1

    used: set[str] = set()
    out: list[RawMessage] = []
    for m, base in zip(msgs, norm_bases):
        # Duplicate explicit IDs are disambiguated by content hash (order-independent across reversed re-imports!).
        if counts[base] > 1 and not base.startswith("h:"):
            ch = hashlib.sha256(f"{m.role}:{m.content}".encode("utf-8")).hexdigest()[:12]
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
            out.append(RawMessage(cand, m.role, m.content, m.timestamp))
    return out


def _purge_excluded_sessions_in_archive(
    con: sqlite3.Connection,
    *,
    include_prefixes: tuple[Path, ...],
    exclude_prefixes: tuple[Path, ...],
) -> int:
    """Retroactively purge any existing archived sessions violating configured workspace CWD boundaries."""
    if not include_prefixes and not exclude_prefixes:
        return 0
    violating: list[str] = []
    for r in con.execute("SELECT id, cwd, cwds_json, adapter_version, source_path FROM sessions").fetchall():
        cwds_all = _extract_cwds(r["cwd"], _decode_cwds_json(r["cwds_json"]))
        if not _cwd_allowed(cwds_all, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes):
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
        con.execute("DELETE FROM messages WHERE session_fk = ?", (sid,))
        con.execute("DELETE FROM sessions WHERE id = ?", (sid,))
    mark_pending_physical_scrub_in_tx(con, f"purged {len(violating)} excluded session(s)")
    con.commit()
    return len(violating)


def _ledger_session_turn_specs_with_hashes(
    instance_dir: str | Path,
    *,
    sessions_con: sqlite3.Connection | None = None,
) -> dict[str, list[tuple[tuple[str, str | None] | None, frozenset[str], frozenset[str], frozenset[str]]]]:
    """Return deduplicated per-session list of `(spec_or_None, hash_set, sib_h8s, alias_from_h8s)` from brain.sqlite3.content_tombstones."""
    try:
        cfg = load_config(instance_dir)
    except Exception:
        cfg = None
    if str(getattr(cfg, "scope", "shared") or "shared").strip().lower() == "shared":
        return {}
    cleared_fgt_mkeys: dict[str, set[str]] = {}
    if sessions_con is not None:
        try:
            for fr in sessions_con.execute(
                "SELECT session_fk, msg_key FROM forgotten_messages WHERE content_sha256 = '_sibling_kept_'"
            ).fetchall():
                sfk_c = str(fr["session_fk"] or "")
                mk_c = str(fr["msg_key"] or "")
                if sfk_c and mk_c:
                    cleared_fgt_mkeys.setdefault(sfk_c, set()).add(mk_c)
        except sqlite3.OperationalError:
            pass
    out: dict[str, list[tuple[tuple[str, str | None] | None, frozenset[str], frozenset[str], frozenset[str]]]] = {}
    seen_canonical: dict[str, dict[str, int]] = {}
    try:
        lcon = connect_ledger_ro(instance_dir)
    except Exception:
        return {}
    try:
        trows = lcon.execute(
            "SELECT target_id, content_sha256 FROM content_tombstones WHERE target_type = 'session'"
        ).fetchall()
        for tr in trows:
            tid = str(tr["target_id"] or "")
            hashes = frozenset(_split_tomb_hashes(str(tr["content_sha256"] or "")))
            if not hashes:
                continue
            sid_part = tid.split("#", 1)[0].strip() if "#" in tid else tid.strip()
            if not sid_part:
                continue
            spec_k: tuple[str, str | None] | None = None
            sib_k: frozenset[str] = frozenset()
            from_k: frozenset[str] = frozenset()
            if "#key:" in tid:
                sid_k, key_part = tid.split("#key:", 1)
                parsed_sp, _hm, parsed_sibs, parsed_from = _parse_key_spec_meta(key_part)
                if sid_k and parsed_sp[0]:
                    spec_k = parsed_sp
                    sib_k = parsed_sibs
                    from_k = parsed_from
            if spec_k is not None and _key_spec_already_forgotten(spec_k, cleared_fgt_mkeys.get(sid_part, set())):
                continue
            # Deduplicate `a` and `a@h12` rows for the exact same physical turn key so one forgotten turn never consumes two siblings!
            if spec_k is not None:
                sid_seen = seen_canonical.setdefault(sid_part, {})
                if spec_k[0] in sid_seen:
                    idx_old = sid_seen[spec_k[0]]
                    old_sp, old_hs, old_sib, old_from = out[sid_part][idx_old]
                    merged_sp = old_sp if (old_sp and old_sp[1]) else spec_k
                    out[sid_part][idx_old] = (merged_sp, old_hs | hashes, old_sib | sib_k, old_from | from_k)
                    continue
                sid_seen[spec_k[0]] = len(out.get(sid_part, []))
            out.setdefault(sid_part, []).append((spec_k, hashes, sib_k, from_k))
    except sqlite3.OperationalError:
        pass
    finally:
        lcon.close()
    return out


def _filter_incoming_messages_against_tombstones(
    con: sqlite3.Connection,
    *,
    instance_dir: str | Path,
    sid: str,
    msgs: list[RawMessage],
    fgt_msg_keys: set[str],
    live_turn_specs: set[tuple[str, str | None]],
    live_hmac_key: bytes | None,
    live_hmacs: dict[int, set[str]],
) -> list[RawMessage]:
    """Unified turn-identity reconciliation for incoming sync/import messages (honours |sib:, |from:, and 1-turn hash budgets)."""
    if not msgs:
        return []
    entries_for_sid = _ledger_session_turn_specs_with_hashes(instance_dir, sessions_con=con).get(sid, [])
    local_fgt_hashes = {
        h_item
        for r in con.execute(
            "SELECT content_sha256 FROM forgotten_messages WHERE session_fk = ? AND content_sha256 != '' AND content_sha256 != '_sibling_kept_'",
            (sid,),
        ).fetchall()
        for h_item in _split_tomb_hashes(str(r[0] or ""))
    }
    existing_fgt_mkeys = {
        str(r[0])
        for r in con.execute(
            "SELECT msg_key FROM forgotten_messages WHERE session_fk = ? AND content_sha256 != ''",
            (sid,),
        ).fetchall()
    }
    if not (fgt_msg_keys or live_turn_specs or entries_for_sid or local_fgt_hashes or live_hmacs):
        return list(msgs)

    # Pass 1: Explicit msg_key, turn_specs, and phrase tombstones
    dropped_idx: set[int] = set()
    matched_specs: set[tuple[str, str | None]] = set()
    matched_mkey_h8s: set[str] = {_msg_key_h8(mk) for mk in existing_fgt_mkeys}
    for idx, m in enumerate(msgs):
        if m.message_key in fgt_msg_keys:
            dropped_idx.add(idx)
            matched_mkey_h8s.add(_msg_key_h8(m.message_key))
            continue
        matched_sp = [sp for sp in live_turn_specs if _turn_matches_key_specs(m.message_key, m.role, m.content, {sp})]
        if matched_sp:
            dropped_idx.add(idx)
            matched_specs.update(matched_sp)
            matched_mkey_h8s.add(_msg_key_h8(m.message_key))
            continue
        if _text_hits_erased_phrase(m.content, live_hmac_key, live_hmacs):
            dropped_idx.add(idx)
            continue

    # Pass 2: Per-tombstone bounded content-hash fallback respecting |sib: and |from:
    covered_hashes: set[str] = set()
    for sp_or_none, ch_set, sib_h8s, alias_from_h8s in entries_for_sid:
        covered_hashes.update(ch_set)
        if sp_or_none is not None and (
            sp_or_none in matched_specs
            or _key_spec_already_forgotten(sp_or_none, existing_fgt_mkeys)
            or _msg_key_h8(sp_or_none[0]) in matched_mkey_h8s
        ):
            continue
        if alias_from_h8s and (alias_from_h8s & matched_mkey_h8s):
            continue
        for idx, m in enumerate(msgs):
            if idx in dropped_idx:
                continue
            if sib_h8s and _msg_key_h8(m.message_key) in sib_h8s:
                continue
            if _text_matches_turn_hashes(m.content, live_hmac_key, set(ch_set)):
                dropped_idx.add(idx)
                break

    # Any local forgotten_messages hashes not represented in ledger tombstones
    extra_local = local_fgt_hashes - covered_hashes
    if extra_local:
        for idx, m in enumerate(msgs):
            if idx in dropped_idx:
                continue
            if _text_matches_turn_hashes(m.content, live_hmac_key, extra_local):
                dropped_idx.add(idx)

    return [m for idx, m in enumerate(msgs) if idx not in dropped_idx]


def _purge_unpurged_session_turns_in_archive(
    con: sqlite3.Connection,
    *,
    ledger_fgt_turns: dict[str, set[tuple[str, str | None]]],
    ledger_fgt_turn_hashes: dict[str, set[str]],
    hmac_key: bytes | None,
    hmacs_global: dict[int, set[str]],
    hmacs_by_session: dict[str, dict[int, set[str]]],
    now: str,
    skip_sids: set[str] | frozenset[str] = frozenset(),
    instance_dir: str | Path | None = None,
) -> bool:
    """Purge any stale messages/titles in sessions.sqlite3 already tombstoned in brain.sqlite3 (restored-archive guard)."""
    if not (ledger_fgt_turns or ledger_fgt_turn_hashes or hmacs_global or hmacs_by_session):
        return False
    sess_rows = con.execute("SELECT id, harness, title FROM sessions").fetchall()
    if not sess_rows:
        return False
    msgs_by_sess: dict[str, list[sqlite3.Row]] = {}
    for mr in con.execute("SELECT id, session_fk, seq, msg_key, role, content FROM messages ORDER BY seq ASC").fetchall():
        msgs_by_sess.setdefault(str(mr["session_fk"]), []).append(mr)
    spec_hash_entries = (
        _ledger_session_turn_specs_with_hashes(instance_dir, sessions_con=con)
        if instance_dir is not None
        else {}
    )

    purged_any = False
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")
    try:
        for srow in sess_rows:
            sid = str(srow["id"])
            if sid in skip_sids:
                continue
            harness = str(srow["harness"] or "import")
            title = str(srow["title"] or "")
            s_msgs = msgs_by_sess.get(sid, [])
            turn_specs = ledger_fgt_turns.get(sid, set())
            sess_turn_hashes = ledger_fgt_turn_hashes.get(sid, set())
            sess_hmacs = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
            # Pass 1: Match explicit key_specs and phrase tombstones first, tracking which specs matched directly.
            direct_hit_ids: set[int] = set()
            matched_specs_pass1: set[tuple[str, str | None]] = set()
            existing_fgt_mkeys = {
                str(r[0])
                for r in con.execute(
                    "SELECT msg_key FROM forgotten_messages WHERE session_fk = ? AND content_sha256 != ''",
                    (sid,),
                ).fetchall()
            }
            matched_mkey_h8s_pass1: set[str] = {_msg_key_h8(mk) for mk in existing_fgt_mkeys}
            for mr in s_msgs:
                mk_m = str(mr["msg_key"] or "")
                role_m = str(mr["role"] or "")
                rc_m = str(mr["content"] or "")
                matched_sp = [sp for sp in turn_specs if _turn_matches_key_specs(mk_m, role_m, rc_m, {sp})]
                if matched_sp:
                    direct_hit_ids.add(int(mr["id"]))
                    matched_specs_pass1.update(matched_sp)
                    matched_mkey_h8s_pass1.add(_msg_key_h8(mk_m))
                elif _text_hits_erased_phrase(rc_m, hmac_key, sess_hmacs):
                    direct_hit_ids.add(int(mr["id"]))

            # Pass 2: Per-tombstone-entry hash fallback (purges multiple renamed turns in ONE import while preserving
            # surviving identical siblings, respecting |sib: & |from: aliases, and recording satisfied spec keys!).
            satisfied_spec_keys: list[tuple[str, str]] = []
            entries_for_sid = spec_hash_entries.get(sid)
            used_fallback = False
            if entries_for_sid:
                for sp_or_none, ch_set, sib_h8s, alias_from_h8s in entries_for_sid:
                    if sp_or_none is not None and (
                        sp_or_none in matched_specs_pass1
                        or _key_spec_already_forgotten(sp_or_none, existing_fgt_mkeys)
                        or _msg_key_h8(sp_or_none[0]) in matched_mkey_h8s_pass1
                    ):
                        continue
                    if alias_from_h8s and (alias_from_h8s & matched_mkey_h8s_pass1):
                        continue
                    for mr in s_msgs:
                        mid_i = int(mr["id"])
                        if mid_i in direct_hit_ids:
                            continue
                        if sib_h8s and _msg_key_h8(str(mr["msg_key"] or "")) in sib_h8s:
                            continue
                        if _text_matches_turn_hashes(str(mr["content"] or ""), hmac_key, set(ch_set)):
                            direct_hit_ids.add(mid_i)
                            used_fallback = True
                            rc_hit = str(mr["content"] or "")
                            h_hit = (
                                compute_content_hmac(hmac_key, rc_hit)
                                if hmac_key is not None
                                else truth.normalize_content_hash(rc_hit)
                            )
                            if sp_or_none is not None:
                                satisfied_spec_keys.append((sp_or_none[0], h_hit))
                            break
            elif sess_turn_hashes and not matched_specs_pass1:
                for ch_e in sorted(sess_turn_hashes):
                    for mr in s_msgs:
                        mid_i = int(mr["id"])
                        if mid_i in direct_hit_ids:
                            continue
                        if _text_matches_turn_hashes(str(mr["content"] or ""), hmac_key, {ch_e}):
                            direct_hit_ids.add(mid_i)
                            used_fallback = True
                            break

            hit_msgs = [mr for mr in s_msgs if int(mr["id"]) in direct_hit_ids]
            title_bad = bool(
                _text_hits_erased_phrase(title, hmac_key, sess_hmacs)
                or (
                    (used_fallback or (not matched_specs_pass1 and not existing_fgt_mkeys))
                    and _text_matches_turn_hashes(title, hmac_key, sess_turn_hashes)
                )
                or any(_title_reflects_turn(title, str(mr["content"] or "")) for mr in hit_msgs)
            )
            if not hit_msgs and not title_bad:
                continue
            purged_any = True
            hit_ids = {int(mr["id"]) for mr in hit_msgs}
            remaining = [mr for mr in s_msgs if int(mr["id"]) not in hit_ids]
            rem_hashes: set[str] = set()
            for rm in remaining:
                rc_r = str(rm["content"] or "")
                if rc_r and not truth.is_trivial_scalar_value(rc_r):
                    h_r = compute_content_hmac(hmac_key, rc_r) if hmac_key is not None else truth.normalize_content_hash(rc_r)
                    if h_r:
                        rem_hashes.add(h_r)
            for mr in hit_msgs:
                mk = str(mr["msg_key"] or "")
                ch_m = ""
                rc = str(mr["content"] or "")
                if rc and not truth.is_trivial_scalar_value(rc):
                    cand_h = compute_content_hmac(hmac_key, rc) if hmac_key is not None else truth.normalize_content_hash(rc)
                    ch_m = "_sibling_kept_" if (cand_h and cand_h in rem_hashes) else cand_h
                con.execute(
                    "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES (?, ?, ?, ?)",
                    (sid, mk, ch_m, now),
                )
            for spec_mk, sp_ch in satisfied_spec_keys:
                sp_store_ch = "_sibling_kept_" if (sp_ch and sp_ch in rem_hashes) else sp_ch
                con.execute(
                    "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES (?, ?, ?, ?)",
                    (sid, spec_mk, sp_store_ch, now),
                )
            if not remaining:
                con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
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
        if purged_any:
            mark_pending_physical_scrub_in_tx(con, "purged stale restored-archive forgotten turns")
        con.commit()
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    return purged_any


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
    fgt_sessions, _turns, _thashes, _key, _hg, _hs, _pending = _ledger_session_guards(instance_dir)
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


def _normalize_cwd_path(raw: str | None) -> Path | None:
    s = str(raw or "").strip()
    if not s or not _is_valid_workspace_uri_or_path(s):
        return None
    if s.lower().startswith("file:"):
        try:
            parsed = urlparse(s)
        except ValueError:
            return None
        s = unquote(parsed.path or "")
        if not s:
            return None
    try:
        return Path(s).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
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
        # Mirror durable session & partial-turn tombstones + keyed phrase HMACs from brain.sqlite3 (survives backup restore!)
        ledger_fgt, ledger_fgt_turns, ledger_fgt_turn_hashes, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(instance_dir, sessions_con=con)
        deferred_matching_sids = {
            str(pe.get("target_session_id") or "")
            for pe in pending_scrubs
            if str(pe.get("purge_mode") or "") == "matching"
            and str(pe.get("target_session_id") or "")
        }
        physical_scrub_ok = True
        physical_scrub_warning = ""
        purged_any = False
        now = utc_now()
        if ledger_fgt_turns:
            for tsid, tspecs in ledger_fgt_turns.items():
                for mk, h12 in tspecs:
                    if h12 is None:
                        con.execute(
                            "INSERT OR IGNORE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES (?, ?, '', ?)",
                            (tsid, mk, now),
                        )
            con.commit()
        if ledger_fgt:
            for fsid in ledger_fgt:
                if fsid in deferred_matching_sids:
                    # Preserve target session rows until pending matching forget retry can collect its canaries!
                    continue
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
            con.commit()
        if _purge_unpurged_session_turns_in_archive(
            con,
            ledger_fgt_turns=ledger_fgt_turns,
            ledger_fgt_turn_hashes=ledger_fgt_turn_hashes,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
            now=now,
            skip_sids=deferred_matching_sids,
            instance_dir=instance_dir,
        ):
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
        include_prefixes = tuple(
            p for p in (_normalize_cwd_path(x) for x in cfg.sessions.include_cwd_prefixes) if p is not None
        )
        exclude_prefixes = tuple(
            p for p in (_normalize_cwd_path(x) for x in cfg.sessions.exclude_cwd_prefixes) if p is not None
        )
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
            if desc.skip_reindex:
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
            kept = _dedupe_raw_messages(kept)

            safe_title = _safe_title(desc, kept)
            safe_cwd = "" if (desc.cwd == UNSAFE_CWD_SENTINEL or contains_secret(desc.cwd or "")) else (desc.cwd or "")
            safe_cwds = [
                UNSAFE_CWD_SENTINEL if (c == UNSAFE_CWD_SENTINEL or contains_secret(c)) else c
                for c in desc_cwds
            ]

            # Atomic re-check of tombstones inside BEGIN IMMEDIATE so an interleaved `forget` NEVER loses!
            con.execute("BEGIN IMMEDIATE")
            live_fgt, live_fgt_turns, live_fgt_turn_hashes, live_hmac_key, live_hmacs_g, live_hmacs_s, _live_pend = _ledger_session_guards(instance_dir, sessions_con=con)
            is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
            if not is_fgt and full_id in live_fgt:
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
                is_fgt = True
            if is_fgt:
                con.commit()
                continue

            fgt_msg_keys = {
                str(r[0])
                for r in con.execute("SELECT msg_key FROM forgotten_messages WHERE session_fk = ?", (full_id,)).fetchall()
            }
            live_turn_specs = live_fgt_turns.get(full_id, set())
            live_hmacs = _merge_session_hmacs(full_id, live_hmacs_g, live_hmacs_s)
            before_cnt = len(kept)
            kept = _filter_incoming_messages_against_tombstones(
                con,
                instance_dir=instance_dir,
                sid=full_id,
                msgs=kept,
                fgt_msg_keys=fgt_msg_keys,
                live_turn_specs=live_turn_specs,
                live_hmac_key=live_hmac_key,
                live_hmacs=live_hmacs,
            )
            had_guards = bool(len(kept) < before_cnt or fgt_msg_keys or live_turn_specs or live_fgt_turn_hashes.get(full_id) or live_hmacs)
            if had_guards:
                if (len(kept) < before_cnt or fgt_msg_keys or live_turn_specs or _text_hits_erased_phrase(safe_title, live_hmac_key, live_hmacs)) and kept:
                    fallback_t = next((single_line(m.content) for m in kept if m.role == "user"), single_line(kept[0].content))
                    safe_title = safe_title_line(fallback_t, fallback=f"{desc.harness} session")
                else:
                    safe_title = _safe_title(desc, kept)

            con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
            con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
            if not kept and had_guards:
                con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                con.commit()
                continue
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
) -> str:
    """Return a secret-free normalized message key (collision disambiguation runs order-independently in _dedupe_raw_messages)."""
    raw = str(raw_key).strip() if (raw_key is not None and not isinstance(raw_key, bool)) else ""
    if raw:
        if contains_secret(raw):
            return "k:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        if len(raw) > 128:
            return f"{raw[:111]}:{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"
        return raw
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
                "used_keys": set(),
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
            raw_sid = (row.get("session_id") or row.get("id") or fallback_sid) if is_session_line else (row.get("session_id") or fallback_sid)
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
                    ts = parse_timestamp(m.get("timestamp") or m.get("created_at") or m.get("date")) or st
                    raw_mkey = _pick_explicit_jsonl_key(m)
                    mkey = _sanitize_msg_key(
                        raw_mkey,
                        role=role,
                        content=content,
                        used_keys=bucket["used_keys"],
                    )
                    bucket["messages"].append((mkey, role, content, ts))
            else:
                role = str(row.get("role") or "").strip().lower()
                if role in DIALOGUE_ROLES:
                    content = _extract_import_text(row.get("content"))
                    if content:
                        ts = parse_timestamp(row.get("timestamp") or row.get("created_at") or row.get("date")) or st
                        raw_mkey = _pick_explicit_jsonl_key(row)
                        mkey = _sanitize_msg_key(
                            raw_mkey,
                            role=role,
                            content=content,
                            used_keys=bucket["used_keys"],
                        )
                        bucket["messages"].append((mkey, role, content, ts))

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
    source_tag = "import:redacted" if contains_secret(path_obj.name) else f"import:{path_obj.name}"

    con = _connect_rw(instance_dir)
    try:
        # Mirror durable session & partial-turn tombstones + keyed phrase HMACs from brain.sqlite3 first (fails closed if unreadable).
        ledger_fgt, ledger_fgt_turns, ledger_fgt_turn_hashes, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(instance_dir, sessions_con=con)
        deferred_matching_sids = {
            str(pe.get("target_session_id") or "")
            for pe in pending_scrubs
            if str(pe.get("purge_mode") or "") == "matching"
            and str(pe.get("target_session_id") or "")
        }
        physical_scrub_ok = True
        physical_scrub_warning = ""
        purged_any = False
        now = utc_now()
        if ledger_fgt_turns:
            for tsid, tspecs in ledger_fgt_turns.items():
                for mk, h12 in tspecs:
                    if h12 is None:
                        con.execute(
                            "INSERT OR IGNORE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES (?, ?, '', ?)",
                            (tsid, mk, now),
                        )
            con.commit()
        if ledger_fgt:
            for fsid in ledger_fgt:
                if fsid in deferred_matching_sids:
                    # Preserve target session rows until pending matching forget retry can collect its canaries!
                    continue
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
            con.commit()
        if _purge_unpurged_session_turns_in_archive(
            con,
            ledger_fgt_turns=ledger_fgt_turns,
            ledger_fgt_turn_hashes=ledger_fgt_turn_hashes,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
            now=now,
            skip_sids=deferred_matching_sids,
            instance_dir=instance_dir,
        ):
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

        existing: dict[str, tuple[str, int]] = {
            str(r["id"]): (str(r["fingerprint"]), int(r["adapter_version"]))
            for r in con.execute("SELECT id, fingerprint, adapter_version FROM sessions").fetchall()
        }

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
                eff_ts = ts if ts > 0.0 else (started_at + idx / 1000.0 if started_at > 0.0 else 0.0)
                if eff_ts > 0.0 and (not started_at or (ts > 0.0 and ts < started_at)):
                    started_at = eff_ts
                if eff_ts > updated_at:
                    updated_at = eff_ts
                kept.append(RawMessage(mkey, role, cleaned, eff_ts))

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
            if prev is not None and prev[0] == fp and prev[1] >= ADAPTER_VERSION:
                sessions_unchanged += 1
                continue

            con.execute("BEGIN IMMEDIATE")
            live_fgt, live_fgt_turns, live_fgt_turn_hashes, live_hmac_key, live_hmacs_g, live_hmacs_s, _live_pend = _ledger_session_guards(instance_dir, sessions_con=con)
            is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
            if not is_fgt and full_id in live_fgt:
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
                is_fgt = True
            if is_fgt:
                con.commit()
                skipped_forgotten += 1
                continue

            fgt_msg_keys = {
                str(r[0])
                for r in con.execute("SELECT msg_key FROM forgotten_messages WHERE session_fk = ?", (full_id,)).fetchall()
            }
            live_turn_specs = live_fgt_turns.get(full_id, set())
            live_hmacs = _merge_session_hmacs(full_id, live_hmacs_g, live_hmacs_s)
            before_cnt = len(kept)
            kept = _filter_incoming_messages_against_tombstones(
                con,
                instance_dir=instance_dir,
                sid=full_id,
                msgs=kept,
                fgt_msg_keys=fgt_msg_keys,
                live_turn_specs=live_turn_specs,
                live_hmac_key=live_hmac_key,
                live_hmacs=live_hmacs,
            )
            had_imp_guards = bool(len(kept) < before_cnt or fgt_msg_keys or live_turn_specs or live_fgt_turn_hashes.get(full_id) or live_hmacs)
            if had_imp_guards:
                if not kept:
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM messages WHERE session_fk = ?", (full_id,))
                    con.execute("DELETE FROM sessions WHERE id = ?", (full_id,))
                    con.commit()
                    skipped_forgotten += 1
                    continue
                if len(kept) < before_cnt or fgt_msg_keys or live_turn_specs or _text_hits_erased_phrase(safe_title, live_hmac_key, live_hmacs):
                    fallback_t = next((single_line(m.content) for m in kept if m.role == "user"), single_line(kept[0].content))
                    safe_title = safe_title_line(fallback_t, fallback=f"{harness} session")

            was_existing = full_id in existing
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
            if was_existing:
                sessions_updated += 1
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
    min_dense_score: float | None = None,
    max_timestamp: float | None = None,
    include_match_meta: bool = False,
) -> list[dict]:
    # B1: verify ledger tombstones & pending scrubs first (fails closed if brain.sqlite3 is inaccessible)
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir)
        return []
    suppressed, suppressed_turns, suppressed_turn_hashes, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(instance_dir, sessions_con=con)
    if pending_scrubs:
        con.close()
        return []
    clean_query = str(query or "").strip()
    if not clean_query:
        con.close()
        return []
    groups = wording.query_groups(clean_query, max_groups=16)
    if not groups:
        raw = [w for w in wording.words(clean_query) if len(w) >= 2][:16]
        groups = [((w,), ()) for w in raw]
    try:
        hook = _resolve_session_semantic_hook(instance_dir, semantic_hook)
    except Exception as exc:
        if type(exc).__name__ == "SemanticPluginError":
            hook = None
        else:
            con.close()
            raise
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
    _hidden_turn_cache: dict[str, list[str]] = {}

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
        t_str = str(raw_t or "")
        sess_hm = _merge_session_hmacs(sid_t, hmacs_global, hmacs_by_session)
        sess_th = suppressed_turn_hashes.get(sid_t, set())
        bad = bool(
            _text_hits_erased_phrase(t_str, hmac_key, sess_hm)
            or _text_matches_turn_hashes(t_str, hmac_key, sess_th)
        )
        if not bad and sid_t in suppressed_turns and t_str:
            if sid_t not in _hidden_turn_cache:
                tspecs = suppressed_turns[sid_t]
                if tspecs:
                    hrows = con.execute(
                        "SELECT msg_key, role, content FROM messages WHERE session_fk = ?",
                        (sid_t,),
                    ).fetchall()
                    _hidden_turn_cache[sid_t] = [
                        str(hr["content"] or "")
                        for hr in hrows
                        if _turn_matches_key_specs(str(hr["msg_key"] or ""), str(hr["role"] or ""), str(hr["content"] or ""), tspecs)
                    ]
                else:
                    _hidden_turn_cache[sid_t] = []
            if any(_title_reflects_turn(t_str, hc) for hc in _hidden_turn_cache[sid_t]):
                bad = True
        if not bad:
            return t_str
        return safe_title_line(single_line(fallback_c), fallback=f"{harness_t} session")

    try:
        if groups:
            passes: list[tuple[bool, bool]] = [(True, True), (True, False)]
            if len(groups) > 1:
                passes.append((False, False))
            # Fixed internal FTS5 candidate pool + deterministic recency tie-breaker for strict prefix invariance across limits.
            fetch_cap = 2000 if limit <= 200 else limit * 10
            for req_all, lit_only in passes:
                expr = _expr(req_all, literal_only=lit_only)
                if not expr:
                    continue
                try:
                    rows = con.execute(
                        """
                        SELECT mf.session_fk, mf.seq, mf.role, mf.content AS raw_content,
                               snippet(messages_fts, 3, '[', ']', '...', 28) AS text,
                               bm25(messages_fts) AS rank,
                               s.title, s.harness, s.updated_at,
                               (SELECT MAX(m2.timestamp) FROM messages m2 WHERE m2.session_fk = s.id) AS max_msg_ts,
                               msg.timestamp AS msg_ts, msg.msg_key AS msg_key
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
                for r in rows:
                    sid = str(r["session_fk"])
                    if sid in suppressed:
                        continue
                    mkey = str(r["msg_key"] or "")
                    raw_c = str(r["raw_content"] or "")
                    if _turn_matches_key_specs(mkey, str(r["role"] or ""), raw_c, suppressed_turns.get(sid, set())):
                        continue
                    sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
                    sess_th = suppressed_turn_hashes.get(sid, set())
                    if _text_matches_turn_hashes(raw_c, hmac_key, sess_th) or _text_hits_erased_phrase(raw_c, hmac_key, sess_hm):
                        continue
                    msg_ts = float(r["msg_ts"] or 0.0)
                    sess_ts = float(r["updated_at"] or 0.0)
                    max_m_ts = float(r["max_msg_ts"] or 0.0)
                    eff_ts = msg_ts if msg_ts > 0.0 else sess_ts
                    if max_timestamp is not None and eff_ts > 0.0 and eff_ts > max_timestamp:
                        continue
                    eff_title = _safe_search_title(
                        sid,
                        str(r["harness"] or "import"),
                        str(r["title"] or ""),
                        raw_c,
                        sess_updated_ts=max(sess_ts, max_m_ts),
                    )
                    combined = f"{eff_title} {raw_c}"
                    lit_groups = sum(1 for lit, _syns in groups if _match_terms_in(combined, lit))
                    syn_groups = sum(
                        1
                        for lit, syns in groups
                        if not _match_terms_in(combined, lit) and _match_terms_in(combined, syns)
                    )
                    matched_groups = lit_groups + syn_groups
                    bm25_pos = max(0.0, -float(r["rank"]))
                    score_key = (
                        1 if matched_groups >= len(groups) else 0,
                        matched_groups,
                        lit_groups,
                        bm25_pos,
                        eff_ts,
                    )
                    dt = _format_session_date(eff_ts)
                    entry = grouped.get(sid)
                    if entry is None:
                        entry = {
                            "id": f"{sid}#{r['seq']}",
                            "session_id": sid,
                            "harness": r["harness"],
                            "title": eff_title,
                            "date": dt,
                            "excerpts": [],
                            "_score_key": score_key,
                            "_matched_groups": matched_groups,
                            "_lit_groups": lit_groups,
                            "_total_groups": len(groups),
                            "_updated_ts": eff_ts,
                            "_seen_seq": set(),
                        }
                        grouped[sid] = entry
                    elif score_key > entry["_score_key"]:
                        entry["_score_key"] = score_key
                        entry["_matched_groups"] = max(entry["_matched_groups"], matched_groups)
                        entry["_lit_groups"] = max(entry["_lit_groups"], lit_groups)
                        entry["id"] = f"{sid}#{r['seq']}"
                        entry["date"] = dt
                        entry["_updated_ts"] = eff_ts
                    seq_num = int(r["seq"])
                    if seq_num not in entry["_seen_seq"] and len(entry["excerpts"]) < 3:
                        entry["_seen_seq"].add(seq_num)
                        ex_obj: dict = {"n": seq_num, "role": r["role"], "text": r["text"]}
                        if include_match_meta:
                            ex_obj["raw_content"] = raw_c
                            ex_obj["date"] = dt
                            ex_obj["timestamp"] = eff_ts
                        entry["excerpts"].append(ex_obj)

        # Optional opt-in dense ranking (e.g. 31 MB local potion-base-8M), strictly post-tombstones!
        if hook is not None:
            meta_rows = con.execute(
                """
                SELECT s.id, s.harness, s.title, s.updated_at, s.fingerprint,
                       (SELECT MAX(m2.timestamp) FROM messages m2 WHERE m2.session_fk = s.id) AS max_msg_ts
                FROM sessions s
                ORDER BY s.updated_at DESC
                """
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
                    SELECT m.id, m.session_fk, m.seq, m.msg_key, m.role, m.content, m.timestamp
                    FROM messages m
                    JOIN sessions s ON s.id = m.session_fk
                    ORDER BY s.updated_at DESC, m.seq ASC
                    LIMIT ?
                    """,
                    (_SESSION_DENSE_MAX_TURNS,),
                ).fetchall()
                items: list[tuple[str, str]] = []
                msg_lookup: dict[str, tuple[str, int, str, str, float]] = {}
                max_msg_id = 0
                for mr in msg_rows:
                    sid = str(mr["session_fk"])
                    if sid not in sess_meta:
                        continue
                    mkey = str(mr["msg_key"] or "")
                    content = str(mr["content"] or "")
                    if _turn_matches_key_specs(mkey, str(mr["role"] or ""), content, suppressed_turns.get(sid, set())):
                        continue
                    sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
                    sess_th = suppressed_turn_hashes.get(sid, set())
                    if _text_matches_turn_hashes(content, hmac_key, sess_th) or _text_hits_erased_phrase(content, hmac_key, sess_hm):
                        continue
                    msg_ts = float(mr["timestamp"] or 0.0)
                    sess_ts = float(sess_meta[sid]["updated_at"] or 0.0)
                    eff_ts = msg_ts if msg_ts > 0.0 else sess_ts
                    if max_timestamp is not None and eff_ts > 0.0 and eff_ts > max_timestamp:
                        continue
                    mid = int(mr["id"])
                    if mid > max_msg_id:
                        max_msg_id = mid
                    key = f"{sid}#{mr['seq']}"
                    items.append((key, content))
                    msg_lookup[key] = (sid, int(mr["seq"]), str(mr["role"]), content, eff_ts)

                if items:
                    vkey = f"sessions:{Path(instance_dir).expanduser().resolve()}"
                    ts_tag = f":{int(max_timestamp)}" if max_timestamp is not None else ""
                    rev_tag = f"{fp_hasher.hexdigest()[:20]}:{len(items)}:{max_msg_id}{ts_tag}"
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
                        if sid in suppressed or sid not in sess_meta:
                            continue
                        sr = sess_meta[sid]
                        dt = _format_session_date(eff_ts)
                        eff_dtitle = _safe_search_title(
                            sid,
                            str(sr["harness"] or "import"),
                            str(sr["title"] or ""),
                            content,
                            sess_updated_ts=max(float(sr["updated_at"] or 0.0), float(sr["max_msg_ts"] or 0.0)),
                        )
                        dentry = dense_grouped.get(sid)
                        if dentry is None:
                            dentry = {
                                "id": f"{sid}#{seq_num}",
                                "session_id": sid,
                                "harness": sr["harness"],
                                "title": eff_dtitle,
                                "date": dt,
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
                            dentry["date"] = dt
                            dentry["_updated_ts"] = eff_ts
                        if seq_num not in dentry["_seen_seq"] and len(dentry["excerpts"]) < 3:
                            dentry["_seen_seq"].add(seq_num)
                            ex_obj = {"n": seq_num, "role": role, "text": _make_dense_excerpt(content)}
                            if include_match_meta:
                                ex_obj["raw_content"] = content
                                ex_obj["date"] = dt
                                ex_obj["timestamp"] = eff_ts
                            dentry["excerpts"].append(ex_obj)
    finally:
        con.close()

    if not dense_grouped:
        ranked = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)[:limit]
        out_fts: list[dict] = []
        for item in ranked:
            clean = {k: v for k, v in item.items() if not k.startswith("_")}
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
        dense_tie = d_ent["_dense_sort"] if d_ent is not None else -1e9
        ts_tie = d_ent["_updated_ts"] if d_ent is not None else (f_ent["_updated_ts"] if f_ent is not None else 0.0)
        if include_match_meta:
            out_item["_matched_groups"] = int(f_ent.get("_matched_groups", 0)) if f_ent is not None else 0
            out_item["_lit_groups"] = int(f_ent.get("_lit_groups", 0)) if f_ent is not None else 0
            out_item["_total_groups"] = len(groups)
            out_item["_dense_score"] = d_ent["_dense_score"] if d_ent is not None else None
            out_item["_updated_ts"] = float(ts_tie)
        merged.append(((rrf, dense_tie, ts_tie), out_item))

    merged.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _, item in merged[:limit]]


def get_session(instance_dir: str | Path, session_id: str, *, max_messages: int = 100) -> dict:
    sid = session_id.split("#", 1)[0].strip()
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir)
        return {"entity": "session", "found": False, "item": None}
    try:
        fgt_sessions, fgt_turns, fgt_turn_hashes, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(instance_dir, sessions_con=con)
        if pending_scrubs or sid in fgt_sessions:
            return {"entity": "session", "found": False, "item": None}
        sess = con.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
        if sess is None:
            return {"entity": "session", "found": False, "item": None}
        msgs = con.execute(
            "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq LIMIT ?",
            (sid, max_messages),
        ).fetchall()
    finally:
        con.close()
    turn_specs = fgt_turns.get(sid, set())
    sess_th = fgt_turn_hashes.get(sid, set())
    sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
    visible_msgs = []
    hidden_msgs = []
    for m in msgs:
        mc = str(m["content"] or "")
        if (
            _turn_matches_key_specs(str(m["msg_key"] or ""), str(m["role"] or ""), mc, turn_specs)
            or _text_matches_turn_hashes(mc, hmac_key, sess_th)
            or _text_hits_erased_phrase(mc, hmac_key, sess_hm)
        ):
            hidden_msgs.append(mc)
        else:
            visible_msgs.append({"seq": m["seq"], "role": m["role"], "content": m["content"], "timestamp": m["timestamp"]})
    item_d = dict(sess)
    raw_title = str(item_d.get("title") or "")
    if (
        _text_hits_erased_phrase(raw_title, hmac_key, sess_hm)
        or _text_matches_turn_hashes(raw_title, hmac_key, sess_th)
        or any(_title_reflects_turn(raw_title, hc) for hc in hidden_msgs)
    ):
        harness = str(item_d.get("harness") or "import")
        if visible_msgs:
            fb_t = next((single_line(str(vm["content"] or "")) for vm in visible_msgs if str(vm["role"]) == "user"), single_line(str(visible_msgs[0]["content"] or "")))
            item_d["title"] = safe_title_line(fb_t, fallback=f"{harness} session")
        else:
            item_d["title"] = f"{harness} session"
    item_d["messages"] = visible_msgs
    return {
        "entity": "session",
        "found": True,
        "item": item_d,
    }


def forget_session(instance_dir: str | Path, session_id: str, *, timeout: float = 5.0) -> dict:
    """Remove a session, tombstone it, and physically rebuild FTS5 + VACUUM + checkpoint, reporting honestly if a reader blocks compaction."""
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
        con.execute("DELETE FROM messages_fts WHERE session_fk = ?", (sid,))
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


def resolve_session_turn_ref_with_content(instance_dir: str | Path, raw_ref: str) -> tuple[str, str | None]:
    """Resolve `harness:sid#seq` or `#key:<mk>` to a drift-proof ref plus the exact turn content (for pre-forget keyed HMAC)."""
    clean = str(raw_ref or "").strip()
    m = _SESSION_REF_RE.match(clean)
    if not m:
        return clean, None
    sid, suffix = m.group(1).strip(), m.group(2)
    if not suffix:
        return clean, None
    con = _connect_ro(instance_dir)
    if con is None:
        return clean, None
    try:
        row = None
        if suffix.startswith("key:"):
            mk_dec, _h12_dec = _parse_key_spec(suffix[4:])
            if mk_dec:
                row = con.execute(
                    "SELECT msg_key, role, content FROM messages WHERE session_fk = ? AND msg_key = ? LIMIT 1",
                    (sid, mk_dec),
                ).fetchone()
        else:
            try:
                seq_num = int(suffix)
            except ValueError:
                return clean, None
            row = con.execute(
                "SELECT msg_key, role, content FROM messages WHERE session_fk = ? AND seq = ?",
                (sid, seq_num),
            ).fetchone()
        if row and row["msg_key"]:
            mk = str(row["msg_key"]).strip()
            content = str(row["content"] or "")
            if mk and not contains_secret(mk):
                h12 = _turn_content_h12(str(row["role"] or ""), content)
                # Record short content-free hashes of any pre-existing normalized-identical sibling msg_keys
                # (uses truth.normalize_content_hash for exact case/whitespace parity with compute_content_hmac!).
                norm_target_h = truth.normalize_content_hash(content)
                sib_rows = con.execute(
                    "SELECT msg_key, content FROM messages WHERE session_fk = ? AND msg_key != ?",
                    (sid, mk),
                ).fetchall()
                sib_h8s = sorted({
                    _msg_key_h8(str(r[0]))
                    for r in sib_rows
                    if r[0] and truth.normalize_content_hash(str(r[1] or "")) == norm_target_h
                })
                sib_tag = f"|sib:{','.join(sib_h8s)}" if sib_h8s else ""
                return f"{sid}#key:{quote(mk, safe=':_-.')}@{h12}{sib_tag}", (content or None)
    except sqlite3.Error:
        pass
    finally:
        con.close()
    return clean, None


def resolve_session_turn_ref(instance_dir: str | Path, raw_ref: str) -> str:
    """Resolve a positional `harness:sid#seq` link to a drift-proof `harness:sid#key:<msg_key>` ref if present."""
    resolved, _content = resolve_session_turn_ref_with_content(instance_dir, raw_ref)
    return resolved


def _compile_canary_matchers(canary_values: list[str] | tuple[str, ...]) -> list[re.Pattern[str]]:
    """Compile whitespace-flexible, word-bounded matchers covering short non-trivial values without substring false hits."""
    patterns: list[re.Pattern[str]] = []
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
        use_bounds = len(parts) == 1 and len(collapsed) < 12
        prefix_b = r"(?<![A-Za-z0-9_])" if (use_bounds and collapsed[0].isascii() and collapsed[0].isalnum()) else ""
        suffix_b = r"(?![A-Za-z0-9_])" if (use_bounds and collapsed[-1].isascii() and collapsed[-1].isalnum()) else ""
        patterns.append(re.compile(f"(?i){prefix_b}{body_rx}{suffix_b}"))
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
    finally:
        con.close()
    return hits, matched_ids


def _title_reflects_turn(title: str, turn_content: str) -> bool:
    """True if a session title was clearly derived from or contains a significant span of the scrubbed turn."""
    t_norm = " ".join(str(title or "").strip().lower().split())
    c_norm = " ".join(str(turn_content or "").strip().lower().split())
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
    key_targets: dict[str, set[tuple[str, str | None]]] = {}
    key_ref_hmac_dedup: dict[str, dict[tuple[tuple[str, str | None], str], set[str]]] = {}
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
            parsed_spec, parsed_hmac, parsed_sibs, _parsed_from = _parse_key_spec_meta(raw_kspec)
            key_targets.setdefault(sid, set()).add(parsed_spec)
            if parsed_hmac:
                d_sid = key_ref_hmac_dedup.setdefault(sid, {})
                d_sid.setdefault((parsed_spec, parsed_hmac), set()).update(parsed_sibs)
        else:
            seq_targets.setdefault(sid, set()).add(int(suffix))

    key_ref_hmacs: dict[str, list[tuple[tuple[str, str | None], str, frozenset[str]]]] = {
        sid_k: [(sp_k, hm_k, frozenset(sb_k)) for (sp_k, hm_k), sb_k in d_map.items()]
        for sid_k, d_map in key_ref_hmac_dedup.items()
    }

    if not path.is_file():
        return {
            "sessions_scrubbed": 0,
            "turns_scrubbed": 0,
            "scrubbed_session_ids": [],
            "scrubbed_turn_ids": [],
            "purged_session_ids": [],
            "title_scrubbed_session_ids": [],
            "forgotten_turn_records": [],
            "renamed_turn_aliases": [],
            "clear_tombstone_hashes": [],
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
        and not key_targets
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
            "forgotten_turn_records": [],
            "renamed_turn_aliases": [],
            "clear_tombstone_hashes": [],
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
    forgotten_turn_records: list[tuple[str, str, str]] = []
    renamed_turn_aliases: list[tuple[str, str, str, str]] = []
    clear_tombstone_hashes: list[tuple[str, str]] = []
    legacy_positional_unverified = False
    unlinked_matches: list[str] = []
    scrubbed_texts: list[str] = []
    scrubbed_texts_by_session: list[tuple[str, str]] = []
    turns_scrubbed = 0
    phys_ok = True
    detail = "unchanged"
    remaining_messages = 0

    eff_hmac_key = hmac_key
    if eff_hmac_key is None:
        try:
            lcon_k = connect_ledger_ro(instance_dir)
            try:
                eff_hmac_key = read_vault_hmac_key(lcon_k)
            finally:
                lcon_k.close()
        except Exception:
            eff_hmac_key = None

    con = _connect_rw(instance_dir, timeout=timeout)
    try:
        con.execute("BEGIN IMMEDIATE")
        sess_rows = con.execute("SELECT id, harness, title FROM sessions").fetchall()
        msgs_by_sess: dict[str, list[sqlite3.Row]] = {}
        for mrow in con.execute("SELECT id, session_fk, seq, msg_key, role, content FROM messages ORDER BY seq ASC").fetchall():
            msgs_by_sess.setdefault(str(mrow["session_fk"]), []).append(mrow)

        for srow in sess_rows:
            sid = str(srow["id"])
            harness = str(srow["harness"] or "import")
            title = str(srow["title"] or "")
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
            s_keys = key_targets.get(sid, set())
            s_seqs = seq_targets.get(sid, set())
            s_ref_hmacs = key_ref_hmacs.get(sid, [])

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

            # Pre-compute exact direct msg_key hits BEFORE fallback so promoted duplicate turns (e.g. a,b where b->c)
            # never collapse onto the same directly matched message!
            direct_key_hit_ids: set[int] = {
                int(mr["id"])
                for mr in s_msgs
                if _turn_matches_key_specs(str(mr["msg_key"] or ""), str(mr["role"] or ""), str(mr["content"] or ""), s_keys)
            }
            fallback_hmac_hit_ids: set[int] = set()
            fallback_orig_spec_by_mid: dict[int, str] = {}
            if s_ref_hmacs and eff_hmac_key is not None:
                already_fgt_mkeys = {
                    str(r[0])
                    for r in con.execute(
                        "SELECT msg_key FROM forgotten_messages WHERE session_fk = ? AND content_sha256 != ''",
                        (sid,),
                    ).fetchall()
                }
                for ref_spec, ref_chash, ref_sib_h8s in s_ref_hmacs:
                    if _key_spec_already_forgotten(ref_spec, already_fgt_mkeys):
                        if any(
                            str(mr["content"] or "")
                            and not truth.is_trivial_scalar_value(str(mr["content"] or ""))
                            and compute_content_hmac(eff_hmac_key, str(mr["content"] or "")) == ref_chash
                            for mr in s_msgs
                        ):
                            clear_tombstone_hashes.append((sid, ref_chash))
                        continue
                    matched_direct = any(
                        _turn_matches_key_specs(str(mr["msg_key"] or ""), str(mr["role"] or ""), str(mr["content"] or ""), {ref_spec})
                        for mr in s_msgs
                    )
                    if matched_direct:
                        continue
                    for mr in s_msgs:
                        mid_i = int(mr["id"])
                        if mid_i in direct_key_hit_ids or mid_i in fallback_hmac_hit_ids:
                            continue
                        if ref_sib_h8s and _msg_key_h8(str(mr["msg_key"] or "")) in ref_sib_h8s:
                            # Pre-existing unpromoted sibling turn — NEVER treat as a rename of the deleted promoted turn!
                            continue
                        rc_i = str(mr["content"] or "")
                        if rc_i and not truth.is_trivial_scalar_value(rc_i) and compute_content_hmac(eff_hmac_key, rc_i) == ref_chash:
                            fallback_hmac_hit_ids.add(mid_i)
                            fallback_orig_spec_by_mid[mid_i] = ref_spec[0]
                            break

            hit_msgs: list[sqlite3.Row] = []
            matched_legacy_seqs: set[int] = set()
            for mr in s_msgs:
                raw_c = str(mr["content"] or "")
                in_canary = bool(
                    (matchers and any(rx.search(raw_c) for rx in matchers))
                    or (canary_tok_seqs and _text_matches_canary_tokens(raw_c, canary_tok_seqs))
                    or (has_target_hmacs and _text_hits_erased_phrase(raw_c, eff_hmac_key, target_hmacs or {}))
                )
                in_exact_key_link = (
                    int(mr["id"]) in direct_key_hit_ids
                    or (int(mr["id"]) in fallback_hmac_hit_ids)
                )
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
                    hit_msgs.append(mr)
                elif is_whole_link:
                    # A session-level link without turn ref purges ONLY turns matching THIS session's own linked canaries.
                    in_whole_canary = bool(
                        (sid_whole_matchers and any(rx.search(raw_c) for rx in sid_whole_matchers))
                        or (sid_whole_toks and _text_matches_canary_tokens(raw_c, sid_whole_toks))
                        or (has_sid_whole_hmacs and _text_hits_erased_phrase(raw_c, eff_hmac_key, sid_whole_hmacs or {}))
                    )
                    if in_whole_canary:
                        hit_msgs.append(mr)
                    elif in_canary:
                        if mode == "matching":
                            hit_msgs.append(mr)
                        else:
                            unlinked_matches.append(f"{sid}#{mr['seq']}")
                elif in_canary:
                    if mode == "matching":
                        hit_msgs.append(mr)
                    else:
                        unlinked_matches.append(f"{sid}#{mr['seq']}")
            if s_seqs - matched_legacy_seqs:
                # Missing or shifted pre-v1 bare #seq ref: never falsely verify!
                legacy_positional_unverified = True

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
            title_derived_hit = any(_title_reflects_turn(title, str(mr["content"] or "")) for mr in hit_msgs)
            title_token_hit = False
            if hit_msgs and title and not (title_canary_hit or title_derived_hit):
                t_toks = {w for w in wording.words(title) if len(w) >= 4 and w not in wording.ASKING}
                if t_toks:
                    hit_blob = " ".join(str(mr["content"] or "") for mr in hit_msgs).lower()
                    hit_ids_tmp = {int(mr["id"]) for mr in hit_msgs}
                    rem_blob = " ".join(str(mr["content"] or "") for mr in s_msgs if int(mr["id"]) not in hit_ids_tmp).lower()
                    title_token_hit = any(tok in hit_blob and tok not in rem_blob for tok in t_toks)
            should_scrub_title = (
                title_derived_hit
                or title_token_hit
                or title_whole_canary_hit
                or (title_canary_hit and (mode == "matching" or (bool(hit_msgs) and not is_whole_link)))
            )
            if title_canary_hit and not should_scrub_title and mode == "linked":
                unlinked_matches.append(sid)

            hit_ids = {int(mr["id"]) for mr in hit_msgs}
            rem_msgs = [mr for mr in s_msgs if int(mr["id"]) not in hit_ids]
            surviving_hashes: set[str] = set()
            for rm in rem_msgs:
                rc_r = str(rm["content"] or "")
                if rc_r and not truth.is_trivial_scalar_value(rc_r):
                    h_r = compute_content_hmac(eff_hmac_key, rc_r) if eff_hmac_key is not None else truth.normalize_content_hash(rc_r)
                    if h_r:
                        surviving_hashes.add(h_r)
            # Clear any pre-edit or removed-turn ref_chash matching a surviving identical sibling so it is never hidden or deleted!
            if surviving_hashes and s_ref_hmacs:
                for _sp_r, ref_ch_r, _sib_r in s_ref_hmacs:
                    if ref_ch_r in surviving_hashes:
                        clear_tombstone_hashes.append((sid, ref_ch_r))

            if not hit_msgs and not should_scrub_title:
                continue

            touched_sessions.add(sid)

            for mr in hit_msgs:
                raw_c = str(mr["content"] or "")
                mkey = str(mr["msg_key"] or "")
                scrubbed_turn_ids.append(f"{sid}#{mr['seq']}")
                if raw_c:
                    scrubbed_texts.append(raw_c)
                    scrubbed_texts_by_session.append((sid, raw_c))
                if truth.is_trivial_scalar_value(raw_c):
                    chash = ""
                elif eff_hmac_key is not None:
                    chash = compute_content_hmac(eff_hmac_key, raw_c)
                else:
                    chash = truth.normalize_content_hash(raw_c)
                # If an identical surviving sibling turn remains in THIS session, do NOT write content_sha256
                # so the surviving turn is never hidden from search or deleted on future imports!
                if chash and chash in surviving_hashes:
                    store_chash = ""
                    fm_chash = "_sibling_kept_"
                    clear_tombstone_hashes.append((sid, chash))
                else:
                    store_chash = chash
                    fm_chash = chash
                con.execute(
                    """
                    INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (sid, mkey, fm_chash, now),
                )
                orig_spec_mk = fallback_orig_spec_by_mid.get(int(mr["id"]))
                if orig_spec_mk and orig_spec_mk != mkey:
                    # Record the satisfied original promoted key in forgotten_messages too (prevents double-deletion on
                    # separate forgets or two queued locked forgets!) AND emit a renamed alias pair so restore stays 1-budget!
                    con.execute(
                        """
                        INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (sid, orig_spec_mk, fm_chash, now),
                    )
                    renamed_turn_aliases.append((sid, orig_spec_mk, mkey, store_chash))
                else:
                    forgotten_turn_records.append((sid, mkey, store_chash))
                turns_scrubbed += 1

            if not rem_msgs:
                # Remove the empty session row cleanly so 0 bytes remain on disk, WITHOUT adding sid to
                # forgotten_sessions — future unrelated turns in this conversation can still sync cleanly!
                title_scrubbed_session_ids.append(sid)
                if should_scrub_title and title:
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
                    if title:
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

        remaining_messages = int(con.execute("SELECT count(*) FROM messages").fetchone()[0])
        if touched_sessions:
            phys_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
        else:
            con.commit()
            if has_pending_physical_scrub(con) is not None:
                phys_ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
    finally:
        con.close()

    if touched_sessions:
        _invalidate_session_semantic_cache(instance_dir)
    return {
        "sessions_scrubbed": len(touched_sessions),
        "turns_scrubbed": turns_scrubbed,
        "scrubbed_session_ids": sorted(touched_sessions),
        "scrubbed_turn_ids": scrubbed_turn_ids,
        "purged_session_ids": sorted(purged_session_ids),
        "title_scrubbed_session_ids": sorted(set(title_scrubbed_session_ids)),
        "forgotten_turn_records": forgotten_turn_records,
        "renamed_turn_aliases": renamed_turn_aliases,
        "clear_tombstone_hashes": clear_tombstone_hashes,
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
                        if sfk:
                            hmacs_by_session.setdefault(sfk, {}).setdefault(tc, set()).add(hm)
                        else:
                            hmacs_global.setdefault(tc, set()).add(hm)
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
            if ch:
                for h_t in _split_tomb_hashes(ch):
                    if ttype == "session":
                        sid_t = raw_tid.split("#", 1)[0].strip() if "#" in raw_tid else raw_tid.strip()
                        if sid_t:
                            tomb_hashes_by_session.setdefault(sid_t, set()).add(h_t)
                    else:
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
                "tell", "me", "please", "about", "our", "my", "your", "their", "his", "her",
            })
            q_phrase_kept = [
                t for t in truth.phrase_tokens(query)
                if len(t) >= 2 and t not in _SLOT_Q_NOISE
            ]
            is_who_q = bool(re.match(r"^\s*who\b", query, re.IGNORECASE))
            q_bag_source = q_phrase_kept if q_phrase_kept else q_ordered_tokens
            bag_sources = [q_bag_source]
            if is_who_q and "name" not in q_bag_source:
                bag_sources.append([*q_bag_source, "name"])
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
                # Contiguous 2..6-token `.`/`_` slot reconstruction for pre-v1 (50e7ef3) slot_tombstone_hash tombstones!
                n_s = len(src_toks)
                for span_len in range(2, min(n_s, 6) + 1):
                    for st_i in range(0, n_s - span_len + 1):
                        span = src_toks[st_i : st_i + span_len]
                        for seps in _iter_product((".", "_"), repeat=span_len - 1):
                            if "." not in seps:
                                continue
                            joined = span[0] + "".join(sep + tok for sep, tok in zip(seps, span[1:]))
                            cand_slots.add(joined)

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
                    for k in range(n_toks):
                        if k == i or k == j:
                            continue
                        for ti, tj, tk in _iter_product(per_tok_forms[i], per_tok_forms[j], per_tok_forms[k]):
                            cand_slots.add(f"{ti}.{tj}.{tk}")
                            cand_slots.add(f"{ti}.{tj}_{tk}")
                            cand_slots.add(f"{ti}_{tj}.{tk}")
            quad_indices: set[tuple[int, int, int, int]] = set()
            for start_i in range(max(0, n_toks - 3)):
                quad_indices.add((start_i, start_i + 1, start_i + 2, start_i + 3))
            for b1 in range(max(0, n_toks - 1)):
                for b2 in range(b1 + 2, max(0, n_toks - 1)):
                    quad_indices.add((b1, b1 + 1, b2, b2 + 1))
                    quad_indices.add((b2, b2 + 1, b1, b1 + 1))
            for ia, ib, ic, id_ in quad_indices:
                for a, b, c, d in _iter_product(per_tok_forms[ia], per_tok_forms[ib], per_tok_forms[ic], per_tok_forms[id_]):
                    for s1 in (".", "_"):
                        for s2 in (".", "_"):
                            for s3 in (".", "_"):
                                if "." in (s1, s2, s3):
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

    cfg = load_config(instance_dir)
    cfg_scope = str(cfg.scope or "shared").strip().lower()
    # Strictly restrict explicit-recall session fallback to dedicated physical vaults ('personal' | 'work').
    # Shared 3-space ledgers have unscoped sessions.sqlite3 and MUST stay closed so work/personal chats never bleed into 'general'.
    if cfg_scope not in ("personal", "work"):
        return None
    if scope not in (cfg_scope, "both"):
        return None
    if space_filter is not None and space_filter != cfg_scope:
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

    # B1: verify ledger tombstones & pending scrubs BEFORE touching archive (fails closed on unreadable brain.sqlite3)
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir)
        return {"rows": [], "count": 0}
    try:
        suppressed, suppressed_turns, suppressed_turn_hashes, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(instance_dir, sessions_con=con)
        if pending_scrubs:
            raise RuntimeError(
                "sessions_query is blocked while forgotten session/turn scrub is pending "
                f"({len(pending_scrubs)} pending scrub(s)); retry `brill-brain forget` to complete"
            )
        if suppressed:
            pending = _unpurged_forgotten_sessions(instance_dir, con)
            if pending:
                raise RuntimeError(
                    "sessions_query is blocked while forgotten session purge is pending "
                    f"({len(pending)} session(s)); run `brill-brain sessions sync` or `brill-brain forget` to finish purging"
                )
        if suppressed_turns or suppressed_turn_hashes or hmacs_global or hmacs_by_session:
            for tsid, tspecs in suppressed_turns.items():
                if not tspecs:
                    continue
                for mr_t in con.execute(
                    "SELECT msg_key, role, content FROM messages WHERE session_fk = ?",
                    (tsid,),
                ).fetchall():
                    if _turn_matches_key_specs(str(mr_t["msg_key"] or ""), str(mr_t["role"] or ""), str(mr_t["content"] or ""), tspecs):
                        raise RuntimeError(
                            "sessions_query is blocked while forgotten turn purge is pending in restored archive; "
                            "run `brill-brain sessions sync` or re-import to finish purging"
                        )
            if suppressed_turn_hashes or hmacs_global or hmacs_by_session:
                for sr in con.execute("SELECT id, title FROM sessions").fetchall():
                    sid_s = str(sr["id"])
                    st = str(sr["title"] or "")
                    s_hm = _merge_session_hmacs(sid_s, hmacs_global, hmacs_by_session)
                    s_th = suppressed_turn_hashes.get(sid_s, set())
                    if _text_matches_turn_hashes(st, hmac_key, s_th) or _text_hits_erased_phrase(st, hmac_key, s_hm):
                        raise RuntimeError(
                            "sessions_query is blocked while forgotten turn title purge is pending in restored archive; "
                            "run `brill-brain sessions sync` or re-import to finish purging"
                        )
                for mr in con.execute("SELECT session_fk, content FROM messages").fetchall():
                    sid_m = str(mr["session_fk"])
                    mc = str(mr["content"] or "")
                    m_hm = _merge_session_hmacs(sid_m, hmacs_global, hmacs_by_session)
                    m_th = suppressed_turn_hashes.get(sid_m, set())
                    if _text_matches_turn_hashes(mc, hmac_key, m_th) or _text_hits_erased_phrase(mc, hmac_key, m_hm):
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
