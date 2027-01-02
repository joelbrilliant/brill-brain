"""SQLite storage lifecycle, safe connections, initialization, and backups."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import tomllib
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path

from brill_brain import BrillBrainError, SCHEMA_VERSION, __version__
from brill_brain.config import (
    BrainConfig,
    default_ledger_name,
    load_config,
    local_timezone,
    render_brain_toml,
    render_router_md,
    sanitize_name,
)
from brill_brain.migrations import MigrationError, migrate_instance, migrate_v1_to_v2, schema_version

DB_FILENAME = "brain.sqlite3"
SESSIONS_FILENAME = "sessions.sqlite3"
ADAPTER_FILENAME = "potion_adapter.npy"


class StoreError(BrillBrainError):
    """Raised on database initialization, migration, or integrity errors."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def db_path(instance_dir: str | Path) -> Path:
    return Path(instance_dir).expanduser().resolve() / DB_FILENAME


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def reject_vault_symlinks(instance_dir: str | Path, filename: str) -> Path:
    """Reject symlinked vault directories, SQLite files, or WAL/SHM sidecars before opening."""
    raw_dir = Path(instance_dir).expanduser()
    if raw_dir.is_symlink():
        raise StoreError(f"refusing symlinked vault directory: {raw_dir}")
    root = raw_dir.resolve()
    for suffix in ("", "-wal", "-shm"):
        cand = root / f"{filename}{suffix}"
        if cand.is_symlink():
            raise StoreError(f"refusing symlinked database file: {cand}")
    return root / filename


def invalidate_vault_caches(instance_dir: str | Path) -> bool:
    """Purge in-process semantic and gate IDF caches for a vault."""
    root = Path(instance_dir).expanduser().resolve()
    db_resolved = str(db_path(root))
    sem_mod = sys.modules.get("brill_brain.semantic")
    if sem_mod is not None and hasattr(sem_mod, "clear_semantic_cache"):
        sem_mod.clear_semantic_cache(f"sessions:{root}")
        sem_mod.clear_semantic_cache(db_resolved)
    gate_mod = sys.modules.get("brill_brain.gate")
    if gate_mod is not None and hasattr(gate_mod, "clear_idf_cache"):
        gate_mod.clear_idf_cache()
    return True


def remove_vault_adapter(
    instance_dir: str | Path,
    *,
    lock_ledger: bool = False,
    strict: bool = False,
    clear_caches: bool = True,
) -> tuple[bool, bool]:
    """Safely unlink `<vault>/potion_adapter.npy` (never following symlinks).

    Returns `(ok, removed)`: `ok=True` when no adapter remains on disk (or none existed),
    `removed=True` when an existing adapter file was unlinked.
    When `strict=True`, symlink violations raise `StoreError` and unlink `OSError` propagates.
    Callers that already hold a `brain.sqlite3` write lock (or run while `brain.sqlite3` may
    be locked) must pass `lock_ledger=False`.
    """
    raw_dir = Path(instance_dir).expanduser()
    if raw_dir.is_symlink():
        if strict:
            raise StoreError(f"refusing symlinked vault directory: {raw_dir}")
        return False, False
    root = raw_dir.resolve()
    ap = root / ADAPTER_FILENAME
    lcon: sqlite3.Connection | None = None
    removed = False
    try:
        if lock_ledger and db_path(root).is_file():
            lcon = connect_rw(root)
            lcon.execute("BEGIN IMMEDIATE")
        if ap.is_symlink():
            if strict:
                raise StoreError(f"refusing symlinked vault adapter: {ap}")
            return False, False
        if ap.is_file():
            ap.unlink()
            removed = True
        if clear_caches:
            invalidate_vault_caches(root)
        return True, removed
    except StoreError:
        if strict:
            raise
        return False, False
    except OSError:
        if strict:
            raise
        return False, False
    except sqlite3.Error:
        return False, False
    finally:
        if lcon is not None:
            try:
                if lcon.in_transaction:
                    lcon.rollback()
            except sqlite3.Error:
                pass
            lcon.close()


DEFAULT_SQLITE_TIMEOUT: float = 5.0


def connect_rw(instance_dir: str | Path, *, auto_migrate: bool = True) -> sqlite3.Connection:
    path = reject_vault_symlinks(instance_dir, DB_FILENAME)
    if not path.is_file():
        raise StoreError(f"brain database not found at {path}; run `brill-brain init` first")
    timeout = DEFAULT_SQLITE_TIMEOUT
    busy_ms = max(1, int(timeout * 1000))
    con = sqlite3.connect(str(path), timeout=timeout)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA secure_delete = ON")
    con.execute(f"PRAGMA busy_timeout = {busy_ms}")
    con.execute("PRAGMA journal_mode = WAL")
    ver = schema_version(con)
    if ver > SCHEMA_VERSION:
        con.close()
        raise StoreError(f"unsupported schema version {ver}; upgrade brill-brain")
    if ver == 1:
        if auto_migrate:
            con.close()
            try:
                migrate_instance(instance_dir, backup=True)
            except MigrationError as exc:
                raise StoreError(str(exc)) from exc
            con = sqlite3.connect(str(path), timeout=timeout)
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("PRAGMA secure_delete = ON")
            con.execute(f"PRAGMA busy_timeout = {busy_ms}")
            con.execute("PRAGMA journal_mode = WAL")
        else:
            con.close()
            raise StoreError("ledger is schema v1; run `brill-brain migrate` to upgrade to v2")
    return con


def ensure_maintenance_table(con: sqlite3.Connection) -> None:
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS maintenance_state (
            key        TEXT PRIMARY KEY,
            value      TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


def ensure_erased_phrase_tombstones_table(con: sqlite3.Connection) -> None:
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS erased_phrase_tombstones (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            space        TEXT NOT NULL DEFAULT 'general'
                         CHECK (space IN ('personal', 'work', 'general')),
            session_fk   TEXT NOT NULL DEFAULT '',
            token_count  INTEGER NOT NULL CHECK (token_count >= 1),
            phrase_hmac  TEXT NOT NULL,
            forgotten_at TEXT NOT NULL,
            UNIQUE (space, session_fk, token_count, phrase_hmac)
        )
        """
    )
    cols = {str(r[1]) for r in con.execute("PRAGMA table_info(erased_phrase_tombstones)").fetchall()}
    if "session_fk" not in cols:
        con.execute(
            """
            CREATE TABLE erased_phrase_tombstones_v2 (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                space        TEXT NOT NULL DEFAULT 'general'
                             CHECK (space IN ('personal', 'work', 'general')),
                session_fk   TEXT NOT NULL DEFAULT '',
                token_count  INTEGER NOT NULL CHECK (token_count >= 1),
                phrase_hmac  TEXT NOT NULL,
                forgotten_at TEXT NOT NULL,
                UNIQUE (space, session_fk, token_count, phrase_hmac)
            )
            """
        )
        con.execute(
            """
            INSERT OR IGNORE INTO erased_phrase_tombstones_v2 (space, session_fk, token_count, phrase_hmac, forgotten_at)
            SELECT space, '', token_count, phrase_hmac, forgotten_at FROM erased_phrase_tombstones
            """
        )
        con.execute("DROP TABLE erased_phrase_tombstones")
        con.execute("ALTER TABLE erased_phrase_tombstones_v2 RENAME TO erased_phrase_tombstones")


def _inspect_sibling_sessions_hmac_state(sess_path: Path) -> tuple[bytes | None, bool]:
    """Inspect sibling sessions.sqlite3 read-only for an existing vault_hmac_key or keyless keyed tombstones."""
    if sess_path.is_symlink():
        raise StoreError(f"refusing symlinked sessions database {sess_path}")
    if not sess_path.exists():
        return None, False
    if not sess_path.is_file():
        raise StoreError(f"invalid sessions database path {sess_path}")
    scon_k: sqlite3.Connection | None = None
    try:
        scon_k = sqlite3.connect(f"{sess_path.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
        scon_k.execute("PRAGMA query_only = ON")
        tables = {str(r[0]) for r in scon_k.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "maintenance_state" in tables:
            krow = scon_k.execute(
                "SELECT value FROM maintenance_state WHERE key = 'vault_hmac_key'"
            ).fetchone()
            if krow and krow[0]:
                try:
                    return bytes.fromhex(str(krow[0])), False
                except ValueError:
                    pass
        if "forgotten_messages" in tables:
            if scon_k.execute(
                "SELECT 1 FROM forgotten_messages WHERE substr(content_sha256, 1, 5) = 'hmac:' LIMIT 1"
            ).fetchone() is not None:
                return None, True
        if "reconciled_tombstones" in tables:
            rcols = {str(r[1]) for r in scon_k.execute("PRAGMA table_info(reconciled_tombstones)").fetchall()}
            if "hashes_json" in rcols and scon_k.execute(
                "SELECT 1 FROM reconciled_tombstones WHERE instr(hashes_json, 'hmac:') > 0 LIMIT 1"
            ).fetchone() is not None:
                return None, True
            if "title_hashes_json" in rcols and scon_k.execute(
                "SELECT 1 FROM reconciled_tombstones WHERE title_hashes_json != '[]' AND title_hashes_json != '' LIMIT 1"
            ).fetchone() is not None:
                return None, True
        return None, False
    except sqlite3.Error as exc:
        raise StoreError(f"cannot inspect sibling sessions.sqlite3 before generating vault_hmac_key: {exc}") from exc
    finally:
        if scon_k is not None:
            scon_k.close()


def _adopt_or_create_vault_hmac_key(
    con: sqlite3.Connection,
    *,
    allow_defer_if_keyless_archive: bool = False,
) -> bytes | None:
    """Return or create the per-vault 256-bit HMAC key, adopting any existing sibling sessions.sqlite3 key first."""
    ensure_maintenance_table(con)
    row = con.execute("SELECT value FROM maintenance_state WHERE key = 'vault_hmac_key'").fetchone()
    if row and row[0]:
        try:
            return bytes.fromhex(str(row[0]))
        except ValueError:
            pass

    db_file = ""
    try:
        for _seq, db_name, fname in con.execute("PRAGMA database_list").fetchall():
            if db_name == "main" and fname:
                db_file = str(fname)
                break
    except sqlite3.Error:
        db_file = ""

    if db_file and db_file != ":memory:":
        sess_path = Path(db_file).parent / SESSIONS_FILENAME
        if sess_path.is_symlink():
            raise StoreError(f"refusing symlinked sessions database {sess_path}")
        try:
            sess_key, sess_has_keyed_tombs = _inspect_sibling_sessions_hmac_state(sess_path)
        except StoreError:
            if allow_defer_if_keyless_archive:
                return None
            raise
        if sess_key is not None:
            con.execute(
                "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('vault_hmac_key', ?, ?)",
                (sess_key.hex(), utc_now()),
            )
            return sess_key
        if sess_has_keyed_tombs:
            if allow_defer_if_keyless_archive:
                return None
            raise StoreError(
                "sessions.sqlite3 contains keyed HMAC tombstones without a stored vault_hmac_key; "
                "refusing to generate a conflicting key"
            )

    key_bytes = secrets.token_bytes(32)
    con.execute(
        "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('vault_hmac_key', ?, ?)",
        (key_bytes.hex(), utc_now()),
    )
    return key_bytes


def get_or_create_vault_hmac_key(con: sqlite3.Connection) -> bytes:
    """Return the per-vault 256-bit HMAC key from maintenance_state (adopting sibling archive key or creating if absent)."""
    key_bytes = _adopt_or_create_vault_hmac_key(con, allow_defer_if_keyless_archive=False)
    assert key_bytes is not None
    return key_bytes


def read_vault_hmac_key(con: sqlite3.Connection) -> bytes | None:
    """Read-only lookup of the per-vault HMAC key, or None if not initialized yet."""
    try:
        row = con.execute("SELECT value FROM maintenance_state WHERE key = 'vault_hmac_key'").fetchone()
        if row and row[0]:
            return bytes.fromhex(str(row[0]))
    except (sqlite3.OperationalError, ValueError):
        pass
    return None


def compute_phrase_hmac(key_bytes: bytes, tokens: list[str] | tuple[str, ...]) -> str:
    joined = " ".join(tokens).encode("utf-8")
    return hmac.new(key_bytes, joined, hashlib.sha256).hexdigest()


def compute_substr_hmac(key_bytes: bytes, text_cf: str) -> str:
    """Compute a per-vault keyed HMAC for a >=12-char single-word substring (casefolded, zero plaintext)."""
    return hmac.new(key_bytes, b"sub:" + text_cf.encode("utf-8"), hashlib.sha256).hexdigest()


def compute_content_hmac(key_bytes: bytes, text: str) -> str:
    """Compute a per-vault keyed HMAC over normalized text (prevents unsalted rainbow-table brute-force)."""
    norm = " ".join(str(text or "").strip().lower().split())
    if not norm:
        return ""
    return "hmac:" + hmac.new(key_bytes, norm.encode("utf-8"), hashlib.sha256).hexdigest()


def make_tombstone_content_hash_in_tx(con: sqlite3.Connection, text: str) -> str:
    """Return a per-vault keyed content tombstone digest inside an active write transaction."""
    from brill_brain.truth import is_trivial_scalar_value

    s = str(text or "").strip()
    if not s or s == "[redacted]" or is_trivial_scalar_value(s):
        return ""
    key_bytes = get_or_create_vault_hmac_key(con)
    return compute_content_hmac(key_bytes, s)


_GENERIC_SLOT_LEAVES = frozenset({
    "name", "value", "id", "title", "status", "email", "phone", "owner", "lead",
})


def slot_token_macs_in_tx(con: sqlite3.Connection, slot: str | None) -> str | None:
    """Return a content-free per-vault keyed token-MAC set ('sm:<h16>,...') for O(N) arbitrary-length slot suppression."""
    from brill_brain.truth import is_single_valued_slot, normalize_slot_bag_token, normalize_slug

    clean = normalize_slug(slot)
    if not clean or not is_single_valued_slot(clean):
        return None
    parts = sorted({normalize_slot_bag_token(p) for p in re.split(r"[._-]+", clean) if len(p) >= 2})
    if len(parts) < 2:
        return None
    key_bytes = get_or_create_vault_hmac_key(con)
    macs = sorted({
        hmac.new(key_bytes, f"slottok:{p}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        for p in parts
    })
    return "sm:" + ",".join(macs)


def slot_stem_token_macs_in_tx(con: sqlite3.Connection, slot: str | None) -> str | None:
    """Return stem keyed token-MAC set when a multi-token slot ends in a generic leaf (e.g. .name) with >=3 stem tokens."""
    from brill_brain.truth import is_single_valued_slot, normalize_slot_bag_token, normalize_slug

    clean = normalize_slug(slot)
    if not clean or not is_single_valued_slot(clean) or "." not in clean:
        return None
    stem, leaf = clean.rsplit(".", 1)
    if leaf.lower() not in _GENERIC_SLOT_LEAVES and normalize_slot_bag_token(leaf) not in _GENERIC_SLOT_LEAVES:
        return None
    parts = sorted({normalize_slot_bag_token(p) for p in re.split(r"[._-]+", stem) if len(p) >= 2})
    if len(parts) < 3:
        return None
    key_bytes = get_or_create_vault_hmac_key(con)
    macs = sorted({
        hmac.new(key_bytes, f"slottok:{p}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        for p in parts
    })
    return "sm:" + ",".join(macs)


def tombstone_content_hashes_for_lookup(con: sqlite3.Connection, text: str) -> list[str]:
    """Return candidate content tombstone digests (per-vault keyed HMAC + legacy SHA-256) for lookup."""
    from brill_brain.truth import is_trivial_scalar_value, normalize_content_hash

    s = str(text or "").strip()
    if not s or s == "[redacted]" or is_trivial_scalar_value(s):
        return []
    out: list[str] = []
    key_bytes = read_vault_hmac_key(con)
    if key_bytes is not None:
        h_mac = compute_content_hmac(key_bytes, s)
        if h_mac:
            out.append(h_mac)
    legacy = normalize_content_hash(s)
    if legacy:
        out.append(legacy)
    return out


def record_erased_phrase_tombstones_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    values: list[str] | tuple[str, ...],
    now: str,
    include_plain_single_words: bool = False,
    session_fk: str = "",
) -> int:
    """Store keyed HMAC phrase tombstones for erased non-trivial values (blocks brute-force & sync resurrection).

    session_fk == "" applies vault-wide (explicit matching purge only); non-empty session_fk restricts
    suppression to that single linked session so unrelated chats are never hidden or deleted.
    """
    from brill_brain.truth import is_long_unbounded_identifier, is_trivial_scalar_value, phrase_tokens

    ensure_erased_phrase_tombstones_table(con)
    key_bytes = get_or_create_vault_hmac_key(con)
    clean_sfk = str(session_fk or "").strip()
    inserted = 0
    for raw in values:
        s = str(raw or "").strip()
        if not s or s == "[redacted]":
            continue
        if clean_sfk == "__feedback__":
            emac = compute_content_hmac(key_bytes, s)
            if emac:
                con.execute(
                    """
                    INSERT OR IGNORE INTO erased_phrase_tombstones (space, session_fk, token_count, phrase_hmac, forgotten_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (space, clean_sfk, 1, f"exact:{emac}", now),
                )
                inserted += 1
        if is_trivial_scalar_value(s):
            continue
        toks = phrase_tokens(s)
        if not toks:
            continue
        if len(toks) == 1:
            t0 = toks[0]
            if len(t0) < 2:
                continue
            has_digit = any(ch.isdigit() for ch in t0)
            if not has_digit and not include_plain_single_words:
                continue
        # Always hash the FULL token sequence (never split long phrases into partial 12-word OR-anchors!).
        mac = compute_phrase_hmac(key_bytes, toks)
        con.execute(
            """
            INSERT OR IGNORE INTO erased_phrase_tombstones (space, session_fk, token_count, phrase_hmac, forgotten_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (space, clean_sfk, len(toks), mac, now),
        )
        inserted += 1
        # Also persist unbounded substring HMAC for >=12-char single-word letter-led identifiers (e.g. BlueOrchidVault
        # inside BlueOrchidVaultArchive) under `sub:` so matching replay suppression matches direct matching parity!
        collapsed_cf = " ".join(s.split()).casefold()
        if include_plain_single_words and is_long_unbounded_identifier(collapsed_cf):
            smac = compute_substr_hmac(key_bytes, collapsed_cf)
            con.execute(
                """
                INSERT OR IGNORE INTO erased_phrase_tombstones (space, session_fk, token_count, phrase_hmac, forgotten_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (space, clean_sfk, len(collapsed_cf), f"sub:{smac}", now),
            )
            inserted += 1
    return inserted


def record_raw_phrase_hmacs_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    hmac_pairs: list[list[object]] | tuple[list[object], ...],
    now: str,
    session_fk: str = "",
) -> int:
    """Persist pre-computed keyed phrase HMAC pairs (zero plaintext) into erased_phrase_tombstones."""
    ensure_erased_phrase_tombstones_table(con)
    clean_sfk = str(session_fk or "").strip()
    inserted = 0
    for pair in hmac_pairs:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            continue
        try:
            tc = int(pair[0])
            mac = str(pair[1] or "")
        except (TypeError, ValueError):
            continue
        if tc >= 1 and mac:
            con.execute(
                """
                INSERT OR IGNORE INTO erased_phrase_tombstones (space, session_fk, token_count, phrase_hmac, forgotten_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (space, clean_sfk, tc, mac, now),
            )
            inserted += 1
        elif tc <= -12 and mac:
            con.execute(
                """
                INSERT OR IGNORE INTO erased_phrase_tombstones (space, session_fk, token_count, phrase_hmac, forgotten_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (space, clean_sfk, -tc, f"sub:{mac}", now),
            )
            inserted += 1
    return inserted


def make_unlinked_hint_key_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    target_id: str | None = None,
    topic: str | None = None,
) -> str:
    """Compute a collision-free, plaintext-free per-vault keyed HMAC hint key for follow-up matching."""
    key_bytes = get_or_create_vault_hmac_key(con)
    payload = json.dumps(
        [str(space or "").strip().lower(), str(target_id or "").strip(), str(topic or "").strip().lower()],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "hk:" + hmac.new(key_bytes, b"hint:" + payload.encode("utf-8"), hashlib.sha256).hexdigest()


def make_unlinked_hint_key_ro(
    con: sqlite3.Connection,
    *,
    space: str,
    target_id: str | None = None,
    topic: str | None = None,
) -> str | None:
    """Read-only lookup helper for an unlinked forget hint key (returns None if vault HMAC key not yet created)."""
    key_bytes = read_vault_hmac_key(con)
    if key_bytes is None:
        return None
    payload = json.dumps(
        [str(space or "").strip().lower(), str(target_id or "").strip(), str(topic or "").strip().lower()],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "hk:" + hmac.new(key_bytes, b"hint:" + payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _rekey_legacy_hint_name(con: sqlite3.Connection, raw_key: str) -> str:
    """Convert a pre-HMAC legacy hint key (e.g. 'personal:topic:foo' or 'personal:id:k') to its 'hk:' HMAC key."""
    if raw_key.startswith("hk:"):
        return raw_key
    parts = raw_key.split(":", 1)
    if len(parts) != 2:
        return make_unlinked_hint_key_in_tx(con, space="general", target_id=raw_key)
    sp, rest = parts[0], parts[1]
    if rest.startswith("id:"):
        after_id = rest[3:]
        if ":topic:" in after_id:
            tid, top = after_id.rsplit(":topic:", 1)
            return make_unlinked_hint_key_in_tx(con, space=sp, target_id=tid, topic=top)
        return make_unlinked_hint_key_in_tx(con, space=sp, target_id=after_id)
    if rest.startswith("topic:"):
        return make_unlinked_hint_key_in_tx(con, space=sp, topic=rest[6:])
    return make_unlinked_hint_key_in_tx(con, space=sp, target_id=rest)


def migrate_legacy_unlinked_hints_in_tx(con: sqlite3.Connection) -> bool:
    """Upgrade any pre-HMAC plaintext keys in maintenance_state['unlinked_forget_hints'] to 'hk:' HMAC keys."""
    try:
        row = con.execute("SELECT value FROM maintenance_state WHERE key = 'unlinked_forget_hints'").fetchone()
    except sqlite3.OperationalError:
        return False
    if not row or not row[0]:
        return False
    try:
        parsed = json.loads(str(row[0]))
    except ValueError:
        return False
    if not isinstance(parsed, dict):
        return False
    if all(str(k).startswith("hk:") for k in parsed):
        return False
    migrated: dict[str, list] = {}
    for k, v in parsed.items():
        ks = str(k)
        new_k = _rekey_legacy_hint_name(con, ks)
        if isinstance(v, list):
            if new_k in migrated:
                existing = {tuple(p) for p in migrated[new_k] if isinstance(p, (list, tuple)) and len(p) == 2}
                for p in v:
                    if isinstance(p, (list, tuple)) and len(p) == 2:
                        existing.add((int(p[0]), str(p[1])))
                migrated[new_k] = [[a, b] for a, b in sorted(existing)]
            else:
                migrated[new_k] = v
    con.execute(
        "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('unlinked_forget_hints', ?, ?)",
        (json.dumps(migrated, sort_keys=True), utc_now()),
    )
    return True


def save_unlinked_forget_hint(
    con: sqlite3.Connection,
    *,
    hint_key: str,
    canary_hmacs: list[list[object]] | tuple[list[object], ...],
) -> None:
    """Store keyed HMAC hint for a follow-up `matching` forget (never blocks reads, zero plaintext)."""
    clean_pairs = [
        [int(p[0]), str(p[1])]
        for p in canary_hmacs
        if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or "")
    ]
    if not hint_key or not clean_pairs:
        return
    con.execute("BEGIN IMMEDIATE")
    ensure_maintenance_table(con)
    migrated = migrate_legacy_unlinked_hints_in_tx(con)
    hints: dict[str, list] = {}
    row = con.execute("SELECT value FROM maintenance_state WHERE key = 'unlinked_forget_hints'").fetchone()
    if row and row[0]:
        try:
            parsed = json.loads(str(row[0]))
            if isinstance(parsed, dict):
                hints = parsed
        except ValueError:
            pass
    merged_pairs: set[tuple[int, str]] = {
        (int(p[0]), str(p[1]))
        for p in (hints.get(str(hint_key)) or ())
        if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or "")
    }
    for p in clean_pairs:
        merged_pairs.add((int(p[0]), str(p[1])))
    hints[str(hint_key)] = [[tc, mac] for tc, mac in sorted(merged_pairs)]
    con.execute(
        "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('unlinked_forget_hints', ?, ?)",
        (json.dumps(hints, sort_keys=True), utc_now()),
    )
    con.commit()
    try:
        if migrated:
            con.execute("VACUUM")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.OperationalError:
        pass


def get_unlinked_forget_hint(con: sqlite3.Connection, hint_key: str) -> list[list[object]]:
    """Read keyed HMAC hint for a follow-up `matching` forget (transparently matching pre-upgrade legacy keys too)."""
    try:
        row = con.execute("SELECT value FROM maintenance_state WHERE key = 'unlinked_forget_hints'").fetchone()
        if row and row[0]:
            parsed = json.loads(str(row[0]))
            if isinstance(parsed, dict):
                if str(hint_key) in parsed and isinstance(parsed[str(hint_key)], list):
                    return parsed[str(hint_key)]
                # Check if any legacy plaintext key re-hashes to hint_key
                key_bytes = read_vault_hmac_key(con)
                if key_bytes is not None:
                    for k, v in parsed.items():
                        ks = str(k)
                        if ks.startswith("hk:") or not isinstance(v, list):
                            continue
                        parts = ks.split(":", 1)
                        if len(parts) != 2:
                            continue
                        sp, rest = parts[0], parts[1]
                        if rest.startswith("id:"):
                            after_id = rest[3:]
                            if ":topic:" in after_id:
                                tid, top = after_id.rsplit(":topic:", 1)
                                cand = make_unlinked_hint_key_ro(con, space=sp, target_id=tid, topic=top)
                            else:
                                cand = make_unlinked_hint_key_ro(con, space=sp, target_id=after_id)
                        elif rest.startswith("topic:"):
                            cand = make_unlinked_hint_key_ro(con, space=sp, topic=rest[6:])
                        else:
                            cand = make_unlinked_hint_key_ro(con, space=sp, target_id=rest)
                        if cand == hint_key:
                            return v
    except (sqlite3.OperationalError, ValueError):
        pass
    return []


def clear_unlinked_forget_hint(con: sqlite3.Connection, hint_key: str) -> None:
    """Remove a consumed unlinked forget hint (also migrating any legacy plaintext keys)."""
    try:
        con.execute("BEGIN IMMEDIATE")
        ensure_maintenance_table(con)
        migrated = migrate_legacy_unlinked_hints_in_tx(con)
        row = con.execute("SELECT value FROM maintenance_state WHERE key = 'unlinked_forget_hints'").fetchone()
        if not row or not row[0]:
            con.commit()
            return
        parsed = json.loads(str(row[0]))
        if isinstance(parsed, dict) and str(hint_key) in parsed:
            parsed.pop(str(hint_key), None)
            if parsed:
                con.execute(
                    "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('unlinked_forget_hints', ?, ?)",
                    (json.dumps(parsed, sort_keys=True), utc_now()),
                )
            else:
                con.execute("DELETE FROM maintenance_state WHERE key = 'unlinked_forget_hints'")
        con.commit()
        try:
            if migrated:
                con.execute("VACUUM")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError:
            pass
    except (sqlite3.OperationalError, ValueError):
        if con.in_transaction:
            con.rollback()


def compute_canary_hmacs_in_tx(
    con: sqlite3.Connection,
    values: list[str] | tuple[str, ...],
) -> list[list[object]]:
    """Compute per-vault keyed HMAC windows for non-trivial erased values (zero plaintext stored)."""
    from brill_brain.truth import is_trivial_scalar_value, phrase_tokens

    key_bytes = get_or_create_vault_hmac_key(con)
    out: list[list[object]] = []
    seen: set[tuple[int, str]] = set()
    for raw in values:
        s = str(raw or "").strip()
        if not s or s == "[redacted]" or is_trivial_scalar_value(s):
            continue
        toks = phrase_tokens(s)
        if not toks:
            continue
        if len(toks) == 1 and len(toks[0]) < 2:
            continue
        # Always hash the FULL token sequence (never split long canaries into partial OR-anchors!).
        mac = compute_phrase_hmac(key_bytes, toks)
        pair = (len(toks), mac)
        if pair not in seen:
            seen.add(pair)
            out.append([len(toks), mac])
        # Match unlocked _compile_canary_matchers substring parity strictly for >=12-char alphanumeric identifiers
        # (never unbounded multi-word or numeric/currency substrings, preserving locked-retry parity!).
        from brill_brain.truth import is_long_unbounded_identifier

        parts = s.split()
        collapsed_cf = " ".join(parts).casefold()
        if is_long_unbounded_identifier(collapsed_cf):
            smac = compute_substr_hmac(key_bytes, collapsed_cf)
            spair = (-len(collapsed_cf), smac)
            if spair not in seen:
                seen.add(spair)
                out.append([-len(collapsed_cf), smac])
    return out


def list_pending_session_scrubs(con: sqlite3.Connection) -> list[dict]:
    """Return durable pending session scrub entries stored in brain.sqlite3 maintenance_state."""
    try:
        row = con.execute("SELECT value FROM maintenance_state WHERE key = 'pending_session_scrub'").fetchone()
        if not row or not row[0]:
            return []
        parsed = json.loads(str(row[0]))
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
    except (sqlite3.OperationalError, ValueError):
        pass
    return []


def add_pending_session_scrub_in_tx(
    con: sqlite3.Connection,
    *,
    linked_refs: list[str],
    purge_mode: str,
    needs_substring_scan: bool,
    canary_hmacs: list[list[object]] | tuple[list[object], ...] = (),
    target_session_id: str | None = None,
    hint_entries: dict[str, list[list[object]]] | None = None,
    whole_link_hmacs_by_sid: dict[str, list[list[object]]] | None = None,
    legacy_seq_hmacs_by_ref: dict[str, list[list[object]]] | None = None,
    digit_echo_hmacs_by_sid: dict[str, list[list[object]]] | None = None,
    has_unverifiable_trivial: bool = False,
) -> str:
    """Record durable content-free pending session scrub intent INSIDE the ledger forget transaction."""
    ensure_maintenance_table(con)
    gen = secrets.token_hex(12)
    items = list_pending_session_scrubs(con)
    clean_hints: dict[str, list[list[object]]] = {}
    for hk, pairs in (hint_entries or {}).items():
        if not hk:
            continue
        cp = [[int(p[0]), str(p[1])] for p in pairs if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or "")]
        if cp:
            clean_hints[str(hk)] = cp
    clean_whole_hmacs: dict[str, list[list[object]]] = {}
    if whole_link_hmacs_by_sid is not None:
        for wsid, wpairs in whole_link_hmacs_by_sid.items():
            if not wsid:
                continue
            # Preserve empty [] entries too so trivial whole-session links NEVER inherit another session's matchers!
            cpw = [[int(p[0]), str(p[1])] for p in (wpairs or ()) if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or "")]
            clean_whole_hmacs[str(wsid)] = cpw
    clean_legacy_seq_hmacs: dict[str, list[list[object]]] = {}
    if legacy_seq_hmacs_by_ref is not None:
        for lref, lpairs in legacy_seq_hmacs_by_ref.items():
            if not lref:
                continue
            cpl = [[int(p[0]), str(p[1])] for p in (lpairs or ()) if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or "")]
            clean_legacy_seq_hmacs[str(lref)] = cpl
    clean_digit_by_sid: dict[str, list[list[object]]] = {}
    for dsid, dpairs in (digit_echo_hmacs_by_sid or {}).items():
        if not dsid:
            continue
        cpd = [[int(p[0]), str(p[1])] for p in (dpairs or ()) if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) >= 1 and str(p[1] or "")]
        if cpd:
            clean_digit_by_sid[str(dsid)] = cpd
    entry: dict = {
        "gen": gen,
        "linked_refs": list(dict.fromkeys(linked_refs)),
        "purge_mode": str(purge_mode),
        "needs_substring_scan": bool(needs_substring_scan),
        "substring_scan_lost": False,
        "canary_hmacs": [[int(p[0]), str(p[1])] for p in canary_hmacs if isinstance(p, (list, tuple)) and len(p) == 2],
        "target_session_id": str(target_session_id or "").strip(),
        "created_at": utc_now(),
    }
    if has_unverifiable_trivial:
        entry["has_unverifiable_trivial"] = True
    if clean_hints:
        entry["hint_entries"] = clean_hints
    if clean_whole_hmacs:
        entry["whole_link_hmacs_by_sid"] = clean_whole_hmacs
    if clean_legacy_seq_hmacs:
        entry["legacy_seq_hmacs_by_ref"] = clean_legacy_seq_hmacs
    if clean_digit_by_sid:
        entry["digit_echo_hmacs_by_sid"] = clean_digit_by_sid
    items.append(entry)
    con.execute(
        "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_session_scrub', ?, ?)",
        (json.dumps(items, sort_keys=True), utc_now()),
    )
    return gen


def update_pending_session_scrub_hmacs_in_tx(
    con: sqlite3.Connection,
    *,
    gen: str,
    canary_hmacs: list[list[object]] | tuple[list[object], ...],
) -> None:
    """Merge additional keyed canary HMACs into an existing pending session scrub entry inside a tx."""
    if not gen or not canary_hmacs:
        return
    ensure_maintenance_table(con)
    items = list_pending_session_scrubs(con)
    changed = False
    for it in items:
        if str(it.get("gen") or "") != str(gen):
            continue
        existing_pairs = {
            (int(p[0]), str(p[1]))
            for p in (it.get("canary_hmacs") or ())
            if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or "")
        }
        for p in canary_hmacs:
            if isinstance(p, (list, tuple)) and len(p) == 2 and int(p[0]) != 0 and str(p[1] or ""):
                existing_pairs.add((int(p[0]), str(p[1])))
        it["canary_hmacs"] = [[k, v] for k, v in sorted(existing_pairs)]
        changed = True
    if changed:
        con.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_session_scrub', ?, ?)",
            (json.dumps(items, sort_keys=True), utc_now()),
        )


def update_pending_session_scrub(
    con: sqlite3.Connection,
    *,
    clear_gens: set[str] = frozenset(),
    mark_lost_gens: set[str] = frozenset(),
    clear_all_empty: bool = False,
) -> list[dict]:
    """Atomically clear completed pending session scrubs or mark failed substring scans lost."""
    con.execute("BEGIN IMMEDIATE")
    ensure_maintenance_table(con)
    items = list_pending_session_scrubs(con)
    if clear_all_empty:
        remaining: list[dict] = []
    else:
        remaining = []
        for entry in items:
            g = str(entry.get("gen") or "")
            if g in clear_gens:
                continue
            if g in mark_lost_gens:
                entry = {**entry, "substring_scan_lost": True}
            remaining.append(entry)
    if remaining:
        con.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_session_scrub', ?, ?)",
            (json.dumps(remaining, sort_keys=True), utc_now()),
        )
    else:
        con.execute("DELETE FROM maintenance_state WHERE key = 'pending_session_scrub'")
    con.commit()
    try:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.OperationalError:
        pass
    return remaining


def has_pending_physical_scrub(con: sqlite3.Connection) -> str | None:
    """Return pending physical-scrub reason if recorded in maintenance_state, else None."""
    try:
        row = con.execute(
            "SELECT value FROM maintenance_state WHERE key = 'pending_physical_scrub'"
        ).fetchone()
        if not row:
            return None
        raw = str(row[0])
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and isinstance(parsed.get("reason"), str):
                return parsed["reason"]
        except ValueError:
            pass
        return raw
    except sqlite3.OperationalError:
        return None


def _read_pending_scrub_gen(con: sqlite3.Connection) -> str | None:
    try:
        row = con.execute(
            "SELECT value FROM maintenance_state WHERE key = 'pending_physical_scrub'"
        ).fetchone()
        if not row:
            return None
        raw = str(row[0])
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and isinstance(parsed.get("gen"), str):
                return parsed["gen"]
        except ValueError:
            pass
        return raw
    except sqlite3.OperationalError:
        return None


def mark_pending_physical_scrub_in_tx(con: sqlite3.Connection, reason: str = "pending") -> str:
    """Record durable pending physical-scrub intent with a unique CAS generation INSIDE the caller's transaction (H1/H4)."""
    ensure_maintenance_table(con)
    gen = secrets.token_hex(12)
    payload = json.dumps({"gen": gen, "reason": reason}, sort_keys=True)
    con.execute(
        """
        INSERT OR REPLACE INTO maintenance_state (key, value, updated_at)
        VALUES ('pending_physical_scrub', ?, ?)
        """,
        (payload, utc_now()),
    )
    return gen


def set_pending_physical_scrub(con: sqlite3.Connection, reason: str, *, expected_gen: str | None = None) -> None:
    """Update pending_physical_scrub reason without overwriting a newer writer or resurrecting cleared state (M1/L1)."""
    ensure_maintenance_table(con)
    now = utc_now()
    if expected_gen is not None:
        payload = json.dumps({"gen": expected_gen, "reason": reason}, sort_keys=True)
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            """
            UPDATE maintenance_state
            SET value = ?, updated_at = ?
            WHERE key = 'pending_physical_scrub'
              AND (
                CASE WHEN json_valid(value) AND json_type(value) = 'object'
                     THEN json_extract(value, '$.gen') END = ?
                OR value = ?
              )
            """,
            (payload, now, expected_gen, expected_gen),
        )
        con.commit()
        return
    gen = secrets.token_hex(12)
    payload = json.dumps({"gen": gen, "reason": reason}, sort_keys=True)
    con.execute("BEGIN IMMEDIATE")
    con.execute(
        """
        INSERT OR REPLACE INTO maintenance_state (key, value, updated_at)
        VALUES ('pending_physical_scrub', ?, ?)
        """,
        (payload, now),
    )
    con.commit()


def clear_pending_physical_scrub_after_verified_scrub(con: sqlite3.Connection, expected_gen: str) -> bool:
    """CAS-clear pending_physical_scrub ONLY if its generation still matches the one that completed compaction (H1/M1)."""
    con.execute("BEGIN IMMEDIATE")
    ensure_maintenance_table(con)
    cur = con.execute(
        """
        DELETE FROM maintenance_state
        WHERE key = 'pending_physical_scrub'
          AND (
            CASE WHEN json_valid(value) AND json_type(value) = 'object'
                 THEN json_extract(value, '$.gen') END = ?
            OR value = ?
          )
        """,
        (expected_gen, expected_gen),
    )
    con.commit()
    cleared = cur.rowcount > 0
    if cleared:
        try:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError:
            pass
    return cleared


def complete_pending_physical_scrub(con: sqlite3.Connection, *, expected_gen: str | None = None) -> tuple[bool, str]:
    """Crash-safe, CAS-guarded physical cleanup: never erases a newer concurrent writer's pending scrub generation!"""
    target_gen = expected_gen if expected_gen is not None else _read_pending_scrub_gen(con)
    if target_gen is None:
        return True, "scrubbed"
    ok, detail = run_physical_vacuum_and_checkpoint(con)
    if ok:
        clear_pending_physical_scrub_after_verified_scrub(con, target_gen)
        return True, "scrubbed"
    set_pending_physical_scrub(con, detail, expected_gen=target_gen)
    return False, detail


def run_physical_vacuum_and_checkpoint(con: sqlite3.Connection) -> tuple[bool, str]:
    """Compact free pages (VACUUM) and truncate WAL, verifying zero uncheckpointed frames remain.

    H4: Checks both VACUUM success and `PRAGMA wal_checkpoint(TRUNCATE)` return tuple `(busy, log, checkpointed)`
    so concurrent read-only snapshots never silently report physical deletion complete.
    Uses a short busy_timeout (250 ms) during compaction so active readers don't stall CLI forget for 5 seconds.
    """
    prev_timeout = int(con.execute("PRAGMA busy_timeout").fetchone()[0])
    try:
        con.execute("PRAGMA busy_timeout = 250")
        con.execute("VACUUM")
        row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if row is None:
            return False, "WAL checkpoint returned no status"
        busy, log_frames, ckpt_frames = int(row[0]), int(row[1]), int(row[2])
        if busy != 0 or (log_frames > 0 and ckpt_frames < log_frames):
            return (
                False,
                f"WAL checkpoint incomplete while another reader holds a snapshot "
                f"(busy={busy}, log={log_frames}, checkpointed={ckpt_frames})",
            )
        return True, "scrubbed"
    except sqlite3.OperationalError as exc:
        return False, f"physical compaction deferred while another connection holds a snapshot ({exc})"
    finally:
        try:
            con.execute(f"PRAGMA busy_timeout = {prev_timeout}")
        except sqlite3.Error:
            pass


def connect_ro(instance_dir: str | Path, *, allow_v1: bool = False) -> sqlite3.Connection:
    path = reject_vault_symlinks(instance_dir, DB_FILENAME)
    if not path.is_file():
        raise StoreError(f"brain database not found at {path}; run `brill-brain init` first")
    uri = f"{path.resolve().as_uri()}?mode=ro"
    timeout = DEFAULT_SQLITE_TIMEOUT
    busy_ms = max(1, int(timeout * 1000))
    con = sqlite3.connect(uri, uri=True, timeout=timeout)
    con.row_factory = sqlite3.Row
    con.execute(f"PRAGMA busy_timeout = {busy_ms}")
    con.execute("PRAGMA query_only = ON")
    ver = schema_version(con)
    if ver > SCHEMA_VERSION:
        con.close()
        raise StoreError(f"unsupported schema version {ver}; upgrade brill-brain")
    if ver == 1 and not allow_v1:
        con.close()
        raise StoreError("ledger is schema v1; run `brill-brain migrate` or a write command to upgrade to v2")
    return con


def _load_schema_sql() -> str:
    return files("brill_brain").joinpath("schema.sql").read_text(encoding="utf-8")


def _toml_header(line: str) -> str | None:
    """Extract normalized TOML table header (ignoring trailing `# comments`), or None."""
    stripped = line.strip()
    if not stripped.startswith("["):
        return None
    # Strip trailing comment outside brackets
    in_sq = False
    in_dq = False
    for idx, ch in enumerate(stripped):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and (idx == 0 or stripped[idx - 1] != "\\"):
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            stripped = stripped[:idx].rstrip()
            break
    if stripped.startswith("[") and stripped.endswith("]"):
        return stripped
    return None


def set_sessions_record(instance_dir: str | Path, enabled: bool) -> None:
    """Persist [sessions] record = true/false cleanly inside an existing brain.toml, validating TOML before replacing."""
    toml_path = Path(instance_dir).expanduser().resolve() / "brain.toml"
    text = toml_path.read_text(encoding="utf-8")
    # Ensure existing file is valid TOML before mutating
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise StoreError(f"existing {toml_path} is not valid TOML: {exc}") from exc

    target_val = "true" if enabled else "false"
    lines = text.splitlines()
    in_sessions = False
    sessions_idx: int | None = None
    replaced = False
    out: list[str] = []
    for line in lines:
        hdr = _toml_header(line)
        if hdr is not None:
            in_sessions = hdr == "[sessions]"
            if in_sessions and sessions_idx is None:
                sessions_idx = len(out)
        elif in_sessions and re.match(r"^\s*record\s*=", line):
            out.append(f"record = {target_val}")
            replaced = True
            continue
        out.append(line)
    if not replaced:
        if sessions_idx is not None:
            out.insert(sessions_idx + 1, f"record = {target_val}")
        else:
            out.extend(["", "[sessions]", f"record = {target_val}"])

    rendered = "\n".join(out) + "\n"
    try:
        parsed = tomllib.loads(rendered)
    except tomllib.TOMLDecodeError as exc:
        raise StoreError(f"refusing to write invalid brain.toml: {exc}") from exc
    if not isinstance(parsed.get("sessions"), dict) or parsed["sessions"].get("record") is not enabled:
        raise StoreError("refusing to write brain.toml: rendered [sessions].record did not validate")

    tmp = toml_path.with_name(f".{toml_path.name}.{os.getpid()}.tmp")
    tmp.write_text(rendered, encoding="utf-8")
    os.replace(tmp, toml_path)
    _chmod_private(toml_path)


def check_writable(instance_dir: str | Path) -> tuple[bool, str]:
    """Verify SQLite ledger and directory accept a real write transaction cleanly without persisting any change."""
    path = db_path(instance_dir)
    if not path.is_file():
        return False, f"database file missing: {path}"
    if not os.access(path, os.W_OK):
        return False, f"database file is read-only: {path}"
    if not os.access(path.parent, os.W_OK):
        return False, f"instance directory is read-only: {path.parent}"
    try:
        con = connect_rw(instance_dir)
    except Exception as exc:
        return False, str(exc)
    try:
        con.execute("BEGIN IMMEDIATE")
        # Force an actual B-tree/WAL write attempt, then immediately roll back so zero rows change.
        con.execute("PRAGMA user_version = " + str(int(con.execute("PRAGMA user_version").fetchone()[0])))
        con.rollback()
        return True, "writable"
    except sqlite3.Error as exc:
        if con.in_transaction:
            con.rollback()
        return False, str(exc)
    finally:
        con.close()


def init_instance(
    instance_dir: str | Path,
    *,
    name: str | None = None,
    principal: str = "",
    timezone_name: str | None = None,
    record_sessions: bool | None = None,
    antigravity_profiles: dict[str, str] | None = None,
    scope: str = "shared",
    exist_ok: bool = False,
) -> dict:
    """Create (or update opt-in flags on) a brill-brain v2 instance with schema, starter projects, brain.toml, ROUTER.md, and OVERVIEW.md."""
    raw_root = Path(instance_dir).expanduser()
    reject_vault_symlinks(raw_root, DB_FILENAME)
    for cfg_name in ("brain.toml", "ROUTER.md", "OVERVIEW.md"):
        if (raw_root / cfg_name).is_symlink():
            raise StoreError(f"refusing symlinked vault file: {raw_root / cfg_name}")
    root = raw_root.resolve()
    brain_name = sanitize_name(name or root.name or default_ledger_name(principal))
    tz = (timezone_name or local_timezone()).strip() or "UTC"

    root.mkdir(parents=True, exist_ok=True)
    db = reject_vault_symlinks(root, DB_FILENAME)
    toml_path = root / "brain.toml"
    router_path = root / "ROUTER.md"

    already = db.is_file() and toml_path.is_file()
    if already and not exist_ok:
        raise StoreError(f"brain already exists at {root}")

    if not toml_path.is_file():
        toml_path.write_text(
            render_brain_toml(
                name=brain_name,
                principal=principal.strip(),
                timezone=tz,
                record_sessions=bool(record_sessions) if record_sessions is not None else False,
                antigravity_profiles=antigravity_profiles,
                scope=scope,
            ),
            encoding="utf-8",
        )
        _chmod_private(toml_path)
    elif record_sessions is True:
        # Persist explicit opt-in when re-running setup --import-sessions on an existing brain.
        cfg_before = load_config(root)
        if not cfg_before.sessions.record:
            set_sessions_record(root, True)

    cfg = load_config(root)
    if not router_path.is_file():
        router_path.write_text(render_router_md(cfg.name, root), encoding="utf-8")

    con = sqlite3.connect(str(db), timeout=5.0)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA journal_mode = WAL")
        ver = schema_version(con)
        if ver == 0:
            con.executescript(_load_schema_sql())
        elif ver == 1:
            try:
                migrate_v1_to_v2(con)
            except MigrationError as exc:
                raise StoreError(str(exc)) from exc
        elif ver > SCHEMA_VERSION:
            raise StoreError(f"unsupported schema version {ver}; upgrade brill-brain")

        now = utc_now()
        if cfg.scope == "personal":
            starter_projects = (
                ("personal", "Personal", "Personal preferences, life admin and working style.", "personal"),
                ("general", "General", "General notes, projects, actions and facts in this vault.", "personal"),
            )
        elif cfg.scope == "work":
            starter_projects = (
                ("work", "Work", "Work projects, colleagues, systems and employer context.", "work"),
                ("general", "General", "General notes, projects, actions and facts in this vault.", "work"),
            )
        else:
            starter_projects = (
                ("personal", "Personal", "Personal preferences, life admin and working style.", "personal"),
                ("work", "Work", "Work projects, colleagues, systems and employer context.", "work"),
                ("general", "General", "Shared notes, actions and facts across spaces.", "general"),
            )
        for pid, title, desc, proj_space in starter_projects:
            eff_space = cfg.scope if cfg.scope in ("personal", "work") else proj_space
            con.execute(
                """
                INSERT OR IGNORE INTO projects (id, title, parent_id, status, description, created_at, updated_at, space)
                VALUES (?, ?, NULL, 'active', ?, ?, ?, ?)
                """,
                (pid, title, desc, now, now, eff_space),
            )
            con.execute(
                "DELETE FROM search_fts WHERE entity = 'project' AND ref_id = ?",
                (pid,),
            )
            con.execute(
                """
                INSERT INTO search_fts (entity, ref_id, space, project_id, kind, title, body)
                VALUES ('project', ?, ?, ?, 'project', ?, ?)
                """,
                (pid, eff_space, pid, title, desc),
            )
        if read_vault_hmac_key(con) is None:
            _adopt_or_create_vault_hmac_key(con, allow_defer_if_keyless_archive=True)
        con.commit()
    finally:
        con.close()
    _chmod_private(db)

    try:
        from brill_brain.human_md import write_overview_md

        write_overview_md(root)
    except Exception:
        pass

    return {
        "status": "existing" if already else "created",
        "name": cfg.name,
        "scope": cfg.scope,
        "instance": str(root),
        "principal": cfg.principal,
        "timezone": cfg.timezone,
        "schema_version": SCHEMA_VERSION,
        "version": __version__,
        "record_sessions": cfg.sessions.record,
    }


def verify_integrity(instance_dir: str | Path) -> dict:
    """Verify SQLite integrity, schema version, config readability, and write log chain."""
    root = Path(instance_dir).expanduser().resolve()
    cfg: BrainConfig = load_config(root)
    con = connect_ro(root, allow_v1=True)
    try:
        check = con.execute("PRAGMA integrity_check").fetchone()[0]
        schema_ver = int(con.execute("PRAGMA user_version").fetchone()[0])
        counts = {
            "projects": int(con.execute("SELECT count(*) FROM projects").fetchone()[0]),
            "facts": int(con.execute("SELECT count(*) FROM facts WHERE status = 'current'").fetchone()[0]),
            "records": int(con.execute("SELECT count(*) FROM records WHERE status != 'forgotten'").fetchone()[0]),
            "sources": int(con.execute("SELECT count(*) FROM sources WHERE redacted_at IS NULL").fetchone()[0]),
            "write_log": int(con.execute("SELECT count(*) FROM write_log").fetchone()[0]),
        }
        if schema_ver >= 2:
            counts["inbox"] = int(con.execute("SELECT count(*) FROM records WHERE status = 'inbox'").fetchone()[0])
            counts["disputed"] = int(con.execute("SELECT count(*) FROM records WHERE status = 'disputed'").fetchone()[0])
            counts["tombstones"] = int(con.execute("SELECT count(*) FROM content_tombstones").fetchone()[0])
        fts_ok = True
        try:
            con.execute("SELECT count(*) FROM search_fts").fetchone()
        except sqlite3.Error:
            fts_ok = False
        pending_scrub = has_pending_physical_scrub(con)
    finally:
        con.close()
    return {
        "ok": check == "ok" and schema_ver == SCHEMA_VERSION and fts_ok,
        "integrity_check": check,
        "schema_version": schema_ver,
        "needs_migration": schema_ver == 1,
        "fts_ok": fts_ok,
        "name": cfg.name,
        "scope": cfg.scope,
        "counts": counts,
        "pending_physical_scrub": pending_scrub,
    }


def backup_instance(
    instance_dir: str | Path,
    out_dir: str | Path,
    *,
    label: str = "backup",
    include_sessions: bool = True,
) -> dict:
    """Create a consistent SQLite backup archive containing brain.sqlite3, sessions.sqlite3 (when present), brain.toml, ROUTER.md, and manifest.json."""
    root = Path(instance_dir).expanduser().resolve()
    cfg = load_config(root)
    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    clean_label = sanitize_name(label)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    with tempfile.TemporaryDirectory(prefix="brill-brain-backup-") as td:
        stage = Path(td)
        snap_db = stage / DB_FILENAME
        src = connect_ro(root)
        dst = sqlite3.connect(str(snap_db))
        try:
            src.backup(dst)
            seq_row = src.execute("SELECT coalesce(max(seq), 0) FROM write_log").fetchone()
            last_seq = int(seq_row[0]) if seq_row else 0
        finally:
            dst.close()
            src.close()

        includes_sessions = False
        snap_sess = stage / "sessions.sqlite3"
        sess_path = root / "sessions.sqlite3"
        if include_sessions and sess_path.is_file() and not sess_path.is_symlink():
            reject_vault_symlinks(root, "sessions.sqlite3")
            s_src = sqlite3.connect(f"{sess_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
            s_dst = sqlite3.connect(str(snap_sess))
            try:
                s_src.backup(s_dst)
                includes_sessions = True
            finally:
                s_dst.close()
                s_src.close()

        manifest = {
            "format": "brill-brain.backup.v2" if includes_sessions else "brill-brain.backup.v1",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "name": cfg.name,
            "created_at": utc_now(),
            "last_write_seq": last_seq,
            "includes_sessions": includes_sessions,
            "adapter_excluded_derived_cache": True,
        }
        manifest_path = stage / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        import tarfile

        bundle_path = out / f"{cfg.name}-{stamp}-seq{last_seq}-{clean_label}.tar.gz"
        with tarfile.open(bundle_path, "w:gz") as tar:
            tar.add(snap_db, arcname=DB_FILENAME)
            if includes_sessions:
                tar.add(snap_sess, arcname="sessions.sqlite3")
            tar.add(root / "brain.toml", arcname="brain.toml")
            if (root / "ROUTER.md").is_file():
                tar.add(root / "ROUTER.md", arcname="ROUTER.md")
            tar.add(manifest_path, arcname="manifest.json")
        _chmod_private(bundle_path)

    digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    return {
        "status": "backed_up",
        "bundle": str(bundle_path),
        "bytes": bundle_path.stat().st_size,
        "sha256": digest,
        "last_write_seq": last_seq,
        "includes_sessions": includes_sessions,
    }
