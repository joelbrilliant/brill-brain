"""Native sourced, audited, idempotent write operations and v2 truth reconciliation for brill-brain.

Every mutation passes through one BEGIN IMMEDIATE transaction, creates or cites a real source,
maintains 7-column space-isolated FTS5 cleanly, uses opaque record IDs when auto-generated,
persists content-free tombstones and irreversible supersessions, preserves CAS physical scrub,
and refreshes OVERVIEW.md.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import re
import secrets
import sqlite3
import sys
import unicodedata
from pathlib import Path

from urllib.parse import quote

from brill_brain.config import FACT_KEY_RE, BrainConfig, load_config, sanitize_name
from brill_brain.store import (
    add_pending_session_scrub_in_tx,
    clear_unlinked_forget_hint,
    complete_pending_physical_scrub,
    compute_canary_hmacs_in_tx,
    connect_ro,
    connect_rw,
    db_path,
    get_or_create_vault_hmac_key,
    get_unlinked_forget_hint,
    has_pending_physical_scrub,
    list_pending_session_scrubs,
    make_tombstone_content_hash_in_tx,
    make_unlinked_hint_key_in_tx,
    make_unlinked_hint_key_ro,
    mark_pending_physical_scrub_in_tx,
    migrate_legacy_unlinked_hints_in_tx,
    read_vault_hmac_key,
    record_erased_phrase_tombstones_in_tx,
    record_raw_phrase_hmacs_in_tx,
    save_unlinked_forget_hint,
    slot_stem_token_macs_in_tx,
    slot_token_macs_in_tx,
    tombstone_content_hashes_for_lookup,
    update_pending_session_scrub,
    update_pending_session_scrub_hmacs_in_tx,
    utc_now,
)
from brill_brain.truth import (
    LIVE_RECORD_STATUSES,
    MAX_STANDING_PER_VAULT,
    POLICY_KINDS,
    STORABLE_RECORD_KINDS,
    TRIVIAL_SCALAR_HASHES,
    VALID_CONFLICT_RESOLUTIONS,
    VALID_SOURCE_TYPES,
    VALID_SPACES,
    ConflictResolution,
    MemoryEvent,
    Space,
    TruthRecord,
    TruthValidationError,
    contains_secret,
    fact_slot_tombstone_hash,
    is_single_valued_slot,
    is_trivial_scalar_value,
    normalize_content_hash,
    normalize_iso_utc,
    normalize_slug,
    parse_iso_utc,
    row_to_truth_record,
    sanitize_reason_code,
    slot_bag_tombstone_hash,
    slot_tombstone_hash,
    validate_record_id,
    validate_standing_triggers,
)

REDACTED_MARKER = "[redacted]"
VALID_RECORD_KINDS = ("note", "preference", "decision", "checkpoint", "action")
WRITABLE_RECORD_STATUSES = ("active", "open", "waiting", "done", "parked")
VALID_RECORD_STATUSES = (*WRITABLE_RECORD_STATUSES, "forgotten")
RECORD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


class LedgerError(Exception):
    """Raised on validation, policy, conflict, or not-found errors."""


def _validate_record_id(raw_id: str) -> str:
    try:
        return validate_record_id(str(raw_id or "").strip(), allow_checkpoint_prefix=False)
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc


def _validate_writable_status(status: str) -> str:
    if status == "forgotten":
        raise LedgerError("status 'forgotten' is reserved for `brill-brain forget` so redaction and audit logs run")
    if status not in WRITABLE_RECORD_STATUSES:
        raise LedgerError(f"invalid status {status!r}; choose from {', '.join(WRITABLE_RECORD_STATUSES)}")
    return status


def _validate_fact_status(status: str | None) -> None:
    if status is None:
        return
    if status == "forgotten":
        raise LedgerError("status 'forgotten' is reserved for `brill-brain forget` so redaction and audit logs run")
    if status != "current":
        raise LedgerError(f"invalid fact status {status!r}; facts only support 'current' (use `brill-brain forget` to redact)")


def _sha256_json(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _one_line(text: str, max_len: int = 96) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= max_len else s[: max_len - 3].rstrip() + "..."


def _opaque_record_id(kind: str) -> str:
    """Opaque record ID containing zero user content so redactions never leak title substrings."""
    return f"rec-{kind[:4]}-{secrets.token_hex(6)}"


def _unique_change_id(agent: str, prefix: str) -> str:
    return f"{sanitize_name(agent)}-{prefix}-{secrets.token_hex(8)}"


def _unique_source_id() -> str:
    return f"src-{secrets.token_hex(7)}"


def _refresh_overview(instance_dir: str | Path) -> None:
    _refresh_overview_checked(instance_dir)


def _refresh_overview_checked(instance_dir: str | Path) -> bool:
    try:
        from brill_brain.human_md import write_overview_md

        write_overview_md(instance_dir)
        return True
    except Exception:
        return False


_EXTERNAL_ERASURE_LIMITATIONS: tuple[str, ...] = (
    "External agent harness transcripts (Claude Code, Codex, Grok, Hermes, Antigravity) outside brill-brain are not modified.",
    "Sibling vaults (such as the other personal/work vault in a multi-vault workspace) and shared-vault unscoped session archives are outside single-vault erasure scope.",
    "Prior manual backups, snapshots, exported Markdown files, and OS/SSD-level storage remanence are outside live vault scope.",
    "Tombstones retain key names and target IDs (plus per-vault keyed HMACs) to block replay; do not store secrets or sensitive labels inside key names.",
    "Unlinked paraphrases in chat history with no matching source link or erased text cannot be proven erased by text matching.",
)
_LIVE_VAULT_SCAN_FILES: tuple[str, ...] = (
    "brain.sqlite3",
    "brain.sqlite3-wal",
    "brain.sqlite3-shm",
    "sessions.sqlite3",
    "sessions.sqlite3-wal",
    "sessions.sqlite3-shm",
    "potion_adapter.npy",
    "OVERVIEW.md",
    "ROUTER.md",
    "brain.toml",
    ".deadletter.jsonl",
)
_PROMOTED_SESSION_LINK_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}:[^#\r\n]+(?:#(?:key:.+|\d+))?$")


def _load_slot_tombstone_cutoff(
    con: sqlite3.Connection,
    space: str,
    project_id: str,
    slot: str | None,
    *,
    is_fact: bool = False,
) -> tuple[str | None, str | None]:
    clean_slot = normalize_slug(slot)
    if not clean_slot:
        return None, None
    shash = slot_tombstone_hash(project_id, clean_slot)
    fhash = fact_slot_tombstone_hash(clean_slot)
    legacy_hash = normalize_content_hash(clean_slot)
    cand_hashes = [h for h in (shash, fhash, legacy_hash) if h]
    if not cand_hashes:
        return None, None
    ph = ",".join("?" for _ in cand_hashes)
    rows = con.execute(
        f"""
        SELECT forgotten_at FROM content_tombstones
        WHERE space = ?
          AND (
            subject_hash IN ({ph})
            OR (target_type = 'fact' AND (lower(target_id) = lower(?) OR lower(target_id) = lower(?)))
          )
        """,
        (space, *cand_hashes, clean_slot, f"__retired__:{clean_slot}"),
    ).fetchall()
    latest_iso: str | None = None
    latest_ts: float = float("-inf")
    for r in rows:
        raw = str(r["forgotten_at"] or "").strip()
        if not raw:
            continue
        try:
            ts = parse_iso_utc(raw)
        except TruthValidationError:
            ts = None
        if ts is not None and ts >= latest_ts:
            latest_ts = ts
            latest_iso = raw
        elif latest_iso is None:
            latest_iso = raw
    return (fhash if is_fact else shash), latest_iso


def _enforce_remember_slot_cutoff(
    con: sqlite3.Connection,
    *,
    space: str,
    project_id: str,
    slot: str | None,
    observed_at_iso: str | None,
    valid_from_iso: str | None = None,
    eff_source_type: str,
    confirmed: bool,
    is_tentative: bool,
    allow_tombstoned_recreate: bool,
    is_fact: bool = False,
) -> None:
    if allow_tombstoned_recreate and confirmed:
        return
    _shash, cutoff_iso = _load_slot_tombstone_cutoff(con, space, project_id, slot, is_fact=is_fact)
    if not cutoff_iso:
        return
    cutoff_ts = parse_iso_utc(cutoff_iso)
    if observed_at_iso is not None:
        obs_ts = parse_iso_utc(observed_at_iso)
        if obs_ts is not None and cutoff_ts is not None and obs_ts <= cutoff_ts:
            raise LedgerError("ERR_TOMBSTONED_REPLAY: pre-deletion replay to a forgotten slot is blocked")
    if valid_from_iso is not None:
        vf_ts = parse_iso_utc(valid_from_iso)
        if vf_ts is not None and cutoff_ts is not None and vf_ts <= cutoff_ts:
            raise LedgerError("ERR_TOMBSTONED_REPLAY: pre-deletion valid_from replay to a forgotten slot is blocked")
    if eff_source_type != "user_direct" or not confirmed or is_tentative:
        raise LedgerError("ERR_TOMBSTONED_REPLAY: re-populating a forgotten slot requires a confirmed user_direct write")


def _call_forget_session(
    forget_session_fn,
    instance_dir: str | Path,
    sid: str,
    *,
    extra_canaries: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    target_hmacs: dict[int, set[str]] | None = None,
) -> dict:
    """Call `forget_session`, passing feedback-scrub kwargs only if supported (preserves 2-arg monkeypatch compat)."""
    try:
        params = inspect.signature(forget_session_fn).parameters
    except (TypeError, ValueError):
        params = {}
    if "extra_canaries" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return forget_session_fn(
            instance_dir,
            sid,
            extra_canaries=extra_canaries,
            hmac_key=hmac_key,
            target_hmacs=target_hmacs,
        )
    return forget_session_fn(instance_dir, sid)


def _remove_vault_adapter_checked(instance_dir: str | Path) -> bool:
    """Physically unlink `<vault>/potion_adapter.npy` under ledger write-lock serialisation."""
    root = Path(instance_dir).expanduser().resolve()
    ap = root / "potion_adapter.npy"
    lcon = None
    try:
        if db_path(root).is_file():
            lcon = connect_rw(root)
            lcon.execute("BEGIN IMMEDIATE")
        if ap.is_symlink():
            return False
        if ap.is_file():
            ap.unlink()
        return True
    except (OSError, sqlite3.Error, StoreError):
        return False
    finally:
        if lcon is not None:
            try:
                lcon.rollback()
            except Exception:
                pass
            lcon.close()


def _invalidate_all_vault_caches(instance_dir: str | Path) -> bool:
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


def _filter_erasure_canaries(raw_values: list[str] | tuple[str, ...]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_values:
        s = str(raw or "").strip()
        if not s or s == REDACTED_MARKER or is_trivial_scalar_value(s):
            continue
        collapsed = " ".join(s.split())
        if len(collapsed) < 2:
            continue
        low = collapsed.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append(s)
    return out


def _is_safe_digit_echo_canary(val: str) -> bool:
    """Return True only for digit-bearing codes that phrase_tokens preserves without losing a sign, currency, or operator."""
    import unicodedata

    from brill_brain.truth import _CURR_RE_CLS, phrase_tokens as _ptok

    s = str(val or "").strip()
    if len(s) < 4 or not any(ch.isdigit() for ch in s):
        return False
    if s[0] in "+-\u2212#$%<>=~" or unicodedata.category(s[0]) == "Sc" or s[-1] in "+#%<>=~" or unicodedata.category(s[-1]) == "Sc":
        return False
    if re.search(rf"(?:^|[\s(\[])(?:[A-Za-z]{{0,3}}{_CURR_RE_CLS})?[+\-\u2212](?:[A-Za-z]{{0,3}}{_CURR_RE_CLS})?\d", s):
        return False
    low = s.lower()
    if any(op in low for op in ("++", "--", "+=", "-=", "!=", "==", "<=", ">=", "c#", "f#")):
        return False
    toks = _ptok(s)
    if not toks or sum(len(t) for t in toks) < 4:
        return False
    return True


def _collect_source_links_and_canaries(
    con: sqlite3.Connection,
    source_ids: set[str],
    *,
    values_by_source_id: dict[str, list[str]] | None = None,
    out_whole_by_sid: dict[str, list[str]] | None = None,
    out_legacy_seq_by_ref: dict[str, list[str]] | None = None,
    out_digit_by_sid: dict[str, list[str]] | None = None,
) -> tuple[list[str], list[str]]:
    clean_ids = sorted(sid for sid in source_ids if sid)
    if not clean_ids:
        return [], []
    ph = ",".join("?" for _ in clean_ids)
    rows = con.execute(
        f"SELECT id, kind, location, content FROM sources WHERE id IN ({ph}) AND redacted_at IS NULL",
        clean_ids,
    ).fetchall()
    links: list[str] = []
    canaries: list[str] = []
    for r in rows:
        src_id = str(r["id"])
        loc = str(r["location"] or "").strip()
        txt = str(r["content"] or "").strip()
        if txt:
            canaries.append(txt)
        if loc and (str(r["kind"]) == "session" or _PROMOTED_SESSION_LINK_RE.match(loc)):
            links.append(loc)
            per_src_vals = list((values_by_source_id or {}).get(src_id, ()))
            if txt:
                per_src_vals.append(txt)
            sid_base = loc.split("#", 1)[0].strip()
            if "#" not in loc and ":" in sid_base and out_whole_by_sid is not None:
                # Always register sid_base even if per_src_vals is empty/trivial so it never inherits another session's matchers!
                out_whole_by_sid.setdefault(sid_base, []).extend(per_src_vals)
            elif "#" in loc and "#key:" not in loc and ":" in sid_base and out_legacy_seq_by_ref is not None:
                suffix_part = loc.split("#", 1)[1].strip()
                if suffix_part.isdigit():
                    out_legacy_seq_by_ref.setdefault(f"{sid_base}#{int(suffix_part)}", []).extend(per_src_vals)
            if ":" in sid_base and out_digit_by_sid is not None:
                out_digit_by_sid.setdefault(sid_base, []).extend(per_src_vals)
    return links, canaries


def _compile_bytes_canary_patterns(canaries: list[str]) -> list[object]:
    from brill_brain.truth import BytesCanaryMatcher, is_long_unbounded_identifier

    patterns: list[object] = []
    seen: set[str] = set()

    def _add_piece(piece: str, *, allow_bounds: bool = True) -> None:
        parts = piece.split()
        if not parts:
            return
        collapsed = " ".join(parts)
        if len(collapsed) < 2:
            return
        k = collapsed.lower()
        if k in seen:
            return
        seen.add(k)
        body = rb"\s+".join(re.escape(p.encode("utf-8")) for p in parts)
        use_bounds = allow_bounds and not is_long_unbounded_identifier(collapsed)
        patterns.append(BytesCanaryMatcher(re.compile(rb"(?i)" + body), collapsed, use_bounds))

    for c in canaries:
        if not c:
            continue
        _add_piece(c, allow_bounds=True)
        collapsed = " ".join(c.split())
        if len(collapsed) > 256:
            _add_piece(collapsed[:120].strip(), allow_bounds=False)
            _add_piece(collapsed[-120:].strip(), allow_bounds=False)
    return patterns


_FTS5_UNICODE61_TOK_RE = re.compile(r"[^\W_]+", re.UNICODE)


def _sqlite_surviving_fts_state(fpath: Path) -> tuple[set[str], list[bytes]]:
    """Return `(surviving_unicode61_tokens, fts_data_blocks)` for a DB already proven 0-hit on decoded scan.

    Accounts strictly for FTS5 `unicode61`-split index terms legitimately produced by surviving non-matching rows
    (e.g. `100,000km`, `100.5GB`, `฿100`, `100°C`, `温度は100°C`, `We use C++`), without excusing un-vacuumed
    freelist pages or orphaned FTS rows whose tokens do not belong to any surviving live row.
    """
    if fpath.name not in ("brain.sqlite3", "sessions.sqlite3") or not fpath.is_file() or fpath.is_symlink():
        return set(), []
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(f"{fpath.resolve().as_uri()}?mode=ro", uri=True, timeout=1.0)
        con.execute("PRAGMA query_only = ON")
        toks: set[str] = set()
        blocks: list[bytes] = []

        def _add_fts_toks(raw_text: object) -> None:
            if not raw_text:
                return
            s = str(raw_text).casefold()
            for t in _FTS5_UNICODE61_TOK_RE.findall(s):
                toks.add(t)
                if not t.isascii():
                    folded = "".join(
                        ch for ch in unicodedata.normalize("NFKD", t) if unicodedata.category(ch) != "Mn"
                    )
                    if folded:
                        toks.add(folded)

        if fpath.name == "sessions.sqlite3":
            try:
                for (txt,) in con.execute("SELECT content FROM messages WHERE content IS NOT NULL").fetchall():
                    _add_fts_toks(txt)
                for (txt,) in con.execute("SELECT title FROM sessions WHERE title IS NOT NULL").fetchall():
                    _add_fts_toks(txt)
            except sqlite3.OperationalError:
                pass
            try:
                for (blk,) in con.execute("SELECT block FROM messages_fts_data WHERE block IS NOT NULL").fetchall():
                    if isinstance(blk, (bytes, bytearray, memoryview)):
                        blocks.append(bytes(blk))
            except sqlite3.OperationalError:
                pass
        else:
            for q in (
                "SELECT key, value, unit, quote FROM facts WHERE status IN ('current', 'disputed') AND epistemic = 'settled'",
                "SELECT value, unit, quote FROM fact_overrides WHERE status = 'active'",
                "SELECT title, body, next_step, owner, due_date, subject, slot, keys_json, tags_json, triggers_json FROM records WHERE status IN ('active', 'open', 'waiting', 'done', 'parked', 'disputed') AND epistemic = 'settled'",
                "SELECT id, title, description FROM projects",
                "SELECT title, content FROM sources WHERE redacted_at IS NULL AND id IN (SELECT ref_id FROM search_fts WHERE entity = 'source')",
            ):
                try:
                    for row in con.execute(q).fetchall():
                        for v in row:
                            _add_fts_toks(v)
                except sqlite3.OperationalError:
                    pass
            try:
                for (blk,) in con.execute("SELECT block FROM search_fts_data WHERE block IS NOT NULL").fetchall():
                    if isinstance(blk, (bytes, bytearray, memoryview)):
                        blocks.append(bytes(blk))
            except sqlite3.OperationalError:
                pass
        return toks, blocks
    except sqlite3.Error:
        return set(), []
    finally:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass


def _sqlite_ddl_bytes(fpath: Path) -> bytes:
    if fpath.name not in ("brain.sqlite3", "sessions.sqlite3") or not fpath.is_file() or fpath.is_symlink():
        return b""
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(f"{fpath.resolve().as_uri()}?mode=ro", uri=True, timeout=1.0)
        con.execute("PRAGMA query_only = ON")
        rows = con.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall()
        return "\n".join(str(r[0]) for r in rows).encode("utf-8")
    except sqlite3.Error:
        return b""
    finally:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass


def _hmac_pairs_to_map(pairs: list[object] | tuple[object, ...] | None) -> dict[int, set[str]]:
    out: dict[int, set[str]] = {}
    for pair in pairs or ():
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            try:
                tc = int(pair[0])
                hm = str(pair[1] or "")
                if tc != 0 and hm:
                    out.setdefault(tc, set()).add(hm)
            except (TypeError, ValueError):
                continue
    return out


def _merge_hmac_maps(dst: dict[int, set[str]], src: dict[int, set[str]]) -> None:
    for tc, s in src.items():
        if tc != 0 and s:
            dst.setdefault(tc, set()).update(s)


def _linked_session_ids(refs: list[str] | tuple[str, ...]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for ref in refs:
        clean = str(ref or "").strip()
        if not clean:
            continue
        sid = clean.split("#", 1)[0].strip()
        if sid and ":" in sid and sid not in seen:
            seen.add(sid)
            out.append(sid)
    return out


def _expand_decoded_scan_values(raw_val: object) -> list[str]:
    """Return raw text plus JSON-unescaped string items so unicode-escaped JSON fields (e.g. \\u00e9) are scanned."""
    s = str(raw_val or "")
    if not s or s == REDACTED_MARKER:
        return []
    out = [s]
    stripped = s.strip()
    if stripped and stripped[0] in ("[", "{"):
        try:
            parsed = json.loads(stripped)
            stack: list[object] = [parsed]
            while stack:
                cur = stack.pop()
                if isinstance(cur, str):
                    if cur and cur != REDACTED_MARKER:
                        out.append(cur)
                elif isinstance(cur, list):
                    stack.extend(cur)
                elif isinstance(cur, dict):
                    stack.extend(cur.values())
        except (ValueError, TypeError):
            pass
    return out


def _scan_decoded_dbs_for_canaries(
    instance_dir: str | Path,
    canaries: list[str],
    *,
    hmac_key: bytes | None = None,
    canary_hmacs: dict[int, set[str]] | None = None,
) -> tuple[int, list[str]]:
    """Scan decoded SQLite rows across brain.sqlite3, sessions.sqlite3, and OVERVIEW.md (catches >4KB overflow pages & retry HMACs)."""
    from brill_brain.sessions.store import (
        _compile_canary_matchers,
        _compile_canary_phrase_tokens,
        _text_hits_erased_phrase,
        _text_matches_canary_tokens,
        scan_sessions_decoded_for_canaries,
    )

    matchers = _compile_canary_matchers(canaries)
    canary_tok_seqs = _compile_canary_phrase_tokens(canaries)
    has_hmacs = bool(hmac_key is not None and canary_hmacs)
    if not matchers and not canary_tok_seqs and not has_hmacs:
        return 0, []
    total_hits = 0
    hit_files: list[str] = []

    lcon = connect_ro(instance_dir)
    try:
        ledger_hits = 0
        for sql in (
            "SELECT key, value, unit, quote FROM facts WHERE status != 'forgotten'",
            "SELECT old_value, new_value, reason FROM fact_history",
            "SELECT fact_key, value, unit, quote FROM fact_overrides WHERE status != 'forgotten'",
            "SELECT title, body, next_step, owner, due_date, subject, slot, keys_json, tags_json, triggers_json, deictic_anchor FROM records WHERE status != 'forgotten'",
            "SELECT old_title, old_body, reason FROM record_history",
            "SELECT id, title, description FROM projects",
            "SELECT author, title, content, location FROM sources WHERE redacted_at IS NULL",
            "SELECT intent, receipt_json FROM write_log",
            "SELECT result_json FROM idempotency_keys",
            "SELECT title, body FROM search_fts",
            "SELECT target_id FROM content_tombstones WHERE target_type = 'session'",
            "SELECT target_id FROM redactions WHERE target_type = 'session'",
            "SELECT key, value FROM maintenance_state",
        ):
            try:
                rows = lcon.execute(sql).fetchall()
            except sqlite3.Error:
                continue
            for r in rows:
                for val in r:
                    for s in _expand_decoded_scan_values(val):
                        if (
                            (matchers and any(rx.search(s) for rx in matchers))
                            or (canary_tok_seqs and _text_matches_canary_tokens(s, canary_tok_seqs))
                            or (has_hmacs and _text_hits_erased_phrase(s, hmac_key, canary_hmacs or {}))
                        ):
                            ledger_hits += 1
                            break
        if ledger_hits > 0:
            total_hits += ledger_hits
            hit_files.append("brain.sqlite3")
    finally:
        lcon.close()

    try:
        sess_hits, _sess_ids = scan_sessions_decoded_for_canaries(
            instance_dir, canaries, hmac_key=hmac_key, canary_hmacs=canary_hmacs
        )
        if sess_hits > 0:
            total_hits += sess_hits
            hit_files.append("sessions.sqlite3")
    except sqlite3.Error:
        pass

    def _extract_text_file_scan_values(fname: str, raw_txt: str) -> list[str]:
        vals: list[str] = [raw_txt]
        if fname == "brain.toml":
            try:
                import tomllib

                parsed_toml = tomllib.loads(raw_txt)
                stack_t: list[object] = [parsed_toml]
                while stack_t:
                    cur = stack_t.pop()
                    if isinstance(cur, str):
                        if cur:
                            vals.append(cur)
                    elif isinstance(cur, list):
                        stack_t.extend(cur)
                    elif isinstance(cur, dict):
                        stack_t.extend(cur.keys())
                        stack_t.extend(cur.values())
            except Exception:
                pass
        elif fname.endswith(".jsonl"):
            for ln in raw_txt.splitlines():
                ls = ln.strip()
                if not ls:
                    continue
                try:
                    parsed_j = json.loads(ls)
                    stack_j: list[object] = [parsed_j]
                    while stack_j:
                        cur = stack_j.pop()
                        if isinstance(cur, str):
                            if cur:
                                vals.append(cur)
                        elif isinstance(cur, list):
                            stack_j.extend(cur)
                        elif isinstance(cur, dict):
                            stack_j.extend(cur.keys())
                            stack_j.extend(cur.values())
                except Exception:
                    pass
        if "\\u" in raw_txt or "\\U" in raw_txt:
            def _unesc_u4(m: re.Match[str]) -> str:
                cp = int(m.group(1), 16)
                return m.group(0) if 0xD800 <= cp <= 0xDFFF else chr(cp)

            def _unesc_u8(m: re.Match[str]) -> str:
                cp = int(m.group(1), 16)
                return m.group(0) if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)

            unesc = re.sub(r"\\U([0-9a-fA-F]{8})", _unesc_u8, re.sub(r"\\u([0-9a-fA-F]{4})", _unesc_u4, raw_txt))
            if unesc != raw_txt:
                vals.append(unesc)
        return vals

    root_p = Path(instance_dir).expanduser().resolve()
    for text_fname in ("OVERVIEW.md", "ROUTER.md", "brain.toml", ".deadletter.jsonl"):
        tf_path = root_p / text_fname
        if tf_path.is_file() and not tf_path.is_symlink():
            try:
                tf_txt = tf_path.read_text(encoding="utf-8", errors="ignore")
                for scan_s in _extract_text_file_scan_values(text_fname, tf_txt):
                    if (
                        (matchers and any(rx.search(scan_s) for rx in matchers))
                        or (canary_tok_seqs and _text_matches_canary_tokens(scan_s, canary_tok_seqs))
                        or (has_hmacs and _text_hits_erased_phrase(scan_s, hmac_key, canary_hmacs or {}))
                    ):
                        total_hits += 1
                        hit_files.append(text_fname)
                        break
            except OSError:
                pass

    return total_hits, hit_files


def _scan_live_vault_files(
    instance_dir: str | Path,
    canaries: list[str],
    *,
    decoded_hit_files: set[str] | None = None,
    hmac_key: bytes | None = None,
    canary_hmacs: dict[int, set[str]] | None = None,
) -> dict:
    root = Path(instance_dir).expanduser().resolve()
    files_scanned: list[str] = []
    residual_files: list[str] = []
    unreadable_files: list[str] = []
    bytes_scanned = 0
    residual_hits = 0

    decoded_hits = 0
    decoded_files_list: list[str] = []
    hmac_count = sum(len(s) for s in (canary_hmacs or {}).values()) if hmac_key is not None else 0
    if canaries or hmac_count > 0:
        decoded_hits, decoded_files_list = _scan_decoded_dbs_for_canaries(
            root, canaries, hmac_key=hmac_key, canary_hmacs=canary_hmacs
        )
    eff_decoded_set = (decoded_hit_files if decoded_hit_files is not None else set()) | set(decoded_files_list)

    patterns = _compile_bytes_canary_patterns(canaries)
    for fname in _LIVE_VAULT_SCAN_FILES:
        fpath = root / fname
        if fpath.is_symlink():
            unreadable_files.append(fname)
            continue
        if not fpath.is_file():
            continue
        try:
            data = fpath.read_bytes()
        except OSError:
            unreadable_files.append(fname)
            continue
        files_scanned.append(fname)
        bytes_scanned += len(data)
        if not patterns:
            continue
        ddl_bytes = _sqlite_ddl_bytes(fpath) if fname not in eff_decoded_set else b""
        fts_toks, fts_blocks = (
            _sqlite_surviving_fts_state(fpath)
            if (fname in ("brain.sqlite3", "sessions.sqlite3") and fname not in eff_decoded_set)
            else (set(), [])
        )
        fts_toks_bytes = b"\x00".join(tok.encode("utf-8") for tok in fts_toks) if fts_toks else b""
        file_hits = 0
        for rx in patterns:
            raw_count = len(rx.findall(data))
            if raw_count <= 0:
                continue
            if ddl_bytes:
                ddl_count = len(rx.findall(ddl_bytes))
                raw_count = max(0, raw_count - ddl_count)
            if raw_count > 0 and fts_blocks and getattr(rx, "_use_bounds", False):
                c_cf = str(getattr(rx, "_collapsed", "")).casefold()
                if (
                    c_cf
                    and (" " not in c_cf)
                    and (c_cf in fts_toks or (fts_toks_bytes and bool(rx.findall(fts_toks_bytes))))
                ):
                    fts_count = sum(len(rx.findall(blk)) for blk in fts_blocks)
                    raw_count = max(0, raw_count - fts_count)
            file_hits += raw_count
        if file_hits > 0:
            residual_hits += file_hits
            residual_files.append(fname)

    all_residual_files = list(dict.fromkeys([*residual_files, *decoded_files_list]))
    return {
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "canaries_checked": len(canaries),
        "residual_hits": residual_hits + decoded_hits,
        "decoded_residual_hits": decoded_hits,
        "residual_files": all_residual_files,
        "unreadable_files": unreadable_files,
    }


def upgrade_legacy_session_seq_refs(
    instance_dir: str | Path,
    *,
    sessions_con: sqlite3.Connection | None = None,
) -> int:
    """Resolve pre-v1 bare `harness:sid#<seq>` links in `sources.location` to drift-proof `#key:` refs while original session rows are intact.

    Requires at least one fact/record/source canary to match the target turn so synthetic/shifted bare `#seq` refs
    are never attached to the wrong message. Safe to call repeatedly (no-op once resolved or if DB is locked).
    """
    from brill_brain.sessions.store import (
        _SESSION_REF_RE,
        _compile_canary_matchers,
        _compile_canary_phrase_tokens,
        _connect_ro as _connect_sessions_ro,
        _text_matches_canary_tokens,
        resolve_session_turn_ref_with_content,
    )

    root = Path(instance_dir).expanduser().resolve()
    if sessions_con is None and not (root / "sessions.sqlite3").is_file():
        return 0
    try:
        cfg = load_config(root)
    except Exception:
        return 0
    try:
        lcon_ro = connect_ro(root)
    except Exception:
        return 0
    try:
        cand_rows = lcon_ro.execute(
            """
            SELECT s.id, s.location, s.content,
                   f.value AS f_val, f.quote AS f_quote,
                   r.title AS r_title, r.body AS r_body,
                   fh.new_value AS fh_val
            FROM sources s
            LEFT JOIN facts f ON f.source_id = s.id
            LEFT JOIN records r ON r.source_id = s.id
            LEFT JOIN fact_history fh ON fh.source_id = s.id
            WHERE s.location LIKE '%#%'
              AND s.location NOT LIKE '%#key:%'
              AND s.location NOT LIKE '%#title|%'
            """
        ).fetchall()
    except sqlite3.Error:
        return 0
    finally:
        lcon_ro.close()

    if not cand_rows:
        return 0

    grouped: dict[str, tuple[str, list[str]]] = {}
    for row in cand_rows:
        src_id = str(row["id"] or "")
        raw_loc = str(row["location"] or "").strip()
        m = _SESSION_REF_RE.match(raw_loc)
        if not src_id or not m or not m.group(2) or not m.group(2).isdigit():
            continue
        entry = grouped.setdefault(src_id, (raw_loc, []))
        for fld in ("f_val", "f_quote", "r_title", "r_body", "fh_val", "content"):
            val = str(row[fld] or "").strip()
            if val and val != REDACTED_MARKER and val not in entry[1]:
                entry[1].append(val)

    if not grouped:
        return 0

    owns_scon = sessions_con is None
    scon = sessions_con
    if owns_scon:
        try:
            scon = _connect_sessions_ro(root, timeout=0.5)
        except Exception:
            return 0
        if scon is None:
            return 0

    upgrades: list[tuple[str, str, str, str]] = []
    try:
        for src_id, (raw_loc, raw_cans) in grouped.items():
            cans = _filter_erasure_canaries(raw_cans)
            if not cans:
                continue
            resolved, turn_content = resolve_session_turn_ref_with_content(root, raw_loc, con=scon)
            if not resolved or "#key:" not in resolved or not turn_content:
                continue
            matchers = _compile_canary_matchers(cans)
            tok_seqs = _compile_canary_phrase_tokens(cans)
            matched = bool(
                (matchers and any(rx.search(turn_content) for rx in matchers))
                or (tok_seqs and _text_matches_canary_tokens(turn_content, tok_seqs))
            )
            if matched:
                upgrades.append((src_id, raw_loc, resolved, turn_content))
    finally:
        if owns_scon and scon is not None:
            scon.close()

    if not upgrades:
        return 0

    try:
        lcon_rw = connect_rw(root)
    except Exception:
        return 0
    updated = 0
    try:
        lcon_rw.execute("BEGIN IMMEDIATE")
        for src_id, raw_loc, resolved, turn_content in upgrades:
            eff_loc = resolved
            if (
                cfg.scope in ("personal", "work")
                and "|hmac:" not in eff_loc
                and not is_trivial_scalar_value(turn_content)
            ):
                from brill_brain.sessions.store import _turn_trim_hash16

                th = make_tombstone_content_hash_in_tx(lcon_rw, turn_content)
                if th.startswith("hmac:"):
                    eff_loc = f"{eff_loc}|{th}"
                if "|pt:" not in eff_loc:
                    pt16_u = _turn_trim_hash16(turn_content, read_vault_hmac_key(lcon_rw))
                    if pt16_u:
                        eff_loc = f"{eff_loc}|pt:{pt16_u}"
            cur = lcon_rw.execute(
                "UPDATE sources SET location = ? WHERE id = ? AND location = ?",
                (eff_loc, src_id, raw_loc),
            )
            updated += cur.rowcount
        lcon_rw.commit()
    except sqlite3.Error:
        if lcon_rw.in_transaction:
            lcon_rw.rollback()
        return 0
    finally:
        lcon_rw.close()
    return updated


def _strip_ref_hmac(ref: str) -> str:
    clean = str(ref or "").strip()
    if "|" not in clean:
        return clean
    parts = clean.split("|")
    kept = [parts[0], *(p for p in parts[1:] if not p.strip().startswith("hmac:"))]
    return "|".join(kept)


def _upsert_session_turn_tombstone_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    sid: str,
    orig_mk: str,
    h12: str | None = None,
    add_hashes: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    add_alias_h16s: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    add_sib_h8s: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    add_from_h8s: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    add_title_hashes: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    add_erased_seqs: list[int] | tuple[int, ...] | set[int] | frozenset[int] = (),
    positional_key: bool = False,
    primary_ts_h12: str = "",
    add_trim_hashes: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    orig_legacy_h8: str = "",
    reason_code: str,
    actor: str,
    now: str,
    insert_if_missing: bool = True,
) -> None:
    """Upsert ONE canonical content_tombstones row per (space, sid, orig_mk), merging hashes, |akh:, |sib:, |seq:, |pos, |ts:, |pt:, |ok:, and |th: in place."""
    from brill_brain.sessions.store import (
        _parse_key_spec_erased_seqs as _parse_sess_erased_seqs,
        _parse_key_spec_meta as _parse_sess_meta,
        _parse_key_spec_orig_legacy_h8 as _parse_sess_orig_legacy_h8,
        _parse_key_spec_positional as _parse_sess_positional,
        _parse_key_spec_title_hashes as _parse_sess_title_hashes,
        _parse_key_spec_trim_hashes as _parse_sess_trim_hashes,
        _parse_key_spec_ts_h12 as _parse_sess_ts_h12,
        _split_tomb_hashes as _split_sess_hashes,
        format_turn_tombstone_target_id,
    )

    if not sid or not orig_mk:
        return
    base = f"{sid}#key:{quote(orig_mk, safe=':_-.')}"
    at_pref = f"{base}@"
    pipe_pref = f"{base}|"
    ex_rows = con.execute(
        """
        SELECT id, target_id, content_sha256 FROM content_tombstones
        WHERE space = ? AND target_type = 'session'
          AND (target_id = ? OR substr(target_id, 1, length(?)) = ? OR substr(target_id, 1, length(?)) = ?)
        ORDER BY id ASC
        """,
        (space, base, at_pref, at_pref, pipe_pref, pipe_pref),
    ).fetchall()

    merged_h12: str | None = h12
    merged_hashes: list[str] = []
    merged_aliases: set[str] = {str(x).strip() for x in add_alias_h16s if str(x).strip()}
    merged_sibs: set[str] = {str(x).strip() for x in add_sib_h8s if str(x).strip()}
    merged_froms: set[str] = {str(x).strip() for x in add_from_h8s if str(x).strip()}
    merged_title_hashes: set[str] = {str(x).strip() for x in add_title_hashes if str(x).strip()}
    merged_erased_seqs: set[int] = {
        int(x) for x in add_erased_seqs if isinstance(x, int) and not isinstance(x, bool) and int(x) >= 1
    }
    merged_positional: bool = bool(positional_key)
    merged_ts_h12: str = str(primary_ts_h12 or "").strip()
    merged_trim_hashes: set[str] = {str(x).strip() for x in add_trim_hashes if str(x).strip()}
    merged_orig_legacy_h8: str = str(orig_legacy_h8 or "").strip()

    for er in ex_rows:
        etid = str(er["target_id"] or "")
        if "#key:" in etid:
            _esid, ekey_part = etid.split("#key:", 1)
            esp, _ehm, esib, efrom, ealias = _parse_sess_meta(ekey_part)
            if esp[1] and not merged_h12:
                merged_h12 = esp[1]
            merged_sibs.update(esib)
            merged_froms.update(efrom)
            merged_aliases.update(ealias)
            merged_title_hashes.update(_parse_sess_title_hashes(ekey_part))
            merged_erased_seqs.update(_parse_sess_erased_seqs(ekey_part))
            if _parse_sess_positional(ekey_part):
                merged_positional = True
            ets = _parse_sess_ts_h12(ekey_part)
            if ets and not merged_ts_h12:
                merged_ts_h12 = ets
            merged_trim_hashes.update(_parse_sess_trim_hashes(ekey_part))
            eok = _parse_sess_orig_legacy_h8(ekey_part)
            if eok and not merged_orig_legacy_h8:
                merged_orig_legacy_h8 = eok
        for h_item in _split_sess_hashes(str(er["content_sha256"] or "")):
            if h_item not in merged_hashes:
                merged_hashes.append(h_item)

    for raw_h in add_hashes:
        for h_item in _split_sess_hashes(str(raw_h or "")):
            if h_item not in merged_hashes:
                merged_hashes.append(h_item)

    new_tid = format_turn_tombstone_target_id(
        sid,
        orig_mk,
        merged_h12,
        alias_h16s=merged_aliases,
        sib_h8s=merged_sibs,
        from_h8s=merged_froms,
        title_hashes=merged_title_hashes,
        erased_seqs=merged_erased_seqs,
        positional_key=merged_positional,
        primary_ts_h12=merged_ts_h12,
        trim_hashes=merged_trim_hashes,
        orig_legacy_h8=merged_orig_legacy_h8,
    )
    new_ch = ",".join(merged_hashes)

    if ex_rows:
        keep_id = int(ex_rows[0][0])
        con.execute(
            "UPDATE content_tombstones SET target_id = ?, content_sha256 = ? WHERE id = ?",
            (new_tid, new_ch, keep_id),
        )
        for dup_r in ex_rows[1:]:
            con.execute("DELETE FROM content_tombstones WHERE id = ?", (int(dup_r[0]),))
    elif insert_if_missing:
        con.execute(
            """
            INSERT INTO content_tombstones (
                space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
            ) VALUES (?, 'session', ?, ?, NULL, ?, ?, ?)
            """,
            (space, new_tid, new_ch, reason_code, actor, now),
        )


def _upsert_session_title_tombstone_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    sid: str,
    add_title_hashes: list[str] | tuple[str, ...] | set[str] | frozenset[str] = (),
    reason_code: str,
    actor: str,
    now: str,
) -> None:
    """Upsert ONE canonical `#title|th:` title-only tombstone per (space, sid), completely outside `#key:` user msg_key space."""
    from brill_brain.sessions.store import _parse_key_spec_title_hashes as _parse_sess_title_hashes

    if not sid:
        return
    merged_th: set[str] = {str(x).strip() for x in add_title_hashes if str(x).strip()}
    if not merged_th:
        return
    pref = f"{sid}#title|"
    ex_rows = con.execute(
        """
        SELECT id, target_id FROM content_tombstones
        WHERE space = ? AND target_type = 'session' AND substr(target_id, 1, length(?)) = ?
        ORDER BY id ASC
        """,
        (space, pref, pref),
    ).fetchall()
    for er in ex_rows:
        etid = str(er["target_id"] or "")
        if "#title|" in etid:
            merged_th.update(_parse_sess_title_hashes("|" + etid.split("#title|", 1)[1]))
    new_tid = f"{sid}#title|th:{','.join(sorted(merged_th))}"
    if ex_rows:
        keep_id = int(ex_rows[0][0])
        con.execute("UPDATE content_tombstones SET target_id = ? WHERE id = ?", (new_tid, keep_id))
        for dup_r in ex_rows[1:]:
            con.execute("DELETE FROM content_tombstones WHERE id = ?", (int(dup_r[0]),))
    else:
        con.execute(
            """
            INSERT INTO content_tombstones (
                space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
            ) VALUES (?, 'session', ?, '', NULL, ?, ?, ?)
            """,
            (space, new_tid, reason_code, actor, now),
        )


def _mirror_linked_turn_tombstones_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    linked_refs: list[str] | tuple[str, ...],
    reason_code: str,
    actor: str,
    now: str,
) -> None:
    """Persist durable partial-turn tombstones (including precomputed keyed turn content HMAC & |sib: tags) inside the ledger forget tx."""
    from brill_brain.sessions.store import (
        _parse_key_spec_meta as _parse_sess_meta,
        _parse_key_spec_orig_legacy_h8 as _parse_sess_orig_legacy_h8,
        _parse_key_spec_positional as _parse_sess_positional,
        _parse_key_spec_trim_hashes as _parse_sess_trim_hashes,
        _parse_key_spec_ts_h12 as _parse_sess_ts_h12,
    )

    for ref in linked_refs:
        raw = str(ref or "").strip()
        if "#key:" not in raw:
            continue
        sid, key_part = raw.split("#key:", 1)
        spec, hm_val, sibs, froms, aliases = _parse_sess_meta(key_part)
        if not sid or not spec[0]:
            continue
        _upsert_session_turn_tombstone_in_tx(
            con,
            space=space,
            sid=sid,
            orig_mk=spec[0],
            h12=spec[1],
            add_hashes=([hm_val] if hm_val else ()),
            add_alias_h16s=aliases,
            add_sib_h8s=sibs,
            add_from_h8s=froms,
            positional_key=_parse_sess_positional(key_part),
            primary_ts_h12=_parse_sess_ts_h12(key_part),
            add_trim_hashes=_parse_sess_trim_hashes(key_part),
            orig_legacy_h8=_parse_sess_orig_legacy_h8(key_part),
            reason_code=reason_code,
            actor=actor,
            now=now,
            insert_if_missing=True,
        )


def _finalize_forget_everywhere(
    instance_dir: str | Path,
    *,
    linked_refs: list[str] | tuple[str, ...],
    raw_canaries: list[str] | tuple[str, ...],
    ledger_scrub_ok: bool,
    reason_code: str,
    actor: str,
    now: str,
    space: str,
    purge_sessions: str = "linked",
    session_scrub_override: dict | None = None,
    current_pending_gen: str | None = None,
    has_unverifiable_trivial: bool = False,
    hint_canaries_by_key: dict[str, list[str]] | None = None,
    whole_link_canaries_by_sid: dict[str, list[str]] | None = None,
    legacy_seq_canaries_by_ref: dict[str, list[str]] | None = None,
    digit_echo_canaries_by_sid: dict[str, list[str]] | None = None,
    followup_target_hmacs: dict[int, set[str]] | None = None,
    clear_hint_keys: list[str] | tuple[str, ...] = (),
) -> dict:
    """Scrub linked/matching sessions, invalidate caches, refresh OVERVIEW.md, and verify zero residual data."""
    root = Path(instance_dir).expanduser().resolve()
    cfg = load_config(root)
    mode = str(purge_sessions or "linked").strip().lower()
    if mode not in ("linked", "matching", "all"):
        raise LedgerError(f"invalid purge_sessions {purge_sessions!r}; choose from linked, matching, all")

    canaries = _filter_erasure_canaries(list(raw_canaries))
    sessions_scrubbed = 0
    turns_scrubbed = 0
    sessions_scrub_ok = True
    scrubbed_session_ids: list[str] = []
    scrubbed_turn_ids: list[str] = []
    unlinked_session_matches: list[str] = []
    remaining_messages = 0
    sessions_scrub_skipped_reason: str | None = None
    pending_entries_after: list[dict] = []
    vault_hmac_key: bytes | None = None
    verify_canary_hmacs: dict[int, set[str]] = {}

    if session_scrub_override is not None:
        sessions_scrubbed = int(session_scrub_override.get("sessions_scrubbed", 0))
        turns_scrubbed = int(session_scrub_override.get("turns_scrubbed", 0))
        sessions_scrub_ok = bool(session_scrub_override.get("physical_scrub_complete", False))
        scrubbed_session_ids = list(session_scrub_override.get("scrubbed_session_ids") or [])
        scrubbed_turn_ids = list(session_scrub_override.get("scrubbed_turn_ids") or [])
        target_sid_override = str(session_scrub_override.get("target_session_id") or "").strip()
        _merge_hmac_maps(verify_canary_hmacs, session_scrub_override.get("verify_canary_hmacs") or {})
        if cfg.scope in ("personal", "work"):
            lcon_ro = connect_ro(root)
            try:
                pending_before = list_pending_session_scrubs(lcon_ro)
                vault_hmac_key = read_vault_hmac_key(lcon_ro)
            finally:
                lcon_ro.close()
            if sessions_scrub_ok and pending_before:
                rcon = connect_rw(root)
                try:
                    if mode == "all":
                        clear_all = {str(pe.get("gen") or "") for pe in pending_before if pe.get("gen")}
                        if current_pending_gen:
                            clear_all.add(current_pending_gen)
                        pending_entries_after = (
                            update_pending_session_scrub(rcon, clear_gens=clear_all)
                            if clear_all
                            else list_pending_session_scrubs(rcon)
                        )
                    else:
                        clear_gens: set[str] = set()
                        if current_pending_gen:
                            clear_gens.add(current_pending_gen)
                        if target_sid_override:
                            for pe in pending_before:
                                pe_gen = str(pe.get("gen") or "")
                                pe_m = str(pe.get("purge_mode") or "linked")
                                if pe_gen and str(pe.get("target_session_id") or "") == target_sid_override:
                                    # Only clear prior pending entries for THIS target session whose scope is covered by current mode!
                                    if (mode == "matching" and pe_m in ("linked", "matching")) or (
                                        mode == "linked" and pe_m == "linked"
                                    ):
                                        clear_gens.add(pe_gen)
                        pending_entries_after = (
                            update_pending_session_scrub(rcon, clear_gens=clear_gens)
                            if clear_gens
                            else list_pending_session_scrubs(rcon)
                        )
                finally:
                    rcon.close()
            else:
                pending_entries_after = list(pending_before)
    elif cfg.scope == "shared":
        # Shared vaults have an unscoped session archive: never cross-mutate personal/work chats silently!
        if (root / "sessions.sqlite3").is_file():
            sessions_scrub_skipped_reason = "shared_vault_unscoped_archive"
    else:
        from brill_brain.sessions.store import (
            collect_session_canaries,
            forget_session,
            scrub_sessions_for_forget,
        )

        # Load any pending durable session scrubs and the vault HMAC key before scrubbing.
        pending_before = []
        lcon_ro = connect_ro(root)
        try:
            pending_before = list_pending_session_scrubs(lcon_ro)
            vault_hmac_key = read_vault_hmac_key(lcon_ro)
        finally:
            lcon_ro.close()

        # Strict isolation across pending entries:
        # - A prior 'all' entry NEVER escalates a later explicit 'linked' or 'matching' forget.
        # - A prior 'matching' entry NEVER escalates a later explicit 'linked' forget.
        # - Prior 'linked' entries run ONLY on their own linked_refs + own canary_hmacs (preserving unrelated turns).
        prior_entries = [
            pe for pe in pending_before
            if str(pe.get("gen") or "") != str(current_pending_gen or "")
        ]
        prior_clearable_gens: set[str] = set()
        prior_lost_gens: set[str] = set()

        purged_sids: list[str] = []
        tombstone_updates: list[tuple[str, str, str | None, list[str], list[str], list[str]]] = []
        scrubbed_title_updates: list[tuple[str, str, str]] = []
        scrubbed_seq_updates: list[tuple[str, str, int]] = []
        scrubbed_pos_updates: list[tuple[str, str]] = []
        scrubbed_trim_updates: list[tuple[str, str, str]] = []
        scrubbed_ok_updates: list[tuple[str, str, str]] = []
        extra_scrubbed_all: list[str] = []
        extra_scrubbed_matching: list[str] = []
        retry_hints_to_save: dict[str, list[list[object]]] = {}
        retry_digit_echo_entries: list[tuple[str, list[list[object]]]] = []
        if followup_target_hmacs:
            _merge_hmac_maps(verify_canary_hmacs, followup_target_hmacs)
        try:
            if mode == "all":
                sres = scrub_sessions_for_forget(
                    root,
                    linked_refs=(),
                    canary_values=canaries,
                    purge_mode="all",
                    hmac_key=vault_hmac_key,
                )
                sessions_scrubbed = int(sres.get("sessions_scrubbed", 0))
                turns_scrubbed = int(sres.get("turns_scrubbed", 0))
                sessions_scrub_ok = bool(sres.get("physical_scrub_complete", True))
                scrubbed_session_ids = list(sres.get("scrubbed_session_ids") or [])
                scrubbed_turn_ids = list(sres.get("scrubbed_turn_ids") or [])
                purged_sids = list(sres.get("purged_session_ids") or [])
                tombstone_updates.extend(sres.get("tombstone_updates") or ())
                scrubbed_title_updates.extend(sres.get("scrubbed_title_updates") or ())
                scrubbed_seq_updates.extend(sres.get("scrubbed_seq_updates") or ())
                scrubbed_pos_updates.extend(sres.get("scrubbed_pos_updates") or ())
                scrubbed_trim_updates.extend(sres.get("scrubbed_trim_updates") or ())
                scrubbed_ok_updates.extend(sres.get("scrubbed_ok_updates") or ())
                unlinked_session_matches = list(sres.get("unlinked_session_matches") or [])
                extra_scrubbed_all = list(sres.get("scrubbed_texts") or [])
                remaining_messages = int(sres.get("remaining_messages", 0))
            else:
                scrubbed_sids_set: set[str] = set()
                for pe in prior_entries:
                    pe_gen = str(pe.get("gen") or "")
                    pe_mode = str(pe.get("purge_mode") or "linked")
                    pe_refs = [str(r) for r in (pe.get("linked_refs") or ()) if r]
                    pe_hmacs = _hmac_pairs_to_map(pe.get("canary_hmacs"))
                    pe_tsid = str(pe.get("target_session_id") or "").strip()

                    if pe_mode == "all":
                        # Never escalate a linked/matching forget to a full archive wipe; leave pending.
                        continue

                    if pe_mode == "matching":
                        if mode != "matching":
                            # Never escalate an explicit linked forget to matching; leave pending.
                            continue
                        if pe.get("has_unverifiable_trivial"):
                            has_unverifiable_trivial = True
                        pe_whole_raw_m = pe.get("whole_link_hmacs_by_sid")
                        if isinstance(pe_whole_raw_m, dict) and any(not wp for wp in pe_whole_raw_m.values()):
                            has_unverifiable_trivial = True
                        needs_sub = bool(pe.get("needs_substring_scan", True))
                        if bool(pe.get("substring_scan_lost")) or (needs_sub and not pe_hmacs and not pe_tsid):
                            if pe_gen:
                                prior_lost_gens.add(pe_gen)
                            continue
                        pe_canaries_live: list[str] = []
                        if pe_tsid:
                            pe_canaries_live = collect_session_canaries(root, pe_tsid)
                            f_res_p = _call_forget_session(
                                forget_session,
                                root,
                                pe_tsid,
                                extra_canaries=_filter_erasure_canaries(pe_canaries_live),
                                hmac_key=vault_hmac_key,
                                target_hmacs=pe_hmacs if pe_hmacs else None,
                            )
                            sessions_scrub_ok = bool(sessions_scrub_ok and f_res_p.get("physical_scrub_complete", False))
                            if f_res_p.get("sessions_scrubbed"):
                                scrubbed_sids_set.add(pe_tsid)
                                turns_scrubbed += int(f_res_p.get("turns_scrubbed", 0))
                                purged_sids.append(pe_tsid)
                            if f_res_p.get("scrubbed_texts"):
                                pe_canaries_live = list(dict.fromkeys([*pe_canaries_live, *(f_res_p.get("scrubbed_texts") or ())]))
                            if pe_canaries_live:
                                extra_scrubbed_all.extend(pe_canaries_live)
                                extra_scrubbed_matching.extend(pe_canaries_live)
                        has_explicit_m = any("#" in r for r in pe_refs)
                        if not pe_hmacs and not pe_canaries_live and not has_explicit_m:
                            # Known trivial-only OR empty no-op matching entry (e.g. standalone whole-link 'true' or
                            # repeated forget of an already-forgotten row with needs_substring_scan=False):
                            # drain cleanly without permanently blocking searches!
                            if not needs_sub and (pe.get("has_unverifiable_trivial") or isinstance(pe_whole_raw_m, dict) or not pe_refs):
                                if pe.get("has_unverifiable_trivial") or isinstance(pe_whole_raw_m, dict):
                                    has_unverifiable_trivial = True
                                if pe_gen:
                                    prior_clearable_gens.add(pe_gen)
                            elif pe_gen:
                                prior_lost_gens.add(pe_gen)
                            continue
                        pe_whole_map_m: dict[str, dict[int, set[str]]] | None = None
                        if isinstance(pe_whole_raw_m, dict):
                            pe_whole_map_m = {
                                str(wsid): _hmac_pairs_to_map(wpairs)
                                for wsid, wpairs in pe_whole_raw_m.items()
                                if wsid
                            }
                        pe_legacy_seq_map_m: dict[str, dict[int, set[str]]] | None = None
                        if isinstance(pe.get("legacy_seq_hmacs_by_ref"), dict):
                            pe_legacy_seq_map_m = {
                                str(lref): _hmac_pairs_to_map(lpairs)
                                for lref, lpairs in pe["legacy_seq_hmacs_by_ref"].items()
                                if lref
                            }
                        pres = scrub_sessions_for_forget(
                            root,
                            linked_refs=pe_refs,
                            canary_values=pe_canaries_live,
                            purge_mode="matching",
                            hmac_key=vault_hmac_key,
                            target_hmacs=pe_hmacs,
                            whole_link_hmacs_by_sid=pe_whole_map_m,
                            legacy_seq_hmacs_by_ref=pe_legacy_seq_map_m,
                        )
                        sessions_scrub_ok = bool(sessions_scrub_ok and pres.get("physical_scrub_complete", True))
                        if pres.get("legacy_positional_unverified"):
                            has_unverifiable_trivial = True
                        turns_scrubbed += int(pres.get("turns_scrubbed", 0))
                        scrubbed_sids_set.update(pres.get("scrubbed_session_ids") or ())
                        scrubbed_turn_ids.extend(pres.get("scrubbed_turn_ids") or ())
                        purged_sids.extend(pres.get("purged_session_ids") or ())
                        tombstone_updates.extend(pres.get("tombstone_updates") or ())
                        scrubbed_title_updates.extend(pres.get("scrubbed_title_updates") or ())
                        scrubbed_seq_updates.extend(pres.get("scrubbed_seq_updates") or ())
                        scrubbed_pos_updates.extend(pres.get("scrubbed_pos_updates") or ())
                        scrubbed_trim_updates.extend(pres.get("scrubbed_trim_updates") or ())
                        scrubbed_ok_updates.extend(pres.get("scrubbed_ok_updates") or ())
                        extra_scrubbed_all.extend(pres.get("scrubbed_texts") or ())
                        extra_scrubbed_matching.extend(pres.get("scrubbed_texts") or ())
                        remaining_messages = int(pres.get("remaining_messages", 0))
                        _merge_hmac_maps(verify_canary_hmacs, pe_hmacs)
                        if pe_gen:
                            prior_clearable_gens.add(pe_gen)
                        continue

                    # pe_mode == "linked": drain ONLY its own linked_refs + own target_hmacs (NEVER write phrase tombstones!)
                    if pe.get("has_unverifiable_trivial"):
                        has_unverifiable_trivial = True
                    pe_whole_raw = pe.get("whole_link_hmacs_by_sid")
                    if isinstance(pe_whole_raw, dict) and any(not wp for wp in pe_whole_raw.values()):
                        has_unverifiable_trivial = True
                    has_whole = any("#" not in ref for ref in pe_refs)
                    has_explicit = any("#" in ref for ref in pe_refs)
                    # Pre-Pass-7 pending whole-links lacked whole_link_hmacs_by_sid: NEVER pass global pe_hmacs to them!
                    # A direct session forget (`pe_tsid` set) is NOT an unknown legacy whole-link!
                    legacy_unknown_whole = bool((not pe_tsid) and has_whole and not isinstance(pe_whole_raw, dict))
                    if (not pe_tsid) and has_whole and not pe_hmacs and not has_explicit:
                        if pe.get("has_unverifiable_trivial") or isinstance(pe_whole_raw, dict):
                            # Known trivial whole-link (nothing non-trivial to scrub): drain cleanly and report not_checked!
                            has_unverifiable_trivial = True
                            if pe_gen:
                                prior_clearable_gens.add(pe_gen)
                        else:
                            # Legacy whole-session pending link with no HMACs: never destroy unrelated turns.
                            if pe_gen:
                                prior_lost_gens.add(pe_gen)
                        continue
                    eff_pe_refs = [r for r in pe_refs if "#" in r] if legacy_unknown_whole else pe_refs
                    if legacy_unknown_whole:
                        has_unverifiable_trivial = True
                    if pe_tsid:
                        pe_canaries_l = collect_session_canaries(root, pe_tsid)
                        f_res_l = _call_forget_session(
                            forget_session,
                            root,
                            pe_tsid,
                            extra_canaries=_filter_erasure_canaries(pe_canaries_l),
                            hmac_key=vault_hmac_key,
                            target_hmacs=pe_hmacs if pe_hmacs else None,
                        )
                        sessions_scrub_ok = bool(sessions_scrub_ok and f_res_l.get("physical_scrub_complete", False))
                        if f_res_l.get("sessions_scrubbed"):
                            scrubbed_sids_set.add(pe_tsid)
                            turns_scrubbed += int(f_res_l.get("turns_scrubbed", 0))
                            purged_sids.append(pe_tsid)
                        if f_res_l.get("scrubbed_texts"):
                            extra_scrubbed_all.extend(f_res_l.get("scrubbed_texts") or ())
                    elif eff_pe_refs:
                        pe_whole_map: dict[str, dict[int, set[str]]] | None = None
                        if isinstance(pe_whole_raw, dict):
                            pe_whole_map = {
                                str(wsid): _hmac_pairs_to_map(wpairs)
                                for wsid, wpairs in pe_whole_raw.items()
                                if wsid
                            }
                        pe_legacy_seq_map: dict[str, dict[int, set[str]]] | None = None
                        if isinstance(pe.get("legacy_seq_hmacs_by_ref"), dict):
                            pe_legacy_seq_map = {
                                str(lref): _hmac_pairs_to_map(lpairs)
                                for lref, lpairs in pe["legacy_seq_hmacs_by_ref"].items()
                                if lref
                            }
                        pres = scrub_sessions_for_forget(
                            root,
                            linked_refs=eff_pe_refs,
                            canary_values=(),
                            purge_mode="linked",
                            hmac_key=vault_hmac_key,
                            target_hmacs=pe_hmacs,
                            whole_link_hmacs_by_sid=pe_whole_map,
                            legacy_seq_hmacs_by_ref=pe_legacy_seq_map,
                        )
                        sessions_scrub_ok = bool(sessions_scrub_ok and pres.get("physical_scrub_complete", True))
                        if pres.get("legacy_positional_unverified"):
                            has_unverifiable_trivial = True
                        turns_scrubbed += int(pres.get("turns_scrubbed", 0))
                        scrubbed_sids_set.update(pres.get("scrubbed_session_ids") or ())
                        scrubbed_turn_ids.extend(pres.get("scrubbed_turn_ids") or ())
                        purged_sids.extend(pres.get("purged_session_ids") or ())
                        tombstone_updates.extend(pres.get("tombstone_updates") or ())
                        scrubbed_title_updates.extend(pres.get("scrubbed_title_updates") or ())
                        scrubbed_seq_updates.extend(pres.get("scrubbed_seq_updates") or ())
                        scrubbed_pos_updates.extend(pres.get("scrubbed_pos_updates") or ())
                        scrubbed_trim_updates.extend(pres.get("scrubbed_trim_updates") or ())
                        scrubbed_ok_updates.extend(pres.get("scrubbed_ok_updates") or ())
                        p_unlinked = list(pres.get("unlinked_session_matches") or ())
                        unlinked_session_matches.extend(p_unlinked)
                        extra_scrubbed_all.extend(pres.get("scrubbed_texts") or ())
                        remaining_messages = int(pres.get("remaining_messages", 0))
                        if p_unlinked and isinstance(pe.get("hint_entries"), dict):
                            for hk_p, hp_p in pe["hint_entries"].items():
                                if hk_p and hp_p:
                                    retry_hints_to_save.setdefault(str(hk_p), []).extend(list(hp_p))
                        if pres.get("physical_scrub_complete", True):
                            from brill_brain.sessions.store import session_has_surviving_match

                            if isinstance(pe.get("digit_echo_hmacs_by_sid"), dict):
                                for lsid_p, dp_list in pe["digit_echo_hmacs_by_sid"].items():
                                    if not lsid_p or not dp_list:
                                        continue
                                    safe_dp = [
                                        pair for pair in dp_list
                                        if not session_has_surviving_match(root, str(lsid_p), hmac_key=vault_hmac_key, hmac_pairs=[pair])
                                    ]
                                    if safe_dp:
                                        retry_digit_echo_entries.append((str(lsid_p), safe_dp))
                            elif pe.get("digit_echo_hmacs"):
                                for lsid_p in _linked_session_ids(eff_pe_refs):
                                    safe_dp = [
                                        pair for pair in (pe.get("digit_echo_hmacs") or ())
                                        if not session_has_surviving_match(root, str(lsid_p), hmac_key=vault_hmac_key, hmac_pairs=[pair])
                                    ]
                                    if safe_dp:
                                        retry_digit_echo_entries.append((lsid_p, safe_dp))
                    _merge_hmac_maps(verify_canary_hmacs, pe_hmacs)
                    if pe_gen:
                        if legacy_unknown_whole:
                            prior_lost_gens.add(pe_gen)
                        else:
                            prior_clearable_gens.add(pe_gen)

                sres = scrub_sessions_for_forget(
                    root,
                    linked_refs=list(linked_refs),
                    canary_values=canaries,
                    purge_mode=mode,
                    hmac_key=vault_hmac_key,
                    target_hmacs=followup_target_hmacs if followup_target_hmacs else None,
                    whole_link_canaries_by_sid=whole_link_canaries_by_sid,
                    legacy_seq_canaries_by_ref=legacy_seq_canaries_by_ref,
                )
                sessions_scrub_ok = bool(sessions_scrub_ok and sres.get("physical_scrub_complete", True))
                if sres.get("legacy_positional_unverified"):
                    has_unverifiable_trivial = True
                turns_scrubbed += int(sres.get("turns_scrubbed", 0))
                scrubbed_sids_set.update(sres.get("scrubbed_session_ids") or ())
                scrubbed_session_ids = sorted(scrubbed_sids_set)
                sessions_scrubbed = len(scrubbed_session_ids)
                scrubbed_turn_ids.extend(sres.get("scrubbed_turn_ids") or ())
                purged_sids.extend(sres.get("purged_session_ids") or ())
                tombstone_updates.extend(sres.get("tombstone_updates") or ())
                scrubbed_title_updates.extend(sres.get("scrubbed_title_updates") or ())
                scrubbed_seq_updates.extend(sres.get("scrubbed_seq_updates") or ())
                scrubbed_pos_updates.extend(sres.get("scrubbed_pos_updates") or ())
                scrubbed_trim_updates.extend(sres.get("scrubbed_trim_updates") or ())
                scrubbed_ok_updates.extend(sres.get("scrubbed_ok_updates") or ())
                scrubbed_turn_set = set(scrubbed_turn_ids)
                purged_sids_set = set(purged_sids)
                title_scrubbed_sids_set = set(sres.get("title_scrubbed_session_ids") or ())
                # Drop any stale unlinked_session_matches that were subsequently scrubbed by this same matching call!
                raw_unlinked = list(dict.fromkeys([*unlinked_session_matches, *(sres.get("unlinked_session_matches") or ())]))
                if mode == "matching" and (scrubbed_turn_set or purged_sids_set or title_scrubbed_sids_set):
                    unlinked_session_matches = [
                        m for m in raw_unlinked
                        if (
                            m not in scrubbed_turn_set
                            and m not in purged_sids_set
                            and m not in title_scrubbed_sids_set
                            and m.split("#", 1)[0] not in purged_sids_set
                        )
                    ]
                else:
                    unlinked_session_matches = raw_unlinked
                sres_texts = list(sres.get("scrubbed_texts") or ())
                extra_scrubbed_all.extend(sres_texts)
                if mode == "matching":
                    extra_scrubbed_matching.extend(sres_texts)
                remaining_messages = int(sres.get("remaining_messages", 0))

            if extra_scrubbed_all:
                canaries = _filter_erasure_canaries([*canaries, *extra_scrubbed_all])
        except sqlite3.OperationalError:
            sessions_scrub_ok = False

        # Mirror durable reconciled aliases/siblings from sessions.sqlite3.reconciled_tombstones (and any missing
        # hashes for legacy pre-HMAC tombstones) IN PLACE onto existing brain.sqlite3.content_tombstones rows!
        recon_mirror_updates: list[tuple[str, str, list[str], list[str], list[str]]] = []
        recon_th_mirror: dict[tuple[str, str], set[str]] = {}
        recon_synced_ts: dict[tuple[str, str], str] = {}
        try:
            from brill_brain.sessions.store import (
                _connect_ro as _connect_sess_ro,
                _load_reconciled_title_hashes_map as _load_sess_recon_th_map,
                _load_reconciled_tombstones_map as _load_sess_recon_map,
                _load_unsynced_reconciled_tombstones as _load_sess_unsynced_recon,
                _parse_key_spec as _parse_sess_key_spec,
            )

            scon_bf = _connect_sess_ro(root)
            if scon_bf is not None:
                try:
                    recon_map_bf = _load_sess_recon_map(scon_bf)
                    recon_th_mirror = _load_sess_recon_th_map(scon_bf)
                    _uns_bf, recon_synced_ts, _uns_th = _load_sess_unsynced_recon(scon_bf)
                    for (r_sid, r_tk), (r_al, r_sb, r_hs) in recon_map_bf.items():
                        if r_al or r_sb or r_hs:
                            recon_mirror_updates.append((r_sid, r_tk, sorted(r_hs), sorted(r_al), sorted(r_sb)))

                    lcon_bf = connect_ro(root)
                    try:
                        sess_trows = lcon_bf.execute(
                            "SELECT target_id FROM content_tombstones WHERE space = ? AND target_type = 'session' AND target_id LIKE '%#key:%'",
                            (space,),
                        ).fetchall()
                    finally:
                        lcon_bf.close()
                    for etr in sess_trows:
                        tid_e = str(etr["target_id"] or "")
                        if "#key:" not in tid_e:
                            continue
                        sid_e, enc_k = tid_e.split("#key:", 1)
                        dec_k, h12_e = _parse_sess_key_spec(enc_k)
                        fm_r = scon_bf.execute(
                            "SELECT content_sha256 FROM forgotten_messages WHERE session_fk = ? AND msg_key = ? AND content_sha256 != '' AND content_sha256 != '_sibling_kept_'",
                            (sid_e, dec_k),
                        ).fetchone()
                        if fm_r is None and h12_e:
                            fm_pref = f"{dec_k}~{h12_e}~"
                            fm_r = scon_bf.execute(
                                "SELECT content_sha256 FROM forgotten_messages WHERE session_fk = ? AND (msg_key = ? OR substr(msg_key, 1, length(?)) = ?) AND content_sha256 != '' AND content_sha256 != '_sibling_kept_'",
                                (sid_e, f"{dec_k}~{h12_e}", fm_pref, fm_pref),
                            ).fetchone()
                        if fm_r and fm_r["content_sha256"]:
                            recon_mirror_updates.append((sid_e, dec_k, [str(fm_r["content_sha256"])], [], []))
                finally:
                    scon_bf.close()
        except sqlite3.Error:
            pass

        # Mirror purged sessions & unified canonical TurnTombstone updates to brain.sqlite3
        # and update pending_session_scrub state durably.
        # Global phrase tombstones are EXCLUSIVELY for mode == "matching" (NEVER linked, NEVER drained linked entries!).
        # For mode == "linked", only digit-bearing identifiers (e.g. phone numbers / codes) with ZERO surviving
        # unlinked matches in that same linked session get a session_fk-scoped echo guard (blocks "Done, I forgot <phone>"
        # re-sync resurrection without ever hiding or deleting surviving same-session or cross-session turns!).
        rcon = connect_rw(root)
        try:
            matching_phrase_vals = _filter_erasure_canaries([*raw_canaries, *extra_scrubbed_matching]) if mode == "matching" else []
            feedback_phrase_vals = [str(v).strip() for v in (*raw_canaries, *extra_scrubbed_all) if str(v or "").strip()]
            linked_echo_by_sid: dict[str, list[str]] = {}
            if mode == "linked" and sessions_scrub_ok and linked_refs:
                from brill_brain.sessions.store import session_has_surviving_match

                if digit_echo_canaries_by_sid is not None:
                    for lsid, dvals in digit_echo_canaries_by_sid.items():
                        filt_d = [
                            v for v in _filter_erasure_canaries(dvals)
                            if _is_safe_digit_echo_canary(v)
                            and not session_has_surviving_match(root, lsid, canaries=[v])
                        ]
                        if filt_d:
                            linked_echo_by_sid[lsid] = filt_d
                elif raw_canaries:
                    filt_d_all = [v for v in _filter_erasure_canaries(list(raw_canaries)) if _is_safe_digit_echo_canary(v)]
                    if filt_d_all:
                        for lsid in _linked_session_ids(linked_refs):
                            safe_v = [v for v in filt_d_all if not session_has_surviving_match(root, lsid, canaries=[v])]
                            if safe_v:
                                linked_echo_by_sid[lsid] = safe_v
            if (
                purged_sids
                or tombstone_updates
                or scrubbed_title_updates
                or scrubbed_seq_updates
                or scrubbed_pos_updates
                or scrubbed_trim_updates
                or scrubbed_ok_updates
                or recon_mirror_updates
                or recon_th_mirror
                or matching_phrase_vals
                or feedback_phrase_vals
                or linked_echo_by_sid
                or retry_digit_echo_entries
            ):
                rcon.execute("BEGIN IMMEDIATE")
                for psid in dict.fromkeys(purged_sids):
                    rcon.execute(
                        """
                        INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space)
                        SELECT 'session', ?, ?, ?, ?, ?
                        WHERE NOT EXISTS (
                            SELECT 1 FROM redactions WHERE target_type = 'session' AND target_id = ?
                        )
                        """,
                        (psid, reason_code, actor, now, space, psid),
                    )
                for u_sid, u_mk, u_h12, u_hashes, u_aliases, u_sibs in tombstone_updates:
                    _upsert_session_turn_tombstone_in_tx(
                        rcon,
                        space=space,
                        sid=u_sid,
                        orig_mk=u_mk,
                        h12=u_h12,
                        add_hashes=u_hashes,
                        add_alias_h16s=u_aliases,
                        add_sib_h8s=u_sibs,
                        reason_code=reason_code,
                        actor=actor,
                        now=now,
                        insert_if_missing=True,
                    )
                for th_sid, th_tk, th_val in scrubbed_title_updates:
                    if not th_tk:
                        _upsert_session_title_tombstone_in_tx(
                            rcon,
                            space=space,
                            sid=th_sid,
                            add_title_hashes=[th_val],
                            reason_code=reason_code,
                            actor=actor,
                            now=now,
                        )
                    else:
                        _upsert_session_turn_tombstone_in_tx(
                            rcon,
                            space=space,
                            sid=th_sid,
                            orig_mk=th_tk,
                            h12=None,
                            add_title_hashes=[th_val],
                            reason_code=reason_code,
                            actor=actor,
                            now=now,
                            insert_if_missing=False,
                        )
                for sq_sid, sq_tk, sq_val in scrubbed_seq_updates:
                    _upsert_session_turn_tombstone_in_tx(
                        rcon,
                        space=space,
                        sid=sq_sid,
                        orig_mk=sq_tk,
                        h12=None,
                        add_erased_seqs=[sq_val],
                        reason_code=reason_code,
                        actor=actor,
                        now=now,
                        insert_if_missing=False,
                    )
                for pos_sid, pos_tk in dict.fromkeys(scrubbed_pos_updates):
                    _upsert_session_turn_tombstone_in_tx(
                        rcon,
                        space=space,
                        sid=pos_sid,
                        orig_mk=pos_tk,
                        h12=None,
                        positional_key=True,
                        reason_code=reason_code,
                        actor=actor,
                        now=now,
                        insert_if_missing=False,
                    )
                for pt_sid, pt_tk, pt_val in dict.fromkeys(scrubbed_trim_updates):
                    _upsert_session_turn_tombstone_in_tx(
                        rcon,
                        space=space,
                        sid=pt_sid,
                        orig_mk=pt_tk,
                        h12=None,
                        add_trim_hashes=[pt_val],
                        reason_code=reason_code,
                        actor=actor,
                        now=now,
                        insert_if_missing=False,
                    )
                for ok_sid, ok_tk, ok_val in dict.fromkeys(scrubbed_ok_updates):
                    _upsert_session_turn_tombstone_in_tx(
                        rcon,
                        space=space,
                        sid=ok_sid,
                        orig_mk=ok_tk,
                        h12=None,
                        orig_legacy_h8=ok_val,
                        reason_code=reason_code,
                        actor=actor,
                        now=now,
                        insert_if_missing=False,
                    )
                for m_sid, m_tk, m_hashes, m_aliases, m_sibs in recon_mirror_updates:
                    _upsert_session_turn_tombstone_in_tx(
                        rcon,
                        space=space,
                        sid=m_sid,
                        orig_mk=m_tk,
                        h12=None,
                        add_hashes=m_hashes,
                        add_alias_h16s=m_aliases,
                        add_sib_h8s=m_sibs,
                        reason_code=reason_code,
                        actor=actor,
                        now=now,
                        insert_if_missing=False,
                    )
                for (rth_sid, rth_tk), rth_vals in recon_th_mirror.items():
                    if rth_vals:
                        if not rth_tk:
                            _upsert_session_title_tombstone_in_tx(
                                rcon,
                                space=space,
                                sid=rth_sid,
                                add_title_hashes=sorted(rth_vals),
                                reason_code=reason_code,
                                actor=actor,
                                now=now,
                            )
                        else:
                            _upsert_session_turn_tombstone_in_tx(
                                rcon,
                                space=space,
                                sid=rth_sid,
                                orig_mk=rth_tk,
                                h12=None,
                                add_title_hashes=sorted(rth_vals),
                                reason_code=reason_code,
                                actor=actor,
                                now=now,
                                insert_if_missing=False,
                            )
                if matching_phrase_vals:
                    record_erased_phrase_tombstones_in_tx(
                        rcon,
                        space=space,
                        values=matching_phrase_vals,
                        now=now,
                        include_plain_single_words=True,
                        session_fk="",
                    )
                if feedback_phrase_vals:
                    record_erased_phrase_tombstones_in_tx(
                        rcon,
                        space=space,
                        values=feedback_phrase_vals,
                        now=now,
                        include_plain_single_words=True,
                        session_fk="__feedback__",
                    )
                if linked_echo_by_sid:
                    for lsid, lvals in linked_echo_by_sid.items():
                        record_erased_phrase_tombstones_in_tx(
                            rcon,
                            space=space,
                            values=lvals,
                            now=now,
                            include_plain_single_words=False,
                            session_fk=lsid,
                        )
                if retry_digit_echo_entries:
                    for lsid_r, dh_pairs in retry_digit_echo_entries:
                        record_raw_phrase_hmacs_in_tx(
                            rcon,
                            space=space,
                            hmac_pairs=dh_pairs,
                            now=now,
                            session_fk=lsid_r,
                        )
                rcon.commit()
                if recon_synced_ts:
                    from brill_brain.sessions.store import _mark_reconciled_tombstones_synced

                    _mark_reconciled_tombstones_synced(root, recon_synced_ts)
                try:
                    rcon.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.OperationalError:
                    pass

            if sessions_scrub_ok:
                if mode == "all":
                    # Full archive wipe clears every pending scrub entry (including previously lost matching scans).
                    clear_all = {str(pe.get("gen") or "") for pe in pending_before if pe.get("gen")}
                    if current_pending_gen:
                        clear_all.add(current_pending_gen)
                    pending_entries_after = (
                        update_pending_session_scrub(rcon, clear_gens=clear_all)
                        if clear_all
                        else list_pending_session_scrubs(rcon)
                    )
                else:
                    clear_gens = set(prior_clearable_gens)
                    if current_pending_gen:
                        clear_gens.add(current_pending_gen)
                    if clear_gens or prior_lost_gens:
                        pending_entries_after = update_pending_session_scrub(
                            rcon, clear_gens=clear_gens, mark_lost_gens=prior_lost_gens
                        )
                    else:
                        pending_entries_after = list_pending_session_scrubs(rcon)
                # Save per-target follow-up hints when unlinked matches were reported (current call OR drained pending retry!).
                if mode == "linked" and unlinked_session_matches and hint_canaries_by_key:
                    computed_hints: dict[str, list[list[object]]] = {}
                    rcon.execute("BEGIN IMMEDIATE")
                    for hk, hc_vals in hint_canaries_by_key.items():
                        filt_hc = _filter_erasure_canaries(hc_vals)
                        if hk and filt_hc:
                            computed_hints[hk] = compute_canary_hmacs_in_tx(rcon, filt_hc)
                    rcon.commit()
                    for hk, h_pairs in computed_hints.items():
                        if h_pairs:
                            save_unlinked_forget_hint(rcon, hint_key=hk, canary_hmacs=h_pairs)
                if retry_hints_to_save:
                    skip_clear = set(clear_hint_keys)
                    for hk, h_pairs in retry_hints_to_save.items():
                        if hk not in skip_clear:
                            save_unlinked_forget_hint(rcon, hint_key=hk, canary_hmacs=h_pairs)
                if clear_hint_keys:
                    for hk in dict.fromkeys(clear_hint_keys):
                        if hk:
                            clear_unlinked_forget_hint(rcon, str(hk))
            else:
                # If an unlinked linked-mode forget hit a locked archive (so no pending_session_scrub was queued),
                # still save its per-target hint so a follow-up `matching` call after unlock succeeds!
                if mode == "linked" and not linked_refs and hint_canaries_by_key:
                    computed_locked_hints: dict[str, list[list[object]]] = {}
                    rcon.execute("BEGIN IMMEDIATE")
                    for hk, hc_vals in hint_canaries_by_key.items():
                        filt_hc = _filter_erasure_canaries(hc_vals)
                        if hk and filt_hc:
                            computed_locked_hints[hk] = compute_canary_hmacs_in_tx(rcon, filt_hc)
                    rcon.commit()
                    for hk, h_pairs in computed_locked_hints.items():
                        if h_pairs:
                            save_unlinked_forget_hint(rcon, hint_key=hk, canary_hmacs=h_pairs)
                lost_gens = set(prior_lost_gens)
                if lost_gens:
                    pending_entries_after = update_pending_session_scrub(rcon, mark_lost_gens=lost_gens)
                else:
                    pending_entries_after = list_pending_session_scrubs(rcon)
        finally:
            rcon.close()

    adapter_cleared = _remove_vault_adapter_checked(root)
    caches_invalidated = _invalidate_all_vault_caches(root)
    overview_ok = _refresh_overview_checked(root)
    scan = _scan_live_vault_files(
        root,
        canaries,
        hmac_key=vault_hmac_key,
        canary_hmacs=verify_canary_hmacs if verify_canary_hmacs else None,
    )

    all_residual_files = list(scan["residual_files"])
    total_residual_hits = int(scan["residual_hits"])
    decoded_hits = int(scan.get("decoded_residual_hits", 0))
    any_lost = any(bool(pe.get("substring_scan_lost")) for pe in pending_entries_after)

    unreadable_files = list(scan.get("unreadable_files") or [])
    has_failure = bool(
        (not ledger_scrub_ok)
        or (not sessions_scrub_ok)
        or (not adapter_cleared)
        or (not overview_ok)
        or total_residual_hits > 0
        or len(unreadable_files) > 0
        or len(pending_entries_after) > 0
        or any_lost
    )
    if has_failure:
        erasure_status = "failed"
    elif has_unverifiable_trivial:
        erasure_status = "not_checked"
    elif scan["canaries_checked"] > 0:
        erasure_status = "verified"
    else:
        erasure_status = "not_checked"

    verified_zero = erasure_status == "verified"

    proof: dict = {
        "erasure_status": erasure_status,
        "verified_zero_bytes": verified_zero,
        "files_scanned": scan["files_scanned"],
        "bytes_scanned": scan["bytes_scanned"],
        "canaries_checked": scan["canaries_checked"],
        "residual_hits": total_residual_hits,
        "decoded_residual_hits": int(decoded_hits),
        "residual_files": all_residual_files,
        "unreadable_files": unreadable_files,
        "sessions_scrubbed": sessions_scrubbed,
        "turns_scrubbed": turns_scrubbed,
        "scrubbed_session_ids": scrubbed_session_ids,
        "scrubbed_turn_ids": scrubbed_turn_ids,
        "unlinked_session_matches": unlinked_session_matches,
        "pending_session_scrubs": len(pending_entries_after),
        "caches_invalidated": caches_invalidated,
        "ledger_scrub_complete": bool(ledger_scrub_ok),
        "sessions_scrub_complete": bool(sessions_scrub_ok),
        "overview_refreshed": bool(overview_ok),
        "external_limitations": list(_EXTERNAL_ERASURE_LIMITATIONS),
    }
    if sessions_scrub_skipped_reason is not None:
        proof["sessions_scrub_skipped_reason"] = sessions_scrub_skipped_reason
    return proof


def resolve_space(
    con: sqlite3.Connection,
    cfg: BrainConfig,
    *,
    project_id: str,
    explicit_space: str | None = None,
) -> Space:
    """Resolve canonical space ('personal' | 'work' | 'general') respecting physical vault boundaries."""
    clean_exp: str | None = None
    if explicit_space is not None:
        clean_exp = str(explicit_space).strip().lower()
        if clean_exp not in VALID_SPACES:
            raise LedgerError(f"invalid space {explicit_space!r}; choose from personal, work, general")

    if cfg.scope in ("personal", "work"):
        if clean_exp is not None and clean_exp != cfg.scope:
            raise LedgerError(f"ERR_SCOPE_MISMATCH: vault scope is {cfg.scope!r}, got {clean_exp!r}")
        pid_check = sanitize_name(project_id)
        if pid_check in ("personal", "work") and pid_check != cfg.scope:
            raise LedgerError(
                f"ERR_SCOPE_MISMATCH: vault scope is {cfg.scope!r}, cannot store --project {pid_check!r} here "
                f"(create a separate vault with `brill-brain setup --name {pid_check}-ledger --scope {pid_check}`)"
            )
        return cfg.scope  # type: ignore[return-value]

    if clean_exp is not None:
        return clean_exp  # type: ignore[return-value]

    pid = sanitize_name(project_id)
    if pid in ("personal", "work"):
        return pid  # type: ignore[return-value]
    row = con.execute("SELECT space, parent_id FROM projects WHERE id = ?", (pid,)).fetchone()
    if row is not None:
        sp = str(row["space"] or "general")
        if sp in ("personal", "work"):
            return sp  # type: ignore[return-value]
        parent = row["parent_id"]
        seen = {pid}
        while parent and parent not in seen:
            seen.add(parent)
            if parent in ("personal", "work"):
                return parent  # type: ignore[return-value]
            prow = con.execute("SELECT space, parent_id FROM projects WHERE id = ?", (parent,)).fetchone()
            if prow is None:
                break
            if str(prow["space"] or "general") in ("personal", "work"):
                return str(prow["space"])  # type: ignore[return-value]
            parent = prow["parent_id"]
    return "general"


def resolve_instance_space(
    instance_dir: str | Path,
    *,
    project_id: str = "general",
    explicit_space: str | None = None,
) -> Space:
    """Resolve effective space for CLI commands that construct a MemoryEvent before opening a write tx."""
    from brill_brain.store import connect_ro

    cfg = load_config(instance_dir)
    con = connect_ro(instance_dir)
    try:
        return resolve_space(con, cfg, project_id=project_id, explicit_space=explicit_space)
    finally:
        con.close()


def _ensure_project(
    con: sqlite3.Connection,
    project_id: str,
    *,
    space: Space = "general",
    title: str | None = None,
    now: str | None = None,
) -> str:
    pid = sanitize_name(project_id)
    row = con.execute("SELECT id FROM projects WHERE id = ?", (pid,)).fetchone()
    if row is not None:
        return pid
    ts = now or utc_now()
    proj_title = (title or pid.replace("-", " ").replace("_", " ").title()).strip()
    con.execute(
        """
        INSERT INTO projects (id, title, parent_id, status, description, created_at, updated_at, space)
        VALUES (?, ?, NULL, 'active', '', ?, ?, ?)
        """,
        (pid, proj_title, ts, ts, space),
    )
    con.execute(
        """
        INSERT INTO search_fts (entity, ref_id, space, project_id, kind, title, body)
        VALUES ('project', ?, ?, ?, 'project', ?, '')
        """,
        (pid, space, pid, proj_title),
    )
    return pid


def _upsert_fts(
    con: sqlite3.Connection,
    *,
    entity: str,
    ref_id: str,
    space: str,
    project_id: str,
    kind: str,
    title: str,
    body: str,
    is_new: bool = False,
) -> None:
    if not is_new:
        con.execute("DELETE FROM search_fts WHERE entity = ? AND ref_id = ? AND space = ?", (entity, ref_id, space))
    con.execute(
        """
        INSERT INTO search_fts (entity, ref_id, space, project_id, kind, title, body)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (entity, ref_id, space, project_id, kind, title, body),
    )


def _delete_fts(con: sqlite3.Connection, entity: str, ref_id: str, space: str | None = None) -> None:
    if space is not None:
        con.execute("DELETE FROM search_fts WHERE entity = ? AND ref_id = ? AND space = ?", (entity, ref_id, space))
    else:
        con.execute("DELETE FROM search_fts WHERE entity = ? AND ref_id = ?", (entity, ref_id))


def _record_fts_fields(rec: TruthRecord) -> tuple[str, str]:
    """Compose searchable title and body including subject, slot, keys, and tags for FTS5 discovery."""
    extras: list[str] = []
    if rec.subject:
        extras.append(rec.subject.replace(".", " ").replace("-", " ").replace("_", " "))
    if rec.slot and rec.slot != rec.subject:
        extras.append(rec.slot.replace(".", " ").replace("-", " ").replace("_", " "))
    for k in rec.keys:
        extras.append(k.replace(".", " ").replace("-", " ").replace("_", " "))
    for t in rec.tags:
        extras.append(t.replace("-", " ").replace("_", " "))
    title_str = " ".join([rec.title, *extras]).strip()
    body_str = f"{rec.body} {rec.next_step}".strip()
    return title_str, body_str


def _sync_record_fts(con: sqlite3.Connection, rec: TruthRecord, *, is_new: bool = False) -> None:
    if rec.epistemic == "settled" and rec.status in LIVE_RECORD_STATUSES:
        ftitle, fbody = _record_fts_fields(rec)
        _upsert_fts(
            con,
            entity="record",
            ref_id=rec.id,
            space=rec.space,
            project_id=rec.project_id,
            kind=rec.kind,
            title=ftitle,
            body=fbody,
            is_new=is_new,
        )
    elif not is_new:
        _delete_fts(con, "record", rec.id, rec.space)


def _check_explicit_change(con: sqlite3.Connection, change_id: str, *, expected_space: str | None = None) -> dict | None:
    row = con.execute(
        "SELECT seq, space, receipt_json FROM write_log WHERE change_id = ?",
        (change_id,),
    ).fetchone()
    if row is None:
        return None
    if expected_space is not None and str(row["space"]) != expected_space:
        raise LedgerError(
            f"ERR_SCOPE_MISMATCH: change_id {change_id!r} belongs to space {row['space']!r}, not {expected_space!r}"
        )
    receipt = json.loads(row["receipt_json"])
    receipt["idempotent_replay"] = True
    receipt["seq"] = int(row["seq"])
    return receipt


def _log_write(
    con: sqlite3.Connection,
    *,
    change_id: str,
    agent: str,
    intent: str,
    op: str,
    target_type: str,
    target_id: str,
    payload: dict,
    receipt: dict,
    now: str,
    space: str = "general",
) -> dict:
    digest = _sha256_json(payload)
    cur = con.execute(
        """
        INSERT INTO write_log (change_id, agent, intent, op, target_type, target_id, payload_sha256, receipt_json, created_at, space)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (change_id, agent, intent, op, target_type, target_id, digest, json.dumps(receipt, sort_keys=True), now, space),
    )
    out = dict(receipt)
    out["seq"] = int(cur.lastrowid)
    out["change_id"] = change_id
    out["payload_sha256"] = digest
    out["idempotent_replay"] = False
    return out


def _insert_source(
    con: sqlite3.Connection,
    *,
    source_id: str,
    kind: str,
    author: str,
    title: str,
    content: str,
    location: str,
    project_id: str,
    space: str,
    now: str,
    source_type: str = "tool_verified",
    index_fts: bool = True,
) -> str:
    con.execute(
        """
        INSERT INTO sources (id, kind, author, title, content, location, created_at, source_type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (source_id, kind, author, title, content, location, now, source_type),
    )
    if index_fts:
        _upsert_fts(
            con,
            entity="source",
            ref_id=source_id,
            space=space,
            project_id=project_id,
            kind=kind,
            title=title,
            body=content,
            is_new=True,
        )
    return source_id


def _retry_pending_ledger_scrub(con: sqlite3.Connection) -> None:
    if has_pending_physical_scrub(con) is None:
        return
    complete_pending_physical_scrub(con)


def _finish_ledger_forget_scrub(
    con: sqlite3.Connection,
    *,
    change_id: str,
    base_receipt: dict,
    out: dict,
    expected_gen: str,
) -> dict:
    ok, detail = complete_pending_physical_scrub(con, expected_gen=expected_gen)
    out["physical_scrub_complete"] = ok
    if not ok:
        warning = f"logical deletion committed, but physical compaction deferred: {detail}"
        out["physical_scrub_warning"] = warning
        stored_receipt = {**base_receipt, "physical_scrub_complete": False, "physical_scrub_warning": warning}
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "UPDATE write_log SET receipt_json = ? WHERE change_id = ?",
            (json.dumps(stored_receipt, sort_keys=True), change_id),
        )
        con.commit()
    return out


def _redact_sources(con: sqlite3.Connection, source_ids: set[str], now: str) -> None:
    for sid in source_ids:
        if not sid:
            continue
        con.execute(
            "UPDATE sources SET author = ?, content = ?, title = ?, location = '', redacted_at = ? WHERE id = ?",
            (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, now, sid),
        )
        _delete_fts(con, "source", sid)


def remember(
    instance_dir: str | Path,
    text: str = "",
    *,
    key: str | None = None,
    value: str | None = None,
    unit: str = "",
    kind: str = "note",
    project: str = "general",
    space: str | None = None,
    subject: str | None = None,
    slot: str | None = None,
    title: str | None = None,
    source_text: str | None = None,
    source_kind: str | None = None,
    source_type: str | None = None,
    source_location: str = "",
    confirmed: bool = False,
    epistemic: str | None = None,
    applicability: str = "project",
    observed_at: str | None = None,
    valid_from: str | None = None,
    expires_at: str | None = None,
    standing: bool | None = None,
    triggers: tuple[str, ...] | None = None,
    keys: tuple[str, ...] = (),
    tags: tuple[str, ...] = (),
    justified_by: tuple[str, ...] = (),
    author: str | None = None,
    agent: str = "assistant",
    record_id: str | None = None,
    next_step: str = "",
    due_date: str = "",
    owner: str = "",
    status: str | None = None,
    change_id: str | None = None,
    allow_tombstoned_recreate: bool = False,
) -> dict:
    """Save a sourced fact, preference, note, decision, action, or v2 record cleanly.

    Preserves 100% v1 semantics (including sla.response across general projects and
    remember -> forget -> remember) while enforcing composite (space, key) isolation on facts
    and the unified v2 commit barrier (secrets, taint, quarantine, standing cap, tombstones).
    """
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")

    is_fact = key is not None or kind == "fact"
    if is_fact:
        _validate_fact_status(status)
    elif status is not None:
        _validate_writable_status(status)

    confidence = "user_confirmed" if confirmed else "agent_observed"
    eff_source_type = source_type or ("user_direct" if confirmed else "tool_verified")
    if eff_source_type not in VALID_SOURCE_TYPES:
        raise LedgerError(f"invalid source_type: {eff_source_type!r}")
    if eff_source_type == "assistant_inferred" and not confirmed:
        eff_epistemic = "tentative"
    else:
        eff_epistemic = epistemic or ("tentative" if kind == "hypothesis" else "settled")
    is_tentative = eff_epistemic == "tentative"
    src_author = (author or (cfg.principal if confirmed and cfg.principal else agent)).strip() or agent
    src_kind = source_kind or ("user" if confirmed else "agent")
    if src_kind not in ("user", "agent", "session", "file", "web"):
        raise LedgerError(f"invalid source_kind: {src_kind!r}")
    eff_source_location = source_location
    linked_turn_content: str | None = None
    if source_location:
        from brill_brain.sessions.store import resolve_session_turn_ref_with_content

        eff_source_location, linked_turn_content = resolve_session_turn_ref_with_content(instance_dir, source_location)

    # Shared commit-barrier checks across remember(): secrets on ALL fields (including unit and source_location), untrusted taint, and standing provenance/kind.
    raw_triggers = tuple(triggers or ())
    for candidate_text in (text, value, unit, title, source_text, source_location, next_step, owner, due_date, *tags, *keys, *raw_triggers):
        if contains_secret(candidate_text):
            raise LedgerError("ERR_SECRET_REJECTED: secret material is not permitted in memory")
    if eff_source_type == "untrusted_external" and (kind in POLICY_KINDS or bool(standing)):
        raise LedgerError("ERR_TAINT_BLOCKED: untrusted_external cannot write policy or standing records")
    validated_triggers: list[str] = []
    if standing is True:
        if is_fact or kind != "constraint":
            raise LedgerError("ERR_STANDING_INVALID: standing=True is permitted only on kind='constraint'")
        if not (confirmed and eff_source_type == "user_direct") or is_tentative:
            raise LedgerError("ERR_STANDING_PROVENANCE: standing constraints require confirmed user_direct provenance")
        try:
            validated_triggers = validate_standing_triggers(raw_triggers)
        except TruthValidationError as exc:
            raise LedgerError(str(exc)) from exc

    try:
        vf_iso = normalize_iso_utc(valid_from)
        ex_iso = normalize_iso_utc(expires_at)
        obs_iso = normalize_iso_utc(observed_at)
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc
    if vf_iso and ex_iso and (parse_iso_utc(vf_iso) or 0) >= (parse_iso_utc(ex_iso) or 0):
        raise LedgerError("valid_from must be strictly earlier than expires_at")

    now = utc_now()
    eff_obs = obs_iso or now
    inbox_ex_iso: str | None = None
    if is_tentative:
        from brill_brain.truth import format_iso_utc

        now_ts_val = parse_iso_utc(now) or 0.0
        seven_days = now_ts_val + 7 * 86400.0
        ex_ts_val = parse_iso_utc(ex_iso) if ex_iso else None
        inbox_ex_iso = format_iso_utc(min(seven_days, ex_ts_val) if ex_ts_val is not None else seven_days)
    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")

        eff_space = resolve_space(con, cfg, project_id=project, explicit_space=space)
        if change_id:
            replay = _check_explicit_change(con, change_id, expected_space=eff_space)
            if replay is not None:
                con.rollback()
                return replay

        pid = _ensure_project(con, project, space=eff_space, now=now)

        if is_fact:
            if not key or not FACT_KEY_RE.match(key.strip()):
                raise LedgerError(
                    f"invalid fact key {key!r}: use dotted lowercase segments like 'app.region' or 'prefs.editor'"
                )
            fkey = key.strip()
            fval = (value if value is not None else text).strip()
            funit = unit.strip()
            if not fval:
                raise LedgerError("fact value cannot be empty")
            src_body = (source_text or text or f"{fkey} = {fval} {funit}".strip()).strip()
            chash = normalize_content_hash(fval)

            # Enforce same-space content tombstones across entities/keys (preserving explicit same-key recreation
            # and never poisoning common trivial scalars like 'true'/'false'/'1' across unrelated keys).
            f_tomb_cands = tombstone_content_hashes_for_lookup(con, fval)
            if f_tomb_cands and not (allow_tombstoned_recreate and confirmed):
                ph_t = ",".join("?" for _ in f_tomb_cands)
                trows = con.execute(
                    f"SELECT target_type, target_id FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph_t})",
                    (eff_space, *f_tomb_cands),
                ).fetchall()
                if trows:
                    if is_tentative or eff_source_type in ("assistant_inferred", "untrusted_external"):
                        raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be re-entered by inferred/external writes")
                    for tr in trows:
                        if str(tr["target_type"]) != "fact" or str(tr["target_id"]) != fkey:
                            raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be recreated under another entity or key")

            # Enforce per-slot deletion replay cut-off (blocks pre-deletion or undated non-user_direct replays).
            _enforce_remember_slot_cutoff(
                con,
                space=eff_space,
                project_id=pid,
                slot=fkey,
                observed_at_iso=obs_iso,
                valid_from_iso=vf_iso,
                eff_source_type=eff_source_type,
                confirmed=confirmed,
                is_tentative=is_tentative,
                allow_tombstoned_recreate=allow_tombstoned_recreate,
                is_fact=True,
            )

            existing = con.execute(
                """
                SELECT f.*, s.author AS source_author, s.content AS source_content
                FROM facts f JOIN sources s ON s.id = f.source_id
                WHERE f.space = ? AND f.key = ?
                """,
                (eff_space, fkey),
            ).fetchone()
            fact_target_status = "inbox" if is_tentative else "current"
            if (
                existing is not None
                and existing["status"] == fact_target_status
                and existing["epistemic"] == eff_epistemic
                and existing["value"] == fval
                and existing["unit"] == funit
                and existing["confidence"] == confidence
                and existing["project_id"] == pid
                and existing["source_content"] == src_body
                and existing["source_author"] == src_author
                and existing["expires_at"] == ex_iso
                and existing["valid_from"] == vf_iso
            ):
                last = con.execute(
                    "SELECT seq, change_id FROM write_log WHERE space = ? AND target_type = 'fact' AND target_id = ? ORDER BY seq DESC LIMIT 1",
                    (eff_space, fkey),
                ).fetchone()
                con.rollback()
                return {
                    "status": "applied",
                    "action": "unchanged",
                    "entity": "fact",
                    "space": eff_space,
                    "id": fkey,
                    "value": existing["value"],
                    "unit": existing["unit"],
                    "confidence": existing["confidence"],
                    "project_id": existing["project_id"],
                    "source_id": existing["source_id"],
                    "version": int(existing["version"]),
                    "seq": int(last["seq"]) if last else 0,
                    "change_id": last["change_id"] if last else "",
                    "idempotent_replay": True,
                }

            if (
                existing is not None
                and existing["status"] == "current"
                and (
                    is_tentative
                    or (
                        existing["confidence"] == "user_confirmed"
                        and (not confirmed or eff_source_type in ("assistant_inferred", "untrusted_external"))
                    )
                )
            ):
                raise LedgerError(
                    "ERR_AUTHORITY_BLOCKED: unconfirmed, tentative, inferred, or external writes cannot overwrite a user_confirmed fact "
                    "(pass --confirmed or use `brill-brain correct`)"
                )

            eff_loc_fact = eff_source_location
            if linked_turn_content and "#key:" in eff_loc_fact and "|hmac:" not in eff_loc_fact and not is_trivial_scalar_value(linked_turn_content):
                from brill_brain.sessions.store import _turn_trim_hash16

                th_f = make_tombstone_content_hash_in_tx(con, linked_turn_content)
                if th_f.startswith("hmac:"):
                    eff_loc_fact = f"{eff_loc_fact}|{th_f}"
                if "|pt:" not in eff_loc_fact:
                    pt16_f = _turn_trim_hash16(linked_turn_content, read_vault_hmac_key(con))
                    if pt16_f:
                        eff_loc_fact = f"{eff_loc_fact}|pt:{pt16_f}"
            src_id = _unique_source_id()
            _insert_source(
                con,
                source_id=src_id,
                kind=src_kind,
                author=src_author,
                title=f"Source for fact {fkey}",
                content=src_body,
                location=eff_loc_fact,
                project_id=pid,
                space=eff_space,
                now=now,
                source_type=eff_source_type,
                index_fts=(not is_tentative),
            )

            if existing is None:
                version = 1
                con.execute(
                    """
                    INSERT INTO facts (
                        key, value, unit, status, confidence, project_id, source_id, quote, version,
                        created_at, updated_at, updated_by, space, epistemic, source_type,
                        applicability, observed_at, valid_from, expires_at, inbox_expires_at, content_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fkey, fval, funit, fact_target_status, confidence, pid, src_id, src_body, now, now, agent,
                        eff_space, eff_epistemic, eff_source_type, applicability, eff_obs, vf_iso, ex_iso, inbox_ex_iso, chash,
                    ),
                )
                action_label = "quarantined" if is_tentative else "created"
            else:
                version = int(existing["version"]) + 1
                if existing["status"] == "current":
                    con.execute(
                        """
                        INSERT INTO fact_history (fact_key, version, old_value, new_value, reason, source_id, changed_by, changed_at, space)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (fkey, version, existing["value"], fval, "updated via remember", existing["source_id"], agent, now, eff_space),
                    )
                    action_label = "superseded"
                else:
                    action_label = "quarantined" if is_tentative else "recreated"
                if existing["status"] == "forgotten" and not is_tentative:
                    # Retire key-ID tombstones for this authorised fresh incarnation while preserving all erased content_sha256 tombstones!
                    con.execute(
                        """
                        UPDATE content_tombstones
                        SET target_id = '__retired__:' || target_id
                        WHERE space = ? AND target_type = 'fact' AND lower(target_id) = lower(?)
                        """,
                        (eff_space, fkey),
                    )
                con.execute(
                    """
                    UPDATE facts
                    SET value = ?, unit = ?, status = ?, confidence = ?, project_id = ?,
                        source_id = ?, quote = ?, version = ?, updated_at = ?, updated_by = ?,
                        epistemic = ?, source_type = ?, applicability = ?, observed_at = ?,
                        valid_from = ?, expires_at = ?, inbox_expires_at = ?, content_sha256 = ?
                    WHERE space = ? AND key = ?
                    """,
                    (
                        fval, funit, fact_target_status, confidence, pid, src_id, src_body, version, now, agent,
                        eff_epistemic, eff_source_type, applicability, eff_obs, vf_iso, ex_iso, inbox_ex_iso, chash,
                        eff_space, fkey,
                    ),
                )

            if not is_tentative:
                _upsert_fts(
                    con,
                    entity="fact",
                    ref_id=fkey,
                    space=eff_space,
                    project_id=pid,
                    kind="fact",
                    title=f"{fkey} {fkey.replace('.', ' ').replace('_', ' ')}",
                    body=f"{fval} {funit} {src_body}".strip(),
                )
            else:
                _delete_fts(con, "fact", fkey, eff_space)

            payload = {
                "op": "remember_fact",
                "space": eff_space,
                "key": fkey,
                "value": fval,
                "unit": funit,
                "confidence": confidence,
                "project": pid,
                "version": version,
            }
            cid = change_id or _unique_change_id(agent, "fact")
            receipt = {
                "status": "applied",
                "action": action_label,
                "entity": "fact",
                "space": eff_space,
                "id": fkey,
                "value": fval,
                "unit": funit,
                "confidence": confidence,
                "project_id": pid,
                "source_id": src_id,
                "version": version,
            }
            out = _log_write(
                con,
                change_id=cid,
                agent=agent,
                intent=f"Remember fact {fkey}",
                op="remember_fact",
                target_type="fact",
                target_id=fkey,
                payload=payload,
                receipt=receipt,
                now=now,
                space=eff_space,
            )
            con.commit()
            _retry_pending_ledger_scrub(con)
            _refresh_overview(instance_dir)
            return out

        # Record write
        if kind not in STORABLE_RECORD_KINDS:
            raise LedgerError(f"invalid kind {kind!r}; choose from {', '.join(sorted(STORABLE_RECORD_KINDS))} or 'fact'")
        body = text.strip()
        if not body:
            raise LedgerError("memory text cannot be empty")
        rec_title = _one_line(title or body)
        rec_status = "inbox" if is_tentative else _validate_writable_status(status or ("open" if kind == "action" else "active"))
        src_body = (source_text or body).strip()
        chash = normalize_content_hash(body)

        clean_rid = _validate_record_id(record_id) if record_id else None

        # Enforce same-space content tombstones across entities/kinds (preserving explicit same-kind recreation
        # and ignoring legacy trivial-scalar tombstones).
        r_tomb_cands = tombstone_content_hashes_for_lookup(con, body)
        if r_tomb_cands and not (allow_tombstoned_recreate and confirmed):
            ph_t = ",".join("?" for _ in r_tomb_cands)
            trows = con.execute(
                f"SELECT target_type, target_id FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph_t})",
                (eff_space, *r_tomb_cands),
            ).fetchall()
            if trows:
                if is_tentative or eff_source_type in ("assistant_inferred", "untrusted_external"):
                    raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be re-entered by inferred/external writes")
                for tr in trows:
                    if str(tr["target_type"]) != "record":
                        raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be recreated under another entity")
                    tid_t = str(tr["target_id"] or "")
                    if clean_rid and tid_t and clean_rid.lower() != tid_t.lower():
                        raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be recreated under a different record id")
                    trec = con.execute("SELECT kind, project_id FROM records WHERE id = ?", (tid_t,)).fetchone()
                    if trec is None or str(trec["kind"]) != kind or str(trec["project_id"]) != pid:
                        raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be recreated under another kind or project")

        norm_subj = normalize_slug(subject)
        eff_slot = normalize_slug(slot) if (slot and is_single_valued_slot(slot)) else (
            norm_subj if (norm_subj and is_single_valued_slot(norm_subj)) else None
        )
        if eff_slot is not None:
            _enforce_remember_slot_cutoff(
                con,
                space=eff_space,
                project_id=pid,
                slot=eff_slot,
                observed_at_iso=obs_iso,
                valid_from_iso=vf_iso,
                eff_source_type=eff_source_type,
                confirmed=confirmed,
                is_tentative=is_tentative,
                allow_tombstoned_recreate=allow_tombstoned_recreate,
                is_fact=False,
            )
        tag_list = list(dict.fromkeys([*(t.strip().lower() for t in tags if t.strip()), *([norm_subj] if norm_subj and eff_slot is None else [])]))
        key_list = list(dict.fromkeys(k.strip() for k in keys if k.strip()))
        just_list = list(dict.fromkeys(j.strip() for j in justified_by if j.strip()))

        existing = None
        if clean_rid:
            existing = con.execute(
                """
                SELECT r.*, s.author AS source_author, s.content AS source_content, s.location AS source_location
                FROM records r JOIN sources s ON s.id = r.source_id
                WHERE lower(r.id) = lower(?)
                """,
                (clean_rid,),
            ).fetchone()
            if existing is not None and str(existing["space"]) != eff_space:
                raise LedgerError(
                    f"ERR_SCOPE_MISMATCH: record {clean_rid!r} belongs to space {existing['space']!r}, not {eff_space!r}"
                )
            if (
                existing is not None
                and existing["status"] not in ("forgotten", "inbox")
                and (
                    is_tentative
                    or (
                        existing["confidence"] == "user_confirmed"
                        and eff_source_type in ("assistant_inferred", "untrusted_external")
                    )
                )
            ):
                raise LedgerError("ERR_AUTHORITY_BLOCKED: tentative, inferred, or external writes cannot overwrite a settled record")

        # Preserve existing standing metadata on explicit record_id replays when standing is omitted (standing=None).
        if standing is None and existing is not None and existing["status"] != "forgotten" and int(existing["standing"] or 0) == 1:
            eff_standing = True
            if triggers is not None:
                try:
                    trig_list = validate_standing_triggers(raw_triggers)
                except TruthValidationError as exc:
                    raise LedgerError(str(exc)) from exc
            else:
                try:
                    trig_list = list(json.loads(existing["triggers_json"] or "[]"))
                except ValueError:
                    trig_list = []
        else:
            eff_standing = bool(standing)
            trig_list = validated_triggers if eff_standing else list(dict.fromkeys(t.strip().lower() for t in raw_triggers if t.strip()))
        if eff_standing:
            if kind != "constraint":
                raise LedgerError("ERR_STANDING_INVALID: standing=True is permitted only on kind='constraint'")
            if not (confirmed and eff_source_type == "user_direct") or is_tentative:
                raise LedgerError("ERR_STANDING_PROVENANCE: standing constraints require confirmed user_direct provenance")
            try:
                trig_list = validate_standing_triggers(trig_list)
            except TruthValidationError as exc:
                raise LedgerError(str(exc)) from exc
        trig_json = json.dumps(trig_list)

        eff_loc_rec = eff_source_location
        if linked_turn_content and "#key:" in eff_loc_rec and "|hmac:" not in eff_loc_rec and not is_trivial_scalar_value(linked_turn_content):
            from brill_brain.sessions.store import _turn_trim_hash16

            th_r = make_tombstone_content_hash_in_tx(con, linked_turn_content)
            if th_r.startswith("hmac:"):
                eff_loc_rec = f"{eff_loc_rec}|{th_r}"
            if "|pt:" not in eff_loc_rec:
                pt16_r = _turn_trim_hash16(linked_turn_content, read_vault_hmac_key(con))
                if pt16_r:
                    eff_loc_rec = f"{eff_loc_rec}|pt:{pt16_r}"

        if not clean_rid:
            existing = con.execute(
                """
                SELECT r.*, s.author AS source_author, s.content AS source_content, s.location AS source_location
                FROM records r JOIN sources s ON s.id = r.source_id
                WHERE r.space = ? AND r.kind = ? AND r.project_id = ? AND r.title = ? AND r.body = ?
                  AND r.status = ? AND r.confidence = ? AND r.next_step = ? AND r.due_date = ? AND r.owner = ?
                  AND r.standing = ? AND COALESCE(r.triggers_json, '[]') = ?
                  AND COALESCE(r.subject, '') = ? AND COALESCE(r.valid_from, '') = ? AND COALESCE(r.expires_at, '') = ?
                  AND s.content = ? AND s.author = ? AND COALESCE(s.location, '') = ?
                  AND r.status != 'forgotten'
                ORDER BY r.updated_at DESC LIMIT 1
                """,
                (
                    eff_space, kind, pid, rec_title, body, rec_status, confidence,
                    next_step.strip(), due_date.strip(), owner.strip(),
                    int(eff_standing), trig_json,
                    (norm_subj or ""), (vf_iso or ""), (ex_iso or ""),
                    src_body, src_author, eff_loc_rec,
                ),
            ).fetchone()

        if (
            existing is not None
            and existing["status"] != "forgotten"
            and existing["space"] == eff_space
            and existing["kind"] == kind
            and existing["project_id"] == pid
            and existing["title"] == rec_title
            and existing["body"] == body
            and existing["status"] == rec_status
            and existing["confidence"] == confidence
            and existing["next_step"] == next_step.strip()
            and existing["due_date"] == due_date.strip()
            and existing["owner"] == owner.strip()
            and int(existing["standing"] or 0) == int(eff_standing)
            and str(existing["triggers_json"] or "[]") == trig_json
            and str(existing["subject"] or "") == (norm_subj or "")
            and str(existing["valid_from"] or "") == (vf_iso or "")
            and str(existing["expires_at"] or "") == (ex_iso or "")
            and existing["source_content"] == src_body
            and existing["source_author"] == src_author
            and (
                clean_rid is not None
                or str(existing["source_location"] or "") == eff_loc_rec
            )
        ):
            last = con.execute(
                "SELECT seq, change_id FROM write_log WHERE target_type = 'record' AND target_id = ? ORDER BY seq DESC LIMIT 1",
                (existing["id"],),
            ).fetchone()
            con.rollback()
            return {
                "status": "applied",
                "action": "unchanged",
                "entity": "record",
                "space": eff_space,
                "kind": existing["kind"],
                "id": existing["id"],
                "title": existing["title"],
                "record_status": existing["status"],
                "confidence": existing["confidence"],
                "project_id": existing["project_id"],
                "source_id": existing["source_id"],
                "version": int(existing["version"]),
                "seq": int(last["seq"]) if last else 0,
                "change_id": last["change_id"] if last else "",
                "idempotent_replay": True,
            }

        if eff_standing:
            other_standing = int(
                con.execute(
                    "SELECT count(*) FROM records WHERE space = ? AND standing = 1 AND status IN ('active','open','waiting','disputed') AND id != ?",
                    (eff_space, existing["id"] if existing is not None else ""),
                ).fetchone()[0]
            )
            if other_standing >= MAX_STANDING_PER_VAULT:
                raise LedgerError(f"ERR_STANDING_CAP: at most {MAX_STANDING_PER_VAULT} standing constraints per space")

        rid = existing["id"] if (clean_rid and existing is not None) else (clean_rid or _opaque_record_id(kind))
        src_id = _unique_source_id()
        _insert_source(
            con,
            source_id=src_id,
            kind=src_kind,
            author=src_author,
            title=f"Source for {kind} {rid}",
            content=src_body,
            location=eff_loc_rec,
            project_id=pid,
            space=eff_space,
            now=now,
            source_type=eff_source_type,
            index_fts=(not is_tentative and rec_status in LIVE_RECORD_STATUSES),
        )

        if existing is None:
            version = 1
            con.execute(
                """
                INSERT INTO records (
                    id, kind, title, body, status, confidence, project_id, source_id,
                    next_step, due_date, owner, version, created_at, updated_at, updated_by,
                    space, subject, slot, epistemic, source_type, applicability, harness, observed_at,
                    valid_from, expires_at, inbox_expires_at, justified_by_json, keys_json, tags_json,
                    standing, triggers_json, content_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid, kind, rec_title, body, rec_status, confidence, pid, src_id,
                    next_step.strip(), due_date.strip(), owner.strip(), now, now, agent,
                    eff_space, norm_subj, eff_slot, eff_epistemic, eff_source_type, applicability, agent, eff_obs,
                    vf_iso, ex_iso, inbox_ex_iso, json.dumps(just_list), json.dumps(key_list), json.dumps(tag_list),
                    1 if eff_standing else 0, trig_json, chash,
                ),
            )
            action_label = "quarantined" if is_tentative else "created"
        else:
            version = int(existing["version"]) + 1
            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at, space)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, version, existing["title"], existing["body"], "updated via remember", existing["source_id"], agent, now, eff_space),
            )
            con.execute(
                """
                UPDATE records
                SET kind = ?, title = ?, body = ?, status = ?, confidence = ?, project_id = ?,
                    source_id = ?, next_step = ?, due_date = ?, owner = ?, version = ?,
                    updated_at = ?, updated_by = ?, space = ?, subject = ?, slot = ?,
                    epistemic = ?, source_type = ?, applicability = ?, observed_at = ?,
                    valid_from = ?, expires_at = ?, inbox_expires_at = ?, justified_by_json = ?, keys_json = ?,
                    tags_json = ?, standing = ?, triggers_json = ?, content_sha256 = ?
                WHERE id = ?
                """,
                (
                    kind, rec_title, body, rec_status, confidence, pid, src_id,
                    next_step.strip(), due_date.strip(), owner.strip(), version, now, agent,
                    eff_space, norm_subj, eff_slot, eff_epistemic, eff_source_type, applicability, eff_obs,
                    vf_iso, ex_iso, inbox_ex_iso, json.dumps(just_list), json.dumps(key_list), json.dumps(tag_list),
                    1 if eff_standing else 0, trig_json, chash, rid,
                ),
            )
            action_label = "quarantined" if is_tentative else "updated"

        stored_row = con.execute("SELECT * FROM records WHERE id = ?", (rid,)).fetchone()
        if stored_row is not None:
            _sync_record_fts(con, row_to_truth_record(stored_row))

        payload = {
            "op": "remember_record",
            "space": eff_space,
            "id": rid,
            "kind": kind,
            "project": pid,
            "version": version,
        }
        cid = change_id or _unique_change_id(agent, "rec")
        receipt = {
            "status": "applied",
            "action": action_label,
            "entity": "record",
            "space": eff_space,
            "kind": kind,
            "id": rid,
            "title": rec_title,
            "record_status": rec_status,
            "confidence": confidence,
            "project_id": pid,
            "source_id": src_id,
            "version": version,
        }
        out = _log_write(
            con,
            change_id=cid,
            agent=agent,
            intent=f"Remember {kind} {rid}",
            op="remember_record",
            target_type="record",
            target_id=rid,
            payload=payload,
            receipt=receipt,
            now=now,
            space=eff_space,
        )
        con.commit()
        _retry_pending_ledger_scrub(con)
        _refresh_overview(instance_dir)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def _resolve_fact_row(
    con: sqlite3.Connection,
    cfg: BrainConfig,
    target: str,
    *,
    space: str | None = None,
    project: str | None = None,
) -> sqlite3.Row | None:
    if space is not None or project is not None or cfg.scope in ("personal", "work"):
        sp = resolve_space(con, cfg, project_id=project or "general", explicit_space=space)
        return con.execute("SELECT * FROM facts WHERE space = ? AND key = ?", (sp, target)).fetchone()
    rows = con.execute("SELECT * FROM facts WHERE key = ?", (target,)).fetchall()
    if not rows:
        return None
    if len(rows) > 1:
        spaces = ", ".join(sorted(str(r["space"]) for r in rows))
        raise LedgerError(f"ambiguous fact key {target!r} across spaces ({spaces}); pass --space or --project")
    return rows[0]


def correct(
    instance_dir: str | Path,
    target: str,
    new_value: str,
    *,
    space: str | None = None,
    project: str | None = None,
    reason: str = "",
    confirmed: bool = False,
    source_text: str | None = None,
    source_type: str | None = None,
    author: str | None = None,
    agent: str = "assistant",
    expected_version: int | None = None,
    status: str | None = None,
    next_step: str | None = None,
    due_date: str | None = None,
    owner: str | None = None,
    title: str | None = None,
    expires_at: str | None = None,
) -> dict:
    """Supersede an existing fact or update an existing record with full audit history."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    target = target.strip()
    new_val = new_value.strip()
    if not target or not new_val:
        raise LedgerError("target and new value are required")
    if status == "forgotten":
        raise LedgerError("status 'forgotten' is reserved for `brill-brain forget` so redaction and audit logs run")

    try:
        ex_iso = normalize_iso_utc(expires_at)
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc

    now = utc_now()
    src_author = (author or (cfg.principal if confirmed and cfg.principal else agent)).strip() or agent
    src_kind = "user" if confirmed else "agent"
    new_conf = "user_confirmed" if confirmed else "agent_observed"
    eff_source_type = source_type or ("user_direct" if confirmed else "tool_verified")
    if eff_source_type not in VALID_SOURCE_TYPES:
        raise LedgerError(f"invalid source_type: {eff_source_type!r}")
    if eff_source_type == "untrusted_external":
        raise LedgerError("ERR_TAINT_BLOCKED: untrusted_external cannot issue corrections")
    for candidate_text in (new_val, title, source_text, reason, next_step, due_date, owner):
        if contains_secret(candidate_text):
            raise LedgerError("ERR_SECRET_REJECTED: secret material is not permitted in corrections")

    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        scope_bound: Space | None = None
        if space is not None or project is not None or cfg.scope in ("personal", "work"):
            scope_bound = resolve_space(con, cfg, project_id=project or "general", explicit_space=space)
        fact = _resolve_fact_row(con, cfg, target, space=space, project=project)
        rec = con.execute("SELECT * FROM records WHERE id = ?", (target,)).fetchone()
        if rec is not None and scope_bound is not None and str(rec["space"]) != scope_bound:
            raise LedgerError(
                f"ERR_SCOPE_MISMATCH: record {target!r} belongs to space {rec['space']!r}, not {scope_bound!r}"
            )
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}: matches both a fact key and a record id")

        if fact is not None:
            _validate_fact_status(status)
            if fact["status"] == "forgotten":
                raise LedgerError(f"fact {target!r} was forgotten; use remember to store a fresh fact")
            if fact["epistemic"] == "settled" and eff_source_type == "assistant_inferred":
                raise LedgerError("ERR_AUTHORITY_BLOCKED: assistant_inferred cannot overwrite a settled fact")
            if expected_version is not None and int(fact["version"]) != expected_version:
                raise LedgerError(f"version conflict on fact {target!r}: expected {expected_version}, got {fact['version']}")
            fspace = str(fact["space"])
            _enforce_remember_slot_cutoff(
                con,
                space=fspace,
                project_id=str(fact["project_id"]),
                slot=target,
                observed_at_iso=None,
                valid_from_iso=None,
                eff_source_type=eff_source_type,
                confirmed=confirmed,
                is_tentative=False,
                allow_tombstoned_recreate=False,
                is_fact=True,
            )
            c_tomb_cands = tombstone_content_hashes_for_lookup(con, new_val)
            if c_tomb_cands:
                ph_t = ",".join("?" for _ in c_tomb_cands)
                trow = con.execute(
                    f"SELECT 1 FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph_t}) LIMIT 1",
                    (fspace, *c_tomb_cands),
                ).fetchone()
                if trow is not None:
                    raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be restored via correct()")
            fact_is_live_settled = fact["epistemic"] == "settled" and fact["status"] in ("current", "disputed")
            version = int(fact["version"]) + 1
            src_body = (source_text or f"Corrected {target}: {new_val}. {reason}".strip()).strip()
            src_id = _unique_source_id()
            _insert_source(
                con,
                source_id=src_id,
                kind=src_kind,
                author=src_author,
                title=f"Correction for fact {target}",
                content=src_body,
                location="",
                project_id=fact["project_id"],
                space=fspace,
                now=now,
                source_type=eff_source_type,
                index_fts=fact_is_live_settled,
            )
            con.execute(
                """
                INSERT INTO fact_history (fact_key, version, old_value, new_value, reason, source_id, changed_by, changed_at, space)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (target, version, fact["value"], new_val, reason.strip(), fact["source_id"], agent, now, fspace),
            )
            con.execute(
                """
                UPDATE facts
                SET value = ?, confidence = ?, source_type = ?, source_id = ?, quote = ?,
                    version = ?, updated_at = ?, updated_by = ?, expires_at = ?, content_sha256 = ?
                WHERE space = ? AND key = ?
                """,
                (
                    new_val, new_conf, eff_source_type, src_id, src_body, version, now, agent,
                    ex_iso if expires_at is not None else fact["expires_at"],
                    normalize_content_hash(new_val), fspace, target,
                ),
            )
            # Retire any active temporary overrides on the replaced base fact
            con.execute(
                "UPDATE fact_overrides SET status = 'superseded', updated_at = ?, updated_by = ? WHERE space = ? AND fact_key = ? AND status = 'active'",
                (now, agent, fspace, target),
            )
            if fact_is_live_settled:
                _upsert_fts(
                    con,
                    entity="fact",
                    ref_id=target,
                    space=fspace,
                    project_id=fact["project_id"],
                    kind="fact",
                    title=f"{target} {target.replace('.', ' ').replace('_', ' ')}",
                    body=f"{new_val} {fact['unit']} {src_body}".strip(),
                )
            else:
                _delete_fts(con, "fact", target, fspace)
            payload = {"op": "correct_fact", "space": fspace, "key": target, "version": version}
            cid = _unique_change_id(agent, "corr")
            receipt = {
                "status": "applied",
                "action": "corrected",
                "entity": "fact",
                "space": fspace,
                "id": target,
                "old_value": fact["value"],
                "value": new_val,
                "confidence": new_conf,
                "source_id": src_id,
                "version": version,
            }
            out = _log_write(
                con,
                change_id=cid,
                agent=agent,
                intent=f"Correct fact {target}",
                op="correct_fact",
                target_type="fact",
                target_id=target,
                payload=payload,
                receipt=receipt,
                now=now,
                space=fspace,
            )
            con.commit()
            _retry_pending_ledger_scrub(con)
            _refresh_overview(instance_dir)
            return out

        if rec is not None:
            if rec["status"] == "forgotten":
                raise LedgerError(f"record {target!r} was forgotten")
            if int(rec["standing"]) == 1 and not (confirmed and eff_source_type == "user_direct"):
                raise LedgerError("ERR_STANDING_PROVENANCE: only confirmed user_direct corrections may modify a standing constraint")
            if rec["kind"] in POLICY_KINDS and eff_source_type in ("assistant_inferred", "untrusted_external"):
                raise LedgerError("ERR_AUTHORITY_BLOCKED: inferred or external corrections cannot modify policy records")
            if rec["epistemic"] == "settled" and eff_source_type == "assistant_inferred":
                raise LedgerError("ERR_AUTHORITY_BLOCKED: assistant_inferred cannot overwrite a settled record")
            if expected_version is not None and int(rec["version"]) != expected_version:
                raise LedgerError(f"version conflict on record {target!r}: expected {expected_version}, got {rec['version']}")
            rspace = str(rec["space"])
            rec_slot = rec["slot"] or (rec["subject"] if is_single_valued_slot(rec["subject"]) else None)
            if rec_slot is not None:
                _enforce_remember_slot_cutoff(
                    con,
                    space=rspace,
                    project_id=str(rec["project_id"]),
                    slot=str(rec_slot),
                    observed_at_iso=None,
                    valid_from_iso=None,
                    eff_source_type=eff_source_type,
                    confirmed=confirmed,
                    is_tentative=False,
                    allow_tombstoned_recreate=False,
                    is_fact=False,
                )
            rc_tomb_cands = tombstone_content_hashes_for_lookup(con, new_val)
            if rc_tomb_cands:
                ph_t = ",".join("?" for _ in rc_tomb_cands)
                trow = con.execute(
                    f"SELECT 1 FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph_t}) LIMIT 1",
                    (rspace, *rc_tomb_cands),
                ).fetchone()
                if trow is not None:
                    raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be restored via correct()")
            version = int(rec["version"]) + 1
            rec_status = _validate_writable_status(status) if status is not None else rec["status"]
            nxt = next_step.strip() if next_step is not None else rec["next_step"]
            due = due_date.strip() if due_date is not None else rec["due_date"]
            own = owner.strip() if owner is not None else rec["owner"]
            src_body = (source_text or f"Corrected {target}: {new_val}. {reason}".strip()).strip()
            rec_is_live_settled = rec["epistemic"] == "settled" and rec_status in LIVE_RECORD_STATUSES
            src_id = _unique_source_id()
            _insert_source(
                con,
                source_id=src_id,
                kind=src_kind,
                author=src_author,
                title=f"Correction for {target}",
                content=src_body,
                location="",
                project_id=rec["project_id"],
                space=rspace,
                now=now,
                source_type=eff_source_type,
                index_fts=rec_is_live_settled,
            )
            if title is not None:
                new_title = _one_line(title)
            elif rec["title"] == _one_line(rec["body"]):
                new_title = _one_line(new_val)
            else:
                new_title = rec["title"]

            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at, space)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (target, version, rec["title"], rec["body"], reason.strip(), rec["source_id"], agent, now, rspace),
            )
            con.execute(
                """
                UPDATE records
                SET title = ?, body = ?, status = ?, confidence = ?, source_type = ?, source_id = ?, next_step = ?,
                    due_date = ?, owner = ?, version = ?, updated_at = ?, updated_by = ?, expires_at = ?, content_sha256 = ?
                WHERE id = ?
                """,
                (
                    new_title, new_val, rec_status, new_conf, eff_source_type, src_id, nxt,
                    due, own, version, now, agent, ex_iso if expires_at is not None else rec["expires_at"],
                    normalize_content_hash(new_val), target,
                ),
            )
            updated_row = con.execute("SELECT * FROM records WHERE id = ?", (target,)).fetchone()
            if updated_row is not None:
                _sync_record_fts(con, row_to_truth_record(updated_row))
            payload = {"op": "correct_record", "space": rspace, "id": target, "version": version}
            cid = _unique_change_id(agent, "corr")
            receipt = {
                "status": "applied",
                "action": "corrected",
                "entity": "record",
                "space": rspace,
                "kind": rec["kind"],
                "id": target,
                "title": new_title,
                "old_body": rec["body"],
                "body": new_val,
                "record_status": rec_status,
                "confidence": new_conf,
                "source_id": src_id,
                "version": version,
            }
            out = _log_write(
                con,
                change_id=cid,
                agent=agent,
                intent=f"Correct record {target}",
                op="correct_record",
                target_type="record",
                target_id=target,
                payload=payload,
                receipt=receipt,
                now=now,
                space=rspace,
            )
            con.commit()
            _retry_pending_ledger_scrub(con)
            _refresh_overview(instance_dir)
            return out

        raise LedgerError(f"no fact or record found with id/key {target!r}")
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def _persist_truth_record(con: sqlite3.Connection, rec: TruthRecord, *, is_new: bool, agent: str, now: str) -> None:
    if is_new:
        con.execute(
            """
            INSERT INTO records (
                id, kind, title, body, status, confidence, project_id, source_id,
                next_step, due_date, owner, version, created_at, updated_at, updated_by,
                space, subject, slot, epistemic, source_type, applicability, harness, observed_at,
                valid_from, expires_at, inbox_expires_at, supersedes, superseded_by, overrides_target,
                conflicts_with_json, justified_by_json, keys_json, tags_json, standing, triggers_json,
                deictic_anchor, content_sha256
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                rec.id, rec.kind, rec.title, rec.body, rec.status, rec.confidence, rec.project_id, rec.source_id,
                rec.next_step, rec.due_date, rec.owner, rec.version, rec.created_at or now, rec.updated_at or now,
                rec.updated_by or agent, rec.space, rec.subject, rec.slot, rec.epistemic, rec.source_type,
                rec.applicability, rec.harness, rec.observed_at or now, rec.valid_from, rec.expires_at,
                rec.inbox_expires_at, rec.supersedes, rec.superseded_by, rec.overrides_target,
                json.dumps(rec.conflicts_with), json.dumps(rec.justified_by), json.dumps(rec.keys),
                json.dumps(rec.tags), 1 if rec.standing else 0, json.dumps(rec.triggers),
                rec.deictic_anchor, rec.content_sha256,
            ),
        )
    else:
        con.execute(
            """
            UPDATE records
            SET kind = ?, title = ?, body = ?, status = ?, confidence = ?, project_id = ?,
                next_step = ?, due_date = ?, owner = ?, version = ?, updated_at = ?, updated_by = ?,
                subject = ?, slot = ?, epistemic = ?, source_type = ?, applicability = ?,
                valid_from = ?, expires_at = ?, inbox_expires_at = ?, supersedes = ?, superseded_by = ?,
                overrides_target = ?, conflicts_with_json = ?, justified_by_json = ?, keys_json = ?,
                tags_json = ?, standing = ?, triggers_json = ?, deictic_anchor = ?, content_sha256 = ?
            WHERE id = ?
            """,
            (
                rec.kind, rec.title, rec.body, rec.status, rec.confidence, rec.project_id,
                rec.next_step, rec.due_date, rec.owner, rec.version, rec.updated_at or now,
                rec.updated_by or agent, rec.subject, rec.slot, rec.epistemic, rec.source_type,
                rec.applicability, rec.valid_from, rec.expires_at, rec.inbox_expires_at,
                rec.supersedes, rec.superseded_by, rec.overrides_target,
                json.dumps(rec.conflicts_with), json.dumps(rec.justified_by), json.dumps(rec.keys),
                json.dumps(rec.tags), 1 if rec.standing else 0, json.dumps(rec.triggers),
                rec.deictic_anchor, rec.content_sha256, rec.id,
            ),
        )
    _sync_record_fts(con, rec, is_new=is_new)


def _load_reconcile_candidates(
    con: sqlite3.Connection,
    eff_space: Space,
    pid: str,
    norm_event: MemoryEvent,
    rec_mod,
) -> tuple[list[TruthRecord], set[str], set[str], dict[str, str]]:
    """Bounded O(log N) candidate + tombstone + slot cut-off pre-fetch for reconcile_event()."""
    tomb_ids: set[str] = set()
    tomb_hashes: set[str] = set()
    slot_cutoffs: dict[str, str] = {}
    content_hash = normalize_content_hash(norm_event.content)

    tid_row = con.execute(
        "SELECT target_id FROM content_tombstones WHERE space = ? AND target_type = 'record' AND lower(target_id) = lower(?) LIMIT 1",
        (eff_space, norm_event.event_id),
    ).fetchone()
    if tid_row and tid_row["target_id"]:
        tomb_ids.add(str(tid_row["target_id"]))
    c_lookup = tombstone_content_hashes_for_lookup(con, norm_event.content)
    if c_lookup:
        ph_t = ",".join("?" for _ in c_lookup)
        th_row = con.execute(
            f"SELECT content_sha256 FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph_t}) LIMIT 1",
            (eff_space, *c_lookup),
        ).fetchone()
        if th_row and th_row["content_sha256"] and content_hash:
            tomb_hashes.add(content_hash)

    slot_preview, _subj_preview, _tags_preview = rec_mod._classify_slot_subject_tags(norm_event)
    if slot_preview is not None:
        shash, cutoff_iso = _load_slot_tombstone_cutoff(con, eff_space, pid, slot_preview)
        if shash and cutoff_iso:
            slot_cutoffs[shash] = cutoff_iso

    if (
        norm_event.kind in ("chatter", "ephemeral")
        or norm_event.epistemic == "raw"
        or contains_secret(norm_event.content)
        or contains_secret(norm_event.title)
        or contains_secret(norm_event.source_text)
    ):
        return [], tomb_ids, tomb_hashes, slot_cutoffs

    by_id: dict[str, TruthRecord] = {}

    def _add_rows(rows: list[sqlite3.Row]) -> list[TruthRecord]:
        added: list[TruthRecord] = []
        for r in rows:
            rec = row_to_truth_record(r)
            if rec.id not in by_id:
                by_id[rec.id] = rec
                added.append(rec)
        return added

    # 1. Exact / case-insensitive ID collision check
    _add_rows(
        con.execute(
            "SELECT * FROM records WHERE space = ? AND lower(id) = lower(?)",
            (eff_space, norm_event.event_id),
        ).fetchall()
    )

    # 2. Exact active settled content dedup
    if content_hash:
        _add_rows(
            con.execute(
                "SELECT * FROM records WHERE space = ? AND status = 'active' AND epistemic = 'settled' AND content_sha256 = ?",
                (eff_space, content_hash),
            ).fetchall()
        )

    # 3. Active standing rows only when standing cap needs checking (<= 5 rows)
    if norm_event.standing:
        _add_rows(
            con.execute(
                "SELECT * FROM records WHERE space = ? AND standing = 1 AND status = 'active'",
                (eff_space,),
            ).fetchall()
        )

    # 4. Explicit Layer 1 targets (+ walk superseded_by chain to live head)
    for explicit_ref in (norm_event.overrides, norm_event.supersedes):
        if not explicit_ref:
            continue
        cur_ref: str | None = explicit_ref
        hops = 0
        seen_refs: set[str] = set()
        while cur_ref and hops < 64 and cur_ref.lower() not in seen_refs:
            seen_refs.add(cur_ref.lower())
            hops += 1
            found = _add_rows(
                con.execute(
                    "SELECT * FROM records WHERE space = ? AND lower(id) = lower(?)",
                    (eff_space, cur_ref),
                ).fetchall()
            )
            target = found[0] if found else next(
                (r for r in by_id.values() if r.id.lower() == cur_ref.lower()), None
            )
            if target is not None and target.status in ("superseded", "reversed") and target.superseded_by:
                cur_ref = target.superseded_by
            else:
                break

    # Populate slot deletion cut-offs for any hydrated overrides/supersedes targets too!
    for hydrated in by_id.values():
        h_slot = hydrated.slot or (hydrated.subject if is_single_valued_slot(hydrated.subject) else None)
        if h_slot is not None:
            h_shash, h_cutoff = _load_slot_tombstone_cutoff(con, eff_space, hydrated.project_id, h_slot)
            if h_shash and h_cutoff:
                slot_cutoffs[h_shash] = h_cutoff

    # 5. Layer 2 dotted slot matches (also supplies assistant_inferred conflict candidates)
    slot, _subject, _tags = rec_mod._classify_slot_subject_tags(norm_event)
    has_settled_slot_match = False
    if slot is not None:
        slot_rows = con.execute(
            """
            SELECT * FROM records
            WHERE space = ? AND project_id = ? AND slot = ?
              AND status IN ('active', 'open', 'waiting', 'disputed')
            """,
            (eff_space, pid, slot),
        ).fetchall()
        _add_rows(slot_rows)
        has_settled_slot_match = any(str(r["epistemic"]) == "settled" for r in slot_rows)

    # 6. Layer 3 FTS5 top-64 pre-filter (only when settled and Layer 1/2 did not match)
    if (
        norm_event.source_type != "assistant_inferred"
        and norm_event.kind != "hypothesis"
        and norm_event.epistemic != "tentative"
        and not norm_event.overrides
        and not norm_event.supersedes
        and not has_settled_slot_match
    ):
        cand_toks: list[str] = []
        seen_toks: set[str] = set()

        def _push_tok(t: str) -> None:
            clean = t.lower().strip()
            if clean and clean not in seen_toks and clean not in rec_mod._STOPWORDS and re.fullmatch(r"[a-z0-9]+", clean):
                seen_toks.add(clean)
                cand_toks.append(clean)

        for tok in sorted(rec_mod._distinctive_tokens(norm_event.content)):
            _push_tok(tok)
        for raw in rec_mod._raw_tokens(norm_event.content):
            if len(raw) >= 2:
                _push_tok(raw)
        if rec_mod._has_transition_cue(norm_event.content) or norm_event.kind == "correction":
            for tok in list(cand_toks):
                for ring_idx in rec_mod._IMPLICIT_TOK_TO_RING.get(tok, ()):
                    for sibling in sorted(rec_mod._IMPLICIT_BRIDGE_RINGS[ring_idx]):
                        _push_tok(sibling)

        if cand_toks:
            fts_terms = [f'"{t}"*' if len(t) >= 4 else f'"{t}"' for t in cand_toks[:24]]
            fts_query = " OR ".join(fts_terms)
            try:
                if pid != "general":
                    fts_rows = con.execute(
                        """
                        SELECT DISTINCT ref_id FROM search_fts
                        WHERE entity = 'record' AND space = ? AND project_id IN (?, 'general')
                          AND search_fts MATCH ?
                        ORDER BY bm25(search_fts)
                        LIMIT 64
                        """,
                        (eff_space, pid, fts_query),
                    ).fetchall()
                else:
                    fts_rows = con.execute(
                        """
                        SELECT DISTINCT ref_id FROM search_fts
                        WHERE entity = 'record' AND space = ?
                          AND search_fts MATCH ?
                        ORDER BY bm25(search_fts)
                        LIMIT 64
                        """,
                        (eff_space, fts_query),
                    ).fetchall()
            except sqlite3.OperationalError:
                fts_rows = []
            missing_ids = [str(r["ref_id"]) for r in fts_rows if str(r["ref_id"]) not in by_id]
            if missing_ids:
                ph = ",".join("?" for _ in missing_ids)
                _add_rows(
                    con.execute(
                        f"SELECT * FROM records WHERE space = ? AND id IN ({ph})",
                        (eff_space, *missing_ids),
                    ).fetchall()
                )

    # 7. Hydrate dispute peers and reverse overrides (up to 2 hops)
    for _ in range(2):
        peer_ids = sorted(
            {
                peer_id
                for rec in by_id.values()
                for peer_id in rec.conflicts_with
                if peer_id and peer_id not in by_id
            }
        )
        added_any = False
        if peer_ids:
            ph = ",".join("?" for _ in peer_ids)
            if _add_rows(
                con.execute(
                    f"SELECT * FROM records WHERE space = ? AND id IN ({ph})",
                    (eff_space, *peer_ids),
                ).fetchall()
            ):
                added_any = True
        target_ids = sorted(by_id.keys())
        if target_ids:
            ph = ",".join("?" for _ in target_ids)
            if _add_rows(
                con.execute(
                    f"SELECT * FROM records WHERE space = ? AND overrides_target IN ({ph})",
                    (eff_space, *target_ids),
                ).fetchall()
            ):
                added_any = True
        if not added_any:
            break

    return list(by_id.values()), tomb_ids, tomb_hashes, slot_cutoffs


def note(instance_dir: str | Path, event: MemoryEvent, *, enforce_content_tombstones: bool = True) -> dict:
    """Commit-barrier + epistemic-quarantine + 4-layer truth reconciliation + space-scoped idempotency cache."""
    from brill_brain import reconcile as rec_mod

    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")

    has_secondary_secret = any(
        contains_secret(candidate_text)
        for candidate_text in (
            event.source_text,
            event.next_step,
            event.owner,
            event.due_date,
            *event.tags,
            *event.keys,
            *event.triggers,
        )
    )

    now = utc_now()
    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")

        eff_space = resolve_space(con, cfg, project_id=event.project or "general", explicit_space=event.space)
        scoped_actor = f"{eff_space}:{event.harness or 'unknown'}"

        if event.idempotency_key:
            cached = con.execute(
                "SELECT result_json FROM idempotency_keys WHERE actor = ? AND req_id = ?",
                (scoped_actor, event.idempotency_key),
            ).fetchone()
            if cached is not None:
                res = json.loads(cached["result_json"])
                res["idempotent_replay"] = True
                con.rollback()
                return res

        if has_secondary_secret:
            result = {
                "stored": False,
                "status": "rejected",
                "action": "rejected",
                "space": eff_space,
                "item_ids": [],
                "superseded_ids": [],
                "conflict_ids": [],
                "warnings": ["ERR_SECRET_REJECTED: secret material is not permitted in memory"],
                "idempotent_replay": False,
            }
            # Never cache rejected validation/policy outcomes in idempotency_keys.
            con.rollback()
            return result

        pid = _ensure_project(con, event.project or "general", space=eff_space, now=now)

        try:
            ev_ts = parse_iso_utc(event.timestamp)
        except TruthValidationError:
            ev_ts = None

        norm_event = MemoryEvent(
            event_id=event.event_id,
            timestamp=event.timestamp,
            space=eff_space,
            kind=event.kind,
            content=event.content,
            project=pid,
            subject=event.subject,
            slot=event.slot,
            title=event.title,
            harness=event.harness,
            supersedes=event.supersedes,
            overrides=event.overrides,
            expires_at=event.expires_at,
            valid_from=event.valid_from,
            tags=event.tags,
            keys=event.keys,
            epistemic=event.epistemic,
            source_type=event.source_type,
            applicability=event.applicability,
            standing=event.standing,
            triggers=event.triggers,
            justified_by=event.justified_by,
            idempotency_key=event.idempotency_key,
            source_text=event.source_text,
            author=event.author,
            next_step=event.next_step,
            due_date=event.due_date,
            owner=event.owner,
        )

        existing, tomb_ids, tomb_hashes, slot_cutoffs = _load_reconcile_candidates(
            con, eff_space, pid, norm_event, rec_mod
        )

        decision = rec_mod.reconcile_event(
            norm_event,
            existing,
            tomb_ids,
            tomb_hashes,
            now_ts=ev_ts,
            enforce_content_tombstones=enforce_content_tombstones,
            slot_tombstone_cutoffs=slot_cutoffs,
        )

        if decision.new_record is None:
            result = {
                "stored": False,
                "status": decision.action,
                "action": decision.action,
                "space": eff_space,
                "item_ids": [decision.existing_id] if decision.existing_id else [],
                "superseded_ids": [],
                "conflict_ids": [],
                "warnings": list(decision.warnings),
                "idempotent_replay": False,
            }
            # Never cache rejected validation/policy outcomes in idempotency_keys.
            con.rollback()
            return result

        new_rec = decision.new_record
        new_rec.project_id = _ensure_project(con, new_rec.project_id or pid, space=eff_space, now=now)
        src_id = _unique_source_id()
        src_kind = (
            "user" if new_rec.source_type == "user_direct"
            else ("file" if new_rec.source_type == "file_canonical"
                  else ("web" if new_rec.source_type == "untrusted_external" else "agent"))
        )
        src_author = (event.author or (cfg.principal if new_rec.source_type == "user_direct" and cfg.principal else new_rec.harness)).strip() or "assistant"
        _insert_source(
            con,
            source_id=src_id,
            kind=src_kind,
            author=src_author,
            title=f"Source for {new_rec.kind} {new_rec.id}",
            content=(event.source_text or new_rec.body).strip(),
            location="",
            project_id=new_rec.project_id,
            space=eff_space,
            now=new_rec.observed_at or now,
            source_type=new_rec.source_type,
            index_fts=(new_rec.epistemic == "settled" and new_rec.status in LIVE_RECORD_STATUSES),
        )
        new_rec.source_id = src_id
        new_rec.created_at = new_rec.created_at or new_rec.observed_at or now
        new_rec.updated_at = new_rec.updated_at or new_rec.observed_at or now
        new_rec.updated_by = new_rec.updated_by or new_rec.harness

        for upd in decision.updated_existing:
            upd.version = int(upd.version) + 1
            upd.updated_at = new_rec.observed_at or now
            upd.updated_by = new_rec.harness
            _persist_truth_record(con, upd, is_new=False, agent=new_rec.harness, now=now)
            if upd.status in ("superseded", "reversed"):
                con.execute(
                    """
                    INSERT OR REPLACE INTO superseded_tombstones (space, record_id, superseded_by, final_status, superseded_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (eff_space, upd.id, new_rec.id, upd.status, new_rec.observed_at or now),
                )

        _persist_truth_record(con, new_rec, is_new=True, agent=new_rec.harness, now=now)

        receipt = {
            "stored": True,
            "status": decision.action,
            "action": decision.action,
            "entity": "record",
            "space": eff_space,
            "id": new_rec.id,
            "item_ids": [new_rec.id],
            "kind": new_rec.kind,
            "record_status": new_rec.status,
            "epistemic": new_rec.epistemic,
            "superseded_ids": list(decision.superseded_ids),
            "override_target": decision.override_target,
            "conflict_ids": list(decision.conflict_ids),
            "warnings": list(decision.warnings),
            "source_id": src_id,
        }
        cid = _unique_change_id(new_rec.harness or "assistant", "note")
        out = _log_write(
            con,
            change_id=cid,
            agent=new_rec.harness or "assistant",
            intent=f"Note {new_rec.kind} {new_rec.id}",
            op="note_record",
            target_type="record",
            target_id=new_rec.id,
            payload={"op": "note_record", "space": eff_space, "id": new_rec.id, "action": decision.action},
            receipt=receipt,
            now=now,
            space=eff_space,
        )
        if event.idempotency_key:
            con.execute(
                "INSERT OR REPLACE INTO idempotency_keys (actor, req_id, created_at, result_json) VALUES (?, ?, ?, ?)",
                (scoped_actor, event.idempotency_key, now, json.dumps(out, sort_keys=True)),
            )
        con.commit()
        _retry_pending_ledger_scrub(con)
        _refresh_overview(instance_dir)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def override_fact(
    instance_dir: str | Path,
    key: str,
    value: str,
    *,
    expires_at: str,
    valid_from: str | None = None,
    unit: str = "",
    space: str | None = None,
    project: str | None = None,
    reason: str = "",
    confirmed: bool = True,
    source_text: str | None = None,
    author: str | None = None,
    agent: str = "assistant",
) -> dict:
    """Attach a non-destructive temporary override to a live settled fact (base resumes at expires_at)."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    fkey = str(key or "").strip()
    fval = str(value or "").strip()
    if not fkey or not fval:
        raise LedgerError("key and value are required")
    for candidate_text in (fval, source_text, reason, unit):
        if contains_secret(candidate_text):
            raise LedgerError("ERR_SECRET_REJECTED: secret material is not permitted in overrides")
    now = utc_now()
    try:
        vf_iso = normalize_iso_utc(valid_from) or now
        ex_iso = normalize_iso_utc(expires_at)
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc
    if not ex_iso or (parse_iso_utc(vf_iso) or 0) >= (parse_iso_utc(ex_iso) or 0):
        raise LedgerError("override requires a finite expires_at strictly after valid_from")

    src_author = (author or (cfg.principal if confirmed and cfg.principal else agent)).strip() or agent
    src_type = "user_direct" if confirmed else "tool_verified"
    src_kind = "user" if confirmed else "agent"

    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        fact = _resolve_fact_row(con, cfg, fkey, space=space, project=project)
        if fact is None or fact["status"] != "current" or fact["epistemic"] != "settled":
            raise LedgerError(f"no live settled base fact found for key {fkey!r}")
        fspace = str(fact["space"])
        _enforce_remember_slot_cutoff(
            con,
            space=fspace,
            project_id=str(fact["project_id"]),
            slot=fkey,
            observed_at_iso=vf_iso,
            valid_from_iso=vf_iso,
            eff_source_type=src_type,
            confirmed=confirmed,
            is_tentative=False,
            allow_tombstoned_recreate=False,
            is_fact=True,
        )
        ov_cands = tombstone_content_hashes_for_lookup(con, fval)
        if ov_cands:
            ph_t = ",".join("?" for _ in ov_cands)
            trow = con.execute(
                f"SELECT 1 FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph_t}) LIMIT 1",
                (fspace, *ov_cands),
            ).fetchone()
            if trow is not None:
                raise LedgerError("ERR_TOMBSTONED_REPLAY: forgotten content cannot be re-entered via override")
        ov_id = f"ov-{secrets.token_hex(6)}"
        src_id = _unique_source_id()
        src_body = (source_text or f"Temporary override for {fkey}: {fval}. {reason}".strip()).strip()
        _insert_source(
            con,
            source_id=src_id,
            kind=src_kind,
            author=src_author,
            title=f"Override for fact {fkey}",
            content=src_body,
            location="",
            project_id=fact["project_id"],
            space=fspace,
            now=now,
            source_type=src_type,
        )
        con.execute(
            """
            INSERT INTO fact_overrides (
                id, space, fact_key, value, unit, status, source_type, source_id,
                quote, valid_from, expires_at, created_at, updated_at, updated_by
            ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ov_id, fspace, fkey, fval, unit.strip() or fact["unit"], src_type, src_id, src_body, vf_iso, ex_iso, now, now, agent),
        )
        # Keep base fact in search_fts plus add override keywords into fact's searchable text via fact_overrides join at recall time.
        _upsert_fts(
            con,
            entity="fact",
            ref_id=fkey,
            space=fspace,
            project_id=fact["project_id"],
            kind="fact",
            title=f"{fkey} {fkey.replace('.', ' ').replace('_', ' ')}",
            body=f"{fact['value']} {fval} {fact['unit']} {fact['quote']} {src_body}".strip(),
        )
        receipt = {
            "status": "applied",
            "action": "overridden",
            "entity": "fact_override",
            "space": fspace,
            "id": ov_id,
            "fact_key": fkey,
            "value": fval,
            "valid_from": vf_iso,
            "expires_at": ex_iso,
            "source_id": src_id,
        }
        out = _log_write(
            con,
            change_id=_unique_change_id(agent, "ov"),
            agent=agent,
            intent=f"Override fact {fkey}",
            op="override_fact",
            target_type="fact",
            target_id=fkey,
            payload={"op": "override_fact", "space": fspace, "key": fkey, "override_id": ov_id, "expires_at": ex_iso},
            receipt=receipt,
            now=now,
            space=fspace,
        )
        con.commit()
        _refresh_overview(instance_dir)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def settle_inbox(
    instance_dir: str | Path,
    record_id: str,
    *,
    timestamp: str | None = None,
    expires_at: str | None = None,
    actor: str = "human",
) -> dict:
    """Promote a non-expired inbox proposal to settled truth while preserving semantic expires_at."""
    from brill_brain import reconcile as rec_mod

    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    rid = str(record_id or "").strip()
    if not rid:
        raise LedgerError("record_id is required")
    now = normalize_iso_utc(timestamp) or utc_now()
    now_ts = parse_iso_utc(now) or 0.0
    override_exp = normalize_iso_utc(expires_at) if expires_at is not None else None

    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT * FROM records WHERE id = ?", (rid,)).fetchone()
        if row is None:
            raise LedgerError(f"inbox record not found: {rid!r}")
        rec = row_to_truth_record(row)
        if rec.status != "inbox":
            raise LedgerError(f"record {rid!r} is {rec.status!r}, not 'inbox'")
        if rec.inbox_expires_at:
            ib_ts = parse_iso_utc(rec.inbox_expires_at)
            if ib_ts is not None and now_ts >= ib_ts:
                raise LedgerError(f"inbox proposal {rid!r} expired at {rec.inbox_expires_at}")
        sem_exp = override_exp if override_exp is not None else rec.expires_at
        if sem_exp:
            se_ts = parse_iso_utc(sem_exp)
            if se_ts is not None and now_ts >= se_ts:
                raise LedgerError(f"proposal {rid!r} semantic expiry already passed ({sem_exp})")

        others = [
            row_to_truth_record(r)
            for r in con.execute("SELECT * FROM records WHERE space = ? AND id != ?", (rec.space, rid)).fetchall()
        ]
        t_rows = con.execute(
            "SELECT target_type, target_id, content_sha256 FROM content_tombstones WHERE space = ?",
            (rec.space,),
        ).fetchall()
        tomb_ids = {str(r["target_id"]) for r in t_rows if str(r["target_type"]) == "record" and r["target_id"]}
        tomb_hashes = {
            str(r["content_sha256"])
            for r in t_rows
            if r["content_sha256"] and str(r["content_sha256"]) not in TRIVIAL_SCALAR_HASHES
        }
        rec_c_lookup = tombstone_content_hashes_for_lookup(con, rec.body)
        if any(h in tomb_hashes for h in rec_c_lookup):
            raw_rec_ch = normalize_content_hash(rec.body)
            if raw_rec_ch:
                tomb_hashes.add(raw_rec_ch)

        ev = MemoryEvent(
            event_id=rec.id,
            timestamp=rec.observed_at or rec.created_at or now,
            space=rec.space,
            kind=rec.kind,  # type: ignore[arg-type]
            content=rec.body,
            project=rec.project_id,
            subject=rec.subject,
            slot=rec.slot,
            title=rec.title,
            harness=actor,
            supersedes=rec.supersedes,
            overrides=rec.overrides_target,
            expires_at=sem_exp,
            valid_from=rec.valid_from,
            tags=tuple(rec.tags),
            keys=tuple(rec.keys),
            epistemic="settled",
            source_type="user_direct",
            applicability=rec.applicability,
            standing=rec.standing,
            triggers=tuple(rec.triggers),
            justified_by=tuple(rec.justified_by),
        )
        settle_slot_cutoffs: dict[str, str] = {}
        s_slot_preview, _s_subj, _s_tags = rec_mod._classify_slot_subject_tags(ev)
        if s_slot_preview is not None:
            s_shash, s_cutoff = _load_slot_tombstone_cutoff(con, rec.space, rec.project_id, s_slot_preview)
            if s_shash and s_cutoff:
                settle_slot_cutoffs[s_shash] = s_cutoff
        for other_r in others:
            if other_r.id in (rec.overrides_target, rec.supersedes):
                o_slot = other_r.slot or (other_r.subject if is_single_valued_slot(other_r.subject) else None)
                if o_slot is not None:
                    o_shash, o_cutoff = _load_slot_tombstone_cutoff(con, rec.space, other_r.project_id, o_slot)
                    if o_shash and o_cutoff:
                        settle_slot_cutoffs[o_shash] = o_cutoff
        decision = rec_mod.reconcile_event(
            ev,
            others,
            tomb_ids,
            tomb_hashes,
            now_ts=now_ts,
            slot_tombstone_cutoffs=settle_slot_cutoffs,
        )
        if decision.new_record is None:
            raise LedgerError(f"cannot settle {rid!r}: {decision.action} ({'; '.join(decision.warnings)})")

        settled = decision.new_record
        settled.source_id = rec.source_id
        settled.version = int(rec.version) + 1
        settled.created_at = rec.created_at
        settled.updated_at = now
        settled.updated_by = actor
        settled.inbox_expires_at = None
        settled.confidence = "user_confirmed"
        settled.source_type = rec.source_type  # Preserve original source provenance while marking user_confirmed

        for upd in decision.updated_existing:
            upd.version = int(upd.version) + 1
            upd.updated_at = now
            upd.updated_by = actor
            _persist_truth_record(con, upd, is_new=False, agent=actor, now=now)
            if upd.status in ("superseded", "reversed"):
                con.execute(
                    "INSERT OR REPLACE INTO superseded_tombstones (space, record_id, superseded_by, final_status, superseded_at) VALUES (?, ?, ?, ?, ?)",
                    (rec.space, upd.id, settled.id, upd.status, now),
                )
        _persist_truth_record(con, settled, is_new=False, agent=actor, now=now)

        receipt = {
            "status": "applied",
            "action": "settled",
            "entity": "record",
            "space": rec.space,
            "id": settled.id,
            "record_status": settled.status,
            "expires_at": settled.expires_at,
            "superseded_ids": list(decision.superseded_ids),
            "override_target": decision.override_target,
        }
        out = _log_write(
            con,
            change_id=_unique_change_id(actor, "settle"),
            agent=actor,
            intent=f"Settle inbox {rid}",
            op="settle_inbox",
            target_type="record",
            target_id=rid,
            payload={"op": "settle_inbox", "space": rec.space, "id": rid, "version": settled.version},
            receipt=receipt,
            now=now,
            space=rec.space,
        )
        con.commit()
        _refresh_overview(instance_dir)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def resolve_conflict(
    instance_dir: str | Path,
    left_id: str,
    right_id: str,
    resolution: ConflictResolution,
    *,
    timestamp: str | None = None,
    actor: str = "human",
) -> dict:
    """Atomically resolve a mutually disputed pair via keep_left | keep_right | both_true | delete_both."""
    from brill_brain import reconcile as rec_mod

    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    if resolution not in VALID_CONFLICT_RESOLUTIONS:
        raise LedgerError(f"invalid resolution {resolution!r}")
    try:
        now = normalize_iso_utc(timestamp) or utc_now()
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc

    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        lrow = con.execute("SELECT * FROM records WHERE id = ?", (left_id.strip(),)).fetchone()
        rrow = con.execute("SELECT * FROM records WHERE id = ?", (right_id.strip(),)).fetchone()
        if lrow is None or rrow is None:
            raise LedgerError("both left_id and right_id must exist")
        left = row_to_truth_record(lrow)
        right = row_to_truth_record(rrow)
        if left.space != right.space:
            raise LedgerError("cannot resolve records from different spaces")

        all_disputed = [
            row_to_truth_record(r)
            for r in con.execute(
                "SELECT * FROM records WHERE space = ? AND status = 'disputed'",
                (left.space,),
            ).fetchall()
        ]
        try:
            updated, to_tombstone = rec_mod.resolve_dispute(
                left, right, resolution, now, all_records=all_disputed
            )
        except (ValueError, TruthValidationError) as exc:
            raise LedgerError(str(exc)) from exc

        # Enforce standing cap <= MAX_STANDING_PER_VAULT across ALL records transitioning to active!
        activating_standing = sum(1 for u in updated if u.standing and u.status == "active")
        if activating_standing > 0:
            touched_ids = sorted({u.id for u in updated} | set(to_tombstone))
            marks = ",".join("?" for _ in touched_ids)
            other_standing = int(
                con.execute(
                    f"SELECT count(*) FROM records WHERE space = ? AND standing = 1 AND status = 'active' AND id NOT IN ({marks})",
                    (left.space, *touched_ids),
                ).fetchone()[0]
            )
            if other_standing + activating_standing > MAX_STANDING_PER_VAULT:
                raise LedgerError(
                    f"ERR_STANDING_CAP: resolving dispute would exceed {MAX_STANDING_PER_VAULT} active standing rules"
                )

        for rec in updated:
            rec.version = int(rec.version) + 1
            rec.updated_at = now
            rec.updated_by = actor
            _persist_truth_record(con, rec, is_new=False, agent=actor, now=now)
            if rec.status in ("superseded", "reversed"):
                winner = rec.superseded_by or (left.id if rec.id == right.id else right.id)
                con.execute(
                    "INSERT OR REPLACE INTO superseded_tombstones (space, record_id, superseded_by, final_status, superseded_at) VALUES (?, ?, ?, ?, ?)",
                    (rec.space, rec.id, winner, rec.status, now),
                )

        scrub_gen: str | None = None
        if to_tombstone:
            # Reuse the complete transactional record redactor so tags, next_step, history, sources, and write_log are all scrubbed!
            for tid in to_tombstone:
                trow = lrow if tid == left.id else rrow
                _redact_record_in_tx(con, trow, reason_code="conflict_delete", actor=actor, now=now)
            scrub_gen = mark_pending_physical_scrub_in_tx(con, "pending conflict delete scrub")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")

        receipt = {
            "status": "applied",
            "action": "resolved",
            "resolution": resolution,
            "space": left.space,
            "left_id": left.id,
            "right_id": right.id,
            "tombstoned_ids": to_tombstone,
        }
        cid = _unique_change_id(actor, "res")
        out = _log_write(
            con,
            change_id=cid,
            agent=actor,
            intent=f"Resolve dispute {left.id} vs {right.id}",
            op="resolve_conflict",
            target_type="record",
            target_id=left.id,
            payload={"op": "resolve_conflict", "left": left.id, "right": right.id, "resolution": resolution},
            receipt=receipt,
            now=now,
            space=left.space,
        )
        con.commit()
        if scrub_gen is not None:
            _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=receipt, out=out, expected_gen=scrub_gen)
        _refresh_overview(instance_dir)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def retract(
    instance_dir: str | Path,
    target: str,
    *,
    space: str | None = None,
    reason: str = "retracted",
    actor: str = "human",
) -> dict:
    """Mark a fact or record retracted (expires to unknown, never resurrects ancestor, drops from search_fts)."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    target = str(target or "").strip()
    if not target:
        raise LedgerError("target is required")
    now = utc_now()
    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        scope_bound: Space | None = None
        if space is not None or cfg.scope in ("personal", "work"):
            scope_bound = resolve_space(con, cfg, project_id="general", explicit_space=space)
        fact = _resolve_fact_row(con, cfg, target, space=space)
        rec = con.execute("SELECT * FROM records WHERE id = ?", (target,)).fetchone()
        if rec is not None and scope_bound is not None and str(rec["space"]) != scope_bound:
            raise LedgerError(
                f"ERR_SCOPE_MISMATCH: record {target!r} belongs to space {rec['space']!r}, not {scope_bound!r}"
            )
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}")
        if fact is not None:
            fspace = str(fact["space"])
            ver = int(fact["version"]) + 1
            con.execute(
                "UPDATE facts SET status = 'retracted', version = ?, updated_at = ?, updated_by = ? WHERE space = ? AND key = ?",
                (ver, now, actor, fspace, target),
            )
            _delete_fts(con, "fact", target, fspace)
            receipt = {"status": "applied", "action": "retracted", "entity": "fact", "space": fspace, "id": target, "version": ver}
            out = _log_write(
                con,
                change_id=_unique_change_id(actor, "ret"),
                agent=actor,
                intent="Retract fact",
                op="retract_fact",
                target_type="fact",
                target_id=target,
                payload={"op": "retract_fact", "space": fspace, "key": target, "reason": sanitize_reason_code(reason, "retracted")},
                receipt=receipt,
                now=now,
                space=fspace,
            )
            con.commit()
            _refresh_overview(instance_dir)
            return out
        if rec is not None:
            rspace = str(rec["space"])
            ver = int(rec["version"]) + 1
            con.execute(
                "UPDATE records SET status = 'retracted', version = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                (ver, now, actor, target),
            )
            _delete_fts(con, "record", target, rspace)
            receipt = {"status": "applied", "action": "retracted", "entity": "record", "space": rspace, "id": target, "version": ver}
            out = _log_write(
                con,
                change_id=_unique_change_id(actor, "ret"),
                agent=actor,
                intent="Retract record",
                op="retract_record",
                target_type="record",
                target_id=target,
                payload={"op": "retract_record", "space": rspace, "id": target, "reason": sanitize_reason_code(reason, "retracted")},
                receipt=receipt,
                now=now,
                space=rspace,
            )
            con.commit()
            _refresh_overview(instance_dir)
            return out
        raise LedgerError(f"no fact or record found with id/key {target!r}")
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def _redact_fact_in_tx(
    con: sqlite3.Connection,
    fact_row: sqlite3.Row,
    *,
    reason_code: str,
    actor: str,
    now: str,
    out_links: list[str] | None = None,
    out_canaries: list[str] | None = None,
    out_whole_by_sid: dict[str, list[str]] | None = None,
    out_legacy_seq_by_ref: dict[str, list[str]] | None = None,
    out_digit_by_sid: dict[str, list[str]] | None = None,
) -> int:
    fspace = str(fact_row["space"])
    fkey = str(fact_row["key"])
    raw_val = str(fact_row["value"] or "")
    raw_quote = str(fact_row["quote"] or "")
    primary_chash = make_tombstone_content_hash_in_tx(con, raw_val)
    subj_hash = fact_slot_tombstone_hash(fkey)

    # Collect non-trivial erased content hashes AND exact per-source values BEFORE blanking!
    hist_rows = con.execute(
        "SELECT old_value, new_value, source_id FROM fact_history WHERE space = ? AND fact_key = ?",
        (fspace, fkey),
    ).fetchall()
    ov_rows = con.execute(
        "SELECT value, quote, source_id FROM fact_overrides WHERE space = ? AND fact_key = ?",
        (fspace, fkey),
    ).fetchall()
    extra_hashes: set[str] = set()
    phrase_vals: list[str] = [raw_val] if raw_val and raw_val != REDACTED_MARKER else []
    vals_by_src: dict[str, list[str]] = {}
    cur_sid_f = str(fact_row["source_id"] or "")
    if cur_sid_f:
        vals_by_src.setdefault(cur_sid_f, []).extend([v for v in (raw_val, raw_quote) if v and v != REDACTED_MARKER])
    if out_canaries is not None:
        out_canaries.extend([raw_val, raw_quote])
    for hr in hist_rows:
        h_sid = str(hr["source_id"] or "")
        ov_s = str(hr["old_value"] or "")
        if h_sid and ov_s and ov_s != REDACTED_MARKER:
            vals_by_src.setdefault(h_sid, []).append(ov_s)
        for val_s in (ov_s, str(hr["new_value"] or "")):
            if out_canaries is not None and val_s:
                out_canaries.append(val_s)
            if val_s and val_s != REDACTED_MARKER and not is_trivial_scalar_value(val_s):
                phrase_vals.append(val_s)
                h = make_tombstone_content_hash_in_tx(con, val_s)
                if h and h != primary_chash:
                    extra_hashes.add(h)
    for ovr in ov_rows:
        val_s = str(ovr["value"] or "")
        q_s = str(ovr["quote"] or "")
        o_sid = str(ovr["source_id"] or "")
        if o_sid:
            vals_by_src.setdefault(o_sid, []).extend([v for v in (val_s, q_s) if v and v != REDACTED_MARKER])
        if out_canaries is not None:
            if val_s:
                out_canaries.append(val_s)
            if q_s:
                out_canaries.append(q_s)
        if val_s and val_s != REDACTED_MARKER and not is_trivial_scalar_value(val_s):
            phrase_vals.append(val_s)
            h = make_tombstone_content_hash_in_tx(con, val_s)
            if h and h != primary_chash:
                extra_hashes.add(h)

    con.execute(
        """
        INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
        VALUES (?, 'fact', ?, ?, ?, ?, ?, ?)
        """,
        (fspace, fkey, primary_chash, subj_hash, reason_code, actor, now),
    )
    bag_f = slot_bag_tombstone_hash(fkey)
    if bag_f:
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'fact', ?, '', ?, ?, ?, ?)
            """,
            (fspace, f"__slotbag__:{fkey}", bag_f, reason_code, actor, now),
        )
    sm_f = slot_token_macs_in_tx(con, fkey)
    if sm_f:
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'fact', ?, '', ?, ?, ?, ?)
            """,
            (fspace, f"__slotmacs__:{fkey}", sm_f, reason_code, actor, now),
        )
    sm_f_stem = slot_stem_token_macs_in_tx(con, fkey)
    if sm_f_stem:
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'fact', ?, '', ?, ?, ?, ?)
            """,
            (fspace, f"__slotmacs_stem__:{fkey}", sm_f_stem, reason_code, actor, now),
        )
    for eh in sorted(extra_hashes):
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'fact', ?, ?, NULL, ?, ?, ?)
            """,
            (fspace, f"__hist__:{fkey}", eh, reason_code, actor, now),
        )

    # Collect EVERY associated source_id (current, history, overrides, AND prior write_log receipts including displaced inbox sources!)
    wl_sources: set[str] = set()
    for wrow in con.execute(
        "SELECT receipt_json FROM write_log WHERE space = ? AND target_type = 'fact' AND target_id = ?",
        (fspace, fkey),
    ).fetchall():
        try:
            robj = json.loads(str(wrow["receipt_json"] or "{}"))
            sid_w = str(robj.get("source_id") or "")
            if sid_w:
                wl_sources.add(sid_w)
        except (ValueError, TypeError):
            pass
    hist_sources = {str(r["source_id"]) for r in hist_rows if r["source_id"]}
    ov_sources = {str(r["source_id"]) for r in ov_rows if r["source_id"]}
    all_sources = {str(fact_row["source_id"]), *hist_sources, *ov_sources, *wl_sources}
    if out_links is not None or out_canaries is not None or out_whole_by_sid is not None or out_legacy_seq_by_ref is not None or out_digit_by_sid is not None:
        s_links, s_canaries = _collect_source_links_and_canaries(
            con,
            all_sources,
            values_by_source_id=vals_by_src,
            out_whole_by_sid=out_whole_by_sid,
            out_legacy_seq_by_ref=out_legacy_seq_by_ref,
            out_digit_by_sid=out_digit_by_sid,
        )
        if out_links is not None:
            out_links.extend(s_links)
        if out_canaries is not None:
            out_canaries.extend(s_canaries)
    version = int(fact_row["version"]) + 1
    con.execute(
        """
        UPDATE facts
        SET value = ?, unit = '', quote = '', status = 'forgotten', content_sha256 = '',
            expires_at = NULL, inbox_expires_at = NULL, version = ?, updated_at = ?, updated_by = ?
        WHERE space = ? AND key = ?
        """,
        (REDACTED_MARKER, version, now, actor, fspace, fkey),
    )
    con.execute(
        "UPDATE fact_history SET old_value = ?, new_value = ?, reason = ? WHERE space = ? AND fact_key = ?",
        (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, fspace, fkey),
    )
    con.execute(
        "UPDATE fact_overrides SET value = ?, unit = '', quote = '', status = 'forgotten', updated_at = ?, updated_by = ? WHERE space = ? AND fact_key = ?",
        (REDACTED_MARKER, now, actor, fspace, fkey),
    )
    _redact_sources(con, all_sources, now)
    redacted_fact_json = json.dumps({"status": "redacted", "entity": "fact", "space": fspace, "id": fkey})
    con.execute(
        "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND target_type = 'fact' AND target_id = ?",
        (redacted_fact_json, fspace, fkey),
    )
    con.execute(
        "DELETE FROM idempotency_keys WHERE (actor LIKE ? OR actor NOT LIKE '%:%') AND result_json LIKE ?",
        (f"{fspace}:%", f'%"{fkey}"%'),
    )
    _delete_fts(con, "fact", fkey, fspace)
    con.execute(
        "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space) VALUES ('fact', ?, ?, ?, ?, ?)",
        (fkey, reason_code, actor, now, fspace),
    )
    return version


def _redact_record_in_tx(
    con: sqlite3.Connection,
    rec_row: sqlite3.Row,
    *,
    reason_code: str,
    actor: str,
    now: str,
    out_links: list[str] | None = None,
    out_canaries: list[str] | None = None,
    out_whole_by_sid: dict[str, list[str]] | None = None,
    out_legacy_seq_by_ref: dict[str, list[str]] | None = None,
    out_digit_by_sid: dict[str, list[str]] | None = None,
) -> int:
    rspace = str(rec_row["space"])
    rid = str(rec_row["id"])
    raw_body = str(rec_row["body"] or "")
    raw_title = str(rec_row["title"] or "")
    chash = make_tombstone_content_hash_in_tx(con, raw_body)
    eff_slot = rec_row["slot"] or (
        rec_row["subject"] if is_single_valued_slot(rec_row["subject"]) else None
    )
    subj_hash = slot_tombstone_hash(str(rec_row["project_id"]), eff_slot)
    hist_rows = con.execute(
        "SELECT old_title, old_body, source_id FROM record_history WHERE record_id = ?",
        (rid,),
    ).fetchall()
    extra_hashes: set[str] = set()
    phrase_vals_r: list[str] = [v for v in (raw_body, raw_title) if v and v != REDACTED_MARKER]
    vals_by_src_r: dict[str, list[str]] = {}
    cur_sid_r = str(rec_row["source_id"] or "")
    if cur_sid_r:
        vals_by_src_r.setdefault(cur_sid_r, []).extend([v for v in (raw_body, raw_title) if v and v != REDACTED_MARKER])
    if out_canaries is not None:
        out_canaries.extend([raw_body, raw_title])
    for hr in hist_rows:
        ob = str(hr["old_body"] or "")
        ot = str(hr["old_title"] or "")
        h_sid_r = str(hr["source_id"] or "")
        if h_sid_r:
            vals_by_src_r.setdefault(h_sid_r, []).extend([v for v in (ob, ot) if v and v != REDACTED_MARKER])
        if out_canaries is not None:
            if ob:
                out_canaries.append(ob)
            if ot:
                out_canaries.append(ot)
        if ob and ob != REDACTED_MARKER:
            phrase_vals_r.append(ob)
            h = make_tombstone_content_hash_in_tx(con, ob)
            if h and h != chash:
                extra_hashes.add(h)

    con.execute(
        """
        INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
        VALUES (?, 'record', ?, ?, ?, ?, ?, ?)
        """,
        (rspace, rid, chash, subj_hash, reason_code, actor, now),
    )
    bag_r = slot_bag_tombstone_hash(eff_slot)
    if bag_r:
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'record', ?, '', ?, ?, ?, ?)
            """,
            (rspace, f"__slotbag__:{rid}", bag_r, reason_code, actor, now),
        )
    sm_r = slot_token_macs_in_tx(con, eff_slot)
    if sm_r:
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'record', ?, '', ?, ?, ?, ?)
            """,
            (rspace, f"__slotmacs__:{rid}", sm_r, reason_code, actor, now),
        )
    sm_r_stem = slot_stem_token_macs_in_tx(con, eff_slot)
    if sm_r_stem:
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'record', ?, '', ?, ?, ?, ?)
            """,
            (rspace, f"__slotmacs_stem__:{rid}", sm_r_stem, reason_code, actor, now),
        )
    for eh in sorted(extra_hashes):
        con.execute(
            """
            INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at)
            VALUES (?, 'record', ?, ?, NULL, ?, ?, ?)
            """,
            (rspace, f"__hist__:{rid}", eh, reason_code, actor, now),
        )

    wl_sources: set[str] = set()
    for wrow in con.execute(
        "SELECT receipt_json FROM write_log WHERE space = ? AND target_type = 'record' AND target_id = ?",
        (rspace, rid),
    ).fetchall():
        try:
            robj = json.loads(str(wrow["receipt_json"] or "{}"))
            sid_w = str(robj.get("source_id") or "")
            if sid_w:
                wl_sources.add(sid_w)
        except (ValueError, TypeError):
            pass
    hist_sources = {str(r["source_id"]) for r in hist_rows if r["source_id"]}
    all_sources = {str(rec_row["source_id"]), *hist_sources, *wl_sources}
    if out_links is not None or out_canaries is not None or out_whole_by_sid is not None or out_legacy_seq_by_ref is not None or out_digit_by_sid is not None:
        s_links, s_canaries = _collect_source_links_and_canaries(
            con,
            all_sources,
            values_by_source_id=vals_by_src_r,
            out_whole_by_sid=out_whole_by_sid,
            out_legacy_seq_by_ref=out_legacy_seq_by_ref,
            out_digit_by_sid=out_digit_by_sid,
        )
        if out_links is not None:
            out_links.extend(s_links)
        if out_canaries is not None:
            out_canaries.extend(s_canaries)
    version = int(rec_row["version"]) + 1

    # Detach any surviving disputed peer cleanly while strictly upholding MAX_STANDING_PER_VAULT!
    try:
        peers = json.loads(str(rec_row["conflicts_with_json"] or "[]"))
    except ValueError:
        peers = []
    # Also find any disputed peers in this space that still list rid even if reciprocity was asymmetric
    extra_peers = [
        str(r["id"])
        for r in con.execute(
            "SELECT id, conflicts_with_json FROM records WHERE space = ? AND status = 'disputed' AND id != ?",
            (rspace, rid),
        ).fetchall()
        if rid in (json.loads(str(r["conflicts_with_json"] or "[]")) if str(r["conflicts_with_json"] or "").startswith("[") else [])
    ]
    all_peer_ids = list(dict.fromkeys([*(str(x) for x in peers if x and str(x) != rid), *extra_peers]))
    for pid in all_peer_ids:
        prow = con.execute("SELECT * FROM records WHERE id = ?", (pid,)).fetchone()
        if prow is not None and prow["status"] == "disputed":
            try:
                raw_p_list = [x for x in json.loads(str(prow["conflicts_with_json"] or "[]")) if x != rid]
            except ValueError:
                raw_p_list = []
            # Keep only peers that are still live disputed
            p_list: list[str] = []
            for other_id in raw_p_list:
                orow = con.execute("SELECT status FROM records WHERE id = ?", (other_id,)).fetchone()
                if orow is not None and orow["status"] == "disputed":
                    p_list.append(other_id)
            new_st = "disputed" if p_list else "active"
            new_standing = int(prow["standing"])
            if new_st == "active" and new_standing == 1:
                active_standing = int(
                    con.execute(
                        "SELECT count(*) FROM records WHERE space = ? AND standing = 1 AND status = 'active' AND id != ?",
                        (rspace, pid),
                    ).fetchone()[0]
                )
                if active_standing >= MAX_STANDING_PER_VAULT:
                    # Never block hard user erasure and never exceed MAX_STANDING_PER_VAULT active standing rules!
                    new_standing = 0
            con.execute(
                "UPDATE records SET status = ?, standing = ?, conflicts_with_json = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                (new_st, new_standing, json.dumps(p_list), now, actor, pid),
            )
            upd_prow = con.execute("SELECT * FROM records WHERE id = ?", (pid,)).fetchone()
            if upd_prow is not None:
                _sync_record_fts(con, row_to_truth_record(upd_prow))

    con.execute(
        """
        UPDATE records
        SET title = ?, body = ?, next_step = '', owner = '', due_date = '',
            subject = NULL, slot = NULL, keys_json = '[]', tags_json = '[]',
            triggers_json = '[]', conflicts_with_json = '[]', deictic_anchor = NULL,
            content_sha256 = '', standing = 0, status = 'forgotten',
            version = ?, updated_at = ?, updated_by = ?
        WHERE id = ?
        """,
        (REDACTED_MARKER, REDACTED_MARKER, version, now, actor, rid),
    )
    con.execute(
        "UPDATE record_history SET old_title = ?, old_body = ?, reason = ? WHERE record_id = ?",
        (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, rid),
    )
    _redact_sources(con, all_sources, now)
    redacted_rec_json = json.dumps({"status": "redacted", "entity": "record", "space": rspace, "id": rid})
    con.execute(
        "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND target_type = 'record' AND target_id = ?",
        (redacted_rec_json, rspace, rid),
    )
    con.execute(
        "DELETE FROM idempotency_keys WHERE (actor LIKE ? OR actor NOT LIKE '%:%') AND result_json LIKE ?",
        (f"{rspace}:%", f'%"{rid}"%'),
    )
    _delete_fts(con, "record", rid, rspace)
    con.execute(
        "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space) VALUES ('record', ?, ?, ?, ?, ?)",
        (rid, reason_code, actor, now, rspace),
    )
    return version


def forget(
    instance_dir: str | Path,
    target: str,
    *,
    space: str | None = None,
    project: str | None = None,
    reason: str = "",
    agent: str = "assistant",
    timestamp: str | None = None,
    purge_sessions: str = "linked",
) -> dict:
    """Redact and tombstone a fact, record, or session across live vault files with honest verification."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    target = target.strip()
    if not target:
        raise LedgerError("target id or key is required")
    purge_mode = str(purge_sessions or "linked").strip().lower()
    if purge_mode not in ("linked", "matching", "all"):
        raise LedgerError(f"invalid purge_sessions {purge_sessions!r}; choose from linked, matching, all")
    reason_code = sanitize_reason_code(reason, "user_forget")
    try:
        now = normalize_iso_utc(timestamp) or utc_now()
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc

    # Session forget (exact v1 lock-first semantics preserved + cascade promoted ledger rows + scope guard)
    if ":" in target and not FACT_KEY_RE.match(target):
        from brill_brain.sessions.store import collect_session_canaries, forget_session, session_exists

        if space is not None:
            clean_sp = str(space).strip().lower()
            if clean_sp not in VALID_SPACES:
                raise LedgerError(f"invalid space {space!r}; choose from personal, work, general")
            if cfg.scope in ("personal", "work"):
                if clean_sp != cfg.scope:
                    raise LedgerError(f"ERR_SCOPE_MISMATCH: vault scope is {cfg.scope!r}, got {clean_sp!r}")
            else:
                raise LedgerError(
                    f"ERR_SCOPE_MISMATCH: shared session archives are unscoped; omit space or use a dedicated vault to forget {target!r}"
                )
        sess_space = cfg.scope if cfg.scope in ("personal", "work") else "general"

        sid = target.split("#", 1)[0].strip()
        canaries_collection_failed = False
        try:
            sess_canaries = collect_session_canaries(instance_dir, sid)
        except sqlite3.OperationalError:
            sess_canaries = []
            canaries_collection_failed = True

        cascaded_ledger_ids: list[str] = []
        cascaded_canaries: list[str] = []
        ledger_scrub_ok = True
        con = connect_rw(instance_dir)
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute("SELECT 1 FROM records WHERE id = ?", (target,)).fetchone() is not None:
                con.rollback()
                raise LedgerError(f"ambiguous target {target!r}: matches a legacy record id with ':'")
            already_redacted = con.execute(
                "SELECT 1 FROM redactions WHERE target_type = 'session' AND target_id = ?",
                (sid,),
            ).fetchone()
            if not already_redacted and not session_exists(instance_dir, sid):
                con.rollback()
                raise LedgerError(f"session not found: {sid!r}")
            con.execute(
                "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space) VALUES ('session', ?, ?, ?, ?, ?)",
                (sid, reason_code, agent, now, sess_space),
            )
            # Cascade-redact any ledger facts, records, overrides, or history rows promoted from this session!
            sess_src_rows = [
                sr
                for sr in con.execute("SELECT id, location, content FROM sources WHERE redacted_at IS NULL AND location != ''").fetchall()
                if str(sr["location"]).strip() == sid or str(sr["location"]).strip().startswith(f"{sid}#")
            ]
            sess_src_ids = {str(sr["id"]) for sr in sess_src_rows}
            ledger_scrub_gen: str | None = None
            cascaded_any_ledger = False
            if sess_src_ids:
                cascaded_any_ledger = True
                for sr in sess_src_rows:
                    sc = str(sr["content"] or "").strip()
                    if sc and sc != REDACTED_MARKER:
                        cascaded_canaries.append(sc)
                ph = ",".join("?" for _ in sess_src_ids)
                src_params = tuple(sorted(sess_src_ids))
                for frow in con.execute(
                    f"SELECT * FROM facts WHERE status != 'forgotten' AND source_id IN ({ph})",
                    src_params,
                ).fetchall():
                    _redact_fact_in_tx(
                        con,
                        frow,
                        reason_code=reason_code,
                        actor=agent,
                        now=now,
                        out_canaries=cascaded_canaries,
                    )
                    cascaded_ledger_ids.append(str(frow["key"]))
                for rrow in con.execute(
                    f"SELECT * FROM records WHERE status != 'forgotten' AND source_id IN ({ph})",
                    src_params,
                ).fetchall():
                    _redact_record_in_tx(
                        con,
                        rrow,
                        reason_code=reason_code,
                        actor=agent,
                        now=now,
                        out_canaries=cascaded_canaries,
                    )
                    cascaded_ledger_ids.append(str(rrow["id"]))
                # Cascade historical fact_overrides promoted from this session!
                for ovr in con.execute(
                    f"SELECT * FROM fact_overrides WHERE status != 'forgotten' AND source_id IN ({ph})",
                    src_params,
                ).fetchall():
                    oid_c = str(ovr["id"])
                    ov_sp = str(ovr["space"])
                    oval_c = str(ovr["value"] or "")
                    oq_c = str(ovr["quote"] or "")
                    if oval_c and oval_c != REDACTED_MARKER:
                        cascaded_canaries.append(oval_c)
                    if oq_c and oq_c != REDACTED_MARKER:
                        cascaded_canaries.append(oq_c)
                    ch_ov = make_tombstone_content_hash_in_tx(con, oval_c)
                    con.execute(
                        "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, reason_code, actor, forgotten_at) VALUES (?, 'fact', ?, ?, ?, ?, ?)",
                        (ov_sp, oid_c, ch_ov, reason_code, agent, now),
                    )
                    if oval_c and oval_c != REDACTED_MARKER and purge_mode == "matching":
                        record_erased_phrase_tombstones_in_tx(con, space=ov_sp, values=[oval_c], now=now, include_plain_single_words=True)
                    con.execute(
                        "UPDATE fact_overrides SET value = ?, unit = '', quote = '', status = 'forgotten', updated_at = ?, updated_by = ? WHERE id = ?",
                        (REDACTED_MARKER, now, agent, oid_c),
                    )
                    # Refresh base fact FTS5 row so redacted override value is purged from search_fts!
                    ov_fk_c = str(ovr["fact_key"])
                    base_frow = con.execute(
                        "SELECT * FROM facts WHERE space = ? AND key = ?",
                        (ov_sp, ov_fk_c),
                    ).fetchone()
                    if base_frow is not None and base_frow["status"] in ("current", "disputed") and base_frow["epistemic"] == "settled":
                        rem_ovs = con.execute(
                            "SELECT value, quote FROM fact_overrides WHERE space = ? AND fact_key = ? AND status = 'active'",
                            (ov_sp, ov_fk_c),
                        ).fetchall()
                        ov_extra = " ".join(f"{r['value']} {r['quote']}" for r in rem_ovs).strip()
                        _upsert_fts(
                            con,
                            entity="fact",
                            ref_id=ov_fk_c,
                            space=ov_sp,
                            project_id=str(base_frow["project_id"]),
                            kind="fact",
                            title=f"{ov_fk_c} {ov_fk_c.replace('.', ' ').replace('_', ' ')}",
                            body=f"{base_frow['value']} {base_frow['unit']} {base_frow['quote']} {ov_extra}".strip(),
                        )
                    else:
                        _delete_fts(con, "fact", ov_fk_c, ov_sp)
                    redacted_ov_j = json.dumps({"status": "redacted", "entity": "fact_override", "space": ov_sp, "id": oid_c})
                    con.execute(
                        "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND op = 'override_fact' AND receipt_json LIKE ?",
                        (redacted_ov_j, ov_sp, f'%"{oid_c}"%'),
                    )
                    con.execute("DELETE FROM idempotency_keys WHERE result_json LIKE ?", (f'%"{oid_c}"%',))
                    cascaded_ledger_ids.append(oid_c)
                # Cascade historical fact_history rows whose source_id came from this session (e.g. promoted then corrected)!
                for fhr in con.execute(
                    f"SELECT id, space, fact_key, version, old_value FROM fact_history WHERE source_id IN ({ph})",
                    src_params,
                ).fetchall():
                    ov_old = str(fhr["old_value"] or "")
                    fh_sp = str(fhr["space"])
                    fh_fk = str(fhr["fact_key"])
                    fh_ver = int(fhr["version"])
                    if ov_old and ov_old != REDACTED_MARKER:
                        cascaded_canaries.append(ov_old)
                        ch_fh = make_tombstone_content_hash_in_tx(con, ov_old)
                        if ch_fh:
                            con.execute(
                                "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at) VALUES (?, 'fact', ?, ?, NULL, ?, ?, ?)",
                                (fh_sp, f"__hist__:{fh_fk}", ch_fh, reason_code, agent, now),
                            )
                        if purge_mode == "matching":
                            record_erased_phrase_tombstones_in_tx(con, space=fh_sp, values=[ov_old], now=now, include_plain_single_words=True)
                        # If a 3-step chain (A -> session_val -> B) occurred, redact new_value on version - 1 too!
                        con.execute(
                            "UPDATE fact_history SET new_value = ? WHERE space = ? AND fact_key = ? AND version = ? AND new_value = ?",
                            (REDACTED_MARKER, fh_sp, fh_fk, fh_ver - 1, ov_old),
                        )
                        # Scrub any write_log receipt carrying old_value/value/quote from the erased session version!
                        for wrow in con.execute(
                            "SELECT seq, receipt_json FROM write_log WHERE space = ? AND target_type = 'fact' AND target_id = ?",
                            (fh_sp, fh_fk),
                        ).fetchall():
                            try:
                                robj = json.loads(str(wrow["receipt_json"] or "{}"))
                            except (ValueError, TypeError):
                                continue
                            changed_wl = False
                            for k_wl in ("old_value", "value", "quote"):
                                if robj.get(k_wl) == ov_old:
                                    robj[k_wl] = REDACTED_MARKER
                                    changed_wl = True
                            if changed_wl:
                                con.execute(
                                    "UPDATE write_log SET receipt_json = ? WHERE seq = ?",
                                    (json.dumps(robj, sort_keys=True), int(wrow["seq"])),
                                )
                        con.execute(
                            "DELETE FROM idempotency_keys WHERE result_json LIKE ? AND result_json LIKE ?",
                            (f'%"{fh_fk}"%', f"%{ov_old}%"),
                        )
                    con.execute(
                        "UPDATE fact_history SET old_value = ?, reason = ? WHERE id = ?",
                        (REDACTED_MARKER, REDACTED_MARKER, int(fhr["id"])),
                    )
                    cascaded_ledger_ids.append(f"fact_history:{fhr['fact_key']}")
                # Cascade historical record_history rows whose source_id came from this session!
                for rhr in con.execute(
                    f"SELECT id, space, record_id, version, old_title, old_body FROM record_history WHERE source_id IN ({ph})",
                    src_params,
                ).fetchall():
                    ob_old = str(rhr["old_body"] or "")
                    ot_old = str(rhr["old_title"] or "")
                    rh_sp = str(rhr["space"])
                    rh_rid = str(rhr["record_id"])
                    for v_old in (ob_old, ot_old):
                        if v_old and v_old != REDACTED_MARKER:
                            cascaded_canaries.append(v_old)
                    if ob_old and ob_old != REDACTED_MARKER:
                        ch_rh = make_tombstone_content_hash_in_tx(con, ob_old)
                        if ch_rh:
                            con.execute(
                                "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at) VALUES (?, 'record', ?, ?, NULL, ?, ?, ?)",
                                (rh_sp, f"__hist__:{rh_rid}", ch_rh, reason_code, agent, now),
                            )
                        if purge_mode == "matching":
                            record_erased_phrase_tombstones_in_tx(con, space=rh_sp, values=[ob_old], now=now, include_plain_single_words=True)
                        for wrow in con.execute(
                            "SELECT seq, receipt_json FROM write_log WHERE space = ? AND target_type = 'record' AND target_id = ?",
                            (rh_sp, rh_rid),
                        ).fetchall():
                            try:
                                robj = json.loads(str(wrow["receipt_json"] or "{}"))
                            except (ValueError, TypeError):
                                continue
                            changed_wl = False
                            for k_wl in ("old_body", "old_title", "body", "title"):
                                if robj.get(k_wl) in (ob_old, ot_old):
                                    robj[k_wl] = REDACTED_MARKER
                                    changed_wl = True
                            if changed_wl:
                                con.execute(
                                    "UPDATE write_log SET receipt_json = ? WHERE seq = ?",
                                    (json.dumps(robj, sort_keys=True), int(wrow["seq"])),
                                )
                        con.execute(
                            "DELETE FROM idempotency_keys WHERE result_json LIKE ? AND result_json LIKE ?",
                            (f'%"{rh_rid}"%', f"%{ob_old}%"),
                        )
                    con.execute(
                        "UPDATE record_history SET old_title = ?, old_body = ?, reason = ? WHERE id = ?",
                        (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, int(rhr["id"])),
                    )
                    # Scrub any subsequent record_history rows that inherited the erased custom title,
                    # and reset live records.title + search_fts if still carrying that title!
                    if ot_old and ot_old != REDACTED_MARKER:
                        con.execute(
                            "UPDATE record_history SET old_title = ? WHERE space = ? AND record_id = ? AND old_title = ?",
                            (REDACTED_MARKER, rh_sp, rh_rid, ot_old),
                        )
                        live_rec_r = con.execute("SELECT * FROM records WHERE id = ?", (rh_rid,)).fetchone()
                        if live_rec_r is not None and str(live_rec_r["status"]) != "forgotten" and str(live_rec_r["title"] or "") == ot_old:
                            clean_title = _one_line(str(live_rec_r["body"] or ""))
                            con.execute(
                                "UPDATE records SET title = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                                (clean_title, now, agent, rh_rid),
                            )
                            upd_rec_r = con.execute("SELECT * FROM records WHERE id = ?", (rh_rid,)).fetchone()
                            if upd_rec_r is not None:
                                _sync_record_fts(con, row_to_truth_record(upd_rec_r))
                    cascaded_ledger_ids.append(f"record_history:{rh_rid}")
                # Redact all remaining session-linked sources and any write_log/idempotency rows citing them!
                for src_id_s in sorted(sess_src_ids):
                    red_src_j = json.dumps({"status": "redacted", "source_id": src_id_s})
                    con.execute(
                        "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE receipt_json LIKE ?",
                        (red_src_j, f'%"{src_id_s}"%'),
                    )
                    con.execute("DELETE FROM idempotency_keys WHERE result_json LIKE ?", (f'%"{src_id_s}"%',))
                _redact_sources(con, sess_src_ids, now)
            sess_pending_gen: str | None = None
            eff_sess_purge = purge_mode
            if cfg.scope in ("personal", "work"):
                if (Path(instance_dir).expanduser().resolve() / "sessions.sqlite3").is_file():
                    sess_pending_gen = add_pending_session_scrub_in_tx(
                        con,
                        linked_refs=[sid],
                        purge_mode=eff_sess_purge,
                        needs_substring_scan=(eff_sess_purge == "matching"),
                        canary_hmacs=compute_canary_hmacs_in_tx(con, _filter_erasure_canaries([*sess_canaries, *cascaded_canaries])),
                        target_session_id=sid,
                    )
            if sess_canaries and eff_sess_purge == "matching":
                record_erased_phrase_tombstones_in_tx(
                    con,
                    space=sess_space,
                    values=sess_canaries,
                    now=now,
                    include_plain_single_words=True,
                )
            if cfg.scope in ("personal", "work") and (sess_canaries or cascaded_canaries):
                record_erased_phrase_tombstones_in_tx(
                    con,
                    space=sess_space,
                    values=[str(v).strip() for v in (*sess_canaries, *cascaded_canaries) if str(v or "").strip()],
                    now=now,
                    include_plain_single_words=True,
                    session_fk="__feedback__",
                )
            if cascaded_any_ledger:
                ledger_scrub_gen = mark_pending_physical_scrub_in_tx(con, "pending session-cascade ledger physical scrub")
                con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
                con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")

            payload = {"op": "forget_session", "id": sid, "now": now, "cascaded_ledger_ids": cascaded_ledger_ids}
            cid = _unique_change_id(agent, "fgt")
            base_receipt = {
                "status": "applied",
                "action": "forgotten",
                "entity": "session",
                "id": sid,
                "cascaded_ledger_ids": cascaded_ledger_ids,
            }
            out = _log_write(
                con,
                change_id=cid,
                agent=agent,
                intent=f"Forget session {sid}",
                op="forget_session",
                target_type="session",
                target_id=sid,
                payload=payload,
                receipt=base_receipt,
                now=now,
                space=sess_space,
            )
            con.commit()
            if ledger_scrub_gen is not None:
                out = _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=base_receipt, out=out, expected_gen=ledger_scrub_gen)
                ledger_scrub_ok = bool(out.get("physical_scrub_complete", False))
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()

        sess_override: dict = {
            "sessions_scrubbed": 0,
            "turns_scrubbed": 0,
            "scrubbed_session_ids": [],
            "scrubbed_turn_ids": [],
            "physical_scrub_complete": False,
            "target_session_id": sid,
        }
        sess_unverifiable = False
        try:
            if canaries_collection_failed or (eff_sess_purge == "matching" and not sess_canaries):
                # Re-collect canaries while sid is intact (never swallow OperationalError here, so a
                # still-locked archive leaves sid intact and pending_session_scrub queued for retry!).
                fresh_c = collect_session_canaries(instance_dir, sid)
                if fresh_c:
                    sess_canaries = list(dict.fromkeys([*sess_canaries, *fresh_c]))
                    if cfg.scope in ("personal", "work"):
                        ucon = connect_rw(instance_dir)
                        try:
                            ucon.execute("BEGIN IMMEDIATE")
                            if sess_pending_gen:
                                update_pending_session_scrub_hmacs_in_tx(
                                    ucon,
                                    gen=sess_pending_gen,
                                    canary_hmacs=compute_canary_hmacs_in_tx(ucon, _filter_erasure_canaries(sess_canaries)),
                                )
                            if eff_sess_purge == "matching":
                                record_erased_phrase_tombstones_in_tx(
                                    ucon,
                                    space=sess_space,
                                    values=sess_canaries,
                                    now=now,
                                    include_plain_single_words=True,
                                    session_fk="",
                                )
                            record_erased_phrase_tombstones_in_tx(
                                ucon,
                                space=sess_space,
                                values=[str(v).strip() for v in sess_canaries if str(v or "").strip()],
                                now=now,
                                include_plain_single_words=True,
                                session_fk="__feedback__",
                            )
                            ucon.commit()
                        finally:
                            ucon.close()
            fb_hmac_key: bytes | None = None
            fb_prior_hmacs: dict[int, set[str]] = {}
            try:
                fb_con = connect_ro(instance_dir)
                try:
                    fb_hmac_key = read_vault_hmac_key(fb_con)
                    for pe in list_pending_session_scrubs(fb_con):
                        if str(pe.get("target_session_id") or "") == sid:
                            _merge_hmac_maps(fb_prior_hmacs, _hmac_pairs_to_map(pe.get("canary_hmacs")))
                finally:
                    fb_con.close()
            except Exception:
                fb_hmac_key = None
                fb_prior_hmacs = {}
            fres = _call_forget_session(
                forget_session,
                instance_dir,
                sid,
                extra_canaries=_filter_erasure_canaries([*sess_canaries, *cascaded_canaries]),
                hmac_key=fb_hmac_key,
                target_hmacs=fb_prior_hmacs if fb_prior_hmacs else None,
            )
            if fres.get("scrubbed_texts"):
                sess_canaries = list(dict.fromkeys([*sess_canaries, *(fres.get("scrubbed_texts") or ())]))
                if cfg.scope in ("personal", "work"):
                    fb_tcon = connect_rw(instance_dir)
                    try:
                        fb_tcon.execute("BEGIN IMMEDIATE")
                        record_erased_phrase_tombstones_in_tx(
                            fb_tcon,
                            space=sess_space,
                            values=[str(v).strip() for v in (fres.get("scrubbed_texts") or ()) if str(v or "").strip()],
                            now=now,
                            include_plain_single_words=True,
                            session_fk="__feedback__",
                        )
                        fb_tcon.commit()
                    finally:
                        fb_tcon.close()
            phys_ok = bool(fres.get("physical_scrub_complete", False))
            sess_override = {
                "sessions_scrubbed": int(fres.get("sessions_scrubbed", 1 if phys_ok else 0)),
                "turns_scrubbed": int(fres.get("turns_scrubbed", 0)),
                "scrubbed_session_ids": [sid] if phys_ok else [],
                "scrubbed_turn_ids": [],
                "physical_scrub_complete": phys_ok,
                "target_session_id": sid,
            }
            if fb_prior_hmacs:
                sess_override["verify_canary_hmacs"] = fb_prior_hmacs
            # If caller explicitly asked purge_sessions="matching" or "all" (or recovered a pending matching session forget)
            # on a dedicated vault, also scrub duplicate/matching turns across other sessions!
            if eff_sess_purge in ("matching", "all") and cfg.scope in ("personal", "work"):
                from brill_brain.sessions.store import scrub_sessions_for_forget

                hcon = connect_rw(instance_dir)
                try:
                    hcon.execute("BEGIN IMMEDIATE")
                    sess_hmac_key = get_or_create_vault_hmac_key(hcon)
                    prior_sid_hmacs: dict[int, set[str]] = {}
                    for pe in list_pending_session_scrubs(hcon):
                        if str(pe.get("target_session_id") or "") == sid:
                            _merge_hmac_maps(prior_sid_hmacs, _hmac_pairs_to_map(pe.get("canary_hmacs")))
                    hcon.commit()
                finally:
                    hcon.close()
                if prior_sid_hmacs:
                    sess_override["verify_canary_hmacs"] = prior_sid_hmacs
                if eff_sess_purge == "matching" and canaries_collection_failed and not sess_canaries and not prior_sid_hmacs and int(fres.get("sessions_scrubbed", 0)) == 0:
                    sess_unverifiable = True
                if sess_canaries or cascaded_canaries or prior_sid_hmacs or eff_sess_purge == "all":
                    mres = scrub_sessions_for_forget(
                        instance_dir,
                        linked_refs=(),
                        canary_values=_filter_erasure_canaries([*sess_canaries, *cascaded_canaries]),
                        purge_mode=eff_sess_purge,
                        hmac_key=sess_hmac_key,
                        target_hmacs=prior_sid_hmacs if prior_sid_hmacs else None,
                    )
                    m_ok = bool(mres.get("physical_scrub_complete", True))
                    phys_ok = bool(phys_ok and m_ok)
                    s_ids = set(sess_override["scrubbed_session_ids"])
                    s_ids.update(mres.get("scrubbed_session_ids") or ())
                    sess_override["scrubbed_session_ids"] = sorted(s_ids)
                    sess_override["sessions_scrubbed"] = len(sess_override["scrubbed_session_ids"])
                    sess_override["turns_scrubbed"] = int(sess_override["turns_scrubbed"]) + int(mres.get("turns_scrubbed", 0))
                    sess_override["scrubbed_turn_ids"] = list(mres.get("scrubbed_turn_ids") or ())
                    sess_override["physical_scrub_complete"] = phys_ok
                    m_purged = list(mres.get("purged_session_ids") or ())
                    m_turns = list(mres.get("forgotten_turn_records") or ())
                    m_texts = list(mres.get("scrubbed_texts") or ())
                    if m_texts:
                        sess_canaries.extend(m_texts)
                    if m_purged or m_turns or m_texts:
                        mcon = connect_rw(instance_dir)
                        try:
                            mcon.execute("BEGIN IMMEDIATE")
                            for psid in dict.fromkeys(m_purged):
                                mcon.execute(
                                    """
                                    INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space)
                                    SELECT 'session', ?, ?, ?, ?, ?
                                    WHERE NOT EXISTS (
                                        SELECT 1 FROM redactions WHERE target_type = 'session' AND target_id = ?
                                    )
                                    """,
                                    (psid, reason_code, agent, now, sess_space, psid),
                                )
                            for tsid, tmkey, tchash in m_turns:
                                tid_full = f"{tsid}#key:{quote(tmkey, safe=':_-.')}" if tmkey else tsid
                                if tchash:
                                    mcon.execute(
                                        """
                                        UPDATE content_tombstones
                                        SET content_sha256 = ?
                                        WHERE space = ? AND target_type = 'session' AND target_id = ? AND content_sha256 = ''
                                        """,
                                        (tchash, sess_space, tid_full),
                                    )
                                mcon.execute(
                                    """
                                    INSERT INTO content_tombstones (
                                        space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
                                    )
                                    SELECT ?, 'session', ?, ?, NULL, ?, ?, ?
                                    WHERE NOT EXISTS (
                                        SELECT 1 FROM content_tombstones
                                        WHERE space = ? AND target_type = 'session' AND target_id = ?
                                    )
                                    """,
                                    (sess_space, tid_full, tchash, reason_code, agent, now, sess_space, tid_full),
                                )
                            if m_texts:
                                record_erased_phrase_tombstones_in_tx(
                                    mcon,
                                    space=sess_space,
                                    values=m_texts,
                                    now=now,
                                    include_plain_single_words=(eff_sess_purge == "matching"),
                                )
                            mcon.commit()
                            try:
                                mcon.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                            except sqlite3.OperationalError:
                                pass
                        finally:
                            mcon.close()
            out["archive_purged"] = phys_ok
            out["physical_scrub_complete"] = bool(phys_ok and ledger_scrub_ok)
            if not phys_ok:
                warning = (
                    "session logically deleted and hidden from reads, but physical archive compaction "
                    f"is pending: {fres.get('physical_scrub_detail', 'concurrent reader active')}"
                )
                out["purge_warning"] = warning
                out["physical_scrub_warning"] = warning
                stored_receipt = {
                    **base_receipt,
                    "archive_purged": False,
                    "physical_scrub_complete": False,
                    "purge_warning": warning,
                    "physical_scrub_warning": warning,
                }
                rcon = connect_rw(instance_dir)
                try:
                    rcon.execute("BEGIN IMMEDIATE")
                    rcon.execute(
                        "UPDATE write_log SET receipt_json = ? WHERE change_id = ?",
                        (json.dumps(stored_receipt, sort_keys=True), cid),
                    )
                    rcon.commit()
                finally:
                    rcon.close()
        except sqlite3.OperationalError as exc:
            sess_override["physical_scrub_complete"] = False
            warning = (
                "session tombstoned in ledger; reads hidden and sessions_query blocked until "
                f"sessions.sqlite3 purge completes ({exc})"
            )
            out["archive_purged"] = False
            out["physical_scrub_complete"] = False
            out["purge_warning"] = warning
            stored_receipt = {
                **base_receipt,
                "archive_purged": False,
                "physical_scrub_complete": False,
                "purge_warning": warning,
            }
            rcon = connect_rw(instance_dir)
            try:
                rcon.execute("BEGIN IMMEDIATE")
                rcon.execute(
                    "UPDATE write_log SET receipt_json = ? WHERE change_id = ?",
                    (json.dumps(stored_receipt, sort_keys=True), cid),
                )
                rcon.commit()
            finally:
                rcon.close()
        proof_s = _finalize_forget_everywhere(
            instance_dir,
            linked_refs=(),
            raw_canaries=[*sess_canaries, *cascaded_canaries],
            ledger_scrub_ok=ledger_scrub_ok,
            reason_code=reason_code,
            actor=agent,
            now=now,
            space=sess_space,
            purge_sessions=eff_sess_purge,
            session_scrub_override=sess_override,
            current_pending_gen=sess_pending_gen,
            has_unverifiable_trivial=sess_unverifiable,
        )
        out["erasure_proof"] = proof_s
        out["physical_scrub_complete"] = bool(
            out.get("physical_scrub_complete", False)
            and proof_s.get("sessions_scrub_complete", True)
            and int(proof_s.get("pending_session_scrubs", 0)) == 0
        )
        return out

    linked_refs: list[str] = []
    raw_canaries: list[str] = []
    out_space: str = "general"
    pending_sess_gen: str | None = None
    has_sessions_archive = (Path(instance_dir).expanduser().resolve() / "sessions.sqlite3").is_file()
    if has_sessions_archive:
        upgrade_legacy_session_seq_refs(instance_dir)
    con = connect_rw(instance_dir)
    con_closed = False
    try:
        con.execute("BEGIN IMMEDIATE")
        scope_bound: Space | None = None
        if space is not None or project is not None or cfg.scope in ("personal", "work"):
            scope_bound = resolve_space(con, cfg, project_id=project or "general", explicit_space=space)
        fact = _resolve_fact_row(con, cfg, target, space=space, project=project)
        rec = con.execute("SELECT * FROM records WHERE id = ?", (target,)).fetchone()
        if rec is not None and scope_bound is not None and str(rec["space"]) != scope_bound:
            raise LedgerError(
                f"ERR_SCOPE_MISMATCH: record {target!r} belongs to space {rec['space']!r}, not {scope_bound!r}"
            )
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}: matches both a fact key and a record id")

        if fact is not None:
            fspace = str(fact["space"])
            out_space = fspace
            fact_was_forgotten = str(fact["status"] or "") == "forgotten"
            fact_val_trivial = (not fact_was_forgotten) and is_trivial_scalar_value(str(fact["value"] or ""))
            followup_hmacs_f: dict[int, set[str]] | None = None
            clear_hints_f: list[str] = []
            hint_key_f = make_unlinked_hint_key_in_tx(con, space=fspace, target_id=target) if cfg.scope in ("personal", "work") else ""
            if cfg.scope in ("personal", "work"):
                migrate_legacy_unlinked_hints_in_tx(con)
            whole_by_sid_f: dict[str, list[str]] = {}
            legacy_seq_by_ref_f: dict[str, list[str]] = {}
            digit_by_sid_f: dict[str, list[str]] = {}
            version = _redact_fact_in_tx(
                con,
                fact,
                reason_code=reason_code,
                actor=agent,
                now=now,
                out_links=linked_refs,
                out_canaries=raw_canaries,
                out_whole_by_sid=whole_by_sid_f,
                out_legacy_seq_by_ref=legacy_seq_by_ref_f,
                out_digit_by_sid=digit_by_sid_f,
            )
            if cfg.scope in ("personal", "work"):
                get_or_create_vault_hmac_key(con)
                if linked_refs:
                    _mirror_linked_turn_tombstones_in_tx(
                        con,
                        space=fspace,
                        linked_refs=linked_refs,
                        reason_code=reason_code,
                        actor=agent,
                        now=now,
                    )
                filt_canaries_f = _filter_erasure_canaries(raw_canaries)
                if purge_mode == "matching" and filt_canaries_f:
                    record_erased_phrase_tombstones_in_tx(
                        con,
                        space=fspace,
                        values=filt_canaries_f,
                        now=now,
                        include_plain_single_words=True,
                        session_fk="",
                    )
                if purge_mode == "matching":
                    hint_pairs_f = list(get_unlinked_forget_hint(con, hint_key_f))
                    for pe_h in list_pending_session_scrubs(con):
                        he_map = pe_h.get("hint_entries")
                        if isinstance(he_map, dict) and hint_key_f in he_map and he_map[hint_key_f]:
                            hint_pairs_f.extend(list(he_map[hint_key_f]))
                    if hint_pairs_f:
                        followup_hmacs_f = _hmac_pairs_to_map(hint_pairs_f)
                        clear_hints_f.append(hint_key_f)
                        record_raw_phrase_hmacs_in_tx(con, space=fspace, hmac_pairs=hint_pairs_f, now=now, session_fk="")
                        if has_sessions_archive and not (linked_refs or filt_canaries_f):
                            pending_sess_gen = add_pending_session_scrub_in_tx(
                                con,
                                linked_refs=[],
                                purge_mode="matching",
                                needs_substring_scan=True,
                                canary_hmacs=hint_pairs_f,
                            )
                if (
                    pending_sess_gen is None
                    and has_sessions_archive
                    and (
                        linked_refs
                        or purge_mode == "all"
                        or (purge_mode == "matching" and (filt_canaries_f or followup_hmacs_f or fact_val_trivial))
                    )
                ):
                    c_hmacs_f = compute_canary_hmacs_in_tx(con, filt_canaries_f)
                    if followup_hmacs_f:
                        for tc_fh, s_fh in followup_hmacs_f.items():
                            for mac_fh in s_fh:
                                c_hmacs_f.append([tc_fh, mac_fh])
                    whole_hmacs_f: dict[str, list[list[object]]] = {
                        wsid: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(wcans))
                        for wsid, wcans in whole_by_sid_f.items()
                    }
                    legacy_seq_hmacs_f: dict[str, list[list[object]]] = {
                        lref: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(lcans))
                        for lref, lcans in legacy_seq_by_ref_f.items()
                    }
                    digit_hmacs_by_sid_f: dict[str, list[list[object]]] = {}
                    if purge_mode == "linked":
                        for dsid, dcans in digit_by_sid_f.items():
                            d_only = [v for v in _filter_erasure_canaries(dcans) if _is_safe_digit_echo_canary(v)]
                            if d_only:
                                digit_hmacs_by_sid_f[dsid] = compute_canary_hmacs_in_tx(con, d_only)
                    pending_sess_gen = add_pending_session_scrub_in_tx(
                        con,
                        linked_refs=list(linked_refs),
                        purge_mode=purge_mode,
                        needs_substring_scan=(purge_mode == "matching" and bool(filt_canaries_f or followup_hmacs_f)),
                        canary_hmacs=c_hmacs_f,
                        hint_entries={hint_key_f: c_hmacs_f} if (purge_mode == "linked" and not fact_was_forgotten and c_hmacs_f) else None,
                        whole_link_hmacs_by_sid=whole_hmacs_f or None,
                        legacy_seq_hmacs_by_ref=legacy_seq_hmacs_f or None,
                        digit_echo_hmacs_by_sid=digit_hmacs_by_sid_f or None,
                        has_unverifiable_trivial=fact_val_trivial,
                    )
            scrub_gen = mark_pending_physical_scrub_in_tx(con, "pending fact physical scrub")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")
            payload = {"op": "forget_fact", "space": fspace, "key": target, "version": version}
            cid = _unique_change_id(agent, "fgt")
            receipt = {"status": "applied", "action": "forgotten", "entity": "fact", "space": fspace, "id": target, "version": version}
            out = _log_write(
                con,
                change_id=cid,
                agent=agent,
                intent="Forget fact",
                op="forget_fact",
                target_type="fact",
                target_id=target,
                payload=payload,
                receipt=receipt,
                now=now,
                space=fspace,
            )
            con.commit()
            out = _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=receipt, out=out, expected_gen=scrub_gen)
            con.close()
            con_closed = True
            proof = _finalize_forget_everywhere(
                instance_dir,
                linked_refs=linked_refs,
                raw_canaries=raw_canaries,
                ledger_scrub_ok=bool(out.get("physical_scrub_complete", False)),
                reason_code=reason_code,
                actor=agent,
                now=now,
                space=out_space,
                purge_sessions=purge_mode,
                current_pending_gen=pending_sess_gen,
                has_unverifiable_trivial=fact_val_trivial,
                hint_canaries_by_key={hint_key_f: list(raw_canaries)} if (purge_mode == "linked" and not fact_was_forgotten and raw_canaries) else None,
                whole_link_canaries_by_sid=whole_by_sid_f or None,
                legacy_seq_canaries_by_ref=legacy_seq_by_ref_f or None,
                digit_echo_canaries_by_sid=digit_by_sid_f or None,
                followup_target_hmacs=followup_hmacs_f,
                clear_hint_keys=clear_hints_f,
            )
            out["erasure_proof"] = proof
            out["physical_scrub_complete"] = bool(
                out.get("physical_scrub_complete", False)
                and proof.get("sessions_scrub_complete", True)
                and int(proof.get("pending_session_scrubs", 0)) == 0
            )
            return out

        if rec is not None:
            rspace = str(rec["space"])
            out_space = rspace
            rec_was_forgotten = str(rec["status"] or "") == "forgotten"
            rec_val_trivial = (not rec_was_forgotten) and is_trivial_scalar_value(str(rec["body"] or ""))
            followup_hmacs_r: dict[int, set[str]] | None = None
            clear_hints_r: list[str] = []
            hint_key_r = make_unlinked_hint_key_in_tx(con, space=rspace, target_id=target) if cfg.scope in ("personal", "work") else ""
            if cfg.scope in ("personal", "work"):
                migrate_legacy_unlinked_hints_in_tx(con)
            whole_by_sid_r: dict[str, list[str]] = {}
            legacy_seq_by_ref_r: dict[str, list[str]] = {}
            digit_by_sid_r: dict[str, list[str]] = {}
            version = _redact_record_in_tx(
                con,
                rec,
                reason_code=reason_code,
                actor=agent,
                now=now,
                out_links=linked_refs,
                out_canaries=raw_canaries,
                out_whole_by_sid=whole_by_sid_r,
                out_legacy_seq_by_ref=legacy_seq_by_ref_r,
                out_digit_by_sid=digit_by_sid_r,
            )
            if cfg.scope in ("personal", "work"):
                get_or_create_vault_hmac_key(con)
                if linked_refs:
                    _mirror_linked_turn_tombstones_in_tx(
                        con,
                        space=rspace,
                        linked_refs=linked_refs,
                        reason_code=reason_code,
                        actor=agent,
                        now=now,
                    )
                filt_canaries_r = _filter_erasure_canaries(raw_canaries)
                if purge_mode == "matching" and filt_canaries_r:
                    record_erased_phrase_tombstones_in_tx(
                        con,
                        space=rspace,
                        values=filt_canaries_r,
                        now=now,
                        include_plain_single_words=True,
                        session_fk="",
                    )
                if purge_mode == "matching":
                    hint_pairs_r = list(get_unlinked_forget_hint(con, hint_key_r))
                    for pe_h in list_pending_session_scrubs(con):
                        he_map = pe_h.get("hint_entries")
                        if isinstance(he_map, dict) and hint_key_r in he_map and he_map[hint_key_r]:
                            hint_pairs_r.extend(list(he_map[hint_key_r]))
                    if hint_pairs_r:
                        followup_hmacs_r = _hmac_pairs_to_map(hint_pairs_r)
                        clear_hints_r.append(hint_key_r)
                        record_raw_phrase_hmacs_in_tx(con, space=rspace, hmac_pairs=hint_pairs_r, now=now, session_fk="")
                        if has_sessions_archive and not (linked_refs or filt_canaries_r):
                            pending_sess_gen = add_pending_session_scrub_in_tx(
                                con,
                                linked_refs=[],
                                purge_mode="matching",
                                needs_substring_scan=True,
                                canary_hmacs=hint_pairs_r,
                            )
                if (
                    pending_sess_gen is None
                    and has_sessions_archive
                    and (
                        linked_refs
                        or purge_mode == "all"
                        or (purge_mode == "matching" and (filt_canaries_r or followup_hmacs_r or rec_val_trivial))
                    )
                ):
                    c_hmacs_r = compute_canary_hmacs_in_tx(con, filt_canaries_r)
                    if followup_hmacs_r:
                        for tc_rh, s_rh in followup_hmacs_r.items():
                            for mac_rh in s_rh:
                                c_hmacs_r.append([tc_rh, mac_rh])
                    whole_hmacs_r: dict[str, list[list[object]]] = {
                        wsid: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(wcans))
                        for wsid, wcans in whole_by_sid_r.items()
                    }
                    legacy_seq_hmacs_r: dict[str, list[list[object]]] = {
                        lref: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(lcans))
                        for lref, lcans in legacy_seq_by_ref_r.items()
                    }
                    digit_hmacs_by_sid_r: dict[str, list[list[object]]] = {}
                    if purge_mode == "linked":
                        for dsid, dcans in digit_by_sid_r.items():
                            d_only = [v for v in _filter_erasure_canaries(dcans) if _is_safe_digit_echo_canary(v)]
                            if d_only:
                                digit_hmacs_by_sid_r[dsid] = compute_canary_hmacs_in_tx(con, d_only)
                    pending_sess_gen = add_pending_session_scrub_in_tx(
                        con,
                        linked_refs=list(linked_refs),
                        purge_mode=purge_mode,
                        needs_substring_scan=(purge_mode == "matching" and bool(filt_canaries_r or followup_hmacs_r)),
                        canary_hmacs=c_hmacs_r,
                        hint_entries={hint_key_r: c_hmacs_r} if (purge_mode == "linked" and not rec_was_forgotten and c_hmacs_r) else None,
                        whole_link_hmacs_by_sid=whole_hmacs_r or None,
                        legacy_seq_hmacs_by_ref=legacy_seq_hmacs_r or None,
                        digit_echo_hmacs_by_sid=digit_hmacs_by_sid_r or None,
                        has_unverifiable_trivial=rec_val_trivial,
                    )
            scrub_gen = mark_pending_physical_scrub_in_tx(con, "pending record physical scrub")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")
            payload = {"op": "forget_record", "space": rspace, "id": target, "version": version}
            cid = _unique_change_id(agent, "fgt")
            receipt = {
                "status": "applied",
                "action": "forgotten",
                "entity": "record",
                "space": rspace,
                "kind": rec["kind"],
                "id": target,
                "version": version,
            }
            out = _log_write(
                con,
                change_id=cid,
                agent=agent,
                intent="Forget record",
                op="forget_record",
                target_type="record",
                target_id=target,
                payload=payload,
                receipt=receipt,
                now=now,
                space=rspace,
            )
            con.commit()
            out = _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=receipt, out=out, expected_gen=scrub_gen)
            con.close()
            con_closed = True
            proof = _finalize_forget_everywhere(
                instance_dir,
                linked_refs=linked_refs,
                raw_canaries=raw_canaries,
                ledger_scrub_ok=bool(out.get("physical_scrub_complete", False)),
                reason_code=reason_code,
                actor=agent,
                now=now,
                space=out_space,
                purge_sessions=purge_mode,
                current_pending_gen=pending_sess_gen,
                has_unverifiable_trivial=rec_val_trivial,
                hint_canaries_by_key={hint_key_r: list(raw_canaries)} if (purge_mode == "linked" and not rec_was_forgotten and raw_canaries) else None,
                whole_link_canaries_by_sid=whole_by_sid_r or None,
                legacy_seq_canaries_by_ref=legacy_seq_by_ref_r or None,
                digit_echo_canaries_by_sid=digit_by_sid_r or None,
                followup_target_hmacs=followup_hmacs_r,
                clear_hint_keys=clear_hints_r,
            )
            out["erasure_proof"] = proof
            out["physical_scrub_complete"] = bool(
                out.get("physical_scrub_complete", False)
                and proof.get("sessions_scrub_complete", True)
                and int(proof.get("pending_session_scrubs", 0)) == 0
            )
            return out

        raise LedgerError(f"no fact, record, or session found with id/key {target!r}")
    except Exception:
        if not con_closed and con.in_transaction:
            con.rollback()
        raise
    finally:
        if not con_closed:
            con.close()


def forget_scoped(
    instance_dir: str | Path,
    *,
    target_id: str | None = None,
    topic: str | None = None,
    space: str | None = None,
    forget_all_in_space: bool = False,
    reason: str = "user_forget",
    actor: str = "human",
    timestamp: str | None = None,
    purge_sessions: str | None = None,
) -> dict:
    """Scoped tombstone-first hard erasure by exact ID/key, bounded-token topic, or explicit full space."""
    from brill_brain import reconcile as rec_mod

    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")

    # Reject blank supplied selectors strictly (P0 safety invariant)
    if target_id is not None and not str(target_id).strip():
        raise LedgerError("target_id cannot be blank when supplied")
    if topic is not None and not str(topic).strip():
        raise LedgerError("topic cannot be blank when supplied")
    if target_id is None and topic is None and not forget_all_in_space:
        raise LedgerError("provide target_id, topic, or explicit forget_all_in_space=True")

    clean_tid = str(target_id).strip() if target_id is not None else None
    clean_topic = str(topic).strip() if topic is not None else None
    is_full_space_wipe = bool(forget_all_in_space and clean_tid is None and clean_topic is None)
    eff_purge = (
        str(purge_sessions).strip().lower()
        if purge_sessions is not None
        else ("all" if (is_full_space_wipe and cfg.scope in ("personal", "work")) else "linked")
    )
    if eff_purge not in ("linked", "matching", "all"):
        raise LedgerError(f"invalid purge_sessions {purge_sessions!r}; choose from linked, matching, all")
    reason_code = sanitize_reason_code(reason, "user_forget")
    try:
        now = normalize_iso_utc(timestamp) or utc_now()
    except TruthValidationError as exc:
        raise LedgerError(str(exc)) from exc

    has_sessions_archive = (Path(instance_dir).expanduser().resolve() / "sessions.sqlite3").is_file()
    if has_sessions_archive:
        upgrade_legacy_session_seq_refs(instance_dir)
    pending_sess_gen: str | None = None
    con = connect_rw(instance_dir)
    con_closed = False
    try:
        con.execute("BEGIN IMMEDIATE")
        eff_space: Space | None = None
        if space is not None:
            eff_space = resolve_space(con, cfg, project_id="general", explicit_space=space)
        elif cfg.scope in ("personal", "work"):
            eff_space = cfg.scope  # type: ignore[assignment]
        else:
            raise LedgerError("ERR_SCOPE_REQUIRED: specify an explicit space ('personal', 'work', or 'general') for forget_scoped")

        # Load ALL non-forgotten records, facts, and active fact_overrides in the target space
        rec_rows = con.execute(
            "SELECT * FROM records WHERE space = ? AND status != 'forgotten'",
            (eff_space,),
        ).fetchall()
        fact_rows = con.execute(
            "SELECT * FROM facts WHERE space = ? AND status != 'forgotten'",
            (eff_space,),
        ).fetchall()
        ov_rows = con.execute(
            "SELECT * FROM fact_overrides WHERE space = ? AND status != 'forgotten'",
            (eff_space,),
        ).fetchall()

        rec_by_id = {str(r["id"]): r for r in rec_rows}
        fact_by_key = {str(f["key"]): f for f in fact_rows}
        ov_by_id = {str(o["id"]): o for o in ov_rows}
        ov_by_key: dict[str, list[sqlite3.Row]] = {}
        for o in ov_rows:
            ov_by_key.setdefault(str(o["fact_key"]), []).append(o)

        selected_rec_ids: set[str] = set()
        selected_fact_keys: set[str] = set()
        selected_ov_ids: set[str] = set()

        if forget_all_in_space and clean_tid is None and clean_topic is None:
            selected_rec_ids = set(rec_by_id.keys())
            selected_fact_keys = set(fact_by_key.keys())
            selected_ov_ids = set(ov_by_id.keys())
        else:
            rec_cand_ids = set(rec_by_id.keys())
            fact_cand_keys = set(fact_by_key.keys())
            ov_cand_ids = set(ov_by_id.keys())
            if clean_tid is not None:
                rec_cand_ids &= {rid for rid in rec_cand_ids if rid.lower() == clean_tid.lower()}
                fact_cand_keys &= {fk for fk in fact_cand_keys if fk == clean_tid}
                ov_cand_ids &= {oid for oid in ov_cand_ids if oid.lower() == clean_tid.lower()}
            if clean_topic is not None:
                # Gather full searchable surfaces including next_step, source content, and historical values!
                src_text_map: dict[str, str] = {
                    str(sr["id"]): f"{sr['title']} {sr['content']}".strip()
                    for sr in con.execute("SELECT id, title, content FROM sources WHERE redacted_at IS NULL").fetchall()
                }
                rec_extras: dict[str, list[str]] = {}
                for rid in rec_cand_ids:
                    rrow = rec_by_id[rid]
                    ex_list: list[str] = []
                    if rrow["next_step"]:
                        ex_list.append(str(rrow["next_step"]))
                    stxt = src_text_map.get(str(rrow["source_id"]), "")
                    if stxt:
                        ex_list.append(stxt)
                    for hr in con.execute(
                        "SELECT old_title, old_body, source_id FROM record_history WHERE record_id = ?",
                        (rid,),
                    ).fetchall():
                        ex_list.extend([str(hr["old_title"] or ""), str(hr["old_body"] or "")])
                        hstxt = src_text_map.get(str(hr["source_id"]), "")
                        if hstxt:
                            ex_list.append(hstxt)
                    rec_extras[rid] = [x for x in ex_list if x]

                matched_recs = rec_mod.match_records_for_topic_forget(
                    [row_to_truth_record(rec_by_id[rid]) for rid in rec_cand_ids],
                    clean_topic,
                    extra_texts_by_id=rec_extras,
                )
                rec_cand_ids = {r.id for r in matched_recs}

                fact_payloads: list[dict] = []
                for fk in fact_cand_keys:
                    fd = dict(fact_by_key[fk])
                    f_extras: list[str] = []
                    fstxt = src_text_map.get(str(fd.get("source_id") or ""), "")
                    if fstxt:
                        f_extras.append(fstxt)
                    for hr in con.execute(
                        "SELECT old_value, new_value, source_id FROM fact_history WHERE space = ? AND fact_key = ?",
                        (eff_space, fk),
                    ).fetchall():
                        f_extras.extend([str(hr["old_value"] or ""), str(hr["new_value"] or "")])
                        hstxt = src_text_map.get(str(hr["source_id"]), "")
                        if hstxt:
                            f_extras.append(hstxt)
                    fd["extra_texts"] = [x for x in f_extras if x]
                    fact_payloads.append(fd)
                matched_facts = rec_mod.match_facts_for_topic_forget(fact_payloads, clean_topic)
                fact_cand_keys = {str(f["key"]) for f in matched_facts}

                ov_payloads: list[dict] = []
                for oid in ov_cand_ids:
                    orow = ov_by_id[oid]
                    ov_stxt = src_text_map.get(str(orow["source_id"]), "")
                    ov_payloads.append(
                        {
                            "id": str(orow["id"]),
                            "override_id": str(orow["id"]),
                            "is_override": True,
                            "key": str(orow["fact_key"]),
                            "space": str(orow["space"]),
                            "status": str(orow["status"]),
                            "value": str(orow["value"]),
                            "quote": str(orow["quote"]),
                            "unit": str(orow["unit"]),
                            "extra_texts": [ov_stxt] if ov_stxt else [],
                        }
                    )
                matched_ovs = rec_mod.match_facts_for_topic_forget(ov_payloads, clean_topic)
                ov_cand_ids = {str(o["id"]) for o in matched_ovs}
            selected_rec_ids = rec_cand_ids
            selected_fact_keys = fact_cand_keys
            selected_ov_ids = ov_cand_ids

        # Same-space content-hash fan-out for duplicate records ONLY (never cross-key fact or override
        # collateral deletion, and never fanning out trivial scalars like 'true'/'false'/'1').
        victim_hashes: set[str] = set()
        for rid in selected_rec_ids:
            rbody = str(rec_by_id[rid]["body"] or "")
            if not is_trivial_scalar_value(rbody):
                h = str(rec_by_id[rid]["content_sha256"] or "") or normalize_content_hash(rbody)
                if h:
                    victim_hashes.add(h)
        for fk in selected_fact_keys:
            fval_s = str(fact_by_key[fk]["value"] or "")
            if not is_trivial_scalar_value(fval_s):
                h = str(fact_by_key[fk]["content_sha256"] or "") or normalize_content_hash(fval_s)
                if h:
                    victim_hashes.add(h)
        for oid in selected_ov_ids:
            oval_s = str(ov_by_id[oid]["value"] or "")
            if not is_trivial_scalar_value(oval_s):
                h = normalize_content_hash(oval_s)
                if h:
                    victim_hashes.add(h)

        if victim_hashes:
            for rid, rrow in rec_by_id.items():
                rbody = str(rrow["body"] or "")
                if not is_trivial_scalar_value(rbody):
                    h = str(rrow["content_sha256"] or "") or normalize_content_hash(rbody)
                    if h and h in victim_hashes:
                        selected_rec_ids.add(rid)

        removed_ids: list[str] = []
        scoped_links: list[str] = []
        scoped_canaries: list[str] = []
        scoped_canaries_by_hint: dict[str, list[str]] = {}
        scoped_whole_link_canaries_by_sid: dict[str, list[str]] = {}
        scoped_legacy_seq_by_ref: dict[str, list[str]] = {}
        scoped_digit_by_sid: dict[str, list[str]] = {}
        scoped_any_trivial = False
        is_dedicated = cfg.scope in ("personal", "work")
        migrated_legacy_hints = migrate_legacy_unlinked_hints_in_tx(con) if is_dedicated else False
        for fk in sorted(selected_fact_keys):
            if is_trivial_scalar_value(str(fact_by_key[fk]["value"] or "")):
                scoped_any_trivial = True
            fk_links: list[str] = []
            fk_cans: list[str] = []
            _redact_fact_in_tx(
                con,
                fact_by_key[fk],
                reason_code=reason_code,
                actor=actor,
                now=now,
                out_links=fk_links,
                out_canaries=fk_cans,
                out_whole_by_sid=scoped_whole_link_canaries_by_sid,
                out_legacy_seq_by_ref=scoped_legacy_seq_by_ref,
                out_digit_by_sid=scoped_digit_by_sid,
            )
            scoped_links.extend(fk_links)
            scoped_canaries.extend(fk_cans)
            if is_dedicated and fk_cans:
                hk_id = make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=fk)
                scoped_canaries_by_hint[hk_id] = list(fk_cans)
                if clean_topic:
                    hk_both = make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=fk, topic=clean_topic)
                    scoped_canaries_by_hint[hk_both] = list(fk_cans)
            removed_ids.append(fk)
            # Overrides for redacted base facts are already redacted by _redact_fact_in_tx.
            for o in ov_by_key.get(fk, []):
                selected_ov_ids.discard(str(o["id"]))
        for oid in sorted(selected_ov_ids):
            orow = ov_by_id[oid]
            fkey = str(orow["fact_key"])
            oval_s = str(orow["value"] or "")
            oq_s = str(orow["quote"] or "")
            ov_sid = str(orow["source_id"] or "")
            ov_links, ov_cans = _collect_source_links_and_canaries(
                con,
                {ov_sid},
                values_by_source_id={ov_sid: [v for v in (oval_s, oq_s) if v]} if ov_sid else None,
                out_whole_by_sid=scoped_whole_link_canaries_by_sid,
                out_legacy_seq_by_ref=scoped_legacy_seq_by_ref,
                out_digit_by_sid=scoped_digit_by_sid,
            )
            ov_all_cans = [oval_s, oq_s, *ov_cans]
            scoped_links.extend(ov_links)
            scoped_canaries.extend(ov_all_cans)
            if is_dedicated and ov_all_cans:
                hk_oid = make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=oid)
                scoped_canaries_by_hint[hk_oid] = list(ov_all_cans)
                if clean_topic:
                    hk_oboth = make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=oid, topic=clean_topic)
                    scoped_canaries_by_hint[hk_oboth] = list(ov_all_cans)
            chash = make_tombstone_content_hash_in_tx(con, oval_s)
            con.execute(
                "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, reason_code, actor, forgotten_at) VALUES (?, 'fact', ?, ?, ?, ?, ?)",
                (eff_space, oid, chash, reason_code, actor, now),
            )
            con.execute(
                "UPDATE fact_overrides SET value = ?, unit = '', quote = '', status = 'forgotten', updated_at = ?, updated_by = ? WHERE id = ?",
                (REDACTED_MARKER, now, actor, oid),
            )
            _redact_sources(con, {str(orow["source_id"])}, now)
            # Redact matching override write_log and idempotency_keys receipts transactionally (no plaintext survivors!)
            redacted_ov_json = json.dumps({"status": "redacted", "entity": "fact_override", "space": eff_space, "id": oid})
            con.execute(
                """
                UPDATE write_log
                SET intent = 'redacted', receipt_json = ?
                WHERE space = ? AND op = 'override_fact' AND receipt_json LIKE ?
                """,
                (redacted_ov_json, eff_space, f'%"{oid}"%'),
            )
            con.execute(
                "DELETE FROM idempotency_keys WHERE (actor LIKE ? OR actor NOT LIKE '%:%') AND result_json LIKE ?",
                (f"{eff_space}:%", f'%"{oid}"%'),
            )
            con.execute(
                "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space) VALUES ('fact', ?, ?, ?, ?, ?)",
                (oid, reason_code, actor, now, eff_space),
            )
            # Rebuild base fact FTS5 row cleanly without the forgotten override's text!
            frow = fact_by_key.get(fkey)
            if frow is not None and frow["status"] in ("current", "disputed") and frow["epistemic"] == "settled":
                rem_ovs = con.execute(
                    "SELECT value, quote FROM fact_overrides WHERE space = ? AND fact_key = ? AND status = 'active'",
                    (eff_space, fkey),
                ).fetchall()
                ov_extra = " ".join(f"{r['value']} {r['quote']}" for r in rem_ovs).strip()
                _upsert_fts(
                    con,
                    entity="fact",
                    ref_id=fkey,
                    space=eff_space,
                    project_id=str(frow["project_id"]),
                    kind="fact",
                    title=f"{fkey} {fkey.replace('.', ' ').replace('_', ' ')}",
                    body=f"{frow['value']} {frow['unit']} {frow['quote']} {ov_extra}".strip(),
                )
            removed_ids.append(oid)
        for rid in sorted(selected_rec_ids):
            if is_trivial_scalar_value(str(rec_by_id[rid]["body"] or "")):
                scoped_any_trivial = True
            rec_links: list[str] = []
            rec_cans: list[str] = []
            _redact_record_in_tx(
                con,
                rec_by_id[rid],
                reason_code=reason_code,
                actor=actor,
                now=now,
                out_links=rec_links,
                out_canaries=rec_cans,
                out_whole_by_sid=scoped_whole_link_canaries_by_sid,
                out_legacy_seq_by_ref=scoped_legacy_seq_by_ref,
                out_digit_by_sid=scoped_digit_by_sid,
            )
            scoped_links.extend(rec_links)
            scoped_canaries.extend(rec_cans)
            if is_dedicated and rec_cans:
                hk_rid = make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=rid)
                scoped_canaries_by_hint[hk_rid] = list(rec_cans)
                if clean_topic:
                    hk_rboth = make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=rid, topic=clean_topic)
                    scoped_canaries_by_hint[hk_rboth] = list(rec_cans)
            removed_ids.append(rid)
        if is_dedicated and clean_topic and not clean_tid and scoped_canaries:
            hk_top = make_unlinked_hint_key_in_tx(con, space=eff_space, topic=clean_topic)
            scoped_canaries_by_hint[hk_top] = list(scoped_canaries)

        # On explicit full-space wipe, also redact displaced/migrated sources & stale receipts owned by this space!
        if forget_all_in_space and clean_tid is None and clean_topic is None:
            orphan_src_ids: set[str] = {
                str(r[0])
                for r in con.execute(
                    "SELECT ref_id FROM search_fts WHERE entity = 'source' AND space = ?",
                    (eff_space,),
                ).fetchall()
                if r[0]
            }
            for wrow in con.execute("SELECT receipt_json FROM write_log WHERE space = ?", (eff_space,)).fetchall():
                try:
                    robj = json.loads(str(wrow[0] or "{}"))
                    sid_w = str(robj.get("source_id") or "")
                    if sid_w:
                        orphan_src_ids.add(sid_w)
                except (ValueError, TypeError):
                    pass
            if orphan_src_ids:
                live_orphans = {
                    str(r[0])
                    for r in con.execute(
                        f"SELECT id FROM sources WHERE redacted_at IS NULL AND id IN ({','.join('?' for _ in orphan_src_ids)})",
                        sorted(orphan_src_ids),
                    ).fetchall()
                }
                if live_orphans:
                    _redact_sources(con, live_orphans, now)
                    removed_ids.extend(sorted(live_orphans))
            redacted_sp_json = json.dumps({"status": "redacted", "space": eff_space})
            con.execute(
                "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND op != 'forget_scoped'",
                (redacted_sp_json, eff_space),
            )
            con.execute("DELETE FROM idempotency_keys WHERE actor LIKE ?", (f"{eff_space}:%",))

        if not removed_ids:
            existing_pending_sess = list_pending_session_scrubs(con) if cfg.scope in ("personal", "work") else []
            followup_hint_keys: list[str] = []
            followup_hint_pairs: list[list[object]] = []
            if eff_purge == "matching" and cfg.scope in ("personal", "work") and (clean_tid or clean_topic):
                # Collision-free, plaintext-free HMAC selector lookup (merges saved + all pending linked retries!)
                exact_hk = make_unlinked_hint_key_ro(con, space=eff_space, target_id=clean_tid, topic=clean_topic)
                if exact_hk:
                    hp = list(get_unlinked_forget_hint(con, exact_hk))
                    for pe_h in existing_pending_sess:
                        he_map = pe_h.get("hint_entries")
                        if isinstance(he_map, dict) and exact_hk in he_map and he_map[exact_hk]:
                            hp.extend(list(he_map[exact_hk]))
                    if hp:
                        followup_hint_keys.append(exact_hk)
                        followup_hint_pairs.extend(hp)
            if eff_purge == "all" and cfg.scope in ("personal", "work") and (has_sessions_archive or existing_pending_sess):
                if migrated_legacy_hints:
                    mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
                pending_sess_gen = add_pending_session_scrub_in_tx(
                    con,
                    linked_refs=[],
                    purge_mode="all",
                    needs_substring_scan=False,
                )
                con.commit()
                _retry_pending_ledger_scrub(con)
                pending_detail = has_pending_physical_scrub(con)
                con.close()
                con_closed = True
                proof = _finalize_forget_everywhere(
                    instance_dir,
                    linked_refs=(),
                    raw_canaries=(),
                    ledger_scrub_ok=(pending_detail is None),
                    reason_code=reason_code,
                    actor=actor,
                    now=now,
                    space=eff_space,
                    purge_sessions="all",
                    current_pending_gen=pending_sess_gen,
                )
                wiped_sessions = list(proof.get("scrubbed_session_ids") or [])
                res_wipe: dict = {
                    "status": "applied" if (wiped_sessions or existing_pending_sess) else "no_match",
                    "space": eff_space,
                    "removed_ids": wiped_sessions,
                    "physical_scrub_complete": bool(
                        pending_detail is None
                        and proof.get("sessions_scrub_complete", True)
                        and int(proof.get("pending_session_scrubs", 0)) == 0
                    ),
                    "erasure_proof": proof,
                }
                if pending_detail is not None:
                    res_wipe["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
                return res_wipe
            if followup_hint_pairs:
                if migrated_legacy_hints:
                    mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
                record_raw_phrase_hmacs_in_tx(con, space=eff_space, hmac_pairs=followup_hint_pairs, now=now, session_fk="")
                if has_sessions_archive:
                    pending_sess_gen = add_pending_session_scrub_in_tx(
                        con,
                        linked_refs=[],
                        purge_mode="matching",
                        needs_substring_scan=True,
                        canary_hmacs=followup_hint_pairs,
                    )
                con.commit()
                _retry_pending_ledger_scrub(con)
                pending_detail = has_pending_physical_scrub(con)
                con.close()
                con_closed = True
                proof = _finalize_forget_everywhere(
                    instance_dir,
                    linked_refs=(),
                    raw_canaries=(),
                    ledger_scrub_ok=(pending_detail is None),
                    reason_code=reason_code,
                    actor=actor,
                    now=now,
                    space=eff_space,
                    purge_sessions="matching",
                    current_pending_gen=pending_sess_gen,
                    followup_target_hmacs=_hmac_pairs_to_map(followup_hint_pairs),
                    clear_hint_keys=followup_hint_keys,
                )
                scrubbed_s = list(proof.get("scrubbed_session_ids") or [])
                res_fu: dict = {
                    "status": "applied" if (scrubbed_s or int(proof.get("turns_scrubbed", 0)) > 0) else "no_match",
                    "space": eff_space,
                    "removed_ids": scrubbed_s,
                    "physical_scrub_complete": bool(
                        pending_detail is None
                        and proof.get("sessions_scrub_complete", True)
                        and int(proof.get("pending_session_scrubs", 0)) == 0
                    ),
                    "erasure_proof": proof,
                }
                if pending_detail is not None:
                    res_fu["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
                return res_fu
            if existing_pending_sess:
                if migrated_legacy_hints:
                    mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
                    con.commit()
                else:
                    con.rollback()
                _retry_pending_ledger_scrub(con)
                pending_detail = has_pending_physical_scrub(con)
                con.close()
                con_closed = True
                proof = _finalize_forget_everywhere(
                    instance_dir,
                    linked_refs=(),
                    raw_canaries=(),
                    ledger_scrub_ok=(pending_detail is None),
                    reason_code=reason_code,
                    actor=actor,
                    now=now,
                    space=eff_space,
                    purge_sessions=eff_purge,
                )
                rem_pend = int(proof.get("pending_session_scrubs", 0))
                res_drain: dict = {
                    "status": "no_match",
                    "space": eff_space,
                    "removed_ids": [],
                    "physical_scrub_complete": bool(
                        pending_detail is None and proof.get("sessions_scrub_complete", True) and rem_pend == 0
                    ),
                    "erasure_proof": proof,
                }
                if pending_detail is not None:
                    res_drain["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
                elif rem_pend > 0:
                    res_drain["physical_scrub_warning"] = f"session scrub still pending ({rem_pend})"
                return res_drain
            if migrated_legacy_hints:
                mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
                con.commit()
            else:
                con.rollback()
            _retry_pending_ledger_scrub(con)
            pending_detail = has_pending_physical_scrub(con)
            res_empty: dict = {
                "status": "no_match",
                "space": eff_space,
                "removed_ids": [],
                "physical_scrub_complete": (pending_detail is None),
            }
            if pending_detail is not None:
                res_empty["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
            return res_empty

        if cfg.scope in ("personal", "work"):
            get_or_create_vault_hmac_key(con)
            if scoped_links:
                _mirror_linked_turn_tombstones_in_tx(
                    con,
                    space=eff_space,
                    linked_refs=scoped_links,
                    reason_code=reason_code,
                    actor=actor,
                    now=now,
                )
            filt_scoped_canaries = _filter_erasure_canaries(scoped_canaries)
            scoped_followup_hmacs: dict[int, set[str]] | None = None
            scoped_clear_hints: list[str] = []
            if eff_purge == "matching" and filt_scoped_canaries:
                record_erased_phrase_tombstones_in_tx(
                    con,
                    space=eff_space,
                    values=filt_scoped_canaries,
                    now=now,
                    include_plain_single_words=True,
                    session_fk="",
                )
            if eff_purge == "matching" and (clean_tid or clean_topic):
                exact_hk_act = make_unlinked_hint_key_ro(con, space=eff_space, target_id=clean_tid, topic=clean_topic)
                if exact_hk_act:
                    hp_act = list(get_unlinked_forget_hint(con, exact_hk_act))
                    for pe_ha in list_pending_session_scrubs(con):
                        he_map_a = pe_ha.get("hint_entries")
                        if isinstance(he_map_a, dict) and exact_hk_act in he_map_a and he_map_a[exact_hk_act]:
                            hp_act.extend(list(he_map_a[exact_hk_act]))
                    if hp_act:
                        scoped_followup_hmacs = _hmac_pairs_to_map(hp_act)
                        scoped_clear_hints.append(exact_hk_act)
                        record_raw_phrase_hmacs_in_tx(con, space=eff_space, hmac_pairs=hp_act, now=now, session_fk="")
            if has_sessions_archive and (scoped_links or eff_purge != "linked"):
                pending_hint_entries_sc: dict[str, list[list[object]]] = {}
                if eff_purge == "linked" and scoped_canaries_by_hint:
                    for hk_s, hvals_s in scoped_canaries_by_hint.items():
                        fh_s = _filter_erasure_canaries(hvals_s)
                        if hk_s and fh_s:
                            pending_hint_entries_sc[hk_s] = compute_canary_hmacs_in_tx(con, fh_s)
                pending_whole_hmacs_sc: dict[str, list[list[object]]] = {
                    wsid_s: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(wcans_s))
                    for wsid_s, wcans_s in scoped_whole_link_canaries_by_sid.items()
                    if wsid_s
                }
                pending_legacy_seq_hmacs_sc: dict[str, list[list[object]]] = {
                    lref_s: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(lcans_s))
                    for lref_s, lcans_s in scoped_legacy_seq_by_ref.items()
                    if lref_s
                }
                pending_digit_by_sid_sc: dict[str, list[list[object]]] = {}
                if eff_purge == "linked":
                    for dsid_s, dcans_s in scoped_digit_by_sid.items():
                        d_only_s = [v for v in _filter_erasure_canaries(dcans_s) if _is_safe_digit_echo_canary(v)]
                        if dsid_s and d_only_s:
                            pending_digit_by_sid_sc[dsid_s] = compute_canary_hmacs_in_tx(con, d_only_s)
                c_hmacs_sc = compute_canary_hmacs_in_tx(con, filt_scoped_canaries)
                if scoped_followup_hmacs:
                    for tc_sh, s_sh in scoped_followup_hmacs.items():
                        for mac_sh in s_sh:
                            c_hmacs_sc.append([tc_sh, mac_sh])
                pending_sess_gen = add_pending_session_scrub_in_tx(
                    con,
                    linked_refs=list(scoped_links),
                    purge_mode=eff_purge,
                    needs_substring_scan=(eff_purge == "matching" and bool(filt_scoped_canaries or scoped_followup_hmacs)),
                    canary_hmacs=c_hmacs_sc,
                    hint_entries=pending_hint_entries_sc or None,
                    whole_link_hmacs_by_sid=pending_whole_hmacs_sc or None,
                    legacy_seq_hmacs_by_ref=pending_legacy_seq_hmacs_sc or None,
                    digit_echo_hmacs_by_sid=pending_digit_by_sid_sc or None,
                    has_unverifiable_trivial=scoped_any_trivial,
                )
        scrub_gen = mark_pending_physical_scrub_in_tx(con, "pending scoped forget physical scrub")
        con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
        con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")

        cid = _unique_change_id(actor, "fgt")
        receipt = {
            "status": "applied",
            "action": "forgotten",
            "space": eff_space,
            "removed_ids": removed_ids,
            "reason_code": reason_code,
        }
        out = _log_write(
            con,
            change_id=cid,
            agent=actor,
            intent="Scoped forget",
            op="forget_scoped",
            target_type="record",
            target_id=removed_ids[0],
            payload={"op": "forget_scoped", "space": eff_space, "count": len(removed_ids), "reason_code": reason_code},
            receipt=receipt,
            now=now,
            space=eff_space,
        )
        con.commit()
        out = _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=receipt, out=out, expected_gen=scrub_gen)
        con.close()
        con_closed = True
        proof = _finalize_forget_everywhere(
            instance_dir,
            linked_refs=scoped_links,
            raw_canaries=scoped_canaries,
            ledger_scrub_ok=bool(out.get("physical_scrub_complete", False)),
            reason_code=reason_code,
            actor=actor,
            now=now,
            space=eff_space,
            purge_sessions=eff_purge,
            current_pending_gen=pending_sess_gen,
            has_unverifiable_trivial=scoped_any_trivial,
            hint_canaries_by_key=scoped_canaries_by_hint if eff_purge == "linked" else None,
            whole_link_canaries_by_sid=scoped_whole_link_canaries_by_sid or None,
            legacy_seq_canaries_by_ref=scoped_legacy_seq_by_ref or None,
            digit_echo_canaries_by_sid=scoped_digit_by_sid or None,
            followup_target_hmacs=scoped_followup_hmacs if cfg.scope in ("personal", "work") else None,
            clear_hint_keys=scoped_clear_hints if cfg.scope in ("personal", "work") else (),
        )
        out["erasure_proof"] = proof
        out["physical_scrub_complete"] = bool(
            out.get("physical_scrub_complete", False)
            and proof.get("sessions_scrub_complete", True)
            and int(proof.get("pending_session_scrubs", 0)) == 0
        )
        return out
    except Exception:
        if not con_closed and con.in_transaction:
            con.rollback()
        raise
    finally:
        if not con_closed:
            con.close()


def checkpoint(
    instance_dir: str | Path,
    *,
    project: str,
    summary: str,
    next_step: str,
    space: str | None = None,
    title: str | None = None,
    where: str = "",
    action_id: str | None = None,
    action_status: str | None = None,
    agent: str = "assistant",
) -> dict:
    """Atomically record project state and optionally update one validated action in the same project and space."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    pid = sanitize_name(project)
    summ = summary.strip()
    nxt = next_step.strip()
    if not summ or not nxt:
        raise LedgerError("summary and next_step are required")
    for candidate_text in (summ, nxt, title, where):
        if contains_secret(candidate_text):
            raise LedgerError("ERR_SECRET_REJECTED: secret material is not permitted in checkpoints")
    if action_status is not None:
        _validate_writable_status(action_status)

    body_parts = [f"Where it stands:\n{summ}", f"Next step:\n{nxt}"]
    if where.strip():
        body_parts.append(f"Where the work is:\n{where.strip()}")
    body = "\n\n".join(body_parts)
    rec_id = f"rec-cp-{pid}"
    cp_title = _one_line(title or f"Where {pid} stands")
    now = utc_now()

    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        eff_space = resolve_space(con, cfg, project_id=pid, explicit_space=space)
        _ensure_project(con, pid, space=eff_space, now=now)

        act_row = None
        if action_id:
            aid = action_id.strip()
            act_row = con.execute("SELECT * FROM records WHERE id = ?", (aid,)).fetchone()
            if act_row is None:
                raise LedgerError(f"action not found: {aid!r}")
            if act_row["kind"] != "action":
                raise LedgerError(f"{aid!r} is a {act_row['kind']}, not an action")
            if act_row["status"] == "forgotten":
                raise LedgerError(f"action {aid!r} was forgotten")
            if str(act_row["space"]) != eff_space:
                raise LedgerError(
                    f"ERR_SCOPE_MISMATCH: action {aid!r} belongs to space {act_row['space']!r}, not {eff_space!r}"
                )
            if act_row["project_id"] != pid:
                raise LedgerError(
                    f"action {aid!r} belongs to project {act_row['project_id']!r}, not {pid!r}"
                )

        existing = con.execute("SELECT * FROM records WHERE id = ?", (rec_id,)).fetchone()
        if existing is not None and str(existing["space"]) != eff_space:
            raise LedgerError(
                f"ERR_SCOPE_MISMATCH: checkpoint {rec_id!r} belongs to space {existing['space']!r}, not {eff_space!r}"
            )
        if existing is not None and (existing["kind"] != "checkpoint" or existing["project_id"] != pid):
            raise LedgerError(
                f"checkpoint id {rec_id!r} collides with existing {existing['kind']} record in project {existing['project_id']!r}"
            )
        cp_unchanged = (
            existing is not None
            and existing["status"] == "active"
            and existing["title"] == cp_title
            and existing["body"] == body
            and existing["next_step"] == nxt
            and act_row is None
        )
        if cp_unchanged:
            last = con.execute(
                "SELECT seq, change_id FROM write_log WHERE target_type = 'record' AND target_id = ? ORDER BY seq DESC LIMIT 1",
                (rec_id,),
            ).fetchone()
            con.rollback()
            return {
                "status": "applied",
                "action": "unchanged",
                "entity": "record",
                "kind": "checkpoint",
                "space": eff_space,
                "id": rec_id,
                "title": existing["title"],
                "project_id": pid,
                "source_id": existing["source_id"],
                "version": int(existing["version"]),
                "seq": int(last["seq"]) if last else 0,
                "change_id": last["change_id"] if last else "",
                "idempotent_replay": True,
            }

        src_id = _unique_source_id()
        _insert_source(
            con,
            source_id=src_id,
            kind="agent",
            author=agent,
            title=cp_title,
            content=body,
            location=where.strip(),
            project_id=pid,
            space=eff_space,
            now=now,
            source_type="tool_verified",
        )
        if existing is None:
            cp_ver = 1
            con.execute(
                """
                INSERT INTO records (
                    id, kind, title, body, status, confidence, project_id, source_id,
                    next_step, due_date, owner, version, created_at, updated_at, updated_by,
                    space, epistemic, source_type, applicability, harness, observed_at, content_sha256
                ) VALUES (?, 'checkpoint', ?, ?, 'active', 'agent_observed', ?, ?, ?, '', ?, 1, ?, ?, ?, ?, 'settled', 'tool_verified', 'project', ?, ?, ?)
                """,
                (rec_id, cp_title, body, pid, src_id, nxt, agent, now, now, agent, eff_space, agent, now, normalize_content_hash(body)),
            )
            cp_action = "created"
        else:
            cp_ver = int(existing["version"]) + 1
            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at, space)
                VALUES (?, ?, ?, ?, 'checkpoint update', ?, ?, ?, ?)
                """,
                (rec_id, cp_ver, existing["title"], existing["body"], existing["source_id"], agent, now, eff_space),
            )
            con.execute(
                """
                UPDATE records
                SET title = ?, body = ?, status = 'active', confidence = 'agent_observed', source_id = ?, next_step = ?,
                    version = ?, updated_at = ?, updated_by = ?, space = ?, content_sha256 = ?
                WHERE id = ?
                """,
                (cp_title, body, src_id, nxt, cp_ver, now, agent, eff_space, normalize_content_hash(body), rec_id),
            )
            cp_action = "updated"

        _upsert_fts(con, entity="record", ref_id=rec_id, space=eff_space, project_id=pid, kind="checkpoint", title=cp_title, body=body)

        updated_action = None
        if act_row is not None:
            act_ver = int(act_row["version"]) + 1
            new_st = action_status or act_row["status"]
            act_src_id = _unique_source_id()
            _insert_source(
                con,
                source_id=act_src_id,
                kind="agent",
                author=agent,
                title=f"Action update for {act_row['id']}",
                content=f"{summ}\nNext step: {nxt}",
                location=where.strip(),
                project_id=pid,
                space=eff_space,
                now=now,
                source_type="tool_verified",
            )
            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at, space)
                VALUES (?, ?, ?, ?, 'updated via checkpoint', ?, ?, ?, ?)
                """,
                (act_row["id"], act_ver, act_row["title"], act_row["body"], act_row["source_id"], agent, now, eff_space),
            )
            con.execute(
                """
                UPDATE records
                SET body = ?, status = ?, confidence = 'agent_observed', next_step = ?, source_id = ?, version = ?,
                    updated_at = ?, updated_by = ?, content_sha256 = ?
                WHERE id = ?
                """,
                (summ, new_st, nxt, act_src_id, act_ver, now, agent, normalize_content_hash(summ), act_row["id"]),
            )
            _upsert_fts(
                con,
                entity="record",
                ref_id=act_row["id"],
                space=eff_space,
                project_id=pid,
                kind="action",
                title=act_row["title"],
                body=f"{summ} {nxt}".strip(),
            )
            updated_action = {
                "id": act_row["id"],
                "record_status": new_st,
                "next_step": nxt,
                "version": act_ver,
            }

        receipt = {
            "status": "applied",
            "action": cp_action,
            "entity": "record",
            "kind": "checkpoint",
            "space": eff_space,
            "id": rec_id,
            "title": cp_title,
            "project_id": pid,
            "source_id": src_id,
            "version": cp_ver,
        }
        if updated_action is not None:
            receipt["updated_action"] = updated_action

        out = _log_write(
            con,
            change_id=_unique_change_id(agent, "cp"),
            agent=agent,
            intent=f"Checkpoint project {pid}",
            op="checkpoint",
            target_type="record",
            target_id=rec_id,
            payload={"op": "checkpoint", "space": eff_space, "project": pid, "version": cp_ver, "action_id": action_id or ""},
            receipt=receipt,
            now=now,
            space=eff_space,
        )
        con.commit()
        _retry_pending_ledger_scrub(con)
        _refresh_overview(instance_dir)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()
