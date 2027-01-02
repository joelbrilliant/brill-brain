"""Authoritative hard-erasure, physical scrub, canary verification, and session-tombstone mirroring.

Owns all forget paths (`forget`, `forget_scoped`, and shared transactional redactors used by
`human_md.commit_edit_apply` and `ledger.resolve_conflict`), keeping every vault file,
SQLite B-tree/WAL, FTS5 index, potion adapter, and linked session archive verified clean.
"""
from __future__ import annotations

import inspect
import json
import re
import sqlite3
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

from brill_brain.config import FACT_KEY_RE, BrainConfig, load_config
from brill_brain.ledger_tx import (
    REDACTED_MARKER,
    LedgerError,
    _delete_fts,
    _finish_ledger_forget_scrub,
    _log_write,
    _one_line,
    _redact_sources,
    _refresh_overview_checked,
    _resolve_fact_row,
    _retry_pending_ledger_scrub,
    _sync_fact_fts,
    _sync_record_fts,
    _unique_change_id,
    detach_disputed_peers_in_tx,
    resolve_space,
)
from brill_brain.store import (
    add_pending_session_scrub_in_tx,
    clear_unlinked_forget_hint,
    compute_canary_hmacs_in_tx,
    connect_ro,
    connect_rw,
    get_or_create_vault_hmac_key,
    get_unlinked_forget_hint,
    has_pending_physical_scrub,
    invalidate_vault_caches,
    list_pending_session_scrubs,
    make_tombstone_content_hash_in_tx,
    make_unlinked_hint_key_in_tx,
    make_unlinked_hint_key_ro,
    mark_pending_physical_scrub_in_tx,
    migrate_legacy_unlinked_hints_in_tx,
    read_vault_hmac_key,
    record_erased_phrase_tombstones_in_tx,
    record_raw_phrase_hmacs_in_tx,
    remove_vault_adapter,
    save_unlinked_forget_hint,
    slot_stem_token_macs_in_tx,
    slot_token_macs_in_tx,
    update_pending_session_scrub,
    update_pending_session_scrub_hmacs_in_tx,
    utc_now,
)
from brill_brain.truth import (
    VALID_SPACES,
    Space,
    TruthValidationError,
    fact_slot_tombstone_hash,
    is_single_valued_slot,
    is_trivial_scalar_value,
    normalize_content_hash,
    normalize_iso_utc,
    row_to_truth_record,
    sanitize_reason_code,
    slot_bag_tombstone_hash,
    slot_tombstone_hash,
)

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
_FTS5_UNICODE61_TOK_RE = re.compile(r"[^\W_]+", re.UNICODE)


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
    ok, _removed = remove_vault_adapter(
        instance_dir,
        lock_ledger=True,
        strict=False,
        clear_caches=False,
    )
    return ok


def _invalidate_all_vault_caches(instance_dir: str | Path) -> bool:
    return invalidate_vault_caches(instance_dir)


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
    return bool(toks and sum(len(t) for t in toks) >= 4)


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


def _sqlite_surviving_fts_state(fpath: Path) -> tuple[set[str], list[bytes]]:
    """Return `(surviving_unicode61_tokens, fts_data_blocks)` for a DB already proven 0-hit on decoded scan."""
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
            for q in (
                "SELECT content FROM messages WHERE content IS NOT NULL",
                "SELECT title FROM sessions WHERE title IS NOT NULL",
            ):
                try:
                    for (txt,) in con.execute(q).fetchall():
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


def _walk_structured_strings(obj: object, *, include_dict_keys: bool = False) -> list[str]:
    out: list[str] = []
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if cur and cur != REDACTED_MARKER:
                out.append(cur)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            if include_dict_keys:
                stack.extend(cur.keys())
            stack.extend(cur.values())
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
            out.extend(_walk_structured_strings(json.loads(stripped)))
        except (ValueError, TypeError):
            pass
    return out


def _extract_text_file_scan_values(fname: str, raw_txt: str) -> list[str]:
    vals: list[str] = [raw_txt]
    if fname == "brain.toml":
        try:
            import tomllib

            vals.extend(_walk_structured_strings(tomllib.loads(raw_txt), include_dict_keys=True))
        except Exception:
            pass
    elif fname.endswith(".jsonl"):
        for ln in raw_txt.splitlines():
            ls = ln.strip()
            if not ls:
                continue
            try:
                vals.extend(_walk_structured_strings(json.loads(ls), include_dict_keys=True))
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


def _scan_decoded_dbs_for_canaries(
    instance_dir: str | Path,
    canaries: list[str],
    *,
    hmac_key: bytes | None = None,
    canary_hmacs: dict[int, set[str]] | None = None,
) -> tuple[int, list[str]]:
    """Scan decoded SQLite rows across brain.sqlite3, sessions.sqlite3, and text vault files."""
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

    def _matches_any(text: str) -> bool:
        return bool(
            (matchers and any(rx.search(text) for rx in matchers))
            or (canary_tok_seqs and _text_matches_canary_tokens(text, canary_tok_seqs))
            or (has_hmacs and _text_hits_erased_phrase(text, hmac_key, canary_hmacs or {}))
        )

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
            expand_fn = _resolve_scan_helper("_expand_decoded_scan_values")
            for r in rows:
                for val in r:
                    if any(_matches_any(s) for s in expand_fn(val)):
                        ledger_hits += 1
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

    root_p = Path(instance_dir).expanduser().resolve()
    for text_fname in ("OVERVIEW.md", "ROUTER.md", "brain.toml", ".deadletter.jsonl"):
        tf_path = root_p / text_fname
        if tf_path.is_file() and not tf_path.is_symlink():
            try:
                tf_txt = tf_path.read_text(encoding="utf-8", errors="ignore")
                if any(_matches_any(scan_s) for scan_s in _extract_text_file_scan_values(text_fname, tf_txt)):
                    total_hits += 1
                    hit_files.append(text_fname)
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

    scan_decoded_fn = _resolve_scan_helper("_scan_decoded_dbs_for_canaries")
    compile_bytes_fn = _resolve_scan_helper("_compile_bytes_canary_patterns")
    ddl_bytes_fn = _resolve_scan_helper("_sqlite_ddl_bytes")
    surviving_fts_fn = _resolve_scan_helper("_sqlite_surviving_fts_state")

    decoded_hits = 0
    decoded_files_list: list[str] = []
    hmac_count = sum(len(s) for s in (canary_hmacs or {}).values()) if hmac_key is not None else 0
    if canaries or hmac_count > 0:
        decoded_hits, decoded_files_list = scan_decoded_fn(
            root, canaries, hmac_key=hmac_key, canary_hmacs=canary_hmacs
        )
    eff_decoded_set = (decoded_hit_files if decoded_hit_files is not None else set()) | set(decoded_files_list)

    patterns = compile_bytes_fn(canaries)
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
        ddl_bytes = ddl_bytes_fn(fpath) if fname not in eff_decoded_set else b""
        fts_toks, fts_blocks = (
            surviving_fts_fn(fpath)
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
                raw_count = max(0, raw_count - len(rx.findall(ddl_bytes)))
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
    """Resolve pre-v1 bare `harness:sid#<seq>` links in `sources.location` to drift-proof `#key:` refs while intact."""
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
            if (matchers and any(rx.search(turn_content) for rx in matchers)) or (
                tok_seqs and _text_matches_canary_tokens(turn_content, tok_seqs)
            ):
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
    """Upsert ONE canonical content_tombstones row per (space, sid, orig_mk), merging metadata tags in place."""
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
    """Upsert ONE canonical `#title|th:` title-only tombstone per (space, sid), outside `#key:` user msg_key space."""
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
    """Persist durable partial-turn tombstones (including precomputed keyed turn content HMAC & |sib: tags) inside the tx."""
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


def _insert_slot_tombstones_in_tx(
    con: sqlite3.Connection,
    *,
    space: str,
    target_type: str,
    target_id: str,
    slot: str | None,
    primary_chash: str,
    subj_hash: str | None,
    extra_hashes: set[str],
    reason_code: str,
    actor: str,
    now: str,
) -> None:
    """Insert primary, slot-bag, keyed slot-token-MAC, stem-MAC, and historical content tombstones in one place."""
    con.execute(
        """
        INSERT INTO content_tombstones (
            space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (space, target_type, target_id, primary_chash, subj_hash, reason_code, actor, now),
    )
    for prefix, sh_val in (
        ("__slotbag__:", slot_bag_tombstone_hash(slot)),
        ("__slotmacs__:", slot_token_macs_in_tx(con, slot)),
        ("__slotmacs_stem__:", slot_stem_token_macs_in_tx(con, slot)),
    ):
        if sh_val:
            con.execute(
                """
                INSERT INTO content_tombstones (
                    space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
                ) VALUES (?, ?, ?, '', ?, ?, ?, ?)
                """,
                (space, target_type, f"{prefix}{target_id}", sh_val, reason_code, actor, now),
            )
    for eh in sorted(extra_hashes):
        con.execute(
            """
            INSERT INTO content_tombstones (
                space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
            ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?)
            """,
            (space, target_type, f"__hist__:{target_id}", eh, reason_code, actor, now),
        )


def _collect_write_log_source_ids(
    con: sqlite3.Connection,
    *,
    space: str,
    target_type: str,
    target_id: str,
) -> set[str]:
    wl_sources: set[str] = set()
    for wrow in con.execute(
        "SELECT receipt_json FROM write_log WHERE space = ? AND target_type = ? AND target_id = ?",
        (space, target_type, target_id),
    ).fetchall():
        try:
            robj = json.loads(str(wrow["receipt_json"] or "{}"))
            sid_w = str(robj.get("source_id") or "")
            if sid_w:
                wl_sources.add(sid_w)
        except (ValueError, TypeError):
            pass
    return wl_sources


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

    hist_rows = con.execute(
        "SELECT old_value, new_value, source_id FROM fact_history WHERE space = ? AND fact_key = ?",
        (fspace, fkey),
    ).fetchall()
    ov_rows = con.execute(
        "SELECT value, quote, source_id FROM fact_overrides WHERE space = ? AND fact_key = ?",
        (fspace, fkey),
    ).fetchall()
    extra_hashes: set[str] = set()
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
            h = make_tombstone_content_hash_in_tx(con, val_s)
            if h and h != primary_chash:
                extra_hashes.add(h)

    _insert_slot_tombstones_in_tx(
        con,
        space=fspace,
        target_type="fact",
        target_id=fkey,
        slot=fkey,
        primary_chash=primary_chash,
        subj_hash=subj_hash,
        extra_hashes=extra_hashes,
        reason_code=reason_code,
        actor=actor,
        now=now,
    )

    wl_sources = _collect_write_log_source_ids(con, space=fspace, target_type="fact", target_id=fkey)
    hist_sources = {str(r["source_id"]) for r in hist_rows if r["source_id"]}
    ov_sources = {str(r["source_id"]) for r in ov_rows if r["source_id"]}
    all_sources = {str(fact_row["source_id"]), *hist_sources, *ov_sources, *wl_sources}
    if any(x is not None for x in (out_links, out_canaries, out_whole_by_sid, out_legacy_seq_by_ref, out_digit_by_sid)):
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
            valid_from = NULL, expires_at = NULL, inbox_expires_at = NULL,
            version = ?, updated_at = ?, updated_by = ?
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
    redacted_fact_json = json.dumps({"status": "redacted", "entity": "fact", "space": fspace, "id": fkey}, sort_keys=True)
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
            h = make_tombstone_content_hash_in_tx(con, ob)
            if h and h != chash:
                extra_hashes.add(h)

    _insert_slot_tombstones_in_tx(
        con,
        space=rspace,
        target_type="record",
        target_id=rid,
        slot=eff_slot,
        primary_chash=chash,
        subj_hash=subj_hash,
        extra_hashes=extra_hashes,
        reason_code=reason_code,
        actor=actor,
        now=now,
    )

    wl_sources = _collect_write_log_source_ids(con, space=rspace, target_type="record", target_id=rid)
    hist_sources = {str(r["source_id"]) for r in hist_rows if r["source_id"]}
    all_sources = {str(rec_row["source_id"]), *hist_sources, *wl_sources}
    if any(x is not None for x in (out_links, out_canaries, out_whole_by_sid, out_legacy_seq_by_ref, out_digit_by_sid)):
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

    try:
        seed_peers = json.loads(str(rec_row["conflicts_with_json"] or "[]"))
    except ValueError:
        seed_peers = []
    detach_disputed_peers_in_tx(con, rid, space=rspace, now=now, actor=actor, seed_peers=seed_peers)

    version = int(rec_row["version"]) + 1
    con.execute(
        """
        UPDATE records
        SET title = ?, body = ?, next_step = '', owner = '', due_date = '',
            subject = NULL, slot = NULL, keys_json = '[]', tags_json = '[]',
            triggers_json = '[]', conflicts_with_json = '[]', deictic_anchor = NULL,
            content_sha256 = '', valid_from = NULL, expires_at = NULL, inbox_expires_at = NULL,
            standing = 0, status = 'forgotten', version = ?, updated_at = ?, updated_by = ?
        WHERE id = ?
        """,
        (REDACTED_MARKER, REDACTED_MARKER, version, now, actor, rid),
    )
    con.execute(
        "UPDATE record_history SET old_title = ?, old_body = ?, reason = ? WHERE record_id = ?",
        (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, rid),
    )
    _redact_sources(con, all_sources, now)
    redacted_rec_json = json.dumps({"status": "redacted", "entity": "record", "space": rspace, "id": rid}, sort_keys=True)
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


def _lookup_followup_hint_pairs_in_tx(
    con: sqlite3.Connection,
    hint_key: str,
    pending_scrubs: list[dict] | None = None,
) -> list[list[object]]:
    if not hint_key:
        return []
    pairs = list(get_unlinked_forget_hint(con, hint_key))
    for pe in (pending_scrubs if pending_scrubs is not None else list_pending_session_scrubs(con)):
        he_map = pe.get("hint_entries")
        if isinstance(he_map, dict) and hint_key in he_map and he_map[hint_key]:
            pairs.extend(list(he_map[hint_key]))
    return pairs


def queue_forget_session_scrub_in_tx(
    con: sqlite3.Connection,
    *,
    cfg: BrainConfig,
    space: str,
    purge_mode: str,
    has_sessions_archive: bool,
    linked_refs: list[str],
    raw_canaries: list[str],
    reason_code: str,
    actor: str,
    now: str,
    whole_by_sid: dict[str, list[str]],
    legacy_seq_by_ref: dict[str, list[str]],
    digit_by_sid: dict[str, list[str]],
    has_unverifiable_trivial: bool = False,
    hint_canaries_by_key: dict[str, list[str]] | None = None,
    followup_lookup_key: str | None = None,
    queue_empty_matching: bool = True,
) -> tuple[str | None, dict[int, set[str]] | None, list[str]]:
    """Mirror linked turn tombstones, record matching phrase tombstones, and queue durable pending session scrub in tx."""
    if cfg.scope not in ("personal", "work"):
        return None, None, []

    get_or_create_vault_hmac_key(con)
    migrate_legacy_unlinked_hints_in_tx(con)
    if linked_refs:
        _mirror_linked_turn_tombstones_in_tx(
            con,
            space=space,
            linked_refs=linked_refs,
            reason_code=reason_code,
            actor=actor,
            now=now,
        )

    filt_canaries = _filter_erasure_canaries(raw_canaries)
    followup_hmacs: dict[int, set[str]] | None = None
    clear_hints: list[str] = []
    pending_sess_gen: str | None = None

    if purge_mode == "matching" and filt_canaries:
        record_erased_phrase_tombstones_in_tx(
            con,
            space=space,
            values=filt_canaries,
            now=now,
            include_plain_single_words=True,
            session_fk="",
        )
    if purge_mode == "matching" and followup_lookup_key:
        hint_pairs = _lookup_followup_hint_pairs_in_tx(con, followup_lookup_key)
        if hint_pairs:
            followup_hmacs = _hmac_pairs_to_map(hint_pairs)
            clear_hints.append(followup_lookup_key)
            record_raw_phrase_hmacs_in_tx(con, space=space, hmac_pairs=hint_pairs, now=now, session_fk="")
            if not queue_empty_matching and has_sessions_archive and not (linked_refs or filt_canaries):
                pending_sess_gen = add_pending_session_scrub_in_tx(
                    con,
                    linked_refs=[],
                    purge_mode="matching",
                    needs_substring_scan=True,
                    canary_hmacs=hint_pairs,
                )

    should_queue = pending_sess_gen is None and has_sessions_archive and (
        bool(linked_refs)
        or purge_mode == "all"
        or (
            purge_mode == "matching"
            and (queue_empty_matching or bool(filt_canaries or followup_hmacs or has_unverifiable_trivial))
        )
    )
    if should_queue:
        c_hmacs = compute_canary_hmacs_in_tx(con, filt_canaries)
        if followup_hmacs:
            for tc_h, s_h in followup_hmacs.items():
                for mac_h in s_h:
                    c_hmacs.append([tc_h, mac_h])
        pending_hints: dict[str, list[list[object]]] = {}
        if purge_mode == "linked" and hint_canaries_by_key:
            for hk, hvals in hint_canaries_by_key.items():
                fh = _filter_erasure_canaries(hvals)
                if hk and fh:
                    pending_hints[hk] = compute_canary_hmacs_in_tx(con, fh)
        whole_hmacs = {
            wsid: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(wcans))
            for wsid, wcans in whole_by_sid.items()
            if wsid
        }
        legacy_seq_hmacs = {
            lref: compute_canary_hmacs_in_tx(con, _filter_erasure_canaries(lcans))
            for lref, lcans in legacy_seq_by_ref.items()
            if lref
        }
        digit_hmacs_by_sid: dict[str, list[list[object]]] = {}
        if purge_mode == "linked":
            for dsid, dcans in digit_by_sid.items():
                d_only = [v for v in _filter_erasure_canaries(dcans) if _is_safe_digit_echo_canary(v)]
                if dsid and d_only:
                    digit_hmacs_by_sid[dsid] = compute_canary_hmacs_in_tx(con, d_only)
        pending_sess_gen = add_pending_session_scrub_in_tx(
            con,
            linked_refs=list(linked_refs),
            purge_mode=purge_mode,
            needs_substring_scan=(purge_mode == "matching" and bool(filt_canaries or followup_hmacs)),
            canary_hmacs=c_hmacs,
            hint_entries=pending_hints or None,
            whole_link_hmacs_by_sid=whole_hmacs or None,
            legacy_seq_hmacs_by_ref=legacy_seq_hmacs or None,
            digit_echo_hmacs_by_sid=digit_hmacs_by_sid or None,
            has_unverifiable_trivial=has_unverifiable_trivial,
        )

    return pending_sess_gen, followup_hmacs, clear_hints


def seal_ledger_forget_in_tx(con: sqlite3.Connection, *, reason_label: str) -> str:
    """Mark pending ledger physical scrub and compact FTS5 inside the forget transaction."""
    scrub_gen = mark_pending_physical_scrub_in_tx(con, reason_label)
    con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
    con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")
    return scrub_gen


def _drain_override_pending_scrubs(
    root: Path,
    *,
    cfg: BrainConfig,
    mode: str,
    sessions_scrub_ok: bool,
    target_sid_override: str,
    current_pending_gen: str | None,
) -> tuple[bytes | None, list[dict]]:
    if cfg.scope not in ("personal", "work"):
        return None, []
    lcon_ro = connect_ro(root)
    try:
        pending_before = list_pending_session_scrubs(lcon_ro)
        vault_hmac_key = read_vault_hmac_key(lcon_ro)
    finally:
        lcon_ro.close()
    if not (sessions_scrub_ok and pending_before):
        return vault_hmac_key, list(pending_before)
    rcon = connect_rw(root)
    try:
        if mode == "all":
            clear_gens = {str(pe.get("gen") or "") for pe in pending_before if pe.get("gen")}
            if current_pending_gen:
                clear_gens.add(current_pending_gen)
        else:
            clear_gens = {current_pending_gen} if current_pending_gen else set()
            if target_sid_override:
                for pe in pending_before:
                    pe_gen = str(pe.get("gen") or "")
                    pe_m = str(pe.get("purge_mode") or "linked")
                    if pe_gen and str(pe.get("target_session_id") or "") == target_sid_override:
                        if (mode == "matching" and pe_m in ("linked", "matching")) or (
                            mode == "linked" and pe_m == "linked"
                        ):
                            clear_gens.add(pe_gen)
        pending_after = (
            update_pending_session_scrub(rcon, clear_gens=clear_gens)
            if clear_gens
            else list_pending_session_scrubs(rcon)
        )
    finally:
        rcon.close()
    return vault_hmac_key, pending_after


def _accumulate_scrub_result(
    res: dict,
    *,
    scrubbed_sids_set: set[str],
    scrubbed_turn_ids: list[str],
    purged_sids: list[str],
    tombstone_updates: list,
    scrubbed_title_updates: list,
    scrubbed_seq_updates: list,
    scrubbed_pos_updates: list,
    scrubbed_trim_updates: list,
    scrubbed_ok_updates: list,
    extra_scrubbed_all: list[str],
    extra_scrubbed_matching: list[str] | None = None,
) -> tuple[int, bool, bool]:
    scrubbed_sids_set.update(res.get("scrubbed_session_ids") or ())
    scrubbed_turn_ids.extend(res.get("scrubbed_turn_ids") or ())
    purged_sids.extend(res.get("purged_session_ids") or ())
    tombstone_updates.extend(res.get("tombstone_updates") or ())
    scrubbed_title_updates.extend(res.get("scrubbed_title_updates") or ())
    scrubbed_seq_updates.extend(res.get("scrubbed_seq_updates") or ())
    scrubbed_pos_updates.extend(res.get("scrubbed_pos_updates") or ())
    scrubbed_trim_updates.extend(res.get("scrubbed_trim_updates") or ())
    scrubbed_ok_updates.extend(res.get("scrubbed_ok_updates") or ())
    texts = list(res.get("scrubbed_texts") or ())
    extra_scrubbed_all.extend(texts)
    if extra_scrubbed_matching is not None:
        extra_scrubbed_matching.extend(texts)
    return (
        int(res.get("turns_scrubbed", 0)),
        bool(res.get("physical_scrub_complete", True)),
        bool(res.get("legacy_positional_unverified")),
    )


def _decode_pending_hmac_dict(raw_map: object) -> dict[str, dict[int, set[str]]] | None:
    if not isinstance(raw_map, dict):
        return None
    return {str(k): _hmac_pairs_to_map(v) for k, v in raw_map.items() if k}


def _drain_prior_pending_entries(
    root: Path,
    *,
    prior_entries: list[dict],
    mode: str,
    vault_hmac_key: bytes | None,
    scrub_sessions_for_forget,
    collect_session_canaries,
    forget_session,
    verify_canary_hmacs: dict[int, set[str]],
    scrubbed_sids_set: set[str],
    scrubbed_turn_ids: list[str],
    purged_sids: list[str],
    tombstone_updates: list,
    scrubbed_title_updates: list,
    scrubbed_seq_updates: list,
    scrubbed_pos_updates: list,
    scrubbed_trim_updates: list,
    scrubbed_ok_updates: list,
    unlinked_session_matches: list[str],
    extra_scrubbed_all: list[str],
    extra_scrubbed_matching: list[str],
    retry_hints_to_save: dict[str, list[list[object]]],
    retry_digit_echo_entries: list[tuple[str, list[list[object]]]],
) -> tuple[int, bool, bool, set[str], set[str], int]:
    """Drain eligible prior pending_session_scrub entries without escalating scope across modes."""
    turns_added = 0
    all_ok = True
    any_unverifiable = False
    clearable_gens: set[str] = set()
    lost_gens: set[str] = set()
    remaining_messages = 0

    for pe in prior_entries:
        pe_gen = str(pe.get("gen") or "")
        pe_mode = str(pe.get("purge_mode") or "linked")
        pe_refs = [str(r) for r in (pe.get("linked_refs") or ()) if r]
        pe_hmacs = _hmac_pairs_to_map(pe.get("canary_hmacs"))
        pe_tsid = str(pe.get("target_session_id") or "").strip()

        if pe_mode == "all":
            continue

        if pe_mode == "matching":
            if mode != "matching":
                continue
            if pe.get("has_unverifiable_trivial"):
                any_unverifiable = True
            pe_whole_raw_m = pe.get("whole_link_hmacs_by_sid")
            if isinstance(pe_whole_raw_m, dict) and any(not wp for wp in pe_whole_raw_m.values()):
                any_unverifiable = True
            needs_sub = bool(pe.get("needs_substring_scan", True))
            if bool(pe.get("substring_scan_lost")) or (needs_sub and not pe_hmacs and not pe_tsid):
                if pe_gen:
                    lost_gens.add(pe_gen)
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
                all_ok = bool(all_ok and f_res_p.get("physical_scrub_complete", False))
                if f_res_p.get("sessions_scrubbed"):
                    scrubbed_sids_set.add(pe_tsid)
                    turns_added += int(f_res_p.get("turns_scrubbed", 0))
                    purged_sids.append(pe_tsid)
                if f_res_p.get("scrubbed_texts"):
                    pe_canaries_live = list(dict.fromkeys([*pe_canaries_live, *(f_res_p.get("scrubbed_texts") or ())]))
                if pe_canaries_live:
                    extra_scrubbed_all.extend(pe_canaries_live)
                    extra_scrubbed_matching.extend(pe_canaries_live)
            has_explicit_m = any("#" in r for r in pe_refs)
            if not pe_hmacs and not pe_canaries_live and not has_explicit_m:
                if not needs_sub and (pe.get("has_unverifiable_trivial") or isinstance(pe_whole_raw_m, dict) or not pe_refs):
                    if pe.get("has_unverifiable_trivial") or isinstance(pe_whole_raw_m, dict):
                        any_unverifiable = True
                    if pe_gen:
                        clearable_gens.add(pe_gen)
                elif pe_gen:
                    lost_gens.add(pe_gen)
                continue
            pres = scrub_sessions_for_forget(
                root,
                linked_refs=pe_refs,
                canary_values=pe_canaries_live,
                purge_mode="matching",
                hmac_key=vault_hmac_key,
                target_hmacs=pe_hmacs,
                whole_link_hmacs_by_sid=_decode_pending_hmac_dict(pe_whole_raw_m),
                legacy_seq_hmacs_by_ref=_decode_pending_hmac_dict(pe.get("legacy_seq_hmacs_by_ref")),
            )
            dt, dok, dunv = _accumulate_scrub_result(
                pres,
                scrubbed_sids_set=scrubbed_sids_set,
                scrubbed_turn_ids=scrubbed_turn_ids,
                purged_sids=purged_sids,
                tombstone_updates=tombstone_updates,
                scrubbed_title_updates=scrubbed_title_updates,
                scrubbed_seq_updates=scrubbed_seq_updates,
                scrubbed_pos_updates=scrubbed_pos_updates,
                scrubbed_trim_updates=scrubbed_trim_updates,
                scrubbed_ok_updates=scrubbed_ok_updates,
                extra_scrubbed_all=extra_scrubbed_all,
                extra_scrubbed_matching=extra_scrubbed_matching,
            )
            turns_added += dt
            all_ok = bool(all_ok and dok)
            any_unverifiable = any_unverifiable or dunv
            remaining_messages = int(pres.get("remaining_messages", 0))
            _merge_hmac_maps(verify_canary_hmacs, pe_hmacs)
            if pe_gen:
                clearable_gens.add(pe_gen)
            continue

        # pe_mode == "linked"
        if pe.get("has_unverifiable_trivial"):
            any_unverifiable = True
        pe_whole_raw = pe.get("whole_link_hmacs_by_sid")
        if isinstance(pe_whole_raw, dict) and any(not wp for wp in pe_whole_raw.values()):
            any_unverifiable = True
        has_whole = any("#" not in ref for ref in pe_refs)
        has_explicit = any("#" in ref for ref in pe_refs)
        legacy_unknown_whole = bool((not pe_tsid) and has_whole and not isinstance(pe_whole_raw, dict))
        if (not pe_tsid) and has_whole and not pe_hmacs and not has_explicit:
            if pe.get("has_unverifiable_trivial") or isinstance(pe_whole_raw, dict):
                any_unverifiable = True
                if pe_gen:
                    clearable_gens.add(pe_gen)
            elif pe_gen:
                lost_gens.add(pe_gen)
            continue
        eff_pe_refs = [r for r in pe_refs if "#" in r] if legacy_unknown_whole else pe_refs
        if legacy_unknown_whole:
            any_unverifiable = True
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
            all_ok = bool(all_ok and f_res_l.get("physical_scrub_complete", False))
            if f_res_l.get("sessions_scrubbed"):
                scrubbed_sids_set.add(pe_tsid)
                turns_added += int(f_res_l.get("turns_scrubbed", 0))
                purged_sids.append(pe_tsid)
            if f_res_l.get("scrubbed_texts"):
                extra_scrubbed_all.extend(f_res_l.get("scrubbed_texts") or ())
        elif eff_pe_refs:
            pres = scrub_sessions_for_forget(
                root,
                linked_refs=eff_pe_refs,
                canary_values=(),
                purge_mode="linked",
                hmac_key=vault_hmac_key,
                target_hmacs=pe_hmacs,
                whole_link_hmacs_by_sid=_decode_pending_hmac_dict(pe_whole_raw),
                legacy_seq_hmacs_by_ref=_decode_pending_hmac_dict(pe.get("legacy_seq_hmacs_by_ref")),
            )
            dt, dok, dunv = _accumulate_scrub_result(
                pres,
                scrubbed_sids_set=scrubbed_sids_set,
                scrubbed_turn_ids=scrubbed_turn_ids,
                purged_sids=purged_sids,
                tombstone_updates=tombstone_updates,
                scrubbed_title_updates=scrubbed_title_updates,
                scrubbed_seq_updates=scrubbed_seq_updates,
                scrubbed_pos_updates=scrubbed_pos_updates,
                scrubbed_trim_updates=scrubbed_trim_updates,
                scrubbed_ok_updates=scrubbed_ok_updates,
                extra_scrubbed_all=extra_scrubbed_all,
            )
            turns_added += dt
            all_ok = bool(all_ok and dok)
            any_unverifiable = any_unverifiable or dunv
            p_unlinked = list(pres.get("unlinked_session_matches") or ())
            unlinked_session_matches.extend(p_unlinked)
            remaining_messages = int(pres.get("remaining_messages", 0))
            if p_unlinked and isinstance(pe.get("hint_entries"), dict):
                for hk_p, hp_p in pe["hint_entries"].items():
                    if hk_p and hp_p:
                        retry_hints_to_save.setdefault(str(hk_p), []).extend(list(hp_p))
            if dok:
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
            (lost_gens if legacy_unknown_whole else clearable_gens).add(pe_gen)

    return turns_added, all_ok, any_unverifiable, clearable_gens, lost_gens, remaining_messages


def _collect_reconciled_mirror_updates(
    root: Path,
    *,
    space: str,
) -> tuple[list[tuple[str, str, list[str], list[str], list[str]]], dict[tuple[str, str], set[str]], dict[tuple[str, str], str]]:
    """Read durable reconciled aliases/siblings and legacy forgotten_messages hashes for mirroring to brain.sqlite3."""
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
    return recon_mirror_updates, recon_th_mirror, recon_synced_ts


def _mirror_erasure_state_to_ledger(
    root: Path,
    *,
    space: str,
    mode: str,
    reason_code: str,
    actor: str,
    now: str,
    sessions_scrub_ok: bool,
    linked_refs: list[str] | tuple[str, ...],
    raw_canaries: list[str] | tuple[str, ...],
    extra_scrubbed_all: list[str],
    extra_scrubbed_matching: list[str],
    digit_echo_canaries_by_sid: dict[str, list[str]] | None,
    retry_digit_echo_entries: list[tuple[str, list[list[object]]]],
    purged_sids: list[str],
    tombstone_updates: list,
    scrubbed_title_updates: list,
    scrubbed_seq_updates: list,
    scrubbed_pos_updates: list,
    scrubbed_trim_updates: list,
    scrubbed_ok_updates: list,
    recon_mirror_updates: list,
    recon_th_mirror: dict[tuple[str, str], set[str]],
    recon_synced_ts: dict[tuple[str, str], str],
    pending_before: list[dict],
    current_pending_gen: str | None,
    prior_clearable_gens: set[str],
    prior_lost_gens: set[str],
    unlinked_session_matches: list[str],
    hint_canaries_by_key: dict[str, list[str]] | None,
    retry_hints_to_save: dict[str, list[list[object]]],
    clear_hint_keys: list[str] | tuple[str, ...],
) -> list[dict]:
    """Mirror purged sessions, turn/title/phrase tombstones, pending_session_scrub, and follow-up hints to brain.sqlite3."""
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

        if any((
            purged_sids,
            tombstone_updates,
            scrubbed_title_updates,
            scrubbed_seq_updates,
            scrubbed_pos_updates,
            scrubbed_trim_updates,
            scrubbed_ok_updates,
            recon_mirror_updates,
            recon_th_mirror,
            matching_phrase_vals,
            feedback_phrase_vals,
            linked_echo_by_sid,
            retry_digit_echo_entries,
        )):
            rcon.execute("BEGIN IMMEDIATE")
            for psid in dict.fromkeys(purged_sids):
                rcon.execute(
                    """
                    INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space)
                    SELECT 'session', ?, ?, ?, ?, ?
                    WHERE NOT EXISTS (SELECT 1 FROM redactions WHERE target_type = 'session' AND target_id = ?)
                    """,
                    (psid, reason_code, actor, now, space, psid),
                )
            for u_sid, u_mk, u_h12, u_hashes, u_aliases, u_sibs in tombstone_updates:
                _upsert_session_turn_tombstone_in_tx(
                    rcon, space=space, sid=u_sid, orig_mk=u_mk, h12=u_h12,
                    add_hashes=u_hashes, add_alias_h16s=u_aliases, add_sib_h8s=u_sibs,
                    reason_code=reason_code, actor=actor, now=now, insert_if_missing=True,
                )
            for th_sid, th_tk, th_val in scrubbed_title_updates:
                if not th_tk:
                    _upsert_session_title_tombstone_in_tx(
                        rcon, space=space, sid=th_sid, add_title_hashes=[th_val],
                        reason_code=reason_code, actor=actor, now=now,
                    )
                else:
                    _upsert_session_turn_tombstone_in_tx(
                        rcon, space=space, sid=th_sid, orig_mk=th_tk, h12=None,
                        add_title_hashes=[th_val], reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                    )
            for sq_sid, sq_tk, sq_val in scrubbed_seq_updates:
                _upsert_session_turn_tombstone_in_tx(
                    rcon, space=space, sid=sq_sid, orig_mk=sq_tk, h12=None,
                    add_erased_seqs=[sq_val], reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                )
            for pos_sid, pos_tk in dict.fromkeys(scrubbed_pos_updates):
                _upsert_session_turn_tombstone_in_tx(
                    rcon, space=space, sid=pos_sid, orig_mk=pos_tk, h12=None,
                    positional_key=True, reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                )
            for pt_sid, pt_tk, pt_val in dict.fromkeys(scrubbed_trim_updates):
                _upsert_session_turn_tombstone_in_tx(
                    rcon, space=space, sid=pt_sid, orig_mk=pt_tk, h12=None,
                    add_trim_hashes=[pt_val], reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                )
            for ok_sid, ok_tk, ok_val in dict.fromkeys(scrubbed_ok_updates):
                _upsert_session_turn_tombstone_in_tx(
                    rcon, space=space, sid=ok_sid, orig_mk=ok_tk, h12=None,
                    orig_legacy_h8=ok_val, reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                )
            for m_sid, m_tk, m_hashes, m_aliases, m_sibs in recon_mirror_updates:
                _upsert_session_turn_tombstone_in_tx(
                    rcon, space=space, sid=m_sid, orig_mk=m_tk, h12=None,
                    add_hashes=m_hashes, add_alias_h16s=m_aliases, add_sib_h8s=m_sibs,
                    reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                )
            for (rth_sid, rth_tk), rth_vals in recon_th_mirror.items():
                if not rth_vals:
                    continue
                if not rth_tk:
                    _upsert_session_title_tombstone_in_tx(
                        rcon, space=space, sid=rth_sid, add_title_hashes=sorted(rth_vals),
                        reason_code=reason_code, actor=actor, now=now,
                    )
                else:
                    _upsert_session_turn_tombstone_in_tx(
                        rcon, space=space, sid=rth_sid, orig_mk=rth_tk, h12=None,
                        add_title_hashes=sorted(rth_vals), reason_code=reason_code, actor=actor, now=now, insert_if_missing=False,
                    )
            if matching_phrase_vals:
                record_erased_phrase_tombstones_in_tx(
                    rcon, space=space, values=matching_phrase_vals, now=now, include_plain_single_words=True, session_fk="",
                )
            if feedback_phrase_vals:
                record_erased_phrase_tombstones_in_tx(
                    rcon, space=space, values=feedback_phrase_vals, now=now, include_plain_single_words=True, session_fk="__feedback__",
                )
            for lsid, lvals in linked_echo_by_sid.items():
                record_erased_phrase_tombstones_in_tx(
                    rcon, space=space, values=lvals, now=now, include_plain_single_words=False, session_fk=lsid,
                )
            for lsid_r, dh_pairs in retry_digit_echo_entries:
                record_raw_phrase_hmacs_in_tx(rcon, space=space, hmac_pairs=dh_pairs, now=now, session_fk=lsid_r)
            rcon.commit()
            if recon_synced_ts:
                from brill_brain.sessions.store import _mark_reconciled_tombstones_synced

                _mark_reconciled_tombstones_synced(root, recon_synced_ts)
            try:
                rcon.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.OperationalError:
                pass

        def _save_hint_map(hint_map: dict[str, list[str]]) -> None:
            computed: dict[str, list[list[object]]] = {}
            rcon.execute("BEGIN IMMEDIATE")
            for hk, hc_vals in hint_map.items():
                filt_hc = _filter_erasure_canaries(hc_vals)
                if hk and filt_hc:
                    computed[hk] = compute_canary_hmacs_in_tx(rcon, filt_hc)
            rcon.commit()
            for hk, h_pairs in computed.items():
                if h_pairs:
                    save_unlinked_forget_hint(rcon, hint_key=hk, canary_hmacs=h_pairs)

        if sessions_scrub_ok:
            if mode == "all":
                clear_all = {str(pe.get("gen") or "") for pe in pending_before if pe.get("gen")}
                if current_pending_gen:
                    clear_all.add(current_pending_gen)
                pending_after = (
                    update_pending_session_scrub(rcon, clear_gens=clear_all)
                    if clear_all
                    else list_pending_session_scrubs(rcon)
                )
            else:
                clear_gens = set(prior_clearable_gens)
                if current_pending_gen:
                    clear_gens.add(current_pending_gen)
                if clear_gens or prior_lost_gens:
                    pending_after = update_pending_session_scrub(
                        rcon, clear_gens=clear_gens, mark_lost_gens=prior_lost_gens
                    )
                else:
                    pending_after = list_pending_session_scrubs(rcon)
            if mode == "linked" and unlinked_session_matches and hint_canaries_by_key:
                _save_hint_map(hint_canaries_by_key)
            if retry_hints_to_save:
                skip_clear = set(clear_hint_keys)
                for hk, h_pairs in retry_hints_to_save.items():
                    if hk not in skip_clear:
                        save_unlinked_forget_hint(rcon, hint_key=hk, canary_hmacs=h_pairs)
            for hk in dict.fromkeys(clear_hint_keys):
                if hk:
                    clear_unlinked_forget_hint(rcon, str(hk))
        else:
            if mode == "linked" and not linked_refs and hint_canaries_by_key:
                _save_hint_map(hint_canaries_by_key)
            if prior_lost_gens:
                pending_after = update_pending_session_scrub(rcon, mark_lost_gens=set(prior_lost_gens))
            else:
                pending_after = list_pending_session_scrubs(rcon)
        return pending_after
    finally:
        rcon.close()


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
        _merge_hmac_maps(verify_canary_hmacs, session_scrub_override.get("verify_canary_hmacs") or {})
        vault_hmac_key, pending_entries_after = _drain_override_pending_scrubs(
            root,
            cfg=cfg,
            mode=mode,
            sessions_scrub_ok=sessions_scrub_ok,
            target_sid_override=str(session_scrub_override.get("target_session_id") or "").strip(),
            current_pending_gen=current_pending_gen,
        )
    elif cfg.scope == "shared":
        if (root / "sessions.sqlite3").is_file():
            sessions_scrub_skipped_reason = "shared_vault_unscoped_archive"
    else:
        from brill_brain.sessions.store import (
            collect_session_canaries,
            forget_session,
            scrub_sessions_for_forget,
        )

        lcon_ro = connect_ro(root)
        try:
            pending_before = list_pending_session_scrubs(lcon_ro)
            vault_hmac_key = read_vault_hmac_key(lcon_ro)
        finally:
            lcon_ro.close()

        prior_entries = [pe for pe in pending_before if str(pe.get("gen") or "") != str(current_pending_gen or "")]
        prior_clearable_gens: set[str] = set()
        prior_lost_gens: set[str] = set()
        purged_sids: list[str] = []
        tombstone_updates: list = []
        scrubbed_title_updates: list = []
        scrubbed_seq_updates: list = []
        scrubbed_pos_updates: list = []
        scrubbed_trim_updates: list = []
        scrubbed_ok_updates: list = []
        extra_scrubbed_all: list[str] = []
        extra_scrubbed_matching: list[str] = []
        retry_hints_to_save: dict[str, list[list[object]]] = {}
        retry_digit_echo_entries: list[tuple[str, list[list[object]]]] = []
        if followup_target_hmacs:
            _merge_hmac_maps(verify_canary_hmacs, followup_target_hmacs)

        sessions_op_failed = False
        try:
            scrubbed_sids_set: set[str] = set()
            if mode == "all":
                sres = scrub_sessions_for_forget(
                    root,
                    linked_refs=(),
                    canary_values=canaries,
                    purge_mode="all",
                    hmac_key=vault_hmac_key,
                )
                turns_scrubbed, sessions_scrub_ok, _ = _accumulate_scrub_result(
                    sres,
                    scrubbed_sids_set=scrubbed_sids_set,
                    scrubbed_turn_ids=scrubbed_turn_ids,
                    purged_sids=purged_sids,
                    tombstone_updates=tombstone_updates,
                    scrubbed_title_updates=scrubbed_title_updates,
                    scrubbed_seq_updates=scrubbed_seq_updates,
                    scrubbed_pos_updates=scrubbed_pos_updates,
                    scrubbed_trim_updates=scrubbed_trim_updates,
                    scrubbed_ok_updates=scrubbed_ok_updates,
                    extra_scrubbed_all=extra_scrubbed_all,
                )
                scrubbed_session_ids = list(sres.get("scrubbed_session_ids") or [])
                sessions_scrubbed = int(sres.get("sessions_scrubbed", 0))
                unlinked_session_matches = list(sres.get("unlinked_session_matches") or [])
            else:
                (
                    prior_turns,
                    prior_ok,
                    prior_unv,
                    prior_clearable_gens,
                    prior_lost_gens,
                    _rem,
                ) = _drain_prior_pending_entries(
                    root,
                    prior_entries=prior_entries,
                    mode=mode,
                    vault_hmac_key=vault_hmac_key,
                    scrub_sessions_for_forget=scrub_sessions_for_forget,
                    collect_session_canaries=collect_session_canaries,
                    forget_session=forget_session,
                    verify_canary_hmacs=verify_canary_hmacs,
                    scrubbed_sids_set=scrubbed_sids_set,
                    scrubbed_turn_ids=scrubbed_turn_ids,
                    purged_sids=purged_sids,
                    tombstone_updates=tombstone_updates,
                    scrubbed_title_updates=scrubbed_title_updates,
                    scrubbed_seq_updates=scrubbed_seq_updates,
                    scrubbed_pos_updates=scrubbed_pos_updates,
                    scrubbed_trim_updates=scrubbed_trim_updates,
                    scrubbed_ok_updates=scrubbed_ok_updates,
                    unlinked_session_matches=unlinked_session_matches,
                    extra_scrubbed_all=extra_scrubbed_all,
                    extra_scrubbed_matching=extra_scrubbed_matching,
                    retry_hints_to_save=retry_hints_to_save,
                    retry_digit_echo_entries=retry_digit_echo_entries,
                )
                turns_scrubbed += prior_turns
                sessions_scrub_ok = bool(sessions_scrub_ok and prior_ok)
                has_unverifiable_trivial = has_unverifiable_trivial or prior_unv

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
                cur_turns, cur_ok, cur_unv = _accumulate_scrub_result(
                    sres,
                    scrubbed_sids_set=scrubbed_sids_set,
                    scrubbed_turn_ids=scrubbed_turn_ids,
                    purged_sids=purged_sids,
                    tombstone_updates=tombstone_updates,
                    scrubbed_title_updates=scrubbed_title_updates,
                    scrubbed_seq_updates=scrubbed_seq_updates,
                    scrubbed_pos_updates=scrubbed_pos_updates,
                    scrubbed_trim_updates=scrubbed_trim_updates,
                    scrubbed_ok_updates=scrubbed_ok_updates,
                    extra_scrubbed_all=extra_scrubbed_all,
                    extra_scrubbed_matching=(extra_scrubbed_matching if mode == "matching" else None),
                )
                turns_scrubbed += cur_turns
                sessions_scrub_ok = bool(sessions_scrub_ok and cur_ok)
                has_unverifiable_trivial = has_unverifiable_trivial or cur_unv
                scrubbed_session_ids = sorted(scrubbed_sids_set)
                sessions_scrubbed = len(scrubbed_session_ids)

                scrubbed_turn_set = set(scrubbed_turn_ids)
                purged_sids_set = set(purged_sids)
                title_scrubbed_sids_set = set(sres.get("title_scrubbed_session_ids") or ())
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

            if extra_scrubbed_all:
                canaries = _filter_erasure_canaries([*canaries, *extra_scrubbed_all])
        except sqlite3.OperationalError:
            sessions_scrub_ok = False
            sessions_op_failed = True

        # Skip redundant RO archive scan when scrub just failed with OperationalError (avoids 5s stall under exclusive lock).
        if not sessions_op_failed:
            recon_mirror_updates, recon_th_mirror, recon_synced_ts = _collect_reconciled_mirror_updates(root, space=space)
        else:
            recon_mirror_updates, recon_th_mirror, recon_synced_ts = [], {}, {}

        pending_entries_after = _mirror_erasure_state_to_ledger(
            root,
            space=space,
            mode=mode,
            reason_code=reason_code,
            actor=actor,
            now=now,
            sessions_scrub_ok=sessions_scrub_ok,
            linked_refs=linked_refs,
            raw_canaries=raw_canaries,
            extra_scrubbed_all=extra_scrubbed_all,
            extra_scrubbed_matching=extra_scrubbed_matching,
            digit_echo_canaries_by_sid=digit_echo_canaries_by_sid,
            retry_digit_echo_entries=retry_digit_echo_entries,
            purged_sids=purged_sids,
            tombstone_updates=tombstone_updates,
            scrubbed_title_updates=scrubbed_title_updates,
            scrubbed_seq_updates=scrubbed_seq_updates,
            scrubbed_pos_updates=scrubbed_pos_updates,
            scrubbed_trim_updates=scrubbed_trim_updates,
            scrubbed_ok_updates=scrubbed_ok_updates,
            recon_mirror_updates=recon_mirror_updates,
            recon_th_mirror=recon_th_mirror,
            recon_synced_ts=recon_synced_ts,
            pending_before=pending_before,
            current_pending_gen=current_pending_gen,
            prior_clearable_gens=prior_clearable_gens,
            prior_lost_gens=prior_lost_gens,
            unlinked_session_matches=unlinked_session_matches,
            hint_canaries_by_key=hint_canaries_by_key,
            retry_hints_to_save=retry_hints_to_save,
            clear_hint_keys=clear_hint_keys,
        )

    scan_fn = _resolve_scan_helper("_scan_live_vault_files")
    adapter_cleared = _remove_vault_adapter_checked(root)
    caches_invalidated = _invalidate_all_vault_caches(root)
    overview_ok = _refresh_overview_checked(root)
    scan = scan_fn(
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

    proof: dict = {
        "erasure_status": erasure_status,
        "verified_zero_bytes": (erasure_status == "verified"),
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


def _refresh_fact_fts_with_overrides(con: sqlite3.Connection, space: str, fact_key: str) -> None:
    base_frow = con.execute("SELECT * FROM facts WHERE space = ? AND key = ?", (space, fact_key)).fetchone()
    if base_frow is not None and base_frow["status"] in ("current", "disputed") and base_frow["epistemic"] == "settled":
        rem_ovs = con.execute(
            "SELECT value, quote FROM fact_overrides WHERE space = ? AND fact_key = ? AND status = 'active'",
            (space, fact_key),
        ).fetchall()
        ov_extra = " ".join(f"{r['value']} {r['quote']}" for r in rem_ovs).strip()
        _sync_fact_fts(
            con,
            key=fact_key,
            space=space,
            project_id=str(base_frow["project_id"]),
            value=str(base_frow["value"]),
            unit=str(base_frow["unit"]),
            quote=str(base_frow["quote"]),
            status=str(base_frow["status"]),
            epistemic=str(base_frow["epistemic"]),
            extra=ov_extra,
        )
    else:
        _delete_fts(con, "fact", fact_key, space)


def _cascade_session_forget_in_tx(
    con: sqlite3.Connection,
    *,
    sid: str,
    reason_code: str,
    agent: str,
    now: str,
    purge_mode: str,
    cascaded_ledger_ids: list[str],
    cascaded_canaries: list[str],
) -> bool:
    """Cascade-redact any ledger facts, records, overrides, history, or sources promoted from `sid`."""
    sess_src_rows = [
        sr
        for sr in con.execute("SELECT id, location, content FROM sources WHERE redacted_at IS NULL AND location != ''").fetchall()
        if str(sr["location"]).strip() == sid or str(sr["location"]).strip().startswith(f"{sid}#")
    ]
    sess_src_ids = {str(sr["id"]) for sr in sess_src_rows}
    if not sess_src_ids:
        return False

    for sr in sess_src_rows:
        sc = str(sr["content"] or "").strip()
        if sc and sc != REDACTED_MARKER:
            cascaded_canaries.append(sc)
    ph = ",".join("?" for _ in sess_src_ids)
    src_params = tuple(sorted(sess_src_ids))

    for frow in con.execute(f"SELECT * FROM facts WHERE status != 'forgotten' AND source_id IN ({ph})", src_params).fetchall():
        _redact_fact_in_tx(con, frow, reason_code=reason_code, actor=agent, now=now, out_canaries=cascaded_canaries)
        cascaded_ledger_ids.append(str(frow["key"]))

    for rrow in con.execute(f"SELECT * FROM records WHERE status != 'forgotten' AND source_id IN ({ph})", src_params).fetchall():
        _redact_record_in_tx(con, rrow, reason_code=reason_code, actor=agent, now=now, out_canaries=cascaded_canaries)
        cascaded_ledger_ids.append(str(rrow["id"]))

    for ovr in con.execute(f"SELECT * FROM fact_overrides WHERE status != 'forgotten' AND source_id IN ({ph})", src_params).fetchall():
        oid_c = str(ovr["id"])
        ov_sp = str(ovr["space"])
        oval_c = str(ovr["value"] or "")
        oq_c = str(ovr["quote"] or "")
        for val_c in (oval_c, oq_c):
            if val_c and val_c != REDACTED_MARKER:
                cascaded_canaries.append(val_c)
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
        _refresh_fact_fts_with_overrides(con, ov_sp, str(ovr["fact_key"]))
        redacted_ov_j = json.dumps({"status": "redacted", "entity": "fact_override", "space": ov_sp, "id": oid_c})
        con.execute(
            "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND op = 'override_fact' AND receipt_json LIKE ?",
            (redacted_ov_j, ov_sp, f'%"{oid_c}"%'),
        )
        con.execute("DELETE FROM idempotency_keys WHERE result_json LIKE ?", (f'%"{oid_c}"%',))
        cascaded_ledger_ids.append(oid_c)

    for fhr in con.execute(f"SELECT id, space, fact_key, version, old_value FROM fact_history WHERE source_id IN ({ph})", src_params).fetchall():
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
            con.execute(
                "UPDATE fact_history SET new_value = ? WHERE space = ? AND fact_key = ? AND version = ? AND new_value = ?",
                (REDACTED_MARKER, fh_sp, fh_fk, fh_ver - 1, ov_old),
            )
            for wrow in con.execute(
                "SELECT seq, receipt_json FROM write_log WHERE space = ? AND target_type = 'fact' AND target_id = ?",
                (fh_sp, fh_fk),
            ).fetchall():
                try:
                    robj = json.loads(str(wrow["receipt_json"] or "{}"))
                except (ValueError, TypeError):
                    continue
                if any(robj.get(k) == ov_old for k in ("old_value", "value", "quote")):
                    for k in ("old_value", "value", "quote"):
                        if robj.get(k) == ov_old:
                            robj[k] = REDACTED_MARKER
                    con.execute("UPDATE write_log SET receipt_json = ? WHERE seq = ?", (json.dumps(robj, sort_keys=True), int(wrow["seq"])))
            con.execute("DELETE FROM idempotency_keys WHERE result_json LIKE ? AND result_json LIKE ?", (f'%"{fh_fk}"%', f"%{ov_old}%"))
        con.execute("UPDATE fact_history SET old_value = ?, reason = ? WHERE id = ?", (REDACTED_MARKER, REDACTED_MARKER, int(fhr["id"])))
        cascaded_ledger_ids.append(f"fact_history:{fhr['fact_key']}")

    for rhr in con.execute(f"SELECT id, space, record_id, version, old_title, old_body FROM record_history WHERE source_id IN ({ph})", src_params).fetchall():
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
                if any(robj.get(k) in (ob_old, ot_old) for k in ("old_body", "old_title", "body", "title")):
                    for k in ("old_body", "old_title", "body", "title"):
                        if robj.get(k) in (ob_old, ot_old):
                            robj[k] = REDACTED_MARKER
                    con.execute("UPDATE write_log SET receipt_json = ? WHERE seq = ?", (json.dumps(robj, sort_keys=True), int(wrow["seq"])))
            con.execute("DELETE FROM idempotency_keys WHERE result_json LIKE ? AND result_json LIKE ?", (f'%"{rh_rid}"%', f"%{ob_old}%"))
        con.execute("UPDATE record_history SET old_title = ?, old_body = ?, reason = ? WHERE id = ?", (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, int(rhr["id"])))
        if ot_old and ot_old != REDACTED_MARKER:
            con.execute("UPDATE record_history SET old_title = ? WHERE space = ? AND record_id = ? AND old_title = ?", (REDACTED_MARKER, rh_sp, rh_rid, ot_old))
            live_rec_r = con.execute("SELECT * FROM records WHERE id = ?", (rh_rid,)).fetchone()
            if live_rec_r is not None and str(live_rec_r["status"]) != "forgotten" and str(live_rec_r["title"] or "") == ot_old:
                clean_title = _one_line(str(live_rec_r["body"] or ""))
                con.execute("UPDATE records SET title = ?, updated_at = ?, updated_by = ? WHERE id = ?", (clean_title, now, agent, rh_rid))
                upd_rec_r = con.execute("SELECT * FROM records WHERE id = ?", (rh_rid,)).fetchone()
                if upd_rec_r is not None:
                    _sync_record_fts(con, row_to_truth_record(upd_rec_r))
        cascaded_ledger_ids.append(f"record_history:{rh_rid}")

    for src_id_s in sorted(sess_src_ids):
        red_src_j = json.dumps({"status": "redacted", "source_id": src_id_s})
        con.execute("UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE receipt_json LIKE ?", (red_src_j, f'%"{src_id_s}"%'))
        con.execute("DELETE FROM idempotency_keys WHERE result_json LIKE ?", (f'%"{src_id_s}"%',))
    _redact_sources(con, sess_src_ids, now)
    return True


def _update_write_log_receipt(instance_dir: str | Path, change_id: str, receipt: dict) -> None:
    rcon = connect_rw(instance_dir)
    try:
        rcon.execute("BEGIN IMMEDIATE")
        rcon.execute(
            "UPDATE write_log SET receipt_json = ? WHERE change_id = ?",
            (json.dumps(receipt, sort_keys=True), change_id),
        )
        rcon.commit()
    finally:
        rcon.close()


def _forget_session_target(
    instance_dir: str | Path,
    cfg: BrainConfig,
    target: str,
    *,
    space: str | None,
    reason_code: str,
    agent: str,
    now: str,
    purge_mode: str,
) -> dict:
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
        already_redacted = con.execute("SELECT 1 FROM redactions WHERE target_type = 'session' AND target_id = ?", (sid,)).fetchone()
        if not already_redacted and not session_exists(instance_dir, sid):
            con.rollback()
            raise LedgerError(f"session not found: {sid!r}")
        con.execute(
            "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at, space) VALUES ('session', ?, ?, ?, ?, ?)",
            (sid, reason_code, agent, now, sess_space),
        )
        cascaded_any_ledger = _cascade_session_forget_in_tx(
            con,
            sid=sid,
            reason_code=reason_code,
            agent=agent,
            now=now,
            purge_mode=purge_mode,
            cascaded_ledger_ids=cascaded_ledger_ids,
            cascaded_canaries=cascaded_canaries,
        )
        sess_pending_gen: str | None = None
        if cfg.scope in ("personal", "work") and (Path(instance_dir).expanduser().resolve() / "sessions.sqlite3").is_file():
            sess_pending_gen = add_pending_session_scrub_in_tx(
                con,
                linked_refs=[sid],
                purge_mode=purge_mode,
                needs_substring_scan=(purge_mode == "matching"),
                canary_hmacs=compute_canary_hmacs_in_tx(con, _filter_erasure_canaries([*sess_canaries, *cascaded_canaries])),
                target_session_id=sid,
            )
        if sess_canaries and purge_mode == "matching":
            record_erased_phrase_tombstones_in_tx(con, space=sess_space, values=sess_canaries, now=now, include_plain_single_words=True)
        if cfg.scope in ("personal", "work") and (sess_canaries or cascaded_canaries):
            record_erased_phrase_tombstones_in_tx(
                con,
                space=sess_space,
                values=[str(v).strip() for v in (*sess_canaries, *cascaded_canaries) if str(v or "").strip()],
                now=now,
                include_plain_single_words=True,
                session_fk="__feedback__",
            )
        ledger_scrub_gen = seal_ledger_forget_in_tx(con, reason_label="pending session-cascade ledger physical scrub") if cascaded_any_ledger else None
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
        if canaries_collection_failed or (purge_mode == "matching" and not sess_canaries):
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
                        if purge_mode == "matching":
                            record_erased_phrase_tombstones_in_tx(
                                ucon, space=sess_space, values=sess_canaries, now=now, include_plain_single_words=True, session_fk="",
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

        if purge_mode in ("matching", "all") and cfg.scope in ("personal", "work"):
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
            if purge_mode == "matching" and canaries_collection_failed and not sess_canaries and not prior_sid_hmacs and int(fres.get("sessions_scrubbed", 0)) == 0:
                sess_unverifiable = True
            if sess_canaries or cascaded_canaries or prior_sid_hmacs or purge_mode == "all":
                mres = scrub_sessions_for_forget(
                    instance_dir,
                    linked_refs=(),
                    canary_values=_filter_erasure_canaries([*sess_canaries, *cascaded_canaries]),
                    purge_mode=purge_mode,
                    hmac_key=sess_hmac_key,
                    target_hmacs=prior_sid_hmacs if prior_sid_hmacs else None,
                )
                phys_ok = bool(phys_ok and mres.get("physical_scrub_complete", True))
                s_ids = set(sess_override["scrubbed_session_ids"]) | set(mres.get("scrubbed_session_ids") or ())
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
                                WHERE NOT EXISTS (SELECT 1 FROM redactions WHERE target_type = 'session' AND target_id = ?)
                                """,
                                (psid, reason_code, agent, now, sess_space, psid),
                            )
                        for tsid, tmkey, tchash in m_turns:
                            tid_full = f"{tsid}#key:{quote(tmkey, safe=':_-.')}" if tmkey else tsid
                            if tchash:
                                mcon.execute(
                                    "UPDATE content_tombstones SET content_sha256 = ? WHERE space = ? AND target_type = 'session' AND target_id = ? AND content_sha256 = ''",
                                    (tchash, sess_space, tid_full),
                                )
                            mcon.execute(
                                """
                                INSERT INTO content_tombstones (
                                    space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
                                )
                                SELECT ?, 'session', ?, ?, NULL, ?, ?, ?
                                WHERE NOT EXISTS (
                                    SELECT 1 FROM content_tombstones WHERE space = ? AND target_type = 'session' AND target_id = ?
                                )
                                """,
                                (sess_space, tid_full, tchash, reason_code, agent, now, sess_space, tid_full),
                            )
                        if m_texts:
                            record_erased_phrase_tombstones_in_tx(
                                mcon, space=sess_space, values=m_texts, now=now, include_plain_single_words=(purge_mode == "matching"),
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
            _update_write_log_receipt(
                instance_dir,
                cid,
                {**base_receipt, "archive_purged": False, "physical_scrub_complete": False, "purge_warning": warning, "physical_scrub_warning": warning},
            )
    except sqlite3.OperationalError as exc:
        sess_override["physical_scrub_complete"] = False
        warning = (
            "session tombstoned in ledger; reads hidden and sessions_query blocked until "
            f"sessions.sqlite3 purge completes ({exc})"
        )
        out["archive_purged"] = False
        out["physical_scrub_complete"] = False
        out["purge_warning"] = warning
        _update_write_log_receipt(
            instance_dir,
            cid,
            {**base_receipt, "archive_purged": False, "physical_scrub_complete": False, "purge_warning": warning},
        )

    proof_s = _finalize_forget_everywhere(
        instance_dir,
        linked_refs=(),
        raw_canaries=[*sess_canaries, *cascaded_canaries],
        ledger_scrub_ok=ledger_scrub_ok,
        reason_code=reason_code,
        actor=agent,
        now=now,
        space=sess_space,
        purge_sessions=purge_mode,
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

    if ":" in target and not FACT_KEY_RE.match(target):
        return _forget_session_target(
            instance_dir, cfg, target, space=space, reason_code=reason_code, agent=agent, now=now, purge_mode=purge_mode
        )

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
            raise LedgerError(f"ERR_SCOPE_MISMATCH: record {target!r} belongs to space {rec['space']!r}, not {scope_bound!r}")
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}: matches both a fact key and a record id")
        if fact is None and rec is None:
            raise LedgerError(f"no fact, record, or session found with id/key {target!r}")

        is_fact = fact is not None
        row = fact if is_fact else rec
        assert row is not None
        out_space = str(row["space"])
        was_forgotten = str(row["status"] or "") == "forgotten"
        val_trivial = (not was_forgotten) and is_trivial_scalar_value(str(row["value" if is_fact else "body"] or ""))
        hint_key = make_unlinked_hint_key_in_tx(con, space=out_space, target_id=target) if cfg.scope in ("personal", "work") else ""

        linked_refs: list[str] = []
        raw_canaries: list[str] = []
        whole_by_sid: dict[str, list[str]] = {}
        legacy_seq_by_ref: dict[str, list[str]] = {}
        digit_by_sid: dict[str, list[str]] = {}
        redactor = _redact_fact_in_tx if is_fact else _redact_record_in_tx
        version = redactor(
            con,
            row,
            reason_code=reason_code,
            actor=agent,
            now=now,
            out_links=linked_refs,
            out_canaries=raw_canaries,
            out_whole_by_sid=whole_by_sid,
            out_legacy_seq_by_ref=legacy_seq_by_ref,
            out_digit_by_sid=digit_by_sid,
        )
        hint_map = {hint_key: list(raw_canaries)} if (purge_mode == "linked" and not was_forgotten and hint_key and raw_canaries) else None
        pending_sess_gen, followup_hmacs, clear_hints = queue_forget_session_scrub_in_tx(
            con,
            cfg=cfg,
            space=out_space,
            purge_mode=purge_mode,
            has_sessions_archive=has_sessions_archive,
            linked_refs=linked_refs,
            raw_canaries=raw_canaries,
            reason_code=reason_code,
            actor=agent,
            now=now,
            whole_by_sid=whole_by_sid,
            legacy_seq_by_ref=legacy_seq_by_ref,
            digit_by_sid=digit_by_sid,
            has_unverifiable_trivial=val_trivial,
            hint_canaries_by_key=hint_map,
            followup_lookup_key=hint_key,
            queue_empty_matching=False,
        )
        entity_name = "fact" if is_fact else "record"
        scrub_gen = seal_ledger_forget_in_tx(con, reason_label=f"pending {entity_name} physical scrub")
        cid = _unique_change_id(agent, "fgt")
        if is_fact:
            payload = {"op": "forget_fact", "space": out_space, "key": target, "version": version}
            receipt = {"status": "applied", "action": "forgotten", "entity": "fact", "space": out_space, "id": target, "version": version}
        else:
            payload = {"op": "forget_record", "space": out_space, "id": target, "version": version}
            receipt = {
                "status": "applied",
                "action": "forgotten",
                "entity": "record",
                "space": out_space,
                "kind": row["kind"],
                "id": target,
                "version": version,
            }
        out = _log_write(
            con,
            change_id=cid,
            agent=agent,
            intent=f"Forget {entity_name}",
            op=f"forget_{entity_name}",
            target_type=entity_name,
            target_id=target,
            payload=payload,
            receipt=receipt,
            now=now,
            space=out_space,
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
            has_unverifiable_trivial=val_trivial,
            hint_canaries_by_key=hint_map,
            whole_link_canaries_by_sid=whole_by_sid or None,
            legacy_seq_canaries_by_ref=legacy_seq_by_ref or None,
            digit_echo_canaries_by_sid=digit_by_sid or None,
            followup_target_hmacs=followup_hmacs,
            clear_hint_keys=clear_hints,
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


_ORIG_SCAN_HELPERS: dict[str, object] = {
    "_compile_bytes_canary_patterns": _compile_bytes_canary_patterns,
    "_expand_decoded_scan_values": _expand_decoded_scan_values,
    "_scan_decoded_dbs_for_canaries": _scan_decoded_dbs_for_canaries,
    "_scan_live_vault_files": _scan_live_vault_files,
    "_sqlite_ddl_bytes": _sqlite_ddl_bytes,
    "_sqlite_surviving_fts_state": _sqlite_surviving_fts_state,
}


def _resolve_scan_helper(name: str):
    """Respect monkeypatches applied on either `brill_brain.erasure` or `brill_brain.ledger`."""
    orig = _ORIG_SCAN_HELPERS[name]
    cur = globals()[name]
    if cur is not orig:
        return cur
    lmod = sys.modules.get("brill_brain.ledger")
    if lmod is not None:
        lval = getattr(lmod, name, orig)
        if lval is not orig:
            return lval
    return cur


def _select_scoped_forget_targets(
    con: sqlite3.Connection,
    *,
    eff_space: Space,
    clean_tid: str | None,
    clean_topic: str | None,
    forget_all_in_space: bool,
    rec_by_id: dict[str, sqlite3.Row],
    fact_by_key: dict[str, sqlite3.Row],
    ov_by_id: dict[str, sqlite3.Row],
) -> tuple[set[str], set[str], set[str]]:
    """Select records, facts, and overrides matching scoped selectors + same-space duplicate record fan-out."""
    from brill_brain import reconcile as rec_mod

    if forget_all_in_space and clean_tid is None and clean_topic is None:
        return set(rec_by_id.keys()), set(fact_by_key.keys()), set(ov_by_id.keys())

    rec_cand_ids = set(rec_by_id.keys())
    fact_cand_keys = set(fact_by_key.keys())
    ov_cand_ids = set(ov_by_id.keys())
    if clean_tid is not None:
        rec_cand_ids = {rid for rid in rec_cand_ids if rid.lower() == clean_tid.lower()}
        fact_cand_keys = {fk for fk in fact_cand_keys if fk == clean_tid}
        ov_cand_ids = {oid for oid in ov_cand_ids if oid.lower() == clean_tid.lower()}
    if clean_topic is not None:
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
            if stxt := src_text_map.get(str(rrow["source_id"]), ""):
                ex_list.append(stxt)
            for hr in con.execute("SELECT old_title, old_body, source_id FROM record_history WHERE record_id = ?", (rid,)).fetchall():
                ex_list.extend([str(hr["old_title"] or ""), str(hr["old_body"] or "")])
                if hstxt := src_text_map.get(str(hr["source_id"]), ""):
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
            if fstxt := src_text_map.get(str(fd.get("source_id") or ""), ""):
                f_extras.append(fstxt)
            for hr in con.execute("SELECT old_value, new_value, source_id FROM fact_history WHERE space = ? AND fact_key = ?", (eff_space, fk)).fetchall():
                f_extras.extend([str(hr["old_value"] or ""), str(hr["new_value"] or "")])
                if hstxt := src_text_map.get(str(hr["source_id"]), ""):
                    f_extras.append(hstxt)
            fd["extra_texts"] = [x for x in f_extras if x]
            fact_payloads.append(fd)
        fact_cand_keys = {str(f["key"]) for f in rec_mod.match_facts_for_topic_forget(fact_payloads, clean_topic)}

        ov_payloads: list[dict] = []
        for oid in ov_cand_ids:
            orow = ov_by_id[oid]
            ov_stxt = src_text_map.get(str(orow["source_id"]), "")
            ov_payloads.append({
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
            })
        ov_cand_ids = {str(o["id"]) for o in rec_mod.match_facts_for_topic_forget(ov_payloads, clean_topic)}

    # Same-space content-hash fan-out for duplicate records ONLY (never trivial scalars or cross-key facts).
    victim_hashes: set[str] = set()
    for rid in rec_cand_ids:
        rbody = str(rec_by_id[rid]["body"] or "")
        if not is_trivial_scalar_value(rbody):
            h = str(rec_by_id[rid]["content_sha256"] or "") or normalize_content_hash(rbody)
            if h:
                victim_hashes.add(h)
    for fk in fact_cand_keys:
        fval_s = str(fact_by_key[fk]["value"] or "")
        if not is_trivial_scalar_value(fval_s):
            h = str(fact_by_key[fk]["content_sha256"] or "") or normalize_content_hash(fval_s)
            if h:
                victim_hashes.add(h)
    for oid in ov_cand_ids:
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
                    rec_cand_ids.add(rid)
    return rec_cand_ids, fact_cand_keys, ov_cand_ids


def _handle_scoped_no_match(
    con: sqlite3.Connection,
    instance_dir: str | Path,
    *,
    close_con: Callable[[], None],
    cfg: BrainConfig,
    eff_space: Space,
    eff_purge: str,
    clean_tid: str | None,
    clean_topic: str | None,
    has_sessions_archive: bool,
    migrated_legacy_hints: bool,
    reason_code: str,
    actor: str,
    now: str,
) -> dict:
    """Handle `forget_scoped` when zero ledger rows matched (archive wipe, follow-up hint, pending drain, or no-op)."""
    is_dedicated = cfg.scope in ("personal", "work")
    existing_pending_sess = list_pending_session_scrubs(con) if is_dedicated else []
    followup_hint_keys: list[str] = []
    followup_hint_pairs: list[list[object]] = []
    if eff_purge == "matching" and is_dedicated and (clean_tid or clean_topic):
        exact_hk = make_unlinked_hint_key_ro(con, space=eff_space, target_id=clean_tid, topic=clean_topic)
        if exact_hk:
            hp = _lookup_followup_hint_pairs_in_tx(con, exact_hk, existing_pending_sess)
            if hp:
                followup_hint_keys.append(exact_hk)
                followup_hint_pairs.extend(hp)

    def _finish_tx_and_close(*, commit: bool) -> str | None:
        if commit:
            con.commit()
        else:
            con.rollback()
        _retry_pending_ledger_scrub(con)
        pending_detail = has_pending_physical_scrub(con)
        close_con()
        return pending_detail

    if eff_purge == "all" and is_dedicated and (has_sessions_archive or existing_pending_sess):
        if migrated_legacy_hints:
            mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
        pending_sess_gen = add_pending_session_scrub_in_tx(con, linked_refs=[], purge_mode="all", needs_substring_scan=False)
        pending_detail = _finish_tx_and_close(commit=True)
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
        res: dict = {
            "status": "applied" if (wiped_sessions or existing_pending_sess) else "no_match",
            "space": eff_space,
            "removed_ids": wiped_sessions,
            "physical_scrub_complete": bool(
                pending_detail is None and proof.get("sessions_scrub_complete", True) and int(proof.get("pending_session_scrubs", 0)) == 0
            ),
            "erasure_proof": proof,
        }
        if pending_detail is not None:
            res["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
        return res

    if followup_hint_pairs:
        if migrated_legacy_hints:
            mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
        record_raw_phrase_hmacs_in_tx(con, space=eff_space, hmac_pairs=followup_hint_pairs, now=now, session_fk="")
        pending_sess_gen = (
            add_pending_session_scrub_in_tx(
                con, linked_refs=[], purge_mode="matching", needs_substring_scan=True, canary_hmacs=followup_hint_pairs,
            )
            if has_sessions_archive
            else None
        )
        pending_detail = _finish_tx_and_close(commit=True)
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
        res = {
            "status": "applied" if (scrubbed_s or int(proof.get("turns_scrubbed", 0)) > 0) else "no_match",
            "space": eff_space,
            "removed_ids": scrubbed_s,
            "physical_scrub_complete": bool(
                pending_detail is None and proof.get("sessions_scrub_complete", True) and int(proof.get("pending_session_scrubs", 0)) == 0
            ),
            "erasure_proof": proof,
        }
        if pending_detail is not None:
            res["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
        return res

    if existing_pending_sess:
        if migrated_legacy_hints:
            mark_pending_physical_scrub_in_tx(con, "migrate legacy unlinked hint keys")
        pending_detail = _finish_tx_and_close(commit=migrated_legacy_hints)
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
        res = {
            "status": "no_match",
            "space": eff_space,
            "removed_ids": [],
            "physical_scrub_complete": bool(
                pending_detail is None and proof.get("sessions_scrub_complete", True) and rem_pend == 0
            ),
            "erasure_proof": proof,
        }
        if pending_detail is not None:
            res["physical_scrub_warning"] = f"physical compaction still pending: {pending_detail}"
        elif rem_pend > 0:
            res["physical_scrub_warning"] = f"session scrub still pending ({rem_pend})"
        return res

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
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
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

    con = connect_rw(instance_dir)
    con_closed = False
    try:
        con.execute("BEGIN IMMEDIATE")
        if space is not None:
            eff_space: Space = resolve_space(con, cfg, project_id="general", explicit_space=space)
        elif cfg.scope in ("personal", "work"):
            eff_space = cfg.scope  # type: ignore[assignment]
        else:
            raise LedgerError("ERR_SCOPE_REQUIRED: specify an explicit space ('personal', 'work', or 'general') for forget_scoped")

        rec_rows = con.execute("SELECT * FROM records WHERE space = ? AND status != 'forgotten'", (eff_space,)).fetchall()
        fact_rows = con.execute("SELECT * FROM facts WHERE space = ? AND status != 'forgotten'", (eff_space,)).fetchall()
        ov_rows = con.execute("SELECT * FROM fact_overrides WHERE space = ? AND status != 'forgotten'", (eff_space,)).fetchall()
        rec_by_id = {str(r["id"]): r for r in rec_rows}
        fact_by_key = {str(f["key"]): f for f in fact_rows}
        ov_by_id = {str(o["id"]): o for o in ov_rows}
        ov_by_key: dict[str, list[sqlite3.Row]] = {}
        for o in ov_rows:
            ov_by_key.setdefault(str(o["fact_key"]), []).append(o)

        selected_rec_ids, selected_fact_keys, selected_ov_ids = _select_scoped_forget_targets(
            con,
            eff_space=eff_space,
            clean_tid=clean_tid,
            clean_topic=clean_topic,
            forget_all_in_space=forget_all_in_space,
            rec_by_id=rec_by_id,
            fact_by_key=fact_by_key,
            ov_by_id=ov_by_id,
        )

        removed_ids: list[str] = []
        scoped_links: list[str] = []
        scoped_canaries: list[str] = []
        scoped_canaries_by_hint: dict[str, list[str]] = {}
        scoped_whole_by_sid: dict[str, list[str]] = {}
        scoped_legacy_seq_by_ref: dict[str, list[str]] = {}
        scoped_digit_by_sid: dict[str, list[str]] = {}
        scoped_any_trivial = False
        is_dedicated = cfg.scope in ("personal", "work")
        migrated_legacy_hints = migrate_legacy_unlinked_hints_in_tx(con) if is_dedicated else False

        def _record_target_hints(tid_val: str, cans: list[str]) -> None:
            if not (is_dedicated and cans):
                return
            scoped_canaries_by_hint[make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=tid_val)] = list(cans)
            if clean_topic:
                scoped_canaries_by_hint[make_unlinked_hint_key_in_tx(con, space=eff_space, target_id=tid_val, topic=clean_topic)] = list(cans)

        for fk in sorted(selected_fact_keys):
            if is_trivial_scalar_value(str(fact_by_key[fk]["value"] or "")):
                scoped_any_trivial = True
            fk_links: list[str] = []
            fk_cans: list[str] = []
            _redact_fact_in_tx(
                con, fact_by_key[fk], reason_code=reason_code, actor=actor, now=now,
                out_links=fk_links, out_canaries=fk_cans,
                out_whole_by_sid=scoped_whole_by_sid, out_legacy_seq_by_ref=scoped_legacy_seq_by_ref, out_digit_by_sid=scoped_digit_by_sid,
            )
            scoped_links.extend(fk_links)
            scoped_canaries.extend(fk_cans)
            _record_target_hints(fk, fk_cans)
            removed_ids.append(fk)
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
                out_whole_by_sid=scoped_whole_by_sid,
                out_legacy_seq_by_ref=scoped_legacy_seq_by_ref,
                out_digit_by_sid=scoped_digit_by_sid,
            )
            ov_all_cans = [oval_s, oq_s, *ov_cans]
            scoped_links.extend(ov_links)
            scoped_canaries.extend(ov_all_cans)
            _record_target_hints(oid, ov_all_cans)
            chash = make_tombstone_content_hash_in_tx(con, oval_s)
            con.execute(
                "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, reason_code, actor, forgotten_at) VALUES (?, 'fact', ?, ?, ?, ?, ?)",
                (eff_space, oid, chash, reason_code, actor, now),
            )
            con.execute(
                "UPDATE fact_overrides SET value = ?, unit = '', quote = '', status = 'forgotten', updated_at = ?, updated_by = ? WHERE id = ?",
                (REDACTED_MARKER, now, actor, oid),
            )
            _redact_sources(con, {ov_sid}, now)
            redacted_ov_json = json.dumps({"status": "redacted", "entity": "fact_override", "space": eff_space, "id": oid})
            con.execute(
                "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND op = 'override_fact' AND receipt_json LIKE ?",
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
            _refresh_fact_fts_with_overrides(con, eff_space, fkey)
            removed_ids.append(oid)

        for rid in sorted(selected_rec_ids):
            if is_trivial_scalar_value(str(rec_by_id[rid]["body"] or "")):
                scoped_any_trivial = True
            rec_links: list[str] = []
            rec_cans: list[str] = []
            _redact_record_in_tx(
                con, rec_by_id[rid], reason_code=reason_code, actor=actor, now=now,
                out_links=rec_links, out_canaries=rec_cans,
                out_whole_by_sid=scoped_whole_by_sid, out_legacy_seq_by_ref=scoped_legacy_seq_by_ref, out_digit_by_sid=scoped_digit_by_sid,
            )
            scoped_links.extend(rec_links)
            scoped_canaries.extend(rec_cans)
            _record_target_hints(rid, rec_cans)
            removed_ids.append(rid)

        if is_dedicated and clean_topic and not clean_tid and scoped_canaries:
            scoped_canaries_by_hint[make_unlinked_hint_key_in_tx(con, space=eff_space, topic=clean_topic)] = list(scoped_canaries)

        if is_full_space_wipe:
            orphan_src_ids: set[str] = {
                str(r[0])
                for r in con.execute("SELECT ref_id FROM search_fts WHERE entity = 'source' AND space = ?", (eff_space,)).fetchall()
                if r[0]
            }
            for wrow in con.execute("SELECT receipt_json FROM write_log WHERE space = ?", (eff_space,)).fetchall():
                try:
                    sid_w = str(json.loads(str(wrow[0] or "{}")).get("source_id") or "")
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
            con.execute(
                "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE space = ? AND op != 'forget_scoped'",
                (json.dumps({"status": "redacted", "space": eff_space}), eff_space),
            )
            con.execute("DELETE FROM idempotency_keys WHERE actor LIKE ?", (f"{eff_space}:%",))

        if not removed_ids:
            def _close_con() -> None:
                nonlocal con_closed
                if not con_closed:
                    con_closed = True
                    con.close()

            return _handle_scoped_no_match(
                con,
                instance_dir,
                close_con=_close_con,
                cfg=cfg,
                eff_space=eff_space,
                eff_purge=eff_purge,
                clean_tid=clean_tid,
                clean_topic=clean_topic,
                has_sessions_archive=has_sessions_archive,
                migrated_legacy_hints=migrated_legacy_hints,
                reason_code=reason_code,
                actor=actor,
                now=now,
            )

        lookup_hk = (
            make_unlinked_hint_key_ro(con, space=eff_space, target_id=clean_tid, topic=clean_topic)
            if (is_dedicated and eff_purge == "matching" and (clean_tid or clean_topic))
            else None
        )
        pending_sess_gen, scoped_followup_hmacs, scoped_clear_hints = queue_forget_session_scrub_in_tx(
            con,
            cfg=cfg,
            space=eff_space,
            purge_mode=eff_purge,
            has_sessions_archive=has_sessions_archive,
            linked_refs=scoped_links,
            raw_canaries=scoped_canaries,
            reason_code=reason_code,
            actor=actor,
            now=now,
            whole_by_sid=scoped_whole_by_sid,
            legacy_seq_by_ref=scoped_legacy_seq_by_ref,
            digit_by_sid=scoped_digit_by_sid,
            has_unverifiable_trivial=scoped_any_trivial,
            hint_canaries_by_key=(scoped_canaries_by_hint if eff_purge == "linked" else None),
            followup_lookup_key=lookup_hk,
            queue_empty_matching=True,
        )
        scrub_gen = seal_ledger_forget_in_tx(con, reason_label="pending scoped forget physical scrub")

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
            hint_canaries_by_key=(scoped_canaries_by_hint if eff_purge == "linked" else None),
            whole_link_canaries_by_sid=scoped_whole_by_sid or None,
            legacy_seq_canaries_by_ref=scoped_legacy_seq_by_ref or None,
            digit_echo_canaries_by_sid=scoped_digit_by_sid or None,
            followup_target_hmacs=scoped_followup_hmacs,
            clear_hint_keys=scoped_clear_hints,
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


_ORIG_SCAN_HELPERS: dict[str, object] = {
    "_compile_bytes_canary_patterns": _compile_bytes_canary_patterns,
    "_expand_decoded_scan_values": _expand_decoded_scan_values,
    "_scan_decoded_dbs_for_canaries": _scan_decoded_dbs_for_canaries,
    "_scan_live_vault_files": _scan_live_vault_files,
    "_sqlite_ddl_bytes": _sqlite_ddl_bytes,
    "_sqlite_surviving_fts_state": _sqlite_surviving_fts_state,
}


def _resolve_scan_helper(name: str):
    """Respect monkeypatches applied on either `brill_brain.erasure` or `brill_brain.ledger`."""
    orig = _ORIG_SCAN_HELPERS[name]
    cur = globals()[name]
    if cur is not orig:
        return cur
    lmod = sys.modules.get("brill_brain.ledger")
    if lmod is not None:
        lval = getattr(lmod, name, orig)
        if lval is not orig:
            return lval
    return cur
