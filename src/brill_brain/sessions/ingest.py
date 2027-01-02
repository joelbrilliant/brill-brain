"""Session discovery sync and JSONL transcript import pipelines."""
from __future__ import annotations
from dataclasses import (
    dataclass,
    field,
)
import hashlib
import json
import math
import re
import sqlite3
from pathlib import Path
from typing import Callable
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    ADAPTER_VERSION,
    CURRENT_WORKSPACE_VERSION,
    DIALOGUE_ROLES,
    MAX_LINE_BYTES,
    UNSAFE_CWD_SENTINEL,
    RawMessage,
    SessionDescriptor,
    SessionRoots,
    _normalize_epoch_seconds,
    _primary_cwd,
    _record_cwd,
    clean_message_content,
    contains_secret,
    discover_sources,
    load_messages,
    parse_timestamp,
    safe_title_line,
    text_parts,
)
from brill_brain.store import (
    has_pending_physical_scrub,
    mark_pending_physical_scrub_in_tx,
    utc_now,
)
from brill_brain.sessions.db import (
    _delete_session_rows_in_tx,
    _fallback_title_from_messages,
    _has_keyed_session_tombstones,
    _invalidate_session_semantic_cache,
    _load_unsynced_reconciled_tombstones,
    _mark_reconciled_tombstones_synced,
    _open_rw,
    _read_session_vault_hmac_key,
    _remove_vault_adapter_if_present,
    _safe_title,
    _save_reconciled_tombstones_in_tx,
    _save_session_vault_hmac_key_in_tx,
    _scrub_sessions_fts_and_vacuum,
)
from brill_brain.sessions.matching import (
    _cwd_allowed,
    _decode_cwds_json,
    _extract_cwds,
    _merge_session_hmacs,
    _normalize_config_prefix_paths,
    _roots_from_config,
    _text_hits_erased_phrase,
    _ts_h12,
    _ts_h16,
    _turn_content_h12,
)
from brill_brain.sessions.guards import (
    _filter_incoming_messages_against_tombstones,
    _ledger_session_guards,
    _mirror_reconciled_updates_to_ledger,
    _purge_excluded_sessions_in_archive,
    _purge_unpurged_session_turns_in_archive,
    _scrub_feedback_rows_in_tx,
    sessions_status,
)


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


@dataclass
class _IngestSyncState:
    now: str
    hmac_key: bytes | None = None
    pending_ledger_updates: dict[tuple[str, str], tuple[set[str], set[str], set[str]]] = field(default_factory=dict)
    pending_ledger_folds: list[tuple[str, str, str]] = field(default_factory=list)
    pending_ledger_title_folds: list[tuple[str, str, list[str]]] = field(default_factory=list)
    pending_ledger_th: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    pending_missing_keys: set[tuple[str, str]] = field(default_factory=set)
    pending_pos_keys: set[tuple[str, str]] = field(default_factory=set)
    physical_scrub_ok: bool = True
    physical_scrub_warning: str = ""
    purged_any: bool = False
    purged_excluded: int = 0
    purged_during_loop: bool = False

    def queue_sid_updates(self, sid: str, upd: dict[str, tuple[set[str], set[str], set[str]]]) -> None:
        for tk, (al, sb, hs) in upd.items():
            slot = self.pending_ledger_updates.setdefault((sid, tk), (set(), set(), set()))
            slot[0].update(al)
            slot[1].update(sb)
            slot[2].update(hs)

    def queue_pair_updates(self, upd: dict[tuple[str, str], tuple[set[str], set[str], set[str]]]) -> None:
        for (sid, tk), (al, sb, hs) in upd.items():
            slot = self.pending_ledger_updates.setdefault((sid, tk), (set(), set(), set()))
            slot[0].update(al)
            slot[1].update(sb)
            slot[2].update(hs)

    def ingest_migrations(self, migs: dict, *, include_title_and_keys: bool = True) -> None:
        self.pending_ledger_folds.extend(migs.get("folds") or ())
        self.queue_pair_updates(migs.get("updates") or {})
        if include_title_and_keys:
            self.pending_ledger_title_folds.extend(migs.get("title_folds") or ())
            self.pending_missing_keys.update(migs.get("missing_keys") or ())
            self.pending_pos_keys.update(migs.get("positional_keys") or ())
            for (th_sid, th_tk), th_set in (migs.get("title_hashes") or {}).items():
                self.pending_ledger_th.setdefault((th_sid, th_tk), set()).update(th_set)

    def record_scrub(self, con: sqlite3.Connection) -> None:
        ok, detail = _scrub_sessions_fts_and_vacuum(con, rebuild_fts=True)
        self.physical_scrub_ok = ok
        if not ok:
            self.physical_scrub_warning = detail


def _prepare_archive_for_ingest(
    instance_dir: str | Path,
    con: sqlite3.Connection,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
    state: _IngestSyncState,
    check_pending_before_loop: bool = True,
) -> set[str]:
    """Mirror ledger guards/tombstones and purge forgotten sessions, turns, and excluded workspaces before ingest."""
    migrations_init: dict = {}
    ledger_fgt, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
        instance_dir, sessions_con=con, collect_migrations=migrations_init
    )
    state.hmac_key = hmac_key
    state.ingest_migrations(migrations_init, include_title_and_keys=True)
    deferred_matching_sids = {
        str(pe.get("target_session_id") or "")
        for pe in pending_scrubs
        if str(pe.get("target_session_id") or "")
    }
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
                _save_reconciled_tombstones_in_tx(con, sid=m_sid, updates=upd_m, now=state.now)
        con.commit()

    if ledger_fgt:
        con.execute("BEGIN IMMEDIATE")
        fgt_purged_sids: list[str] = []
        fgt_purged_texts: list[str] = []
        fgt_purged_any = False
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
            con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (fsid, state.now))
            _delete_session_rows_in_tx(con, fsid, delete_feedback=True)
            if had_rows:
                fgt_purged_any = True
        if _scrub_feedback_rows_in_tx(
            con,
            purged_sids=fgt_purged_sids,
            purged_texts=fgt_purged_texts,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
        ):
            fgt_purged_any = True
        if fgt_purged_any:
            state.purged_any = True
            # Persist pending physical scrub INSIDE the same commit transaction as the deletion so an
            # interruption before FTS5 rebuild + VACUUM never leaves forgotten FTS blocks unhealed on retry!
            mark_pending_physical_scrub_in_tx(con, "purged forgotten sessions from archive")
        con.commit()

    purged_turns, purge_disc = _purge_unpurged_session_turns_in_archive(
        con,
        tombstones_by_sid=tombstones_by_sid,
        hmac_key=hmac_key,
        hmacs_global=hmacs_global,
        hmacs_by_session=hmacs_by_session,
        now=state.now,
        skip_sids=deferred_matching_sids,
    )
    if purge_disc:
        state.queue_pair_updates(purge_disc)
    if purged_turns:
        state.purged_any = True

    state.purged_excluded = _purge_excluded_sessions_in_archive(
        con,
        include_prefixes=include_prefixes,
        exclude_prefixes=exclude_prefixes,
        skip_sids=deferred_matching_sids,
    )
    if state.purged_any or state.purged_excluded or (check_pending_before_loop and has_pending_physical_scrub(con) is not None):
        state.record_scrub(con)
    return deferred_matching_sids


def _upsert_session_in_tx(
    instance_dir: str | Path,
    con: sqlite3.Connection,
    *,
    full_id: str,
    harness: str,
    session_id: str,
    native_session_id: str,
    source_path: str,
    fingerprint: str,
    safe_title: str,
    safe_cwd: str,
    safe_cwds: list[str],
    started_at: float,
    updated_at: float,
    kept: list[RawMessage],
    state: _IngestSyncState,
    unguarded_title_fn: Callable[[list[RawMessage]], str] | None = None,
) -> tuple[str, int]:
    """Atomically re-check tombstones, filter messages, assign stable seqs, and upsert one session."""
    con.execute("BEGIN IMMEDIATE")
    live_migs: dict = {}
    live_fgt, live_tombstones_by_sid, live_hmac_key, live_hmacs_g, live_hmacs_s, _live_pend = _ledger_session_guards(
        instance_dir, sessions_con=con, collect_migrations=live_migs
    )
    state.ingest_migrations(live_migs, include_title_and_keys=False)
    is_fgt = con.execute("SELECT 1 FROM forgotten_sessions WHERE id = ?", (full_id,)).fetchone() is not None
    if not is_fgt and full_id in live_fgt:
        con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (full_id, utc_now()))
        is_fgt = True
    if is_fgt:
        con.commit()
        return "forgotten", 0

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
        now=state.now,
        session_echo_hmacs=live_hmacs_s.get(full_id),
    )
    kept_msgs = [m for _orig_seq, m in kept_indexed]
    if filt_disc:
        state.queue_sid_updates(full_id, filt_disc)
    had_guards = bool(len(kept_msgs) < before_cnt or live_tombs or live_hmacs)
    if had_guards and not kept_msgs:
        _delete_session_rows_in_tx(con, full_id, delete_feedback=True)
        con.commit()
        return "empty_guarded", 0

    eff_title = safe_title
    if had_guards:
        if (len(kept_msgs) < before_cnt or live_tombs or _text_hits_erased_phrase(eff_title, live_hmac_key, live_hmacs)) and kept_msgs:
            eff_title = _fallback_title_from_messages(kept_msgs, harness=harness)
        elif unguarded_title_fn is not None:
            eff_title = unguarded_title_fn(kept_msgs)

    stable_indexed = _assign_stable_seqs_in_tx(
        con, full_id, kept_indexed, had_guards=had_guards, reserved_seqs=missing_erased_seqs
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
            full_id, harness, session_id, native_session_id,
            source_path, fingerprint, eff_title, safe_cwd,
            json.dumps(safe_cwds),
            started_at, updated_at, len(stable_indexed), ADAPTER_VERSION, CURRENT_WORKSPACE_VERSION,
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
    return "written", len(stable_indexed)


def _finalize_ingest_in_con(
    instance_dir: str | Path,
    con: sqlite3.Connection,
    *,
    state: _IngestSyncState,
) -> tuple[dict[tuple[str, str], str], bytes | None, dict]:
    """Run post-loop physical scrub, gather unsynced tombstone mirrors, persist HMAC key, and read totals."""
    if state.purged_during_loop or has_pending_physical_scrub(con) is not None:
        state.record_scrub(con)

    unsynced_updates, unsynced_ts, unsynced_th = _load_unsynced_reconciled_tombstones(con)
    state.queue_pair_updates(unsynced_updates)
    for (th_sid, th_tk), th_set in unsynced_th.items():
        state.pending_ledger_th.setdefault((th_sid, th_tk), set()).update(th_set)
    if state.hmac_key is not None and (_read_session_vault_hmac_key(con) is None or not _has_keyed_session_tombstones(con)):
        con.execute("BEGIN IMMEDIATE")
        _save_session_vault_hmac_key_in_tx(con, state.hmac_key)
        con.commit()
    session_hmac_key_saved = _read_session_vault_hmac_key(con)
    totals = sessions_status(instance_dir)
    return unsynced_ts, session_hmac_key_saved, totals


def _finish_ingest_post_close(
    instance_dir: str | Path,
    *,
    state: _IngestSyncState,
    unsynced_ts: dict[tuple[str, str], str],
    session_hmac_key_saved: bytes | None,
    wrote_any: bool,
) -> tuple[bool, str]:
    """Mirror discovered tombstone updates back to brain.sqlite3 and invalidate derived caches after closing con."""
    ledger_sync_ok = True
    ledger_sync_warning = ""
    if (
        state.pending_ledger_updates
        or state.pending_ledger_folds
        or state.pending_ledger_title_folds
        or state.pending_ledger_th
        or state.pending_missing_keys
        or state.pending_pos_keys
    ):
        ledger_sync_ok, ledger_sync_warning = _mirror_reconciled_updates_to_ledger(
            instance_dir,
            updates_by_sid=state.pending_ledger_updates,
            legacy_folds=state.pending_ledger_folds,
            legacy_title_folds=state.pending_ledger_title_folds,
            title_hashes_by_sid=state.pending_ledger_th,
            missing_keys=state.pending_missing_keys,
            positional_keys=state.pending_pos_keys,
            session_hmac_key=session_hmac_key_saved,
            now=state.now,
        )
        if ledger_sync_ok and unsynced_ts:
            _mark_reconciled_tombstones_synced(instance_dir, unsynced_ts)
    any_purge = bool(state.purged_any or state.purged_excluded or state.purged_during_loop)
    if any_purge:
        _remove_vault_adapter_if_present(instance_dir)
    if any_purge or wrote_any:
        _invalidate_session_semantic_cache(instance_dir)
    return ledger_sync_ok, ledger_sync_warning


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
    state = _IngestSyncState(now=utc_now())

    con = _open_rw(instance_dir)
    try:
        deferred_matching_sids = _prepare_archive_for_ingest(
            instance_dir,
            con,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            state=state,
            check_pending_before_loop=True,
        )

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

        for desc in descriptors:
            full_id = f"{desc.harness}:{desc.session_id}"
            desc_cwds = _extract_cwds(desc.cwd, desc.cwds)
            if not _cwd_allowed(desc_cwds, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes):
                skipped_excluded += 1
                if full_id in known_by_id and full_id not in deferred_matching_sids:
                    con.execute("BEGIN IMMEDIATE")
                    _delete_session_rows_in_tx(con, full_id, delete_feedback=True)
                    state.purged_excluded += 1
                    state.purged_during_loop = True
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

            outcome, msg_count = _upsert_session_in_tx(
                instance_dir,
                con,
                full_id=full_id,
                harness=desc.harness,
                session_id=desc.session_id,
                native_session_id=desc.native_session_id,
                source_path=desc.source_path,
                fingerprint=desc.fingerprint,
                safe_title=safe_title,
                safe_cwd=safe_cwd,
                safe_cwds=safe_cwds,
                started_at=desc.started_at,
                updated_at=desc.updated_at,
                kept=kept,
                state=state,
                unguarded_title_fn=lambda ms, _d=desc: _safe_title(_d, ms),
            )
            if outcome == "written":
                indexed_sessions += 1
                indexed_messages += msg_count

        unsynced_ts, session_hmac_key_saved, totals = _finalize_ingest_in_con(instance_dir, con, state=state)
    finally:
        con.close()

    ledger_sync_ok, ledger_sync_warning = _finish_ingest_post_close(
        instance_dir,
        state=state,
        unsynced_ts=unsynced_ts,
        session_hmac_key_saved=session_hmac_key_saved,
        wrote_any=bool(indexed_sessions),
    )

    return {
        "status": "synced" if ledger_sync_ok else "partial",
        "sessions_indexed": indexed_sessions,
        "messages_indexed": indexed_messages,
        "skipped_secrets": skipped_secrets,
        "skipped_excluded": skipped_excluded,
        "purged_excluded": state.purged_excluded,
        "physical_scrub_complete": state.physical_scrub_ok,
        **({"physical_scrub_warning": state.physical_scrub_warning} if state.physical_scrub_warning else {}),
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
    state = _IngestSyncState(now=utc_now())

    con = _open_rw(instance_dir)
    try:
        deferred_matching_sids = _prepare_archive_for_ingest(
            instance_dir,
            con,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            state=state,
            check_pending_before_loop=True,
        )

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
        imported_ids: list[str] = []

        for b in parsed_sessions:
            harness = b["harness"]
            sid = b["session_id"]
            full_id = f"{harness}:{sid}"
            observed_cwds = tuple(b["observed_cwds"])

            if not _cwd_allowed(observed_cwds, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes):
                skipped_excluded += 1
                if full_id in existing and full_id not in deferred_matching_sids:
                    con.execute("BEGIN IMMEDIATE")
                    _delete_session_rows_in_tx(con, full_id, delete_feedback=True)
                    state.purged_excluded += 1
                    state.purged_during_loop = True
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
            safe_title = safe_title_line(raw_title, fallback=f"{harness} session") if raw_title else _fallback_title_from_messages(kept, harness=harness)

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

            was_existing = full_id in existing
            outcome, msg_count = _upsert_session_in_tx(
                instance_dir,
                con,
                full_id=full_id,
                harness=harness,
                session_id=sid,
                native_session_id=sid,
                source_path=source_tag,
                fingerprint=fp,
                safe_title=safe_title,
                safe_cwd=safe_cwd,
                safe_cwds=safe_cwds,
                started_at=started_at,
                updated_at=updated_at,
                kept=kept,
                state=state,
            )
            if outcome in ("forgotten", "empty_guarded"):
                skipped_forgotten += 1
                continue

            existing[full_id] = (fp, ADAPTER_VERSION, CURRENT_WORKSPACE_VERSION)
            sessions_imported += 1
            if was_existing:
                sessions_updated += 1
            messages_imported += msg_count
            imported_ids.append(full_id)

        unsynced_ts, session_hmac_key_saved, totals = _finalize_ingest_in_con(instance_dir, con, state=state)
    finally:
        con.close()

    ledger_sync_ok, ledger_sync_warning = _finish_ingest_post_close(
        instance_dir,
        state=state,
        unsynced_ts=unsynced_ts,
        session_hmac_key_saved=session_hmac_key_saved,
        wrote_any=bool(sessions_imported),
    )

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
        "purged_excluded": state.purged_excluded,
        "imported_ids": imported_ids,
        "physical_scrub_complete": state.physical_scrub_ok,
        **({"physical_scrub_warning": state.physical_scrub_warning} if state.physical_scrub_warning else {}),
        "ledger_sync_complete": ledger_sync_ok,
        **({"ledger_sync_warning": ledger_sync_warning} if ledger_sync_warning else {}),
        "totals": totals,
    }
