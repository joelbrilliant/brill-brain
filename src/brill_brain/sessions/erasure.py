"""Session forget, canary collection/scanning, and linked/matching/all archive scrubbing."""
from __future__ import annotations
import re
import sqlite3
from pathlib import Path
from brill_brain import truth
from brill_brain.config import load_config
from brill_brain.store import (
    SESSIONS_FILENAME,
    compute_content_hmac,
    connect_ro as connect_ledger_ro,
    has_pending_physical_scrub,
    read_vault_hmac_key,
    reject_vault_symlinks,
    utc_now,
)
from brill_brain.sessions.db import (
    _delete_session_rows_in_tx,
    _fallback_title_from_messages,
    _invalidate_session_semantic_cache,
    _load_reconciled_tombstones_map,
    _open_ro,
    _open_rw,
    _remove_vault_adapter_if_present,
    _save_reconciled_tombstones_in_tx,
    _save_session_vault_hmac_key_in_tx,
    _scrub_sessions_fts_and_vacuum,
)
from brill_brain.sessions.matching import (
    TurnTombstone,
    _at_primary_ts,
    _compile_canary_matchers,
    _compile_canary_phrase_tokens,
    _decode_cwds_json,
    _has_exact_same_ts_twin,
    _msg_key_h16,
    _msg_key_h8,
    _parse_key_spec_meta,
    _parse_key_spec_orig_legacy_h8,
    _parse_key_spec_positional,
    _parse_key_spec_trim_hashes,
    _parse_key_spec_ts_h12,
    _primary_ts_slot_key,
    _same_ts_key_family,
    _sibling_h8_keys,
    _text_hits_erased_phrase,
    _text_matches_canary_tokens,
    _text_matches_trim_hashes,
    _text_matches_turn_hashes,
    _title_backed_by_turn,
    _title_has_scrubbed_only_token,
    _title_hmac24,
    _title_reflects_turn,
    _turn_content_h12,
    _turn_trim_hash16,
)
from brill_brain.sessions.adapters import _normalize_epoch_seconds
from brill_brain.sessions.reconcile import (
    _canonicalize_session_rows_for_reconcile,
    _plan_shifted_twin_key_remaps,
    reconcile_turn_tombstones,
)
from brill_brain.sessions.guards import (
    _SESSION_REF_RE,
    _load_session_turn_tombstones_from_con,
    _scrub_feedback_rows_in_tx,
)


def forget_session(
    instance_dir: str | Path,
    session_id: str,
    *,
    extra_canaries: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    target_hmacs: dict[int, set[str]] | None = None,
    timeout: float | None = None,
) -> dict:
    """Remove a session, tombstone it, scrub matching session_feedback rows, and physically rebuild FTS5 + VACUUM + checkpoint."""
    sid = session_id.split("#", 1)[0].strip()
    scrubbed_texts: list[str] = []
    con = _open_rw(instance_dir, timeout=timeout)
    try:
        con.execute("BEGIN IMMEDIATE")
        srow_f = con.execute("SELECT title FROM sessions WHERE id = ?", (sid,)).fetchone()
        if srow_f is not None and srow_f["title"]:
            scrubbed_texts.append(str(srow_f["title"]))
        for mr_f in con.execute("SELECT content FROM messages WHERE session_fk = ? ORDER BY seq", (sid,)).fetchall():
            if mr_f["content"]:
                scrubbed_texts.append(str(mr_f["content"]))
        sess_removed, turns_removed = _delete_session_rows_in_tx(con, sid, delete_feedback=True)
        _scrub_feedback_rows_in_tx(
            con,
            purged_sids=(sid,),
            purged_texts=scrubbed_texts,
            canary_values=extra_canaries,
            hmac_key=hmac_key,
            target_hmacs=target_hmacs,
            compile_canary_values=True,
        )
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
    con = _open_ro(instance_dir)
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
    con = _open_ro(instance_dir)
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


def session_has_surviving_match(
    instance_dir: str | Path,
    session_id: str,
    *,
    canaries: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    hmac_pairs: list[list[object]] | tuple[list[object], ...] = (),
) -> bool:
    """Return True if any surviving message or title in `session_id` matches the given canaries or HMACs."""
    con = _open_ro(instance_dir)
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


def _empty_scrub_result(
    *,
    legacy_positional_unverified: bool,
    remaining_messages: int,
    detail: str,
) -> dict:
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
        "legacy_positional_unverified": legacy_positional_unverified,
        "unlinked_session_matches": [],
        "scrubbed_texts": [],
        "scrubbed_texts_by_session": [],
        "remaining_messages": remaining_messages,
        "physical_scrub_complete": True,
        "physical_scrub_detail": detail,
    }


def _parse_scrub_linked_refs(
    linked_refs: list[str] | tuple[str, ...],
) -> tuple[set[str], dict[str, set[int]], dict[str, dict[str, dict]]]:
    """Parse promoted session refs into `(whole_targets, seq_targets, key_meta_by_sid)`."""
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
    return whole_targets, seq_targets, key_meta_by_sid


def _build_session_target_tombs(
    sid: str,
    s_key_meta: dict[str, dict],
    ex_for_sid: dict[str, TurnTombstone],
    recon_local_map: dict[tuple[str, str], tuple[set[str], set[str], set[str]]],
    *,
    is_shared_l: bool,
) -> tuple[list[TurnTombstone], dict[str, TurnTombstone]]:
    """Build target TurnTombstones for one session's `#key:` links, inheriting previously reconciled aliases & siblings."""
    target_tombs: list[TurnTombstone] = []
    target_tomb_by_tk: dict[str, TurnTombstone] = {}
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
    return target_tombs, target_tomb_by_tk


def _classify_session_scrub_targets(
    *,
    sid: str,
    harness: str,
    title: str,
    s_msgs: list[sqlite3.Row],
    mode: str,
    is_whole_link: bool,
    s_seqs: set[int],
    s_key_meta: dict[str, dict],
    exact_key_hit_indices: set[int],
    eff_hmac_key: bytes | None,
    matchers: list[re.Pattern[str]],
    canary_tok_seqs: list[tuple[str, ...]],
    has_target_hmacs: bool,
    target_hmacs: dict[int, set[str]] | None,
    sid_whole_matchers: list[re.Pattern[str]],
    sid_whole_toks: list[tuple[str, ...]],
    sid_whole_hmacs: dict[int, set[str]],
    legacy_seq_canaries_by_ref: dict[str, list[str]] | None,
    legacy_seq_matchers_by_ref: dict[str, list[re.Pattern[str]]],
    legacy_seq_toks_by_ref: dict[str, list[tuple[str, ...]]],
    legacy_seq_hmacs_by_ref: dict[str, dict[int, set[str]]] | None,
) -> tuple[list[int], list[sqlite3.Row], list[str], bool, bool, bool, bool]:
    """Classify per-message scrub hits, unlinked matches, legacy seq status, and title scrub flags for one session."""
    has_sid_whole_hmacs = bool(eff_hmac_key is not None and sid_whole_hmacs)
    hit_indices: list[int] = []
    matched_legacy_seqs: set[int] = set()
    unlinked: list[str] = []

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
                    unlinked.append(f"{sid}#{mr['seq']}")
        elif in_canary:
            if mode == "matching":
                hit_indices.append(idx_m)
            else:
                unlinked.append(f"{sid}#{mr['seq']}")

    legacy_unverified = bool(s_seqs - matched_legacy_seqs)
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
        unlinked.append(sid)

    return hit_indices, rem_msgs, unlinked, legacy_unverified, should_scrub_title, title_matches_erased, title_backed_by_survivor


def _apply_session_scrub_in_tx(
    con: sqlite3.Connection,
    *,
    sid: str,
    harness: str,
    title: str,
    s_msgs: list[sqlite3.Row],
    hit_indices: list[int],
    rem_msgs: list[sqlite3.Row],
    canon_by_idx_s: dict[int, str],
    exp_ts_s: list[float],
    target_tomb_by_tk: dict[str, TurnTombstone],
    disc_upd: dict[str, tuple[set[str], set[str], set[str]]],
    sup_by_tk: dict[int, str],
    eff_hmac_key: bytes | None,
    is_shared_l: bool,
    should_scrub_title: bool,
    title_matches_erased: bool,
    title_backed_by_survivor: bool,
    now: str,
    accum: dict,
    twin_remaps: dict[int, str] | None = None,
) -> int:
    """Persist forgotten_messages + reconciled_tombstones and remove/update scrubbed turns for one session."""
    hit_idx_set = set(hit_indices)
    hit_msgs = [s_msgs[i] for i in hit_indices]
    recon_updates_for_sid: dict[str, tuple[set[str], set[str], set[str]]] = {}
    recon_th_for_sid: dict[str, set[str]] = {}
    scrubbed_tks_for_sid: list[str] = []
    rem_with_idx = [(i, s_msgs[i]) for i in range(len(s_msgs)) if i not in hit_idx_set]
    turns_removed = 0

    for idx_m in hit_indices:
        mr = s_msgs[idx_m]
        raw_c = str(mr["content"] or "")
        role_m = str(mr["role"] or "")
        mkey = str(mr["msg_key"] or "")
        is_pos_mkey = idx_m in canon_by_idx_s
        eff_mkey = canon_by_idx_s.get(idx_m, mkey)
        accum["scrubbed_turn_ids"].append(f"{sid}#{mr['seq']}")
        if raw_c:
            accum["scrubbed_texts"].append(raw_c)
            accum["scrubbed_texts_by_session"].append((sid, raw_c))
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
        primary_h8_excl_s = _msg_key_h8(tk) if (t_ref is not None and _has_exact_same_ts_twin(t_ref)) else ""
        for rm_idx, rm in rem_with_idx:
            raw_rm_mk = str(rm["msg_key"] or "").strip()
            rm_mk = canon_by_idx_s.get(rm_idx, raw_rm_mk)
            rm_c = str(rm["content"] or "")
            if not rm_mk:
                continue
            occ_reassigned_s = (
                eff_mkey != tk
                and not (t_ref is not None and _has_exact_same_ts_twin(t_ref) and rm_mk == tk)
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
                for sh_s in _sibling_h8_keys(rm_mk):
                    if primary_h8_excl_s and sh_s == primary_h8_excl_s:
                        continue
                    sibs_tk.add(sh_s)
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
        accum["tombstone_updates"].append(
            (sid, tk, h12_tk, sorted(all_hashes_tk), sorted(aliases_tk), sorted(sibs_tk))
        )
        if tk and int(mr["seq"]) >= 1:
            accum["scrubbed_seq_updates"].append((sid, tk, int(mr["seq"])))
        if tk and is_pos_mkey and eff_mkey.startswith(("h:", "ht:")):
            accum["scrubbed_pos_updates"].append((sid, tk))
            if mkey.isdigit():
                accum["scrubbed_ok_updates"].append((sid, tk, _msg_key_h8(mkey)))
        if tk and raw_c and not is_shared_l:
            pt16_s = _turn_trim_hash16(raw_c, eff_hmac_key)
            if pt16_s:
                accum["scrubbed_trim_updates"].append((sid, tk, pt16_s))
        turns_removed += 1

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
                    accum["scrubbed_title_updates"].append((sid, th_tk, th24_s))
            else:
                recon_th_for_sid.setdefault("", set()).add(th24_s)
                accum["scrubbed_title_updates"].append((sid, "", th24_s))

    if recon_updates_for_sid or recon_th_for_sid:
        _save_reconciled_tombstones_in_tx(
            con, sid=sid, updates=recon_updates_for_sid, now=now, title_hashes=recon_th_for_sid
        )

    if not rem_msgs:
        # Remove the empty session row cleanly so 0 bytes remain on disk, WITHOUT adding sid to
        # forgotten_sessions — future unrelated turns in this conversation can still sync cleanly!
        accum["title_scrubbed_session_ids"].append(sid)
        if title_matches_erased and title:
            accum["scrubbed_texts"].append(title)
            accum["scrubbed_texts_by_session"].append((sid, title))
        _delete_session_rows_in_tx(con, sid, delete_feedback=False)
    else:
        for mr in hit_msgs:
            con.execute("DELETE FROM messages_fts WHERE session_fk = ? AND seq = ?", (sid, int(mr["seq"])))
            con.execute("DELETE FROM messages WHERE id = ?", (int(mr["id"]),))
        if twin_remaps:
            for rm_idx_u, rm_u in rem_with_idx:
                if rm_idx_u in canon_by_idx_s:
                    continue
                new_mk_u = twin_remaps.get(rm_idx_u)
                if new_mk_u and new_mk_u != str(rm_u["msg_key"] or ""):
                    con.execute("UPDATE messages SET msg_key = ? WHERE id = ?", (new_mk_u, int(rm_u["id"])))
        new_title = title
        if should_scrub_title:
            accum["title_scrubbed_session_ids"].append(sid)
            if title_matches_erased and title:
                accum["scrubbed_texts"].append(title)
                accum["scrubbed_texts_by_session"].append((sid, title))
            new_title = _fallback_title_from_messages(rem_msgs, harness=harness, skip_secrets=True)
        con.execute(
            "UPDATE sessions SET title = ?, message_count = ? WHERE id = ?",
            (new_title, len(rem_msgs), sid),
        )
    return turns_removed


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
    timeout: float | None = None,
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

    whole_targets, seq_targets, key_meta_by_sid = _parse_scrub_linked_refs(linked_refs)
    if not path.is_file():
        return _empty_scrub_result(
            legacy_positional_unverified=bool(mode != "all" and seq_targets),
            remaining_messages=0,
            detail="absent",
        )

    matchers = _compile_canary_matchers(canary_values)
    canary_tok_seqs = _compile_canary_phrase_tokens(canary_values)
    has_target_hmacs = bool(hmac_key is not None and target_hmacs)
    whole_matchers_by_sid = {wsid: _compile_canary_matchers(wcans) for wsid, wcans in (whole_link_canaries_by_sid or {}).items()}
    whole_toks_by_sid = {wsid: _compile_canary_phrase_tokens(wcans) for wsid, wcans in (whole_link_canaries_by_sid or {}).items()}
    legacy_seq_matchers_by_ref = {lref: _compile_canary_matchers(lcans) for lref, lcans in (legacy_seq_canaries_by_ref or {}).items()}
    legacy_seq_toks_by_ref = {lref: _compile_canary_phrase_tokens(lcans) for lref, lcans in (legacy_seq_canaries_by_ref or {}).items()}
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
        con_cnt = _open_ro(instance_dir)
        rem_cnt = 0
        if con_cnt is not None:
            try:
                rem_cnt = int(con_cnt.execute("SELECT count(*) FROM messages").fetchone()[0])
            finally:
                con_cnt.close()
        return _empty_scrub_result(
            legacy_positional_unverified=False,
            remaining_messages=rem_cnt,
            detail="no_targets",
        )

    now = utc_now()
    touched_sessions: set[str] = set()
    purged_session_ids: list[str] = []
    unlinked_matches: list[str] = []
    accum: dict = {
        "scrubbed_turn_ids": [],
        "title_scrubbed_session_ids": [],
        "tombstone_updates": [],
        "scrubbed_title_updates": [],
        "scrubbed_seq_updates": [],
        "scrubbed_pos_updates": [],
        "scrubbed_trim_updates": [],
        "scrubbed_ok_updates": [],
        "scrubbed_texts": [],
        "scrubbed_texts_by_session": [],
    }
    legacy_positional_unverified = False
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

    con = _open_rw(instance_dir, timeout=timeout)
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
                    accum["scrubbed_texts"].append(title)
                    accum["scrubbed_texts_by_session"].append((sid, title))
                for mr in s_msgs:
                    accum["scrubbed_turn_ids"].append(f"{sid}#{mr['seq']}")
                    if mr["content"]:
                        accum["scrubbed_texts"].append(str(mr["content"]))
                        accum["scrubbed_texts_by_session"].append((sid, str(mr["content"])))
                _delete_session_rows_in_tx(con, sid, delete_feedback=False)
                con.execute("INSERT OR IGNORE INTO forgotten_sessions (id, forgotten_at) VALUES (?, ?)", (sid, now))
                purged_session_ids.append(sid)
                accum["title_scrubbed_session_ids"].append(sid)
                turns_scrubbed += len(s_msgs)
                continue

            is_whole_link = sid in whole_targets
            s_seqs = seq_targets.get(sid, set())
            s_key_meta = key_meta_by_sid.get(sid, {})
            if is_whole_link and whole_link_canaries_by_sid is None and whole_link_hmacs_by_sid is None and mode == "linked":
                legacy_positional_unverified = True
            sid_whole_matchers = whole_matchers_by_sid.get(sid, []) if whole_link_canaries_by_sid is not None else []
            sid_whole_toks = whole_toks_by_sid.get(sid, []) if whole_link_canaries_by_sid is not None else []
            sid_whole_hmacs = whole_link_hmacs_by_sid.get(sid, {}) if whole_link_hmacs_by_sid is not None else {}

            ex_for_sid = existing_tombs_by_sid.get(sid, {})
            target_tombs, target_tomb_by_tk = _build_session_target_tombs(
                sid, s_key_meta, ex_for_sid, recon_local_map, is_shared_l=is_shared_l
            )
            all_sid_tombs = list(target_tombs) + [t for tk_e, t in ex_for_sid.items() if tk_e not in target_tomb_by_tk]
            s_tuples, canon_by_idx_s, exp_ts_s = _canonicalize_session_rows_for_reconcile(
                s_msgs,
                harness=harness,
                adapter_version=s_aver,
                source_path=s_src,
                session_id=raw_sid,
                started_at=s_started,
                tombstones=all_sid_tombs,
            )
            norm_ts_s = [_normalize_epoch_seconds(float(ts_v or 0.0)) for ts_v in exp_ts_s]
            twin_remaps_s, _twin_prot_s = _plan_shifted_twin_key_remaps(
                s_tuples,
                target_tombs,
                eff_hmac_key,
                norm_ts_s,
                extra_erased_tombstones=all_sid_tombs,
            )
            if twin_remaps_s:
                s_tuples = [
                    (twin_remaps_s[i_t], rl_t, c_t) if i_t in twin_remaps_s else (mk_t, rl_t, c_t)
                    for i_t, (mk_t, rl_t, c_t) in enumerate(s_tuples)
                ]
            exact_key_hit_indices, disc_upd, sup_by_tk, _sat = reconcile_turn_tombstones(
                s_tuples,
                target_tombs,
                eff_hmac_key,
                explicit_timestamps=exp_ts_s,
                extra_erased_tombstones=all_sid_tombs,
            )

            (
                hit_indices,
                rem_msgs,
                sess_unlinked,
                sess_legacy_unv,
                should_scrub_title,
                title_matches_erased,
                title_backed_by_survivor,
            ) = _classify_session_scrub_targets(
                sid=sid,
                harness=harness,
                title=title,
                s_msgs=s_msgs,
                mode=mode,
                is_whole_link=is_whole_link,
                s_seqs=s_seqs,
                s_key_meta=s_key_meta,
                exact_key_hit_indices=exact_key_hit_indices,
                eff_hmac_key=eff_hmac_key,
                matchers=matchers,
                canary_tok_seqs=canary_tok_seqs,
                has_target_hmacs=has_target_hmacs,
                target_hmacs=target_hmacs,
                sid_whole_matchers=sid_whole_matchers,
                sid_whole_toks=sid_whole_toks,
                sid_whole_hmacs=sid_whole_hmacs,
                legacy_seq_canaries_by_ref=legacy_seq_canaries_by_ref,
                legacy_seq_matchers_by_ref=legacy_seq_matchers_by_ref,
                legacy_seq_toks_by_ref=legacy_seq_toks_by_ref,
                legacy_seq_hmacs_by_ref=legacy_seq_hmacs_by_ref,
            )
            unlinked_matches.extend(sess_unlinked)
            if sess_legacy_unv:
                legacy_positional_unverified = True
            if not hit_indices and not should_scrub_title:
                continue

            touched_sessions.add(sid)
            turns_scrubbed += _apply_session_scrub_in_tx(
                con,
                sid=sid,
                harness=harness,
                title=title,
                s_msgs=s_msgs,
                hit_indices=hit_indices,
                rem_msgs=rem_msgs,
                canon_by_idx_s=canon_by_idx_s,
                exp_ts_s=exp_ts_s,
                target_tomb_by_tk=target_tomb_by_tk,
                disc_upd=disc_upd,
                sup_by_tk=sup_by_tk,
                eff_hmac_key=eff_hmac_key,
                is_shared_l=is_shared_l,
                should_scrub_title=should_scrub_title,
                title_matches_erased=title_matches_erased,
                title_backed_by_survivor=title_backed_by_survivor,
                now=now,
                accum=accum,
                twin_remaps=twin_remaps_s,
            )

        if mode != "all" and seq_targets:
            present_sids = {str(sr["id"]) for sr in sess_rows}
            for l_sid, l_seqs in seq_targets.items():
                if l_seqs and l_sid not in present_sids:
                    legacy_positional_unverified = True

        # Purge any session_feedback pairs referencing scrubbed sessions OR mentioning erased canaries/HMACs/scrubbed turns
        # so erased phrasing never survives in SQLite or leaks into future per-user potion adapter training.
        if mode == "all":
            cur_fb = con.execute("DELETE FROM session_feedback")
            feedback_scrubbed = int(cur_fb.rowcount or 0) > 0
        else:
            feedback_scrubbed = _scrub_feedback_rows_in_tx(
                con,
                purged_sids=touched_sessions,
                purged_texts=accum["scrubbed_texts"],
                canary_values=canary_values,
                hmac_key=eff_hmac_key,
                target_hmacs=target_hmacs if has_target_hmacs else None,
                extra_matchers=matchers,
                extra_tok_seqs=canary_tok_seqs,
                compile_canary_values=False,
            )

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
        "scrubbed_turn_ids": accum["scrubbed_turn_ids"],
        "purged_session_ids": sorted(purged_session_ids),
        "title_scrubbed_session_ids": sorted(set(accum["title_scrubbed_session_ids"])),
        "tombstone_updates": accum["tombstone_updates"],
        "scrubbed_title_updates": accum["scrubbed_title_updates"],
        "scrubbed_seq_updates": accum["scrubbed_seq_updates"],
        "scrubbed_pos_updates": accum["scrubbed_pos_updates"],
        "scrubbed_trim_updates": accum["scrubbed_trim_updates"],
        "scrubbed_ok_updates": accum["scrubbed_ok_updates"],
        "legacy_positional_unverified": legacy_positional_unverified,
        "unlinked_session_matches": unlinked_matches,
        "scrubbed_texts": accum["scrubbed_texts"],
        "scrubbed_texts_by_session": accum["scrubbed_texts_by_session"],
        "remaining_messages": remaining_messages,
        "physical_scrub_complete": phys_ok,
        "physical_scrub_detail": detail,
    }
