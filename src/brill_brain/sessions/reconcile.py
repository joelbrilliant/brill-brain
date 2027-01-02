"""Pure deterministic turn-tombstone reconciliation and legacy row canonicalisation."""
from __future__ import annotations
import hashlib
import re
import sqlite3
from brill_brain import truth
from brill_brain.sessions.adapters import (
    _normalize_epoch_seconds,
    load_legacy_source_rows,
)
from brill_brain.store import compute_content_hmac
from brill_brain.sessions.matching import (
    TurnTombstone,
    _DUP_KEY_SUFFIX_RE,
    _DUP_TS_SUFFIX_RE,
    _at_primary_ts,
    _dup_base_id,
    _exact_same_ts_twin_keys,
    _has_exact_same_ts_twin,
    _ht_ts_prefix,
    _is_protected_sibling,
    _msg_key_h16,
    _msg_key_h8,
    _primary_ts_slot_key,
    _row_explicit_ts,
    _same_ts_key_family,
    _sibling_h8_keys,
    _text_matches_trim_hashes,
    _text_matches_turn_hashes,
    _ts_h12,
    _ts_h16,
    _turn_content_h12,
    _turn_matches_key_specs,
)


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
    # Pre-seed `used` AND collided base counts only with tombstones whose erased seqs are already absent
    # from `s_msgs` (preserves `#2 -> h:<hex16>~2` AND `#2 -> ht:<ts>~<h12>~2` after `#1` was deleted on
    # pre-v7 archives, without shifting a restored pre-forget archive!).
    used: set[str] = set()
    counts: dict[str, int] = {}
    for t in tombstones:
        if (not t.title_only) and t.tomb_key and t.erased_seqs and not (t.erased_seqs & present_seqs):
            used.add(t.tomb_key)
            ht_pref = _ht_ts_prefix(t.tomb_key)
            if ht_pref and t.tomb_key != ht_pref:
                counts[ht_pref] = counts.get(ht_pref, 0) + 1
            elif not t.tomb_key.startswith(("h:", "ht:")):
                base_t = _dup_base_id(t.tomb_key)
                if base_t and base_t != t.tomb_key:
                    counts[base_t] = counts.get(base_t, 0) + 1

    # Pass 1: classify positional vs explicit rows (resolving falsy numeric 0 -> '0'), resolve explicit timestamps,
    # and compute exact `_dedupe_raw_messages`-equivalent base counts and timestamp uniqueness counts.
    norm_bases: list[str] = []
    exp_ts_list: list[float] = []
    was_pos_list: list[bool] = []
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


def _twin_ordinal(mk: str) -> int:
    m = re.search(r"~(\d+)$", mk)
    return int(m.group(1)) if m is not None else 1


def _strip_erased_siblings_from_tombstones(
    body_tombs: list[TurnTombstone],
    extra_erased_tombstones: list[TurnTombstone] | tuple[TurnTombstone, ...] = (),
) -> tuple[list[TurnTombstone], set[str], set[str]]:
    """Strip sibling guards pointing to other erased tombstones so erased twins never protect each other or `[X]`/`[X.]`."""
    all_erased = [bt for bt in (*body_tombs, *extra_erased_tombstones) if not bt.title_only]
    erased_primary_keys: set[str] = {
        bt.primary_spec[0] for bt in all_erased if bt.primary_spec is not None and bt.primary_spec[0]
    } | {bt.tomb_key for bt in all_erased if bt.tomb_key}
    erased_alias_h16s: set[str] = {al for bt in all_erased for al in bt.alias_h16s}
    erased_h8s: set[str] = {_msg_key_h8(k) for k in erased_primary_keys} | {
        bt.orig_legacy_h8 for bt in all_erased if bt.orig_legacy_h8
    }

    eff_tombs: list[TurnTombstone] = []
    for t in body_tombs:
        if not t.sib_h8s or t.primary_spec is None:
            eff_tombs.append(t)
            continue
        raw_twins = _exact_same_ts_twin_keys(t)
        erased_twins = [
            mk_tw
            for mk_tw in raw_twins
            if mk_tw in erased_primary_keys or _msg_key_h16(mk_tw) in erased_alias_h16s
        ]
        own_h8s = {_msg_key_h8(t.primary_spec[0])}
        if t.orig_legacy_h8:
            own_h8s.add(t.orig_legacy_h8)
        drop_h8s = (erased_h8s - own_h8s) | {_msg_key_h8(mk_tw) for mk_tw in erased_twins}
        new_sibs = set(t.sib_h8s) - drop_h8s
        if erased_twins and len(erased_twins) == len(raw_twins):
            slot_k = _primary_ts_slot_key(t)
            slot_h8 = _msg_key_h8(slot_k) if slot_k else ""
            base_id = _dup_base_id(t.primary_spec[0])
            base_h8 = _msg_key_h8(base_id) if (base_id and base_id != t.primary_spec[0]) else ""
            other_sibs = new_sibs - ({slot_h8} if slot_h8 else set()) - ({base_h8} if base_h8 else set())
            if not other_sibs and base_h8:
                new_sibs.discard(base_h8)
        if new_sibs == set(t.sib_h8s):
            eff_tombs.append(t)
        else:
            eff_tombs.append(
                TurnTombstone(
                    session_fk=t.session_fk,
                    tomb_key=t.tomb_key,
                    primary_spec=t.primary_spec,
                    alias_h16s=t.alias_h16s,
                    sib_h8s=frozenset(new_sibs),
                    hashes=t.hashes,
                    from_h8s=t.from_h8s,
                    allow_h12_fallback=t.allow_h12_fallback,
                    title_hashes=t.title_hashes,
                    erased_seqs=t.erased_seqs,
                    positional_key=t.positional_key,
                    primary_ts_h12=t.primary_ts_h12,
                    trim_hashes=t.trim_hashes,
                    orig_legacy_h8=t.orig_legacy_h8,
                    title_only=t.title_only,
                )
            )
    return eff_tombs, erased_primary_keys, erased_alias_h16s


def _plan_shifted_twin_key_remaps(
    messages: list[tuple[str, str, str]],
    body_tombs: list[TurnTombstone],
    hmac_key: bytes | None,
    norm_ts: list[float],
    *,
    extra_erased_tombstones: list[TurnTombstone] | tuple[TurnTombstone, ...] = (),
) -> tuple[dict[int, str], dict[str, set[int]]]:
    """Plan canonical surviving twin keys and slot-swap protection when edited forgotten turns shift twins down.

    Accounts for ALL erased tombstones so erased twins are never protected, selects surviving indices using
    1-based twin-family ordinal alignment, pairs monotonically with ascending survivor keys (zero seq drift),
    and realigns shifted erased twins back onto erased family keys.
    """
    eff_tombs, erased_primary_keys, erased_alias_h16s = _strip_erased_siblings_from_tombstones(
        body_tombs, extra_erased_tombstones
    )
    remaps: dict[int, str] = {}
    protected_by_tomb: dict[str, set[int]] = {}
    for t in eff_tombs:
        if t.title_only or not (t.trim_hashes and t.primary_spec is not None and t.primary_spec[1]):
            continue
        surviving_twin_mks = [
            mk_tw
            for mk_tw in _exact_same_ts_twin_keys(t)
            if mk_tw not in erased_primary_keys and _msg_key_h16(mk_tw) not in erased_alias_h16s
        ]
        if not surviving_twin_mks:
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
        if not exact_at_t1 or not edited_at_t1:
            continue

        family_at_t1 = sorted(set(exact_at_t1) | set(edited_at_t1))
        exact_set = set(exact_at_t1)
        if len(exact_at_t1) <= len(surviving_twin_mks):
            chosen_indices = list(exact_at_t1)
            chosen_mks = list(surviving_twin_mks[: len(exact_at_t1)])
        else:
            picked_set: set[int] = set()
            unmatched_ords: list[int] = []
            for mk_tw in surviving_twin_mks:
                ord_tw = _twin_ordinal(mk_tw)
                if 1 <= ord_tw <= len(family_at_t1):
                    cand_i = family_at_t1[ord_tw - 1]
                    if cand_i in exact_set and cand_i not in picked_set:
                        picked_set.add(cand_i)
                        continue
                unmatched_ords.append(ord_tw)
            for ord_tw in unmatched_ords:
                avail = [i for i in exact_at_t1 if i not in picked_set]
                if not avail:
                    break
                target_pos = max(0, min(len(family_at_t1) - 1, ord_tw - 1))
                best_i = min(avail, key=lambda idx_a: (abs(family_at_t1.index(idx_a) - target_pos), -idx_a))
                picked_set.add(best_i)
            chosen_indices = sorted(picked_set)
            chosen_mks = list(surviving_twin_mks[: len(chosen_indices)])

        protected_by_tomb[t.tomb_key] = set(chosen_indices)
        for idx_s, target_mk in zip(chosen_indices, chosen_mks):
            if idx_s not in remaps and messages[idx_s][0] != target_mk:
                remaps[idx_s] = target_mk

        chosen_set = set(chosen_indices)
        unselected_exact = [i for i in exact_at_t1 if i not in chosen_set]
        if unselected_exact:
            pmk_t = t.primary_spec[0]
            m_occ_t = re.search(r"~(\d+)$", pmk_t)
            base_occ_t = pmk_t[: m_occ_t.start()] if m_occ_t is not None else pmk_t
            surviving_set = set(surviving_twin_mks)
            erased_family_mks = sorted(
                (
                    k
                    for k in erased_primary_keys
                    if k == base_occ_t or (k.startswith(f"{base_occ_t}~") and k[len(base_occ_t) + 1 :].isdigit())
                ),
                key=_twin_ordinal,
            )
            used_erased_mks: set[str] = set()
            for idx_u in unselected_exact:
                if idx_u in remaps:
                    continue
                cur_mk = messages[idx_u][0]
                if cur_mk in surviving_set or cur_mk in chosen_mks:
                    pos_u = family_at_t1.index(idx_u) + 1
                    pref_mk = base_occ_t if pos_u == 1 else f"{base_occ_t}~{pos_u}"
                    if pref_mk in erased_family_mks and pref_mk not in used_erased_mks:
                        remaps[idx_u] = pref_mk
                        used_erased_mks.add(pref_mk)
                    else:
                        cand_e = next((ek for ek in erased_family_mks if ek not in used_erased_mks), None)
                        if cand_e is not None:
                            remaps[idx_u] = cand_e
                            used_erased_mks.add(cand_e)
    return remaps, protected_by_tomb


def reconcile_turn_tombstones(
    messages: list[tuple[str, str, str]],
    tombstones: list[TurnTombstone],
    hmac_key: bytes | None,
    *,
    legacy_archive: bool = False,
    explicit_timestamps: list[float] | None = None,
    extra_erased_tombstones: list[TurnTombstone] | tuple[TurnTombstone, ...] = (),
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

    raw_body_tombs = [t for t in tombstones if not t.title_only]
    if not raw_body_tombs:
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

    body_tombs, _erased_pks, _erased_als = _strip_erased_siblings_from_tombstones(
        raw_body_tombs, extra_erased_tombstones
    )
    remaps, twin_slot_protected = _plan_shifted_twin_key_remaps(
        messages, body_tombs, hmac_key, norm_ts, extra_erased_tombstones=extra_erased_tombstones
    )
    if remaps:
        messages = [
            (remaps[i_r], rl_r, c_r) if i_r in remaps else (mk_r, rl_r, c_r)
            for i_r, (mk_r, rl_r, c_r) in enumerate(messages)
        ]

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
                if idx in twin_slot_protected.get(t.tomb_key, ()):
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
                if idx in twin_slot_protected.get(t.tomb_key, ()):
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
            if idx in twin_slot_protected.get(t.tomb_key, ()):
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
