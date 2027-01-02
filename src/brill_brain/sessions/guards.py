"""Ledger-to-session guard loading, mirroring, archive purging, and turn-ref resolution."""
from __future__ import annotations
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import quote
from brill_brain import truth
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    RawMessage,
    _normalize_epoch_seconds,
    contains_secret,
    load_legacy_source_rows,
)
from brill_brain.store import (
    StoreError,
    compute_content_hmac,
    connect_ro as connect_ledger_ro,
    connect_rw as connect_ledger_rw,
    has_pending_physical_scrub,
    list_pending_session_scrubs,
    mark_pending_physical_scrub_in_tx,
    read_vault_hmac_key,
    utc_now,
)
from brill_brain.sessions.db import (
    _delete_session_rows_in_tx,
    _fallback_title_from_messages,
    _has_keyed_session_tombstones,
    _load_reconciled_title_hashes_map,
    _load_reconciled_tombstones_map,
    _open_ro,
    _read_session_vault_hmac_key,
    _save_reconciled_tombstones_in_tx,
    _sessions_table_cols,
)
from brill_brain.sessions.matching import (
    TurnTombstone,
    _DUP_TS_SUFFIX_RE,
    _at_primary_ts,
    _compile_canary_matchers,
    _compile_canary_phrase_tokens,
    _dup_base_id,
    _exact_same_ts_twin_keys,
    _has_exact_same_ts_twin,
    _ht_ts_prefix,
    _is_protected_sibling,
    _key_spec_already_forgotten,
    _load_session_guard_config,
    _matched_erased_phrase_hmacs,
    _merge_session_hmacs,
    _msg_key_h16,
    _msg_key_h8,
    _parse_key_spec,
    _parse_key_spec_erased_seqs,
    _parse_key_spec_meta,
    _parse_key_spec_orig_legacy_h8,
    _parse_key_spec_positional,
    _parse_key_spec_title_hashes,
    _parse_key_spec_trim_hashes,
    _parse_key_spec_ts_h12,
    _primary_ts_slot_key,
    _same_ts_key_family,
    _session_row_workspace_allowed,
    _sibling_h8_keys,
    _split_tomb_hashes,
    _strip_trailing_sentence_punct,
    _text_hits_erased_phrase,
    _text_matches_canary_tokens,
    _text_matches_trim_hashes,
    _text_matches_turn_hashes,
    _title_hmac24,
    _title_is_tombstoned_in_session,
    _ts_h12,
    _turn_content_h12,
)
from brill_brain.sessions.reconcile import (
    _canonicalize_session_rows_for_reconcile,
    _is_legacy_positional_msg_key,
    _plan_shifted_twin_key_remaps,
    reconcile_turn_tombstones,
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


def _add_tombstone_acc_entry(
    acc: dict[str, dict[str, dict]],
    acc_order: dict[str, list[str]],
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


def _fold_legacy_alias_tombstones(
    acc: dict[str, dict[str, dict]],
    acc_order: dict[str, list[str]],
    fm_mkeys_by_sid: dict[str, set[str]],
    *,
    has_sessions_con: bool,
    collect_migrations: dict | None,
) -> None:
    """Fold legacy Pass-9/10/11 duplicate alias rows back into their canonical parent TurnTombstone."""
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
                if not has_sessions_con and cand_ent["aliases"]:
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


def _merge_local_and_forgotten_tombstones(
    acc: dict[str, dict[str, dict]],
    acc_order: dict[str, list[str]],
    title_only_hashes_by_sid: dict[str, set[str]],
    recon_map: dict[tuple[str, str], tuple[set[str], set[str], set[str]]],
    recon_th_map: dict[tuple[str, str], set[str]],
    fm_rows: list[sqlite3.Row],
    fm_mkeys_by_sid: dict[str, set[str]],
    sess_meta_by_sid: dict[str, tuple[str, str, int, str]],
    sess_src_cache: dict[str, list[tuple[int, str, str, str, str, float]] | None],
    *,
    is_shared_vault: bool,
    collect_migrations: dict | None,
) -> None:
    """Merge local reconciled_tombstones and sessions.sqlite3.forgotten_messages into canonical TurnTombstones."""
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
            _add_tombstone_acc_entry(
                acc, acc_order, r_sid, r_tk, (r_tk, None), h_use, set(r_al), set(r_sb), set(), title_hashes=r_th
            )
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
            _add_tombstone_acc_entry(
                acc,
                acc_order,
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


def _recover_legacy_sibling_hashes(
    acc: dict[str, dict[str, dict]],
    sessions_con: sqlite3.Connection,
    fm_mkeys_by_sid: dict[str, set[str]],
    fm_sib_kept_keys: set[tuple[str, str]],
    fm_fgt_at_by_key: dict[tuple[str, str], str],
    *,
    eff_hmac_key: bytes,
    collect_migrations: dict | None,
) -> None:
    """Recover cleared legacy (`115e9d2`, `a2c8931`, `c728d56`) sibling content hashes via exact `@h12` parity."""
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
            _add_tombstone_acc_entry(
                acc,
                acc_order,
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
                _add_tombstone_acc_entry(acc, acc_order, sid_part, tk_h, None, set(ch_list), set(), set(), set(), fgt_at)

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

    _fold_legacy_alias_tombstones(
        acc,
        acc_order,
        fm_mkeys_by_sid,
        has_sessions_con=(sessions_con is not None),
        collect_migrations=collect_migrations,
    )
    _merge_local_and_forgotten_tombstones(
        acc,
        acc_order,
        title_only_hashes_by_sid,
        recon_map,
        recon_th_map,
        fm_rows,
        fm_mkeys_by_sid,
        sess_meta_by_sid,
        sess_src_cache,
        is_shared_vault=is_shared_vault,
        collect_migrations=collect_migrations,
    )
    if sessions_con is not None and not is_shared_vault and eff_hmac_key is not None:
        _recover_legacy_sibling_hashes(
            acc,
            sessions_con,
            fm_mkeys_by_sid,
            fm_sib_kept_keys,
            fm_fgt_at_by_key,
            eff_hmac_key=eff_hmac_key,
            collect_migrations=collect_migrations,
        )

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


def _purge_excluded_sessions_in_archive(
    con: sqlite3.Connection,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
    skip_sids: set[str] | frozenset[str] = frozenset(),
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
        rid = str(r["id"])
        if rid in skip_sids:
            continue
        if not _session_row_workspace_allowed(
            r,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            has_wver_col=True,
            has_aver_col=True,
            has_cwds_col=True,
        ):
            violating.append(rid)
        elif int(r["adapter_version"] or 0) < 5:
            sp = str(r["source_path"] or "")
            if not sp or not Path(sp).is_file():
                violating.append(rid)
    if not violating:
        return 0
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")
    for sid in violating:
        _delete_session_rows_in_tx(con, sid, delete_feedback=True)
    mark_pending_physical_scrub_in_tx(con, f"purged {len(violating)} excluded session(s)")
    con.commit()
    return len(violating)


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
    raw_tuples = [(m.message_key, m.role, m.content) for m in msgs]
    body_eff_tombs = [t for t in eff_tombstones if not t.title_only]
    twin_remaps, _twin_prot = _plan_shifted_twin_key_remaps(raw_tuples, body_eff_tombs, live_hmac_key, exp_ts_in)
    for e_idx, target_mk in twin_remaps.items():
        em = msgs[e_idx]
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
                        primary_h8_excl_in = _msg_key_h8(tk) if (t_obj is not None and _has_exact_same_ts_twin(t_obj)) else ""
                        add_sibs_in = {sh for sh in _sibling_h8_keys(rm.message_key) if not primary_h8_excl_in or sh != primary_h8_excl_in}
                        if add_sibs_in:
                            discovered_updates.setdefault(tk, (set(), set(), set()))[1].update(add_sibs_in)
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
    purged_sids: list[str] | tuple[str, ...] | set[str] = (),
    purged_texts: list[str] | tuple[str, ...] = (),
    canary_values: list[str] | tuple[str, ...] = (),
    hmac_key: bytes | None = None,
    hmacs_global: dict[int, set[str]] | None = None,
    hmacs_by_session: dict[str, dict[int, set[str]]] | None = None,
    target_hmacs: dict[int, set[str]] | None = None,
    extra_matchers: list[re.Pattern[str]] | tuple[re.Pattern[str], ...] = (),
    extra_tok_seqs: list[tuple[str, ...]] | tuple[tuple[str, ...], ...] = (),
    compile_canary_values: bool = False,
) -> bool:
    """Delete any session_feedback rows referencing purged sessions or matching erased phrases/canaries/texts."""
    has_fb = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_feedback'"
    ).fetchone()
    if has_fb is None:
        return False
    purged_sid_set = {str(s) for s in purged_sids if s}
    text_pool = (*purged_texts, *canary_values) if compile_canary_values else tuple(purged_texts)
    clean_texts = [str(t) for t in text_pool if t and not truth.is_trivial_scalar_value(str(t))]
    exact_norms = {" ".join(str(t).strip().lower().split()) for t in (*purged_texts, *canary_values) if str(t or "").strip()}
    fb_matchers = _compile_canary_matchers(clean_texts) if clean_texts else []
    fb_tok_seqs = _compile_canary_phrase_tokens(clean_texts) if clean_texts else []
    fb_global_hm = (
        _merge_session_hmacs("__feedback__", hmacs_global or {}, hmacs_by_session or {})
        if hmac_key is not None
        else {}
    )
    has_target_hm = bool(hmac_key is not None and target_hmacs)
    if not (
        purged_sid_set
        or exact_norms
        or fb_matchers
        or fb_tok_seqs
        or extra_matchers
        or extra_tok_seqs
        or fb_global_hm
        or has_target_hm
        or (hmac_key is not None and hmacs_by_session)
    ):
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
                or (extra_matchers and any(rx.search(fb_q) for rx in extra_matchers))
                or (extra_tok_seqs and _text_matches_canary_tokens(fb_q, extra_tok_seqs))
                or (fb_matchers and any(rx.search(fb_q) for rx in fb_matchers))
                or (fb_tok_seqs and _text_matches_canary_tokens(fb_q, fb_tok_seqs))
                or (has_target_hm and _text_hits_erased_phrase(fb_q, hmac_key, target_hmacs or {}))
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
            body_tombs_p = [t for t in s_tombs if not t.title_only]
            norm_ts_p = [_normalize_epoch_seconds(float(ts_v or 0.0)) for ts_v in exp_ts_p]
            twin_remaps_p, _twin_prot_p = _plan_shifted_twin_key_remaps(tuples, body_tombs_p, hmac_key, norm_ts_p)
            if twin_remaps_p:
                tuples = [
                    (twin_remaps_p[i_t], rl_t, c_t) if i_t in twin_remaps_p else (mk_t, rl_t, c_t)
                    for i_t, (mk_t, rl_t, c_t) in enumerate(tuples)
                ]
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
                        primary_h8_excl_p = _msg_key_h8(tk) if (t_obj is not None and _has_exact_same_ts_twin(t_obj)) else ""
                        for rm_idx, rm in remaining_with_idx:
                            rm_eff_mk = canon_by_idx.get(rm_idx, str(rm["msg_key"] or ""))
                            occ_reassigned_p = (
                                ms_eff_mk != tk
                                and not (t_obj is not None and _has_exact_same_ts_twin(t_obj) and rm_eff_mk == tk)
                                and (
                                    rm_eff_mk == tk
                                    or (slot_k_p and rm_eff_mk == slot_k_p)
                                )
                            )
                            if rm_eff_mk and (
                                _text_matches_turn_hashes(str(rm["content"] or ""), hmac_key, {post_h})
                                or occ_reassigned_p
                            ):
                                add_sibs_p = {sh for sh in _sibling_h8_keys(rm_eff_mk) if not primary_h8_excl_p or sh != primary_h8_excl_p}
                                if add_sibs_p:
                                    discovered_updates.setdefault(tk, (set(), set(), set()))[1].update(add_sibs_p)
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
                _delete_session_rows_in_tx(con, sid, delete_feedback=True)
            else:
                for mr in hit_msgs:
                    con.execute("DELETE FROM messages WHERE id = ?", (int(mr["id"]),))
                    con.execute("DELETE FROM messages_fts WHERE session_fk = ? AND seq = ?", (sid, int(mr["seq"])))
                if twin_remaps_p:
                    for rm_idx_u, rm_u in remaining_with_idx:
                        new_mk_u = twin_remaps_p.get(rm_idx_u)
                        if new_mk_u and new_mk_u != str(rm_u["msg_key"] or ""):
                            con.execute("UPDATE messages SET msg_key = ? WHERE id = ?", (new_mk_u, int(rm_u["id"])))
                new_title = title
                if title_bad:
                    new_title = _fallback_title_from_messages(remaining, harness=harness)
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


def _ledger_forgotten_sessions(instance_dir: str | Path) -> set[str]:
    """Read durable session tombstones from brain.sqlite3 (fails closed)."""
    fgt_sessions, _tombs, _key, _hg, _hs, _pending = _ledger_session_guards(instance_dir)
    return fgt_sessions


def sessions_status(instance_dir: str | Path, *, check_integrity: bool = False) -> dict:
    """Return fast O(1) session counts for TOC/status, with optional full PRAGMA integrity_check for doctor."""
    fgt_ledger = len(_ledger_forgotten_sessions(instance_dir))
    con = _open_ro(instance_dir)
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


_SESSION_REF_RE = re.compile(r"^([a-z0-9][a-z0-9_-]{0,31}:[^#\r\n]+?)(?:#(key:.+|\d+))?$")


def resolve_session_turn_ref_with_content(
    instance_dir: str | Path,
    raw_ref: str,
    *,
    con: sqlite3.Connection | None = None,
    timeout: float | None = None,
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
        con = _open_ro(instance_dir, timeout=timeout)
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
                    res_tombs: list[TurnTombstone] = []
                    if int(s_arow["adapter_version"] or 1) < 7:
                        try:
                            lcon_r = connect_ledger_ro(instance_dir)
                            try:
                                res_tombs = _load_session_turn_tombstones_from_con(lcon_r, sessions_con=con).get(sid, [])
                            finally:
                                lcon_r.close()
                        except Exception:
                            res_tombs = []
                    _tups_r, canon_by_idx_r, exp_ts_r = _canonicalize_session_rows_for_reconcile(
                        all_rows,
                        harness=str(s_arow["harness"] or ""),
                        adapter_version=int(s_arow["adapter_version"] or 1),
                        source_path=str(s_arow["source_path"] or ""),
                        session_id=str(s_arow["session_id"] or ""),
                        started_at=float(s_arow["started_at"] or 0.0),
                        tombstones=res_tombs,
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
