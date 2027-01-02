"""Native sourced, audited, idempotent write operations and v2 truth reconciliation for brill-brain.

Every mutation passes through one BEGIN IMMEDIATE transaction, creates or cites a real source,
maintains 7-column space-isolated FTS5 cleanly, uses opaque record IDs when auto-generated,
persists content-free tombstones and irreversible supersessions, preserves CAS physical scrub,
and refreshes OVERVIEW.md.

Transactional primitives live in `ledger_tx.py` and hard-erasure/verification lives in `erasure.py`;
this module re-exports the complete public & legacy compatibility surface.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
from pathlib import Path

from brill_brain.config import FACT_KEY_RE, BrainConfig, load_config, sanitize_name
from brill_brain.erasure import (  # noqa: F401 - compatibility re-exports
    _EXTERNAL_ERASURE_LIMITATIONS,
    _FTS5_UNICODE61_TOK_RE,
    _LIVE_VAULT_SCAN_FILES,
    _PROMOTED_SESSION_LINK_RE,
    _call_forget_session,
    _collect_source_links_and_canaries,
    _compile_bytes_canary_patterns,
    _expand_decoded_scan_values,
    _filter_erasure_canaries,
    _finalize_forget_everywhere,
    _hmac_pairs_to_map,
    _invalidate_all_vault_caches,
    _is_safe_digit_echo_canary,
    _linked_session_ids,
    _merge_hmac_maps,
    _mirror_linked_turn_tombstones_in_tx,
    _redact_fact_in_tx,
    _redact_record_in_tx,
    _remove_vault_adapter_checked,
    _scan_decoded_dbs_for_canaries,
    _scan_live_vault_files,
    _sqlite_ddl_bytes,
    _sqlite_surviving_fts_state,
    _upsert_session_title_tombstone_in_tx,
    _upsert_session_turn_tombstone_in_tx,
    forget,
    forget_scoped,
    upgrade_legacy_session_seq_refs,
)
from brill_brain.ledger_tx import (  # noqa: F401 - compatibility re-exports
    RECORD_ID_RE,
    REDACTED_MARKER,
    VALID_RECORD_KINDS,
    VALID_RECORD_STATUSES,
    WRITABLE_RECORD_STATUSES,
    LedgerError,
    _check_explicit_change,
    _delete_fts,
    _enforce_remember_slot_cutoff,
    _ensure_project,
    _finish_ledger_forget_scrub,
    _insert_source,
    _load_slot_tombstone_cutoff,
    _log_write,
    _one_line,
    _opaque_record_id,
    _persist_truth_record,
    _record_fts_fields,
    _redact_sources,
    _refresh_overview,
    _refresh_overview_checked,
    _resolve_fact_row,
    _retry_pending_ledger_scrub,
    _sha256_json,
    _sync_fact_fts,
    _sync_record_fts,
    _unique_change_id,
    _unique_source_id,
    _upsert_fts,
    _validate_fact_status,
    _validate_record_id,
    _validate_writable_status,
    detach_disputed_peers_in_tx,
    resolve_instance_space,
    resolve_space,
)
from brill_brain.store import (
    connect_rw,
    make_tombstone_content_hash_in_tx,
    mark_pending_physical_scrub_in_tx,
    read_vault_hmac_key,
    tombstone_content_hashes_for_lookup,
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
    ConflictResolution,
    MemoryEvent,
    Space,
    TruthRecord,
    TruthValidationError,
    contains_secret,
    is_single_valued_slot,
    is_trivial_scalar_value,
    normalize_content_hash,
    normalize_iso_utc,
    normalize_slug,
    parse_iso_utc,
    row_to_truth_record,
    sanitize_reason_code,
    validate_standing_triggers,
)


def _enrich_session_source_location_in_tx(
    con: sqlite3.Connection,
    eff_source_location: str,
    linked_turn_content: str | None,
) -> str:
    """Attach keyed content & trim hashes to `#key:` session source links inside an active write tx."""
    eff_loc = eff_source_location
    if linked_turn_content and "#key:" in eff_loc and "|hmac:" not in eff_loc and not is_trivial_scalar_value(linked_turn_content):
        from brill_brain.sessions.store import _turn_trim_hash16

        th = make_tombstone_content_hash_in_tx(con, linked_turn_content)
        if th.startswith("hmac:"):
            eff_loc = f"{eff_loc}|{th}"
        if "|pt:" not in eff_loc:
            pt16 = _turn_trim_hash16(linked_turn_content, read_vault_hmac_key(con))
            if pt16:
                eff_loc = f"{eff_loc}|pt:{pt16}"
    return eff_loc


def _remember_fact_in_tx(
    con: sqlite3.Connection,
    *,
    key: str | None,
    value: str | None,
    text: str,
    unit: str,
    eff_space: Space,
    pid: str,
    confidence: str,
    eff_source_type: str,
    eff_epistemic: str,
    is_tentative: bool,
    confirmed: bool,
    applicability: str,
    src_author: str,
    src_kind: str,
    source_text: str | None,
    eff_source_location: str,
    linked_turn_content: str | None,
    obs_iso: str | None,
    eff_obs: str,
    vf_iso: str | None,
    ex_iso: str | None,
    inbox_ex_iso: str | None,
    agent: str,
    change_id: str | None,
    allow_tombstoned_recreate: bool,
    now: str,
) -> tuple[dict, bool]:
    """Execute the fact write path inside an open BEGIN IMMEDIATE transaction. Returns `(receipt, should_commit)`."""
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
        }, False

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

    eff_loc_fact = _enrich_session_source_location_in_tx(con, eff_source_location, linked_turn_content)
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

    _sync_fact_fts(
        con,
        key=fkey,
        space=eff_space,
        project_id=pid,
        value=fval,
        unit=funit,
        quote=src_body,
        status=fact_target_status,
        epistemic=eff_epistemic,
    )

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
    return out, True


def _remember_record_in_tx(
    con: sqlite3.Connection,
    *,
    text: str,
    kind: str,
    eff_space: Space,
    pid: str,
    subject: str | None,
    slot: str | None,
    title: str | None,
    status: str | None,
    confidence: str,
    eff_source_type: str,
    eff_epistemic: str,
    is_tentative: bool,
    confirmed: bool,
    applicability: str,
    standing: bool | None,
    triggers: tuple[str, ...] | None,
    raw_triggers: tuple[str, ...],
    validated_triggers: list[str],
    keys: tuple[str, ...],
    tags: tuple[str, ...],
    justified_by: tuple[str, ...],
    src_author: str,
    src_kind: str,
    source_text: str | None,
    eff_source_location: str,
    linked_turn_content: str | None,
    obs_iso: str | None,
    eff_obs: str,
    vf_iso: str | None,
    ex_iso: str | None,
    inbox_ex_iso: str | None,
    agent: str,
    record_id: str | None,
    next_step: str,
    due_date: str,
    owner: str,
    change_id: str | None,
    allow_tombstoned_recreate: bool,
    now: str,
) -> tuple[dict, bool]:
    """Execute the record write path inside an open BEGIN IMMEDIATE transaction. Returns `(receipt, should_commit)`."""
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

    eff_loc_rec = _enrich_session_source_location_in_tx(con, eff_source_location, linked_turn_content)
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
        and (clean_rid is not None or str(existing["source_location"] or "") == eff_loc_rec)
    ):
        last = con.execute(
            "SELECT seq, change_id FROM write_log WHERE target_type = 'record' AND target_id = ? ORDER BY seq DESC LIMIT 1",
            (existing["id"],),
        ).fetchone()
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
        }, False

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

    payload = {"op": "remember_record", "space": eff_space, "id": rid, "kind": kind, "project": pid, "version": version}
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
    return out, True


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
    """Save a sourced fact, preference, note, decision, action, or v2 record cleanly."""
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
            out, should_commit = _remember_fact_in_tx(
                con,
                key=key,
                value=value,
                text=text,
                unit=unit,
                eff_space=eff_space,
                pid=pid,
                confidence=confidence,
                eff_source_type=eff_source_type,
                eff_epistemic=eff_epistemic,
                is_tentative=is_tentative,
                confirmed=confirmed,
                applicability=applicability,
                src_author=src_author,
                src_kind=src_kind,
                source_text=source_text,
                eff_source_location=eff_source_location,
                linked_turn_content=linked_turn_content,
                obs_iso=obs_iso,
                eff_obs=eff_obs,
                vf_iso=vf_iso,
                ex_iso=ex_iso,
                inbox_ex_iso=inbox_ex_iso,
                agent=agent,
                change_id=change_id,
                allow_tombstoned_recreate=allow_tombstoned_recreate,
                now=now,
            )
        else:
            out, should_commit = _remember_record_in_tx(
                con,
                text=text,
                kind=kind,
                eff_space=eff_space,
                pid=pid,
                subject=subject,
                slot=slot,
                title=title,
                status=status,
                confidence=confidence,
                eff_source_type=eff_source_type,
                eff_epistemic=eff_epistemic,
                is_tentative=is_tentative,
                confirmed=confirmed,
                applicability=applicability,
                standing=standing,
                triggers=triggers,
                raw_triggers=raw_triggers,
                validated_triggers=validated_triggers,
                keys=keys,
                tags=tags,
                justified_by=justified_by,
                src_author=src_author,
                src_kind=src_kind,
                source_text=source_text,
                eff_source_location=eff_source_location,
                linked_turn_content=linked_turn_content,
                obs_iso=obs_iso,
                eff_obs=eff_obs,
                vf_iso=vf_iso,
                ex_iso=ex_iso,
                inbox_ex_iso=inbox_ex_iso,
                agent=agent,
                record_id=record_id,
                next_step=next_step,
                due_date=due_date,
                owner=owner,
                change_id=change_id,
                allow_tombstoned_recreate=allow_tombstoned_recreate,
                now=now,
            )
        if not should_commit:
            con.rollback()
            return out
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
            con.execute(
                "UPDATE fact_overrides SET status = 'superseded', updated_at = ?, updated_by = ? WHERE space = ? AND fact_key = ? AND status = 'active'",
                (now, agent, fspace, target),
            )
            _sync_fact_fts(
                con,
                key=target,
                space=fspace,
                project_id=str(fact["project_id"]),
                value=new_val,
                unit=str(fact["unit"]),
                quote=src_body,
                status=str(fact["status"]),
                epistemic=str(fact["epistemic"]),
            )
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

    _add_rows(con.execute("SELECT * FROM records WHERE space = ? AND lower(id) = lower(?)", (eff_space, norm_event.event_id)).fetchall())
    if content_hash:
        _add_rows(
            con.execute(
                "SELECT * FROM records WHERE space = ? AND status = 'active' AND epistemic = 'settled' AND content_sha256 = ?",
                (eff_space, content_hash),
            ).fetchall()
        )
    if norm_event.standing:
        _add_rows(con.execute("SELECT * FROM records WHERE space = ? AND standing = 1 AND status = 'active'", (eff_space,)).fetchall())

    for explicit_ref in (norm_event.overrides, norm_event.supersedes):
        if not explicit_ref:
            continue
        cur_ref: str | None = explicit_ref
        hops = 0
        seen_refs: set[str] = set()
        while cur_ref and hops < 64 and cur_ref.lower() not in seen_refs:
            seen_refs.add(cur_ref.lower())
            hops += 1
            found = _add_rows(con.execute("SELECT * FROM records WHERE space = ? AND lower(id) = lower(?)", (eff_space, cur_ref)).fetchall())
            target = found[0] if found else next((r for r in by_id.values() if r.id.lower() == cur_ref.lower()), None)
            if target is not None and target.status in ("superseded", "reversed") and target.superseded_by:
                cur_ref = target.superseded_by
            else:
                break

    for hydrated in by_id.values():
        h_slot = hydrated.slot or (hydrated.subject if is_single_valued_slot(hydrated.subject) else None)
        if h_slot is not None:
            h_shash, h_cutoff = _load_slot_tombstone_cutoff(con, eff_space, hydrated.project_id, h_slot)
            if h_shash and h_cutoff:
                slot_cutoffs[h_shash] = h_cutoff

    slot, _subject, _tags = rec_mod._classify_slot_subject_tags(norm_event)
    has_settled_slot_match = False
    if slot is not None:
        slot_rows = con.execute(
            "SELECT * FROM records WHERE space = ? AND project_id = ? AND slot = ? AND status IN ('active', 'open', 'waiting', 'disputed')",
            (eff_space, pid, slot),
        ).fetchall()
        _add_rows(slot_rows)
        has_settled_slot_match = any(str(r["epistemic"]) == "settled" for r in slot_rows)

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
                _add_rows(con.execute(f"SELECT * FROM records WHERE space = ? AND id IN ({ph})", (eff_space, *missing_ids)).fetchall())

    for _ in range(2):
        peer_ids = sorted({peer_id for rec in by_id.values() for peer_id in rec.conflicts_with if peer_id and peer_id not in by_id})
        added_any = False
        if peer_ids:
            ph = ",".join("?" for _ in peer_ids)
            if _add_rows(con.execute(f"SELECT * FROM records WHERE space = ? AND id IN ({ph})", (eff_space, *peer_ids)).fetchall()):
                added_any = True
        target_ids = sorted(by_id.keys())
        if target_ids:
            ph = ",".join("?" for _ in target_ids)
            if _add_rows(con.execute(f"SELECT * FROM records WHERE space = ? AND overrides_target IN ({ph})", (eff_space, *target_ids)).fetchall()):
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
            event.source_text, event.next_step, event.owner, event.due_date,
            *event.tags, *event.keys, *event.triggers,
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
            con.rollback()
            return {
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

        pid = _ensure_project(con, event.project or "general", space=eff_space, now=now)
        try:
            ev_ts = parse_iso_utc(event.timestamp)
        except TruthValidationError:
            ev_ts = None

        norm_event = MemoryEvent(
            event_id=event.event_id, timestamp=event.timestamp, space=eff_space, kind=event.kind,
            content=event.content, project=pid, subject=event.subject, slot=event.slot, title=event.title,
            harness=event.harness, supersedes=event.supersedes, overrides=event.overrides,
            expires_at=event.expires_at, valid_from=event.valid_from, tags=event.tags, keys=event.keys,
            epistemic=event.epistemic, source_type=event.source_type, applicability=event.applicability,
            standing=event.standing, triggers=event.triggers, justified_by=event.justified_by,
            idempotency_key=event.idempotency_key, source_text=event.source_text, author=event.author,
            next_step=event.next_step, due_date=event.due_date, owner=event.owner,
        )
        existing, tomb_ids, tomb_hashes, slot_cutoffs = _load_reconcile_candidates(con, eff_space, pid, norm_event, rec_mod)
        decision = rec_mod.reconcile_event(
            norm_event, existing, tomb_ids, tomb_hashes, now_ts=ev_ts,
            enforce_content_tombstones=enforce_content_tombstones, slot_tombstone_cutoffs=slot_cutoffs,
        )

        if decision.new_record is None:
            con.rollback()
            return {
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
            con, source_id=src_id, kind=src_kind, author=src_author,
            title=f"Source for {new_rec.kind} {new_rec.id}", content=(event.source_text or new_rec.body).strip(),
            location="", project_id=new_rec.project_id, space=eff_space,
            now=new_rec.observed_at or now, source_type=new_rec.source_type,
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
                    "INSERT OR REPLACE INTO superseded_tombstones (space, record_id, superseded_by, final_status, superseded_at) VALUES (?, ?, ?, ?, ?)",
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
            con, change_id=cid, agent=new_rec.harness or "assistant",
            intent=f"Note {new_rec.kind} {new_rec.id}", op="note_record",
            target_type="record", target_id=new_rec.id,
            payload={"op": "note_record", "space": eff_space, "id": new_rec.id, "action": decision.action},
            receipt=receipt, now=now, space=eff_space,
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
            con, space=fspace, project_id=str(fact["project_id"]), slot=fkey,
            observed_at_iso=vf_iso, valid_from_iso=vf_iso, eff_source_type=src_type,
            confirmed=confirmed, is_tentative=False, allow_tombstoned_recreate=False, is_fact=True,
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
            con, source_id=src_id, kind=src_kind, author=src_author,
            title=f"Override for fact {fkey}", content=src_body, location="",
            project_id=fact["project_id"], space=fspace, now=now, source_type=src_type,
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
        _sync_fact_fts(
            con, key=fkey, space=fspace, project_id=str(fact["project_id"]),
            value=f"{fact['value']} {fval}", unit=str(fact["unit"]),
            quote=f"{fact['quote']} {src_body}", status="current", epistemic="settled",
        )
        receipt = {
            "status": "applied", "action": "overridden", "entity": "fact_override",
            "space": fspace, "id": ov_id, "fact_key": fkey, "value": fval,
            "valid_from": vf_iso, "expires_at": ex_iso, "source_id": src_id,
        }
        out = _log_write(
            con, change_id=_unique_change_id(agent, "ov"), agent=agent,
            intent=f"Override fact {fkey}", op="override_fact", target_type="fact", target_id=fkey,
            payload={"op": "override_fact", "space": fspace, "key": fkey, "override_id": ov_id, "expires_at": ex_iso},
            receipt=receipt, now=now, space=fspace,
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

        others = [row_to_truth_record(r) for r in con.execute("SELECT * FROM records WHERE space = ? AND id != ?", (rec.space, rid)).fetchall()]
        t_rows = con.execute("SELECT target_type, target_id, content_sha256 FROM content_tombstones WHERE space = ?", (rec.space,)).fetchall()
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
            event_id=rec.id, timestamp=rec.observed_at or rec.created_at or now, space=rec.space,
            kind=rec.kind,  # type: ignore[arg-type]
            content=rec.body, project=rec.project_id, subject=rec.subject, slot=rec.slot, title=rec.title,
            harness=actor, supersedes=rec.supersedes, overrides=rec.overrides_target,
            expires_at=sem_exp, valid_from=rec.valid_from, tags=tuple(rec.tags), keys=tuple(rec.keys),
            epistemic="settled", source_type="user_direct", applicability=rec.applicability,
            standing=rec.standing, triggers=tuple(rec.triggers), justified_by=tuple(rec.justified_by),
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
        decision = rec_mod.reconcile_event(ev, others, tomb_ids, tomb_hashes, now_ts=now_ts, slot_tombstone_cutoffs=settle_slot_cutoffs)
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
        settled.source_type = rec.source_type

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
            "status": "applied", "action": "settled", "entity": "record", "space": rec.space,
            "id": settled.id, "record_status": settled.status, "expires_at": settled.expires_at,
            "superseded_ids": list(decision.superseded_ids), "override_target": decision.override_target,
        }
        out = _log_write(
            con, change_id=_unique_change_id(actor, "settle"), agent=actor,
            intent=f"Settle inbox {rid}", op="settle_inbox", target_type="record", target_id=rid,
            payload={"op": "settle_inbox", "space": rec.space, "id": rid, "version": settled.version},
            receipt=receipt, now=now, space=rec.space,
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
            for r in con.execute("SELECT * FROM records WHERE space = ? AND status = 'disputed'", (left.space,)).fetchall()
        ]
        try:
            updated, to_tombstone = rec_mod.resolve_dispute(left, right, resolution, now, all_records=all_disputed)
        except (ValueError, TruthValidationError) as exc:
            raise LedgerError(str(exc)) from exc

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
            for tid in to_tombstone:
                trow = lrow if tid == left.id else rrow
                _redact_record_in_tx(con, trow, reason_code="conflict_delete", actor=actor, now=now)
            scrub_gen = mark_pending_physical_scrub_in_tx(con, "pending conflict delete scrub")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
            con.execute("INSERT INTO search_fts(search_fts) VALUES('optimize')")

        receipt = {
            "status": "applied", "action": "resolved", "resolution": resolution,
            "space": left.space, "left_id": left.id, "right_id": right.id, "tombstoned_ids": to_tombstone,
        }
        cid = _unique_change_id(actor, "res")
        out = _log_write(
            con, change_id=cid, agent=actor, intent=f"Resolve dispute {left.id} vs {right.id}",
            op="resolve_conflict", target_type="record", target_id=left.id,
            payload={"op": "resolve_conflict", "left": left.id, "right": right.id, "resolution": resolution},
            receipt=receipt, now=now, space=left.space,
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
            raise LedgerError(f"ERR_SCOPE_MISMATCH: record {target!r} belongs to space {rec['space']!r}, not {scope_bound!r}")
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}")
        if fact is not None:
            fspace = str(fact["space"])
            ver = int(fact["version"]) + 1
            con.execute(
                "UPDATE facts SET status = 'retracted', version = ?, updated_at = ?, updated_by = ? WHERE space = ? AND key = ?",
                (ver, now, actor, fspace, target),
            )
            con.execute(
                "UPDATE fact_overrides SET status = 'retracted', updated_at = ?, updated_by = ? WHERE space = ? AND fact_key = ? AND status = 'active'",
                (now, actor, fspace, target),
            )
            _delete_fts(con, "fact", target, fspace)
            receipt = {"status": "applied", "action": "retracted", "entity": "fact", "space": fspace, "id": target, "version": ver}
            out = _log_write(
                con, change_id=_unique_change_id(actor, "ret"), agent=actor, intent="Retract fact",
                op="retract_fact", target_type="fact", target_id=target,
                payload={"op": "retract_fact", "space": fspace, "key": target, "reason": sanitize_reason_code(reason, "retracted")},
                receipt=receipt, now=now, space=fspace,
            )
            con.commit()
            _refresh_overview(instance_dir)
            return out
        if rec is not None:
            rspace = str(rec["space"])
            ver = int(rec["version"]) + 1
            try:
                seed_peers = json.loads(str(rec["conflicts_with_json"] or "[]"))
            except ValueError:
                seed_peers = []
            con.execute(
                "UPDATE records SET status = 'retracted', standing = 0, conflicts_with_json = '[]', version = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                (ver, now, actor, target),
            )
            detach_disputed_peers_in_tx(con, target, space=rspace, now=now, actor=actor, seed_peers=seed_peers)
            _delete_fts(con, "record", target, rspace)
            receipt = {"status": "applied", "action": "retracted", "entity": "record", "space": rspace, "id": target, "version": ver}
            out = _log_write(
                con, change_id=_unique_change_id(actor, "ret"), agent=actor, intent="Retract record",
                op="retract_record", target_type="record", target_id=target,
                payload={"op": "retract_record", "space": rspace, "id": target, "reason": sanitize_reason_code(reason, "retracted")},
                receipt=receipt, now=now, space=rspace,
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
                raise LedgerError(f"ERR_SCOPE_MISMATCH: action {aid!r} belongs to space {act_row['space']!r}, not {eff_space!r}")
            if act_row["project_id"] != pid:
                raise LedgerError(f"action {aid!r} belongs to project {act_row['project_id']!r}, not {pid!r}")

        existing = con.execute("SELECT * FROM records WHERE id = ?", (rec_id,)).fetchone()
        if existing is not None and str(existing["space"]) != eff_space:
            raise LedgerError(f"ERR_SCOPE_MISMATCH: checkpoint {rec_id!r} belongs to space {existing['space']!r}, not {eff_space!r}")
        if existing is not None and (existing["kind"] != "checkpoint" or existing["project_id"] != pid):
            raise LedgerError(f"checkpoint id {rec_id!r} collides with existing {existing['kind']} record in project {existing['project_id']!r}")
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
                "status": "applied", "action": "unchanged", "entity": "record", "kind": "checkpoint",
                "space": eff_space, "id": rec_id, "title": existing["title"], "project_id": pid,
                "source_id": existing["source_id"], "version": int(existing["version"]),
                "seq": int(last["seq"]) if last else 0, "change_id": last["change_id"] if last else "",
                "idempotent_replay": True,
            }

        src_id = _unique_source_id()
        _insert_source(
            con, source_id=src_id, kind="agent", author=agent, title=cp_title, content=body,
            location=where.strip(), project_id=pid, space=eff_space, now=now, source_type="tool_verified",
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
                "INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at, space) VALUES (?, ?, ?, ?, 'checkpoint update', ?, ?, ?, ?)",
                (rec_id, cp_ver, existing["title"], existing["body"], existing["source_id"], agent, now, eff_space),
            )
            con.execute(
                "UPDATE records SET title = ?, body = ?, status = 'active', confidence = 'agent_observed', source_id = ?, next_step = ?, version = ?, updated_at = ?, updated_by = ?, space = ?, content_sha256 = ? WHERE id = ?",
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
                con, source_id=act_src_id, kind="agent", author=agent,
                title=f"Action update for {act_row['id']}", content=f"{summ}\nNext step: {nxt}",
                location=where.strip(), project_id=pid, space=eff_space, now=now, source_type="tool_verified",
            )
            con.execute(
                "INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at, space) VALUES (?, ?, ?, ?, 'updated via checkpoint', ?, ?, ?, ?)",
                (act_row["id"], act_ver, act_row["title"], act_row["body"], act_row["source_id"], agent, now, eff_space),
            )
            con.execute(
                "UPDATE records SET body = ?, status = ?, confidence = 'agent_observed', next_step = ?, source_id = ?, version = ?, updated_at = ?, updated_by = ?, content_sha256 = ? WHERE id = ?",
                (summ, new_st, nxt, act_src_id, act_ver, now, agent, normalize_content_hash(summ), act_row["id"]),
            )
            _upsert_fts(con, entity="record", ref_id=act_row["id"], space=eff_space, project_id=pid, kind="action", title=act_row["title"], body=f"{summ} {nxt}".strip())
            updated_action = {"id": act_row["id"], "record_status": new_st, "next_step": nxt, "version": act_ver}

        receipt = {
            "status": "applied", "action": cp_action, "entity": "record", "kind": "checkpoint",
            "space": eff_space, "id": rec_id, "title": cp_title, "project_id": pid,
            "source_id": src_id, "version": cp_ver,
        }
        if updated_action is not None:
            receipt["updated_action"] = updated_action

        out = _log_write(
            con, change_id=_unique_change_id(agent, "cp"), agent=agent,
            intent=f"Checkpoint project {pid}", op="checkpoint", target_type="record", target_id=rec_id,
            payload={"op": "checkpoint", "space": eff_space, "project": pid, "version": cp_ver, "action_id": action_id or ""},
            receipt=receipt, now=now, space=eff_space,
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
