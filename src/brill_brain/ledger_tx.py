"""Authoritative SQLite transaction, FTS5, provenance, peer-detachment, and slot-cutoff primitives.

Shared by `ledger.py`, `erasure.py`, and `human_md.py` so every write path uses one
single source of truth for space resolution, FTS5 indexing, write_log receipts,
disputed-peer detachment, and tombstoned slot replay cutoffs.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from brill_brain import BrillBrainError
from brill_brain.config import BrainConfig, load_config, sanitize_name
from brill_brain.store import (
    complete_pending_physical_scrub,
    connect_ro,
    has_pending_physical_scrub,
    utc_now,
)
from brill_brain.truth import (
    LIVE_RECORD_STATUSES,
    MAX_STANDING_PER_VAULT,
    Space,
    TruthRecord,
    TruthValidationError,
    VALID_SPACES,
    fact_slot_tombstone_hash,
    is_single_valued_slot,
    normalize_content_hash,
    normalize_slug,
    parse_iso_utc,
    row_to_truth_record,
    slot_tombstone_hash,
    validate_record_id,
)

REDACTED_MARKER = "[redacted]"
VALID_RECORD_KINDS = ("note", "preference", "decision", "checkpoint", "action")
WRITABLE_RECORD_STATUSES = ("active", "open", "waiting", "done", "parked")
VALID_RECORD_STATUSES = (*WRITABLE_RECORD_STATUSES, "forgotten")
RECORD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
LIVE_FACT_FTS_STATUSES = frozenset({"current", "disputed"})


class LedgerError(BrillBrainError):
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
    space: Space | str = "general",
    title: str | None = None,
    now: str | None = None,
) -> str:
    pid = sanitize_name(project_id)
    row = con.execute("SELECT id FROM projects WHERE id = ?", (pid,)).fetchone()
    if row is not None:
        return pid
    ts = now or utc_now()
    proj_space = pid if (space == "general" and pid in ("personal", "work")) else space
    proj_title = (title or pid.replace("-", " ").replace("_", " ").title()).strip()
    con.execute(
        """
        INSERT INTO projects (id, title, parent_id, status, description, created_at, updated_at, space)
        VALUES (?, ?, NULL, 'active', '', ?, ?, ?)
        """,
        (pid, proj_title, ts, ts, proj_space),
    )
    con.execute("DELETE FROM search_fts WHERE entity = 'project' AND ref_id = ?", (pid,))
    con.execute(
        """
        INSERT INTO search_fts (entity, ref_id, space, project_id, kind, title, body)
        VALUES ('project', ?, ?, ?, 'project', ?, '')
        """,
        (pid, proj_space, pid, proj_title),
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


def _sync_fact_fts(
    con: sqlite3.Connection,
    *,
    key: str,
    space: str,
    project_id: str,
    value: str,
    unit: str,
    quote: str,
    status: str,
    epistemic: str,
    extra: str = "",
) -> None:
    if status in LIVE_FACT_FTS_STATUSES and epistemic == "settled":
        body = f"{value} {unit} {quote} {extra}".strip() if extra else f"{value} {unit} {quote}".strip()
        _upsert_fts(
            con,
            entity="fact",
            ref_id=key,
            space=space,
            project_id=project_id,
            kind="fact",
            title=f"{key} {key.replace('.', ' ').replace('_', ' ')}",
            body=body,
        )
    else:
        _delete_fts(con, "fact", key, space)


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
        # Clear any stale row for this record ID (even across space edits) before inserting.
        if not is_new:
            con.execute("DELETE FROM search_fts WHERE entity = 'record' AND ref_id = ?", (rec.id,))
        _upsert_fts(
            con,
            entity="record",
            ref_id=rec.id,
            space=rec.space,
            project_id=rec.project_id,
            kind=rec.kind,
            title=ftitle,
            body=fbody,
            is_new=True,
        )
    elif not is_new:
        _delete_fts(con, "record", rec.id)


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


def _redact_sources(con: sqlite3.Connection, source_ids: set[str], now: str) -> None:
    for sid in source_ids:
        if not sid:
            continue
        con.execute(
            "UPDATE sources SET author = ?, content = ?, title = ?, location = '', redacted_at = ? WHERE id = ?",
            (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, now, sid),
        )
        _delete_fts(con, "source", sid)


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


def detach_disputed_peers_in_tx(
    con: sqlite3.Connection,
    removed_id: str,
    *,
    space: str,
    now: str,
    actor: str,
    seed_peers: list[str] | tuple[str, ...] = (),
) -> None:
    """Detach a retracted/forgotten record ID from all surviving same-space peers while upholding MAX_STANDING_PER_VAULT."""
    extra_peers: list[str] = []
    for row in con.execute(
        "SELECT id, conflicts_with_json FROM records WHERE space = ? AND id != ? AND conflicts_with_json LIKE ?",
        (space, removed_id, f"%{removed_id}%"),
    ).fetchall():
        raw_c = str(row["conflicts_with_json"] or "")
        if raw_c.startswith("["):
            try:
                if removed_id in json.loads(raw_c):
                    extra_peers.append(str(row["id"]))
            except ValueError:
                pass
    all_peer_ids = list(dict.fromkeys([*(str(x) for x in seed_peers if x and str(x) != removed_id), *extra_peers]))
    for pid in all_peer_ids:
        prow = con.execute("SELECT * FROM records WHERE id = ?", (pid,)).fetchone()
        if prow is None or str(prow["space"]) != space:
            continue
        try:
            cur_peers = json.loads(str(prow["conflicts_with_json"] or "[]"))
        except ValueError:
            cur_peers = []
        if not isinstance(cur_peers, list) or removed_id not in cur_peers:
            continue
        raw_p_list = [x for x in cur_peers if x != removed_id]
        if prow["status"] == "disputed":
            p_list: list[str] = []
            for other_id in raw_p_list:
                orow = con.execute("SELECT status, space FROM records WHERE id = ?", (other_id,)).fetchone()
                if orow is not None and orow["status"] == "disputed" and str(orow["space"]) == space:
                    p_list.append(other_id)
            new_st = "disputed" if p_list else "active"
            new_standing = int(prow["standing"])
            if new_st == "active" and new_standing == 1:
                active_standing = int(
                    con.execute(
                        "SELECT count(*) FROM records WHERE space = ? AND standing = 1 AND status = 'active' AND id != ?",
                        (space, pid),
                    ).fetchone()[0]
                )
                if active_standing >= MAX_STANDING_PER_VAULT:
                    new_standing = 0
            con.execute(
                "UPDATE records SET status = ?, standing = ?, conflicts_with_json = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                (new_st, new_standing, json.dumps(p_list), now, actor, pid),
            )
            upd_prow = con.execute("SELECT * FROM records WHERE id = ?", (pid,)).fetchone()
            if upd_prow is not None:
                _sync_record_fts(con, row_to_truth_record(upd_prow))
        else:
            con.execute(
                "UPDATE records SET conflicts_with_json = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                (json.dumps(raw_p_list), now, actor, pid),
            )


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


def validate_batch_slot_cutoffs(
    con: sqlite3.Connection,
    *,
    creates: list[dict[str, Any]],
    updates: list[dict[str, Any]],
    forgets: list[dict[str, Any]],
    now_ts: float,
    error_cls: type[Exception],
    locked_fact_rows: dict[tuple[str, str], sqlite3.Row] | None = None,
    locked_rec_rows: dict[str, sqlite3.Row] | None = None,
) -> None:
    """Enforce same-batch and historical slot deletion cutoffs across a Markdown edit batch."""
    forgotten_slots: set[tuple[str, str, str]] = set()
    forgotten_facts: set[tuple[str, str]] = set()
    for fitem in forgets:
        if fitem["entity"] == "fact":
            forgotten_facts.add((fitem["space"], fitem["key"].lower()))
        else:
            flive = (
                locked_rec_rows[fitem["id"]]
                if locked_rec_rows is not None
                else con.execute("SELECT space, project_id, subject, slot FROM records WHERE id = ?", (fitem["id"],)).fetchone()
            )
            if flive is not None:
                fslot = flive["slot"] or (flive["subject"] if is_single_valued_slot(flive["subject"]) else None)
                if fslot:
                    forgotten_slots.add((str(flive["space"]), str(flive["project_id"]), str(fslot).lower()))

    def _fact_cutoff(sp: str, pid: str, fkey: str) -> str | None:
        _sh1, c_f = _load_slot_tombstone_cutoff(con, sp, pid, fkey, is_fact=True)
        _sh2, c_r = _load_slot_tombstone_cutoff(con, sp, pid, fkey, is_fact=False)
        return max((c for c in (c_f, c_r) if c), default=None)

    for item in creates:
        st_c = item["after"]
        vf_raw = st_c.get("valid_from")
        if not vf_raw:
            continue
        vf_ts = parse_iso_utc(vf_raw)
        if vf_ts is None:
            continue
        if item["entity"] == "fact":
            fk_c = str(st_c["key"])
            in_batch = (
                (st_c["space"], fk_c.lower()) in forgotten_facts
                or (st_c["space"], st_c["project_id"], fk_c.lower()) in forgotten_slots
            )
            if in_batch and vf_ts <= now_ts:
                raise error_cls(f"ERR_TOMBSTONED_REPLAY: created fact {st_c['space']}:{fk_c} valid_from predates same-batch deletion")
            cutoff_iso = _fact_cutoff(st_c["space"], st_c["project_id"], fk_c)
            if cutoff_iso:
                co_ts = parse_iso_utc(cutoff_iso)
                if co_ts is not None and vf_ts <= co_ts:
                    raise error_cls(f"ERR_TOMBSTONED_REPLAY: created fact {st_c['space']}:{fk_c} valid_from predates deletion")
        else:
            subj_c = st_c.get("subject") or None
            slot_c = subj_c if (subj_c and is_single_valued_slot(subj_c)) else None
            if slot_c is None:
                continue
            in_batch = (
                (st_c["space"], st_c["project_id"], slot_c.lower()) in forgotten_slots
                or (st_c["space"], slot_c.lower()) in forgotten_facts
            )
            if in_batch and vf_ts <= now_ts:
                raise error_cls(
                    f"ERR_TOMBSTONED_REPLAY: created record for slot {slot_c!r} valid_from predates same-batch deletion"
                )
            _sh, cutoff_iso = _load_slot_tombstone_cutoff(con, st_c["space"], st_c["project_id"], slot_c, is_fact=False)
            if cutoff_iso:
                co_ts = parse_iso_utc(cutoff_iso)
                if co_ts is not None and vf_ts <= co_ts:
                    raise error_cls(
                        f"ERR_TOMBSTONED_REPLAY: created record for slot {slot_c!r} valid_from predates slot deletion"
                    )

    for item in updates:
        st_u = item["after"]
        if item["entity"] == "fact":
            live_f = (
                locked_fact_rows[(item["space"], item["key"])]
                if locked_fact_rows is not None
                else con.execute(
                    "SELECT status, epistemic, observed_at, created_at FROM facts WHERE space = ? AND key = ?",
                    (item["space"], item["key"]),
                ).fetchone()
            )
            in_batch = (
                (item["space"], item["key"].lower()) in forgotten_facts
                or (item["space"], st_u["project_id"], item["key"].lower()) in forgotten_slots
            )
            is_settling = bool(
                live_f is not None
                and (str(live_f["status"]) == "inbox" or str(live_f["epistemic"]) != "settled")
                and str(st_u["status"]) != "inbox"
                and str(st_u["epistemic"]) == "settled"
            )
            if in_batch:
                if is_settling:
                    raise error_cls(
                        f"ERR_TOMBSTONED_REPLAY: pre-forget inbox fact {item['space']}:{item['key']} cannot be settled alongside same-batch deletion"
                    )
                if st_u.get("valid_from"):
                    vf_ts = parse_iso_utc(st_u["valid_from"])
                    if vf_ts is not None and vf_ts <= now_ts:
                        raise error_cls(
                            f"ERR_TOMBSTONED_REPLAY: fact {item['space']}:{item['key']} valid_from predates same-batch deletion"
                        )
            cutoff_iso = _fact_cutoff(item["space"], st_u["project_id"], item["key"])
            if cutoff_iso:
                co_ts = parse_iso_utc(cutoff_iso)
                if st_u.get("valid_from"):
                    vf_ts = parse_iso_utc(st_u["valid_from"])
                    if vf_ts is not None and co_ts is not None and vf_ts <= co_ts:
                        raise error_cls(f"ERR_TOMBSTONED_REPLAY: fact {item['space']}:{item['key']} valid_from predates deletion")
                if is_settling and live_f is not None:
                    obs_ts = parse_iso_utc(live_f["observed_at"] or live_f["created_at"])
                    if obs_ts is not None and co_ts is not None and obs_ts <= co_ts:
                        raise error_cls(
                            f"ERR_TOMBSTONED_REPLAY: pre-forget inbox fact {item['space']}:{item['key']} cannot be settled"
                        )
        else:
            rid = item["id"]
            live_u = (
                locked_rec_rows[rid]
                if locked_rec_rows is not None
                else con.execute(
                    "SELECT space, project_id, subject, slot, status, epistemic, observed_at, created_at FROM records WHERE id = ?",
                    (rid,),
                ).fetchone()
            )
            if live_u is None:
                continue
            new_subj = st_u.get("subject") or None
            new_slot = new_subj if (new_subj and is_single_valued_slot(new_subj)) else None
            if new_slot is None:
                continue
            old_slot = live_u["slot"] or (live_u["subject"] if is_single_valued_slot(live_u["subject"]) else None)
            moved_into_slot = (
                new_slot != old_slot
                or st_u["project_id"] != str(live_u["project_id"])
                or st_u["space"] != str(live_u["space"])
            )
            in_batch = (
                (st_u["space"], st_u["project_id"], new_slot.lower()) in forgotten_slots
                or (st_u["space"], new_slot.lower()) in forgotten_facts
            )
            is_settling = bool(
                (str(live_u["status"]) == "inbox" or str(live_u["epistemic"]) != "settled")
                and str(st_u["status"]) != "inbox"
                and str(st_u["epistemic"]) == "settled"
            )
            if in_batch:
                if moved_into_slot:
                    raise error_cls(
                        f"ERR_TOMBSTONED_REPLAY: slot {new_slot!r} is forgotten in this edit; "
                        f"cannot move existing record {rid} into a forgotten slot"
                    )
                if is_settling:
                    raise error_cls(
                        f"ERR_TOMBSTONED_REPLAY: pre-forget inbox record {rid} cannot be settled into slot {new_slot!r} forgotten in this edit"
                    )
                if st_u.get("valid_from"):
                    vf_ts = parse_iso_utc(st_u["valid_from"])
                    if vf_ts is not None and vf_ts <= now_ts:
                        raise error_cls(
                            f"ERR_TOMBSTONED_REPLAY: record {rid} valid_from predates same-batch slot deletion"
                        )
            _sh, cutoff_iso = _load_slot_tombstone_cutoff(con, st_u["space"], st_u["project_id"], new_slot, is_fact=False)
            if cutoff_iso:
                co_ts = parse_iso_utc(cutoff_iso)
                if moved_into_slot:
                    raise error_cls(
                        f"ERR_TOMBSTONED_REPLAY: slot {new_slot!r} in project {st_u['project_id']!r} was forgotten; "
                        f"cannot move existing record {rid} into a forgotten slot"
                    )
                if is_settling:
                    obs_ts = parse_iso_utc(live_u["observed_at"] or live_u["created_at"])
                    if obs_ts is not None and co_ts is not None and obs_ts <= co_ts:
                        raise error_cls(
                            f"ERR_TOMBSTONED_REPLAY: pre-forget inbox record {rid} cannot be settled into forgotten slot {new_slot!r}"
                        )
                if st_u.get("valid_from"):
                    vf_ts = parse_iso_utc(st_u["valid_from"])
                    if vf_ts is not None and co_ts is not None and vf_ts <= co_ts:
                        raise error_cls(f"ERR_TOMBSTONED_REPLAY: record {rid} valid_from predates slot deletion")
