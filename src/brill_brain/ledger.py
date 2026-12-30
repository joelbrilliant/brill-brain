"""Native sourced, audited, idempotent write operations for brill-brain.

Every mutation passes through one transaction, creates or cites a real source,
maintains FTS5 cleanly, uses opaque record IDs so forgotten text cannot leak via IDs,
and appends an immutable receipt to write_log.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from pathlib import Path

from brill_brain.config import FACT_KEY_RE, load_config, sanitize_name
from brill_brain.store import (
    clear_pending_physical_scrub_in_tx,
    connect_rw,
    has_pending_physical_scrub,
    run_physical_vacuum_and_checkpoint,
    set_pending_physical_scrub,
    utc_now,
)

REDACTED_MARKER = "[redacted]"
VALID_RECORD_KINDS = ("note", "preference", "decision", "checkpoint", "action")
WRITABLE_RECORD_STATUSES = ("active", "open", "waiting", "done", "parked")
VALID_RECORD_STATUSES = (*WRITABLE_RECORD_STATUSES, "forgotten")
RECORD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$")


def _validate_record_id(raw_id: str) -> str:
    rid = str(raw_id or "").strip()
    if not rid:
        raise LedgerError("record id cannot be empty")
    if ":" in rid:
        raise LedgerError(f"invalid record id {rid!r}: ':' is reserved for session IDs (harness:session_id)")
    if "." in rid or FACT_KEY_RE.match(rid):
        raise LedgerError(f"invalid record id {rid!r}: '.' is reserved for dotted fact keys (e.g. app.region)")
    if rid.lower().startswith("rec-cp-"):
        raise LedgerError(f"invalid record id {rid!r}: 'rec-cp-' prefix is reserved for project checkpoints")
    if not RECORD_ID_RE.match(rid):
        raise LedgerError(f"invalid record id {rid!r}: use letters, digits, hyphens, or underscores only")
    return rid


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


class LedgerError(Exception):
    """Raised on validation, policy, conflict, or not-found errors."""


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


def _ensure_project(con: sqlite3.Connection, project_id: str, title: str | None = None, now: str | None = None) -> str:
    pid = sanitize_name(project_id)
    row = con.execute("SELECT id FROM projects WHERE id = ?", (pid,)).fetchone()
    if row is not None:
        return pid
    ts = now or utc_now()
    proj_title = (title or pid.replace("-", " ").replace("_", " ").title()).strip()
    con.execute(
        """
        INSERT INTO projects (id, title, parent_id, status, description, created_at, updated_at)
        VALUES (?, ?, NULL, 'active', '', ?, ?)
        """,
        (pid, proj_title, ts, ts),
    )
    con.execute("DELETE FROM search_fts WHERE entity = 'project' AND ref_id = ?", (pid,))
    con.execute(
        """
        INSERT INTO search_fts (entity, ref_id, project_id, kind, title, body)
        VALUES ('project', ?, ?, 'project', ?, '')
        """,
        (pid, pid, proj_title),
    )
    return pid


def _upsert_fts(
    con: sqlite3.Connection,
    *,
    entity: str,
    ref_id: str,
    project_id: str,
    kind: str,
    title: str,
    body: str,
) -> None:
    con.execute("DELETE FROM search_fts WHERE entity = ? AND ref_id = ?", (entity, ref_id))
    con.execute(
        """
        INSERT INTO search_fts (entity, ref_id, project_id, kind, title, body)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (entity, ref_id, project_id, kind, title, body),
    )


def _delete_fts(con: sqlite3.Connection, entity: str, ref_id: str) -> None:
    con.execute("DELETE FROM search_fts WHERE entity = ? AND ref_id = ?", (entity, ref_id))


def _check_explicit_change(con: sqlite3.Connection, change_id: str) -> dict | None:
    row = con.execute(
        "SELECT seq, receipt_json FROM write_log WHERE change_id = ?",
        (change_id,),
    ).fetchone()
    if row is None:
        return None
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
) -> dict:
    digest = _sha256_json(payload)
    cur = con.execute(
        """
        INSERT INTO write_log (change_id, agent, intent, op, target_type, target_id, payload_sha256, receipt_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (change_id, agent, intent, op, target_type, target_id, digest, json.dumps(receipt, sort_keys=True), now),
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
    now: str,
) -> str:
    con.execute(
        """
        INSERT INTO sources (id, kind, author, title, content, location, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (source_id, kind, author, title, content, location, now),
    )
    _upsert_fts(
        con,
        entity="source",
        ref_id=source_id,
        project_id=project_id,
        kind=kind,
        title=title,
        body=content,
    )
    return source_id


def remember(
    instance_dir: str | Path,
    text: str = "",
    *,
    key: str | None = None,
    value: str | None = None,
    unit: str = "",
    kind: str = "note",
    project: str = "general",
    title: str | None = None,
    source_text: str | None = None,
    source_kind: str | None = None,
    source_location: str = "",
    confirmed: bool = False,
    author: str | None = None,
    agent: str = "assistant",
    record_id: str | None = None,
    next_step: str = "",
    due_date: str = "",
    owner: str = "",
    status: str | None = None,
    change_id: str | None = None,
) -> dict:
    """Save a sourced fact, preference, note, decision, or action cleanly.

    Idempotency semantics:
    - If an explicit `change_id` is supplied and already applied, replay its receipt.
    - Otherwise, if the CURRENT live row already has identical fields, return an idempotent
      no-op receipt without creating duplicate rows or silently discarding state transitions
      like east -> west -> east or remember -> forget -> remember.
    """
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")

    is_fact = key is not None or kind == "fact"
    # L1: Validate status consistently BEFORE branching into fact vs record!
    if is_fact:
        _validate_fact_status(status)
    elif status is not None:
        _validate_writable_status(status)
    confidence = "user_confirmed" if confirmed else "agent_observed"
    src_author = (author or (cfg.principal if confirmed and cfg.principal else agent)).strip() or agent
    src_kind = source_kind or ("user" if confirmed else "agent")
    if src_kind not in ("user", "agent", "session", "file", "web"):
        raise LedgerError(f"invalid source_kind: {src_kind!r}")

    now = utc_now()
    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")

        if change_id:
            replay = _check_explicit_change(con, change_id)
            if replay is not None:
                con.rollback()
                return replay

        pid = _ensure_project(con, project, now=now)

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

            existing = con.execute(
                """
                SELECT f.*, s.author AS source_author, s.content AS source_content
                FROM facts f JOIN sources s ON s.id = f.source_id
                WHERE f.key = ?
                """,
                (fkey,),
            ).fetchone()
            if (
                existing is not None
                and existing["status"] == "current"
                and existing["value"] == fval
                and existing["unit"] == funit
                and existing["confidence"] == confidence
                and existing["project_id"] == pid
                and existing["source_content"] == src_body
                and existing["source_author"] == src_author
            ):
                # True current-state idempotency (same live state already stored)
                last = con.execute(
                    "SELECT seq, change_id FROM write_log WHERE target_type = 'fact' AND target_id = ? ORDER BY seq DESC LIMIT 1",
                    (fkey,),
                ).fetchone()
                con.rollback()
                return {
                    "status": "applied",
                    "action": "unchanged",
                    "entity": "fact",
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

            src_id = _unique_source_id()
            _insert_source(
                con,
                source_id=src_id,
                kind=src_kind,
                author=src_author,
                title=f"Source for fact {fkey}",
                content=src_body,
                location=source_location,
                project_id=pid,
                now=now,
            )

            if existing is None:
                version = 1
                con.execute(
                    """
                    INSERT INTO facts (key, value, unit, status, confidence, project_id, source_id, quote, version, created_at, updated_at, updated_by)
                    VALUES (?, ?, ?, 'current', ?, ?, ?, ?, 1, ?, ?, ?)
                    """,
                    (fkey, fval, funit, confidence, pid, src_id, src_body, now, now, agent),
                )
                action_label = "created"
            else:
                version = int(existing["version"]) + 1
                if existing["status"] == "current":
                    con.execute(
                        """
                        INSERT INTO fact_history (fact_key, version, old_value, new_value, reason, source_id, changed_by, changed_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (fkey, version, existing["value"], fval, "updated via remember", existing["source_id"], agent, now),
                    )
                    action_label = "superseded"
                else:
                    action_label = "recreated"
                con.execute(
                    """
                    UPDATE facts
                    SET value = ?, unit = ?, status = 'current', confidence = ?, project_id = ?,
                        source_id = ?, quote = ?, version = ?, updated_at = ?, updated_by = ?
                    WHERE key = ?
                    """,
                    (fval, funit, confidence, pid, src_id, src_body, version, now, agent, fkey),
                )

            _upsert_fts(
                con,
                entity="fact",
                ref_id=fkey,
                project_id=pid,
                kind="fact",
                title=f"{fkey} {fkey.replace('.', ' ').replace('_', ' ')}",
                body=f"{fval} {funit} {src_body}".strip(),
            )
            payload = {
                "op": "remember_fact",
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
            )
            con.commit()
            _retry_pending_ledger_scrub(con)
            return out

        # Record (note, preference, decision, checkpoint, action)
        if kind not in VALID_RECORD_KINDS:
            raise LedgerError(f"invalid kind {kind!r}; choose from {', '.join(VALID_RECORD_KINDS)} or 'fact'")
        body = text.strip()
        if not body:
            raise LedgerError("memory text cannot be empty")
        rec_title = _one_line(title or body)
        rec_status = _validate_writable_status(status or ("open" if kind == "action" else "active"))
        src_body = (source_text or body).strip()

        clean_rid = _validate_record_id(record_id) if record_id else None

        # Check live current-state idempotency (including source provenance, matching fact semantics):
        # 1. If record_id given -> check that exact row.
        # 2. Else -> check if an active (non-forgotten) row with exact same fields + provenance exists.
        existing = None
        if clean_rid:
            existing = con.execute(
                """
                SELECT r.*, s.author AS source_author, s.content AS source_content
                FROM records r JOIN sources s ON s.id = r.source_id
                WHERE r.id = ?
                """,
                (clean_rid,),
            ).fetchone()
        else:
            existing = con.execute(
                """
                SELECT r.*, s.author AS source_author, s.content AS source_content
                FROM records r JOIN sources s ON s.id = r.source_id
                WHERE r.kind = ? AND r.project_id = ? AND r.title = ? AND r.body = ?
                  AND r.status = ? AND r.confidence = ? AND r.next_step = ? AND r.due_date = ? AND r.owner = ?
                  AND s.content = ? AND s.author = ?
                  AND r.status != 'forgotten'
                ORDER BY r.updated_at DESC LIMIT 1
                """,
                (
                    kind, pid, rec_title, body, rec_status, confidence,
                    next_step.strip(), due_date.strip(), owner.strip(),
                    src_body, src_author,
                ),
            ).fetchone()

        if (
            existing is not None
            and existing["status"] != "forgotten"
            and existing["kind"] == kind
            and existing["project_id"] == pid
            and existing["title"] == rec_title
            and existing["body"] == body
            and existing["status"] == rec_status
            and existing["confidence"] == confidence
            and existing["next_step"] == next_step.strip()
            and existing["due_date"] == due_date.strip()
            and existing["owner"] == owner.strip()
            and existing["source_content"] == src_body
            and existing["source_author"] == src_author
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

        rid = clean_rid if clean_rid else _opaque_record_id(kind)
        src_id = _unique_source_id()
        _insert_source(
            con,
            source_id=src_id,
            kind=src_kind,
            author=src_author,
            title=f"Source for {kind} {rid}",
            content=src_body,
            location=source_location,
            project_id=pid,
            now=now,
        )

        if existing is None:
            version = 1
            con.execute(
                """
                INSERT INTO records (
                    id, kind, title, body, status, confidence, project_id, source_id,
                    next_step, due_date, owner, version, created_at, updated_at, updated_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    rid, kind, rec_title, body, rec_status, confidence, pid, src_id,
                    next_step.strip(), due_date.strip(), owner.strip(), now, now, agent,
                ),
            )
            action_label = "created"
        else:
            version = int(existing["version"]) + 1
            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, version, existing["title"], existing["body"], "updated via remember", existing["source_id"], agent, now),
            )
            con.execute(
                """
                UPDATE records
                SET kind = ?, title = ?, body = ?, status = ?, confidence = ?, project_id = ?,
                    source_id = ?, next_step = ?, due_date = ?, owner = ?, version = ?,
                    updated_at = ?, updated_by = ?
                WHERE id = ?
                """,
                (
                    kind, rec_title, body, rec_status, confidence, pid, src_id,
                    next_step.strip(), due_date.strip(), owner.strip(), version, now, agent, rid,
                ),
            )
            action_label = "updated"

        if rec_status == "forgotten":
            _delete_fts(con, "record", rid)
        else:
            _upsert_fts(
                con,
                entity="record",
                ref_id=rid,
                project_id=pid,
                kind=kind,
                title=rec_title,
                body=f"{body} {next_step.strip()}".strip(),
            )

        payload = {
            "op": "remember_record",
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
        )
        con.commit()
        _retry_pending_ledger_scrub(con)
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
    reason: str = "",
    confirmed: bool = False,
    source_text: str | None = None,
    author: str | None = None,
    agent: str = "assistant",
    expected_version: int | None = None,
    status: str | None = None,
    next_step: str | None = None,
    title: str | None = None,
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

    now = utc_now()
    src_author = (author or (cfg.principal if confirmed and cfg.principal else agent)).strip() or agent
    src_kind = "user" if confirmed else "agent"
    # Never inherit user_confirmed onto an unconfirmed agent replacement.
    new_conf = "user_confirmed" if confirmed else "agent_observed"

    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        fact = con.execute("SELECT * FROM facts WHERE key = ?", (target,)).fetchone()
        rec = con.execute("SELECT * FROM records WHERE id = ?", (target,)).fetchone()
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}: matches both a fact key and a record id")
        if fact is not None:
            _validate_fact_status(status)
            if fact["status"] == "forgotten":
                raise LedgerError(f"fact {target!r} was forgotten; use remember to store a fresh fact")
            if expected_version is not None and int(fact["version"]) != expected_version:
                raise LedgerError(f"version conflict on fact {target!r}: expected {expected_version}, got {fact['version']}")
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
                now=now,
            )
            con.execute(
                """
                INSERT INTO fact_history (fact_key, version, old_value, new_value, reason, source_id, changed_by, changed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (target, version, fact["value"], new_val, reason.strip(), fact["source_id"], agent, now),
            )
            con.execute(
                """
                UPDATE facts
                SET value = ?, confidence = ?, source_id = ?, quote = ?, version = ?, updated_at = ?, updated_by = ?
                WHERE key = ?
                """,
                (new_val, new_conf, src_id, src_body, version, now, agent, target),
            )
            _upsert_fts(
                con,
                entity="fact",
                ref_id=target,
                project_id=fact["project_id"],
                kind="fact",
                title=f"{target} {target.replace('.', ' ').replace('_', ' ')}",
                body=f"{new_val} {fact['unit']} {src_body}".strip(),
            )
            payload = {"op": "correct_fact", "key": target, "version": version}
            cid = _unique_change_id(agent, "corr")
            receipt = {
                "status": "applied",
                "action": "corrected",
                "entity": "fact",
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
            )
            con.commit()
            return out

        if rec is not None:
            if rec["status"] == "forgotten":
                raise LedgerError(f"record {target!r} was forgotten")
            if expected_version is not None and int(rec["version"]) != expected_version:
                raise LedgerError(f"version conflict on record {target!r}: expected {expected_version}, got {rec['version']}")
            version = int(rec["version"]) + 1
            rec_status = _validate_writable_status(status) if status is not None else rec["status"]
            nxt = next_step.strip() if next_step is not None else rec["next_step"]
            src_body = (source_text or f"Corrected {target}: {new_val}. {reason}".strip()).strip()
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
                now=now,
            )
            # Refresh auto-generated titles when body changes, while preserving explicit custom titles!
            if title is not None:
                new_title = _one_line(title)
            elif rec["title"] == _one_line(rec["body"]):
                new_title = _one_line(new_val)
            else:
                new_title = rec["title"]

            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (target, version, rec["title"], rec["body"], reason.strip(), rec["source_id"], agent, now),
            )
            con.execute(
                """
                UPDATE records
                SET title = ?, body = ?, status = ?, confidence = ?, source_id = ?, next_step = ?,
                    version = ?, updated_at = ?, updated_by = ?
                WHERE id = ?
                """,
                (new_title, new_val, rec_status, new_conf, src_id, nxt, version, now, agent, target),
            )
            _upsert_fts(
                con,
                entity="record",
                ref_id=target,
                project_id=rec["project_id"],
                kind=rec["kind"],
                title=new_title,
                body=f"{new_val} {nxt}".strip(),
            )
            payload = {"op": "correct_record", "id": target, "version": version}
            cid = _unique_change_id(agent, "corr")
            receipt = {
                "status": "applied",
                "action": "corrected",
                "entity": "record",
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
            )
            con.commit()
            return out

        raise LedgerError(f"no fact or record found with id/key {target!r}")
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()


def _retry_pending_ledger_scrub(con: sqlite3.Connection) -> None:
    """If an earlier contended forget left physical compaction pending, finish it cleanly once uncontended."""
    if has_pending_physical_scrub(con) is None:
        return
    try:
        con.execute("BEGIN IMMEDIATE")
        clear_pending_physical_scrub_in_tx(con)
        con.commit()
    except sqlite3.OperationalError:
        if con.in_transaction:
            con.rollback()
        return
    ok, detail = run_physical_vacuum_and_checkpoint(con)
    if not ok:
        set_pending_physical_scrub(con, detail)


def _finish_ledger_forget_scrub(
    con: sqlite3.Connection,
    *,
    change_id: str,
    base_receipt: dict,
    out: dict,
) -> dict:
    """Run physical VACUUM + WAL checkpoint after ledger forget commit; persist pending state and warn honestly if blocked."""
    ok, detail = run_physical_vacuum_and_checkpoint(con)
    out["physical_scrub_complete"] = ok
    if not ok:
        warning = f"logical deletion committed, but physical compaction deferred: {detail}"
        out["physical_scrub_warning"] = warning
        set_pending_physical_scrub(con, detail)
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


def forget(
    instance_dir: str | Path,
    target: str,
    *,
    reason: str = "",
    agent: str = "assistant",
) -> dict:
    """Redact and tombstone a fact, record, or session across ALL tables, histories, sources, write_log, and FTS5."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    target = target.strip()
    if not target:
        raise LedgerError("target id or key is required")

    # Session forget: acquire ledger lock FIRST so tombstone + audit log commit atomically
    # BEFORE deleting from sessions.sqlite3 (preventing lost audit receipts on lock contention).
    if ":" in target and not FACT_KEY_RE.match(target):
        from brill_brain.sessions.store import forget_session, session_exists

        sid = target.split("#", 1)[0].strip()
        now = utc_now()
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
                "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at) VALUES ('session', ?, ?, ?, ?)",
                (sid, reason.strip(), agent, now),
            )
            payload = {"op": "forget_session", "id": sid, "now": now}
            cid = _unique_change_id(agent, "fgt")
            base_receipt = {"status": "applied", "action": "forgotten", "entity": "session", "id": sid}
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
            )
            con.commit()
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()

        # Now purge session rows + write local tombstone + physical FTS5/WAL scrub in sessions.sqlite3.
        # H4: Report incomplete physical deletion honestly in BOTH returned dict and stored write_log receipt!
        try:
            fres = forget_session(instance_dir, sid)
            phys_ok = bool(fres.get("physical_scrub_complete", False))
            out["archive_purged"] = phys_ok
            out["physical_scrub_complete"] = phys_ok
            if not phys_ok:
                warning = (
                    f"session logically deleted and hidden from reads, but physical archive compaction "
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
            warning = (
                f"session tombstoned in ledger; reads hidden and sessions_query blocked until "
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
        return out

    now = utc_now()
    con = connect_rw(instance_dir)
    try:
        con.execute("BEGIN IMMEDIATE")
        fact = con.execute("SELECT key, source_id, version, status FROM facts WHERE key = ?", (target,)).fetchone()
        rec = con.execute("SELECT id, source_id, version, kind FROM records WHERE id = ?", (target,)).fetchone()
        if fact is not None and rec is not None:
            raise LedgerError(f"ambiguous target {target!r}: matches both a fact key and a record id")
        if fact is not None:
            hist_sources = {
                r["source_id"]
                for r in con.execute("SELECT source_id FROM fact_history WHERE fact_key = ?", (target,)).fetchall()
            }
            all_sources = {fact["source_id"], *hist_sources}
            version = int(fact["version"]) + 1
            con.execute(
                "UPDATE facts SET value = ?, unit = '', quote = '', status = 'forgotten', version = ?, updated_at = ?, updated_by = ? WHERE key = ?",
                (REDACTED_MARKER, version, now, agent, target),
            )
            con.execute(
                "UPDATE fact_history SET old_value = ?, new_value = ?, reason = ? WHERE fact_key = ?",
                (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, target),
            )
            _redact_sources(con, all_sources, now)
            con.execute(
                "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE target_type = 'fact' AND target_id = ?",
                (json.dumps({"status": "redacted", "entity": "fact", "id": target}), target),
            )
            _delete_fts(con, "fact", target)
            clear_pending_physical_scrub_in_tx(con)
            con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
            con.execute(
                "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at) VALUES ('fact', ?, ?, ?, ?)",
                (target, reason.strip(), agent, now),
            )
            payload = {"op": "forget_fact", "key": target, "version": version}
            cid = _unique_change_id(agent, "fgt")
            receipt = {"status": "applied", "action": "forgotten", "entity": "fact", "id": target, "version": version}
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
            )
            con.commit()
            return _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=receipt, out=out)

        if rec is not None:
            hist_sources = {
                r["source_id"]
                for r in con.execute("SELECT source_id FROM record_history WHERE record_id = ?", (target,)).fetchall()
            }
            all_sources = {rec["source_id"], *hist_sources}
            version = int(rec["version"]) + 1
            con.execute(
                """
                UPDATE records
                SET title = ?, body = ?, next_step = '', owner = '', due_date = '', status = 'forgotten',
                    version = ?, updated_at = ?, updated_by = ?
                WHERE id = ?
                """,
                (REDACTED_MARKER, REDACTED_MARKER, version, now, agent, target),
            )
            con.execute(
                "UPDATE record_history SET old_title = ?, old_body = ?, reason = ? WHERE record_id = ?",
                (REDACTED_MARKER, REDACTED_MARKER, REDACTED_MARKER, target),
            )
            _redact_sources(con, all_sources, now)
            con.execute(
                "UPDATE write_log SET intent = 'redacted', receipt_json = ? WHERE target_type = 'record' AND target_id = ?",
                (json.dumps({"status": "redacted", "entity": "record", "id": target}), target),
            )
            _delete_fts(con, "record", target)
            clear_pending_physical_scrub_in_tx(con)
            con.execute("INSERT INTO search_fts(search_fts) VALUES('rebuild')")
            con.execute(
                "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at) VALUES ('record', ?, ?, ?, ?)",
                (target, reason.strip(), agent, now),
            )
            payload = {"op": "forget_record", "id": target, "version": version}
            cid = _unique_change_id(agent, "fgt")
            receipt = {
                "status": "applied",
                "action": "forgotten",
                "entity": "record",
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
            )
            con.commit()
            return _finish_ledger_forget_scrub(con, change_id=cid, base_receipt=receipt, out=out)

        raise LedgerError(f"no fact, record, or session found with id/key {target!r}")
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
    title: str | None = None,
    where: str = "",
    action_id: str | None = None,
    action_status: str | None = None,
    agent: str = "assistant",
) -> dict:
    """Atomically record project state and optionally update one validated action in the same project."""
    cfg = load_config(instance_dir)
    if not cfg.allow_agent_writes:
        raise LedgerError("writes are disabled in brain.toml (allow_agent_writes = false)")
    pid = sanitize_name(project)
    summ = summary.strip()
    nxt = next_step.strip()
    if not summ or not nxt:
        raise LedgerError("summary and next_step are required")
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
        _ensure_project(con, pid, now=now)

        # Validate action_id strictly BEFORE mutating anything!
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
            if act_row["project_id"] != pid:
                raise LedgerError(
                    f"action {aid!r} belongs to project {act_row['project_id']!r}, not {pid!r}"
                )

        existing = con.execute("SELECT * FROM records WHERE id = ?", (rec_id,)).fetchone()
        # H5: Never overwrite an unrelated legacy record sharing rec-cp-<project> with a different kind or project!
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
            now=now,
        )
        if existing is None:
            cp_ver = 1
            con.execute(
                """
                INSERT INTO records (
                    id, kind, title, body, status, confidence, project_id, source_id,
                    next_step, due_date, owner, version, created_at, updated_at, updated_by
                ) VALUES (?, 'checkpoint', ?, ?, 'active', 'agent_observed', ?, ?, ?, '', ?, 1, ?, ?, ?)
                """,
                (rec_id, cp_title, body, pid, src_id, nxt, agent, now, now, agent),
            )
            cp_action = "created"
        else:
            cp_ver = int(existing["version"]) + 1
            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at)
                VALUES (?, ?, ?, ?, 'checkpoint update', ?, ?, ?)
                """,
                (rec_id, cp_ver, existing["title"], existing["body"], existing["source_id"], agent, now),
            )
            con.execute(
                """
                UPDATE records
                SET title = ?, body = ?, status = 'active', confidence = 'agent_observed', source_id = ?, next_step = ?,
                    version = ?, updated_at = ?, updated_by = ?
                WHERE id = ?
                """,
                (cp_title, body, src_id, nxt, cp_ver, now, agent, rec_id),
            )
            cp_action = "updated"

        _upsert_fts(con, entity="record", ref_id=rec_id, project_id=pid, kind="checkpoint", title=cp_title, body=body)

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
                now=now,
            )
            con.execute(
                """
                INSERT INTO record_history (record_id, version, old_title, old_body, reason, source_id, changed_by, changed_at)
                VALUES (?, ?, ?, ?, 'updated via checkpoint', ?, ?, ?)
                """,
                (act_row["id"], act_ver, act_row["title"], act_row["body"], act_row["source_id"], agent, now),
            )
            con.execute(
                """
                UPDATE records
                SET body = ?, status = ?, confidence = 'agent_observed', next_step = ?, source_id = ?, version = ?, updated_at = ?, updated_by = ?
                WHERE id = ?
                """,
                (summ, new_st, nxt, act_src_id, act_ver, now, agent, act_row["id"]),
            )
            _upsert_fts(
                con,
                entity="record",
                ref_id=act_row["id"],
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
            payload={"op": "checkpoint", "project": pid, "version": cp_ver, "action_id": action_id or ""},
            receipt=receipt,
            now=now,
        )
        con.commit()
        _retry_pending_ledger_scrub(con)
        return out
    except Exception:
        if con.in_transaction:
            con.rollback()
        raise
    finally:
        con.close()
