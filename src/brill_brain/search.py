"""Zero-model SQLite retrieval: deterministic UTF-8 byte-bounded TOC, wording-expanded FTS5 search
(covering facts, records, projects, sources, and sessions), compact fact_get, structured records_query,
and full item lookup with explicit truncation disclosure.
"""
from __future__ import annotations

import sqlite3
from collections import Counter, defaultdict
from pathlib import Path

from brill_brain import wording
from brill_brain.config import load_config
from brill_brain.store import connect_ro

MAX_LIMIT = 100
DEFAULT_LIMIT = 8
MAX_TOC_BYTES = 4096


def _fts_quote(term: str) -> str:
    clean = term.replace('"', "").strip()
    return f'"{clean}"' if clean else ""


def _build_fts_expr(groups: list[tuple[tuple[str, ...], tuple[str, ...]]], *, require_all: bool) -> str:
    clauses: list[str] = []
    for lit, syns in groups:
        terms = [_fts_quote(t) for t in (*lit, *syns) if t]
        terms = [t for t in terms if t]
        if not terms:
            continue
        clauses.append("(" + " OR ".join(terms) + ")" if len(terms) > 1 else terms[0])
    if not clauses:
        return ""
    return (" AND " if require_all else " OR ").join(clauses)


def _trim_utf8_bytes(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    suffix = "\n... (truncated at 4 KB)\n"
    budget = max(0, max_bytes - len(suffix.encode("utf-8")))
    cut = raw[:budget].decode("utf-8", errors="ignore").rstrip()
    return cut + suffix


def build_toc(instance_dir: str | Path) -> str:
    """Build a compact (<= 4096 UTF-8 bytes), 100% deterministic Brain Table of Contents directly from SQLite."""
    cfg = load_config(instance_dir)
    con = connect_ro(instance_dir)
    try:
        projects = con.execute(
            "SELECT id, title, parent_id FROM projects WHERE status = 'active' ORDER BY id"
        ).fetchall()
        facts = con.execute(
            "SELECT key, value, confidence FROM facts WHERE status = 'current' ORDER BY key"
        ).fetchall()
        records = con.execute(
            "SELECT id, kind, status, project_id, title FROM records WHERE status != 'forgotten' ORDER BY updated_at DESC"
        ).fetchall()
        write_count = int(con.execute("SELECT count(*) FROM write_log").fetchone()[0])
    finally:
        con.close()

    sess_line = "Sessions: off (enable `[sessions] record = true` in brain.toml after user consent)."
    if cfg.sessions.record:
        from brill_brain.sessions.store import sessions_status

        st = sessions_status(instance_dir)
        by_h = ", ".join(f"{h}:{c}" for h, c in sorted(st.get("by_harness", {}).items())) or "none indexed yet"
        sess_line = f"Sessions: {st.get('sessions', 0)} sessions, {st.get('messages', 0)} messages ({by_h})."

    if not facts and not records:
        return _trim_utf8_bytes(
            "\n".join([
                f"# {cfg.name} — Brain Table of Contents (empty brain)",
                "",
                "This brain is newly created and currently holds 0 facts and 0 records.",
                sess_line,
                "",
                "## Day-1 Quick Start for Agents",
                "- Save a user preference: `brill-brain remember \"<preference>\" --kind preference --project personal`",
                "- Save a confirmed fact: `brill-brain remember --key \"app.region\" --value \"us-west-2\" --confirmed`",
                "- Save a project checkpoint: `brill-brain checkpoint --project <id> --summary \"...\" --next \"...\"`",
                "- Correct or supersede later: `brill-brain correct <key-or-id> \"<new value>\" --reason \"...\"`",
                "- Forget and redact: `brill-brain forget <key-or-id>`",
                "",
                "Tools available over MCP: `toc`, `brief`, `search`, `fact_get`, `records_query`, `get`, `sessions_query`.",
            ]) + "\n",
            MAX_TOC_BYTES,
        )

    by_parent: dict[str | None, list[sqlite3.Row]] = defaultdict(list)
    for row in projects:
        by_parent[row["parent_id"]].append(row)
    proj_lines: list[str] = []
    for root in by_parent[None][:20]:
        kids = by_parent.get(root["id"], [])
        if kids:
            kid_s = ", ".join(f"{k['id']} ({k['title']})" for k in kids[:8])
            proj_lines.append(f"- {root['id']} ({root['title']}): {kid_s}")
        else:
            proj_lines.append(f"- {root['id']} ({root['title']})")

    by_pref: dict[str, list[str]] = defaultdict(list)
    for row in facts:
        pref = row["key"].split(".", 1)[0]
        by_pref[pref].append(row["key"])
    fact_lines: list[str] = []
    for pref, keys in sorted(by_pref.items(), key=lambda kv: -len(kv[1]))[:15]:
        if len(keys) <= 5:
            fact_lines.append(f"- `{pref}.*` ({len(keys)}): {', '.join(keys)}")
        else:
            sub: Counter[str] = Counter()
            for k in keys:
                for seg in k.split(".")[1:]:
                    for tok in seg.split("_"):
                        if len(tok) >= 3 and tok not in {"and", "the", "for", "status"}:
                            sub[tok] += 1
            themes = ", ".join(tok for tok, _ in sub.most_common(8))
            fact_lines.append(f"- `{pref}.*` ({len(keys)}): {themes}")

    kind_counts = Counter(r["kind"] for r in records)
    open_actions = [r for r in records if r["kind"] == "action" and r["status"] in ("open", "waiting")]
    recent_prefs = [r for r in records if r["kind"] == "preference"][:5]
    recent_decisions = [r for r in records if r["kind"] == "decision"][:5]

    lines = [
        f"# {cfg.name} — Brain Table of Contents",
        f"Ledger: {len(facts)} current facts, {len(records)} active records ({write_count} logged writes).",
        sess_line,
        "",
        "## Read Tools",
        "- `fact_get(key, detail?)`: exact key or `prefix.*` (compact summary by default; `detail: true` for quotes/history).",
        "- `search(query, entities?, limit?)`: FTS5 + synonym expansion (`mfa`/`2fa`, word families). Use 2 to 5 crisp content words.",
        "- `records_query(entity, filters?, limit?)`: filter `record`, `fact`, `project` by `project_id`, `kind`, `status`, `contains`.",
        "- Skip brain calls on generic coding questions unrelated to this user or their projects.",
        "",
        "## Active Projects",
        *(proj_lines or ["- general (General)"]),
    ]

    if fact_lines:
        lines.extend(["", f"## Verified Fact Namespaces ({len(facts)} current)", *fact_lines])

    rec_summary = ", ".join(f"{k}:{v}" for k, v in sorted(kind_counts.items()))
    lines.extend(["", f"## Records ({rec_summary or 'none'})"])
    if recent_prefs:
        lines.append("- Preferences: " + "; ".join(r["title"][:60] for r in recent_prefs))
    if recent_decisions:
        lines.append("- Recent decisions: " + "; ".join(r["title"][:60] for r in recent_decisions))
    if open_actions:
        lines.append(
            f"- Open actions ({len(open_actions)}): "
            + "; ".join(f"{r['id']} [{r['project_id']}] {r['title'][:50]}" for r in open_actions[:5])
        )

    return _trim_utf8_bytes("\n".join(lines) + "\n", MAX_TOC_BYTES)


def brief(instance_dir: str | Path) -> dict:
    """Return a structured overview plus the deterministic TOC."""
    cfg = load_config(instance_dir)
    con = connect_ro(instance_dir)
    try:
        facts_n = int(con.execute("SELECT count(*) FROM facts WHERE status = 'current'").fetchone()[0])
        recs_n = int(con.execute("SELECT count(*) FROM records WHERE status != 'forgotten'").fetchone()[0])
        projs_n = int(con.execute("SELECT count(*) FROM projects WHERE status = 'active'").fetchone()[0])
        open_act = int(
            con.execute(
                "SELECT count(*) FROM records WHERE kind = 'action' AND status IN ('open', 'waiting')"
            ).fetchone()[0]
        )
        last = con.execute("SELECT seq, created_at, agent, op FROM write_log ORDER BY seq DESC LIMIT 1").fetchone()
    finally:
        con.close()
    return {
        "name": cfg.name,
        "principal": cfg.principal,
        "timezone": cfg.timezone,
        "counts": {
            "projects": projs_n,
            "facts": facts_n,
            "records": recs_n,
            "open_actions": open_act,
        },
        "last_write": dict(last) if last else None,
        "toc": build_toc(instance_dir),
    }


def fact_get(
    instance_dir: str | Path,
    key: str,
    *,
    detail: bool = False,
    limit: int = MAX_LIMIT,
    history_limit: int = 20,
) -> dict:
    """Fetch a single fact (with full source content & history disclosure) or a compact prefix wildcard listing."""
    k = str(key or "").strip()
    if not k:
        return {"key": k, "compact": False, "total": 0, "truncated": False, "facts": []}
    cap = max(1, min(int(limit), MAX_LIMIT))
    hcap = max(1, min(int(history_limit), 200))
    is_prefix = k.endswith("*")
    prefix = k[:-1] if is_prefix else k

    con = connect_ro(instance_dir)
    try:
        if is_prefix:
            like = prefix.replace("%", "").replace("_", r"\_") + "%"
            total = int(
                con.execute(
                    "SELECT count(*) FROM facts WHERE status = 'current' AND key LIKE ? ESCAPE '\\'",
                    (like,),
                ).fetchone()[0]
            )
            rows = con.execute(
                """
                SELECT f.*, s.author AS source_author, s.kind AS source_kind, s.content AS source_content
                FROM facts f JOIN sources s ON s.id = f.source_id
                WHERE f.status = 'current' AND f.key LIKE ? ESCAPE '\\'
                ORDER BY f.key LIMIT ?
                """,
                (like, cap),
            ).fetchall()
        else:
            rows = con.execute(
                """
                SELECT f.*, s.author AS source_author, s.kind AS source_kind, s.content AS source_content
                FROM facts f JOIN sources s ON s.id = f.source_id
                WHERE f.key = ? AND f.status = 'current'
                """,
                (prefix,),
            ).fetchall()
            total = len(rows)

        items = []
        want_detail = detail or (not is_prefix)
        any_history_truncated = False
        for row in rows:
            item = {
                "key": row["key"],
                "value": row["value"],
                "unit": row["unit"],
                "confidence": row["confidence"],
                "project_id": row["project_id"],
                "version": row["version"],
                "updated_at": row["updated_at"],
            }
            if want_detail:
                htotal = int(
                    con.execute("SELECT count(*) FROM fact_history WHERE fact_key = ?", (row["key"],)).fetchone()[0]
                )
                hist = con.execute(
                    "SELECT version, old_value, new_value, reason, changed_by, changed_at FROM fact_history WHERE fact_key = ? ORDER BY version DESC LIMIT ?",
                    (row["key"], hcap),
                ).fetchall()
                item["source_id"] = row["source_id"]
                item["source_author"] = row["source_author"]
                item["source_kind"] = row["source_kind"]
                item["quote"] = row["quote"]
                item["source_content"] = row["source_content"]
                item["updated_by"] = row["updated_by"]
                item["history_total"] = htotal
                item["history_truncated"] = htotal > len(hist)
                if item["history_truncated"]:
                    any_history_truncated = True
                item["history"] = [dict(h) for h in hist]
            items.append(item)
    finally:
        con.close()

    return {
        "key": k,
        "compact": not want_detail,
        "total": total,
        "truncated": (total > len(items)) or any_history_truncated,
        "facts": items,
    }


def records_query(
    instance_dir: str | Path,
    entity: str = "record",
    *,
    filters: dict | None = None,
    limit: int = 50,
) -> dict:
    """Structured filter queries over record, fact, project, or write_log (no raw SQL)."""
    ent = str(entity or "record").strip().lower()
    flt = filters if isinstance(filters, dict) else {}
    cap = max(1, min(int(limit), MAX_LIMIT))

    con = connect_ro(instance_dir)
    try:
        where: list[str] = []
        params: list = []

        if ent == "record":
            where.append("status != 'forgotten'")
            if flt.get("project_id"):
                where.append("project_id = ?")
                params.append(str(flt["project_id"]))
            if flt.get("kind"):
                where.append("kind = ?")
                params.append(str(flt["kind"]))
            if flt.get("status"):
                st = flt["status"]
                if isinstance(st, list):
                    marks = ",".join("?" for _ in st)
                    where.append(f"status IN ({marks})")
                    params.extend(str(x) for x in st)
                else:
                    where.append("status = ?")
                    params.append(str(st))
            if flt.get("owner"):
                where.append("owner = ?")
                params.append(str(flt["owner"]))
            if flt.get("contains"):
                pat = f"%{flt['contains']}%"
                where.append("(title LIKE ? OR body LIKE ?)")
                params.extend([pat, pat])
            sql = (
                "SELECT id, kind, title, body, status, confidence, project_id, source_id, next_step, due_date, owner, version, updated_at "
                f"FROM records WHERE {' AND '.join(where)} ORDER BY updated_at DESC LIMIT ?"
            )
            rows = [dict(r) for r in con.execute(sql, (*params, cap)).fetchall()]
        elif ent == "fact":
            where.append("status = 'current'")
            if flt.get("project_id"):
                where.append("project_id = ?")
                params.append(str(flt["project_id"]))
            if flt.get("confidence"):
                where.append("confidence = ?")
                params.append(str(flt["confidence"]))
            if flt.get("prefix"):
                where.append("key LIKE ?")
                params.append(f"{flt['prefix']}%")
            sql = (
                "SELECT key, value, unit, confidence, project_id, version, updated_at "
                f"FROM facts WHERE {' AND '.join(where)} ORDER BY key LIMIT ?"
            )
            rows = [dict(r) for r in con.execute(sql, (*params, cap)).fetchall()]
        elif ent == "project":
            if flt.get("status"):
                where.append("status = ?")
                params.append(str(flt["status"]))
            clause = f"WHERE {' AND '.join(where)}" if where else ""
            rows = [
                dict(r)
                for r in con.execute(
                    f"SELECT id, title, parent_id, status, description, updated_at FROM projects {clause} ORDER BY id LIMIT ?",
                    (*params, cap),
                ).fetchall()
            ]
        elif ent == "write_log":
            if flt.get("target_id"):
                where.append("target_id = ?")
                params.append(str(flt["target_id"]))
            clause = f"WHERE {' AND '.join(where)}" if where else ""
            rows = [
                dict(r)
                for r in con.execute(
                    f"SELECT seq, change_id, agent, intent, op, target_type, target_id, payload_sha256, created_at FROM write_log {clause} ORDER BY seq DESC LIMIT ?",
                    (*params, cap),
                ).fetchall()
            ]
        else:
            raise ValueError(f"unsupported entity {ent!r}; use record, fact, project, or write_log")
    finally:
        con.close()

    return {"entity": ent, "count": len(rows), "rows": rows}


def get_item(instance_dir: str | Path, entity: str, item_id: str) -> dict:
    """Fetch a single fact, record, project, source, or session with full context."""
    ent = str(entity or "").strip().lower()
    iid = str(item_id or "").strip()
    if ent == "fact":
        res = fact_get(instance_dir, iid, detail=True)
        return {"entity": "fact", "found": bool(res["facts"]), "item": res["facts"][0] if res["facts"] else None}
    if ent == "session":
        from brill_brain.sessions.store import get_session

        return get_session(instance_dir, iid)

    con = connect_ro(instance_dir)
    try:
        if ent == "record":
            row = con.execute(
                """
                SELECT r.*, s.author AS source_author, s.kind AS source_kind, s.content AS source_content
                FROM records r JOIN sources s ON s.id = r.source_id
                WHERE r.id = ? AND r.status != 'forgotten' AND s.redacted_at IS NULL
                """,
                (iid,),
            ).fetchone()
            return {"entity": "record", "found": row is not None, "item": dict(row) if row else None}
        if ent == "source":
            row = con.execute("SELECT * FROM sources WHERE id = ? AND redacted_at IS NULL", (iid,)).fetchone()
            return {"entity": "source", "found": row is not None, "item": dict(row) if row else None}
        if ent == "project":
            row = con.execute("SELECT * FROM projects WHERE id = ?", (iid,)).fetchone()
            return {"entity": "project", "found": row is not None, "item": dict(row) if row else None}
        raise ValueError(f"unsupported entity {ent!r}")
    finally:
        con.close()


def search(
    instance_dir: str | Path,
    query: str,
    *,
    entities: list[str] | None = None,
    project: str | None = None,
    limit: int = DEFAULT_LIMIT,
) -> dict:
    """Zero-model SQLite FTS5 search with wording.py synonym/family expansion.

    Covers facts, records, projects, sources, and (when requested) sessions.
    Returns explicit empty lists when nothing matches instead of padding weak noise.
    """
    q = str(query or "").strip()
    cap = max(1, min(int(limit), MAX_LIMIT))
    wanted = [str(e).strip().lower() for e in (entities or ["fact", "record", "project", "source"])]
    want_sessions = "session" in wanted
    ledger_entities = [e for e in wanted if e in ("fact", "record", "project", "source")]

    if not q:
        return {"query": q, "expanded_terms": [], "hits": [], "sessions": []}

    groups = wording.query_groups(q)
    if not groups:
        raw_words = [w for w in wording.words(q) if len(w) >= 2][:6]
        groups = [((w,), ()) for w in raw_words]
    if not groups:
        return {"query": q, "expanded_terms": [], "hits": [], "sessions": []}

    expanded_preview = [list(lit[:2] + syns[:2]) for lit, syns in groups]
    hits: list[dict] = []

    if ledger_entities:
        con = connect_ro(instance_dir)
        try:
            seen_keys: set[tuple[str, str]] = set()
            passes = [True] + ([False] if len(groups) > 1 else [])
            for req_all in passes:
                if len(hits) >= cap:
                    break
                expr = _build_fts_expr(groups, require_all=req_all)
                if not expr:
                    continue
                ent_marks = ",".join("?" for _ in ledger_entities)
                sql_where = ["search_fts MATCH ?", f"entity IN ({ent_marks})"]
                params: list = [expr, *ledger_entities]
                if project:
                    sql_where.append("project_id = ?")
                    params.append(project)
                sql = (
                    "SELECT entity, ref_id, project_id, kind, title, "
                    "snippet(search_fts, 5, '[', ']', '...', 24) AS snippet, "
                    "bm25(search_fts, 0.0, 0.0, 0.0, 0.0, 4.0, 1.0) AS rank "
                    f"FROM search_fts WHERE {' AND '.join(sql_where)} "
                    "ORDER BY rank LIMIT ?"
                )
                try:
                    rows = con.execute(sql, (*params, cap * 2)).fetchall()
                except sqlite3.OperationalError:
                    rows = []
                for row in rows:
                    k = (row["entity"], row["ref_id"])
                    if k in seen_keys:
                        continue
                    seen_keys.add(k)
                    item = {
                        "entity": row["entity"],
                        "id": row["ref_id"],
                        "kind": row["kind"],
                        "project_id": row["project_id"],
                        "title": row["title"],
                        "snippet": row["snippet"],
                        "score": round(-float(row["rank"]) + (2.0 if req_all else 0.0), 3),
                        "match_mode": "all_terms" if req_all else "any_term",
                    }
                    if row["entity"] == "fact":
                        frow = con.execute(
                            "SELECT value, unit, confidence, source_id, updated_at FROM facts WHERE key = ? AND status = 'current'",
                            (row["ref_id"],),
                        ).fetchone()
                        if frow is None:
                            continue
                        item["value"] = frow["value"]
                        item["unit"] = frow["unit"]
                        item["confidence"] = frow["confidence"]
                        item["source_id"] = frow["source_id"]
                        item["updated_at"] = frow["updated_at"]
                    elif row["entity"] == "record":
                        rrow = con.execute(
                            "SELECT status, confidence, source_id, updated_at FROM records WHERE id = ? AND status != 'forgotten'",
                            (row["ref_id"],),
                        ).fetchone()
                        if rrow is None:
                            continue
                        item["status"] = rrow["status"]
                        item["confidence"] = rrow["confidence"]
                        item["source_id"] = rrow["source_id"]
                        item["updated_at"] = rrow["updated_at"]
                    elif row["entity"] == "source":
                        srow = con.execute(
                            "SELECT author, kind, created_at FROM sources WHERE id = ? AND redacted_at IS NULL",
                            (row["ref_id"],),
                        ).fetchone()
                        if srow is None:
                            continue
                        is_current = (
                            con.execute(
                                "SELECT 1 FROM facts WHERE source_id = ? AND status = 'current' LIMIT 1",
                                (row["ref_id"],),
                            ).fetchone() is not None
                            or con.execute(
                                "SELECT 1 FROM records WHERE source_id = ? AND status != 'forgotten' LIMIT 1",
                                (row["ref_id"],),
                            ).fetchone() is not None
                        )
                        item["author"] = srow["author"]
                        item["created_at"] = srow["created_at"]
                        item["historical"] = not is_current
                    hits.append(item)
                    if len(hits) >= cap:
                        break
        finally:
            con.close()

    sessions_out: list[dict] = []
    if want_sessions:
        from brill_brain.sessions.store import search_sessions

        sessions_out = search_sessions(instance_dir, q, limit=cap)

    return {
        "query": q,
        "expanded_terms": expanded_preview,
        "hits": hits,
        "sessions": sessions_out,
    }
