"""Command-line interface for brill-brain."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from brill_brain import __version__, doctor, ledger, mcp_server, search, setup_cmd
from brill_brain.config import ConfigError, default_ledger_name, resolve_instance, sanitize_name
from brill_brain.connect import HARNESSES, ConnectError, connect_all
from brill_brain.sessions.store import search_sessions, sessions_status, sync_sessions
from brill_brain.store import StoreError, backup_instance, init_instance


def _out(data, *, as_json: bool = False) -> None:
    if as_json or not isinstance(data, str):
        print(json.dumps(data, indent=2))
    else:
        print(data, end="" if data.endswith("\n") else "\n")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="brill-brain",
        description="Zero-model local SQLite memory ledger and cross-harness session archive.",
    )
    p.add_argument("--version", action="version", version=f"brill-brain {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("init", help="Create a new local brill-brain ledger.")
    sp.add_argument("--instance", help="Target directory (default ~/Brains/my-ledger).")
    sp.add_argument("--name", help="Ledger name slug (default <first-name>-ledger or my-ledger).")
    sp.add_argument("--principal", default="", help="Owner full name.")
    sp.add_argument("--timezone", help="IANA timezone name (auto-detected if omitted).")
    sp.add_argument("--import-sessions", action="store_true", help="Enable local past-session indexing.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("setup", help="Consent-first setup: create ledger, optionally connect harnesses and verify.")
    sp.add_argument("--name", default=None, help="Ledger name (default <first-name>-ledger from --principal, or my-ledger).")
    sp.add_argument("--dir", default="~/Brains", dest="base_dir", help="Parent folder for ledgers (default ~/Brains).")
    sp.add_argument("--principal", default="", help="Owner full name.")
    sp.add_argument("--timezone", help="IANA timezone name.")
    sp.add_argument("--no-connect", action="store_true", help="Create brain without modifying harness configs.")
    sp.add_argument("--import-sessions", action="store_true", help="Opt in to indexing local past sessions.")
    sp.add_argument("--agent", action="store_true", help="Agent mode (pairs cleanly with --json).")
    sp.add_argument("--yes", action="store_true", help="Apply planned changes after user consent.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("remember", help="Save a sourced preference, note, decision, action, or typed fact.")
    sp.add_argument("text", nargs="?", default="", help="Memory text (or value when --key is used).")
    sp.add_argument("--instance")
    sp.add_argument("--key", help="Dotted fact key (for example app.region).")
    sp.add_argument("--value", help="Typed fact value.")
    sp.add_argument("--unit", default="", help="Optional unit for numeric facts.")
    sp.add_argument("--kind", default="note", choices=["note", "preference", "decision", "checkpoint", "action", "fact"])
    sp.add_argument("--project", default="general")
    sp.add_argument("--title")
    sp.add_argument("--source", dest="source_text", help="Optional exact source text or quote.")
    sp.add_argument("--confirmed", action="store_true", help="Mark as user-confirmed truth rather than agent observation.")
    sp.add_argument("--author")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--next", dest="next_step", default="")
    sp.add_argument("--due", dest="due_date", default="")
    sp.add_argument("--owner", default="")
    sp.add_argument("--status")
    sp.add_argument("--id", dest="record_id")
    sp.add_argument("--change-id", dest="change_id")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("correct", help="Supersede an existing fact or update an existing record cleanly.")
    sp.add_argument("target", help="Fact key or record id.")
    sp.add_argument("new_value", help="Replacement value or body.")
    sp.add_argument("--instance")
    sp.add_argument("--reason", default="")
    sp.add_argument("--title")
    sp.add_argument("--confirmed", action="store_true")
    sp.add_argument("--status")
    sp.add_argument("--next", dest="next_step")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("forget", help="Redact and tombstone a fact, record, or past session.")
    sp.add_argument("target", help="Fact key, record id, or harness:session_id.")
    sp.add_argument("--instance")
    sp.add_argument("--reason", default="")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("checkpoint", help="Record current project state and next step.")
    sp.add_argument("--instance")
    sp.add_argument("--project", required=True)
    sp.add_argument("--summary", required=True)
    sp.add_argument("--next", dest="next_step", required=True)
    sp.add_argument("--title")
    sp.add_argument("--where", default="")
    sp.add_argument("--action", dest="action_id")
    sp.add_argument("--status", dest="action_status")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--json", action="store_true", dest="as_json")

    for cname, chelp in (("toc", "Print deterministic Brain Table of Contents."), ("brief", "Print brain overview and TOC.")):
        sp = sub.add_parser(cname, help=chelp)
        sp.add_argument("--instance")
        sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("search", help="Zero-model FTS5 search with synonym expansion.")
    sp.add_argument("query")
    sp.add_argument("--instance")
    sp.add_argument("--entities", help="Comma-separated: fact,record,project,source,session")
    sp.add_argument("--project")
    sp.add_argument("--limit", type=int, default=8)
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("fact-get", help="Fetch one fact (detailed) or prefix.* (compact by default).")
    sp.add_argument("key")
    sp.add_argument("--instance")
    sp.add_argument("--detail", action="store_true")
    sp.add_argument("--limit", type=int, default=100)
    sp.add_argument("--history-limit", type=int, default=20, dest="history_limit")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("query", help="Structured filter query over record, fact, project, or write_log.")
    sp.add_argument("entity", choices=["record", "fact", "project", "write_log"])
    sp.add_argument("--instance")
    sp.add_argument("--project", dest="project_id")
    sp.add_argument("--kind")
    sp.add_argument("--status")
    sp.add_argument("--contains")
    sp.add_argument("--prefix")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("get", help="Fetch one fact, record, project, source, or session by id/key.")
    sp.add_argument("entity", choices=["fact", "record", "project", "source", "session"])
    sp.add_argument("id")
    sp.add_argument("--instance")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("sessions", help="Manage cross-harness session archive.")
    ssub = sp.add_subparsers(dest="sessions_cmd", required=True)
    for sc in ("sync", "status"):
        ssp = ssub.add_parser(sc)
        ssp.add_argument("--instance")
        if sc == "sync":
            ssp.add_argument("--force", action="store_true", help="Sync even if brain.toml has record=false.")
        ssp.add_argument("--json", action="store_true", dest="as_json")
    ssp = ssub.add_parser("search")
    ssp.add_argument("query")
    ssp.add_argument("--instance")
    ssp.add_argument("--limit", type=int, default=5)
    ssp.add_argument("--json", action="store_true", dest="as_json")
    ssp = ssub.add_parser("forget")
    ssp.add_argument("session_id")
    ssp.add_argument("--instance")
    ssp.add_argument("--reason", default="")
    ssp.add_argument("--agent", default="assistant")
    ssp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("connect", help="Connect or disconnect local agent harnesses via MCP.")
    sp.add_argument("target", choices=["all", *HARNESSES])
    sp.add_argument("--instance")
    sp.add_argument("--remove", action="store_true")
    sp.add_argument("--yes", action="store_true", help="Apply changes (without --yes, shows dry-run plan).")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("doctor", help="Check brain health, MCP handshake, harness configs, and optional smoke test.")
    sp.add_argument("--instance")
    sp.add_argument("--smoke", action="store_true")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("backup", help="Create a consistent SQLite backup tarball.")
    sp.add_argument("--instance")
    sp.add_argument("--out", required=True)
    sp.add_argument("--label", default="backup")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("serve", help="Run the read-only stdio MCP server.")
    sp.add_argument("--instance", required=True)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    try:
        if ns.cmd == "serve":
            return mcp_server.serve(resolve_instance(ns.instance))

        if ns.cmd == "init":
            env_inst = os.environ.get("BRILL_BRAIN_INSTANCE", "").strip()
            if ns.instance:
                inst = resolve_instance(ns.instance)
                init_name = ns.name
            elif env_inst:
                inst = Path(env_inst).expanduser().resolve()
                init_name = ns.name
            else:
                init_name = sanitize_name(ns.name) if ns.name else default_ledger_name(ns.principal)
                inst = (Path.home() / "Brains" / init_name).resolve()
            res = init_instance(
                inst,
                name=init_name,
                principal=ns.principal,
                timezone_name=ns.timezone,
                record_sessions=ns.import_sessions,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "setup":
            res = setup_cmd.run_setup(
                name=ns.name,
                base_dir=ns.base_dir,
                principal=ns.principal,
                timezone_name=ns.timezone,
                connect=not ns.no_connect,
                import_sessions=ns.import_sessions,
                yes=ns.yes,
            )
            _out(res, as_json=ns.as_json or ns.agent)
            if not res.get("applied"):
                return 0
            return 0 if res["status"] in ("verified", "restart_required", "partial") else 1

        inst = resolve_instance(getattr(ns, "instance", None))

        if ns.cmd == "remember":
            res = ledger.remember(
                inst,
                ns.text,
                key=ns.key,
                value=ns.value,
                unit=ns.unit,
                kind=ns.kind,
                project=ns.project,
                title=ns.title,
                source_text=ns.source_text,
                confirmed=ns.confirmed,
                author=ns.author,
                agent=ns.agent,
                record_id=ns.record_id,
                next_step=ns.next_step,
                due_date=ns.due_date,
                owner=ns.owner,
                status=ns.status,
                change_id=ns.change_id,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "correct":
            res = ledger.correct(
                inst,
                ns.target,
                ns.new_value,
                reason=ns.reason,
                title=ns.title,
                confirmed=ns.confirmed,
                agent=ns.agent,
                status=ns.status,
                next_step=ns.next_step,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "forget":
            res = ledger.forget(inst, ns.target, reason=ns.reason, agent=ns.agent)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "checkpoint":
            res = ledger.checkpoint(
                inst,
                project=ns.project,
                summary=ns.summary,
                next_step=ns.next_step,
                title=ns.title,
                where=ns.where,
                action_id=ns.action_id,
                action_status=ns.action_status,
                agent=ns.agent,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "toc":
            toc = search.build_toc(inst)
            _out({"toc": toc, "bytes": len(toc.encode("utf-8"))} if ns.as_json else toc, as_json=ns.as_json)
            return 0

        if ns.cmd == "brief":
            res = search.brief(inst)
            _out(res if ns.as_json else res["toc"], as_json=ns.as_json)
            return 0

        if ns.cmd == "search":
            ents = [e.strip() for e in ns.entities.split(",") if e.strip()] if ns.entities else None
            res = search.search(inst, ns.query, entities=ents, project=ns.project, limit=ns.limit)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "fact-get":
            res = search.fact_get(inst, ns.key, detail=ns.detail, limit=ns.limit, history_limit=ns.history_limit)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "query":
            flt = {k: v for k, v in (
                ("project_id", ns.project_id),
                ("kind", ns.kind),
                ("status", ns.status),
                ("contains", ns.contains),
                ("prefix", ns.prefix),
            ) if v is not None}
            res = search.records_query(inst, ns.entity, filters=flt, limit=ns.limit)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "get":
            res = search.get_item(inst, ns.entity, ns.id)
            _out(res, as_json=True)
            return 0 if res.get("found") else 1

        if ns.cmd == "sessions":
            if ns.sessions_cmd == "sync":
                res = sync_sessions(inst, force=ns.force)
            elif ns.sessions_cmd == "status":
                res = sessions_status(inst)
            elif ns.sessions_cmd == "search":
                res = {"query": ns.query, "sessions": search_sessions(inst, ns.query, limit=ns.limit)}
            else:
                # Route session deletion through ledger.forget so redactions + audit receipts stay consistent!
                res = ledger.forget(inst, ns.session_id, reason=ns.reason, agent=ns.agent)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "connect":
            targets = None if ns.target == "all" else [ns.target]
            res = connect_all(inst, targets=targets, remove=ns.remove, dry_run=not ns.yes)
            _out(res, as_json=True)
            return 0 if res["overall"] in ("verified", "restart_required", "partial", "planned", "removed") else 1

        if ns.cmd == "doctor":
            res = doctor.run_doctor(inst, smoke=ns.smoke)
            _out(res, as_json=True)
            return 0 if res["ok"] else 1

        if ns.cmd == "backup":
            res = backup_instance(inst, ns.out, label=ns.label)
            _out(res, as_json=True)
            return 0

    except (ConfigError, StoreError, ledger.LedgerError, ConnectError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
