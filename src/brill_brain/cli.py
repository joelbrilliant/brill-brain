"""Command-line interface for brill-brain."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from brill_brain import BrillBrainError, __version__

_CONNECT_HARNESSES = ("codex", "antigravity", "t3", "cursor", "claude", "gemini", "hermes", "grok")


def _out(data, *, as_json: bool = False) -> None:
    if as_json or not isinstance(data, str):
        print(json.dumps(data, indent=2))
    else:
        print(data, end="" if data.endswith("\n") else "\n")


def _welcome_text() -> str:
    return (
        f"brill-brain {__version__} - local SQLite memory ledger and session archive.\n\n"
        "Quick start:\n"
        "  brill-brain setup --principal \"Your Name\" --yes   Create a personal vault and wire local MCP harnesses\n"
        "  brill-brain remember \"Prefer concise replies.\" --kind preference --confirmed\n"
        "  brill-brain recall \"What are my preferences?\"     Silence-first recall\n"
        "  brill-brain forget <key-or-id> --everywhere       Physical SQLite + FTS5 erasure with proof\n"
        "  brill-brain overview                              One-screen summary of active memory\n"
        "  brill-brain doctor --smoke                        Check health, MCP handshake, and round-trip smoke\n\n"
        "Vault discovery:\n"
        "  Pass --instance <dir> or set BRILL_BRAIN_INSTANCE. When omitted, a single ledger in ~/Brains is auto-selected.\n\n"
        "Run `brill-brain --help` for all commands or `brill-brain <cmd> --help` for options.\n"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="brill-brain",
        description=(
            "Zero-model local SQLite memory ledger and cross-harness session archive. "
            "Pass --instance <dir> or set BRILL_BRAIN_INSTANCE (a single ledger under ~/Brains is auto-selected)."
        ),
    )
    p.add_argument("--version", action="version", version=f"brill-brain {__version__}")
    sub = p.add_subparsers(dest="cmd", required=False)

    sp = sub.add_parser("init", help="Create a new local brill-brain ledger.")
    sp.add_argument("--instance", help="Target directory (default ~/Brains/my-ledger).")
    sp.add_argument("--name", help="Ledger name slug (default <first-name>-ledger or my-ledger).")
    sp.add_argument("--principal", default="", help="Owner full name.")
    sp.add_argument("--timezone", help="IANA timezone name (auto-detected if omitted).")
    sp.add_argument("--scope", default="shared", choices=["personal", "work", "shared"], help="Vault trust boundary scope.")
    sp.add_argument("--import-sessions", action="store_true", help="Enable local past-session indexing.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("migrate", help="Upgrade a schema v1 SQLite ledger atomically to schema v2.")
    sp.add_argument("--instance")
    sp.add_argument("--no-backup", action="store_true", help="Skip creating brain.sqlite3.v1.bak before migrating.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("setup", help="Consent-first setup: create ledger, optionally connect harnesses and verify.")
    sp.add_argument("--name", default=None, help="Ledger name (default <first-name>-ledger from --principal, or my-ledger).")
    sp.add_argument("--dir", default="~/Brains", dest="base_dir", help="Parent folder for ledgers (default ~/Brains).")
    sp.add_argument("--principal", default="", help="Owner full name.")
    sp.add_argument("--timezone", help="IANA timezone name.")
    sp.add_argument(
        "--scope",
        default=None,
        choices=["personal", "work", "shared"],
        help="Vault trust boundary (default 'personal' on new vaults; use --scope work --name work-ledger for a separate physical work vault).",
    )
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
    sp.add_argument(
        "--kind",
        default="note",
        choices=["note", "preference", "decision", "checkpoint", "action", "fact", "constraint", "task", "hypothesis", "episode"],
    )
    sp.add_argument("--project", default="general")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--subject")
    sp.add_argument("--title")
    sp.add_argument("--source", dest="source_text", help="Optional exact source text or quote.")
    sp.add_argument("--confirmed", action="store_true", help="Mark as user-confirmed truth rather than agent observation.")
    sp.add_argument("--expires-at", dest="expires_at")
    sp.add_argument("--valid-from", dest="valid_from")
    sp.add_argument("--standing", action="store_true")
    sp.add_argument("--triggers", help="Required with --standing: comma-separated trigger phrases (for example 'force-push,database migrations').")
    sp.add_argument("--author")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--next", dest="next_step", default="")
    sp.add_argument("--due", dest="due_date", default="")
    sp.add_argument("--owner", default="")
    sp.add_argument("--status")
    sp.add_argument("--id", dest="record_id")
    sp.add_argument("--change-id", dest="change_id")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("note", help="Ingest a reconciled v2 MemoryEvent with commit barrier, quarantine, and conflict detection.")
    sp.add_argument("text", help="Claim or event text.")
    sp.add_argument("--instance")
    sp.add_argument("--space", default=None, choices=["personal", "work", "general"], help="Optional space override (inferred from --project or vault scope if omitted).")
    sp.add_argument(
        "--kind",
        default="fact",
        choices=["note", "preference", "decision", "checkpoint", "action", "fact", "constraint", "task", "hypothesis", "episode", "correction", "chatter"],
    )
    sp.add_argument("--project", default="general")
    sp.add_argument("--subject")
    sp.add_argument("--id", dest="event_id")
    sp.add_argument("--supersedes")
    sp.add_argument("--overrides")
    sp.add_argument("--expires-at", dest="expires_at")
    sp.add_argument("--valid-from", dest="valid_from")
    sp.add_argument("--epistemic", default="settled", choices=["settled", "tentative", "raw"])
    sp.add_argument(
        "--source-type",
        dest="source_type",
        default="user_direct",
        choices=["user_direct", "tool_verified", "file_canonical", "assistant_inferred", "untrusted_external"],
    )
    sp.add_argument("--standing", action="store_true")
    sp.add_argument("--triggers", help="Required with --standing: comma-separated trigger phrases (for example 'force-push,database migrations').")
    sp.add_argument("--tags", help="Comma-separated tags.")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("correct", help="Supersede an existing fact or update an existing record cleanly.")
    sp.add_argument("target", help="Fact key or record id.")
    sp.add_argument("new_value", help="Replacement value or body.")
    sp.add_argument("--instance")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--project")
    sp.add_argument("--reason", default="")
    sp.add_argument("--title")
    sp.add_argument("--confirmed", action="store_true")
    sp.add_argument("--expires-at", dest="expires_at")
    sp.add_argument("--status")
    sp.add_argument("--next", dest="next_step")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("forget", help="Redact and tombstone a fact, record, topic, or past session.")
    sp.add_argument("target", nargs="?", default=None, help="Fact key, record id, or harness:session_id.")
    sp.add_argument("--instance")
    sp.add_argument("--topic", help="Bounded-token topic selector for scoped forget.")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--project")
    sp.add_argument("--all-in-space", action="store_true", dest="all_in_space")
    sp.add_argument(
        "--purge-sessions",
        choices=["linked", "matching", "all"],
        default=None,
        dest="purge_sessions",
        help="Session archive scrub scope: linked turns only (default), all matching turns, or all sessions in vault.",
    )
    sp.add_argument(
        "--everywhere",
        action="store_true",
        dest="everywhere",
        help="Shorthand for --purge-sessions matching (also scrub unlinked chat turns matching erased values).",
    )
    sp.add_argument("--reason", default="user_forget")
    sp.add_argument("--agent", default="assistant")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("settle", help="Promote a non-expired inbox proposal to settled truth.")
    sp.add_argument("record_id")
    sp.add_argument("--instance")
    sp.add_argument("--expires-at", dest="expires_at")
    sp.add_argument("--actor", default="human")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("resolve", help="Resolve a mutually disputed pair of records.")
    sp.add_argument("left_id")
    sp.add_argument("right_id")
    sp.add_argument("resolution", choices=["keep_left", "keep_right", "both_true", "delete_both"])
    sp.add_argument("--instance")
    sp.add_argument("--actor", default="human")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("retract", help="Retract a fact or record cleanly without resurrecting ancestors.")
    sp.add_argument("target")
    sp.add_argument("--instance")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--reason", default="retracted")
    sp.add_argument("--actor", default="human")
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

    sp = sub.add_parser("recall", help="Gated, silence-by-default two-stage memory recall.")
    sp.add_argument("query")
    sp.add_argument("--instance")
    sp.add_argument("--mode", default="explicit_recall", choices=["auto_turn", "explicit_recall"])
    sp.add_argument("--scope", "--space", dest="scope", choices=["personal", "work", "general", "both", "unbound"])
    sp.add_argument("--project")
    sp.add_argument("--as-of", dest="as_of")
    sp.add_argument("--max-tokens", type=int, default=400, dest="max_tokens")
    sp.add_argument("--max-items", type=int, default=None, dest="max_items")
    sp.add_argument("--include-tentative", action="store_true", dest="include_tentative")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("preview", help="Side-effect-free 'what would load' debugger (no raw scores).")
    sp.add_argument("query")
    sp.add_argument("--instance")
    sp.add_argument("--mode", default="explicit_recall", choices=["auto_turn", "explicit_recall"])
    sp.add_argument("--scope", "--space", dest="scope", choices=["personal", "work", "general", "both", "unbound"])
    sp.add_argument("--project")
    sp.add_argument("--as-of", dest="as_of")
    sp.add_argument("--max-tokens", type=int, default=400, dest="max_tokens")
    sp.add_argument("--max-items", type=int, default=None, dest="max_items")
    sp.add_argument("--include-tentative", action="store_true", dest="include_tentative")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("capture", help="Opt-in zero-LLM explicit-cue capture into tentative inbox with a concise receipt.")
    sp.add_argument("text", nargs="?", default=None, help="User turn text (or '-' / omit to read from stdin).")
    sp.add_argument("--instance")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--project", default="general")
    sp.add_argument("--kind", choices=["note", "preference", "decision"])
    sp.add_argument("--source-location", dest="source_location", default="", help="Optional session turn ref (for example claude:sid#1 or claude:sid#key:...).")
    sp.add_argument("--recalled-file", dest="recalled_file", help="Optional newline/JSON file of recently recalled texts for anti-echo filtering.")
    sp.add_argument("--hook", action="store_true", help="Hook mode: stay silent unless [capture] enabled = true in brain.toml.")
    sp.add_argument("--dry-run", action="store_true", dest="dry_run")
    sp.add_argument("--author")
    sp.add_argument("--agent", default="capture-hook")
    sp.add_argument("--change-id", dest="change_id")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("overview", help="Render or regenerate the 1-screen read-only OVERVIEW.md.")
    sp.add_argument("--instance")
    sp.add_argument("--write", action="store_true", help="Atomically regenerate OVERVIEW.md on disk.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("export-md", help="Export active memory to a version-checked Markdown edit file.")
    sp.add_argument("--instance")
    sp.add_argument("--out", help="Destination Markdown file path.")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--include-inbox", action="store_true", dest="include_inbox", default=True)
    sp.add_argument("--overwrite", action="store_true", help="Overwrite an existing export file at --out.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("edit-apply", help="Preview unified diff (default) or atomically commit an edited Markdown export (--yes).")
    sp.add_argument("file", help="Edited Markdown export file.")
    sp.add_argument("--instance")
    sp.add_argument("--yes", action="store_true", help="Commit changes atomically to SQLite after version check.")
    sp.add_argument("--plan-sha256", dest="plan_sha256")
    sp.add_argument("--cleanup", action="store_true", help="Remove exported file after successful commit.")
    sp.add_argument("--json", action="store_true", dest="as_json")

    for cname, chelp in (("toc", "Print deterministic Brain Table of Contents."), ("brief", "Print brain overview and TOC.")):
        sp = sub.add_parser(cname, help=chelp)
        sp.add_argument("--instance")
        sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("search", help="Zero-model FTS5 diagnostic search with synonym expansion.")
    sp.add_argument("query")
    sp.add_argument("--instance")
    sp.add_argument("--entities", help="Comma-separated: fact,record,project,source,session")
    sp.add_argument("--project")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--limit", type=int, default=8)
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("fact-get", help="Fetch one fact (detailed) or prefix.* (compact by default).")
    sp.add_argument("key")
    sp.add_argument("--instance")
    sp.add_argument("--space", choices=["personal", "work", "general"])
    sp.add_argument("--detail", action="store_true")
    sp.add_argument("--limit", type=int, default=100)
    sp.add_argument("--history-limit", type=int, default=20, dest="history_limit")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("query", help="Structured filter query over record, fact, project, or write_log.")
    sp.add_argument("entity", choices=["record", "fact", "project", "write_log"])
    sp.add_argument("--instance")
    sp.add_argument("--space")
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
    sp.add_argument("--space", choices=["personal", "work", "general"])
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
    ssp = ssub.add_parser("import", help="Import generic JSONL conversation transcripts into the session archive.")
    ssp.add_argument("file", help="Path to JSONL file (session-per-line or message-per-line).")
    ssp.add_argument("--format", dest="fmt", default="jsonl", choices=["jsonl"])
    ssp.add_argument("--harness", default="import", help="Harness label for imported sessions (default: import).")
    ssp.add_argument("--cwd", default=None, help="Default workspace path when JSONL entries omit cwd.")
    ssp.add_argument("--session-id", dest="session_id", default=None, help="Default session ID when JSONL omits session_id.")
    ssp.add_argument("--instance")
    ssp.add_argument("--json", action="store_true", dest="as_json")
    ssp = ssub.add_parser("forget")
    ssp.add_argument("session_id")
    ssp.add_argument("--instance")
    ssp.add_argument("--reason", default="")
    ssp.add_argument("--agent", default="assistant")
    ssp.add_argument("--json", action="store_true", dest="as_json")
    ssp = ssub.add_parser("feedback", help="Record a live (query, session_id) pair for per-user potion adaptation.")
    ssp.add_argument("query")
    ssp.add_argument("session_id")
    ssp.add_argument("--instance")
    ssp.add_argument("--json", action="store_true", dest="as_json")
    ssp = ssub.add_parser("adapt", help="Train or reset the vault-local 256 KiB potion query adapter.")
    ssp.add_argument("--instance")
    ssp.add_argument("--model", dest="model_spec", default=None, help="Local potion-base-8M path or HF cache repo id.")
    ssp.add_argument("--pairs-file", dest="pairs_file", default=None, help="Optional JSONL file with {query, session_id} pairs.")
    ssp.add_argument("--l2", type=float, default=0.05, help="Identity L2 regularisation strength (default: 0.05).")
    ssp.add_argument("--epochs", type=int, default=25, help="Training epochs (default: 25).")
    ssp.add_argument("--reset", action="store_true", help="Delete the vault-local potion_adapter.npy and revert to base model.")
    ssp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("connect", help="Connect or disconnect local agent harnesses via MCP.")
    sp.add_argument("target", choices=["all", *_CONNECT_HARNESSES])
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

    sp = sub.add_parser("snippet", help="Print a copy-pasteable AGENTS.md / CLAUDE.md instruction block for this brain.")
    sp.add_argument("--instance")
    sp.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("serve", help="Run the read-only stdio MCP server.")
    sp.add_argument("--instance", required=True)

    sp = sub.add_parser("serve-http", help="Run the hardened read-only Streamable HTTP MCP server.")
    sp.add_argument("--instance", help="Vault directory to expose (required unless --init-token is used).")
    sp.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1 loopback only).")
    sp.add_argument("--port", type=int, default=8768, help="Bind port (default: 8768).")
    sp.add_argument("--auth-file", dest="auth_file", help="Path to SHA-256 client bearer token JSON file.")
    sp.add_argument("--init-token", dest="init_token", help="Generate and store a new client token digest in --auth-file, then exit.")
    sp.add_argument("--allow-non-loopback", action="store_true", dest="allow_non_loopback", help="Permit binding non-loopback interfaces (requires --auth-file).")
    sp.add_argument("--no-auth-loopback-only", action="store_true", dest="no_auth_loopback_only", help="Disable bearer auth strictly on 127.0.0.1/::1 for local testing.")
    sp.add_argument("--allow-host", action="append", default=[], dest="allow_hosts", help="Additional permitted Host header hostname (repeatable).")
    sp.add_argument("--allow-origin", action="append", default=[], dest="allow_origins", help="Permitted browser Origin URL (repeatable; empty rejects all browser origins).")
    sp.add_argument("--json", action="store_true", dest="as_json")

    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    if not raw_argv:
        _out(_welcome_text(), as_json=False)
        return 0
    if raw_argv == ["--version"]:
        print(f"brill-brain {__version__}")
        return 0
    parser = build_parser()
    ns = parser.parse_args(raw_argv)
    if not ns.cmd:
        _out(_welcome_text(), as_json=False)
        return 0
    try:
        if ns.cmd == "serve":
            from brill_brain import mcp_server
            from brill_brain.config import resolve_instance

            return mcp_server.serve(resolve_instance(ns.instance))

        if ns.cmd == "serve-http":
            from brill_brain import http_server
            from brill_brain.config import resolve_instance

            if ns.init_token:
                if not ns.auth_file:
                    raise http_server.HttpServerError("--auth-file is required with --init-token")
                res = http_server.init_client_token(ns.auth_file, ns.init_token)
                _out(res, as_json=True)
                return 0
            if not ns.instance:
                raise http_server.HttpServerError("--instance is required to run serve-http")
            return http_server.serve_http(
                resolve_instance(ns.instance),
                host=ns.host,
                port=ns.port,
                auth_file=ns.auth_file,
                allow_non_loopback=ns.allow_non_loopback,
                no_auth_loopback_only=ns.no_auth_loopback_only,
                allow_hosts=tuple(ns.allow_hosts or ()),
                allow_origins=tuple(ns.allow_origins or ()),
            )

        if ns.cmd == "init":
            from brill_brain.config import default_ledger_name, resolve_instance, sanitize_name
            from brill_brain.store import init_instance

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
                scope=ns.scope,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "setup":
            from brill_brain import setup_cmd

            res = setup_cmd.run_setup(
                name=ns.name,
                base_dir=ns.base_dir,
                principal=ns.principal,
                timezone_name=ns.timezone,
                scope=ns.scope,
                connect=not ns.no_connect,
                import_sessions=ns.import_sessions,
                yes=ns.yes,
            )
            _out(res, as_json=ns.as_json or ns.agent)
            if not res.get("applied"):
                return 0
            return 0 if res["status"] in ("verified", "restart_required", "partial") else 1

        from brill_brain.config import resolve_instance

        inst = resolve_instance(getattr(ns, "instance", None))

        if ns.cmd == "migrate":
            from brill_brain import migrations

            res = migrations.migrate_instance(inst, backup=not ns.no_backup)
            _out(res, as_json=True)
            return 0

        if ns.cmd in ("remember", "note", "correct", "forget", "settle", "resolve", "retract", "checkpoint"):
            from brill_brain import ledger

        if ns.cmd == "remember":
            trigs = tuple(t.strip() for t in (ns.triggers or "").split(",") if t.strip()) if ns.triggers is not None else None
            res = ledger.remember(
                inst,
                ns.text,
                key=ns.key,
                value=ns.value,
                unit=ns.unit,
                kind=ns.kind,
                project=ns.project,
                space=ns.space,
                subject=ns.subject,
                title=ns.title,
                source_text=ns.source_text,
                confirmed=ns.confirmed,
                expires_at=ns.expires_at,
                valid_from=ns.valid_from,
                standing=True if ns.standing else None,
                triggers=trigs,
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

        if ns.cmd == "note":
            import secrets
            from brill_brain.store import utc_now
            from brill_brain.truth import MemoryEvent

            trigs = tuple(t.strip() for t in (ns.triggers or "").split(",") if t.strip())
            tags = tuple(t.strip() for t in (ns.tags or "").split(",") if t.strip())
            eff_note_space = ledger.resolve_instance_space(inst, project_id=ns.project, explicit_space=ns.space)
            ev = MemoryEvent(
                event_id=ns.event_id or f"rec-note-{secrets.token_hex(6)}",
                timestamp=utc_now(),
                space=eff_note_space,
                kind=ns.kind,
                content=ns.text,
                project=ns.project,
                subject=ns.subject,
                harness=ns.agent,
                supersedes=ns.supersedes,
                overrides=ns.overrides,
                expires_at=ns.expires_at,
                valid_from=ns.valid_from,
                tags=tags,
                epistemic=ns.epistemic,
                source_type=ns.source_type,
                standing=ns.standing,
                triggers=trigs,
            )
            res = ledger.note(inst, ev)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "correct":
            res = ledger.correct(
                inst,
                ns.target,
                ns.new_value,
                space=ns.space,
                project=ns.project,
                reason=ns.reason,
                title=ns.title,
                confirmed=ns.confirmed,
                expires_at=ns.expires_at,
                agent=ns.agent,
                status=ns.status,
                next_step=ns.next_step,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "forget":
            explicit_purge = ns.purge_sessions
            if explicit_purge is None and getattr(ns, "everywhere", False):
                explicit_purge = "matching"
            if ns.topic is not None or ns.all_in_space:
                res = ledger.forget_scoped(
                    inst,
                    target_id=ns.target,
                    topic=ns.topic,
                    space=ns.space,
                    forget_all_in_space=ns.all_in_space,
                    reason=ns.reason,
                    actor=ns.agent,
                    purge_sessions=explicit_purge,
                )
            else:
                if not ns.target:
                    raise ledger.LedgerError("provide a target id/key or pass --topic / --all-in-space")
                res = ledger.forget(
                    inst,
                    ns.target,
                    space=ns.space,
                    project=ns.project,
                    reason=ns.reason,
                    agent=ns.agent,
                    purge_sessions=explicit_purge or "linked",
                )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "settle":
            res = ledger.settle_inbox(inst, ns.record_id, expires_at=ns.expires_at, actor=ns.actor)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "resolve":
            res = ledger.resolve_conflict(inst, ns.left_id, ns.right_id, ns.resolution, actor=ns.actor)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "retract":
            res = ledger.retract(inst, ns.target, space=ns.space, reason=ns.reason, actor=ns.actor)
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

        if ns.cmd in ("recall", "preview", "toc", "brief", "search", "fact-get", "query", "get"):
            from brill_brain import search

        if ns.cmd == "recall":
            res = search.recall(
                inst,
                ns.query,
                mode=ns.mode,
                scope=ns.scope,
                project=ns.project,
                as_of=ns.as_of,
                max_tokens=ns.max_tokens,
                max_items=ns.max_items,
                include_tentative=ns.include_tentative,
            )
            _out(res if ns.as_json else (res["injected_text"] or "Nothing loaded.\n"), as_json=ns.as_json)
            return 0

        if ns.cmd == "preview":
            from brill_brain.preview import preview_text

            res = search.preview(
                inst,
                ns.query,
                mode=ns.mode,
                scope=ns.scope,
                project=ns.project,
                as_of=ns.as_of,
                max_tokens=ns.max_tokens,
                max_items=ns.max_items,
                include_tentative=ns.include_tentative,
            )
            _out(res if ns.as_json else preview_text(res), as_json=ns.as_json)
            return 0

        if ns.cmd == "capture":
            from brill_brain.capture import capture_turn
            from brill_brain.store import StoreError

            raw_text = ns.text
            if raw_text is None or raw_text == "-":
                raw_text = sys.stdin.read()
            recalled_list: list[str] = []
            if ns.recalled_file:
                rf = Path(ns.recalled_file).expanduser()
                if rf.is_symlink():
                    raise StoreError(f"refusing symlinked recalled file: {rf}")
                if rf.is_file():
                    raw_rf = rf.read_text(encoding="utf-8", errors="ignore").strip()
                    if raw_rf.startswith("["):
                        try:
                            parsed = json.loads(raw_rf)
                            if isinstance(parsed, list):
                                recalled_list = [str(x) for x in parsed if x]
                        except ValueError:
                            recalled_list = [ln for ln in raw_rf.splitlines() if ln.strip()]
                    elif raw_rf:
                        recalled_list = [ln for ln in raw_rf.splitlines() if ln.strip()]
            res = capture_turn(
                inst,
                raw_text,
                space=ns.space,
                project=ns.project,
                kind=ns.kind,
                source_location=ns.source_location,
                agent=ns.agent,
                author=ns.author,
                recalled_texts=recalled_list,
                require_opt_in=bool(ns.hook),
                change_id=ns.change_id,
                dry_run=bool(ns.dry_run),
            )
            if ns.as_json:
                _out(res, as_json=True)
            elif res.get("receipt_text"):
                _out(res["receipt_text"], as_json=False)
            return 0

        if ns.cmd == "overview":
            from brill_brain import human_md

            if ns.write:
                path = human_md.write_overview_md(inst)
                _out({"status": "written", "path": str(path)}, as_json=True)
            else:
                text = human_md.render_overview_md(inst)
                _out({"overview": text} if ns.as_json else text, as_json=ns.as_json)
            return 0

        if ns.cmd == "export-md":
            from brill_brain import human_md

            res = human_md.export_markdown(
                inst,
                ns.out,
                space=ns.space,
                include_inbox=ns.include_inbox,
                overwrite=ns.overwrite,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "edit-apply":
            from brill_brain import human_md

            if ns.yes:
                res = human_md.commit_edit_apply(
                    inst,
                    ns.file,
                    plan_sha256=ns.plan_sha256,
                    cleanup_file=ns.cleanup,
                )
                _out(res, as_json=True)
            else:
                plan = human_md.plan_edit_apply(inst, ns.file)
                payload = {
                    "applied": False,
                    "instance": plan.instance,
                    "export_seq": plan.export_seq,
                    "live_seq": plan.live_seq,
                    "plan_sha256": plan.plan_sha256,
                    "creates": len(plan.creates),
                    "updates": len(plan.updates),
                    "retracts": len(plan.retracts),
                    "forgets": len(plan.forgets),
                    "unchanged": plan.unchanged_count,
                    "unified_diff": plan.unified_diff,
                }
                if ns.as_json:
                    _out(payload, as_json=True)
                elif plan.unified_diff:
                    _out(
                        plan.unified_diff
                        + "\n\nDry-run preview only (not applied). Re-run with `--yes` to commit changes.\n",
                        as_json=False,
                    )
                else:
                    _out("No changes.\n", as_json=False)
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
            res = search.search(inst, ns.query, entities=ents, project=ns.project, space=ns.space, limit=ns.limit)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "fact-get":
            res = search.fact_get(
                inst,
                ns.key,
                space=ns.space,
                detail=ns.detail,
                limit=ns.limit,
                history_limit=ns.history_limit,
            )
            _out(res, as_json=True)
            return 0

        if ns.cmd == "query":
            flt = {k: v for k, v in (
                ("space", ns.space),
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
            res = search.get_item(inst, ns.entity, ns.id, space=ns.space)
            _out(res, as_json=True)
            return 0 if res.get("found") else 1

        if ns.cmd == "sessions":
            if ns.sessions_cmd == "sync":
                from brill_brain.sessions.store import sync_sessions

                res = sync_sessions(inst, force=ns.force)
            elif ns.sessions_cmd == "status":
                from brill_brain.sessions.store import sessions_status

                res = sessions_status(inst)
            elif ns.sessions_cmd == "search":
                from brill_brain.sessions.store import search_sessions

                res = {"query": ns.query, "sessions": search_sessions(inst, ns.query, limit=ns.limit)}
            elif ns.sessions_cmd == "import":
                from brill_brain.sessions.store import import_sessions_jsonl

                res = import_sessions_jsonl(
                    inst,
                    ns.file,
                    fmt=ns.fmt,
                    default_harness=ns.harness,
                    default_cwd=ns.cwd,
                    default_session_id=ns.session_id,
                )
            elif ns.sessions_cmd == "feedback":
                from brill_brain import adapter

                res = adapter.record_session_feedback(inst, ns.query, ns.session_id)
            elif ns.sessions_cmd == "adapt":
                from brill_brain import adapter

                if ns.reset:
                    removed = adapter.remove_vault_potion_adapter(inst)
                    res = {"reset": True, "removed": removed, "instance": str(inst)}
                else:
                    res = adapter.train_vault_potion_adapter(
                        inst,
                        model_spec=ns.model_spec,
                        pairs_file=ns.pairs_file,
                        l2=ns.l2,
                        epochs=ns.epochs,
                    )
            else:
                from brill_brain import ledger

                res = ledger.forget(inst, ns.session_id, reason=ns.reason, agent=ns.agent)
            _out(res, as_json=True)
            return 0

        if ns.cmd == "connect":
            from brill_brain.connect import connect_all

            targets = None if ns.target == "all" else [ns.target]
            res = connect_all(inst, targets=targets, remove=ns.remove, dry_run=not ns.yes)
            _out(res, as_json=True)
            return 0 if res["overall"] in ("verified", "restart_required", "partial", "planned", "removed") else 1

        if ns.cmd == "doctor":
            from brill_brain import doctor

            res = doctor.run_doctor(inst, smoke=ns.smoke)
            _out(res, as_json=True)
            return 0 if res["ok"] else 1

        if ns.cmd == "snippet":
            from brill_brain.config import render_agent_snippet

            text = render_agent_snippet(inst)
            _out({"instance": str(inst), "snippet": text} if ns.as_json else text, as_json=ns.as_json)
            return 0

        if ns.cmd == "backup":
            from brill_brain.store import backup_instance

            res = backup_instance(inst, ns.out, label=ns.label)
            _out(res, as_json=True)
            return 0

    except (BrillBrainError, ValueError, FileNotFoundError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
