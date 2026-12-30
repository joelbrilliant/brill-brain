"""Strictly read-only stdio MCP server (JSON-RPC 2.0) for brill-brain.

Zero third-party dependencies. Speaks MCP 2024-11-05 through 2025-11-25 over stdin/stdout.
"""
from __future__ import annotations

import json
import shlex
import sys
import traceback
from pathlib import Path

from brill_brain import __version__, search
from brill_brain.config import load_config
from brill_brain.sessions.store import sessions_query

SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LATEST_VERSION = "2025-11-25"
MAX_LINE_BYTES = 2 * 1024 * 1024

TOOLS = [
    {
        "name": "toc",
        "description": "Return the compact deterministic Brain Table of Contents (projects, fact namespaces, record counts, session coverage, and Day-1 starter guide if empty). Call once per session to orient.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "brief",
        "description": "Return a structured summary of the brain plus the Table of Contents.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "search",
        "description": "Zero-model SQLite FTS5 search with word-family and synonym expansion (for example mfa/2fa). Pass 2 to 5 content words. Include 'session' in entities to search past cross-harness sessions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "2 to 5 crisp content keywords."},
                "entities": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["fact", "record", "project", "source", "session"]},
                    "description": "Which entity types to search. Defaults to ['fact', 'record', 'project', 'source'].",
                },
                "project": {"type": "string", "description": "Optional project_id filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 8},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fact_get",
        "description": "Look up one fact by exact key (full source and history) or a compact summary list by prefix wildcard like 'app.*'. Pass detail=true to include full source text and history on wildcards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Exact fact key or prefix wildcard ending with '*'."},
                "detail": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 100},
                "history_limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
    },
    {
        "name": "records_query",
        "description": "Structured filter over record, fact, project, or write_log without raw SQL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string", "enum": ["record", "fact", "project", "write_log"], "default": "record"},
                "filters": {"type": "object", "description": "Optional keys: project_id, kind, status, owner, contains, prefix, confidence, target_id."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get",
        "description": "Fetch one fact, record, project, source, or session by id/key with full context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string", "enum": ["fact", "record", "project", "source", "session"]},
                "id": {"type": "string"},
            },
            "required": ["entity", "id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sessions_query",
        "description": "Run a read-only SELECT query over local cross-harness sessions.sqlite3.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
]


def _ok(ident, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def _err(ident, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def _server_instructions(instance_dir: Path) -> str:
    inst_q = shlex.quote(str(instance_dir.resolve()))
    try:
        name = load_config(instance_dir).name
    except Exception:
        name = instance_dir.name
    return (
        f"Local zero-model brill-brain memory ledger ({name}). "
        "Call `toc` or `brief` once per session to see active projects, fact namespaces and records. "
        "Pull with `search`, `fact_get`, or `records_query` only when the user's request touches personal preferences, "
        "projects, facts or past chats. Skip brain calls on generic coding questions. "
        "This MCP server is read-only; save or update memories via the CLI "
        f"(`brill-brain remember|correct|forget|checkpoint --instance {inst_q}`)."
    )


def run_tool(instance_dir: Path, name: str, args: dict) -> tuple[str, bool]:
    try:
        if name == "toc":
            return search.build_toc(instance_dir), False
        if name == "brief":
            return json.dumps(search.brief(instance_dir), indent=2), False
        if name == "search":
            res = search.search(
                instance_dir,
                str(args.get("query") or ""),
                entities=args.get("entities"),
                project=args.get("project"),
                limit=int(args.get("limit") or 8),
            )
            return json.dumps(res, indent=2), False
        if name == "fact_get":
            res = search.fact_get(
                instance_dir,
                str(args.get("key") or ""),
                detail=bool(args.get("detail", False)),
                limit=int(args.get("limit") or 100),
                history_limit=int(args.get("history_limit") or 20),
            )
            return json.dumps(res, indent=2), False
        if name == "records_query":
            res = search.records_query(
                instance_dir,
                str(args.get("entity") or "record"),
                filters=args.get("filters"),
                limit=int(args.get("limit") or 50),
            )
            return json.dumps(res, indent=2), False
        if name == "get":
            res = search.get_item(instance_dir, str(args.get("entity") or ""), str(args.get("id") or ""))
            return json.dumps(res, indent=2), False
        if name == "sessions_query":
            res = sessions_query(instance_dir, str(args.get("sql") or ""), limit=int(args.get("limit") or 50))
            return json.dumps(res, indent=2), False
        return json.dumps({"error": f"unknown tool: {name}"}), True
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"}), True


def dispatch(instance_dir: Path, message: dict, protocol: str) -> tuple[dict | None, str]:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _err(None, -32600, "Invalid Request"), protocol
    method = message.get("method")
    if not isinstance(method, str):
        return None, protocol
    if "id" not in message:
        return None, protocol

    ident = message["id"]
    params = message.get("params") if isinstance(message.get("params"), dict) else {}

    if method == "initialize":
        req_ver = params.get("protocolVersion")
        chosen = req_ver if req_ver in SUPPORTED_VERSIONS else LATEST_VERSION
        return _ok(
            ident,
            {
                "protocolVersion": chosen,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "brill-brain", "version": __version__},
                "instructions": _server_instructions(instance_dir),
            },
        ), chosen
    if method == "ping":
        return _ok(ident, {}), protocol
    if method == "tools/list":
        return _ok(ident, {"tools": TOOLS}), protocol
    if method == "tools/call":
        tname = params.get("name")
        targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(tname, str):
            return _err(ident, -32602, "missing tool name"), protocol
        text, is_error = run_tool(instance_dir, tname, targs)
        return _ok(ident, {"content": [{"type": "text", "text": text}], "isError": is_error}), protocol
    return _err(ident, -32601, f"Method not found: {method}"), protocol


def serve(instance_dir: str | Path, stdin=None, stdout=None) -> int:
    inst = Path(instance_dir).expanduser().resolve()
    inp = stdin or sys.stdin.buffer
    out = stdout or sys.stdout.buffer
    protocol = LATEST_VERSION

    for raw in inp:
        if len(raw) > MAX_LINE_BYTES:
            out.write((json.dumps(_err(None, -32600, "Request too large")) + "\n").encode("utf-8"))
            out.flush()
            continue
        if not raw.strip():
            continue
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            out.write((json.dumps(_err(None, -32700, "Parse error")) + "\n").encode("utf-8"))
            out.flush()
            continue
        try:
            resp, protocol = dispatch(inst, msg, protocol)
        except Exception:
            traceback.print_exc(file=sys.stderr)
            resp = _err(msg.get("id") if isinstance(msg, dict) else None, -32603, "Internal error")
        if resp is not None:
            out.write((json.dumps(resp) + "\n").encode("utf-8"))
            out.flush()
    return 0
