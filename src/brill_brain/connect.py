"""Connect brill-brain's read-only MCP server to local AI harnesses safely and reversibly.

Supports: codex, antigravity, t3, cursor, claude, gemini, hermes, grok.
Safety guarantees:
- Checks MCP stdio handshake BEFORE writing any harness config; stops if smoke fails.
- Checks instance ownership before overwriting or removing an existing server entry.
- Backs up existing JSON configs with collision-proof unique suffixes and writes atomically.
- Uses shlex.quote for all generated undo commands so paths with spaces work cleanly.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from brill_brain.config import load_config
from brill_brain.store import utc_now

HARNESSES = ("codex", "antigravity", "t3", "cursor", "claude", "gemini", "hermes", "grok")


class ConnectError(Exception):
    """Raised when connect prerequisites fail."""


@dataclass(frozen=True)
class McpEntry:
    name: str
    command: str
    args: tuple[str, ...]
    instance: Path

    def std_snippet(self) -> dict:
        return {
            "mcpServers": {
                self.name: {
                    "type": "stdio",
                    "command": self.command,
                    "args": list(self.args),
                }
            }
        }

    def antigravity_entry(self) -> dict:
        return {"command": self.command, "args": list(self.args)}

    def t3_entry(self) -> dict:
        return {
            "enabled": True,
            "transport": {
                "type": "stdio",
                "command": self.command,
                "args": list(self.args),
                "env": {},
            },
        }


def resolve_command() -> str:
    """Resolve the persistent brill-brain executable path for MCP configs."""
    env_bin = os.environ.get("BRILL_BRAIN_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return str(Path(env_bin).resolve())
    argv0 = Path(sys.argv[0]).expanduser() if sys.argv else None
    if argv0 and argv0.name == "brill-brain" and argv0.is_file():
        return str(argv0.resolve())
    found = shutil.which("brill-brain")
    if found:
        return str(Path(found).resolve())
    for candidate in (Path(sys.executable).parent / "brill-brain", Path.home() / ".local" / "bin" / "brill-brain"):
        if candidate.is_file():
            return str(candidate.resolve())
    raise ConnectError(
        "cannot locate the `brill-brain` executable on PATH; install brill-brain or set BRILL_BRAIN_BIN"
    )


def make_entry(instance_dir: str | Path, *, command: str | None = None) -> McpEntry:
    inst = Path(instance_dir).expanduser().resolve()
    cfg = load_config(inst)
    cmd = command or resolve_command()
    server_name = f"brill-brain-{cfg.name}" if cfg.name != "brill-brain" else "brill-brain"
    return McpEntry(name=server_name, command=cmd, args=("serve", "--instance", str(inst)), instance=inst)


def _antigravity_mcp_path() -> Path:
    home = Path.home()
    primary = home / ".gemini" / "config" / "mcp_config.json"
    legacy = home / ".gemini" / "antigravity" / "mcp_config.json"
    if (home / ".gemini" / "config").is_dir() or primary.exists():
        return primary
    if legacy.exists() and not legacy.is_symlink():
        return legacy
    return primary


def _t3_settings_path() -> Path:
    return Path.home() / ".t3" / "userdata" / "settings.json"


def _cursor_mcp_path() -> Path:
    return Path.home() / ".cursor" / "mcp.json"


def _gemini_settings_path() -> Path:
    return Path.home() / ".gemini" / "settings.json"


def detect_harnesses() -> list[str]:
    """Detect installed agent harnesses under PATH and Path.home()."""
    home = Path.home()
    found: list[str] = []
    if shutil.which("codex") or (home / ".codex").is_dir():
        found.append("codex")
    if (home / ".gemini" / "antigravity").is_dir() or (home / ".gemini" / "config").is_dir():
        found.append("antigravity")
    if (home / ".t3" / "userdata").is_dir():
        found.append("t3")
    if (home / ".cursor").is_dir():
        found.append("cursor")
    if shutil.which("claude"):
        found.append("claude")
    if shutil.which("gemini"):
        found.append("gemini")
    if shutil.which("hermes"):
        found.append("hermes")
    if shutil.which("grok"):
        found.append("grok")
    return found


def _extract_entry_instance(raw_entry) -> str | None:
    """Return the `--instance` path from a JSON MCP server entry (standard or T3 shape), or None."""
    if not isinstance(raw_entry, dict):
        return None
    args = raw_entry.get("args")
    if args is None and isinstance(raw_entry.get("transport"), dict):
        args = raw_entry["transport"].get("args")
    if not isinstance(args, list):
        return None
    for i, tok in enumerate(args):
        if tok == "--instance" and i + 1 < len(args) and isinstance(args[i + 1], str):
            return str(Path(args[i + 1]).expanduser().resolve())
    return None


def _owns_json_entry(raw_entry, instance: Path) -> bool:
    found = _extract_entry_instance(raw_entry)
    return found is not None and found == str(instance.resolve())


def _extract_entry_command_args(raw_entry) -> tuple[str | None, list[str] | None]:
    if not isinstance(raw_entry, dict):
        return None, None
    cmd = raw_entry.get("command")
    args = raw_entry.get("args")
    if cmd is None and isinstance(raw_entry.get("transport"), dict):
        cmd = raw_entry["transport"].get("command")
        args = raw_entry["transport"].get("args")
    return (cmd if isinstance(cmd, str) else None), (args if isinstance(args, list) else None)


def _command_is_executable(cmd: str | None) -> bool:
    if not cmd:
        return False
    p = Path(cmd).expanduser()
    if "/" in cmd or p.is_absolute():
        return p.is_file() and os.access(p, os.X_OK)
    return shutil.which(cmd) is not None


def _stdout_owns_instance(stdout: str, instance: Path) -> bool:
    """Exact token/boundary match for `--instance <path>` so `personal` never matches `personal-archive`."""
    inst_str = str(instance.resolve())
    # Match `--instance <path>` or `--instance=<path>` or JSON-style `"--instance", "<path>"`
    # bounded cleanly by whitespace, comma, bracket, quote, or end-of-line.
    pat = re.compile(
        rf"""--instance(?:["']?\s*,\s*["']?|\s*=?\s*["']?){re.escape(inst_str)}(?=["']?(?:\s|,|\]|\)|$))"""
    )
    if pat.search(stdout):
        return True
    # Also handle raw line/token lists where args appear on separate tokens
    try:
        tokens = shlex.split(stdout)
        for i, tok in enumerate(tokens):
            if tok == "--instance" and i + 1 < len(tokens):
                if str(Path(tokens[i + 1]).expanduser().resolve()) == inst_str:
                    return True
            elif tok.startswith("--instance="):
                val = tok.split("=", 1)[1]
                if str(Path(val).expanduser().resolve()) == inst_str:
                    return True
    except ValueError:
        pass
    return False


def inspect_json_harnesses(entry: McpEntry) -> list[dict]:
    """Read back configured JSON harness files for doctor verification (checks JSON, instance, executable command & args)."""
    checks: list[dict] = []
    home = Path.home()
    candidates = [
        ("antigravity", (home / ".gemini" / "antigravity").is_dir() or (home / ".gemini" / "config").is_dir(), _antigravity_mcp_path()),
        ("t3", (home / ".t3" / "userdata").is_dir(), _t3_settings_path()),
        ("cursor", (home / ".cursor").is_dir(), _cursor_mcp_path()),
        ("gemini", bool(shutil.which("gemini")), _gemini_settings_path()),
    ]
    expected_args = ["serve", "--instance", str(entry.instance.resolve())]
    for harness, installed, path in candidates:
        if not installed:
            continue
        if not path.is_file():
            checks.append({"harness": harness, "status": "missing", "path": str(path), "detail": "config file not created yet"})
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            checks.append({"harness": harness, "status": "broken", "path": str(path), "detail": f"invalid JSON: {exc}"})
            continue
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict) or entry.name not in servers:
            checks.append({"harness": harness, "status": "missing", "path": str(path), "detail": f"mcpServers.{entry.name} absent"})
            continue
        stored = servers[entry.name]
        if not _owns_json_entry(stored, entry.instance):
            checks.append({
                "harness": harness,
                "status": "mismatch",
                "path": str(path),
                "detail": f"points to different instance ({_extract_entry_instance(stored)})",
            })
            continue
        cmd, args = _extract_entry_command_args(stored)
        if not _command_is_executable(cmd):
            checks.append({
                "harness": harness,
                "status": "broken",
                "path": str(path),
                "detail": f"configured command is missing or not executable ({cmd!r})",
            })
            continue
        if args != expected_args:
            checks.append({
                "harness": harness,
                "status": "broken",
                "path": str(path),
                "detail": f"configured args {args!r} do not match expected {expected_args!r}",
            })
            continue
        checks.append({"harness": harness, "status": "configured", "path": str(path), "detail": f"mcpServers.{entry.name} verified (command + instance)"})
    return checks


def inspect_cli_harnesses(entry: McpEntry) -> list[dict]:
    """Inspect CLI-managed harnesses (codex, claude, hermes, grok) honestly for doctor."""
    checks: list[dict] = []
    home = Path.home()
    for harness in ("codex", "claude", "hermes", "grok"):
        exe = shutil.which(harness)
        dir_exists = (home / f".{harness}").is_dir()
        if not exe and not dir_exists:
            continue
        if not exe:
            checks.append({"harness": harness, "status": "unchecked", "detail": f"~/.{harness} exists but `{harness}` CLI not on PATH"})
            continue
        state = _cli_entry_state(harness, exe, entry)
        if state == "owned":
            checks.append({"harness": harness, "status": "configured", "detail": f"{entry.name} registered for this instance"})
        elif state == "other":
            checks.append({"harness": harness, "status": "mismatch", "detail": f"{entry.name} points to a different brain instance"})
        elif state == "absent":
            checks.append({"harness": harness, "status": "missing", "detail": f"{entry.name} not registered in {harness}"})
        else:
            checks.append({"harness": harness, "status": "unchecked", "detail": f"could not inspect {harness} MCP config"})
    return checks


def call_mcp_stdio(entry: McpEntry, calls: list[tuple[str, dict]], *, timeout: float = 15.0) -> dict:
    """Spawn the configured MCP server binary over stdio and execute initialize + tools/list + requested tool calls."""
    requests: list[dict] = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "brill-brain-smoke", "version": "0.1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    for idx, (tname, targs) in enumerate(calls, start=3):
        requests.append({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tname, "arguments": targs}})

    stdin_payload = "".join(json.dumps(r) + "\n" for r in requests)
    try:
        proc = subprocess.run(
            [entry.command, *entry.args],
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "results": []}

    if proc.returncode != 0:
        return {"ok": False, "error": f"exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}", "results": []}

    responses: dict[int, dict] = {}
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and isinstance(msg.get("id"), int):
            responses[msg["id"]] = msg

    init_ok = "result" in responses.get(1, {}) and "serverInfo" in responses[1]["result"]
    tools = ((responses.get(2, {}).get("result") or {}).get("tools")) or []
    tool_names = [t.get("name") for t in tools if isinstance(t, dict)]
    call_results: list[dict] = []
    all_calls_ok = True
    for idx, (tname, _targs) in enumerate(calls, start=3):
        res = responses.get(idx, {}).get("result") or {}
        is_err = bool(res.get("isError")) or not res.get("content")
        text = (res.get("content") or [{}])[0].get("text", "") if res.get("content") else ""
        if is_err:
            all_calls_ok = False
        call_results.append({"tool": tname, "isError": is_err, "text": text})

    return {
        "ok": init_ok and ("toc" in tool_names) and ("search" in tool_names) and all_calls_ok,
        "tools": tool_names,
        "results": call_results,
    }


def smoke_test_mcp(entry: McpEntry, *, timeout: float = 15.0) -> dict:
    res = call_mcp_stdio(entry, [("toc", {})], timeout=timeout)
    toc_text = res["results"][0]["text"] if res.get("results") else ""
    return {
        "ok": res["ok"],
        "tools": res.get("tools", []),
        "toc_bytes": len(toc_text.encode("utf-8")),
        **({"error": res["error"]} if "error" in res else {}),
    }


def _run_cmd(argv: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(argv, 127, "", f"{type(exc).__name__}: {exc}")


def _merge_json_server(
    path: Path,
    entry: McpEntry,
    server_value: dict,
    *,
    remove: bool,
    dry_run: bool,
) -> dict:
    if path.is_symlink():
        return {"action": "incomplete", "path": str(path), "message": f"{path} is a symlink; edit the target file manually"}
    if path.exists():
        try:
            raw = path.read_text(encoding="utf-8")
            data = json.loads(raw) if raw.strip() else {}
        except (OSError, ValueError) as exc:
            return {"action": "incomplete", "path": str(path), "message": f"{path} is not valid JSON ({exc})"}
        if not isinstance(data, dict):
            return {"action": "incomplete", "path": str(path), "message": f"{path} root is not a JSON object"}
    else:
        data = {}

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        return {"action": "incomplete", "path": str(path), "message": f"{path} mcpServers is not an object"}

    existing = servers.get(entry.name)
    if remove:
        if existing is None:
            return {"action": "unchanged", "path": str(path), "message": "not configured"}
        if not _owns_json_entry(existing, entry.instance):
            return {
                "action": "unchanged",
                "path": str(path),
                "message": f"kept existing mcpServers.{entry.name} (belongs to different instance {_extract_entry_instance(existing)})",
            }
        after_servers = {k: v for k, v in servers.items() if k != entry.name}
        change_desc = f"remove mcpServers.{entry.name} from {path}"
    else:
        if existing is not None and existing != server_value and not _owns_json_entry(existing, entry.instance):
            return {
                "action": "conflict",
                "path": str(path),
                "message": f"refused to overwrite mcpServers.{entry.name} belonging to different instance ({_extract_entry_instance(existing)}); use a distinct --name",
            }
        if existing == server_value:
            return {"action": "unchanged", "path": str(path), "message": "already configured"}
        after_servers = {**servers, entry.name: server_value}
        change_desc = f"set mcpServers.{entry.name} in {path}"

    if dry_run:
        return {"action": "planned", "path": str(path), "message": change_desc}

    after = {**data, "mcpServers": after_servers}
    if path.exists():
        stamp = utc_now().replace(":", "").replace("-", "")
        backup = path.with_name(f"{path.name}.brill-brain-bak-{stamp}-{secrets.token_hex(3)}")
        shutil.copy2(path, backup)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(3)}.tmp")
    tmp.write_text(json.dumps(after, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return {"action": "removed" if remove else "written", "path": str(path), "message": change_desc}


def _cli_entry_state(harness: str, exe: str, entry: McpEntry) -> str:
    """Return 'owned', 'other', 'absent', or 'error' for a CLI-managed harness."""
    if harness == "gemini":
        gpath = _gemini_settings_path()
        if not gpath.is_file():
            return "absent"
        try:
            data = json.loads(gpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "error"
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict) or entry.name not in servers:
            return "absent"
        return "owned" if _owns_json_entry(servers[entry.name], entry.instance) else "other"

    if harness == "grok":
        res = _run_cmd([exe, "mcp", "doctor", entry.name, "--json"])
        if res.returncode != 0:
            err = (res.stderr + res.stdout).lower()
            return "absent" if ("not found" in err or "unknown" in err or "no server" in err) else "error"
        if entry.name not in res.stdout:
            return "absent"
        return "owned" if _stdout_owns_instance(res.stdout, entry.instance) else "other"

    probe = [exe, "mcp", "get", entry.name] if harness in ("claude", "codex") else [exe, "mcp", "list"]
    res = _run_cmd(probe)
    if res.returncode != 0:
        err = (res.stderr + res.stdout).lower()
        return "absent" if ("not found" in err or "no mcp server" in err or "does not exist" in err) else "error"
    if entry.name not in res.stdout:
        return "absent"
    return "owned" if _stdout_owns_instance(res.stdout, entry.instance) else "other"


def _connect_cli(harness: str, entry: McpEntry, *, remove: bool, dry_run: bool) -> dict:
    exe = shutil.which(harness)
    if exe is None:
        return {
            "harness": harness,
            "status": "incomplete",
            "method": "print",
            "message": f"{harness} CLI not found on PATH; add MCP entry manually",
            "snippet": entry.std_snippet(),
        }
    plans = {
        "claude": (
            ["mcp", "add", "--transport", "stdio", "--scope", "user", entry.name, "--", entry.command, *entry.args],
            ["mcp", "remove", "--scope", "user", entry.name],
            ["mcp", "get", entry.name],
        ),
        "codex": (
            ["mcp", "add", entry.name, "--", entry.command, *entry.args],
            ["mcp", "remove", entry.name],
            ["mcp", "list"],
        ),
        "gemini": (
            ["mcp", "add", "-s", "user", entry.name, entry.command, "--", *entry.args],
            ["mcp", "remove", "-s", "user", entry.name],
            None,
        ),
        "grok": (
            ["mcp", "add", "-s", "user", entry.name, entry.command, "--", *entry.args],
            ["mcp", "remove", "-s", "user", entry.name],
            ["mcp", "doctor", entry.name, "--json"],
        ),
        "hermes": (
            ["mcp", "add", entry.name, "--command", entry.command, "--args", *entry.args],
            ["mcp", "remove", entry.name],
            ["mcp", "list"],
        ),
    }
    add_args, rm_args, check_args = plans[harness]
    if dry_run:
        cmd_preview = " ".join(shlex.quote(a) for a in (rm_args if remove else add_args))
        return {
            "harness": harness,
            "status": "planned",
            "method": "cli",
            "message": f"would run `{harness} {cmd_preview}`",
        }

    state = _cli_entry_state(harness, exe, entry)
    if remove:
        if state == "error":
            return {
                "harness": harness,
                "status": "failed",
                "method": "cli",
                "message": f"could not inspect {harness} MCP config before removal; aborting removal safely",
            }
        if state == "absent":
            return {"harness": harness, "status": "unchanged", "method": "cli", "message": "not configured"}
        if state == "other":
            return {
                "harness": harness,
                "status": "unchanged",
                "method": "cli",
                "message": f"kept existing {entry.name} in {harness} (belongs to different brain instance)",
            }
        done = _run_cmd([exe, *rm_args])
        if done.returncode == 0:
            return {"harness": harness, "status": "removed", "method": "cli", "message": f"removed from {harness}"}
        return {
            "harness": harness,
            "status": "failed",
            "method": "cli",
            "message": f"{harness} mcp remove failed: {(done.stderr or done.stdout).strip()[:160]}",
        }

    if state == "other":
        return {
            "harness": harness,
            "status": "conflict",
            "method": "cli",
            "message": f"refused to overwrite {entry.name} in {harness} belonging to a different brain instance; use a distinct --name",
        }
    if state == "owned":
        _run_cmd([exe, *rm_args])

    done = _run_cmd([exe, *add_args])
    if done.returncode != 0:
        err = (done.stderr or done.stdout).strip()[:180]
        return {
            "harness": harness,
            "status": "incomplete",
            "method": "print",
            "message": f"{harness} mcp add failed ({err}); add manually",
            "snippet": entry.std_snippet(),
        }

    if harness == "gemini":
        gpath = _gemini_settings_path()
        try:
            stored = json.loads(gpath.read_text(encoding="utf-8"))["mcpServers"][entry.name]
        except (OSError, ValueError, KeyError, TypeError):
            stored = None
        if not (isinstance(stored, dict) and stored.get("command") == entry.command and stored.get("args") == list(entry.args)):
            return {
                "harness": harness,
                "status": "incomplete",
                "method": "print",
                "message": "gemini stored unexpected args; verify ~/.gemini/settings.json manually",
                "snippet": entry.std_snippet(),
            }
    elif check_args is not None:
        listed = _run_cmd([exe, *check_args])
        if listed.returncode != 0 or entry.name not in listed.stdout:
            return {
                "harness": harness,
                "status": "incomplete",
                "method": "print",
                "message": f"{harness} did not report {entry.name} after add; add manually",
                "snippet": entry.std_snippet(),
            }
    return {"harness": harness, "status": "restart_required", "method": "cli", "message": f"configured in {harness}; restart {harness} to load MCP server"}


def connect_harness(
    harness: str,
    entry: McpEntry,
    *,
    remove: bool = False,
    dry_run: bool = False,
) -> dict:
    h = harness.strip().lower()
    if h not in HARNESSES:
        raise ConnectError(f"unknown harness {harness!r}; supported: {', '.join(HARNESSES)}")

    if h == "antigravity":
        res = _merge_json_server(_antigravity_mcp_path(), entry, entry.antigravity_entry(), remove=remove, dry_run=dry_run)
        return {"harness": h, "status": _map_json_status(res["action"], remove=remove), "method": "json", "path": res["path"], "message": res["message"]}

    if h == "t3":
        res = _merge_json_server(_t3_settings_path(), entry, entry.t3_entry(), remove=remove, dry_run=dry_run)
        return {"harness": h, "status": _map_json_status(res["action"], remove=remove), "method": "json", "path": res["path"], "message": res["message"]}

    if h == "cursor":
        res = _merge_json_server(
            _cursor_mcp_path(),
            entry,
            entry.std_snippet()["mcpServers"][entry.name],
            remove=remove,
            dry_run=dry_run,
        )
        return {"harness": h, "status": _map_json_status(res["action"], remove=remove), "method": "json", "path": res["path"], "message": res["message"]}

    return _connect_cli(h, entry, remove=remove, dry_run=dry_run)


def _map_json_status(action: str, *, remove: bool) -> str:
    if action == "planned":
        return "planned"
    if action == "conflict":
        return "conflict"
    if action == "incomplete":
        return "incomplete"
    if action == "removed":
        return "removed"
    if action == "unchanged":
        return "unchanged" if remove else "verified"
    return "restart_required"


def format_undo_command(command: str, instance: Path) -> str:
    return f"{shlex.quote(command)} connect all --remove --yes --instance {shlex.quote(str(instance))}"


def connect_all(
    instance_dir: str | Path,
    *,
    targets: list[str] | None = None,
    remove: bool = False,
    dry_run: bool = False,
    command: str | None = None,
) -> dict:
    """Connect (or plan/remove) MCP wiring across detected or explicitly listed harnesses."""
    entry = make_entry(instance_dir, command=command)
    chosen = targets if targets is not None else detect_harnesses()
    smoke = {"ok": True, "skipped": True} if (remove or dry_run) else smoke_test_mcp(entry)

    # Never write harness configs if the MCP server binary itself failed smoke!
    if not remove and not dry_run and not smoke.get("ok"):
        return {
            "overall": "incomplete",
            "server_name": entry.name,
            "command": entry.command,
            "args": list(entry.args),
            "detected": detect_harnesses(),
            "targets": chosen,
            "connected_count": 0,
            "mcp_smoke": smoke,
            "results": [],
            "error": "MCP stdio smoke check failed; no harness configs were modified",
            "undo": format_undo_command(entry.command, entry.instance),
        }

    results = [connect_harness(h, entry, remove=remove, dry_run=dry_run) for h in chosen]
    connected_count = sum(1 for r in results if r["status"] in ("verified", "restart_required"))

    if dry_run:
        overall = "planned"
    elif remove:
        overall = "incomplete" if any(r["status"] in ("failed", "incomplete") for r in results) else "removed"
    elif not chosen or connected_count == 0:
        overall = "incomplete"
    elif any(r["status"] in ("incomplete", "conflict", "failed") for r in results):
        overall = "partial"
    elif any(r["status"] == "restart_required" for r in results):
        overall = "restart_required"
    else:
        overall = "verified"

    return {
        "overall": overall,
        "server_name": entry.name,
        "command": entry.command,
        "args": list(entry.args),
        "detected": detect_harnesses(),
        "targets": chosen,
        "connected_count": connected_count,
        "mcp_smoke": smoke,
        "results": results,
        "undo": format_undo_command(entry.command, entry.instance),
    }
