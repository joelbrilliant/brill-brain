"""Guided and agent-friendly setup flow (`brill-brain setup`).

Consent-first:
- Without `--yes`, builds the exact planned directory and harness edits without writing anything.
- Historical past-session import defaults OFF unless `--import-sessions` is explicitly passed.
- Re-running with `--import-sessions` on an existing brain persists `record = true` in brain.toml.
- Never reports success when harness connection was requested and zero harnesses connected.
"""
from __future__ import annotations

import shlex
import shutil
from pathlib import Path

from brill_brain.config import (
    VALID_INSTANCE_SCOPES,
    ConfigError,
    default_ledger_name,
    load_config,
    local_timezone,
    sanitize_name,
)
from brill_brain.connect import (
    ConnectError,
    McpEntry,
    connect_all,
    connect_harness,
    detect_harnesses,
    format_undo_command,
    resolve_command,
)
from brill_brain.sessions.store import sync_sessions
from brill_brain.store import init_instance


def _preview_harness_changes(inst: Path, clean_name: str, targets: list[str], command: str | None) -> list[dict]:
    cmd = command
    if not cmd:
        try:
            cmd = resolve_command()
        except ConnectError:
            cmd = str((Path.home() / ".local" / "bin" / "brill-brain").resolve())
    server_name = f"brill-brain-{clean_name}" if clean_name != "brill-brain" else "brill-brain"
    entry = McpEntry(name=server_name, command=cmd, args=("serve", "--instance", str(inst)), instance=inst)
    return [connect_harness(h, entry, remove=False, dry_run=True) for h in targets]


def run_setup(
    *,
    name: str | None = None,
    base_dir: str | Path = "~/Brains",
    principal: str = "",
    timezone_name: str | None = None,
    scope: str | None = None,
    connect: bool = True,
    import_sessions: bool = False,
    yes: bool = False,
    targets: list[str] | None = None,
    command: str | None = None,
) -> dict:
    scope_explicit = scope is not None
    clean_scope = str(scope if scope is not None else "personal").strip().lower()
    if clean_scope not in VALID_INSTANCE_SCOPES:
        raise ConfigError(f"invalid setup scope {scope!r}; choose from {', '.join(VALID_INSTANCE_SCOPES)}")
    folder_name = sanitize_name(name) if name else default_ledger_name(principal)
    inst = (Path(base_dir).expanduser() / folder_name).resolve()
    tz = (timezone_name or local_timezone()).strip() or "UTC"

    # M5: When an instance already exists, reject explicit scope conflicts before indexing anything!
    if (inst / "brain.toml").is_file():
        existing_cfg = load_config(inst)
        if scope_explicit and clean_scope != existing_cfg.scope:
            suggested = f"{clean_scope}-ledger" if clean_scope != "shared" else "shared-ledger"
            raise ConfigError(
                f"existing vault at {inst} has scope={existing_cfg.scope!r}, not requested scope={clean_scope!r}; "
                f"pass --name {suggested} (or a separate --dir) to keep vaults physically isolated"
            )
        effective_name = existing_cfg.name
        effective_principal = existing_cfg.principal
        effective_tz = existing_cfg.timezone
        effective_scope = existing_cfg.scope
        effective_import_sessions = bool(import_sessions) or existing_cfg.sessions.record
    else:
        effective_name = folder_name
        effective_principal = principal.strip()
        effective_tz = tz
        effective_scope = clean_scope
        effective_import_sessions = bool(import_sessions)

    detected = detect_harnesses()
    chosen_targets = targets if targets is not None else detected
    planned_changes = _preview_harness_changes(inst, effective_name, chosen_targets, command) if connect else []

    eff_cmd = command or ("brill-brain" if shutil.which("brill-brain") else str((Path.home() / ".local" / "bin" / "brill-brain").resolve()))
    undo_cmd = format_undo_command(eff_cmd, inst)
    snippet_cmd = f"{shlex.quote(eff_cmd)} snippet --instance {shlex.quote(str(inst))}"
    plan = {
        "instance": str(inst),
        "name": effective_name,
        "principal": effective_principal,
        "timezone": effective_tz,
        "scope": effective_scope,
        "connect_harnesses": chosen_targets if connect else [],
        "detected_harnesses": detected,
        "planned_config_changes": planned_changes,
        "import_past_sessions": effective_import_sessions,
        "agent_snippet_command": snippet_cmd,
        "undo": {
            "disconnect": undo_cmd,
            "note": f"Your SQLite brain files stay at {shlex.quote(str(inst))} until you delete them yourself.",
        },
    }

    if not yes:
        return {
            "status": "approval_required",
            "applied": False,
            "message": "Review the planned changes and re-run with `--yes` after user consent.",
            "plan": plan,
        }

    init_res = init_instance(
        inst,
        name=effective_name,
        principal=effective_principal,
        timezone_name=effective_tz,
        scope=effective_scope,
        record_sessions=True if import_sessions else None,
        exist_ok=True,
    )

    sess_res = (
        sync_sessions(inst, force=False)
        if init_res.get("record_sessions")
        else {"status": "disabled", "sessions_indexed": 0, "messages_indexed": 0}
    )

    connect_res: dict | None = None
    if connect:
        if targets is None and not chosen_targets:
            connect_res = {
                "overall": "no_harnesses_detected",
                "detected": [],
                "targets": [],
                "connected_count": 0,
                "results": [],
                "note": "No supported local agent harnesses detected; CLI vault is ready. Connect later with `brill-brain connect`.",
                "undo": undo_cmd,
            }
        else:
            try:
                connect_res = connect_all(inst, targets=chosen_targets, remove=False, dry_run=False, command=command)
            except ConnectError as exc:
                connect_res = {"overall": "incomplete", "error": str(exc), "connected_count": 0, "results": []}

    if not connect:
        overall = "verified"
    elif connect_res is not None and connect_res.get("overall") == "no_harnesses_detected":
        overall = "verified"
    elif connect_res is None or connect_res.get("overall") == "incomplete":
        overall = "incomplete"
    elif connect_res.get("overall") == "restart_required":
        overall = "restart_required"
    elif connect_res.get("overall") == "partial":
        overall = "partial"
    else:
        overall = "verified"

    undo = dict(plan["undo"])
    if isinstance(connect_res, dict) and connect_res.get("undo"):
        undo["disconnect"] = connect_res["undo"]

    return {
        "status": overall,
        "applied": True,
        "brain": init_res,
        "sessions": sess_res,
        "connect": connect_res,
        "agent_snippet_command": snippet_cmd,
        "undo": undo,
    }
