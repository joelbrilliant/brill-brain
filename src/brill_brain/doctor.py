"""End-to-end diagnostics and real MCP-consumer smoke check (`brill-brain doctor`)."""
from __future__ import annotations

import json
import secrets
from pathlib import Path

from brill_brain import ledger, search
from brill_brain.config import load_config
from brill_brain.connect import (
    ConnectError,
    call_mcp_stdio,
    detect_harnesses,
    inspect_json_harnesses,
    make_entry,
    smoke_test_mcp,
)
from brill_brain.sessions.store import sessions_status
from brill_brain.store import verify_integrity


def run_doctor(instance_dir: str | Path, *, smoke: bool = False, command: str | None = None) -> dict:
    """Inspect SQLite health, UTF-8 TOC size, MCP stdio server, real harness configs, and optional MCP round-trip smoke."""
    inst = Path(instance_dir).expanduser().resolve()
    checks: list[dict] = []

    # 1. Config & SQLite integrity
    try:
        cfg = load_config(inst)
        integ = verify_integrity(inst)
        checks.append({
            "name": "sqlite_integrity",
            "status": "pass" if integ["ok"] else "fail",
            "detail": f"schema v{integ['schema_version']}, integrity={integ['integrity_check']}, counts={integ['counts']}",
        })
    except Exception as exc:
        return {
            "ok": False,
            "status": "incomplete",
            "instance": str(inst),
            "checks": [{"name": "sqlite_integrity", "status": "fail", "detail": str(exc)}],
        }

    # 2. Deterministic TOC build (enforced in UTF-8 bytes)
    try:
        toc = search.build_toc(inst)
        toc_bytes = len(toc.encode("utf-8"))
        checks.append({
            "name": "deterministic_toc",
            "status": "pass" if 0 < toc_bytes <= search.MAX_TOC_BYTES else "fail",
            "detail": f"{toc_bytes} UTF-8 bytes",
        })
    except Exception as exc:
        checks.append({"name": "deterministic_toc", "status": "fail", "detail": str(exc)})

    # 3. Sessions status
    sess = sessions_status(inst)
    checks.append({
        "name": "sessions_archive",
        "status": "pass",
        "detail": f"record={cfg.sessions.record}, sessions={sess['sessions']}, messages={sess['messages']}",
    })

    # 4. MCP stdio handshake + real harness config readback
    entry = None
    try:
        entry = make_entry(inst, command=command)
        mcp = smoke_test_mcp(entry)
        checks.append({
            "name": "mcp_stdio_handshake",
            "status": "pass" if mcp.get("ok") else "fail",
            "detail": f"tools={mcp.get('tools', [])}" if mcp.get("ok") else mcp.get("error", "failed"),
        })
    except ConnectError as exc:
        checks.append({"name": "mcp_stdio_handshake", "status": "warn", "detail": str(exc)})

    # 5. Inspect actual harness config files (detect broken JSON, missing entries, or instance mismatches!)
    harnesses = detect_harnesses()
    if entry is not None:
        cfg_checks = inspect_json_harnesses(entry)
        broken = [c for c in cfg_checks if c["status"] == "broken"]
        missing_or_mismatch = [c for c in cfg_checks if c["status"] in ("missing", "mismatch")]
        configured = [c for c in cfg_checks if c["status"] == "configured"]
        if broken:
            checks.append({
                "name": "harness_configs",
                "status": "fail",
                "detail": "; ".join(f"{c['harness']} ({c['detail']})" for c in broken),
            })
        elif missing_or_mismatch:
            checks.append({
                "name": "harness_configs",
                "status": "warn",
                "detail": "; ".join(f"{c['harness']}={c['status']} ({c['detail']})" for c in cfg_checks),
            })
        elif configured:
            checks.append({
                "name": "harness_configs",
                "status": "pass",
                "detail": ", ".join(f"{c['harness']}=configured" for c in configured),
            })
        else:
            checks.append({
                "name": "harness_configs",
                "status": "warn" if not harnesses else "pass",
                "detail": f"detected={harnesses or 'none'} (no JSON config files checked)",
            })
    else:
        checks.append({
            "name": "harness_configs",
            "status": "warn",
            "detail": f"detected={harnesses or 'none'} (CLI binary unresolved)",
        })

    # 6. Live round-trip smoke check driving the REAL MCP stdio consumer path!
    if smoke:
        token = f"smoke-{secrets.token_hex(6)}"
        fkey = f"doctor.{token.replace('-', '_')}"
        try:
            r1 = ledger.remember(inst, key=fkey, value="initial-alpha", project="general", agent="doctor")
            orig_src_id = r1["source_id"]
            r2 = ledger.correct(inst, fkey, "updated-beta", reason="doctor smoke test", agent="doctor")

            if entry is not None:
                mcp_read = call_mcp_stdio(
                    entry,
                    [
                        ("search", {"query": "updated-beta", "entities": ["fact"]}),
                        ("fact_get", {"key": fkey, "detail": True}),
                    ],
                )
                s_data = json.loads(mcp_read["results"][0]["text"]) if mcp_read["ok"] else {}
                fg_data = json.loads(mcp_read["results"][1]["text"]) if mcp_read["ok"] else {}
                read_ok = (
                    mcp_read["ok"]
                    and any(h["id"] == fkey for h in s_data.get("hits", []))
                    and bool(fg_data.get("facts"))
                    and fg_data["facts"][0]["value"] == "updated-beta"
                )
            else:
                s_data = search.search(inst, "updated-beta", entities=["fact"])
                fg_data = search.fact_get(inst, fkey, detail=True)
                read_ok = any(h["id"] == fkey for h in s_data["hits"]) and fg_data["facts"][0]["value"] == "updated-beta"

            r3 = ledger.forget(inst, fkey, reason="doctor cleanup", agent="doctor")

            if entry is not None:
                mcp_after = call_mcp_stdio(
                    entry,
                    [
                        ("search", {"query": "updated-beta", "entities": ["fact", "source"]}),
                        ("fact_get", {"key": fkey}),
                        ("get", {"entity": "source", "id": orig_src_id}),
                    ],
                )
                s_after = json.loads(mcp_after["results"][0]["text"]) if mcp_after["ok"] else {"hits": ["err"]}
                fg_after = json.loads(mcp_after["results"][1]["text"]) if mcp_after["ok"] else {"facts": ["err"]}
                src_after = json.loads(mcp_after["results"][2]["text"]) if mcp_after["ok"] else {"found": True}
                gone_ok = (
                    mcp_after["ok"]
                    and not any(h["id"] == fkey for h in s_after.get("hits", []))
                    and len(fg_after.get("facts", [])) == 0
                    and src_after.get("found") is False
                )
            else:
                gone_ok = (
                    not any(h["id"] == fkey for h in search.search(inst, "updated-beta", entities=["fact", "source"])["hits"])
                    and len(search.fact_get(inst, fkey)["facts"]) == 0
                    and search.get_item(inst, "source", orig_src_id)["found"] is False
                )

            ok_smoke = (r1["status"] == "applied" and r2["status"] == "applied" and read_ok and r3["status"] == "applied" and gone_ok)
            checks.append({
                "name": "round_trip_smoke",
                "status": "pass" if ok_smoke else "fail",
                "detail": "remember -> correct -> MCP read -> forget -> MCP source-redaction verified" if ok_smoke else "round-trip mismatch",
            })
        except Exception as exc:
            checks.append({"name": "round_trip_smoke", "status": "fail", "detail": str(exc)})

    failed = [c for c in checks if c["status"] == "fail"]
    warned = [c for c in checks if c["status"] == "warn"]
    overall = "incomplete" if failed else ("warn" if warned else "verified")
    return {
        "ok": len(failed) == 0,
        "status": overall,
        "instance": str(inst),
        "name": cfg.name,
        "checks": checks,
    }
