"""Regression tests locking ALL 5 Pass 5 findings (H1 + Low YAML comments, H4 concurrent-reader scrub,
M3 effective env/cwd resolution, L2 implicit ledger resolution & BRILL_BRAIN_INSTANCE on init).
"""
from __future__ import annotations

import json
import shlex
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
from brill_brain import cli, config, connect, doctor, ledger, search, store  # noqa: E402
from brill_brain.sessions.adapters import SessionRoots  # noqa: E402
from brill_brain.sessions.store import sync_sessions  # noqa: E402


def _make_cli_wrapper(tmp_path: Path) -> Path:
    wrapper = tmp_path / "brill-brain"
    src_dir = ROOT / "src"
    wrapper.write_text(
        f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(src_dir))} exec {shlex.quote(sys.executable)} -m brill_brain.cli \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def test_pass5_h1_and_low_hermes_yaml_document_boundary_and_comments(tmp_path: Path, monkeypatch):
    """H1 + Low: reject root JSON/flow YAML and top-level YAML merges; support `mcp_servers: # available tools`."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("HERMES_HOME", str(fake_home / ".hermes"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger", principal="Alex Rivera")
    wrapper = _make_cli_wrapper(tmp_path)
    hdir = fake_home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"

    # 1. Root flow/JSON YAML MUST be rejected without mutating file!
    root_json = '{"mcp_servers":{"keep":{"command":"/bin/echo"}}}\n'
    hcfg.write_text(root_json, encoding="utf-8")
    r_json = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
    assert r_json["overall"] == "incomplete"
    assert hcfg.read_text(encoding="utf-8") == root_json

    # 2. Top-level YAML merge `<<: *defaults` MUST be rejected without mutating file!
    merge_yaml = (
        "defaults: &d\n"
        "  mcp_servers:\n"
        "    keep:\n"
        "      command: /bin/echo\n"
        "<<: *d\n"
    )
    hcfg.write_text(merge_yaml, encoding="utf-8")
    r_merge = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
    assert r_merge["overall"] == "incomplete"
    assert hcfg.read_text(encoding="utf-8") == merge_yaml

    # 3. Low regression: `mcp_servers: # available tools` MUST work across connect, doctor, and undo!
    comment_yaml = (
        "mcp_servers: # available tools\n"
        "  keep:\n"
        "    url: http://127.0.0.1:8799/mcp\n"
    )
    hcfg.write_text(comment_yaml, encoding="utf-8")
    r_add = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
    assert r_add["overall"] == "restart_required"
    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is True and doc["status"] == "verified"
    r_rm = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))
    assert r_rm["overall"] == "removed"
    parsed_after = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert "keep" in parsed_after and "brill-brain-alex-ledger" not in parsed_after


def test_pass5_h4_concurrent_reader_reports_incomplete_physical_scrub_and_recovers(tmp_path: Path):
    """H4: holding a read-only SQLite snapshot across forget MUST warn in receipt & write_log,
    set pending_physical_scrub (surfaced by doctor), and clear all raw bytes on uncontended retry.
    """
    inst = tmp_path / "h4-concurrent"
    store.init_instance(inst, name="h4-concurrent", record_sessions=True)

    # 1. Fact & record forget under concurrent read-only snapshot on brain.sqlite3
    fact_marker = "ConcurrentFactSecretToken8841"
    rec_marker = "ConcurrentRecSecretToken9952"
    ledger.remember(inst, key="vault.token", value=fact_marker, confirmed=True)
    rec = ledger.remember(inst, f"Private note with {rec_marker}", kind="note")

    reader = sqlite3.connect(f"{(inst / 'brain.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    reader.isolation_level = None
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM facts").fetchone()
    try:
        rf = ledger.forget(inst, "vault.token", reason="cleanup")
        rr = ledger.forget(inst, rec["id"], reason="cleanup")
        assert rf["physical_scrub_complete"] is False
        assert "physical_scrub_warning" in rf
        assert rr["physical_scrub_complete"] is False
        assert "physical_scrub_warning" in rr

        # Stored write_log receipt MUST record physical_scrub_complete=false + warning!
        ro_check = store.connect_ro(inst)
        wl_f = json.loads(ro_check.execute("SELECT receipt_json FROM write_log WHERE change_id = ?", (rf["change_id"],)).fetchone()["receipt_json"])
        ro_check.close()
        assert wl_f["physical_scrub_complete"] is False
        assert "physical_scrub_warning" in wl_f
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    finally:
        reader.execute("ROLLBACK")
        reader.close()

    # Once reader closes, next uncontended write clears pending_physical_scrub and scrubs ALL bytes from DB & WAL!
    ledger.remember(inst, "Unrelated note triggering pending scrub", kind="note")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    for f in inst.glob("brain.sqlite3*"):
        blob = f.read_bytes().lower()
        assert fact_marker.lower().encode() not in blob, f"Fact marker remained in {f.name}"
        assert rec_marker.lower().encode() not in blob, f"Rec marker remained in {f.name}"

    # 2. Session forget under concurrent read-only snapshot on sessions.sqlite3
    sess_marker = "ConcurrentSessionSecretToken7733"
    claude_root = tmp_path / "claude"
    (claude_root / "p").mkdir(parents=True)
    (claude_root / "p" / "s1.jsonl").write_text(
        json.dumps({
            "type": "user", "sessionId": "s1", "timestamp": "2026-12-30T01:00:00Z", "uuid": "u1",
            "message": {"role": "user", "content": f"Contains {sess_marker}"},
        }) + "\n",
        encoding="utf-8",
    )
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "x1", grok_root=tmp_path / "x2", hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)

    s_reader = sqlite3.connect(f"{(inst / 'sessions.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    s_reader.isolation_level = None
    s_reader.execute("BEGIN")
    s_reader.execute("SELECT count(*) FROM sessions").fetchone()
    try:
        rs = ledger.forget(inst, "claude:s1", reason="cleanup")
        assert rs["archive_purged"] is False
        assert rs["physical_scrub_complete"] is False
        assert "purge_warning" in rs
    finally:
        s_reader.execute("ROLLBACK")
        s_reader.close()

    # Uncontended sync_sessions clears pending_physical_scrub and scrubs ALL bytes from sessions.sqlite3 & WAL!
    sy = sync_sessions(inst, roots=roots)
    assert sy["physical_scrub_complete"] is True
    for f in inst.glob("sessions.sqlite3*"):
        assert sess_marker.lower().encode() not in f.read_bytes().lower(), f"Session marker remained in {f.name}"


def test_pass5_m3_doctor_resolves_command_under_effective_env_and_cwd(tmp_path: Path, monkeypatch):
    """M3: bare `brill-brain` with PATH=/usr/bin:/bin and relative `./brill-brain` with different cwd MUST fail doctor!"""
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    other_cwd = tmp_path / "other_cwd"
    other_cwd.mkdir()

    bin_dir = tmp_path / "bin_dir"
    bin_dir.mkdir()
    wrapper = _make_cli_wrapper(bin_dir)

    monkeypatch.setenv("HOME", str(fake_home))
    # Doctor's own PATH HAS bin_dir, and doctor's own cwd HAS wrapper!
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.chdir(bin_dir)

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger")

    # 1. Cursor uses bare "brill-brain" with restricted PATH="/usr/bin:/bin" (missing bin_dir!)
    (fake_home / ".cursor" / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-alex-ledger": {
                    "type": "stdio",
                    "command": "brill-brain",
                    "args": ["serve", "--instance", str(inst.resolve())],
                    "env": {"PATH": "/usr/bin:/bin"},
                }
            }
        }),
        encoding="utf-8",
    )
    # 2. T3 uses relative "./brill-brain" with cwd=other_cwd (no ./brill-brain there!)
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-alex-ledger": {
                    "enabled": True,
                    "transport": {
                        "type": "stdio",
                        "command": "./brill-brain",
                        "args": ["serve", "--instance", str(inst.resolve())],
                        "cwd": str(other_cwd),
                    },
                }
            }
        }),
        encoding="utf-8",
    )

    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is False
    hc = next(c for c in doc["checks"] if c["name"] == "harness_configs")
    assert hc["status"] == "fail"
    assert "cursor" in hc["detail"] and "t3" in hc["detail"]


def test_pass5_l2_consistent_implicit_instance_resolution_and_env_var_on_init(tmp_path: Path, monkeypatch):
    """L2: `init --principal "Jordan Lee"` followed by plain `remember` works; `BRILL_BRAIN_INSTANCE` works on `init`;
    multiple named ledgers raise explicit ConfigError instead of silently writing to the wrong one.
    """
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("BRILL_BRAIN_INSTANCE", raising=False)

    # 1. init --principal "Jordan Lee" -> creates ~/Brains/jordan-ledger, then plain `remember` targets it!
    assert cli.main(["init", "--principal", "Jordan Lee"]) == 0
    jordan_dir = (fake_home / "Brains" / "jordan-ledger").resolve()
    assert (jordan_dir / "brain.sqlite3").is_file()
    assert config.resolve_instance(None) == jordan_dir
    assert cli.main(["remember", "Jordan prefers dark terminals.", "--kind", "preference"]) == 0
    assert len(search.search(jordan_dir, "dark terminals", entities=["record"])["hits"]) == 1

    # 2. Second named ledger in ~/Brains causes implicit resolve_instance(None) to refuse ambiguity loudly!
    assert cli.main(["init", "--name", "acme-ledger"]) == 0
    with pytest.raises(config.ConfigError, match="multiple ledgers found"):
        config.resolve_instance(None)

    # 3. BRILL_BRAIN_INSTANCE is respected by `init`!
    env_target = (tmp_path / "env-custom-ledger").resolve()
    monkeypatch.setenv("BRILL_BRAIN_INSTANCE", str(env_target))
    assert cli.main(["init", "--principal", "Jordan Lee"]) == 0
    assert (env_target / "brain.sqlite3").is_file()
