"""Regression tests locking EVERY Pass 6 finding (H1 BOM/indented JSON/--- flow/unindented lists/comment preservation,
H4 crash-safe durable pending_physical_scrub, M3 relative PATH vs cwd, correct() retry, doctor --smoke deferred warn).
"""
from __future__ import annotations

import json
import shlex
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
from brill_brain import connect, doctor, ledger, store  # noqa: E402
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


def test_pass6_h1_hermes_bom_indented_json_doc_marker_unindented_lists_and_comment(tmp_path: Path, monkeypatch):
    """H1 + Medium + Low: reject indented JSON and `--- {...}`; handle UTF-8 BOM, PyYAML unindented lists,
    and preserve inline comment on final-server undo.
    """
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

    # 1. Indented JSON and `--- {...}` MUST be rejected without mutating file!
    for bad in (
        '  {"mcp_servers":{"keep":{"command":"/bin/echo"}}}\n',
        '--- {"mcp_servers":{"keep":{"command":"/bin/echo"}}}\n',
    ):
        hcfg.write_text(bad, encoding="utf-8")
        res = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
        assert res["overall"] == "incomplete", f"must reject {bad!r}"
        assert hcfg.read_text(encoding="utf-8") == bad

    # 2. UTF-8 BOM before `mcp_servers:` MUST preserve `keep` without duplicate keys!
    bom_yaml = "\ufeffmcp_servers:\n  keep:\n    url: http://127.0.0.1:8799/mcp\n"
    hcfg.write_text(bom_yaml, encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    parsed_bom = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert set(parsed_bom.keys()) == {"keep", "brill-brain-alex-ledger"}
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert set(connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8")).keys()) == {"keep"}

    # 3. Standard PyYAML unindented block sequences (`toolsets:\n- terminal\n- file`) MUST pass connect, doctor, undo!
    unindented_yaml = "toolsets:\n- terminal\n- file\nmcp_servers:\n  keep:\n    url: http://127.0.0.1:8799/mcp\n"
    hcfg.write_text(unindented_yaml, encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["status"] == "verified"
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert "- terminal\n- file" in hcfg.read_text(encoding="utf-8")

    # 4. Low: removing final server from `mcp_servers: # available tools` MUST preserve `# available tools`!
    hcfg.write_text("mcp_servers: # available tools\n", encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert "# available tools" in hcfg.read_text(encoding="utf-8")


def test_pass6_h4_crash_safe_pending_scrub_correct_retry_and_doctor_smoke_warn(tmp_path: Path, monkeypatch):
    """H4 + Mediums:
    - Terminating a retry BEFORE checkpoint completion MUST leave pending_physical_scrub durable on disk!
    - `correct` on both facts and records retries and completes pending physical cleanup.
    - `doctor --smoke` warns when a concurrent reader defers its own smoke forget compaction.
    """
    inst = tmp_path / "h4-crash"
    store.init_instance(inst, name="h4-crash", record_sessions=True)
    wrapper = _make_cli_wrapper(tmp_path)

    # 1. Fact forget under snapshot -> interrupt retry mid-compaction -> pending_physical_scrub MUST survive!
    m1 = "CrashSafeFactToken112233"
    ledger.remember(inst, key="sec.secret1", value=m1, confirmed=True)
    ledger.remember(inst, key="sec.other", value="v1", confirmed=True)
    n1 = ledger.remember(inst, "Keep note body", kind="note")

    reader = sqlite3.connect(f"{(inst / 'brain.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    reader.isolation_level = None
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM facts").fetchone()
    try:
        r_fgt = ledger.forget(inst, "sec.secret1")
        assert r_fgt["physical_scrub_complete"] is False
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None

        # Simulate crash right inside run_physical_vacuum_and_checkpoint during retry!
        orig_vac = store.run_physical_vacuum_and_checkpoint

        def _boom(_con):
            raise RuntimeError("simulated mid-compaction crash")

        monkeypatch.setattr(store, "run_physical_vacuum_and_checkpoint", _boom)
        try:
            try:
                ledger.remember(inst, "Write that crashes during retry", kind="note")
            except RuntimeError:
                pass
        finally:
            monkeypatch.setattr(store, "run_physical_vacuum_and_checkpoint", orig_vac)

        # Pending state MUST still be durable after crash!
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None

        # Doctor --smoke while snapshot held MUST warn (not claim round_trip_smoke=pass)!
        fake_home = tmp_path / "empty_home"
        fake_home.mkdir()
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        doc_smoke = doctor.run_doctor(inst, smoke=True, command=str(wrapper))
        sm = next(c for c in doc_smoke["checks"] if c["name"] == "round_trip_smoke")
        assert sm["status"] == "warn"
        assert doc_smoke["status"] == "warn"
    finally:
        reader.execute("ROLLBACK")
        reader.close()

    # 2. `correct` on fact clears pending physical scrub and scrubs all bytes!
    ledger.correct(inst, "sec.other", "v2", reason="update")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    for f in inst.glob("brain.sqlite3*"):
        assert m1.lower().encode() not in f.read_bytes().lower()

    # 3. `correct` on record ALSO clears pending physical scrub!
    m2 = "CrashSafeRecordToken445566"
    r_drop = ledger.remember(inst, f"Secret {m2}", kind="note")
    reader2 = sqlite3.connect(f"{(inst / 'brain.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    reader2.isolation_level = None
    reader2.execute("BEGIN")
    reader2.execute("SELECT count(*) FROM records").fetchone()
    try:
        assert ledger.forget(inst, r_drop["id"])["physical_scrub_complete"] is False
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    finally:
        reader2.execute("ROLLBACK")
        reader2.close()
    ledger.correct(inst, n1["id"], "Updated note body", reason="update")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    for f in inst.glob("brain.sqlite3*"):
        assert m2.lower().encode() not in f.read_bytes().lower()


def test_pass6_m3_relative_path_resolved_against_registered_cwd(tmp_path: Path, monkeypatch):
    """M3: `PATH=bin:/usr/bin:/bin` with `bin/brill-brain` under registered `cwd` MUST pass doctor even from another dir!"""
    fake_home = tmp_path / "home"
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    reg_cwd = tmp_path / "app_root"
    (reg_cwd / "bin").mkdir(parents=True)
    wrapper = _make_cli_wrapper(reg_cwd / "bin")

    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.chdir(other_dir)

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger")
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-alex-ledger": {
                    "enabled": True,
                    "transport": {
                        "type": "stdio",
                        "command": "brill-brain",
                        "args": ["serve", "--instance", str(inst.resolve())],
                        "env": {"PATH": "bin:/usr/bin:/bin"},
                        "cwd": str(reg_cwd),
                    },
                }
            }
        }),
        encoding="utf-8",
    )

    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is True and doc["status"] == "verified", doc
