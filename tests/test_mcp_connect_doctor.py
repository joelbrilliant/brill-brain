"""Phase 3 tests: real subprocess Day-1 Friend Acceptance Test, H7 ownership/conflict/smoke-stop/backup uniqueness,
H8 doctor config readback & real MCP smoke, M1 existing-brain session opt-in, M6 quoted space paths.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

from brill_brain import connect, doctor, setup_cmd, store
from brill_brain.config import load_config


def _make_cli_wrapper(tmp_path: Path) -> Path:
    wrapper = tmp_path / "brill-brain"
    src_dir = Path(__file__).resolve().parents[1] / "src"
    wrapper.write_text(
        f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(src_dir))} exec {shlex.quote(sys.executable)} -m brill_brain.cli \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def test_real_two_process_day_one_friend_acceptance(tmp_path: Path):
    """Real subprocess Day-1 Friend Test:
    Agent A runs CLI subprocess -> Agent B runs real MCP stdio subprocess -> correct -> MCP verify -> forget -> MCP verify.
    """
    wrapper = _make_cli_wrapper(tmp_path)
    inst = tmp_path / "My Friend Brain"  # intentionally includes spaces!

    init_p = subprocess.run(
        [str(wrapper), "init", "--instance", str(inst), "--name", "personal", "--principal", "Jamie"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(init_p.stdout)["status"] == "created"
    entry = connect.make_entry(inst, command=str(wrapper))

    # Agent B checks Day-1 empty TOC over real stdio MCP subprocess
    r0 = connect.call_mcp_stdio(entry, [("toc", {})])
    assert r0["ok"] is True
    assert "empty brain" in r0["results"][0]["text"].lower()

    # Agent A saves a preference via CLI subprocess
    rem_p = subprocess.run(
        [
            str(wrapper), "remember",
            "Always write commit messages in imperative mood and keep PRs under 300 lines.",
            "--kind", "preference", "--project", "personal", "--confirmed", "--agent", "agent-a",
            "--instance", str(inst),
        ],
        capture_output=True, text=True, check=True,
    )
    rem = json.loads(rem_p.stdout)
    pref_id, orig_src = rem["id"], rem["source_id"]

    # Agent B (separate process over real stdio MCP) recalls preference with its source
    r1 = connect.call_mcp_stdio(
        entry,
        [
            ("search", {"query": "commit messages PRs"}),
            ("get", {"entity": "record", "id": pref_id}),
        ],
    )
    assert r1["ok"] is True
    hits = json.loads(r1["results"][0]["text"])["hits"]
    assert any(h["id"] == pref_id and h["source_id"] == orig_src for h in hits)
    assert json.loads(r1["results"][1]["text"])["item"]["source_author"] == "Jamie"

    # Agent A corrects preference via CLI; Agent B sees new version over MCP
    subprocess.run(
        [
            str(wrapper), "correct", pref_id, "Keep PRs under 200 lines and include a test plan.",
            "--reason", "Tighter PR limit", "--confirmed", "--agent", "agent-a", "--instance", str(inst),
        ],
        capture_output=True, text=True, check=True,
    )
    r2 = connect.call_mcp_stdio(entry, [("get", {"entity": "record", "id": pref_id})])
    assert "200 lines" in json.loads(r2["results"][0]["text"])["item"]["body"]

    # Agent A forgets preference via CLI; Agent B verifies empty search AND redacted original source!
    subprocess.run(
        [str(wrapper), "forget", pref_id, "--reason", "Retired", "--agent", "agent-a", "--instance", str(inst)],
        capture_output=True, text=True, check=True,
    )
    r3 = connect.call_mcp_stdio(
        entry,
        [
            ("search", {"query": "200 lines test plan"}),
            ("get", {"entity": "source", "id": orig_src}),
        ],
    )
    assert json.loads(r3["results"][0]["text"])["hits"] == []
    assert json.loads(r3["results"][1]["text"])["found"] is False


def test_h7_ownership_conflict_failed_smoke_stop_and_quoted_undo(tmp_path: Path, monkeypatch):
    """H7 & M6 regressions: two 'personal' brains never overwrite each other; failed smoke writes nothing; space-safe undo."""
    fake_home = tmp_path / "home with spaces"
    (fake_home / ".cursor").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")

    wrapper = _make_cli_wrapper(tmp_path)
    inst_a = fake_home / "Brains A" / "personal"
    inst_b = fake_home / "Brains B" / "personal"
    store.init_instance(inst_a, name="personal")
    store.init_instance(inst_b, name="personal")

    # Failed MCP smoke MUST stop before touching Cursor's config!
    bad_bin = tmp_path / "broken-bin"
    bad_bin.write_text("#!/bin/sh\nexit 1\n")
    bad_bin.chmod(0o755)
    bad_res = connect.connect_all(inst_a, dry_run=False, command=str(bad_bin))
    assert bad_res["overall"] == "incomplete"
    assert not (fake_home / ".cursor" / "mcp.json").exists()

    # Connect inst_a cleanly
    res_a = connect.connect_all(inst_a, dry_run=False, command=str(wrapper))
    assert res_a["overall"] == "restart_required"
    # Undo command must quote spaces cleanly!
    tokens = shlex.split(res_a["undo"])
    assert str(inst_a.resolve()) in tokens

    # Connecting inst_b (same name 'personal', different directory) MUST report conflict and keep inst_a!
    res_b = connect.connect_all(inst_b, dry_run=False, command=str(wrapper))
    assert res_b["results"][0]["status"] == "conflict"
    assert res_b["connected_count"] == 0

    # Removing inst_b MUST NOT remove inst_a's Cursor entry!
    rm_b = connect.connect_all(inst_b, remove=True, dry_run=False, command=str(wrapper))
    assert rm_b["results"][0]["status"] == "unchanged"
    cur_data = json.loads((fake_home / ".cursor" / "mcp.json").read_text())
    assert str(inst_a.resolve()) in cur_data["mcpServers"]["brill-brain-personal"]["args"]

    # Removing inst_a cleanly removes its own entry
    rm_a = connect.connect_all(inst_a, remove=True, dry_run=False, command=str(wrapper))
    assert rm_a["results"][0]["status"] == "removed"
    assert "brill-brain-personal" not in json.loads((fake_home / ".cursor" / "mcp.json").read_text())["mcpServers"]


def test_h8_doctor_catches_missing_or_broken_harness_config_and_m1_opt_in(tmp_path: Path, monkeypatch):
    """H8 & M1 regressions: doctor flags missing/broken Cursor JSON; setup --import-sessions persists record=true."""
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")

    wrapper = _make_cli_wrapper(tmp_path)

    # First setup with sessions OFF (default)
    s1 = setup_cmd.run_setup(name="personal", base_dir=fake_home / "Brains", principal="Dana", yes=True, command=str(wrapper))
    inst = Path(s1["brain"]["instance"])
    assert load_config(inst).sessions.record is False

    # Doctor passes when Cursor config is valid and matches instance (including repeatable smoke runs!)
    d_ok = doctor.run_doctor(inst, smoke=True, command=str(wrapper))
    assert d_ok["ok"] is True
    assert d_ok["status"] == "verified"
    d_ok2 = doctor.run_doctor(inst, smoke=True, command=str(wrapper))
    assert d_ok2["ok"] is True
    assert d_ok2["status"] == "verified"

    # Remove Cursor entry -> doctor MUST NOT report 'verified'!
    (fake_home / ".cursor" / "mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    d_missing = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert d_missing["status"] == "warn"

    # Corrupt Cursor JSON -> doctor MUST FAIL (`ok: False`, `status: 'incomplete'`)!
    (fake_home / ".cursor" / "mcp.json").write_text("{broken json", encoding="utf-8")
    d_broken = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert d_broken["ok"] is False
    assert d_broken["status"] == "incomplete"

    # M1: Re-running setup --import-sessions --no-connect --yes persists record=true in brain.toml!
    s2 = setup_cmd.run_setup(
        name="personal",
        base_dir=fake_home / "Brains",
        principal="Dana",
        connect=False,
        import_sessions=True,
        yes=True,
        command=str(wrapper),
    )
    assert s2["brain"]["record_sessions"] is True
    assert load_config(inst).sessions.record is True
