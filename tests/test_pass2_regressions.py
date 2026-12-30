"""Regression tests locking every Pass 2 review finding (B1, H5, H7, H8, H2, H6/M1, H3/H4, M3/M4, H9)."""
from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bundle  # noqa: E402
import hygiene_check  # noqa: E402
from brill_brain import connect, doctor, ledger, search, setup_cmd, store  # noqa: E402
from brill_brain.sessions.adapters import SessionRoots  # noqa: E402
from brill_brain.sessions.store import get_session, search_sessions, sync_sessions  # noqa: E402


def test_pass2_b1_remember_supersede_then_forget_redacts_original_source(tmp_path: Path):
    """B1: remember(coralquartz) -> remember(ocean) -> forget -> original source MUST be gone."""
    inst = tmp_path / "b1"
    store.init_instance(inst, name="b1", principal="Alex")

    r1 = ledger.remember(inst, key="prefs.colour", value="coralquartz", confirmed=True)
    r2 = ledger.remember(inst, key="prefs.colour", value="ocean", confirmed=True)
    assert r2["action"] == "superseded"

    ledger.forget(inst, "prefs.colour", reason="remove colour")

    assert search.get_item(inst, "source", r1["source_id"])["found"] is False
    assert search.get_item(inst, "source", r2["source_id"])["found"] is False
    assert search.search(inst, "coralquartz")["hits"] == []
    assert search.search(inst, "ocean")["hits"] == []


def test_pass2_h5_checkpoint_and_action_use_independent_sources(tmp_path: Path):
    """H5: forgetting a checkpoint must NOT break or hide its surviving updated action."""
    inst = tmp_path / "h5"
    store.init_instance(inst, name="h5")

    act = ledger.remember(inst, "Migrate billing job", kind="action", project="billing")
    cp = ledger.checkpoint(
        inst,
        project="billing",
        summary="Dry run completed.",
        next_step="Cut over Monday.",
        action_id=act["id"],
        action_status="waiting",
    )
    ledger.forget(inst, cp["id"], reason="clear old checkpoint")

    surviving = search.get_item(inst, "record", act["id"])
    assert surviving["found"] is True
    assert surviving["item"]["status"] == "waiting"


def test_pass2_h7_cli_exact_instance_boundary_and_malformed_undo_failure(tmp_path: Path, monkeypatch):
    """H7: `personal` must NOT match `personal-archive`; malformed JSON undo MUST report incomplete."""
    inst_short = tmp_path / "Brains" / "personal"
    inst_long = tmp_path / "Brains" / "personal-archive"
    fake_stdout = f"brill-brain-personal\n  command: /usr/local/bin/brill-brain\n  args: serve --instance {inst_long}\n"
    assert connect._stdout_owns_instance(fake_stdout, inst_short) is False
    assert connect._stdout_owns_instance(fake_stdout, inst_long) is True

    # Malformed Cursor JSON on --remove MUST report overall='incomplete', NOT 'removed'!
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".cursor" / "mcp.json").write_text("{malformed", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")
    store.init_instance(inst_short, name="personal")
    dummy_bin = tmp_path / "brill-brain"
    dummy_bin.write_text("#!/bin/sh\nexit 0\n")
    dummy_bin.chmod(0o755)
    rm = connect.connect_all(inst_short, targets=["cursor"], remove=True, dry_run=False, command=str(dummy_bin))
    assert rm["overall"] == "incomplete"


def test_pass2_h8_doctor_rejects_nonexistent_command_and_empty_codex_dir(tmp_path: Path, monkeypatch):
    """H8: nonexistent Cursor command fails doctor; empty ~/.codex dir does NOT pass as verified."""
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")

    inst = fake_home / "Brains" / "personal"
    store.init_instance(inst, name="personal")
    wrapper = tmp_path / "brill-brain"
    src_dir = ROOT / "src"
    wrapper.write_text(f"#!/bin/sh\nPYTHONPATH={src_dir} exec {sys.executable} -m brill_brain.cli \"$@\"\n")
    wrapper.chmod(0o755)

    # Point Cursor at a nonexistent binary but valid instance path
    (fake_home / ".cursor" / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-personal": {
                    "type": "stdio",
                    "command": "/nonexistent/path/brill-brain",
                    "args": ["serve", "--instance", str(inst.resolve())],
                }
            }
        }),
        encoding="utf-8",
    )
    d1 = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert d1["ok"] is False
    assert d1["status"] == "incomplete"

    # Now fix Cursor entry, leaving ~/.codex empty with no codex CLI -> doctor MUST warn, NOT verified!
    (fake_home / ".cursor" / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-personal": {
                    "type": "stdio",
                    "command": str(wrapper),
                    "args": ["serve", "--instance", str(inst.resolve())],
                }
            }
        }),
        encoding="utf-8",
    )
    d2 = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert d2["status"] == "warn"


def test_pass2_h2_tombstoned_session_immediately_hidden_even_if_archive_unpurged(tmp_path: Path):
    """H2: if ledger tombstones a session while sessions.sqlite3 still holds rows, reads MUST immediately hide it."""
    inst = tmp_path / "h2"
    claude_root = tmp_path / "claude"
    proj = claude_root / "p"
    proj.mkdir(parents=True)
    (proj / "s1.jsonl").write_text(
        json.dumps({"type": "user", "sessionId": "s1", "timestamp": "2026-12-30T01:00:00Z", "uuid": "u1", "message": {"role": "user", "content": "UniqueSessionPhrase991"}}) + "\n",
        encoding="utf-8",
    )
    store.init_instance(inst, name="h2", record_sessions=True)
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "x1", grok_root=tmp_path / "x2", hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)

    # Simulate a ledger tombstone committed BEFORE sessions.sqlite3 purge ran (e.g. sessions.sqlite3 was write-locked)
    lcon = sqlite3.connect(str(inst / "brain.sqlite3"))
    lcon.execute(
        "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at) VALUES ('session', 'claude:s1', 'locked', 'test', '2026-12-30T00:00:00Z')"
    )
    lcon.commit()
    lcon.close()

    assert get_session(inst, "claude:s1")["found"] is False
    assert search_sessions(inst, "UniqueSessionPhrase991") == []


def test_pass2_mediums_preview_provenance_custom_title_historical_and_wheel_allowlist(tmp_path: Path, monkeypatch):
    """H6/M1, H3/H4, M3/M4, H9 regressions."""
    # H6/M1: preview on an already opted-in brain MUST report import_past_sessions: True
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")
    inst = fake_home / "Brains" / "personal"
    store.init_instance(inst, name="personal", record_sessions=True)
    plan = setup_cmd.run_setup(name="personal", base_dir=fake_home / "Brains", yes=False)
    assert plan["plan"]["import_past_sessions"] is True

    # H3/H4: changing only source/author MUST record the new provenance (not return unchanged)
    f1 = ledger.remember(inst, key="app.owner", value="Ops", source_text="Initial guess", author="bot", confirmed=True)
    f2 = ledger.remember(inst, key="app.owner", value="Ops", source_text="Signed charter v2", author="Alex", confirmed=True)
    assert f2["idempotent_replay"] is False
    assert f2["source_id"] != f1["source_id"]
    assert search.fact_get(inst, "app.owner", detail=True)["facts"][0]["source_author"] == "Alex"

    # M4: search marks superseded source as historical=True
    src_hits = search.search(inst, "Initial guess", entities=["source"])["hits"]
    assert len(src_hits) == 1
    assert src_hits[0]["historical"] is True

    # M3: explicit custom title on note is preserved on correction unless --title passed
    n1 = ledger.remember(inst, "Original Wednesday draft body", kind="note", title="Release Checklist")
    ledger.correct(inst, n1["id"], "Updated Friday final body")
    assert search.get_item(inst, "record", n1["id"])["item"]["title"] == "Release Checklist"

    # H9: unexpected Python module injected into a wheel MUST be rejected by shared allowlist!
    dist = tmp_path / "dist"
    res = bundle.build(dist, engine=ROOT)
    bad_whl = tmp_path / "rogue.whl"
    shutil.copy2(res["wheel"], bad_whl)
    with zipfile.ZipFile(bad_whl, "a") as zf:
        zf.writestr("brill_brain/rogue_module.py", b"print('unexpected')\n")
    _, wf = hygiene_check.scan_wheel(bad_whl, [])
    assert any(f["kind"] == "unexpected_wheel_member" and "rogue_module.py" in f["where"] for f in wf)
