from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from brill_brain import ledger, search, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _export_git_revision(repo_root: Path, rev: str, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "archive", rev],
        check=True,
        stdout=subprocess.PIPE,
    )
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        tf.extractall(dest)
    return dest / "src"


def _run_in_rev(rev_src: Path, script: str) -> str:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(rev_src)
    out = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, f"legacy script failed:\nSTDOUT:\n{out.stdout}\nSTDERR:\n{out.stderr}"
    return out.stdout


def test_p0_1_v036_forgotten_claude_and_codex_numeric_zero_sessions_stay_forgotten_on_upgrade(tmp_path: Path):
    """P0-1: Claude and Codex transcripts with numeric sessionId/id=0 forgotten by stem on v0.3.6 (50e7ef3) never reappear after upgrade."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_z0")
    inst = tmp_path / "p21_v036_z0"

    claude_root = tmp_path / "claude"
    c_dir = claude_root / "-tmp-c0"
    c_dir.mkdir(parents=True)
    (c_dir / "zero-claude.jsonl").write_text(
        json.dumps({
            "type": "user",
            "sessionId": 0,
            "uuid": "c-u1",
            "timestamp": "2026-09-01T10:00:00Z",
            "cwd": "/tmp/c0",
            "message": {"role": "user", "content": "Claude secret token Borealis4091"},
        }) + "\n",
        encoding="utf-8",
    )

    codex_root = tmp_path / "codex"
    codex_root.mkdir(parents=True)
    (codex_root / "zero-codex.jsonl").write_text(
        json.dumps({
            "type": "session_meta",
            "timestamp": "2026-09-01T10:00:00Z",
            "payload": {"id": 0, "cwd": "/tmp/x0", "timestamp": "2026-09-01T10:00:00Z"},
        }) + "\n"
        + json.dumps({
            "type": "response_item",
            "timestamp": "2026-09-01T10:01:00Z",
            "payload": {
                "type": "message",
                "id": "x-u1",
                "role": "user",
                "content": [{"type": "input_text", "text": "Codex secret token Solstice8172"}],
            },
        }) + "\n",
        encoding="utf-8",
    )

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p21_v036_z0", scope="personal", record_sessions=True)
roots = SessionRoots(
    Path({str(claude_root)!r}),
    Path({str(codex_root)!r}),
    Path({str(tmp_path / 'empty_g')!r}),
    Path({str(tmp_path / 'empty_h.db')!r}),
)
sync_sessions(inst, roots=roots)
ledger.forget(inst, "claude:zero-claude", space="personal")
ledger.forget(inst, "codex:zero-codex", space="personal")
""",
    )

    # Upgrade to HEAD and re-sync the unchanged Claude and Codex files -> BOTH MUST stay forgotten!
    roots = SessionRoots(claude_root, codex_root, tmp_path / "empty_g", tmp_path / "empty_h.db")
    sync_sessions(inst, roots=roots)

    assert search_sessions(inst, "Borealis4091") == []
    assert search_sessions(inst, "Solstice8172") == []
    assert get_session(inst, "claude:0")["found"] is False
    assert get_session(inst, "codex:0")["found"] is False
    assert get_session(inst, "claude:zero-claude")["found"] is False
    assert get_session(inst, "codex:zero-codex")["found"] is False

    r1 = search.recall(inst, "What is the Claude secret token?", mode="explicit_recall", scope="personal")
    r2 = search.recall(inst, "What is the Codex secret token?", mode="explicit_recall", scope="personal")
    assert r1["items"] == [] and "Borealis4091" not in r1["injected_text"]
    assert r2["items"] == [] and "Solstice8172" not in r2["injected_text"]
    raw_bytes = (inst / "sessions.sqlite3").read_bytes()
    assert b"Borealis4091" not in raw_bytes
    assert b"Solstice8172" not in raw_bytes


def test_p0_2_case_folding_never_preserves_deleted_name_in_custom_title(tmp_path: Path):
    """P0-2: Custom title 'Emergency contact: Will' is rebuilt even when surviving turn starts with 'Emergency contact: will be confirmed tomorrow.'"""
    inst = tmp_path / "p21_will_case"
    store.init_instance(inst, name="p21_will_case", scope="personal", record_sessions=True)
    jpath = tmp_path / "will.jsonl"
    jpath.write_text(
        json.dumps({
            "session_id": "s1",
            "title": "Emergency contact: Will",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "m1", "role": "user", "content": "The emergency contact is Will"},
                {"msg_key": "m2", "role": "user", "content": "Emergency contact: will be confirmed tomorrow."},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jpath)
    ledger.remember(
        inst,
        key="emergency.contact",
        value="Primary liaison",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:s1#1",
    )
    fg = ledger.forget(inst, "emergency.contact", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True

    raw_bytes = (inst / "sessions.sqlite3").read_bytes()
    assert b"Emergency contact: Will" not in raw_bytes
    assert b"Will" not in raw_bytes
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True
    assert gs["item"]["title"] == "Emergency contact: will be confirmed tomorrow."
    assert "Will" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
    hits = search_sessions(inst, "confirmed tomorrow")
    assert hits and hits[0]["title"] == "Emergency contact: will be confirmed tomorrow."
    rec = search.recall(inst, "When will the emergency contact be confirmed tomorrow?", mode="explicit_recall", scope="personal")
    assert "Will" not in json.dumps(rec)


def test_p0_3_removed_linked_turn_still_rebuilds_custom_title_on_forget(tmp_path: Path):
    """P0-3: If a promoted turn is removed from a session before forget, forgetting the fact still rebuilds its unbacked custom title."""
    inst = tmp_path / "p21_removed_turn_title"
    store.init_instance(inst, name="p21_removed_turn_title", scope="personal", record_sessions=True)
    j1 = tmp_path / "step1.jsonl"
    j1.write_text(
        json.dumps({
            "session_id": "s1",
            "title": "Emergency contact: Juniper8833",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "m1", "role": "user", "content": "The emergency contact is Juniper8833"},
                {"msg_key": "m2", "role": "user", "content": "Pick up dry cleaning on Thursday"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(
        inst,
        key="emergency.contact",
        value="Primary liaison",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:s1#1",
    )

    # Reimport ONLY the unrelated second turn while retaining the old custom title
    j2 = tmp_path / "step2.jsonl"
    j2.write_text(
        json.dumps({
            "session_id": "s1",
            "title": "Emergency contact: Juniper8833",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "m2", "role": "user", "content": "Pick up dry cleaning on Thursday"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j2)

    fg = ledger.forget(inst, "emergency.contact", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True

    raw_bytes = (inst / "sessions.sqlite3").read_bytes()
    assert b"Juniper8833" not in raw_bytes
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True
    assert gs["item"]["title"] == "Pick up dry cleaning on Thursday"
    assert search_sessions(inst, "Juniper8833") == []
    assert "Juniper8833" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
    rec = search.recall(inst, "What did we say about dry cleaning Thursday?", mode="explicit_recall", scope="personal")
    assert "Juniper8833" not in json.dumps(rec)

    # Re-importing the same file with the old custom title MUST also keep Juniper8833 out!
    import_sessions_jsonl(inst, j2)
    assert b"Juniper8833" not in (inst / "sessions.sqlite3").read_bytes()
    assert get_session(inst, "import:s1")["item"]["title"] == "Pick up dry cleaning on Thursday"
