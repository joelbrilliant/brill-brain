from __future__ import annotations

import io
import json
import os
import shutil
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


def _write_claude_zero(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({
            "type": "user",
            "sessionId": 0,
            "uuid": "c-u1",
            "timestamp": "2026-09-01T10:00:00Z",
            "cwd": "/tmp/c0",
            "message": {"role": "user", "content": text},
        }) + "\n",
        encoding="utf-8",
    )


def _write_codex_zero(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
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
                "content": [{"type": "input_text", "text": text}],
            },
        }) + "\n",
        encoding="utf-8",
    )


def test_p0_1_v036_forgotten_numeric_zero_stays_forgotten_after_rename(tmp_path: Path):
    """P0-1: Forget numeric-zero Claude/Codex on v0.3.6, upgrade, sync unchanged, rename transcript, sync again -> stays forgotten."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p1")
    inst = tmp_path / "p22_rename"
    claude_root = tmp_path / "claude"
    codex_root = tmp_path / "codex"
    c_orig = claude_root / "-tmp-c0" / "original.jsonl"
    x_orig = codex_root / "original.jsonl"
    _write_claude_zero(c_orig, "Claude secret token Halcyon7712")
    _write_codex_zero(x_orig, "Codex secret token Meridian8821")

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p22_rename", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(claude_root)!r}), Path({str(codex_root)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.forget(inst, "claude:original", space="personal")
ledger.forget(inst, "codex:original", space="personal")
""",
    )

    roots = SessionRoots(claude_root, codex_root, tmp_path / "eg", tmp_path / "eh.db")
    # 1. Upgrade and sync unchanged files -> transfers tombstone to canonical claude:0 / codex:0
    res1 = sync_sessions(inst, roots=roots)
    assert res1["ledger_sync_complete"] is True
    # 2. Rename both transcripts and sync again -> MUST stay blocked!
    c_orig.rename(c_orig.with_name("renamed.jsonl"))
    x_orig.rename(x_orig.with_name("renamed.jsonl"))
    sync_sessions(inst, roots=roots)

    assert search_sessions(inst, "Halcyon7712") == []
    assert search_sessions(inst, "Meridian8821") == []
    assert get_session(inst, "claude:0")["found"] is False
    assert get_session(inst, "codex:0")["found"] is False
    raw = (inst / "sessions.sqlite3").read_bytes()
    assert b"Halcyon7712" not in raw
    assert b"Meridian8821" not in raw
    r1 = search.recall(inst, "What is the Claude secret token?", mode="explicit_recall", scope="personal")
    r2 = search.recall(inst, "What is the Codex secret token?", mode="explicit_recall", scope="personal")
    assert r1["items"] == [] and r2["items"] == []


def test_p0_2_v036_promoted_fact_cascades_when_forgetting_canonical_zero_session(tmp_path: Path):
    """P0-2: Promote paraphrased fact from claude:original#1 and codex:original#1 on v0.3.6, upgrade, sync, forget claude:0/codex:0 -> facts are redacted too!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p2")
    inst = tmp_path / "p22_cascade"
    claude_root = tmp_path / "claude"
    codex_root = tmp_path / "codex"
    _write_claude_zero(claude_root / "-tmp-c0" / "original.jsonl", "Claude door pin is Osprey5541")
    _write_codex_zero(codex_root / "original.jsonl", "Codex gate pin is Kestrel6632")

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p22_cascade", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(claude_root)!r}), Path({str(codex_root)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="door.pin", value="Front entrance code", space="personal", confirmed=True, source_kind="session", source_location="claude:original#1")
ledger.remember(inst, key="gate.pin", value="Side yard code", space="personal", confirmed=True, source_kind="session", source_location="codex:original#1")
""",
    )

    roots = SessionRoots(claude_root, codex_root, tmp_path / "eg", tmp_path / "eh.db")
    res_s = sync_sessions(inst, roots=roots)
    assert res_s["ledger_sync_complete"] is True
    assert get_session(inst, "claude:0")["found"] is True
    assert get_session(inst, "codex:0")["found"] is True

    fg_c = ledger.forget(inst, "claude:0", space="personal")
    assert fg_c["erasure_proof"]["verified_zero_bytes"] is True
    fg_x = ledger.forget(inst, "codex:0", space="personal")
    assert fg_x["erasure_proof"]["verified_zero_bytes"] is True

    f_door = search.fact_get(inst, "door.pin", space="personal")
    f_gate = search.fact_get(inst, "gate.pin", space="personal")
    assert f_door["facts"] == []
    assert f_gate["facts"] == []
    assert b"Front entrance code" not in (inst / "brain.sqlite3").read_bytes()
    assert b"Side yard code" not in (inst / "brain.sqlite3").read_bytes()


def test_p0_2b_v036_promoted_fact_forget_scrubs_migrated_canonical_zero_session(tmp_path: Path):
    """Reverse check: forgetting a fact promoted from claude:original#1 on v0.3.6 after upgrade sync scrubs migrated claude:0 cleanly."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p2b")
    inst = tmp_path / "p22_rev_scrub"
    claude_root = tmp_path / "claude"
    _write_claude_zero(claude_root / "-tmp-c0" / "original.jsonl", "Claude door pin is Osprey5541")

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p22_rev_scrub", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(claude_root)!r}), Path({str(tmp_path / 'ex')!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="door.pin", value="Osprey5541", space="personal", confirmed=True, source_kind="session", source_location="claude:original#1")
""",
    )

    roots = SessionRoots(claude_root, tmp_path / "ex", tmp_path / "eg", tmp_path / "eh.db")
    sync_sessions(inst, roots=roots)
    assert get_session(inst, "claude:0")["found"] is True

    fg = ledger.forget(inst, "door.pin", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Osprey5541") == []
    assert b"Osprey5541" not in (inst / "sessions.sqlite3").read_bytes()


def test_p0_3_restored_v036_archive_purges_legacy_zero_session_immediately_and_on_sync(tmp_path: Path):
    """P0-3: Backup v0.3.6 sessions.sqlite3, upgrade, sync, forget claude:0/codex:0, restore v0.3.6 archive -> hidden immediately and purged on first sync!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p3")
    inst = tmp_path / "p22_restore"
    claude_root = tmp_path / "claude"
    codex_root = tmp_path / "codex"
    _write_claude_zero(claude_root / "-tmp-c0" / "original.jsonl", "Claude backup secret Albatross9931")
    _write_codex_zero(codex_root / "original.jsonl", "Codex backup secret Cormorant4418")

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p22_restore", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(claude_root)!r}), Path({str(codex_root)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
""",
    )

    old_archive = tmp_path / "v036_sessions.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", old_archive)

    roots = SessionRoots(claude_root, codex_root, tmp_path / "eg", tmp_path / "eh.db")
    sync_sessions(inst, roots=roots)
    fg_c = ledger.forget(inst, "claude:0", space="personal")
    assert fg_c["erasure_proof"]["verified_zero_bytes"] is True
    fg_x = ledger.forget(inst, "codex:0", space="personal")
    assert fg_x["erasure_proof"]["verified_zero_bytes"] is True

    # Restore old v0.3.6 archive containing claude:original & codex:original
    shutil.copy2(old_archive, inst / "sessions.sqlite3")
    for suffix in ("-wal", "-shm"):
        p = Path(f"{inst / 'sessions.sqlite3'}{suffix}")
        if p.exists():
            p.unlink()

    # Hidden immediately before sync!
    assert search_sessions(inst, "Albatross9931") == []
    assert search_sessions(inst, "Cormorant4418") == []
    assert get_session(inst, "claude:original")["found"] is False
    assert get_session(inst, "codex:original")["found"] is False

    # First sync physically purges restored legacy rows!
    sync_sessions(inst, roots=roots)
    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "Albatross9931") == []
    assert search_sessions(inst, "Cormorant4418") == []
    qres = sessions_query(inst, "SELECT id, content FROM messages")
    assert qres["rows"] == []
    raw = (inst / "sessions.sqlite3").read_bytes()
    assert b"Albatross9931" not in raw
    assert b"Cormorant4418" not in raw


def test_p1_4_fresh_vault_imported_session_not_deleted_by_unrelated_numeric_zero_file(tmp_path: Path):
    """P1-4: Importing claude:meeting on a fresh vault is NEVER deleted when syncing an unrelated meeting.jsonl with sessionId=0."""
    inst = tmp_path / "p22_fresh_meeting"
    store.init_instance(inst, name="p22_fresh_meeting", scope="personal", record_sessions=True)

    imp = tmp_path / "imported_meeting.jsonl"
    imp.write_text(
        json.dumps({
            "harness": "claude",
            "session_id": "meeting",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "m1", "role": "user", "content": "Board meeting agenda Magnolia3030"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, imp)
    assert get_session(inst, "claude:meeting")["found"] is True

    claude_root = tmp_path / "claude"
    _write_claude_zero(claude_root / "-tmp-c0" / "meeting.jsonl", "Unrelated transcript with numeric zero ID Cedar4040")
    roots = SessionRoots(claude_root, tmp_path / "ex", tmp_path / "eg", tmp_path / "eh.db")
    sync_sessions(inst, roots=roots)

    assert get_session(inst, "claude:meeting")["found"] is True
    assert get_session(inst, "claude:0")["found"] is True
    assert len(search_sessions(inst, "Magnolia3030")) == 1
    assert len(search_sessions(inst, "Cedar4040")) == 1
