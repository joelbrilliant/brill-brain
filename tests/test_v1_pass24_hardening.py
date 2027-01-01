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


def _write_claude_turns(path: Path, session_id: object, turns: list[tuple[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for idx, (uid, content) in enumerate(turns, start=1):
        lines.append(
            json.dumps({
                "type": "user",
                "sessionId": session_id,
                "uuid": uid,
                "timestamp": f"2026-09-01T10:0{idx}:00Z",
                "cwd": "/tmp/c0",
                "message": {"role": "user", "content": content},
            })
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_codex_turns(path: Path, session_id: object, turns: list[tuple[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({
            "type": "session_meta",
            "timestamp": "2026-09-01T10:00:00Z",
            "payload": {"id": session_id, "cwd": "/tmp/x0", "timestamp": "2026-09-01T10:00:00Z"},
        })
    ]
    for idx, (uid, content) in enumerate(turns, start=1):
        lines.append(
            json.dumps({
                "type": "response_item",
                "timestamp": f"2026-09-01T10:0{idx}:00Z",
                "payload": {
                    "type": "message",
                    "id": uid,
                    "role": "user",
                    "content": [{"type": "input_text", "text": content}],
                },
            })
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_p0_4_upgrade_sync_preserves_seq_so_later_promoted_turn_deletes_right_message(tmp_path: Path):
    """Pass 24 P0-4: On v0.3.6, promote turns 1 & 2 (turn 2 = emergency contact Gwendoline, turn 3 = Gwendoline Manor); upgrade, forget fact 1, sync, forget fact 2 -> deletes turn 2 and keeps turn 3!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p24_4")

    for harness in ("claude", "codex"):
        inst = tmp_path / f"p24_seq_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        turns = [
            ("u1", "Wi-Fi passphrase is WillowBrook91"),
            ("u2", "My emergency contact is Gwendoline"),
            ("u3", "We booked dinner at Gwendoline Manor"),
        ]
        if harness == "claude":
            _write_claude_turns(croot / "-tmp-c0" / "chat-a.jsonl", "sess-gwen", turns)
            sid = "claude:sess-gwen"
        else:
            _write_codex_turns(xroot / "chat-a.jsonl", "sess-gwen", turns)
            sid = "codex:sess-gwen"

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p24_seq", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(tmp_path / f'eg_{harness}')!r}), Path({str(tmp_path / f'eh_{harness}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="wifi.pass", value="WillowBrook91", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
ledger.remember(inst, key="emergency.contact", value="Gwendoline", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
""",
        )

        # Upgrade: forget fact 1, sync, then forget fact 2!
        fg1 = ledger.forget(inst, "wifi.pass", space="personal")
        assert fg1["erasure_proof"]["verified_zero_bytes"] is True

        roots = SessionRoots(croot, xroot, tmp_path / f"eg_{harness}", tmp_path / f"eh_{harness}.db")
        sync_sessions(inst, roots=roots)

        # Turn 2 MUST still hold seq=2 and Turn 3 MUST still hold seq=3!
        gs_mid = get_session(inst, sid)
        assert gs_mid["found"] is True
        assert [(m["seq"], m["content"]) for m in gs_mid["item"]["messages"]] == [
            (2, "My emergency contact is Gwendoline"),
            (3, "We booked dinner at Gwendoline Manor"),
        ]

        fg2 = ledger.forget(inst, "emergency.contact", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1
        assert fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        assert f"{sid}#3" in fg2["erasure_proof"]["unlinked_session_matches"]

        gs_end = get_session(inst, sid)
        assert gs_end["found"] is True
        assert [m["content"] for m in gs_end["item"]["messages"]] == ["We booked dinner at Gwendoline Manor"]
        assert b"My emergency contact is Gwendoline" not in (inst / "sessions.sqlite3").read_bytes()
        assert len(search_sessions(inst, "Gwendoline Manor")) == 1


def test_p0_1_2_3_5_v036_numeric_zero_adapter_stability_across_backup_restore_and_forgets(tmp_path: Path):
    """Pass 24 P0-1/2/3 & P1-5: Keeping v0.3.6 Claude/Codex session IDs stable closes intervening import, backup_instance restore cascade, unrelated session preservation, and archive-restore fact erasure."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p24_stab")

    # 1. Backup restore (brain.sqlite3 only, via backup_instance) preserves promoted-fact cascade!
    inst_b = tmp_path / "p24_backup"
    croot_b = tmp_path / "c_backup"
    _write_claude_turns(croot_b / "-tmp-c0" / "meeting.jsonl", 0, [("u1", "Secret vendor pin Osprey4410")])
    backup_dir = tmp_path / "v036_backups"
    out_b = _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_b)!r})
store.init_instance(inst, name="p24_b", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot_b)!r}), Path({str(tmp_path / 'ex_b')!r}), Path({str(tmp_path / 'eg_b')!r}), Path({str(tmp_path / 'eh_b.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="vendor.pin", value="Primary vendor access", space="personal", confirmed=True, source_kind="session", source_location="claude:meeting#1")
res_bk = store.backup_instance(inst, Path({str(backup_dir)!r}))
print(res_bk.get("path") or res_bk.get("archive") or res_bk)
""",
    )
    tars = list(backup_dir.rglob("*.tar.gz"))
    assert len(tars) == 1
    backup_tar = tars[0]
    restored_parent = tmp_path / "p24_backup_restored"
    restored_parent.mkdir()
    with tarfile.open(backup_tar, "r:gz") as tf:
        tf.extractall(restored_parent)
    db_matches = list(restored_parent.rglob("brain.sqlite3"))
    assert len(db_matches) == 1
    restored = db_matches[0].parent
    roots_b = SessionRoots(croot_b, tmp_path / "ex_b", tmp_path / "eg_b", tmp_path / "eh_b.db")
    sync_sessions(restored, roots=roots_b)
    fg_b = ledger.forget(restored, "claude:meeting", space="personal")
    assert fg_b["erasure_proof"]["verified_zero_bytes"] is True
    assert search.fact_get(restored, "vendor.pin", space="personal")["facts"] == []
    assert b"Primary vendor access" not in (restored / "brain.sqlite3").read_bytes()

    # 2. Intervening claude:0 import never resurrects forgotten claude:original!
    inst_i = tmp_path / "p24_intervene"
    croot_i = tmp_path / "c_intervene"
    _write_claude_turns(croot_i / "-tmp-c0" / "original.jsonl", 0, [("u1", "Private latch code Heron7721")])
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_i)!r})
store.init_instance(inst, name="p24_i", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot_i)!r}), Path({str(tmp_path / 'ex_i')!r}), Path({str(tmp_path / 'eg_i')!r}), Path({str(tmp_path / 'eh_i.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="latch.code", value="Heron7721", space="personal", confirmed=True, source_kind="session", source_location="claude:original#1")
""",
    )
    fg_i = ledger.forget(inst_i, "latch.code", space="personal")
    assert fg_i["erasure_proof"]["verified_zero_bytes"] is True
    imp0 = tmp_path / "harmless0.jsonl"
    imp0.write_text(
        json.dumps({"harness": "claude", "session_id": 0, "role": "user", "content": "Harmless turn under claude:0"}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_i, imp0)
    roots_i = SessionRoots(croot_i, tmp_path / "ex_i", tmp_path / "eg_i", tmp_path / "eh_i.db")
    sync_sessions(inst_i, roots=roots_i)
    assert search_sessions(inst_i, "Heron7721") == []
    assert b"Heron7721" not in (inst_i / "sessions.sqlite3").read_bytes()
    assert get_session(inst_i, "claude:0")["found"] is True

    # 3. Restoring v0.3.6 archive BEFORE forgetting promoted fact still scrubs cleanly!
    inst_r = tmp_path / "p24_rest_before"
    croot_r = tmp_path / "c_rest_before"
    _write_claude_turns(croot_r / "-tmp-c0" / "meeting.jsonl", 0, [("u1", "Emergency contact is Gwendoline88")])
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_r)!r})
store.init_instance(inst, name="p24_r", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot_r)!r}), Path({str(tmp_path / 'ex_r')!r}), Path({str(tmp_path / 'eg_r')!r}), Path({str(tmp_path / 'eh_r.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="emerg.contact", value="Gwendoline88", space="personal", confirmed=True, source_kind="session", source_location="claude:meeting#1")
""",
    )
    old_arch = tmp_path / "old_r.sqlite3"
    shutil.copy2(inst_r / "sessions.sqlite3", old_arch)
    roots_r = SessionRoots(croot_r, tmp_path / "ex_r", tmp_path / "eg_r", tmp_path / "eh_r.db")
    sync_sessions(inst_r, roots=roots_r)
    shutil.copy2(old_arch, inst_r / "sessions.sqlite3")
    for suffix in ("-wal", "-shm"):
        p = Path(f"{inst_r / 'sessions.sqlite3'}{suffix}")
        if p.exists():
            p.unlink()
    fg_r = ledger.forget(inst_r, "emerg.contact", space="personal")
    assert fg_r["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst_r, "Gwendoline88") == []
    assert b"Gwendoline88" not in (inst_r / "sessions.sqlite3").read_bytes()
    assert sessions_query(inst_r, "SELECT content FROM messages")["rows"] == []
