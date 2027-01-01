from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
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


def _write_claude_zero_turns(path: Path, turns: list[tuple[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for idx, (uid, content) in enumerate(turns, start=1):
        lines.append(
            json.dumps({
                "type": "user",
                "sessionId": 0,
                "uuid": uid,
                "timestamp": f"2026-09-01T10:0{idx}:00Z",
                "cwd": "/tmp/c0",
                "message": {"role": "user", "content": content},
            })
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class _StubDenseHook:
    def __init__(self) -> None:
        self.seen_docs: list[str] = []

    def has_embedder(self) -> bool:
        return True

    def has_verifier(self) -> bool:
        return False

    def rank_candidates_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        self.seen_docs.extend(doc for _, doc in items)
        return [(cid, 0.92) for cid, _ in items[:top_k]]


def test_p0_1_v036_fact_forgotten_before_sync_stays_forgotten_after_sync_and_append(tmp_path: Path):
    """P0-1: On v0.3.6, promote turn #1 from numeric-zero single-turn and multi-turn transcripts; upgrade, forget fact BEFORE sync, then sync and append -> turn stays gone!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p23_1")

    # Case A: Single-turn session
    inst1 = tmp_path / "p23_single"
    croot1 = tmp_path / "c1"
    cfile1 = croot1 / "-tmp-c0" / "single.jsonl"
    _write_claude_zero_turns(cfile1, [("u1", "Safe vault code is Nightingale7741")])

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst1)!r})
store.init_instance(inst, name="p23_single", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot1)!r}), Path({str(tmp_path / 'ex1')!r}), Path({str(tmp_path / 'eg1')!r}), Path({str(tmp_path / 'eh1.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="safe.code", value="Nightingale7741", space="personal", confirmed=True, source_kind="session", source_location="claude:single#1")
""",
    )
    fg1 = ledger.forget(inst1, "safe.code", space="personal")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True

    roots1 = SessionRoots(croot1, tmp_path / "ex1", tmp_path / "eg1", tmp_path / "eh1.db")
    sync_sessions(inst1, roots=roots1)
    assert search_sessions(inst1, "Nightingale7741") == []
    assert b"Nightingale7741" not in (inst1 / "sessions.sqlite3").read_bytes()
    r1 = search.recall(inst1, "What is the safe vault code?", mode="explicit_recall", scope="personal")
    assert r1["items"] == []

    # Case B: Multi-turn session + append after sync
    inst2 = tmp_path / "p23_multi"
    croot2 = tmp_path / "c2"
    cfile2 = croot2 / "-tmp-c0" / "multi.jsonl"
    _write_claude_zero_turns(
        cfile2,
        [("u1", "Safe vault code is Meadowlark8822"), ("u2", "Buy groceries on Monday")],
    )
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst2)!r})
store.init_instance(inst, name="p23_multi", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot2)!r}), Path({str(tmp_path / 'ex2')!r}), Path({str(tmp_path / 'eg2')!r}), Path({str(tmp_path / 'eh2.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="safe.code", value="Meadowlark8822", space="personal", confirmed=True, source_kind="session", source_location="claude:multi#1")
""",
    )
    fg2 = ledger.forget(inst2, "safe.code", space="personal")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True

    roots2 = SessionRoots(croot2, tmp_path / "ex2", tmp_path / "eg2", tmp_path / "eh2.db")
    sync_sessions(inst2, roots=roots2)
    assert search_sessions(inst2, "Meadowlark8822") == []
    assert len(search_sessions(inst2, "groceries")) == 1

    # Append a 3rd turn and sync again -> Turn 1 MUST stay suppressed!
    _write_claude_zero_turns(
        cfile2,
        [
            ("u1", "Safe vault code is Meadowlark8822"),
            ("u2", "Buy groceries on Monday"),
            ("u3", "Walk the dog on Tuesday"),
        ],
    )
    sync_sessions(inst2, roots=roots2)
    assert search_sessions(inst2, "Meadowlark8822") == []
    assert b"Meadowlark8822" not in (inst2 / "sessions.sqlite3").read_bytes()
    assert len(search_sessions(inst2, "Walk the dog")) == 1
    r2 = search.recall(inst2, "What is the safe vault code?", mode="explicit_recall", scope="personal")
    assert r2["items"] == []


def test_p0_2_restored_v036_archive_hides_and_purges_offline_after_fact_or_all_in_space_forget(tmp_path: Path):
    """P0-2: Upgrade & sync, forget promoted fact OR --all-in-space, restore v0.3.6 archive -> hidden across FTS/dense/recall and purged offline!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p23_2")

    for mode_kind in ("fact", "all_in_space"):
        inst = tmp_path / f"p23_rest_{mode_kind}"
        croot = tmp_path / f"c_{mode_kind}"
        cfile = croot / "-tmp-c0" / "original.jsonl"
        _write_claude_zero_turns(
            cfile,
            [("u1", "Alarm keypad pin is Starling5190"), ("u2", "Pick up sourdough bread")],
        )
        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p23_r", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / f'ex_{mode_kind}')!r}), Path({str(tmp_path / f'eg_{mode_kind}')!r}), Path({str(tmp_path / f'eh_{mode_kind}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="alarm.pin", value="Starling5190", space="personal", confirmed=True, source_kind="session", source_location="claude:original#1")
""",
        )
        old_arch = tmp_path / f"old_{mode_kind}.sqlite3"
        shutil.copy2(inst / "sessions.sqlite3", old_arch)

        roots = SessionRoots(croot, tmp_path / f"ex_{mode_kind}", tmp_path / f"eg_{mode_kind}", tmp_path / f"eh_{mode_kind}.db")
        sync_sessions(inst, roots=roots)
        if mode_kind == "fact":
            fg = ledger.forget(inst, "alarm.pin", space="personal")
        else:
            fg = ledger.forget_scoped(inst, space="personal", forget_all_in_space=True, purge_sessions="all")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True

        # Restore v0.3.6 archive while transcript is OFFLINE!
        shutil.copy2(old_arch, inst / "sessions.sqlite3")
        for suffix in ("-wal", "-shm"):
            p = Path(f"{inst / 'sessions.sqlite3'}{suffix}")
            if p.exists():
                p.unlink()

        # Immediately hidden across FTS, dense (never even reaches dense embedder!), explicit recall!
        assert search_sessions(inst, "Starling5190") == []
        dense_hook = _StubDenseHook()
        dense_hits = search_sessions(inst, "alarm keypad", semantic_hook=dense_hook)
        assert all("Starling5190" not in d for d in dense_hook.seen_docs)
        assert all("Starling5190" not in json.dumps(h) for h in dense_hits)
        rec = search.recall(inst, "What is the alarm keypad pin?", mode="explicit_recall", scope="personal")
        assert "Starling5190" not in json.dumps(rec)

        # Offline sync (empty roots, transcript unavailable!) purges restored archive cleanly!
        empty_roots = SessionRoots(
            tmp_path / f"off_c_{mode_kind}",
            tmp_path / f"off_x_{mode_kind}",
            tmp_path / f"off_g_{mode_kind}",
            tmp_path / f"off_h_{mode_kind}.db",
        )
        sync_sessions(inst, roots=empty_roots)
        assert search_sessions(inst, "Starling5190") == []
        assert b"Starling5190" not in (inst / "sessions.sqlite3").read_bytes()


def test_p0_3_locked_upgrade_sync_recovers_legacy_alias_on_retry(tmp_path: Path):
    """P0-3: Holding a brain.sqlite3 write lock during upgrade sync preserves the alias in sessions.sqlite3 and mirrors it on retry so forgetting claude:0 cascades claude:original#1."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p23_3")
    inst = tmp_path / "p23_lock_alias"
    croot = tmp_path / "c_lock"
    _write_claude_zero_turns(croot / "-tmp-c0" / "original.jsonl", [("u1", "Door entry code is Falcon3341")])

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p23_lock", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'ex_l')!r}), Path({str(tmp_path / 'eg_l')!r}), Path({str(tmp_path / 'eh_l.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="door.entry", value="Main building access", space="personal", confirmed=True, source_kind="session", source_location="claude:original#1")
""",
    )

    roots = SessionRoots(croot, tmp_path / "ex_l", tmp_path / "eg_l", tmp_path / "eh_l.db")
    # Hold a write lock on brain.sqlite3 during upgrade sync!
    locker = sqlite3.connect(str(inst / "brain.sqlite3"), isolation_level=None)
    try:
        locker.execute("BEGIN IMMEDIATE")
        res_locked = sync_sessions(inst, roots=roots)
        assert res_locked["ledger_sync_complete"] is False
    finally:
        locker.execute("ROLLBACK")
        locker.close()

    # Retry sync after releasing lock -> MUST mirror alias to brain.sqlite3!
    res_retry = sync_sessions(inst, roots=roots)
    assert res_retry["ledger_sync_complete"] is True

    # Forgetting claude:0 MUST cascade the paraphrased fact promoted from claude:original#1!
    fg = ledger.forget(inst, "claude:0", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert search.fact_get(inst, "door.entry", space="personal")["facts"] == []
    assert b"Main building access" not in (inst / "brain.sqlite3").read_bytes()


def test_p1_4_fresh_vault_forgetting_imported_claude_meeting_never_deletes_unrelated_zero_file(tmp_path: Path):
    """P1-4: On a fresh v1.0 vault, forgetting imported claude:meeting never deletes unrelated meeting.jsonl (sessionId=0) or its promoted facts."""
    inst = tmp_path / "p23_fresh_collat"
    store.init_instance(inst, name="p23_fresh_collat", scope="personal", record_sessions=True)

    imp = tmp_path / "imported_meeting.jsonl"
    imp.write_text(
        json.dumps({
            "harness": "claude",
            "session_id": "meeting",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "m1", "role": "user", "content": "Imported meeting note Cypress1111"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, imp)

    croot = tmp_path / "c_fresh"
    cfile = croot / "-tmp-c0" / "meeting.jsonl"
    _write_claude_zero_turns(cfile, [("u1", "Unrelated zero session Redwood2222")])
    roots = SessionRoots(croot, tmp_path / "ex_f", tmp_path / "eg_f", tmp_path / "eh_f.db")
    sync_sessions(inst, roots=roots)
    ledger.remember(
        inst,
        key="zero.note",
        value="Redwood2222",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="claude:0#1",
    )

    # Forget imported claude:meeting, append to unrelated meeting.jsonl, sync twice, and repeat forget!
    fg1 = ledger.forget(inst, "claude:meeting", space="personal")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True

    _write_claude_zero_turns(
        cfile,
        [("u1", "Unrelated zero session Redwood2222"), ("u2", "Follow-up zero turn Sequoia3333")],
    )
    sync_sessions(inst, roots=roots)
    sync_sessions(inst, roots=roots)

    assert get_session(inst, "claude:0")["found"] is True
    assert len(search_sessions(inst, "Redwood2222")) == 1
    assert len(search_sessions(inst, "Sequoia3333")) == 1

    # Repeating forget on claude:meeting MUST NOT touch claude:0 or zero.note!
    ledger.forget(inst, "claude:meeting", space="personal")
    assert get_session(inst, "claude:0")["found"] is True
    assert len(search.fact_get(inst, "zero.note", space="personal")["facts"]) == 1
