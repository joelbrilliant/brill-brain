from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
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
    import io
    import tarfile

    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        tf.extractall(dest)
    return dest / "src"


def _run_in_rev(rev_src: Path, script: str, env_extra: dict[str, str] | None = None) -> str:
    import os

    env = dict(os.environ)
    env["PYTHONPATH"] = str(rev_src)
    if env_extra:
        env.update(env_extra)
    out = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, f"legacy script failed:\nSTDOUT:\n{out.stdout}\nSTDERR:\n{out.stderr}"
    return out.stdout


def test_p0_1_numeric_session_id_zero_blocks_replay_across_renamed_file(tmp_path: Path):
    """P0-1: Numeric session_id 0 (and session-per-line id 0) preserves '0' instead of falling back to filename."""
    inst = tmp_path / "p20_sid0"
    store.init_instance(inst, name="p20_sid0", scope="personal", record_sessions=True)

    # 1. Flat message-per-line JSONL with numeric session_id: 0
    f1 = tmp_path / "original.jsonl"
    f1.write_text(
        json.dumps({"session_id": 0, "role": "user", "content": "Flight reference Rainforest0982"}) + "\n",
        encoding="utf-8",
    )
    res1 = import_sessions_jsonl(inst, f1)
    assert res1["sessions_imported"] == 1
    assert get_session(inst, "import:0")["found"] is True
    assert get_session(inst, "import:original")["found"] is False

    fg = ledger.forget(inst, "import:0", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Rainforest0982") == []

    # Rename identical file and reimport -> MUST stay blocked under import:0!
    f2 = tmp_path / "renamed.jsonl"
    shutil.copy2(f1, f2)
    res2 = import_sessions_jsonl(inst, f2)
    assert res2["sessions_imported"] == 0
    assert search_sessions(inst, "Rainforest0982") == []
    assert get_session(inst, "import:0")["found"] is False
    assert get_session(inst, "import:renamed")["found"] is False

    # 2. Session-per-line JSONL with numeric id: 0 (separate vault)
    inst2 = tmp_path / "p20_sid0_sess"
    store.init_instance(inst2, name="p20_sid0_sess", scope="personal", record_sessions=True)
    s1 = tmp_path / "sess_orig.jsonl"
    s1.write_text(
        json.dumps({
            "id": 0,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": 0, "role": "user", "content": "Locker code Glacier4411"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst2, s1)
    assert get_session(inst2, "import:0")["found"] is True
    fg2 = ledger.forget(inst2, "import:0", space="personal")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True

    s2 = tmp_path / "sess_renamed.jsonl"
    shutil.copy2(s1, s2)
    import_sessions_jsonl(inst2, s2)
    assert search_sessions(inst2, "Glacier4411") == []
    assert get_session(inst2, "import:sess_renamed")["found"] is False


def test_p0_2_unbacked_custom_titles_rebuilt_for_modal_collision_and_cjk(tmp_path: Path):
    """P0-2: Custom titles ('Contact name: May', Chinese, Japanese) are rebuilt from surviving dialogue on partial-turn forget, while surviving auto-titles stay intact."""
    cases = [
        (
            "may_modal",
            "Contact name: May",
            "Primary contact is May",
            "Contact name list may be outdated",
            "Primary liaison",
            "May",
            "outdated",
        ),
        (
            "zh_contact",
            "项目联系人：李明",
            "主要联系人是李明",
            "Weekly status 项目进度正常",
            "Primary liaison",
            "李明",
            "Weekly",
        ),
        (
            "ja_contact",
            "担当者：田中",
            "担当者は田中です",
            "Schedule note 会議は明日です",
            "Primary liaison",
            "田中",
            "Schedule",
        ),
    ]
    for slug, custom_title, turn1, turn2, paraphrased_val, forbidden_str, survivor_probe in cases:
        inst = tmp_path / f"p20_title_{slug}"
        store.init_instance(inst, name=f"p20_title_{slug}", scope="personal", record_sessions=True)
        jpath = tmp_path / f"{slug}.jsonl"
        jpath.write_text(
            json.dumps({
                "session_id": "s1",
                "title": custom_title,
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "m1", "role": "user", "content": turn1},
                    {"msg_key": "m2", "role": "user", "content": turn2},
                ],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, jpath)
        snap = tmp_path / f"{slug}_pre.sqlite3"
        shutil.copy2(inst / "sessions.sqlite3", snap)

        ledger.remember(
            inst,
            key="contact.primary",
            value=paraphrased_val,
            space="personal",
            confirmed=True,
            source_kind="session",
            source_location="import:s1#1",
        )
        fg = ledger.forget(inst, "contact.primary", space="personal")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True, f"{slug}: {fg}"

        # Raw disk bytes of sessions.sqlite3 must contain zero copies of the custom title or forbidden name
        raw_bytes = (inst / "sessions.sqlite3").read_bytes()
        assert custom_title.encode("utf-8") not in raw_bytes, f"{slug}: custom title left on disk"
        assert forbidden_str.encode("utf-8") not in raw_bytes, f"{slug}: forbidden name left on disk"

        # All read paths must reflect the rebuilt surviving title
        gs = get_session(inst, "import:s1")
        assert gs["found"] is True
        assert forbidden_str not in gs["item"]["title"]
        assert custom_title != gs["item"]["title"]
        sql_res = sessions_query(inst, "SELECT title FROM sessions WHERE id = 'import:s1'")
        assert forbidden_str not in json.dumps(sql_res, ensure_ascii=False)
        hits = search_sessions(inst, survivor_probe)
        assert hits and forbidden_str not in hits[0]["title"]
        rec = search.recall(inst, f"What did we say about {survivor_probe}?", mode="explicit_recall", scope="personal")
        assert forbidden_str not in json.dumps(rec, ensure_ascii=False)

        # Restoring pre-forget archive must ALSO hide the custom title across reads and scrub it on purge!
        shutil.copy2(snap, inst / "sessions.sqlite3")
        gs_r = get_session(inst, "import:s1")
        assert gs_r["found"] is True and forbidden_str not in gs_r["item"]["title"]
        other = tmp_path / f"{slug}_other.jsonl"
        other.write_text(
            json.dumps({"session_id": "s2", "role": "user", "content": "Unrelated grocery reminder"}) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, other)
        assert custom_title.encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()
        assert forbidden_str.encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    # Control: an auto-title backed by a surviving turn (including long '...' truncation) is preserved intact
    inst_ok = tmp_path / "p20_title_survives"
    store.init_instance(inst_ok, name="p20_title_survives", scope="personal", record_sessions=True)
    long_surv = "Detailed architectural walkthrough of the quarterly greenhouse irrigation expansion schedule covering pumps valves timers sensors and rainwater capture tanks"
    jok = tmp_path / "surv.jsonl"
    jok.write_text(
        json.dumps({
            "session_id": "ok1",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "k1", "role": "user", "content": long_surv},
                {"msg_key": "k2", "role": "user", "content": "Temporary locker pin Cobalt9911"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_ok, jok)
    orig_title = get_session(inst_ok, "import:ok1")["item"]["title"]
    assert orig_title.endswith("...")
    ledger.remember(
        inst_ok,
        key="locker.pin",
        value="Cobalt9911",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:ok1#2",
    )
    fg_ok = ledger.forget(inst_ok, "locker.pin", space="personal")
    assert fg_ok["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst_ok, "import:ok1")["item"]["title"] == orig_title


def test_p1_1_second_forget_after_v036_ledger_restore_adopts_archive_key(tmp_path: Path):
    """P1-1: Restoring a v0.3.6 (50e7ef3) keyless ledger beside a HEAD archive and running a second forget directly adopts the archive key cleanly."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3")
    inst = tmp_path / "p20_restore_forget"

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
inst = Path({str(inst)!r})
store.init_instance(inst, name="p20_rf", scope="personal", record_sessions=True)
ledger.remember(inst, key="trip.code", value="SapphireHarbor77", space="personal", confirmed=True)
ledger.remember(inst, key="hotel.code", value="AmberMeadow88", space="personal", confirmed=True)
""",
    )
    old_ledger_backup = tmp_path / "v036_brain.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", old_ledger_backup)

    # Upgrade to HEAD: import matching session and forget first fact with matching
    jpath = tmp_path / "trip.jsonl"
    jpath.write_text(
        json.dumps({
            "session_id": "s1",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "m1", "role": "user", "content": "Our trip booking is SapphireHarbor77"},
                {"msg_key": "m2", "role": "user", "content": "Our hotel booking is AmberMeadow88"},
                {"msg_key": "m3", "role": "user", "content": "Pack warm jackets for Melbourne"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jpath)
    fg1 = ledger.forget(inst, "trip.code", space="personal", purge_sessions="matching")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True

    # Restore old v0.3.6 keyless brain.sqlite3 beside the surviving HEAD sessions.sqlite3
    shutil.copy2(old_ledger_backup, inst / "brain.sqlite3")
    for suffix in ("-wal", "-shm"):
        p = Path(f"{inst / 'brain.sqlite3'}{suffix}")
        if p.exists():
            p.unlink()

    # Forget second fact IMMEDIATELY before rerunning setup or sync!
    fg2 = ledger.forget(inst, "hotel.code", space="personal", purge_sessions="matching")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True

    # All archive read/write paths MUST succeed without StoreError AND keep both erased turns hidden!
    hits = search_sessions(inst, "Melbourne")
    assert len(hits) == 1
    assert search_sessions(inst, "SapphireHarbor77") == []
    assert search_sessions(inst, "AmberMeadow88") == []
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True
    assert len(gs["item"]["messages"]) == 1
    assert "Melbourne" in gs["item"]["messages"][0]["content"]
    qres = sessions_query(inst, "SELECT content FROM messages")
    assert len(qres["rows"]) == 1
    other = tmp_path / "other.jsonl"
    other.write_text(
        json.dumps({"session_id": "s2", "role": "user", "content": "Buy coffee beans tomorrow"}) + "\n",
        encoding="utf-8",
    )
    imp_after = import_sessions_jsonl(inst, other)
    assert imp_after["sessions_imported"] == 1
    sync_after = sync_sessions(inst, roots=SessionRoots(tmp_path / "empty_c", tmp_path / "empty_x", tmp_path / "empty_g", tmp_path / "empty_h.db"))
    assert sync_after["ledger_sync_complete"] is True


def test_p1_2_legacy_v036_hyphenated_slot_abstains_in_explicit_recall(tmp_path: Path):
    """P1-2: Forgotten hyphenated slot 'north-star.launch.status' from v0.3.6 (50e7ef3) abstains on explicit recall after upgrade."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_hyph")
    inst = tmp_path / "p20_hyph"
    claude_root = tmp_path / "claude"
    proj_dir = claude_root / "-tmp-ns"
    proj_dir.mkdir(parents=True)
    (proj_dir / "ns-chat.jsonl").write_text(
        json.dumps({
            "type": "user",
            "uuid": "u1",
            "timestamp": "2026-09-01T10:00:00Z",
            "cwd": "/tmp/ns",
            "message": {"role": "user", "content": "The North-Star launch status is amber."},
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
claude_root = Path({str(claude_root)!r})
store.init_instance(inst, name="p20_hyph", scope="personal", record_sessions=True)
roots = SessionRoots(claude_root, Path({str(tmp_path / 'empty_x')!r}), Path({str(tmp_path / 'empty_g')!r}), Path({str(tmp_path / 'empty_h.db')!r}))
sync_sessions(inst, roots=roots)
res = ledger.remember(
    inst,
    "North-Star launch status is amber.",
    kind="note",
    title="North-Star launch status",
    subject="north-star.launch.status",
    space="personal",
    confirmed=True,
)
ledger.forget(inst, res["id"], space="personal")
""",
    )

    # Upgrade to HEAD: explicit recall MUST abstain both before and after sync!
    for query in (
        "What is the North-Star launch status?",
        "What is the North Star launch status?",
        "What is the status of the North-Star launch?",
    ):
        r_before = search.recall(inst, query, mode="explicit_recall", scope="personal")
        assert r_before["items"] == [], f"leaked before sync for {query!r}: {r_before}"
        assert "amber" not in json.dumps(r_before).lower()

    roots = SessionRoots(claude_root, tmp_path / "empty_x", tmp_path / "empty_g", tmp_path / "empty_h.db")
    sync_sessions(inst, roots=roots)

    for query in (
        "What is the North-Star launch status?",
        "What is the North Star launch status?",
        "What is the status of the North-Star launch?",
    ):
        r_after = search.recall(inst, query, mode="explicit_recall", scope="personal")
        assert r_after["items"] == [], f"leaked after sync for {query!r}: {r_after}"
        assert "amber" not in json.dumps(r_after).lower()
