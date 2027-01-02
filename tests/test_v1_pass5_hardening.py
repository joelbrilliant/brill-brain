"""Pass 5 hardening regression tests covering every P0 and P1 finding from Pass 5 audit."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from brill_brain import ledger, search, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sync_sessions,
)
from brill_brain.vaults import VaultRouter


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _claude_line(role: str, text: str, uuid: str, ts: str, sid: str, cwd: str = "/tmp/p") -> str:
    return json.dumps({
        "type": role,
        "uuid": uuid,
        "timestamp": ts,
        "sessionId": sid,
        "cwd": cwd,
        "message": {"role": role, "content": text},
    })


def _claude_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=base / "claude",
        codex_root=absent,
        grok_root=absent,
        hermes_db=absent / "x.db",
        antigravity_root=absent,
    )


def test_p0_1_linked_promoted_forget_preserves_unrelated_chats_across_imports(tmp_path: Path):
    """Forgetting promoted 'West End' with default linked purge never hides or deletes unrelated bakery chat."""
    inst = tmp_path / "p01"
    store.init_instance(inst, name="p01", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "we.jsonl",
        [
            {
                "session_id": "office",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "o1", "role": "user", "content": "Our office is in West End."},
                    {"id": "o2", "role": "user", "content": "Lunch plan is tacos."},
                ],
            },
            {
                "session_id": "bakery",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": "b1", "role": "user", "content": "Best sourdough bakery in West End."},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(
        inst,
        key="office.suburb",
        value="West End",
        space="personal",
        confirmed=True,
        source_location="import:office#1",
    )
    fgt = ledger.forget(inst, "office.suburb", space="personal", purge_sessions="linked")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1
    assert any("import:bakery" in m for m in fgt["erasure_proof"]["unlinked_session_matches"])
    # Bakery chat remains searchable immediately!
    hits_before = search_sessions(inst, "West End")
    assert [h["session_id"] for h in hits_before] == ["import:bakery"]
    # Importing an unrelated session does NOT physically delete bakery chat!
    jl2 = _write_jsonl(
        tmp_path / "extra.jsonl",
        [{"session_id": "extra", "started_at": "2026-09-03T10:00:00Z", "messages": [{"role": "user", "content": "Weekend hike"}]}],
    )
    import_sessions_jsonl(inst, jl2)
    hits_after = search_sessions(inst, "West End")
    assert [h["session_id"] for h in hits_after] == ["import:bakery"]
    assert get_session(inst, "import:bakery")["found"] is True


def test_p0_2_duplicate_id_append_jsonl_and_claude(tmp_path: Path):
    """Promote single id='dup' turn, append second id='dup', reimport, forget -> erases original turn (JSONL & Claude)."""
    # 1. JSONL
    inst = tmp_path / "dup_j"
    store.init_instance(inst, name="dup_j", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "d1.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "dup", "role": "user", "content": "Paint is Indigo"}],
            }
        ],
    )
    import_sessions_jsonl(inst, jl1)
    ledger.remember(inst, key="paint.color", value="Indigo", space="personal", confirmed=True, source_location="import:s1#1")
    jl2 = _write_jsonl(
        tmp_path / "d2.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": "Paint is Indigo"},
                    {"id": "dup", "role": "user", "content": "Paint is Cobalt"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl2)
    fgt = ledger.forget(inst, "paint.color", space="personal")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Indigo") == []
    assert len(search_sessions(inst, "Cobalt")) == 1

    # 2. Claude sync
    inst2 = tmp_path / "dup_c"
    store.init_instance(inst2, name="dup_c", scope="personal", record_sessions=True)
    base = tmp_path / "cl"
    proj = base / "claude" / "-tmp-p"
    proj.mkdir(parents=True)
    cf = proj / "c1.jsonl"
    l1 = _claude_line("user", "Paint is Indigo", "dup", "2026-09-01T10:00:00Z", "c1")
    l2 = _claude_line("user", "Paint is Cobalt", "dup", "2026-09-01T10:01:00Z", "c1")
    cf.write_text(l1 + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=_claude_roots(base), force=True)
    ledger.remember(inst2, key="paint.color", value="Indigo", space="personal", confirmed=True, source_location="claude:c1#1")
    cf.write_text(l1 + "\n" + l2 + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=_claude_roots(base), force=True)
    fgt2 = ledger.forget(inst2, "paint.color", space="personal")
    assert fgt2["erasure_proof"]["turns_scrubbed"] == 1
    assert fgt2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "Indigo") == []
    assert len(search_sessions(inst2, "Cobalt")) == 1


def test_p0_3_read_lock_timeout_during_matching_session_forget(tmp_path: Path, monkeypatch):
    """Holding exclusive lock blocking collect_session_canaries during matching session forget still scrubs duplicate Magenta."""
    from brill_brain.sessions import store as sstore

    inst = tmp_path / "p03"
    store.init_instance(inst, name="p03", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "m.jsonl",
        [
            {"session_id": "orig", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Magenta"}]},
            {"session_id": "dup", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Duplicate copy says Magenta"}]},
            {"session_id": "keep", "started_at": "2026-09-03T10:00:00Z", "messages": [{"role": "user", "content": "Ordinary picnic notes"}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    # Separately worded promoted fact (does NOT contain 'Magenta')
    ledger.remember(
        inst,
        key="art.pigment",
        value="Special pigment",
        space="personal",
        confirmed=True,
        source_location="import:orig#1",
    )

    locked_ev = threading.Event()
    release_ev = threading.Event()
    released_ev = threading.Event()
    timed_out = {"seen": False}

    orig_collect = sstore.collect_session_canaries

    def _collect_and_release(*args, **kwargs):
        try:
            return orig_collect(*args, **kwargs)
        except sqlite3.OperationalError:
            timed_out["seen"] = True
            release_ev.set()
            assert released_ev.wait(timeout=3.0)
            raise

    monkeypatch.setattr(sstore, "collect_session_canaries", _collect_and_release)

    def _hold_exclusive_read_lock() -> None:
        lk = sqlite3.connect(str(inst / "sessions.sqlite3"), isolation_level=None, timeout=1.0)
        try:
            lk.execute("PRAGMA locking_mode = EXCLUSIVE")
            lk.execute("BEGIN EXCLUSIVE")
            locked_ev.set()
            release_ev.wait(timeout=5.0)
        finally:
            lk.execute("ROLLBACK")
            lk.execute("PRAGMA locking_mode = NORMAL")
            lk.execute("SELECT 1").fetchall()
            lk.close()
            released_ev.set()

    t = threading.Thread(target=_hold_exclusive_read_lock, daemon=True)
    t.start()
    assert locked_ev.wait(timeout=2.0)
    res = ledger.forget(inst, "import:orig", purge_sessions="matching")
    t.join(timeout=5.0)

    assert timed_out["seen"] is True
    assert res["erasure_proof"]["verified_zero_bytes"] is True
    assert res["erasure_proof"]["pending_session_scrubs"] == 0
    assert search_sessions(inst, "Magenta") == []
    assert b"magenta" not in (inst / "sessions.sqlite3").read_bytes().lower()
    assert len(search_sessions(inst, "picnic")) == 1


def test_p0_4_and_p0_5_substring_retry_and_metadata_cwds_and_msg_key_scan(tmp_path: Path):
    """Whole-session linked retry scrubs BlueOrchidVaultArchive; secondary cwds_json and forgotten_messages.msg_key leaks fail verification honestly."""
    # 1. Whole-session linked retry catches BlueOrchidVaultArchive (alpha-alpha concatenation!)
    inst = tmp_path / "p04"
    store.init_instance(inst, name="p04", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "o.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "Tag is BlueOrchidVaultArchive"},
                    {"id": "m2", "role": "user", "content": "Keep sunny walk"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        f1 = ledger.forget(inst, "proj.tag", space="personal")
        assert f1["erasure_proof"]["verified_zero_bytes"] is False
    finally:
        lk.rollback()
        lk.close()
    f2 = ledger.forget_scoped(inst, space="personal", target_id="proj.tag")
    assert search_sessions(inst, "BlueOrchidVaultArchive") == []
    assert len(search_sessions(inst, "sunny walk")) == 1
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert b"blueorchidvault" not in (inst / "sessions.sqlite3").read_bytes().lower()

    # 2. Secondary cwds_json entry containing canary fails locked-retry verification honestly
    inst2 = tmp_path / "p05_cwd"
    store.init_instance(inst2, name="p05_cwd", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "c2.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "Tag is BlueOrchidVault"},
                    {"id": "m2", "role": "user", "content": "Keep chat"},
                ],
            },
            {
                "session_id": "b",
                "started_at": "2026-09-02T10:00:00Z",
                "cwd": "/tmp/neutral",
                "messages": [
                    {"id": "b1", "role": "user", "cwd": "/tmp/BlueOrchidVault", "content": "Innocent body"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    lk2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk2.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst2, "proj.tag", space="personal")
    finally:
        lk2.rollback()
        lk2.close()
    r_cwd = ledger.forget_scoped(inst2, space="personal", target_id="proj.tag")
    assert r_cwd["erasure_proof"]["verified_zero_bytes"] is False
    assert "sessions.sqlite3" in r_cwd["erasure_proof"]["residual_files"]

    # 3. Deleted turn's tombstoned msg_key containing canary fails locked-retry verification honestly
    inst3 = tmp_path / "p05_mk"
    store.init_instance(inst3, name="p05_mk", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "c3.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "BlueOrchidVault", "role": "user", "content": "Tag is BlueOrchidVault"},
                    {"id": "m2", "role": "user", "content": "Keep chat"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a#1")
    lk3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk3.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst3, "proj.tag", space="personal")
    finally:
        lk3.rollback()
        lk3.close()
    r_mk = ledger.forget_scoped(inst3, space="personal", target_id="proj.tag")
    assert r_mk["erasure_proof"]["verified_zero_bytes"] is False
    assert "sessions.sqlite3" in r_mk["erasure_proof"]["residual_files"]


def test_p0_6_mixed_explicit_and_whole_session_links(tmp_path: Path):
    """Topic-forgetting two facts linked to import:combo#1 and import:combo deletes paraphrased turn #1."""
    inst = tmp_path / "p06"
    store.init_instance(inst, name="p06", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "combo.jsonl",
        [
            {
                "session_id": "combo",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "t1", "role": "user", "content": "Backyard shutoff handle sits behind the lemon tree."},
                    {"id": "t2", "role": "user", "content": "Completely unrelated weekend weather chat."},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(
        inst,
        key="garden.valve",
        value="Irrigation control",
        space="personal",
        confirmed=True,
        source_location="import:combo#1",
    )
    ledger.remember(
        inst,
        key="garden.hose",
        value="Brass nozzle",
        space="personal",
        confirmed=True,
        source_location="import:combo",
    )
    res = ledger.forget_scoped(inst, topic="garden", space="personal")
    assert res["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "lemon tree") == []
    assert len(search_sessions(inst, "weekend weather")) == 1


def test_p0_7_ledger_only_recovery_when_archive_removed_before_retry(tmp_path: Path):
    """Lock linked Magenta forget -> import unrelated -> remove archive before retry -> honest not_checked + changed-ID reimport still blocked."""
    inst = tmp_path / "p07"
    store.init_instance(inst, name="p07", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "s1.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a1", "role": "user", "content": "Keep ordinary chat"},
                    {"id": "a2", "role": "user", "content": "Magenta"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="c.mag", value="Magenta", space="personal", confirmed=True, source_location="import:s1#2")
    lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst, "c.mag", space="personal")
    finally:
        lk.rollback()
        lk.close()
    jl_u = _write_jsonl(
        tmp_path / "u.jsonl",
        [{"session_id": "u", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Unrelated"}]}],
    )
    import_sessions_jsonl(inst, jl_u)
    # Remove sessions.sqlite3 BEFORE retry!
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    r_ret = ledger.forget_scoped(inst, space="personal", target_id="c.mag")
    # Never falsely claim verified_zero_bytes=True with zero plaintext checked on missing archive!
    assert r_ret["erasure_proof"]["verified_zero_bytes"] is False
    assert r_ret["erasure_proof"]["erasure_status"] == "not_checked"
    assert r_ret["erasure_proof"]["pending_session_scrubs"] == 0

    # Reimport under changed message IDs MUST still block Magenta while keeping ordinary chat!
    jl_ch = _write_jsonl(
        tmp_path / "s1_ch.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "z1", "role": "user", "content": "Keep ordinary chat"},
                    {"id": "z2", "role": "user", "content": "Magenta"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl_ch)
    assert search_sessions(inst, "Magenta") == []
    assert len(search_sessions(inst, "ordinary chat")) == 1


def test_p0_8_jsonl_import_retroactively_purges_newly_excluded_cwd(tmp_path: Path):
    """Importing a personal chat after adding exclude_cwd_prefixes retroactively purges previously imported work chat."""
    inst = tmp_path / "p08"
    store.init_instance(inst, name="p08", scope="personal", record_sessions=True)
    work_dir = tmp_path / "Work"
    work_dir.mkdir()
    jl_w = _write_jsonl(
        tmp_path / "w.jsonl",
        [
            {
                "session_id": "work1",
                "started_at": "2026-09-01T10:00:00Z",
                "cwd": str(work_dir / "client"),
                "messages": [{"role": "user", "content": "Confidential Q4 roadmap for AcmeCorp"}],
            }
        ],
    )
    import_sessions_jsonl(inst, jl_w)
    assert len(search_sessions(inst, "AcmeCorp")) == 1

    # Add exclude_cwd_prefixes to brain.toml
    toml_path = inst / "brain.toml"
    toml_txt = toml_path.read_text(encoding="utf-8")
    toml_path.write_text(
        toml_txt + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )

    jl_p = _write_jsonl(
        tmp_path / "p.jsonl",
        [
            {
                "session_id": "pers1",
                "started_at": "2026-09-02T10:00:00Z",
                "cwd": str(tmp_path / "Personal"),
                "messages": [{"role": "user", "content": "Grocery list milk and eggs"}],
            }
        ],
    )
    imp_res = import_sessions_jsonl(inst, jl_p)
    assert imp_res["purged_excluded"] == 1
    assert search_sessions(inst, "AcmeCorp") == []
    rec_res = search.recall(inst, "What is the confidential Q4 roadmap for AcmeCorp?", mode="explicit_recall")
    assert rec_res["abstained"] is True
    assert rec_res["items"] == []
    assert "AcmeCorp" not in rec_res["injected_text"]


def test_p1_reordered_4word_slot_as_of_title_leak_and_followup_matching(tmp_path: Path):
    """P1-1 reordered 4-word slot suppressed; P1-2 2024 as_of does not leak 2026 title; P1-3 follow-up matching purges reported unlinked chats."""
    # P1-1: Reordered 4-word slot
    inst1 = tmp_path / "p1_1"
    store.init_instance(inst1, name="p1_1", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "s1.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"role": "user", "content": "Dana is the account manager for sales sponsorship."}],
            }
        ],
    )
    import_sessions_jsonl(inst1, jl1)
    ledger.remember(inst1, key="sales.sponsorship.account_manager", value="Dana", space="personal", confirmed=True)
    ledger.forget(inst1, "sales.sponsorship.account_manager", space="personal")
    ans1 = search.recall(inst1, "Who is the account manager for sales sponsorship?", mode="explicit_recall")
    assert ans1["items"] == []
    assert "Dana" not in json.dumps(ans1)

    # P1-2: 2024 as_of recall must not leak 2026 answer via session title
    inst2 = tmp_path / "p1_2"
    store.init_instance(inst2, name="p1_2", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "s2.jsonl",
        [
            {
                "session_id": "long",
                "title": "Final vendor is ZephyrCorp in 2026",
                "started_at": "2024-03-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "timestamp": "2024-03-01T10:00:00Z", "content": "Alpha project kickoff notes"},
                    {"id": "m2", "role": "user", "timestamp": "2026-06-01T10:00:00Z", "content": "Final vendor is ZephyrCorp in 2026"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    cutoff_2024 = datetime(2024, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp()
    shits = search_sessions(inst2, "Alpha project kickoff", max_timestamp=cutoff_2024)
    assert len(shits) == 1
    assert "ZephyrCorp" not in json.dumps(shits)
    rhits = search.recall(inst2, "Alpha project kickoff", mode="explicit_recall", as_of="2024-12-31T23:59:59Z")
    assert "ZephyrCorp" not in json.dumps(rhits)

    # P1-3: Unlinked default forget reports matches -> repeating with matching scrubs & verifies 0 bytes!
    # Test both ledger.forget AND VaultRouter.forget / ledger.forget_scoped
    inst3 = tmp_path / "p1_3"
    store.init_instance(inst3, name="p1_3", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "s3.jsonl",
        [
            {"session_id": "u1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Passcode is CoralKite77"}]},
            {"session_id": "u2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Backup key is AmberWren88"}]},
            {"session_id": "u3", "started_at": "2026-09-03T10:00:00Z", "messages": [{"role": "user", "content": "Unrelated dinner recipe"}]},
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="door.code", value="CoralKite77", space="personal", confirmed=True)
    r_def = ledger.forget(inst3, "door.code", space="personal")
    assert any("import:u1" in m for m in r_def["erasure_proof"]["unlinked_session_matches"])
    assert len(search_sessions(inst3, "CoralKite77")) == 1
    r_rep = ledger.forget(inst3, "door.code", space="personal", purge_sessions="matching")
    assert r_rep["erasure_proof"]["turns_scrubbed"] == 1
    assert r_rep["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst3, "CoralKite77") == []

    # Same flow through VaultRouter.forget / ledger.forget_scoped
    router = VaultRouter(tmp_path / "ws")
    pdir = router.vault_dir("personal", create=True)
    import_sessions_jsonl(pdir, jl3)
    ledger.remember(pdir, key="backup.key", value="AmberWren88", space="personal", confirmed=True)
    v_def = router.forget(scope="personal", target_id="backup.key")
    assert any("import:u2" in m for m in v_def["erasure_proof"]["unlinked_session_matches"])
    v_rep = router.forget(scope="personal", target_id="backup.key", purge_sessions="matching")
    assert v_rep["erasure_proof"]["turns_scrubbed"] == 1
    assert v_rep["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(pdir, "AmberWren88") == []
    assert len(search_sessions(pdir, "dinner recipe")) == 1
