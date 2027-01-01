"""Pass 11 hardening regression tests covering all 12 findings (9 P0, 3 P1) from Chad's Pass 11 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from brill_brain import ledger, search, store, truth
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _grok_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=absent,
        codex_root=absent,
        grok_root=base / "grok",
        hermes_db=absent / "x.db",
        antigravity_root=absent,
    )


def test_p0_1_edited_turn_does_not_resurrect_after_ledger_only_restore(tmp_path: Path):
    """Promote a, edit its text, forget, remove archive, reimport edited text under z -> MUST stay blocked!"""
    inst = tmp_path / "edit_rest"
    store.init_instance(inst, name="edit_rest", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "er1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Original text OakWood11"}]}],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="proj.wood", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")

    j2 = _write_jsonl(
        tmp_path / "er2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Edited text BirchRiver22"}]}],
    )
    import_sessions_jsonl(inst, j2)
    fgt = ledger.forget(inst, "proj.wood", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Remove archive (ledger-only restore) and reimport edited text under brand-new key z!
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    j3 = _write_jsonl(
        tmp_path / "er3.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Edited text BirchRiver22"}]}],
    )
    import_sessions_jsonl(inst, j3)
    assert search_sessions(inst, "BirchRiver22") == []


def test_p0_2_to_p0_5_unified_sibling_import_normalization_separate_forgets_and_renamed_restore(tmp_path: Path):
    """Protected siblings survive same-session import, case/whitespace diffs, separate forgets, and renamed restore."""
    # P0-2: Promote a from [a, b], remove a, lock forget, unlock, import [b, w], retry -> BOTH b and w survive!
    inst = tmp_path / "sib_same"
    store.init_instance(inst, name="sib_same", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "ss1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Please continue"},
            {"id": "b", "role": "user", "content": "Please continue"},
        ]}],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="cue.a", value="Cue", space="personal", confirmed=True, source_location="import:s1#1")
    j_rem = _write_jsonl(
        tmp_path / "ss2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b", "role": "user", "content": "Please continue"}]}],
    )
    import_sessions_jsonl(inst, j_rem)
    sl = sqlite3.connect(str(inst / "sessions.sqlite3"))
    sl.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst, "cue.a", space="personal")
    finally:
        sl.rollback()
        sl.close()
    j_bw = _write_jsonl(
        tmp_path / "ss3.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Please continue"},
            {"id": "w", "role": "user", "content": "New weather update SunnyCoast"},
        ]}],
    )
    import_sessions_jsonl(inst, j_bw)
    ledger.forget(inst, "cue.a", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1
    assert len(search_sessions(inst, "SunnyCoast")) == 1

    # P0-3: Case/whitespace normalized sibling ('please  continue') survives when a ('Please continue') is removed & forgotten!
    inst3 = tmp_path / "sib_norm"
    store.init_instance(inst3, name="sib_norm", scope="personal", record_sessions=True)
    jn1 = _write_jsonl(
        tmp_path / "sn1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Please continue"},
            {"id": "b", "role": "user", "content": "  please   CONTINUE  "},
        ]}],
    )
    import_sessions_jsonl(inst3, jn1)
    ledger.remember(inst3, key="cue.norm", value="Cue", space="personal", confirmed=True, source_location="import:s1#1")
    jn2 = _write_jsonl(
        tmp_path / "sn2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b", "role": "user", "content": "  please   CONTINUE  "}]}],
    )
    import_sessions_jsonl(inst3, jn2)
    ledger.forget(inst3, "cue.norm", space="personal")
    assert len(search_sessions(inst3, "please continue")) == 1

    # P0-4: Promote two facts from a, replace with [b, c], forget each separately (AND queued locked) -> c survives!
    for locked_mode in (False, True):
        inst4 = tmp_path / f"sep_fgt_{locked_mode}"
        store.init_instance(inst4, name=f"sep_fgt_{locked_mode}", scope="personal", record_sessions=True)
        ja = _write_jsonl(
            tmp_path / f"sf_a_{locked_mode}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Please continue"}]}],
        )
        jbc = _write_jsonl(
            tmp_path / f"sf_bc_{locked_mode}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Please continue"},
                {"id": "c", "role": "user", "content": "Please continue"},
            ]}],
        )
        import_sessions_jsonl(inst4, ja)
        ledger.remember(inst4, key="f.one", value="V1", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.remember(inst4, key="f.two", value="V2", space="personal", confirmed=True, source_location="import:s1#1")
        import_sessions_jsonl(inst4, jbc)
        if locked_mode:
            sl4 = sqlite3.connect(str(inst4 / "sessions.sqlite3"))
            sl4.execute("BEGIN EXCLUSIVE")
            try:
                ledger.forget(inst4, "f.one", space="personal")
                ledger.forget(inst4, "f.two", space="personal")
            finally:
                sl4.rollback()
                sl4.close()
            ledger.forget(inst4, "f.one", space="personal")
        else:
            ledger.forget(inst4, "f.one", space="personal")
            ledger.forget(inst4, "f.two", space="personal")
        assert len(search_sessions(inst4, "Please continue")) == 1, f"locked={locked_mode}: c must survive"

    # P0-5: Promote a, rename a->b, forget, restore [b, c], unrelated import -> ONLY b deleted, c survives!
    inst5 = tmp_path / "ren_rest"
    store.init_instance(inst5, name="ren_rest", scope="personal", record_sessions=True)
    ja5 = _write_jsonl(
        tmp_path / "rr_a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Please continue"}]}],
    )
    jb5 = _write_jsonl(
        tmp_path / "rr_b.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b", "role": "user", "content": "Please continue"}]}],
    )
    jbc5 = _write_jsonl(
        tmp_path / "rr_bc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Please continue"},
            {"id": "c", "role": "user", "content": "Please continue"},
        ]}],
    )
    import_sessions_jsonl(inst5, ja5)
    ledger.remember(inst5, key="cue.rr", value="CueRR", space="personal", confirmed=True, source_location="import:s1#1")
    import_sessions_jsonl(inst5, jb5)
    ledger.forget(inst5, "cue.rr", space="personal")

    snap5 = tmp_path / "snap5"
    store.init_instance(snap5, name="snap5", scope="personal", record_sessions=True)
    import_sessions_jsonl(snap5, jbc5)
    for suf in ("", "-wal", "-shm"):
        p = inst5 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(snap5 / "sessions.sqlite3", inst5 / "sessions.sqlite3")
    j_other = _write_jsonl(
        tmp_path / "rr_other.jsonl",
        [{"session_id": "other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst5, j_other)
    assert len(search_sessions(inst5, "Please continue")) == 1, "c must survive restored [b, c] after renamed a->b forget"


def test_p0_6_p0_7_and_p1_10_matching_hyphen_parity_legacy_whole_upgrade_and_repeated_locked_matching(tmp_path: Path):
    """Matching deletes 0400-123-456 cleanly; 9dcf068 whole-link upgrade preserves unrelated turns; repeated locked matching drains cleanly."""
    # P0-6: Forget '0400 123 456' with matching alongside '0400-123-456' -> deletes hyphenated copy & unblocks sessions_query!
    inst = tmp_path / "m_hyph"
    store.init_instance(inst, name="m_hyph", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "mh.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "m1", "role": "user", "content": "Phone 0400 123 456"},
            {"id": "m2", "role": "user", "content": "Backup 0400-123-456"},
            {"id": "m3", "role": "user", "content": "Groceries milk"},
        ]}],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "user.phone", space="personal", purge_sessions="matching")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "0400-123-456") == []
    assert b"0400-123-456" not in (inst / "sessions.sqlite3").read_bytes()
    q = sessions_query(inst, "SELECT content FROM messages")
    assert [r["content"] for r in q["rows"]] == ["Groceries milk"]

    # P0-7: Upgraded 9dcf068 batch pending whole-link lacking whole_link_hmacs_by_sid never deletes unrelated turn!
    inst2 = tmp_path / "up_whole"
    store.init_instance(inst2, name="up_whole", scope="personal", record_sessions=True)
    j2 = _write_jsonl(
        tmp_path / "uw.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a1", "role": "user", "content": "Linked AmberKite77"},
                {"id": "a2", "role": "user", "content": "Unrelated CoralWren99 in A"},
            ]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Other CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="garden.a", value="AmberKite77", space="personal", confirmed=True, source_location="import:A")
    ledger.remember(inst2, key="garden.b", value="CoralWren99", space="personal", confirmed=True)
    sl2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
    sl2.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    finally:
        sl2.rollback()
        sl2.close()
    # Strip whole_link_hmacs_by_sid to simulate 9dcf068 upgrade!
    con2 = store.connect_rw(inst2)
    try:
        raw_p = json.loads(con2.execute("SELECT value FROM maintenance_state WHERE key = 'pending_session_scrub'").fetchone()[0])
        for it in raw_p:
            it.pop("whole_link_hmacs_by_sid", None)
        con2.execute("UPDATE maintenance_state SET value = ? WHERE key = 'pending_session_scrub'", (json.dumps(raw_p),))
        con2.commit()
    finally:
        con2.close()
    f2 = ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    assert f2["erasure_proof"]["verified_zero_bytes"] is False
    # Unrelated CoralWren99 in A must NOT be deleted!
    scon2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
    try:
        rem2 = [r[0] for r in scon2.execute("SELECT content FROM messages WHERE session_fk = 'import:A'").fetchall()]
    finally:
        scon2.close()
    assert any("CoralWren99" in x for x in rem2)

    # P1-10: Forget nontrivial fact TWICE under exclusive lock -> unlock -> retry drains cleanly with 0 pending & search works!
    inst3 = tmp_path / "rep_lock"
    store.init_instance(inst3, name="rep_lock", scope="personal", record_sessions=True)
    j3 = _write_jsonl(
        tmp_path / "rl.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Secret LavenderFox77"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Surviving SunnyHarbour88"}]},
        ],
    )
    import_sessions_jsonl(inst3, j3)
    ledger.remember(inst3, key="sec.fox", value="LavenderFox77", space="personal", confirmed=True)
    sl3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"))
    sl3.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst3, "sec.fox", space="personal", purge_sessions="matching")
        ledger.forget(inst3, "sec.fox", space="personal", purge_sessions="matching")
    finally:
        sl3.rollback()
        sl3.close()
    r3 = ledger.forget(inst3, "sec.fox", space="personal", purge_sessions="matching")
    assert r3["erasure_proof"]["pending_session_scrubs"] == 0
    assert search_sessions(inst3, "LavenderFox77") == []
    assert len(search_sessions(inst3, "SunnyHarbour88")) == 1


def test_p0_8_p0_9_and_p1_11_antigravity_malformed_uris_upgrade_purge_and_no_crash(tmp_path: Path):
    """Malformed URIs (file://~/..., ?:/..., x://..., file://[invalid, ~unknownuser) fail closed without crashing, and cached invalid v7 entries purge offline."""
    inst = tmp_path / "agy_p11"
    work_dir = Path.home() / "Work"
    pers_dir = tmp_path / "Personal"
    pers_dir.mkdir()
    store.init_instance(inst, name="agy_p11", scope="personal", record_sessions=True)
    tp = inst / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["~/Work"]\n', encoding="utf-8")

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    brain_root.mkdir(parents=True)

    cases = [
        ("c_ok", "ValidPersonalChat11", json.dumps([pers_dir.as_uri()])),
        ("c_file_tilde", "LeakFileTilde22", json.dumps(["file://~/Work/client"])),
        ("c_qmark", "LeakQMark33", json.dumps(["?:/unknown"])),
        ("c_scheme", "LeakScheme44", json.dumps(["x://unknown"])),
        ("c_bracket", "LeakBracket55", json.dumps(["file://[invalid/project"])),
        ("c_baduser", "LeakBadUser66", json.dumps(["~unknownplaceholder_zz999"])),
    ]
    for cid, txt, _ws in cases:
        logs = brain_root / cid / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript_full.jsonl").write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "created_at": "2026-07-01T10:00:00Z", "content": f"<USER_REQUEST>{txt}</USER_REQUEST>"}) + "\n",
            encoding="utf-8",
        )

    db_path = agy_base / "conversation_summaries.db"
    dcon = sqlite3.connect(str(db_path))
    dcon.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
    dcon.executemany("INSERT INTO conversation_summaries VALUES (?, ?, ?)", [(c, c, w) for c, _t, w in cases])
    dcon.commit()
    dcon.close()

    roots = SessionRoots(
        claude_root=tmp_path / "n1",
        codex_root=tmp_path / "n2",
        grok_root=tmp_path / "n3",
        hermes_db=tmp_path / "n4.db",
        antigravity_root=brain_root,
    )
    # Must NOT raise ValueError or RuntimeError, must index c_ok, and must block all 5 malformed URIs!
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "ValidPersonalChat11")) == 1
    for _cid, txt, _ws in cases[1:]:
        assert search_sessions(inst, txt) == [], f"Malformed URI {txt} must fail closed"

    # P0-8: Simulate pre-upgrade 115e9d2 cached invalid workspace 'unknown' with summaries DB offline -> MUST purge!
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute(
        "UPDATE sessions SET cwd = 'unknown', cwds_json = '[\"unknown\"]', adapter_version = 7 WHERE id = 'antigravity:c_ok'"
    )
    scon.commit()
    scon.close()
    db_path.unlink()
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "ValidPersonalChat11") == [], "Cached invalid 'unknown' workspace must purge even when summaries DB is offline"


def test_p1_12_forgotten_note_who_without_leaf_and_legacy_50e7ef3_and_115e9d2_tombstones(tmp_path: Path):
    """Forgotten engineering.on_call.rotation.manager.name abstains on 'Who is the ... manager?' AND on 50e7ef3/115e9d2 tombstones."""
    j = _write_jsonl(
        tmp_path / "oc12.jsonl",
        [{"session_id": "oc1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "m1", "role": "user", "content": "Priya is the engineering on-call rotation manager."},
        ]}],
    )

    # 1. Current Pass 11 forget -> 'Who is the engineering on-call rotation manager?' (no 'name'!) abstains!
    inst1 = tmp_path / "p12_curr"
    store.init_instance(inst1, name="p12_curr", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst1, j)
    rn = ledger.remember(
        inst1,
        "Priya is the engineering on-call rotation manager.",
        kind="note",
        subject="engineering.on_call.rotation.manager.name",
        space="personal",
        confirmed=True,
    )
    ledger.forget(inst1, rn["id"], space="personal")
    ans1 = search.recall(inst1, "Who is the engineering on-call rotation manager?", mode="explicit_recall")
    assert ans1["items"] == []
    assert "Priya" not in json.dumps(ans1)

    # 2. Simulated 115e9d2 tombstone (only __slotbag__:, NO __slotmacs__:)
    con1 = store.connect_rw(inst1)
    try:
        con1.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slotmacs%'")
        con1.commit()
    finally:
        con1.close()
    assert search.recall(inst1, "What is the engineering on-call rotation manager's name?", mode="explicit_recall")["items"] == []
    assert search.recall(inst1, "Who is the engineering on-call rotation manager?", mode="explicit_recall")["items"] == []

    # 3. Simulated 50e7ef3 tombstone (ONLY raw slot_tombstone_hash, NO __slotbag__: and NO __slotmacs__:)
    con2 = store.connect_rw(inst1)
    try:
        con2.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slot%'")
        con2.commit()
    finally:
        con2.close()
    assert search.recall(inst1, "What is the engineering on-call rotation manager's name?", mode="explicit_recall")["items"] == []
    assert search.recall(inst1, "Who is the engineering on-call rotation manager?", mode="explicit_recall")["items"] == []
