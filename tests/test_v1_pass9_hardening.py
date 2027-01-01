"""Pass 9 hardening regression tests covering all 14 findings (9 P0, 5 P1) from Chad's Pass 9 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from brill_brain import ledger, search, store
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


def test_p0_1_and_p0_2_antigravity_missing_db_never_reindexes_and_json_object_uri_fails_closed(tmp_path: Path):
    """Missing summaries DB never re-reads modified v6 transcript; JSON object workspace_uris fails closed."""
    inst = tmp_path / "agy_p9"
    work_dir = tmp_path / "Work"
    pers_dir = tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()
    store.init_instance(inst, name="agy_p9", scope="personal", record_sessions=True)
    toml_p = inst / "brain.toml"
    toml_p.write_text(
        toml_p.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    brain_root.mkdir(parents=True)

    def _write_agy(cid: str, messages: list[str]) -> None:
        logs = brain_root / cid / ".system_generated" / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        lines = [
            json.dumps({
                "step_index": i,
                "type": "USER_INPUT",
                "created_at": f"2026-07-01T10:0{i}:00Z",
                "content": f"<USER_REQUEST>{txt}</USER_REQUEST>",
            })
            for i, txt in enumerate(messages)
        ]
        (logs / "transcript_full.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    _write_agy("conv1", ["Personal gardening checklist"])
    db_path = agy_base / "conversation_summaries.db"
    dcon = sqlite3.connect(str(db_path))
    dcon.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
    dcon.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("conv1", "Garden chat", json.dumps([pers_dir.as_uri()])),
    )
    dcon.commit()
    dcon.close()

    roots = SessionRoots(
        claude_root=tmp_path / "n1",
        codex_root=tmp_path / "n2",
        grok_root=tmp_path / "n3",
        hermes_db=tmp_path / "n4.db",
        antigravity_root=brain_root,
    )
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "gardening checklist")) == 1

    # Downgrade to adapter_version=6, append confidential work text on disk, remove summaries DB, sync!
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE sessions SET adapter_version = 6 WHERE id = 'antigravity:conv1'")
    scon.commit()
    scon.close()
    _write_agy("conv1", ["Personal gardening checklist", "Confidential WorkPayload771"])
    db_path.unlink()
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "gardening checklist")) == 1
    assert search_sessions(inst, "WorkPayload771") == [], "Unverified disk edits must NEVER be imported while summaries DB is missing"

    # P0-2: workspace_uris set to a JSON object containing an excluded URI -> MUST fail closed!
    _write_agy("conv2", ["Secret JSON object workspace OpalSecret99"])
    dcon2 = sqlite3.connect(str(db_path))
    dcon2.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
    dcon2.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("conv2", "Obj ws", json.dumps({"uri": work_dir.as_uri()})),
    )
    dcon2.commit()
    dcon2.close()
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "OpalSecret99") == []


def test_p0_3_sibling_cleanup_never_wildcards_underscore_in_session_id(tmp_path: Path):
    """Clearing content_sha256 for team_a never clears teamXa's tombstone via SQL LIKE wildcard."""
    inst = tmp_path / "like_bug"
    store.init_instance(inst, name="like_bug", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "lb.jsonl",
        [
            {"session_id": "teamXa", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "x1", "role": "user", "content": "Shared secret phrase IndigoFox"}]},
            {
                "session_id": "team_a",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": "t1", "role": "user", "content": "Shared secret phrase IndigoFox"},
                    {"id": "t2", "role": "user", "content": "Shared secret phrase IndigoFox"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="k.x", value="ValX", space="personal", confirmed=True, source_location="import:teamXa#1")
    ledger.remember(inst, key="k.t", value="ValT", space="personal", confirmed=True, source_location="import:team_a#1")
    ledger.forget(inst, "k.x", space="personal")
    ledger.forget(inst, "k.t", space="personal")

    # Simulate ledger-only restore (delete sessions.sqlite3) and reimport teamXa under changed ID!
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    jl_res = _write_jsonl(
        tmp_path / "lb_res.jsonl",
        [{"session_id": "teamXa", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "x_new", "role": "user", "content": "Shared secret phrase IndigoFox"}]}],
    )
    import_sessions_jsonl(inst, jl_res)
    assert search_sessions(inst, "IndigoFox") == [], "teamXa tombstone must NOT have been cleared by team_a"


def test_p0_4_and_p0_5_missing_legacy_seq_and_batch_legacy_seq_isolation(tmp_path: Path):
    """Missing legacy #2 reports not_checked; batch topic forget never uses another fact's canary on legacy #2."""
    # P0-4: 2-turn pre-v1 session -> remove opener -> only seq 1 remains -> forget reports verified=False!
    inst = tmp_path / "leg_miss"
    store.init_instance(inst, name="leg_miss", scope="personal", record_sessions=True)
    base = tmp_path / "g1"
    gdir = base / "grok" / "s1"
    gdir.mkdir(parents=True)
    gf = gdir / "chat_history.jsonl"
    rows = [
        {"type": "user", "content": "Opener"},
        {"type": "user", "content": "Project name MeadowCreek"},
    ]
    gf.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    ledger.remember(inst, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="grok:s1#2")
    con = store.connect_rw(inst)
    try:
        con.execute("UPDATE sources SET location = 'grok:s1#2' WHERE location LIKE 'grok:s1#%'")
        con.commit()
    finally:
        con.close()
    gf.write_text(json.dumps(rows[1]) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    fgt = ledger.forget(inst, "proj.code", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is False
    assert fgt["erasure_proof"]["erasure_status"] == "not_checked"

    # P0-5: Shift Dentist into legacy #2 + batch topic forget with another fact matching Dentist -> Dentist NOT deleted!
    inst2 = tmp_path / "leg_batch"
    store.init_instance(inst2, name="leg_batch", scope="personal", record_sessions=True)
    base2 = tmp_path / "g2"
    gdir2 = base2 / "grok" / "s2"
    gdir2.mkdir(parents=True)
    gf2 = gdir2 / "chat_history.jsonl"
    rows2 = [
        {"type": "user", "content": "Opener"},
        {"type": "user", "content": "Project name MeadowCreek"},
        {"type": "user", "content": "Dentist appointment Friday"},
    ]
    gf2.write_text("\n".join(json.dumps(r) for r in rows2) + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=_grok_roots(base2), force=True)
    ledger.remember(inst2, key="alpha.code", value="Development codename", space="personal", confirmed=True, source_location="grok:s2#2")
    ledger.remember(inst2, key="alpha.appt", value="Dentist appointment Friday", space="personal", confirmed=True)
    con2 = store.connect_rw(inst2)
    try:
        con2.execute("UPDATE sources SET location = 'grok:s2#2' WHERE location LIKE 'grok:s2#%'")
        con2.commit()
    finally:
        con2.close()
    gf2.write_text("\n".join(json.dumps(r) for r in rows2[1:]) + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=_grok_roots(base2), force=True)
    fgt2 = ledger.forget_scoped(inst2, topic="alpha", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst2, "Dentist")) == 1, "Batch sibling canary must NOT authorise deleting shifted Dentist"
    assert fgt2["erasure_proof"]["verified_zero_bytes"] is False


def test_p0_6_and_p0_7_and_p1_1_renamed_siblings_duplicate_promotions_and_single_import_multi_purge(tmp_path: Path):
    """Renamed sibling survives locked import + retry; two promoted duplicates both delete; two restored renamed turns purge in one import."""
    # P0-6: Promote a, replace with identical b,c, lock forget, unlock, unrelated import, retry -> c survives!
    inst = tmp_path / "ren_sib"
    store.init_instance(inst, name="ren_sib", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "rs1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Please continue"}]}],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="cue.a", value="Cue", space="personal", confirmed=True, source_location="import:s1#1")
    j2 = _write_jsonl(
        tmp_path / "rs2.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "b", "role": "user", "content": "Please continue"},
                    {"id": "c", "role": "user", "content": "Please continue"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, j2)
    sl = sqlite3.connect(str(inst / "sessions.sqlite3"))
    sl.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst, "cue.a", space="personal")
    finally:
        sl.rollback()
        sl.close()
    j_other = _write_jsonl(
        tmp_path / "other.jsonl",
        [{"session_id": "other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst, j_other)
    ledger.forget(inst, "cue.a", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1, "c must survive locked import + retry"

    # P0-7: Promote identical a,b separately, rename b->c, topic-forget both -> BOTH a and c deleted!
    inst2 = tmp_path / "dup_prom"
    store.init_instance(inst2, name="dup_prom", scope="personal", record_sessions=True)
    jd1 = _write_jsonl(
        tmp_path / "dp1.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a", "role": "user", "content": "Duplicate secret VelvetCedar"},
                    {"id": "b", "role": "user", "content": "Duplicate secret VelvetCedar"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jd1)
    ledger.remember(inst2, key="dup.one", value="V1", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst2, key="dup.two", value="V2", space="personal", confirmed=True, source_location="import:s1#2")
    jd2 = _write_jsonl(
        tmp_path / "dp2.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a", "role": "user", "content": "Duplicate secret VelvetCedar"},
                    {"id": "c", "role": "user", "content": "Duplicate secret VelvetCedar"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jd2)
    fgt2 = ledger.forget_scoped(inst2, topic="dup", space="personal", purge_sessions="linked")
    assert fgt2["erasure_proof"]["turns_scrubbed"] == 2
    assert search_sessions(inst2, "VelvetCedar") == []

    # P1-1: Restore archive with TWO forgotten turns under changed IDs -> ONE unrelated import purges BOTH!
    inst3 = tmp_path / "two_rest"
    store.init_instance(inst3, name="two_rest", scope="personal", record_sessions=True)
    jr1 = _write_jsonl(
        tmp_path / "tr1.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "orig1", "role": "user", "content": "First secret MapleRiver1"},
                    {"id": "orig2", "role": "user", "content": "Second secret CedarPeak2"},
                    {"id": "orig3", "role": "user", "content": "Keep harmless groceries"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst3, jr1)
    ledger.remember(inst3, key="r.one", value="M1", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst3, key="r.two", value="C2", space="personal", confirmed=True, source_location="import:s1#2")

    # Build a renamed pre-forget archive snapshot
    jr_ren = _write_jsonl(
        tmp_path / "tr_ren.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "ren1", "role": "user", "content": "First secret MapleRiver1"},
                    {"id": "ren2", "role": "user", "content": "Second secret CedarPeak2"},
                    {"id": "orig3", "role": "user", "content": "Keep harmless groceries"},
                ],
            }
        ],
    )
    inst_snap = tmp_path / "snap_arch"
    store.init_instance(inst_snap, name="snap_arch", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst_snap, jr_ren)

    ledger.forget(inst3, "r.one", space="personal")
    ledger.forget(inst3, "r.two", space="personal")

    # Restore pre-forget renamed archive on top of post-forget ledger!
    for suf in ("", "-wal", "-shm"):
        dst = inst3 / f"sessions.sqlite3{suf}"
        if dst.exists():
            dst.unlink()
    shutil.copy2(inst_snap / "sessions.sqlite3", inst3 / "sessions.sqlite3")

    # ONE single unrelated import must purge BOTH MapleRiver1 and CedarPeak2 and unblock sessions_query!
    import_sessions_jsonl(inst3, j_other)
    assert search_sessions(inst3, "MapleRiver1") == []
    assert search_sessions(inst3, "CedarPeak2") == []
    qres = sessions_query(inst3, "SELECT content FROM messages ORDER BY seq")
    contents = [r["content"] for r in qres["rows"]]
    assert "Keep harmless groceries" in contents
    assert not any("MapleRiver1" in c or "CedarPeak2" in c for c in contents)


def test_p0_8_blank_msg_key_falls_back_to_explicit_id_including_zero(tmp_path: Path):
    """msg_key='' with explicit id=17 or id=0 (nested & flat JSONL) preserves the ID across edits."""
    for kind, mid in (("nested", 17), ("flat", 0)):
        inst = tmp_path / f"blank_{kind}_{mid}"
        store.init_instance(inst, name=f"blank_{kind}", scope="personal", record_sessions=True)
        if kind == "nested":
            row1 = [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "", "id": mid, "role": "user", "content": "Original SecretBlankKey"}]}]
            row2 = [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "", "id": mid, "role": "user", "content": "Edited SecretBlankKey"}]}]
        else:
            row1 = [{"session_id": "s1", "msg_key": "", "id": mid, "role": "user", "content": "Original SecretBlankKey", "timestamp": "2026-09-01T10:00:00Z"}]
            row2 = [{"session_id": "s1", "msg_key": "", "id": mid, "role": "user", "content": "Edited SecretBlankKey", "timestamp": "2026-09-01T10:00:00Z"}]
        import_sessions_jsonl(inst, _write_jsonl(tmp_path / f"b1_{kind}.jsonl", row1))
        ledger.remember(inst, key="bk.id", value="Paraphrased", space="personal", confirmed=True, source_location="import:s1#1")
        import_sessions_jsonl(inst, _write_jsonl(tmp_path / f"b2_{kind}.jsonl", row2))
        fgt = ledger.forget(inst, "bk.id", space="personal")
        assert fgt["erasure_proof"]["turns_scrubbed"] == 1
        assert search_sessions(inst, "SecretBlankKey") == []


def test_p0_9_and_p1_2_trivial_whole_link_locked_retry_reports_not_checked_and_drains_cleanly(tmp_path: Path):
    """Locked trivial whole-links report not_checked on retry (mixed & standalone) and never permanently block searches."""
    # P0-9: Mixed A='true' + B='CoralWren99' locked retry -> reports verified=False / not_checked!
    inst = tmp_path / "triv_mix"
    store.init_instance(inst, name="triv_mix", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "tm.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="garden.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst, key="garden.name", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    sl = sqlite3.connect(str(inst / "sessions.sqlite3"))
    sl.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    finally:
        sl.rollback()
        sl.close()
    retry = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    assert retry["erasure_proof"]["verified_zero_bytes"] is False
    assert retry["erasure_proof"]["erasure_status"] == "not_checked"
    assert retry["erasure_proof"]["pending_session_scrubs"] == 0

    # P1-2: Standalone 'true' whole-link locked forget -> unlocked retry clears pending queue & unblocks unrelated search!
    inst2 = tmp_path / "triv_solo"
    store.init_instance(inst2, name="triv_solo", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "ts.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]},
            {"session_id": "C", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "c1", "role": "user", "content": "Unrelated SunnyHarbour chat"}]},
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="solo.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    sl2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
    sl2.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst2, "solo.flag", space="personal")
    finally:
        sl2.rollback()
        sl2.close()
    r_solo = ledger.forget(inst2, "solo.flag", space="personal")
    assert r_solo["erasure_proof"]["pending_session_scrubs"] == 0
    assert r_solo["erasure_proof"]["verified_zero_bytes"] is False
    assert r_solo["erasure_proof"]["erasure_status"] == "not_checked"
    assert len(search_sessions(inst2, "SunnyHarbour")) == 1, "Unrelated searches must NOT stay permanently blocked"


def test_p1_3_p1_4_p1_5_merged_topic_hints_cross_session_echo_and_six_token_note_slot(tmp_path: Path):
    """Repeated topic hints merge cleanly; cross-session mentions preserve echo guard; 6-token note slot stays blocked."""
    # P1-3: Repeated linked topic forgets accumulate hints instead of overwriting
    inst = tmp_path / "merge_hint"
    store.init_instance(inst, name="merge_hint", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "mh.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Unlinked FirstPetal11"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Unlinked SecondFern22"}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="garden.first", value="FirstPetal11", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    ledger.remember(inst, key="garden.second", value="SecondFern22", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")

    fm = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="matching")
    assert search_sessions(inst, "FirstPetal11") == []
    assert search_sessions(inst, "SecondFern22") == []
    assert fm["erasure_proof"]["verified_zero_bytes"] is True

    # P1-4: Session A has linked AmberKite77 + unrelated CoralWren99; batch forget with B's CoralWren99 keeps A's AmberKite77 echo guard!
    inst2 = tmp_path / "echo_cross"
    store.init_instance(inst2, name="echo_cross", scope="personal", record_sessions=True)
    je = _write_jsonl(
        tmp_path / "ec.jsonl",
        [
            {
                "session_id": "A",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a1", "role": "user", "content": "Linked code AmberKite77"},
                    {"id": "a2", "role": "user", "content": "Unrelated mention of CoralWren99"},
                ],
            },
            {
                "session_id": "B",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [{"id": "b1", "role": "user", "content": "Linked code CoralWren99"}],
            },
        ],
    )
    import_sessions_jsonl(inst2, je)
    ledger.remember(inst2, key="garden.a", value="AmberKite77", space="personal", confirmed=True, source_location="import:A#1")
    ledger.remember(inst2, key="garden.b", value="CoralWren99", space="personal", confirmed=True, source_location="import:B#1")
    ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")

    # Append reworded AmberKite77 echo into session A -> MUST be blocked by A's echo guard!
    je2 = _write_jsonl(
        tmp_path / "ec2.jsonl",
        [
            {
                "session_id": "A",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a2", "role": "user", "content": "Unrelated mention of CoralWren99"},
                    {"id": "a3", "role": "assistant", "content": "Sure, I forgot AmberKite77 from memory."},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, je2)
    assert search_sessions(inst2, "AmberKite77") == [], "Session A echo guard for AmberKite77 must stay active"
    assert len(search_sessions(inst2, "CoralWren99")) == 1, "Unrelated CoralWren99 in A must remain intact"

    # P1-5: Six-token note slot `regional.sales.sponsorship.account_manager.name` stays blocked in fallback!
    inst3 = tmp_path / "six_tok"
    store.init_instance(inst3, name="six_tok", scope="personal", record_sessions=True)
    j6 = _write_jsonl(
        tmp_path / "s6.jsonl",
        [
            {
                "session_id": "s6",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "m1", "role": "user", "content": "The regional sales sponsorship account manager name is Dana."}],
            }
        ],
    )
    import_sessions_jsonl(inst3, j6)
    rn6 = ledger.remember(
        inst3,
        "Dana is the regional sales sponsorship account manager.",
        kind="note",
        subject="regional.sales.sponsorship.account_manager.name",
        space="personal",
        confirmed=True,
    )
    ledger.forget(inst3, rn6["id"], space="personal")
    r6 = search.recall(inst3, "What is the regional sales sponsorship account manager's name?", mode="explicit_recall")
    assert r6["items"] == []
    assert "Dana" not in json.dumps(r6)
