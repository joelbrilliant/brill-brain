"""Pass 10 hardening regression tests covering all 13 findings (10 P0, 3 P1) from Chad's Pass 10 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from brill_brain import human_md, ledger, search, store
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


def test_p0_1_antigravity_array_rejects_relative_and_stringified_json_uris(tmp_path: Path):
    """['unknown'] and ['{\"uri\": \"file:///Work/...\"}'] fail closed instead of entering personal archive."""
    inst = tmp_path / "agy_arr"
    work_dir = tmp_path / "Work"
    work_dir.mkdir()
    store.init_instance(inst, name="agy_arr", scope="personal", record_sessions=True)
    tp = inst / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n', encoding="utf-8")

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    brain_root.mkdir(parents=True)

    for cid, txt in (("c_unk", "RelativeUnknownLeak99"), ("c_json", "StringifiedJsonLeak88")):
        logs = brain_root / cid / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript_full.jsonl").write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "created_at": "2026-07-01T10:00:00Z", "content": f"<USER_REQUEST>{txt}</USER_REQUEST>"}) + "\n",
            encoding="utf-8",
        )

    db_path = agy_base / "conversation_summaries.db"
    dcon = sqlite3.connect(str(db_path))
    dcon.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
    dcon.executemany(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        [
            ("c_unk", "Unknown ws", json.dumps(["unknown"])),
            ("c_json", "Stringified obj", json.dumps([json.dumps({"uri": work_dir.as_uri()})])),
        ],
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
    assert search_sessions(inst, "RelativeUnknownLeak99") == []
    assert search_sessions(inst, "StringifiedJsonLeak88") == []


def test_p0_2_to_p0_5_unified_sibling_reconciliation_across_all_paths(tmp_path: Path):
    """Unified turn-identity rule preserves untouched siblings across removal, edit, dual-promo, restore, and ledger-only backup."""
    # P0-2a: Import identical a,b -> promote ONLY a -> remove a -> forget a -> b MUST survive!
    inst = tmp_path / "sib_rem"
    store.init_instance(inst, name="sib_rem", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "sr1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Please continue"},
            {"id": "b", "role": "user", "content": "Please continue"},
        ]}],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="cue.a", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")
    j2 = _write_jsonl(
        tmp_path / "sr2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Please continue"},
        ]}],
    )
    import_sessions_jsonl(inst, j2)
    ledger.forget(inst, "cue.a", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1

    # P0-2b: Import identical a,b -> promote ONLY a -> edit a -> forget a -> b stays visible & survives reimport!
    inst_e = tmp_path / "sib_edit"
    store.init_instance(inst_e, name="sib_edit", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst_e, j1)
    ledger.remember(inst_e, key="cue.e", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")
    je = _write_jsonl(
        tmp_path / "sre.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Edited turn A"},
            {"id": "b", "role": "user", "content": "Please continue"},
        ]}],
    )
    import_sessions_jsonl(inst_e, je)
    ledger.forget(inst_e, "cue.e", space="personal")
    assert len(search_sessions(inst_e, "Please continue")) == 1
    import_sessions_jsonl(inst_e, j2)
    assert len(search_sessions(inst_e, "Please continue")) == 1

    # P0-3: Promote TWO facts from same a -> replace a with b,c -> topic-forget BOTH (direct & Markdown) -> c survives!
    for mode_n in ("direct", "markdown"):
        inst3 = tmp_path / f"dup_ref_{mode_n}"
        store.init_instance(inst3, name=f"dup_ref_{mode_n}", scope="personal", record_sessions=True)
        ja = _write_jsonl(
            tmp_path / f"ja_{mode_n}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Please continue"}]}],
        )
        import_sessions_jsonl(inst3, ja)
        ledger.remember(inst3, key="garden.one", value="V1", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.remember(inst3, key="garden.two", value="V2", space="personal", confirmed=True, source_location="import:s1#1")
        jbc = _write_jsonl(
            tmp_path / f"jbc_{mode_n}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Please continue"},
                {"id": "c", "role": "user", "content": "Please continue"},
            ]}],
        )
        import_sessions_jsonl(inst3, jbc)
        if mode_n == "direct":
            ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
        else:
            exp = tmp_path / f"md_{mode_n}.md"
            human_md.export_markdown(inst3, exp, space="personal")
            exp.write_text(exp.read_text(encoding="utf-8").replace('action = "keep"', 'action = "forget"'), encoding="utf-8")
            human_md.commit_edit_apply(inst3, exp, actor="human")
        assert len(search_sessions(inst3, "Please continue")) == 1, f"{mode_n}: c must survive when two facts point to same a"

    # P0-4: Forget a -> restore pre-forget archive containing identical b,c -> unrelated import preserves c!
    inst4 = tmp_path / "rest_sib"
    store.init_instance(inst4, name="rest_sib", scope="personal", record_sessions=True)
    ja4 = _write_jsonl(
        tmp_path / "ja4.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Please continue"}]}],
    )
    jbc4 = _write_jsonl(
        tmp_path / "jbc4.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Please continue"},
            {"id": "c", "role": "user", "content": "Please continue"},
        ]}],
    )
    import_sessions_jsonl(inst4, ja4)
    ledger.remember(inst4, key="cue.r4", value="Cue4", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst4, "cue.r4", space="personal")
    snap4 = tmp_path / "snap4"
    store.init_instance(snap4, name="snap4", scope="personal", record_sessions=True)
    import_sessions_jsonl(snap4, jbc4)
    for suf in ("", "-wal", "-shm"):
        p = inst4 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(snap4 / "sessions.sqlite3", inst4 / "sessions.sqlite3")
    j_other = _write_jsonl(
        tmp_path / "other10.jsonl",
        [{"session_id": "other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst4, j_other)
    assert len(search_sessions(inst4, "Please continue")) == 1, "Restored pre-forget b,c must preserve c (single tombstone)"

    # P0-5: Promote a -> replace with b,c -> lock forget -> unlock -> unrelated import -> retry -> remove archive -> reimport b,c -> ONLY c returns!
    inst5 = tmp_path / "bk_mir"
    store.init_instance(inst5, name="bk_mir", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst5, ja4)
    ledger.remember(inst5, key="cue.r5", value="Cue5", space="personal", confirmed=True, source_location="import:s1#1")
    import_sessions_jsonl(inst5, jbc4)
    sl5 = sqlite3.connect(str(inst5 / "sessions.sqlite3"))
    sl5.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst5, "cue.r5", space="personal")
    finally:
        sl5.rollback()
        sl5.close()
    import_sessions_jsonl(inst5, j_other)
    ledger.forget(inst5, "cue.r5", space="personal")
    assert len(search_sessions(inst5, "Please continue")) == 1
    for suf in ("", "-wal", "-shm"):
        p = inst5 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    import_sessions_jsonl(inst5, jbc4)
    scon5 = sqlite3.connect(str(inst5 / "sessions.sqlite3"))
    try:
        rem_keys = [r[0] for r in scon5.execute("SELECT msg_key FROM messages WHERE session_fk = 'import:s1'").fetchall()]
    finally:
        scon5.close()
    assert rem_keys == ["c"], f"Only 'c' may survive after ledger-only restore; got {rem_keys}"


def test_p0_6_and_p0_7_legacy_seq_absent_archive_occupied_slot_and_upgrade_pending(tmp_path: Path):
    """Legacy #2 reports not_checked when archive is absent, when another keyed turn sits at #2, and on pre-Pass-9 pending retry."""
    # P0-6a: Legacy #2 with absent sessions.sqlite3 -> verified=False / not_checked!
    inst_abs = tmp_path / "leg_abs"
    store.init_instance(inst_abs, name="leg_abs", scope="personal", record_sessions=True)
    ledger.remember(inst_abs, key="proj.abs", value="Paraphrase", space="personal", confirmed=True, source_location="grok:g1#2")
    con_a = store.connect_rw(inst_abs)
    try:
        con_a.execute("UPDATE sources SET location = 'grok:g1#2' WHERE location LIKE 'grok:g1#%'")
        con_a.commit()
    finally:
        con_a.close()
    f_abs = ledger.forget(inst_abs, "proj.abs", space="personal")
    assert f_abs["erasure_proof"]["verified_zero_bytes"] is False
    assert f_abs["erasure_proof"]["erasure_status"] == "not_checked"

    # P0-6b: Original shifts to #1 and a separately promoted keyed turn occupies #2 -> verified=False / not_checked!
    inst_occ = tmp_path / "leg_occ"
    store.init_instance(inst_occ, name="leg_occ", scope="personal", record_sessions=True)
    base = tmp_path / "go"
    gdir = base / "grok" / "g1"
    gdir.mkdir(parents=True)
    gf = gdir / "chat_history.jsonl"
    rows = [
        {"type": "user", "content": "Opener"},
        {"type": "user", "content": "Project name MeadowCreek"},
        {"id": "k2", "type": "user", "content": "Second keyed turn SilverPine"},
    ]
    gf.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    sync_sessions(inst_occ, roots=_grok_roots(base), force=True)
    ledger.remember(inst_occ, key="alpha.one", value="Paraphrase", space="personal", confirmed=True, source_location="grok:g1#2")
    con_o = store.connect_rw(inst_occ)
    try:
        con_o.execute("UPDATE sources SET location = 'grok:g1#2' WHERE location LIKE 'grok:g1#%'")
        con_o.commit()
    finally:
        con_o.close()
    # Remove Opener -> MeadowCreek at #1, SilverPine (id=k2) at #2; promote #2 keyed!
    gf.write_text("\n".join(json.dumps(r) for r in rows[1:]) + "\n", encoding="utf-8")
    sync_sessions(inst_occ, roots=_grok_roots(base), force=True)
    ledger.remember(inst_occ, key="alpha.two", value="SilverPine", space="personal", confirmed=True, source_location="grok:g1#2")
    f_occ = ledger.forget_scoped(inst_occ, topic="alpha", space="personal", purge_sessions="linked")
    assert f_occ["erasure_proof"]["verified_zero_bytes"] is False
    assert f_occ["erasure_proof"]["erasure_status"] == "not_checked"

    # P0-7: Upgraded pre-Pass-9 pending scrub without legacy_seq_hmacs_by_ref never deletes unrelated shifted turn!
    inst_up = tmp_path / "leg_up"
    store.init_instance(inst_up, name="leg_up", scope="personal", record_sessions=True)
    base2 = tmp_path / "gu"
    gdir2 = base2 / "grok" / "g2"
    gdir2.mkdir(parents=True)
    gf2 = gdir2 / "chat_history.jsonl"
    rows2 = [
        {"type": "user", "content": "Opener"},
        {"type": "user", "content": "Project name MeadowCreek"},
        {"type": "user", "content": "Dentist appointment Friday"},
    ]
    gf2.write_text("\n".join(json.dumps(r) for r in rows2) + "\n", encoding="utf-8")
    sync_sessions(inst_up, roots=_grok_roots(base2), force=True)
    ledger.remember(inst_up, key="beta.one", value="Paraphrase", space="personal", confirmed=True, source_location="grok:g2#2")
    ledger.remember(inst_up, key="beta.two", value="Dentist appointment Friday", space="personal", confirmed=True)
    con_u = store.connect_rw(inst_up)
    try:
        con_u.execute("UPDATE sources SET location = 'grok:g2#2' WHERE location LIKE 'grok:g2#%'")
        con_u.commit()
    finally:
        con_u.close()
    gf2.write_text("\n".join(json.dumps(r) for r in rows2[1:]) + "\n", encoding="utf-8")
    sync_sessions(inst_up, roots=_grok_roots(base2), force=True)
    sl_u = sqlite3.connect(str(inst_up / "sessions.sqlite3"))
    sl_u.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst_up, topic="beta", space="personal", purge_sessions="linked")
    finally:
        sl_u.rollback()
        sl_u.close()
    # Strip legacy_seq_hmacs_by_ref from pending_session_scrub to simulate upgrade from e28987d!
    con_u2 = store.connect_rw(inst_up)
    try:
        raw_p = json.loads(con_u2.execute("SELECT value FROM maintenance_state WHERE key = 'pending_session_scrub'").fetchone()[0])
        for it in raw_p:
            it.pop("legacy_seq_hmacs_by_ref", None)
        con_u2.execute("UPDATE maintenance_state SET value = ? WHERE key = 'pending_session_scrub'", (json.dumps(raw_p),))
        con_u2.commit()
    finally:
        con_u2.close()
    f_up = ledger.forget_scoped(inst_up, topic="beta", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst_up, "Dentist")) == 1, "Upgraded pending scrub must NOT delete shifted Dentist"
    assert f_up["erasure_proof"]["verified_zero_bytes"] is False


def test_p0_8_p0_9_and_p1_1_trivial_batch_explicit_and_matching_retries(tmp_path: Path):
    """Trivial whole-link + explicit turn deletes explicit turn on retry; matching trivial & legacy retries report not_checked and drain cleanly."""
    # P0-8: Whole-link A='true' + explicit B#1='false' (nontrivial turn) -> locked retry MUST delete B#1 & unblock sessions_query!
    inst = tmp_path / "triv_exp"
    store.init_instance(inst, name="triv_exp", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "te.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Explicit turn SecretEmerald"}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="flag.a", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst, key="flag.b", value="false", space="personal", confirmed=True, source_location="import:B#1", source_text="false")
    sl = sqlite3.connect(str(inst / "sessions.sqlite3"))
    sl.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst, topic="flag", space="personal", purge_sessions="linked")
    finally:
        sl.rollback()
        sl.close()
    r8 = ledger.forget_scoped(inst, topic="flag", space="personal", purge_sessions="linked")
    assert r8["erasure_proof"]["pending_session_scrubs"] == 0
    assert r8["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "SecretEmerald") == []
    q8 = sessions_query(inst, "SELECT content FROM messages")
    assert not any("SecretEmerald" in r["content"] for r in q8["rows"])

    # P0-9: Locked `matching` topic forget with whole-link 'true' + nontrivial 'CoralWren99' -> retry reports verified=False!
    inst2 = tmp_path / "m_triv"
    store.init_instance(inst2, name="m_triv", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "mt.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="garden.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst2, key="garden.name", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    sl2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
    sl2.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="matching")
    finally:
        sl2.rollback()
        sl2.close()
    r9 = ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="matching")
    assert r9["erasure_proof"]["verified_zero_bytes"] is False
    assert r9["erasure_proof"]["erasure_status"] == "not_checked"
    assert r9["erasure_proof"]["pending_session_scrubs"] == 0

    # P1-1: Standalone whole-link 'true' forget using `matching` -> unlocked retry drains cleanly & unblocks search!
    inst3 = tmp_path / "m_solo"
    store.init_instance(inst3, name="m_solo", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "ms.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]},
            {"session_id": "C", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "c1", "role": "user", "content": "SunnyHarbour unaffected"}]},
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="solo.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    sl3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"))
    sl3.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst3, "solo.flag", space="personal", purge_sessions="matching")
    finally:
        sl3.rollback()
        sl3.close()
    r_ms = ledger.forget(inst3, "solo.flag", space="personal", purge_sessions="matching")
    assert r_ms["erasure_proof"]["pending_session_scrubs"] == 0
    assert r_ms["erasure_proof"]["verified_zero_bytes"] is False
    assert len(search_sessions(inst3, "SunnyHarbour")) == 1


def test_p0_10_p1_2_p1_3_hyphenated_digit_survivor_stopword_slot_and_long_scattered_query(tmp_path: Path):
    """Hyphenated 0400-123-456 survives linked forget of 0400 123 456; on_call and 13-token scattered queries abstain."""
    # P0-10: Promote '0400 123 456' alongside unlinked '0400-123-456' -> survivor stays visible & survives unrelated import!
    inst = tmp_path / "dig_hyph"
    store.init_instance(inst, name="dig_hyph", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "dh.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "m1", "role": "user", "content": "My phone is 0400 123 456"},
            {"id": "m2", "role": "user", "content": "Backup contact 0400-123-456"},
        ]}],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "user.phone", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst, "0400-123-456")) == 1
    j_u = _write_jsonl(
        tmp_path / "dhu.jsonl",
        [{"session_id": "other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst, j_u)
    assert len(search_sessions(inst, "0400-123-456")) == 1, "Unlinked 0400-123-456 must survive unrelated import"

    # P1-2: engineering.on_call.rotation.manager.name (contains stopword 'on') suppressed cleanly!
    inst2 = tmp_path / "slot_oncall"
    store.init_instance(inst2, name="slot_oncall", scope="personal", record_sessions=True)
    j2 = _write_jsonl(
        tmp_path / "oc.jsonl",
        [{"session_id": "oc1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "m1", "role": "user", "content": "Priya is the engineering on-call rotation manager."},
        ]}],
    )
    import_sessions_jsonl(inst2, j2)
    r_oc = ledger.remember(
        inst2,
        "Priya is the engineering on-call rotation manager.",
        kind="note",
        subject="engineering.on_call.rotation.manager.name",
        space="personal",
        confirmed=True,
    )
    ledger.forget(inst2, r_oc["id"], space="personal")
    ans_oc = search.recall(inst2, "What is the engineering on-call rotation manager's name?", mode="explicit_recall")
    assert ans_oc["items"] == []
    assert "Priya" not in json.dumps(ans_oc)

    # P1-3: 13-token scattered query for regional.sales.sponsorship.account_manager.name suppressed cleanly!
    inst3 = tmp_path / "slot_13tok"
    store.init_instance(inst3, name="slot_13tok", scope="personal", record_sessions=True)
    j3 = _write_jsonl(
        tmp_path / "s13.jsonl",
        [{"session_id": "s13", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "m1", "role": "user", "content": "On the September renewal quote sent through Brisbane, Dana is the regional sales sponsorship account manager."},
        ]}],
    )
    import_sessions_jsonl(inst3, j3)
    r_13 = ledger.remember(
        inst3,
        "Dana is the regional sales sponsorship account manager.",
        kind="note",
        subject="regional.sales.sponsorship.account_manager.name",
        space="personal",
        confirmed=True,
    )
    ledger.forget(inst3, r_13["id"], space="personal")
    ans_13 = search.recall(
        inst3,
        "What is the name printed on the September renewal quote sent through Brisbane for the regional sales sponsorship account manager?",
        mode="explicit_recall",
    )
    assert ans_13["items"] == []
    assert "Dana" not in json.dumps(ans_13)
