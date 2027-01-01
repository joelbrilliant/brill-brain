"""Pass 7 hardening regression tests covering every P0 and P1 finding from Chad's Pass 7 audit."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from brill_brain import ledger, search, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sync_sessions,
)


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


def _grok_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=absent,
        codex_root=absent,
        grok_root=base / "grok",
        hermes_db=absent / "x.db",
        antigravity_root=absent,
    )


def _claude_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=base / "claude",
        codex_root=absent,
        grok_root=absent,
        hermes_db=absent / "x.db",
        antigravity_root=absent,
    )


def test_p0_1_and_p0_2_grok_positional_shift_and_changed_id_before_forget(tmp_path: Path):
    """Grok shift never deletes unrelated Dentist turn; changed ID before forget still scrubs promoted MeadowCreek."""
    # P0-1: Grok [Opener, MeadowCreek, Dentist] -> promote #2 paraphrased -> delete Opener -> sync -> forget -> MeadowCreek deleted, Dentist kept!
    inst = tmp_path / "grok_shift"
    store.init_instance(inst, name="grok_shift", scope="personal", record_sessions=True)
    base = tmp_path / "gr"
    gdir = base / "grok" / "g1"
    gdir.mkdir(parents=True)
    gf = gdir / "chat_history.jsonl"
    rows = [
        {"type": "user", "content": "Opener greeting"},
        {"type": "user", "content": "Project name MeadowCreek"},
        {"type": "user", "content": "Dentist appointment Friday"},
    ]
    gf.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    ledger.remember(inst, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="grok:g1#2")

    # Remove Opener & re-sync
    gf.write_text("\n".join(json.dumps(r) for r in rows[1:]) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    fgt = ledger.forget(inst, "proj.code", space="personal")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "MeadowCreek") == []
    assert b"meadowcreek" not in (inst / "sessions.sqlite3").read_bytes().lower()
    assert len(search_sessions(inst, "Dentist")) == 1

    # P0-2: Promote MeadowCreek as Development codename -> reimport under NEW ID BEFORE forget -> forget scrubs it!
    inst2 = tmp_path / "ch_before"
    store.init_instance(inst2, name="ch_before", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "cb1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "old-id", "role": "user", "content": "Project name MeadowCreek"}]}],
    )
    import_sessions_jsonl(inst2, jl1)
    ledger.remember(inst2, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="import:s1#1")
    jl2 = _write_jsonl(
        tmp_path / "cb2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "new-id", "role": "user", "content": "Project name MeadowCreek"}]}],
    )
    import_sessions_jsonl(inst2, jl2)
    fgt2 = ledger.forget(inst2, "proj.code", space="personal")
    assert fgt2["erasure_proof"]["turns_scrubbed"] == 1
    assert fgt2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "MeadowCreek") == []
    assert b"meadowcreek" not in (inst2 / "sessions.sqlite3").read_bytes().lower()


def test_p0_3_p0_4_p1_4_topic_hint_zero_plaintext_project_desc_decode_and_hint_key_collision(tmp_path: Path):
    """Topic hints store zero plaintext in maintenance_state; projects.description caught on locked retry; hint keys never collide."""
    # P0-3: Topic forget 'amberkite77' -> repeat matching by fact ID -> ZERO plaintext 'amberkite77' in brain.sqlite3 / maintenance_state!
    inst = tmp_path / "thint"
    store.init_instance(inst, name="thint", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "th.jsonl",
        [{"session_id": "u1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Copy of AmberKite77"}]}],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="k.amber", value="AmberKite77", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="amberkite77", space="personal", purge_sessions="linked")
    r_m = ledger.forget(inst, "k.amber", space="personal", purge_sessions="matching")
    assert r_m["erasure_proof"]["verified_zero_bytes"] is True
    assert b"amberkite77" not in (inst / "brain.sqlite3").read_bytes().lower()
    assert b"amberkite77" not in (inst / "sessions.sqlite3").read_bytes().lower()

    # P0-4: projects.description with BlueOrchidVault caught during locked linked forget of paraphrased turn!
    inst2 = tmp_path / "pdesc"
    store.init_instance(inst2, name="pdesc", scope="personal", record_sessions=True)
    con = store.connect_rw(inst2)
    try:
        con.execute("UPDATE projects SET description = 'Contains BlueOrchidVault secret' WHERE id = 'general'")
        con.commit()
    finally:
        con.close()
    jl2 = _write_jsonl(
        tmp_path / "pd.jsonl",
        [{"session_id": "a", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Paraphrased meeting notes"}]}],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a#1")
    lk = sqlite3.connect(str(inst2 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst2, "proj.tag", space="personal")
    finally:
        lk.rollback()
        lk.close()
    r_pd = ledger.forget_scoped(inst2, space="personal", target_id="proj.tag")
    assert r_pd["erasure_proof"]["verified_zero_bytes"] is False
    assert "brain.sqlite3" in r_pd["erasure_proof"]["residual_files"]

    # P1-4: target_id='garden.left:topic:garden' MUST NOT collide with (target_id='garden.left', topic='garden')!
    inst3 = tmp_path / "hcoll"
    store.init_instance(inst3, name="hcoll", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "hc.jsonl",
        [{"session_id": "gl", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Left tag AmberKite77"}]}],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="garden.left", value="AmberKite77", space="personal", confirmed=True)
    ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
    r_col = ledger.forget_scoped(inst3, target_id="garden.left:topic:garden", space="personal", purge_sessions="matching")
    assert r_col["status"] == "no_match"
    assert len(search_sessions(inst3, "AmberKite77")) == 1


def test_p0_5_p0_6_p0_7_long_msg_long_canary_and_batch_whole_session_links(tmp_path: Path):
    """Long >65536-char messages scrubbed on retry; long >256-char canaries don't over-delete; batch whole-session links stay isolated."""
    # P0-5: Message longer than 65,536 chars scrubbed on locked retry (unbounded >=12-char identifier substring parity)
    inst = tmp_path / "long_m"
    store.init_instance(inst, name="long_m", scope="personal", record_sessions=True)
    long_msg = ("x" * 65540) + " BlueOrchidVaultArchive"
    jl = _write_jsonl(
        tmp_path / "lm.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "Tag is BlueOrchidVault"},
                    {"id": "m2", "role": "user", "content": long_msg},
                    {"id": "m3", "role": "user", "content": "Keep calm note"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="proj.name", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst, "proj.name", space="personal")
    finally:
        lk.rollback()
        lk.close()
    r_lm = ledger.forget_scoped(inst, space="personal", target_id="proj.name")
    assert search_sessions(inst, "BlueOrchidVaultArchive") == []
    assert len(search_sessions(inst, "calm note")) == 1
    assert r_lm["erasure_proof"]["verified_zero_bytes"] is True

    # P0-6: Long >256-char canary ('z'*120 + ' ' + 'b'*151) follow-up matching preserves 'z'*120 + ' Other report'
    inst2 = tmp_path / "long_c"
    store.init_instance(inst2, name="long_c", scope="personal", record_sessions=True)
    long_val = ("z" * 120) + " " + ("b" * 151)
    jl2 = _write_jsonl(
        tmp_path / "lc.jsonl",
        [
            {"session_id": "hit", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": f"Exact: {long_val}"}]},
            {"session_id": "safe", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": ("z" * 120) + " Other report"}]},
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="doc.blob", value=long_val, space="personal", confirmed=True)
    ledger.forget(inst2, "doc.blob", space="personal", purge_sessions="linked")
    r_lc = ledger.forget(inst2, "doc.blob", space="personal", purge_sessions="matching")
    assert r_lc["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "b" * 151) == []
    assert len(search_sessions(inst2, "Other report")) == 1

    # P0-7: Batch whole-session links garden.left -> A, garden.right -> B do NOT cross-delete opposite values!
    inst3 = tmp_path / "batch_w"
    store.init_instance(inst3, name="batch_w", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "bw.jsonl",
        [
            {
                "session_id": "A",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a1", "role": "user", "content": "Left tag AmberKite77"},
                    {"id": "a2", "role": "user", "content": "Unrelated mention of CoralWren99 in A"},
                ],
            },
            {
                "session_id": "B",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": "b1", "role": "user", "content": "Right tag CoralWren99"},
                    {"id": "b2", "role": "user", "content": "Unrelated mention of AmberKite77 in B"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="garden.left", value="AmberKite77", space="personal", confirmed=True, source_location="import:A")
    ledger.remember(inst3, key="garden.right", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    r_bw = ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
    assert r_bw["erasure_proof"]["turns_scrubbed"] == 2
    assert [h["session_id"] for h in search_sessions(inst3, "CoralWren99")] == ["import:A"]
    assert [h["session_id"] for h in search_sessions(inst3, "AmberKite77")] == ["import:B"]


def test_p0_8_p0_9_p1_1_p1_2_p1_3_echo_retry_identical_nontrivial_future_turns_contextual_slot_and_direct_matching(tmp_path: Path):
    """Locked retry preserves digit echo guard; identical nontrivial sibling survives; single-turn forget allows future turns; contextual query blocked; direct matching after unlock works in 1 step."""
    # P0-8: Locked retry preserves digit echo guard for '0400 123 456'
    inst1 = tmp_path / "echo_r"
    store.init_instance(inst1, name="echo_r", scope="personal", record_sessions=True)
    base = tmp_path / "cl1"
    proj = base / "claude" / "-tmp-p"
    proj.mkdir(parents=True)
    cf = proj / "live-1.jsonl"
    cf.write_text(
        _claude_line("user", "Hiking notes", "u1", "2026-12-30T09:00:00Z", "live-1") + "\n"
        + _claude_line("user", "My mobile is 0400 123 456", "u2", "2026-12-30T09:01:00Z", "live-1") + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst1, roots=_claude_roots(base), force=True)
    ledger.remember(inst1, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_location="claude:live-1#2")
    lk1 = sqlite3.connect(str(inst1 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk1.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst1, "user.phone", space="personal")
    finally:
        lk1.rollback()
        lk1.close()
    assert ledger.forget(inst1, "user.phone", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    cf.write_text(
        cf.read_text(encoding="utf-8")
        + _claude_line("assistant", "Done, I forgot 0400 123 456.", "a3", "2026-12-30T09:02:00Z", "live-1") + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst1, roots=_claude_roots(base), force=True)
    assert search_sessions(inst1, "0400 123 456") == []
    assert b"0400 123 456" not in (inst1 / "sessions.sqlite3").read_bytes()

    # P0-9: Identical nontrivial turns ('Please continue') -> forgetting #1 preserves #2 across search & next import!
    inst2 = tmp_path / "dup_nt"
    store.init_instance(inst2, name="dup_nt", scope="personal", record_sessions=True)
    jl_nt1 = _write_jsonl(
        tmp_path / "nt1.jsonl",
        [{"session_id": "snt", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "dup", "role": "user", "content": "Please continue"}]}],
    )
    import_sessions_jsonl(inst2, jl_nt1)
    ledger.remember(inst2, key="prompt.one", value="Please continue", space="personal", confirmed=True, source_location="import:snt#1")
    jl_nt2 = _write_jsonl(
        tmp_path / "nt2.jsonl",
        [
            {
                "session_id": "snt",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": "Please continue"},
                    {"id": "dup", "role": "user", "content": "Please continue"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jl_nt2)
    f_nt = ledger.forget(inst2, "prompt.one", space="personal")
    assert f_nt["erasure_proof"]["turns_scrubbed"] == 1
    assert len(search_sessions(inst2, "Please continue")) == 1
    jl_u = _write_jsonl(tmp_path / "u.jsonl", [{"session_id": "u", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Hike"}]}])
    import_sessions_jsonl(inst2, jl_u)
    assert len(search_sessions(inst2, "Please continue")) == 1
    assert len(get_session(inst2, "import:snt")["item"]["messages"]) == 1

    # P1-1: Single-turn forget does NOT permanently suppress future unrelated messages in that session!
    inst3 = tmp_path / "single_t"
    store.init_instance(inst3, name="single_t", scope="personal", record_sessions=True)
    jl_st1 = _write_jsonl(
        tmp_path / "st1.jsonl",
        [{"session_id": "chat1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "t1", "role": "user", "content": "Temporary locker Quartz88"}]}],
    )
    import_sessions_jsonl(inst3, jl_st1)
    ledger.remember(inst3, key="temp.locker", value="Quartz88", space="personal", confirmed=True, source_location="import:chat1#1")
    assert ledger.forget(inst3, "temp.locker", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    jl_st2 = _write_jsonl(
        tmp_path / "st2.jsonl",
        [
            {
                "session_id": "chat1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "t1", "role": "user", "content": "Temporary locker Quartz88"},
                    {"id": "t2", "role": "user", "content": "Dentist appointment next Wednesday"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst3, jl_st2)
    assert search_sessions(inst3, "Quartz88") == []
    assert len(search_sessions(inst3, "Dentist appointment")) == 1

    # P1-2: Contextual preamble (>8 tokens) still blocked for forgotten dotted-slot note
    inst4 = tmp_path / "ctx_slot"
    store.init_instance(inst4, name="ctx_slot", scope="personal", record_sessions=True)
    jl_c = _write_jsonl(
        tmp_path / "ctx.jsonl",
        [
            {
                "session_id": "sc",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {
                        "role": "user",
                        "content": "For the Brisbane regional partnership planning meeting, Dana is the manager of the sales sponsorship account.",
                    }
                ],
            }
        ],
    )
    import_sessions_jsonl(inst4, jl_c)
    rn = ledger.remember(inst4, "Dana manages sales sponsorship accounts.", kind="note", subject="sales.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst4, rn["id"], space="personal")
    ans_c = search.recall(
        inst4,
        "For the Brisbane regional partnership planning meeting, who is the manager of the sales sponsorship account?",
        mode="explicit_recall",
    )
    assert ans_c["items"] == []
    assert "Dana" not in json.dumps(ans_c)

    # P1-3: Lock linked forget with unlinked copy -> unlock -> request matching DIRECTLY succeeds in 1 call!
    inst5 = tmp_path / "dir_m"
    store.init_instance(inst5, name="dir_m", scope="personal", record_sessions=True)
    jl_d = _write_jsonl(
        tmp_path / "dm.jsonl",
        [
            {"session_id": "s_link", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "l1", "role": "user", "content": "Promoted AmberKite77"}]},
            {"session_id": "s_unlk", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "u1", "role": "user", "content": "Unlinked copy AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst5, jl_d)
    ledger.remember(inst5, key="tag.kite", value="AmberKite77", space="personal", confirmed=True, source_location="import:s_link#1")
    lk5 = sqlite3.connect(str(inst5 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk5.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst5, "tag.kite", space="personal", purge_sessions="linked")
    finally:
        lk5.rollback()
        lk5.close()
    # Direct matching call right after unlock MUST erase BOTH linked & unlinked copies in ONE call!
    r_dm = ledger.forget_scoped(inst5, space="personal", target_id="tag.kite", purge_sessions="matching")
    assert r_dm["erasure_proof"]["verified_zero_bytes"] is True
    assert r_dm["erasure_proof"]["pending_session_scrubs"] == 0
    assert search_sessions(inst5, "AmberKite77") == []
