"""Regression tests for legacy migrations, pre-keyless HMAC recovery, and custom title scrubbing (v1 Passes 8–19).

Consolidates legacy-upgrade, sibling-migration, keyless-HMAC, and custom-title tests from former
test_v1_pass{8,9,10,11,13,14,15,16,17,18,19}_hardening.py preserving every test function name,
Pass/finding ID, and assertion.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3

import pytest

from _helpers import (
    StubDenseHook,
    assert_erased_bytes,
    harness_roots,
    hold_db_lock,
    import_session,
    make_vault,
    remove_sessions_archive,
    restore_sessions_db,
    write_jsonl,
)
from brill_brain import ledger, search, store
from brill_brain.sessions.store import (
    _msg_key_h8,
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _rewrite_bare_grok_loc(inst: Path, sid: str, seq: int) -> None:
    con = store.connect_rw(inst)
    try:
        con.execute("UPDATE sources SET location = ? WHERE location LIKE ?", (f"grok:{sid}#{seq}", f"grok:{sid}#%"))
        con.commit()
    finally:
        con.close()


def _replace_brain_db(inst: Path, src_db: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = inst / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(src_db, inst / "brain.sqlite3")


def _downgrade_legacy_ledger_empty_hash(inst: Path, legacy_kind: str, *, explicit_sib_key: str | None = None) -> None:
    lcon = store.connect_rw(inst)
    try:
        row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
        base_tid = str(row["target_id"]).split("|", 1)[0]
        if legacy_kind == "115e9d2":
            new_tid = base_tid
        elif explicit_sib_key is not None:
            new_tid = f"{base_tid}|sib:{_msg_key_h8(explicit_sib_key)}"
        else:
            new_tid = str(row["target_id"])
        lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (new_tid, int(row["id"])))
        lcon.commit()
    finally:
        lcon.close()


def _downgrade_legacy_sessions_sibling_kept(inst: Path, *, msg_key: str = "a", replace_row: bool = False, title: str | None = None, drop_hmac: bool = False) -> None:
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        scon.execute("DELETE FROM reconciled_tombstones")
        if drop_hmac:
            scon.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
        if title is not None:
            scon.execute("UPDATE sessions SET title = ? WHERE id = 'import:s1'", (title,))
        if replace_row:
            scon.execute(
                "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES ('import:s1', ?, '_sibling_kept_', '2026-09-02T00:00:00Z')",
                (msg_key,),
            )
        else:
            scon.execute("UPDATE forgotten_messages SET content_sha256 = '_sibling_kept_' WHERE msg_key = ?", (msg_key,))
        scon.commit()
    finally:
        scon.close()


def _assert_title_hidden_all_paths(inst: Path, query: str, forbidden: str, *, require_hits: bool = True) -> None:
    hits_fts = search_sessions(inst, query)
    if require_hits:
        assert hits_fts and forbidden not in hits_fts[0]["title"]
    else:
        assert forbidden not in json.dumps(hits_fts)
    hits_dense = search_sessions(inst, query, semantic_hook=StubDenseHook())
    if require_hits:
        assert hits_dense and forbidden not in hits_dense[0]["title"]
    else:
        assert forbidden not in json.dumps(hits_dense)
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True and forbidden not in gs["item"]["title"]
    assert forbidden not in json.dumps(search.recall(inst, query, mode="explicit_recall"))


def _import_other(
    inst: Path,
    tmp_path: Path,
    sid: str = "s2",
    *,
    started_at: str = "2026-09-02T10:00:00Z",
    msg_id: str = "o1",
    content: str = "Other",
) -> dict:
    return import_session(inst, tmp_path, [{"id": msg_id, "role": "user", "content": content}], session_id=sid, started_at=started_at)


def test_p0_1_legacy_bare_seq_link_never_deletes_shifted_unrelated_turn(tmp_path: Path):
    """v1 Pass 8 P0-1: Pre-v1 bare grok:g1#2 link after Opener removal preserves Dentist and reports not_checked."""
    inst = make_vault(tmp_path, "legacy_seq")
    groot = tmp_path / "gr" / "grok"
    gf = groot / "g1" / "chat_history.jsonl"
    rows = [{"type": "user", "content": "Opener greeting"}, {"type": "user", "content": "Project name MeadowCreek"}, {"type": "user", "content": "Dentist appointment Friday"}]
    write_jsonl(gf, rows)
    roots = harness_roots(tmp_path, grok=groot)
    sync_sessions(inst, roots=roots, force=True)

    ledger.remember(inst, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="grok:g1#2")
    _rewrite_bare_grok_loc(inst, "g1", 2)

    write_jsonl(gf, rows[1:])
    sync_sessions(inst, roots=roots, force=True)
    fgt = ledger.forget(inst, "proj.code", space="personal")
    assert len(search_sessions(inst, "Dentist")) == 1
    assert fgt["erasure_proof"]["verified_zero_bytes"] is False and fgt["erasure_proof"]["erasure_status"] == "not_checked"


def test_p1_2_legacy_plaintext_hints_migrated_and_scrubbed_on_upgrade(tmp_path: Path):
    """v1 Pass 8 P1-2: Pre-upgrade plaintext hint keys migrate cleanly to 'hk:' HMAC keys, scrub brain.sqlite3, and match by ID."""
    inst = make_vault(tmp_path, "leg_hint")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Unlinked mention AmberKite77"}])
    ledger.remember(inst, key="k.amber", value="AmberKite77", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="amberkite77", space="personal", purge_sessions="linked")

    con = store.connect_rw(inst)
    try:
        con.execute("BEGIN IMMEDIATE")
        hmacs = store.compute_canary_hmacs_in_tx(con, ["AmberKite77"])
        con.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('unlinked_forget_hints', ?, ?)",
            (json.dumps({"personal:topic:amberkite77": hmacs, "personal:id:k.amber": hmacs}), store.utc_now()),
        )
        con.commit()
    finally:
        con.close()

    f2 = ledger.forget(inst, "k.amber", space="personal", purge_sessions="matching")
    assert search_sessions(inst, "AmberKite77") == [] and f2["erasure_proof"]["verified_zero_bytes"] is True
    assert_erased_bytes(inst, "amberkite77", files=("brain.sqlite3", "sessions.sqlite3"))


def test_p0_4_and_p0_5_missing_legacy_seq_and_batch_legacy_seq_isolation(tmp_path: Path):
    """v1 Pass 9 P0-4, P0-5: Missing legacy #2 reports not_checked; batch topic forget never uses another fact's canary on legacy #2."""
    inst = make_vault(tmp_path, "leg_miss")
    g1 = tmp_path / "g1" / "grok"
    gf1 = g1 / "s1" / "chat_history.jsonl"
    rows1 = [{"type": "user", "content": "Opener"}, {"type": "user", "content": "Project name MeadowCreek"}]
    write_jsonl(gf1, rows1)
    roots1 = harness_roots(tmp_path, grok=g1)
    sync_sessions(inst, roots=roots1, force=True)
    ledger.remember(inst, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="grok:s1#2")
    _rewrite_bare_grok_loc(inst, "s1", 2)
    write_jsonl(gf1, [rows1[1]])
    sync_sessions(inst, roots=roots1, force=True)
    fgt = ledger.forget(inst, "proj.code", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is False and fgt["erasure_proof"]["erasure_status"] == "not_checked"

    inst2 = make_vault(tmp_path, "leg_batch")
    g2 = tmp_path / "g2" / "grok"
    gf2 = g2 / "s2" / "chat_history.jsonl"
    rows2 = [{"type": "user", "content": "Opener"}, {"type": "user", "content": "Project name MeadowCreek"}, {"type": "user", "content": "Dentist appointment Friday"}]
    write_jsonl(gf2, rows2)
    roots2 = harness_roots(tmp_path, grok=g2)
    sync_sessions(inst2, roots=roots2, force=True)
    ledger.remember(inst2, key="alpha.code", value="Development codename", space="personal", confirmed=True, source_location="grok:s2#2")
    ledger.remember(inst2, key="alpha.appt", value="Dentist appointment Friday", space="personal", confirmed=True)
    _rewrite_bare_grok_loc(inst2, "s2", 2)
    write_jsonl(gf2, rows2[1:])
    sync_sessions(inst2, roots=roots2, force=True)
    fgt2 = ledger.forget_scoped(inst2, topic="alpha", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst2, "Dentist")) == 1 and fgt2["erasure_proof"]["verified_zero_bytes"] is False


def test_p0_6_and_p0_7_legacy_seq_absent_archive_occupied_slot_and_upgrade_pending(tmp_path: Path):
    """v1 Pass 10 P0-6, P0-7: Legacy #2 with absent archive, occupied slot #2, and upgraded pre-Pass-9 pending scrub."""
    inst_abs = make_vault(tmp_path, "leg_abs")
    ledger.remember(inst_abs, key="proj.abs", value="Paraphrase", space="personal", confirmed=True, source_location="grok:g1#2")
    _rewrite_bare_grok_loc(inst_abs, "g1", 2)
    f_abs = ledger.forget(inst_abs, "proj.abs", space="personal")
    assert f_abs["erasure_proof"]["verified_zero_bytes"] is False and f_abs["erasure_proof"]["erasure_status"] == "not_checked"

    inst_occ = make_vault(tmp_path, "leg_occ")
    go = tmp_path / "go" / "grok"
    gf = go / "g1" / "chat_history.jsonl"
    rows = [{"type": "user", "content": "Opener"}, {"type": "user", "content": "Project name MeadowCreek"}, {"id": "k2", "type": "user", "content": "Second keyed turn SilverPine"}]
    write_jsonl(gf, rows)
    roots_o = harness_roots(tmp_path, grok=go)
    sync_sessions(inst_occ, roots=roots_o, force=True)
    ledger.remember(inst_occ, key="alpha.one", value="Paraphrase", space="personal", confirmed=True, source_location="grok:g1#2")
    _rewrite_bare_grok_loc(inst_occ, "g1", 2)
    write_jsonl(gf, rows[1:])
    sync_sessions(inst_occ, roots=roots_o, force=True)
    ledger.remember(inst_occ, key="alpha.two", value="SilverPine", space="personal", confirmed=True, source_location="grok:g1#2")
    f_occ = ledger.forget_scoped(inst_occ, topic="alpha", space="personal", purge_sessions="linked")
    assert f_occ["erasure_proof"]["verified_zero_bytes"] is False and f_occ["erasure_proof"]["erasure_status"] == "not_checked"

    inst_up = make_vault(tmp_path, "leg_up")
    gu = tmp_path / "gu" / "grok"
    gf2 = gu / "g2" / "chat_history.jsonl"
    rows2 = [{"type": "user", "content": "Opener"}, {"type": "user", "content": "Project name MeadowCreek"}, {"type": "user", "content": "Dentist appointment Friday"}]
    write_jsonl(gf2, rows2)
    roots_u = harness_roots(tmp_path, grok=gu)
    sync_sessions(inst_up, roots=roots_u, force=True)
    ledger.remember(inst_up, key="beta.one", value="Paraphrase", space="personal", confirmed=True, source_location="grok:g2#2")
    ledger.remember(inst_up, key="beta.two", value="Dentist appointment Friday", space="personal", confirmed=True)
    _rewrite_bare_grok_loc(inst_up, "g2", 2)
    write_jsonl(gf2, rows2[1:])
    sync_sessions(inst_up, roots=roots_u, force=True)
    with hold_db_lock(inst_up / "sessions.sqlite3"):
        ledger.forget_scoped(inst_up, topic="beta", space="personal", purge_sessions="linked")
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
    assert len(search_sessions(inst_up, "Dentist")) == 1 and f_up["erasure_proof"]["verified_zero_bytes"] is False


def test_p0_6_p0_7_and_p1_10_matching_hyphen_parity_legacy_whole_upgrade_and_repeated_locked_matching(tmp_path: Path):
    """v1 Pass 11 P0-6, P0-7, P1-10: Matching deletes 0400-123-456; 9dcf068 whole-link upgrade preserves unrelated; repeated locked matching drains."""
    inst = make_vault(tmp_path, "m_hyph")
    import_session(
        inst, tmp_path,
        [{"id": "m1", "role": "user", "content": "Phone 0400 123 456"}, {"id": "m2", "role": "user", "content": "Backup 0400-123-456"}, {"id": "m3", "role": "user", "content": "Groceries milk"}],
    )
    ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "user.phone", space="personal", purge_sessions="matching")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True and search_sessions(inst, "0400-123-456") == []
    assert_erased_bytes(inst, "0400-123-456", files=("sessions.sqlite3",))
    assert [r["content"] for r in sessions_query(inst, "SELECT content FROM messages")["rows"]] == ["Groceries milk"]

    inst2 = make_vault(tmp_path, "up_whole")
    j2 = write_jsonl(
        tmp_path / "uw.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "Linked AmberKite77"}, {"id": "a2", "role": "user", "content": "Unrelated CoralWren99 in A"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Other CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="garden.a", value="AmberKite77", space="personal", confirmed=True, source_location="import:A")
    ledger.remember(inst2, key="garden.b", value="CoralWren99", space="personal", confirmed=True)
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    con2 = store.connect_rw(inst2)
    try:
        raw_p = json.loads(con2.execute("SELECT value FROM maintenance_state WHERE key = 'pending_session_scrub'").fetchone()[0])
        for it in raw_p:
            it.pop("whole_link_hmacs_by_sid", None)
        con2.execute("UPDATE maintenance_state SET value = ? WHERE key = 'pending_session_scrub'", (json.dumps(raw_p),))
        con2.commit()
    finally:
        con2.close()
    assert ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")["erasure_proof"]["verified_zero_bytes"] is False
    scon2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
    try:
        assert any("CoralWren99" in r[0] for r in scon2.execute("SELECT content FROM messages WHERE session_fk = 'import:A'").fetchall())
    finally:
        scon2.close()

    inst3 = make_vault(tmp_path, "rep_lock")
    j3 = write_jsonl(
        tmp_path / "rl.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Secret LavenderFox77"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Surviving SunnyHarbour88"}]},
        ],
    )
    import_sessions_jsonl(inst3, j3)
    ledger.remember(inst3, key="sec.fox", value="LavenderFox77", space="personal", confirmed=True)
    with hold_db_lock(inst3 / "sessions.sqlite3"):
        ledger.forget(inst3, "sec.fox", space="personal", purge_sessions="matching")
        ledger.forget(inst3, "sec.fox", space="personal", purge_sessions="matching")
    r3 = ledger.forget(inst3, "sec.fox", space="personal", purge_sessions="matching")
    assert r3["erasure_proof"]["pending_session_scrubs"] == 0 and search_sessions(inst3, "LavenderFox77") == []
    assert len(search_sessions(inst3, "SunnyHarbour88")) == 1


def test_p0_1_forgotten_title_never_leaks_when_short_survivor_is_substring(tmp_path: Path):
    """v1 Pass 13 P0-1: Forgotten title never leaks when short survivor is substring, before or after purge."""
    inst = make_vault(tmp_path, "p13_title")
    import_session(
        inst, tmp_path,
        [{"id": "a", "role": "user", "content": "The launch code is UmberOrchid"}, {"id": "b", "role": "user", "content": "launch code"}],
    )
    snap = tmp_path / "snap_title.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)
    ledger.remember(inst, key="ops.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "ops.code", space="personal")

    restore_sessions_db(inst, snap)
    _assert_title_hidden_all_paths(inst, "launch code", "UmberOrchid")

    _import_other(inst, tmp_path)
    hits_after = search_sessions(inst, "launch code")
    assert hits_after and "UmberOrchid" not in hits_after[0]["title"]
    assert_erased_bytes(inst, "UmberOrchid", files=("sessions.sqlite3",))


def test_p0_2_to_p0_5_legacy_sibling_legacy_alias_immediate_ledger_mirror_and_edited_import_hash(tmp_path: Path):
    """v1 Pass 13 P0-2, P0-3, P0-4, P0-5: Legacy sibling hash recovery, legacy alias fold, immediate ledger durability, edited-turn hash capture."""
    for legacy_kind in ("115e9d2", "c728d56"):
        inst2 = make_vault(tmp_path, f"p13_leg_sib_{legacy_kind}")
        import_session(inst2, tmp_path, [{"id": "a", "role": "user", "content": "Phrase ObsidianBay22"}, {"id": "b", "role": "user", "content": "Phrase ObsidianBay22"}])
        ledger.remember(inst2, key="bay.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst2, "bay.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst2, legacy_kind)
        _downgrade_legacy_sessions_sibling_kept(inst2)
        import_session(inst2, tmp_path, [{"id": "z", "role": "user", "content": "Phrase ObsidianBay22"}, {"id": "b", "role": "user", "content": "Phrase ObsidianBay22"}])
        assert sessions_query(inst2, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]

    inst3 = make_vault(tmp_path, "p13_leg_alias")
    import_session(inst3, tmp_path, [{"id": "a", "role": "user", "content": "Phrase GarnetCove33"}])
    ledger.remember(inst3, key="cove.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst3, tmp_path, [{"id": "b", "role": "user", "content": "Phrase GarnetCove33"}])
    ledger.forget(inst3, "cove.a", space="personal")
    lcon3 = store.connect_rw(inst3)
    try:
        row3 = lcon3.execute("SELECT id, space, target_id, content_sha256, reason_code, actor, forgotten_at FROM content_tombstones WHERE target_type = 'session'").fetchone()
        lcon3.execute("UPDATE content_tombstones SET target_id = ? WHERE id = ?", (str(row3["target_id"]).split("|", 1)[0], int(row3["id"])))
        lcon3.execute(
            "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at) VALUES (?, 'session', 'import:s1#key:b', ?, NULL, ?, ?, ?)",
            (row3["space"], row3["content_sha256"], row3["reason_code"], row3["actor"], row3["forgotten_at"]),
        )
        lcon3.commit()
    finally:
        lcon3.close()
    scon3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"))
    scon3.execute("DELETE FROM reconciled_tombstones")
    scon3.commit()
    scon3.close()
    import_session(inst3, tmp_path, [{"id": "b", "role": "user", "content": "Phrase GarnetCove33"}, {"id": "c", "role": "user", "content": "Phrase GarnetCove33"}])
    assert sessions_query(inst3, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]

    inst4 = make_vault(tmp_path, "p13_dur")
    import_session(inst4, tmp_path, [{"id": "a", "role": "user", "content": "Phrase TopazHarbor44"}])
    ledger.remember(inst4, key="harb.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst4, "harb.a", space="personal")
    import_session(inst4, tmp_path, [{"id": "z", "role": "user", "content": "Phrase TopazHarbor44"}, {"id": "c", "role": "user", "content": "Phrase TopazHarbor44"}])
    assert sessions_query(inst4, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]
    remove_sessions_archive(inst4)
    import_session(inst4, tmp_path, [{"id": "c", "role": "user", "content": "Phrase TopazHarbor44"}, {"id": "z", "role": "user", "content": "Phrase TopazHarbor44"}])
    assert sessions_query(inst4, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]

    inst5 = make_vault(tmp_path, "p13_ed")
    import_session(inst5, tmp_path, [{"id": "a", "role": "user", "content": "Draft CrimsonCliff55"}])
    ledger.remember(inst5, key="cliff.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst5, "cliff.a", space="personal")
    import_session(inst5, tmp_path, [{"id": "a", "role": "user", "content": "Draft CrimsonCliff55 plus extra secret details"}])
    j5_3 = write_jsonl(tmp_path / "p13_53.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Draft CrimsonCliff55 plus extra secret details"}]}])
    import_sessions_jsonl(inst5, j5_3)
    assert search_sessions(inst5, "CrimsonCliff55") == []
    remove_sessions_archive(inst5)
    import_sessions_jsonl(inst5, j5_3)
    assert search_sessions(inst5, "CrimsonCliff55") == []


def test_p0_2_pre_existing_05f77ca_reconciled_tombstones_backfill_on_unchanged_import(tmp_path: Path):
    """v1 Pass 14 P0-2: Existing 05f77ca reconciled_tombstones backfill to brain.sqlite3 on unchanged import."""
    inst = make_vault(tmp_path, "p14_05f77ca")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Phrase QuartzMeadow55"}])
    ledger.remember(inst, key="meadow.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "meadow.a", space="personal")
    j_zc = write_jsonl(
        tmp_path / "p14_zc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Phrase QuartzMeadow55"}, {"id": "c", "role": "user", "content": "Phrase QuartzMeadow55"}]}],
    )
    import_sessions_jsonl(inst, j_zc)
    assert sessions_query(inst, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]

    lcon = store.connect_rw(inst)
    try:
        row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
        lcon.execute("UPDATE content_tombstones SET target_id = ? WHERE id = ?", (str(row["target_id"]).split("|", 1)[0], int(row["id"])))
        lcon.commit()
    finally:
        lcon.close()
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE reconciled_tombstones SET ledger_synced = 0")
    scon.commit()
    scon.close()

    res_unch = import_sessions_jsonl(inst, j_zc)
    assert res_unch["sessions_unchanged"] == 1 and res_unch["ledger_sync_complete"] is True

    remove_sessions_archive(inst)
    import_session(inst, tmp_path, [{"id": "c", "role": "user", "content": "Phrase QuartzMeadow55"}, {"id": "z", "role": "user", "content": "Phrase QuartzMeadow55"}])
    assert sessions_query(inst, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]


def test_p0_3_legacy_sibling_recovery_restored_archive_ledger_only_and_edited_sibling(tmp_path: Path):
    """v1 Pass 14 P0-3: Legacy 115e9d2/a2c8931/c728d56 tombstones purge restored [z,b], block ledger-only [z], and ignore edited b:Y."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p14_leg3_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Phrase JuniperCove66"}, {"id": "b", "role": "user", "content": "Phrase JuniperCove66"}])
        ledger.remember(inst, key="cove.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "cove.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind)
        ledger_snap = tmp_path / f"ledger_snap_{legacy_kind}.sqlite3"
        shutil.copy2(inst / "brain.sqlite3", ledger_snap)

        s_init = make_vault(tmp_path, f"seed_{legacy_kind}")
        import_session(s_init, tmp_path, [{"id": "z", "role": "user", "content": "Phrase JuniperCove66"}, {"id": "b", "role": "user", "content": "Phrase JuniperCove66"}])
        restore_sessions_db(inst, s_init)
        _import_other(inst, tmp_path)
        rows_after = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
        assert len(rows_after) == 1
        if legacy_kind in ("a2c8931", "c728d56"):
            assert rows_after == [{"msg_key": "b"}]

        shutil.copy2(ledger_snap, inst / "brain.sqlite3")
        remove_sessions_archive(inst)
        j_z_only = write_jsonl(tmp_path / f"zonly3_{legacy_kind}.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Phrase JuniperCove66"}]}])
        import_sessions_jsonl(inst, j_z_only)
        assert search_sessions(inst, "JuniperCove66") == []

        shutil.copy2(ledger_snap, inst / "brain.sqlite3")
        s_zonly = make_vault(tmp_path, f"seed_zonly_{legacy_kind}")
        import_sessions_jsonl(s_zonly, j_z_only)
        restore_sessions_db(inst, s_zonly)
        assert search_sessions(inst, "JuniperCove66") == []
        _import_other(inst, tmp_path)
        assert search_sessions(inst, "JuniperCove66") == []

        shutil.copy2(ledger_snap, inst / "brain.sqlite3")
        remove_sessions_archive(inst)
        import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Unrelated Edited Sibling Text Y77"}, {"id": "u", "role": "user", "content": "Unrelated Edited Sibling Text Y77"}])
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY seq")["rows"] == [{"msg_key": "b"}, {"msg_key": "u"}]


def test_p0_4_custom_title_scrubbed_on_restore_across_all_read_paths_and_disk(tmp_path: Path):
    """v1 Pass 14 P0-4: Explicit custom title caught on restored archive across FTS, dense, get, recall, SQL, and disk."""
    inst = make_vault(tmp_path, "p14_custom_title")
    import_session(
        inst, tmp_path,
        [{"id": "a", "role": "user", "content": "The launch code is UmberOrchid"}, {"id": "b", "role": "user", "content": "launch code"}],
        title="Launch code: UmberOrchid",
    )
    snap = tmp_path / "snap_ct.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)
    ledger.remember(inst, key="ops.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst, "ops.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    restore_sessions_db(inst, snap)
    _assert_title_hidden_all_paths(inst, "launch code", "UmberOrchid")
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")

    _import_other(inst, tmp_path)
    assert "UmberOrchid" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
    assert_erased_bytes(inst, "UmberOrchid", files=("sessions.sqlite3",))


def test_pass15_edited_legacy_turn_never_resurrects_original_text(tmp_path: Path):
    """v1 Pass 15 Defect 1: Editing a forgotten legacy empty-hash turn (a:Y) must NOT let original X return under z."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p15_edit_leg_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Original secret CypressBay19"}, {"id": "b", "role": "user", "content": "Original secret CypressBay19"}])
        ledger.remember(inst, key="bay.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "bay.code", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind)

        remove_sessions_archive(inst)
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Edited secret AlderPeak29"}, {"id": "keep", "role": "user", "content": "Unrelated lunch note"}])
        assert search_sessions(inst, "AlderPeak29") == []

        import_session(inst, tmp_path, [{"id": "z", "role": "user", "content": "Original secret CypressBay19"}, {"id": "keep", "role": "user", "content": "Unrelated lunch note"}])
        assert search_sessions(inst, "CypressBay19") == []

        if legacy_kind in ("a2c8931", "c728d56"):
            import_session(inst, tmp_path, [{"id": "z", "role": "user", "content": "Original secret CypressBay19"}, {"id": "b", "role": "user", "content": "Original secret CypressBay19"}])
            assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]


def test_pass15_legacy_upgrade_preserves_multiple_surviving_siblings(tmp_path: Path):
    """v1 Pass 15 Defect 2: Upgrading a legacy vault with TWO surviving siblings [b, c] preserves BOTH."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p15_multi_sib_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": k, "role": "user", "content": "Shared phrase MapleHarbor39"} for k in ("a", "b", "c")])
        ledger.remember(inst, key="harbor.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "harbor.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind, explicit_sib_key="b" if legacy_kind == "a2c8931" else None)
        _downgrade_legacy_sessions_sibling_kept(inst)

        _import_other(inst, tmp_path)
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"] == [{"msg_key": "b"}, {"msg_key": "c"}]
        import_session(inst, tmp_path, [{"id": k, "role": "user", "content": "Shared phrase MapleHarbor39"} for k in ("z", "b", "c")])
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"] == [{"msg_key": "b"}, {"msg_key": "c"}]


def test_pass15_restored_custom_title_caught_when_linked_turn_missing(tmp_path: Path):
    """v1 Pass 15 Defect 3: Restoring custom title when linked turn is absent MUST NOT leak it."""
    for with_lock_retry in (False, True):
        inst = make_vault(tmp_path, f"p15_ct_missing_{int(with_lock_retry)}")
        import_session(
            inst, tmp_path,
            [{"id": "a", "role": "user", "content": "The launch code is UmberOrchid"}, {"id": "b", "role": "user", "content": "launch code"}],
            title="Launch code: UmberOrchid",
        )
        ledger.remember(inst, key="ops.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        if with_lock_retry:
            with hold_db_lock(inst / "sessions.sqlite3"):
                assert ledger.forget(inst, "ops.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is False
            assert ledger.forget(inst, "ops.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        else:
            assert ledger.forget(inst, "ops.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        seed = make_vault(tmp_path, f"seed_partial_{int(with_lock_retry)}")
        import_session(seed, tmp_path, [{"id": "b", "role": "user", "content": "launch code"}], title="Launch code: UmberOrchid")
        restore_sessions_db(inst, seed)

        _assert_title_hidden_all_paths(inst, "launch code", "UmberOrchid")
        with pytest.raises(RuntimeError):
            sessions_query(inst, "SELECT title FROM sessions")

        _import_other(inst, tmp_path)
        assert "UmberOrchid" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
        assert_erased_bytes(inst, "UmberOrchid", files=("sessions.sqlite3",))


def test_p0_1_legacy_pre_upgrade_reimport_of_z_is_not_protected_as_sibling(tmp_path: Path):
    """v1 Pass 16 P0-1: Legacy pre-upgrade import of [z] after forgetting a from [a,b] must NOT protect z."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p16_preupg_z_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Legacy secret SilverBrook41"}, {"id": "b", "role": "user", "content": "Legacy secret SilverBrook41"}])
        ledger.remember(inst, key="brook.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "brook.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind)

        seed_z = make_vault(tmp_path, f"seed_z_{legacy_kind}")
        j_z = write_jsonl(tmp_path / f"z_{legacy_kind}.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Legacy secret SilverBrook41"}]}])
        import_sessions_jsonl(seed_z, j_z)
        restore_sessions_db(inst, seed_z)
        _downgrade_legacy_sessions_sibling_kept(inst, replace_row=True)

        _import_other(inst, tmp_path, started_at="2026-09-03T10:00:00Z")
        assert search_sessions(inst, "SilverBrook41") == []
        remove_sessions_archive(inst)
        import_sessions_jsonl(inst, j_z)
        assert search_sessions(inst, "SilverBrook41") == []


def test_p0_2_message_id_scrubbed_title_is_not_reserved(tmp_path: Path):
    """v1 Pass 16 P0-2: Explicit id='__scrubbed_title__' is promoted and forgotten cleanly."""
    inst = make_vault(tmp_path, "p16_reserved_id")
    import_session(inst, tmp_path, [{"id": "__scrubbed_title__", "role": "user", "content": "Private token CedarFlint52"}, {"id": "keep", "role": "user", "content": "Normal grocery list"}])
    ledger.remember(inst, key="flint.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst, "flint.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "CedarFlint52") == [] and len(search_sessions(inst, "grocery")) == 1
    assert_erased_bytes(inst, "CedarFlint52", files=("sessions.sqlite3",))


def test_p0_3_accented_custom_title_scrubbed_and_hidden(tmp_path: Path):
    """v1 Pass 16 P0-3: Accented custom title 'Launch code: CaféNoir' scrubbed via accent-folded parity."""
    inst = make_vault(tmp_path, "p16_cafe_title")
    import_session(
        inst, tmp_path,
        [{"id": "a", "role": "user", "content": "The launch code is CaféNoir"}, {"id": "b", "role": "user", "content": "launch code"}],
        title="Launch code: CaféNoir",
    )
    snap = tmp_path / "snap_cafe.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)
    ledger.remember(inst, key="ops.cafe", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst, "ops.cafe", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert "CaféNoir" not in json.dumps(search_sessions(inst, "launch code"))
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    assert "CaféNoir".encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    restore_sessions_db(inst, snap)
    _assert_title_hidden_all_paths(inst, "launch code", "CaféNoir", require_hits=False)
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")


def test_p1_1_post_forget_archive_paired_with_pre_forget_ledger_recreates_tombstone(tmp_path: Path):
    """v1 Pass 16 P1-1: Post-forget 05f77ca archive paired with pre-forget ledger recreates content_tombstones."""
    inst = make_vault(tmp_path, "p16_pre_ledger")
    j_a = write_jsonl(tmp_path / "p16_a.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Phrase OpalStream71"}]}])
    import_sessions_jsonl(inst, j_a)
    ledger.remember(inst, key="stream.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_forget_ledger = tmp_path / "pre_forget_brain.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_forget_ledger)

    ledger.forget(inst, "stream.a", space="personal")
    j_zc = write_jsonl(
        tmp_path / "p16_zc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Phrase OpalStream71"}, {"id": "c", "role": "user", "content": "Phrase OpalStream71"}]}],
    )
    import_sessions_jsonl(inst, j_zc)

    _replace_brain_db(inst, pre_forget_ledger)
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE reconciled_tombstones SET ledger_synced = 0")
    scon.commit()
    scon.close()
    assert import_sessions_jsonl(inst, j_zc)["ledger_sync_complete"] is True

    remove_sessions_archive(inst)
    import_sessions_jsonl(inst, j_a)
    assert search_sessions(inst, "OpalStream71") == []
    import_session(inst, tmp_path, [{"id": "c", "role": "user", "content": "Phrase OpalStream71"}, {"id": "z", "role": "user", "content": "Phrase OpalStream71"}])
    assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}]


def test_p0_1_legacy_pre_upgrade_reimport_zb_with_custom_title_purges_z(tmp_path: Path):
    """v1 Pass 17 P0-1: Legacy pre-upgrade import of [z,b] with custom title purges z on upgrade and ledger-only replay."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p17_zb_ct_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Legacy secret VelvetBay91"}, {"id": "b", "role": "user", "content": "Legacy secret VelvetBay91"}])
        ledger.remember(inst, key="bay.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "bay.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind)

        seed = make_vault(tmp_path, f"seed_zb_{legacy_kind}")
        j_zb_ct = write_jsonl(
            tmp_path / f"zb_ct_{legacy_kind}.jsonl",
            [{"session_id": "s1", "title": "Custom PreUpgrade Title", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Legacy secret VelvetBay91"}, {"id": "b", "role": "user", "content": "Legacy secret VelvetBay91"}]}],
        )
        import_sessions_jsonl(seed, j_zb_ct)
        restore_sessions_db(inst, seed)
        _downgrade_legacy_sessions_sibling_kept(inst, replace_row=True, title="Legacy secret VelvetBay91")

        _import_other(inst, tmp_path, started_at="2026-09-03T10:00:00Z")
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]
        remove_sessions_archive(inst)
        import_sessions_jsonl(inst, j_zb_ct)
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]


def test_p0_3_custom_title_token_not_masked_by_superstring_survivor(tmp_path: Path):
    """v1 Pass 17 P0-3: Retaining 'launch code CafeNoirBeta' must NOT mask scrubbing custom title 'Launch code: CaféNoir'."""
    inst = make_vault(tmp_path, "p17_superstr")
    import_session(
        inst, tmp_path,
        [{"id": "a", "role": "user", "content": "The launch code is CaféNoir"}, {"id": "b", "role": "user", "content": "launch code CafeNoirBeta"}],
        title="Launch code: CaféNoir",
    )
    snap = tmp_path / "snap_superstr.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)
    ledger.remember(inst, key="ops.cafe", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst, "ops.cafe", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    assert "CaféNoir".encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    restore_sessions_db(inst, snap)
    assert "CaféNoir" not in json.dumps(search_sessions(inst, "CafeNoirBeta"))
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")


def test_p1_1_05f77ca_renamed_forget_paired_with_pre_forget_ledger_preserves_sibling(tmp_path: Path):
    """v1 Pass 17 P1-1: 05f77ca renamed post-forget archive paired with pre-forget ledger merges into ONE tombstone and keeps b."""
    inst = make_vault(tmp_path, "p17_05f_ren")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Shared text TopazLedge93"}, {"id": "b", "role": "user", "content": "Shared text TopazLedge93"}])
    ledger.remember(inst, key="ledge.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_ledger = tmp_path / "pre_ledger_ren.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_ledger)

    import_session(inst, tmp_path, [{"id": "z", "role": "user", "content": "Shared text TopazLedge93"}, {"id": "b", "role": "user", "content": "Shared text TopazLedge93"}])
    ledger.forget(inst, "ledge.a", space="personal")
    assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]

    _replace_brain_db(inst, pre_ledger)
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE reconciled_tombstones SET hashes_json = '[]', ledger_synced = 0")
    scon.commit()
    scon.close()

    assert _import_other(inst, tmp_path)["ledger_sync_complete"] is True
    assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]
    lcon = store.connect_ro(inst)
    try:
        assert int(lcon.execute("SELECT count(*) FROM content_tombstones WHERE target_type = 'session'").fetchone()[0]) == 1
    finally:
        lcon.close()


def test_p1_2_upgrade_a4a99ba_title_only_tombstone_preserves_literal_scrubbed_title_message(tmp_path: Path):
    """v1 Pass 17 P1-2: Legacy a4a99ba #key:__scrubbed_title__|th: migrates to #title|th: keeping real __scrubbed_title__ message."""
    inst = make_vault(tmp_path, "p17_a4a_title_mig")
    import_session(inst, tmp_path, [{"id": "__scrubbed_title__", "role": "user", "content": "Legitimate message AmberQuay94"}], title="Ordinary title")

    lcon = store.connect_rw(inst)
    try:
        lcon.execute(
            "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at) "
            "VALUES ('personal', 'session', 'import:s1#key:__scrubbed_title__|th:0123456789abcdef01234567', '', NULL, 'user_forget', 'alex', '2026-09-02T00:00:00Z')"
        )
        lcon.commit()
    finally:
        lcon.close()
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute(
        "INSERT OR REPLACE INTO reconciled_tombstones (session_fk, tomb_key, alias_h16s_json, sib_h8s_json, hashes_json, title_hashes_json, ledger_synced, updated_at) "
        "VALUES ('import:s1', '__scrubbed_title__', '[]', '[]', '[]', '[\"0123456789abcdef01234567\"]', 1, '2026-09-02T00:00:00Z')"
    )
    scon.commit()
    scon.close()

    _import_other(inst, tmp_path)
    assert len(search_sessions(inst, "AmberQuay94")) == 1
    lcon_r = store.connect_ro(inst)
    try:
        assert [str(r[0]) for r in lcon_r.execute("SELECT target_id FROM content_tombstones WHERE target_type = 'session'").fetchall()] == [
            "import:s1#title|th:0123456789abcdef01234567"
        ]
    finally:
        lcon_r.close()


def test_p1_3_title_only_forget_persisted_in_reconciled_tombstones_survives_pre_forget_ledger(tmp_path: Path):
    """v1 Pass 17 P1-3: Title-only forget paired with pre-forget ledger backfills #title|th: on sync."""
    inst = make_vault(tmp_path, "p17_title_only_pre")
    j = write_jsonl(tmp_path / "to_pre.jsonl", [{"session_id": "s1", "title": "Project QuartzVesper95", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b", "role": "user", "content": "Weekly planning checklist"}]}])
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="proj.codename", value="QuartzVesper95", space="personal", confirmed=True)
    pre_ledger = tmp_path / "pre_ledger_to.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_ledger)

    assert ledger.forget(inst, "proj.codename", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    _replace_brain_db(inst, pre_ledger)
    assert sync_sessions(inst, roots=harness_roots(tmp_path), force=True)["ledger_sync_complete"] is True

    remove_sessions_archive(inst)
    import_sessions_jsonl(inst, j)
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True and "QuartzVesper95" not in gs["item"]["title"]


def test_p0_1_legacy_tail_forget_after_append_preserves_both_surviving_siblings(tmp_path: Path):
    """v1 Pass 18 P0-1: Legacy tail forget of a from [b,c,a] preserves BOTH b and c after upgrade."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p18_tail_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Shared note CoralCrest11"}, {"id": "a", "role": "user", "content": "Shared note CoralCrest11"}])
        ledger.remember(inst, key="crest.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#2")
        import_session(inst, tmp_path, [{"id": k, "role": "user", "content": "Shared note CoralCrest11"} for k in ("b", "c", "a")])
        ledger.forget(inst, "crest.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind, explicit_sib_key="b" if legacy_kind != "115e9d2" else None)
        _downgrade_legacy_sessions_sibling_kept(inst)

        _import_other(inst, tmp_path)
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"] == [{"msg_key": "b"}, {"msg_key": "c"}]


def test_p0_2_115e9d2_reimport_single_z_with_custom_title_purges_z(tmp_path: Path):
    """v1 Pass 18 P0-2: On 115e9d2, importing [z] with custom title after forgetting a from [a,b] purges z."""
    inst = make_vault(tmp_path, "p18_z_ct_115")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Legacy secret OnyxBight22"}, {"id": "b", "role": "user", "content": "Legacy secret OnyxBight22"}])
    ledger.remember(inst, key="bight.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "bight.a", space="personal")
    _downgrade_legacy_ledger_empty_hash(inst, "115e9d2")

    seed = make_vault(tmp_path, "seed_z_ct")
    j_z_ct = write_jsonl(tmp_path / "z_ct_115.jsonl", [{"session_id": "s1", "title": "Custom PreUpgrade Title", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Legacy secret OnyxBight22"}]}])
    import_sessions_jsonl(seed, j_z_ct)
    restore_sessions_db(inst, seed)
    _downgrade_legacy_sessions_sibling_kept(inst, replace_row=True, title="Legacy secret OnyxBight22")

    _import_other(inst, tmp_path, started_at="2026-09-03T10:00:00Z")
    assert search_sessions(inst, "OnyxBight22") == []
    remove_sessions_archive(inst)
    import_sessions_jsonl(inst, j_z_ct)
    assert search_sessions(inst, "OnyxBight22") == []


def test_p0_3_unicode_boundary_and_short_name_custom_titles(tmp_path: Path):
    """v1 Pass 18 P0-3: Unicode boundary 'CafeNoirβ' never backs 'Launch code: CaféNoir'; 3-char 'Contact name: Amy' scrubbed."""
    inst1 = make_vault(tmp_path, "p18_beta")
    import_session(
        inst1, tmp_path,
        [{"id": "a", "role": "user", "content": "The launch code is CaféNoir"}, {"id": "b", "role": "user", "content": "Launch code: CafeNoirβ"}],
        title="Launch code: CaféNoir",
    )
    snap1 = tmp_path / "snap_beta.sqlite3"
    shutil.copy2(inst1 / "sessions.sqlite3", snap1)
    ledger.remember(inst1, key="ops.cafe", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst1, "ops.cafe", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert "CaféNoir" not in json.dumps(get_session(inst1, "import:s1"))
    assert "CaféNoir".encode("utf-8") not in (inst1 / "sessions.sqlite3").read_bytes()

    restore_sessions_db(inst1, snap1)
    assert "CaféNoir" not in json.dumps(search_sessions(inst1, "CafeNoirβ"))
    assert "CaféNoir" not in json.dumps(search.recall(inst1, "CafeNoirβ", mode="explicit_recall"))
    with pytest.raises(RuntimeError):
        sessions_query(inst1, "SELECT title FROM sessions")

    inst2 = make_vault(tmp_path, "p18_amy")
    import_session(
        inst2, tmp_path,
        [{"id": "a", "role": "user", "content": "Primary contact is Amy"}, {"id": "b", "role": "user", "content": "Contact name list"}],
        title="Contact name: Amy",
    )
    ledger.remember(inst2, key="ops.contact", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst2, "ops.contact", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert "Amy" not in json.dumps(get_session(inst2, "import:s1"))
    assert b"Amy" not in (inst2 / "sessions.sqlite3").read_bytes()


def test_p0_4_fresh_vault_and_legacy_keyless_pre_forget_ledger_hmac_parity(tmp_path: Path):
    """v1 Pass 18 P0-4: Fresh vaults initialize vault_hmac_key at init_instance; archive mirror restores missing pre-key ledgers."""
    inst = make_vault(tmp_path, "p18_fresh_hmac")
    import_session(
        inst, tmp_path,
        [{"id": "a", "role": "user", "content": "Draft note OpalCairn99"}, {"id": "b", "role": "user", "content": "Weekly planning checklist"}],
        title="Project QuartzVesper99",
    )
    orig_archive = tmp_path / "orig_arch.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", orig_archive)
    ledger.remember(inst, key="proj.codename", value="QuartzVesper99", space="personal", confirmed=True)
    ledger.remember(inst, key="proj.note", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_ledger = tmp_path / "pre_ledger_fresh.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_ledger)

    ledger.forget(inst, "proj.codename", space="personal", purge_sessions="matching")
    ledger.forget(inst, "proj.note", space="personal")

    c_strip = sqlite3.connect(str(pre_ledger))
    c_strip.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
    c_strip.commit()
    c_strip.close()
    _replace_brain_db(inst, pre_ledger)
    assert sync_sessions(inst, roots=harness_roots(tmp_path), force=True)["ledger_sync_complete"] is True

    restore_sessions_db(inst, orig_archive)
    assert "QuartzVesper99" not in json.dumps(get_session(inst, "import:s1"))
    assert search_sessions(inst, "OpalCairn99") == []
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")

    remove_sessions_archive(inst)
    import_session(
        inst, tmp_path,
        [{"id": "z", "role": "user", "content": "Draft note OpalCairn99"}, {"id": "b", "role": "user", "content": "Weekly planning checklist"}],
        title="Project QuartzVesper99",
    )
    assert search_sessions(inst, "OpalCairn99") == [] and "QuartzVesper99" not in json.dumps(get_session(inst, "import:s1"))


def test_p1_1_interrupted_a4a99ba_title_migration_clean_in_single_sync(tmp_path: Path):
    """v1 Pass 18 P1-1: Interrupted a4a99ba title-only forget migrates cleanly to a SINGLE #title|th: row on first sync."""
    inst = make_vault(tmp_path, "p18_a4a_int")
    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Regular notes"}], title="Ordinary title")

    lcon = store.connect_rw(inst)
    try:
        lcon.execute(
            "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at) "
            "VALUES ('personal', 'session', 'import:s1#key:__scrubbed_title__|th:fedcba9876543210fedcba98', '', NULL, 'user_forget', 'alex', '2026-09-02T00:00:00Z')"
        )
        lcon.commit()
    finally:
        lcon.close()
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute(
        "INSERT OR REPLACE INTO reconciled_tombstones (session_fk, tomb_key, alias_h16s_json, sib_h8s_json, hashes_json, title_hashes_json, ledger_synced, updated_at) "
        "VALUES ('import:s1', '__scrubbed_title__', '[]', '[]', '[]', '[\"fedcba9876543210fedcba98\"]', 0, '2026-09-02T00:00:00Z')"
    )
    scon.commit()
    scon.close()

    assert sync_sessions(inst, roots=harness_roots(tmp_path), force=True)["ledger_sync_complete"] is True
    lcon_r = store.connect_ro(inst)
    try:
        assert [str(r[0]) for r in lcon_r.execute("SELECT target_id FROM content_tombstones WHERE target_type = 'session'").fetchall()] == [
            "import:s1#title|th:fedcba9876543210fedcba98"
        ]
    finally:
        lcon_r.close()


def test_p0_1_unrelated_session_update_never_protects_reimported_legacy_z(tmp_path: Path):
    """v1 Pass 19 P0-1: Updating unrelated s2 before upgrade never protects reimported legacy z."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p19_unrel_upd_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Legacy secret IndigoFjord19"}, {"id": "b", "role": "user", "content": "Legacy secret IndigoFjord19"}])
        ledger.remember(inst, key="fjord.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "fjord.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind)

        seed = make_vault(tmp_path, f"seed_s2_{legacy_kind}")
        j_zb_ct = write_jsonl(
            tmp_path / f"zb_ct_{legacy_kind}.jsonl",
            [{"session_id": "s1", "title": "Custom PreUpgrade Title", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Legacy secret IndigoFjord19"}, {"id": "b", "role": "user", "content": "Legacy secret IndigoFjord19"}]}],
        )
        import_sessions_jsonl(seed, j_zb_ct)
        import_session(seed, tmp_path, [{"id": "o1", "role": "user", "content": "Unrelated v1"}], session_id="s2", started_at="2026-09-02T10:00:00Z")
        import_session(seed, tmp_path, [{"id": "o1", "role": "user", "content": "Unrelated v2"}], session_id="s2", started_at="2026-09-02T10:00:00Z")

        restore_sessions_db(inst, seed)
        _downgrade_legacy_sessions_sibling_kept(inst, replace_row=True, title="Legacy secret IndigoFjord19", drop_hmac=True)
        _import_other(inst, tmp_path, sid="s3", started_at="2026-09-03T10:00:00Z", msg_id="p1", content="Trigger upgrade")
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]
        remove_sessions_archive(inst)
        import_sessions_jsonl(inst, j_zb_ct)
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]


def test_p0_2_legacy_edited_promoted_sibling_preserves_new_sibling_c(tmp_path: Path):
    """v1 Pass 19 P0-2: On a2c8931/c728d56, editing promoted sibling b preserves new sibling c."""
    for legacy_kind in ("a2c8931", "c728d56"):
        inst = make_vault(tmp_path, f"p19_edit_b_{legacy_kind}")
        import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Shared text TopazCove29"}, {"id": "a", "role": "user", "content": "Shared text TopazCove29"}])
        ledger.remember(inst, key="cove.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#2")
        import_session(inst, tmp_path, [
            {"id": "b", "role": "user", "content": "Edited sibling note AmberLeaf29"},
            {"id": "c", "role": "user", "content": "Shared text TopazCove29"},
            {"id": "a", "role": "user", "content": "Shared text TopazCove29"},
        ])
        ledger.forget(inst, "cove.a", space="personal")
        _downgrade_legacy_ledger_empty_hash(inst, legacy_kind, explicit_sib_key="b")
        _downgrade_legacy_sessions_sibling_kept(inst)

        _import_other(inst, tmp_path)
        assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"] == [{"msg_key": "b"}, {"msg_key": "c"}]


def test_p0_3_and_p0_4_keyless_setup_rerun_and_key_mismatch_fail_closed(tmp_path: Path):
    """v1 Pass 19 P0-3, P0-4: Keyless archive+ledger fails closed on setup rerun; pre-key ledger adopts archive key; mismatch fails closed."""
    inst3 = make_vault(tmp_path, "p19_legacy_keyless")
    import_session(inst3, tmp_path, [{"id": "b", "role": "user", "content": "Weekly checklist"}], title="Project QuartzKeyless39")
    ledger.remember(inst3, key="proj.k", value="QuartzKeyless39", space="personal", confirmed=True)
    pre_ledger3 = tmp_path / "pre_ledger3.sqlite3"
    shutil.copy2(inst3 / "brain.sqlite3", pre_ledger3)
    ledger.forget(inst3, "proj.k", space="personal", purge_sessions="matching")

    for dbp in (pre_ledger3, inst3 / "sessions.sqlite3"):
        c = sqlite3.connect(str(dbp))
        c.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
        c.commit()
        c.close()
    _replace_brain_db(inst3, pre_ledger3)

    store.init_instance(inst3, name="p19_legacy_keyless", scope="personal", record_sessions=True, exist_ok=True)
    lcon3 = store.connect_ro(inst3)
    try:
        assert store.read_vault_hmac_key(lcon3) is None
    finally:
        lcon3.close()
    with pytest.raises(store.StoreError):
        sync_sessions(inst3, roots=harness_roots(tmp_path), force=True)
    with pytest.raises(store.StoreError):
        search_sessions(inst3, "checklist")
    with pytest.raises(store.StoreError):
        sessions_query(inst3, "SELECT id FROM sessions")

    inst4 = make_vault(tmp_path, "p19_adopt_key")
    import_session(inst4, tmp_path, [{"id": "a", "role": "user", "content": "Secret phrase CobaltPass49"}, {"id": "b", "role": "user", "content": "Unrelated dinner plan"}])
    ledger.remember(inst4, key="pass.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_ledger4 = tmp_path / "pre_ledger4.sqlite3"
    shutil.copy2(inst4 / "brain.sqlite3", pre_ledger4)
    ledger.forget(inst4, "pass.a", space="personal")

    c4 = sqlite3.connect(str(pre_ledger4))
    c4.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
    c4.commit()
    c4.close()
    _replace_brain_db(inst4, pre_ledger4)

    store.init_instance(inst4, name="p19_adopt_key", scope="personal", record_sessions=True, exist_ok=True)
    j4_zb = write_jsonl(
        tmp_path / "p19_j4_zb.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Secret phrase CobaltPass49"}, {"id": "b", "role": "user", "content": "Unrelated dinner plan"}]}],
    )
    assert import_sessions_jsonl(inst4, j4_zb)["ledger_sync_complete"] is True
    assert search_sessions(inst4, "CobaltPass49") == []
    assert sessions_query(inst4, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]

    c_mis = sqlite3.connect(str(inst4 / "brain.sqlite3"))
    c_mis.execute("UPDATE maintenance_state SET value = ? WHERE key = 'vault_hmac_key'", ("00" * 32,))
    c_mis.commit()
    c_mis.close()
    for fn in (
        lambda: import_sessions_jsonl(inst4, j4_zb),
        lambda: search_sessions(inst4, "CobaltPass49"),
        lambda: get_session(inst4, "import:s1"),
        lambda: sessions_query(inst4, "SELECT content FROM messages"),
    ):
        with pytest.raises(store.StoreError):
            fn()


def test_p1_1_short_names_may_and_will_scrubbed_from_custom_titles(tmp_path: Path):
    """v1 Pass 19 P1-1: Short names 'May' and 'Will' (overlapping modal verbs) scrub cleanly from custom titles."""
    for person in ("May", "Will"):
        inst = make_vault(tmp_path, f"p19_name_{person.lower()}")
        import_session(
            inst, tmp_path,
            [{"id": "a", "role": "user", "content": f"Primary contact is {person}"}, {"id": "b", "role": "user", "content": "Contact name list"}],
            title=f"Contact name: {person}",
        )
        ledger.remember(inst, key="ops.contact", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        assert ledger.forget(inst, "ops.contact", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        assert person not in json.dumps(get_session(inst, "import:s1"))
        assert person.encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()
