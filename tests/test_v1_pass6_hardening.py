"""Pass 6 hardening regression tests covering every P0, P1, and P2 finding from Chad's Pass 6 audit."""
from __future__ import annotations

import json
import os
import sqlite3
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


def test_p0_1_turn_identity_edits_dup_removal_and_identical_explicit_id(tmp_path: Path):
    """Edited unique ID, removed competing duplicate ID, and appended identical explicit-ID 'yes' all behave cleanly."""
    # 1. Edited unique explicit ID (JSONL + Claude)
    inst = tmp_path / "edit_j"
    store.init_instance(inst, name="edit_j", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "e1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "dup", "role": "user", "content": "LemonTreeCottage"}]}],
    )
    import_sessions_jsonl(inst, jl1)
    ledger.remember(inst, key="home.name", value="Primary house", space="personal", confirmed=True, source_location="import:s1#1")
    jl2 = _write_jsonl(
        tmp_path / "e2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "dup", "role": "user", "content": "LemonTreeCottage with veranda"}]}],
    )
    import_sessions_jsonl(inst, jl2)
    f1 = ledger.forget(inst, "home.name", space="personal")
    assert f1["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "LemonTreeCottage") == []

    # 1b. Claude edited unique explicit ID
    inst_c = tmp_path / "edit_c"
    store.init_instance(inst_c, name="edit_c", scope="personal", record_sessions=True)
    base = tmp_path / "cl"
    proj = base / "claude" / "-tmp-p"
    proj.mkdir(parents=True)
    cf = proj / "c1.jsonl"
    cf.write_text(_claude_line("user", "LemonTreeCottage", "dup", "2026-09-01T10:00:00Z", "c1") + "\n", encoding="utf-8")
    sync_sessions(inst_c, roots=_claude_roots(base), force=True)
    ledger.remember(inst_c, key="home.name", value="Primary house", space="personal", confirmed=True, source_location="claude:c1#1")
    cf.write_text(_claude_line("user", "LemonTreeCottage with veranda", "dup", "2026-09-01T10:00:00Z", "c1") + "\n", encoding="utf-8")
    sync_sessions(inst_c, roots=_claude_roots(base), force=True)
    f_c = ledger.forget(inst_c, "home.name", space="personal")
    assert f_c["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst_c, "LemonTreeCottage") == []

    # 2. Removing competing duplicate ID (dup~h12 -> dup) still scrubs original turn
    inst2 = tmp_path / "rem_dup"
    store.init_instance(inst2, name="rem_dup", scope="personal", record_sessions=True)
    jl_d2 = _write_jsonl(
        tmp_path / "rd1.jsonl",
        [
            {
                "session_id": "s2",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": "LemonTreeCottage"},
                    {"id": "dup", "role": "user", "content": "Competing note"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jl_d2)
    ledger.remember(inst2, key="home.name", value="Primary house", space="personal", confirmed=True, source_location="import:s2#1")
    jl_d1 = _write_jsonl(
        tmp_path / "rd2.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "dup", "role": "user", "content": "LemonTreeCottage"}]}],
    )
    import_sessions_jsonl(inst2, jl_d1)
    f2 = ledger.forget(inst2, "home.name", space="personal")
    assert f2["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst2, "LemonTreeCottage") == []

    # 3. Appending identical explicit-ID 'yes' deletes ONLY the promoted first turn (not both!)
    inst3 = tmp_path / "dup_yes_id"
    store.init_instance(inst3, name="dup_yes_id", scope="personal", record_sessions=True)
    jl_y1 = _write_jsonl(
        tmp_path / "y1.jsonl",
        [{"session_id": "sy", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "dup", "role": "user", "content": "yes"}]}],
    )
    import_sessions_jsonl(inst3, jl_y1)
    ledger.remember(inst3, key="ans.one", value="yes", space="personal", confirmed=True, source_location="import:sy#1")
    jl_y2 = _write_jsonl(
        tmp_path / "y2.jsonl",
        [
            {
                "session_id": "sy",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": "yes"},
                    {"id": "dup", "role": "user", "content": "yes"},
                    {"id": "keep", "role": "user", "content": "keep note"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst3, jl_y2)
    f3 = ledger.forget(inst3, "ans.one", space="personal")
    assert f3["erasure_proof"]["turns_scrubbed"] == 1
    gs = get_session(inst3, "import:sy")
    assert len(gs["item"]["messages"]) == 2
    assert [m["content"] for m in gs["item"]["messages"]] == ["yes", "keep note"]


def test_p0_2_and_p0_3_same_session_turn_preserved_and_pending_linked_never_becomes_global(tmp_path: Path):
    """Linked forget preserves unrelated turn in SAME session; drained pending linked scrub never creates vault-wide phrase tombstone."""
    # P0-2: Same session unrelated turn mentioning 'Milton' survives search & next import!
    inst = tmp_path / "milton"
    store.init_instance(inst, name="milton", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "m.jsonl",
        [
            {
                "session_id": "mix",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "Office is in Milton"},
                    {"id": "m2", "role": "user", "content": "Milton bakery makes sourdough"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="office.suburb", value="Milton", space="personal", confirmed=True, source_location="import:mix#1")
    fgt = ledger.forget(inst, "office.suburb", space="personal", purge_sessions="linked")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1
    assert any("import:mix#2" in m for m in fgt["erasure_proof"]["unlinked_session_matches"])
    assert len(search_sessions(inst, "sourdough")) == 1
    # Unrelated import MUST NOT delete turn #2!
    jl_u = _write_jsonl(tmp_path / "u.jsonl", [{"session_id": "u", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Hike"}]}])
    import_sessions_jsonl(inst, jl_u)
    assert len(search_sessions(inst, "sourdough")) == 1
    assert len(search_sessions(inst, "Milton")) == 1

    # P0-3: Locked linked West End -> unlock -> matching forget of unrelated Sunflower -> bakery West End survives import!
    inst2 = tmp_path / "pend_we"
    store.init_instance(inst2, name="pend_we", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "we.jsonl",
        [
            {"session_id": "off", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Office in West End"}]},
            {"session_id": "bak", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Bakery in West End"}]},
            {"session_id": "sun", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "s1", "role": "user", "content": "Growing Sunflower seeds"}]},
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="office.area", value="West End", space="personal", confirmed=True, source_location="import:off#1")
    ledger.remember(inst2, key="garden.flower", value="Sunflower", space="personal", confirmed=True)
    lk = sqlite3.connect(str(inst2 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst2, "office.area", space="personal", purge_sessions="linked")
    finally:
        lk.rollback()
        lk.close()
    f_sun = ledger.forget(inst2, "garden.flower", space="personal", purge_sessions="matching")
    assert f_sun["erasure_proof"]["pending_session_scrubs"] == 0
    assert search_sessions(inst2, "Sunflower") == []
    import_sessions_jsonl(inst2, jl_u)
    hits_bak = search_sessions(inst2, "West End")
    assert [h["session_id"] for h in hits_bak] == ["import:bak"]


def test_p0_4_and_p1_8_per_target_batch_hints_combined_selectors_and_locked_retry_hints(tmp_path: Path):
    """Per-target hints never cross-erase sibling facts, combined target+topic selectors don't OR-match, and locked retries preserve hints."""
    # P0-4: Topic-forget garden.left + garden.right -> repeat matching for garden.left alone preserves garden.right's chat!
    inst = tmp_path / "batch_h"
    store.init_instance(inst, name="batch_h", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "g.jsonl",
        [
            {"session_id": "c_left", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Left tag AmberKite77"}]},
            {"session_id": "c_right", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Right tag CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="garden.left", value="AmberKite77", space="personal", confirmed=True)
    ledger.remember(inst, key="garden.right", value="CoralWren99", space="personal", confirmed=True)
    r_top = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    assert any("import:c_left" in m for m in r_top["erasure_proof"]["unlinked_session_matches"])
    assert any("import:c_right" in m for m in r_top["erasure_proof"]["unlinked_session_matches"])

    # Combined mismatched selector MUST NOT consume either hint!
    r_bad = ledger.forget_scoped(inst, target_id="garden.left", topic="unrelated", space="personal", purge_sessions="matching")
    assert r_bad["status"] == "no_match"
    assert len(search_sessions(inst, "AmberKite77")) == 1
    assert len(search_sessions(inst, "CoralWren99")) == 1

    # Repeating matching for garden.left alone erases ONLY AmberKite77!
    r_left = ledger.forget(inst, "garden.left", space="personal", purge_sessions="matching")
    assert r_left["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "AmberKite77") == []
    assert len(search_sessions(inst, "CoralWren99")) == 1

    # P1-8: Lock linked deletion -> unlock -> retry through forget_scoped -> subsequent matching erases reported unlinked AmberKite77!
    inst2 = tmp_path / "retry_h"
    store.init_instance(inst2, name="retry_h", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "rh.jsonl",
        [
            {"session_id": "linked_s", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "l1", "role": "user", "content": "Promoted AmberKite77"}]},
            {"session_id": "unlinked_s", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "u1", "role": "user", "content": "Unlinked copy AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="tag.kite", value="AmberKite77", space="personal", confirmed=True, source_location="import:linked_s#1")
    lk = sqlite3.connect(str(inst2 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst2, "tag.kite", space="personal", purge_sessions="linked")
    finally:
        lk.rollback()
        lk.close()
    r_ret = ledger.forget_scoped(inst2, space="personal", target_id="tag.kite", purge_sessions="linked")
    assert any("import:unlinked_s" in m for m in r_ret["erasure_proof"]["unlinked_session_matches"])
    r_m = ledger.forget_scoped(inst2, space="personal", target_id="tag.kite", purge_sessions="matching")
    assert r_m["erasure_proof"]["turns_scrubbed"] == 1
    assert r_m["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "AmberKite77") == []


def test_p0_5_p0_6_p0_7_multiword_retry_unicode_cwd_tentative_subject_and_archive_loss_resurrection(tmp_path: Path):
    """Multi-word substring retry, JSON-escaped CaféOrchidVault cwd, tentative subject metadata, and changed-ID archive-loss protection."""
    # P0-5: Whole-session link 'BlueOrchidVault' -> locked retry scrubs BOTH 'Tag is BlueOrchidVault' AND 'My BlueOrchidVaultArchive entry'!
    inst = tmp_path / "multi_w"
    store.init_instance(inst, name="multi_w", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "mw.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "Tag is BlueOrchidVault"},
                    {"id": "m2", "role": "user", "content": "My BlueOrchidVaultArchive entry"},
                    {"id": "m3", "role": "user", "content": "Keep unrelated walk"},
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
    r2 = ledger.forget_scoped(inst, space="personal", target_id="proj.name")
    assert search_sessions(inst, "BlueOrchidVault") == []
    assert search_sessions(inst, "BlueOrchidVaultArchive") == []
    assert len(search_sessions(inst, "unrelated walk")) == 1
    assert r2["erasure_proof"]["verified_zero_bytes"] is True

    # P0-6a: JSON-escaped CaféOrchidVault in secondary cwds_json fails verification honestly
    inst2 = tmp_path / "cafe"
    store.init_instance(inst2, name="cafe", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "cafe.jsonl",
        [
            {"session_id": "a", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "CaféOrchidVault"}]},
            {
                "session_id": "b",
                "started_at": "2026-09-02T10:00:00Z",
                "cwd": "/tmp/neutral",
                "messages": [{"id": "b1", "role": "user", "cwd": "/tmp/CaféOrchidVault", "content": "Innocent body"}],
            },
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="cafe.tag", value="CaféOrchidVault", space="personal", confirmed=True, source_location="import:a")
    lk2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk2.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst2, "cafe.tag", space="personal")
    finally:
        lk2.rollback()
        lk2.close()
    rc = ledger.forget_scoped(inst2, space="personal", target_id="cafe.tag")
    assert rc["erasure_proof"]["verified_zero_bytes"] is False
    assert "sessions.sqlite3" in rc["erasure_proof"]["residual_files"]

    # P0-6b: Tentative note with subject='blueorchidvault' caught by locked retry verification
    inst3 = tmp_path / "tent_subj"
    store.init_instance(inst3, name="tent_subj", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "ts.jsonl",
        [{"session_id": "a", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "BlueOrchidVault"}]}],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="p.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    ledger.remember(
        inst3,
        "Unrelated tentative body",
        kind="note",
        subject="blueorchidvault",
        space="personal",
        confirmed=False,
        epistemic="tentative",
    )
    lk3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk3.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst3, "p.tag", space="personal")
    finally:
        lk3.rollback()
        lk3.close()
    rt = ledger.forget_scoped(inst3, space="personal", target_id="p.tag")
    assert rt["erasure_proof"]["verified_zero_bytes"] is False
    assert "brain.sqlite3" in rt["erasure_proof"]["residual_files"]

    # P0-7: Explicit linked forget of BlueOrchidVaultArchive & paraphrased MeadowCreek -> archive removed before retry -> changed ID still blocked!
    inst4 = tmp_path / "arch_loss"
    store.init_instance(inst4, name="arch_loss", scope="personal", record_sessions=True)
    jl4 = _write_jsonl(
        tmp_path / "al.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "BlueOrchidVaultArchive"},
                    {"id": "m2", "role": "user", "content": "Project name MeadowCreek"},
                    {"id": "m3", "role": "user", "content": "Keep ordinary line"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst4, jl4)
    ledger.remember(inst4, key="p.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst4, key="p.code", value="Development codename", space="personal", confirmed=True, source_location="import:s1#2")
    lk4 = sqlite3.connect(str(inst4 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk4.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst4, "p.tag", space="personal")
        ledger.forget(inst4, "p.code", space="personal")
    finally:
        lk4.rollback()
        lk4.close()
    for suf in ("", "-wal", "-shm"):
        p = inst4 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    ledger.forget_scoped(inst4, space="personal", target_id="p.tag")
    jl4_new = _write_jsonl(
        tmp_path / "al_new.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "new1", "role": "user", "content": "BlueOrchidVaultArchive"},
                    {"id": "new2", "role": "user", "content": "Project name MeadowCreek"},
                    {"id": "new3", "role": "user", "content": "Keep ordinary line"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst4, jl4_new)
    assert search_sessions(inst4, "BlueOrchidVaultArchive") == []
    assert search_sessions(inst4, "MeadowCreek") == []
    assert len(search_sessions(inst4, "ordinary line")) == 1


def test_p1_9_p1_10_p2_11_reordered_note_dense_max_msg_ts_and_sibling_session_fallback(tmp_path: Path):
    """Reordered forgotten note slot blocked; dense search respects full-table max_msg_ts; sibling identical sentence survives explicit recall."""
    # P1-9: Forgotten NOTE with subject sales.sponsorship.account_manager blocked on arbitrary word order
    inst1 = tmp_path / "note_reord"
    store.init_instance(inst1, name="note_reord", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "n1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Dana is the manager of the sales sponsorship account."}]}],
    )
    import_sessions_jsonl(inst1, jl1)
    rn = ledger.remember(inst1, "Dana manages sales sponsorship accounts.", kind="note", subject="sales.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst1, rn["id"], space="personal")
    ans = search.recall(inst1, "Who is the manager of the sales sponsorship account?", mode="explicit_recall")
    assert ans["items"] == []
    assert "Dana" not in json.dumps(ans)

    # P1-10: Dense search scrubs 2026 title on 2024 mtime Claude session even when 2026 turn falls past _SESSION_DENSE_MAX_TURNS
    import brill_brain.sessions.store as sess_mod

    inst2 = tmp_path / "dense_cap"
    store.init_instance(inst2, name="dense_cap", scope="personal", record_sessions=True)
    base = tmp_path / "cl_cap"
    proj = base / "claude" / "-tmp-p"
    proj.mkdir(parents=True)
    cf = proj / "c_old.jsonl"
    cf.write_text(
        _claude_line("assistant", "Alpha kickoff notes in 2024", "u1", "2024-03-01T10:00:00Z", "c_old") + "\n"
        + _claude_line("user", "Secret2026VendorTitle", "u2", "2026-06-01T10:00:00Z", "c_old") + "\n",
        encoding="utf-8",
    )
    ts_2024 = datetime(2024, 3, 2, 0, 0, 0, tzinfo=timezone.utc).timestamp()
    os.utime(cf, (ts_2024, ts_2024))
    sync_sessions(inst2, roots=_claude_roots(base), force=True)

    # Import newer turns so c_old's 2nd message (seq=2) sits beyond a small test cap (monkeypatched cleanly)
    jl_fill = _write_jsonl(
        tmp_path / "fill.jsonl",
        [{"session_id": "newer", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": f"n{i}", "role": "user", "content": f"Filler {i}"} for i in range(5)]}],
    )
    import_sessions_jsonl(inst2, jl_fill)

    class _StubDenseHook:
        def has_embedder(self) -> bool:
            return True

        def rank_candidates_scored(self, vkey, rev, q, items, top_k, cache_tag=""):
            return [(k, 0.9) for k, txt in items if "Alpha kickoff" in txt][:top_k]

    old_cap = sess_mod._SESSION_DENSE_MAX_TURNS
    try:
        # 5 newer turns + 1st turn of c_old = 6 turns -> c_old's 2026 turn (seq=2) is OUTSIDE msg_rows!
        # Query 'semantic_only_probe' has ZERO lexical FTS5 hits so ONLY the dense path returns c_old!
        sess_mod._SESSION_DENSE_MAX_TURNS = 6
        cutoff_2024 = datetime(2024, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp()
        hits = search_sessions(inst2, "semantic_only_probe", max_timestamp=cutoff_2024, semantic_hook=_StubDenseHook())
        assert len(hits) == 1
        assert "Secret2026VendorTitle" not in json.dumps(hits)
    finally:
        sess_mod._SESSION_DENSE_MAX_TURNS = old_cap

    # P2-11: Identical sourdough sentence in two sessions -> forgetting #1 still allows explicit_recall to return #2!
    inst3 = tmp_path / "sib_s"
    store.init_instance(inst3, name="sib_s", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "sib.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Best bakery sourdough is at Flour Barn."}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Best bakery sourdough is at Flour Barn."}]},
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="food.item", value="Artisan loaf", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst3, "food.item", space="personal", purge_sessions="linked")
    rec_s = search.recall(inst3, "Where is the best bakery sourdough?", mode="explicit_recall")
    assert rec_s["abstained"] is False
    assert "Flour Barn" in rec_s["injected_text"]
    assert rec_s["items"][0]["id"].startswith("import:s2#")
