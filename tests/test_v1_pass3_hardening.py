"""Pass 3 Hardening regression tests covering every P0/P1/P2 finding from Chad's Pass 3 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import human_md, ledger, search, store
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
)
from brill_brain.vaults import VaultRouter


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def test_p0_1_turn_key_collision_duplicate_and_long_prefix_ids(tmp_path: Path):
    """Duplicate explicit IDs and >128-char IDs sharing prefix get unique msg_keys so forgetting #1 keeps #2."""
    inst = tmp_path / "dup_keys"
    store.init_instance(inst, name="dup_keys", scope="personal", record_sessions=True)
    long_prefix = "x" * 130
    _write_jsonl(
        tmp_path / "c.jsonl",
        [
            {
                "session_id": "dup_same",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "same-id", "role": "user", "content": "Secret AmberFox11"},
                    {"id": "same-id", "role": "user", "content": "Unrelated keep message AlphaKeep"},
                ],
            },
            {
                "session_id": "dup_long",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": f"{long_prefix}_A", "role": "user", "content": "Secret QuartzOwl22"},
                    {"id": f"{long_prefix}_B", "role": "user", "content": "Unrelated keep message BetaKeep"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "c.jsonl")

    ledger.remember(inst, key="k.same", value="AmberFox11", space="personal", confirmed=True, source_location="import:dup_same#1")
    f1 = ledger.forget(inst, "k.same", space="personal")
    assert f1["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "AmberFox11") == []
    assert len(search_sessions(inst, "AlphaKeep")) == 1

    ledger.remember(inst, key="k.long", value="QuartzOwl22", space="personal", confirmed=True, source_location="import:dup_long#1")
    f2 = ledger.forget(inst, "k.long", space="personal")
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "QuartzOwl22") == []
    assert len(search_sessions(inst, "BetaKeep")) == 1


def test_p0_2_whole_session_linked_retry_preserves_unrelated_turns(tmp_path: Path):
    """Retrying a locked whole-session linked forget erases only the matching Vermillion turn and keeps holiday."""
    inst = tmp_path / "whole_retry"
    store.init_instance(inst, name="whole_retry", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "w.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "m1", "role": "user", "content": "Favourite paint is Vermillion"},
                    {"msg_key": "m2", "role": "user", "content": "Booking our beach holiday to Noosa"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "w.jsonl")
    ledger.remember(
        inst,
        key="paint.fav",
        value="Vermillion",
        space="personal",
        confirmed=True,
        source_location="import:a",
    )

    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        r1 = ledger.forget(inst, "paint.fav", space="personal")
        assert r1["physical_scrub_complete"] is False
    finally:
        lock_con.rollback()
        lock_con.close()

    # Retry via forget_scoped (same path VaultRouter.forget uses)
    r2 = ledger.forget_scoped(inst, space="personal", target_id="paint.fav")
    assert r2["physical_scrub_complete"] is True
    assert r2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Vermillion") == []
    assert len(search_sessions(inst, "Noosa")) == 1


def test_p0_3_false_zero_byte_verification_on_retry_with_unlinked_copy(tmp_path: Path):
    """Retrying a locked linked forget via VaultRouter detects an unlinked copy of Indigo and never lies verified."""
    router = VaultRouter(tmp_path / "ws")
    inst = router.vault_dir("personal", create=True)
    _write_jsonl(
        tmp_path / "ind.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "k1", "role": "user", "content": "Keep hello"},
                    {"msg_key": "k2", "role": "user", "content": "Secret label is Indigo"},
                ],
            },
            {
                "session_id": "s2",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [{"msg_key": "u1", "role": "user", "content": "Another copy of Indigo"}],
            },
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "ind.jsonl")
    ledger.remember(inst, key="label.secret", value="Indigo", space="personal", confirmed=True, source_location="import:s1#2")

    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        r1 = router.forget(scope="personal", target_id="label.secret")
        assert r1["erasure_proof"]["verified_zero_bytes"] is False
    finally:
        lock_con.rollback()
        lock_con.close()

    r2 = router.forget(scope="personal", target_id="label.secret")
    assert r2["erasure_proof"]["verified_zero_bytes"] is False
    assert r2["erasure_proof"]["erasure_status"] == "failed"
    assert "sessions.sqlite3" in r2["erasure_proof"]["residual_files"]


def test_p0_4_restored_pre_forget_archive_blocked_and_purged_on_unchanged_reimport(tmp_path: Path):
    """Restoring a pre-forget sessions.sqlite3 alongside a post-forget ledger fails closed on sessions_query, scrubs get_session title, and purges on unchanged reimport."""
    inst = tmp_path / "restore_arch"
    store.init_instance(inst, name="restore_arch", scope="personal", record_sessions=True)
    jsonl = _write_jsonl(
        tmp_path / "r.jsonl",
        [
            {
                "session_id": "mix",
                "started_at": "2026-09-01T10:00:00Z",
                "title": "Secret SapphireVault99 kickoff",
                "messages": [
                    {"msg_key": "k1", "role": "user", "content": "Secret SapphireVault99 kickoff"},
                    {"msg_key": "k2", "role": "user", "content": "Regular groceries list"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jsonl)
    ledger.remember(inst, key="vault.code", value="SapphireVault99", space="personal", confirmed=True, source_location="import:mix#1")

    # Backup pre-forget sessions.sqlite3
    pre_sess = tmp_path / "pre_sessions.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", pre_sess)

    # Forget cleanly
    fgt = ledger.forget(inst, "vault.code", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Restore pre-forget sessions.sqlite3 alongside post-forget brain.sqlite3
    for suf in ("-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_sess, inst / "sessions.sqlite3")

    # Before reimport: sessions_query MUST fail closed and get_session MUST scrub erased title & turn!
    with pytest.raises(RuntimeError, match="blocked"):
        sessions_query(inst, "SELECT content FROM messages")
    gs = get_session(inst, "import:mix")
    assert "SapphireVault99" not in json.dumps(gs)

    # Unchanged reimport MUST purge stale forgotten turn and scrub title!
    import_sessions_jsonl(inst, jsonl)
    q_after = sessions_query(inst, "SELECT content FROM messages")
    assert "SapphireVault99" not in json.dumps(q_after)
    assert "SapphireVault99" not in json.dumps(get_session(inst, "import:mix"))


def test_p0_5_matching_session_forget_recovers_after_lock_and_unrelated_import(tmp_path: Path):
    """Locked matching session forget retains recovery intent across unlock + unrelated import and scrubs duplicate Topaz on retry."""
    inst = tmp_path / "gem_vault"
    store.init_instance(inst, name="gem_vault", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "t1.jsonl",
        [
            {"session_id": "target", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "t1", "role": "user", "content": "Topaz"}]},
            {"session_id": "copy", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "c1", "role": "user", "content": "Duplicate mention of Topaz"}]},
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "t1.jsonl")

    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        f1 = ledger.forget(inst, "import:target", purge_sessions="matching")
        assert f1["physical_scrub_complete"] is False
        assert f1["erasure_proof"]["pending_session_scrubs"] >= 1
    finally:
        lock_con.rollback()
        lock_con.close()

    # Import an unrelated session before retrying!
    _write_jsonl(
        tmp_path / "unrel.jsonl",
        [{"session_id": "fresh", "started_at": "2026-09-03T10:00:00Z", "messages": [{"msg_key": "f1", "role": "user", "content": "Gardening plan for basil"}]}],
    )
    import_sessions_jsonl(inst, tmp_path / "unrel.jsonl")

    # Retry session forget -> MUST purge target AND duplicate Topaz, while preserving fresh basil session!
    f2 = ledger.forget(inst, "import:target", purge_sessions="matching")
    assert f2["physical_scrub_complete"] is True
    assert f2["erasure_proof"]["pending_session_scrubs"] == 0
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Topaz") == []
    assert len(search_sessions(inst, "basil")) == 1


def test_p0_6_pending_all_wipe_never_escalates_later_linked_forget(tmp_path: Path):
    """A blocked full wipe stays pending and never causes a later explicit linked forget to delete newly imported chats."""
    inst = tmp_path / "no_esc_all"
    store.init_instance(inst, name="no_esc_all", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "old.jsonl",
        [{"session_id": "old1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Old archive item"}]}],
    )
    import_sessions_jsonl(inst, tmp_path / "old.jsonl")

    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        w1 = ledger.forget_scoped(inst, space="personal", forget_all_in_space=True, purge_sessions="all")
        assert w1["physical_scrub_complete"] is False
    finally:
        lock_con.rollback()
        lock_con.close()

    # Import new session, then forget an unrelated fact with explicit purge_sessions='linked'
    _write_jsonl(
        tmp_path / "new.jsonl",
        [{"session_id": "new1", "started_at": "2026-09-05T10:00:00Z", "messages": [{"role": "user", "content": "Brand new session OrchidKeep"}]}],
    )
    import_sessions_jsonl(inst, tmp_path / "new.jsonl")
    ledger.remember(inst, key="tmp.note", value="DisposableTag9", space="personal", confirmed=True)
    f_link = ledger.forget(inst, "tmp.note", space="personal", purge_sessions="linked")
    assert f_link["erasure_proof"]["verified_zero_bytes"] is False
    assert f_link["erasure_proof"]["pending_session_scrubs"] >= 1

    # Brand new session MUST still exist in sessions.sqlite3!
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        rows = scon.execute("SELECT content FROM messages WHERE session_fk = 'import:new1'").fetchall()
    finally:
        scon.close()
    assert len(rows) == 1 and "OrchidKeep" in rows[0][0]


def test_p1_markdown_same_batch_settle_and_backdated_create_blocked(tmp_path: Path):
    """Markdown plan and commit reject same-batch forget + settling an existing proposal in that slot OR creating a backdated replacement."""
    inst = tmp_path / "md_p1"
    store.init_instance(inst, name="md_p1", scope="personal", record_sessions=True)
    r_cur = ledger.remember(
        inst,
        "Alice leads billing",
        kind="note",
        subject="billing.lead",
        space="personal",
        confirmed=True,
        observed_at="2026-09-10T10:00:00Z",
    )
    r_inb = ledger.remember(
        inst,
        "Bob proposed for billing",
        kind="note",
        subject="billing.lead",
        space="personal",
        epistemic="tentative",
        confirmed=False,
        observed_at="2026-09-05T10:00:00Z",
    )
    assert r_inb["status"] == "applied"

    # Case 1: forget r_cur and simultaneously settle r_inb already in billing.lead
    exp1 = tmp_path / "m1.md"
    human_md.export_markdown(inst, exp1, space="personal", include_inbox=True)
    t1 = exp1.read_text(encoding="utf-8")
    p1 = t1.split(f'id = "{r_cur["id"]}"', 1)
    p1[1] = p1[1].replace('action = "keep"', 'action = "forget"', 1)
    t1 = f'id = "{r_cur["id"]}"'.join(p1)
    t1 = t1.replace('status = "inbox"', 'status = "active"', 1).replace('epistemic = "tentative"', 'epistemic = "settled"', 1)
    exp1.write_text(t1, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp1)

    # Case 2: forget r_cur and simultaneously create a backdated replacement in billing.lead
    exp2 = tmp_path / "m2.md"
    human_md.export_markdown(inst, exp2, space="personal")
    t2 = exp2.read_text(encoding="utf-8")
    p2 = t2.split(f'id = "{r_cur["id"]}"', 1)
    p2[1] = p2[1].replace('action = "keep"', 'action = "forget"', 1)
    t2 = f'id = "{r_cur["id"]}"'.join(p2)
    t2 += (
        "\n<!-- brill-brain:item -->\n"
        "+++\n"
        'entity = "record"\n'
        'action = "create"\n'
        'space = "personal"\n'
        'kind = "note"\n'
        'project_id = "general"\n'
        'subject = "billing.lead"\n'
        'status = "active"\n'
        'epistemic = "settled"\n'
        "version = 0\n"
        'valid_from = "2026-09-01T10:00:00Z"\n'
        "+++\n"
        "Backdated Charlie leads billing\n"
    )
    exp2.write_text(t2, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp2)


def test_p1_japanese_matching_mixed_4word_slot_backup_content_pending_session_and_cascade(tmp_path: Path):
    """Japanese unspaced resurrection blocked; 4-word mixed slot suppressed; ledger-only backup keeps content hash; pending queue accurate on session receipts; custom title & override FTS purged."""
    inst = tmp_path / "p1_all"
    store.init_instance(inst, name="p1_all", scope="personal", record_sessions=True)

    # 1. Japanese unspaced phrase resurrection blocked
    ledger.remember(inst, key="jp.note", value="東京タワー訪問記", space="personal", confirmed=True)
    ledger.forget(inst, "jp.note", space="personal", purge_sessions="matching")
    j_jp = _write_jsonl(
        tmp_path / "jp.jsonl",
        [{"session_id": "jp1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Travelog 昨日の東京タワー訪問記について"}]}],
    )
    import_sessions_jsonl(inst, j_jp)
    rec_jp = search.recall(inst, "Travelog", mode="explicit_recall")
    assert rec_jp["abstained"] is True

    # 2. Mixed 4-word slot fallback (`sprint.sponsorship.account_manager`)
    j_4w = _write_jsonl(
        tmp_path / "s4.jsonl",
        [{"session_id": "s4", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Maya is the sprint sponsorship account manager."}]}],
    )
    import_sessions_jsonl(inst, j_4w)
    r4 = ledger.remember(inst, "Maya manages sprint sponsorship accounts", kind="note", subject="sprint.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst, r4["id"], space="personal")
    assert search.recall(inst, "Who is the sprint sponsorship account manager?", mode="explicit_recall")["abstained"] is True
    assert search.recall(inst, "Who is the sprint sponsorship accounts manager?", mode="explicit_recall")["abstained"] is True

    # 3. Ledger-only backup preserves partial-turn content hash across changed msg_key
    inst_bk = tmp_path / "bk"
    store.init_instance(inst_bk, name="bk", scope="personal", record_sessions=True)
    j_bk1 = _write_jsonl(
        tmp_path / "bk1.jsonl",
        [
            {
                "session_id": "bk",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "orig-1", "role": "user", "content": "Keep normal chat"},
                    {"id": "orig-2", "role": "user", "content": "Indigo"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst_bk, j_bk1)
    ledger.remember(inst_bk, key="bk.ind", value="Indigo", space="personal", confirmed=True, source_location="import:bk#2")
    assert ledger.forget(inst_bk, "bk.ind", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    # Remove sessions.sqlite3 (ledger-only backup restore) and reimport with CHANGED message ID!
    for suf in ("", "-wal", "-shm"):
        p = inst_bk / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    j_bk2 = _write_jsonl(
        tmp_path / "bk2.jsonl",
        [
            {
                "session_id": "bk",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "new-1", "role": "user", "content": "Keep normal chat"},
                    {"id": "new-2", "role": "user", "content": "Indigo"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst_bk, j_bk2)
    assert search_sessions(inst_bk, "Indigo") == []
    assert len(search_sessions(inst_bk, "Keep normal chat")) == 1

    # 4. Pending queue accurately cleared by session forget with `all` (and reported on `linked`)
    inst_pq = tmp_path / "pq"
    store.init_instance(inst_pq, name="pq", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "pq.jsonl",
        [
            {"session_id": "p1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Contains CobaltGem"}]},
            {"session_id": "p2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Another session LimeLeaf"}]},
        ],
    )
    import_sessions_jsonl(inst_pq, tmp_path / "pq.jsonl")
    ledger.remember(inst_pq, key="gem.k", value="CobaltGem", space="personal", confirmed=True)
    lock_con = sqlite3.connect(str(inst_pq / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst_pq, "gem.k", space="personal", purge_sessions="matching")
    finally:
        lock_con.rollback()
        lock_con.close()
    # Session forget with purge_sessions='all' clears queue so newly imported chats are visible!
    f_all = ledger.forget(inst_pq, "import:p2", purge_sessions="all")
    assert f_all["erasure_proof"]["pending_session_scrubs"] == 0
    assert f_all["erasure_proof"]["verified_zero_bytes"] is True
    _write_jsonl(
        tmp_path / "pq_new.jsonl",
        [{"session_id": "p3", "started_at": "2026-09-05T10:00:00Z", "messages": [{"role": "user", "content": "Visible post-wipe chat MangoSun"}]}],
    )
    import_sessions_jsonl(inst_pq, tmp_path / "pq_new.jsonl")
    assert len(search_sessions(inst_pq, "MangoSun")) == 1

    # 5. Historical cascade scrubs inherited custom record title AND refreshes base fact FTS5 after override redaction
    inst_cas = tmp_path / "cas"
    store.init_instance(inst_cas, name="cas", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "cas.jsonl",
        [
            {"session_id": "cs1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "CustomTitleToken99 spec"}]},
            {"session_id": "cs2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "OverrideValToken88 temp"}]},
        ],
    )
    import_sessions_jsonl(inst_cas, tmp_path / "cas.jsonl")
    rec_c = ledger.remember(
        inst_cas,
        "Initial draft details",
        kind="note",
        title="CustomTitleToken99 spec",
        space="personal",
        confirmed=True,
        source_location="import:cs1#1",
    )
    ledger.correct(inst_cas, rec_c["id"], "Clean updated body", space="personal", reason="revised")
    f_cs1 = ledger.forget(inst_cas, "import:cs1")
    assert f_cs1["erasure_proof"]["verified_zero_bytes"] is True
    assert "CustomTitleToken99" not in (inst_cas / "OVERVIEW.md").read_text(encoding="utf-8")

    ledger.remember(inst_cas, key="office.loc", value="Brisbane", space="personal", confirmed=True)
    ov = ledger.override_fact(
        inst_cas,
        "office.loc",
        "OverrideValToken88",
        space="personal",
        expires_at="2028-01-01T00:00:00Z",
        confirmed=True,
    )
    # Link override's source to import:cs2#1 (simulating session-promoted override)
    con_c = store.connect_rw(inst_cas)
    try:
        con_c.execute(
            "UPDATE sources SET kind = 'session', location = 'import:cs2#1' WHERE id = (SELECT source_id FROM fact_overrides WHERE id = ?)",
            (ov["id"],),
        )
        con_c.commit()
    finally:
        con_c.close()
    f_cs2 = ledger.forget(inst_cas, "import:cs2")
    assert f_cs2["erasure_proof"]["verified_zero_bytes"] is True
    assert search.search(inst_cas, "OverrideValToken88")["hits"] == []


def test_p2_250_session_identical_turns_prefix_invariant_at_64_vs_65(tmp_path: Path):
    """250 sessions with 3 identical 'Quantum ferries' turns each return identical prefix for limit=64 vs 65."""
    inst = tmp_path / "q250"
    store.init_instance(inst, name="q250", scope="personal", record_sessions=True)
    rows = [
        {
            "session_id": f"qf_{i:03d}",
            "started_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z",
            "updated_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z",
            "messages": [
                {"msg_key": f"m{i}_1", "role": "user", "content": "Quantum ferries schedule update"},
                {"msg_key": f"m{i}_2", "role": "user", "content": "Quantum ferries schedule update"},
                {"msg_key": f"m{i}_3", "role": "user", "content": "Quantum ferries schedule update"},
            ],
        }
        for i in range(250)
    ]
    _write_jsonl(tmp_path / "qf.jsonl", rows)
    import_sessions_jsonl(inst, tmp_path / "qf.jsonl")

    r64 = [h["session_id"] for h in search_sessions(inst, "Quantum ferries", limit=64)]
    r65 = [h["session_id"] for h in search_sessions(inst, "Quantum ferries", limit=65)]
    assert len(r64) == 64
    assert len(r65) == 65
    assert r65[:64] == r64
    assert r64[0] == "import:qf_249"
