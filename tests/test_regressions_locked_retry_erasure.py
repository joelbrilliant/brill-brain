"""Regression tests for locked archive retries, pending scrubs, batch hints, whole-session links, and canary scans (v1 Passes 1–14).

Consolidates all locked-retry, turn-identity, sibling-reconciliation, whole-session-link, batch-hint,
and canary/HMAC verification tests from former test_v1_pass{1..14}_hardening.py preserving every test
function name, Pass/finding ID, and assertion.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import threading

import pytest

from _helpers import (
    assert_erased_bytes,
    claude_line,
    harness_roots,
    hold_db_lock,
    import_session,
    make_vault,
    remove_sessions_archive,
    restore_sessions_db,
    write_jsonl,
)
from brill_brain import human_md, ledger, search, store
from brill_brain.sessions import store as sstore
from brill_brain.sessions.store import get_session, import_sessions_jsonl, search_sessions, sessions_query, sync_sessions
from brill_brain.vaults import VaultRouter


def _import_other(
    inst: Path,
    tmp_path: Path,
    sid: str = "other",
    content: str = "Other",
    *,
    msg_id: str | None = None,
    started_at: str = "2026-09-02T10:00:00Z",
) -> dict:
    msg: dict = {"role": "user", "content": content}
    if msg_id is not None:
        msg["id"] = msg_id
    return import_session(inst, tmp_path, [msg], session_id=sid, started_at=started_at)


def test_p0_locked_archive_retry_trivial_scalar_and_unreadable_file_honesty(tmp_path: Path):
    """v1 Pass 1 P0: Locked-archive retries drain pending linked & matching scrubs; trivial scalars & unreadable files stay honest."""
    inst = make_vault(tmp_path, "locked_linked")
    j = write_jsonl(
        tmp_path / "l.jsonl",
        [{"session_id": "c1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"msg_key": "k1", "role": "user", "content": "Unrelated coffee chat"},
            {"msg_key": "k2", "role": "user", "content": "My locker code is QuartzHarbor8831"},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="gym.locker", value="QuartzHarbor8831", space="personal", confirmed=True, source_kind="session", source_location="import:c1#2")

    with hold_db_lock(inst / "sessions.sqlite3", mode="IMMEDIATE"):
        r1 = ledger.forget(inst, "gym.locker", space="personal")
        assert r1["erasure_proof"]["verified_zero_bytes"] is False and r1["erasure_proof"]["erasure_status"] == "failed"
        assert r1["erasure_proof"]["pending_session_scrubs"] == 1
        assert search_sessions(inst, "coffee") == [] and get_session(inst, "import:c1")["found"] is False
        with pytest.raises(RuntimeError, match="pending"):
            sessions_query(inst, "SELECT content FROM messages")

    r2 = ledger.forget(inst, "gym.locker", space="personal")
    assert r2["erasure_proof"]["pending_session_scrubs"] == 0 and r2["erasure_proof"]["turns_scrubbed"] == 1
    assert r2["erasure_proof"]["verified_zero_bytes"] is True and r2["erasure_proof"]["erasure_status"] == "verified"
    assert_erased_bytes(inst, "quartzharbor8831", files=("sessions.sqlite3",))
    assert len(search_sessions(inst, "coffee")) == 1

    inst2 = make_vault(tmp_path, "locked_unlinked")
    import_sessions_jsonl(inst2, j)
    ledger.remember(inst2, key="gym.locker", value="QuartzHarbor8831", space="personal", confirmed=True)
    with hold_db_lock(inst2 / "sessions.sqlite3", mode="IMMEDIATE"):
        assert ledger.forget(inst2, "gym.locker", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is False
    u2 = ledger.forget(inst2, "gym.locker", space="personal", purge_sessions="matching")
    assert u2["erasure_proof"]["verified_zero_bytes"] is True and u2["erasure_proof"]["erasure_status"] == "verified"
    assert u2["erasure_proof"]["pending_session_scrubs"] == 0 and len(search_sessions(inst2, "coffee")) == 1
    assert_erased_bytes(inst2, "quartzharbor8831", files=("sessions.sqlite3",))

    inst3 = make_vault(tmp_path, "trivial")
    ledger.remember(inst3, key="health.consent", value="yes", space="personal", confirmed=True)
    tr = ledger.forget(inst3, "health.consent", space="personal")
    assert tr["erasure_proof"]["erasure_status"] == "not_checked" and tr["erasure_proof"]["verified_zero_bytes"] is False

    inst4 = make_vault(tmp_path, "unreadable", record_sessions=False)
    dl = inst4 / ".deadletter.jsonl"
    dl.write_text('{"x":"CobaltOtter7742"}\n', encoding="utf-8")
    dl.chmod(0o000)
    try:
        ledger.remember(inst4, key="vault.tag", value="CobaltOtter7742", space="personal", confirmed=True)
        ur = ledger.forget(inst4, "vault.tag", space="personal")
        assert ur["erasure_proof"]["verified_zero_bytes"] is False and ".deadletter.jsonl" in ur["erasure_proof"]["unreadable_files"]
    finally:
        dl.chmod(0o600)


def test_p0_promoted_key_drift_proof_spaces_and_title_handling(tmp_path: Path):
    """v1 Pass 1 P0: Promoted #seq resolves to #key:<msg_key> surviving shift; session IDs with spaces scrub cleanly."""
    inst = make_vault(tmp_path, "drift")
    claude_root = tmp_path / "cl" / "claude"
    f = claude_root / "-tmp-proj" / "live-3.jsonl"
    f.parent.mkdir(parents=True)
    turns = ["Kickoff chat", "My locker code is QuartzHarbor8831", "Seeing Dr Patel for the knee on the 14th", "Wedding venue shortlist Abbotsford Convent"]
    lines = [claude_line(t, session_id="live-3", uuid=f"u{i}", ts=f"2026-12-30T09:0{i}:00Z") for i, t in enumerate(turns)]
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    roots = harness_roots(tmp_path, claude=claude_root)
    sync_sessions(inst, roots=roots, force=True)

    ledger.remember(inst, key="gym.locker", value="QuartzHarbor8831", space="personal", confirmed=True, source_kind="session", source_location="claude:live-3#2")
    ledger.remember(inst, key="health.knee", value="Dr P. (knee)", space="personal", confirmed=True, source_kind="session", source_location="claude:live-3#3", source_text="knee appointment")
    ledger.forget(inst, "gym.locker", space="personal")
    lines.append(claude_line("Book the caterer", session_id="live-3", uuid="u9", ts="2026-12-30T10:00:00Z"))
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=roots, force=True)

    assert ledger.forget(inst, "health.knee", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Dr Patel") == [] and len(search_sessions(inst, "Abbotsford Convent")) == 1

    import_session(
        inst, tmp_path,
        [{"msg_key": "t1", "role": "user", "content": "Planning the camping trip"}, {"msg_key": "t2", "role": "assistant", "content": "Where to?"}, {"msg_key": "t3", "role": "user", "content": "The gate code is ZebraKite5519"}],
        session_id="Trip planning",
    )
    ledger.remember(inst, key="camp.gate", value="ZebraKite5519", space="personal", confirmed=True, source_kind="session", source_location="import:Trip planning#3")
    r_sp = ledger.forget(inst, "camp.gate", space="personal")
    assert r_sp["erasure_proof"]["verified_zero_bytes"] is True and r_sp["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "ZebraKite5519") == [] and get_session(inst, "import:Trip planning")["item"]["title"] == "Planning the camping trip"


def test_p0_backup_restore_partial_turn_hmac_sync_and_common_word_safety(tmp_path: Path):
    """v1 Pass 1 P0: Restore + re-sync blocks forgotten turn and echoed phone; common words stay safe; keyed HMAC resists PIN brute force."""
    inst = make_vault(tmp_path, "dur")
    claude_root = tmp_path / "cl" / "claude"
    f = claude_root / "-tmp-proj" / "live-1.jsonl"
    f.parent.mkdir(parents=True)
    f.write_text(
        claude_line("Planning the hiking trip", session_id="live-1", uuid="u1", ts="2026-12-30T09:00:00Z") + "\n"
        + claude_line("My mobile number is 0400 123 456, save it.", session_id="live-1", uuid="u2", ts="2026-12-30T09:01:00Z") + "\n",
        encoding="utf-8",
    )
    roots = harness_roots(tmp_path, claude=claude_root)
    sync_sessions(inst, roots=roots, force=True)
    ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_kind="session", source_location="claude:live-1#2")
    assert ledger.forget(inst, "user.phone", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    remove_sessions_archive(inst)
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "0400 123 456") == [] and len(search_sessions(inst, "hiking trip")) == 1
    assert search.recall(inst, "What is my phone number?", scope="personal", mode="explicit_recall")["abstained"] is True

    f.write_text(f.read_text(encoding="utf-8") + claude_line("Done, I forgot 0400 123 456.", session_id="live-1", uuid="a3", ts="2026-12-30T09:02:00Z", role="assistant") + "\n", encoding="utf-8")
    sync_sessions(inst, roots=roots, force=True)
    assert_erased_bytes(inst, "0400 123 456", files=("sessions.sqlite3",))

    import_session(inst, tmp_path, [{"role": "user", "content": "Help me with Python packaging"}], session_id="py1", started_at=None)
    ledger.remember(inst, key="user.favourite_language", value="Python", space="personal", confirmed=True)
    r_py = ledger.forget(inst, "user.favourite_language", space="personal")
    assert r_py["erasure_proof"]["sessions_scrubbed"] == 0 and r_py["erasure_proof"]["verified_zero_bytes"] is False
    assert len(r_py["erasure_proof"]["unlinked_session_matches"]) >= 1 and len(search_sessions(inst, "Python packaging")) == 1

    ledger.remember(inst, key="bank.pin", value="4921", space="personal", confirmed=True)
    ledger.forget(inst, "bank.pin", space="personal")
    con = store.connect_ro(inst)
    try:
        hs = {str(r[0]) for r in con.execute("SELECT content_sha256 FROM content_tombstones").fetchall()}
    finally:
        con.close()
    assert hashlib.sha256(b"4921").hexdigest() not in hs and any(h.startswith("hmac:") for h in hs)


def test_p0_concurrent_and_crashed_matching_forget_scope_and_recovery(tmp_path: Path):
    """v1 Pass 2 P0: Blocked matching forget never escalates later linked forget or falsely clears queue; full wipe recovers."""
    inst = make_vault(tmp_path, "vault")
    j = write_jsonl(
        tmp_path / "c.jsonl",
        [
            {"session_id": "s-linked", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "k1", "role": "user", "content": "Keep hello"}, {"msg_key": "k2", "role": "user", "content": "Secret mascot is Dingo"}]},
            {"session_id": "s-unlinked-dingo", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "u1", "role": "user", "content": "Saw a wild Dingo on K'gari"}]},
            {"session_id": "s-python", "started_at": "2026-09-03T10:00:00Z", "messages": [{"msg_key": "p1", "role": "user", "content": "Debugging Python packaging today"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="mascot.name", value="Dingo", space="personal", confirmed=True, source_location="import:s-linked#2")
    ledger.remember(inst, key="fav.lang", value="Python", space="personal", confirmed=True)

    with hold_db_lock(inst / "sessions.sqlite3"):
        f_dingo = ledger.forget(inst, "mascot.name", space="personal", purge_sessions="matching")
        assert f_dingo["erasure_proof"]["verified_zero_bytes"] is False and f_dingo["erasure_proof"]["erasure_status"] == "failed" and f_dingo["erasure_proof"]["pending_session_scrubs"] >= 1

    f_py = ledger.forget(inst, "fav.lang", space="personal", purge_sessions="linked")
    assert f_py["erasure_proof"]["verified_zero_bytes"] is False and f_py["erasure_proof"]["erasure_status"] == "failed" and f_py["erasure_proof"]["pending_session_scrubs"] >= 1

    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        py_rows = scon.execute("SELECT content FROM messages WHERE session_fk = 'import:s-python'").fetchall()
        dingo_unlinked = scon.execute("SELECT content FROM messages WHERE session_fk = 'import:s-unlinked-dingo'").fetchall()
    finally:
        scon.close()
    assert len(py_rows) == 1 and "Python" in py_rows[0][0] and len(dingo_unlinked) == 1

    wipe = ledger.forget_scoped(inst, space="personal", forget_all_in_space=True, purge_sessions="all")
    assert wipe["erasure_proof"]["pending_session_scrubs"] == 0 and wipe["erasure_proof"]["verified_zero_bytes"] is True and wipe["erasure_proof"]["erasure_status"] == "verified"
    assert search_sessions(inst, "Dingo") == [] and search_sessions(inst, "Python") == []


def test_p0_backup_restore_without_sessions_db_blocks_partial_turn_resurrection(tmp_path: Path):
    """v1 Pass 2 P0: Mirroring #key tombstone in brain.sqlite3 prevents partial-turn resurrection after sessions.sqlite3 loss."""
    inst = make_vault(tmp_path, "vault")
    j = write_jsonl(
        tmp_path / "mix.jsonl",
        [{"session_id": "mix1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "k-keep", "role": "user", "content": "Regular lunch catchup with Sam"}, {"msg_key": "k-secret", "role": "user", "content": "Private code word is Indigo"}]}],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="secret.word", value="Indigo", space="personal", confirmed=True, source_location="import:mix1#2")
    remove_sessions_archive(inst)
    assert ledger.forget(inst, "secret.word", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    import_sessions_jsonl(inst, j)
    assert search_sessions(inst, "Indigo") == [] and len(search_sessions(inst, "lunch catchup")) == 1
    assert search.recall(inst, "What is the private code word?", mode="explicit_recall")["abstained"] is True


def test_p0_turn33_duplicate_verification_and_trivial_full_wipe(tmp_path: Path):
    """v1 Pass 2 P0: Turn 33+ duplicates detected/purged under matching; full wipe of only 'yes' returns not_checked."""
    inst = make_vault(tmp_path, "t33")
    msgs = [{"msg_key": f"m{i}", "role": "user", "content": f"Filler message number {i}"} for i in range(1, 38)]
    msgs[34] = {"msg_key": "m35", "role": "user", "content": "Deep turn canary ZirconTurn35"}
    j_long = write_jsonl(
        tmp_path / "long.jsonl",
        [
            {"session_id": "long1", "started_at": "2026-09-01T10:00:00Z", "messages": msgs},
            {"session_id": "dup1", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "d1", "role": "user", "content": "Deep turn canary ZirconTurn35"}]},
        ],
    )
    import_sessions_jsonl(inst, j_long)
    f_linked = ledger.forget(inst, "import:long1", purge_sessions="linked")
    assert f_linked["erasure_proof"]["verified_zero_bytes"] is False and f_linked["erasure_proof"]["erasure_status"] == "failed"

    inst2 = make_vault(tmp_path, "t33m")
    import_sessions_jsonl(inst2, j_long)
    assert ledger.forget(inst2, "import:long1", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "ZirconTurn35") == []

    j_yes = write_jsonl(tmp_path / "yes.jsonl", [{"session_id": "y1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "yes"}]}])
    inst3a = make_vault(tmp_path, "only_yes_sess")
    import_sessions_jsonl(inst3a, j_yes)
    w_s = ledger.forget_scoped(inst3a, space="personal", forget_all_in_space=True, purge_sessions="all")
    assert w_s["erasure_proof"]["canaries_checked"] == 0 and w_s["erasure_proof"]["verified_zero_bytes"] is False and w_s["erasure_proof"]["erasure_status"] == "not_checked"

    inst3 = make_vault(tmp_path, "only_yes")
    import_sessions_jsonl(inst3, j_yes)
    ledger.remember(inst3, key="flag.agreed", value="yes", space="personal", confirmed=True)
    w_b = ledger.forget_scoped(inst3, space="personal", forget_all_in_space=True, purge_sessions="all")
    assert w_b["erasure_proof"]["verified_zero_bytes"] is False and w_b["erasure_proof"]["erasure_status"] == "not_checked"


def test_p0_1_turn_key_collision_duplicate_and_long_prefix_ids(tmp_path: Path):
    """v1 Pass 3 P0-1: Duplicate explicit IDs and >128-char IDs sharing prefix get unique msg_keys."""
    inst = make_vault(tmp_path, "dup_keys")
    long_p = "x" * 130
    j = write_jsonl(
        tmp_path / "c.jsonl",
        [
            {"session_id": "dup_same", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "same-id", "role": "user", "content": "Secret AmberFox11"}, {"id": "same-id", "role": "user", "content": "Unrelated keep message AlphaKeep"}]},
            {"session_id": "dup_long", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": f"{long_p}_A", "role": "user", "content": "Secret QuartzOwl22"}, {"id": f"{long_p}_B", "role": "user", "content": "Unrelated keep message BetaKeep"}]},
        ],
    )
    import_sessions_jsonl(inst, j)

    ledger.remember(inst, key="k.same", value="AmberFox11", space="personal", confirmed=True, source_location="import:dup_same#1")
    assert ledger.forget(inst, "k.same", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "AmberFox11") == [] and len(search_sessions(inst, "AlphaKeep")) == 1

    ledger.remember(inst, key="k.long", value="QuartzOwl22", space="personal", confirmed=True, source_location="import:dup_long#1")
    assert ledger.forget(inst, "k.long", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "QuartzOwl22") == [] and len(search_sessions(inst, "BetaKeep")) == 1


def test_p0_2_whole_session_linked_retry_preserves_unrelated_turns(tmp_path: Path):
    """v1 Pass 3 P0-2: Retrying a locked whole-session linked forget erases only matching Vermillion turn and keeps holiday."""
    inst = make_vault(tmp_path, "whole_retry")
    import_session(inst, tmp_path, [{"msg_key": "m1", "role": "user", "content": "Favourite paint is Vermillion"}, {"msg_key": "m2", "role": "user", "content": "Booking our beach holiday to Noosa"}], session_id="a")
    ledger.remember(inst, key="paint.fav", value="Vermillion", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst / "sessions.sqlite3"):
        assert ledger.forget(inst, "paint.fav", space="personal")["physical_scrub_complete"] is False

    r2 = ledger.forget_scoped(inst, space="personal", target_id="paint.fav")
    assert r2["physical_scrub_complete"] is True and r2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Vermillion") == [] and len(search_sessions(inst, "Noosa")) == 1


def test_p0_3_false_zero_byte_verification_on_retry_with_unlinked_copy(tmp_path: Path):
    """v1 Pass 3 P0-3: Retrying locked linked forget via VaultRouter detects unlinked copy of Indigo."""
    router = VaultRouter(tmp_path / "ws")
    inst = router.vault_dir("personal", create=True)
    j = write_jsonl(
        tmp_path / "ind.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "k1", "role": "user", "content": "Keep hello"}, {"msg_key": "k2", "role": "user", "content": "Secret label is Indigo"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "u1", "role": "user", "content": "Another copy of Indigo"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="label.secret", value="Indigo", space="personal", confirmed=True, source_location="import:s1#2")
    with hold_db_lock(inst / "sessions.sqlite3"):
        assert router.forget(scope="personal", target_id="label.secret")["erasure_proof"]["verified_zero_bytes"] is False

    r2 = router.forget(scope="personal", target_id="label.secret")
    assert r2["erasure_proof"]["verified_zero_bytes"] is False and r2["erasure_proof"]["erasure_status"] == "failed"
    assert "sessions.sqlite3" in r2["erasure_proof"]["residual_files"]


def test_p0_4_restored_pre_forget_archive_blocked_and_purged_on_unchanged_reimport(tmp_path: Path):
    """v1 Pass 3 P0-4: Restored pre-forget archive fails closed on SQL, scrubs get_session title, purges on unchanged reimport."""
    inst = make_vault(tmp_path, "restore_arch")
    j = write_jsonl(
        tmp_path / "r.jsonl",
        [{"session_id": "mix", "started_at": "2026-09-01T10:00:00Z", "title": "Secret SapphireVault99 kickoff", "messages": [{"msg_key": "k1", "role": "user", "content": "Secret SapphireVault99 kickoff"}, {"msg_key": "k2", "role": "user", "content": "Regular groceries list"}]}],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="vault.code", value="SapphireVault99", space="personal", confirmed=True, source_location="import:mix#1")
    pre_sess = tmp_path / "pre_sessions.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", pre_sess)
    assert ledger.forget(inst, "vault.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    restore_sessions_db(inst, pre_sess)
    with pytest.raises(RuntimeError, match="blocked"):
        sessions_query(inst, "SELECT content FROM messages")
    assert "SapphireVault99" not in json.dumps(get_session(inst, "import:mix"))

    import_sessions_jsonl(inst, j)
    assert "SapphireVault99" not in json.dumps(sessions_query(inst, "SELECT content FROM messages"))
    assert "SapphireVault99" not in json.dumps(get_session(inst, "import:mix"))


def test_p0_5_matching_session_forget_recovers_after_lock_and_unrelated_import(tmp_path: Path):
    """v1 Pass 3 P0-5: Locked matching session forget retains recovery intent across unrelated import and scrubs duplicate Topaz."""
    inst = make_vault(tmp_path, "gem_vault")
    j = write_jsonl(
        tmp_path / "t1.jsonl",
        [
            {"session_id": "target", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "t1", "role": "user", "content": "Topaz"}]},
            {"session_id": "copy", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "c1", "role": "user", "content": "Duplicate mention of Topaz"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    with hold_db_lock(inst / "sessions.sqlite3"):
        f1 = ledger.forget(inst, "import:target", purge_sessions="matching")
        assert f1["physical_scrub_complete"] is False and f1["erasure_proof"]["pending_session_scrubs"] >= 1

    import_session(inst, tmp_path, [{"msg_key": "f1", "role": "user", "content": "Gardening plan for basil"}], session_id="fresh", started_at="2026-09-03T10:00:00Z")
    f2 = ledger.forget(inst, "import:target", purge_sessions="matching")
    assert f2["physical_scrub_complete"] is True and f2["erasure_proof"]["pending_session_scrubs"] == 0 and f2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Topaz") == [] and len(search_sessions(inst, "basil")) == 1


def test_p0_6_pending_all_wipe_never_escalates_later_linked_forget(tmp_path: Path):
    """v1 Pass 3 P0-6: Blocked full wipe stays pending and never causes later explicit linked forget to delete new chats."""
    inst = make_vault(tmp_path, "no_esc_all")
    import_session(inst, tmp_path, [{"role": "user", "content": "Old archive item"}], session_id="old1")
    with hold_db_lock(inst / "sessions.sqlite3"):
        assert ledger.forget_scoped(inst, space="personal", forget_all_in_space=True, purge_sessions="all")["physical_scrub_complete"] is False

    import_session(inst, tmp_path, [{"role": "user", "content": "Brand new session OrchidKeep"}], session_id="new1", started_at="2026-09-05T10:00:00Z")
    ledger.remember(inst, key="tmp.note", value="DisposableTag9", space="personal", confirmed=True)
    f_link = ledger.forget(inst, "tmp.note", space="personal", purge_sessions="linked")
    assert f_link["erasure_proof"]["verified_zero_bytes"] is False and f_link["erasure_proof"]["pending_session_scrubs"] >= 1
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        rows = scon.execute("SELECT content FROM messages WHERE session_fk = 'import:new1'").fetchall()
    finally:
        scon.close()
    assert len(rows) == 1 and "OrchidKeep" in rows[0][0]


def test_p0_1_unlinked_linked_forget_preserves_existing_unrelated_chat_across_import(tmp_path: Path):
    """v1 Pass 4 P0-1: Unlinked linked forget of 'West End' preserves unrelated sourdough chat across later import."""
    inst = make_vault(tmp_path, "west_end")
    import_session(inst, tmp_path, [{"role": "user", "content": "Pick up sourdough bread in West End tomorrow"}], session_id="shop")
    ledger.remember(inst, key="office.suburb", value="West End", space="personal", confirmed=True)
    assert ledger.forget(inst, "office.suburb", space="personal", purge_sessions="linked")["erasure_proof"]["sessions_scrubbed"] == 0
    _import_other(inst, tmp_path, content="Unrelated coffee meeting")
    assert len(search_sessions(inst, "sourdough bread")) == 1 and len(search_sessions(inst, "West End")) == 1


def test_p0_2_duplicate_explicit_ids_reversed_on_reimport_delete_only_secret(tmp_path: Path):
    """v1 Pass 4 P0-2: Order-independent duplicate explicit IDs delete only promoted secret after reorder (JSONL & Claude)."""
    inst = make_vault(tmp_path, "rev_jsonl")
    m_sec = {"id": "dup", "role": "user", "content": "Promoted secret AmberVault77"}
    m_keep = {"id": "dup", "role": "user", "content": "Unrelated garden note Sunflower"}
    import_session(inst, tmp_path, [m_sec, m_keep])
    ledger.remember(inst, key="sec.v", value="AmberVault77", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [m_keep, m_sec])
    assert ledger.forget(inst, "sec.v", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "AmberVault77") == [] and len(search_sessions(inst, "Sunflower")) == 1

    inst2 = make_vault(tmp_path, "rev_claude")
    claude_root = tmp_path / "cl" / "claude"
    cf = claude_root / "-tmp-proj" / "c1.jsonl"
    cf.parent.mkdir(parents=True)
    roots = harness_roots(tmp_path, claude=claude_root)
    cf.write_text(claude_line("Promoted secret JadeVault88", session_id="c1", uuid="dup", ts="2026-09-01T10:00:00Z") + "\n" + claude_line("Unrelated cycling route Riverloop", session_id="c1", uuid="dup", ts="2026-09-01T10:01:00Z") + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=roots, force=True)
    ledger.remember(inst2, key="sec.c", value="JadeVault88", space="personal", confirmed=True, source_location="claude:c1#1")
    cf.write_text(claude_line("Unrelated cycling route Riverloop", session_id="c1", uuid="dup", ts="2026-09-01T10:00:00Z") + "\n" + claude_line("Promoted secret JadeVault88", session_id="c1", uuid="dup", ts="2026-09-01T10:01:00Z") + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=roots, force=True)
    assert ledger.forget(inst2, "sec.c", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "JadeVault88") == [] and len(search_sessions(inst2, "Riverloop")) == 1


def test_p0_3_and_p0_4_session_forget_explicit_linked_no_escalation_and_mid_lock_recovery(tmp_path: Path, monkeypatch):
    """v1 Pass 4 P0-3/4: Explicit linked retry never escalates prior matching/all; mid-forget lock preserves matching recovery."""
    j_m = write_jsonl(
        tmp_path / "m.jsonl",
        [
            {"session_id": "t1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "CoralReef55"}]},
            {"session_id": "t2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Copy of CoralReef55"}]},
        ],
    )
    inst1 = make_vault(tmp_path, "no_esc_m")
    import_sessions_jsonl(inst1, j_m)
    with hold_db_lock(inst1 / "sessions.sqlite3"):
        ledger.forget(inst1, "import:t1", purge_sessions="matching")
    r_linked = ledger.forget(inst1, "import:t1", purge_sessions="linked")
    assert r_linked["erasure_proof"]["pending_session_scrubs"] >= 1 and r_linked["erasure_proof"]["verified_zero_bytes"] is False
    scon1 = sqlite3.connect(str(inst1 / "sessions.sqlite3"))
    try:
        assert scon1.execute("SELECT count(*) FROM messages WHERE session_fk = 'import:t2'").fetchone()[0] == 1
    finally:
        scon1.close()

    inst2 = make_vault(tmp_path, "no_clr_all")
    import_sessions_jsonl(inst2, j_m)
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "import:t1", purge_sessions="all")
    r_l2 = ledger.forget(inst2, "import:t1", purge_sessions="linked")
    assert r_l2["erasure_proof"]["pending_session_scrubs"] >= 1 and r_l2["erasure_proof"]["verified_zero_bytes"] is False

    inst3 = make_vault(tmp_path, "mid_lock")
    j_ind = write_jsonl(
        tmp_path / "ind.jsonl",
        [
            {"session_id": "orig", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Indigo"}]},
            {"session_id": "dup", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Duplicate Indigo here"}]},
        ],
    )
    import_sessions_jsonl(inst3, j_ind)
    orig_scrub, fail_once = sstore.scrub_sessions_for_forget, {"flag": True}

    def locked_once(*args, **kwargs):
        if fail_once["flag"]:
            fail_once["flag"] = False
            raise sqlite3.OperationalError("database is locked")
        return orig_scrub(*args, **kwargs)

    monkeypatch.setattr(sstore, "scrub_sessions_for_forget", locked_once)
    f_mid = ledger.forget(inst3, "import:orig", purge_sessions="matching")
    assert f_mid["physical_scrub_complete"] is False and f_mid["erasure_proof"]["pending_session_scrubs"] >= 1 and f_mid["erasure_proof"]["verified_zero_bytes"] is False
    f_retry = ledger.forget(inst3, "import:orig", purge_sessions="matching")
    assert f_retry["physical_scrub_complete"] is True and f_retry["erasure_proof"]["pending_session_scrubs"] == 0 and f_retry["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst3, "Indigo") == []


def test_p0_5_p0_6_p0_7_alpha_digit_retry_msg_key_scan_restored_title_and_backfill_hash(tmp_path: Path):
    """v1 Pass 4 P0-5..7: Whole-session retry catches alpha-digit & msg_key copy; restored archive scrubs title; retry backfills hash."""
    inst = make_vault(tmp_path, "orchid")
    j1 = write_jsonl(
        tmp_path / "o.jsonl",
        [
            {"session_id": "a", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "m1", "role": "user", "content": "Tag is BlueOrchidVault2027"}, {"msg_key": "m2", "role": "user", "content": "Keep sunny walk"}]},
            {"session_id": "b", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "BlueOrchidVault", "role": "user", "content": "Innocent body"}]},
        ],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "proj.tag", space="personal")
    r2 = ledger.forget_scoped(inst, space="personal", target_id="proj.tag")
    assert search_sessions(inst, "BlueOrchidVault2027") == [] and len(search_sessions(inst, "sunny walk")) == 1
    assert r2["erasure_proof"]["verified_zero_bytes"] is False and "sessions.sqlite3" in r2["erasure_proof"]["residual_files"]

    inst2 = make_vault(tmp_path, "title_s")
    import_session(inst2, tmp_path, [{"msg_key": "k1", "role": "user", "content": "Secret SapphireVault99 kickoff"}, {"msg_key": "k2", "role": "user", "content": "Weekly groceries list"}], session_id="mix", title="Secret SapphireVault99 kickoff")
    ledger.remember(inst2, key="v.code", value="SapphireVault99", space="personal", confirmed=True, source_location="import:mix#1")
    pre = tmp_path / "pre_sess.sqlite3"
    shutil.copy2(inst2 / "sessions.sqlite3", pre)
    assert ledger.forget(inst2, "v.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    restore_sessions_db(inst2, pre)
    hits_g = search_sessions(inst2, "groceries")
    assert len(hits_g) == 1 and "SapphireVault99" not in json.dumps(hits_g)

    inst3 = make_vault(tmp_path, "bf_hash")
    import_session(inst3, tmp_path, [{"id": "a1", "role": "user", "content": "Keep chat"}, {"id": "a2", "role": "user", "content": "Indigo"}])
    ledger.remember(inst3, key="c.ind", value="Indigo", space="personal", confirmed=True, source_location="import:s1#2")
    with hold_db_lock(inst3 / "sessions.sqlite3"):
        ledger.forget(inst3, "c.ind", space="personal")
    _import_other(inst3, tmp_path, sid="u", content="Unrelated")
    r_bf = ledger.forget_scoped(inst3, space="personal", target_id="c.ind")
    assert r_bf["erasure_proof"]["pending_session_scrubs"] == 0 and r_bf["erasure_proof"]["residual_hits"] == 0
    assert r_bf["erasure_proof"]["erasure_status"] == "not_checked" and r_bf["erasure_proof"]["verified_zero_bytes"] is False
    remove_sessions_archive(inst3)
    import_session(inst3, tmp_path, [{"id": "z1", "role": "user", "content": "Keep chat"}, {"id": "z2", "role": "user", "content": "Indigo"}])
    assert search_sessions(inst3, "Indigo") == []


def test_p0_1_linked_promoted_forget_preserves_unrelated_chats_across_imports(tmp_path: Path):
    """v1 Pass 5 P0-1: Linked forget of promoted 'West End' preserves unrelated bakery chat across imports."""
    inst = make_vault(tmp_path, "p01")
    j = write_jsonl(
        tmp_path / "we.jsonl",
        [
            {"session_id": "office", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Our office is in West End."}, {"id": "o2", "role": "user", "content": "Lunch plan is tacos."}]},
            {"session_id": "bakery", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Best sourdough bakery in West End."}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="office.suburb", value="West End", space="personal", confirmed=True, source_location="import:office#1")
    fgt = ledger.forget(inst, "office.suburb", space="personal", purge_sessions="linked")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1 and any("import:bakery" in m for m in fgt["erasure_proof"]["unlinked_session_matches"])
    assert [h["session_id"] for h in search_sessions(inst, "West End")] == ["import:bakery"]
    _import_other(inst, tmp_path, sid="extra", content="Weekend hike", started_at="2026-09-03T10:00:00Z")
    assert [h["session_id"] for h in search_sessions(inst, "West End")] == ["import:bakery"] and get_session(inst, "import:bakery")["found"] is True


def test_p0_2_duplicate_id_append_jsonl_and_claude(tmp_path: Path):
    """v1 Pass 5 P0-2: Promoting single id='dup' then appending second id='dup' erases only original turn (JSONL & Claude)."""
    inst = make_vault(tmp_path, "dup_j")
    import_session(inst, tmp_path, [{"id": "dup", "role": "user", "content": "Paint is Indigo"}])
    ledger.remember(inst, key="paint.color", value="Indigo", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "dup", "role": "user", "content": "Paint is Indigo"}, {"id": "dup", "role": "user", "content": "Paint is Cobalt"}])
    fgt = ledger.forget(inst, "paint.color", space="personal")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1 and fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Indigo") == [] and len(search_sessions(inst, "Cobalt")) == 1

    inst2 = make_vault(tmp_path, "dup_c")
    claude_root = tmp_path / "cl" / "claude"
    cf = claude_root / "-tmp-p" / "c1.jsonl"
    cf.parent.mkdir(parents=True)
    roots = harness_roots(tmp_path, claude=claude_root)
    l1 = claude_line("Paint is Indigo", session_id="c1", uuid="dup", ts="2026-09-01T10:00:00Z", cwd="/tmp/p")
    l2 = claude_line("Paint is Cobalt", session_id="c1", uuid="dup", ts="2026-09-01T10:01:00Z", cwd="/tmp/p")
    cf.write_text(l1 + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=roots, force=True)
    ledger.remember(inst2, key="paint.color", value="Indigo", space="personal", confirmed=True, source_location="claude:c1#1")
    cf.write_text(l1 + "\n" + l2 + "\n", encoding="utf-8")
    sync_sessions(inst2, roots=roots, force=True)
    fgt2 = ledger.forget(inst2, "paint.color", space="personal")
    assert fgt2["erasure_proof"]["turns_scrubbed"] == 1 and fgt2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "Indigo") == [] and len(search_sessions(inst2, "Cobalt")) == 1


def test_p0_3_read_lock_timeout_during_matching_session_forget(tmp_path: Path, monkeypatch):
    """v1 Pass 5 P0-3: Exclusive lock blocking collect_session_canaries during matching session forget still scrubs duplicate Magenta."""
    inst = make_vault(tmp_path, "p03")
    j = write_jsonl(
        tmp_path / "m.jsonl",
        [
            {"session_id": "orig", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Magenta"}]},
            {"session_id": "dup", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Duplicate copy says Magenta"}]},
            {"session_id": "keep", "started_at": "2026-09-03T10:00:00Z", "messages": [{"role": "user", "content": "Ordinary picnic notes"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="art.pigment", value="Special pigment", space="personal", confirmed=True, source_location="import:orig#1")

    locked_ev, release_ev, released_ev, timed_out = threading.Event(), threading.Event(), threading.Event(), {"seen": False}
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

    def _hold_exclusive() -> None:
        with hold_db_lock(inst / "sessions.sqlite3", locking_mode_exclusive=True):
            locked_ev.set()
            release_ev.wait(timeout=5.0)
        released_ev.set()

    t = threading.Thread(target=_hold_exclusive, daemon=True)
    t.start()
    assert locked_ev.wait(timeout=2.0)
    res = ledger.forget(inst, "import:orig", purge_sessions="matching")
    t.join(timeout=5.0)
    assert timed_out["seen"] is True and res["erasure_proof"]["verified_zero_bytes"] is True and res["erasure_proof"]["pending_session_scrubs"] == 0
    assert search_sessions(inst, "Magenta") == [] and len(search_sessions(inst, "picnic")) == 1
    assert_erased_bytes(inst, "magenta", files=("sessions.sqlite3",))


def test_p0_4_and_p0_5_substring_retry_and_metadata_cwds_and_msg_key_scan(tmp_path: Path):
    """v1 Pass 5 P0-4/5: Whole-session retry scrubs alpha-alpha substring; secondary cwds_json & msg_key leaks fail verification."""
    inst = make_vault(tmp_path, "p04")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Tag is BlueOrchidVaultArchive"}, {"id": "m2", "role": "user", "content": "Keep sunny walk"}], session_id="a")
    ledger.remember(inst, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst / "sessions.sqlite3"):
        assert ledger.forget(inst, "proj.tag", space="personal")["erasure_proof"]["verified_zero_bytes"] is False
    f2 = ledger.forget_scoped(inst, space="personal", target_id="proj.tag")
    assert search_sessions(inst, "BlueOrchidVaultArchive") == [] and len(search_sessions(inst, "sunny walk")) == 1
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert_erased_bytes(inst, "blueorchidvault", files=("sessions.sqlite3",))

    inst2 = make_vault(tmp_path, "p05_cwd")
    j2 = write_jsonl(
        tmp_path / "c2.jsonl",
        [
            {"session_id": "a", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Tag is BlueOrchidVault"}, {"id": "m2", "role": "user", "content": "Keep chat"}]},
            {"session_id": "b", "started_at": "2026-09-02T10:00:00Z", "cwd": "/tmp/neutral", "messages": [{"id": "b1", "role": "user", "cwd": "/tmp/BlueOrchidVault", "content": "Innocent body"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "proj.tag", space="personal")
    r_cwd = ledger.forget_scoped(inst2, space="personal", target_id="proj.tag")
    assert r_cwd["erasure_proof"]["verified_zero_bytes"] is False and "sessions.sqlite3" in r_cwd["erasure_proof"]["residual_files"]

    inst3 = make_vault(tmp_path, "p05_mk")
    import_session(inst3, tmp_path, [{"id": "BlueOrchidVault", "role": "user", "content": "Tag is BlueOrchidVault"}, {"id": "m2", "role": "user", "content": "Keep chat"}], session_id="a")
    ledger.remember(inst3, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a#1")
    with hold_db_lock(inst3 / "sessions.sqlite3"):
        ledger.forget(inst3, "proj.tag", space="personal")
    r_mk = ledger.forget_scoped(inst3, space="personal", target_id="proj.tag")
    assert r_mk["erasure_proof"]["verified_zero_bytes"] is False and "sessions.sqlite3" in r_mk["erasure_proof"]["residual_files"]


def test_p0_6_mixed_explicit_and_whole_session_links(tmp_path: Path):
    """v1 Pass 5 P0-6: Topic-forgetting facts linked to import:combo#1 and import:combo deletes paraphrased turn #1."""
    inst = make_vault(tmp_path, "p06")
    import_session(inst, tmp_path, [{"id": "t1", "role": "user", "content": "Backyard shutoff handle sits behind the lemon tree."}, {"id": "t2", "role": "user", "content": "Completely unrelated weekend weather chat."}], session_id="combo")
    ledger.remember(inst, key="garden.valve", value="Irrigation control", space="personal", confirmed=True, source_location="import:combo#1")
    ledger.remember(inst, key="garden.hose", value="Brass nozzle", space="personal", confirmed=True, source_location="import:combo")
    res = ledger.forget_scoped(inst, topic="garden", space="personal")
    assert res["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst, "lemon tree") == [] and len(search_sessions(inst, "weekend weather")) == 1


def test_p0_7_ledger_only_recovery_when_archive_removed_before_retry(tmp_path: Path):
    """v1 Pass 5 P0-7: Locked linked forget -> unrelated import -> archive removed before retry -> honest not_checked + changed-ID blocked."""
    inst = make_vault(tmp_path, "p07")
    import_session(inst, tmp_path, [{"id": "a1", "role": "user", "content": "Keep ordinary chat"}, {"id": "a2", "role": "user", "content": "Magenta"}])
    ledger.remember(inst, key="c.mag", value="Magenta", space="personal", confirmed=True, source_location="import:s1#2")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "c.mag", space="personal")
    _import_other(inst, tmp_path, sid="u", content="Unrelated")
    remove_sessions_archive(inst)
    r_ret = ledger.forget_scoped(inst, space="personal", target_id="c.mag")
    assert r_ret["erasure_proof"]["verified_zero_bytes"] is False and r_ret["erasure_proof"]["erasure_status"] == "not_checked" and r_ret["erasure_proof"]["pending_session_scrubs"] == 0

    import_session(inst, tmp_path, [{"id": "z1", "role": "user", "content": "Keep ordinary chat"}, {"id": "z2", "role": "user", "content": "Magenta"}])
    assert search_sessions(inst, "Magenta") == [] and len(search_sessions(inst, "ordinary chat")) == 1


def test_p0_1_turn_identity_edits_dup_removal_and_identical_explicit_id(tmp_path: Path):
    """v1 Pass 6 P0-1: Edited unique ID (JSONL & Claude), removed competing duplicate ID, appended identical explicit-ID 'yes'."""
    inst = make_vault(tmp_path, "edit_j")
    import_session(inst, tmp_path, [{"id": "dup", "role": "user", "content": "LemonTreeCottage"}])
    ledger.remember(inst, key="home.name", value="Primary house", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "dup", "role": "user", "content": "LemonTreeCottage with veranda"}])
    assert ledger.forget(inst, "home.name", space="personal")["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst, "LemonTreeCottage") == []

    inst_c = make_vault(tmp_path, "edit_c")
    claude_root = tmp_path / "cl" / "claude"
    cf = claude_root / "-tmp-p" / "c1.jsonl"
    cf.parent.mkdir(parents=True)
    roots = harness_roots(tmp_path, claude=claude_root)
    cf.write_text(claude_line("LemonTreeCottage", session_id="c1", uuid="dup", ts="2026-09-01T10:00:00Z", cwd="/tmp/p") + "\n", encoding="utf-8")
    sync_sessions(inst_c, roots=roots, force=True)
    ledger.remember(inst_c, key="home.name", value="Primary house", space="personal", confirmed=True, source_location="claude:c1#1")
    cf.write_text(claude_line("LemonTreeCottage with veranda", session_id="c1", uuid="dup", ts="2026-09-01T10:00:00Z", cwd="/tmp/p") + "\n", encoding="utf-8")
    sync_sessions(inst_c, roots=roots, force=True)
    assert ledger.forget(inst_c, "home.name", space="personal")["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst_c, "LemonTreeCottage") == []

    inst2 = make_vault(tmp_path, "rem_dup")
    import_session(inst2, tmp_path, [{"id": "dup", "role": "user", "content": "LemonTreeCottage"}, {"id": "dup", "role": "user", "content": "Competing note"}], session_id="s2")
    ledger.remember(inst2, key="home.name", value="Primary house", space="personal", confirmed=True, source_location="import:s2#1")
    import_session(inst2, tmp_path, [{"id": "dup", "role": "user", "content": "LemonTreeCottage"}], session_id="s2")
    assert ledger.forget(inst2, "home.name", space="personal")["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst2, "LemonTreeCottage") == []

    inst3 = make_vault(tmp_path, "dup_yes_id")
    import_session(inst3, tmp_path, [{"id": "dup", "role": "user", "content": "yes"}], session_id="sy")
    ledger.remember(inst3, key="ans.one", value="yes", space="personal", confirmed=True, source_location="import:sy#1")
    import_session(inst3, tmp_path, [{"id": "dup", "role": "user", "content": "yes"}, {"id": "dup", "role": "user", "content": "yes"}, {"id": "keep", "role": "user", "content": "keep note"}], session_id="sy")
    assert ledger.forget(inst3, "ans.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    assert [m["content"] for m in get_session(inst3, "import:sy")["item"]["messages"]] == ["yes", "keep note"]


def test_p0_2_and_p0_3_same_session_turn_preserved_and_pending_linked_never_becomes_global(tmp_path: Path):
    """v1 Pass 6 P0-2, P0-3: Linked forget preserves unrelated turn in same session; drained pending linked never creates global tombstone."""
    inst = make_vault(tmp_path, "milton")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Office is in Milton"}, {"id": "m2", "role": "user", "content": "Milton bakery makes sourdough"}], session_id="mix")
    ledger.remember(inst, key="office.suburb", value="Milton", space="personal", confirmed=True, source_location="import:mix#1")
    fgt = ledger.forget(inst, "office.suburb", space="personal", purge_sessions="linked")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1 and any("import:mix#2" in m for m in fgt["erasure_proof"]["unlinked_session_matches"])
    assert len(search_sessions(inst, "sourdough")) == 1
    _import_other(inst, tmp_path, sid="u", content="Hike")
    assert len(search_sessions(inst, "sourdough")) == 1 and len(search_sessions(inst, "Milton")) == 1

    inst2 = make_vault(tmp_path, "pend_we")
    j2 = write_jsonl(
        tmp_path / "we.jsonl",
        [
            {"session_id": "off", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Office in West End"}]},
            {"session_id": "bak", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Bakery in West End"}]},
            {"session_id": "sun", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "s1", "role": "user", "content": "Growing Sunflower seeds"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="office.area", value="West End", space="personal", confirmed=True, source_location="import:off#1")
    ledger.remember(inst2, key="garden.flower", value="Sunflower", space="personal", confirmed=True)
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "office.area", space="personal", purge_sessions="linked")
    assert ledger.forget(inst2, "garden.flower", space="personal", purge_sessions="matching")["erasure_proof"]["pending_session_scrubs"] == 0
    assert search_sessions(inst2, "Sunflower") == []
    _import_other(inst2, tmp_path, sid="u", content="Hike")
    assert [h["session_id"] for h in search_sessions(inst2, "West End")] == ["import:bak"]


def test_p0_4_and_p1_8_per_target_batch_hints_combined_selectors_and_locked_retry_hints(tmp_path: Path):
    """v1 Pass 6 P0-4, P1-8: Per-target batch hints stay isolated, mismatched selectors don't consume hints, locked retries keep hints."""
    inst = make_vault(tmp_path, "batch_h")
    j = write_jsonl(
        tmp_path / "g.jsonl",
        [
            {"session_id": "c_left", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Left tag AmberKite77"}]},
            {"session_id": "c_right", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Right tag CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="garden.left", value="AmberKite77", space="personal", confirmed=True)
    ledger.remember(inst, key="garden.right", value="CoralWren99", space="personal", confirmed=True)
    r_top = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    assert any("import:c_left" in m for m in r_top["erasure_proof"]["unlinked_session_matches"])
    assert any("import:c_right" in m for m in r_top["erasure_proof"]["unlinked_session_matches"])

    assert ledger.forget_scoped(inst, target_id="garden.left", topic="unrelated", space="personal", purge_sessions="matching")["status"] == "no_match"
    assert len(search_sessions(inst, "AmberKite77")) == 1 and len(search_sessions(inst, "CoralWren99")) == 1

    assert ledger.forget(inst, "garden.left", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "AmberKite77") == [] and len(search_sessions(inst, "CoralWren99")) == 1

    inst2 = make_vault(tmp_path, "retry_h")
    j2 = write_jsonl(
        tmp_path / "rh.jsonl",
        [
            {"session_id": "linked_s", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "l1", "role": "user", "content": "Promoted AmberKite77"}]},
            {"session_id": "unlinked_s", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "u1", "role": "user", "content": "Unlinked copy AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="tag.kite", value="AmberKite77", space="personal", confirmed=True, source_location="import:linked_s#1")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "tag.kite", space="personal", purge_sessions="linked")
    assert any("import:unlinked_s" in m for m in ledger.forget_scoped(inst2, space="personal", target_id="tag.kite", purge_sessions="linked")["erasure_proof"]["unlinked_session_matches"])
    r_m = ledger.forget_scoped(inst2, space="personal", target_id="tag.kite", purge_sessions="matching")
    assert r_m["erasure_proof"]["turns_scrubbed"] == 1 and r_m["erasure_proof"]["verified_zero_bytes"] is True and search_sessions(inst2, "AmberKite77") == []


def test_p0_5_p0_6_p0_7_multiword_retry_unicode_cwd_tentative_subject_and_archive_loss_resurrection(tmp_path: Path):
    """v1 Pass 6 P0-5, P0-6, P0-7: Multi-word substring retry, JSON-escaped CaféOrchidVault cwd, tentative subject, archive-loss protection."""
    inst = make_vault(tmp_path, "multi_w")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Tag is BlueOrchidVault"}, {"id": "m2", "role": "user", "content": "My BlueOrchidVaultArchive entry"}, {"id": "m3", "role": "user", "content": "Keep unrelated walk"}], session_id="a")
    ledger.remember(inst, key="proj.name", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "proj.name", space="personal")
    r2 = ledger.forget_scoped(inst, space="personal", target_id="proj.name")
    assert search_sessions(inst, "BlueOrchidVault") == [] and search_sessions(inst, "BlueOrchidVaultArchive") == []
    assert len(search_sessions(inst, "unrelated walk")) == 1 and r2["erasure_proof"]["verified_zero_bytes"] is True

    inst2 = make_vault(tmp_path, "cafe")
    j2 = write_jsonl(
        tmp_path / "cafe.jsonl",
        [
            {"session_id": "a", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "CaféOrchidVault"}]},
            {"session_id": "b", "started_at": "2026-09-02T10:00:00Z", "cwd": "/tmp/neutral", "messages": [{"id": "b1", "role": "user", "cwd": "/tmp/CaféOrchidVault", "content": "Innocent body"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="cafe.tag", value="CaféOrchidVault", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "cafe.tag", space="personal")
    rc = ledger.forget_scoped(inst2, space="personal", target_id="cafe.tag")
    assert rc["erasure_proof"]["verified_zero_bytes"] is False and "sessions.sqlite3" in rc["erasure_proof"]["residual_files"]

    inst3 = make_vault(tmp_path, "tent_subj")
    import_session(inst3, tmp_path, [{"id": "m1", "role": "user", "content": "BlueOrchidVault"}], session_id="a")
    ledger.remember(inst3, key="p.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    ledger.remember(inst3, "Unrelated tentative body", kind="note", subject="blueorchidvault", space="personal", confirmed=False, epistemic="tentative")
    with hold_db_lock(inst3 / "sessions.sqlite3"):
        ledger.forget(inst3, "p.tag", space="personal")
    rt = ledger.forget_scoped(inst3, space="personal", target_id="p.tag")
    assert rt["erasure_proof"]["verified_zero_bytes"] is False and "brain.sqlite3" in rt["erasure_proof"]["residual_files"]

    inst4 = make_vault(tmp_path, "arch_loss")
    import_session(inst4, tmp_path, [{"id": "m1", "role": "user", "content": "BlueOrchidVaultArchive"}, {"id": "m2", "role": "user", "content": "Project name MeadowCreek"}, {"id": "m3", "role": "user", "content": "Keep ordinary line"}])
    ledger.remember(inst4, key="p.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst4, key="p.code", value="Development codename", space="personal", confirmed=True, source_location="import:s1#2")
    with hold_db_lock(inst4 / "sessions.sqlite3"):
        ledger.forget(inst4, "p.tag", space="personal")
        ledger.forget(inst4, "p.code", space="personal")
    remove_sessions_archive(inst4)
    ledger.forget_scoped(inst4, space="personal", target_id="p.tag")
    import_session(inst4, tmp_path, [{"id": "new1", "role": "user", "content": "BlueOrchidVaultArchive"}, {"id": "new2", "role": "user", "content": "Project name MeadowCreek"}, {"id": "new3", "role": "user", "content": "Keep ordinary line"}])
    assert search_sessions(inst4, "BlueOrchidVaultArchive") == [] and search_sessions(inst4, "MeadowCreek") == [] and len(search_sessions(inst4, "ordinary line")) == 1


def test_p0_1_and_p0_2_grok_positional_shift_and_changed_id_before_forget(tmp_path: Path):
    """v1 Pass 7 P0-1, P0-2: Grok shift preserves unrelated Dentist turn; changed ID before forget still scrubs promoted MeadowCreek."""
    inst = make_vault(tmp_path, "grok_shift")
    groot = tmp_path / "gr" / "grok"
    gf = groot / "g1" / "chat_history.jsonl"
    rows = [{"type": "user", "content": "Opener greeting"}, {"type": "user", "content": "Project name MeadowCreek"}, {"type": "user", "content": "Dentist appointment Friday"}]
    write_jsonl(gf, rows)
    roots = harness_roots(tmp_path, grok=groot)
    sync_sessions(inst, roots=roots, force=True)
    ledger.remember(inst, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="grok:g1#2")
    write_jsonl(gf, rows[1:])
    sync_sessions(inst, roots=roots, force=True)
    assert ledger.forget(inst, "proj.code", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "MeadowCreek") == [] and len(search_sessions(inst, "Dentist")) == 1
    assert_erased_bytes(inst, "meadowcreek", files=("sessions.sqlite3",))

    inst2 = make_vault(tmp_path, "ch_before")
    import_session(inst2, tmp_path, [{"id": "old-id", "role": "user", "content": "Project name MeadowCreek"}])
    ledger.remember(inst2, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst2, tmp_path, [{"id": "new-id", "role": "user", "content": "Project name MeadowCreek"}])
    fgt2 = ledger.forget(inst2, "proj.code", space="personal")
    assert fgt2["erasure_proof"]["turns_scrubbed"] == 1 and fgt2["erasure_proof"]["verified_zero_bytes"] is True and search_sessions(inst2, "MeadowCreek") == []
    assert_erased_bytes(inst2, "meadowcreek", files=("sessions.sqlite3",))


def test_p0_3_p0_4_p1_4_topic_hint_zero_plaintext_project_desc_decode_and_hint_key_collision(tmp_path: Path):
    """v1 Pass 7 P0-3, P0-4, P1-4: Topic hints store zero plaintext; projects.description caught on retry; hint keys never collide."""
    inst = make_vault(tmp_path, "thint")
    import_session(inst, tmp_path, [{"role": "user", "content": "Copy of AmberKite77"}], session_id="u1")
    ledger.remember(inst, key="k.amber", value="AmberKite77", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="amberkite77", space="personal", purge_sessions="linked")
    assert ledger.forget(inst, "k.amber", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert_erased_bytes(inst, "amberkite77", files=("brain.sqlite3", "sessions.sqlite3"))

    inst2 = make_vault(tmp_path, "pdesc")
    con = store.connect_rw(inst2)
    try:
        con.execute("UPDATE projects SET description = 'Contains BlueOrchidVault secret' WHERE id = 'general'")
        con.commit()
    finally:
        con.close()
    import_session(inst2, tmp_path, [{"id": "m1", "role": "user", "content": "Paraphrased meeting notes"}], session_id="a")
    ledger.remember(inst2, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a#1")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "proj.tag", space="personal")
    r_pd = ledger.forget_scoped(inst2, space="personal", target_id="proj.tag")
    assert r_pd["erasure_proof"]["verified_zero_bytes"] is False and "brain.sqlite3" in r_pd["erasure_proof"]["residual_files"]

    inst3 = make_vault(tmp_path, "hcoll")
    import_session(inst3, tmp_path, [{"role": "user", "content": "Left tag AmberKite77"}], session_id="gl")
    ledger.remember(inst3, key="garden.left", value="AmberKite77", space="personal", confirmed=True)
    ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
    assert ledger.forget_scoped(inst3, target_id="garden.left:topic:garden", space="personal", purge_sessions="matching")["status"] == "no_match"
    assert len(search_sessions(inst3, "AmberKite77")) == 1


def test_p0_5_p0_6_p0_7_long_msg_long_canary_and_batch_whole_session_links(tmp_path: Path):
    """v1 Pass 7 P0-5, P0-6, P0-7: >65KB message scrubbed on retry; >256-char canary doesn't over-delete; batch whole-session links isolated."""
    inst = make_vault(tmp_path, "long_m")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Tag is BlueOrchidVault"}, {"id": "m2", "role": "user", "content": ("x" * 65540) + " BlueOrchidVaultArchive"}, {"id": "m3", "role": "user", "content": "Keep calm note"}], session_id="a")
    ledger.remember(inst, key="proj.name", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "proj.name", space="personal")
    r_lm = ledger.forget_scoped(inst, space="personal", target_id="proj.name")
    assert search_sessions(inst, "BlueOrchidVaultArchive") == [] and len(search_sessions(inst, "calm note")) == 1 and r_lm["erasure_proof"]["verified_zero_bytes"] is True

    inst2 = make_vault(tmp_path, "long_c")
    long_val = ("z" * 120) + " " + ("b" * 151)
    j2 = write_jsonl(
        tmp_path / "lc.jsonl",
        [
            {"session_id": "hit", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": f"Exact: {long_val}"}]},
            {"session_id": "safe", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": ("z" * 120) + " Other report"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="doc.blob", value=long_val, space="personal", confirmed=True)
    ledger.forget(inst2, "doc.blob", space="personal", purge_sessions="linked")
    assert ledger.forget(inst2, "doc.blob", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "b" * 151) == [] and len(search_sessions(inst2, "Other report")) == 1

    inst3 = make_vault(tmp_path, "batch_w")
    j3 = write_jsonl(
        tmp_path / "bw.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "Left tag AmberKite77"}, {"id": "a2", "role": "user", "content": "Unrelated mention of CoralWren99 in A"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Right tag CoralWren99"}, {"id": "b2", "role": "user", "content": "Unrelated mention of AmberKite77 in B"}]},
        ],
    )
    import_sessions_jsonl(inst3, j3)
    ledger.remember(inst3, key="garden.left", value="AmberKite77", space="personal", confirmed=True, source_location="import:A")
    ledger.remember(inst3, key="garden.right", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    assert ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")["erasure_proof"]["turns_scrubbed"] == 2
    assert [h["session_id"] for h in search_sessions(inst3, "CoralWren99")] == ["import:A"]
    assert [h["session_id"] for h in search_sessions(inst3, "AmberKite77")] == ["import:B"]


def test_p0_8_p0_9_p1_1_p1_2_p1_3_echo_retry_identical_nontrivial_future_turns_contextual_slot_and_direct_matching(tmp_path: Path):
    """v1 Pass 7 P0-8, P0-9, P1-1, P1-2, P1-3: Echo guard on retry, identical nontrivial sibling, future turns allowed, contextual slot, 1-step matching."""
    inst1 = make_vault(tmp_path, "echo_r")
    claude_root = tmp_path / "cl1" / "claude"
    cf = claude_root / "-tmp-p" / "live-1.jsonl"
    cf.parent.mkdir(parents=True)
    roots = harness_roots(tmp_path, claude=claude_root)
    cf.write_text(claude_line("Hiking notes", session_id="live-1", uuid="u1", ts="2026-12-30T09:00:00Z", cwd="/tmp/p") + "\n" + claude_line("My mobile is 0400 123 456", session_id="live-1", uuid="u2", ts="2026-12-30T09:01:00Z", cwd="/tmp/p") + "\n", encoding="utf-8")
    sync_sessions(inst1, roots=roots, force=True)
    ledger.remember(inst1, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_location="claude:live-1#2")
    with hold_db_lock(inst1 / "sessions.sqlite3"):
        ledger.forget(inst1, "user.phone", space="personal")
    assert ledger.forget(inst1, "user.phone", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    cf.write_text(cf.read_text(encoding="utf-8") + claude_line("Done, I forgot 0400 123 456.", session_id="live-1", uuid="a3", ts="2026-12-30T09:02:00Z", cwd="/tmp/p", role="assistant") + "\n", encoding="utf-8")
    sync_sessions(inst1, roots=roots, force=True)
    assert search_sessions(inst1, "0400 123 456") == []
    assert_erased_bytes(inst1, "0400 123 456", files=("sessions.sqlite3",))

    inst2 = make_vault(tmp_path, "dup_nt")
    import_session(inst2, tmp_path, [{"id": "dup", "role": "user", "content": "Please continue"}], session_id="snt")
    ledger.remember(inst2, key="prompt.one", value="Please continue", space="personal", confirmed=True, source_location="import:snt#1")
    import_session(inst2, tmp_path, [{"id": "dup", "role": "user", "content": "Please continue"}, {"id": "dup", "role": "user", "content": "Please continue"}], session_id="snt")
    assert ledger.forget(inst2, "prompt.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    assert len(search_sessions(inst2, "Please continue")) == 1
    _import_other(inst2, tmp_path, sid="u", content="Hike")
    assert len(search_sessions(inst2, "Please continue")) == 1 and len(get_session(inst2, "import:snt")["item"]["messages"]) == 1

    inst3 = make_vault(tmp_path, "single_t")
    import_session(inst3, tmp_path, [{"id": "t1", "role": "user", "content": "Temporary locker Quartz88"}], session_id="chat1")
    ledger.remember(inst3, key="temp.locker", value="Quartz88", space="personal", confirmed=True, source_location="import:chat1#1")
    assert ledger.forget(inst3, "temp.locker", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst3, tmp_path, [{"id": "t1", "role": "user", "content": "Temporary locker Quartz88"}, {"id": "t2", "role": "user", "content": "Dentist appointment next Wednesday"}], session_id="chat1")
    assert search_sessions(inst3, "Quartz88") == [] and len(search_sessions(inst3, "Dentist appointment")) == 1

    inst4 = make_vault(tmp_path, "ctx_slot")
    import_session(inst4, tmp_path, [{"role": "user", "content": "For the Brisbane regional partnership planning meeting, Dana is the manager of the sales sponsorship account."}], session_id="sc")
    rn = ledger.remember(inst4, "Dana manages sales sponsorship accounts.", kind="note", subject="sales.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst4, rn["id"], space="personal")
    ans_c = search.recall(inst4, "For the Brisbane regional partnership planning meeting, who is the manager of the sales sponsorship account?", mode="explicit_recall")
    assert ans_c["items"] == [] and "Dana" not in json.dumps(ans_c)

    inst5 = make_vault(tmp_path, "dir_m")
    j_d = write_jsonl(
        tmp_path / "dm.jsonl",
        [
            {"session_id": "s_link", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "l1", "role": "user", "content": "Promoted AmberKite77"}]},
            {"session_id": "s_unlk", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "u1", "role": "user", "content": "Unlinked copy AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst5, j_d)
    ledger.remember(inst5, key="tag.kite", value="AmberKite77", space="personal", confirmed=True, source_location="import:s_link#1")
    with hold_db_lock(inst5 / "sessions.sqlite3"):
        ledger.forget(inst5, "tag.kite", space="personal", purge_sessions="linked")
    r_dm = ledger.forget_scoped(inst5, space="personal", target_id="tag.kite", purge_sessions="matching")
    assert r_dm["erasure_proof"]["verified_zero_bytes"] is True and r_dm["erasure_proof"]["pending_session_scrubs"] == 0 and search_sessions(inst5, "AmberKite77") == []


def test_p0_2_pending_queue_preserves_ref_hmac_on_locked_batch_forget(tmp_path: Path):
    """v1 Pass 8 P0-2: Renaming a paraphrased turn ID before locked two-fact topic forget still scrubs MeadowCreek on retry."""
    inst = make_vault(tmp_path, "pend_hmac")
    j1 = write_jsonl(
        tmp_path / "s1.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "old-id", "role": "user", "content": "Project name MeadowCreek"}]},
            {"session_id": "s2", "started_at": "2026-09-01T11:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Second fact LavenderHills"}]},
        ],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="alpha.one", value="Development codename", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst, key="alpha.two", value="LavenderHills", space="personal", confirmed=True, source_location="import:s2#1")
    import_session(inst, tmp_path, [{"id": "new-id", "role": "user", "content": "Project name MeadowCreek"}])

    with hold_db_lock(inst / "sessions.sqlite3"):
        assert ledger.forget_scoped(inst, topic="alpha", space="personal", purge_sessions="linked")["erasure_proof"]["verified_zero_bytes"] is False
    f2 = ledger.forget_scoped(inst, topic="alpha", space="personal", purge_sessions="linked")
    assert f2["erasure_proof"]["verified_zero_bytes"] is True and search_sessions(inst, "MeadowCreek") == [] and search_sessions(inst, "LavenderHills") == []
    assert_erased_bytes(inst, "meadowcreek", files=("sessions.sqlite3",))


def test_p0_3_locked_retry_hmac_scan_covers_router_toml_and_deadletter(tmp_path: Path):
    """v1 Pass 8 P0-3: Canary in ROUTER.md, brain.toml, or .deadletter.jsonl fails locked retry verification."""
    for fname in ("ROUTER.md", "brain.toml", ".deadletter.jsonl"):
        inst = make_vault(tmp_path, f"scan_{fname.replace('.', '_')}")
        import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Secret is BlueOrchidVault"}])
        ledger.remember(inst, key="sec.label", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:s1#1")
        tp = inst / fname
        tp.write_text((tp.read_text(encoding="utf-8") + "\n# BlueOrchidVault\n") if fname == "brain.toml" else "Note mentioning BlueOrchidVault\n", encoding="utf-8")
        with hold_db_lock(inst / "sessions.sqlite3"):
            ledger.forget(inst, "sec.label", space="personal")
        retry = ledger.forget(inst, "sec.label", space="personal")
        assert retry["erasure_proof"]["verified_zero_bytes"] is False and fname in retry["erasure_proof"]["residual_files"]


def test_p0_4_and_p0_5_identical_siblings_survive_locked_import_and_replaced_id(tmp_path: Path):
    """v1 Pass 8 P0-4, P0-5: Identical siblings survive locked forget + unrelated import AND replaced-ID forget."""
    inst = make_vault(tmp_path, "sib_lock")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Please continue"}])
    ledger.remember(inst, key="cue.one", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Please continue"}, {"id": "m2", "role": "user", "content": "Please continue"}])
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "cue.one", space="personal")
    _import_other(inst, tmp_path, content="Unrelated chat", msg_id="o1")
    ledger.forget(inst, "cue.one", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1

    inst2 = make_vault(tmp_path, "sib_rep")
    import_session(inst2, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
    ledger.remember(inst2, key="cue.a", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst2, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
    ledger.forget(inst2, "cue.a", space="personal")
    assert len(search_sessions(inst2, "Please continue")) == 1
    _import_other(inst2, tmp_path, content="Unrelated chat", msg_id="o1")
    assert len(search_sessions(inst2, "Please continue")) == 1


def test_p0_6_and_p0_7_and_p0_8_per_source_whole_links_and_per_session_digit_guards(tmp_path: Path):
    """v1 Pass 8 P0-6, P0-7, P0-8: Per-source provenance isolates updated multi-session facts, trivial whole-links, and per-session digit guards."""
    inst = make_vault(tmp_path, "hist_prov")
    j = write_jsonl(
        tmp_path / "hp.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "First value AmberKite77"}, {"id": "a2", "role": "user", "content": "Unrelated note about CoralWren99"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Updated value CoralWren99"}, {"id": "b2", "role": "user", "content": "Unrelated note about AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="garden.left", value="AmberKite77", space="personal", confirmed=True, source_location="import:A")
    ledger.remember(inst, key="garden.left", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    assert ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")["erasure_proof"]["turns_scrubbed"] == 2
    assert len(search_sessions(inst, "CoralWren99")) == 1 and len(search_sessions(inst, "AmberKite77")) == 1

    inst2 = make_vault(tmp_path, "triv_whole")
    j2 = write_jsonl(
        tmp_path / "tw.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}, {"id": "a2", "role": "user", "content": "Unrelated CoralWren99 mention in A"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="garden.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst2, key="garden.name", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst2, "CoralWren99")) == 1

    for mode_name in ("direct", "markdown", "locked"):
        inst3 = make_vault(tmp_path, f"digit_{mode_name}")
        j3 = write_jsonl(
            tmp_path / f"d3_{mode_name}.jsonl",
            [
                {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "Code AmberKite77"}]},
                {"session_id": "B", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Code CoralWren99"}]},
            ],
        )
        import_sessions_jsonl(inst3, j3)
        ledger.remember(inst3, key="garden.a", value="AmberKite77", space="personal", confirmed=True, source_location="import:A#1")
        ledger.remember(inst3, key="garden.b", value="CoralWren99", space="personal", confirmed=True, source_location="import:B#1")
        if mode_name == "direct":
            ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
        elif mode_name == "locked":
            with hold_db_lock(inst3 / "sessions.sqlite3"):
                ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
            ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
        else:
            exp_file = tmp_path / f"md_{mode_name}.md"
            human_md.export_markdown(inst3, exp_file, space="personal")
            exp_file.write_text(exp_file.read_text(encoding="utf-8").replace('action = "keep"', 'action = "forget"'), encoding="utf-8")
            human_md.commit_edit_apply(inst3, exp_file, actor="human")

        j3_new = write_jsonl(
            tmp_path / f"d3_new_{mode_name}.jsonl",
            [
                {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a2", "role": "user", "content": "New legit CoralWren99 in A"}]},
                {"session_id": "B", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b2", "role": "user", "content": "New legit AmberKite77 in B"}]},
            ],
        )
        import_sessions_jsonl(inst3, j3_new)
        assert len(search_sessions(inst3, "CoralWren99")) == 1 and len(search_sessions(inst3, "AmberKite77")) == 1


def test_p0_9_long_phrase_tombstone_never_splits_into_12_word_prefix(tmp_path: Path):
    """v1 Pass 8 P0-9: 17-word matching forget never deletes unrelated report sharing first 12 words."""
    inst = make_vault(tmp_path, "long17")
    shared12 = "one two three four five six seven eight nine ten eleven twelve"
    val17 = f"{shared12} thirteen fourteen fifteen sixteen seventeen"
    j = write_jsonl(
        tmp_path / "l17.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": val17}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": f"{shared12} quarterly budget summary"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="note.long", value=val17, space="personal", confirmed=True)
    ledger.forget(inst, "note.long", space="personal", purge_sessions="linked")
    ledger.forget(inst, "note.long", space="personal", purge_sessions="matching")
    _import_other(inst, tmp_path, sid="s3", content="Unrelated ping", msg_id="m3", started_at="2026-09-03T10:00:00Z")
    assert search_sessions(inst, "seventeen") == [] and len(search_sessions(inst, "quarterly budget summary")) == 1


def test_p1_3_and_p2_pending_hint_runs_with_new_matching_fact_and_clears_stale_unlinked(tmp_path: Path):
    """v1 Pass 8 P1-3 & P2: Locked garden forget + new garden fact + matching scrubs both copies with zero stale matches."""
    inst = make_vault(tmp_path, "pend_new")
    j = write_jsonl(
        tmp_path / "pn.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Linked AmberKite77"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Unlinked AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="garden.old", value="AmberKite77", space="personal", confirmed=True, source_location="import:s1#1")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    ledger.remember(inst, key="garden.new", value="FreshLeaf42", space="personal", confirmed=True)
    f2 = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="matching")
    assert search_sessions(inst, "AmberKite77") == [] and f2["erasure_proof"]["verified_zero_bytes"] is True and f2["erasure_proof"]["unlinked_session_matches"] == []


def test_p1_4_numeric_zero_message_id_survives_inplace_edit_in_grok_and_jsonl(tmp_path: Path):
    """v1 Pass 8 P1-4: Numeric message ID 0 is preserved across Grok sync and JSONL import."""
    inst = make_vault(tmp_path, "grok_zero")
    groot = tmp_path / "gz" / "grok"
    gf = groot / "g0" / "chat_history.jsonl"
    write_jsonl(gf, [{"id": 0, "type": "user", "content": "Initial ZeroSecret99"}])
    roots = harness_roots(tmp_path, grok=groot)
    sync_sessions(inst, roots=roots, force=True)
    ledger.remember(inst, key="zero.code", value="Paraphrased", space="personal", confirmed=True, source_location="grok:g0#1")
    write_jsonl(gf, [{"id": 0, "type": "user", "content": "Edited ZeroSecret99 text"}])
    sync_sessions(inst, roots=roots, force=True)
    assert ledger.forget(inst, "zero.code", space="personal")["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst, "ZeroSecret99") == []

    inst2 = make_vault(tmp_path, "jsonl_zero")
    import_session(inst2, tmp_path, [{"id": 0, "role": "user", "content": "Initial JsonlZero88"}], session_id="s0")
    ledger.remember(inst2, key="jzero.code", value="Paraphrased", space="personal", confirmed=True, source_location="import:s0#1")
    import_session(inst2, tmp_path, [{"id": 0, "role": "user", "content": "Edited JsonlZero88 text"}], session_id="s0")
    assert ledger.forget(inst2, "jzero.code", space="personal")["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst2, "JsonlZero88") == []


def test_p0_3_sibling_cleanup_never_wildcards_underscore_in_session_id(tmp_path: Path):
    """v1 Pass 9 P0-3: Clearing content_sha256 for team_a never clears teamXa's tombstone via SQL LIKE wildcard."""
    inst = make_vault(tmp_path, "like_bug")
    j = write_jsonl(
        tmp_path / "lb.jsonl",
        [
            {"session_id": "teamXa", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "x1", "role": "user", "content": "Shared secret phrase IndigoFox"}]},
            {"session_id": "team_a", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "t1", "role": "user", "content": "Shared secret phrase IndigoFox"}, {"id": "t2", "role": "user", "content": "Shared secret phrase IndigoFox"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="k.x", value="ValX", space="personal", confirmed=True, source_location="import:teamXa#1")
    ledger.remember(inst, key="k.t", value="ValT", space="personal", confirmed=True, source_location="import:team_a#1")
    ledger.forget(inst, "k.x", space="personal")
    ledger.forget(inst, "k.t", space="personal")
    remove_sessions_archive(inst)
    import_session(inst, tmp_path, [{"id": "x_new", "role": "user", "content": "Shared secret phrase IndigoFox"}], session_id="teamXa")
    assert search_sessions(inst, "IndigoFox") == []


def test_p0_6_and_p0_7_and_p1_1_renamed_siblings_duplicate_promotions_and_single_import_multi_purge(tmp_path: Path):
    """v1 Pass 9 P0-6, P0-7, P1-1: Renamed sibling survives locked import + retry; dual dup promos both delete; single import purges two restored turns."""
    inst = make_vault(tmp_path, "ren_sib")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
    ledger.remember(inst, key="cue.a", value="Cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "cue.a", space="personal")
    _import_other(inst, tmp_path, msg_id="o1")
    ledger.forget(inst, "cue.a", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1

    inst2 = make_vault(tmp_path, "dup_prom")
    import_session(inst2, tmp_path, [{"id": "a", "role": "user", "content": "Duplicate secret VelvetCedar"}, {"id": "b", "role": "user", "content": "Duplicate secret VelvetCedar"}])
    ledger.remember(inst2, key="dup.one", value="V1", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst2, key="dup.two", value="V2", space="personal", confirmed=True, source_location="import:s1#2")
    import_session(inst2, tmp_path, [{"id": "a", "role": "user", "content": "Duplicate secret VelvetCedar"}, {"id": "c", "role": "user", "content": "Duplicate secret VelvetCedar"}])
    assert ledger.forget_scoped(inst2, topic="dup", space="personal", purge_sessions="linked")["erasure_proof"]["turns_scrubbed"] == 2
    assert search_sessions(inst2, "VelvetCedar") == []

    inst3 = make_vault(tmp_path, "two_rest")
    import_session(inst3, tmp_path, [{"id": "orig1", "role": "user", "content": "First secret MapleRiver1"}, {"id": "orig2", "role": "user", "content": "Second secret CedarPeak2"}, {"id": "orig3", "role": "user", "content": "Keep harmless groceries"}])
    ledger.remember(inst3, key="r.one", value="M1", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst3, key="r.two", value="C2", space="personal", confirmed=True, source_location="import:s1#2")
    inst_snap = make_vault(tmp_path, "snap_arch")
    import_session(inst_snap, tmp_path, [{"id": "ren1", "role": "user", "content": "First secret MapleRiver1"}, {"id": "ren2", "role": "user", "content": "Second secret CedarPeak2"}, {"id": "orig3", "role": "user", "content": "Keep harmless groceries"}])
    ledger.forget(inst3, "r.one", space="personal")
    ledger.forget(inst3, "r.two", space="personal")
    restore_sessions_db(inst3, inst_snap)
    _import_other(inst3, tmp_path, msg_id="o1")
    assert search_sessions(inst3, "MapleRiver1") == [] and search_sessions(inst3, "CedarPeak2") == []
    contents = [r["content"] for r in sessions_query(inst3, "SELECT content FROM messages ORDER BY seq")["rows"]]
    assert "Keep harmless groceries" in contents and not any("MapleRiver1" in c or "CedarPeak2" in c for c in contents)


def test_p0_8_blank_msg_key_falls_back_to_explicit_id_including_zero(tmp_path: Path):
    """v1 Pass 9 P0-8: msg_key='' with explicit id=17 or id=0 (nested & flat JSONL) preserves the ID across edits."""
    for kind, mid in (("nested", 17), ("flat", 0)):
        inst = make_vault(tmp_path, f"blank_{kind}_{mid}")
        if kind == "nested":
            row1 = [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "", "id": mid, "role": "user", "content": "Original SecretBlankKey"}]}]
            row2 = [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "", "id": mid, "role": "user", "content": "Edited SecretBlankKey"}]}]
        else:
            row1 = [{"session_id": "s1", "msg_key": "", "id": mid, "role": "user", "content": "Original SecretBlankKey", "timestamp": "2026-09-01T10:00:00Z"}]
            row2 = [{"session_id": "s1", "msg_key": "", "id": mid, "role": "user", "content": "Edited SecretBlankKey", "timestamp": "2026-09-01T10:00:00Z"}]
        import_sessions_jsonl(inst, write_jsonl(tmp_path / f"b1_{kind}.jsonl", row1))
        ledger.remember(inst, key="bk.id", value="Paraphrased", space="personal", confirmed=True, source_location="import:s1#1")
        import_sessions_jsonl(inst, write_jsonl(tmp_path / f"b2_{kind}.jsonl", row2))
        assert ledger.forget(inst, "bk.id", space="personal")["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst, "SecretBlankKey") == []


def test_p0_9_and_p1_2_trivial_whole_link_locked_retry_reports_not_checked_and_drains_cleanly(tmp_path: Path):
    """v1 Pass 9 P0-9, P1-2: Locked trivial whole-links report not_checked on retry (mixed & standalone) and drain cleanly."""
    inst = make_vault(tmp_path, "triv_mix")
    j = write_jsonl(tmp_path / "tm.jsonl", [{"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]}, {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "CoralWren99"}]}])
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="garden.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst, key="garden.name", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    retry = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    assert retry["erasure_proof"]["verified_zero_bytes"] is False and retry["erasure_proof"]["erasure_status"] == "not_checked" and retry["erasure_proof"]["pending_session_scrubs"] == 0

    inst2 = make_vault(tmp_path, "triv_solo")
    j2 = write_jsonl(tmp_path / "ts.jsonl", [{"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]}, {"session_id": "C", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "c1", "role": "user", "content": "Unrelated SunnyHarbour chat"}]}])
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="solo.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget(inst2, "solo.flag", space="personal")
    r_solo = ledger.forget(inst2, "solo.flag", space="personal")
    assert r_solo["erasure_proof"]["pending_session_scrubs"] == 0 and r_solo["erasure_proof"]["verified_zero_bytes"] is False and r_solo["erasure_proof"]["erasure_status"] == "not_checked"
    assert len(search_sessions(inst2, "SunnyHarbour")) == 1


def test_p1_3_p1_4_p1_5_merged_topic_hints_cross_session_echo_and_six_token_note_slot(tmp_path: Path):
    """v1 Pass 9 P1-3, P1-4, P1-5: Repeated topic hints merge; cross-session echo guard stays active; 6-token note slot blocked."""
    inst = make_vault(tmp_path, "merge_hint")
    j = write_jsonl(tmp_path / "mh.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Unlinked FirstPetal11"}]}, {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Unlinked SecondFern22"}]}])
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="garden.first", value="FirstPetal11", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    ledger.remember(inst, key="garden.second", value="SecondFern22", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    fm = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="matching")
    assert search_sessions(inst, "FirstPetal11") == [] and search_sessions(inst, "SecondFern22") == [] and fm["erasure_proof"]["verified_zero_bytes"] is True

    inst2 = make_vault(tmp_path, "echo_cross")
    je = write_jsonl(
        tmp_path / "ec.jsonl",
        [
            {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "Linked code AmberKite77"}, {"id": "a2", "role": "user", "content": "Unrelated mention of CoralWren99"}]},
            {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Linked code CoralWren99"}]},
        ],
    )
    import_sessions_jsonl(inst2, je)
    ledger.remember(inst2, key="garden.a", value="AmberKite77", space="personal", confirmed=True, source_location="import:A#1")
    ledger.remember(inst2, key="garden.b", value="CoralWren99", space="personal", confirmed=True, source_location="import:B#1")
    ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    import_session(inst2, tmp_path, [{"id": "a2", "role": "user", "content": "Unrelated mention of CoralWren99"}, {"id": "a3", "role": "assistant", "content": "Sure, I forgot AmberKite77 from memory."}], session_id="A")
    assert search_sessions(inst2, "AmberKite77") == [] and len(search_sessions(inst2, "CoralWren99")) == 1

    inst3 = make_vault(tmp_path, "six_tok")
    import_session(inst3, tmp_path, [{"id": "m1", "role": "user", "content": "The regional sales sponsorship account manager name is Dana."}], session_id="s6")
    rn6 = ledger.remember(inst3, "Dana is the regional sales sponsorship account manager.", kind="note", subject="regional.sales.sponsorship.account_manager.name", space="personal", confirmed=True)
    ledger.forget(inst3, rn6["id"], space="personal")
    r6 = search.recall(inst3, "What is the regional sales sponsorship account manager's name?", mode="explicit_recall")
    assert r6["items"] == [] and "Dana" not in json.dumps(r6)


def test_p0_2_to_p0_5_unified_sibling_reconciliation_across_all_paths(tmp_path: Path):
    """v1 Pass 10 P0-2, P0-3, P0-4, P0-5: Sibling reconciliation across removal, edit, dual-promo (direct & Markdown), restore, and ledger-only backup."""
    inst = make_vault(tmp_path, "sib_rem")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}, {"id": "b", "role": "user", "content": "Please continue"}])
    ledger.remember(inst, key="cue.a", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}])
    ledger.forget(inst, "cue.a", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1

    inst_e = make_vault(tmp_path, "sib_edit")
    import_session(inst_e, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}, {"id": "b", "role": "user", "content": "Please continue"}])
    ledger.remember(inst_e, key="cue.e", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst_e, tmp_path, [{"id": "a", "role": "user", "content": "Edited turn A"}, {"id": "b", "role": "user", "content": "Please continue"}])
    ledger.forget(inst_e, "cue.e", space="personal")
    assert len(search_sessions(inst_e, "Please continue")) == 1
    import_session(inst_e, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}])
    assert len(search_sessions(inst_e, "Please continue")) == 1

    for mode_n in ("direct", "markdown"):
        inst3 = make_vault(tmp_path, f"dup_ref_{mode_n}")
        import_session(inst3, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
        ledger.remember(inst3, key="garden.one", value="V1", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.remember(inst3, key="garden.two", value="V2", space="personal", confirmed=True, source_location="import:s1#1")
        import_session(inst3, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
        if mode_n == "direct":
            ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
        else:
            exp = tmp_path / f"md_{mode_n}.md"
            human_md.export_markdown(inst3, exp, space="personal")
            exp.write_text(exp.read_text(encoding="utf-8").replace('action = "keep"', 'action = "forget"'), encoding="utf-8")
            human_md.commit_edit_apply(inst3, exp, actor="human")
        assert len(search_sessions(inst3, "Please continue")) == 1

    inst4 = make_vault(tmp_path, "rest_sib")
    import_session(inst4, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
    ledger.remember(inst4, key="cue.r4", value="Cue4", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst4, "cue.r4", space="personal")
    snap4 = make_vault(tmp_path, "snap4")
    import_session(snap4, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
    restore_sessions_db(inst4, snap4)
    _import_other(inst4, tmp_path, msg_id="o1")
    assert len(search_sessions(inst4, "Please continue")) == 1

    inst5 = make_vault(tmp_path, "bk_mir")
    import_session(inst5, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
    ledger.remember(inst5, key="cue.r5", value="Cue5", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst5, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
    with hold_db_lock(inst5 / "sessions.sqlite3"):
        ledger.forget(inst5, "cue.r5", space="personal")
    _import_other(inst5, tmp_path, msg_id="o1")
    ledger.forget(inst5, "cue.r5", space="personal")
    assert len(search_sessions(inst5, "Please continue")) == 1
    remove_sessions_archive(inst5)
    import_session(inst5, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
    scon5 = sqlite3.connect(str(inst5 / "sessions.sqlite3"))
    try:
        assert [r[0] for r in scon5.execute("SELECT msg_key FROM messages WHERE session_fk = 'import:s1'").fetchall()] == ["c"]
    finally:
        scon5.close()


def test_p0_8_p0_9_and_p1_1_trivial_batch_explicit_and_matching_retries(tmp_path: Path):
    """v1 Pass 10 P0-8, P0-9, P1-1: Trivial whole-link + explicit turn deletes explicit turn on retry; matching trivial drains cleanly."""
    inst = make_vault(tmp_path, "triv_exp")
    j = write_jsonl(tmp_path / "te.jsonl", [{"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]}, {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Explicit turn SecretEmerald"}]}])
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="flag.a", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst, key="flag.b", value="false", space="personal", confirmed=True, source_location="import:B#1", source_text="false")
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget_scoped(inst, topic="flag", space="personal", purge_sessions="linked")
    r8 = ledger.forget_scoped(inst, topic="flag", space="personal", purge_sessions="linked")
    assert r8["erasure_proof"]["pending_session_scrubs"] == 0 and r8["erasure_proof"]["turns_scrubbed"] == 1 and search_sessions(inst, "SecretEmerald") == []
    assert not any("SecretEmerald" in r["content"] for r in sessions_query(inst, "SELECT content FROM messages")["rows"])

    inst2 = make_vault(tmp_path, "m_triv")
    j2 = write_jsonl(tmp_path / "mt.jsonl", [{"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]}, {"session_id": "B", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "CoralWren99"}]}])
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="garden.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst2, key="garden.name", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    with hold_db_lock(inst2 / "sessions.sqlite3"):
        ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="matching")
    r9 = ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="matching")
    assert r9["erasure_proof"]["verified_zero_bytes"] is False and r9["erasure_proof"]["erasure_status"] == "not_checked" and r9["erasure_proof"]["pending_session_scrubs"] == 0

    inst3 = make_vault(tmp_path, "m_solo")
    j3 = write_jsonl(tmp_path / "ms.jsonl", [{"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "true"}]}, {"session_id": "C", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "c1", "role": "user", "content": "SunnyHarbour unaffected"}]}])
    import_sessions_jsonl(inst3, j3)
    ledger.remember(inst3, key="solo.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    with hold_db_lock(inst3 / "sessions.sqlite3"):
        ledger.forget(inst3, "solo.flag", space="personal", purge_sessions="matching")
    r_ms = ledger.forget(inst3, "solo.flag", space="personal", purge_sessions="matching")
    assert r_ms["erasure_proof"]["pending_session_scrubs"] == 0 and r_ms["erasure_proof"]["verified_zero_bytes"] is False and len(search_sessions(inst3, "SunnyHarbour")) == 1


def test_p0_1_edited_turn_does_not_resurrect_after_ledger_only_restore(tmp_path: Path):
    """v1 Pass 11 P0-1: Promote a, edit text, forget, remove archive, reimport edited text under z -> stays blocked."""
    inst = make_vault(tmp_path, "edit_rest")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Original text OakWood11"}])
    ledger.remember(inst, key="proj.wood", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Edited text BirchRiver22"}])
    assert ledger.forget(inst, "proj.wood", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    remove_sessions_archive(inst)
    import_session(inst, tmp_path, [{"id": "z", "role": "user", "content": "Edited text BirchRiver22"}])
    assert search_sessions(inst, "BirchRiver22") == []


def test_p0_2_to_p0_5_unified_sibling_import_normalization_separate_forgets_and_renamed_restore(tmp_path: Path):
    """v1 Pass 11 P0-2, P0-3, P0-4, P0-5: Protected siblings survive same-session import, case/whitespace diffs, separate forgets, renamed restore."""
    inst = make_vault(tmp_path, "sib_same")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}, {"id": "b", "role": "user", "content": "Please continue"}])
    ledger.remember(inst, key="cue.a", value="Cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}])
    with hold_db_lock(inst / "sessions.sqlite3"):
        ledger.forget(inst, "cue.a", space="personal")
    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "w", "role": "user", "content": "New weather update SunnyCoast"}])
    ledger.forget(inst, "cue.a", space="personal")
    assert len(search_sessions(inst, "Please continue")) == 1 and len(search_sessions(inst, "SunnyCoast")) == 1

    inst3 = make_vault(tmp_path, "sib_norm")
    import_session(inst3, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}, {"id": "b", "role": "user", "content": "  please   CONTINUE  "}])
    ledger.remember(inst3, key="cue.norm", value="Cue", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst3, tmp_path, [{"id": "b", "role": "user", "content": "  please   CONTINUE  "}])
    ledger.forget(inst3, "cue.norm", space="personal")
    assert len(search_sessions(inst3, "please continue")) == 1

    for locked_mode in (False, True):
        inst4 = make_vault(tmp_path, f"sep_fgt_{locked_mode}")
        import_session(inst4, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
        ledger.remember(inst4, key="f.one", value="V1", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.remember(inst4, key="f.two", value="V2", space="personal", confirmed=True, source_location="import:s1#1")
        import_session(inst4, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
        if locked_mode:
            with hold_db_lock(inst4 / "sessions.sqlite3"):
                ledger.forget(inst4, "f.one", space="personal")
                ledger.forget(inst4, "f.two", space="personal")
            ledger.forget(inst4, "f.one", space="personal")
        else:
            ledger.forget(inst4, "f.one", space="personal")
            ledger.forget(inst4, "f.two", space="personal")
        assert len(search_sessions(inst4, "Please continue")) == 1

    inst5 = make_vault(tmp_path, "ren_rest")
    import_session(inst5, tmp_path, [{"id": "a", "role": "user", "content": "Please continue"}])
    ledger.remember(inst5, key="cue.rr", value="CueRR", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst5, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}])
    ledger.forget(inst5, "cue.rr", space="personal")
    snap5 = make_vault(tmp_path, "snap5")
    import_session(snap5, tmp_path, [{"id": "b", "role": "user", "content": "Please continue"}, {"id": "c", "role": "user", "content": "Please continue"}])
    restore_sessions_db(inst5, snap5)
    _import_other(inst5, tmp_path, msg_id="o1")
    assert len(search_sessions(inst5, "Please continue")) == 1


def test_p0_1_forget_retain_archive_reimport_renamed_key_blocked_jsonl_and_grok(tmp_path: Path):
    """v1 Pass 12 P0-1: Forget a, retain archive, reimport text as z -> blocked in JSONL and Grok, SQL unblocked."""
    inst = make_vault(tmp_path, "p01_jsonl")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Secret codename SilverPine88"}])
    ledger.remember(inst, key="proj.pine", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    assert ledger.forget(inst, "proj.pine", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst, tmp_path, [{"id": "z", "role": "user", "content": "Secret codename SilverPine88"}])
    assert search_sessions(inst, "SilverPine88") == [] and sessions_query(inst, "SELECT count(*) AS n FROM messages")["rows"][0]["n"] == 0
    assert_erased_bytes(inst, "SilverPine88", files=("sessions.sqlite3",))

    inst_g = make_vault(tmp_path, "p01_grok")
    groot = tmp_path / "grok_p01" / "grok"
    gfile = groot / "sess-g1" / "chat_history.jsonl"
    write_jsonl(gfile, [{"id": "a", "type": "user", "content": "Secret codename SilverPine88"}])
    roots = harness_roots(tmp_path, grok=groot)
    sync_sessions(inst_g, roots=roots, force=True)
    ledger.remember(inst_g, key="proj.pine", value="Paraphrase", space="personal", confirmed=True, source_location="grok:sess-g1#1")
    assert ledger.forget(inst_g, "proj.pine", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    write_jsonl(gfile, [{"id": "z_renamed", "type": "user", "content": "Secret codename SilverPine88"}])
    sync_sessions(inst_g, roots=roots, force=True)
    assert search_sessions(inst_g, "SilverPine88") == [] and sessions_query(inst_g, "SELECT count(*) AS n FROM messages")["rows"][0]["n"] == 0


def test_p0_2_to_p0_6_and_p1_10_unified_turn_tombstone_lifecycle(tmp_path: Path):
    """v1 Pass 12 P0-2, P0-3, P0-4, P0-5, P0-6, P1-10: Unified TurnTombstone lifecycle invariants."""
    inst2 = make_vault(tmp_path, "p02")
    import_session(inst2, tmp_path, [{"id": "a", "role": "user", "content": "Legacy code CopperLeaf11"}, {"id": "b", "role": "user", "content": "Current code JadeRiver22"}])
    ledger.remember(inst2, key="code.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst2, tmp_path, [{"id": "a", "role": "user", "content": "Current code JadeRiver22"}, {"id": "b", "role": "user", "content": "Current code JadeRiver22"}])
    ledger.forget(inst2, "code.a", space="personal")
    assert len(search_sessions(inst2, "JadeRiver22")) == 1 and sessions_query(inst2, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]
    import_session(inst2, tmp_path, [{"id": "z", "role": "user", "content": "Legacy code CopperLeaf11"}, {"id": "b", "role": "user", "content": "Current code JadeRiver22"}])
    assert search_sessions(inst2, "CopperLeaf11") == [] and len(search_sessions(inst2, "JadeRiver22")) == 1 and sessions_query(inst2, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]

    inst2l = make_vault(tmp_path, "p02_locked")
    import_session(inst2l, tmp_path, [{"id": "a", "role": "user", "content": "Legacy code CopperLeaf11"}, {"id": "b", "role": "user", "content": "Current code JadeRiver22"}])
    ledger.remember(inst2l, key="code.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst2l, tmp_path, [{"id": "a", "role": "user", "content": "Current code JadeRiver22"}, {"id": "b", "role": "user", "content": "Current code JadeRiver22"}])
    with hold_db_lock(inst2l / "sessions.sqlite3"):
        ledger.forget(inst2l, "code.a", space="personal")
    _import_other(inst2l, tmp_path, sid="s_other", content="Unrelated chat", msg_id="o1")
    ledger.forget(inst2l, "code.a", space="personal")
    assert sessions_query(inst2l, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]
    remove_sessions_archive(inst2l)
    import_session(inst2l, tmp_path, [{"id": "z", "role": "user", "content": "Legacy code CopperLeaf11"}, {"id": "b", "role": "user", "content": "Current code JadeRiver22"}])
    assert search_sessions(inst2l, "CopperLeaf11") == [] and sessions_query(inst2l, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]

    for rev in (False, True):
        inst3 = make_vault(tmp_path, f"p03_{rev}")
        import_session(inst3, tmp_path, [{"id": "a", "role": "user", "content": "Repeated slogan AmberMoss33"}, {"id": "b", "role": "user", "content": "Repeated slogan AmberMoss33"}])
        ledger.remember(inst3, key="slogan.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst3, "slogan.a", space="personal")
        remove_sessions_archive(inst3)
        order = ("b", "z") if rev else ("z", "b")
        import_session(inst3, tmp_path, [{"id": k, "role": "user", "content": "Repeated slogan AmberMoss33"} for k in order])
        assert sessions_query(inst3, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}] and len(search_sessions(inst3, "AmberMoss33")) == 1

    inst4 = make_vault(tmp_path, "p04")
    import_session(inst4, tmp_path, [{"id": "a", "role": "user", "content": "Phrase VelvetShore44"}])
    ledger.remember(inst4, key="shore.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst4, "shore.a", space="personal")
    remove_sessions_archive(inst4)
    import_session(inst4, tmp_path, [{"id": "z", "role": "user", "content": "Phrase VelvetShore44"}, {"id": "c", "role": "user", "content": "Phrase VelvetShore44"}])
    assert sessions_query(inst4, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}] and len(search_sessions(inst4, "VelvetShore44")) == 1
    _import_other(inst4, tmp_path, sid="s2", content="Unrelated lunch plans", msg_id="u1")
    assert sessions_query(inst4, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}] and len(search_sessions(inst4, "VelvetShore44")) == 1

    inst5 = make_vault(tmp_path, "p05")
    import_session(inst5, tmp_path, [{"id": "a", "role": "user", "content": "Phrase CobaltHarbor55"}])
    ledger.remember(inst5, key="harbor.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst5, key="other.note", value="OtherVal", space="personal", confirmed=True)
    import_session(inst5, tmp_path, [{"id": "b", "role": "user", "content": "Phrase CobaltHarbor55"}, {"id": "c", "role": "user", "content": "Phrase CobaltHarbor55"}])
    snap_bc = tmp_path / "snap_p05_bc.sqlite3"
    shutil.copy2(inst5 / "sessions.sqlite3", snap_bc)
    import_session(inst5, tmp_path, [{"id": "b", "role": "user", "content": "Phrase CobaltHarbor55"}])
    ledger.forget(inst5, "harbor.a", space="personal")
    ledger.forget(inst5, "harbor.a", space="personal")
    ledger.forget(inst5, "other.note", space="personal")
    restore_sessions_db(inst5, snap_bc)
    _import_other(inst5, tmp_path, sid="s2", content="Unrelated lunch plans", msg_id="u1")
    assert sessions_query(inst5, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}] and len(search_sessions(inst5, "CobaltHarbor55")) == 1

    inst6 = make_vault(tmp_path, "p06")
    import_session(inst6, tmp_path, [{"id": "a", "role": "user", "content": "Phrase QuartzRidge66"}, {"id": "b", "role": "user", "content": "Phrase QuartzRidge66"}])
    ledger.remember(inst6, key="ridge.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst6, tmp_path, [{"id": "b", "role": "user", "content": "Phrase QuartzRidge66"}, {"id": "w", "role": "user", "content": "Weather is sunny"}])
    snap_bw = tmp_path / "snap_p06_bw.sqlite3"
    shutil.copy2(inst6 / "sessions.sqlite3", snap_bw)
    import_session(inst6, tmp_path, [{"id": "z", "role": "user", "content": "Phrase QuartzRidge66"}])
    ledger.forget(inst6, "ridge.a", space="personal")
    restore_sessions_db(inst6, snap_bw)
    _import_other(inst6, tmp_path, sid="s2", content="Unrelated lunch plans", msg_id="u1")
    assert sessions_query(inst6, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"] == [{"msg_key": "b"}, {"msg_key": "w"}]

    inst10 = make_vault(tmp_path, "p10")
    import_session(inst10, tmp_path, [{"id": "a", "role": "user", "content": "Phrase MeadowBay10"}, {"id": "c", "role": "user", "content": "Phrase MeadowBay10"}])
    snap_ac = tmp_path / "snap_p10_ac.sqlite3"
    shutil.copy2(inst10 / "sessions.sqlite3", snap_ac)
    import_session(inst10, tmp_path, [{"id": "a", "role": "user", "content": "Phrase MeadowBay10"}])
    ledger.remember(inst10, key="bay.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_session(inst10, tmp_path, [{"id": "b", "role": "user", "content": "Phrase MeadowBay10"}])
    ledger.forget(inst10, "bay.a", space="personal")
    restore_sessions_db(inst10, snap_ac)
    assert len(search_sessions(inst10, "MeadowBay10")) == 1
    gs10 = get_session(inst10, "import:s1")
    assert gs10["found"] is True and len(gs10["item"]["messages"]) == 1 and gs10["item"]["messages"][0]["seq"] == 2
    with pytest.raises(RuntimeError):
        sessions_query(inst10, "SELECT * FROM messages")
    _import_other(inst10, tmp_path, sid="s2", content="Unrelated lunch plans", msg_id="u1")
    assert len(search_sessions(inst10, "MeadowBay10")) == 1 and sessions_query(inst10, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}]


def test_p0_7_punctuated_canary_in_text_files_fails_verification(tmp_path: Path):
    """v1 Pass 12 P0-7: Punctuated 0400-123-456 in ROUTER.md, brain.toml, or .deadletter.jsonl fails verification."""
    for fname in ("ROUTER.md", "brain.toml", ".deadletter.jsonl"):
        inst = make_vault(tmp_path, f"p07_{fname.replace('.', '_')}")
        ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True)
        tp = inst / fname
        tp.write_text((tp.read_text(encoding="utf-8") if tp.is_file() else "") + "\n# leaked phone: 0400-123-456\n", encoding="utf-8")
        proof = ledger.forget(inst, "user.phone", space="personal", purge_sessions="matching")["erasure_proof"]
        assert proof["verified_zero_bytes"] is False and fname in proof["residual_files"]


def test_p0_6_toml_and_json_unicode_escaped_canaries_fail_verification(tmp_path: Path):
    """v1 Pass 13 P0-6: TOML and JSON \\u002d escapes in brain.toml and .deadletter.jsonl fail verification."""
    inst1 = make_vault(tmp_path, "p13_toml_u")
    ledger.remember(inst1, key="user.phone", value="0400 123 456", space="personal", confirmed=True)
    tp = inst1 / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + '\nclaude_root = "/clients/0400\\u002d123\\u002d456"\n', encoding="utf-8")
    f1 = ledger.forget(inst1, "user.phone", space="personal", purge_sessions="matching")
    assert f1["erasure_proof"]["verified_zero_bytes"] is False and "brain.toml" in f1["erasure_proof"]["residual_files"]

    inst2 = make_vault(tmp_path, "p13_json_u")
    ledger.remember(inst2, key="user.phone", value="0400 123 456", space="personal", confirmed=True)
    (inst2 / ".deadletter.jsonl").write_text('{"note": "0400\\u002d123\\u002d456"}\n', encoding="utf-8")
    f2 = ledger.forget(inst2, "user.phone", space="personal", purge_sessions="matching")
    assert f2["erasure_proof"]["verified_zero_bytes"] is False and ".deadletter.jsonl" in f2["erasure_proof"]["residual_files"]


def test_p0_1_locked_ledger_mirror_failure_reported_and_recovered_on_retry(tmp_path: Path):
    """v1 Pass 14 P0-1: Locked brain.sqlite3 during JSONL import or Claude sync reports partial, retries cleanly, blocks z:Y."""
    inst = make_vault(tmp_path, "p14_lock_jsonl")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Secret phrase CobaltHarbor11"}, {"id": "keep", "role": "user", "content": "Unrelated dinner plan"}])
    ledger.remember(inst, key="harbor.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "harbor.code", space="personal")

    j2 = write_jsonl(tmp_path / "j2.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Edited secret VelvetRidge22"}, {"id": "keep", "role": "user", "content": "Unrelated dinner plan"}]}])
    with hold_db_lock(inst / "brain.sqlite3", mode="IMMEDIATE"):
        res_locked = import_sessions_jsonl(inst, j2)
        assert res_locked["ledger_sync_complete"] is False and res_locked["status"] == "partial" and "locked" in res_locked.get("ledger_sync_warning", "").lower()

    res_retry = import_sessions_jsonl(inst, j2)
    assert res_retry["ledger_sync_complete"] is True and res_retry["status"] == "imported"
    remove_sessions_archive(inst)
    import_session(inst, tmp_path, [{"id": "z", "role": "user", "content": "Edited secret VelvetRidge22"}, {"id": "keep", "role": "user", "content": "Unrelated dinner plan"}])
    assert search_sessions(inst, "VelvetRidge22") == [] and len(search_sessions(inst, "dinner")) == 1

    inst_c = make_vault(tmp_path, "p14_lock_claude")
    claude_root = tmp_path / "claude_proj" / "proj1"
    cfile = claude_root / "csess.jsonl"
    pers = str(tmp_path / "pers")
    write_jsonl(cfile, [{"type": "user", "uuid": "a", "cwd": pers, "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "Claude secret AmberFjord33"}}, {"type": "user", "uuid": "keep", "cwd": pers, "timestamp": "2026-09-01T10:01:00Z", "message": {"role": "user", "content": "Unrelated tea notes"}}])
    roots = harness_roots(tmp_path, claude=claude_root.parent)
    sync_sessions(inst_c, roots=roots, force=True)
    ledger.remember(inst_c, key="fjord.code", value="Paraphrase", space="personal", confirmed=True, source_location="claude:csess#1")
    ledger.forget(inst_c, "fjord.code", space="personal")

    write_jsonl(cfile, [{"type": "user", "uuid": "a", "cwd": pers, "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "Edited Claude secret SilverCanyon44"}}, {"type": "user", "uuid": "keep", "cwd": pers, "timestamp": "2026-09-01T10:01:00Z", "message": {"role": "user", "content": "Unrelated tea notes"}}])
    with hold_db_lock(inst_c / "brain.sqlite3", mode="IMMEDIATE"):
        sc_locked = sync_sessions(inst_c, roots=roots, force=True)
        assert sc_locked["ledger_sync_complete"] is False and sc_locked["status"] == "partial"

    sc_retry = sync_sessions(inst_c, roots=roots, force=True)
    assert sc_retry["ledger_sync_complete"] is True and sc_retry["status"] == "synced"
    remove_sessions_archive(inst_c)
    write_jsonl(cfile, [{"type": "user", "uuid": "z", "cwd": pers, "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "Edited Claude secret SilverCanyon44"}}, {"type": "user", "uuid": "keep", "cwd": pers, "timestamp": "2026-09-01T10:01:00Z", "message": {"role": "user", "content": "Unrelated tea notes"}}])
    sync_sessions(inst_c, roots=roots, force=True)
    assert search_sessions(inst_c, "SilverCanyon44") == [] and len(search_sessions(inst_c, "tea notes")) == 1
