"""Pass 1 Hardening regression tests covering every P0/P1/P2 finding from Chad & Opus 5.6 audits."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path

import pytest

from brill_brain import gate, human_md, ledger, search, semantic, store, truth
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)
from brill_brain.truth import MemoryEvent
from brill_brain.vaults import VaultRouter


def _claude_line(role: str, text: str, uid: str, ts: str, sid: str, cwd: str = "/tmp/proj") -> str:
    return json.dumps({
        "type": role,
        "uuid": uid,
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


def test_p0_symlink_db_and_wal_rejected(tmp_path: Path):
    """Symlinked vault DBs and WAL/SHM sidecars are strictly rejected on read and write."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", record_sessions=True)
    outside = tmp_path / "outside.sqlite3"
    outside.write_bytes(b"outside")

    # Symlinked brain.sqlite3-wal rejected
    wal = inst / "brain.sqlite3-wal"
    if wal.exists():
        wal.unlink()
    wal.symlink_to(outside)
    with pytest.raises(store.StoreError, match="symlink"):
        store.connect_rw(inst)
    with pytest.raises(store.StoreError, match="symlink"):
        store.connect_ro(inst)
    wal.unlink()

    # Symlinked sessions.sqlite3 rejected
    sess_db = inst / "sessions.sqlite3"
    sess_db.symlink_to(outside)
    with pytest.raises(store.StoreError, match="symlink"):
        search_sessions(inst, "anything")
    sess_db.unlink()


def test_p0_shared_vault_forget_preserves_sessions_and_recall_fails_closed(tmp_path: Path):
    """Shared vaults never cross-mutate unscoped sessions.sqlite3 and fail closed on session fallback."""
    inst = tmp_path / "shared"
    store.init_instance(inst, name="shared", scope="shared", record_sessions=True)
    jsonl = tmp_path / "s.jsonl"
    jsonl.write_text(
        json.dumps({
            "session_id": "p-trip",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"role": "user", "content": "Mum and I are visiting Brisbane for her birthday."}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jsonl)

    ledger.remember(inst, key="office.city", value="Brisbane", space="work", project="work", confirmed=True)
    fgt = ledger.forget(inst, "office.city", space="work", purge_sessions="matching")
    proof = fgt["erasure_proof"]
    assert proof["sessions_scrubbed"] == 0
    assert proof["sessions_scrub_skipped_reason"] == "shared_vault_unscoped_archive"
    assert proof["verified_zero_bytes"] is False
    assert len(search_sessions(inst, "Brisbane")) == 1

    # Full-space work wipe also leaves unscoped personal chat untouched
    ledger.remember(inst, key="team.lead", value="Sarah", space="work", project="work", confirmed=True)
    wipe = ledger.forget_scoped(inst, space="work", forget_all_in_space=True)
    assert wipe["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(inst, "Brisbane")) == 1

    # Explicit recall on shared vault stays closed regardless of scope (including omitted scope)
    for sc in (None, "personal", "work", "general", "both"):
        res = search.recall(inst, "Where are Mum and I visiting for her birthday?", scope=sc, mode="explicit_recall")
        assert res["abstained"] is True


def test_p0_locked_archive_retry_trivial_scalar_and_unreadable_file_honesty(tmp_path: Path):
    """Locked-archive retries complete pending linked scrubs; lost matching scans, trivial scalars, and unreadable files never falsely verify."""
    # 1. Locked archive during linked-turn forget -> pending scrub -> retry finishes cleanly
    inst = tmp_path / "locked_linked"
    store.init_instance(inst, name="locked_linked", scope="personal", record_sessions=True)
    jsonl = tmp_path / "l.jsonl"
    jsonl.write_text(
        json.dumps({
            "session_id": "c1",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "k1", "role": "user", "content": "Unrelated coffee chat"},
                {"msg_key": "k2", "role": "user", "content": "My locker code is QuartzHarbor8831"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jsonl)
    ledger.remember(
        inst,
        key="gym.locker",
        value="QuartzHarbor8831",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:c1#2",
    )

    lk = sqlite3.connect(str(inst / "sessions.sqlite3"), isolation_level=None)
    lk.execute("BEGIN IMMEDIATE")
    try:
        r1 = ledger.forget(inst, "gym.locker", space="personal")
        assert r1["erasure_proof"]["verified_zero_bytes"] is False
        assert r1["erasure_proof"]["erasure_status"] == "failed"
        assert r1["erasure_proof"]["pending_session_scrubs"] == 1
        # Pending scrub fails closed on reads & sessions_query!
        assert search_sessions(inst, "coffee") == []
        assert get_session(inst, "import:c1")["found"] is False
        with pytest.raises(RuntimeError, match="pending"):
            sessions_query(inst, "SELECT content FROM messages")
    finally:
        lk.execute("ROLLBACK")
        lk.close()

    # Retry drains pending scrub, removes linked turn, and verifies zero bytes!
    r2 = ledger.forget(inst, "gym.locker", space="personal")
    assert r2["erasure_proof"]["pending_session_scrubs"] == 0
    assert r2["erasure_proof"]["turns_scrubbed"] == 1
    assert r2["erasure_proof"]["verified_zero_bytes"] is True
    assert r2["erasure_proof"]["erasure_status"] == "verified"
    assert b"quartzharbor8831" not in (inst / "sessions.sqlite3").read_bytes().lower()
    assert len(search_sessions(inst, "coffee")) == 1

    # 2. Locked archive during unlinked matching forget -> keyed HMAC recovery erases canary cleanly & preserves unrelated chat
    inst2 = tmp_path / "locked_unlinked"
    store.init_instance(inst2, name="locked_unlinked", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst2, jsonl)
    ledger.remember(inst2, key="gym.locker", value="QuartzHarbor8831", space="personal", confirmed=True)
    lk2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"), isolation_level=None)
    lk2.execute("BEGIN IMMEDIATE")
    try:
        u1 = ledger.forget(inst2, "gym.locker", space="personal", purge_sessions="matching")
        assert u1["erasure_proof"]["verified_zero_bytes"] is False
    finally:
        lk2.execute("ROLLBACK")
        lk2.close()
    u2 = ledger.forget(inst2, "gym.locker", space="personal", purge_sessions="matching")
    assert u2["erasure_proof"]["verified_zero_bytes"] is True
    assert u2["erasure_proof"]["erasure_status"] == "verified"
    assert u2["erasure_proof"]["pending_session_scrubs"] == 0
    assert b"quartzharbor8831" not in (inst2 / "sessions.sqlite3").read_bytes().lower()
    assert len(search_sessions(inst2, "coffee")) == 1

    # 3. Trivial scalar ('yes') MUST report not_checked / verified_zero_bytes=False
    inst3 = tmp_path / "trivial"
    store.init_instance(inst3, name="trivial", scope="personal", record_sessions=True)
    ledger.remember(inst3, key="health.consent", value="yes", space="personal", confirmed=True)
    tr = ledger.forget(inst3, "health.consent", space="personal")
    assert tr["erasure_proof"]["erasure_status"] == "not_checked"
    assert tr["erasure_proof"]["verified_zero_bytes"] is False

    # 4. Unreadable live vault file fails verification honestly
    inst4 = tmp_path / "unreadable"
    store.init_instance(inst4, name="unreadable", scope="personal")
    dl = inst4 / ".deadletter.jsonl"
    dl.write_text('{"x":"CobaltOtter7742"}\n', encoding="utf-8")
    dl.chmod(0o000)
    try:
        ledger.remember(inst4, key="vault.tag", value="CobaltOtter7742", space="personal", confirmed=True)
        ur = ledger.forget(inst4, "vault.tag", space="personal")
        assert ur["erasure_proof"]["verified_zero_bytes"] is False
        assert ".deadletter.jsonl" in ur["erasure_proof"]["unreadable_files"]
    finally:
        dl.chmod(0o600)


def test_p0_promoted_key_drift_proof_spaces_and_title_handling(tmp_path: Path):
    """Promoted #seq resolves to #key:<msg_key> surviving re-sync shift; session IDs with spaces scrub cleanly."""
    inst = tmp_path / "drift"
    store.init_instance(inst, name="drift", scope="personal", record_sessions=True)
    base = tmp_path / "cl"
    proj = base / "claude" / "-tmp-proj"
    proj.mkdir(parents=True)
    f = proj / "live-3.jsonl"
    turns = [
        "Kickoff chat",
        "My locker code is QuartzHarbor8831",
        "Seeing Dr Patel for the knee on the 14th",
        "Wedding venue shortlist Abbotsford Convent",
    ]
    lines = [_claude_line("user", t, f"u{i}", f"2026-12-30T09:0{i}:00Z", "live-3") for i, t in enumerate(turns)]
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_claude_roots(base), force=True)

    ledger.remember(inst, key="gym.locker", value="QuartzHarbor8831", space="personal", confirmed=True, source_kind="session", source_location="claude:live-3#2")
    ledger.remember(inst, key="health.knee", value="Dr P. (knee)", space="personal", confirmed=True, source_kind="session", source_location="claude:live-3#3", source_text="knee appointment")

    # Forget turn #2, append a new turn, re-sync (seq shifts!), then forget turn #3 -> deletes Dr Patel, keeps Abbotsford!
    ledger.forget(inst, "gym.locker", space="personal")
    lines.append(_claude_line("user", "Book the caterer", "u9", "2026-12-30T10:00:00Z", "live-3"))
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_claude_roots(base), force=True)

    r_knee = ledger.forget(inst, "health.knee", space="personal")
    assert r_knee["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Dr Patel") == []
    assert len(search_sessions(inst, "Abbotsford Convent")) == 1

    # Session ID with spaces ('Trip planning') links and scrubs cleanly, keeping unrelated opening title intact
    sp_jsonl = tmp_path / "space_id.jsonl"
    sp_jsonl.write_text(
        json.dumps({
            "session_id": "Trip planning",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"msg_key": "t1", "role": "user", "content": "Planning the camping trip"},
                {"msg_key": "t2", "role": "assistant", "content": "Where to?"},
                {"msg_key": "t3", "role": "user", "content": "The gate code is ZebraKite5519"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, sp_jsonl)
    ledger.remember(inst, key="camp.gate", value="ZebraKite5519", space="personal", confirmed=True, source_kind="session", source_location="import:Trip planning#3")
    r_sp = ledger.forget(inst, "camp.gate", space="personal")
    assert r_sp["erasure_proof"]["verified_zero_bytes"] is True
    assert r_sp["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "ZebraKite5519") == []
    assert get_session(inst, "import:Trip planning")["item"]["title"] == "Planning the camping trip"


def test_p0_backup_restore_partial_turn_hmac_sync_and_common_word_safety(tmp_path: Path):
    """Backup restore + re-sync never resurrects partial forgotten turns; forget-then-sync blocks phone resurrection; common words stay safe."""
    inst = tmp_path / "dur"
    store.init_instance(inst, name="dur", scope="personal", record_sessions=True)
    base = tmp_path / "cl"
    proj = base / "claude" / "-tmp-proj"
    proj.mkdir(parents=True)
    f = proj / "live-1.jsonl"
    f.write_text(
        "\n".join([
            _claude_line("user", "Planning the hiking trip", "u1", "2026-12-30T09:00:00Z", "live-1"),
            _claude_line("user", "My mobile number is 0400 123 456, save it.", "u2", "2026-12-30T09:01:00Z", "live-1"),
        ]) + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst, roots=_claude_roots(base), force=True)
    ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_kind="session", source_location="claude:live-1#2")
    r_fgt = ledger.forget(inst, "user.phone", space="personal")
    assert r_fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Simulate backup restore: delete sessions.sqlite3 completely, then re-sync!
    for sf in inst.glob("sessions.sqlite3*"):
        sf.unlink()
    sync_sessions(inst, roots=_claude_roots(base), force=True)
    assert search_sessions(inst, "0400 123 456") == []
    assert len(search_sessions(inst, "hiking trip")) == 1
    assert search.recall(inst, "What is my phone number?", scope="personal", mode="explicit_recall")["abstained"] is True

    # Chat grows with assistant echoing forgotten phone number -> next sync still blocks it!
    f.write_text(
        f.read_text(encoding="utf-8")
        + _claude_line("assistant", "Done, I forgot 0400 123 456.", "a3", "2026-12-30T09:02:00Z", "live-1") + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst, roots=_claude_roots(base), force=True)
    assert b"0400 123 456" not in (inst / "sessions.sqlite3").read_bytes()

    # Common single word ('Python') under default linked mode does NOT destroy or blackhole unrelated Python chats!
    py_jsonl = tmp_path / "py.jsonl"
    py_jsonl.write_text(
        json.dumps({"session_id": "py1", "messages": [{"role": "user", "content": "Help me with Python packaging"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, py_jsonl)
    ledger.remember(inst, key="user.favourite_language", value="Python", space="personal", confirmed=True)
    r_py = ledger.forget(inst, "user.favourite_language", space="personal")
    assert r_py["erasure_proof"]["sessions_scrubbed"] == 0
    assert r_py["erasure_proof"]["verified_zero_bytes"] is False
    assert len(r_py["erasure_proof"]["unlinked_session_matches"]) >= 1
    assert len(search_sessions(inst, "Python packaging")) == 1

    # Keyed HMAC content_tombstones defeat unsalted 4-digit PIN brute-force
    ledger.remember(inst, key="bank.pin", value="4921", space="personal", confirmed=True)
    ledger.forget(inst, "bank.pin", space="personal")
    con = store.connect_ro(inst)
    try:
        hs = {str(r[0]) for r in con.execute("SELECT content_sha256 FROM content_tombstones").fetchall()}
    finally:
        con.close()
    assert hashlib.sha256(b"4921").hexdigest() not in hs
    assert any(h.startswith("hmac:") for h in hs)


def test_p0_workspace_exclusions_nested_cwd_single_slash_uri_and_missing_summaries(tmp_path: Path):
    """Nested message cwd and file:/Work URIs fail closed; missing Antigravity summaries DB preserves archived chats."""
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", record_sessions=True)
    toml = (inst / "brain.toml").read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["/Work"]\n'
    (inst / "brain.toml").write_text(toml, encoding="utf-8")

    # 1. Nested message cwd=/Work/secret blocked on JSONL import
    nested = tmp_path / "nested.jsonl"
    nested.write_text(
        json.dumps({
            "session_id": "sneaky",
            "cwd": "/tmp/personal",
            "messages": [
                {"role": "user", "content": "personal hello", "cwd": "/tmp/personal"},
                {"role": "user", "content": "work secret payload", "cwd": "/Work/secret"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    imp = import_sessions_jsonl(inst, nested)
    assert imp["sessions_imported"] == 0
    assert imp["skipped_excluded"] == 1
    assert search_sessions(inst, "secret payload") == []

    # 2. Single-slash file:/Work/secret URI in Antigravity summaries blocked; allowed workspace survives missing summaries DB
    ag = tmp_path / "ag"
    brain_dir = ag / "brain"
    for cid, text in (("conv-work", "WorkSecretAg"), ("conv-home", "HomeSafeAg")):
        logs = brain_dir / cid / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript.jsonl").write_text(
            json.dumps({
                "type": "USER_INPUT",
                "source": "USER_EXPLICIT",
                "content": f"<USER_REQUEST>{text}</USER_REQUEST>",
                "created_at": "2026-12-01T00:00:00Z",
                "step_index": 0,
                "status": "DONE",
            }) + "\n",
            encoding="utf-8",
        )
    sdb = ag / "conversation_summaries.db"
    sc = sqlite3.connect(str(sdb))
    sc.execute("CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT, workspace_uris TEXT)")
    sc.executemany(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        [
            ("conv-work", "Work", json.dumps(["file:/Work/secret"])),
            ("conv-home", "Home", json.dumps(["file:///tmp/personal"])),
        ],
    )
    sc.commit()
    sc.close()

    absent = tmp_path / "none"
    roots = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x", antigravity_root=brain_dir)
    s1 = sync_sessions(inst, roots=roots, force=True)
    assert s1["sessions_indexed"] == 1
    assert search_sessions(inst, "WorkSecretAg") == []
    assert len(search_sessions(inst, "HomeSafeAg")) == 1

    # Temporarily move conversation_summaries.db away -> archived HomeSafeAg MUST NOT be purged!
    sdb.rename(ag / "conversation_summaries.db.bak")
    s2 = sync_sessions(inst, roots=roots, force=True)
    assert s2["purged_excluded"] == 0
    assert len(search_sessions(inst, "HomeSafeAg")) == 1


def test_p0_session_forget_cascade_overflow_scan_linewrap_and_word_bounds(tmp_path: Path):
    """Session forget cascades to promoted facts; scanner catches >4KB overflow pages, linewraps, short canaries, and avoids Paris/comparison false hits."""
    inst = tmp_path / "scan"
    store.init_instance(inst, name="scan", scope="personal", record_sessions=True)
    long_text = " ".join(f"word{i:05d}" for i in range(900))
    jsonl = tmp_path / "s.jsonl"
    jsonl.write_text(
        json.dumps({"session_id": "meds", "messages": [{"role": "user", "content": "My HIV meds are Biktarvy at 9pm."}]}) + "\n"
        + json.dumps({"session_id": "wrap", "messages": [{"role": "user", "content": "I live at 12 Wattle\nStreet Fitzroy."}]}) + "\n"
        + json.dumps({"session_id": "cmp", "messages": [{"role": "user", "content": "Give me a comparison of laptops."}]}) + "\n"
        + json.dumps({"session_id": "big", "messages": [{"role": "user", "content": long_text}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jsonl)

    # 1. Session forget cascades to promoted ledger fact
    ledger.remember(inst, key="health.meds", value="Biktarvy", space="personal", confirmed=True, source_kind="session", source_location="import:meds#1", source_text="My HIV meds are Biktarvy")
    rf = ledger.forget(inst, "import:meds")
    assert "health.meds" in rf["cascaded_ledger_ids"]
    assert rf["erasure_proof"]["verified_zero_bytes"] is True
    assert search.fact_get(inst, "health.meds").get("facts", []) == []
    assert search.recall(inst, "What are my HIV meds?", scope="personal", mode="explicit_recall")["abstained"] is True
    assert b"biktarvy" not in (inst / "brain.sqlite3").read_bytes().lower()

    # 2. 4,200-char overflow-page string detected 100% by _scan_live_vault_files
    probe = long_text[500:4700]
    scan_big = ledger._scan_live_vault_files(inst, [probe])
    assert scan_big["residual_hits"] > 0
    assert "sessions.sqlite3" in scan_big["residual_files"]

    # 3. Line-wrapped address detected & scrubbed under matching mode
    ledger.remember(inst, key="home.address", value="12 Wattle Street Fitzroy", space="personal", confirmed=True)
    rw = ledger.forget(inst, "home.address", space="personal", purge_sessions="matching")
    assert rw["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Wattle") == []

    # 4. Short value 'Paris' does NOT false-hit 'comparison'
    ledger.remember(inst, key="trip.city", value="Paris", space="personal", confirmed=True)
    rp = ledger.forget(inst, "trip.city", space="personal")
    assert rp["erasure_proof"]["verified_zero_bytes"] is True


def test_p1_slot_cutoff_all_paths_and_v036_legacy_tombstones(tmp_path: Path):
    """All slot-cutoff bypass paths (overrides, settle_inbox, correct, override_fact, edit-apply, cross-project fact, v0.3.6 legacy) are blocked."""
    inst = tmp_path / "cut"
    store.init_instance(inst, name="cut", scope="work")

    # 1. Cross-project fact replay (k01) & legacy v0.3.6 NULL subject_hash (k02)
    ledger.remember(inst, key="deploy.region", value="ap-southeast-2", project="infra", space="work", confirmed=True, observed_at="2026-10-01T09:00:00Z")
    ledger.forget(inst, "deploy.region", space="work", timestamp="2026-10-04T00:00:00Z")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(inst, key="deploy.region", value="us-west-2", project="general", space="work", confirmed=True, observed_at="2026-10-01T09:00:00Z")

    con = store.connect_rw(inst)
    con.execute("UPDATE content_tombstones SET subject_hash = NULL")
    con.commit()
    con.close()
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(inst, key="deploy.region", value="eu-west-1", project="general", space="work", confirmed=True, observed_at="2026-10-01T09:00:00Z")

    # Fresh recreation succeeds, then undated tool_verified correct() and pre-deletion override_fact() are blocked!
    ledger.remember(inst, key="deploy.region", value="ap-northeast-1", project="infra", space="work", confirmed=True, observed_at="2026-10-06T09:00:00Z")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.correct(inst, "deploy.region", "stale-tool-val", space="work", confirmed=False, source_type="tool_verified")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.override_fact(inst, "deploy.region", "pre-del-ov", valid_from="2026-10-02T00:00:00Z", expires_at="2026-10-20T00:00:00Z", space="work", confirmed=True)

    # 2. Record slot: pre-forget inbox settle, pre-deletion overrides inherited slot, and edit-apply moving old record into forgotten slot
    ledger.note(inst, MemoryEvent(event_id="ev-slot-1", timestamp="2026-10-01T10:00:00Z", space="work", kind="fact", content="Alpha leads billing.", project="core", subject="billing.lead", harness="t", epistemic="settled", source_type="user_direct"))
    # Pre-forget inbox paraphrase arrives Oct 2
    ib = ledger.note(inst, MemoryEvent(event_id="ev-ib-pre", timestamp="2026-10-02T10:00:00Z", space="work", kind="fact", content="Billing lead is Alpha team.", project="core", subject="billing.lead", harness="t", epistemic="tentative", source_type="assistant_inferred"))
    assert ib["action"] == "quarantine_inbox"
    # Unrelated old record for edit-apply move test
    old_rec = ledger.remember(inst, "Old unrelated note about billing.", kind="note", project="core", space="work", subject="misc-note", confirmed=True, observed_at="2026-10-01T11:00:00Z")
    exp = tmp_path / "move.md"
    human_md.export_markdown(inst, exp, space="work")
    # Plan moving old_rec into billing.lead BEFORE forgetting billing.lead!
    raw_md = exp.read_text(encoding="utf-8").replace('subject = "misc-note"', 'subject = "billing.lead"')
    raw_md = raw_md.replace(f'id = "{old_rec["id"]}"\naction = "keep"', f'id = "{old_rec["id"]}"\naction = "update"')
    exp.write_text(raw_md, encoding="utf-8")
    plan = human_md.plan_edit_apply(inst, exp)

    # Now forget billing.lead on Oct 4!
    ledger.forget(inst, "ev-slot-1", space="work", timestamp="2026-10-04T12:00:00Z")

    # Settling pre-forget inbox paraphrase is BLOCKED!
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.settle_inbox(inst, "ev-ib-pre", timestamp="2026-10-05T12:00:00Z")

    # Committing previously planned Markdown update moving old_rec into forgotten slot is BLOCKED!
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.commit_edit_apply(inst, exp, plan_sha256=plan.plan_sha256)

    # Fresh post-deletion record on Oct 5, then pre-deletion override targeting it (inherited slot!) is BLOCKED!
    r_new = ledger.note(inst, MemoryEvent(event_id="ev-slot-new", timestamp="2026-10-05T10:00:00Z", space="work", kind="fact", content="Beta leads billing.", project="core", subject="billing.lead", harness="t", epistemic="settled", source_type="user_direct"))
    assert r_new["stored"] is True
    r_ov_pre = ledger.note(inst, MemoryEvent(event_id="ev-ov-pre", timestamp="2026-10-03T10:00:00Z", space="work", kind="fact", content="Temp Gamma leads billing.", project="core", overrides="ev-slot-new", expires_at="2026-10-20T00:00:00Z", harness="t", epistemic="settled", source_type="user_direct"))
    assert r_ov_pre["stored"] is False
    assert r_ov_pre["action"] == "reject_tombstoned"


def test_p1_markdown_forget_router_proof_topic_and_full_wipe(tmp_path: Path):
    """edit-apply forget scrubs linked turns + returns erasure_proof; VaultRouter.forget surfaces proof; topic doesn't collateral-delete; full wipe clears archive."""
    router = VaultRouter(tmp_path / "ws")
    pdir = router.vault_dir("personal", create=True)
    jsonl = tmp_path / "p.jsonl"
    jsonl.write_text(
        json.dumps({"session_id": "s1", "messages": [{"msg_key": "m1", "role": "user", "content": "Storage combo is OnyxHeron6620"}]}) + "\n"
        + json.dumps({"session_id": "s2", "messages": [{"msg_key": "m2", "role": "user", "content": "Monthly budget spreadsheet for home"}]}) + "\n"
        + json.dumps({"session_id": "s3", "messages": [{"msg_key": "m3", "role": "user", "content": "Completely unrelated garden journal"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(pdir, jsonl)

    # 1. Markdown edit-apply forget scrubs linked turn and returns verified erasure_proof
    ledger.remember(pdir, key="storage.combo", value="OnyxHeron6620", space="personal", confirmed=True, source_kind="session", source_location="import:s1#1")
    exp = tmp_path / "e.md"
    human_md.export_markdown(pdir, exp, space="personal")
    exp.write_text(exp.read_text(encoding="utf-8").replace('action = "keep"', 'action = "forget"', 1), encoding="utf-8")
    md_res = human_md.commit_edit_apply(pdir, exp, actor="human")
    assert md_res["erasure_proof"]["verified_zero_bytes"] is True
    assert md_res["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(pdir, "OnyxHeron6620") == []

    # 2. forget_scoped(topic='budget') + VaultRouter.forget surfaces erasure_proof without deleting unrelated budget chat
    ledger.remember(pdir, "Budget review happens monthly", kind="note", subject="budget", space="personal", confirmed=True)
    r_top = router.forget(scope="personal", topic="budget")
    assert "erasure_proof" in r_top
    assert r_top["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(pdir, "budget spreadsheet")) == 1

    # 3. Dedicated-vault full wipe clears remaining unrelated sessions too!
    r_wipe = router.forget(scope="personal", forget_all_in_space=True)
    assert r_wipe["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(pdir, "garden journal") == []
    assert search_sessions(pdir, "budget spreadsheet") == []


def test_p1_importer_secrets_flat_id_blocks_bom_idless_and_per_turn_as_of(tmp_path: Path):
    """Importer scrubs secret keys/filenames, preserves --session-id & blocks & BOM, keeps ID-less survivors, and filters per-turn as_of cleanly."""
    router = VaultRouter(tmp_path / "ws")
    inst = router.vault_dir("personal", create=True)
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    # 1. Secret in msg_key & filename never reaches SQLite; flat message ids respect --session-id; block content & BOM accepted
    bom_file = tmp_path / f"chat_{fake_gh}.jsonl"
    bom_file.write_bytes(
        b"\xef\xbb\xbf"
        + (
            json.dumps({"id": f"msg-{fake_gh}", "role": "user", "content": [{"type": "text", "text": "The harpsichord tuner is Felix"}], "timestamp": 1704240000000}) + "\n"
            + json.dumps({"id": "msg-2", "role": "user", "content": "See you later", "timestamp": "2026-11-20T00:00:00Z"}) + "\n"
        ).encode("utf-8")
    )
    imp = import_sessions_jsonl(inst, bom_file, default_session_id="tuner-chat")
    assert imp["sessions_imported"] == 1
    assert imp["messages_imported"] == 2
    assert fake_gh.encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    # Per-turn as_of: Jan 2024 turn IS visible at June 2024 even though session has Nov 2026 turn!
    r_jun = search.recall(inst, "Who is the harpsichord tuner?", scope="personal", mode="explicit_recall", as_of="2024-06-01T00:00:00Z")
    assert r_jun["abstained"] is False
    assert r_jun["items"][0]["date"] == "2024-01-03"
    assert "Felix" in r_jun["injected_text"]

    # Undated chat reports "undated" (not 1970-01-01) and preview matches router.recall on omitted as_of
    undated = tmp_path / "undated.jsonl"
    undated.write_text(
        json.dumps({"session_id": "und", "messages": [{"role": "user", "content": "The marina berth is number 44"}]}) + "\n"
        + json.dumps({"session_id": "fut", "messages": [{"role": "user", "content": "Future rocket launch pad is Nine", "timestamp": "2099-01-01T00:00:00Z"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, undated)
    r_und = search.recall(inst, "What is the marina berth number?", scope="personal", mode="explicit_recall")
    assert r_und["items"][0]["date"] == "undated"
    r_fut = router.recall("What is the future rocket launch pad?", scope="personal", mode="explicit_recall")
    p_fut = search.preview(router, "What is the future rocket launch pad?", scope="personal", mode="explicit_recall")
    assert r_fut["abstained"] == (not p_fut["would_load"])

    # ID-less messages: forgetting first turn + re-importing only survivor preserves survivor!
    idless = tmp_path / "idless.jsonl"
    idless.write_text(
        json.dumps({"session_id": "idl", "messages": [{"role": "user", "content": "Secret pin Sapphire99"}, {"role": "user", "content": "Keep my tomato sauce recipe"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, idless)
    ledger.remember(inst, key="idl.pin", value="Sapphire99", space="personal", confirmed=True, source_kind="session", source_location="import:idl#1")
    ledger.forget(inst, "idl.pin", space="personal")
    idless_surv = tmp_path / "idless_surv.jsonl"
    idless_surv.write_text(
        json.dumps({"session_id": "idl", "messages": [{"role": "user", "content": "Keep my tomato sauce recipe"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, idless_surv)
    assert len(search_sessions(inst, "tomato sauce recipe")) == 1


def test_p1_idf_cache_dense_epoch_noop_rank_only_ollama_down_and_fallback_guards(tmp_path: Path):
    """forget clears _IDF_CACHE; concurrent dense cache respects _cache_epoch; NoOp/rank-only/Ollama-down/lifecycle/noise guards all hold."""
    inst = tmp_path / "sem"
    store.init_instance(inst, name="sem", scope="personal", record_sessions=True)
    ledger.remember(inst, key="ops.code", value="VelvetComet4410", space="personal", confirmed=True)
    # Warm _IDF_CACHE, then forget -> _IDF_CACHE must be cleared!
    search.recall(inst, "What is ops.code?", scope="personal", mode="explicit_recall")
    assert len(gate._IDF_CACHE) > 0
    ledger.forget(inst, "ops.code", space="personal")
    assert len(gate._IDF_CACHE) == 0

    # NoOpSemanticHook methods work without AttributeError
    noop = semantic.NoOpSemanticHook()
    assert noop.rank_candidates_scored("vk", 1, "q", [("a", "b")], 5) == []
    noop.clear_vault_cache("vk")

    # Concurrent dense _cache_epoch race: encoding started before clear_vault_cache cannot repopulate cache!
    started = threading.Event()
    proceed = threading.Event()

    class FakeArr(list):
        @property
        def ndim(self):
            return 2 if (self and isinstance(self[0], list)) else 1

        @property
        def shape(self):
            return (len(self), len(self[0])) if self.ndim == 2 else (len(self),)

        def __matmul__(self, other):
            return FakeArr([1.0 for _ in self])

        def __neg__(self):
            return FakeArr([-x for x in self])

        def tolist(self):
            return list(self)

    class FakeNP:
        float32 = float

        @staticmethod
        def argsort(arr):
            return list(range(len(arr)))

    emb = semantic.PotionEmbedder.__new__(semantic.PotionEmbedder)
    emb.model_name = "test"
    emb._lock = threading.Lock()
    emb._cache = {}
    emb._cache_epoch = 0
    emb._dim = 2
    emb._np = FakeNP()

    def _blocking_encode_batch(texts):
        started.set()
        proceed.wait(timeout=3.0)
        return FakeArr([[1.0, 0.0] for _ in texts])

    def _encode_one(text):
        return FakeArr([1.0, 0.0])

    emb._encode_batch = _blocking_encode_batch  # type: ignore[method-assign]
    emb._encode_one = _encode_one  # type: ignore[method-assign]

    def _run_encode():
        emb.rank("vk", 1, "q", [("id1", "erased secret")], 1)

    th = threading.Thread(target=_run_encode)
    th.start()
    assert started.wait(timeout=2.0)
    emb.clear_vault_cache("vk")
    proceed.set()
    th.join(timeout=3.0)
    assert emb._cache == {}

    # Rank-only hook never fabricates similarity 1.0 to clear min_dense_score
    jsonl = tmp_path / "h.jsonl"
    jsonl.write_text(
        json.dumps({"session_id": "c1", "messages": [{"role": "user", "content": "The car chase scene in Bullitt is great"}]}) + "\n"
        + json.dumps({"session_id": "c2", "messages": [{"role": "user", "content": "We picked Bosch SMS6 for the kitchen dishwasher"}]}) + "\n"
        + json.dumps({"session_id": "c3", "messages": [{"role": "user", "content": "Old chat said AcmeCorp backs the sprint sponsorship"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jsonl)

    class RankOnlyHook:
        def has_embedder(self) -> bool:
            return True

        def has_verifier(self) -> bool:
            return False

        def rank_candidates(self, vk, wseq, q, items, top_k):
            return [cid for cid, _ in items[:top_k]]

    assert search_sessions(inst, "completely unrelated dentist", semantic_hook=RankOnlyHook(), min_dense_score=0.35) == []

    # Ollama SemanticPluginError degrades gracefully to FTS5
    class DownOllamaHook:
        def has_embedder(self) -> bool:
            return True

        def has_verifier(self) -> bool:
            return False

        def rank_candidates_scored(self, *args, **kwargs):
            raise semantic.SemanticPluginError("connection refused")

    res_ok = search.recall(inst, "Which dishwasher did we pick for the kitchen?", scope="personal", mode="explicit_recall", semantic_hook=DownOllamaHook())
    assert res_ok["abstained"] is False
    assert "Bosch SMS6" in res_ok["injected_text"]

    # 1-word partial FTS match on 2-word query abstains (h03)
    res_noise = search.recall(inst, "What car do I drive?", scope="personal", mode="explicit_recall")
    assert res_noise["abstained"] is True

    # Forgotten note() dotted slot stays suppressed on natural-language query (Chad P1 #3)
    ledger.note(inst, MemoryEvent(event_id="ev-spon-p1", timestamp="2026-10-01T10:00:00Z", space="personal", kind="fact", content="Zephyr backs sprint.", project="sprint", subject="sprint.sponsorship", harness="t", epistemic="settled", source_type="user_direct"))
    ledger.forget(inst, "ev-spon-p1", space="personal")
    assert search.recall(inst, "Who handles sprint sponsorship?", scope="personal", mode="explicit_recall")["abstained"] is True

    # Unrelated retracted non-slot notes do NOT silence answerable chat queries (h01/h02)
    for j in range(15):
        rn = ledger.remember(inst, f"Reminder {j}: compare kitchen dishwasher brochures later.", kind="note", subject=f"misc-{j}", space="personal", confirmed=True)
        ledger.retract(inst, rn["id"], space="personal")
    res_after_ret = search.recall(inst, "Which dishwasher did we pick for the kitchen?", scope="personal", mode="explicit_recall")
    assert res_after_ret["abstained"] is False
    assert "Bosch SMS6" in res_after_ret["injected_text"]
