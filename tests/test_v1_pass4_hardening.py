"""Pass 4 Hardening regression tests covering every P0/P1 finding from Chad's Pass 4 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import human_md, ledger, search, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    import_sessions_jsonl,
    search_sessions,
    sync_sessions,
)
from brill_brain.vaults import VaultRouter


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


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


def test_p0_1_unlinked_linked_forget_preserves_existing_unrelated_chat_across_import(tmp_path: Path):
    """Forgetting an unlinked multi-word fact ('West End') under linked mode never deletes unrelated chats on later import."""
    inst = tmp_path / "west_end"
    store.init_instance(inst, name="west_end", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "bread.jsonl",
        [{"session_id": "shop", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Pick up sourdough bread in West End tomorrow"}]}],
    )
    import_sessions_jsonl(inst, tmp_path / "bread.jsonl")

    ledger.remember(inst, key="office.suburb", value="West End", space="personal", confirmed=True)
    fgt = ledger.forget(inst, "office.suburb", space="personal", purge_sessions="linked")
    assert fgt["erasure_proof"]["sessions_scrubbed"] == 0

    _write_jsonl(
        tmp_path / "other.jsonl",
        [{"session_id": "other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Unrelated coffee meeting"}]}],
    )
    import_sessions_jsonl(inst, tmp_path / "other.jsonl")
    assert len(search_sessions(inst, "sourdough bread")) == 1
    assert len(search_sessions(inst, "West End")) == 1


def test_p0_2_duplicate_explicit_ids_reversed_on_reimport_delete_only_secret(tmp_path: Path):
    """Duplicate explicit IDs use order-independent content-hash keys so reversing order on reimport deletes only the promoted secret."""
    # 1. Generic JSONL
    inst = tmp_path / "rev_jsonl"
    store.init_instance(inst, name="rev_jsonl", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "dup.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": "Promoted secret AmberVault77"},
                    {"id": "dup", "role": "user", "content": "Unrelated garden note Sunflower"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="sec.v", value="AmberVault77", space="personal", confirmed=True, source_location="import:s1#1")
    # Reverse order and reimport!
    _write_jsonl(
        jl,
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": "Unrelated garden note Sunflower"},
                    {"id": "dup", "role": "user", "content": "Promoted secret AmberVault77"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    fgt = ledger.forget(inst, "sec.v", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "AmberVault77") == []
    assert len(search_sessions(inst, "Sunflower")) == 1

    # 2. Claude sync
    inst2 = tmp_path / "rev_claude"
    store.init_instance(inst2, name="rev_claude", scope="personal", record_sessions=True)
    base = tmp_path / "cl"
    proj = base / "claude" / "-tmp-proj"
    proj.mkdir(parents=True)
    cf = proj / "c1.jsonl"
    cf.write_text(
        "\n".join([
            _claude_line("user", "Promoted secret JadeVault88", "dup", "2026-09-01T10:00:00Z", "c1"),
            _claude_line("user", "Unrelated cycling route Riverloop", "dup", "2026-09-01T10:01:00Z", "c1"),
        ]) + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst2, roots=_claude_roots(base), force=True)
    ledger.remember(inst2, key="sec.c", value="JadeVault88", space="personal", confirmed=True, source_location="claude:c1#1")
    cf.write_text(
        "\n".join([
            _claude_line("user", "Unrelated cycling route Riverloop", "dup", "2026-09-01T10:00:00Z", "c1"),
            _claude_line("user", "Promoted secret JadeVault88", "dup", "2026-09-01T10:01:00Z", "c1"),
        ]) + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst2, roots=_claude_roots(base), force=True)
    fgt2 = ledger.forget(inst2, "sec.c", space="personal")
    assert fgt2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "JadeVault88") == []
    assert len(search_sessions(inst2, "Riverloop")) == 1


def test_p0_3_and_p0_4_session_forget_explicit_linked_no_escalation_and_mid_lock_recovery(tmp_path: Path, monkeypatch):
    """Explicit linked retry never escalates prior matching or clears prior all; mid-forget lock preserves matching recovery."""
    # 1. Prior matching session forget -> explicit linked retry does NOT delete other session & leaves matching pending!
    inst1 = tmp_path / "no_esc_m"
    store.init_instance(inst1, name="no_esc_m", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "m.jsonl",
        [
            {"session_id": "t1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "CoralReef55"}]},
            {"session_id": "t2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Copy of CoralReef55"}]},
        ],
    )
    import_sessions_jsonl(inst1, tmp_path / "m.jsonl")
    lk = sqlite3.connect(str(inst1 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst1, "import:t1", purge_sessions="matching")
    finally:
        lk.rollback()
        lk.close()
    r_linked = ledger.forget(inst1, "import:t1", purge_sessions="linked")
    assert r_linked["erasure_proof"]["pending_session_scrubs"] >= 1
    assert r_linked["erasure_proof"]["verified_zero_bytes"] is False
    scon1 = sqlite3.connect(str(inst1 / "sessions.sqlite3"))
    try:
        assert scon1.execute("SELECT count(*) FROM messages WHERE session_fk = 'import:t2'").fetchone()[0] == 1
    finally:
        scon1.close()

    # 2. Prior all session forget -> explicit linked retry does NOT clear the pending all wipe!
    inst2 = tmp_path / "no_clr_all"
    store.init_instance(inst2, name="no_clr_all", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst2, tmp_path / "m.jsonl")
    lk2 = sqlite3.connect(str(inst2 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk2.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst2, "import:t1", purge_sessions="all")
    finally:
        lk2.rollback()
        lk2.close()
    r_linked2 = ledger.forget(inst2, "import:t1", purge_sessions="linked")
    assert r_linked2["erasure_proof"]["pending_session_scrubs"] >= 1
    assert r_linked2["erasure_proof"]["verified_zero_bytes"] is False

    # 3. Lock acquired immediately AFTER forget_session succeeds -> matching scan fails, stays pending, retry erases Indigo!
    inst3 = tmp_path / "mid_lock"
    store.init_instance(inst3, name="mid_lock", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "ind.jsonl",
        [
            {"session_id": "orig", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Indigo"}]},
            {"session_id": "dup", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Duplicate Indigo here"}]},
        ],
    )
    import_sessions_jsonl(inst3, tmp_path / "ind.jsonl")

    from brill_brain.sessions import store as sstore

    orig_scrub = sstore.scrub_sessions_for_forget
    fail_once = {"flag": True}

    def locked_once(*args, **kwargs):
        if fail_once["flag"]:
            fail_once["flag"] = False
            raise sqlite3.OperationalError("database is locked")
        return orig_scrub(*args, **kwargs)

    monkeypatch.setattr(sstore, "scrub_sessions_for_forget", locked_once)
    f_mid = ledger.forget(inst3, "import:orig", purge_sessions="matching")
    assert f_mid["physical_scrub_complete"] is False
    assert f_mid["erasure_proof"]["pending_session_scrubs"] >= 1
    assert f_mid["erasure_proof"]["verified_zero_bytes"] is False

    # Retry succeeds and purges duplicate Indigo!
    f_retry = ledger.forget(inst3, "import:orig", purge_sessions="matching")
    assert f_retry["physical_scrub_complete"] is True
    assert f_retry["erasure_proof"]["pending_session_scrubs"] == 0
    assert f_retry["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst3, "Indigo") == []


def test_p0_5_p0_6_p0_7_alpha_digit_retry_msg_key_scan_restored_title_and_backfill_hash(tmp_path: Path):
    """Whole-session linked retry catches BlueOrchidVault2027 & msg_key copy; restored archive search scrubs title; locked-then-import retry backfills ledger hash."""
    # 1. Whole-session linked retry of BlueOrchidVault contained in BlueOrchidVault2027 + copy in another msg_key
    inst = tmp_path / "orchid"
    store.init_instance(inst, name="orchid", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "o.jsonl",
        [
            {
                "session_id": "a",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "m1", "role": "user", "content": "Tag is BlueOrchidVault2027"},
                    {"msg_key": "m2", "role": "user", "content": "Keep sunny walk"},
                ],
            },
            {
                "session_id": "b",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [{"msg_key": "BlueOrchidVault", "role": "user", "content": "Innocent body"}],
            },
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "o.jsonl")
    ledger.remember(inst, key="proj.tag", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:a")
    lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst, "proj.tag", space="personal")
    finally:
        lk.rollback()
        lk.close()
    r2 = ledger.forget_scoped(inst, space="personal", target_id="proj.tag")
    # Linked turn BlueOrchidVault2027 is scrubbed, sunny walk kept, AND copy in b's msg_key is caught so verified_zero_bytes is False!
    assert search_sessions(inst, "BlueOrchidVault2027") == []
    assert len(search_sessions(inst, "sunny walk")) == 1
    assert r2["erasure_proof"]["verified_zero_bytes"] is False
    assert "sessions.sqlite3" in r2["erasure_proof"]["residual_files"]

    # 2. Restored pre-forget archive search scrubs forgotten title on surviving turn
    inst2 = tmp_path / "title_s"
    store.init_instance(inst2, name="title_s", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "t2.jsonl",
        [
            {
                "session_id": "mix",
                "started_at": "2026-09-01T10:00:00Z",
                "title": "Secret SapphireVault99 kickoff",
                "messages": [
                    {"msg_key": "k1", "role": "user", "content": "Secret SapphireVault99 kickoff"},
                    {"msg_key": "k2", "role": "user", "content": "Weekly groceries list"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="v.code", value="SapphireVault99", space="personal", confirmed=True, source_location="import:mix#1")
    pre = tmp_path / "pre_sess.sqlite3"
    shutil.copy2(inst2 / "sessions.sqlite3", pre)
    assert ledger.forget(inst2, "v.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    for suf in ("-wal", "-shm"):
        p = inst2 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre, inst2 / "sessions.sqlite3")
    hits_g = search_sessions(inst2, "groceries")
    assert len(hits_g) == 1
    assert "SapphireVault99" not in json.dumps(hits_g)

    # 3. Locked linked Indigo forget -> unlock -> import unrelated -> retry backfills ledger turn hash -> survives ledger-only restore + changed ID!
    inst3 = tmp_path / "bf_hash"
    store.init_instance(inst3, name="bf_hash", scope="personal", record_sessions=True)
    jl3 = _write_jsonl(
        tmp_path / "i3.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a1", "role": "user", "content": "Keep chat"},
                    {"id": "a2", "role": "user", "content": "Indigo"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="c.ind", value="Indigo", space="personal", confirmed=True, source_location="import:s1#2")
    lk3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"), timeout=0.1)
    try:
        lk3.execute("BEGIN EXCLUSIVE")
        ledger.forget(inst3, "c.ind", space="personal")
    finally:
        lk3.rollback()
        lk3.close()
    _write_jsonl(tmp_path / "unr.jsonl", [{"session_id": "u", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Unrelated"}]}])
    import_sessions_jsonl(inst3, tmp_path / "unr.jsonl")
    r_bf = ledger.forget_scoped(inst3, space="personal", target_id="c.ind")
    # Turn was already purged during the intervening import so retry had 0 plaintext canaries to byte-scan:
    # honest not_checked + 0 pending + 0 residual hits, AND content_sha256 is backfilled for ledger-only restore!
    assert r_bf["erasure_proof"]["pending_session_scrubs"] == 0
    assert r_bf["erasure_proof"]["residual_hits"] == 0
    assert r_bf["erasure_proof"]["erasure_status"] == "not_checked"
    assert r_bf["erasure_proof"]["verified_zero_bytes"] is False

    # Delete sessions.sqlite3 (ledger-only restore) and reimport with CHANGED message ID!
    for suf in ("", "-wal", "-shm"):
        p = inst3 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    jl3_changed = _write_jsonl(
        tmp_path / "i3_ch.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "z1", "role": "user", "content": "Keep chat"},
                    {"id": "z2", "role": "user", "content": "Indigo"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst3, jl3_changed)
    assert search_sessions(inst3, "Indigo") == []


def test_p1_cross_entity_markdown_double_corrected_title_and_mixed_plural_4word_slot(tmp_path: Path):
    """Markdown blocks forget record billing.lead + create/settle fact billing.lead; double-corrected custom title fully redacted; mixed plural 4-word slot blocked."""
    # 1. Cross-entity Markdown same-batch forget record + create backdated fact / settle inbox fact
    inst = tmp_path / "md_x"
    store.init_instance(inst, name="md_x", scope="personal", record_sessions=True)
    r_cur = ledger.remember(inst, "Alice leads billing", kind="note", subject="billing.lead", space="personal", confirmed=True)
    f_inb = ledger.remember(inst, key="billing.lead", value="Bob proposed", space="personal", epistemic="tentative", confirmed=False)
    assert f_inb["status"] == "applied"

    exp1 = tmp_path / "x1.md"
    human_md.export_markdown(inst, exp1, space="personal", include_inbox=True)
    t1 = exp1.read_text(encoding="utf-8")
    p1 = t1.split(f'id = "{r_cur["id"]}"', 1)
    p1[1] = p1[1].replace('action = "keep"', 'action = "forget"', 1)
    t1 = f'id = "{r_cur["id"]}"'.join(p1)
    t1 = t1.replace('status = "inbox"', 'status = "current"', 1).replace('epistemic = "tentative"', 'epistemic = "settled"', 1)
    exp1.write_text(t1, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp1)

    # Also forget record billing.lead + create backdated fact billing.lead (with no pre-existing fact)
    inst1b = tmp_path / "md_x2"
    store.init_instance(inst1b, name="md_x2", scope="personal", record_sessions=True)
    r_cur2 = ledger.remember(inst1b, "Alice leads billing", kind="note", subject="billing.lead", space="personal", confirmed=True)
    exp2 = tmp_path / "x2.md"
    human_md.export_markdown(inst1b, exp2, space="personal")
    t2 = exp2.read_text(encoding="utf-8")
    p2 = t2.split(f'id = "{r_cur2["id"]}"', 1)
    p2[1] = p2[1].replace('action = "keep"', 'action = "forget"', 1)
    t2 = f'id = "{r_cur2["id"]}"'.join(p2)
    t2 += (
        "\n<!-- brill-brain:item -->\n"
        "+++\n"
        'entity = "fact"\n'
        'action = "create"\n'
        'space = "personal"\n'
        'project_id = "general"\n'
        'key = "billing.lead"\n'
        'status = "current"\n'
        'epistemic = "settled"\n'
        "version = 0\n"
        'valid_from = "2026-09-01T10:00:00Z"\n'
        "+++\n"
        "Backdated Charlie\n"
    )
    exp2.write_text(t2, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst1b, exp2)

    # 2. Double-corrected custom-title record: second record_history.old_title ALSO redacted on session forget!
    inst2 = tmp_path / "dbl_title"
    store.init_instance(inst2, name="dbl_title", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "dt.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "SecretDoubleTitle99"}]}],
    )
    import_sessions_jsonl(inst2, tmp_path / "dt.jsonl")
    rc = ledger.remember(
        inst2,
        "First body",
        kind="note",
        title="SecretDoubleTitle99",
        space="personal",
        confirmed=True,
        source_location="import:s1#1",
    )
    ledger.correct(inst2, rc["id"], "Second body", space="personal", reason="c1")
    ledger.correct(inst2, rc["id"], "Third body", space="personal", reason="c2")
    f_dt = ledger.forget(inst2, "import:s1")
    assert f_dt["erasure_proof"]["verified_zero_bytes"] is True
    assert b"SecretDoubleTitle99" not in (inst2 / "brain.sqlite3").read_bytes()

    # 3. Mixed plural/singular 4-word slot (`sales.sponsorship.account_manager` vs "sales sponsorship accounts manager")
    inst3 = tmp_path / "sales4"
    store.init_instance(inst3, name="sales4", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "s4.jsonl",
        [{"session_id": "s4", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Dana is the sales sponsorship account manager."}]}],
    )
    import_sessions_jsonl(inst3, tmp_path / "s4.jsonl")
    r_s4 = ledger.remember(inst3, "Dana leads sales sponsorship accounts", kind="note", subject="sales.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst3, r_s4["id"], space="personal")
    assert search.recall(inst3, "Who is the sales sponsorship accounts manager?", mode="explicit_recall")["abstained"] is True
