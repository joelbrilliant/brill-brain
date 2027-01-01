"""Pass 18 hardening regression tests covering all 5 findings (4 P0, 1 P1) from Chad's Pass 18 review."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, search, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _remove_sessions_archive(inst: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()


def test_p0_1_legacy_tail_forget_after_append_preserves_both_surviving_siblings(tmp_path: Path):
    """P0-1: On 115e9d2/a2c8931/c728d56, promote a from [b:X,a:X], import [b:X,c:X,a:X], forget a, upgrade -> BOTH b and c survive."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p18_tail_{legacy_kind}"
        store.init_instance(inst, name=f"p18_tail_{legacy_kind}", scope="personal", record_sessions=True)
        j_ba = _write_jsonl(
            tmp_path / f"ba_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Shared note CoralCrest11"},
                {"id": "a", "role": "user", "content": "Shared note CoralCrest11"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ba)
        ledger.remember(inst, key="crest.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#2")

        j_bca = _write_jsonl(
            tmp_path / f"bca_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Shared note CoralCrest11"},
                {"id": "c", "role": "user", "content": "Shared note CoralCrest11"},
                {"id": "a", "role": "user", "content": "Shared note CoralCrest11"},
            ]}],
        )
        import_sessions_jsonl(inst, j_bca)
        ledger.forget(inst, "crest.a", space="personal")

        # Rewrite DBs to exact legacy build state (content_sha256='', _sibling_kept_, a2c8931/c728d56 had only |sib:h8(b))
        lcon = store.connect_rw(inst)
        try:
            row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
            base_tid = str(row["target_id"]).split("|", 1)[0]
            if legacy_kind == "115e9d2":
                new_tid = base_tid
            else:
                from brill_brain.sessions.store import _msg_key_h8
                new_tid = f"{base_tid}|sib:{_msg_key_h8('b')}"
            lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (new_tid, int(row["id"])))
            lcon.commit()
        finally:
            lcon.close()
        scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute("UPDATE forgotten_messages SET content_sha256 = '_sibling_kept_' WHERE msg_key = 'a'")
        scon.commit()
        scon.close()

        j_other = _write_jsonl(
            tmp_path / f"other_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        rows = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"]
        assert rows == [{"msg_key": "b"}, {"msg_key": "c"}], f"{legacy_kind} dropped a surviving sibling: {rows}"


def test_p0_2_115e9d2_reimport_single_z_with_custom_title_purges_z(tmp_path: Path):
    """P0-2: On 115e9d2, forgetting a from [a:X,b:X] then importing [z:X] with a custom title purges z on upgrade and ledger-only replay."""
    inst = tmp_path / "p18_z_ct_115"
    store.init_instance(inst, name="p18_z_ct_115", scope="personal", record_sessions=True)
    j_ab = _write_jsonl(
        tmp_path / "ab_115.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Legacy secret OnyxBight22"},
            {"id": "b", "role": "user", "content": "Legacy secret OnyxBight22"},
        ]}],
    )
    import_sessions_jsonl(inst, j_ab)
    ledger.remember(inst, key="bight.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "bight.a", space="personal")

    lcon = store.connect_rw(inst)
    try:
        row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
        bare_tid = str(row["target_id"]).split("|", 1)[0]
        lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (bare_tid, int(row["id"])))
        lcon.commit()
    finally:
        lcon.close()

    # Simulate pre-upgrade 115e9d2 import of [z:X] with a custom title
    seed = tmp_path / "seed_z_ct"
    store.init_instance(seed, name="seed_z_ct", scope="personal", record_sessions=True)
    j_z_ct = _write_jsonl(
        tmp_path / "z_ct_115.jsonl",
        [{"session_id": "s1", "title": "Custom PreUpgrade Title", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Legacy secret OnyxBight22"},
        ]}],
    )
    import_sessions_jsonl(seed, j_z_ct)
    _remove_sessions_archive(inst)
    shutil.copy2(seed / "sessions.sqlite3", inst / "sessions.sqlite3")
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("DELETE FROM reconciled_tombstones")
    scon.execute("UPDATE sessions SET title = 'Legacy secret OnyxBight22' WHERE id = 'import:s1'")
    scon.execute(
        "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES ('import:s1', 'a', '_sibling_kept_', '2026-09-02T00:00:00Z')"
    )
    scon.commit()
    scon.close()

    j_other = _write_jsonl(
        tmp_path / "other_115.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst, j_other)
    assert search_sessions(inst, "OnyxBight22") == []

    # Ledger-only replay MUST STILL suppress z:X!
    _remove_sessions_archive(inst)
    import_sessions_jsonl(inst, j_z_ct)
    assert search_sessions(inst, "OnyxBight22") == []


def test_p0_3_unicode_boundary_and_short_name_custom_titles(tmp_path: Path):
    """P0-3: Unicode boundary 'CafeNoirβ' never backs 'Launch code: CaféNoir', and 3-char 'Contact name: Amy' is scrubbed directly."""
    # (a) Unicode boundary CafeNoirβ
    inst1 = tmp_path / "p18_beta"
    store.init_instance(inst1, name="p18_beta", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "beta.jsonl",
        [{"session_id": "s1", "title": "Launch code: CaféNoir", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "The launch code is CaféNoir"},
            {"id": "b", "role": "user", "content": "Launch code: CafeNoirβ"},
        ]}],
    )
    import_sessions_jsonl(inst1, j1)
    snap1 = tmp_path / "snap_beta.sqlite3"
    shutil.copy2(inst1 / "sessions.sqlite3", snap1)
    ledger.remember(inst1, key="ops.cafe", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    f1 = ledger.forget(inst1, "ops.cafe", space="personal")
    assert f1["erasure_proof"]["verified_zero_bytes"] is True
    assert "CaféNoir" not in json.dumps(get_session(inst1, "import:s1"))
    assert "CaféNoir".encode("utf-8") not in (inst1 / "sessions.sqlite3").read_bytes()

    _remove_sessions_archive(inst1)
    shutil.copy2(snap1, inst1 / "sessions.sqlite3")
    assert "CaféNoir" not in json.dumps(search_sessions(inst1, "CafeNoirβ"))
    assert "CaféNoir" not in json.dumps(search.recall(inst1, "CafeNoirβ", mode="explicit_recall"))
    with pytest.raises(RuntimeError):
        sessions_query(inst1, "SELECT title FROM sessions")

    # (b) Short 3-char name 'Contact name: Amy' scrubbed directly!
    inst2 = tmp_path / "p18_amy"
    store.init_instance(inst2, name="p18_amy", scope="personal", record_sessions=True)
    j2 = _write_jsonl(
        tmp_path / "amy.jsonl",
        [{"session_id": "s1", "title": "Contact name: Amy", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Primary contact is Amy"},
            {"id": "b", "role": "user", "content": "Contact name list"},
        ]}],
    )
    import_sessions_jsonl(inst2, j2)
    ledger.remember(inst2, key="ops.contact", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    f2 = ledger.forget(inst2, "ops.contact", space="personal")
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert "Amy" not in json.dumps(get_session(inst2, "import:s1"))
    assert b"Amy" not in (inst2 / "sessions.sqlite3").read_bytes()


def test_p0_4_fresh_vault_and_legacy_keyless_pre_forget_ledger_hmac_parity(tmp_path: Path):
    """P0-4: Fresh vaults initialize vault_hmac_key at init_instance AND sessions mirror restores missing pre-key ledgers."""
    # (a) Fresh vault: pre-forget snapshot already shares vault_hmac_key AND title-only + renamed turn restores stay scrubbed!
    inst = tmp_path / "p18_fresh_hmac"
    store.init_instance(inst, name="p18_fresh_hmac", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "fresh_h.jsonl",
        [{"session_id": "s1", "title": "Project QuartzVesper99", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Draft note OpalCairn99"},
            {"id": "b", "role": "user", "content": "Weekly planning checklist"},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    orig_archive = tmp_path / "orig_arch.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", orig_archive)
    ledger.remember(inst, key="proj.codename", value="QuartzVesper99", space="personal", confirmed=True)
    ledger.remember(inst, key="proj.note", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_ledger = tmp_path / "pre_ledger_fresh.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_ledger)

    ledger.forget(inst, "proj.codename", space="personal", purge_sessions="matching")
    ledger.forget(inst, "proj.note", space="personal")

    # Also test stripping vault_hmac_key from pre_ledger (simulating a historical pre-Pass-18 pre-forget ledger!)
    lcon_strip = sqlite3.connect(str(pre_ledger))
    lcon_strip.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
    lcon_strip.commit()
    lcon_strip.close()

    for suf in ("", "-wal", "-shm"):
        p = inst / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_ledger, inst / "brain.sqlite3")

    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    res_sync = sync_sessions(inst, roots=roots, force=True)
    assert res_sync["ledger_sync_complete"] is True

    # Restore original pre-forget archive -> BOTH title AND renamed turn MUST be caught via restored vault_hmac_key!
    _remove_sessions_archive(inst)
    shutil.copy2(orig_archive, inst / "sessions.sqlite3")
    assert "QuartzVesper99" not in json.dumps(get_session(inst, "import:s1"))
    assert search_sessions(inst, "OpalCairn99") == []
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")

    # Ledger-only replay with renamed turn key z -> OpalCairn99 MUST STILL be blocked!
    _remove_sessions_archive(inst)
    j_ren = _write_jsonl(
        tmp_path / "fresh_ren.jsonl",
        [{"session_id": "s1", "title": "Project QuartzVesper99", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Draft note OpalCairn99"},
            {"id": "b", "role": "user", "content": "Weekly planning checklist"},
        ]}],
    )
    import_sessions_jsonl(inst, j_ren)
    assert search_sessions(inst, "OpalCairn99") == []
    assert "QuartzVesper99" not in json.dumps(get_session(inst, "import:s1"))


def test_p1_1_interrupted_a4a99ba_title_migration_clean_in_single_sync(tmp_path: Path):
    """P1-1: Interrupted a4a99ba title-only forget (ledger_synced=0) migrates cleanly to a SINGLE #title|th: row on the first sync."""
    inst = tmp_path / "p18_a4a_int"
    store.init_instance(inst, name="p18_a4a_int", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "int_msg.jsonl",
        [{"session_id": "s1", "title": "Ordinary title", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Regular notes"},
        ]}],
    )
    import_sessions_jsonl(inst, j)

    # Exact interrupted a4a99ba state: ledger committed #key:__scrubbed_title__|th:..., reconciled_tombstones still ledger_synced=0!
    lcon = store.connect_rw(inst)
    try:
        lcon.execute(
            """
            INSERT INTO content_tombstones (
                space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
            ) VALUES ('personal', 'session', 'import:s1#key:__scrubbed_title__|th:fedcba9876543210fedcba98', '', NULL, 'user_forget', 'joel', '2026-09-02T00:00:00Z')
            """
        )
        lcon.commit()
    finally:
        lcon.close()
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute(
        """
        INSERT OR REPLACE INTO reconciled_tombstones (
            session_fk, tomb_key, alias_h16s_json, sib_h8s_json, hashes_json, title_hashes_json, ledger_synced, updated_at
        ) VALUES ('import:s1', '__scrubbed_title__', '[]', '[]', '[]', '["fedcba9876543210fedcba98"]', 0, '2026-09-02T00:00:00Z')
        """
    )
    scon.commit()
    scon.close()

    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    res = sync_sessions(inst, roots=roots, force=True)
    assert res["ledger_sync_complete"] is True

    # After the VERY FIRST sync: strictly ONE canonical #title|th: row (no duplicate legacy row!)
    lcon_r = store.connect_ro(inst)
    try:
        tids = [str(r[0]) for r in lcon_r.execute("SELECT target_id FROM content_tombstones WHERE target_type = 'session'").fetchall()]
    finally:
        lcon_r.close()
    assert tids == ["import:s1#title|th:fedcba9876543210fedcba98"]
