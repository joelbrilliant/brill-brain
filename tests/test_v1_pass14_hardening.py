"""Pass 14 hardening regression tests covering all 9 findings (8 P0, 1 P1) from Chad's Pass 14 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, mcp_server, search, store
from brill_brain.config import ConfigError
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


class _StubDenseHook:
    def has_embedder(self) -> bool:
        return True

    def rank_candidates_scored(self, vault_key, rev, query, items, top_k, cache_tag=None):
        return [(cid, 0.91) for cid, _txt in items[:top_k]]


def test_p0_1_locked_ledger_mirror_failure_reported_and_recovered_on_retry(tmp_path: Path):
    """P0-1: Holding a ledger writer lock during JSONL import or Claude sync reports incomplete mirror, retries cleanly, and blocks z:Y after ledger-only restore."""
    # (a) JSONL path
    inst = tmp_path / "p14_lock_jsonl"
    store.init_instance(inst, name="p14_lock_jsonl", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "j1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Secret phrase CobaltHarbor11"},
            {"id": "keep", "role": "user", "content": "Unrelated dinner plan"},
        ]}],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="harbor.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "harbor.code", space="personal")

    j2 = _write_jsonl(
        tmp_path / "j2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Edited secret VelvetRidge22"},
            {"id": "keep", "role": "user", "content": "Unrelated dinner plan"},
        ]}],
    )
    locker = sqlite3.connect(str(inst / "brain.sqlite3"), isolation_level=None)
    try:
        locker.execute("BEGIN IMMEDIATE")
        res_locked = import_sessions_jsonl(inst, j2)
        assert res_locked["ledger_sync_complete"] is False
        assert res_locked["status"] == "partial"
        assert "locked" in res_locked.get("ledger_sync_warning", "").lower()
    finally:
        locker.execute("ROLLBACK")
        locker.close()

    # Release lock and retry unchanged import -> MUST drain unsynced reconciled_tombstones into brain.sqlite3!
    res_retry = import_sessions_jsonl(inst, j2)
    assert res_retry["ledger_sync_complete"] is True
    assert res_retry["status"] == "imported"

    # Ledger-only restore + import z:Y -> MUST block VelvetRidge22!
    _remove_sessions_archive(inst)
    j3 = _write_jsonl(
        tmp_path / "j3.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Edited secret VelvetRidge22"},
            {"id": "keep", "role": "user", "content": "Unrelated dinner plan"},
        ]}],
    )
    import_sessions_jsonl(inst, j3)
    assert search_sessions(inst, "VelvetRidge22") == []
    assert len(search_sessions(inst, "dinner")) == 1

    # (b) Claude sync path
    inst_c = tmp_path / "p14_lock_claude"
    store.init_instance(inst_c, name="p14_lock_claude", scope="personal", record_sessions=True)
    claude_root = tmp_path / "claude_proj" / "proj1"
    claude_root.mkdir(parents=True)
    cfile = claude_root / "csess.jsonl"
    _write_jsonl(
        cfile,
        [
            {"type": "user", "uuid": "a", "cwd": str(tmp_path / "pers"), "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "Claude secret AmberFjord33"}},
            {"type": "user", "uuid": "keep", "cwd": str(tmp_path / "pers"), "timestamp": "2026-09-01T10:01:00Z", "message": {"role": "user", "content": "Unrelated tea notes"}},
        ],
    )
    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=claude_root.parent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    sync_sessions(inst_c, roots=roots, force=True)
    ledger.remember(inst_c, key="fjord.code", value="Paraphrase", space="personal", confirmed=True, source_location="claude:csess#1")
    ledger.forget(inst_c, "fjord.code", space="personal")

    # Edit uuid 'a' -> Y while holding ledger writer lock
    _write_jsonl(
        cfile,
        [
            {"type": "user", "uuid": "a", "cwd": str(tmp_path / "pers"), "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "Edited Claude secret SilverCanyon44"}},
            {"type": "user", "uuid": "keep", "cwd": str(tmp_path / "pers"), "timestamp": "2026-09-01T10:01:00Z", "message": {"role": "user", "content": "Unrelated tea notes"}},
        ],
    )
    locker_c = sqlite3.connect(str(inst_c / "brain.sqlite3"), isolation_level=None)
    try:
        locker_c.execute("BEGIN IMMEDIATE")
        sc_locked = sync_sessions(inst_c, roots=roots, force=True)
        assert sc_locked["ledger_sync_complete"] is False
        assert sc_locked["status"] == "partial"
    finally:
        locker_c.execute("ROLLBACK")
        locker_c.close()

    # Release lock and retry unchanged Claude sync -> drains unsynced hash into brain.sqlite3!
    sc_retry = sync_sessions(inst_c, roots=roots, force=True)
    assert sc_retry["ledger_sync_complete"] is True
    assert sc_retry["status"] == "synced"

    # Ledger-only restore + rename uuid a -> z with edited Y -> MUST stay blocked!
    _remove_sessions_archive(inst_c)
    _write_jsonl(
        cfile,
        [
            {"type": "user", "uuid": "z", "cwd": str(tmp_path / "pers"), "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "Edited Claude secret SilverCanyon44"}},
            {"type": "user", "uuid": "keep", "cwd": str(tmp_path / "pers"), "timestamp": "2026-09-01T10:01:00Z", "message": {"role": "user", "content": "Unrelated tea notes"}},
        ],
    )
    sync_sessions(inst_c, roots=roots, force=True)
    assert search_sessions(inst_c, "SilverCanyon44") == []
    assert len(search_sessions(inst_c, "tea notes")) == 1


def test_p0_2_pre_existing_05f77ca_reconciled_tombstones_backfill_on_unchanged_import(tmp_path: Path):
    """P0-2: Existing 05f77ca reconciled_tombstones rows (lacking ledger_synced) backfill to brain.sqlite3 on unchanged import."""
    inst = tmp_path / "p14_05f77ca"
    store.init_instance(inst, name="p14_05f77ca", scope="personal", record_sessions=True)
    j_a = _write_jsonl(
        tmp_path / "p14_a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Phrase QuartzMeadow55"}]}],
    )
    import_sessions_jsonl(inst, j_a)
    ledger.remember(inst, key="meadow.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "meadow.a", space="personal")

    j_zc = _write_jsonl(
        tmp_path / "p14_zc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Phrase QuartzMeadow55"},
            {"id": "c", "role": "user", "content": "Phrase QuartzMeadow55"},
        ]}],
    )
    import_sessions_jsonl(inst, j_zc)
    assert sessions_query(inst, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]

    # Rewrite brain.sqlite3 + sessions.sqlite3 to exact 05f77ca pre-mirror state (no |akh:/|sib: in brain.sqlite3,
    # no ledger_synced column in reconciled_tombstones, matching fingerprint so import is unchanged)!
    lcon = store.connect_rw(inst)
    try:
        row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
        bare_tid = str(row["target_id"]).split("|", 1)[0]
        lcon.execute("UPDATE content_tombstones SET target_id = ? WHERE id = ?", (bare_tid, int(row["id"])))
        lcon.commit()
    finally:
        lcon.close()
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE reconciled_tombstones SET ledger_synced = 0")
    scon.commit()
    scon.close()

    # Repeat UNCHANGED import -> MUST backfill reconciled_tombstones into brain.sqlite3!
    res_unch = import_sessions_jsonl(inst, j_zc)
    assert res_unch["sessions_unchanged"] == 1
    assert res_unch["ledger_sync_complete"] is True

    # Restore ledger alone and import [c, z] -> z dropped, c survives!
    _remove_sessions_archive(inst)
    j_cz = _write_jsonl(
        tmp_path / "p14_cz.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "c", "role": "user", "content": "Phrase QuartzMeadow55"},
            {"id": "z", "role": "user", "content": "Phrase QuartzMeadow55"},
        ]}],
    )
    import_sessions_jsonl(inst, j_cz)
    assert sessions_query(inst, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]


def test_p0_3_legacy_sibling_recovery_restored_archive_ledger_only_and_edited_sibling(tmp_path: Path):
    """P0-3: Legacy 115e9d2/a2c8931/c728d56 tombstones purge restored [z:X,b:X], block ledger-only [z:X], and ignore edited b:Y."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p14_leg3_{legacy_kind}"
        store.init_instance(inst, name=f"p14_leg3_{legacy_kind}", scope="personal", record_sessions=True)
        j_ab = _write_jsonl(
            tmp_path / f"ab3_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Phrase JuniperCove66"},
                {"id": "b", "role": "user", "content": "Phrase JuniperCove66"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ab)
        ledger.remember(inst, key="cove.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "cove.a", space="personal")

        # Put brain.sqlite3 into exact legacy empty-hash state
        lcon = store.connect_rw(inst)
        try:
            row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
            if legacy_kind == "115e9d2":
                bare_tid = str(row["target_id"]).split("|", 1)[0]
                lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (bare_tid, int(row["id"])))
            else:
                lcon.execute("UPDATE content_tombstones SET content_sha256 = '' WHERE id = ?", (int(row["id"]),))
            lcon.commit()
        finally:
            lcon.close()
        ledger_snap = tmp_path / f"ledger_snap_{legacy_kind}.sqlite3"
        shutil.copy2(inst / "brain.sqlite3", ledger_snap)

        # (1) Restore an earlier [z:X, b:X] archive -> purge MUST leave ONLY 1 survivor (b on a2c8931/c728d56)!
        _remove_sessions_archive(inst)
        s_init = tmp_path / f"seed_{legacy_kind}"
        store.init_instance(s_init, name=f"seed_{legacy_kind}", scope="personal", record_sessions=True)
        j_zb = _write_jsonl(
            tmp_path / f"zb3_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Phrase JuniperCove66"},
                {"id": "b", "role": "user", "content": "Phrase JuniperCove66"},
            ]}],
        )
        import_sessions_jsonl(s_init, j_zb)
        shutil.copy2(s_init / "sessions.sqlite3", inst / "sessions.sqlite3")
        j_other = _write_jsonl(
            tmp_path / f"other3_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        rows_after = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
        assert len(rows_after) == 1, f"{legacy_kind}: expected 1 survivor after restored [z,b] purge, got {rows_after}"
        if legacy_kind in ("a2c8931", "c728d56"):
            assert rows_after == [{"msg_key": "b"}]

        # (2) Ledger-only restore + import [z:X] -> MUST NOT resurrect JuniperCove66!
        shutil.copy2(ledger_snap, inst / "brain.sqlite3")
        _remove_sessions_archive(inst)
        j_z_only = _write_jsonl(
            tmp_path / f"zonly3_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Phrase JuniperCove66"},
            ]}],
        )
        import_sessions_jsonl(inst, j_z_only)
        assert search_sessions(inst, "JuniperCove66") == [], f"{legacy_kind} resurrected ledger-only [z:X]"

        # (2b) Restored pre-forget archive containing ONLY [z:X] (no _sibling_kept_ in forgotten_messages!) -> MUST purge z:X!
        shutil.copy2(ledger_snap, inst / "brain.sqlite3")
        _remove_sessions_archive(inst)
        s_zonly = tmp_path / f"seed_zonly_{legacy_kind}"
        store.init_instance(s_zonly, name=f"seed_zonly_{legacy_kind}", scope="personal", record_sessions=True)
        import_sessions_jsonl(s_zonly, j_z_only)
        shutil.copy2(s_zonly / "sessions.sqlite3", inst / "sessions.sqlite3")
        assert search_sessions(inst, "JuniperCove66") == [], f"{legacy_kind} exposed restored pre-forget [z:X]"
        import_sessions_jsonl(inst, j_other)
        assert search_sessions(inst, "JuniperCove66") == [], f"{legacy_kind} failed to purge restored pre-forget [z:X]"

        # (3) Edited sibling b:Y MUST NEVER cause unrelated Y turn to be deleted!
        shutil.copy2(ledger_snap, inst / "brain.sqlite3")
        _remove_sessions_archive(inst)
        j_edit_b = _write_jsonl(
            tmp_path / f"editb3_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Unrelated Edited Sibling Text Y77"},
                {"id": "u", "role": "user", "content": "Unrelated Edited Sibling Text Y77"},
            ]}],
        )
        import_sessions_jsonl(inst, j_edit_b)
        rows_y = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY seq")["rows"]
        assert rows_y == [{"msg_key": "b"}, {"msg_key": "u"}], f"{legacy_kind} deleted unrelated Y turn: {rows_y}"


def test_p0_4_custom_title_scrubbed_on_restore_across_all_read_paths_and_disk(tmp_path: Path):
    """P0-4: Explicit custom title 'Launch code: UmberOrchid' is caught on restored archive across FTS, dense, get, recall, SQL, and disk."""
    inst = tmp_path / "p14_custom_title"
    store.init_instance(inst, name="p14_custom_title", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "ct1.jsonl",
        [{"session_id": "s1", "title": "Launch code: UmberOrchid", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "The launch code is UmberOrchid"},
            {"id": "b", "role": "user", "content": "launch code"},
        ]}],
    )
    import_sessions_jsonl(inst, j1)
    snap = tmp_path / "snap_ct.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)

    ledger.remember(inst, key="ops.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "ops.code", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Restore pre-forget archive!
    _remove_sessions_archive(inst)
    shutil.copy2(snap, inst / "sessions.sqlite3")

    # Before purge: FTS, dense, get_session, explicit recall MUST NOT expose UmberOrchid; sessions_query MUST block!
    hits_fts = search_sessions(inst, "launch code")
    assert hits_fts and "UmberOrchid" not in hits_fts[0]["title"]
    hits_dense = search_sessions(inst, "launch code", semantic_hook=_StubDenseHook())
    assert hits_dense and "UmberOrchid" not in hits_dense[0]["title"]
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True and "UmberOrchid" not in gs["item"]["title"]
    rec = search.recall(inst, "launch code", mode="explicit_recall")
    assert "UmberOrchid" not in json.dumps(rec)
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")

    # Purge via unrelated import -> custom title MUST be scrubbed from DB and disk!
    j_other = _write_jsonl(
        tmp_path / "ct_other.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst, j_other)
    assert "UmberOrchid" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
    assert b"UmberOrchid" not in (inst / "sessions.sqlite3").read_bytes()


def test_p0_5_p0_6_p0_7_p0_8_workspace_version_config_fail_closed_read_boundaries_and_windows_paths(tmp_path: Path):
    """P0-5: lossy v8 caches (workspace_version=0) rejected; P0-6: invalid config fails closed; P0-7: reads enforce boundaries pre-resync; P0-8: Windows C:\\Work paths match on macOS."""
    work_dir = tmp_path / "Work"
    pers_dir = tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    # P0-5: Genuine 05f77ca-shaped v8 cache (adapter_version=8, workspace_version=0) with [Work] (after dropping "/") MUST fail closed on read & purge on sync/import!
    inst5 = tmp_path / "p14_v8_lossy"
    store.init_instance(inst5, name="p14_v8_lossy", scope="work", record_sessions=True)
    j5_ok = _write_jsonl(
        tmp_path / "j5_ok.jsonl",
        [{"session_id": "s_lossy", "cwd": str(work_dir), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "LossyV8CachedLeak88"}]}],
    )
    import_sessions_jsonl(inst5, j5_ok)
    # Downgrade row to exact 05f77ca v8 shape (adapter_version=8, workspace_version=0) and add include_cwd_prefixes
    scon5 = sqlite3.connect(str(inst5 / "sessions.sqlite3"))
    scon5.execute("UPDATE sessions SET adapter_version = 8, workspace_version = 0 WHERE id = 'import:s_lossy'")
    scon5.commit()
    scon5.close()
    tp5 = inst5 / "brain.toml"
    tp5.write_text(tp5.read_text(encoding="utf-8") + f'\ninclude_cwd_prefixes = ["{work_dir}"]\n', encoding="utf-8")

    # Immediately blocked on reads BEFORE sync!
    assert search_sessions(inst5, "LossyV8CachedLeak88") == []
    assert get_session(inst5, "import:s_lossy")["found"] is False
    with pytest.raises(RuntimeError):
        sessions_query(inst5, "SELECT id FROM sessions")

    # Sync with no sources purges the unverified v8 (workspace_version=0) row!
    absent = tmp_path / "absent"
    roots_empty = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    sync_sessions(inst5, roots=roots_empty, force=True)
    assert sessions_query(inst5, "SELECT id FROM sessions")["rows"] == []

    # P0-6: Invalid config (exclude_cwd_prefixes = ["./Work"]) MUST fail closed on MCP sessions_query instead of disabling erasure guards!
    inst6 = tmp_path / "p14_badcfg"
    store.init_instance(inst6, name="p14_badcfg", scope="personal", record_sessions=True)
    j6 = _write_jsonl(
        tmp_path / "j6.jsonl",
        [{"session_id": "s1", "cwd": str(pers_dir), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "MatchingForgottenPhrase91"}]}],
    )
    import_sessions_jsonl(inst6, j6)
    snap6 = tmp_path / "snap6.sqlite3"
    shutil.copy2(inst6 / "sessions.sqlite3", snap6)
    ledger.remember(inst6, key="p.secret", value="MatchingForgottenPhrase91", space="personal", confirmed=True)
    ledger.forget(inst6, "p.secret", space="personal", purge_sessions="matching")
    _remove_sessions_archive(inst6)
    shutil.copy2(snap6, inst6 / "sessions.sqlite3")
    with pytest.raises(RuntimeError):
        sessions_query(inst6, "SELECT content FROM messages")

    # Inject invalid relative exclude_cwd_prefixes -> MCP sessions_query MUST return error (NEVER forgotten rows)!
    tp6 = inst6 / "brain.toml"
    tp6.write_text(tp6.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["./Work"]\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        sessions_query(inst6, "SELECT content FROM messages")
    out_txt, is_err = mcp_server.run_tool(inst6, "sessions_query", {"sql": "SELECT content FROM messages"})
    assert is_err is True
    assert "MatchingForgottenPhrase91" not in out_txt

    # P0-7: Restored archive with excluded Work chat MUST be blocked on search, dense, get, recall, AND sessions_query BEFORE resync!
    inst7 = tmp_path / "p14_read_bounds"
    store.init_instance(inst7, name="p14_read_bounds", scope="personal", record_sessions=True)
    j7 = _write_jsonl(
        tmp_path / "j7.jsonl",
        [
            {"session_id": "w_chat", "cwd": str(work_dir / "client"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "ExcludedWorkSecret92"}]},
            {"session_id": "p_chat", "cwd": str(pers_dir / "notes"), "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "2", "role": "user", "content": "AllowedPersonalNote93"}]},
        ],
    )
    import_sessions_jsonl(inst7, j7)
    tp7 = inst7 / "brain.toml"
    tp7.write_text(tp7.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n', encoding="utf-8")
    # WITHOUT calling sync or import:
    assert search_sessions(inst7, "ExcludedWorkSecret92") == []
    hits_dense7 = search_sessions(inst7, "ExcludedWorkSecret92", semantic_hook=_StubDenseHook())
    assert "import:w_chat" not in {h["session_id"] for h in hits_dense7}
    assert "ExcludedWorkSecret92" not in json.dumps(hits_dense7)
    assert get_session(inst7, "import:w_chat")["found"] is False
    rec7 = search.recall(inst7, "ExcludedWorkSecret92", mode="explicit_recall")
    assert rec7["abstained"] is True
    assert len(search_sessions(inst7, "AllowedPersonalNote93")) == 1
    assert get_session(inst7, "import:p_chat")["found"] is True
    with pytest.raises(RuntimeError):
        sessions_query(inst7, "SELECT content FROM messages")

    # P0-8: Windows drive paths (C:\Work vs C:\Work\Client, file:///C:/Work/Client, C:\Work\..\Personal) normalized cross-platform!
    inst8 = tmp_path / "p14_win_paths"
    store.init_instance(inst8, name="p14_win_paths", scope="personal", record_sessions=True)
    tp8 = inst8 / "brain.toml"
    tp8.write_text(tp8.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["C:\\\\Work"]\n', encoding="utf-8")
    j8 = _write_jsonl(
        tmp_path / "j8.jsonl",
        [
            {"session_id": "win_excl", "cwd": "C:\\Work\\Client", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "WinWorkSecret94"}]},
            {"session_id": "win_uri_excl", "cwd": "file:///C:/Work/Alpha", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "2", "role": "user", "content": "WinUriWorkSecret95"}]},
            {"session_id": "win_ok_sib", "cwd": "C:\\Workshop\\Hobby", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "3", "role": "user", "content": "WinAllowedWorkshop96"}]},
            {"session_id": "win_ok_dotdot", "cwd": "C:\\Work\\..\\Personal\\Notes", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "4", "role": "user", "content": "WinAllowedDotDot97"}]},
        ],
    )
    import_sessions_jsonl(inst8, j8)
    assert search_sessions(inst8, "WinWorkSecret94") == []
    assert search_sessions(inst8, "WinUriWorkSecret95") == []
    assert len(search_sessions(inst8, "WinAllowedWorkshop96")) == 1
    assert len(search_sessions(inst8, "WinAllowedDotDot97")) == 1


def test_p1_9_50e7ef3_tombstones_suppress_leading_leaf_queries(tmp_path: Path):
    """P1-9: Genuine 50e7ef3 tombstones abstain on leading-leaf 'What is the status of ...' and 'What is the name of ...' queries."""
    inst = tmp_path / "p14_p1_9"
    store.init_instance(inst, name="p14_p1_9", scope="work", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "p14_9.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "1", "role": "user", "content": "The Phoenix database migration is stalled waiting on DBA signoff."},
            {"id": "2", "role": "user", "content": "Priya leads the engineering on-call rotation manager duties."},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    r1 = ledger.remember(inst, "Blocked on QA", kind="note", subject="phoenix.database.migration.status", space="work", confirmed=True)
    r2 = ledger.remember(inst, "Priya assigned", kind="note", subject="engineering.on_call.rotation.manager.name", space="work", confirmed=True)
    ledger.forget(inst, r1["id"], space="work")
    ledger.forget(inst, r2["id"], space="work")

    # Strip all v1 slotbag/slotmacs tombstones so ONLY genuine 50e7ef3 slot_tombstone_hash rows remain!
    con_l = sqlite3.connect(str(inst / "brain.sqlite3"))
    con_l.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slot%'")
    con_l.commit()
    con_l.close()

    res_status = search.recall(inst, "What is the status of the Phoenix database migration?", scope="work", mode="explicit_recall")
    assert res_status["abstained"] is True, f"leaked status: {res_status}"

    res_name = search.recall(inst, "What is the name of the engineering on-call rotation manager?", scope="work", mode="explicit_recall")
    assert res_name["abstained"] is True, f"leaked name: {res_name}"
