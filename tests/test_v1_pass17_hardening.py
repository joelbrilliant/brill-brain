"""Pass 17 hardening regression tests covering all 6 findings (3 P0, 3 P1) from Chad's Pass 17 review."""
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


class _StubDenseHook:
    def has_embedder(self) -> bool:
        return True

    def rank_candidates_scored(self, vault_key, rev, query, items, top_k, cache_tag=None):
        return [(cid, 0.91) for cid, _txt in items[:top_k]]


def test_p0_1_legacy_pre_upgrade_reimport_zb_with_custom_title_purges_z(tmp_path: Path):
    """P0-1: On 115e9d2/a2c8931/c728d56, forgetting a from [a:X,b:X] then importing [z:X,b:X] with custom title purges z on upgrade and ledger-only replay."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p17_zb_ct_{legacy_kind}"
        store.init_instance(inst, name=f"p17_zb_ct_{legacy_kind}", scope="personal", record_sessions=True)
        j_ab = _write_jsonl(
            tmp_path / f"ab_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Legacy secret VelvetBay91"},
                {"id": "b", "role": "user", "content": "Legacy secret VelvetBay91"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ab)
        ledger.remember(inst, key="bay.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "bay.a", space="personal")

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

        # Simulate pre-upgrade legacy import of [z:X, b:X] with a custom title (where legacy import replaced title after hashing fp -> seqs=[1,2], fp!=recomp!)
        seed = tmp_path / f"seed_zb_{legacy_kind}"
        store.init_instance(seed, name=f"seed_zb_{legacy_kind}", scope="personal", record_sessions=True)
        j_zb_ct = _write_jsonl(
            tmp_path / f"zb_ct_{legacy_kind}.jsonl",
            [{"session_id": "s1", "title": "Custom PreUpgrade Title", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Legacy secret VelvetBay91"},
                {"id": "b", "role": "user", "content": "Legacy secret VelvetBay91"},
            ]}],
        )
        import_sessions_jsonl(seed, j_zb_ct)
        _remove_sessions_archive(inst)
        shutil.copy2(seed / "sessions.sqlite3", inst / "sessions.sqlite3")
        scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute("UPDATE sessions SET title = 'Legacy secret VelvetBay91' WHERE id = 'import:s1'")
        scon.execute(
            "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES ('import:s1', 'a', '_sibling_kept_', '2026-09-02T00:00:00Z')"
        )
        scon.commit()
        scon.close()

        j_other = _write_jsonl(
            tmp_path / f"other_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        rows = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
        assert rows == [{"msg_key": "b"}], f"{legacy_kind} kept z on upgrade: {rows}"

        # Ledger-only replay of [z:X, b:X] MUST STILL drop z and keep b!
        _remove_sessions_archive(inst)
        import_sessions_jsonl(inst, j_zb_ct)
        rows2 = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
        assert rows2 == [{"msg_key": "b"}], f"{legacy_kind} kept z on ledger-only replay: {rows2}"


def test_p0_2_a4a99ba_cached_file_c_root_workspace_v1_rejected_and_purged(tmp_path: Path):
    """P0-2: Cached a4a99ba file:///C:/ sessions (adapter_version=9, workspace_version=1, cwd='file:///C:') fail closed and purge after upgrade."""
    inst = tmp_path / "p17_a4a_root"
    store.init_instance(inst, name="p17_a4a_root", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "j_root.jsonl",
        [{"session_id": "s_root", "cwd": "file:///C:/", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "LegacyA4ACRootSecret92"}]}],
    )
    import_sessions_jsonl(inst, j)
    # Downgrade cached row to exact a4a99ba state (adapter_version=9, workspace_version=1, truncated 'file:///C:')
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE sessions SET cwd = 'file:///C:', cwds_json = '[\"file:///C:\"]', adapter_version = 9, workspace_version = 1 WHERE id = 'import:s_root'")
    scon.commit()
    scon.close()

    tp = inst / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["file:///C:/"]\n', encoding="utf-8")

    # Blocked immediately across FTS, dense, get_session, and SQL!
    assert search_sessions(inst, "LegacyA4ACRootSecret92") == []
    assert search_sessions(inst, "LegacyA4ACRootSecret92", semantic_hook=_StubDenseHook()) == []
    assert get_session(inst, "import:s_root")["found"] is False
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT id FROM sessions")

    # Sync purges the stale v1 cache!
    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    sync_sessions(inst, roots=roots, force=True)
    assert sessions_query(inst, "SELECT id FROM sessions")["rows"] == []


def test_p0_3_custom_title_token_not_masked_by_superstring_survivor(tmp_path: Path):
    """P0-3: Retaining 'launch code CafeNoirBeta' must NOT mask scrubbing custom title 'Launch code: CaféNoir'."""
    inst = tmp_path / "p17_superstr"
    store.init_instance(inst, name="p17_superstr", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "superstr.jsonl",
        [{"session_id": "s1", "title": "Launch code: CaféNoir", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "The launch code is CaféNoir"},
            {"id": "b", "role": "user", "content": "launch code CafeNoirBeta"},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    snap = tmp_path / "snap_superstr.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)

    ledger.remember(inst, key="ops.cafe", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "ops.cafe", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    assert "CaféNoir".encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    # Restore archive -> MUST hide & scrub 'Launch code: CaféNoir' cleanly!
    _remove_sessions_archive(inst)
    shutil.copy2(snap, inst / "sessions.sqlite3")
    assert "CaféNoir" not in json.dumps(search_sessions(inst, "CafeNoirBeta"))
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")


def test_p1_1_05f77ca_renamed_forget_paired_with_pre_forget_ledger_preserves_sibling(tmp_path: Path):
    """P1-1: Pairing a 05f77ca post-forget archive (a renamed to z, sibling b kept) with pre-forget ledger merges into ONE tombstone and keeps b."""
    inst = tmp_path / "p17_05f_ren"
    store.init_instance(inst, name="p17_05f_ren", scope="personal", record_sessions=True)
    j_ab = _write_jsonl(
        tmp_path / "p17_ab.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Shared text TopazLedge93"},
            {"id": "b", "role": "user", "content": "Shared text TopazLedge93"},
        ]}],
    )
    import_sessions_jsonl(inst, j_ab)
    ledger.remember(inst, key="ledge.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_ledger = tmp_path / "pre_ledger_ren.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_ledger)

    # Rename a -> z, then forget
    j_zb = _write_jsonl(
        tmp_path / "p17_zb.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Shared text TopazLedge93"},
            {"id": "b", "role": "user", "content": "Shared text TopazLedge93"},
        ]}],
    )
    import_sessions_jsonl(inst, j_zb)
    ledger.forget(inst, "ledge.a", space="personal")
    assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]

    # Pair 05f77ca-shaped archive (no hashes_json, ledger_synced=0, forgotten_messages has 'z', reconciled_tombstones has 'a' -> alias z, sib b) with pre-forget ledger!
    for suf in ("", "-wal", "-shm"):
        p = inst / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_ledger, inst / "brain.sqlite3")
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE reconciled_tombstones SET hashes_json = '[]', ledger_synced = 0")
    scon.commit()
    scon.close()

    j_other = _write_jsonl(
        tmp_path / "p17_other.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    res = import_sessions_jsonl(inst, j_other)
    assert res["ledger_sync_complete"] is True
    # Surviving b MUST NOT be deleted, and ONLY ONE session tombstone row exists in brain.sqlite3!
    assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]
    lcon = store.connect_ro(inst)
    try:
        tcnt = int(lcon.execute("SELECT count(*) FROM content_tombstones WHERE target_type = 'session'").fetchone()[0])
    finally:
        lcon.close()
    assert tcnt == 1


def test_p1_2_upgrade_a4a99ba_title_only_tombstone_preserves_literal_scrubbed_title_message(tmp_path: Path):
    """P1-2: Upgrading a legacy a4a99ba #key:__scrubbed_title__|th:... row migrates to #title|th: without deleting a real __scrubbed_title__ message."""
    inst = tmp_path / "p17_a4a_title_mig"
    store.init_instance(inst, name="p17_a4a_title_mig", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "lit_msg.jsonl",
        [{"session_id": "s1", "title": "Ordinary title", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "__scrubbed_title__", "role": "user", "content": "Legitimate message AmberQuay94"},
        ]}],
    )
    import_sessions_jsonl(inst, j)

    # Inject BOTH exact a4a99ba legacy title-only rows (brain.sqlite3 AND sessions.sqlite3.reconciled_tombstones)!
    lcon = store.connect_rw(inst)
    try:
        lcon.execute(
            """
            INSERT INTO content_tombstones (
                space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at
            ) VALUES ('personal', 'session', 'import:s1#key:__scrubbed_title__|th:0123456789abcdef01234567', '', NULL, 'user_forget', 'joel', '2026-09-02T00:00:00Z')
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
        ) VALUES ('import:s1', '__scrubbed_title__', '[]', '[]', '[]', '["0123456789abcdef01234567"]', 1, '2026-09-02T00:00:00Z')
        """
    )
    scon.commit()
    scon.close()

    j_other = _write_jsonl(
        tmp_path / "lit_other.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst, j_other)
    # Legitimate message MUST survive AND legacy row must migrate to #title|th:!
    assert len(search_sessions(inst, "AmberQuay94")) == 1
    lcon_r = store.connect_ro(inst)
    try:
        tids = [str(r[0]) for r in lcon_r.execute("SELECT target_id FROM content_tombstones WHERE target_type = 'session'").fetchall()]
    finally:
        lcon_r.close()
    assert tids == ["import:s1#title|th:0123456789abcdef01234567"]


def test_p1_3_title_only_forget_persisted_in_reconciled_tombstones_survives_pre_forget_ledger(tmp_path: Path):
    """P1-3: Forgetting a title-only match, pairing with pre-forget ledger, and syncing backfills #title|th: so re-import stays scrubbed."""
    inst = tmp_path / "p17_title_only_pre"
    store.init_instance(inst, name="p17_title_only_pre", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "to_pre.jsonl",
        [{"session_id": "s1", "title": "Project QuartzVesper95", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Weekly planning checklist"},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="proj.codename", value="QuartzVesper95", space="personal", confirmed=True)
    pre_ledger = tmp_path / "pre_ledger_to.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_ledger)

    fgt = ledger.forget(inst, "proj.codename", space="personal", purge_sessions="matching")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Restore pre-forget ledger alongside post-forget sessions.sqlite3 and sync!
    for suf in ("", "-wal", "-shm"):
        p = inst / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_ledger, inst / "brain.sqlite3")

    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    res_sync = sync_sessions(inst, roots=roots, force=True)
    assert res_sync["ledger_sync_complete"] is True

    # Now re-import original JSONL with title 'Project QuartzVesper95' -> title MUST stay scrubbed!
    _remove_sessions_archive(inst)
    import_sessions_jsonl(inst, j)
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True
    assert "QuartzVesper95" not in gs["item"]["title"]
