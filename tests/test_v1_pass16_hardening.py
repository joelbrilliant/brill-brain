"""Pass 16 hardening regression tests covering all 6 findings (4 P0, 2 P1) from Chad's Pass 16 review."""
from __future__ import annotations

import hashlib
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


def test_p0_1_legacy_pre_upgrade_reimport_of_z_is_not_protected_as_sibling(tmp_path: Path):
    """P0-1: On 115e9d2/a2c8931/c728d56, forgetting a from [a:X,b:X] then importing [z:X] before upgrade must NOT protect z as a sibling."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p16_preupg_z_{legacy_kind}"
        store.init_instance(inst, name=f"p16_preupg_z_{legacy_kind}", scope="personal", record_sessions=True)
        j_ab = _write_jsonl(
            tmp_path / f"ab_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Legacy secret SilverBrook41"},
                {"id": "b", "role": "user", "content": "Legacy secret SilverBrook41"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ab)
        ledger.remember(inst, key="brook.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "brook.a", space="personal")

        # Rewrite ledger + archive to exact state after pre-upgrade legacy build imported [z:X]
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

        # Simulate pre-upgrade legacy import of [z:X]: sessions.sqlite3 has [z:X] with matching jsonl fingerprint
        # AND forgotten_messages still carries (s1, 'a', '_sibling_kept_')!
        seed_z = tmp_path / f"seed_z_{legacy_kind}"
        store.init_instance(seed_z, name=f"seed_z_{legacy_kind}", scope="personal", record_sessions=True)
        j_z = _write_jsonl(
            tmp_path / f"z_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Legacy secret SilverBrook41"},
            ]}],
        )
        import_sessions_jsonl(seed_z, j_z)
        _remove_sessions_archive(inst)
        shutil.copy2(seed_z / "sessions.sqlite3", inst / "sessions.sqlite3")
        scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute(
            "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES ('import:s1', 'a', '_sibling_kept_', '2026-09-02T00:00:00Z')"
        )
        scon.commit()
        scon.close()

        # Upgrade + unrelated import MUST purge z:X and NOT protect z as a sibling!
        j_other = _write_jsonl(
            tmp_path / f"other_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        assert search_sessions(inst, "SilverBrook41") == [], f"{legacy_kind} kept z:X after upgrade"

        # Ledger-only restore + re-import [z:X] MUST STILL suppress z:X!
        _remove_sessions_archive(inst)
        import_sessions_jsonl(inst, j_z)
        assert search_sessions(inst, "SilverBrook41") == [], f"{legacy_kind} protected z as sibling on ledger-only restore"


def test_p0_2_message_id_scrubbed_title_is_not_reserved(tmp_path: Path):
    """P0-2: A message with explicit id='__scrubbed_title__' is promoted and forgotten cleanly with zero surviving bytes."""
    inst = tmp_path / "p16_reserved_id"
    store.init_instance(inst, name="p16_reserved_id", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "res_id.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "__scrubbed_title__", "role": "user", "content": "Private token CedarFlint52"},
            {"id": "keep", "role": "user", "content": "Normal grocery list"},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(inst, key="flint.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "flint.code", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "CedarFlint52") == []
    assert b"CedarFlint52" not in (inst / "sessions.sqlite3").read_bytes()
    assert len(search_sessions(inst, "grocery")) == 1


def test_p0_3_accented_custom_title_scrubbed_and_hidden(tmp_path: Path):
    """P0-3: Accented custom title 'Launch code: CaféNoir' matches body 'The launch code is CaféNoir' via accent-folded parity."""
    inst = tmp_path / "p16_cafe_title"
    store.init_instance(inst, name="p16_cafe_title", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "cafe.jsonl",
        [{"session_id": "s1", "title": "Launch code: CaféNoir", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "The launch code is CaféNoir"},
            {"id": "b", "role": "user", "content": "launch code"},
        ]}],
    )
    import_sessions_jsonl(inst, j)
    snap = tmp_path / "snap_cafe.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)

    ledger.remember(inst, key="ops.cafe", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "ops.cafe", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert "CaféNoir" not in json.dumps(search_sessions(inst, "launch code"))
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    assert "CaféNoir".encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    # Restore archive (both with and without a) -> MUST hide & scrub CaféNoir everywhere!
    _remove_sessions_archive(inst)
    shutil.copy2(snap, inst / "sessions.sqlite3")
    assert "CaféNoir" not in json.dumps(search_sessions(inst, "launch code"))
    assert "CaféNoir" not in json.dumps(search_sessions(inst, "launch code", semantic_hook=_StubDenseHook()))
    assert "CaféNoir" not in json.dumps(get_session(inst, "import:s1"))
    assert "CaféNoir" not in json.dumps(search.recall(inst, "launch code", mode="explicit_recall"))
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT title FROM sessions")


def test_p0_4_file_uri_windows_drive_root_exclusion(tmp_path: Path):
    """P0-4: Excluding 'file:///C:/' blocks sessions with exact cwd 'file:///C:/' across JSONL and Claude sync."""
    inst = tmp_path / "p16_win_root"
    store.init_instance(inst, name="p16_win_root", scope="personal", record_sessions=True)
    tp = inst / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["file:///C:/"]\n', encoding="utf-8")

    # JSONL
    j = _write_jsonl(
        tmp_path / "win_root.jsonl",
        [
            {"session_id": "c_root", "cwd": "file:///C:/", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "WinRootExcluded61"}]},
            {"session_id": "d_ok", "cwd": "file:///D:/Notes", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "2", "role": "user", "content": "WinDriveDAllowed62"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    assert search_sessions(inst, "WinRootExcluded61") == []
    assert len(search_sessions(inst, "WinDriveDAllowed62")) == 1

    # Claude sync
    claude_root = tmp_path / "claude_win" / "proj"
    claude_root.mkdir(parents=True)
    _write_jsonl(
        claude_root / "cw.jsonl",
        [{"type": "user", "uuid": "u1", "cwd": "file:///C:/", "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "ClaudeWinRootExcluded63"}}],
    )
    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=claude_root.parent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "ClaudeWinRootExcluded63") == []


def test_p1_1_post_forget_archive_paired_with_pre_forget_ledger_recreates_tombstone(tmp_path: Path):
    """P1-1: Pairing a post-forget 05f77ca archive with a pre-forget ledger recreates missing content_tombstones in brain.sqlite3."""
    inst = tmp_path / "p16_pre_ledger"
    store.init_instance(inst, name="p16_pre_ledger", scope="personal", record_sessions=True)
    j_a = _write_jsonl(
        tmp_path / "p16_a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Phrase OpalStream71"}]}],
    )
    import_sessions_jsonl(inst, j_a)
    ledger.remember(inst, key="stream.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_forget_ledger = tmp_path / "pre_forget_brain.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", pre_forget_ledger)

    ledger.forget(inst, "stream.a", space="personal")
    j_zc = _write_jsonl(
        tmp_path / "p16_zc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Phrase OpalStream71"},
            {"id": "c", "role": "user", "content": "Phrase OpalStream71"},
        ]}],
    )
    import_sessions_jsonl(inst, j_zc)

    # Pair post-forget sessions.sqlite3 (with ledger_synced=0 like 05f77ca upgrade) with pre-forget brain.sqlite3!
    for suf in ("", "-wal", "-shm"):
        p = inst / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_forget_ledger, inst / "brain.sqlite3")
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE reconciled_tombstones SET ledger_synced = 0")
    scon.commit()
    scon.close()

    res = import_sessions_jsonl(inst, j_zc)
    assert res["ledger_sync_complete"] is True

    # Restore ledger alone -> MUST still block a AND z while keeping c!
    _remove_sessions_archive(inst)
    import_sessions_jsonl(inst, j_a)
    assert search_sessions(inst, "OpalStream71") == []
    j_cz = _write_jsonl(
        tmp_path / "p16_cz.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "c", "role": "user", "content": "Phrase OpalStream71"},
            {"id": "z", "role": "user", "content": "Phrase OpalStream71"},
        ]}],
    )
    import_sessions_jsonl(inst, j_cz)
    assert sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}]


def test_p1_2_tilde_instance_path_enforces_workspace_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """P1-2: Passing '~/vault' expands '~' consistently for brain.toml config and DB across search, dense, get_session, and SQL."""
    fake_home = tmp_path / "fakehome"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    work_dir = tmp_path / "Work"
    pers_dir = tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    vault_abs = fake_home / "vault"
    store.init_instance(vault_abs, name="tilde_vault", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "tilde.jsonl",
        [
            {"session_id": "w1", "cwd": str(work_dir / "client"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "TildeWorkSecret81"}]},
            {"session_id": "p1", "cwd": str(pers_dir / "notes"), "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "2", "role": "user", "content": "TildePersonalNote82"}]},
        ],
    )
    import_sessions_jsonl(vault_abs, j)
    tp = vault_abs / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n', encoding="utf-8")

    tilde_inst = "~/vault"
    assert search_sessions(tilde_inst, "TildeWorkSecret81") == []
    hits_d = search_sessions(tilde_inst, "TildeWorkSecret81", semantic_hook=_StubDenseHook())
    assert "import:w1" not in {h["session_id"] for h in hits_d}
    assert get_session(tilde_inst, "import:w1")["found"] is False
    assert get_session(tilde_inst, "import:p1")["found"] is True
    with pytest.raises(RuntimeError):
        sessions_query(tilde_inst, "SELECT content FROM messages")
